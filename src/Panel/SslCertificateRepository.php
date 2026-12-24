<?php
declare(strict_types=1);

namespace Nexus\Panel;

/**
 * DBPanel SSL/TLS Certificate Metadata Repository (MongoDB `dbpanel.panel_ssl_certs` + 0700 JSON fallback)
 *
 * Strictly stores public certificate metadata only. Private keys and raw PEM
 * payloads are explicitly stripped on write and read.
 */
class SslCertificateRepository
{
    public const COLLECTION = 'panel_ssl_certs';

    /** @var list<string> */
    private const FORBIDDEN_FIELDS = [
        'key_pem',
        'key_pem_b64',
        'private_key',
        'cert_pem',
        'cert_pem_b64',
        'chain_pem',
        'chain_pem_b64',
    ];

    private ?PanelDatabase $panelDb;
    private string $fallbackFile;

    public function __construct(?PanelDatabase $panelDb = null, ?string $fallbackFile = null)
    {
        $this->panelDb = $panelDb;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 2) . '/storage/app/private/panel/ssl_certs.json');
    }

    /**
     * Persist certificate metadata (never private keys).
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function upsertCertificate(array $data, string $actor): array
    {
        foreach (self::FORBIDDEN_FIELDS as $field) {
            unset($data[$field]);
        }

        $domain = strtolower(trim((string)($data['domain'] ?? '')));
        $existing = $this->findByDomain($domain);
        $now = gmdate('c');

        $record = [
            'id' => $existing['id'] ?? ('ssl_' . bin2hex(random_bytes(8))),
            'domain_id' => $existing['domain_id'] ?? ('dom_' . substr(hash('sha256', $domain), 0, 12)),
            'domain' => $domain,
            'tenant_id' => (string)($data['tenant_id'] ?? ($data['tenant_slug'] ?? '')),
            'mode' => (string)($data['mode'] ?? 'acme'),
            'provider' => (string)($data['provider'] ?? 'letsencrypt'),
            'status' => (string)($data['status'] ?? 'active'),
            'cert_path' => (string)($data['cert_path'] ?? ''),
            'key_path' => (string)($data['key_path'] ?? ''),
            'fingerprint_sha256' => (string)($data['fingerprint_sha256'] ?? ''),
            'subject_cn' => (string)($data['subject_cn'] ?? $domain),
            'issuer_cn' => (string)($data['issuer_cn'] ?? ''),
            'san' => array_values(array_map('strval', is_array($data['san'] ?? null) ? $data['san'] : [$domain])),
            'valid_from' => (string)($data['valid_from'] ?? $now),
            'expires_at' => (string)($data['expires_at'] ?? ''),
            'auto_renew' => !empty($data['auto_renew']),
            'issued_by' => $actor,
            'created_at' => $existing['created_at'] ?? $now,
            'updated_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoUpdate(
                self::COLLECTION,
                ['domain' => $domain],
                ['$set' => $record],
                ['upsert' => true]
            );
            return $this->enrichExpiry($record);
        }

        $all = $this->readFallbackAll();
        $found = false;
        foreach ($all as &$row) {
            if (($row['domain'] ?? '') === $domain) {
                $row = $record;
                $found = true;
                break;
            }
        }
        unset($row);
        if (!$found) {
            $all[] = $record;
        }
        $this->writeFallbackAll($all);
        return $this->enrichExpiry($record);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByDomain(string $domain): ?array
    {
        $domain = strtolower(trim($domain));
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['domain' => $domain]);
            return $doc !== null ? $this->enrichExpiry($doc) : null;
        }

        foreach ($this->readFallbackAll() as $row) {
            if (($row['domain'] ?? '') === $domain) {
                return $this->enrichExpiry($row);
            }
        }
        return null;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listAll(?string $tenantId = null): array
    {
        if ($this->useMongo()) {
            $filter = ($tenantId !== null && $tenantId !== '') ? ['tenant_id' => $tenantId] : [];
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['domain' => 1]]);
            return array_map(fn (array $d): array => $this->enrichExpiry($d), $docs);
        }

        $all = $this->readFallbackAll();
        if ($tenantId !== null && $tenantId !== '') {
            $all = array_values(array_filter($all, static fn (array $r): bool => ($r['tenant_id'] ?? '') === $tenantId));
        }
        usort($all, static fn (array $a, array $b): int => strcmp((string)($a['domain'] ?? ''), (string)($b['domain'] ?? '')));
        return array_map(fn (array $r): array => $this->enrichExpiry($r), $all);
    }

    /**
     * Compute days_remaining & expiry_status and guarantee forbidden key fields are absent.
     *
     * @param array<string, mixed> $cert
     * @return array<string, mixed>
     */
    public function enrichExpiry(array $cert): array
    {
        unset($cert['_id']);
        foreach (self::FORBIDDEN_FIELDS as $field) {
            unset($cert[$field]);
        }
        if (isset($cert['san']) && is_object($cert['san'])) {
            $cert['san'] = json_decode((string)json_encode($cert['san']), true) ?: [];
        }

        $expiresAt = (string)($cert['expires_at'] ?? '');
        $ts = $expiresAt !== '' ? strtotime($expiresAt) : false;
        if ($ts === false) {
            $cert['days_remaining'] = null;
            $cert['expiry_status'] = 'unknown';
        } else {
            $days = (int)floor(($ts - time()) / 86400);
            $cert['days_remaining'] = $days;
            if ($days <= 0) {
                $cert['expiry_status'] = 'expired';
            } elseif ($days <= 30) {
                $cert['expiry_status'] = 'expiring_soon';
            } else {
                $cert['expiry_status'] = 'ok';
            }
        }
        return $cert;
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function readFallbackAll(): array
    {
        if (!is_file($this->fallbackFile)) {
            return [];
        }
        $raw = @file_get_contents($this->fallbackFile);
        if ($raw === false || trim($raw) === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? array_values($decoded) : [];
    }

    /**
     * @param list<array<string, mixed>> $records
     */
    private function writeFallbackAll(array $records): void
    {
        $dir = dirname($this->fallbackFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        $encoded = json_encode($records, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        file_put_contents($this->fallbackFile, $encoded === false ? '[]' : $encoded, LOCK_EX);
        @chmod($this->fallbackFile, 0600);
    }
}
