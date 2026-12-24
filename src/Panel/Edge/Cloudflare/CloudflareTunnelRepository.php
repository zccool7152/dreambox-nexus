<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

use Nexus\Panel\PanelDatabase;

/**
 * DBPanel Cloudflare Tunnel Metadata Repository (`dbpanel.panel_cf_tunnels` + 0700 JSON fallback)
 *
 * Strictly stores tunnel metadata and ingress route specs only.
 * Runner tokens are explicitly stripped and NEVER persisted.
 */
class CloudflareTunnelRepository
{
    public const COLLECTION = 'panel_cf_tunnels';

    /** @var list<string> */
    private const FORBIDDEN_FIELDS = ['runner_token', 'token', 'credentials_file'];

    private ?PanelDatabase $panelDb;
    private string $fallbackFile;

    public function __construct(?PanelDatabase $panelDb = null, ?string $fallbackFile = null)
    {
        $this->panelDb = $panelDb;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 4) . '/storage/app/private/panel/cf_tunnels.json');
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public function upsertTunnel(array $record): array
    {
        foreach (self::FORBIDDEN_FIELDS as $field) {
            unset($record[$field]);
        }

        $id = (string)($record['id'] ?? ('cft_' . bin2hex(random_bytes(8))));
        $record['id'] = $id;
        $now = gmdate('c');
        $record['created_at'] = $record['created_at'] ?? $now;
        $record['updated_at'] = $now;

        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoUpdate(
                self::COLLECTION,
                ['id' => $id],
                ['$set' => $record],
                ['upsert' => true]
            );
            return $this->normalize($record);
        }

        $all = $this->readFallbackAll();
        $found = false;
        foreach ($all as &$row) {
            if (($row['id'] ?? '') === $id) {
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
        return $this->normalize($record);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $id): ?array
    {
        $id = trim($id);
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['id' => $id]);
            return $doc !== null ? $this->normalize($doc) : null;
        }

        foreach ($this->readFallbackAll() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $this->normalize($row);
            }
        }
        return null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByCfTunnelId(string $cfTunnelId): ?array
    {
        $cfTunnelId = trim($cfTunnelId);
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['cf_tunnel_id' => $cfTunnelId]);
            return $doc !== null ? $this->normalize($doc) : null;
        }

        foreach ($this->readFallbackAll() as $row) {
            if (($row['cf_tunnel_id'] ?? '') === $cfTunnelId) {
                return $this->normalize($row);
            }
        }
        return null;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listAll(?string $tenantId = null, bool $includeDeleted = false): array
    {
        if ($this->useMongo()) {
            $filter = [];
            if ($tenantId !== null && $tenantId !== '') {
                $filter['tenant_id'] = $tenantId;
            }
            if (!$includeDeleted) {
                $filter['status'] = ['$ne' => 'deleted'];
            }
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['created_at' => -1]]);
            return array_map(fn (array $d): array => $this->normalize($d), $docs);
        }

        $all = $this->readFallbackAll();
        $out = [];
        foreach ($all as $row) {
            if ($tenantId !== null && $tenantId !== '' && (string)($row['tenant_id'] ?? '') !== $tenantId) {
                continue;
            }
            if (!$includeDeleted && (string)($row['status'] ?? '') === 'deleted') {
                continue;
            }
            $out[] = $this->normalize($row);
        }
        return $out;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function markDeleted(string $id, string $actor): ?array
    {
        $existing = $this->findById($id);
        if ($existing === null) {
            return null;
        }
        $existing['status'] = 'deleted';
        $existing['deleted_at'] = gmdate('c');
        $existing['deleted_by'] = $actor;
        $existing['connections_count'] = 0;
        return $this->upsertTunnel($existing);
    }

    /**
     * @param array<string, mixed> $doc
     * @return array<string, mixed>
     */
    private function normalize(array $doc): array
    {
        unset($doc['_id']);
        foreach (self::FORBIDDEN_FIELDS as $field) {
            unset($doc[$field]);
        }
        if (isset($doc['routes']) && is_object($doc['routes'])) {
            $doc['routes'] = json_decode((string)json_encode($doc['routes']), true) ?: [];
        }
        return $doc;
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
