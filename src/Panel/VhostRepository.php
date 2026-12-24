<?php
declare(strict_types=1);

namespace Nexus\Panel;

/**
 * DBPanel Declarative Vhost Repository (MongoDB `dbpanel.panel_vhosts` + 0700 JSON fallback)
 */
class VhostRepository
{
    public const COLLECTION = 'panel_vhosts';

    private ?PanelDatabase $panelDb;
    private string $fallbackFile;

    public function __construct(?PanelDatabase $panelDb = null, ?string $fallbackFile = null)
    {
        $this->panelDb = $panelDb;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 2) . '/storage/app/private/panel/vhosts.json');
    }

    /**
     * @param array<string, mixed> $spec
     * @return array<string, mixed>
     */
    public function upsertVhost(array $spec, string $renderedConfig, string $diffHash, string $actor): array
    {
        $domain = (string)$spec['domain'];
        $existing = $this->findByDomain($domain);
        $now = gmdate('c');

        $record = [
            'id' => $existing['id'] ?? ('pvh_' . bin2hex(random_bytes(8))),
            'domain_id' => $existing['domain_id'] ?? ('dom_' . substr(hash('sha256', $domain), 0, 12)),
            'domain' => $domain,
            'tenant_id' => (string)$spec['tenant_slug'],
            'spec' => $spec,
            'rendered_config' => $renderedConfig,
            'diff_hash' => $diffHash,
            'active_revision' => $existing !== null ? (((int)($existing['active_revision'] ?? 0)) + 1) : 1,
            'updated_by' => $actor,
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
            return $record;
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
        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByDomain(string $domain): ?array
    {
        $domain = strtolower(trim($domain));
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['domain' => $domain]);
            if ($doc === null) {
                return null;
            }
            unset($doc['_id']);
            if (isset($doc['spec']) && is_object($doc['spec'])) {
                $doc['spec'] = json_decode((string)json_encode($doc['spec']), true) ?: [];
            }
            return $doc;
        }

        foreach ($this->readFallbackAll() as $row) {
            if (($row['domain'] ?? '') === $domain) {
                return $row;
            }
        }
        return null;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listAll(?string $tenantSlug = null): array
    {
        if ($this->useMongo()) {
            $filter = ($tenantSlug !== null && $tenantSlug !== '') ? ['tenant_id' => $tenantSlug] : [];
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['domain' => 1]]);
            return array_map(static function (array $d): array {
                unset($d['_id']);
                if (isset($d['spec']) && is_object($d['spec'])) {
                    $d['spec'] = json_decode((string)json_encode($d['spec']), true) ?: [];
                }
                return $d;
            }, $docs);
        }

        $all = $this->readFallbackAll();
        if ($tenantSlug !== null && $tenantSlug !== '') {
            return array_values(array_filter($all, static fn (array $r): bool => ($r['tenant_id'] ?? '') === $tenantSlug));
        }
        return $all;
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
