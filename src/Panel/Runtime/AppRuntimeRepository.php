<?php
declare(strict_types=1);

namespace Nexus\Panel\Runtime;

use Nexus\Panel\PanelDatabase;

/**
 * DBPanel Tier 1 User-Space Applications Repository (`dbpanel.panel_apps` + 0700 JSON fallback)
 *
 * Raw environment variable values are explicitly stripped; only `env_keys` are persisted.
 */
class AppRuntimeRepository
{
    public const COLLECTION = 'panel_apps';

    private ?PanelDatabase $panelDb;
    private string $fallbackFile;

    public function __construct(?PanelDatabase $panelDb = null, ?string $fallbackFile = null)
    {
        $this->panelDb = $panelDb;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 3) . '/storage/app/private/panel/apps.json');
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public function upsertApp(array $record): array
    {
        // Never persist raw env values in DB or return them to UI
        if (isset($record['spec']) && is_array($record['spec'])) {
            if (isset($record['spec']['env']) && is_array($record['spec']['env'])) {
                $record['env_keys'] = array_keys($record['spec']['env']);
                unset($record['spec']['env']);
            }
        }
        unset($record['env']);

        $id = (string)($record['id'] ?? ('app_' . bin2hex(random_bytes(8))));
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
    public function findBySlug(string $tenantSlug, string $slug): ?array
    {
        $tenantSlug = strtolower(trim($tenantSlug));
        $slug = strtolower(trim($slug));
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['tenant_slug' => $tenantSlug, 'slug' => $slug]);
            return $doc !== null ? $this->normalize($doc) : null;
        }
        foreach ($this->readFallbackAll() as $row) {
            if (($row['tenant_slug'] ?? '') === $tenantSlug && ($row['slug'] ?? '') === $slug) {
                return $this->normalize($row);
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
            $filter = ($tenantSlug !== null && $tenantSlug !== '') ? ['tenant_slug' => $tenantSlug] : [];
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['slug' => 1]]);
            return array_map(fn (array $d): array => $this->normalize($d), $docs);
        }
        $all = $this->readFallbackAll();
        if ($tenantSlug !== null && $tenantSlug !== '') {
            $all = array_values(array_filter($all, static fn (array $r): bool => ($r['tenant_slug'] ?? '') === $tenantSlug));
        }
        return array_map(fn (array $r): array => $this->normalize($r), $all);
    }

    public function deleteById(string $id): bool
    {
        $id = trim($id);
        if ($this->useMongo()) {
            if ($this->findById($id) === null) {
                return false;
            }
            $this->panelDb->getConnection()->mongoDelete(self::COLLECTION, ['id' => $id], ['limit' => 1]);
            return true;
        }
        $all = $this->readFallbackAll();
        $filtered = array_values(array_filter($all, static fn (array $r): bool => ($r['id'] ?? '') !== $id));
        if (count($filtered) === count($all)) {
            return false;
        }
        $this->writeFallbackAll($filtered);
        return true;
    }

    /**
     * @param array<string, mixed> $doc
     * @return array<string, mixed>
     */
    private function normalize(array $doc): array
    {
        unset($doc['_id'], $doc['env']);
        foreach (['spec', 'php_ini', 'env_keys'] as $field) {
            if (isset($doc[$field]) && is_object($doc[$field])) {
                $doc[$field] = json_decode((string)json_encode($doc[$field]), true) ?: [];
            }
        }
        if (isset($doc['spec']['env'])) {
            unset($doc['spec']['env']);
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
