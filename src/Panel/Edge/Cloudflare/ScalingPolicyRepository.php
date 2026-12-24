<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

use Nexus\Panel\PanelDatabase;

/**
 * DBPanel Horizontal Auto-Scaling Policy Repository (`dbpanel.panel_scaling_policies` + 0700 JSON fallback)
 */
class ScalingPolicyRepository
{
    public const COLLECTION = 'panel_scaling_policies';

    private ?PanelDatabase $panelDb;
    private string $fallbackFile;

    public function __construct(?PanelDatabase $panelDb = null, ?string $fallbackFile = null)
    {
        $this->panelDb = $panelDb;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 4) . '/storage/app/private/panel/scaling_policies.json');
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public function upsertPolicy(array $record): array
    {
        $id = (string)($record['id'] ?? ('spl_' . bin2hex(random_bytes(8))));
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
            return self::enrichCooldown($this->normalize($record));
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
        return self::enrichCooldown($this->normalize($record));
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $id, ?int $now = null): ?array
    {
        $id = trim($id);
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['id' => $id]);
            return $doc !== null ? self::enrichCooldown($this->normalize($doc), $now) : null;
        }
        foreach ($this->readFallbackAll() as $row) {
            if (($row['id'] ?? '') === $id) {
                return self::enrichCooldown($this->normalize($row), $now);
            }
        }
        return null;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listAll(?string $tenantId = null, ?int $now = null): array
    {
        if ($this->useMongo()) {
            $filter = ($tenantId !== null && $tenantId !== '') ? ['tenant_id' => $tenantId] : [];
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['app_slug' => 1]]);
            return array_map(fn (array $d): array => self::enrichCooldown($this->normalize($d), $now), $docs);
        }
        $all = $this->readFallbackAll();
        if ($tenantId !== null && $tenantId !== '') {
            $all = array_values(array_filter($all, static fn (array $r): bool => ($r['tenant_id'] ?? '') === $tenantId));
        }
        return array_map(fn (array $r): array => self::enrichCooldown($this->normalize($r), $now), $all);
    }

    /**
     * @param array<string, mixed> $policy
     * @return array<string, mixed>
     */
    public static function enrichCooldown(array $policy, ?int $now = null): array
    {
        $now = $now ?? time();
        $cooldown = (int)($policy['cooldown_seconds'] ?? 120);
        $lastAt = isset($policy['last_scale_at']) && $policy['last_scale_at'] !== null ? (int)$policy['last_scale_at'] : 0;
        $remaining = $lastAt > 0 ? max(0, ($lastAt + $cooldown) - $now) : 0;
        $policy['cooldown_active'] = $remaining > 0;
        $policy['cooldown_remaining_sec'] = $remaining;
        return $policy;
    }

    /**
     * @param array<string, mixed> $doc
     * @return array<string, mixed>
     */
    private function normalize(array $doc): array
    {
        unset($doc['_id']);
        if (isset($doc['origins']) && is_object($doc['origins'])) {
            $doc['origins'] = json_decode((string)json_encode($doc['origins']), true) ?: [];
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
