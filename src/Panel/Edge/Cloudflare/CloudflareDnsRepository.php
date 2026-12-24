<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

use Nexus\Panel\PanelDatabase;

/**
 * DBPanel Cloudflare DNS Cache & Sync Jobs Repository
 *
 * Persists metadata in `dbpanel.panel_cf_dns_records` and `dbpanel.panel_dns_sync_jobs`
 * with 0700/0600 JSON fallback for unit tests / offline execution.
 */
class CloudflareDnsRepository
{
    public const RECORDS_COLLECTION = 'panel_cf_dns_records';
    public const JOBS_COLLECTION = 'panel_dns_sync_jobs';

    private ?PanelDatabase $panelDb;
    private string $recordsFallback;
    private string $jobsFallback;

    public function __construct(
        ?PanelDatabase $panelDb = null,
        ?string $recordsFallback = null,
        ?string $jobsFallback = null
    ) {
        $this->panelDb = $panelDb;
        $base = dirname(__DIR__, 4) . '/storage/app/private/panel';
        $this->recordsFallback = $recordsFallback ?? ($base . '/cf_dns_records.json');
        $this->jobsFallback = $jobsFallback ?? ($base . '/cf_dns_sync_jobs.json');
    }

    /**
     * Replace cached DNS records for a specific zone & tenant.
     *
     * @param list<array<string, mixed>> $records
     */
    public function replaceZoneRecords(string $zoneId, string $tenantId, array $records): void
    {
        $now = gmdate('c');
        $normalized = [];
        foreach ($records as $r) {
            $cfId = (string)($r['id'] ?? $r['cf_record_id'] ?? '');
            $normalized[] = [
                'id' => 'cfd_' . substr(hash('sha256', $zoneId . '|' . $cfId . '|' . ($r['type'] ?? '') . '|' . ($r['name'] ?? '') . '|' . ($r['content'] ?? '')), 0, 12),
                'cf_record_id' => $cfId,
                'zone_id' => $zoneId,
                'tenant_id' => $tenantId,
                'domain_id' => 'dom_' . substr(hash('sha256', strtolower((string)($r['name'] ?? ''))), 0, 12),
                'type' => strtoupper((string)($r['type'] ?? '')),
                'name' => strtolower((string)($r['name'] ?? '')),
                'content' => (string)($r['content'] ?? ''),
                'ttl' => (int)($r['ttl'] ?? 1),
                'proxied' => !empty($r['proxied']),
                'priority' => isset($r['priority']) ? (int)$r['priority'] : null,
                'updated_at' => $now,
            ];
        }

        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoDelete(self::RECORDS_COLLECTION, ['zone_id' => $zoneId]);
            foreach ($normalized as $doc) {
                $this->panelDb->getConnection()->mongoInsert(self::RECORDS_COLLECTION, $doc);
            }
            return;
        }

        $all = $this->readJson($this->recordsFallback);
        $kept = array_values(array_filter($all, static fn (array $r): bool => ($r['zone_id'] ?? '') !== $zoneId));
        $this->writeJson($this->recordsFallback, array_merge($kept, $normalized));
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listRecords(?string $tenantId = null, ?string $zoneId = null): array
    {
        if ($this->useMongo()) {
            $filter = [];
            if ($tenantId !== null && $tenantId !== '') {
                $filter['tenant_id'] = $tenantId;
            }
            if ($zoneId !== null && $zoneId !== '') {
                $filter['zone_id'] = $zoneId;
            }
            $docs = $this->panelDb->getConnection()->mongoFind(self::RECORDS_COLLECTION, $filter, ['sort' => ['name' => 1, 'type' => 1]]);
            return array_map(static function (array $d): array {
                unset($d['_id']);
                return $d;
            }, $docs);
        }

        $all = $this->readJson($this->recordsFallback);
        return array_values(array_filter($all, static function (array $r) use ($tenantId, $zoneId): bool {
            if ($tenantId !== null && $tenantId !== '' && ($r['tenant_id'] ?? '') !== $tenantId) {
                return false;
            }
            if ($zoneId !== null && $zoneId !== '' && ($r['zone_id'] ?? '') !== $zoneId) {
                return false;
            }
            return true;
        }));
    }

    /**
     * @param array<string, mixed> $job
     * @return array<string, mixed>
     */
    public function recordSyncJob(array $job): array
    {
        $record = [
            'id' => (string)($job['id'] ?? ('dsj_' . bin2hex(random_bytes(8)))),
            'zone_id' => (string)($job['zone_id'] ?? ''),
            'tenant_id' => (string)($job['tenant_id'] ?? ''),
            'actor' => (string)($job['actor'] ?? 'unknown'),
            'status' => (string)($job['status'] ?? 'dry_run'),
            'dry_run' => !empty($job['dry_run']),
            'diff_hash' => (string)($job['diff_hash'] ?? ''),
            'summary' => is_array($job['summary'] ?? null) ? $job['summary'] : [],
            'created_at' => gmdate('c'),
        ];

        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoInsert(self::JOBS_COLLECTION, $record);
            return $record;
        }

        $all = $this->readJson($this->jobsFallback);
        array_unshift($all, $record);
        $this->writeJson($this->jobsFallback, array_slice($all, 0, 200));
        return $record;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listSyncJobs(?string $tenantId = null, int $limit = 25): array
    {
        $limit = max(1, min(100, $limit));
        if ($this->useMongo()) {
            $filter = ($tenantId !== null && $tenantId !== '') ? ['tenant_id' => $tenantId] : [];
            $docs = $this->panelDb->getConnection()->mongoFind(self::JOBS_COLLECTION, $filter, ['sort' => ['created_at' => -1], 'limit' => $limit]);
            return array_map(static function (array $d): array {
                unset($d['_id']);
                return $d;
            }, $docs);
        }

        $all = $this->readJson($this->jobsFallback);
        if ($tenantId !== null && $tenantId !== '') {
            $all = array_values(array_filter($all, static fn (array $r): bool => ($r['tenant_id'] ?? '') === $tenantId));
        }
        return array_slice($all, 0, $limit);
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function readJson(string $file): array
    {
        if (!is_file($file)) {
            return [];
        }
        $raw = @file_get_contents($file);
        if ($raw === false || trim($raw) === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? array_values($decoded) : [];
    }

    /**
     * @param list<array<string, mixed>> $records
     */
    private function writeJson(string $file, array $records): void
    {
        $dir = dirname($file);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        $encoded = json_encode($records, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        file_put_contents($file, $encoded === false ? '[]' : $encoded, LOCK_EX);
        @chmod($file, 0600);
    }
}
