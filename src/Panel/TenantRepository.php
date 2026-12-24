<?php
declare(strict_types=1);

namespace Nexus\Panel;

use Nexus\Panel\Broker\TenantActionHandler;
use RuntimeException;

/**
 * DBPanel Tenant Repository (MongoDB `dbpanel.panel_tenants` + 0700 JSON fallback)
 */
class TenantRepository
{
    public const COLLECTION = 'panel_tenants';

    private ?PanelDatabase $panelDb;
    private string $fallbackFile;

    public function __construct(?PanelDatabase $panelDb = null, ?string $fallbackFile = null)
    {
        $this->panelDb = $panelDb;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 2) . '/storage/app/private/panel/tenants.json');
    }

    public function allocateNextUid(): int
    {
        $used = [];
        foreach ($this->listAll(null) as $row) {
            if (isset($row['uid'])) {
                $used[(int)$row['uid']] = true;
            }
        }

        for ($uid = TenantActionHandler::UID_MIN; $uid <= TenantActionHandler::UID_MAX; $uid++) {
            if (!isset($used[$uid])) {
                return $uid;
            }
        }

        throw new RuntimeException('No free tenant UIDs remaining in configured range.');
    }

    /**
     * @param array<string, mixed> $tenant
     * @return array<string, mixed>
     */
    public function create(array $tenant): array
    {
        $now = gmdate('c');
        $record = [
            'id' => (string)($tenant['id'] ?? ('tnt_' . bin2hex(random_bytes(8)))),
            'slug' => (string)$tenant['slug'],
            'os_username' => (string)$tenant['os_username'],
            'uid' => (int)$tenant['uid'],
            'home_dir' => (string)($tenant['home_dir'] ?? (TenantActionHandler::TENANTS_BASE_DIR . '/' . $tenant['os_username'])),
            'quota_soft_mb' => (int)($tenant['quota_soft_mb'] ?? $tenant['quota_mb'] ?? 1024),
            'quota_hard_mb' => (int)($tenant['quota_hard_mb'] ?? $tenant['quota_mb'] ?? 1024),
            'inode_soft' => (int)($tenant['inode_soft'] ?? $tenant['inode_limit'] ?? 100000),
            'inode_hard' => (int)($tenant['inode_hard'] ?? $tenant['inode_limit'] ?? 100000),
            'status' => (string)($tenant['status'] ?? 'active'),
            'created_by' => (string)($tenant['created_by'] ?? 'system'),
            'created_at' => $now,
            'updated_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoInsert(self::COLLECTION, $record);
            return $record;
        }

        $all = $this->readFallbackAll();
        foreach ($all as $row) {
            if (($row['slug'] ?? '') === $record['slug'] || ($row['os_username'] ?? '') === $record['os_username'] || (int)($row['uid'] ?? -1) === $record['uid']) {
                throw new RuntimeException('Tenant with this slug, os_username, or UID already exists.', 409);
            }
        }
        $all[] = $record;
        $this->writeFallbackAll($all);
        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $id): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['id' => $id]);
            if ($doc === null) {
                return null;
            }
            unset($doc['_id']);
            return $doc;
        }

        foreach ($this->readFallbackAll() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $row;
            }
        }
        return null;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listAll(?string $onlyTenantId = null): array
    {
        if ($this->useMongo()) {
            $filter = ($onlyTenantId !== null && $onlyTenantId !== '') ? ['slug' => $onlyTenantId] : [];
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['uid' => 1]]);
            return array_map(static function (array $d): array {
                unset($d['_id']);
                return $d;
            }, $docs);
        }

        $all = $this->readFallbackAll();
        if ($onlyTenantId !== null && $onlyTenantId !== '') {
            return array_values(array_filter($all, static fn (array $r): bool => ($r['slug'] ?? '') === $onlyTenantId || ($r['id'] ?? '') === $onlyTenantId));
        }
        return $all;
    }

    /**
     * @param array{soft_mb: int, hard_mb: int, soft_inodes: int, hard_inodes: int} $quota
     * @return array<string, mixed>
     */
    public function updateQuota(string $id, array $quota): array
    {
        $existing = $this->findById($id);
        if ($existing === null) {
            throw new RuntimeException("Tenant '{$id}' not found.", 404);
        }

        $updates = [
            'quota_soft_mb' => (int)$quota['soft_mb'],
            'quota_hard_mb' => (int)$quota['hard_mb'],
            'inode_soft' => (int)$quota['soft_inodes'],
            'inode_hard' => (int)$quota['hard_inodes'],
            'updated_at' => gmdate('c'),
        ];

        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoUpdate(self::COLLECTION, ['id' => $id], ['$set' => $updates]);
            return array_merge($existing, $updates);
        }

        $all = $this->readFallbackAll();
        foreach ($all as &$row) {
            if (($row['id'] ?? '') === $id) {
                $row = array_merge($row, $updates);
                $existing = $row;
                break;
            }
        }
        unset($row);
        $this->writeFallbackAll($all);
        return $existing;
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
