<?php
declare(strict_types=1);

namespace Nexus\Assets;

use Nexus\Database\Database;
use RuntimeException;

/**
 * Dreambox Nexus Asset Manager Repository
 *
 * Triple-storage persistence layer (MongoDB + SQL + Private 0700 JSON File Fallback)
 * managing:
 * - asset_vaults (with auto-seeded system vaults)
 * - assets (unified catalog including auto-indexed PM ticket attachments)
 * - asset_permissions (granular user/role/group ACLs)
 * - asset_share_links (one-time burn-after-download & expiring share tokens)
 * - asset_access_logs (in-depth audit & telemetry events)
 */
class AssetRepository
{
    private ?Database $db;
    private string $storeDir;
    private bool $vaultsEnsured = false;

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/assets'), '/\\');
    }

    public function useMongo(): bool
    {
        return $this->db !== null && $this->db->getDriver() === 'mongodb';
    }

    public function useSql(): bool
    {
        return $this->db !== null && $this->db->isSql();
    }

    public static function generateId(string $prefix): string
    {
        return $prefix . '_' . bin2hex(random_bytes(10));
    }

    public static function nowUtc(): string
    {
        return gmdate('Y-m-d H:i:s');
    }

    // ── Vaults ─────────────────────────────────────────────────────────────────

    public function ensureDefaultVaults(): void
    {
        if ($this->vaultsEnsured) {
            return;
        }
        $this->vaultsEnsured = true;

        $defaults = [
            [
                'id' => 'vlt_general',
                'slug' => 'general',
                'name' => 'General Vault',
                'description' => 'Standard workspace files, media, documents, and general uploads.',
                'default_encrypted' => 0,
                'visibility' => 'team',
                'quota_bytes' => 5368709120, // 5 GB
                'allowed_mimes_json' => null,
                'is_system' => 1,
                'created_by' => 'system',
            ],
            [
                'id' => 'vlt_confidential',
                'slug' => 'confidential',
                'name' => 'Confidential Vault',
                'description' => 'AES-256-GCM encrypted at rest by default for sensitive credentials, reports, and restricted files.',
                'default_encrypted' => 1,
                'visibility' => 'private',
                'quota_bytes' => 2147483648, // 2 GB
                'allowed_mimes_json' => null,
                'is_system' => 1,
                'created_by' => 'system',
            ],
            [
                'id' => 'vlt_pm_attachments',
                'slug' => 'pm-attachments',
                'name' => 'Ticket Attachments',
                'description' => 'Auto-indexed screenshots, mockups, and files attached to Project Hub tickets.',
                'default_encrypted' => 0,
                'visibility' => 'team',
                'quota_bytes' => 5368709120, // 5 GB
                'allowed_mimes_json' => null,
                'is_system' => 1,
                'created_by' => 'system',
            ],
        ];

        foreach ($defaults as $vault) {
            if ($this->findVaultById($vault['id']) === null) {
                $now = self::nowUtc();
                $vault['created_at'] = $now;
                $vault['updated_at'] = $now;
                $vault['deleted_at'] = null;
                $this->insertRow('asset_vaults', $vault);
            }
        }
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listVaults(): array
    {
        $this->ensureDefaultVaults();
        $rows = $this->findRows('asset_vaults', ['deleted_at' => null], ['is_system' => -1, 'name' => 1]);
        return array_map([$this, 'normalizeVault'], $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findVaultById(string $id): ?array
    {
        $row = $this->findOne('asset_vaults', ['id' => $id, 'deleted_at' => null]);
        return $row !== null ? $this->normalizeVault($row) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findVaultBySlug(string $slug): ?array
    {
        $this->ensureDefaultVaults();
        $row = $this->findOne('asset_vaults', ['slug' => $slug, 'deleted_at' => null]);
        return $row !== null ? $this->normalizeVault($row) : null;
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function createVault(array $data): array
    {
        $this->ensureDefaultVaults();
        $now = self::nowUtc();
        $record = [
            'id' => $data['id'] ?? self::generateId('vlt'),
            'slug' => (string)$data['slug'],
            'name' => (string)$data['name'],
            'description' => isset($data['description']) ? (string)$data['description'] : null,
            'default_encrypted' => !empty($data['default_encrypted']) ? 1 : 0,
            'visibility' => (string)($data['visibility'] ?? 'private'),
            'quota_bytes' => max(1048576, (int)($data['quota_bytes'] ?? 1073741824)),
            'allowed_mimes_json' => isset($data['allowed_mimes']) ? json_encode($data['allowed_mimes']) : null,
            'storage_connection_id' => isset($data['storage_connection_id']) && $data['storage_connection_id'] !== '' ? (string)$data['storage_connection_id'] : null,
            'remote_prefix' => isset($data['remote_prefix']) && $data['remote_prefix'] !== '' ? trim((string)$data['remote_prefix'], '/') : null,
            'is_system' => !empty($data['is_system']) ? 1 : 0,
            'created_by' => (string)($data['created_by'] ?? 'system'),
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];
        $this->insertRow('asset_vaults', $record);
        return $this->normalizeVault($record);
    }

    /**
     * Update a vault (including mounting/unmounting an external storage connection).
     *
     * @param array<string, mixed> $updates
     * @return array<string, mixed>|null
     */
    public function updateVault(string $id, array $updates): ?array
    {
        $payload = [];
        foreach (['name', 'description', 'default_encrypted', 'visibility', 'quota_bytes', 'storage_connection_id', 'remote_prefix'] as $col) {
            if (array_key_exists($col, $updates)) {
                $payload[$col] = $updates[$col];
            }
        }
        $payload['updated_at'] = self::nowUtc();
        $this->updateRow('asset_vaults', ['id' => $id], $payload);
        return $this->findVaultById($id);
    }

    // ── External Storage Connections ───────────────────────────────────────────

    /**
     * List external storage connections (NEVER returns encrypted_credentials).
     *
     * @return array<int, array<string, mixed>>
     */
    public function listConnections(): array
    {
        $rows = $this->findRows('asset_storage_connections', ['deleted_at' => null], ['created_at' => -1]);
        return array_map(fn(array $r): array => $this->normalizeConnection($r, false), $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findConnectionById(string $id): ?array
    {
        $row = $this->findOne('asset_storage_connections', ['id' => $id, 'deleted_at' => null]);
        return $row !== null ? $this->normalizeConnection($row, false) : null;
    }

    /**
     * Internal lookup including encrypted_credentials for adapter execution only.
     *
     * @return array<string, mixed>|null
     */
    public function findConnectionWithSecrets(string $id): ?array
    {
        $row = $this->findOne('asset_storage_connections', ['id' => $id, 'deleted_at' => null]);
        return $row !== null ? $this->normalizeConnection($row, true) : null;
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function createConnection(array $data): array
    {
        $now = self::nowUtc();
        $cfg = isset($data['config']) && is_array($data['config']) ? $data['config'] : [];
        $record = [
            'id' => $data['id'] ?? self::generateId('scon'),
            'name' => (string)$data['name'],
            'provider' => strtolower((string)$data['provider']),
            'endpoint_url' => isset($data['endpoint_url']) && $data['endpoint_url'] !== '' ? (string)$data['endpoint_url'] : null,
            'region' => isset($data['region']) && $data['region'] !== '' ? (string)$data['region'] : null,
            'bucket_or_root' => isset($data['bucket_or_root']) && $data['bucket_or_root'] !== '' ? (string)$data['bucket_or_root'] : null,
            'base_prefix' => isset($data['base_prefix']) && $data['base_prefix'] !== '' ? trim((string)$data['base_prefix'], '/') : null,
            'auth_mode' => (string)($data['auth_mode'] ?? 'keys'),
            'config_json' => json_encode($cfg),
            'encrypted_credentials' => $data['encrypted_credentials'] ?? null,
            'secret_hint' => $data['secret_hint'] ?? null,
            'allow_private_endpoint' => !empty($data['allow_private_endpoint']) ? 1 : 0,
            'visibility' => (string)($data['visibility'] ?? 'private'),
            'status' => (string)($data['status'] ?? 'unverified'),
            'last_verified_at' => $data['last_verified_at'] ?? null,
            'last_latency_ms' => $data['last_latency_ms'] ?? null,
            'last_error' => $data['last_error'] ?? null,
            'created_by' => (string)($data['created_by'] ?? 'system'),
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];
        $this->insertRow('asset_storage_connections', $record);
        return $this->normalizeConnection($record, false);
    }

    /**
     * @param array<string, mixed> $updates
     * @return array<string, mixed>|null
     */
    public function updateConnection(string $id, array $updates): ?array
    {
        $payload = [];
        $allowed = [
            'name', 'endpoint_url', 'region', 'bucket_or_root', 'base_prefix',
            'auth_mode', 'encrypted_credentials', 'secret_hint', 'allow_private_endpoint',
            'visibility', 'status', 'last_verified_at', 'last_latency_ms', 'last_error', 'deleted_at',
        ];
        foreach ($allowed as $col) {
            if (array_key_exists($col, $updates)) {
                $payload[$col] = $updates[$col];
            }
        }
        if (array_key_exists('config', $updates) && is_array($updates['config'])) {
            $payload['config_json'] = json_encode($updates['config']);
        }
        $payload['updated_at'] = self::nowUtc();
        $this->updateRow('asset_storage_connections', ['id' => $id], $payload);
        return $this->findConnectionById($id);
    }

    public function deleteConnection(string $id): bool
    {
        $now = self::nowUtc();
        // Scrub encrypted credentials on soft-delete
        $this->updateRow('asset_storage_connections', ['id' => $id], [
            'encrypted_credentials' => null,
            'secret_hint' => null,
            'status' => 'deleted',
            'deleted_at' => $now,
            'updated_at' => $now,
        ]);
        // Unmount from any vaults pointing to this connection
        foreach ($this->listVaults() as $v) {
            if (($v['storage_connection_id'] ?? null) === $id) {
                $this->updateVault((string)$v['id'], ['storage_connection_id' => null]);
            }
        }
        return true;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function normalizeConnection(array $row, bool $includeSecrets): array
    {
        unset($row['_id']);
        $row['allow_private_endpoint'] = !empty($row['allow_private_endpoint']);
        $row['last_latency_ms'] = isset($row['last_latency_ms']) && $row['last_latency_ms'] !== null ? (int)$row['last_latency_ms'] : null;
        $row['config'] = !empty($row['config_json']) ? (json_decode((string)$row['config_json'], true) ?: []) : [];
        $row['has_credentials'] = !empty($row['encrypted_credentials']);
        unset($row['config_json']);
        if (!$includeSecrets) {
            unset($row['encrypted_credentials']);
        }
        return $row;
    }

    // ── Assets ─────────────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $filters
     * @return array<int, array<string, mixed>>
     */
    public function listAssets(array $filters = []): array
    {
        $this->ensureDefaultVaults();
        $rows = $this->findRows('assets', ['deleted_at' => null], ['created_at' => -1]);
        $normalized = array_map([$this, 'normalizeAsset'], $rows);

        $vaultId = isset($filters['vault_id']) ? trim((string)$filters['vault_id']) : '';
        $sourceType = isset($filters['source_type']) ? trim((string)$filters['source_type']) : '';
        $mimeGroup = isset($filters['mime_group']) ? strtolower(trim((string)$filters['mime_group'])) : '';
        $encrypted = isset($filters['encrypted']) && $filters['encrypted'] !== '' ? (string)$filters['encrypted'] : null;
        $q = isset($filters['q']) ? strtolower(trim((string)$filters['q'])) : '';

        $out = [];
        foreach ($normalized as $asset) {
            if ($vaultId !== '' && $asset['vault_id'] !== $vaultId) {
                continue;
            }
            if ($sourceType !== '' && $asset['source_type'] !== $sourceType) {
                continue;
            }
            if ($encrypted !== null && (string)((int)$asset['is_encrypted']) !== $encrypted) {
                continue;
            }
            if ($mimeGroup !== '' && self::classifyMimeGroup((string)$asset['mime_type']) !== $mimeGroup) {
                continue;
            }
            if ($q !== '') {
                $haystack = strtolower(implode(' ', [
                    (string)$asset['original_filename'],
                    (string)$asset['mime_type'],
                    (string)($asset['linked_task_key'] ?? ''),
                    (string)$asset['classification'],
                    implode(' ', $asset['tags'] ?? []),
                    (string)($asset['metadata']['notes'] ?? ''),
                ]));
                if (!str_contains($haystack, $q)) {
                    continue;
                }
            }
            $out[] = $asset;
        }

        if (isset($filters['limit']) && (int)$filters['limit'] > 0) {
            $out = array_slice($out, 0, (int)$filters['limit']);
        }

        return $out;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findAssetById(string $id): ?array
    {
        $row = $this->findOne('assets', ['id' => $id, 'deleted_at' => null]);
        return $row !== null ? $this->normalizeAsset($row) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findAssetBySource(string $sourceType, string $sourceId): ?array
    {
        $row = $this->findOne('assets', ['source_type' => $sourceType, 'source_id' => $sourceId, 'deleted_at' => null]);
        return $row !== null ? $this->normalizeAsset($row) : null;
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function createAsset(array $data): array
    {
        $this->ensureDefaultVaults();
        $now = self::nowUtc();
        $tags = isset($data['tags']) && is_array($data['tags']) ? array_values(array_unique(array_filter(array_map('strval', $data['tags'])))) : [];
        $meta = isset($data['metadata']) && is_array($data['metadata']) ? $data['metadata'] : [];

        $record = [
            'id' => $data['id'] ?? self::generateId('ast'),
            'vault_id' => (string)($data['vault_id'] ?? 'vlt_general'),
            'owner_id' => (string)$data['owner_id'],
            'owner_type' => (string)($data['owner_type'] ?? 'human'),
            'source_type' => (string)($data['source_type'] ?? 'upload'),
            'source_id' => isset($data['source_id']) ? (string)$data['source_id'] : null,
            'linked_project_id' => isset($data['linked_project_id']) ? (string)$data['linked_project_id'] : null,
            'linked_task_id' => isset($data['linked_task_id']) ? (string)$data['linked_task_id'] : null,
            'linked_task_key' => isset($data['linked_task_key']) ? (string)$data['linked_task_key'] : null,
            'original_filename' => (string)$data['original_filename'],
            'stored_filename' => (string)$data['stored_filename'],
            'storage_driver' => (string)($data['storage_driver'] ?? 'local_private'),
            'storage_rel_path' => (string)$data['storage_rel_path'],
            'storage_connection_id' => isset($data['storage_connection_id']) && $data['storage_connection_id'] !== '' ? (string)$data['storage_connection_id'] : null,
            'remote_key' => isset($data['remote_key']) && $data['remote_key'] !== '' ? (string)$data['remote_key'] : null,
            'mirror_connection_id' => isset($data['mirror_connection_id']) && $data['mirror_connection_id'] !== '' ? (string)$data['mirror_connection_id'] : null,
            'mirror_remote_key' => isset($data['mirror_remote_key']) && $data['mirror_remote_key'] !== '' ? (string)$data['mirror_remote_key'] : null,
            'last_mirrored_at' => $data['last_mirrored_at'] ?? null,
            'mime_type' => (string)$data['mime_type'],
            'extension' => (string)($data['extension'] ?? ''),
            'size_bytes' => (int)($data['size_bytes'] ?? 0),
            'disk_bytes' => (int)($data['disk_bytes'] ?? ($data['size_bytes'] ?? 0)),
            'sha256_hash' => (string)$data['sha256_hash'],
            'is_encrypted' => !empty($data['is_encrypted']) ? 1 : 0,
            'encryption_algo' => !empty($data['is_encrypted']) ? (string)($data['encryption_algo'] ?? 'aes-256-gcm') : null,
            'visibility' => (string)($data['visibility'] ?? 'private'),
            'classification' => (string)($data['classification'] ?? 'internal'),
            'tags_json' => json_encode($tags),
            'metadata_json' => json_encode($meta),
            'download_count' => (int)($data['download_count'] ?? 0),
            'last_accessed_at' => $data['last_accessed_at'] ?? null,
            'last_verified_at' => $data['last_verified_at'] ?? $now,
            'integrity_status' => (string)($data['integrity_status'] ?? 'verified'),
            'expires_at' => $data['expires_at'] ?? null,
            'created_at' => $data['created_at'] ?? $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        $this->insertRow('assets', $record);
        return $this->normalizeAsset($record);
    }

    /**
     * @param array<string, mixed> $updates
     * @return array<string, mixed>|null
     */
    public function updateAsset(string $id, array $updates): ?array
    {
        $payload = [];
        $allowed = [
            'vault_id', 'original_filename', 'stored_filename', 'storage_driver', 'storage_rel_path',
            'storage_connection_id', 'remote_key', 'mirror_connection_id', 'mirror_remote_key', 'last_mirrored_at',
            'size_bytes', 'disk_bytes', 'sha256_hash', 'is_encrypted', 'encryption_algo',
            'visibility', 'classification', 'download_count', 'last_accessed_at',
            'last_verified_at', 'integrity_status', 'expires_at', 'deleted_at',
        ];
        foreach ($allowed as $key) {
            if (array_key_exists($key, $updates)) {
                $payload[$key] = $updates[$key];
            }
        }
        if (array_key_exists('tags', $updates) && is_array($updates['tags'])) {
            $payload['tags_json'] = json_encode(array_values(array_unique(array_filter(array_map('strval', $updates['tags'])))));
        }
        if (array_key_exists('metadata', $updates) && is_array($updates['metadata'])) {
            $payload['metadata_json'] = json_encode($updates['metadata']);
        }
        $payload['updated_at'] = self::nowUtc();

        $this->updateRow('assets', ['id' => $id], $payload);
        return $this->findAssetById($id);
    }

    public function softDeleteAsset(string $id): bool
    {
        $now = self::nowUtc();
        $this->updateRow('assets', ['id' => $id], ['deleted_at' => $now, 'updated_at' => $now]);
        return true;
    }

    // ── Permissions (ACL) ──────────────────────────────────────────────────────

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listPermissionsForAsset(string $assetId): array
    {
        $rows = $this->findRows('asset_permissions', ['asset_id' => $assetId], ['created_at' => -1]);
        return array_map([$this, 'normalizePermission'], $rows);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listPermissionsForVault(string $vaultId): array
    {
        $rows = $this->findRows('asset_permissions', ['vault_id' => $vaultId], ['created_at' => -1]);
        return array_map([$this, 'normalizePermission'], $rows);
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function upsertPermission(array $data): array
    {
        $now = self::nowUtc();
        $assetId = isset($data['asset_id']) ? (string)$data['asset_id'] : null;
        $vaultId = isset($data['vault_id']) ? (string)$data['vault_id'] : null;
        $subjectType = (string)$data['subject_type'];
        $subjectId = (string)$data['subject_id'];

        // Check for existing matching ACL entry
        $existing = $this->findOne('asset_permissions', [
            'asset_id' => $assetId,
            'vault_id' => $vaultId,
            'subject_type' => $subjectType,
            'subject_id' => $subjectId,
        ]);

        $flags = [
            'can_view' => !empty($data['can_view']) ? 1 : 0,
            'can_download' => !empty($data['can_download']) ? 1 : 0,
            'can_share' => !empty($data['can_share']) ? 1 : 0,
            'can_manage' => !empty($data['can_manage']) ? 1 : 0,
            'can_shred' => !empty($data['can_shred']) ? 1 : 0,
            'granted_by' => (string)$data['granted_by'],
            'expires_at' => $data['expires_at'] ?? null,
            'updated_at' => $now,
        ];

        if ($existing !== null) {
            $this->updateRow('asset_permissions', ['id' => (string)$existing['id']], $flags);
            return $this->normalizePermission(array_merge($existing, $flags));
        }

        $record = array_merge([
            'id' => self::generateId('aprm'),
            'asset_id' => $assetId,
            'vault_id' => $vaultId,
            'subject_type' => $subjectType,
            'subject_id' => $subjectId,
            'created_at' => $now,
        ], $flags);

        $this->insertRow('asset_permissions', $record);
        return $this->normalizePermission($record);
    }

    public function deletePermission(string $permId, ?string $assetId = null): bool
    {
        $filter = ['id' => $permId];
        if ($assetId !== null) {
            $filter['asset_id'] = $assetId;
        }
        return $this->deleteRows('asset_permissions', $filter) > 0;
    }

    // ── Share Links ────────────────────────────────────────────────────────────

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listShareLinksForAsset(string $assetId): array
    {
        $rows = $this->findRows('asset_share_links', ['asset_id' => $assetId], ['created_at' => -1]);
        return array_map([$this, 'normalizeShareLink'], $rows);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listAllShareLinks(): array
    {
        $rows = $this->findRows('asset_share_links', [], ['created_at' => -1]);
        return array_map([$this, 'normalizeShareLink'], $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findShareLinkById(string $id): ?array
    {
        $row = $this->findOne('asset_share_links', ['id' => $id]);
        return $row !== null ? $this->normalizeShareLink($row) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findShareLinkByTokenHash(string $tokenHash): ?array
    {
        $row = $this->findOne('asset_share_links', ['token_hash' => $tokenHash]);
        return $row !== null ? $this->normalizeShareLink($row) : null;
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function createShareLink(array $data): array
    {
        $now = self::nowUtc();
        $record = [
            'id' => $data['id'] ?? self::generateId('ashr'),
            'asset_id' => (string)$data['asset_id'],
            'token_hash' => (string)$data['token_hash'],
            'token_prefix' => (string)$data['token_prefix'],
            'label' => isset($data['label']) ? (string)$data['label'] : null,
            'created_by' => (string)$data['created_by'],
            'is_one_time' => !empty($data['is_one_time']) ? 1 : 0,
            'max_downloads' => (int)($data['max_downloads'] ?? 1),
            'download_count' => 0,
            'require_auth' => !empty($data['require_auth']) ? 1 : 0,
            'passphrase_hash' => $data['passphrase_hash'] ?? null,
            'allowed_ip_cidr' => $data['allowed_ip_cidr'] ?? null,
            'expires_at' => $data['expires_at'] ?? null,
            'status' => 'active',
            'burned_at' => null,
            'revoked_at' => null,
            'revoked_by' => null,
            'last_accessed_at' => null,
            'last_accessed_ip' => null,
            'created_at' => $now,
        ];
        $this->insertRow('asset_share_links', $record);
        return $this->normalizeShareLink($record);
    }

    /**
     * @param array<string, mixed> $updates
     */
    public function updateShareLink(string $id, array $updates): ?array
    {
        $this->updateRow('asset_share_links', ['id' => $id], $updates);
        return $this->findShareLinkById($id);
    }

    public function revokeAllShareLinksForAsset(string $assetId, string $actorId): int
    {
        $links = $this->listShareLinksForAsset($assetId);
        $count = 0;
        $now = self::nowUtc();
        foreach ($links as $link) {
            if ($link['status'] === 'active') {
                $this->updateRow('asset_share_links', ['id' => $link['id']], [
                    'status' => 'revoked',
                    'revoked_at' => $now,
                    'revoked_by' => $actorId,
                ]);
                $count++;
            }
        }
        return $count;
    }

    // ── Access Logs ────────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function insertAccessLog(array $data): array
    {
        $record = [
            'id' => self::generateId('alog'),
            'asset_id' => $data['asset_id'] ?? null,
            'vault_id' => $data['vault_id'] ?? null,
            'share_link_id' => $data['share_link_id'] ?? null,
            'event_type' => (string)$data['event_type'],
            'actor_id' => $data['actor_id'] ?? null,
            'actor_type' => (string)($data['actor_type'] ?? 'human'),
            'ip_address' => $data['ip_address'] ?? null,
            'user_agent' => isset($data['user_agent']) ? substr((string)$data['user_agent'], 0, 250) : null,
            'trace_id' => $data['trace_id'] ?? null,
            'status_code' => (int)($data['status_code'] ?? 200),
            'bytes_transferred' => (int)($data['bytes_transferred'] ?? 0),
            'details_json' => isset($data['details']) ? json_encode($data['details']) : null,
            'created_at' => self::nowUtc(),
        ];
        $this->insertRow('asset_access_logs', $record);
        return $this->normalizeAccessLog($record);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listAccessLogs(?string $assetId = null, ?string $eventType = null, int $limit = 100): array
    {
        $filter = [];
        if ($assetId !== null && $assetId !== '') {
            $filter['asset_id'] = $assetId;
        }
        if ($eventType !== null && $eventType !== '') {
            $filter['event_type'] = $eventType;
        }
        $rows = $this->findRows('asset_access_logs', $filter, ['created_at' => -1], $limit);
        return array_map([$this, 'normalizeAccessLog'], $rows);
    }

    // ── PM Attachments Bridge (Unified Catalog) ────────────────────────────────

    /**
     * Read active PM ticket attachments directly from the backing store so Asset Manager
     * can auto-index screenshots and ticket files with full backlinks.
     *
     * @return array<int, array<string, mixed>>
     */
    public function listPmAttachmentsRaw(): array
    {
        $attachments = [];
        if ($this->useMongo()) {
            try {
                $attachments = $this->db->mongoFind('pm_attachments', ['deleted_at' => null], ['sort' => ['created_at' => -1]]);
            } catch (\Throwable) {
                return [];
            }
        } elseif ($this->useSql()) {
            try {
                $attachments = $this->db->fetchAll('SELECT * FROM pm_attachments WHERE deleted_at IS NULL ORDER BY created_at DESC');
            } catch (\Throwable) {
                return [];
            }
        } else {
            return [];
        }

        // Resolve task_keys in batch
        $taskKeys = [];
        $taskIds = array_values(array_unique(array_filter(array_map(static fn($r) => (string)($r['task_id'] ?? ''), $attachments))));
        if (!empty($taskIds)) {
            if ($this->useMongo()) {
                try {
                    $tasks = $this->db->mongoFind('pm_tasks', ['id' => ['$in' => $taskIds]]);
                    foreach ($tasks as $t) {
                        $taskKeys[(string)($t['id'] ?? '')] = (string)($t['task_key'] ?? '');
                    }
                } catch (\Throwable) {
                    // ignore
                }
            } elseif ($this->useSql()) {
                try {
                    $placeholders = implode(',', array_fill(0, count($taskIds), '?'));
                    $tasks = $this->db->fetchAll("SELECT id, task_key FROM pm_tasks WHERE id IN ({$placeholders})", $taskIds);
                    foreach ($tasks as $t) {
                        $taskKeys[(string)($t['id'] ?? '')] = (string)($t['task_key'] ?? '');
                    }
                } catch (\Throwable) {
                    // ignore
                }
            }
        }

        foreach ($attachments as &$att) {
            $tid = (string)($att['task_id'] ?? '');
            $att['task_key'] = $taskKeys[$tid] ?? null;
        }
        unset($att);

        return $attachments;
    }

    public function softDeletePmAttachment(string $pmAttachmentId): void
    {
        $now = self::nowUtc();
        if ($this->useMongo()) {
            try {
                $this->db->mongoUpdate('pm_attachments', ['id' => $pmAttachmentId], ['$set' => ['deleted_at' => $now]]);
            } catch (\Throwable) {
                // ignore
            }
        } elseif ($this->useSql()) {
            try {
                $this->db->execute('UPDATE pm_attachments SET deleted_at = ? WHERE id = ?', [$now, $pmAttachmentId]);
            } catch (\Throwable) {
                // ignore
            }
        }
    }

    // ── Classification & Normalization ─────────────────────────────────────────

    public static function classifyMimeGroup(string $mime): string
    {
        $m = strtolower($mime);
        if (str_starts_with($m, 'image/')) {
            return 'image';
        }
        if ($m === 'application/pdf' || str_contains($m, 'word') || str_contains($m, 'spreadsheet') || str_contains($m, 'presentation')) {
            return 'document';
        }
        if (str_starts_with($m, 'text/') || $m === 'application/json' || $m === 'application/xml') {
            return 'text';
        }
        if (str_contains($m, 'zip') || str_contains($m, 'tar') || str_contains($m, 'gzip') || str_contains($m, 'archive')) {
            return 'archive';
        }
        return 'other';
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function normalizeVault(array $row): array
    {
        unset($row['_id']);
        $row['default_encrypted'] = !empty($row['default_encrypted']);
        $row['is_system'] = !empty($row['is_system']);
        $row['quota_bytes'] = (int)($row['quota_bytes'] ?? 1073741824);
        $row['allowed_mimes'] = !empty($row['allowed_mimes_json']) ? (json_decode((string)$row['allowed_mimes_json'], true) ?: null) : null;
        unset($row['allowed_mimes_json']);
        return $row;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function normalizeAsset(array $row): array
    {
        unset($row['_id']);
        $row['size_bytes'] = (int)($row['size_bytes'] ?? 0);
        $row['disk_bytes'] = (int)($row['disk_bytes'] ?? $row['size_bytes']);
        $row['is_encrypted'] = !empty($row['is_encrypted']);
        $row['download_count'] = (int)($row['download_count'] ?? 0);
        $row['mime_group'] = self::classifyMimeGroup((string)($row['mime_type'] ?? ''));
        $row['tags'] = !empty($row['tags_json']) ? (json_decode((string)$row['tags_json'], true) ?: []) : [];
        $row['metadata'] = !empty($row['metadata_json']) ? (json_decode((string)$row['metadata_json'], true) ?: []) : [];
        unset($row['tags_json'], $row['metadata_json']);
        return $row;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function normalizePermission(array $row): array
    {
        unset($row['_id']);
        $row['can_view'] = !empty($row['can_view']);
        $row['can_download'] = !empty($row['can_download']);
        $row['can_share'] = !empty($row['can_share']);
        $row['can_manage'] = !empty($row['can_manage']);
        $row['can_shred'] = !empty($row['can_shred']);
        return $row;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function normalizeShareLink(array $row): array
    {
        unset($row['_id']);
        $row['is_one_time'] = !empty($row['is_one_time']);
        $row['max_downloads'] = (int)($row['max_downloads'] ?? 1);
        $row['download_count'] = (int)($row['download_count'] ?? 0);
        $row['require_auth'] = !empty($row['require_auth']);
        $row['has_passphrase'] = !empty($row['passphrase_hash']);
        return $row;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function normalizeAccessLog(array $row): array
    {
        unset($row['_id']);
        $row['status_code'] = (int)($row['status_code'] ?? 200);
        $row['bytes_transferred'] = (int)($row['bytes_transferred'] ?? 0);
        $row['details'] = !empty($row['details_json']) ? (json_decode((string)$row['details_json'], true) ?: []) : [];
        unset($row['details_json']);
        return $row;
    }

    // ── Low-Level Triple-Storage Drivers ───────────────────────────────────────

    /**
     * @param array<string, mixed> $record
     */
    private function insertRow(string $table, array $record): void
    {
        if ($this->useMongo()) {
            $this->db->mongoInsert($table, $record);
            return;
        }
        if ($this->useSql()) {
            $cols = array_keys($record);
            $placeholders = implode(', ', array_fill(0, count($cols), '?'));
            $colList = implode(', ', $cols);
            $this->db->execute("INSERT INTO {$table} ({$colList}) VALUES ({$placeholders})", array_values($record));
            return;
        }

        $store = $this->loadFileStore();
        $store[$table][] = $record;
        $this->saveFileStore($store);
    }

    /**
     * @param array<string, mixed> $filter
     * @param array<string, int> $sort
     * @return array<int, array<string, mixed>>
     */
    private function findRows(string $table, array $filter = [], array $sort = [], int $limit = 0): array
    {
        if ($this->useMongo()) {
            $opts = [];
            if (!empty($sort)) {
                $opts['sort'] = $sort;
            }
            if ($limit > 0) {
                $opts['limit'] = $limit;
            }
            return $this->db->mongoFind($table, $filter, $opts);
        }

        if ($this->useSql()) {
            $where = [];
            $params = [];
            foreach ($filter as $col => $val) {
                if ($val === null) {
                    $where[] = "{$col} IS NULL";
                } else {
                    $where[] = "{$col} = ?";
                    $params[] = $val;
                }
            }
            $sql = "SELECT * FROM {$table}";
            if (!empty($where)) {
                $sql .= ' WHERE ' . implode(' AND ', $where);
            }
            if (!empty($sort)) {
                $orderParts = [];
                foreach ($sort as $col => $dir) {
                    $orderParts[] = "{$col} " . ($dir < 0 ? 'DESC' : 'ASC');
                }
                $sql .= ' ORDER BY ' . implode(', ', $orderParts);
            }
            if ($limit > 0) {
                $sql .= ' LIMIT ' . $limit;
            }
            return $this->db->fetchAll($sql, $params);
        }

        $store = $this->loadFileStore();
        $rows = array_values(array_filter($store[$table] ?? [], static function (array $row) use ($filter): bool {
            foreach ($filter as $k => $v) {
                if (($row[$k] ?? null) !== $v) {
                    return false;
                }
            }
            return true;
        }));
        if (!empty($sort)) {
            usort($rows, static function (array $a, array $b) use ($sort): int {
                foreach ($sort as $col => $dir) {
                    $cmp = strcmp((string)($a[$col] ?? ''), (string)($b[$col] ?? ''));
                    if ($cmp !== 0) {
                        return $dir < 0 ? -$cmp : $cmp;
                    }
                }
                return 0;
            });
        }
        if ($limit > 0) {
            $rows = array_slice($rows, 0, $limit);
        }
        return $rows;
    }

    /**
     * @param array<string, mixed> $filter
     * @return array<string, mixed>|null
     */
    private function findOne(string $table, array $filter): ?array
    {
        $rows = $this->findRows($table, $filter, [], 1);
        return $rows[0] ?? null;
    }

    /**
     * @param array<string, mixed> $filter
     * @param array<string, mixed> $updates
     */
    private function updateRow(string $table, array $filter, array $updates): void
    {
        if (empty($updates)) {
            return;
        }
        if ($this->useMongo()) {
            $this->db->mongoUpdate($table, $filter, ['$set' => $updates]);
            return;
        }
        if ($this->useSql()) {
            $setParts = [];
            $params = [];
            foreach ($updates as $col => $val) {
                $setParts[] = "{$col} = ?";
                $params[] = $val;
            }
            $whereParts = [];
            foreach ($filter as $col => $val) {
                if ($val === null) {
                    $whereParts[] = "{$col} IS NULL";
                } else {
                    $whereParts[] = "{$col} = ?";
                    $params[] = $val;
                }
            }
            $sql = "UPDATE {$table} SET " . implode(', ', $setParts) . ' WHERE ' . implode(' AND ', $whereParts);
            $this->db->execute($sql, $params);
            return;
        }

        $store = $this->loadFileStore();
        foreach ($store[$table] as &$row) {
            $match = true;
            foreach ($filter as $k => $v) {
                if (($row[$k] ?? null) !== $v) {
                    $match = false;
                    break;
                }
            }
            if ($match) {
                $row = array_merge($row, $updates);
            }
        }
        unset($row);
        $this->saveFileStore($store);
    }

    /**
     * @param array<string, mixed> $filter
     */
    private function deleteRows(string $table, array $filter): int
    {
        if ($this->useMongo()) {
            $this->db->mongoDelete($table, $filter);
            return 1;
        }
        if ($this->useSql()) {
            $where = [];
            $params = [];
            foreach ($filter as $col => $val) {
                $where[] = "{$col} = ?";
                $params[] = $val;
            }
            return $this->db->execute("DELETE FROM {$table} WHERE " . implode(' AND ', $where), $params);
        }

        $store = $this->loadFileStore();
        $before = count($store[$table] ?? []);
        $store[$table] = array_values(array_filter($store[$table] ?? [], static function (array $row) use ($filter): bool {
            foreach ($filter as $k => $v) {
                if (($row[$k] ?? null) !== $v) {
                    return true;
                }
            }
            return false;
        }));
        $this->saveFileStore($store);
        return $before - count($store[$table]);
    }

    /**
     * @return array<string, array<int, array<string, mixed>>>
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . DIRECTORY_SEPARATOR . 'assets_store.json';
        $empty = [
            'asset_vaults' => [],
            'asset_storage_connections' => [],
            'assets' => [],
            'asset_permissions' => [],
            'asset_share_links' => [],
            'asset_access_logs' => [],
        ];
        if (!is_file($file)) {
            return $empty;
        }
        $raw = @file_get_contents($file);
        if ($raw === false) {
            return $empty;
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? array_merge($empty, $decoded) : $empty;
    }

    /**
     * @param array<string, array<int, array<string, mixed>>> $store
     */
    private function saveFileStore(array $store): void
    {
        if (!is_dir($this->storeDir) && !@mkdir($this->storeDir, 0700, true) && !is_dir($this->storeDir)) {
            throw new RuntimeException('Unable to initialize private assets metadata directory.');
        }
        $file = $this->storeDir . DIRECTORY_SEPARATOR . 'assets_store.json';
        @file_put_contents($file, json_encode($store, JSON_PRETTY_PRINT), LOCK_EX);
        @chmod($file, 0600);
    }
}
