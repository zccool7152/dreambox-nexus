<?php
declare(strict_types=1);

namespace Nexus\Git;

use InvalidArgumentException;
use Nexus\Core\Env;
use Nexus\Crypto\Crypto;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Git\Providers\ProviderRegistry;
use RuntimeException;

/**
 * Dreambox Nexus Git Connections & Repositories Store
 *
 * Triple-storage repository (MongoDB + SQL + Private 0700 JSON File Fallback)
 * managing `git_connections` and `git_repositories` with:
 * - AES-256-GCM AEAD encryption for all PATs/passwords (never returned or logged)
 * - Ownership & workspace RBAC visibility enforcement
 * - Tamper-evident hash-chained audit logging via AuditLogger
 */
class GitRepositoryStore
{
    public const VALID_PROVIDERS = ProviderRegistry::KNOWN_PROVIDERS;
    public const VALID_AUTH_TYPES = ['pat', 'basic', 'none'];
    public const VALID_VISIBILITIES = ['private', 'workspace'];
    public const VALID_CONNECTION_STATUSES = ['unverified', 'connected', 'error'];
    public const VALID_SYNC_STATUSES = ['pending', 'syncing', 'synced', 'error'];

    private ?Database $db;
    private Crypto $crypto;
    private ?AuditLogger $audit;
    private string $storeDir;

    public function __construct(
        ?Database $db = null,
        ?Crypto $crypto = null,
        ?AuditLogger $audit = null,
        ?string $storeDir = null
    ) {
        $this->db = $db;
        $this->crypto = $crypto ?? self::createDefaultCrypto();
        $this->audit = $audit;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/git'), '/\\');
    }

    public static function createDefaultCrypto(): Crypto
    {
        $appKey = (string)Env::get('APP_KEY', '');
        if (strlen($appKey) < 16) {
            throw new RuntimeException('APP_KEY must be configured (at least 16 bytes) to encrypt Git credentials.');
        }
        return Crypto::fromMasterKey($appKey, 'nexus-git-credentials-v1');
    }

    public static function maskSecret(?string $secret): ?string
    {
        if ($secret === null || $secret === '') {
            return null;
        }
        $len = strlen($secret);
        if ($len >= 12) {
            return substr($secret, 0, 4) . '…' . substr($secret, -4);
        }
        if ($len >= 6) {
            return '••••' . substr($secret, -2);
        }
        return '••••';
    }

    /**
     * @param array<string, mixed> $record
     * @param array<string, mixed> $user
     */
    public function canAccess(array $record, array $user, bool $isAdmin = false): bool
    {
        if ($isAdmin) {
            return true;
        }
        if ((string)($record['user_id'] ?? '') === (string)($user['id'] ?? '')) {
            return true;
        }
        return strtolower((string)($record['visibility'] ?? 'private')) === 'workspace';
    }

    /**
     * @param array<string, mixed> $record
     * @param array<string, mixed> $user
     */
    public function canModify(array $record, array $user, bool $isAdmin = false): bool
    {
        if ($isAdmin) {
            return true;
        }
        return (string)($record['user_id'] ?? '') === (string)($user['id'] ?? '');
    }

    // ── Git Connections ────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $user
     * @return array<int, array<string, mixed>>
     */
    public function listConnections(array $user, bool $isAdmin = false): array
    {
        if ($this->useMongo()) {
            $filter = ['deleted_at' => null];
            if (!$isAdmin) {
                $filter['$or'] = [
                    ['user_id' => (string)$user['id']],
                    ['visibility' => 'workspace'],
                ];
            }
            $rows = $this->db->mongoFind('git_connections', $filter, [
                'sort' => ['updated_at' => -1, 'created_at' => -1],
            ]);
            return array_map([$this, 'sanitizeConnection'], $rows);
        }

        if ($this->useSql()) {
            if ($isAdmin) {
                $rows = $this->db->fetchAll(
                    'SELECT * FROM git_connections WHERE deleted_at IS NULL ORDER BY updated_at DESC, created_at DESC'
                );
            } else {
                $rows = $this->db->fetchAll(
                    'SELECT * FROM git_connections WHERE deleted_at IS NULL AND (user_id = ? OR visibility = ?) ORDER BY updated_at DESC, created_at DESC',
                    [(string)$user['id'], 'workspace']
                );
            }
            return array_map([$this, 'sanitizeConnection'], $rows);
        }

        $store = $this->loadFileStore();
        $rows = array_values(array_filter(
            $store['connections'],
            fn(array $row): bool => ($row['deleted_at'] ?? null) === null && $this->canAccess($row, $user, $isAdmin)
        ));
        usort($rows, static fn(array $a, array $b): int => strcmp((string)($b['updated_at'] ?? ''), (string)($a['updated_at'] ?? '')));
        return array_map([$this, 'sanitizeConnection'], $rows);
    }

    /**
     * @param array<string, mixed> $user
     * @return array<string, mixed>|null
     */
    public function getConnection(string $id, array $user, bool $isAdmin = false): ?array
    {
        $row = $this->fetchRawConnection($id);
        if ($row === null || !$this->canAccess($row, $user, $isAdmin)) {
            return null;
        }
        return $this->sanitizeConnection($row);
    }

    /**
     * Decrypt the stored secret for an accessible connection.
     * INTERNAL USE ONLY — never return this value in HTTP responses or logs.
     *
     * @param array<string, mixed> $user
     */
    public function getDecryptedSecret(string $connectionId, array $user, bool $isAdmin = false): ?string
    {
        $row = $this->fetchRawConnection($connectionId);
        if ($row === null || !$this->canAccess($row, $user, $isAdmin)) {
            return null;
        }
        $ciphertext = $row['encrypted_secret'] ?? null;
        if (!is_string($ciphertext) || $ciphertext === '') {
            return null;
        }
        return $this->crypto->decrypt($ciphertext, $connectionId);
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function createConnection(array $user, array $data, array $auditCtx = []): array
    {
        $label = trim((string)($data['label'] ?? ''));
        if ($label === '' || strlen($label) > 128) {
            throw new InvalidArgumentException('Connection label is required and must be at most 128 characters.');
        }

        $provider = strtolower(trim((string)($data['provider'] ?? 'github')));
        if (!in_array($provider, self::VALID_PROVIDERS, true)) {
            throw new InvalidArgumentException('Unsupported provider. Allowed: ' . implode(', ', self::VALID_PROVIDERS) . '.');
        }

        $baseUrl = trim((string)($data['base_url'] ?? ''));
        if ($baseUrl === '') {
            $baseUrl = match ($provider) {
                'github' => 'https://github.com',
                'gitlab' => 'https://gitlab.com',
                'bitbucket' => 'https://bitbucket.org',
                default => 'https://git.local',
            };
        } else {
            $baseUrl = GitUrlValidator::validateApiBaseUrl($baseUrl);
        }

        $authType = strtolower(trim((string)($data['auth_type'] ?? 'pat')));
        if (!in_array($authType, self::VALID_AUTH_TYPES, true)) {
            throw new InvalidArgumentException('Invalid auth_type. Allowed: pat, basic, none.');
        }

        $visibility = strtolower(trim((string)($data['visibility'] ?? 'private')));
        if (!in_array($visibility, self::VALID_VISIBILITIES, true)) {
            throw new InvalidArgumentException('Invalid visibility. Allowed: private, workspace.');
        }

        $username = isset($data['username']) && trim((string)$data['username']) !== ''
            ? substr(trim((string)$data['username']), 0, 191)
            : null;
        $scopes = isset($data['scopes']) && trim((string)$data['scopes']) !== ''
            ? substr(trim((string)$data['scopes']), 0, 512)
            : null;

        $id = 'gcon_' . bin2hex(random_bytes(10));
        $rawSecret = isset($data['secret']) && is_string($data['secret']) ? trim($data['secret']) : '';
        $encryptedSecret = $rawSecret !== '' ? $this->crypto->encrypt($rawSecret, $id) : null;
        $secretHint = $rawSecret !== '' ? self::maskSecret($rawSecret) : null;

        $now = gmdate('Y-m-d H:i:s');
        $record = [
            'id' => $id,
            'user_id' => (string)$user['id'],
            'label' => $label,
            'provider' => $provider,
            'base_url' => $baseUrl,
            'auth_type' => $authType,
            'username' => $username,
            'encrypted_secret' => $encryptedSecret,
            'secret_hint' => $secretHint,
            'scopes' => $scopes,
            'visibility' => $visibility,
            'status' => 'unverified',
            'last_verified_at' => null,
            'last_error' => null,
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        $this->insertConnectionRecord($record);

        $created = $this->sanitizeConnection($this->fetchRawConnection($id) ?? $record);
        $this->recordAudit($auditCtx, (string)$user['id'], 'GIT_CONNECTION_CREATED', 'git_connection', $id, null, $created);
        return $created;
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $data
     * @return array<string, mixed>|null
     */
    public function updateConnection(string $id, array $user, array $data, bool $isAdmin = false, array $auditCtx = []): ?array
    {
        $existing = $this->fetchRawConnection($id);
        if ($existing === null) {
            return null;
        }
        if (!$this->canModify($existing, $user, $isAdmin)) {
            throw new RuntimeException('Forbidden: Only the connection owner or an administrator can modify this connection.');
        }

        $before = $this->sanitizeConnection($existing);

        $label = array_key_exists('label', $data) ? trim((string)$data['label']) : (string)$existing['label'];
        if ($label === '' || strlen($label) > 128) {
            throw new InvalidArgumentException('Connection label must be between 1 and 128 characters.');
        }

        $provider = array_key_exists('provider', $data)
            ? strtolower(trim((string)$data['provider']))
            : (string)$existing['provider'];
        if (!in_array($provider, self::VALID_PROVIDERS, true)) {
            throw new InvalidArgumentException('Unsupported provider.');
        }

        $baseUrl = array_key_exists('base_url', $data)
            ? GitUrlValidator::validateApiBaseUrl((string)$data['base_url'])
            : (string)$existing['base_url'];
        if ($baseUrl === '') {
            $baseUrl = (string)$existing['base_url'];
        }

        $authType = array_key_exists('auth_type', $data)
            ? strtolower(trim((string)$data['auth_type']))
            : (string)$existing['auth_type'];
        if (!in_array($authType, self::VALID_AUTH_TYPES, true)) {
            throw new InvalidArgumentException('Invalid auth_type.');
        }

        $visibility = array_key_exists('visibility', $data)
            ? strtolower(trim((string)$data['visibility']))
            : (string)$existing['visibility'];
        if (!in_array($visibility, self::VALID_VISIBILITIES, true)) {
            throw new InvalidArgumentException('Invalid visibility.');
        }

        $username = array_key_exists('username', $data)
            ? (trim((string)$data['username']) !== '' ? substr(trim((string)$data['username']), 0, 191) : null)
            : ($existing['username'] ?? null);

        $scopes = array_key_exists('scopes', $data)
            ? (trim((string)$data['scopes']) !== '' ? substr(trim((string)$data['scopes']), 0, 512) : null)
            : ($existing['scopes'] ?? null);

        $encryptedSecret = $existing['encrypted_secret'] ?? null;
        $secretHint = $existing['secret_hint'] ?? null;
        $status = (string)($existing['status'] ?? 'unverified');

        if (!empty($data['clear_secret'])) {
            $encryptedSecret = null;
            $secretHint = null;
            $status = 'unverified';
        } elseif (isset($data['secret']) && is_string($data['secret']) && trim($data['secret']) !== '') {
            $rawSecret = trim($data['secret']);
            $encryptedSecret = $this->crypto->encrypt($rawSecret, $id);
            $secretHint = self::maskSecret($rawSecret);
            $status = 'unverified';
        }

        $now = gmdate('Y-m-d H:i:s');
        $fields = [
            'label' => $label,
            'provider' => $provider,
            'base_url' => $baseUrl,
            'auth_type' => $authType,
            'username' => $username,
            'encrypted_secret' => $encryptedSecret,
            'secret_hint' => $secretHint,
            'scopes' => $scopes,
            'visibility' => $visibility,
            'status' => $status,
            'updated_at' => $now,
        ];

        $this->updateConnectionFields($id, $fields);

        $updated = $this->sanitizeConnection($this->fetchRawConnection($id) ?? array_merge($existing, $fields));
        $this->recordAudit($auditCtx, (string)$user['id'], 'GIT_CONNECTION_UPDATED', 'git_connection', $id, $before, $updated);
        return $updated;
    }

    /**
     * Soft-delete a connection and cryptographically scrub its stored secret.
     *
     * @param array<string, mixed> $user
     */
    public function deleteConnection(string $id, array $user, bool $isAdmin = false, array $auditCtx = []): bool
    {
        $existing = $this->fetchRawConnection($id);
        if ($existing === null) {
            return false;
        }
        if (!$this->canModify($existing, $user, $isAdmin)) {
            throw new RuntimeException('Forbidden: Only the connection owner or an administrator can delete this connection.');
        }

        $before = $this->sanitizeConnection($existing);
        $now = gmdate('Y-m-d H:i:s');
        $this->updateConnectionFields($id, [
            'encrypted_secret' => null,
            'secret_hint' => null,
            'status' => 'unverified',
            'deleted_at' => $now,
            'updated_at' => $now,
        ]);

        // Detach any repositories referencing this deleted connection
        $this->detachConnectionFromRepositories($id, $now);

        $this->recordAudit($auditCtx, (string)$user['id'], 'GIT_CONNECTION_DELETED', 'git_connection', $id, $before, ['deleted' => true]);
        return true;
    }

    public function markConnectionVerification(string $id, bool $ok, ?string $error = null): ?array
    {
        $existing = $this->fetchRawConnection($id);
        if ($existing === null) {
            return null;
        }

        $now = gmdate('Y-m-d H:i:s');
        $status = $ok ? 'connected' : 'error';
        $lastVerified = $ok ? $now : ($existing['last_verified_at'] ?? null);
        $lastError = $ok ? null : substr((string)$error, 0, 1000);

        $this->updateConnectionFields($id, [
            'status' => $status,
            'last_verified_at' => $lastVerified,
            'last_error' => $lastError,
            'updated_at' => $now,
        ]);

        $row = $this->fetchRawConnection($id);
        return $row !== null ? $this->sanitizeConnection($row) : null;
    }

    // ── Git Repositories ───────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $user
     * @return array<int, array<string, mixed>>
     */
    public function listRepositories(array $user, bool $isAdmin = false): array
    {
        if ($this->useMongo()) {
            $filter = ['deleted_at' => null];
            if (!$isAdmin) {
                $filter['$or'] = [
                    ['user_id' => (string)$user['id']],
                    ['visibility' => 'workspace'],
                ];
            }
            $rows = $this->db->mongoFind('git_repositories', $filter, [
                'sort' => ['sort_order' => 1, 'updated_at' => -1, 'created_at' => -1],
            ]);
            return $this->sortNormalizedRepositories(array_map([$this, 'normalizeRepository'], $rows));
        }

        if ($this->useSql()) {
            if ($isAdmin) {
                $rows = $this->db->fetchAll(
                    'SELECT * FROM git_repositories WHERE deleted_at IS NULL ORDER BY updated_at DESC, created_at DESC'
                );
            } else {
                $rows = $this->db->fetchAll(
                    'SELECT * FROM git_repositories WHERE deleted_at IS NULL AND (user_id = ? OR visibility = ?) ORDER BY updated_at DESC, created_at DESC',
                    [(string)$user['id'], 'workspace']
                );
            }
            return $this->sortNormalizedRepositories(array_map([$this, 'normalizeRepository'], $rows));
        }

        $store = $this->loadFileStore();
        $rows = array_values(array_filter(
            $store['repositories'],
            fn(array $row): bool => ($row['deleted_at'] ?? null) === null && $this->canAccess($row, $user, $isAdmin)
        ));
        return $this->sortNormalizedRepositories(array_map([$this, 'normalizeRepository'], $rows));
    }

    /**
     * List all non-deleted workspace-visible repositories (used for sanitized public portfolio aggregates).
     *
     * @return array<int, array<string, mixed>>
     */
    public function listWorkspaceRepositories(): array
    {
        if ($this->useMongo()) {
            $rows = $this->db->mongoFind('git_repositories', [
                'deleted_at' => null,
                'visibility' => 'workspace',
            ], [
                'sort' => ['sort_order' => 1, 'updated_at' => -1, 'created_at' => -1],
            ]);
            return $this->sortNormalizedRepositories(array_map([$this, 'normalizeRepository'], $rows));
        }

        if ($this->useSql()) {
            $rows = $this->db->fetchAll(
                'SELECT * FROM git_repositories WHERE deleted_at IS NULL AND visibility = ? ORDER BY updated_at DESC, created_at DESC',
                ['workspace']
            );
            return $this->sortNormalizedRepositories(array_map([$this, 'normalizeRepository'], $rows));
        }

        $store = $this->loadFileStore();
        $rows = array_values(array_filter(
            $store['repositories'],
            static fn(array $row): bool => ($row['deleted_at'] ?? null) === null
                && strtolower((string)($row['visibility'] ?? 'private')) === 'workspace'
        ));
        return $this->sortNormalizedRepositories(array_map([$this, 'normalizeRepository'], $rows));
    }

    /**
     * Check whether a non-deleted repository record exists regardless of caller permissions.
     */
    public function repositoryExists(string $id): bool
    {
        return $this->fetchRawRepository($id) !== null;
    }

    /**
     * @param array<int, array<string, mixed>> $repos
     * @return array<int, array<string, mixed>>
     */
    private function sortNormalizedRepositories(array $repos): array
    {
        usort($repos, static function (array $a, array $b): int {
            $cmp = ((int)($a['sort_order'] ?? 0)) <=> ((int)($b['sort_order'] ?? 0));
            if ($cmp !== 0) {
                return $cmp;
            }
            $uCmp = strcmp((string)($b['updated_at'] ?? ''), (string)($a['updated_at'] ?? ''));
            if ($uCmp !== 0) {
                return $uCmp;
            }
            return strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? ''));
        });
        return $repos;
    }

    /**
     * @param array<string, mixed> $user
     * @return array<string, mixed>|null
     */
    public function getRepository(string $id, array $user, bool $isAdmin = false): ?array
    {
        $row = $this->fetchRawRepository($id);
        if ($row === null || !$this->canAccess($row, $user, $isAdmin)) {
            return null;
        }
        return $this->normalizeRepository($row);
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $data
     * @param string[] $allowedLocalRoots
     * @return array<string, mixed>
     */
    public function createRepository(
        array $user,
        array $data,
        bool $isAdmin = false,
        bool $allowLocalPaths = false,
        array $auditCtx = [],
        array $allowedLocalRoots = []
    ): array {
        $remoteUrl = GitUrlValidator::validateCloneUrl(
            (string)($data['remote_url'] ?? ''),
            $allowLocalPaths && $isAdmin,
            $allowedLocalRoots
        );

        $connectionId = isset($data['connection_id']) && trim((string)$data['connection_id']) !== ''
            ? trim((string)$data['connection_id'])
            : null;

        $provider = strtolower(trim((string)($data['provider'] ?? '')));
        if ($connectionId !== null) {
            $conn = $this->getConnection($connectionId, $user, $isAdmin);
            if ($conn === null) {
                throw new InvalidArgumentException('Referenced Git connection not found or not accessible.');
            }
            $connProvider = strtolower((string)$conn['provider']);
            if ($provider !== '' && $provider !== $connProvider) {
                throw new InvalidArgumentException("Repository provider '{$provider}' must match linked connection provider '{$connProvider}'.");
            }
            $provider = $connProvider;

            $connBaseUrl = trim((string)($conn['base_url'] ?? ''));
            if ($connBaseUrl !== '') {
                GitUrlValidator::assertMatchesConnectionOrigin($remoteUrl, $connBaseUrl);
            }
        }
        if ($provider === '') {
            $provider = str_contains(strtolower($remoteUrl), 'github.com') ? 'github' : 'generic';
        }
        if (!in_array($provider, self::VALID_PROVIDERS, true)) {
            throw new InvalidArgumentException('Unsupported provider.');
        }

        $visibility = strtolower(trim((string)($data['visibility'] ?? 'private')));
        if (!in_array($visibility, self::VALID_VISIBILITIES, true)) {
            throw new InvalidArgumentException('Invalid visibility. Allowed: private, workspace.');
        }

        $name = trim((string)($data['name'] ?? ''));
        if ($name === '') {
            $name = self::deriveRepoName($remoteUrl);
        }
        $name = substr($name, 0, 160);
        $slug = self::slugify($name);

        $remoteFullName = isset($data['remote_full_name']) && trim((string)$data['remote_full_name']) !== ''
            ? substr(trim((string)$data['remote_full_name']), 0, 255)
            : null;
        $defaultBranch = trim((string)($data['default_branch'] ?? 'main'));
        if ($defaultBranch === '') {
            $defaultBranch = 'main';
        } else {
            $defaultBranch = GitUrlValidator::validateRef($defaultBranch);
        }
        $description = isset($data['description']) && trim((string)$data['description']) !== ''
            ? substr(trim((string)$data['description']), 0, 2000)
            : null;
        $isPrivateRemote = !empty($data['is_private_remote']) ? 1 : 0;

        $id = 'grepo_' . bin2hex(random_bytes(10));
        $now = gmdate('Y-m-d H:i:s');
        $existingRepos = $this->listRepositories($user, $isAdmin);
        $nextSortOrder = 0;
        foreach ($existingRepos as $existingRepo) {
            $nextSortOrder = max($nextSortOrder, ((int)($existingRepo['sort_order'] ?? 0)) + 1);
        }

        $record = [
            'id' => $id,
            'user_id' => (string)$user['id'],
            'connection_id' => $connectionId,
            'name' => $name,
            'slug' => $slug,
            'sort_order' => $nextSortOrder,
            'remote_url' => $remoteUrl,
            'provider' => $provider,
            'remote_full_name' => $remoteFullName,
            'default_branch' => $defaultBranch,
            'description' => $description,
            'visibility' => $visibility,
            'is_private_remote' => $isPrivateRemote,
            'mirror_path' => null,
            'sync_status' => 'pending',
            'last_synced_at' => null,
            'last_error' => null,
            'head_commit_sha' => null,
            'head_commit_message' => null,
            'head_commit_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        $this->insertRepositoryRecord($record);

        $created = $this->normalizeRepository($this->fetchRawRepository($id) ?? $record);
        $this->recordAudit($auditCtx, (string)$user['id'], 'GIT_REPOSITORY_CREATED', 'git_repository', $id, null, $created);
        return $created;
    }

    /**
     * @param array<string, mixed> $user
     */
    public function deleteRepository(string $id, array $user, bool $isAdmin = false, array $auditCtx = []): bool
    {
        $existing = $this->fetchRawRepository($id);
        if ($existing === null) {
            return false;
        }
        if (!$this->canModify($existing, $user, $isAdmin)) {
            throw new RuntimeException('Forbidden: Only the repository owner or an administrator can delete this repository.');
        }

        $before = $this->normalizeRepository($existing);
        $now = gmdate('Y-m-d H:i:s');
        $this->updateRepositoryFields($id, [
            'deleted_at' => $now,
            'updated_at' => $now,
        ]);

        $this->recordAudit($auditCtx, (string)$user['id'], 'GIT_REPOSITORY_DELETED', 'git_repository', $id, $before, ['deleted' => true]);
        return true;
    }

    /**
     * Persist a custom sort_order sequence for modifiable repositories.
     *
     * @param array<int, mixed> $orderedIds
     * @param array<string, mixed> $user
     * @param array<string, mixed> $auditCtx
     * @return array<int, array<string, mixed>>
     */
    public function reorderRepositories(array $orderedIds, array $user, bool $isAdmin = false, array $auditCtx = []): array
    {
        $cleanIds = [];
        $seen = [];
        foreach ($orderedIds as $rawId) {
            if (!is_string($rawId) && !is_int($rawId)) {
                throw new InvalidArgumentException('repository_ids must contain only string identifiers.');
            }
            $id = trim((string)$rawId);
            if ($id === '' || strlen($id) > 64) {
                throw new InvalidArgumentException('repository_ids contains an invalid repository ID.');
            }
            if (!isset($seen[$id])) {
                $seen[$id] = true;
                $cleanIds[] = $id;
            }
        }
        if ($cleanIds === []) {
            throw new InvalidArgumentException('repository_ids must contain at least one repository ID.');
        }

        $accessible = $this->listRepositories($user, $isAdmin);
        $byId = [];
        foreach ($accessible as $repo) {
            $byId[(string)$repo['id']] = $repo;
        }

        $beforeOrder = array_map(static fn(array $r): string => (string)$r['id'], $accessible);
        $modifiableOrder = [];
        $seenModifiable = [];
        $touchedReadOnly = false;

        foreach ($cleanIds as $id) {
            if (!isset($byId[$id])) {
                continue;
            }
            if (!$this->canModify($byId[$id], $user, $isAdmin)) {
                $touchedReadOnly = true;
                continue;
            }
            $modifiableOrder[] = $id;
            $seenModifiable[$id] = true;
        }

        if ($modifiableOrder === []) {
            if ($touchedReadOnly) {
                throw new RuntimeException('Forbidden: Only the repository owner or an administrator can reorder these repositories.');
            }
            throw new InvalidArgumentException('No valid accessible repositories found in repository_ids.');
        }

        // Preserve relative order of any remaining modifiable repos not included in the payload
        foreach ($accessible as $repo) {
            $id = (string)$repo['id'];
            if (!isset($seenModifiable[$id]) && $this->canModify($repo, $user, $isAdmin)) {
                $modifiableOrder[] = $id;
                $seenModifiable[$id] = true;
            }
        }

        foreach ($modifiableOrder as $position => $id) {
            $this->updateRepositoryFields($id, ['sort_order' => $position]);
        }

        $updated = $this->listRepositories($user, $isAdmin);
        $afterOrder = array_map(static fn(array $r): string => (string)$r['id'], $updated);
        $this->recordAudit(
            $auditCtx,
            (string)$user['id'],
            'GIT_REPOSITORIES_REORDERED',
            'git_repository',
            'workspace',
            ['order' => $beforeOrder],
            ['order' => $afterOrder]
        );

        return $updated;
    }

    /**
     * Update sync status and head commit metadata after a mirror sync attempt.
     *
     * @param array<string, mixed> $meta
     * @return array<string, mixed>|null
     */
    public function updateSyncState(string $id, string $status, array $meta = [], ?string $error = null): ?array
    {
        if (!in_array($status, self::VALID_SYNC_STATUSES, true)) {
            throw new InvalidArgumentException("Invalid sync status '{$status}'.");
        }

        $existing = $this->fetchRawRepository($id);
        if ($existing === null) {
            return null;
        }

        $now = gmdate('Y-m-d H:i:s');
        if ($status === 'synced') {
            $headMsg = isset($meta['head_commit_message']) && $meta['head_commit_message'] !== null
                ? substr((string)$meta['head_commit_message'], 0, 512)
                : null;
            $headAt = isset($meta['head_commit_at']) && $meta['head_commit_at'] !== null
                ? self::normalizeTimestamp((string)$meta['head_commit_at'])
                : null;

            $this->updateRepositoryFields($id, [
                'sync_status' => 'synced',
                'mirror_path' => $meta['mirror_path'] ?? null,
                'default_branch' => !empty($meta['default_branch'])
                    ? (string)$meta['default_branch']
                    : (string)($existing['default_branch'] ?? 'main'),
                'head_commit_sha' => $meta['head_commit_sha'] ?? null,
                'head_commit_message' => $headMsg,
                'head_commit_at' => $headAt,
                'last_synced_at' => $now,
                'last_error' => null,
                'updated_at' => $now,
            ]);
        } elseif ($status === 'syncing') {
            $this->updateRepositoryFields($id, [
                'sync_status' => 'syncing',
                'last_error' => null,
                'updated_at' => $now,
            ]);
        } else {
            $this->updateRepositoryFields($id, [
                'sync_status' => $status,
                'last_error' => $error !== null ? substr($error, 0, 1000) : null,
                'updated_at' => $now,
            ]);
        }

        $row = $this->fetchRawRepository($id);
        return $row !== null ? $this->normalizeRepository($row) : null;
    }

    // ── Storage Driver Dispatch (MongoDB / SQL / Private 0700 JSON Fallback) ───

    private function useMongo(): bool
    {
        return $this->db !== null && !$this->db->isSql() && $this->db->isAlive();
    }

    private function useSql(): bool
    {
        return $this->db !== null && $this->db->isSql() && $this->db->isAlive();
    }

    private function fetchRawConnection(string $id): ?array
    {
        if ($this->useMongo()) {
            return $this->db->mongoFindOne('git_connections', ['id' => $id, 'deleted_at' => null]);
        }
        if ($this->useSql()) {
            return $this->db->fetch(
                'SELECT * FROM git_connections WHERE id = ? AND deleted_at IS NULL LIMIT 1',
                [$id]
            );
        }
        $store = $this->loadFileStore();
        foreach ($store['connections'] as $row) {
            if (($row['id'] ?? '') === $id && ($row['deleted_at'] ?? null) === null) {
                return $row;
            }
        }
        return null;
    }

    private function fetchRawRepository(string $id): ?array
    {
        if ($this->useMongo()) {
            return $this->db->mongoFindOne('git_repositories', ['id' => $id, 'deleted_at' => null]);
        }
        if ($this->useSql()) {
            return $this->db->fetch(
                'SELECT * FROM git_repositories WHERE id = ? AND deleted_at IS NULL LIMIT 1',
                [$id]
            );
        }
        $store = $this->loadFileStore();
        foreach ($store['repositories'] as $row) {
            if (($row['id'] ?? '') === $id && ($row['deleted_at'] ?? null) === null) {
                return $row;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $record
     */
    private function insertConnectionRecord(array $record): void
    {
        if ($this->useMongo()) {
            $this->db->mongoInsert('git_connections', $record);
            return;
        }
        if ($this->useSql()) {
            $this->db->execute(
                'INSERT INTO git_connections (
                    id, user_id, label, provider, base_url, auth_type, username,
                    encrypted_secret, secret_hint, scopes, visibility, status,
                    last_verified_at, last_error, created_at, updated_at, deleted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'],
                    $record['user_id'],
                    $record['label'],
                    $record['provider'],
                    $record['base_url'],
                    $record['auth_type'],
                    $record['username'],
                    $record['encrypted_secret'],
                    $record['secret_hint'],
                    $record['scopes'],
                    $record['visibility'],
                    $record['status'],
                    $record['last_verified_at'],
                    $record['last_error'],
                    $record['created_at'],
                    $record['updated_at'],
                    $record['deleted_at'],
                ]
            );
            return;
        }

        $store = $this->loadFileStore();
        $store['connections'][] = $record;
        $this->saveFileStore($store);
    }

    /**
     * @param array<string, mixed> $fields
     */
    private function updateConnectionFields(string $id, array $fields): void
    {
        if ($this->useMongo()) {
            $this->db->mongoUpdate('git_connections', ['id' => $id, 'deleted_at' => null], ['$set' => $fields]);
            return;
        }
        if ($this->useSql()) {
            $sets = [];
            $params = [];
            foreach ($fields as $col => $val) {
                $sets[] = "{$col} = ?";
                $params[] = $val;
            }
            $params[] = $id;
            $this->db->execute(
                'UPDATE git_connections SET ' . implode(', ', $sets) . ' WHERE id = ? AND deleted_at IS NULL',
                $params
            );
            return;
        }

        $store = $this->loadFileStore();
        foreach ($store['connections'] as &$row) {
            if (($row['id'] ?? '') === $id && ($row['deleted_at'] ?? null) === null) {
                $row = array_merge($row, $fields);
                break;
            }
        }
        unset($row);
        $this->saveFileStore($store);
    }

    private function detachConnectionFromRepositories(string $connectionId, string $now): void
    {
        if ($this->useMongo()) {
            $this->db->mongoUpdate(
                'git_repositories',
                ['connection_id' => $connectionId, 'deleted_at' => null],
                ['$set' => ['connection_id' => null, 'updated_at' => $now]],
                ['multi' => true]
            );
            return;
        }
        if ($this->useSql()) {
            $this->db->execute(
                'UPDATE git_repositories SET connection_id = NULL, updated_at = ? WHERE connection_id = ? AND deleted_at IS NULL',
                [$now, $connectionId]
            );
            return;
        }

        $store = $this->loadFileStore();
        foreach ($store['repositories'] as &$row) {
            if (($row['connection_id'] ?? null) === $connectionId && ($row['deleted_at'] ?? null) === null) {
                $row['connection_id'] = null;
                $row['updated_at'] = $now;
            }
        }
        unset($row);
        $this->saveFileStore($store);
    }

    /**
     * @param array<string, mixed> $record
     */
    private function insertRepositoryRecord(array $record): void
    {
        if ($this->useMongo()) {
            $this->db->mongoInsert('git_repositories', $record);
            return;
        }
        if ($this->useSql()) {
            $this->db->execute(
                'INSERT INTO git_repositories (
                    id, user_id, connection_id, name, slug, sort_order, remote_url, provider,
                    remote_full_name, default_branch, description, visibility,
                    is_private_remote, mirror_path, sync_status, last_synced_at,
                    last_error, head_commit_sha, head_commit_message, head_commit_at,
                    created_at, updated_at, deleted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'],
                    $record['user_id'],
                    $record['connection_id'],
                    $record['name'],
                    $record['slug'],
                    (int)($record['sort_order'] ?? 0),
                    $record['remote_url'],
                    $record['provider'],
                    $record['remote_full_name'],
                    $record['default_branch'],
                    $record['description'],
                    $record['visibility'],
                    $record['is_private_remote'],
                    $record['mirror_path'],
                    $record['sync_status'],
                    $record['last_synced_at'],
                    $record['last_error'],
                    $record['head_commit_sha'],
                    $record['head_commit_message'],
                    $record['head_commit_at'],
                    $record['created_at'],
                    $record['updated_at'],
                    $record['deleted_at'],
                ]
            );
            return;
        }

        $store = $this->loadFileStore();
        $store['repositories'][] = $record;
        $this->saveFileStore($store);
    }

    /**
     * @param array<string, mixed> $fields
     */
    private function updateRepositoryFields(string $id, array $fields): void
    {
        if ($this->useMongo()) {
            $this->db->mongoUpdate('git_repositories', ['id' => $id, 'deleted_at' => null], ['$set' => $fields]);
            return;
        }
        if ($this->useSql()) {
            $sets = [];
            $params = [];
            foreach ($fields as $col => $val) {
                $sets[] = "{$col} = ?";
                $params[] = $val;
            }
            $params[] = $id;
            $this->db->execute(
                'UPDATE git_repositories SET ' . implode(', ', $sets) . ' WHERE id = ? AND deleted_at IS NULL',
                $params
            );
            return;
        }

        $store = $this->loadFileStore();
        foreach ($store['repositories'] as &$row) {
            if (($row['id'] ?? '') === $id && ($row['deleted_at'] ?? null) === null) {
                $row = array_merge($row, $fields);
                break;
            }
        }
        unset($row);
        $this->saveFileStore($store);
    }

    /**
     * @return array{connections: array<int, array<string, mixed>>, repositories: array<int, array<string, mixed>>}
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . '/git_store.json';
        if (!is_file($file) || is_link($file)) {
            return ['connections' => [], 'repositories' => []];
        }
        $decoded = json_decode((string)@file_get_contents($file), true);
        if (!is_array($decoded)) {
            return ['connections' => [], 'repositories' => []];
        }
        return [
            'connections' => is_array($decoded['connections'] ?? null) ? $decoded['connections'] : [],
            'repositories' => is_array($decoded['repositories'] ?? null) ? $decoded['repositories'] : [],
        ];
    }

    /**
     * @param array<string, mixed> $store
     */
    private function saveFileStore(array $store): void
    {
        if (is_link($this->storeDir)) {
            throw new RuntimeException('Insecure symlink detected in Git store directory.');
        }
        if (!is_dir($this->storeDir)) {
            @mkdir($this->storeDir, 0700, true);
        }
        @chmod($this->storeDir, 0700);
        $file = $this->storeDir . '/git_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }

    // ── Normalization & Audit Helpers ──────────────────────────────────────────

    /**
     * Strip encrypted_secret and return a safe API-ready GitConnection object.
     *
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function sanitizeConnection(array $row): array
    {
        $hasSecret = !empty($row['encrypted_secret']);
        return [
            'id' => (string)($row['id'] ?? ''),
            'user_id' => (string)($row['user_id'] ?? ''),
            'label' => (string)($row['label'] ?? ''),
            'provider' => (string)($row['provider'] ?? 'github'),
            'base_url' => (string)($row['base_url'] ?? ''),
            'auth_type' => (string)($row['auth_type'] ?? 'pat'),
            'username' => isset($row['username']) && $row['username'] !== null ? (string)$row['username'] : null,
            'has_secret' => $hasSecret,
            'secret_hint' => isset($row['secret_hint']) && $row['secret_hint'] !== null ? (string)$row['secret_hint'] : null,
            'scopes' => isset($row['scopes']) && $row['scopes'] !== null ? (string)$row['scopes'] : null,
            'visibility' => (string)($row['visibility'] ?? 'private'),
            'status' => (string)($row['status'] ?? 'unverified'),
            'last_verified_at' => isset($row['last_verified_at']) && $row['last_verified_at'] !== null ? (string)$row['last_verified_at'] : null,
            'last_error' => isset($row['last_error']) && $row['last_error'] !== null ? (string)$row['last_error'] : null,
            'created_at' => (string)($row['created_at'] ?? ''),
            'updated_at' => (string)($row['updated_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function normalizeRepository(array $row): array
    {
        return [
            'id' => (string)($row['id'] ?? ''),
            'user_id' => (string)($row['user_id'] ?? ''),
            'connection_id' => isset($row['connection_id']) && $row['connection_id'] !== null ? (string)$row['connection_id'] : null,
            'name' => (string)($row['name'] ?? ''),
            'slug' => (string)($row['slug'] ?? ''),
            'sort_order' => (int)($row['sort_order'] ?? 0),
            'remote_url' => (string)($row['remote_url'] ?? ''),
            'provider' => (string)($row['provider'] ?? 'generic'),
            'remote_full_name' => isset($row['remote_full_name']) && $row['remote_full_name'] !== null ? (string)$row['remote_full_name'] : null,
            'default_branch' => (string)($row['default_branch'] ?? 'main'),
            'description' => isset($row['description']) && $row['description'] !== null ? (string)$row['description'] : null,
            'visibility' => (string)($row['visibility'] ?? 'private'),
            'is_private_remote' => (bool)((int)($row['is_private_remote'] ?? 0)),
            'sync_status' => (string)($row['sync_status'] ?? 'pending'),
            'last_synced_at' => isset($row['last_synced_at']) && $row['last_synced_at'] !== null ? (string)$row['last_synced_at'] : null,
            'last_error' => isset($row['last_error']) && $row['last_error'] !== null ? (string)$row['last_error'] : null,
            'head_commit_sha' => isset($row['head_commit_sha']) && $row['head_commit_sha'] !== null ? (string)$row['head_commit_sha'] : null,
            'head_commit_message' => isset($row['head_commit_message']) && $row['head_commit_message'] !== null ? (string)$row['head_commit_message'] : null,
            'head_commit_at' => isset($row['head_commit_at']) && $row['head_commit_at'] !== null ? (string)$row['head_commit_at'] : null,
            'created_at' => (string)($row['created_at'] ?? ''),
            'updated_at' => (string)($row['updated_at'] ?? ''),
        ];
    }

    private static function deriveRepoName(string $remoteUrl): string
    {
        $path = parse_url($remoteUrl, PHP_URL_PATH);
        if (!is_string($path) || $path === '') {
            $colonPos = strpos($remoteUrl, ':');
            $path = $colonPos !== false ? substr($remoteUrl, $colonPos + 1) : $remoteUrl;
        }
        $base = basename(rtrim($path, '/'));
        $base = (string)preg_replace('/\.git$/i', '', $base);
        return $base !== '' ? $base : 'repository';
    }

    private static function slugify(string $name): string
    {
        $slug = strtolower(trim($name));
        $slug = (string)preg_replace('/[^a-z0-9]+/', '-', $slug);
        $slug = trim($slug, '-');
        return $slug !== '' ? substr($slug, 0, 191) : 'repo';
    }

    private static function normalizeTimestamp(string $iso): string
    {
        $ts = strtotime($iso);
        if ($ts === false) {
            return gmdate('Y-m-d H:i:s');
        }
        return gmdate('Y-m-d H:i:s', $ts);
    }

    private function recordAudit(
        array $ctx,
        string $userId,
        string $action,
        string $resource,
        string $resourceId,
        ?array $before,
        ?array $after
    ): void {
        if ($this->audit === null) {
            return;
        }
        try {
            $this->audit->log(
                (string)($ctx['trace_id'] ?? 'git-internal'),
                $userId,
                $action,
                $resource,
                $resourceId,
                (string)($ctx['ip'] ?? '127.0.0.1'),
                (string)($ctx['user_agent'] ?? ''),
                $before,
                $after
            );
        } catch (\Throwable) {
            // Do not block primary operation if auxiliary audit ledger is contended
        }
    }
}
