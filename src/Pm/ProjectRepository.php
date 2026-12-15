<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Database\Database;
use RuntimeException;

/**
 * Dual-Storage Project Workspace Repository (MongoDB + SQL + Private File Fallback)
 *
 * Manages Nexus PM project workspaces, membership rosters (human & AI agent),
 * and ordered workflow statuses with optimistic concurrency versioning.
 */
class ProjectRepository
{
    public const VALID_STATUSES = ['active', 'paused', 'archived'];
    public const VALID_VISIBILITIES = ['private', 'internal', 'public'];
    public const VALID_MEMBER_TYPES = ['human', 'agent'];
    public const VALID_MEMBER_ROLES = ['owner', 'admin', 'member', 'agent', 'viewer'];

    public const DEFAULT_WORKFLOW_STATUSES = [
        ['slug' => 'backlog', 'name' => 'Backlog', 'category' => 'backlog', 'color' => '#64748b', 'position' => 0, 'is_default' => 0],
        ['slug' => 'todo', 'name' => 'To Do', 'category' => 'todo', 'color' => '#38bdf8', 'position' => 1, 'is_default' => 1],
        ['slug' => 'in_progress', 'name' => 'In Progress', 'category' => 'in_progress', 'color' => '#f59e0b', 'position' => 2, 'is_default' => 0],
        ['slug' => 'in_review', 'name' => 'In Review', 'category' => 'review', 'color' => '#a855f7', 'position' => 3, 'is_default' => 0],
        ['slug' => 'blocked', 'name' => 'Blocked', 'category' => 'blocked', 'color' => '#ef4444', 'position' => 4, 'is_default' => 0],
        ['slug' => 'done', 'name' => 'Done', 'category' => 'done', 'color' => '#10b981', 'position' => 5, 'is_default' => 0],
    ];

    public const DEFAULT_AGENT_POLICY = [
        'allow_agent_claims' => true,
        'require_human_approval' => false,
        'default_lease_seconds' => 900,
    ];

    private ?Database $db;
    private string $storeDir;
    private bool $sqlTablesEnsured = false;

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $configuredDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
        $this->storeDir = $configuredDir;
    }

    /**
     * Create a new project workspace, assign creator as owner, and initialize default workflow statuses.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function create(array $input, string $ownerId): array
    {
        $projectKey = strtoupper(trim((string)($input['project_key'] ?? '')));
        if (!preg_match('/^[A-Z][A-Z0-9_-]{1,15}$/', $projectKey)) {
            throw new InvalidArgumentException('Project key must be 2-16 uppercase alphanumeric characters starting with a letter.', 422);
        }

        if ($this->findByKey($projectKey, true) !== null) {
            throw new RuntimeException("Project key '{$projectKey}' is already in use.", 409);
        }

        $name = trim((string)($input['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 160) {
            throw new InvalidArgumentException('Project name is required (1-160 characters).', 422);
        }
        $description = isset($input['description']) ? trim((string)$input['description']) : null;
        if ($description === '') {
            $description = null;
        }

        $visibility = strtolower(trim((string)($input['visibility'] ?? 'private')));
        if (!in_array($visibility, self::VALID_VISIBILITIES, true)) {
            $visibility = 'private';
        }

        $agentPolicy = $this->normalizeAgentPolicy(is_array($input['agent_policy'] ?? null) ? $input['agent_policy'] : []);
        $settings = is_array($input['settings'] ?? null) ? $input['settings'] : [];
        unset($settings['git_repo_id']);
        if (array_key_exists('git_repo_id', $input)) {
            $gitRepoId = trim((string)($input['git_repo_id'] ?? ''));
            if ($gitRepoId !== '') {
                $settings['git_repo_id'] = $gitRepoId;
            } else {
                unset($settings['git_repo_id']);
            }
        }
        $resolvedGitRepoId = isset($settings['git_repo_id']) && trim((string)$settings['git_repo_id']) !== ''
            ? trim((string)$settings['git_repo_id'])
            : null;

        $now = gmdate('Y-m-d H:i:s');
        $projectId = 'prj_' . bin2hex(random_bytes(10));

        $project = [
            'id' => $projectId,
            'project_key' => $projectKey,
            'name' => $name,
            'description' => $description,
            'status' => 'active',
            'visibility' => $visibility,
            'owner_id' => $ownerId,
            'git_repo_id' => $resolvedGitRepoId,
            'agent_policy' => $agentPolicy,
            'settings' => $settings,
            'version' => 1,
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        $this->insertProjectRecord($project);

        // Assign creator as project owner
        $this->upsertMember($projectId, $ownerId, 'owner', 'human', $ownerId);

        // Initialize default workflow statuses
        foreach (self::DEFAULT_WORKFLOW_STATUSES as $st) {
            $statusRecord = [
                'id' => 'pws_' . bin2hex(random_bytes(10)),
                'project_id' => $projectId,
                'slug' => $st['slug'],
                'name' => $st['name'],
                'category' => $st['category'],
                'color' => $st['color'],
                'position' => $st['position'],
                'wip_limit' => null,
                'is_default' => (bool)$st['is_default'],
                'created_at' => $now,
            ];
            $this->insertStatusRecord($statusRecord);
        }

        return $project;
    }

    /**
     * Find a project by ID.
     *
     * @return array<string, mixed>|null
     */
    public function findById(string $id, bool $includeDeleted = false): ?array
    {
        $id = trim($id);
        if ($id === '') {
            return null;
        }

        if ($this->useMongo()) {
            $filter = ['id' => $id];
            if (!$includeDeleted) {
                $filter['deleted_at'] = null;
            }
            $doc = $this->db->mongoFindOne('pm_projects', $filter);
            return $doc !== null ? $this->hydrateProject($doc) : null;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_projects WHERE id = ?';
            if (!$includeDeleted) {
                $sql .= ' AND deleted_at IS NULL';
            }
            $row = $this->db->fetch($sql, [$id]);
            return $row !== null ? $this->hydrateProject($row) : null;
        }

        $store = $this->loadFileStore();
        foreach ($store['projects'] as $p) {
            if (($p['id'] ?? '') === $id && ($includeDeleted || ($p['deleted_at'] ?? null) === null)) {
                return $this->hydrateProject($p);
            }
        }
        return null;
    }

    /**
     * Find a project by uppercase project key.
     *
     * @return array<string, mixed>|null
     */
    public function findByKey(string $projectKey, bool $includeDeleted = false): ?array
    {
        $key = strtoupper(trim($projectKey));
        if ($key === '') {
            return null;
        }

        if ($this->useMongo()) {
            $filter = ['project_key' => $key];
            if (!$includeDeleted) {
                $filter['deleted_at'] = null;
            }
            $doc = $this->db->mongoFindOne('pm_projects', $filter);
            return $doc !== null ? $this->hydrateProject($doc) : null;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_projects WHERE project_key = ?';
            if (!$includeDeleted) {
                $sql .= ' AND deleted_at IS NULL';
            }
            $row = $this->db->fetch($sql, [$key]);
            return $row !== null ? $this->hydrateProject($row) : null;
        }

        $store = $this->loadFileStore();
        foreach ($store['projects'] as $p) {
            if (strtoupper((string)($p['project_key'] ?? '')) === $key && ($includeDeleted || ($p['deleted_at'] ?? null) === null)) {
                return $this->hydrateProject($p);
            }
        }
        return null;
    }

    /**
     * List projects accessible to a user, with optional status and search filters.
     *
     * @param array<string, mixed> $user
     * @return array<int, array<string, mixed>>
     */
    public function listAccessible(array $user, bool $isSuperOrAdmin, ?string $status = null, ?string $query = null): array
    {
        $all = $this->fetchAllProjects($status);
        $userId = (string)($user['id'] ?? '');

        $memberProjectIds = [];
        if (!$isSuperOrAdmin && $userId !== '') {
            foreach ($this->getUserMemberships($userId) as $m) {
                $memberProjectIds[(string)$m['project_id']] = (string)$m['role'];
            }
        }

        $qLower = $query !== null ? strtolower(trim($query)) : '';
        $isAgent = !empty($user['is_agent']);
        $allowedAgentProjects = ($isAgent && is_array($user['token_project_ids'] ?? null) && $user['token_project_ids'] !== [])
            ? $user['token_project_ids']
            : null;
        $result = [];

        foreach ($all as $project) {
            $pid = (string)$project['id'];
            if ($allowedAgentProjects !== null && !in_array($pid, $allowedAgentProjects, true)) {
                continue;
            }
            $isVisible = $isSuperOrAdmin
                || ($project['owner_id'] ?? '') === $userId
                || isset($memberProjectIds[$pid])
                || in_array((string)($project['visibility'] ?? 'private'), ['internal', 'public'], true);

            if (!$isVisible) {
                continue;
            }

            if ($qLower !== '') {
                $haystack = strtolower((string)$project['name'] . ' ' . (string)$project['project_key'] . ' ' . (string)($project['description'] ?? ''));
                if (!str_contains($haystack, $qLower)) {
                    continue;
                }
            }

            $project['my_role'] = $memberProjectIds[$pid] ?? (($project['owner_id'] ?? '') === $userId ? 'owner' : ($isSuperOrAdmin ? 'admin' : 'viewer'));
            $project['member_count'] = count($this->getMembers($pid));
            $result[] = $project;
        }

        return $result;
    }

    /**
     * List all non-deleted projects marked with 'public' visibility.
     *
     * @return array<int, array<string, mixed>>
     */
    public function listPublicProjects(): array
    {
        $all = $this->fetchAllProjects();
        return array_values(array_filter(
            $all,
            static fn(array $project): bool => strtolower((string)($project['visibility'] ?? 'private')) === 'public'
        ));
    }

    /**
     * Update a project with optimistic concurrency version checking.
     *
     * @param array<string, mixed> $changes
     * @return array<string, mixed>
     */
    public function update(string $id, array $changes, ?int $expectedVersion = null): array
    {
        $existing = $this->findById($id);
        if ($existing === null) {
            throw new RuntimeException('Project not found.', 404);
        }

        $currentVersion = (int)($existing['version'] ?? 1);
        if ($expectedVersion !== null && $expectedVersion !== $currentVersion) {
            throw new RuntimeException(
                "Optimistic concurrency conflict: expected version {$expectedVersion}, current version is {$currentVersion}.",
                409
            );
        }

        $name = array_key_exists('name', $changes) ? trim((string)$changes['name']) : (string)$existing['name'];
        if ($name === '' || mb_strlen($name) > 160) {
            throw new InvalidArgumentException('Project name is required (1-160 characters).', 422);
        }
        $description = array_key_exists('description', $changes)
            ? (trim((string)$changes['description']) !== '' ? trim((string)$changes['description']) : null)
            : $existing['description'];
        $status = array_key_exists('status', $changes) ? strtolower(trim((string)$changes['status'])) : (string)$existing['status'];
        if (!in_array($status, self::VALID_STATUSES, true)) {
            throw new InvalidArgumentException('Invalid project status.', 422);
        }

        $visibility = array_key_exists('visibility', $changes) ? strtolower(trim((string)$changes['visibility'])) : (string)$existing['visibility'];
        if (!in_array($visibility, self::VALID_VISIBILITIES, true)) {
            throw new InvalidArgumentException('Invalid project visibility.', 422);
        }

        $agentPolicy = array_key_exists('agent_policy', $changes) && is_array($changes['agent_policy'])
            ? $this->normalizeAgentPolicy(array_merge((array)($existing['agent_policy'] ?? self::DEFAULT_AGENT_POLICY), $changes['agent_policy']))
            : (array)($existing['agent_policy'] ?? self::DEFAULT_AGENT_POLICY);

        $existingGitRepoId = isset($existing['settings']['git_repo_id']) && trim((string)$existing['settings']['git_repo_id']) !== ''
            ? trim((string)$existing['settings']['git_repo_id'])
            : null;
        $settings = array_key_exists('settings', $changes) && is_array($changes['settings'])
            ? $changes['settings']
            : (array)($existing['settings'] ?? []);
        unset($settings['git_repo_id']);
        if ($existingGitRepoId !== null) {
            $settings['git_repo_id'] = $existingGitRepoId;
        }
        if (array_key_exists('git_repo_id', $changes)) {
            $gitRepoId = trim((string)($changes['git_repo_id'] ?? ''));
            if ($gitRepoId !== '') {
                $settings['git_repo_id'] = $gitRepoId;
            } else {
                unset($settings['git_repo_id']);
            }
        }
        $resolvedGitRepoId = isset($settings['git_repo_id']) && trim((string)$settings['git_repo_id']) !== ''
            ? trim((string)$settings['git_repo_id'])
            : null;

        $nextVersion = $currentVersion + 1;
        $now = gmdate('Y-m-d H:i:s');

        $updated = array_merge($existing, [
            'name' => $name,
            'description' => $description,
            'status' => $status,
            'visibility' => $visibility,
            'git_repo_id' => $resolvedGitRepoId,
            'agent_policy' => $agentPolicy,
            'settings' => $settings,
            'version' => $nextVersion,
            'updated_at' => $now,
        ]);

        if ($this->useMongo()) {
            $modified = $this->db->mongoUpdate(
                'pm_projects',
                ['id' => $id, 'version' => $currentVersion, 'deleted_at' => null],
                ['$set' => [
                    'name' => $name,
                    'description' => $description,
                    'status' => $status,
                    'visibility' => $visibility,
                    'agent_policy_json' => json_encode($agentPolicy, JSON_UNESCAPED_SLASHES),
                    'settings_json' => json_encode($settings, JSON_UNESCAPED_SLASHES),
                    'version' => $nextVersion,
                    'updated_at' => $now,
                ]]
            );
            if ($modified === 0) {
                throw new RuntimeException('Optimistic concurrency conflict while updating project.', 409);
            }
            return $updated;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $affected = $this->db->execute(
                'UPDATE pm_projects
                 SET name = ?, description = ?, status = ?, visibility = ?, agent_policy_json = ?, settings_json = ?, version = ?, updated_at = ?
                 WHERE id = ? AND version = ? AND deleted_at IS NULL',
                [
                    $name,
                    $description,
                    $status,
                    $visibility,
                    json_encode($agentPolicy, JSON_UNESCAPED_SLASHES),
                    json_encode($settings, JSON_UNESCAPED_SLASHES),
                    $nextVersion,
                    $now,
                    $id,
                    $currentVersion,
                ]
            );
            if ($affected === 0) {
                throw new RuntimeException('Optimistic concurrency conflict while updating project.', 409);
            }
            return $updated;
        }

        $store = $this->loadFileStore();
        foreach ($store['projects'] as &$p) {
            if (($p['id'] ?? '') === $id && ($p['deleted_at'] ?? null) === null) {
                if ((int)($p['version'] ?? 1) !== $currentVersion) {
                    throw new RuntimeException('Optimistic concurrency conflict while updating project.', 409);
                }
                $p = $updated;
                $this->saveFileStore($store);
                return $updated;
            }
        }
        unset($p);

        throw new RuntimeException('Project not found.', 404);
    }

    /**
     * Soft-delete (archive) a project workspace while preserving auditability.
     */
    public function softDelete(string $id): bool
    {
        $existing = $this->findById($id);
        if ($existing === null) {
            return false;
        }

        $now = gmdate('Y-m-d H:i:s');
        $nextVersion = ((int)($existing['version'] ?? 1)) + 1;

        if ($this->useMongo()) {
            $this->db->mongoUpdate(
                'pm_projects',
                ['id' => $id, 'deleted_at' => null],
                ['$set' => ['status' => 'archived', 'deleted_at' => $now, 'updated_at' => $now, 'version' => $nextVersion]]
            );
            return true;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $affected = $this->db->execute(
                'UPDATE pm_projects SET status = ?, deleted_at = ?, updated_at = ?, version = ? WHERE id = ? AND deleted_at IS NULL',
                ['archived', $now, $now, $nextVersion, $id]
            );
            return $affected > 0;
        }

        $store = $this->loadFileStore();
        foreach ($store['projects'] as &$p) {
            if (($p['id'] ?? '') === $id && ($p['deleted_at'] ?? null) === null) {
                $p['status'] = 'archived';
                $p['deleted_at'] = $now;
                $p['updated_at'] = $now;
                $p['version'] = $nextVersion;
                $this->saveFileStore($store);
                return true;
            }
        }
        unset($p);

        return false;
    }

    /**
     * List all members of a project.
     *
     * @return array<int, array<string, mixed>>
     */
    public function getMembers(string $projectId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_project_members', ['project_id' => $projectId], ['sort' => ['created_at' => 1]]);
            return array_map([$this, 'hydrateMember'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll(
                'SELECT * FROM pm_project_members WHERE project_id = ? ORDER BY created_at ASC',
                [$projectId]
            );
            return array_map([$this, 'hydrateMember'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['members'] as $m) {
            if (($m['project_id'] ?? '') === $projectId) {
                $out[] = $this->hydrateMember($m);
            }
        }
        return $out;
    }

    /**
     * Retrieve a single membership record for a user on a project.
     *
     * @return array<string, mixed>|null
     */
    public function getMember(string $projectId, string $userId): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_project_members', ['project_id' => $projectId, 'user_id' => $userId]);
            return $doc !== null ? $this->hydrateMember($doc) : null;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch(
                'SELECT * FROM pm_project_members WHERE project_id = ? AND user_id = ?',
                [$projectId, $userId]
            );
            return $row !== null ? $this->hydrateMember($row) : null;
        }

        $store = $this->loadFileStore();
        foreach ($store['members'] as $m) {
            if (($m['project_id'] ?? '') === $projectId && ($m['user_id'] ?? '') === $userId) {
                return $this->hydrateMember($m);
            }
        }
        return null;
    }

    /**
     * Add or update a project member (human or AI agent).
     *
     * @return array<string, mixed>
     */
    public function upsertMember(string $projectId, string $userId, string $role, string $memberType = 'human', ?string $addedBy = null): array
    {
        $role = strtolower(trim($role));
        $memberType = strtolower(trim($memberType));
        if (!in_array($role, self::VALID_MEMBER_ROLES, true)) {
            throw new InvalidArgumentException('Invalid project member role.', 422);
        }
        if (!in_array($memberType, self::VALID_MEMBER_TYPES, true)) {
            throw new InvalidArgumentException('Invalid member type. Must be human or agent.', 422);
        }

        $existing = $this->getMember($projectId, $userId);
        $now = gmdate('Y-m-d H:i:s');

        if ($existing !== null) {
            if (($existing['role'] ?? '') === 'owner' && $role !== 'owner') {
                $owners = array_filter(
                    $this->getMembers($projectId),
                    static fn(array $m): bool => ($m['role'] ?? '') === 'owner'
                );
                if (count($owners) <= 1) {
                    throw new InvalidArgumentException('Cannot demote the sole owner of a project.', 422);
                }
            }
            $updated = array_merge($existing, [
                'role' => $role,
                'member_type' => $memberType,
                'updated_at' => $now,
            ]);

            if ($this->useMongo()) {
                $this->db->mongoUpdate(
                    'pm_project_members',
                    ['project_id' => $projectId, 'user_id' => $userId],
                    ['$set' => ['role' => $role, 'member_type' => $memberType, 'updated_at' => $now]]
                );
                return $updated;
            }

            if ($this->useSql()) {
                $this->ensureSqlTables();
                $this->db->execute(
                    'UPDATE pm_project_members SET role = ?, member_type = ?, updated_at = ? WHERE project_id = ? AND user_id = ?',
                    [$role, $memberType, $now, $projectId, $userId]
                );
                return $updated;
            }

            $store = $this->loadFileStore();
            foreach ($store['members'] as &$m) {
                if (($m['project_id'] ?? '') === $projectId && ($m['user_id'] ?? '') === $userId) {
                    $m = $updated;
                    $this->saveFileStore($store);
                    return $updated;
                }
            }
            unset($m);
            return $updated;
        }

        $record = [
            'id' => 'pmm_' . bin2hex(random_bytes(10)),
            'project_id' => $projectId,
            'user_id' => $userId,
            'member_type' => $memberType,
            'role' => $role,
            'added_by' => $addedBy,
            'created_at' => $now,
            'updated_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_project_members', $record);
            return $record;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_project_members (id, project_id, user_id, member_type, role, added_by, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                [$record['id'], $record['project_id'], $record['user_id'], $record['member_type'], $record['role'], $record['added_by'], $now, $now]
            );
            return $record;
        }

        $store = $this->loadFileStore();
        $store['members'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * Remove a member from a project. Refuses removing the sole owner.
     */
    public function removeMember(string $projectId, string $userId): bool
    {
        $members = $this->getMembers($projectId);
        $target = null;
        $ownerCount = 0;

        foreach ($members as $m) {
            if (($m['role'] ?? '') === 'owner') {
                $ownerCount++;
            }
            if (($m['user_id'] ?? '') === $userId) {
                $target = $m;
            }
        }

        if ($target === null) {
            return false;
        }

        if (($target['role'] ?? '') === 'owner' && $ownerCount <= 1) {
            throw new InvalidArgumentException('Cannot remove the sole owner of a project workspace.', 422);
        }

        if ($this->useMongo()) {
            return $this->db->mongoDelete('pm_project_members', ['project_id' => $projectId, 'user_id' => $userId]) > 0;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute(
                'DELETE FROM pm_project_members WHERE project_id = ? AND user_id = ?',
                [$projectId, $userId]
            ) > 0;
        }

        $store = $this->loadFileStore();
        $before = count($store['members']);
        $store['members'] = array_values(array_filter(
            $store['members'],
            static fn(array $m): bool => !(($m['project_id'] ?? '') === $projectId && ($m['user_id'] ?? '') === $userId)
        ));
        if (count($store['members']) < $before) {
            $this->saveFileStore($store);
            return true;
        }
        return false;
    }

    /**
     * Retrieve ordered workflow statuses for a project.
     *
     * @return array<int, array<string, mixed>>
     */
    public function getWorkflowStatuses(string $projectId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_workflow_statuses', ['project_id' => $projectId], ['sort' => ['position' => 1]]);
            return array_map([$this, 'hydrateStatus'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll(
                'SELECT * FROM pm_workflow_statuses WHERE project_id = ? ORDER BY position ASC',
                [$projectId]
            );
            return array_map([$this, 'hydrateStatus'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['statuses'] as $st) {
            if (($st['project_id'] ?? '') === $projectId) {
                $out[] = $this->hydrateStatus($st);
            }
        }
        usort($out, static fn(array $a, array $b): int => (int)$a['position'] <=> (int)$b['position']);
        return $out;
    }

    /**
     * Find a single workflow status by project and status ID.
     *
     * @return array<string, mixed>|null
     */
    public function findWorkflowStatusById(string $projectId, string $statusId): ?array
    {
        foreach ($this->getWorkflowStatuses($projectId) as $st) {
            if (($st['id'] ?? '') === $statusId) {
                return $st;
            }
        }
        return null;
    }

    /**
     * Create a custom workflow status (column) for a project.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createWorkflowStatus(string $projectId, array $input): array
    {
        $name = trim((string)($input['name'] ?? ''));
        if (strlen($name) < 2 || strlen($name) > 48) {
            throw new InvalidArgumentException('Status name must be between 2 and 48 characters.', 422);
        }

        $rawSlug = trim((string)($input['slug'] ?? ''));
        if ($rawSlug === '') {
            $rawSlug = strtolower((string)preg_replace('/[^a-zA-Z0-9]+/', '_', $name));
            $rawSlug = trim($rawSlug, '_');
        } else {
            $rawSlug = strtolower($rawSlug);
        }

        if (!preg_match('/^[a-z][a-z0-9_]{1,40}$/', $rawSlug) || $rawSlug === 'vetting') {
            throw new InvalidArgumentException('Status slug must be 2-41 lowercase alphanumeric/underscore characters and cannot be "vetting".', 422);
        }

        $existing = $this->getWorkflowStatuses($projectId);
        foreach ($existing as $st) {
            if (strtolower((string)$st['slug']) === $rawSlug) {
                throw new InvalidArgumentException("Workflow status slug '{$rawSlug}' already exists in this project.", 409);
            }
        }

        $validCategories = ['backlog', 'todo', 'in_progress', 'review', 'blocked', 'done'];
        $category = strtolower(trim((string)($input['category'] ?? 'in_progress')));
        if (!in_array($category, $validCategories, true)) {
            $category = 'in_progress';
        }

        $color = trim((string)($input['color'] ?? '#38bdf8'));
        if (!preg_match('/^#[0-9a-fA-F]{6}$/', $color)) {
            $color = '#38bdf8';
        }

        $wipLimit = null;
        if (array_key_exists('wip_limit', $input) && $input['wip_limit'] !== null && $input['wip_limit'] !== '') {
            $wipInt = (int)$input['wip_limit'];
            if ($wipInt < 1 || $wipInt > 500) {
                throw new InvalidArgumentException('WIP limit must be between 1 and 500 (or empty for unlimited).', 422);
            }
            $wipLimit = $wipInt;
        }

        $position = count($existing);
        $now = gmdate('Y-m-d\TH:i:s\Z');

        $record = [
            'id' => 'pms_' . bin2hex(random_bytes(10)),
            'project_id' => $projectId,
            'slug' => $rawSlug,
            'name' => $name,
            'category' => $category,
            'color' => $color,
            'position' => $position,
            'wip_limit' => $wipLimit,
            'is_default' => 0,
            'created_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_workflow_statuses', $record);
            return $this->hydrateStatus($record);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_workflow_statuses (id, project_id, slug, name, category, color, position, wip_limit, is_default, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$record['id'], $projectId, $rawSlug, $name, $category, $color, $position, $wipLimit, 0, $now]
            );
            return $this->hydrateStatus($record);
        }

        $store = $this->loadFileStore();
        $store['statuses'][] = $record;
        $this->saveFileStore($store);
        return $this->hydrateStatus($record);
    }

    /**
     * Update an existing workflow status (name, color, category, wip_limit, position).
     *
     * @param array<string, mixed> $changes
     * @return array<string, mixed>|null
     */
    public function updateWorkflowStatus(string $projectId, string $statusId, array $changes): ?array
    {
        $existing = $this->findWorkflowStatusById($projectId, $statusId);
        if ($existing === null) {
            return null;
        }

        $name = array_key_exists('name', $changes) ? trim((string)$changes['name']) : (string)$existing['name'];
        if (strlen($name) < 2 || strlen($name) > 48) {
            throw new InvalidArgumentException('Status name must be between 2 and 48 characters.', 422);
        }

        $validCategories = ['backlog', 'todo', 'in_progress', 'review', 'blocked', 'done'];
        $category = array_key_exists('category', $changes) ? strtolower(trim((string)$changes['category'])) : (string)$existing['category'];
        if (!in_array($category, $validCategories, true)) {
            $category = (string)$existing['category'];
        }

        $color = array_key_exists('color', $changes) ? trim((string)$changes['color']) : (string)$existing['color'];
        if (!preg_match('/^#[0-9a-fA-F]{6}$/', $color)) {
            $color = (string)$existing['color'];
        }

        $wipLimit = $existing['wip_limit'];
        if (array_key_exists('wip_limit', $changes)) {
            if ($changes['wip_limit'] === null || $changes['wip_limit'] === '' || (int)$changes['wip_limit'] === 0) {
                $wipLimit = null;
            } else {
                $wipInt = (int)$changes['wip_limit'];
                if ($wipInt < 1 || $wipInt > 500) {
                    throw new InvalidArgumentException('WIP limit must be between 1 and 500 (or 0/empty for unlimited).', 422);
                }
                $wipLimit = $wipInt;
            }
        }

        $position = array_key_exists('position', $changes) ? max(0, (int)$changes['position']) : (int)$existing['position'];

        $updated = array_merge($existing, [
            'name' => $name,
            'category' => $category,
            'color' => $color,
            'wip_limit' => $wipLimit,
            'position' => $position,
        ]);

        if ($this->useMongo()) {
            $this->db->mongoUpdate(
                'pm_workflow_statuses',
                ['id' => $statusId, 'project_id' => $projectId],
                ['$set' => [
                    'name' => $name,
                    'category' => $category,
                    'color' => $color,
                    'wip_limit' => $wipLimit,
                    'position' => $position,
                ]]
            );
            return $updated;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'UPDATE pm_workflow_statuses SET name = ?, category = ?, color = ?, wip_limit = ?, position = ? WHERE id = ? AND project_id = ?',
                [$name, $category, $color, $wipLimit, $position, $statusId, $projectId]
            );
            return $updated;
        }

        $store = $this->loadFileStore();
        foreach ($store['statuses'] as &$st) {
            if (($st['id'] ?? '') === $statusId && ($st['project_id'] ?? '') === $projectId) {
                $st['name'] = $name;
                $st['category'] = $category;
                $st['color'] = $color;
                $st['wip_limit'] = $wipLimit;
                $st['position'] = $position;
                $this->saveFileStore($store);
                return $this->hydrateStatus($st);
            }
        }
        unset($st);
        return $updated;
    }

    /**
     * Delete a workflow status column. Refuses deleting if only 1 status remains.
     */
    public function deleteWorkflowStatus(string $projectId, string $statusId): bool
    {
        $all = $this->getWorkflowStatuses($projectId);
        if (count($all) <= 1) {
            throw new InvalidArgumentException('Cannot delete the last remaining workflow status.', 422);
        }

        $found = false;
        foreach ($all as $st) {
            if (($st['id'] ?? '') === $statusId) {
                $found = true;
                break;
            }
        }
        if (!$found) {
            return false;
        }

        if ($this->useMongo()) {
            $this->db->mongoDelete('pm_workflow_statuses', ['id' => $statusId, 'project_id' => $projectId]);
        } elseif ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute('DELETE FROM pm_workflow_statuses WHERE id = ? AND project_id = ?', [$statusId, $projectId]);
        } else {
            $store = $this->loadFileStore();
            $store['statuses'] = array_values(array_filter(
                $store['statuses'],
                static fn(array $st): bool => !(($st['id'] ?? '') === $statusId && ($st['project_id'] ?? '') === $projectId)
            ));
            $this->saveFileStore($store);
        }

        // Compact remaining positions
        $remaining = $this->getWorkflowStatuses($projectId);
        $ids = array_map(static fn(array $s): string => (string)$s['id'], $remaining);
        $this->reorderWorkflowStatuses($projectId, $ids);
        return true;
    }

    /**
     * Reorder workflow statuses by ordered list of status IDs.
     *
     * @param array<int, string> $orderedIds
     * @return array<int, array<string, mixed>>
     */
    public function reorderWorkflowStatuses(string $projectId, array $orderedIds): array
    {
        $existing = $this->getWorkflowStatuses($projectId);
        $byId = [];
        foreach ($existing as $st) {
            $byId[(string)$st['id']] = $st;
        }

        $finalOrder = [];
        foreach ($orderedIds as $sid) {
            $sid = (string)$sid;
            if (isset($byId[$sid]) && !in_array($sid, $finalOrder, true)) {
                $finalOrder[] = $sid;
            }
        }
        foreach ($existing as $st) {
            $sid = (string)$st['id'];
            if (!in_array($sid, $finalOrder, true)) {
                $finalOrder[] = $sid;
            }
        }

        foreach ($finalOrder as $idx => $sid) {
            if ($this->useMongo()) {
                $this->db->mongoUpdate('pm_workflow_statuses', ['id' => $sid, 'project_id' => $projectId], ['$set' => ['position' => $idx]]);
            } elseif ($this->useSql()) {
                $this->ensureSqlTables();
                $this->db->execute('UPDATE pm_workflow_statuses SET position = ? WHERE id = ? AND project_id = ?', [$idx, $sid, $projectId]);
            }
        }

        if (!$this->useMongo() && !$this->useSql()) {
            $posMap = array_flip($finalOrder);
            $store = $this->loadFileStore();
            foreach ($store['statuses'] as &$st) {
                $sid = (string)($st['id'] ?? '');
                if (($st['project_id'] ?? '') === $projectId && isset($posMap[$sid])) {
                    $st['position'] = (int)$posMap[$sid];
                }
            }
            unset($st);
            $this->saveFileStore($store);
        }

        return $this->getWorkflowStatuses($projectId);
    }

    // ── Internal Storage Helpers ─────────────────────────────────────────────

    /**
     * @return array<int, array<string, mixed>>
     */
    private function fetchAllProjects(?string $status = null): array
    {
        if ($this->useMongo()) {
            $filter = ['deleted_at' => null];
            if ($status !== null && in_array($status, self::VALID_STATUSES, true)) {
                $filter['status'] = $status;
            }
            $docs = $this->db->mongoFind('pm_projects', $filter, ['sort' => ['created_at' => -1]]);
            return array_map([$this, 'hydrateProject'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_projects WHERE deleted_at IS NULL';
            $params = [];
            if ($status !== null && in_array($status, self::VALID_STATUSES, true)) {
                $sql .= ' AND status = ?';
                $params[] = $status;
            }
            $sql .= ' ORDER BY created_at DESC';
            $rows = $this->db->fetchAll($sql, $params);
            return array_map([$this, 'hydrateProject'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['projects'] as $p) {
            if (($p['deleted_at'] ?? null) !== null) {
                continue;
            }
            if ($status !== null && in_array($status, self::VALID_STATUSES, true) && ($p['status'] ?? '') !== $status) {
                continue;
            }
            $out[] = $this->hydrateProject($p);
        }
        usort($out, static fn(array $a, array $b): int => strcmp((string)$b['created_at'], (string)$a['created_at']));
        return $out;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function getUserMemberships(string $userId): array
    {
        if ($this->useMongo()) {
            return array_map([$this, 'hydrateMember'], $this->db->mongoFind('pm_project_members', ['user_id' => $userId]));
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            return array_map([$this, 'hydrateMember'], $this->db->fetchAll(
                'SELECT * FROM pm_project_members WHERE user_id = ?',
                [$userId]
            ));
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['members'] as $m) {
            if (($m['user_id'] ?? '') === $userId) {
                $out[] = $this->hydrateMember($m);
            }
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $project
     */
    private function insertProjectRecord(array $project): void
    {
        $policyJson = json_encode($project['agent_policy'], JSON_UNESCAPED_SLASHES);
        $settingsJson = json_encode($project['settings'], JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $project;
            $doc['agent_policy_json'] = $policyJson;
            $doc['settings_json'] = $settingsJson;
            unset($doc['agent_policy'], $doc['settings']);
            $this->db->mongoInsert('pm_projects', $doc);
            return;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_projects (id, project_key, name, description, status, visibility, owner_id, agent_policy_json, settings_json, version, created_at, updated_at, deleted_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $project['id'],
                    $project['project_key'],
                    $project['name'],
                    $project['description'],
                    $project['status'],
                    $project['visibility'],
                    $project['owner_id'],
                    $policyJson,
                    $settingsJson,
                    $project['version'],
                    $project['created_at'],
                    $project['updated_at'],
                    null,
                ]
            );
            return;
        }

        $store = $this->loadFileStore();
        $store['projects'][] = $project;
        $this->saveFileStore($store);
    }

    /**
     * @param array<string, mixed> $status
     */
    private function insertStatusRecord(array $status): void
    {
        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_workflow_statuses', $status);
            return;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_workflow_statuses (id, project_id, slug, name, category, color, position, wip_limit, is_default, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $status['id'],
                    $status['project_id'],
                    $status['slug'],
                    $status['name'],
                    $status['category'],
                    $status['color'],
                    $status['position'],
                    $status['wip_limit'],
                    $status['is_default'] ? 1 : 0,
                    $status['created_at'],
                ]
            );
            return;
        }

        $store = $this->loadFileStore();
        $store['statuses'][] = $status;
        $this->saveFileStore($store);
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateProject(array $raw): array
    {
        $agentPolicy = self::DEFAULT_AGENT_POLICY;
        if (isset($raw['agent_policy']) && is_array($raw['agent_policy'])) {
            $agentPolicy = $this->normalizeAgentPolicy($raw['agent_policy']);
        } elseif (!empty($raw['agent_policy_json'])) {
            $decoded = json_decode((string)$raw['agent_policy_json'], true);
            if (is_array($decoded)) {
                $agentPolicy = $this->normalizeAgentPolicy($decoded);
            }
        }

        $settings = [];
        if (isset($raw['settings']) && is_array($raw['settings'])) {
            $settings = $raw['settings'];
        } elseif (!empty($raw['settings_json'])) {
            $decoded = json_decode((string)$raw['settings_json'], true);
            if (is_array($decoded)) {
                $settings = $decoded;
            }
        }

        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_key' => strtoupper((string)($raw['project_key'] ?? '')),
            'name' => (string)($raw['name'] ?? ''),
            'description' => isset($raw['description']) && $raw['description'] !== '' ? (string)$raw['description'] : null,
            'status' => (string)($raw['status'] ?? 'active'),
            'visibility' => (string)($raw['visibility'] ?? 'private'),
            'owner_id' => (string)($raw['owner_id'] ?? ''),
            'git_repo_id' => isset($settings['git_repo_id']) && trim((string)$settings['git_repo_id']) !== ''
                ? trim((string)$settings['git_repo_id'])
                : (isset($raw['git_repo_id']) && trim((string)$raw['git_repo_id']) !== '' ? trim((string)$raw['git_repo_id']) : null),
            'agent_policy' => $agentPolicy,
            'settings' => $settings,
            'version' => (int)($raw['version'] ?? 1),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
            'deleted_at' => $raw['deleted_at'] ?? null,
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateMember(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'user_id' => (string)($raw['user_id'] ?? ''),
            'member_type' => (string)($raw['member_type'] ?? 'human'),
            'role' => (string)($raw['role'] ?? 'member'),
            'added_by' => isset($raw['added_by']) && $raw['added_by'] !== '' ? (string)$raw['added_by'] : null,
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateStatus(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'slug' => (string)($raw['slug'] ?? ''),
            'name' => (string)($raw['name'] ?? ''),
            'category' => (string)($raw['category'] ?? 'todo'),
            'color' => (string)($raw['color'] ?? '#38bdf8'),
            'position' => (int)($raw['position'] ?? 0),
            'wip_limit' => isset($raw['wip_limit']) && $raw['wip_limit'] !== null ? (int)$raw['wip_limit'] : null,
            'is_default' => !empty($raw['is_default']),
            'created_at' => (string)($raw['created_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $policy
     * @return array<string, mixed>
     */
    private function normalizeAgentPolicy(array $policy): array
    {
        $lease = isset($policy['default_lease_seconds']) ? (int)$policy['default_lease_seconds'] : 900;
        $lease = max(60, min(86400, $lease));

        return [
            'allow_agent_claims' => array_key_exists('allow_agent_claims', $policy) ? (bool)$policy['allow_agent_claims'] : true,
            'require_human_approval' => array_key_exists('require_human_approval', $policy) ? (bool)$policy['require_human_approval'] : false,
            'default_lease_seconds' => $lease,
        ];
    }

    private function useMongo(): bool
    {
        return $this->db !== null && !$this->db->isSql() && $this->db->isAlive();
    }

    private function useSql(): bool
    {
        return $this->db !== null && $this->db->isSql() && $this->db->isAlive();
    }

    private function ensureSqlTables(): void
    {
        if ($this->sqlTablesEnsured || !$this->useSql()) {
            return;
        }

        $isSqlite = $this->db->getDriver() === 'sqlite';
        if ($isSqlite) {
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_projects (
                    id VARCHAR(64) PRIMARY KEY,
                    project_key VARCHAR(16) NOT NULL UNIQUE,
                    name VARCHAR(160) NOT NULL,
                    description TEXT NULL,
                    status VARCHAR(32) NOT NULL DEFAULT \'active\',
                    visibility VARCHAR(32) NOT NULL DEFAULT \'private\',
                    owner_id VARCHAR(64) NOT NULL,
                    agent_policy_json TEXT NULL,
                    settings_json TEXT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    deleted_at TEXT NULL DEFAULT NULL
                )'
            );
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_project_members (
                    id VARCHAR(64) PRIMARY KEY,
                    project_id VARCHAR(64) NOT NULL,
                    user_id VARCHAR(64) NOT NULL,
                    member_type VARCHAR(16) NOT NULL DEFAULT \'human\',
                    role VARCHAR(32) NOT NULL DEFAULT \'member\',
                    added_by VARCHAR(64) NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(project_id, user_id)
                )'
            );
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_workflow_statuses (
                    id VARCHAR(64) PRIMARY KEY,
                    project_id VARCHAR(64) NOT NULL,
                    slug VARCHAR(48) NOT NULL,
                    name VARCHAR(64) NOT NULL,
                    category VARCHAR(24) NOT NULL DEFAULT \'todo\',
                    color VARCHAR(16) NOT NULL DEFAULT \'#38bdf8\',
                    position INTEGER NOT NULL DEFAULT 0,
                    wip_limit INTEGER NULL,
                    is_default INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(project_id, slug)
                )'
            );
        } else {
            $migrationFile = dirname(__DIR__, 2) . '/database/migrations/021_create_pm_projects_tables.sql';
            if (is_file($migrationFile)) {
                $sql = (string)file_get_contents($migrationFile);
                foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) {
                    if ($stmt !== '' && !str_starts_with($stmt, '--')) {
                        $this->db->execute($stmt);
                    }
                }
            }
        }

        $this->sqlTablesEnsured = true;
    }

    /**
     * @return array{projects: array<int, array<string, mixed>>, members: array<int, array<string, mixed>>, statuses: array<int, array<string, mixed>>}
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . '/projects_store.json';
        if (!is_file($file)) {
            return ['projects' => [], 'members' => [], 'statuses' => []];
        }
        $decoded = json_decode((string)file_get_contents($file), true);
        if (!is_array($decoded)) {
            return ['projects' => [], 'members' => [], 'statuses' => []];
        }
        return [
            'projects' => is_array($decoded['projects'] ?? null) ? $decoded['projects'] : [],
            'members' => is_array($decoded['members'] ?? null) ? $decoded['members'] : [],
            'statuses' => is_array($decoded['statuses'] ?? null) ? $decoded['statuses'] : [],
        ];
    }

    /**
     * @param array<string, mixed> $store
     */
    private function saveFileStore(array $store): void
    {
        if (!is_dir($this->storeDir)) {
            @mkdir($this->storeDir, 0700, true);
        }
        @chmod($this->storeDir, 0700);
        $file = $this->storeDir . '/projects_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }
}
