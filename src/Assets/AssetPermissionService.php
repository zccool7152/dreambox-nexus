<?php
declare(strict_types=1);

namespace Nexus\Assets;

use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Container;
use Nexus\Database\Database;
use Nexus\Pm\ProjectPolicy;
use Nexus\Pm\ProjectRepository;

/**
 * Granular Asset & Vault ACL Permission Evaluator
 *
 * Evaluates effective permissions (`view`, `download`, `share`, `manage`, `shred`)
 * across:
 * 1. System Administrators (`admin` / `super_admin`)
 * 2. Asset Owners
 * 3. Explicit Asset-level ACL rows (`user`, `role`, `group`) with optional expiry
 * 4. Vault-level ACL rows (`user`, `role`, `group`) with optional expiry
 * 5. Asset visibility (`team` grants view/download to authenticated workspace members)
 */
class AssetPermissionService
{
    public const VALID_SUBJECT_TYPES = ['user', 'role', 'group'];

    private AssetRepository $repo;
    private ?RoleManager $roleMgr;
    private ?ProjectRepository $projectRepo;
    private ?ProjectPolicy $projectPolicy;

    public function __construct(
        AssetRepository $repo,
        ?RoleManager $roleMgr = null,
        ?ProjectRepository $projectRepo = null,
        ?ProjectPolicy $projectPolicy = null
    ) {
        $this->repo = $repo;
        $this->roleMgr = $roleMgr;
        $this->projectRepo = $projectRepo;
        $this->projectPolicy = $projectPolicy;
    }

    private function resolveProjectRepo(): ProjectRepository
    {
        if ($this->projectRepo !== null) {
            return $this->projectRepo;
        }
        $db = null;
        try {
            $container = Container::getInstance();
            if ($container->has(Database::class)) {
                $db = $container->make(Database::class);
            }
        } catch (\Throwable) {
            $db = null;
        }
        $this->projectRepo = new ProjectRepository($db);
        return $this->projectRepo;
    }

    private function resolveProjectPolicy(): ProjectPolicy
    {
        if ($this->projectPolicy !== null) {
            return $this->projectPolicy;
        }
        $rm = $this->roleMgr ?? new RoleManager(null);
        $this->projectPolicy = new ProjectPolicy($rm);
        return $this->projectPolicy;
    }

    /**
     * Verify whether a non-admin user is authorized to view the linked PM project.
     * Fails closed if the project cannot be resolved or ProjectPolicy::canView() denies access.
     *
     * @param array<string, mixed> $user
     */
    private function canViewLinkedProject(string $projectId, array $user): bool
    {
        try {
            $projectRepo = $this->resolveProjectRepo();
            $project = $projectRepo->findById($projectId);
            if ($project === null) {
                return false;
            }
            $userId = (string)($user['id'] ?? '');
            $membership = $userId !== '' ? $projectRepo->getMember($projectId, $userId) : null;
            return $this->resolveProjectPolicy()->canView($user, $project, $membership);
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Determine whether the user holds a system admin role.
     *
     * @param array<string, mixed> $user
     */
    public function isAdmin(array $user): bool
    {
        $userId = (string)($user['id'] ?? '');
        if ($userId === '') {
            return false;
        }

        $adminAliases = ['admin', 'superadmin', 'super_admin', 'administrator'];
        $inlineRole = strtolower(trim((string)($user['role'] ?? '')));
        if (in_array($inlineRole, $adminAliases, true)) {
            return true;
        }

        if (!empty($user['roles']) && is_array($user['roles'])) {
            foreach ($user['roles'] as $r) {
                $slug = strtolower(trim(is_array($r) ? (string)($r['slug'] ?? $r['name'] ?? '') : (string)$r));
                if (in_array($slug, $adminAliases, true)) {
                    return true;
                }
            }
        }

        if ($this->roleMgr !== null) {
            try {
                if (method_exists($this->roleMgr, 'userHasPermission') && $this->roleMgr->userHasPermission($user, 'admin.access')) {
                    return true;
                }
            } catch (\Throwable) {
                // fall through
            }
        }
        return false;
    }

    /**
     * Resolve all role slugs for a user.
     *
     * @param array<string, mixed> $user
     * @return array<int, string>
     */
    public function getUserRoleSlugs(array $user): array
    {
        $slugs = [];
        if (!empty($user['role'])) {
            $slugs[] = strtolower((string)$user['role']);
        }
        if (!empty($user['roles']) && is_array($user['roles'])) {
            foreach ($user['roles'] as $r) {
                $slugs[] = strtolower(is_array($r) ? (string)($r['slug'] ?? $r['name'] ?? '') : (string)$r);
            }
        }
        $userId = (string)($user['id'] ?? '');
        if ($this->roleMgr !== null && $userId !== '') {
            try {
                $roles = $this->roleMgr->getUserRoles($userId);
                foreach ($roles as $r) {
                    $s = strtolower((string)($r['slug'] ?? $r['name'] ?? ''));
                    if ($s !== '') {
                        $slugs[] = $s;
                    }
                }
            } catch (\Throwable) {
                // ignore
            }
        }
        return array_values(array_unique(array_filter($slugs)));
    }

    /**
     * Compute effective capability map for a user on an asset.
     *
     * @param array<string, mixed> $asset
     * @param array<string, mixed> $user
     * @return array{view: bool, download: bool, share: bool, manage: bool, shred: bool, reason: string}
     */
    public function effectivePermissions(array $asset, array $user): array
    {
        $userId = (string)($user['id'] ?? '');
        if ($this->isAdmin($user)) {
            return ['view' => true, 'download' => true, 'share' => true, 'manage' => true, 'shred' => true, 'reason' => 'admin'];
        }

        // F-05: Enforce PM project authorization on any project-linked asset (e.g., synced pm_attachments)
        $linkedProjectId = trim((string)($asset['linked_project_id'] ?? ''));
        $linkedProjectAuthorized = false;
        if ($linkedProjectId !== '') {
            if (!$this->canViewLinkedProject($linkedProjectId, $user)) {
                return ['view' => false, 'download' => false, 'share' => false, 'manage' => false, 'shred' => false, 'reason' => 'project_denied'];
            }
            $linkedProjectAuthorized = true;
        }

        if ($userId !== '' && (string)($asset['owner_id'] ?? '') === $userId) {
            return ['view' => true, 'download' => true, 'share' => true, 'manage' => true, 'shred' => true, 'reason' => 'owner'];
        }

        $caps = ['view' => false, 'download' => false, 'share' => false, 'manage' => false, 'shred' => false];
        $reason = 'none';

        // Authorized PM project members can view & download synced ticket attachments for that project
        if ($linkedProjectAuthorized && ($asset['source_type'] ?? '') === 'pm_attachment') {
            $caps['view'] = true;
            $caps['download'] = true;
            $reason = 'project_member';
        }

        // Team visibility grants baseline view + download (project-linked assets already gated above)
        if ($linkedProjectId === '' && strtolower((string)($asset['visibility'] ?? 'private')) === 'team') {
            $caps['view'] = true;
            $caps['download'] = true;
            $reason = 'team_visibility';
        }

        $roleSlugs = $this->getUserRoleSlugs($user);
        $groupIds = isset($user['groups']) && is_array($user['groups']) ? array_map('strval', $user['groups']) : [];
        $nowTs = time();

        $aclEntries = array_merge(
            $this->repo->listPermissionsForVault((string)($asset['vault_id'] ?? '')),
            $this->repo->listPermissionsForAsset((string)($asset['id'] ?? ''))
        );

        foreach ($aclEntries as $entry) {
            if (!empty($entry['expires_at'])) {
                $exp = strtotime((string)$entry['expires_at']);
                if ($exp !== false && $exp < $nowTs) {
                    continue;
                }
            }

            $matched = false;
            $stype = (string)($entry['subject_type'] ?? '');
            $sid = (string)($entry['subject_id'] ?? '');

            if ($stype === 'user' && $userId !== '' && $sid === $userId) {
                $matched = true;
            } elseif ($stype === 'role' && in_array(strtolower($sid), $roleSlugs, true)) {
                $matched = true;
            } elseif ($stype === 'group' && in_array($sid, $groupIds, true)) {
                $matched = true;
            }

            if ($matched) {
                $reason = 'acl_' . $stype;
                if (!empty($entry['can_view'])) {
                    $caps['view'] = true;
                }
                if (!empty($entry['can_download'])) {
                    $caps['view'] = true;
                    $caps['download'] = true;
                }
                if (!empty($entry['can_share'])) {
                    $caps['view'] = true;
                    $caps['share'] = true;
                }
                if (!empty($entry['can_manage'])) {
                    $caps['view'] = true;
                    $caps['manage'] = true;
                }
                if (!empty($entry['can_shred'])) {
                    $caps['view'] = true;
                    $caps['shred'] = true;
                }
            }
        }

        $caps['reason'] = $reason;
        return $caps;
    }

    /**
     * @param array<string, mixed> $asset
     * @param array<string, mixed> $user
     */
    public function can(array $asset, array $user, string $ability): bool
    {
        $eff = $this->effectivePermissions($asset, $user);
        return !empty($eff[$ability]);
    }
}
