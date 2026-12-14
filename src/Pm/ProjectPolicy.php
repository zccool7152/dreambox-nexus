<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Auth\Rbac\RoleManager;

/**
 * Nexus PM Resource-Level Authorization Policy
 *
 * Enforces RBAC + project membership checks to prevent IDOR across
 * human operators and AI agent principals.
 */
class ProjectPolicy
{
    private RoleManager $roleMgr;

    public function __construct(RoleManager $roleMgr)
    {
        $this->roleMgr = $roleMgr;
    }

    /**
     * @param array<string, mixed> $user
     */
    public function isSystemAdmin(array $user): bool
    {
        $roles = (array)($user['roles'] ?? []);
        return in_array('SuperAdmin', $roles, true) || in_array('Admin', $roles, true);
    }

    /**
     * @param array<string, mixed> $user
     */
    public function agentTokenAllows(array $user, string $requiredScope, ?string $projectId = null): bool
    {
        if (empty($user['is_agent'])) {
            return true;
        }

        $scopes = (array)($user['token_scopes'] ?? []);
        $hasScope = in_array('pm:admin', $scopes, true) || in_array($requiredScope, $scopes, true);
        if (!$hasScope) {
            return false;
        }

        if ($projectId !== null) {
            $allowedProjects = (array)($user['token_project_ids'] ?? []);
            if ($allowedProjects !== [] && !in_array($projectId, $allowedProjects, true)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string, mixed> $user
     */
    public function canList(array $user): bool
    {
        if (!$this->agentTokenAllows($user, 'pm:read')) {
            return false;
        }
        return $this->isSystemAdmin($user) || $this->roleMgr->userHasPermission($user, 'pm.projects.view');
    }

    /**
     * @param array<string, mixed> $user
     */
    public function canCreate(array $user): bool
    {
        if (!$this->agentTokenAllows($user, 'pm:admin')) {
            return false;
        }
        return $this->isSystemAdmin($user) || $this->roleMgr->userHasPermission($user, 'pm.projects.create');
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $membership
     */
    public function canView(array $user, array $project, ?array $membership): bool
    {
        if (!$this->agentTokenAllows($user, 'pm:read', (string)($project['id'] ?? ''))) {
            return false;
        }
        if ($this->isSystemAdmin($user)) {
            return true;
        }

        if (!$this->roleMgr->userHasPermission($user, 'pm.projects.view')) {
            return false;
        }

        $userId = (string)($user['id'] ?? '');
        if ($userId !== '' && ($project['owner_id'] ?? '') === $userId) {
            return true;
        }

        if ($membership !== null) {
            return true;
        }

        return in_array((string)($project['visibility'] ?? 'private'), ['internal', 'public'], true);
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $membership
     */
    public function canUpdate(array $user, array $project, ?array $membership): bool
    {
        if (!$this->agentTokenAllows($user, 'pm:admin', (string)($project['id'] ?? ''))) {
            return false;
        }
        if ($this->isSystemAdmin($user)) {
            return true;
        }

        if (!$this->roleMgr->userHasPermission($user, 'pm.projects.update')) {
            return false;
        }

        $userId = (string)($user['id'] ?? '');
        if ($userId !== '' && ($project['owner_id'] ?? '') === $userId) {
            return true;
        }

        return $membership !== null && in_array((string)($membership['role'] ?? ''), ['owner', 'admin'], true);
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $membership
     */
    public function canDelete(array $user, array $project, ?array $membership): bool
    {
        if (!$this->agentTokenAllows($user, 'pm:admin', (string)($project['id'] ?? ''))) {
            return false;
        }
        if ($this->isSystemAdmin($user)) {
            return true;
        }

        if (!$this->roleMgr->userHasPermission($user, 'pm.projects.delete')) {
            return false;
        }

        $userId = (string)($user['id'] ?? '');
        if ($userId !== '' && ($project['owner_id'] ?? '') === $userId) {
            return true;
        }

        return $membership !== null && ($membership['role'] ?? '') === 'owner';
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $membership
     */
    public function canManageMembers(array $user, array $project, ?array $membership): bool
    {
        return $this->canUpdate($user, $project, $membership);
    }

    /**
     * Check whether the caller holds project ownership or System Admin privileges.
     *
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $membership
     */
    public function isProjectOwnerOrSystemAdmin(array $user, array $project, ?array $membership): bool
    {
        if (!$this->agentTokenAllows($user, 'pm:admin', (string)($project['id'] ?? ''))) {
            return false;
        }
        if ($this->isSystemAdmin($user)) {
            return true;
        }
        $userId = (string)($user['id'] ?? '');
        if ($userId !== '' && ($project['owner_id'] ?? '') === $userId) {
            return true;
        }
        return $membership !== null && (string)($membership['role'] ?? '') === 'owner';
    }

    /**
     * Enforce role-hierarchy bounds when assigning/updating or removing a project member.
     * Non-owner project admins cannot assign 'owner' or modify/demote/remove an existing 'owner'.
     *
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $callerMembership
     * @param array<string, mixed>|null $targetMembership
     */
    public function canManageMemberRole(
        array $user,
        array $project,
        ?array $callerMembership,
        ?array $targetMembership,
        ?string $newRole = null
    ): bool {
        if (!$this->canManageMembers($user, $project, $callerMembership)) {
            return false;
        }

        $targetIsOwner = $targetMembership !== null
            && (
                (string)($targetMembership['role'] ?? '') === 'owner'
                || (
                    (string)($targetMembership['user_id'] ?? '') !== ''
                    && (string)($project['owner_id'] ?? '') === (string)($targetMembership['user_id'] ?? '')
                )
            );
        $assigningOwner = $newRole !== null && strtolower(trim($newRole)) === 'owner';

        if ($targetIsOwner || $assigningOwner) {
            return $this->isProjectOwnerOrSystemAdmin($user, $project, $callerMembership);
        }

        return true;
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $membership
     */
    public function canViewTasks(array $user, array $project, ?array $membership): bool
    {
        if (!$this->agentTokenAllows($user, 'pm:read', (string)($project['id'] ?? ''))) {
            return false;
        }
        if ($this->isSystemAdmin($user)) {
            return true;
        }
        return $this->roleMgr->userHasPermission($user, 'pm.tasks.view')
            && $this->canView($user, $project, $membership);
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $membership
     */
    public function canManageTasks(array $user, array $project, ?array $membership): bool
    {
        if (!$this->agentTokenAllows($user, 'pm:write', (string)($project['id'] ?? ''))) {
            return false;
        }
        if ($this->isSystemAdmin($user)) {
            return true;
        }
        if (!$this->roleMgr->userHasPermission($user, 'pm.tasks.manage')) {
            return false;
        }

        $userId = (string)($user['id'] ?? '');
        if ($userId !== '' && ($project['owner_id'] ?? '') === $userId) {
            return true;
        }

        if ($membership !== null) {
            return in_array((string)($membership['role'] ?? ''), ['owner', 'admin', 'member', 'agent'], true);
        }

        return false;
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $membership
     */
    public function canClaimTasks(array $user, array $project, ?array $membership): bool
    {
        if (!empty($user['is_agent'])) {
            $agentPolicy = (array)($project['agent_policy'] ?? []);
            if (array_key_exists('allow_agent_claims', $agentPolicy) && !$agentPolicy['allow_agent_claims']) {
                return false;
            }
            if (!$this->agentTokenAllows($user, 'pm:claim', (string)($project['id'] ?? ''))) {
                return false;
            }
            // Agent must be an explicit non-viewer project member (or SystemAdmin) in addition to token scope
            $hasClaimRole = $membership !== null
                && in_array((string)($membership['role'] ?? ''), ['owner', 'admin', 'member', 'agent'], true);
            return $this->isSystemAdmin($user) || $hasClaimRole;
        }

        return $this->canManageTasks($user, $project, $membership);
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $membership
     */
    public function canPostHandoff(array $user, array $project, ?array $membership): bool
    {
        if (!empty($user['is_agent'])) {
            if (!$this->agentTokenAllows($user, 'pm:handoff', (string)($project['id'] ?? ''))
                && !$this->agentTokenAllows($user, 'pm:write', (string)($project['id'] ?? ''))) {
                return false;
            }
            $hasHandoffRole = $membership !== null
                && in_array((string)($membership['role'] ?? ''), ['owner', 'admin', 'member', 'agent'], true);
            return $this->isSystemAdmin($user) || $hasHandoffRole;
        }

        return $this->canManageTasks($user, $project, $membership);
    }

    /**
     * Any authenticated human user can report an issue into the Vetting Queue.
     *
     * @param array<string, mixed> $user
     */
    public function canReportIssues(array $user): bool
    {
        if (!empty($user['is_agent'])) {
            return false;
        }
        return !empty($user['id']);
    }

    /**
     * Only System Admins (SuperAdmin/Admin), Project Owners, or Project Admins can approve/decline vetted tickets.
     *
     * @param array<string, mixed> $user
     * @param array<string, mixed> $project
     * @param array<string, mixed>|null $membership
     */
    public function canVetTasks(array $user, array $project, ?array $membership): bool
    {
        if (!empty($user['is_agent'])) {
            return false;
        }
        if ($this->isSystemAdmin($user)) {
            return true;
        }
        $userId = (string)($user['id'] ?? '');
        if ($userId !== '' && ($project['owner_id'] ?? '') === $userId) {
            return true;
        }
        return $membership !== null && in_array((string)($membership['role'] ?? ''), ['owner', 'admin'], true);
    }

    /**
     * @param array<string, mixed> $user
     */
    public function canManageAgents(array $user): bool
    {
        if (!empty($user['is_agent'])) {
            return false;
        }
        return $this->isSystemAdmin($user) || $this->roleMgr->userHasPermission($user, 'pm.agents.manage');
    }
}
