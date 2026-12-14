<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Git\GitRepositoryStore;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\Security\Validator;
use Nexus\View\View;
use RuntimeException;

/**
 * Nexus PM: Project Workspaces Controller (Web UI + Versioned REST API)
 *
 * Supports dual authentication:
 * - SessionCookie + CSRF (X-CSRF-Token) for human Web UI operations
 * - Stateless BearerAuth for AI agents and programmatic API clients
 */
class ProjectController
{
    private ProjectRepository $repo;
    private ProjectPolicy $policy;
    private Auth $auth;
    private RoleManager $roleMgr;
    private ?Database $db;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;

    public function __construct(
        ProjectRepository $repo,
        Auth $auth,
        RoleManager $roleMgr,
        ?Database $db,
        View $view,
        Csrf $csrf,
        Session $session,
        ?AuditLogger $audit = null
    ) {
        $this->repo = $repo;
        $this->policy = new ProjectPolicy($roleMgr);
        $this->auth = $auth;
        $this->roleMgr = $roleMgr;
        $this->db = $db;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit ?? new AuditLogger($db);
    }

    /**
     * GET /projects — Render the Projects Hub Console UI.
     */
    public function page(Request $request): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login/?next=' . rawurlencode($appBase . '/projects/'));
        }

        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: pm.projects.view permission required.', [], 403, [], $request->getTraceId());
        }

        $this->session->start();
        $csrfToken = '';
        if ($this->session->getId() !== '') {
            try {
                $csrfToken = $this->csrf->generate($this->session->getId());
            } catch (\Throwable) {
                $csrfToken = '';
            }
        }

        $projects = $this->repo->listAccessible($user, $this->policy->isSystemAdmin($user));
        $gitStore = new GitRepositoryStore($this->db, null, $this->audit);
        $gitRepos = $gitStore->listRepositories($user, $this->policy->isSystemAdmin($user));
        $gitRepoMap = [];
        foreach ($gitRepos as $gr) {
            $gitRepoMap[(string)$gr['id']] = [
                'id' => (string)$gr['id'],
                'name' => (string)($gr['name'] ?? ''),
                'provider' => (string)($gr['provider'] ?? 'generic'),
                'remote_url' => (string)($gr['remote_url'] ?? ''),
                'default_branch' => (string)($gr['default_branch'] ?? 'main'),
                'sync_status' => (string)($gr['sync_status'] ?? 'pending'),
            ];
        }
        $taskRepo = new TaskRepository($this->db);
        $sprintRepo = new SprintRepository($this->db);
        foreach ($projects as &$project) {
            $pid = (string)$project['id'];
            $linkedRepoId = (string)($project['git_repo_id'] ?? '');
            $project['git_repo'] = ($linkedRepoId !== '' && isset($gitRepoMap[$linkedRepoId])) ? $gitRepoMap[$linkedRepoId] : null;
            $project['statuses'] = $this->repo->getWorkflowStatuses($pid);
            $project['members'] = $this->repo->getMembers($pid);

            $taskList = $taskRepo->listByProject($pid, ['limit' => 500]);
            $tasks = is_array($taskList['tasks'] ?? null) ? $taskList['tasks'] : [];
            $milestones = $sprintRepo->listMilestonesByProject($pid);

            $counts = [
                'done' => 0,
                'in_review' => 0,
                'in_progress' => 0,
                'todo' => 0,
                'backlog' => 0,
                'blocked' => 0,
            ];
            $criticalOpen = 0;
            foreach ($tasks as $t) {
                $slug = strtolower((string)($t['status_slug'] ?? 'todo'));
                if (isset($counts[$slug])) {
                    $counts[$slug]++;
                } else {
                    $counts['todo']++;
                }
                if ($slug !== 'done' && strtolower((string)($t['priority'] ?? '')) === 'critical') {
                    $criticalOpen++;
                }
            }
            $total = count($tasks);
            $pct = $total > 0 ? (int)round(($counts['done'] / $total) * 100) : 0;
            $settings = is_array($project['settings'] ?? null) ? $project['settings'] : [];

            $project['stats'] = [
                'total' => $total,
                'counts' => $counts,
                'progress_pct' => $pct,
                'milestones_count' => count($milestones),
                'budget_usd' => isset($settings['budget_usd']) && is_numeric($settings['budget_usd']) ? (float)$settings['budget_usd'] : null,
                'critical_open' => $criticalOpen,
            ];
        }
        unset($project);

        $html = $this->view->render('pm.projects', [
            'user' => $user,
            'currentUser' => $user,
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'projects' => $projects,
            'gitRepos' => array_values($gitRepoMap),
            'canCreate' => $this->policy->canCreate($user),
            'isSystemAdmin' => $this->policy->isSystemAdmin($user),
            'wsActive' => '/projects',
        ]);

        return Response::html($html);
    }

    /**
     * GET /api/v1/pm/projects — List accessible project workspaces.
     */
    public function index(Request $request): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }

        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: pm.projects.view permission required.', [], 403, [], $request->getTraceId());
        }

        $status = $request->getString('status', '');
        $statusFilter = $status !== '' ? strtolower(trim($status)) : null;
        if ($statusFilter !== null && !in_array($statusFilter, ProjectRepository::VALID_STATUSES, true)) {
            return Response::error(
                'Validation failed.',
                ['status' => ['Status must be one of: active, paused, archived.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $query = $request->getString('q', '');
        $projects = $this->repo->listAccessible(
            $user,
            $this->policy->isSystemAdmin($user),
            $statusFilter,
            $query !== '' ? $query : null
        );

        return Response::json(
            [
                'projects' => $projects,
                'total' => count($projects),
            ],
            'Projects retrieved successfully.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects — Create a new project workspace.
     */
    public function store(Request $request): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }

        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        if (!$this->policy->canCreate($user)) {
            return Response::error('Forbidden: pm.projects.create permission required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $projectKey = strtoupper(trim((string)($payload['project_key'] ?? '')));
        $name = trim((string)($payload['name'] ?? ''));
        $description = isset($payload['description']) ? trim((string)$payload['description']) : '';
        $visibility = strtolower(trim((string)($payload['visibility'] ?? 'private')));

        $validator = Validator::make(
            [
                'project_key' => $projectKey,
                'name' => $name,
                'visibility' => $visibility,
            ],
            [
                'project_key' => 'required|string|min:2|max:16',
                'name' => 'required|string|min:2|max:160',
                'visibility' => 'required|in:private,internal,public',
            ]
        );

        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        if (!preg_match('/^[A-Z][A-Z0-9_-]{1,15}$/', $projectKey)) {
            return Response::error(
                'Validation failed.',
                ['project_key' => ['Project key must start with a letter and contain 2-16 uppercase letters, digits, underscores, or hyphens.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $gitRepoId = isset($payload['git_repo_id']) ? trim((string)$payload['git_repo_id']) : '';
        if ($gitRepoId !== '') {
            $gitStore = new GitRepositoryStore($this->db, null, $this->audit);
            if ($gitStore->getRepository($gitRepoId, $user, $this->policy->isSystemAdmin($user)) === null) {
                return Response::error(
                    'Validation failed.',
                    ['git_repo_id' => ['Selected Git repository was not found or is not accessible.']],
                    422,
                    [],
                    $request->getTraceId()
                );
            }
        }

        $settings = is_array($payload['settings'] ?? null) ? $payload['settings'] : [];
        unset($settings['git_repo_id']);

        try {
            $project = $this->repo->create([
                'project_key' => $projectKey,
                'name' => $name,
                'description' => $description,
                'visibility' => $visibility,
                'git_repo_id' => $gitRepoId !== '' ? $gitRepoId : null,
                'agent_policy' => is_array($payload['agent_policy'] ?? null) ? $payload['agent_policy'] : [],
                'settings' => $settings,
            ], (string)$user['id']);
        } catch (RuntimeException $e) {
            $code = $e->getCode() === 409 ? 409 : 500;
            return Response::error($e->getMessage(), $code === 409 ? ['project_key' => [$e->getMessage()]] : [], $code, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['project_key' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $statuses = $this->repo->getWorkflowStatuses((string)$project['id']);
        $members = $this->repo->getMembers((string)$project['id']);

        $this->logAudit($request, $user, 'PM_PROJECT_CREATE', 'pm_projects', (string)$project['id'], null, [
            'project_key' => $project['project_key'],
            'name' => $project['name'],
            'visibility' => $project['visibility'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(
            [
                'project' => $project,
                'statuses' => $statuses,
                'members' => $members,
            ],
            'Project workspace created.',
            201,
            ['ETag' => '"v' . (int)$project['version'] . '"'],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/pm/projects/{id} — Retrieve project details, workflow statuses, and members.
     */
    public function show(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canView($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project workspace.', [], 403, [], $request->getTraceId());
        }

        return Response::json(
            [
                'project' => $project,
                'statuses' => $this->repo->getWorkflowStatuses((string)$project['id']),
                'members' => $this->repo->getMembers((string)$project['id']),
            ],
            'Project details retrieved.',
            200,
            ['ETag' => '"v' . (int)$project['version'] . '"'],
            $request->getTraceId()
        );
    }

    /**
     * PATCH /api/v1/pm/projects/{id} — Update project workspace with optimistic concurrency.
     */
    public function update(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }

        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canUpdate($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin or pm.projects.update permission required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $changes = [];
        $validationRules = [];
        $validationInput = [];

        if (array_key_exists('name', $payload)) {
            $changes['name'] = trim((string)$payload['name']);
            $validationInput['name'] = $changes['name'];
            $validationRules['name'] = 'required|string|min:2|max:160';
        }
        if (array_key_exists('description', $payload)) {
            $changes['description'] = (string)$payload['description'];
        }
        if (array_key_exists('status', $payload)) {
            $changes['status'] = strtolower(trim((string)$payload['status']));
            $validationInput['status'] = $changes['status'];
            $validationRules['status'] = 'required|in:active,paused,archived';
        }
        if (array_key_exists('visibility', $payload)) {
            $changes['visibility'] = strtolower(trim((string)$payload['visibility']));
            $validationInput['visibility'] = $changes['visibility'];
            $validationRules['visibility'] = 'required|in:private,internal,public';
        }
        if (array_key_exists('agent_policy', $payload) && is_array($payload['agent_policy'])) {
            $changes['agent_policy'] = $payload['agent_policy'];
        }
        if (array_key_exists('settings', $payload) && is_array($payload['settings'])) {
            $settings = $payload['settings'];
            unset($settings['git_repo_id']);
            $changes['settings'] = $settings;
        }
        if (array_key_exists('git_repo_id', $payload)) {
            $gitRepoId = trim((string)($payload['git_repo_id'] ?? ''));
            if ($gitRepoId !== '') {
                $gitStore = new GitRepositoryStore($this->db, null, $this->audit);
                if ($gitStore->getRepository($gitRepoId, $user, $this->policy->isSystemAdmin($user)) === null) {
                    return Response::error(
                        'Validation failed.',
                        ['git_repo_id' => ['Selected Git repository was not found or is not accessible.']],
                        422,
                        [],
                        $request->getTraceId()
                    );
                }
            }
            $changes['git_repo_id'] = $gitRepoId !== '' ? $gitRepoId : null;
        }

        if ($validationRules !== []) {
            $validator = Validator::make($validationInput, $validationRules);
            if ($validator->fails()) {
                return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
            }
        }

        $expectedVersion = $this->extractExpectedVersion($request, $payload);

        try {
            $updated = $this->repo->update($id, $changes, $expectedVersion);
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [404, 409], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), $code === 409 ? ['version' => [$e->getMessage()]] : [], $code, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_PROJECT_UPDATE', 'pm_projects', $id, [
            'name' => $project['name'],
            'status' => $project['status'],
            'visibility' => $project['visibility'],
            'version' => $project['version'],
        ], [
            'name' => $updated['name'],
            'status' => $updated['status'],
            'visibility' => $updated['visibility'],
            'version' => $updated['version'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(
            ['project' => $updated],
            'Project workspace updated.',
            200,
            ['ETag' => '"v' . (int)$updated['version'] . '"'],
            $request->getTraceId()
        );
    }

    /**
     * DELETE /api/v1/pm/projects/{id} — Soft-delete and archive a project workspace.
     */
    public function destroy(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }

        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canDelete($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner or pm.projects.delete permission required.', [], 403, [], $request->getTraceId());
        }

        $this->repo->softDelete($id);

        $this->logAudit($request, $user, 'PM_PROJECT_DELETE', 'pm_projects', $id, [
            'project_key' => $project['project_key'],
            'status' => $project['status'],
        ], [
            'status' => 'archived',
            'deleted' => true,
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(
            ['id' => $id, 'status' => 'archived'],
            'Project workspace archived and soft-deleted.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/pm/projects/{id}/members — List project members.
     */
    public function members(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canView($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project workspace.', [], 403, [], $request->getTraceId());
        }

        $members = $this->repo->getMembers($id);
        return Response::json(
            ['members' => $members, 'total' => count($members)],
            'Project members retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{id}/members — Add or update a project member.
     */
    public function upsertMember(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }

        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin permission required to manage members.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $targetUserId = trim((string)($payload['user_id'] ?? ''));
        $role = strtolower(trim((string)($payload['role'] ?? 'member')));
        $memberType = strtolower(trim((string)($payload['member_type'] ?? 'human')));

        $validator = Validator::make(
            ['user_id' => $targetUserId, 'role' => $role, 'member_type' => $memberType],
            [
                'user_id' => 'required|string|min:2|max:64',
                'role' => 'required|in:owner,admin,member,agent,viewer',
                'member_type' => 'required|in:human,agent',
            ]
        );
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        // Auto-resolve agent slug or display name (e.g. "Antigravity" / "antigravity") to canonical agt_* ID
        if ($memberType === 'agent' && !str_starts_with($targetUserId, 'agt_')) {
            $agentRepo = new AgentRepository($this->db);
            $resolved = $agentRepo->findAgentBySlug(strtolower($targetUserId));
            if ($resolved === null) {
                $needle = strtolower($targetUserId);
                foreach ($agentRepo->listAgents() as $ag) {
                    if (strtolower((string)($ag['name'] ?? '')) === $needle) {
                        $resolved = $ag;
                        break;
                    }
                }
            }
            if ($resolved !== null && !empty($resolved['id'])) {
                $targetUserId = (string)$resolved['id'];
            }
        }

        $before = $this->repo->getMember($id, $targetUserId);
        $effectiveTarget = $before ?? (
            $targetUserId === (string)($project['owner_id'] ?? '')
                ? ['user_id' => $targetUserId, 'role' => 'owner']
                : null
        );
        if (!$this->policy->canManageMemberRole($user, $project, $membership, $effectiveTarget, $role)) {
            return Response::error(
                'Forbidden: Only a project owner or system administrator may assign or modify the owner role.',
                [],
                403,
                [],
                $request->getTraceId()
            );
        }

        try {
            $member = $this->repo->upsertMember($id, $targetUserId, $role, $memberType, (string)$user['id']);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['role' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_MEMBER_UPSERT', 'pm_project_members', $id . ':' . $targetUserId, $before, [
            'user_id' => $targetUserId,
            'role' => $role,
            'member_type' => $memberType,
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(
            ['member' => $member],
            'Project member saved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * DELETE /api/v1/pm/projects/{id}/members/{userId} — Remove a member from a project.
     */
    public function removeMember(Request $request, string $id, string $userId): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }

        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin permission required to remove members.', [], 403, [], $request->getTraceId());
        }

        $before = $this->repo->getMember($id, $userId);
        if ($before === null) {
            return Response::error('Project member not found.', [], 404, [], $request->getTraceId());
        }

        if (!$this->policy->canManageMemberRole($user, $project, $membership, $before, null)) {
            return Response::error(
                'Forbidden: Only a project owner or system administrator may remove a project owner.',
                [],
                403,
                [],
                $request->getTraceId()
            );
        }

        try {
            $this->repo->removeMember($id, $userId);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['user_id' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_MEMBER_REMOVE', 'pm_project_members', $id . ':' . $userId, $before, [
            'removed' => true,
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(
            ['project_id' => $id, 'user_id' => $userId],
            'Project member removed.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/pm/projects/{id}/statuses — List ordered workflow statuses.
     */
    public function statuses(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canView($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project workspace.', [], 403, [], $request->getTraceId());
        }

        $statuses = $this->repo->getWorkflowStatuses($id);
        return Response::json(
            ['statuses' => $statuses, 'total' => count($statuses)],
            'Workflow statuses retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{id}/statuses — Add a custom workflow status column.
     */
    public function createStatus(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin permission required to manage workflow statuses.', [], 403, [], $request->getTraceId());
        }

        try {
            $status = $this->repo->createWorkflowStatus($id, $request->getBody());
        } catch (InvalidArgumentException $e) {
            $code = (int)$e->getCode();
            if (!in_array($code, [409, 422], true)) {
                $code = 422;
            }
            return Response::error($e->getMessage(), ['status' => [$e->getMessage()]], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_STATUS_CREATE', 'pm_workflow_statuses', (string)$status['id'], null, $status);

        return Response::json(
            ['status' => $status, 'statuses' => $this->repo->getWorkflowStatuses($id)],
            'Workflow status created.',
            201,
            [],
            $request->getTraceId()
        );
    }

    /**
     * PATCH /api/v1/pm/projects/{id}/statuses/{statusId} — Update status name, color, category, or WIP limit.
     */
    public function updateStatus(Request $request, string $id, string $statusId): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin permission required to manage workflow statuses.', [], 403, [], $request->getTraceId());
        }

        $before = $this->repo->findWorkflowStatusById($id, $statusId);
        if ($before === null) {
            return Response::error('Workflow status not found.', [], 404, [], $request->getTraceId());
        }

        try {
            $updated = $this->repo->updateWorkflowStatus($id, $statusId, $request->getBody());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['status' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_STATUS_UPDATE', 'pm_workflow_statuses', $statusId, $before, $updated);

        return Response::json(
            ['status' => $updated, 'statuses' => $this->repo->getWorkflowStatuses($id)],
            'Workflow status updated.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * DELETE /api/v1/pm/projects/{id}/statuses/{statusId} — Delete a custom workflow status column.
     */
    public function deleteStatus(Request $request, string $id, string $statusId): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin permission required to manage workflow statuses.', [], 403, [], $request->getTraceId());
        }

        $before = $this->repo->findWorkflowStatusById($id, $statusId);
        if ($before === null) {
            return Response::error('Workflow status not found.', [], 404, [], $request->getTraceId());
        }

        try {
            $this->repo->deleteWorkflowStatus($id, $statusId);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['status' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_STATUS_DELETE', 'pm_workflow_statuses', $statusId, $before, ['deleted' => true]);

        return Response::json(
            ['deleted_id' => $statusId, 'statuses' => $this->repo->getWorkflowStatuses($id)],
            'Workflow status deleted.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{id}/statuses/reorder — Reorder workflow status columns.
     */
    public function reorderStatuses(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->repo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin permission required to reorder workflow statuses.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $order = $payload['order'] ?? [];
        if (!is_array($order) || $order === []) {
            return Response::error('Validation failed.', ['order' => ['Ordered array of status IDs is required.']], 422, [], $request->getTraceId());
        }

        $statuses = $this->repo->reorderWorkflowStatuses($id, array_map('strval', $order));
        $this->logAudit($request, $user, 'PM_STATUS_REORDER', 'pm_workflow_statuses', $id, null, ['order' => $order]);

        return Response::json(
            ['statuses' => $statuses, 'total' => count($statuses)],
            'Workflow statuses reordered.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/pm/directory — Searchable directory of human users & AI agents (zero PII/emails).
     */
    public function directory(Request $request): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: pm.projects.view permission and pm:read scope required.', [], 403, [], $request->getTraceId());
        }

        $q = strtolower(trim($request->getString('q', '')));
        $humans = [];
        $agents = [];

        if ($this->db !== null && $this->db->isAlive()) {
            try {
                if (!$this->db->isSql()) {
                    foreach ($this->db->mongoFind('users', []) as $u) {
                        $uid = (string)($u['id'] ?? $u['_id'] ?? '');
                        $name = trim((string)($u['name'] ?? $u['username'] ?? ''));
                        $username = trim((string)($u['username'] ?? ''));
                        if ($uid === '') {
                            continue;
                        }
                        if ($name === '') {
                            $name = $uid;
                        }
                        if ($q !== '' && !str_contains(strtolower($name . ' ' . $username . ' ' . $uid), $q)) {
                            continue;
                        }
                        $humans[] = [
                            'id' => $uid,
                            'name' => $name,
                            'username' => $username,
                            'type' => 'human',
                        ];
                    }
                } else {
                    foreach ($this->db->fetchAll('SELECT id, username, name FROM users LIMIT 250') as $u) {
                        $uid = (string)($u['id'] ?? '');
                        $name = trim((string)($u['name'] ?? $u['username'] ?? ''));
                        $username = trim((string)($u['username'] ?? ''));
                        if ($uid === '') {
                            continue;
                        }
                        if ($name === '') {
                            $name = $uid;
                        }
                        if ($q !== '' && !str_contains(strtolower($name . ' ' . $username . ' ' . $uid), $q)) {
                            continue;
                        }
                        $humans[] = [
                            'id' => $uid,
                            'name' => $name,
                            'username' => $username,
                            'type' => 'human',
                        ];
                    }
                }
            } catch (\Throwable) {
                // Non-fatal fallback
            }
        }

        $agentRepo = new AgentRepository($this->db);
        foreach ($agentRepo->listAgents() as $ag) {
            if (($ag['status'] ?? 'active') !== 'active') {
                continue;
            }
            $aid = (string)($ag['id'] ?? '');
            $name = trim((string)($ag['name'] ?? $ag['slug'] ?? $aid));
            $slug = trim((string)($ag['slug'] ?? ''));
            if ($aid === '') {
                continue;
            }
            if ($q !== '' && !str_contains(strtolower($name . ' ' . $slug . ' ' . $aid), $q)) {
                continue;
            }
            $agents[] = [
                'id' => $aid,
                'name' => $name,
                'slug' => $slug,
                'type' => 'agent',
            ];
        }

        return Response::json(
            ['humans' => $humans, 'agents' => $agents, 'total' => count($humans) + count($agents)],
            'Principal directory retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    // ── Project Custom Fields & Recurring Tasks ──────────────────────────────

    /**
     * GET /api/v1/pm/projects/{id}/custom-fields
     */
    public function listCustomFields(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->repo->getMember($id, (string)$user['id']);
        if (!$this->policy->canView($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }
        $fields = (array)(($project['settings'] ?? [])['custom_fields'] ?? []);
        return Response::json(['custom_fields' => $fields, 'total' => count($fields)], 'Custom fields retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/projects/{id}/custom-fields — Replace project custom field schema.
     */
    public function saveCustomFields(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->repo->getMember($id, (string)$user['id']);
        if (!$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin permission required.', [], 403, [], $request->getTraceId());
        }

        $rawFields = $request->getBody()['custom_fields'] ?? [];
        if (!is_array($rawFields)) {
            return Response::error('Validation failed.', ['custom_fields' => ['Array required.']], 422, [], $request->getTraceId());
        }

        try {
            $clean = RecurringTaskService::sanitizeCustomFields($rawFields);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['custom_fields' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $settings = is_array($project['settings'] ?? null) ? $project['settings'] : [];
        $settings['custom_fields'] = $clean;
        $this->repo->update($id, ['settings' => $settings]);

        $this->logAudit($request, $user, 'PM_CUSTOM_FIELDS_SAVE', 'pm_projects', $id, null, ['count' => count($clean)]);

        return Response::json(['custom_fields' => $clean, 'total' => count($clean)], 'Custom fields saved.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/projects/{id}/recurring
     */
    public function listRecurring(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->repo->getMember($id, (string)$user['id']);
        if (!$this->policy->canView($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }
        $rules = (array)(($project['settings'] ?? [])['recurring_rules'] ?? []);
        return Response::json(['recurring_rules' => $rules, 'total' => count($rules)], 'Recurring task rules retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/projects/{id}/recurring
     */
    public function createRecurring(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->repo->getMember($id, (string)$user['id']);
        if (!$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin permission required.', [], 403, [], $request->getTraceId());
        }

        $svc = new RecurringTaskService($this->repo, new TaskRepository($this->db), $this->db);
        try {
            $rule = $svc->addRule($project, $request->getBody(), (string)$user['id']);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['recurring' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_RECURRING_CREATE', 'pm_projects', $id, null, $rule);
        $fresh = $this->repo->findById($id);
        $rules = (array)(($fresh['settings'] ?? [])['recurring_rules'] ?? []);

        return Response::json(['rule' => $rule, 'recurring_rules' => $rules], 'Recurring task rule created.', 201, [], $request->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/projects/{id}/recurring/{ruleId}
     */
    public function deleteRecurring(Request $request, string $id, string $ruleId): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->repo->getMember($id, (string)$user['id']);
        if (!$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin permission required.', [], 403, [], $request->getTraceId());
        }

        $svc = new RecurringTaskService($this->repo, new TaskRepository($this->db), $this->db);
        if (!$svc->deleteRule($project, $ruleId)) {
            return Response::error('Recurring rule not found.', [], 404, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_RECURRING_DELETE', 'pm_projects', $id, ['rule_id' => $ruleId], ['deleted' => true]);
        $fresh = $this->repo->findById($id);
        $rules = (array)(($fresh['settings'] ?? [])['recurring_rules'] ?? []);

        return Response::json(['deleted_id' => $ruleId, 'recurring_rules' => $rules], 'Recurring rule deleted.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/projects/{id}/recurring/run — Spawn all due recurring tasks immediately.
     */
    public function runRecurring(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $errorResponse);
        if ($user === null) {
            return $errorResponse;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $project = $this->repo->findById($id);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->repo->getMember($id, (string)$user['id']);
        if (!$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Project owner/admin permission required.', [], 403, [], $request->getTraceId());
        }

        $svc = new RecurringTaskService($this->repo, new TaskRepository($this->db), $this->db);
        $result = $svc->runDueRules($project, null, (string)$user['id']);

        return Response::json($result, 'Recurring rules executed (' . $result['count'] . ' spawned).', 200, [], $request->getTraceId());
    }

    // ── Security & Audit Helpers ─────────────────────────────────────────────

    /**
     * @param Response|null $errorResponse
     * @return array<string, mixed>|null
     */
    private function requireAuth(Request $request, ?Response &$errorResponse): ?array
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            $errorResponse = Response::error('Authentication required.', [], 401, [], $request->getTraceId());
            return null;
        }
        $errorResponse = null;
        return $user;
    }

    /**
     * Enforce CSRF verification on stateful session-cookie mutations; stateless BearerAuth API calls skip CSRF.
     *
     * @param array<string, mixed> $user
     */
    private function verifySessionCsrf(Request $request, array $user): ?Response
    {
        if (($user['guard'] ?? '') === 'bearer') {
            return null;
        }

        $this->session->start();
        $sessionId = $this->session->getId();
        if (!$this->csrf->verifyRequest($request, $sessionId, false)) {
            return Response::error(
                'CSRF security token validation failed or expired. Please refresh and retry.',
                ['csrf' => ['Invalid or missing CSRF token.']],
                419,
                [],
                $request->getTraceId()
            );
        }

        return null;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function extractExpectedVersion(Request $request, array $payload): ?int
    {
        $ifMatch = trim((string)$request->getHeader('if-match', ''));
        if ($ifMatch !== '' && $ifMatch !== '*') {
            $cleaned = preg_replace('/^(?:W\/)?"?v?(\d+)"?$/i', '$1', $ifMatch);
            if ($cleaned !== null && ctype_digit($cleaned)) {
                return (int)$cleaned;
            }
        }

        if (isset($payload['version']) && is_numeric($payload['version'])) {
            return (int)$payload['version'];
        }

        return null;
    }

    /**
     * @param array<string, mixed> $user
     */
    private function resolveActorType(array $user): string
    {
        if (!empty($user['is_agent']) || ($user['actor_type'] ?? '') === 'agent') {
            return 'agent';
        }
        return 'human';
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed>|null $before
     * @param array<string, mixed>|null $after
     */
    private function logAudit(
        Request $request,
        array $user,
        string $action,
        string $resource,
        string $resourceId,
        ?array $before,
        ?array $after
    ): void {
        try {
            $this->audit->log(
                $request->getTraceId(),
                (string)($user['id'] ?? 'SYSTEM'),
                $action,
                $resource,
                $resourceId,
                $request->getClientIp(),
                $request->getHeader('user-agent', ''),
                $before,
                $after
            );
        } catch (\Throwable) {
            // Never block API response if auxiliary ledger lock is momentarily contended
        }
    }
}
