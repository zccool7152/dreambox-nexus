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
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\Security\Validator;
use Nexus\View\View;
use RuntimeException;

/**
 * Nexus PM (Sprint 3): AI Agent Profiles, Scoped API Keys, Task Leasing & Context Pack Controller
 */
class AgentController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private AgentRepository $agentRepo;
    private AgentTokenService $tokenService;
    private TaskLeaseService $leaseService;
    private TaskContextBuilder $contextBuilder;
    private ProjectPolicy $policy;
    private Auth $auth;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;
    private ActivityService $activity;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        AgentRepository $agentRepo,
        Auth $auth,
        RoleManager $roleMgr,
        ?Database $db,
        View $view,
        Csrf $csrf,
        Session $session,
        ?AuditLogger $audit = null,
        ?string $lockDir = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->agentRepo = $agentRepo;
        $this->tokenService = new AgentTokenService($agentRepo);
        $this->leaseService = new TaskLeaseService($agentRepo, $taskRepo, $db, $lockDir);
        $this->contextBuilder = new TaskContextBuilder($projectRepo, $taskRepo, $agentRepo);
        $this->policy = new ProjectPolicy($roleMgr);
        $this->auth = $auth;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit ?? new AuditLogger($db);
        $this->activity = new ActivityService(null, $db);
    }

    /**
     * GET /projects/agents — Render AI Agents, Scoped Tokens & Active Leases Console UI.
     */
    public function page(Request $request): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login/?next=' . rawurlencode($appBase . '/projects/agents/'));
        }

        if (!$this->policy->canManageAgents($user)) {
            return Response::error('Forbidden: pm.agents.manage permission required.', [], 403, [], $request->getTraceId());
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

        $agents = $this->agentRepo->listAgents();
        $tokens = $this->agentRepo->listTokens();
        $leases = $this->agentRepo->listActiveLeases();
        $projects = $this->projectRepo->listAccessible($user, $this->policy->isSystemAdmin($user));

        $html = $this->view->render('pm.agents', [
            'user' => $user,
            'currentUser' => $user,
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'agents' => $agents,
            'tokens' => $tokens,
            'leases' => $leases,
            'projects' => $projects,
            'validScopes' => AgentTokenService::VALID_SCOPES,
            'wsActive' => '/projects/agents',
        ]);

        return Response::html($html);
    }

    /**
     * GET /api/v1/pm/agents — List AI agent profiles.
     */
    public function listAgents(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (!$this->policy->canManageAgents($user)) {
            return Response::error('Forbidden: pm.agents.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $agents = $this->agentRepo->listAgents();
        return Response::json(['agents' => $agents, 'total' => count($agents)], 'AI agents retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/agents — Register an AI agent profile.
     */
    public function createAgent(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }
        if (!$this->policy->canManageAgents($user)) {
            return Response::error('Forbidden: pm.agents.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $name = trim((string)($payload['name'] ?? ''));
        $slug = strtolower(trim((string)($payload['slug'] ?? '')));

        $validator = Validator::make(['name' => $name, 'slug' => $slug], [
            'name' => 'required|string|min:2|max:120',
            'slug' => 'required|string|min:2|max:64',
        ]);
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        try {
            $agent = $this->agentRepo->createAgent($payload, (string)$user['id']);
        } catch (RuntimeException $e) {
            $code = $e->getCode() === 409 ? 409 : 500;
            return Response::error($e->getMessage(), $code === 409 ? ['slug' => [$e->getMessage()]] : [], $code, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['slug' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_AGENT_REGISTER', 'pm_agent_profiles', (string)$agent['id'], null, [
            'slug' => $agent['slug'],
            'model_hint' => $agent['model_hint'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(['agent' => $agent], 'AI agent registered.', 201, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/tokens — List scoped token metadata.
     */
    public function listTokens(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (!$this->policy->canManageAgents($user)) {
            return Response::error('Forbidden: pm.agents.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $agentId = $request->getString('agent_id', '');
        $tokens = $this->agentRepo->listTokens($agentId !== '' ? $agentId : null);
        return Response::json(['tokens' => $tokens, 'total' => count($tokens)], 'API tokens retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/tokens — Mint a one-time scoped Bearer token for an AI agent.
     */
    public function mintToken(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }
        if (!$this->policy->canManageAgents($user)) {
            return Response::error('Forbidden: pm.agents.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $agentId = trim((string)($payload['agent_id'] ?? ''));
        $name = trim((string)($payload['name'] ?? ''));
        $scopes = is_array($payload['scopes'] ?? null) ? $payload['scopes'] : [];
        $projectIds = is_array($payload['project_ids'] ?? null) ? $payload['project_ids'] : [];
        $expiresInDays = isset($payload['expires_in_days']) && is_numeric($payload['expires_in_days']) ? (int)$payload['expires_in_days'] : 30;

        $normalizedScopes = [];
        foreach ($scopes as $scopeItem) {
            if (is_scalar($scopeItem)) {
                $normalizedScopes[] = strtolower(trim((string)$scopeItem));
            }
        }
        $cleanProjectIds = array_values(array_unique(array_filter(array_map(
            static fn($p): string => is_scalar($p) ? trim((string)$p) : '',
            $projectIds
        ))));

        if (!$this->policy->isSystemAdmin($user)) {
            if (in_array('pm:admin', $normalizedScopes, true)) {
                return Response::error('Forbidden: Only system administrators may mint tokens with pm:admin scope.', [], 403, [], $request->getTraceId());
            }
            if ($cleanProjectIds === []) {
                return Response::error('Forbidden: Non-administrator callers must pin tokens to at least one project.', [], 403, [], $request->getTraceId());
            }

            foreach ($cleanProjectIds as $pid) {
                $proj = $this->projectRepo->findById($pid);
                if ($proj === null) {
                    return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
                }
                $callerMembership = $this->projectRepo->getMember($pid, (string)$user['id']);
                if (!$this->policy->canManageMembers($user, $proj, $callerMembership)) {
                    return Response::error('Forbidden: Project owner or admin access required on every requested project.', [], 403, [], $request->getTraceId());
                }
            }

            $targetAgent = $this->agentRepo->findAgentById($agentId);
            if ($targetAgent === null) {
                return Response::error('AI agent profile not found.', [], 404, [], $request->getTraceId());
            }
            $agentProjects = $this->getAgentMemberProjects($agentId);
            if ($agentProjects === []) {
                if ((string)($targetAgent['created_by'] ?? '') !== (string)$user['id']) {
                    return Response::error('Forbidden: You do not manage this AI agent profile.', [], 403, [], $request->getTraceId());
                }
            } else {
                foreach ($agentProjects as $agentProj) {
                    $callerMembership = $this->projectRepo->getMember((string)$agentProj['id'], (string)$user['id']);
                    if (!$this->policy->canManageMembers($user, $agentProj, $callerMembership)) {
                        return Response::error('Forbidden: Project owner or admin access required on all projects associated with the target agent.', [], 403, [], $request->getTraceId());
                    }
                }
            }
        }

        try {
            $minted = $this->tokenService->mintToken($agentId, $name, $scopes, $cleanProjectIds, $expiresInDays, (string)$user['id']);
        } catch (RuntimeException $e) {
            $code = $e->getCode() === 404 ? 404 : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['token' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_TOKEN_MINT', 'pm_api_tokens', (string)$minted['token']['id'], null, [
            'agent_id' => $agentId,
            'token_prefix' => $minted['token']['token_prefix'],
            'scopes' => $minted['token']['scopes'],
            'project_ids' => $minted['token']['project_ids'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(
            [
                'token' => $minted['token'],
                'plaintext_token' => $minted['plaintext_token'],
            ],
            'Scoped AI agent token minted. Store plaintext_token securely — it will not be shown again.',
            201,
            [],
            $request->getTraceId()
        );
    }

    /**
     * DELETE /api/v1/pm/tokens/{id} — Revoke an AI agent token immediately.
     */
    public function revokeToken(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }
        if (!$this->policy->canManageAgents($user)) {
            return Response::error('Forbidden: pm.agents.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $token = $this->agentRepo->findTokenById($id);
        if ($token === null || ($token['revoked_at'] ?? null) !== null) {
            return Response::error('Token not found or already revoked.', [], 404, [], $request->getTraceId());
        }

        if (!$this->policy->isSystemAdmin($user)) {
            $tokenScopes = array_map(static fn($s): string => strtolower(trim((string)$s)), (array)($token['scopes'] ?? []));
            $tokenProjectIds = array_values(array_unique(array_filter(array_map(
                static fn($p): string => is_scalar($p) ? trim((string)$p) : '',
                (array)($token['project_ids'] ?? [])
            ))));

            if (in_array('pm:admin', $tokenScopes, true) || $tokenProjectIds === []) {
                return Response::error('Forbidden: Only system administrators may revoke wildcard or pm:admin tokens.', [], 403, [], $request->getTraceId());
            }

            foreach ($tokenProjectIds as $pid) {
                $proj = $this->projectRepo->findById($pid);
                if ($proj === null) {
                    return Response::error('Forbidden: Cannot verify management access for token project scope.', [], 403, [], $request->getTraceId());
                }
                $callerMembership = $this->projectRepo->getMember($pid, (string)$user['id']);
                if (!$this->policy->canManageMembers($user, $proj, $callerMembership)) {
                    return Response::error('Forbidden: Project owner or admin access required on every project scoped to this token.', [], 403, [], $request->getTraceId());
                }
            }

            $agentId = (string)($token['agent_id'] ?? '');
            $agentProjects = $agentId !== '' ? $this->getAgentMemberProjects($agentId) : [];
            if ($agentProjects === []) {
                if ((string)($token['created_by'] ?? '') !== (string)$user['id']) {
                    return Response::error('Forbidden: You do not manage the agent associated with this token.', [], 403, [], $request->getTraceId());
                }
            } else {
                foreach ($agentProjects as $agentProj) {
                    $callerMembership = $this->projectRepo->getMember((string)$agentProj['id'], (string)$user['id']);
                    if (!$this->policy->canManageMembers($user, $agentProj, $callerMembership)) {
                        return Response::error('Forbidden: Project owner or admin access required on all projects associated with the target agent.', [], 403, [], $request->getTraceId());
                    }
                }
            }
        }

        $revoked = $this->agentRepo->revokeToken($id);
        if (!$revoked) {
            return Response::error('Token not found or already revoked.', [], 404, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_TOKEN_REVOKE', 'pm_api_tokens', $id, null, [
            'revoked' => true,
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(['id' => $id, 'revoked' => true], 'Scoped token revoked.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/ready-tasks — Unblocked, unclaimed tasks for AI agents.
     */
    public function readyTasks(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have read access to this project.', [], 403, [], $request->getTraceId());
        }

        $limit = $request->getInt('limit', 20);
        $ready = $this->leaseService->getReadyTasks($projectId, $limit);

        return Response::json(
            ['tasks' => $ready, 'total' => count($ready)],
            'Ready-to-claim tasks retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/tasks/{id}/claim — Atomically acquire a task lease.
     */
    public function claim(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $task = $this->taskRepo->findById($id);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canClaimTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Missing pm:claim scope, project access, or agent claims are disabled on this workspace.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $leaseSeconds = isset($payload['lease_seconds']) && is_numeric($payload['lease_seconds']) ? (int)$payload['lease_seconds'] : null;
        $actorType = $this->resolveActorType($user);

        try {
            $lease = $this->leaseService->claim($project, $task, (string)$user['id'], $actorType, $leaseSeconds);
        } catch (RuntimeException $e) {
            $code = $e->getCode() === 409 ? 409 : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_TASK_CLAIM', 'pm_task_leases', (string)$lease['id'], null, [
            'task_id' => $id,
            'task_key' => $task['task_key'],
            'holder_id' => $user['id'],
            'actor_type' => $actorType,
            'expires_at' => $lease['expires_at'],
        ]);

        $this->activity->record(
            (string)$project['id'],
            $id,
            $user,
            'task.claimed',
            'Claimed task lease on ' . (string)$task['task_key'],
            ['task_key' => $task['task_key'], 'lease_id' => $lease['id'], 'expires_at' => $lease['expires_at']]
        );

        return Response::json(['lease' => $lease], 'Task lease acquired.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/tasks/{id}/heartbeat — Extend active lease TTL.
     */
    public function heartbeat(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $task = $this->taskRepo->findById($id);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        if (!empty($user['is_agent']) && !$this->policy->agentTokenAllows($user, 'pm:claim', (string)$project['id'])) {
            return Response::error('Forbidden: Agent token lacks pm:claim scope for this project.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $leaseSeconds = isset($payload['lease_seconds']) && is_numeric($payload['lease_seconds']) ? (int)$payload['lease_seconds'] : null;

        try {
            $lease = $this->leaseService->heartbeat($project, $id, (string)$user['id'], $leaseSeconds);
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [403, 404], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->activity->record(
            (string)$project['id'],
            $id,
            $user,
            'task.heartbeat',
            'Renewed lease heartbeat on ' . (string)$task['task_key'],
            ['task_key' => $task['task_key'], 'expires_at' => $lease['expires_at'] ?? null]
        );

        return Response::json(['lease' => $lease], 'Task lease renewed.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/tasks/{id}/release — Release active lease (optionally recording a handoff).
     */
    public function release(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $task = $this->taskRepo->findById($id);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        $payload = $request->getBody();
        $wantsHandoff = !empty($payload['summary']) && trim((string)$payload['summary']) !== '';

        if (!empty($user['is_agent'])) {
            if (!$this->policy->agentTokenAllows($user, 'pm:claim', (string)$project['id']) || $membership === null) {
                return Response::error('Forbidden: Agent token lacks pm:claim scope or active project membership.', [], 403, [], $request->getTraceId());
            }
            if ($wantsHandoff && !$this->policy->canPostHandoff($user, $project, $membership)) {
                return Response::error('Forbidden: Agent token lacks pm:handoff or pm:write scope to record a handoff.', [], 403, [], $request->getTraceId());
            }
        }

        $forceAdmin = $this->policy->canUpdate($user, $project, $membership);

        try {
            $released = $this->leaseService->release($id, (string)$user['id'], $forceAdmin);
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [403, 404], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $handoff = null;
        if ($wantsHandoff) {
            $handoff = $this->agentRepo->createHandoff(
                $id,
                (string)$project['id'],
                (string)$user['id'],
                $this->resolveActorType($user),
                $payload,
                $request->getTraceId()
            );
        }

        $this->logAudit($request, $user, 'PM_TASK_RELEASE', 'pm_task_leases', (string)$released['id'], null, [
            'task_id' => $id,
            'holder_id' => $released['holder_id'],
            'actor_type' => $this->resolveActorType($user),
            'handoff_id' => $handoff['id'] ?? null,
        ]);

        $this->activity->record(
            (string)$project['id'],
            $id,
            $user,
            'task.released',
            'Released lease on ' . (string)$task['task_key'] . ($handoff !== null ? ' with handoff' : ''),
            ['task_key' => $task['task_key'], 'handoff_id' => $handoff['id'] ?? null]
        );

        return Response::json(
            ['lease' => $released, 'handoff' => $handoff],
            'Task lease released.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/pm/tasks/{id}/context — Single-call AI Agent Context Pack.
     */
    public function context(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $task = $this->taskRepo->findById($id);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have read access to this work item.', [], 403, [], $request->getTraceId());
        }

        $pack = $this->contextBuilder->build($project, $task);
        return Response::json(
            ['context' => $pack],
            'Task context pack compiled.',
            200,
            ['ETag' => '"v' . (int)$task['version'] . '"'],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/pm/tasks/{id}/handoffs — List structured task handoffs.
     */
    public function listHandoffs(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $task = $this->taskRepo->findById($id);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $handoffs = $this->agentRepo->listHandoffsForTask($id);
        return Response::json(['handoffs' => $handoffs, 'total' => count($handoffs)], 'Task handoffs retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/tasks/{id}/handoffs — Record a structured human/agent handoff.
     */
    public function addHandoff(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $task = $this->taskRepo->findById($id);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canPostHandoff($user, $project, $membership)) {
            return Response::error('Forbidden: pm:handoff or pm:write scope required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        try {
            $handoff = $this->agentRepo->createHandoff(
                $id,
                (string)$project['id'],
                (string)$user['id'],
                $this->resolveActorType($user),
                $payload,
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['summary' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_TASK_HANDOFF', 'pm_task_handoffs', (string)$handoff['id'], null, [
            'task_id' => $id,
            'status_hint' => $handoff['status_hint'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(['handoff' => $handoff], 'Structured handoff recorded.', 201, [], $request->getTraceId());
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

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
     * @param array<string, mixed> $user
     */
    private function verifySessionCsrf(Request $request, array $user): ?Response
    {
        if (($user['guard'] ?? '') === 'bearer') {
            return null;
        }
        $this->session->start();
        if (!$this->csrf->verifyRequest($request, $this->session->getId(), false)) {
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
     * Resolve all non-deleted projects where the given agent is an explicit project member.
     *
     * @return array<int, array<string, mixed>>
     */
    private function getAgentMemberProjects(string $agentId): array
    {
        $candidates = $this->projectRepo->listAccessible(['id' => $agentId], false);
        $memberProjects = [];
        foreach ($candidates as $proj) {
            $pid = (string)($proj['id'] ?? '');
            if ($pid !== '' && $this->projectRepo->getMember($pid, $agentId) !== null) {
                $memberProjects[] = $proj;
            }
        }
        return $memberProjects;
    }

    /**
     * @param array<string, mixed> $user
     */
    private function resolveActorType(array $user): string
    {
        return (!empty($user['is_agent']) || ($user['actor_type'] ?? '') === 'agent') ? 'agent' : 'human';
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
        }
    }
}
