<?php
declare(strict_types=1);

namespace Nexus\Pm\Mcp;

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Env;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Git\GitUrlValidator;
use Nexus\Pm\ActivityService;
use Nexus\Pm\AgentRepository;
use Nexus\Pm\CollaborationRepository;
use Nexus\Pm\CommentService;
use Nexus\Pm\NotificationService;
use Nexus\Pm\ProjectPolicy;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskContextBuilder;
use Nexus\Pm\TaskLeaseService;
use Nexus\Pm\TaskRepository;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Throwable;

/**
 * Native PHP Model Context Protocol (MCP) HTTP JSON-RPC 2.0 Server
 *
 * Exposes Nexus PM tools and resources directly to external AI agents over
 * POST /api/v1/pm/mcp with strict scoped Bearer token & ProjectPolicy RBAC enforcement.
 */
class McpServerController
{
    public const PROTOCOL_VERSION = '2025-03-26';

    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private AgentRepository $agentRepo;
    private CollaborationRepository $collabRepo;
    private TaskLeaseService $leaseService;
    private TaskContextBuilder $contextBuilder;
    private CommentService $commentService;
    private Auth $auth;
    private ProjectPolicy $policy;
    private ?Database $db;
    private AuditLogger $audit;
    private ActivityService $activity;
    private ?Csrf $csrf;
    private Session $session;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        AgentRepository $agentRepo,
        CollaborationRepository $collabRepo,
        Auth $auth,
        RoleManager $roleManager,
        ?Database $db,
        AuditLogger $audit,
        ?string $lockDir = null,
        ?Csrf $csrf = null,
        ?Session $session = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->agentRepo = $agentRepo;
        $this->collabRepo = $collabRepo;
        $this->leaseService = new TaskLeaseService($agentRepo, $taskRepo, $db, $lockDir);
        $this->contextBuilder = new TaskContextBuilder($projectRepo, $taskRepo, $agentRepo);
        $notif = new NotificationService($collabRepo);
        $this->commentService = new CommentService($collabRepo, $notif, $agentRepo);
        $this->auth = $auth;
        $this->policy = new ProjectPolicy($roleManager);
        $this->db = $db;
        $this->audit = $audit;
        $this->activity = new ActivityService($collabRepo, $db);
        $this->csrf = $csrf;
        $this->session = $session ?? new Session($db);
    }

    /**
     * POST /api/v1/pm/mcp — JSON-RPC 2.0 Dispatcher
     */
    public function handle(Request $request): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Unauthorized: Valid Bearer token or session required for MCP.', [], 401, [], $request->getTraceId());
        }

        // Enforce CSRF verification for session-cookie authenticated requests (Bearer tokens are exempt)
        if (($user['guard'] ?? '') !== 'bearer' && $request->getBearerToken() === null) {
            $this->session->start();
            $csrf = $this->csrf;
            if ($csrf === null) {
                try {
                    $csrf = new Csrf((string)Env::get('APP_KEY', ''));
                } catch (Throwable) {
                    return Response::error(
                        'CSRF security token validation failed or expired. Please refresh and retry.',
                        ['csrf' => ['Invalid or missing CSRF token.']],
                        419,
                        [],
                        $request->getTraceId()
                    );
                }
            }
            if (!$csrf->verifyRequest($request, $this->session->getId(), false)) {
                return Response::error(
                    'CSRF security token validation failed or expired. Please refresh and retry.',
                    ['csrf' => ['Invalid or missing CSRF token.']],
                    419,
                    [],
                    $request->getTraceId()
                );
            }
        }

        $body = $request->getBody();
        $jsonrpc = (string)($body['jsonrpc'] ?? '');
        $id = $body['id'] ?? null;
        $method = trim((string)($body['method'] ?? ''));
        $params = is_array($body['params'] ?? null) ? $body['params'] : [];

        if ($jsonrpc !== '2.0' || $method === '') {
            return $this->rpcError($id, -32600, 'Invalid Request: jsonrpc "2.0" and method are required.', $request->getTraceId());
        }

        return match ($method) {
            'initialize' => $this->rpcResult($id, [
                'protocolVersion' => self::PROTOCOL_VERSION,
                'capabilities' => [
                    'tools' => ['listChanged' => false],
                    'resources' => ['subscribe' => false, 'listChanged' => false],
                ],
                'serverInfo' => [
                    'name' => 'dreambox-nexus-pm',
                    'version' => '1.0.0',
                ],
            ], $request->getTraceId()),
            'notifications/initialized', 'ping' => $this->rpcResult($id, [], $request->getTraceId()),
            'tools/list' => $this->rpcResult($id, ['tools' => $this->getToolDefinitions()], $request->getTraceId()),
            'tools/call' => $this->handleToolCall($id, $params, $user, $request),
            'resources/list' => $this->handleResourcesList($id, $user, $request),
            'resources/read' => $this->handleResourcesRead($id, $params, $user, $request),
            default => $this->rpcError($id, -32601, "Method not found: '{$method}'.", $request->getTraceId()),
        };
    }

    /**
     * @param array<string, mixed> $params
     * @param array<string, mixed> $user
     */
    private function handleToolCall(mixed $id, array $params, array $user, Request $request): Response
    {
        $toolName = trim((string)($params['name'] ?? ''));
        $args = is_array($params['arguments'] ?? null) ? $params['arguments'] : [];

        try {
            $result = match ($toolName) {
                'pm_list_projects' => $this->toolListProjects($user),
                'pm_list_ready_tasks' => $this->toolListReadyTasks($args, $user),
                'pm_get_task_context' => $this->toolGetTaskContext($args, $user),
                'pm_claim_task' => $this->toolClaimTask($args, $user),
                'pm_release_task' => $this->toolReleaseTask($args, $user, $request->getTraceId()),
                'pm_create_task' => $this->toolCreateTask($args, $user),
                'pm_update_task' => $this->toolUpdateTask($args, $user),
                'pm_post_comment' => $this->toolPostComment($args, $user),
                'pm_log_time' => $this->toolLogTime($args, $user),
                'pm_log_agent_usage' => $this->toolLogAgentUsage($args, $user, $request->getTraceId()),
                'pm_request_approval' => $this->toolRequestApproval($args, $user),
                'pm_list_sprints' => $this->toolListSprints($args, $user),
                default => throw new \InvalidArgumentException("Unknown MCP tool: '{$toolName}'.", -32602),
            };

            try {
                $this->audit->log(
                    $request->getTraceId(),
                    (string)($user['id'] ?? 'SYSTEM'),
                    'PM_MCP_TOOL_CALL',
                    'pm_mcp',
                    $toolName,
                    $request->getClientIp(),
                    $request->getHeader('user-agent', ''),
                    null,
                    [
                        'actor_id' => (string)$user['id'],
                        'actor_type' => !empty($user['is_agent']) ? 'agent' : 'human',
                        'tool' => $toolName,
                    ]
                );
            } catch (Throwable) {
            }

            return $this->rpcResult($id, [
                'content' => [[
                    'type' => 'text',
                    'text' => (string)json_encode($result, JSON_UNESCAPED_SLASHES),
                ]],
                'isError' => false,
            ], $request->getTraceId());
        } catch (Throwable $e) {
            $code = (int)$e->getCode();
            if ($code === 403) {
                return $this->rpcError($id, -32003, $e->getMessage(), $request->getTraceId());
            }
            if ($code === -32602) {
                return $this->rpcError($id, -32602, $e->getMessage(), $request->getTraceId());
            }
            return $this->rpcResult($id, [
                'content' => [[
                    'type' => 'text',
                    'text' => (string)json_encode(['error' => $e->getMessage(), 'code' => $code ?: 400]),
                ]],
                'isError' => true,
            ], $request->getTraceId());
        }
    }

    /**
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolListProjects(array $user): array
    {
        $all = $this->projectRepo->listAccessible($user, $this->policy->isSystemAdmin($user));
        $visible = [];
        foreach ($all as $p) {
            $m = $this->projectRepo->getMember((string)$p['id'], (string)$user['id']);
            if ($this->policy->canView($user, $p, $m)) {
                $visible[] = [
                    'id' => $p['id'],
                    'project_key' => $p['project_key'],
                    'name' => $p['name'],
                    'status' => $p['status'],
                ];
            }
        }
        return ['projects' => $visible];
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolListReadyTasks(array $args, array $user): array
    {
        $projectId = trim((string)($args['project_id'] ?? ''));
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: No read access to project.', 403);
        }
        $limit = isset($args['limit']) ? (int)$args['limit'] : 25;
        $tasks = $this->leaseService->getReadyTasks($projectId, $limit);
        return ['project_id' => $projectId, 'ready_tasks' => $tasks];
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolGetTaskContext(array $args, array $user): array
    {
        $taskId = trim((string)($args['task_id'] ?? ''));
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            throw new \RuntimeException('Task not found.', 404);
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: No read access to task.', 403);
        }
        return $this->contextBuilder->build($project, $task);
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolClaimTask(array $args, array $user): array
    {
        $taskId = trim((string)($args['task_id'] ?? ''));
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            throw new \RuntimeException('Task not found.', 404);
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canClaimTasks($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: Missing pm:claim scope or project access.', 403);
        }
        $ttl = isset($args['lease_seconds']) ? (int)$args['lease_seconds'] : null;
        $lease = $this->leaseService->claim($project, $task, (string)$user['id'], !empty($user['is_agent']) ? 'agent' : 'human', $ttl);
        $this->activity->record(
            (string)$project['id'],
            $taskId,
            $user,
            'task.claimed',
            'Claimed ' . (string)$task['task_key'] . ' via MCP',
            ['task_key' => $task['task_key'], 'lease_id' => $lease['id'] ?? null, 'source' => 'mcp']
        );
        return ['lease' => $lease];
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolReleaseTask(array $args, array $user, ?string $traceId = null): array
    {
        $taskId = trim((string)($args['task_id'] ?? ''));
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            throw new \RuntimeException('Task not found.', 404);
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        $forceAdmin = $this->policy->canUpdate($user, $project, $m);
        if (!$this->policy->canClaimTasks($user, $project, $m) && !$forceAdmin) {
            throw new \RuntimeException('Forbidden: Missing pm:claim scope.', 403);
        }
        $released = $this->leaseService->release($taskId, (string)$user['id'], $forceAdmin);
        $summary = trim((string)($args['summary'] ?? ''));
        $handoff = null;
        if ($summary !== '') {
            $handoff = $this->agentRepo->createHandoff(
                $taskId,
                (string)$project['id'],
                (string)$user['id'],
                !empty($user['is_agent']) ? 'agent' : 'human',
                $args,
                $traceId
            );
        }
        $this->activity->record(
            (string)$project['id'],
            $taskId,
            $user,
            'task.released',
            'Released lease on ' . (string)$task['task_key'] . ' via MCP' . ($summary !== '' ? ': ' . mb_substr($summary, 0, 120) : ''),
            ['task_key' => $task['task_key'], 'source' => 'mcp', 'has_handoff' => $handoff !== null]
        );
        return $handoff !== null ? ['released' => $released, 'handoff' => $handoff] : ['released' => $released];
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolCreateTask(array $args, array $user): array
    {
        $projectId = trim((string)($args['project_id'] ?? ''));
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: Missing pm:write scope or project manage permission.', 403);
        }
        if (isset($args['status_slug']) && trim((string)$args['status_slug']) !== '') {
            $requestedSlug = strtolower(trim((string)$args['status_slug']));
            $validSlugs = array_map(
                static fn(array $s): string => strtolower((string)($s['slug'] ?? '')),
                $this->projectRepo->getWorkflowStatuses($projectId)
            );
            if ($validSlugs !== [] && !in_array($requestedSlug, $validSlugs, true)) {
                throw new \InvalidArgumentException("Invalid status_slug for this project.", 422);
            }
            $args['status_slug'] = $requestedSlug;
        }
        if (isset($args['git_branch']) && trim((string)$args['git_branch']) !== '') {
            $safeBranch = GitUrlValidator::validateRef((string)$args['git_branch']);
            $meta = is_array($args['metadata'] ?? null) ? $args['metadata'] : [];
            $meta['git_branch'] = $safeBranch;
            $args['metadata'] = $meta;
            $args['git_branch'] = $safeBranch;
        }
        $task = $this->taskRepo->create($projectId, (string)$project['project_key'], $args, (string)$user['id']);
        $this->activity->record(
            $projectId,
            (string)$task['id'],
            $user,
            'task.created',
            'Created ' . (string)$task['task_key'] . ' via MCP: ' . (string)$task['title'],
            ['task_key' => $task['task_key'], 'status_slug' => $task['status_slug'], 'priority' => $task['priority'], 'source' => 'mcp']
        );
        return ['task' => $task];
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolUpdateTask(array $args, array $user): array
    {
        $taskId = trim((string)($args['task_id'] ?? ''));
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            throw new \RuntimeException('Task not found.', 404);
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: Missing pm:write scope or project manage permission.', 403);
        }
        if (isset($args['status_slug']) && trim((string)$args['status_slug']) !== '') {
            $requestedSlug = strtolower(trim((string)$args['status_slug']));
            $validSlugs = array_map(
                static fn(array $s): string => strtolower((string)($s['slug'] ?? '')),
                $this->projectRepo->getWorkflowStatuses((string)$project['id'])
            );
            if ($validSlugs !== [] && !in_array($requestedSlug, $validSlugs, true)) {
                throw new \InvalidArgumentException("Invalid status_slug for this project.", 422);
            }
            $isPendingVetting = strtolower((string)($task['status_slug'] ?? '')) === 'vetting'
                || (($task['metadata']['vetting_status'] ?? '') === 'pending');
            if ($isPendingVetting && $requestedSlug !== 'vetting') {
                throw new \RuntimeException('Forbidden: Unvetted tasks cannot be moved out of the vetting queue via MCP; human vetting approval is required.', 403);
            }
            $args['status_slug'] = $requestedSlug;
        }
        if (array_key_exists('git_branch', $args)) {
            $rawBranch = trim((string)($args['git_branch'] ?? ''));
            $args['git_branch'] = $rawBranch !== '' ? GitUrlValidator::validateRef($rawBranch) : '';
        }
        $expectedVer = isset($args['version']) && is_numeric($args['version']) ? (int)$args['version'] : null;
        $updated = $this->taskRepo->update($taskId, $args, $expectedVer);
        $diff = ActivityService::diffTaskChanges($task, $updated);
        $this->activity->record(
            (string)$project['id'],
            $taskId,
            $user,
            'task.updated',
            'Updated ' . (string)$updated['task_key'] . ' via MCP: ' . $diff['summary'],
            ['task_key' => $updated['task_key'], 'changes' => $diff['changes'], 'version' => $updated['version'], 'source' => 'mcp']
        );
        return ['task' => $updated];
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolPostComment(array $args, array $user): array
    {
        $taskId = trim((string)($args['task_id'] ?? ''));
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            throw new \RuntimeException('Task not found.', 404);
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: No project access.', 403);
        }
        if (!empty($user['is_agent']) && !$this->policy->canManageTasks($user, $project, $m) && !$this->policy->canPostHandoff($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: Agent token lacks pm:write or pm:handoff scope.', 403);
        }
        return $this->commentService->postComment(
            $task,
            (string)($args['body'] ?? ''),
            (string)$user['id'],
            !empty($user['is_agent']) ? 'agent' : 'human',
            isset($args['parent_comment_id']) ? (string)$args['parent_comment_id'] : null
        );
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolLogTime(array $args, array $user): array
    {
        $taskId = trim((string)($args['task_id'] ?? ''));
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            throw new \RuntimeException('Task not found.', 404);
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: Missing pm:write scope or project manage permission.', 403);
        }
        $ledger = new \Nexus\Pm\TimeAndUsageService(new \Nexus\Pm\GovernanceRepository($this->db));
        return ['time_entry' => $ledger->logTime($task, $user, $args)];
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolLogAgentUsage(array $args, array $user, ?string $traceId = null): array
    {
        $taskId = trim((string)($args['task_id'] ?? ''));
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            throw new \RuntimeException('Task not found.', 404);
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: Missing pm:write scope or project manage permission.', 403);
        }
        if (!isset($args['model_name']) && isset($args['model'])) {
            $args['model_name'] = (string)$args['model'];
        }
        $agentId = !empty($user['is_agent']) ? (string)$user['id'] : trim((string)($args['agent_id'] ?? $user['id']));
        unset($args['agent_id']);
        $ledger = new \Nexus\Pm\TimeAndUsageService(new \Nexus\Pm\GovernanceRepository($this->db));
        return ['usage' => $ledger->logAgentUsage($task, $agentId, $args, $traceId)];
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolRequestApproval(array $args, array $user): array
    {
        $projectId = trim((string)($args['project_id'] ?? ''));
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: Missing pm:write scope or project manage permission.', 403);
        }
        $taskId = trim((string)($args['task_id'] ?? ''));
        $task = ['id' => ''];
        if ($taskId !== '') {
            $foundTask = $this->taskRepo->findById($taskId);
            if ($foundTask === null || (string)($foundTask['project_id'] ?? '') !== $projectId) {
                throw new \RuntimeException('Task not found.', 404);
            }
            $task = $foundTask;
        }
        $approvalSvc = new \Nexus\Pm\ApprovalService(
            new \Nexus\Pm\GovernanceRepository($this->db),
            $this->taskRepo,
            $this->projectRepo,
            new NotificationService($this->collabRepo)
        );
        $actionType = trim((string)($args['action_type'] ?? ''));
        $summary = trim((string)($args['summary'] ?? ''));
        $proposal = is_array($args['proposal'] ?? null) ? $args['proposal'] : [];
        return ['approval' => $approvalSvc->requestApproval($project, $task, $user, $actionType, $summary, $proposal)];
    }

    /**
     * @param array<string, mixed> $args
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    private function toolListSprints(array $args, array $user): array
    {
        $projectId = trim((string)($args['project_id'] ?? ''));
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            throw new \RuntimeException('Project not found.', 404);
        }
        $m = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $m)) {
            throw new \RuntimeException('Forbidden: No project access.', 403);
        }
        $sprintRepo = new \Nexus\Pm\SprintRepository($this->db);
        $sprints = $sprintRepo->listSprintsByProject($projectId);
        return ['sprints' => $sprints, 'total' => count($sprints)];
    }

    /**
     * @param array<string, mixed> $user
     */
    private function handleResourcesList(mixed $id, array $user, Request $request): Response
    {
        $resources = [
            [
                'uri' => 'nexus://projects',
                'name' => 'Accessible PM Projects',
                'mimeType' => 'application/json',
            ],
        ];
        foreach ($this->toolListProjects($user)['projects'] as $p) {
            $resources[] = [
                'uri' => 'nexus://projects/' . $p['id'] . '/ready-tasks',
                'name' => $p['project_key'] . ' Ready Tasks Queue',
                'mimeType' => 'application/json',
            ];
        }
        return $this->rpcResult($id, ['resources' => $resources], $request->getTraceId());
    }

    /**
     * @param array<string, mixed> $params
     * @param array<string, mixed> $user
     */
    private function handleResourcesRead(mixed $id, array $params, array $user, Request $request): Response
    {
        $uri = trim((string)($params['uri'] ?? ''));
        try {
            if ($uri === 'nexus://projects') {
                $data = $this->toolListProjects($user);
            } elseif (preg_match('#^nexus://projects/([^/]+)/ready-tasks$#', $uri, $m)) {
                $data = $this->toolListReadyTasks(['project_id' => $m[1]], $user);
            } elseif (preg_match('#^nexus://tasks/([^/]+)/context$#', $uri, $m)) {
                $data = $this->toolGetTaskContext(['task_id' => $m[1]], $user);
            } else {
                return $this->rpcError($id, -32602, "Unknown resource URI: '{$uri}'.", $request->getTraceId());
            }

            return $this->rpcResult($id, [
                'contents' => [[
                    'uri' => $uri,
                    'mimeType' => 'application/json',
                    'text' => (string)json_encode($data, JSON_UNESCAPED_SLASHES),
                ]],
            ], $request->getTraceId());
        } catch (Throwable $e) {
            $code = (int)$e->getCode() === 403 ? -32003 : -32000;
            return $this->rpcError($id, $code, $e->getMessage(), $request->getTraceId());
        }
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function getToolDefinitions(): array
    {
        return [
            ['name' => 'pm_list_projects', 'description' => 'List PM project workspaces accessible to the authenticated principal.', 'inputSchema' => ['type' => 'object', 'properties' => (object)[]]],
            ['name' => 'pm_list_ready_tasks', 'description' => 'List unblocked, unleased ready tasks in a project sorted by priority.', 'inputSchema' => ['type' => 'object', 'required' => ['project_id'], 'properties' => ['project_id' => ['type' => 'string'], 'limit' => ['type' => 'integer']]]],
            ['name' => 'pm_get_task_context', 'description' => 'Fetch a single-call nexus.pm.context.v1 Context Pack for a task.', 'inputSchema' => ['type' => 'object', 'required' => ['task_id'], 'properties' => ['task_id' => ['type' => 'string']]]],
            ['name' => 'pm_claim_task', 'description' => 'Atomically acquire an exclusive lease on a task.', 'inputSchema' => ['type' => 'object', 'required' => ['task_id'], 'properties' => ['task_id' => ['type' => 'string'], 'lease_seconds' => ['type' => 'integer']]]],
            ['name' => 'pm_release_task', 'description' => 'Release an active task lease with an optional structured handoff summary.', 'inputSchema' => ['type' => 'object', 'required' => ['task_id'], 'properties' => ['task_id' => ['type' => 'string'], 'summary' => ['type' => 'string'], 'next_steps' => ['type' => 'string']]]],
            ['name' => 'pm_create_task', 'description' => 'Create a new work item inside a project.', 'inputSchema' => ['type' => 'object', 'required' => ['project_id', 'title'], 'properties' => ['project_id' => ['type' => 'string'], 'title' => ['type' => 'string'], 'description' => ['type' => 'string'], 'acceptance_criteria' => ['type' => 'string'], 'status_slug' => ['type' => 'string'], 'priority' => ['type' => 'string'], 'item_type' => ['type' => 'string'], 'story_points' => ['type' => 'integer'], 'due_date' => ['type' => 'string'], 'labels' => ['type' => 'array', 'items' => ['type' => 'string']], 'assignee_id' => ['type' => 'string'], 'parent_id' => ['type' => 'string'], 'sprint_id' => ['type' => 'string'], 'git_branch' => ['type' => 'string']]]],
            ['name' => 'pm_update_task', 'description' => 'Update a work item status, priority, or fields.', 'inputSchema' => ['type' => 'object', 'required' => ['task_id'], 'properties' => ['task_id' => ['type' => 'string'], 'title' => ['type' => 'string'], 'description' => ['type' => 'string'], 'acceptance_criteria' => ['type' => 'string'], 'status_slug' => ['type' => 'string'], 'priority' => ['type' => 'string'], 'item_type' => ['type' => 'string'], 'story_points' => ['type' => 'integer'], 'due_date' => ['type' => 'string'], 'labels' => ['type' => 'array', 'items' => ['type' => 'string']], 'assignee_id' => ['type' => 'string'], 'parent_id' => ['type' => 'string'], 'sprint_id' => ['type' => 'string'], 'git_branch' => ['type' => 'string'], 'version' => ['type' => 'integer']]]],
            ['name' => 'pm_post_comment', 'description' => 'Post an XSS-safe Markdown comment with @mentions on a task.', 'inputSchema' => ['type' => 'object', 'required' => ['task_id', 'body'], 'properties' => ['task_id' => ['type' => 'string'], 'body' => ['type' => 'string']]]],
            ['name' => 'pm_log_time', 'description' => 'Log billable or non-billable time minutes against a task.', 'inputSchema' => ['type' => 'object', 'required' => ['task_id', 'minutes'], 'properties' => ['task_id' => ['type' => 'string'], 'minutes' => ['type' => 'integer'], 'billable' => ['type' => 'boolean'], 'note' => ['type' => 'string']]]],
            ['name' => 'pm_log_agent_usage', 'description' => 'Record AI agent LLM token consumption and USD cost on a task.', 'inputSchema' => ['type' => 'object', 'required' => ['task_id', 'model'], 'properties' => ['task_id' => ['type' => 'string'], 'model' => ['type' => 'string'], 'prompt_tokens' => ['type' => 'integer'], 'completion_tokens' => ['type' => 'integer'], 'cost_usd' => ['type' => 'number']]]],
            ['name' => 'pm_request_approval', 'description' => 'Submit a Human-in-the-Loop (HITL) approval gate request for a project.', 'inputSchema' => ['type' => 'object', 'required' => ['project_id', 'action_type', 'summary'], 'properties' => ['project_id' => ['type' => 'string'], 'task_id' => ['type' => 'string'], 'action_type' => ['type' => 'string'], 'summary' => ['type' => 'string']]]],
            ['name' => 'pm_list_sprints', 'description' => 'List sprints and their status/dates for a project.', 'inputSchema' => ['type' => 'object', 'required' => ['project_id'], 'properties' => ['project_id' => ['type' => 'string']]]],
        ];
    }

    /**
     * @param array<string, mixed> $result
     */
    private function rpcResult(mixed $id, array $result, string $traceId): Response
    {
        return new Response(
            (string)json_encode(['jsonrpc' => '2.0', 'id' => $id, 'result' => $result], JSON_UNESCAPED_SLASHES),
            200,
            ['Content-Type' => 'application/json; charset=utf-8', 'X-Trace-Id' => $traceId]
        );
    }

    private function rpcError(mixed $id, int $code, string $message, string $traceId): Response
    {
        return new Response(
            (string)json_encode([
                'jsonrpc' => '2.0',
                'id' => $id,
                'error' => ['code' => $code, 'message' => $message],
            ], JSON_UNESCAPED_SLASHES),
            200,
            ['Content-Type' => 'application/json; charset=utf-8', 'X-Trace-Id' => $traceId]
        );
    }
}
