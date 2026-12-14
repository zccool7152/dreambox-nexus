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
use Nexus\Git\GitMirrorService;
use Nexus\Git\GitRepositoryStore;
use Nexus\Git\GitUrlValidator;
use Nexus\Git\Providers\GitHubProvider;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\Security\Validator;
use Nexus\View\View;
use RuntimeException;

/**
 * Nexus PM (Sprint 2): Work Items, Dependencies, Idempotency & Kanban Board Controller
 */
class TaskController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private DependencyGraphService $depGraph;
    private ProjectPolicy $policy;
    private Auth $auth;
    private ?Database $db;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;
    private ActivityService $activity;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        Auth $auth,
        RoleManager $roleMgr,
        ?Database $db,
        View $view,
        Csrf $csrf,
        Session $session,
        ?AuditLogger $audit = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->depGraph = new DependencyGraphService($taskRepo);
        $this->policy = new ProjectPolicy($roleMgr);
        $this->auth = $auth;
        $this->db = $db;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit ?? new AuditLogger($db);
        $this->activity = new ActivityService(null, $db);
    }

    /**
     * GET /projects/{projectId}/board — Render Kanban Board & List View UI.
     */
    public function boardPage(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login/?next=' . rawurlencode($appBase . '/projects/' . $projectId . '/board'));
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project board.', [], 403, [], $request->getTraceId());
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

        $statuses = $this->projectRepo->getWorkflowStatuses($projectId);
        $hasVettingCol = false;
        foreach ($statuses as $st) {
            if (($st['slug'] ?? '') === 'vetting') {
                $hasVettingCol = true;
                break;
            }
        }
        if (!$hasVettingCol) {
            array_unshift($statuses, [
                'slug' => 'vetting',
                'name' => 'Vetting Queue',
                'category' => 'vetting',
                'color' => '#d97706',
                'position' => -1,
                'is_default' => 0,
                'is_locked_vetting' => true,
            ]);
        }
        $members = $this->projectRepo->getMembers($projectId);
        $assignees = ActivityService::resolveProjectAssignees($this->projectRepo, $this->db, $projectId);
        $sprints = (new SprintRepository($this->db))->listSprintsByProject($projectId);
        $list = $this->taskRepo->listByProject($projectId, [], 500, 0);
        $tasks = $list['tasks'];
        $blockMap = $this->depGraph->computeProjectBlockMap($projectId, $tasks);
        $agentRepo = new AgentRepository($this->db);
        $activeLeases = [];
        foreach ($agentRepo->listActiveLeases($projectId) as $lease) {
            $activeLeases[(string)$lease['task_id']] = $lease;
        }

        foreach ($tasks as &$t) {
            $tid = (string)$t['id'];
            $b = $blockMap[$tid] ?? ['is_blocked' => false, 'open_blockers' => []];
            $t['is_blocked'] = $b['is_blocked'];
            $t['open_blockers'] = $b['open_blockers'];
            $t['active_lease'] = $activeLeases[$tid] ?? null;
        }
        unset($t);

        $linkedGitRepo = $this->resolveLinkedGitRepo($project, $user);

        $html = $this->view->render('pm.board', [
            'user' => $user,
            'currentUser' => $user,
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'project' => $project,
            'linkedGitRepo' => $linkedGitRepo,
            'statuses' => $statuses,
            'members' => $members,
            'assignees' => $assignees,
            'sprints' => $sprints,
            'tasks' => $tasks,
            'canManage' => $this->policy->canManageTasks($user, $project, $membership),
            'canVet' => $this->policy->canVetTasks($user, $project, $membership),
            'wsActive' => '/projects',
        ]);

        return Response::html($html);
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/tasks — List & filter work items.
     */
    public function index(Request $request, string $projectId): Response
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
            return Response::error('Forbidden: You do not have access to this project.', [], 403, [], $request->getTraceId());
        }

        $filters = [
            'status' => $request->getString('status', ''),
            'priority' => $request->getString('priority', ''),
            'item_type' => $request->getString('item_type', ''),
            'assignee_id' => $request->getString('assignee_id', ''),
            'label' => $request->getString('label', ''),
            'q' => $request->getString('q', ''),
        ];
        if ($request->has('parent_id')) {
            $filters['parent_id'] = $request->getString('parent_id', '');
        }
        if ($request->has('sprint_id')) {
            $filters['sprint_id'] = $request->getString('sprint_id', '');
        }
        if ($request->has('milestone_id')) {
            $filters['milestone_id'] = $request->getString('milestone_id', '');
        }

        $limit = $request->getInt('limit', 100);
        $offset = $request->getInt('offset', 0);

        $result = $this->taskRepo->listByProject($projectId, $filters, $limit, $offset);
        $blockMap = $this->depGraph->computeProjectBlockMap($projectId, $result['tasks']);
        foreach ($result['tasks'] as &$t) {
            $b = $blockMap[(string)$t['id']] ?? ['is_blocked' => false, 'open_blockers' => []];
            $t['is_blocked'] = $b['is_blocked'];
            $t['open_blockers'] = $b['open_blockers'];
        }
        unset($t);

        return Response::json(
            $result,
            'Work items retrieved successfully.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/tasks — Create work item with Idempotency-Key support.
     */
    public function store(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $idemReplay = $this->checkIdempotency($request, (string)$user['id'], $payload, $idemKey, $reqHash);
        if ($idemReplay !== null) {
            return $idemReplay;
        }

        $title = trim((string)($payload['title'] ?? ''));
        $itemType = strtolower(trim((string)($payload['item_type'] ?? 'task')));
        $priority = strtolower(trim((string)($payload['priority'] ?? 'medium')));
        $assigneeType = strtolower(trim((string)($payload['assignee_type'] ?? 'human')));

        $validator = Validator::make(
            [
                'title' => $title,
                'item_type' => $itemType,
                'priority' => $priority,
                'assignee_type' => $assigneeType,
            ],
            [
                'title' => 'required|string|min:2|max:255',
                'item_type' => 'required|in:epic,story,task,bug,subtask',
                'priority' => 'required|in:critical,high,medium,low',
                'assignee_type' => 'required|in:human,agent',
            ]
        );
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        $validSlugs = array_map(static fn(array $s): string => (string)$s['slug'], $this->projectRepo->getWorkflowStatuses($projectId));
        $statusSlug = strtolower(trim((string)($payload['status_slug'] ?? 'todo')));
        if ($validSlugs !== [] && !in_array($statusSlug, $validSlugs, true)) {
            return Response::error(
                'Validation failed.',
                ['status_slug' => ['Invalid workflow status for this project.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $refErr = $this->validateTaskReferences($projectId, $payload, $request->getTraceId());
        if ($refErr !== null) {
            return $refErr;
        }

        try {
            $task = $this->taskRepo->create($projectId, (string)$project['project_key'], array_merge($payload, [
                'title' => $title,
                'item_type' => $itemType,
                'priority' => $priority,
                'status_slug' => $statusSlug,
                'assignee_type' => $assigneeType,
            ]), (string)$user['id']);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['task' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_TASK_CREATE', 'pm_tasks', (string)$task['id'], null, [
            'project_id' => $projectId,
            'task_key' => $task['task_key'],
            'title' => $task['title'],
            'status_slug' => $task['status_slug'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        $this->activity->record(
            $projectId,
            (string)$task['id'],
            $user,
            'task.created',
            'Created ' . (string)$task['task_key'] . ': ' . (string)$task['title'],
            ['task_key' => $task['task_key'], 'status_slug' => $task['status_slug'], 'priority' => $task['priority']]
        );

        $response = Response::json(
            ['task' => $task],
            'Work item created.',
            201,
            ['ETag' => '"v' . (int)$task['version'] . '"'],
            $request->getTraceId()
        );

        $this->storeIdempotency($idemKey, (string)$user['id'], $request, $reqHash, $response);
        return $response;
    }

    /**
     * GET /api/v1/pm/tasks/{id} — Retrieve task, subtasks, and dependency edges.
     */
    public function show(Request $request, string $id): Response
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
            return Response::error('Forbidden: You do not have access to this work item.', [], 403, [], $request->getTraceId());
        }

        $subtasks = $this->taskRepo->findChildren($id);
        $deps = $this->taskRepo->getTaskDependencies((string)$project['id'], $id);
        $linkedGitRepo = $this->resolveLinkedGitRepo($project, $user);

        return Response::json(
            [
                'task' => $task,
                'subtasks' => $subtasks,
                'dependencies' => $deps,
                'linked_git_repo' => $linkedGitRepo,
            ],
            'Work item retrieved.',
            200,
            ['ETag' => '"v' . (int)$task['version'] . '"'],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/tasks/{id}/branch — Generate or link a Git branch for a ticket.
     */
    public function createBranch(Request $request, string $id): Response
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
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $linkedRepoId = trim((string)($project['git_repo_id'] ?? ''));
        if ($linkedRepoId === '') {
            return Response::error(
                'This project is not linked to a Git repository. Link a repository in Project Settings first.',
                ['git_repo_id' => ['No Git repository is tied to this project.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $isAdmin = $this->policy->isSystemAdmin($user);
        $gitStore = new GitRepositoryStore($this->db, null, $this->audit);
        $repo = $gitStore->getRepository($linkedRepoId, $user, $isAdmin);
        if ($repo === null) {
            return Response::error(
                'Linked Git repository was not found or you do not have access to it.',
                ['git_repo_id' => ['Linked repository is unavailable.']],
                404,
                [],
                $request->getTraceId()
            );
        }

        $payload = $request->getBody();
        $rawBranch = trim((string)($payload['branch_name'] ?? ''));
        if ($rawBranch === '') {
            $rawBranch = (string)$task['task_key'];
        }
        try {
            $safeBranch = GitUrlValidator::validateRef($rawBranch);
        } catch (InvalidArgumentException $e) {
            return Response::error(
                'Invalid branch name.',
                ['branch_name' => [$e->getMessage()]],
                422,
                [],
                $request->getTraceId()
            );
        }

        $rawBase = trim((string)($payload['base_branch'] ?? ''));
        if ($rawBase === '') {
            $rawBase = trim((string)($repo['default_branch'] ?? 'main'));
        }
        try {
            $safeBase = GitUrlValidator::validateRef($rawBase);
        } catch (InvalidArgumentException $e) {
            return Response::error(
                'Invalid base branch name.',
                ['base_branch' => [$e->getMessage()]],
                422,
                [],
                $request->getTraceId()
            );
        }

        $linkOnly = !empty($payload['link_only']);
        $created = false;
        $alreadyExists = false;
        $branchSha = '';
        $branchHtmlUrl = null;

        if (!$linkOnly) {
            $connection = null;
            $secret = null;
            $connId = trim((string)($repo['connection_id'] ?? ''));
            if ($connId !== '') {
                $connection = $gitStore->getConnection($connId, $user, $isAdmin);
                if ($connection !== null) {
                    $secret = $gitStore->getDecryptedSecret($connId, $user, $isAdmin);
                }
            }

            $provider = strtolower((string)($repo['provider'] ?? 'generic'));
            $remoteUrl = (string)($repo['remote_url'] ?? '');
            $mirrorPath = (string)($repo['mirror_path'] ?? '');
            $isGitHub = ($provider === 'github')
                || str_starts_with($mirrorPath, 'api://github/')
                || (preg_match('#^https?://(www\.)?github\.com/#i', $remoteUrl) === 1);

            try {
                if ($isGitHub) {
                    $gh = new GitHubProvider();
                    $res = $gh->createBranch($repo, $safeBranch, $safeBase, $connection, $secret);
                    $created = (bool)$res['created'];
                    $alreadyExists = (bool)$res['already_exists'];
                    $branchSha = (string)$res['sha'];
                    $branchHtmlUrl = $res['html_url'] ?? null;
                } else {
                    $mirror = new GitMirrorService(dirname(__DIR__, 2) . '/storage/app/private/git_mirrors');
                    if (!$mirror->canExecuteCli()) {
                        return Response::error(
                            'Remote branch push for non-GitHub hosts requires Git CLI (disabled in PHP-FPM). Use "Link Branch Name Only" or run: git checkout -b ' . $safeBranch,
                            [
                                'branch_name' => ['Git CLI is disabled in the web runtime for generic hosts.'],
                                'checkout_command' => ['git checkout -b ' . $safeBranch],
                            ],
                            422,
                            [],
                            $request->getTraceId()
                        );
                    }
                    $username = is_array($connection) ? ($connection['username'] ?? null) : null;
                    $res = $mirror->createRemoteBranch(
                        (string)$repo['id'],
                        $remoteUrl,
                        $safeBranch,
                        $safeBase,
                        is_string($username) ? $username : null,
                        $secret
                    );
                    $created = (bool)$res['created'];
                    $alreadyExists = (bool)$res['already_exists'];
                    $branchSha = (string)$res['sha'];
                    $branchHtmlUrl = $res['html_url'] ?? null;
                }
            } catch (InvalidArgumentException $e) {
                return Response::error($e->getMessage(), ['branch_name' => [$e->getMessage()]], 422, [], $request->getTraceId());
            } catch (RuntimeException $e) {
                return Response::error($e->getMessage(), ['git' => [$e->getMessage()]], 502, [], $request->getTraceId());
            }
        }

        $branchInfo = [
            'branch' => $safeBranch,
            'base_branch' => $safeBase,
            'sha' => $branchSha !== '' ? $branchSha : null,
            'repo_id' => (string)$repo['id'],
            'repo_name' => (string)($repo['name'] ?? ''),
            'provider' => (string)($repo['provider'] ?? 'generic'),
            'html_url' => $branchHtmlUrl,
            'linked_only' => $linkOnly,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ];

        $updatedTask = $this->taskRepo->update($id, [
            'git_branch' => $safeBranch,
            'git_branch_info' => $branchInfo,
        ]);

        $this->logAudit($request, $user, 'PM_TASK_BRANCH_CREATE', 'pm_tasks', $id, [
            'git_branch' => $task['git_branch'] ?? null,
        ], [
            'git_branch' => $safeBranch,
            'base_branch' => $safeBase,
            'repo_id' => (string)$repo['id'],
            'created' => $created,
            'already_exists' => $alreadyExists,
            'linked_only' => $linkOnly,
            'actor_type' => $this->resolveActorType($user),
        ]);

        $eventType = $linkOnly ? 'task.branch_linked' : ($created ? 'task.branch_created' : 'task.branch_linked');
        $activitySummary = ($linkOnly ? 'Linked' : ($created ? 'Created & linked' : 'Linked'))
            . " branch '{$safeBranch}' on " . (string)$task['task_key'];
        $this->activity->record(
            (string)$project['id'],
            $id,
            $user,
            $eventType,
            $activitySummary,
            [
                'task_key' => $task['task_key'],
                'branch' => $safeBranch,
                'base_branch' => $safeBase,
                'repo_name' => (string)($repo['name'] ?? ''),
            ]
        );

        $appBase = Request::getAppBase();
        $workspaceUrl = $appBase . '/git?repo=' . rawurlencode((string)$repo['id']) . '&ref=' . rawurlencode($safeBranch);
        $checkoutCmd = 'git fetch origin && git checkout ' . $safeBranch;
        if ($linkOnly) {
            $checkoutCmd = 'git checkout -b ' . $safeBranch;
        }

        $message = $linkOnly
            ? "Linked branch '{$safeBranch}' to {$task['task_key']}."
            : ($created
                ? "Branch '{$safeBranch}' created from '{$safeBase}' and linked to {$task['task_key']}."
                : "Branch '{$safeBranch}' already exists on remote and is now linked to {$task['task_key']}.");

        return Response::json(
            [
                'task' => $updatedTask,
                'branch' => $branchInfo,
                'created' => $created,
                'already_exists' => $alreadyExists,
                'linked_only' => $linkOnly,
                'checkout_command' => $checkoutCmd,
                'workspace_url' => $workspaceUrl,
            ],
            $message,
            $created ? 201 : 200,
            ['ETag' => '"v' . (int)$updatedTask['version'] . '"'],
            $request->getTraceId()
        );
    }

    /**
     * Resolve a safe summary of the Git repository tied to a PM project, if accessible.
     *
     * @param array<string, mixed> $project
     * @param array<string, mixed> $user
     * @return array<string, mixed>|null
     */
    private function resolveLinkedGitRepo(array $project, array $user): ?array
    {
        $repoId = trim((string)($project['git_repo_id'] ?? ''));
        if ($repoId === '') {
            return null;
        }
        $gitStore = new GitRepositoryStore($this->db, null, $this->audit);
        $repo = $gitStore->getRepository($repoId, $user, $this->policy->isSystemAdmin($user));
        if ($repo === null) {
            return null;
        }

        return [
            'id' => (string)$repo['id'],
            'name' => (string)($repo['name'] ?? ''),
            'provider' => (string)($repo['provider'] ?? 'generic'),
            'remote_url' => (string)($repo['remote_url'] ?? ''),
            'default_branch' => (string)($repo['default_branch'] ?? 'main'),
            'sync_status' => (string)($repo['sync_status'] ?? 'pending'),
        ];
    }

    /**
     * PATCH /api/v1/pm/tasks/{id} — Update work item with If-Match optimistic concurrency & Idempotency-Key.
     */
    public function update(Request $request, string $id): Response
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
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $idemReplay = $this->checkIdempotency($request, (string)$user['id'], $payload, $idemKey, $reqHash);
        if ($idemReplay !== null) {
            return $idemReplay;
        }

        $validationInput = [];
        $validationRules = [];
        if (array_key_exists('title', $payload)) {
            $payload['title'] = trim((string)$payload['title']);
            $validationInput['title'] = $payload['title'];
            $validationRules['title'] = 'required|string|min:2|max:255';
        }
        if (array_key_exists('item_type', $payload)) {
            $payload['item_type'] = strtolower(trim((string)$payload['item_type']));
            $validationInput['item_type'] = $payload['item_type'];
            $validationRules['item_type'] = 'required|in:epic,story,task,bug,subtask';
        }
        if (array_key_exists('priority', $payload)) {
            $payload['priority'] = strtolower(trim((string)$payload['priority']));
            $validationInput['priority'] = $payload['priority'];
            $validationRules['priority'] = 'required|in:critical,high,medium,low';
        }
        if (array_key_exists('assignee_type', $payload) && $payload['assignee_type'] !== null && $payload['assignee_type'] !== '') {
            $payload['assignee_type'] = strtolower(trim((string)$payload['assignee_type']));
            $validationInput['assignee_type'] = $payload['assignee_type'];
            $validationRules['assignee_type'] = 'required|in:human,agent';
        }
        if ($validationRules !== []) {
            $validator = Validator::make($validationInput, $validationRules);
            if ($validator->fails()) {
                return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
            }
        }

        if (array_key_exists('status_slug', $payload)) {
            $slug = strtolower(trim((string)$payload['status_slug']));
            $payload['status_slug'] = $slug;

            // Vetting Lock Guard: unvetted tickets cannot be moved out of the Vetting Queue via PATCH
            $isCurrentlyVetting = (($task['status_slug'] ?? '') === 'vetting')
                || (($task['metadata']['vetting_status'] ?? '') === 'pending');
            if ($isCurrentlyVetting && $slug !== 'vetting') {
                return Response::error(
                    'Work item is locked in the Vetting Queue and must be approved by an Admin or Project Owner before moving forward.',
                    ['status_slug' => ['Ticket requires vetting approval before moving forward.']],
                    409,
                    [],
                    $request->getTraceId()
                );
            }

            $validSlugs = array_map(static fn(array $s): string => (string)$s['slug'], $this->projectRepo->getWorkflowStatuses((string)$project['id']));
            if ($slug !== 'vetting' && $validSlugs !== [] && !in_array($slug, $validSlugs, true)) {
                return Response::error('Validation failed.', ['status_slug' => ['Invalid workflow status for this project.']], 422, [], $request->getTraceId());
            }
        }

        $refErr = $this->validateTaskReferences((string)$project['id'], $payload, $request->getTraceId());
        if ($refErr !== null) {
            return $refErr;
        }

        $expectedVersion = $this->extractExpectedVersion($request, $payload);

        try {
            $updated = $this->taskRepo->update($id, $payload, $expectedVersion);
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [404, 409], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), $code === 409 ? ['version' => [$e->getMessage()]] : [], $code, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['task' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_TASK_UPDATE', 'pm_tasks', $id, [
            'status_slug' => $task['status_slug'],
            'priority' => $task['priority'],
            'assignee_id' => $task['assignee_id'],
            'version' => $task['version'],
        ], [
            'status_slug' => $updated['status_slug'],
            'priority' => $updated['priority'],
            'assignee_id' => $updated['assignee_id'],
            'version' => $updated['version'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        $diff = ActivityService::diffTaskChanges($task, $updated);
        $this->activity->record(
            (string)$project['id'],
            $id,
            $user,
            'task.updated',
            'Updated ' . (string)$updated['task_key'] . ': ' . $diff['summary'],
            ['task_key' => $updated['task_key'], 'changes' => $diff['changes'], 'version' => $updated['version']]
        );

        $response = Response::json(
            ['task' => $updated],
            'Work item updated.',
            200,
            ['ETag' => '"v' . (int)$updated['version'] . '"'],
            $request->getTraceId()
        );

        $this->storeIdempotency($idemKey, (string)$user['id'], $request, $reqHash, $response);
        return $response;
    }

    /**
     * DELETE /api/v1/pm/tasks/{id} — Soft-delete a work item.
     */
    public function destroy(Request $request, string $id): Response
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
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $this->taskRepo->softDelete($id);

        $this->logAudit($request, $user, 'PM_TASK_DELETE', 'pm_tasks', $id, [
            'task_key' => $task['task_key'],
            'status_slug' => $task['status_slug'],
        ], [
            'deleted' => true,
            'actor_type' => $this->resolveActorType($user),
        ]);

        $this->activity->record(
            (string)$project['id'],
            $id,
            $user,
            'task.deleted',
            'Deleted ' . (string)$task['task_key'] . ': ' . (string)$task['title'],
            ['task_key' => $task['task_key']]
        );

        return Response::json(['id' => $id, 'deleted' => true], 'Work item soft-deleted.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/tasks/{id}/dependencies — Add dependency edge with DFS cycle detection.
     */
    public function addDependency(Request $request, string $id): Response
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

        $projectId = (string)$task['project_id'];
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $targetId = trim((string)($payload['target_task_id'] ?? ''));
        $direction = strtolower(trim((string)($payload['direction'] ?? 'blocks')));

        $validator = Validator::make(
            ['target_task_id' => $targetId, 'direction' => $direction],
            ['target_task_id' => 'required|string|min:2|max:64', 'direction' => 'required|in:blocks,blocked_by']
        );
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        if ($targetId === $id) {
            return Response::error(
                'A work item cannot depend on itself.',
                ['target_task_id' => ['A work item cannot depend on itself.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $targetTask = $this->taskRepo->findById($targetId);
        if ($targetTask === null || ($targetTask['project_id'] ?? '') !== $projectId) {
            return Response::error('Target work item not found in this project.', ['target_task_id' => ['Target work item not found in this project.']], 404, [], $request->getTraceId());
        }

        $blockerId = $direction === 'blocks' ? $id : $targetId;
        $blockedId = $direction === 'blocks' ? $targetId : $id;

        if ($this->depGraph->wouldCreateCycle($projectId, $blockerId, $blockedId)) {
            return Response::error(
                'Circular dependency detected: adding this edge would create a cycle in the task graph.',
                ['dependency' => ['Circular dependency detected.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        try {
            $dep = $this->taskRepo->addDependency($projectId, $blockerId, $blockedId, (string)$user['id']);
        } catch (RuntimeException $e) {
            $code = $e->getCode() === 409 ? 409 : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_TASK_DEP_ADD', 'pm_task_dependencies', (string)$dep['id'], null, [
            'blocker_task_id' => $blockerId,
            'blocked_task_id' => $blockedId,
            'actor_type' => $this->resolveActorType($user),
        ]);

        $this->activity->record(
            $projectId,
            $id,
            $user,
            'task.dependency_added',
            'Linked dependency on ' . (string)$task['task_key'] . ' (' . $direction . ' ' . (string)$targetTask['task_key'] . ')',
            ['blocker_task_id' => $blockerId, 'blocked_task_id' => $blockedId, 'target_task_key' => $targetTask['task_key']]
        );

        return Response::json(['dependency' => $dep], 'Dependency edge created.', 201, [], $request->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/tasks/{id}/dependencies/{depId} — Remove dependency edge.
     */
    public function removeDependency(Request $request, string $id, string $depId): Response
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

        $projectId = (string)$task['project_id'];
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $removed = $this->taskRepo->removeDependency($projectId, $depId);
        if (!$removed) {
            return Response::error('Dependency edge not found.', [], 404, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_TASK_DEP_REMOVE', 'pm_task_dependencies', $depId, null, [
            'task_id' => $id,
            'removed' => true,
            'actor_type' => $this->resolveActorType($user),
        ]);

        $this->activity->record(
            $projectId,
            $id,
            $user,
            'task.dependency_removed',
            'Removed dependency edge from ' . (string)$task['task_key'],
            ['dependency_id' => $depId]
        );

        return Response::json(['id' => $depId, 'removed' => true], 'Dependency edge removed.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/tasks/bulk — Bulk transition/update tasks.
     */
    public function bulkUpdate(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $taskIds = is_array($payload['task_ids'] ?? null) ? $payload['task_ids'] : [];
        $changes = is_array($payload['changes'] ?? null) ? $payload['changes'] : [];

        if ($taskIds === [] || $changes === []) {
            return Response::error('Validation failed.', ['task_ids' => ['task_ids and changes arrays are required.']], 422, [], $request->getTraceId());
        }

        // Restrict bulk changes to safe allowlisted fields
        $allowedChanges = array_intersect_key($changes, array_flip(['status_slug', 'priority', 'assignee_id', 'assignee_type', 'sprint_id', 'milestone_id']));
        if ($allowedChanges === []) {
            return Response::error('Validation failed.', ['changes' => ['No valid bulk update fields provided.']], 422, [], $request->getTraceId());
        }

        if (isset($allowedChanges['status_slug'])) {
            $validSlugs = array_map(static fn(array $s): string => (string)$s['slug'], $this->projectRepo->getWorkflowStatuses($projectId));
            if ($validSlugs !== [] && !in_array(strtolower(trim((string)$allowedChanges['status_slug'])), $validSlugs, true)) {
                return Response::error('Validation failed.', ['status_slug' => ['Invalid workflow status for this project.']], 422, [], $request->getTraceId());
            }
        }

        $refErr = $this->validateTaskReferences($projectId, $allowedChanges, $request->getTraceId());
        if ($refErr !== null) {
            return $refErr;
        }

        $updated = [];
        $failed = [];
        foreach (array_slice($taskIds, 0, 100) as $tid) {
            $tid = trim((string)$tid);
            $existing = $this->taskRepo->findById($tid);
            if ($existing === null || ($existing['project_id'] ?? '') !== $projectId) {
                $failed[] = ['id' => $tid, 'error' => 'Not found in project'];
                continue;
            }
            try {
                $updated[] = $this->taskRepo->update($tid, $allowedChanges);
            } catch (\Throwable $e) {
                $failed[] = ['id' => $tid, 'error' => $e->getMessage()];
            }
        }

        $this->logAudit($request, $user, 'PM_TASK_BULK_UPDATE', 'pm_tasks', $projectId, null, [
            'updated_count' => count($updated),
            'failed_count' => count($failed),
            'changes' => $allowedChanges,
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(
            [
                'updated' => $updated,
                'failed' => $failed,
                'updated_count' => count($updated),
                'failed_count' => count($failed),
            ],
            'Bulk update processed.',
            200,
            [],
            $request->getTraceId()
        );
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
     * @param array<string, mixed> $payload
     */
    private function checkIdempotency(
        Request $request,
        string $userId,
        array $payload,
        ?string &$idemKey,
        ?string &$reqHash
    ): ?Response {
        $rawKey = trim((string)$request->getHeader('idempotency-key', ''));
        $idemKey = $rawKey !== '' ? substr($rawKey, 0, 128) : null;
        $reqHash = hash('sha256', $request->getMethod() . '|' . $request->getPath() . '|' . json_encode($payload, JSON_UNESCAPED_SLASHES));

        if ($idemKey === null) {
            return null;
        }

        $record = $this->taskRepo->getIdempotencyRecord($idemKey, $userId);
        if ($record === null) {
            return null;
        }

        if (!hash_equals((string)$record['request_hash'], $reqHash)) {
            return Response::error(
                'Idempotency-Key reused with a different request payload.',
                ['idempotency_key' => ['Request payload does not match the original request for this Idempotency-Key.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        return new Response(
            (string)$record['response_body'],
            (int)$record['status_code'],
            [
                'Content-Type' => 'application/json; charset=utf-8',
                'X-Idempotency-Replayed' => 'true',
                'X-Trace-Id' => $request->getTraceId(),
            ]
        );
    }

    private function storeIdempotency(?string $idemKey, string $userId, Request $request, ?string $reqHash, Response $response): void
    {
        if ($idemKey === null || $reqHash === null) {
            return;
        }
        $this->taskRepo->saveIdempotencyRecord(
            $idemKey,
            $userId,
            $request->getMethod(),
            $request->getPath(),
            $reqHash,
            $response->getStatusCode(),
            $response->getBody()
        );
    }

    /**
     * GET /projects/issues — Authenticated Issue Intake & Privacy-Preserving Progress Tracker UI.
     */
    public function issuesPage(Request $request): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login/?next=' . rawurlencode($appBase . '/projects/issues'));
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

        $intakeProjects = $this->listIntakeProjects($user);
        $myIssues = $this->buildRedactedReporterIssues((string)$user['id'], $intakeProjects);

        $html = $this->view->render('pm.issues', [
            'user' => $user,
            'currentUser' => $user,
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'intakeProjects' => $intakeProjects,
            'myIssues' => $myIssues,
            'wsActive' => '/projects/issues',
        ]);

        return Response::html($html);
    }

    /**
     * GET /api/v1/pm/issues/mine — List authenticated reporter's own submitted issues (general status ONLY).
     */
    public function myIssues(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (!$this->policy->canReportIssues($user)) {
            return Response::error('Forbidden: Authenticated human account required.', [], 403, [], $request->getTraceId());
        }

        $projects = $this->listIntakeProjects($user);
        $issues = $this->buildRedactedReporterIssues((string)$user['id'], $projects);

        return Response::json(
            ['issues' => $issues, 'total' => count($issues)],
            'Reported issues retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/issues — Authenticated Issue Intake (non-admins enter locked Vetting Queue).
     */
    public function reportIssue(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $csrfErr = $this->verifySessionCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }
        if (!$this->policy->canReportIssues($user)) {
            return Response::error('Forbidden: Authenticated human account required to report issues.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $projectId = trim((string)($payload['project_id'] ?? ''));
        $title = trim((string)($payload['title'] ?? ''));
        $description = trim((string)($payload['description'] ?? ''));
        $itemType = strtolower(trim((string)($payload['item_type'] ?? 'bug')));
        $priority = strtolower(trim((string)($payload['priority'] ?? 'medium')));

        $validator = Validator::make(
            [
                'project_id' => $projectId,
                'title' => $title,
                'item_type' => $itemType,
                'priority' => $priority,
            ],
            [
                'project_id' => 'required|string|min:2|max:80',
                'title' => 'required|string|min:3|max:255',
                'item_type' => 'required|in:bug,task,story',
                'priority' => 'required|in:critical,high,medium,low',
            ]
        );
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null || ($project['status'] ?? 'active') === 'archived') {
            return Response::error('Target project not found or archived.', ['project_id' => ['Invalid project.']], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        $isApprover = $this->policy->canVetTasks($user, $project, $membership);

        // All Issue Intake submissions enter the locked Vetting Queue by default;
        // Admins/Owners may explicitly pass bypass_vetting=true to skip vetting.
        $targetSlug = ($isApprover && !empty($payload['bypass_vetting']) && empty($payload['force_vetting'])) ? 'todo' : 'vetting';
        $vettingStatus = $targetSlug === 'vetting' ? 'pending' : 'approved';

        try {
            $task = $this->taskRepo->create($projectId, (string)$project['project_key'], [
                'title' => $title,
                'description' => $description !== '' ? $description : null,
                'item_type' => $itemType,
                'priority' => $priority,
                'status_slug' => $targetSlug,
                'assignee_type' => 'human',
                'labels' => $targetSlug === 'vetting' ? ['intake', 'needs-vetting'] : ['intake'],
                'metadata' => [
                    'vetting_status' => $vettingStatus,
                    'submitted_via' => 'issue_intake',
                    'submitted_by_non_admin' => !$isApprover,
                ],
            ], (string)$user['id']);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['issue' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_ISSUE_REPORTED', 'pm_tasks', (string)$task['id'], null, [
            'project_id' => $projectId,
            'task_key' => $task['task_key'],
            'status_slug' => $targetSlug,
            'vetting_status' => $vettingStatus,
        ]);

        $this->activity->record(
            $projectId,
            (string)$task['id'],
            $user,
            'issue.reported',
            'Reported issue ' . (string)$task['task_key'] . ($targetSlug === 'vetting' ? ' (locked in Vetting Queue)' : ''),
            ['task_key' => $task['task_key'], 'vetting_status' => $vettingStatus]
        );

        // Notify project owner when an issue lands in Vetting Queue
        if ($targetSlug === 'vetting' && !empty($project['owner_id']) && (string)$project['owner_id'] !== (string)$user['id']) {
            try {
                $notif = new NotificationService(new CollaborationRepository($this->db));
                $notif->notify(
                    (string)$project['owner_id'],
                    'human',
                    $projectId,
                    (string)$task['id'],
                    'issue_vetting_needed',
                    'Vetting Required: ' . (string)$task['task_key'],
                    (string)$task['title'],
                    (string)$user['id'],
                    'human'
                );
            } catch (\Throwable) {
            }
        }

        $redacted = $this->redactIssueForReporter($task, (string)$project['name']);

        return Response::json(
            ['issue' => $redacted],
            $targetSlug === 'vetting'
                ? 'Issue submitted to the Vetting Queue. You can track its general status here.'
                : 'Issue created and queued.',
            201,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/tasks/{id}/vet — Admin/Project Owner approves or declines a locked Vetting Queue ticket.
     */
    public function vetTask(Request $request, string $id): Response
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
        if (!$this->policy->canVetTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Only System Admins or Project Owners/Admins can vet tickets.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $decision = strtolower(trim((string)($payload['decision'] ?? '')));
        if (!in_array($decision, ['approve', 'decline'], true)) {
            return Response::error('Validation failed.', ['decision' => ['Decision must be approve or decline.']], 422, [], $request->getTraceId());
        }

        $note = trim((string)($payload['note'] ?? ''));
        $meta = (array)($task['metadata'] ?? []);
        $labels = array_values(array_filter(
            (array)($task['labels'] ?? []),
            static fn(string $l): bool => $l !== 'needs-vetting'
        ));

        if ($decision === 'approve') {
            $targetStatus = strtolower(trim((string)($payload['target_status'] ?? 'todo')));
            $validSlugs = array_map(static fn(array $s): string => (string)$s['slug'], $this->projectRepo->getWorkflowStatuses((string)$project['id']));
            if ($targetStatus === 'vetting' || ($validSlugs !== [] && !in_array($targetStatus, $validSlugs, true))) {
                $targetStatus = in_array('todo', $validSlugs, true) ? 'todo' : ($validSlugs[0] ?? 'todo');
            }

            $meta['vetting_status'] = 'approved';
            $meta['vetted_by'] = (string)$user['id'];
            $meta['vetted_at'] = gmdate('Y-m-d H:i:s');
            if ($note !== '') {
                $meta['vetting_note'] = mb_substr($note, 0, 240);
            }

            $updated = $this->taskRepo->update($id, [
                'status_slug' => $targetStatus,
                'labels' => $labels,
                'metadata' => $meta,
            ], (int)$task['version'], true);

            $this->logAudit($request, $user, 'PM_TASK_VET_APPROVE', 'pm_tasks', $id, ['status_slug' => $task['status_slug']], [
                'status_slug' => $updated['status_slug'],
                'vetting_status' => 'approved',
            ]);

            $this->activity->record(
                (string)$project['id'],
                $id,
                $user,
                'task.vetted',
                'Approved ' . (string)$updated['task_key'] . ' from Vetting Queue into ' . $targetStatus,
                ['decision' => 'approve', 'target_status' => $targetStatus]
            );

            $reporterId = trim((string)($task['reporter_id'] ?? ''));
            if ($reporterId !== '' && $reporterId !== (string)$user['id']) {
                try {
                    $notif = new NotificationService(new CollaborationRepository($this->db));
                    $notif->notify(
                        $reporterId,
                        'human',
                        (string)$project['id'],
                        $id,
                        'vetting.approved',
                        'Issue Approved: ' . (string)$updated['task_key'],
                        'Your reported issue "' . (string)$updated['title'] . '" was approved and queued for work.' . ($note !== '' ? ' Note: ' . $note : ''),
                        (string)$user['id'],
                        'human'
                    );
                } catch (\Throwable) {
                    // Non-fatal
                }
            }

            return Response::json(
                ['task' => $updated, 'decision' => 'approved'],
                'Ticket approved and unlocked onto the board.',
                200,
                ['ETag' => '"v' . (int)$updated['version'] . '"'],
                $request->getTraceId()
            );
        }

        // Decline: mark declined & keep out of active workflow
        $meta['vetting_status'] = 'declined';
        $meta['vetted_by'] = (string)$user['id'];
        $meta['vetted_at'] = gmdate('Y-m-d H:i:s');
        if ($note !== '') {
            $meta['vetting_note'] = mb_substr($note, 0, 240);
        }

        $updated = $this->taskRepo->update($id, [
            'status_slug' => 'declined',
            'labels' => $labels,
            'metadata' => $meta,
        ], (int)$task['version'], true);

        $this->logAudit($request, $user, 'PM_TASK_VET_DECLINE', 'pm_tasks', $id, ['status_slug' => $task['status_slug']], [
            'status_slug' => 'declined',
            'vetting_status' => 'declined',
        ]);

        $this->activity->record(
            (string)$project['id'],
            $id,
            $user,
            'task.vetted',
            'Declined ' . (string)$updated['task_key'] . ' during vetting',
            ['decision' => 'decline']
        );

        $reporterId = trim((string)($task['reporter_id'] ?? ''));
        if ($reporterId !== '' && $reporterId !== (string)$user['id']) {
            try {
                $notif = new NotificationService(new CollaborationRepository($this->db));
                $notif->notify(
                    $reporterId,
                    'human',
                    (string)$project['id'],
                    $id,
                    'vetting.declined',
                    'Issue Declined: ' . (string)$updated['task_key'],
                    'Your reported issue "' . (string)$updated['title'] . '" was declined during vetting.' . ($note !== '' ? ' Reason: ' . $note : ''),
                    (string)$user['id'],
                    'human'
                );
            } catch (\Throwable) {
                // Non-fatal
            }
        }

        return Response::json(
            ['task' => $updated, 'decision' => 'declined'],
            'Ticket declined and removed from Vetting Queue.',
            200,
            ['ETag' => '"v' . (int)$updated['version'] . '"'],
            $request->getTraceId()
        );
    }

    /**
     * Minimal safe list of active projects for authenticated issue intake (no private settings/rosters).
     * Private projects require either viewer access (canView) or explicit opt-in settings.allow_issue_intake.
     *
     * @param array<string, mixed> $user
     * @return array<int, array{id: string, project_key: string, name: string}>
     */
    private function listIntakeProjects(array $user): array
    {
        $all = $this->projectRepo->listAccessible(['id' => 'intake', 'roles' => ['Admin']], true, 'active');
        $userId = (string)($user['id'] ?? '');
        $out = [];
        foreach ($all as $p) {
            $pid = (string)($p['id'] ?? '');
            $membership = ($pid !== '' && $userId !== '') ? $this->projectRepo->getMember($pid, $userId) : null;
            $allowIntake = !empty($p['settings']['allow_issue_intake']);
            if (!$allowIntake && !$this->policy->canView($user, $p, $membership)) {
                continue;
            }
            $out[] = [
                'id' => $pid,
                'project_key' => (string)$p['project_key'],
                'name' => (string)$p['name'],
            ];
        }
        return $out;
    }

    /**
     * @param array<int, array{id: string, project_key: string, name: string}> $projects
     * @return array<int, array<string, mixed>>
     */
    private function buildRedactedReporterIssues(string $reporterId, array $projects): array
    {
        $nameMap = [];
        foreach ($projects as $p) {
            $nameMap[$p['id']] = $p['name'];
        }
        $rows = $this->taskRepo->listByReporter($reporterId, 100);
        $out = [];
        foreach ($rows as $t) {
            $pid = (string)($t['project_id'] ?? '');
            $out[] = $this->redactIssueForReporter($t, $nameMap[$pid] ?? 'Project');
        }
        return $out;
    }

    /**
     * Strict status-only projection for non-admin issue reporters (zero internal detail leakage).
     *
     * @param array<string, mixed> $task
     * @return array<string, mixed>
     */
    private function redactIssueForReporter(array $task, string $projectName): array
    {
        $slug = strtolower((string)($task['status_slug'] ?? 'vetting'));
        $vet = strtolower((string)($task['metadata']['vetting_status'] ?? ($slug === 'vetting' ? 'pending' : 'approved')));

        if ($vet === 'declined' || $slug === 'declined') {
            $pub = ['stage' => 'declined', 'label' => 'Declined', 'pct' => 0];
        } elseif ($slug === 'vetting' || $vet === 'pending') {
            $pub = ['stage' => 'vetting', 'label' => 'In Vetting', 'pct' => 15];
        } elseif (in_array($slug, ['backlog', 'todo'], true)) {
            $pub = ['stage' => 'queued', 'label' => 'Approved & Queued', 'pct' => 35];
        } elseif (in_array($slug, ['in_progress', 'blocked'], true)) {
            $pub = ['stage' => 'in_progress', 'label' => 'In Progress', 'pct' => 65];
        } elseif ($slug === 'in_review') {
            $pub = ['stage' => 'review', 'label' => 'In Review', 'pct' => 85];
        } elseif ($slug === 'done') {
            $pub = ['stage' => 'resolved', 'label' => 'Resolved', 'pct' => 100];
        } else {
            $pub = ['stage' => 'queued', 'label' => 'In Progress', 'pct' => 50];
        }

        return [
            'id' => (string)$task['id'],
            'task_key' => (string)$task['task_key'],
            'project_name' => $projectName,
            'title' => (string)$task['title'],
            'item_type' => (string)$task['item_type'],
            'priority' => (string)$task['priority'],
            'public_status' => $pub['label'],
            'public_stage' => $pub['stage'],
            'public_stage_pct' => $pub['pct'],
            'vetting_status' => $vet,
            'created_at' => (string)($task['created_at'] ?? ''),
            'updated_at' => (string)($task['updated_at'] ?? ''),
        ];
    }

    /**
     * Validate task cross-entity references (sprint_id, milestone_id) and git branch fields.
     *
     * @param array<string, mixed> $payload
     */
    private function validateTaskReferences(string $projectId, array $payload, string $traceId): ?Response
    {
        if (
            array_key_exists('git_branch_info', $payload)
            || (is_array($payload['metadata'] ?? null) && array_key_exists('git_branch_info', $payload['metadata']))
        ) {
            return Response::error(
                'Validation failed.',
                ['git_branch_info' => ['git_branch_info is server-managed and cannot be supplied by clients.']],
                422,
                [],
                $traceId
            );
        }

        $rawBranch = '';
        if (array_key_exists('git_branch', $payload)) {
            $rawBranch = trim((string)($payload['git_branch'] ?? ''));
        } elseif (is_array($payload['metadata'] ?? null) && array_key_exists('git_branch', $payload['metadata'])) {
            $rawBranch = trim((string)($payload['metadata']['git_branch'] ?? ''));
        }
        if ($rawBranch !== '') {
            try {
                \Nexus\Git\GitUrlValidator::validateRef($rawBranch);
            } catch (InvalidArgumentException $e) {
                return Response::error('Validation failed.', ['git_branch' => [$e->getMessage()]], 422, [], $traceId);
            }
        }

        $sprintId = array_key_exists('sprint_id', $payload) ? trim((string)($payload['sprint_id'] ?? '')) : '';
        if ($sprintId !== '' && $sprintId !== 'backlog') {
            $sprintRepo = new SprintRepository($this->db);
            $sprint = $sprintRepo->findSprintById($sprintId);
            if ($sprint === null || (string)($sprint['project_id'] ?? '') !== $projectId) {
                return Response::error('Validation failed.', ['sprint_id' => ['Sprint not found in this project.']], 422, [], $traceId);
            }
        }

        $milestoneId = array_key_exists('milestone_id', $payload) ? trim((string)($payload['milestone_id'] ?? '')) : '';
        if ($milestoneId !== '') {
            $sprintRepo = new SprintRepository($this->db);
            $milestone = $sprintRepo->findMilestoneById($milestoneId);
            if ($milestone === null || (string)($milestone['project_id'] ?? '') !== $projectId) {
                return Response::error('Validation failed.', ['milestone_id' => ['Milestone not found in this project.']], 422, [], $traceId);
            }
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
