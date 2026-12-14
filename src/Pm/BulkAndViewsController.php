<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Security\Csrf;
use Nexus\Security\Session;

/**
 * Nexus PM Power-User Speed & Direct Manipulation Controller
 *
 * Exposes:
 *  - Global Command Palette Search (GET /api/v1/pm/search?q=...)
 *  - Bulk Multi-Select Task Mutations (POST /api/v1/pm/projects/{projectId}/tasks/bulk)
 *  - Saved Filter Views CRUD (GET/POST/DELETE /api/v1/pm/projects/{projectId}/views)
 *  - Interactive Gantt Reschedule with Optional DAG Dependency Cascade
 *    (POST /api/v1/pm/projects/{projectId}/gantt/reschedule)
 */
class BulkAndViewsController
{
    private const MAX_BULK_ITEMS = 100;
    private const MAX_SEARCH_TASKS = 20;

    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private ActivityService $activity;
    private Auth $auth;
    private ProjectPolicy $policy;
    private ?Database $db;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;
    private string $storeDir;
    private bool $sqlTablesEnsured = false;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        Auth $auth,
        RoleManager $roleManager,
        ?Database $db,
        Csrf $csrf,
        Session $session,
        AuditLogger $audit,
        ?string $storeDir = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
        $this->activity = new ActivityService(new CollaborationRepository($db, $this->storeDir), $db);
        $this->auth = $auth;
        $this->policy = new ProjectPolicy($roleManager);
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    /**
     * GET /api/v1/pm/search?q=...&project_id=...
     * Global Command Palette search across accessible workspaces and tasks.
     */
    public function globalSearch(Request $req): Response
    {
        $user = $this->auth->user($req);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $req->getTraceId());
        }

        $q = strtolower(trim($req->getString('q', '')));
        $activeProjectId = trim($req->getString('project_id', ''));
        $appBase = Request::getAppBase();

        $accessible = $this->accessibleProjects($user);
        $matchingWorkspaces = [];
        $matchingTasks = [];
        $activeProject = null;

        foreach ($accessible as $proj) {
            $pid = (string)($proj['id'] ?? '');
            if ($pid === '') {
                continue;
            }
            $membership = $this->projectRepo->getMember($pid, (string)$user['id']);
            if (!$this->policy->canViewTasks($user, $proj, $membership)) {
                continue;
            }

            if ($activeProjectId !== '' && $pid === $activeProjectId) {
                $activeProject = $proj;
            }

            $pKey = (string)($proj['project_key'] ?? '');
            $pName = (string)($proj['name'] ?? '');
            $pDesc = (string)($proj['description'] ?? '');
            $pHaystack = strtolower($pKey . ' ' . $pName . ' ' . $pDesc);

            if ($q === '' || str_contains($pHaystack, $q)) {
                $matchingWorkspaces[] = [
                    'id' => $pid,
                    'project_key' => $pKey,
                    'name' => $pName,
                    'status' => (string)($proj['status'] ?? 'active'),
                    'url' => $appBase . '/projects/' . rawurlencode($pid) . '/board',
                ];
            }

            if (count($matchingTasks) >= self::MAX_SEARCH_TASKS) {
                continue;
            }

            $list = $this->taskRepo->listByProject($pid, [], 250, 0);
            foreach ($list['tasks'] as $t) {
                $labels = is_array($t['labels'] ?? null) ? $t['labels'] : [];
                $taskKey = (string)($t['task_key'] ?? '');
                $title = (string)($t['title'] ?? '');
                $haystack = strtolower($taskKey . ' ' . $title . ' ' . implode(' ', $labels));

                if ($q === '' || str_contains($haystack, $q)) {
                    $score = 0;
                    if ($q !== '') {
                        if (strtolower($taskKey) === $q) {
                            $score = 100;
                        } elseif (str_starts_with(strtolower($taskKey), $q)) {
                            $score = 80;
                        } elseif (str_contains(strtolower($title), $q)) {
                            $score = 60;
                        } else {
                            $score = 40;
                        }
                    }
                    if ($activeProjectId !== '' && $pid === $activeProjectId) {
                        $score += 10;
                    }

                    $matchingTasks[] = [
                        'id' => (string)$t['id'],
                        'project_id' => $pid,
                        'project_key' => $pKey,
                        'project_name' => $pName,
                        'task_key' => $taskKey,
                        'title' => $title,
                        'item_type' => (string)($t['item_type'] ?? 'task'),
                        'status_slug' => (string)($t['status_slug'] ?? 'todo'),
                        'priority' => (string)($t['priority'] ?? 'medium'),
                        'assignee_id' => $t['assignee_id'] ?? null,
                        'due_date' => $t['due_date'] ?? null,
                        'labels' => $labels,
                        'url' => $appBase . '/projects/' . rawurlencode($pid) . '/board?task=' . rawurlencode((string)$t['id']),
                        '_score' => $score,
                    ];
                }
            }
        }

        usort($matchingTasks, static function (array $a, array $b): int {
            $cmp = ((int)$b['_score']) <=> ((int)$a['_score']);
            if ($cmp !== 0) {
                return $cmp;
            }
            return strcmp((string)$a['task_key'], (string)$b['task_key']);
        });

        $topTasks = array_map(static function (array $row): array {
            unset($row['_score']);
            return $row;
        }, array_slice($matchingTasks, 0, self::MAX_SEARCH_TASKS));

        $quickLinks = [
            ['label' => 'All Project Workspaces', 'category' => 'Navigation', 'url' => $appBase . '/projects/'],
            ['label' => 'Multi-Project Portfolio Dashboard', 'category' => 'Navigation', 'url' => $appBase . '/projects/portfolio'],
        ];

        $contextProj = $activeProject ?? ($accessible[0] ?? null);
        if (is_array($contextProj) && !empty($contextProj['id'])) {
            $cpid = rawurlencode((string)$contextProj['id']);
            $ckey = (string)($contextProj['project_key'] ?? 'PM');
            $quickLinks[] = ['label' => "{$ckey} — Board & Sheet", 'category' => 'Workspace View', 'url' => $appBase . "/projects/{$cpid}/board"];
            $quickLinks[] = ['label' => "{$ckey} — Sprint Backlog", 'category' => 'Workspace View', 'url' => $appBase . "/projects/{$cpid}/backlog"];
            $quickLinks[] = ['label' => "{$ckey} — Interactive Gantt & Roadmap", 'category' => 'Workspace View', 'url' => $appBase . "/projects/{$cpid}/roadmap"];
            $quickLinks[] = ['label' => "{$ckey} — Resource Workload Heatmap", 'category' => 'Workspace View', 'url' => $appBase . "/projects/{$cpid}/workload"];
            $quickLinks[] = ['label' => "{$ckey} — Weekly Timesheets", 'category' => 'Workspace View', 'url' => $appBase . "/projects/{$cpid}/timesheets"];
            $quickLinks[] = ['label' => "{$ckey} — Approvals & Governance", 'category' => 'Workspace View', 'url' => $appBase . "/projects/{$cpid}/approvals"];
        }

        if ($q !== '') {
            $quickLinks = array_values(array_filter(
                $quickLinks,
                static fn(array $lnk): bool => str_contains(strtolower($lnk['label'] . ' ' . $lnk['category']), $q)
            ));
        }

        return Response::json([
            'query' => $q,
            'tasks' => $topTasks,
            'workspaces' => array_slice($matchingWorkspaces, 0, 10),
            'quick_links' => $quickLinks,
        ], 'Global PM search completed.', 200, [], $req->getTraceId());
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/tasks/bulk
     * Bulk update status, priority, assignee, milestone, and/or shift dates across selected tasks.
     */
    public function bulkUpdateTasks(Request $req, string $projectId): Response
    {
        $user = $this->auth->user($req);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $req->getTraceId());
        }
        if ($err = $this->verifySessionCsrf($req, $user)) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }
        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have permission to update tasks in this workspace.', [], 403, [], $req->getTraceId());
        }

        $body = $req->getBody();
        $rawIds = $body['task_ids'] ?? [];
        if (!is_array($rawIds) || $rawIds === []) {
            return Response::error('task_ids must be a non-empty array.', ['task_ids' => ['Select at least one work item.']], 422, [], $req->getTraceId());
        }

        $taskIds = [];
        foreach ($rawIds as $rid) {
            $id = trim((string)$rid);
            if ($id !== '') {
                $taskIds[$id] = true;
            }
            if (count($taskIds) >= self::MAX_BULK_ITEMS) {
                break;
            }
        }
        $taskIds = array_keys($taskIds);
        if ($taskIds === []) {
            return Response::error('No valid task_ids provided.', ['task_ids' => ['Invalid task IDs.']], 422, [], $req->getTraceId());
        }

        $sharedChanges = [];
        if (array_key_exists('status_slug', $body) && trim((string)$body['status_slug']) !== '') {
            $slug = strtolower(trim((string)$body['status_slug']));
            $workflowStatuses = $this->projectRepo->getWorkflowStatuses($projectId);
            $validSlugs = array_map(
                static fn(array $s): string => strtolower((string)($s['slug'] ?? '')),
                $workflowStatuses
            );
            if ($validSlugs !== [] && !in_array($slug, $validSlugs, true)) {
                return Response::error('Invalid status_slug for this project.', ['status_slug' => ['Unsupported workflow status.']], 422, [], $req->getTraceId());
            }
            $sharedChanges['status_slug'] = $slug;
        }
        if (array_key_exists('priority', $body) && trim((string)$body['priority']) !== '') {
            $prio = strtolower(trim((string)$body['priority']));
            if (!in_array($prio, TaskRepository::VALID_PRIORITIES, true)) {
                return Response::error('Invalid priority value.', ['priority' => ['Unsupported priority.']], 422, [], $req->getTraceId());
            }
            $sharedChanges['priority'] = $prio;
        }
        if (array_key_exists('assignee_id', $body)) {
            $aid = $body['assignee_id'] !== null ? trim((string)$body['assignee_id']) : '';
            $sharedChanges['assignee_id'] = $aid !== '' ? $aid : null;
            if (array_key_exists('assignee_type', $body)) {
                $atype = strtolower(trim((string)$body['assignee_type']));
                $sharedChanges['assignee_type'] = in_array($atype, TaskRepository::VALID_ASSIGNEE_TYPES, true) ? $atype : 'human';
            } elseif ($aid === '') {
                $sharedChanges['assignee_type'] = 'human';
            }
        }
        if (array_key_exists('milestone_id', $body)) {
            $mid = $body['milestone_id'] !== null ? trim((string)$body['milestone_id']) : '';
            $sharedChanges['milestone_id'] = $mid !== '' ? $mid : null;
        }

        $shiftDays = 0;
        $hasShift = false;
        if (array_key_exists('shift_days', $body) && $body['shift_days'] !== '' && $body['shift_days'] !== null) {
            if (!is_numeric($body['shift_days'])) {
                return Response::error('shift_days must be an integer.', ['shift_days' => ['Invalid integer value.']], 422, [], $req->getTraceId());
            }
            $shiftDays = (int)$body['shift_days'];
            if ($shiftDays < -365 || $shiftDays > 365) {
                return Response::error('shift_days must be between -365 and 365.', ['shift_days' => ['Out of range.']], 422, [], $req->getTraceId());
            }
            if ($shiftDays !== 0) {
                $hasShift = true;
            }
        }

        if ($sharedChanges === [] && !$hasShift) {
            return Response::error('Provide at least one field to update (status_slug, priority, assignee_id, milestone_id, or shift_days).', [], 422, [], $req->getTraceId());
        }

        $updatedTasks = [];
        $updatedIds = [];
        $skippedIds = [];

        foreach ($taskIds as $tid) {
            $existing = $this->taskRepo->findById($tid);
            if ($existing === null || (string)($existing['project_id'] ?? '') !== $projectId) {
                $skippedIds[] = $tid;
                continue;
            }

            $isPendingVetting = strtolower((string)($existing['status_slug'] ?? '')) === 'vetting'
                || (($existing['metadata']['vetting_status'] ?? '') === 'pending');
            if ($isPendingVetting && isset($sharedChanges['status_slug']) && $sharedChanges['status_slug'] !== 'vetting') {
                $skippedIds[] = $tid;
                continue;
            }

            $changes = $sharedChanges;
            if ($hasShift) {
                $curStart = !empty($existing['start_date']) ? substr((string)$existing['start_date'], 0, 10) : null;
                $curDue = !empty($existing['due_date']) ? substr((string)$existing['due_date'], 0, 10) : null;
                if ($curStart !== null) {
                    $changes['start_date'] = self::shiftIsoDate($curStart, $shiftDays);
                }
                if ($curDue !== null) {
                    $changes['due_date'] = self::shiftIsoDate($curDue, $shiftDays);
                }
            }

            if ($changes === []) {
                $skippedIds[] = $tid;
                continue;
            }

            try {
                $updated = $this->taskRepo->update($tid, $changes);
                $updatedTasks[] = $updated;
                $updatedIds[] = $tid;
            } catch (\Throwable) {
                $skippedIds[] = $tid;
            }
        }

        $fieldsApplied = array_keys($sharedChanges);
        if ($hasShift) {
            $fieldsApplied[] = 'shift_days(' . ($shiftDays > 0 ? '+' : '') . $shiftDays . 'd)';
        }

        $this->activity->record(
            $projectId,
            null,
            $user,
            'task.bulk_updated',
            sprintf('Bulk updated %d work item(s): %s', count($updatedIds), implode(', ', $fieldsApplied)),
            [
                'updated_count' => count($updatedIds),
                'updated_ids' => $updatedIds,
                'skipped_ids' => $skippedIds,
                'fields' => $fieldsApplied,
            ]
        );

        try {
            $this->audit->log(
                $req->getTraceId(),
                (string)$user['id'],
                'PM_TASKS_BULK_UPDATE',
                'pm_projects',
                $projectId,
                $req->getClientIp(),
                $req->getHeader('user-agent'),
                null,
                [
                    'updated_count' => count($updatedIds),
                    'fields' => $fieldsApplied,
                ]
            );
        } catch (\Throwable) {
            // Non-fatal in isolated/fallback mode
        }

        return Response::json([
            'updated_count' => count($updatedIds),
            'updated_ids' => $updatedIds,
            'skipped_ids' => $skippedIds,
            'tasks' => $updatedTasks,
        ], sprintf('Updated %d work item(s).', count($updatedIds)), 200, [], $req->getTraceId());
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/views
     * List saved filter views for a project workspace.
     */
    public function listSavedViews(Request $req, string $projectId): Response
    {
        $user = $this->auth->user($req);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $req->getTraceId());
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }
        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $req->getTraceId());
        }

        $userId = (string)$user['id'];
        $all = $this->fetchSavedViews($projectId);
        $visible = [];
        foreach ($all as $v) {
            if (!empty($v['is_shared']) || (string)($v['created_by'] ?? '') === $userId) {
                $visible[] = $v;
            }
        }

        return Response::json(
            ['views' => array_values($visible)],
            'Saved views loaded.',
            200,
            [],
            $req->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/views
     * Persist a named filter view for quick one-click recall.
     */
    public function createSavedView(Request $req, string $projectId): Response
    {
        $user = $this->auth->user($req);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $req->getTraceId());
        }
        if ($err = $this->verifySessionCsrf($req, $user)) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }
        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project manage permission required to create views.', [], 403, [], $req->getTraceId());
        }

        $body = $req->getBody();
        $name = trim((string)($body['name'] ?? ''));
        if ($name === '' || strlen($name) > 80) {
            return Response::error('View name is required (max 80 characters).', ['name' => ['Invalid view name.']], 422, [], $req->getTraceId());
        }

        $isShared = filter_var($body['is_shared'] ?? false, FILTER_VALIDATE_BOOLEAN);
        if ($isShared && !$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Only workspace managers can create shared views.', [], 403, [], $req->getTraceId());
        }

        $rawFilters = is_array($body['filters'] ?? null) ? $body['filters'] : [];
        $filters = [
            'q' => trim((string)($rawFilters['q'] ?? '')),
            'priority' => strtolower(trim((string)($rawFilters['priority'] ?? ''))),
            'type' => strtolower(trim((string)($rawFilters['type'] ?? ''))),
            'assignee' => trim((string)($rawFilters['assignee'] ?? '')),
            'status' => strtolower(trim((string)($rawFilters['status'] ?? ''))),
            'view_mode' => strtolower(trim((string)($rawFilters['view_mode'] ?? 'kanban'))),
        ];

        $now = gmdate('Y-m-d H:i:s');
        $view = [
            'id' => 'vw_' . bin2hex(random_bytes(8)),
            'project_id' => $projectId,
            'name' => $name,
            'filters' => $filters,
            'is_shared' => $isShared,
            'created_by' => (string)$user['id'],
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $this->insertSavedView($view);

        $this->activity->record(
            $projectId,
            null,
            $user,
            'view.saved',
            sprintf('Saved filter view "%s"%s', $name, $isShared ? ' (shared)' : ''),
            ['view_id' => $view['id'], 'is_shared' => $isShared]
        );

        return Response::json(['view' => $view], 'Saved view created.', 201, [], $req->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/projects/{projectId}/views/{viewId}
     * Delete a saved filter view.
     */
    public function deleteSavedView(Request $req, string $projectId, string $viewId): Response
    {
        $user = $this->auth->user($req);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $req->getTraceId());
        }
        if ($err = $this->verifySessionCsrf($req, $user)) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }
        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project manage permission required to delete views.', [], 403, [], $req->getTraceId());
        }

        $existing = $this->findSavedView($projectId, $viewId);
        if ($existing === null) {
            return Response::error('Saved view not found.', [], 404, [], $req->getTraceId());
        }

        $isCreator = (string)($existing['created_by'] ?? '') === (string)$user['id'];
        $canManage = $this->policy->canManageTasks($user, $project, $membership);
        if (!$isCreator && !($canManage && !empty($existing['is_shared']))) {
            return Response::error('Forbidden: You can only delete your own saved views.', [], 403, [], $req->getTraceId());
        }

        $this->removeSavedView($projectId, $viewId);

        $this->activity->record(
            $projectId,
            null,
            $user,
            'view.deleted',
            sprintf('Deleted saved filter view "%s"', (string)($existing['name'] ?? $viewId)),
            ['view_id' => $viewId]
        );

        return Response::json(
            ['deleted' => true, 'view_id' => $viewId],
            'Saved view deleted.',
            200,
            [],
            $req->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/gantt/reschedule
     * Reschedule a task's start_date & due_date, optionally cascading the same delta days
     * to all downstream dependent tasks along the project DAG.
     */
    public function rescheduleTask(Request $req, string $projectId, string $taskId = ''): Response
    {
        $user = $this->auth->user($req);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $req->getTraceId());
        }
        if ($err = $this->verifySessionCsrf($req, $user)) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }
        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have permission to reschedule tasks.', [], 403, [], $req->getTraceId());
        }

        $body = $req->getBody();
        $resolvedTaskId = trim($taskId) !== '' ? trim($taskId) : trim((string)($body['task_id'] ?? ''));
        if ($resolvedTaskId === '') {
            return Response::error('task_id is required.', ['task_id' => ['Missing task_id.']], 422, [], $req->getTraceId());
        }

        $task = $this->taskRepo->findById($resolvedTaskId);
        if ($task === null || (string)($task['project_id'] ?? '') !== $projectId) {
            return Response::error('Work item not found in this project.', [], 404, [], $req->getTraceId());
        }

        $newStart = trim((string)($body['start_date'] ?? ''));
        $newDue = trim((string)($body['due_date'] ?? ''));
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $newStart) !== 1 || preg_match('/^\d{4}-\d{2}-\d{2}$/', $newDue) !== 1) {
            return Response::error('start_date and due_date must be YYYY-MM-DD.', ['dates' => ['Invalid date format.']], 422, [], $req->getTraceId());
        }

        $newStartTs = strtotime($newStart . ' 00:00:00 UTC');
        $newDueTs = strtotime($newDue . ' 00:00:00 UTC');
        if ($newStartTs === false || $newDueTs === false || $newDueTs < $newStartTs) {
            return Response::error('due_date must be on or after start_date.', ['due_date' => ['Due date precedes start date.']], 422, [], $req->getTraceId());
        }

        $oldStart = !empty($task['start_date'])
            ? substr((string)$task['start_date'], 0, 10)
            : substr((string)($task['created_at'] ?? $newStart), 0, 10);
        $oldStartTs = strtotime($oldStart . ' 00:00:00 UTC') ?: $newStartTs;
        $deltaDays = (int)round(($newStartTs - $oldStartTs) / 86400);

        $cascade = filter_var($body['cascade'] ?? false, FILTER_VALIDATE_BOOLEAN);

        $updatedTask = $this->taskRepo->update($resolvedTaskId, [
            'start_date' => $newStart,
            'due_date' => $newDue,
        ]);

        $cascadedTasks = [];
        if ($cascade && $deltaDays !== 0) {
            $edges = $this->taskRepo->getDependenciesForProject($projectId);
            $downstreamIds = self::computeDownstreamTaskIds($resolvedTaskId, $edges);

            foreach ($downstreamIds as $downId) {
                $downTask = $this->taskRepo->findById($downId);
                if ($downTask === null || (string)($downTask['project_id'] ?? '') !== $projectId) {
                    continue;
                }
                $dStart = !empty($downTask['start_date'])
                    ? substr((string)$downTask['start_date'], 0, 10)
                    : substr((string)($downTask['created_at'] ?? gmdate('Y-m-d')), 0, 10);
                $dDue = !empty($downTask['due_date'])
                    ? substr((string)$downTask['due_date'], 0, 10)
                    : self::shiftIsoDate($dStart, 5);

                $shiftedStart = self::shiftIsoDate($dStart, $deltaDays);
                $shiftedDue = self::shiftIsoDate($dDue, $deltaDays);
                if ($shiftedDue < $shiftedStart) {
                    $shiftedDue = $shiftedStart;
                }

                $cascadedTasks[] = $this->taskRepo->update($downId, [
                    'start_date' => $shiftedStart,
                    'due_date' => $shiftedDue,
                ]);
            }
        }

        $summary = sprintf(
            'Rescheduled %s to %s → %s (%s%dd)%s',
            (string)$task['task_key'],
            $newStart,
            $newDue,
            $deltaDays >= 0 ? '+' : '',
            $deltaDays,
            $cascadedTasks !== [] ? sprintf(' & cascaded %d downstream item(s)', count($cascadedTasks)) : ''
        );

        $this->activity->record(
            $projectId,
            $resolvedTaskId,
            $user,
            'gantt.rescheduled',
            $summary,
            [
                'start_date' => $newStart,
                'due_date' => $newDue,
                'delta_days' => $deltaDays,
                'cascade' => $cascade,
                'cascaded_count' => count($cascadedTasks),
                'cascaded_ids' => array_map(static fn(array $t): string => (string)$t['id'], $cascadedTasks),
            ]
        );

        try {
            $this->audit->log(
                $req->getTraceId(),
                (string)$user['id'],
                'PM_GANTT_RESCHEDULE',
                'pm_tasks',
                $resolvedTaskId,
                $req->getClientIp(),
                $req->getHeader('user-agent'),
                ['start_date' => $oldStart, 'due_date' => $task['due_date'] ?? null],
                [
                    'start_date' => $newStart,
                    'due_date' => $newDue,
                    'delta_days' => $deltaDays,
                    'cascaded_count' => count($cascadedTasks),
                ]
            );
        } catch (\Throwable) {
            // Non-fatal in isolated/fallback mode
        }

        return Response::json([
            'task' => $updatedTask,
            'delta_days' => $deltaDays,
            'cascade' => $cascade,
            'cascaded_count' => count($cascadedTasks),
            'cascaded_tasks' => $cascadedTasks,
        ], $summary, 200, [], $req->getTraceId());
    }

    // ── Pure Scheduling & DAG Helpers ────────────────────────────────────────

    public static function shiftIsoDate(string $isoDate, int $days): string
    {
        $ts = strtotime(substr($isoDate, 0, 10) . ' 00:00:00 UTC');
        if ($ts === false) {
            return substr($isoDate, 0, 10);
        }
        return gmdate('Y-m-d', $ts + ($days * 86400));
    }

    /**
     * Breadth-first traversal along blocker_task_id -> blocked_task_id dependency edges.
     * Cycle-safe via visited set; returns downstream task IDs in topological/BFS order.
     *
     * @param array<int, array<string, mixed>> $edges
     * @return array<int, string>
     */
    public static function computeDownstreamTaskIds(string $rootTaskId, array $edges): array
    {
        $adj = [];
        foreach ($edges as $e) {
            $from = (string)($e['blocker_task_id'] ?? '');
            $to = (string)($e['blocked_task_id'] ?? '');
            if ($from !== '' && $to !== '' && $from !== $to) {
                $adj[$from][] = $to;
            }
        }

        $visited = [$rootTaskId => true];
        $queue = [$rootTaskId];
        $downstream = [];

        while ($queue !== []) {
            $cur = array_shift($queue);
            foreach (($adj[$cur] ?? []) as $next) {
                if (!isset($visited[$next])) {
                    $visited[$next] = true;
                    $downstream[] = $next;
                    $queue[] = $next;
                }
            }
        }

        return $downstream;
    }

    // ── Saved Views Dual-Storage Persistence (MongoDB / SQL / 0700 File) ─────

    /**
     * @return array<int, array<string, mixed>>
     */
    private function fetchSavedViews(string $projectId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_saved_views', ['project_id' => $projectId], ['sort' => ['created_at' => 1]]);
            return array_map([$this, 'hydrateSavedView'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll(
                'SELECT * FROM pm_saved_views WHERE project_id = ? ORDER BY created_at ASC',
                [$projectId]
            );
            return array_map([$this, 'hydrateSavedView'], $rows);
        }

        $store = $this->loadViewsFileStore();
        $out = [];
        foreach ($store['views'] as $v) {
            if (($v['project_id'] ?? '') === $projectId) {
                $out[] = $this->hydrateSavedView($v);
            }
        }
        return $out;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findSavedView(string $projectId, string $viewId): ?array
    {
        foreach ($this->fetchSavedViews($projectId) as $v) {
            if ((string)($v['id'] ?? '') === $viewId) {
                return $v;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $view
     */
    private function insertSavedView(array $view): void
    {
        $filtersJson = json_encode($view['filters'] ?? [], JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $view;
            $doc['filters_json'] = $filtersJson;
            $this->db->mongoInsert('pm_saved_views', $doc);
            return;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_saved_views (id, project_id, name, filters_json, is_shared, created_by, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $view['id'],
                    $view['project_id'],
                    $view['name'],
                    $filtersJson,
                    !empty($view['is_shared']) ? 1 : 0,
                    $view['created_by'],
                    $view['created_at'],
                    $view['updated_at'],
                ]
            );
            return;
        }

        $store = $this->loadViewsFileStore();
        $store['views'][] = $view;
        $this->saveViewsFileStore($store);
    }

    private function removeSavedView(string $projectId, string $viewId): void
    {
        if ($this->useMongo()) {
            $this->db->mongoDelete('pm_saved_views', ['id' => $viewId, 'project_id' => $projectId]);
            return;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'DELETE FROM pm_saved_views WHERE id = ? AND project_id = ?',
                [$viewId, $projectId]
            );
            return;
        }

        $store = $this->loadViewsFileStore();
        $store['views'] = array_values(array_filter(
            $store['views'],
            static fn(array $v): bool => !(($v['id'] ?? '') === $viewId && ($v['project_id'] ?? '') === $projectId)
        ));
        $this->saveViewsFileStore($store);
    }

    /**
     * @param array<string, mixed>|object $raw
     * @return array<string, mixed>
     */
    private function hydrateSavedView(array|object $raw): array
    {
        $row = is_object($raw) ? (array)$raw : $raw;
        $filters = [];
        if (isset($row['filters']) && is_array($row['filters'])) {
            $filters = $row['filters'];
        } elseif (isset($row['filters']) && is_object($row['filters'])) {
            $filters = (array)$row['filters'];
        } elseif (isset($row['filters_json']) && is_string($row['filters_json'])) {
            $decoded = json_decode($row['filters_json'], true);
            if (is_array($decoded)) {
                $filters = $decoded;
            }
        }

        return [
            'id' => (string)($row['id'] ?? ''),
            'project_id' => (string)($row['project_id'] ?? ''),
            'name' => (string)($row['name'] ?? ''),
            'filters' => $filters,
            'is_shared' => !empty($row['is_shared']),
            'created_by' => (string)($row['created_by'] ?? ''),
            'created_at' => (string)($row['created_at'] ?? ''),
            'updated_at' => (string)($row['updated_at'] ?? ''),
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

        $this->db->execute(
            'CREATE TABLE IF NOT EXISTS pm_saved_views (
                id VARCHAR(64) PRIMARY KEY,
                project_id VARCHAR(64) NOT NULL,
                name VARCHAR(80) NOT NULL,
                filters_json TEXT NOT NULL,
                is_shared INTEGER NOT NULL DEFAULT 0,
                created_by VARCHAR(64) NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )'
        );

        $this->sqlTablesEnsured = true;
    }

    /**
     * @return array{views: array<int, array<string, mixed>>}
     */
    private function loadViewsFileStore(): array
    {
        $file = $this->storeDir . '/saved_views_store.json';
        if (!is_file($file)) {
            return ['views' => []];
        }
        $decoded = json_decode((string)file_get_contents($file), true);
        if (!is_array($decoded)) {
            return ['views' => []];
        }
        return [
            'views' => is_array($decoded['views'] ?? null) ? $decoded['views'] : [],
        ];
    }

    /**
     * @param array{views: array<int, array<string, mixed>>} $store
     */
    private function saveViewsFileStore(array $store): void
    {
        if (!is_dir($this->storeDir)) {
            @mkdir($this->storeDir, 0700, true);
        }
        @chmod($this->storeDir, 0700);
        $file = $this->storeDir . '/saved_views_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }

    /**
     * @param array<string, mixed> $user
     * @return array<int, array<string, mixed>>
     */
    private function accessibleProjects(array $user): array
    {
        $isAdmin = $this->policy->isSystemAdmin($user);
        return $this->projectRepo->listAccessible($user, $isAdmin);
    }

    /**
     * @param array<string, mixed> $user
     */
    private function verifySessionCsrf(Request $request, array $user): ?Response
    {
        if (!empty($user['is_agent'])) {
            return null;
        }
        $this->session->start();
        $token = $request->getHeader('x-csrf-token') ?? '';
        if ($token === '' || !$this->csrf->validateToken($token, $this->session->getId())) {
            return Response::error('Invalid or missing CSRF token.', [], 419, [], $request->getTraceId());
        }
        return null;
    }
}
