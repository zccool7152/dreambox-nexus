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
use Nexus\Security\Headers;
use Nexus\Security\Session;
use Nexus\View\View;

/**
 * ProjectManager.com Parity Controller:
 *  - Interactive Gantt API (Critical Path, Dependency Arrows & Baselines)
 *  - Resource Workload & Capacity Heatmap Page + API
 *  - Weekly Timesheet Matrix Page + API
 *  - Multi-Project Portfolio RAG Overview & Variance Reports Page + API
 */
class PlanningController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private GovernanceRepository $govRepo;
    private PlanningService $planning;
    private ActivityService $activity;
    private Auth $auth;
    private RoleManager $roleManager;
    private ProjectPolicy $policy;
    private ?Database $db;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        GovernanceRepository $govRepo,
        Auth $auth,
        RoleManager $roleManager,
        ?Database $db,
        View $view,
        Csrf $csrf,
        Session $session,
        AuditLogger $audit
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->govRepo = $govRepo;
        $this->planning = new PlanningService($projectRepo, $taskRepo, $govRepo, $db);
        $this->activity = new ActivityService(null, $db);
        $this->auth = $auth;
        $this->roleManager = $roleManager;
        $this->policy = new ProjectPolicy($roleManager);
        $this->db = $db;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    // ── HTML Pages ───────────────────────────────────────────────────────────

    /**
     * GET /projects/{projectId}/workload — Resource Workload & Capacity Heatmap
     */
    public function workloadPage(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login?next=' . urlencode($appBase . '/projects/' . $projectId . '/workload'));
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project workspace.', [], 403, [], $request->getTraceId());
        }

        $this->session->start();
        $csrfToken = $this->csrf->generateToken($this->session->getId());
        $weekStart = $request->getString('week_start', '');
        $scope = $request->getString('scope', 'project');
        $projects = ($scope === 'portfolio')
            ? $this->accessibleProjects($user)
            : [$project];

        $workload = $this->planning->buildWorkloadHeatmap($projects, $weekStart !== '' ? $weekStart : null, 6);
        $assignees = ActivityService::resolveProjectAssignees($this->projectRepo, $this->db, $projectId);

        $html = $this->view->render('pm.workload', [
            'project' => $project,
            'workload' => $workload,
            'assignees' => $assignees,
            'scope' => $scope,
            'canManage' => $this->policy->canManageTasks($user, $project, $membership),
            'user' => $user,
            'currentUser' => $user,
            'wsActive' => '/projects',
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'cspNonce' => (string)(Headers::getNonce() ?: ''),
        ]);

        return Response::html($html);
    }

    /**
     * GET /projects/{projectId}/timesheets — Weekly Timesheet Grid (Mon–Sun)
     */
    public function timesheetsPage(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login?next=' . urlencode($appBase . '/projects/' . $projectId . '/timesheets'));
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project workspace.', [], 403, [], $request->getTraceId());
        }

        $this->session->start();
        $csrfToken = $this->csrf->generateToken($this->session->getId());
        $weekStart = $request->getString('week_start', '');
        $sheet = $this->planning->buildWeeklyTimesheet($projectId, $weekStart !== '' ? $weekStart : null);

        $html = $this->view->render('pm.timesheets', [
            'project' => $project,
            'timesheet' => $sheet,
            'canManage' => $this->policy->canManageTasks($user, $project, $membership),
            'user' => $user,
            'currentUser' => $user,
            'wsActive' => '/projects',
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'cspNonce' => (string)(Headers::getNonce() ?: ''),
        ]);

        return Response::html($html);
    }

    /**
     * GET /projects/portfolio — Multi-Project Portfolio RAG Dashboard & Variance Reports
     */
    public function portfolioPage(Request $request): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login?next=' . urlencode($appBase . '/projects/portfolio'));
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to view portfolio data.', [], 403, [], $request->getTraceId());
        }

        $this->session->start();
        $csrfToken = $this->csrf->generateToken($this->session->getId());
        $projects = $this->accessibleProjects($user);
        $portfolio = $this->planning->buildPortfolioOverview($projects);

        $html = $this->view->render('pm.portfolio', [
            'portfolio' => $portfolio,
            'user' => $user,
            'currentUser' => $user,
            'wsActive' => '/projects',
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'cspNonce' => (string)(Headers::getNonce() ?: ''),
        ]);

        return Response::html($html);
    }

    // ── JSON APIs ────────────────────────────────────────────────────────────

    /**
     * GET /api/v1/pm/projects/{projectId}/gantt
     */
    public function ganttData(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        return Response::json(
            ['gantt' => $this->planning->buildInteractiveGanttData($projectId)],
            'Interactive Gantt schedule loaded.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/gantt/baseline
     */
    public function captureBaseline(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }
        if ($err = $this->verifySessionCsrf($request, $user)) {
            return $err;
        }
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $result = $this->planning->captureBaseline($projectId);
        $this->activity->record(
            $projectId,
            null,
            $user,
            'gantt.baseline_captured',
            'Captured project schedule baseline (' . $result['snapshotted'] . ' work items)',
            $result
        );
        $this->audit->log(
            $request->getTraceId(),
            (string)$user['id'],
            'PM_GANTT_BASELINE',
            'pm_projects',
            $projectId,
            $request->getClientIp(),
            $request->getHeader('user-agent', ''),
            null,
            $result
        );

        return Response::json($result, 'Project baseline captured.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/workload
     */
    public function workloadApi(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $weekStart = $request->getString('week_start', '');
        $scope = $request->getString('scope', 'project');
        if ($scope === 'portfolio' && !$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to view portfolio workload.', [], 403, [], $request->getTraceId());
        }
        $projects = ($scope === 'portfolio') ? $this->accessibleProjects($user) : [$project];

        return Response::json(
            ['workload' => $this->planning->buildWorkloadHeatmap($projects, $weekStart !== '' ? $weekStart : null, 6)],
            'Workload heatmap computed.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/timesheets
     */
    public function timesheetApi(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $weekStart = $request->getString('week_start', '');
        return Response::json(
            ['timesheet' => $this->planning->buildWeeklyTimesheet($projectId, $weekStart !== '' ? $weekStart : null)],
            'Weekly timesheet loaded.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/timesheets/log
     */
    public function logTimesheetEntry(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }
        if ($err = $this->verifySessionCsrf($request, $user)) {
            return $err;
        }
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $taskId = trim((string)($body['task_id'] ?? ''));
        $mode = strtolower(trim((string)($body['mode'] ?? 'add')));
        $hours = is_numeric($body['hours'] ?? null) ? (float)$body['hours'] : 0.0;
        $loggedDate = trim((string)($body['logged_date'] ?? gmdate('Y-m-d')));
        $note = trim((string)($body['note'] ?? 'Timesheet entry'));
        $billable = !isset($body['billable']) || filter_var($body['billable'], FILTER_VALIDATE_BOOLEAN);

        $task = $this->taskRepo->findById($taskId);
        if ($task === null || (string)$task['project_id'] !== $projectId) {
            return Response::error('Work item not found in this project.', [], 404, [], $request->getTraceId());
        }
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $loggedDate) !== 1) {
            return Response::error('logged_date must be YYYY-MM-DD.', ['logged_date' => ['Invalid date format.']], 422, [], $request->getTraceId());
        }

        if ($mode === 'set') {
            if ($hours < 0 || $hours > 24) {
                return Response::error('Hours must be between 0 and 24.', ['hours' => ['Invalid hours value.']], 422, [], $request->getTraceId());
            }
            $callerId = (string)$user['id'];
            $requestedActorId = trim((string)($body['actor_id'] ?? ''));
            $targetActorId = $callerId;
            if ($requestedActorId !== '' && $requestedActorId !== $callerId) {
                if (!$this->policy->canManageMembers($user, $project, $membership)) {
                    return Response::error(
                        'Forbidden: Only project admins or owners may modify another user\'s timesheet hours.',
                        [],
                        403,
                        [],
                        $request->getTraceId()
                    );
                }
                $targetActorId = $requestedActorId;
            }
            $entry = $this->govRepo->setTaskDayHours(
                $projectId,
                $taskId,
                $targetActorId,
                $loggedDate,
                $hours,
                $billable,
                $note
            );
            $this->activity->record(
                $projectId,
                $taskId,
                $user,
                'timesheet.updated',
                sprintf('Set %.2fh on %s (%s)', $hours, (string)$task['task_key'], $loggedDate),
                ['hours' => $hours, 'logged_date' => $loggedDate, 'billable' => $billable, 'mode' => 'set', 'target_actor_id' => $targetActorId]
            );
            return Response::json(['entry' => $entry], 'Timesheet hours updated.', 200, [], $request->getTraceId());
        }

        if ($hours <= 0 || $hours > 24) {
            return Response::error('Hours must be between 0.1 and 24.', ['hours' => ['Invalid hours value.']], 422, [], $request->getTraceId());
        }

        $minutes = max(1, (int)round($hours * 60));
        $entry = $this->govRepo->createTimeEntry([
            'project_id' => $projectId,
            'task_id' => $taskId,
            'actor_id' => (string)$user['id'],
            'actor_type' => !empty($user['is_agent']) ? 'agent' : 'human',
            'minutes' => $minutes,
            'billable' => $billable,
            'note' => $note,
            'logged_date' => $loggedDate,
        ]);

        $this->activity->record(
            $projectId,
            $taskId,
            $user,
            'timesheet.logged',
            sprintf('Logged %.2fh on %s (%s)', $hours, (string)$task['task_key'], $loggedDate),
            ['hours' => $hours, 'logged_date' => $loggedDate, 'billable' => $billable]
        );

        return Response::json(['entry' => $entry], 'Timesheet hours logged.', 201, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/portfolio
     */
    public function portfolioApi(Request $request): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to view portfolio data.', [], 403, [], $request->getTraceId());
        }
        $projects = $this->accessibleProjects($user);
        return Response::json(
            ['portfolio' => $this->planning->buildPortfolioOverview($projects)],
            'Portfolio overview loaded.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/pm/portfolio/report?type=status|variance|workload&format=json|csv
     */
    public function portfolioReport(Request $request): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to view portfolio reports.', [], 403, [], $request->getTraceId());
        }
        $type = strtolower(trim($request->getString('type', 'status')));
        $format = strtolower(trim($request->getString('format', 'json')));
        if (!in_array($type, ['status', 'variance', 'workload'], true)) {
            $type = 'status';
        }

        $projects = $this->accessibleProjects($user);
        $data = ($type === 'workload')
            ? $this->planning->buildWorkloadHeatmap($projects, null, 6)
            : $this->planning->buildPortfolioOverview($projects);

        if ($format === 'csv') {
            $fh = fopen('php://temp', 'r+');
            if ($type === 'workload') {
                fputcsv($fh, ['Resource', 'Type', 'Weekly Capacity (h)', 'Total Open (h)', 'Open Tasks', 'Overloaded Weeks']);
                foreach (($data['resources'] ?? []) as $r) {
                    fputcsv($fh, [
                        PortabilityService::neutralizeCsvCell((string)$r['name']),
                        (string)$r['type'],
                        (string)$r['weekly_capacity'],
                        (string)$r['total_hours'],
                        (string)$r['open_tasks'],
                        (string)$r['overloaded_weeks'],
                    ]);
                }
            } else {
                fputcsv($fh, ['Key', 'Project', 'Health', 'Tasks Done', 'Tasks Total', '% Complete', 'Overdue', 'Budget ($)', 'Actual ($)', 'Budget Variance ($)', 'Planned Hrs', 'Actual Hrs', 'Hours Variance']);
                foreach (($data['projects'] ?? []) as $p) {
                    fputcsv($fh, [
                        PortabilityService::neutralizeCsvCell((string)$p['project_key']),
                        PortabilityService::neutralizeCsvCell((string)$p['name']),
                        strtoupper((string)$p['health']),
                        (string)$p['tasks_done'],
                        (string)$p['tasks_total'],
                        (string)$p['progress_pct'] . '%',
                        (string)$p['overdue_count'],
                        number_format((float)$p['budget_usd'], 2, '.', ''),
                        number_format((float)$p['actual_cost_usd'], 2, '.', ''),
                        number_format((float)$p['budget_variance_usd'], 2, '.', ''),
                        number_format((float)$p['planned_hours'], 2, '.', ''),
                        number_format((float)$p['actual_hours'], 2, '.', ''),
                        number_format((float)$p['hours_variance'], 2, '.', ''),
                    ]);
                }
            }
            rewind($fh);
            $csv = (string)stream_get_contents($fh);
            fclose($fh);

            return new Response($csv, 200, [
                'Content-Type' => 'text/csv; charset=utf-8',
                'Content-Disposition' => 'attachment; filename="nexus-pm-' . $type . '-report-' . gmdate('Ymd') . '.csv"',
                'X-Content-Type-Options' => 'nosniff',
            ]);
        }

        return Response::json(['type' => $type, 'report' => $data], 'Portfolio report generated.', 200, [], $request->getTraceId());
    }

    /**
     * @param array<string, mixed> $user
     * @return array<int, array<string, mixed>>
     */
    private function accessibleProjects(array $user): array
    {
        if (!$this->policy->canList($user)) {
            return [];
        }
        $isAdmin = $this->policy->isSystemAdmin($user);
        $candidates = $this->projectRepo->listAccessible($user, $isAdmin);
        $userId = (string)($user['id'] ?? '');
        return array_values(array_filter($candidates, function (array $p) use ($user, $userId): bool {
            $pid = (string)($p['id'] ?? '');
            if ($pid === '') {
                return false;
            }
            $membership = $this->projectRepo->getMember($pid, $userId);
            return $this->policy->canViewTasks($user, $p, $membership);
        }));
    }

    /**
     * @param array<string, mixed> $user
     */
    private function verifySessionCsrf(Request $request, array $user): ?Response
    {
        if (!empty($user['is_agent']) || ($user['guard'] ?? '') === 'bearer') {
            return null;
        }
        $this->session->start();
        if (!$this->csrf->verifyRequest($request, $this->session->getId(), false)) {
            return Response::error('Invalid or missing CSRF token.', [], 419, [], $request->getTraceId());
        }
        return null;
    }
}
