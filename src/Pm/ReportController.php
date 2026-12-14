<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\View\View;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Security\Csrf;
use Nexus\Security\Session;

/**
 * Dreambox Nexus PM — Reporting Studio Controller
 *
 * Routes:
 *   GET /projects/reports              — Interactive Reporting Studio UI
 *   GET /api/v1/pm/reports/generate    — Filterable JSON report API
 *   GET /api/v1/pm/reports/export      — Downloadable CSV or JSON export
 */
class ReportController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private GovernanceRepository $govRepo;
    private ReportService $reportService;
    private ProjectPolicy $policy;
    private Auth $auth;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        GovernanceRepository $govRepo,
        Auth $auth,
        RoleManager $roleMgr,
        ?Database $db,
        View $view,
        Csrf $csrf,
        Session $session,
        AuditLogger $audit
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->govRepo = $govRepo;
        $this->reportService = new ReportService($projectRepo, $taskRepo, $govRepo, $db);
        $this->policy = new ProjectPolicy($roleMgr);
        $this->auth = $auth;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    /**
     * GET /projects/reports
     */
    public function page(Request $request): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login?next=' . urlencode($appBase . '/projects/reports'));
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to view PM reports.', [], 403, [], $request->getTraceId());
        }

        $this->session->start();
        $csrfToken = $this->csrf->generateToken($this->session->getId());
        $projects = $this->accessibleProjects($user);
        $filters = $this->extractFilters($request);
        $report = $this->reportService->generateReport($projects, $filters);

        $html = $this->view->render('pm.reports', [
            'projects' => $projects,
            'report' => $report,
            'filters' => $filters,
            'user' => $user,
            'currentUser' => $user,
            'wsActive' => '/projects/reports',
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'cspNonce' => \Nexus\Security\Headers::getNonce(),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=utf-8']);
    }

    /**
     * GET /api/v1/pm/reports/generate
     */
    public function generate(Request $request): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to generate PM reports.', [], 403, [], $request->getTraceId());
        }

        $projects = $this->accessibleProjects($user);
        $filters = $this->extractFilters($request);
        $report = $this->reportService->generateReport($projects, $filters);

        return Response::json(
            ['report' => $report],
            'PM report generated.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/pm/reports/export?format=csv|json
     */
    public function export(Request $request): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to export PM reports.', [], 403, [], $request->getTraceId());
        }

        $format = strtolower(trim($request->getString('format', 'csv')));
        if (!in_array($format, ['csv', 'json'], true)) {
            $format = 'csv';
        }

        $projects = $this->accessibleProjects($user);
        $filters = $this->extractFilters($request);
        $report = $this->reportService->generateReport($projects, $filters);

        try {
            $this->audit->log(
                $request->getTraceId(),
                (string)($user['id'] ?? 'SYSTEM'),
                'PM_REPORT_EXPORT',
                'pm_reports',
                $filters['project_id'] !== '' ? $filters['project_id'] : 'all',
                $request->getClientIp(),
                $request->getHeader('user-agent', ''),
                null,
                ['format' => $format, 'rows' => count((array)($report['rows'] ?? []))]
            );
        } catch (\Throwable) {
        }

        $stamp = gmdate('Ymd_His');
        if ($format === 'json') {
            return new Response(
                (string)json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
                200,
                [
                    'Content-Type' => 'application/json; charset=utf-8',
                    'Content-Disposition' => 'attachment; filename="nexus-pm-report-' . $stamp . '.json"',
                    'X-Trace-Id' => $request->getTraceId(),
                ]
            );
        }

        return new Response(
            ReportService::toCsv($report),
            200,
            [
                'Content-Type' => 'text/csv; charset=utf-8',
                'Content-Disposition' => 'attachment; filename="nexus-pm-report-' . $stamp . '.csv"',
                'X-Trace-Id' => $request->getTraceId(),
            ]
        );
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
        $candidates = $this->projectRepo->listAccessible($user, $isAdmin, null, null);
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
     * @return array<string, string>
     */
    private function extractFilters(Request $request): array
    {
        return [
            'project_id' => trim($request->getString('project_id', '')),
            'date_from' => trim($request->getString('date_from', '')),
            'date_to' => trim($request->getString('date_to', '')),
            'priority' => strtolower(trim($request->getString('priority', ''))),
            'item_type' => strtolower(trim($request->getString('item_type', ''))),
        ];
    }
}
