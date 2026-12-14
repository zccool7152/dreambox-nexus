<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Events\AuditLogger;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\View\View;
use Throwable;

/**
 * Nexus PM Sprint 8 Controller: Executive Analytics Dashboard, Saved Views, Templates & Portability
 */
class ExecutiveController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private GovernanceRepository $govRepo;
    private ViewsAndTemplatesRepository $vtRepo;
    private AnalyticsService $analytics;
    private TemplateService $templates;
    private PortabilityService $portability;
    private Auth $auth;
    private ProjectPolicy $policy;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        GovernanceRepository $govRepo,
        ViewsAndTemplatesRepository $vtRepo,
        Auth $auth,
        RoleManager $roleManager,
        View $view,
        Csrf $csrf,
        Session $session,
        AuditLogger $audit
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->govRepo = $govRepo;
        $this->vtRepo = $vtRepo;
        $this->analytics = new AnalyticsService($projectRepo, $taskRepo, $govRepo);
        $this->templates = new TemplateService($vtRepo, $projectRepo, $taskRepo);
        $this->portability = new PortabilityService($taskRepo);
        $this->auth = $auth;
        $this->policy = new ProjectPolicy($roleManager);
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    // ── HTML Dashboard Page ──────────────────────────────────────────────────

    /**
     * GET /projects/dashboard — Executive PM Analytics, Templates & Portability Hub
     */
    public function dashboardPage(Request $request): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login?next=' . urlencode($appBase . '/projects/dashboard'));
        }

        $this->session->start();
        $csrfToken = $this->csrf->generateToken($this->session->getId());
        $projects = $this->getAccessibleProjects($user);
        $filterProjectId = trim($request->getString('project_id', ''));
        $overview = $this->analytics->buildOverview($projects, $filterProjectId !== '' ? $filterProjectId : null);
        $accessibleProjectIds = array_map(static fn(array $p): string => (string)$p['id'], $projects);
        $savedViews = $this->filterAccessibleSavedViews(
            $user,
            $this->vtRepo->listSavedViewsForUser((string)$user['id'], null, $accessibleProjectIds)
        );
        $templates = $this->templates->listTemplates();

        $html = $this->view->render('pm.dashboard', [
            'projects' => $projects,
            'filterProjectId' => $filterProjectId,
            'overview' => $overview,
            'savedViews' => $savedViews,
            'templates' => $templates,
            'user' => $user,
            'currentUser' => $user,
            'wsActive' => '/projects/dashboard',
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'cspNonce' => \Nexus\Security\Headers::getNonce(),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=utf-8']);
    }

    // ── Analytics REST API ───────────────────────────────────────────────────

    /**
     * GET /api/v1/pm/analytics/overview
     */
    public function analyticsOverview(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $projects = $this->getAccessibleProjects($user);
        $projectId = trim($request->getString('project_id', ''));
        $overview = $this->analytics->buildOverview($projects, $projectId !== '' ? $projectId : null);
        return Response::json($overview, 'Executive analytics overview retrieved.', 200, [], $request->getTraceId());
    }

    // ── Saved Views REST API ─────────────────────────────────────────────────

    /**
     * GET /api/v1/pm/saved-views
     */
    public function listSavedViews(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $projectId = trim($request->getString('project_id', ''));
        if ($projectId !== '') {
            $project = $this->projectRepo->findById($projectId);
            if ($project === null) {
                return Response::error('Project not found.', [], 404, [], $request->getTraceId());
            }
            $m = $this->projectRepo->getMember($projectId, (string)$user['id']);
            if (!$this->policy->canView($user, $project, $m)) {
                return Response::error('Forbidden: No access to target project.', [], 403, [], $request->getTraceId());
            }
        }
        $accessibleProjects = $this->getAccessibleProjects($user);
        $accessibleProjectIds = array_map(static fn(array $p): string => (string)$p['id'], $accessibleProjects);
        $rawViews = $this->vtRepo->listSavedViewsForUser(
            (string)$user['id'],
            $projectId !== '' ? $projectId : null,
            $accessibleProjectIds
        );
        $views = $this->filterAccessibleSavedViews($user, $rawViews);
        return Response::json(['saved_views' => $views], 'Saved views retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/saved-views
     */
    public function createSavedView(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $body = $request->getBody();
        $name = trim((string)($body['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 120) {
            return Response::error('Validation failed.', ['name' => ['name is required (1-120 chars).']], 422, [], $request->getTraceId());
        }

        $projectId = isset($body['project_id']) && trim((string)$body['project_id']) !== '' ? trim((string)$body['project_id']) : null;
        $isShared = filter_var($body['is_shared'] ?? false, FILTER_VALIDATE_BOOLEAN);

        if (!empty($user['is_agent']) && !$this->policy->agentTokenAllows($user, 'pm:write', $projectId)) {
            return Response::error('Forbidden: Agent token lacks pm:write scope.', [], 403, [], $request->getTraceId());
        }
        if ($projectId !== null) {
            $project = $this->projectRepo->findById($projectId);
            if ($project === null) {
                return Response::error('Project not found.', [], 404, [], $request->getTraceId());
            }
            $m = $this->projectRepo->getMember($projectId, (string)$user['id']);
            if (!$this->policy->canView($user, $project, $m)) {
                return Response::error('Forbidden: No access to target project.', [], 403, [], $request->getTraceId());
            }
            if ($isShared && !$this->policy->canManageTasks($user, $project, $m)) {
                return Response::error('Forbidden: Project manage permission required to create shared views.', [], 403, [], $request->getTraceId());
            }
        } elseif ($isShared && !$this->policy->isSystemAdmin($user)) {
            return Response::error('Forbidden: Only system administrators may create global shared views.', [], 403, [], $request->getTraceId());
        }

        $viewRec = $this->vtRepo->createSavedView((string)$user['id'], [
            'name' => $name,
            'project_id' => $projectId,
            'filters' => is_array($body['filters'] ?? null) ? $body['filters'] : [],
            'is_shared' => $isShared,
        ]);

        return Response::json(['saved_view' => $viewRec], 'Saved view created.', 201, [], $request->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/saved-views/{id}
     */
    public function deleteSavedView(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $existing = $this->vtRepo->findSavedViewById($id);
        if ($existing === null) {
            return Response::error('Saved view not found.', [], 404, [], $request->getTraceId());
        }
        if (!empty($user['is_agent']) && !$this->policy->agentTokenAllows($user, 'pm:write', $existing['project_id'] ?? null)) {
            return Response::error('Forbidden: Agent token lacks pm:write scope for target project.', [], 403, [], $request->getTraceId());
        }
        if ((string)$existing['owner_id'] !== (string)$user['id'] && !$this->policy->isSystemAdmin($user)) {
            return Response::error('Forbidden: Only the owner may delete this saved view.', [], 403, [], $request->getTraceId());
        }
        $this->vtRepo->deleteSavedView($id);
        return Response::json(['deleted' => true, 'id' => $id], 'Saved view deleted.', 200, [], $request->getTraceId());
    }

    // ── Templates REST API ───────────────────────────────────────────────────

    /**
     * GET /api/v1/pm/templates
     */
    public function listTemplates(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        return Response::json(['templates' => $this->templates->listTemplates()], 'Templates retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/templates/{id}/instantiate
     */
    public function instantiateTemplate(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        if (!$this->policy->canCreate($user)) {
            return Response::error('Forbidden: Insufficient permissions to create a project workspace.', [], 403, [], $request->getTraceId());
        }
        $body = $request->getBody();

        try {
            $res = $this->templates->instantiate(
                $id,
                (string)($body['project_key'] ?? ''),
                (string)($body['name'] ?? ''),
                (string)$user['id'],
                (string)($body['visibility'] ?? 'private')
            );
        } catch (Throwable $e) {
            $code = in_array((int)$e->getCode(), [403, 404, 409, 422], true) ? (int)$e->getCode() : 422;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_TEMPLATE_INSTANTIATED', 'pm_projects', (string)$res['project']['id'], null, [
            'template_slug' => $res['template_slug'],
            'project_key' => $res['project']['project_key'],
            'tasks_created' => $res['tasks_created'],
        ]);

        return Response::json($res, 'Project instantiated from template.', 201, [], $request->getTraceId());
    }

    // ── Portability Export & Import REST API ─────────────────────────────────

    /**
     * GET /api/v1/pm/projects/{projectId}/export?format=json|csv|markdown
     */
    public function exportProject(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }
        $m = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $m)) {
            return Response::error('Forbidden: No read access to project.', [], 403, [], $request->getTraceId());
        }

        $format = trim($request->getString('format', 'json'));
        try {
            $exported = $this->portability->exportProject($project, $format);
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_PROJECT_EXPORTED', 'pm_projects', $projectId, null, [
            'format' => $format,
            'filename' => $exported['filename'],
        ]);

        return new Response($exported['body'], 200, [
            'Content-Type' => $exported['content_type'],
            'Content-Disposition' => 'attachment; filename="' . $exported['filename'] . '"',
            'X-Content-Type-Options' => 'nosniff',
            'X-Trace-Id' => $request->getTraceId(),
        ]);
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/import
     */
    public function importProject(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }
        $m = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $m)) {
            return Response::error('Forbidden: Project manage permission required to import tasks.', [], 403, [], $request->getTraceId());
        }

        try {
            $res = $this->portability->importTasks($project, $request->getBody(), (string)$user['id']);
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_PROJECT_IMPORTED', 'pm_projects', $projectId, null, [
            'imported_count' => $res['imported_count'],
        ]);

        return Response::json($res, 'Work items imported.', 201, [], $request->getTraceId());
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $user
     * @return array<int, array<string, mixed>>
     */
    private function getAccessibleProjects(array $user): array
    {
        $all = $this->projectRepo->listAccessible($user, $this->policy->isSystemAdmin($user));
        $visible = [];
        foreach ($all as $p) {
            $m = $this->projectRepo->getMember((string)$p['id'], (string)$user['id']);
            if ($this->policy->canView($user, $p, $m)) {
                $visible[] = $p;
            }
        }
        return $visible;
    }

    /**
     * Filter saved views strictly through ProjectPolicy::canView() on each view's project_id.
     *
     * @param array<string, mixed> $user
     * @param array<int, array<string, mixed>> $views
     * @return array<int, array<string, mixed>>
     */
    private function filterAccessibleSavedViews(array $user, array $views): array
    {
        $userId = (string)($user['id'] ?? '');
        $filtered = [];
        foreach ($views as $v) {
            $isOwner = (string)($v['owner_id'] ?? '') === $userId;
            $viewProjectId = isset($v['project_id']) && trim((string)$v['project_id']) !== ''
                ? trim((string)$v['project_id'])
                : null;

            if ($viewProjectId !== null) {
                $proj = $this->projectRepo->findById($viewProjectId);
                if ($proj === null) {
                    continue;
                }
                $m = $this->projectRepo->getMember($viewProjectId, $userId);
                if (!$this->policy->canView($user, $proj, $m)) {
                    continue;
                }
            } elseif (!$isOwner && !$this->policy->canList($user)) {
                continue;
            }

            if ($isOwner || !empty($v['is_shared'])) {
                $filtered[] = $v;
            }
        }
        return $filtered;
    }

    /**
     * @param Response|null $errorResponse
     * @return array<string, mixed>|null
     */
    private function requireAuth(Request $request, ?Response &$errorResponse = null): ?array
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            $errorResponse = Response::error('Authentication required.', [], 401, [], $request->getTraceId());
            return null;
        }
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
            return Response::error('CSRF token validation failed.', ['csrf' => ['Invalid or missing CSRF token.']], 419, [], $request->getTraceId());
        }
        return null;
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed>|null $old
     * @param array<string, mixed>|null $new
     */
    private function logAudit(
        Request $request,
        array $user,
        string $action,
        string $table,
        string $recordId,
        ?array $old,
        ?array $new
    ): void {
        try {
            $this->audit->log(
                $request->getTraceId(),
                (string)($user['id'] ?? 'SYSTEM'),
                $action,
                $table,
                $recordId,
                $request->getClientIp(),
                $request->getHeader('user-agent', ''),
                $old,
                $new
            );
        } catch (Throwable) {
        }
    }
}
