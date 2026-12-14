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

/**
 * Multi-SaaS Portfolio Intelligence & No-Code Workflow Automations Controller
 *
 * Endpoints:
 *  - GET    /api/v1/pm/portfolio/analytics
 *  - GET    /api/v1/pm/portfolio/projects/{projectId}/automations
 *  - POST   /api/v1/pm/portfolio/projects/{projectId}/automations
 *  - PATCH  /api/v1/pm/portfolio/projects/{projectId}/automations/{ruleId}/toggle
 *  - DELETE /api/v1/pm/portfolio/projects/{projectId}/automations/{ruleId}
 */
class PortfolioIntelController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private GovernanceRepository $govRepo;
    private SprintRepository $sprintRepo;
    private PortfolioAnalyticsService $analytics;
    private AutomationService $automations;
    private Auth $auth;
    private ProjectPolicy $policy;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        GovernanceRepository $govRepo,
        SprintRepository $sprintRepo,
        Auth $auth,
        RoleManager $roleManager,
        ?Database $db,
        Csrf $csrf,
        Session $session,
        AuditLogger $audit
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->govRepo = $govRepo;
        $this->sprintRepo = $sprintRepo;
        $this->analytics = new PortfolioAnalyticsService($projectRepo, $taskRepo, $govRepo, $sprintRepo);
        $this->automations = new AutomationService($projectRepo, $taskRepo, $govRepo, new ActivityService(null, $db), $db);
        $this->auth = $auth;
        $this->policy = new ProjectPolicy($roleManager);
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    /**
     * GET /api/v1/pm/portfolio/analytics
     */
    public function analyticsData(Request $req): Response
    {
        $user = $this->auth->user($req);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $req->getTraceId());
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to view portfolio analytics.', [], 403, [], $req->getTraceId());
        }

        $isAdmin = $this->policy->isSystemAdmin($user);
        $candidates = $this->projectRepo->listAccessible($user, $isAdmin);
        $userId = (string)($user['id'] ?? '');
        $projects = array_values(array_filter($candidates, function (array $p) use ($user, $userId): bool {
            $pid = (string)($p['id'] ?? '');
            if ($pid === '') {
                return false;
            }
            $membership = $this->projectRepo->getMember($pid, $userId);
            return $this->policy->canViewTasks($user, $p, $membership);
        }));

        $weeks = max(4, min(16, (int)$req->getString('weeks', '8')));
        $masterGantt = $this->analytics->buildMasterPortfolioGantt($projects);
        $unitEconomics = $this->analytics->buildUnitEconomics($projects);
        $velocityMetrics = $this->analytics->buildVelocityAndCycleMetrics($projects, $weeks);

        $projectSummaries = array_map(static fn(array $p): array => [
            'id' => (string)$p['id'],
            'project_key' => (string)($p['project_key'] ?? ''),
            'name' => (string)($p['name'] ?? ''),
            'status' => (string)($p['status'] ?? 'active'),
        ], $projects);

        return Response::json([
            'generated_at' => gmdate('Y-m-d H:i:s'),
            'projects' => $projectSummaries,
            'master_gantt' => $masterGantt,
            'unit_economics' => $unitEconomics,
            'velocity_metrics' => $velocityMetrics,
        ], 'Portfolio intelligence analytics loaded.', 200, [], $req->getTraceId());
    }

    /**
     * GET /api/v1/pm/portfolio/projects/{projectId}/automations
     */
    public function listAutomations(Request $req, string $projectId): Response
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

        $rules = $this->automations->listRules($projectId);

        return Response::json([
            'project_id' => $projectId,
            'project_key' => (string)($project['project_key'] ?? ''),
            'can_manage' => $this->policy->canManageTasks($user, $project, $membership),
            'rules' => $rules,
        ], 'Project automation rules loaded.', 200, [], $req->getTraceId());
    }

    /**
     * POST /api/v1/pm/portfolio/projects/{projectId}/automations
     */
    public function createAutomation(Request $req, string $projectId): Response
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
            return Response::error('Forbidden.', [], 403, [], $req->getTraceId());
        }

        try {
            $rule = $this->automations->createRule($projectId, $req->getBody(), (string)$user['id']);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $req->getTraceId());
        }

        $this->audit->log(
            $req->getTraceId(),
            (string)$user['id'],
            'PM_AUTOMATION_CREATED',
            'pm_automations',
            (string)$rule['id'],
            $req->getClientIp(),
            $req->getHeader('user-agent', ''),
            null,
            ['project_id' => $projectId, 'name' => $rule['name'], 'trigger_event' => $rule['trigger_event']]
        );

        return Response::json(['rule' => $rule], 'Automation rule created.', 201, [], $req->getTraceId());
    }

    /**
     * PATCH /api/v1/pm/portfolio/projects/{projectId}/automations/{ruleId}/toggle
     */
    public function toggleAutomation(Request $req, string $projectId, string $ruleId): Response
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
            return Response::error('Forbidden.', [], 403, [], $req->getTraceId());
        }

        $body = $req->getBody();
        $enabled = array_key_exists('is_enabled', $body)
            ? filter_var($body['is_enabled'], FILTER_VALIDATE_BOOLEAN)
            : null;

        $rule = $this->automations->toggleRule($projectId, $ruleId, $enabled);
        if ($rule === null) {
            return Response::error('Automation rule not found.', [], 404, [], $req->getTraceId());
        }

        $this->audit->log(
            $req->getTraceId(),
            (string)$user['id'],
            'PM_AUTOMATION_TOGGLED',
            'pm_automations',
            (string)$rule['id'],
            $req->getClientIp(),
            $req->getHeader('user-agent', ''),
            null,
            ['project_id' => $projectId, 'is_enabled' => (bool)$rule['is_enabled']]
        );

        return Response::json(['rule' => $rule], 'Automation rule state updated.', 200, [], $req->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/portfolio/projects/{projectId}/automations/{ruleId}
     */
    public function deleteAutomation(Request $req, string $projectId, string $ruleId): Response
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
            return Response::error('Forbidden.', [], 403, [], $req->getTraceId());
        }

        $deleted = $this->automations->deleteRule($projectId, $ruleId);
        if (!$deleted) {
            return Response::error('Custom automation rule not found or cannot be deleted.', [], 404, [], $req->getTraceId());
        }

        $this->audit->log(
            $req->getTraceId(),
            (string)$user['id'],
            'PM_AUTOMATION_DELETED',
            'pm_automations',
            $ruleId,
            $req->getClientIp(),
            $req->getHeader('user-agent', ''),
            null,
            ['project_id' => $projectId]
        );

        return Response::json(['deleted' => true, 'rule_id' => $ruleId], 'Automation rule deleted.', 200, [], $req->getTraceId());
    }

    /**
     * @param array<string, mixed> $user
     */
    private function verifySessionCsrf(Request $req, array $user): ?Response
    {
        if (!empty($user['is_agent']) || ($user['guard'] ?? '') === 'bearer') {
            return null;
        }
        $this->session->start();
        if (!$this->csrf->verifyRequest($req, $this->session->getId(), false)) {
            return Response::error('Invalid or missing CSRF token.', [], 419, [], $req->getTraceId());
        }
        return null;
    }
}
