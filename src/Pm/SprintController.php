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
 * Nexus PM Sprint 4 Controller: Sprints, Backlog Grooming, Burndown Analytics, Milestones & Roadmap
 */
class SprintController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private SprintRepository $sprintRepo;
    private SprintService $sprintService;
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
        SprintRepository $sprintRepo,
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
        $this->sprintRepo = $sprintRepo;
        $this->sprintService = new SprintService($sprintRepo, $taskRepo, $projectRepo);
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
     * GET /projects/{projectId}/backlog — Backlog & Sprint Planning + Active Sprint Burndown SVG
     */
    public function backlogPage(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login?next=' . urlencode($appBase . '/projects/' . $projectId . '/backlog'));
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return new Response('<h1>404 Project Not Found</h1>', 404, ['Content-Type' => 'text/html; charset=utf-8']);
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return new Response('<h1>403 Forbidden</h1><p>You do not have access to this project workspace.</p>', 403, ['Content-Type' => 'text/html; charset=utf-8']);
        }

        $this->session->start();
        $csrfToken = $this->csrf->generateToken($this->session->getId());
        $backlogData = $this->sprintService->getBacklogViewData($projectId);
        $canManage = $this->policy->canManageTasks($user, $project, $membership);

        $html = $this->view->render('pm.backlog', [
            'project' => $project,
            'backlog' => $backlogData['backlog'],
            'sprints' => $backlogData['sprints'],
            'activeSprint' => $backlogData['active_sprint'],
            'burndown' => $backlogData['burndown'],
            'velocity' => $backlogData['velocity'],
            'canManage' => $canManage,
            'user' => $user,
            'currentUser' => $user,
            'wsActive' => '/projects/' . $projectId . '/backlog',
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'cspNonce' => \Nexus\Security\Headers::getNonce(),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=utf-8']);
    }

    /**
     * GET /projects/{projectId}/roadmap — Milestones & Epics Roadmap Timeline
     */
    public function roadmapPage(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login?next=' . urlencode($appBase . '/projects/' . $projectId . '/roadmap'));
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return new Response('<h1>404 Project Not Found</h1>', 404, ['Content-Type' => 'text/html; charset=utf-8']);
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return new Response('<h1>403 Forbidden</h1><p>You do not have access to this project workspace.</p>', 403, ['Content-Type' => 'text/html; charset=utf-8']);
        }

        $this->session->start();
        $csrfToken = $this->csrf->generateToken($this->session->getId());
        $roadmap = $this->sprintService->getRoadmapData($projectId);
        $canManage = $this->policy->canManageTasks($user, $project, $membership);

        $html = $this->view->render('pm.roadmap', [
            'project' => $project,
            'milestones' => $roadmap['milestones'],
            'epics' => $roadmap['epics'],
            'sprints' => $roadmap['sprints'],
            'canManage' => $canManage,
            'user' => $user,
            'currentUser' => $user,
            'wsActive' => '/projects/' . $projectId . '/roadmap',
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'cspNonce' => \Nexus\Security\Headers::getNonce(),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=utf-8']);
    }

    // ── Sprint REST API ──────────────────────────────────────────────────────

    /**
     * GET /api/v1/pm/projects/{projectId}/sprints
     */
    public function listSprints(Request $request, string $projectId): Response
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

        $data = $this->sprintService->getBacklogViewData($projectId);
        return Response::json([
            'sprints' => $data['sprints'],
            'active_sprint' => $data['active_sprint'],
            'velocity' => $data['velocity'],
        ], 'Project sprints retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/sprints
     */
    public function createSprint(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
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
        $name = trim((string)($payload['name'] ?? ''));
        $validator = Validator::make(['name' => $name], ['name' => 'required|string|min:2|max:120']);
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        try {
            $sprint = $this->sprintRepo->createSprint($projectId, $payload, (string)$user['id']);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['sprint' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_SPRINT_CREATE', 'pm_sprints', (string)$sprint['id'], null, [
            'project_id' => $projectId,
            'name' => $sprint['name'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(
            ['sprint' => $sprint],
            'Sprint created.',
            201,
            ['ETag' => '"v' . (int)$sprint['version'] . '"'],
            $request->getTraceId()
        );
    }

    /**
     * PATCH /api/v1/pm/sprints/{id}
     */
    public function updateSprint(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $existing = $this->sprintRepo->findSprintById($id);
        if ($existing === null) {
            return Response::error('Sprint not found.', [], 404, [], $request->getTraceId());
        }

        $projectId = (string)$existing['project_id'];
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $allowed = array_intersect_key($payload, array_flip(['name', 'goal', 'start_date', 'end_date']));
        $expectedVersion = $this->extractExpectedVersion($request, $payload);

        try {
            $updated = $this->sprintRepo->updateSprint($id, $allowed, $expectedVersion);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['sprint' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = $e->getCode() === 409 ? 409 : ($e->getCode() === 404 ? 404 : 500);
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_SPRINT_UPDATE', 'pm_sprints', $id, ['name' => $existing['name']], [
            'name' => $updated['name'],
            'version' => $updated['version'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(
            ['sprint' => $updated],
            'Sprint updated.',
            200,
            ['ETag' => '"v' . (int)$updated['version'] . '"'],
            $request->getTraceId()
        );
    }

    /**
     * DELETE /api/v1/pm/sprints/{id}
     */
    public function deleteSprint(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $existing = $this->sprintRepo->findSprintById($id);
        if ($existing === null) {
            return Response::error('Sprint not found.', [], 404, [], $request->getTraceId());
        }

        $projectId = (string)$existing['project_id'];
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $this->sprintService->deleteSprintAndReturnTasks($id);

        $this->logAudit($request, $user, 'PM_SPRINT_DELETE', 'pm_sprints', $id, ['name' => $existing['name']], [
            'deleted' => true,
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(['id' => $id, 'deleted' => true], 'Sprint soft-deleted and tasks returned to backlog.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/sprints/{id}/start
     */
    public function startSprint(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $existing = $this->sprintRepo->findSprintById($id);
        if ($existing === null) {
            return Response::error('Sprint not found.', [], 404, [], $request->getTraceId());
        }

        $projectId = (string)$existing['project_id'];
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        try {
            $started = $this->sprintService->startSprint($id);
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [404, 409], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_SPRINT_START', 'pm_sprints', $id, ['status' => 'planned'], [
            'status' => 'active',
            'committed_points' => $started['committed_points'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(['sprint' => $started], 'Sprint started.', 200, ['ETag' => '"v' . (int)$started['version'] . '"'], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/sprints/{id}/complete
     */
    public function completeSprint(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $existing = $this->sprintRepo->findSprintById($id);
        if ($existing === null) {
            return Response::error('Sprint not found.', [], 404, [], $request->getTraceId());
        }

        $projectId = (string)$existing['project_id'];
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $rolloverTarget = trim((string)($payload['rollover_target'] ?? 'backlog'));

        try {
            $result = $this->sprintService->completeSprint($id, $rolloverTarget);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['rollover_target' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [404, 409], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_SPRINT_COMPLETE', 'pm_sprints', $id, ['status' => 'active'], [
            'status' => 'completed',
            'completed_points' => $result['sprint']['completed_points'],
            'rolled_over_count' => $result['rolled_over_count'],
            'rollover_target' => $result['rollover_target'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json($result, 'Sprint completed.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/sprints/{id}/burndown
     */
    public function burndown(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $sprint = $this->sprintRepo->findSprintById($id);
        if ($sprint === null) {
            return Response::error('Sprint not found.', [], 404, [], $request->getTraceId());
        }

        $projectId = (string)$sprint['project_id'];
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project.', [], 403, [], $request->getTraceId());
        }

        $data = $this->sprintService->getBurndown($sprint);
        return Response::json($data, 'Sprint burndown analytics retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/backlog
     */
    public function backlog(Request $request, string $projectId): Response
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

        $data = $this->sprintService->getBacklogViewData($projectId);
        return Response::json($data, 'Project backlog retrieved.', 200, [], $request->getTraceId());
    }

    // ── Milestones & Roadmap REST API ────────────────────────────────────────

    /**
     * GET /api/v1/pm/projects/{projectId}/milestones
     */
    public function listMilestones(Request $request, string $projectId): Response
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

        $roadmap = $this->sprintService->getRoadmapData($projectId);
        return Response::json(['milestones' => $roadmap['milestones']], 'Milestones retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/milestones
     */
    public function createMilestone(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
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
        $title = trim((string)($payload['title'] ?? ''));
        $validator = Validator::make(['title' => $title], ['title' => 'required|string|min:2|max:160']);
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        try {
            $milestone = $this->sprintRepo->createMilestone($projectId, $payload, (string)$user['id']);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['milestone' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_MILESTONE_CREATE', 'pm_milestones', (string)$milestone['id'], null, [
            'project_id' => $projectId,
            'title' => $milestone['title'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(['milestone' => $milestone], 'Milestone created.', 201, ['ETag' => '"v' . (int)$milestone['version'] . '"'], $request->getTraceId());
    }

    /**
     * PATCH /api/v1/pm/milestones/{id}
     */
    public function updateMilestone(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $existing = $this->sprintRepo->findMilestoneById($id);
        if ($existing === null) {
            return Response::error('Milestone not found.', [], 404, [], $request->getTraceId());
        }

        $projectId = (string)$existing['project_id'];
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $expectedVersion = $this->extractExpectedVersion($request, $payload);

        try {
            $updated = $this->sprintRepo->updateMilestone($id, $payload, $expectedVersion);
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['milestone' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = $e->getCode() === 409 ? 409 : ($e->getCode() === 404 ? 404 : 500);
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_MILESTONE_UPDATE', 'pm_milestones', $id, ['status' => $existing['status']], [
            'status' => $updated['status'],
            'version' => $updated['version'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(['milestone' => $updated], 'Milestone updated.', 200, ['ETag' => '"v' . (int)$updated['version'] . '"'], $request->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/milestones/{id}
     */
    public function deleteMilestone(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $existing = $this->sprintRepo->findMilestoneById($id);
        if ($existing === null) {
            return Response::error('Milestone not found.', [], 404, [], $request->getTraceId());
        }

        $projectId = (string)$existing['project_id'];
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $this->sprintService->deleteMilestoneAndUnlinkTasks($id);

        $this->logAudit($request, $user, 'PM_MILESTONE_DELETE', 'pm_milestones', $id, ['title' => $existing['title']], [
            'deleted' => true,
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json(['id' => $id, 'deleted' => true], 'Milestone soft-deleted.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/roadmap
     */
    public function roadmap(Request $request, string $projectId): Response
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

        $data = $this->sprintService->getRoadmapData($projectId);
        return Response::json($data, 'Project roadmap retrieved.', 200, [], $request->getTraceId());
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /**
     * @param Response|null $errorResponse
     * @return array<string, mixed>|null
     */
    private function requireAuth(Request $request, ?Response &$errorResponse = null): ?array
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            $errorResponse = Response::error('Unauthorized: Authentication required.', [], 401, [], $request->getTraceId());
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
            return Response::error('CSRF token validation failed.', ['csrf' => ['Invalid or missing CSRF token.']], 419, [], $request->getTraceId());
        }
        return null;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function extractExpectedVersion(Request $request, array $payload): ?int
    {
        $ifMatch = (string)($request->getHeader('if-match') ?? '');
        if ($ifMatch !== '' && preg_match('/v?(\d+)/', $ifMatch, $m)) {
            return (int)$m[1];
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
        return !empty($user['is_agent']) ? 'agent' : 'human';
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
        } catch (\Throwable) {
            // Never break response flow if audit storage is unavailable
        }
    }
}
