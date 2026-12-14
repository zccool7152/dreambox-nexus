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
 * Nexus PM Sprint 7 Controller: HITL Approval Queue, Time Entries & AI Cost Ledger
 */
class GovernanceController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private GovernanceRepository $govRepo;
    private ApprovalService $approvalService;
    private TimeAndUsageService $ledgerService;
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
        CollaborationRepository $collabRepo,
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
        $notif = new NotificationService($collabRepo);
        $this->approvalService = new ApprovalService($govRepo, $taskRepo, $projectRepo, $notif);
        $this->ledgerService = new TimeAndUsageService($govRepo);
        $this->auth = $auth;
        $this->policy = new ProjectPolicy($roleManager);
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    // ── HTML Page ────────────────────────────────────────────────────────────

    /**
     * GET /projects/{projectId}/approvals — HITL Approval Queue & Cost/Time Ledger
     */
    public function page(Request $request, string $projectId): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login?next=' . urlencode($appBase . '/projects/' . $projectId . '/approvals'));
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
        $canManage = $this->policy->canManageTasks($user, $project, $membership);
        $canVet = $this->policy->canVetTasks($user, $project, $membership);

        $approvals = $this->govRepo->listApprovalsByProject($projectId, null, 50);
        $ledger = $this->ledgerService->getProjectLedger($projectId);
        $tasks = $this->taskRepo->listByProject($projectId, [], 150, 0)['tasks'];
        $vettingTasks = array_values(array_filter($tasks, static function (array $t): bool {
            return strtolower((string)($t['status_slug'] ?? '')) === 'vetting'
                || (($t['metadata']['vetting_status'] ?? '') === 'pending');
        }));

        $html = $this->view->render('pm.approvals', [
            'project' => $project,
            'approvals' => $approvals,
            'vettingTasks' => $vettingTasks,
            'ledger' => $ledger,
            'tasks' => $tasks,
            'canManage' => $canManage,
            'canVet' => $canVet,
            'user' => $user,
            'currentUser' => $user,
            'wsActive' => '/projects/' . $projectId . '/approvals',
            'appBase' => $appBase,
            'csrfToken' => $csrfToken,
            'cspNonce' => \Nexus\Security\Headers::getNonce(),
        ]);

        return new Response($html, 200, ['Content-Type' => 'text/html; charset=utf-8']);
    }

    // ── HITL Approvals REST API ──────────────────────────────────────────────

    /**
     * GET /api/v1/pm/projects/{projectId}/approvals
     */
    public function listApprovals(Request $request, string $projectId): Response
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

        $status = trim($request->getString('status', ''));
        $approvals = $this->govRepo->listApprovalsByProject($projectId, $status !== '' ? $status : null, 50);
        return Response::json(['approvals' => $approvals], 'Approvals retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/approvals
     */
    public function requestApproval(Request $request, string $projectId): Response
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
            return Response::error('Forbidden: Project manage permission required to request HITL approval.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $taskId = trim((string)($body['task_id'] ?? ''));
        $task = $this->taskRepo->findById($taskId);
        if ($task === null || (string)$task['project_id'] !== $projectId) {
            return Response::error('Task not found in project.', ['task_id' => ['Valid task_id in this project is required.']], 404, [], $request->getTraceId());
        }

        try {
            $approval = $this->approvalService->requestApproval(
                $project,
                $task,
                $user,
                (string)($body['action_type'] ?? 'status_transition'),
                (string)($body['summary'] ?? ''),
                is_array($body['proposal'] ?? null) ? $body['proposal'] : []
            );
        } catch (Throwable $e) {
            $code = in_array((int)$e->getCode(), [403, 404, 409, 422], true) ? (int)$e->getCode() : 422;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_APPROVAL_REQUESTED', 'pm_approvals', (string)$approval['id'], null, [
            'project_id' => $projectId,
            'task_id' => $taskId,
            'action_type' => $approval['action_type'],
        ]);

        return Response::json(['approval' => $approval], 'HITL approval request queued.', 201, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/approvals/{id}/approve
     */
    public function approve(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $existing = $this->govRepo->findApprovalById($id);
        if ($existing === null) {
            return Response::error('Approval request not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$existing['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        $targetTask = !empty($existing['task_id']) ? $this->taskRepo->findById((string)$existing['task_id']) : null;
        $isVettingApproval = $targetTask !== null && (
            strtolower((string)($targetTask['status_slug'] ?? '')) === 'vetting'
            || (($targetTask['metadata']['vetting_status'] ?? '') === 'pending')
        );
        if ($isVettingApproval) {
            if (!$this->policy->canVetTasks($user, $project, $m)) {
                return Response::error('Forbidden: Project owner/admin vetting permission required to approve vetting transitions.', [], 403, [], $request->getTraceId());
            }
        } elseif (empty($user['is_agent']) && !$this->policy->canManageTasks($user, $project, $m)) {
            return Response::error('Forbidden: Project manage permission required to approve HITL requests.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $reason = isset($body['reason']) ? trim((string)$body['reason']) : null;

        try {
            $res = $this->approvalService->approve($id, $user, $reason !== '' ? $reason : null);
        } catch (Throwable $e) {
            $code = in_array((int)$e->getCode(), [403, 404, 409, 422], true) ? (int)$e->getCode() : 400;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_APPROVAL_GRANTED', 'pm_approvals', $id, ['status' => 'pending'], [
            'status' => 'approved',
            'reviewer_id' => (string)$user['id'],
            'reason' => $reason,
        ]);

        return Response::json($res, 'HITL request approved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/approvals/{id}/reject
     */
    public function reject(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }

        $existing = $this->govRepo->findApprovalById($id);
        if ($existing === null) {
            return Response::error('Approval request not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$existing['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (empty($user['is_agent']) && !$this->policy->canManageTasks($user, $project, $m)) {
            return Response::error('Forbidden: Project manage permission required to reject HITL requests.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $reason = trim((string)($body['reason'] ?? ''));

        try {
            $decided = $this->approvalService->reject($id, $user, $reason);
        } catch (Throwable $e) {
            $code = in_array((int)$e->getCode(), [403, 404, 409, 422], true) ? (int)$e->getCode() : 400;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_APPROVAL_REJECTED', 'pm_approvals', $id, ['status' => 'pending'], [
            'status' => 'rejected',
            'reviewer_id' => (string)$user['id'],
            'reason' => $reason,
        ]);

        return Response::json(['approval' => $decided], 'HITL request rejected.', 200, [], $request->getTraceId());
    }

    // ── Time Entries & AI Agent Usage REST API ───────────────────────────────

    /**
     * GET /api/v1/pm/tasks/{id}/time-entries
     */
    public function listTimeEntries(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Task not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $m)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $summary = $this->ledgerService->getTaskSummary($taskId);
        return Response::json([
            'time_entries' => $summary['time_entries'],
            'totals' => $summary['totals'],
        ], 'Time entries retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/tasks/{id}/time-entries
     */
    public function logTimeEntry(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Task not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $m)) {
            return Response::error('Forbidden: Project manage permission required to log time.', [], 403, [], $request->getTraceId());
        }

        try {
            $entry = $this->ledgerService->logTime($task, $user, $request->getBody());
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_TIME_LOGGED', 'pm_time_entries', (string)$entry['id'], null, [
            'task_id' => $taskId,
            'minutes' => $entry['minutes'],
        ]);

        return Response::json(['time_entry' => $entry], 'Time entry logged.', 201, [], $request->getTraceId());
    }

    /**
     * PATCH /api/v1/pm/time-entries/{id} — Update minutes, billable flag, note, or logged_date.
     */
    public function updateTimeEntry(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $entry = $this->govRepo->findTimeEntryById($id);
        if ($entry === null) {
            return Response::error('Time entry not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$entry['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $m)) {
            return Response::error('Forbidden: Active project membership and write scope required to edit time entries.', [], 403, [], $request->getTraceId());
        }
        $isAuthor = (string)$entry['actor_id'] === (string)$user['id'];
        if (!$isAuthor && !$this->policy->canManageMembers($user, $project, $m)) {
            return Response::error('Forbidden: Only the author or a project admin can edit this time entry.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $changes = [];
        if (array_key_exists('minutes', $body)) {
            $mins = (int)$body['minutes'];
            if ($mins < 1 || $mins > 1440) {
                return Response::error('Minutes must be between 1 and 1440.', ['minutes' => ['Invalid minutes.']], 422, [], $request->getTraceId());
            }
            $changes['minutes'] = $mins;
        } elseif (array_key_exists('hours', $body)) {
            $hrs = (float)$body['hours'];
            if ($hrs <= 0 || $hrs > 24) {
                return Response::error('Hours must be between 0.01 and 24.', ['hours' => ['Invalid hours.']], 422, [], $request->getTraceId());
            }
            $changes['minutes'] = max(1, (int)round($hrs * 60));
        }
        if (array_key_exists('billable', $body)) {
            $changes['billable'] = filter_var($body['billable'], FILTER_VALIDATE_BOOLEAN);
        }
        if (array_key_exists('note', $body)) {
            $changes['note'] = (string)$body['note'];
        }
        if (array_key_exists('logged_date', $body)) {
            $d = trim((string)$body['logged_date']);
            if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $d) !== 1) {
                return Response::error('logged_date must be YYYY-MM-DD.', ['logged_date' => ['Invalid date.']], 422, [], $request->getTraceId());
            }
            $changes['logged_date'] = $d;
        }

        $updated = $this->govRepo->updateTimeEntry($id, $changes);
        $this->logAudit($request, $user, 'PM_TIME_UPDATED', 'pm_time_entries', $id, $entry, $updated);

        return Response::json(['time_entry' => $updated], 'Time entry updated.', 200, [], $request->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/time-entries/{id} — Delete a time entry.
     */
    public function deleteTimeEntry(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $entry = $this->govRepo->findTimeEntryById($id);
        if ($entry === null) {
            return Response::error('Time entry not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$entry['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $m)) {
            return Response::error('Forbidden: Active project membership and write scope required to delete time entries.', [], 403, [], $request->getTraceId());
        }
        $isAuthor = (string)$entry['actor_id'] === (string)$user['id'];
        if (!$isAuthor && !$this->policy->canManageMembers($user, $project, $m)) {
            return Response::error('Forbidden: Only the author or a project admin can delete this time entry.', [], 403, [], $request->getTraceId());
        }

        $this->govRepo->deleteTimeEntry($id);
        $this->logAudit($request, $user, 'PM_TIME_DELETED', 'pm_time_entries', $id, $entry, ['deleted' => true]);

        return Response::json(['id' => $id, 'deleted' => true], 'Time entry deleted.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/tasks/{id}/agent-usage
     */
    public function listAgentUsage(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Task not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $m)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $summary = $this->ledgerService->getTaskSummary($taskId);
        return Response::json([
            'usage_logs' => $summary['usage_logs'],
            'totals' => $summary['totals'],
        ], 'Agent usage logs retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/tasks/{id}/agent-usage
     */
    public function logAgentUsage(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if ($csrfErr = $this->verifySessionCsrf($request, $user)) {
            return $csrfErr;
        }
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Task not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project not found.', [], 404, [], $request->getTraceId());
        }
        $m = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $m)) {
            return Response::error('Forbidden: Project manage permission required to log agent usage.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $agentId = !empty($user['is_agent']) ? (string)$user['id'] : trim((string)($body['agent_id'] ?? $user['id']));

        try {
            $log = $this->ledgerService->logAgentUsage($task, $agentId, $body, $request->getTraceId());
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_AGENT_USAGE_LOGGED', 'pm_agent_usage_logs', (string)$log['id'], null, [
            'task_id' => $taskId,
            'model_name' => $log['model_name'],
            'total_tokens' => $log['total_tokens'],
            'cost_usd' => $log['cost_usd'],
        ]);

        return Response::json(['usage_log' => $log], 'Agent usage logged.', 201, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/ledger
     */
    public function projectLedger(Request $request, string $projectId): Response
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
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $ledger = $this->ledgerService->getProjectLedger($projectId);
        return Response::json($ledger, 'Project time and AI cost ledger retrieved.', 200, [], $request->getTraceId());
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
