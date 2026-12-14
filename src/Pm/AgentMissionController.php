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
use RuntimeException;
use Throwable;

/**
 * Nexus PM — Pillar 1: AI-Native & Agentic PM
 * Live Agent Mission Control + 1-Click Agent Brief Controller.
 */
class AgentMissionController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private AgentRepository $agentRepo;
    private GovernanceRepository $govRepo;
    private TaskLeaseService $leaseService;
    private TaskContextBuilder $contextBuilder;
    private TimeAndUsageService $ledgerService;
    private ApprovalService $approvalService;
    private ActivityService $activity;
    private ProjectPolicy $policy;
    private Auth $auth;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        AgentRepository $agentRepo,
        GovernanceRepository $govRepo,
        Auth $auth,
        RoleManager $roleMgr,
        ?Database $db,
        View $view,
        Csrf $csrf,
        Session $session,
        ?AuditLogger $audit = null,
        ?CollaborationRepository $collabRepo = null,
        ?string $lockDir = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->agentRepo = $agentRepo;
        $this->govRepo = $govRepo;
        $this->leaseService = new TaskLeaseService($agentRepo, $taskRepo, $db, $lockDir);
        $this->contextBuilder = new TaskContextBuilder($projectRepo, $taskRepo, $agentRepo);
        $this->ledgerService = new TimeAndUsageService($govRepo);
        $notif = $collabRepo !== null ? new NotificationService($collabRepo) : null;
        $this->approvalService = new ApprovalService($govRepo, $taskRepo, $projectRepo, $notif);
        $this->activity = new ActivityService($collabRepo, $db);
        $this->policy = new ProjectPolicy($roleMgr);
        $this->auth = $auth;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit ?? new AuditLogger($db);
    }

    /**
     * GET /projects/{projectId}/mission-control — Render Live Agent Mission Control UI.
     */
    public function missionControlPage(Request $req, string $projectId): Response
    {
        $user = $this->auth->user($req);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect(
                $appBase . '/auth/login?next=' . rawurlencode($appBase . '/projects/' . $projectId . '/mission-control')
            );
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project workspace.', [], 403, [], $req->getTraceId());
        }

        $this->session->start();
        $csrfToken = '';
        if ($this->session->getId() !== '') {
            try {
                $csrfToken = $this->csrf->generateToken($this->session->getId());
            } catch (Throwable) {
                $csrfToken = '';
            }
        }

        $mission = $this->buildMissionSnapshot($project);
        $canManage = $this->policy->canManageTasks($user, $project, $membership);

        $html = $this->view->render('pm.mission_control', [
            'project' => $project,
            'mission' => $mission,
            'canManage' => $canManage,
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
     * GET /api/v1/pm/projects/{projectId}/mission-control — Live Agent Mission Control JSON telemetry.
     */
    public function missionControlData(Request $req, string $projectId): Response
    {
        $user = $this->requireAuth($req, $err);
        if ($user === null) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have read access to this project workspace.', [], 403, [], $req->getTraceId());
        }

        $snapshot = $this->buildMissionSnapshot($project);

        return Response::json(
            $snapshot,
            'Agent mission control telemetry retrieved.',
            200,
            [],
            $req->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/mission-control/leases/{taskId}/revoke — Revoke an active agent lease.
     */
    public function revokeLease(Request $req, string $projectId, string $taskId): Response
    {
        $user = $this->requireAuth($req, $err);
        if ($user === null) {
            return $err;
        }
        $csrfErr = $this->verifySessionCsrf($req, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }

        $task = $this->taskRepo->findById($taskId);
        if ($task === null || (string)$task['project_id'] !== $projectId) {
            return Response::error('Work item not found in this project.', [], 404, [], $req->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        $canManage = $this->policy->canManageTasks($user, $project, $membership);
        $activeLease = $this->agentRepo->getActiveLeaseForTask($taskId);
        if ($activeLease === null) {
            return Response::error('No active lease found for this task.', [], 404, [], $req->getTraceId());
        }

        $isHolder = (string)($activeLease['holder_id'] ?? '') === (string)$user['id'];
        if (!$canManage && !$isHolder) {
            return Response::error('Forbidden: Project manage permission or active lease ownership required to revoke lease.', [], 403, [], $req->getTraceId());
        }

        $body = $req->getBody();
        $reason = trim((string)($body['reason'] ?? ''));

        try {
            $released = $this->leaseService->release($taskId, (string)$user['id'], $canManage);
        } catch (RuntimeException $e) {
            $code = in_array((int)$e->getCode(), [403, 404], true) ? (int)$e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $req->getTraceId());
        }

        $this->logAudit($req, $user, 'PM_MISSION_LEASE_REVOKE', 'pm_task_leases', (string)$released['id'], [
            'status' => 'active',
            'holder_id' => $released['holder_id'],
        ], [
            'status' => 'released',
            'task_id' => $taskId,
            'task_key' => $task['task_key'],
            'reason' => $reason !== '' ? $reason : null,
        ]);

        $summary = 'Revoked active agent lease on ' . (string)$task['task_key']
            . ' (holder: ' . (string)$released['holder_id'] . ')'
            . ($reason !== '' ? ' — ' . $reason : '');

        $this->activity->record(
            $projectId,
            $taskId,
            $user,
            'lease.revoked',
            $summary,
            [
                'task_key' => $task['task_key'],
                'lease_id' => $released['id'],
                'holder_id' => $released['holder_id'],
                'reason' => $reason !== '' ? $reason : null,
            ]
        );

        return Response::json(
            [
                'lease' => $released,
                'task_id' => $taskId,
                'task_key' => (string)$task['task_key'],
            ],
            'Active agent lease revoked.',
            200,
            [],
            $req->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/mission-control/approvals/{approvalId}/decide — Approve or reject HITL gate.
     */
    public function decideApproval(Request $req, string $projectId, string $approvalId): Response
    {
        $user = $this->requireAuth($req, $err);
        if ($user === null) {
            return $err;
        }
        $csrfErr = $this->verifySessionCsrf($req, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }

        $existing = $this->govRepo->findApprovalById($approvalId);
        if ($existing === null || (string)$existing['project_id'] !== $projectId) {
            return Response::error('Approval request not found in this project.', [], 404, [], $req->getTraceId());
        }

        if (!empty($user['is_agent'])) {
            return Response::error('Forbidden: AI agents cannot approve or reject Human-in-the-Loop gates.', [], 403, [], $req->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canVetTasks($user, $project, $membership)) {
            return Response::error('Forbidden: System Admin or Project Owner/Admin permission required to decide HITL approvals.', [], 403, [], $req->getTraceId());
        }

        $body = $req->getBody();
        $decision = strtolower(trim((string)($body['decision'] ?? '')));
        $reason = trim((string)($body['reason'] ?? ''));

        if (!in_array($decision, ['approve', 'reject'], true)) {
            return Response::error(
                'Invalid decision. Expected "approve" or "reject".',
                ['decision' => ['Decision must be either approve or reject.']],
                422,
                [],
                $req->getTraceId()
            );
        }

        if ($decision === 'reject' && $reason === '') {
            return Response::error(
                'A rejection reason is required.',
                ['reason' => ['Rejection reason cannot be empty.']],
                422,
                [],
                $req->getTraceId()
            );
        }

        try {
            if ($decision === 'approve') {
                $res = $this->approvalService->approve($approvalId, $user, $reason !== '' ? $reason : null);
                $decided = $res['approval'];
                $updatedTask = $res['updated_task'];
            } else {
                $decided = $this->approvalService->reject($approvalId, $user, $reason);
                $updatedTask = null;
            }
        } catch (Throwable $e) {
            $code = in_array((int)$e->getCode(), [403, 404, 409, 422], true) ? (int)$e->getCode() : 400;
            return Response::error($e->getMessage(), [], $code, [], $req->getTraceId());
        }

        $auditAction = $decision === 'approve' ? 'PM_APPROVAL_GRANTED' : 'PM_APPROVAL_REJECTED';
        $eventType = $decision === 'approve' ? 'approval.approved' : 'approval.rejected';
        $newStatus = $decision === 'approve' ? 'approved' : 'rejected';

        $this->logAudit($req, $user, $auditAction, 'pm_approvals', $approvalId, ['status' => 'pending'], [
            'status' => $newStatus,
            'reviewer_id' => (string)$user['id'],
            'reason' => $reason !== '' ? $reason : null,
        ]);

        $this->activity->record(
            $projectId,
            (string)$existing['task_id'],
            $user,
            $eventType,
            ($decision === 'approve' ? 'Approved' : 'Rejected') . ' HITL gate: ' . (string)$existing['summary'],
            [
                'approval_id' => $approvalId,
                'decision' => $decision,
                'reason' => $reason !== '' ? $reason : null,
                'action_type' => $existing['action_type'],
            ]
        );

        return Response::json(
            [
                'approval' => $decided,
                'updated_task' => $updatedTask,
                'decision' => $decision,
            ],
            $decision === 'approve' ? 'HITL request approved.' : 'HITL request rejected.',
            200,
            [],
            $req->getTraceId()
        );
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/tasks/{taskId}/agent-brief — 1-Click structured MCP Agent Brief.
     */
    public function taskAgentBrief(Request $req, string $projectId, string $taskId): Response
    {
        $user = $this->requireAuth($req, $err);
        if ($user === null) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }

        $task = $this->taskRepo->findById($taskId);
        if ($task === null || (string)$task['project_id'] !== $projectId) {
            return Response::error('Work item not found in this project.', [], 404, [], $req->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have read access to this work item.', [], 403, [], $req->getTraceId());
        }

        $context = $this->contextBuilder->build($project, $task);
        $taskLedger = $this->ledgerService->getTaskSummary($taskId);
        $projectLedger = $this->ledgerService->getProjectLedger($projectId);

        $allTasks = $this->taskRepo->listByProject($projectId, [], 500, 0)['tasks'];
        $taskById = [];
        foreach ($allTasks as $t) {
            $taskById[(string)$t['id']] = $t;
        }

        $criteria = $this->parseAcceptanceCriteria((string)($task['acceptance_criteria'] ?? ''));

        $upstreamBlockers = [];
        foreach (($context['dependencies']['blocked_by'] ?? []) as $edge) {
            $bid = (string)($edge['blocker_task_id'] ?? '');
            $bt = $taskById[$bid] ?? null;
            $upstreamBlockers[] = [
                'task_id' => $bid,
                'task_key' => $bt !== null ? (string)$bt['task_key'] : $bid,
                'title' => $bt !== null ? (string)$bt['title'] : 'Unknown work item',
                'status_slug' => $bt !== null ? (string)$bt['status_slug'] : 'unknown',
                'is_open' => $bt === null || (string)$bt['status_slug'] !== 'done',
            ];
        }

        $downstreamDependents = [];
        foreach (($context['dependencies']['blocks'] ?? []) as $edge) {
            $did = (string)($edge['blocked_task_id'] ?? '');
            $dt = $taskById[$did] ?? null;
            $downstreamDependents[] = [
                'task_id' => $did,
                'task_key' => $dt !== null ? (string)$dt['task_key'] : $did,
                'title' => $dt !== null ? (string)$dt['title'] : 'Unknown work item',
                'status_slug' => $dt !== null ? (string)$dt['status_slug'] : 'unknown',
            ];
        }

        $activeLease = $context['active_lease'];
        $now = time();
        $leaseStatus = $activeLease !== null ? [
            'state' => 'leased',
            'lease_id' => (string)$activeLease['id'],
            'holder_id' => (string)$activeLease['holder_id'],
            'holder_type' => (string)$activeLease['holder_type'],
            'expires_at' => (int)$activeLease['expires_at'],
            'remaining_seconds' => max(0, (int)$activeLease['expires_at'] - $now),
        ] : [
            'state' => 'unclaimed',
            'lease_id' => null,
            'holder_id' => null,
            'holder_type' => null,
            'expires_at' => null,
            'remaining_seconds' => 0,
        ];

        $budgetCap = $this->resolveProjectBudgetUsd($project);
        $projectSpent = (float)($projectLedger['totals']['total_cost_usd'] ?? 0.0);
        $taskSpent = (float)($taskLedger['totals']['total_cost_usd'] ?? 0.0);
        $budgetStatus = [
            'task_tokens' => (int)($taskLedger['totals']['total_tokens'] ?? 0),
            'task_cost_usd' => round($taskSpent, 6),
            'project_tokens' => (int)($projectLedger['totals']['total_tokens'] ?? 0),
            'project_cost_usd' => round($projectSpent, 6),
            'project_budget_usd' => $budgetCap,
            'project_remaining_usd' => $budgetCap !== null ? round(max(0.0, $budgetCap - $projectSpent), 6) : null,
            'allow_agent_claims' => (bool)($project['agent_policy']['allow_agent_claims'] ?? true),
            'require_human_approval' => (bool)($project['agent_policy']['require_human_approval'] ?? false),
            'default_lease_seconds' => (int)($project['agent_policy']['default_lease_seconds'] ?? 900),
        ];

        $brief = [
            'schema_version' => 'nexus.pm.agent_brief.v1',
            'workspace' => [
                'id' => (string)$project['id'],
                'project_key' => (string)$project['project_key'],
                'name' => (string)$project['name'],
                'status' => (string)$project['status'],
            ],
            'ticket' => [
                'id' => (string)$task['id'],
                'task_key' => (string)$task['task_key'],
                'item_type' => (string)$task['item_type'],
                'title' => (string)$task['title'],
                'description' => (string)($task['description'] ?? ''),
                'status_slug' => (string)$task['status_slug'],
                'priority' => (string)$task['priority'],
                'story_points' => $task['story_points'] ?? null,
                'due_date' => $task['due_date'] ?? null,
                'labels' => (array)($task['labels'] ?? []),
            ],
            'acceptance_criteria' => $criteria,
            'upstream_blockers' => $upstreamBlockers,
            'downstream_dependents' => $downstreamDependents,
            'lease_status' => $leaseStatus,
            'budget_status' => $budgetStatus,
        ];

        $markdown = $this->formatBriefMarkdown($brief);

        return Response::json(
            [
                'brief' => $brief,
                'prompt_markdown' => $markdown,
            ],
            'Structured AI agent execution brief generated.',
            200,
            [],
            $req->getTraceId()
        );
    }

    // ── Snapshot & Formatting Helpers ────────────────────────────────────────

    /**
     * @param array<string, mixed> $project
     * @return array<string, mixed>
     */
    private function buildMissionSnapshot(array $project): array
    {
        $projectId = (string)$project['id'];
        $now = time();

        $allTasks = $this->taskRepo->listByProject($projectId, [], 500, 0)['tasks'];
        $taskById = [];
        foreach ($allTasks as $t) {
            $taskById[(string)$t['id']] = $t;
        }

        $agents = $this->agentRepo->listAgents();
        $agentById = [];
        foreach ($agents as $ag) {
            $agentById[(string)$ag['id']] = $ag;
        }

        $members = $this->projectRepo->getMembers($projectId);
        $memberIds = [];
        foreach ($members as $m) {
            $mid = (string)($m['user_id'] ?? $m['member_id'] ?? '');
            if ($mid !== '') {
                $memberIds[$mid] = true;
            }
        }

        $rawLeases = $this->agentRepo->listActiveLeases($projectId);
        $leaseCountByHolder = [];
        $activeLeases = [];
        foreach ($rawLeases as $ls) {
            $tid = (string)$ls['task_id'];
            $hid = (string)$ls['holder_id'];
            $leaseCountByHolder[$hid] = ($leaseCountByHolder[$hid] ?? 0) + 1;
            $t = $taskById[$tid] ?? null;
            $ag = $agentById[$hid] ?? null;
            $expiresAt = (int)$ls['expires_at'];

            $activeLeases[] = [
                'id' => (string)$ls['id'],
                'task_id' => $tid,
                'task_key' => $t !== null ? (string)$t['task_key'] : $tid,
                'task_title' => $t !== null ? (string)$t['title'] : 'Unknown work item',
                'task_status' => $t !== null ? (string)$t['status_slug'] : 'unknown',
                'holder_id' => $hid,
                'holder_type' => (string)$ls['holder_type'],
                'agent_name' => $ag !== null ? (string)$ag['name'] : $hid,
                'agent_slug' => $ag !== null ? (string)$ag['slug'] : '',
                'model_hint' => $ag !== null ? ($ag['model_hint'] ?? null) : null,
                'claimed_at' => (string)$ls['claimed_at'],
                'heartbeat_at' => (string)$ls['heartbeat_at'],
                'expires_at' => $expiresAt,
                'remaining_seconds' => max(0, $expiresAt - $now),
            ];
        }

        $usageLogs = $this->govRepo->listAgentUsageByProject($projectId);
        $ledger = $this->ledgerService->getProjectLedger($projectId);

        $byTaskMap = [];
        $byAgentMap = [];
        foreach ($usageLogs as $u) {
            $tid = (string)$u['task_id'];
            $aid = (string)$u['agent_id'];
            $tokens = (int)($u['total_tokens'] ?? 0);
            $cost = (float)($u['cost_usd'] ?? 0.0);

            if (!isset($byTaskMap[$tid])) {
                $t = $taskById[$tid] ?? null;
                $byTaskMap[$tid] = [
                    'task_id' => $tid,
                    'task_key' => $t !== null ? (string)$t['task_key'] : $tid,
                    'title' => $t !== null ? (string)$t['title'] : 'Unknown work item',
                    'status_slug' => $t !== null ? (string)$t['status_slug'] : 'unknown',
                    'calls' => 0,
                    'total_tokens' => 0,
                    'cost_usd' => 0.0,
                ];
            }
            $byTaskMap[$tid]['calls']++;
            $byTaskMap[$tid]['total_tokens'] += $tokens;
            $byTaskMap[$tid]['cost_usd'] = round($byTaskMap[$tid]['cost_usd'] + $cost, 6);

            if (!isset($byAgentMap[$aid])) {
                $ag = $agentById[$aid] ?? null;
                $byAgentMap[$aid] = [
                    'agent_id' => $aid,
                    'name' => $ag !== null ? (string)$ag['name'] : $aid,
                    'slug' => $ag !== null ? (string)$ag['slug'] : '',
                    'model_hint' => $ag !== null ? ($ag['model_hint'] ?? null) : null,
                    'calls' => 0,
                    'total_tokens' => 0,
                    'cost_usd' => 0.0,
                ];
            }
            $byAgentMap[$aid]['calls']++;
            $byAgentMap[$aid]['total_tokens'] += $tokens;
            $byAgentMap[$aid]['cost_usd'] = round($byAgentMap[$aid]['cost_usd'] + $cost, 6);
        }

        $byTask = array_values($byTaskMap);
        usort($byTask, static fn(array $a, array $b): int => $b['cost_usd'] <=> $a['cost_usd']);

        $byAgent = array_values($byAgentMap);
        usort($byAgent, static fn(array $a, array $b): int => $b['cost_usd'] <=> $a['cost_usd']);

        $roster = [];
        foreach ($agents as $ag) {
            $aid = (string)$ag['id'];
            $agBurn = $byAgentMap[$aid] ?? ['calls' => 0, 'total_tokens' => 0, 'cost_usd' => 0.0];
            $roster[] = [
                'id' => $aid,
                'name' => (string)$ag['name'],
                'slug' => (string)$ag['slug'],
                'model_hint' => $ag['model_hint'] ?? null,
                'capabilities' => (array)($ag['capabilities'] ?? []),
                'status' => (string)$ag['status'],
                'is_project_member' => isset($memberIds[$aid]),
                'active_lease_count' => $leaseCountByHolder[$aid] ?? 0,
                'calls' => (int)$agBurn['calls'],
                'total_tokens' => (int)$agBurn['total_tokens'],
                'cost_usd' => (float)$agBurn['cost_usd'],
            ];
        }

        $pendingRaw = $this->govRepo->listApprovalsByProject($projectId, 'pending', 50);
        $pendingApprovals = [];
        foreach ($pendingRaw as $ap) {
            $tid = (string)$ap['task_id'];
            $rid = (string)$ap['requester_id'];
            $t = $taskById[$tid] ?? null;
            $ag = $agentById[$rid] ?? null;
            $ap['task_key'] = $t !== null ? (string)$t['task_key'] : $tid;
            $ap['task_title'] = $t !== null ? (string)$t['title'] : 'Unknown work item';
            $ap['requester_name'] = $ag !== null ? (string)$ag['name'] : $rid;
            $pendingApprovals[] = $ap;
        }

        $totals = (array)($ledger['totals'] ?? []);
        $budgetCap = $this->resolveProjectBudgetUsd($project);
        $spentUsd = (float)($totals['total_cost_usd'] ?? 0.0);

        $briefTasks = array_map(static fn(array $t): array => [
            'id' => (string)$t['id'],
            'task_key' => (string)$t['task_key'],
            'title' => (string)$t['title'],
            'status_slug' => (string)$t['status_slug'],
            'priority' => (string)$t['priority'],
        ], $allTasks);

        return [
            'project' => [
                'id' => $projectId,
                'project_key' => (string)$project['project_key'],
                'name' => (string)$project['name'],
                'agent_policy' => (array)($project['agent_policy'] ?? []),
            ],
            'server_time' => $now,
            'active_leases' => $activeLeases,
            'agents' => $roster,
            'burn' => [
                'totals' => [
                    'agent_calls' => (int)($totals['agent_calls'] ?? 0),
                    'prompt_tokens' => (int)($totals['prompt_tokens'] ?? 0),
                    'completion_tokens' => (int)($totals['completion_tokens'] ?? 0),
                    'total_tokens' => (int)($totals['total_tokens'] ?? 0),
                    'total_cost_usd' => round($spentUsd, 6),
                    'budget_usd' => $budgetCap,
                    'budget_remaining_usd' => $budgetCap !== null ? round(max(0.0, $budgetCap - $spentUsd), 6) : null,
                    'budget_pct' => ($budgetCap !== null && $budgetCap > 0) ? round(($spentUsd / $budgetCap) * 100, 1) : null,
                ],
                'by_task' => $byTask,
                'by_agent' => $byAgent,
                'by_model' => (array)($ledger['by_model'] ?? []),
            ],
            'pending_approvals' => $pendingApprovals,
            'tasks' => $briefTasks,
        ];
    }

    /**
     * @param array<string, mixed> $project
     */
    private function resolveProjectBudgetUsd(array $project): ?float
    {
        $settings = (array)($project['settings'] ?? []);
        foreach (['ai_budget_usd', 'budget_usd'] as $k) {
            if (isset($settings[$k]) && is_numeric($settings[$k]) && (float)$settings[$k] > 0) {
                return round((float)$settings[$k], 2);
            }
        }
        return null;
    }

    /**
     * Parse Markdown checklist acceptance criteria into checked and unchecked lists.
     *
     * @return array{checked: array<int, string>, unchecked: array<int, string>, total: int}
     */
    private function parseAcceptanceCriteria(string $raw): array
    {
        $checked = [];
        $unchecked = [];
        $lines = preg_split('/\r\n|\r|\n/', trim($raw)) ?: [];
        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }
            if (preg_match('/^[-*]\s*\[[xX]\]\s*(.+)$/', $trimmed, $m) === 1) {
                $checked[] = trim($m[1]);
            } elseif (preg_match('/^[-*]\s*\[\s*\]\s*(.+)$/', $trimmed, $m) === 1) {
                $unchecked[] = trim($m[1]);
            } elseif (preg_match('/^[-*]\s+(.+)$/', $trimmed, $m) === 1) {
                $unchecked[] = trim($m[1]);
            } else {
                $unchecked[] = $trimmed;
            }
        }
        return [
            'checked' => $checked,
            'unchecked' => $unchecked,
            'total' => count($checked) + count($unchecked),
        ];
    }

    /**
     * Compile a structured, copy-ready MCP execution prompt brief.
     *
     * @param array<string, mixed> $brief
     */
    private function formatBriefMarkdown(array $brief): string
    {
        $ws = $brief['workspace'];
        $tk = $brief['ticket'];
        $ac = $brief['acceptance_criteria'];
        $lease = $brief['lease_status'];
        $budget = $brief['budget_status'];

        $lines = [
            '# MCP Agent Execution Brief — ' . $tk['task_key'],
            '',
            '## Workspace & Work Item',
            '- **Workspace:** ' . $ws['project_key'] . ' — ' . $ws['name'] . ' (`' . $ws['id'] . '`)',
            '- **Ticket:** ' . $tk['task_key'] . ' (`' . $tk['id'] . '`)',
            '- **Title:** ' . $tk['title'],
            '- **Type / Priority / Status:** ' . strtoupper((string)$tk['item_type']) . ' · ' . strtoupper((string)$tk['priority']) . ' · `' . $tk['status_slug'] . '`',
            '',
            '## Description',
            $tk['description'] !== '' ? $tk['description'] : '_No description provided._',
            '',
            '## Acceptance Criteria (' . count($ac['checked']) . '/' . $ac['total'] . ' complete)',
        ];

        if ($ac['unchecked'] !== []) {
            $lines[] = '### Remaining (Unchecked)';
            foreach ($ac['unchecked'] as $item) {
                $lines[] = '- [ ] ' . $item;
            }
        }
        if ($ac['checked'] !== []) {
            $lines[] = '### Completed (Checked)';
            foreach ($ac['checked'] as $item) {
                $lines[] = '- [x] ' . $item;
            }
        }
        if ($ac['total'] === 0) {
            $lines[] = '_No explicit acceptance criteria recorded._';
        }

        $lines[] = '';
        $lines[] = '## Upstream Blockers';
        if ($brief['upstream_blockers'] === []) {
            $lines[] = '- None (task is unblocked).';
        } else {
            foreach ($brief['upstream_blockers'] as $b) {
                $flag = !empty($b['is_open']) ? 'OPEN BLOCKER' : 'RESOLVED';
                $lines[] = '- [' . $flag . '] ' . $b['task_key'] . ' — ' . $b['title'] . ' (`' . $b['status_slug'] . '`)';
            }
        }

        $lines[] = '';
        $lines[] = '## Downstream Dependents';
        if ($brief['downstream_dependents'] === []) {
            $lines[] = '- None.';
        } else {
            foreach ($brief['downstream_dependents'] as $d) {
                $lines[] = '- ' . $d['task_key'] . ' — ' . $d['title'] . ' (`' . $d['status_slug'] . '`)';
            }
        }

        $lines[] = '';
        $lines[] = '## Lease & Budget Status';
        if ($lease['state'] === 'leased') {
            $lines[] = '- **Lease:** ACTIVE — held by `' . $lease['holder_id'] . '` (' . $lease['holder_type'] . '), ' . $lease['remaining_seconds'] . 's remaining.';
        } else {
            $lines[] = '- **Lease:** UNCLAIMED (default TTL: ' . $budget['default_lease_seconds'] . 's; agent claims ' . ($budget['allow_agent_claims'] ? 'ENABLED' : 'DISABLED') . ').';
        }
        $lines[] = '- **Task AI Burn:** ' . number_format((int)$budget['task_tokens']) . ' tokens ($' . number_format((float)$budget['task_cost_usd'], 4) . ' USD)';
        $budgetLine = '- **Project AI Burn:** ' . number_format((int)$budget['project_tokens']) . ' tokens ($' . number_format((float)$budget['project_cost_usd'], 4) . ' USD)';
        if ($budget['project_budget_usd'] !== null) {
            $budgetLine .= ' / $' . number_format((float)$budget['project_budget_usd'], 2) . ' budget ($' . number_format((float)$budget['project_remaining_usd'], 4) . ' remaining)';
        }
        $lines[] = $budgetLine;
        $lines[] = '- **HITL Approval Gate:** ' . ($budget['require_human_approval'] ? 'REQUIRED before guarded transitions' : 'Optional / policy-driven');

        $lines[] = '';
        $lines[] = '## MCP Execution Protocol';
        $lines[] = '1. Call `pm_claim_task` for `' . $tk['id'] . '` before modifying code.';
        $lines[] = '2. Call `pm_get_task_context` to verify latest version & handoff trail.';
        $lines[] = '3. Record token/USD spend via `pm_log_agent_usage` and post a structured summary via `pm_post_handoff` before releasing the lease.';

        return implode("\n", $lines);
    }

    // ── Auth, CSRF & Audit Helpers ───────────────────────────────────────────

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
        } catch (Throwable) {
        }
    }
}
