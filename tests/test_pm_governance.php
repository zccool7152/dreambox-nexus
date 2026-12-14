<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Nexus PM — Sprint 7 Automated Verification Suite
 * Tests: HITL Approval Gate Enforcement (agent cannot approve; human cannot self-approve; reviewer approves & applies diff;
 *        rejection requires reason), Time & AI Token/Cost Rollup Accuracy, GDPR Art 20 Export & Art 17 Anonymization of PM data,
 *        MonitorController pm_health telemetry, AuditLogger chain, OpenAPI parity & Frontend CSP/XSS invariants.
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Compliance\GdprManager;
use Nexus\Core\Autoloader;
use Nexus\Core\Request;
use Nexus\Core\Router;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Monitor\MonitorController;
use Nexus\Pm\AgentRepository;
use Nexus\Pm\AgentTokenService;
use Nexus\Pm\CollaborationRepository;
use Nexus\Pm\CommentService;
use Nexus\Pm\GovernanceController;
use Nexus\Pm\GovernanceRepository;
use Nexus\Pm\NotificationService;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskRepository;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\Storage\Storage;
use Nexus\View\View;

$autoloader = new Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

$passed = 0;
$failed = 0;
$assert = static function (string $label, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  \033[0;32m✔\033[0m {$label}\n";
    } else {
        $failed++;
        echo "  \033[0;31m✘\033[0m {$label}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
};

echo "\n\033[1;36m[Nexus PM — Sprint 7 Automated Verification]\033[0m\n";

$tmpDir = sys_get_temp_dir() . '/nexus_pm_s7_' . bin2hex(random_bytes(5));
@mkdir($tmpDir . '/storage/private/exports', 0700, true);

// In-memory MongoDB Database double (exercises exact MongoDB driver paths without touching live DB)
$db = new class(['driver' => 'mongodb']) extends Database {
    /** @var array<string, array<int, array<string, mixed>>> */
    public array $cols = [];

    public function getDriver(): string { return 'mongodb'; }
    public function isSql(): bool { return false; }
    public function isAlive(): bool { return true; }

    public function mongoInsert(string $collection, array $document): string
    {
        $this->cols[$collection][] = $document;
        return (string)($document['id'] ?? bin2hex(random_bytes(6)));
    }

    public function mongoFind(string $collection, array $filter = [], array $options = []): array
    {
        $rows = array_values(array_filter(
            $this->cols[$collection] ?? [],
            fn(array $doc): bool => $this->matches($doc, $filter)
        ));
        if (!empty($options['limit'])) {
            $rows = array_slice($rows, 0, (int)$options['limit']);
        }
        return $rows;
    }

    public function mongoFindOne(string $collection, array $filter = [], array $options = []): ?array
    {
        $rows = $this->mongoFind($collection, $filter, ['limit' => 1]);
        return $rows[0] ?? null;
    }

    public function mongoCount(string $collection, array $filter = []): int
    {
        return count($this->mongoFind($collection, $filter));
    }

    public function mongoCommand(array $command): array
    {
        if (isset($command['findAndModify'])) {
            $col = (string)$command['findAndModify'];
            $id = (string)($command['query']['id'] ?? 'seq');
            $this->cols['_seq'][$col . ':' . $id] = (int)($this->cols['_seq'][$col . ':' . $id] ?? 0) + 1;
            return [['value' => ['task_seq' => $this->cols['_seq'][$col . ':' . $id]]]];
        }
        return [];
    }

    public function mongoUpdate(string $collection, array $filter, array $update, array $options = []): int
    {
        $count = 0;
        $multi = !empty($options['multi']);
        foreach ($this->cols[$collection] ?? [] as $i => $doc) {
            if ($this->matches($doc, $filter)) {
                if (isset($update['$set']) && is_array($update['$set'])) {
                    foreach ($update['$set'] as $k => $v) {
                        $this->cols[$collection][$i][$k] = $v;
                    }
                }
                $count++;
                if (!$multi) {
                    break;
                }
            }
        }
        return $count;
    }

    public function mongoDelete(string $collection, array $filter = [], array $options = []): int
    {
        $before = count($this->cols[$collection] ?? []);
        $this->cols[$collection] = array_values(array_filter(
            $this->cols[$collection] ?? [],
            fn(array $doc): bool => !$this->matches($doc, $filter)
        ));
        return $before - count($this->cols[$collection]);
    }

    private function matches(array $doc, array $filter): bool
    {
        foreach ($filter as $k => $v) {
            if (($doc[$k] ?? null) !== $v) {
                return false;
            }
        }
        return true;
    }
};

$projectRepo = new ProjectRepository($db, $tmpDir);
$taskRepo = new TaskRepository($db, $tmpDir);
$agentRepo = new AgentRepository($db, $tmpDir);
$collabRepo = new CollaborationRepository($db, $tmpDir);
$govRepo = new GovernanceRepository($db, $tmpDir);
$tokenService = new AgentTokenService($agentRepo);
$roleMgr = new RoleManager(null);
$session = new Session(null);
$csrf = new Csrf('test_app_key_sprint7_secret_1234');
$audit = new AuditLogger(null, $tmpDir . '/audit_s7.json');
$view = new View($baseDir . '/resources/views');

$fakeAuth = new class($session, new Hasher(), $db, $tokenService) extends Auth {
    public ?array $stubUser = null;
    private AgentTokenService $svc;
    public function __construct(Session $s, Hasher $h, ?Database $db, AgentTokenService $svc)
    {
        parent::__construct($s, $h, $db);
        $this->svc = $svc;
    }
    public function user(Request $request): ?array
    {
        $bearer = $request->getBearerToken();
        if ($bearer !== null && str_starts_with($bearer, AgentTokenService::TOKEN_PREFIX)) {
            return $this->svc->authenticate($bearer);
        }
        return $this->stubUser;
    }
};

$ctrl = new GovernanceController($projectRepo, $taskRepo, $govRepo, $collabRepo, $fakeAuth, $roleMgr, $view, $csrf, $session, $audit);

// Seed project, human owner (Alice), human member (Bob), task, and AI agent
$proj = $projectRepo->create(['project_key' => 'GOV', 'name' => 'Governance Workspace', 'visibility' => 'private'], 'usr_alice');
$pid = (string)$proj['id'];
$projectRepo->upsertMember($pid, 'usr_bob', 'member', 'human');
$task = $taskRepo->create($pid, 'GOV', ['title' => 'Deploy Production Release', 'status_slug' => 'review', 'priority' => 'medium'], 'usr_alice');
$tid = (string)$task['id'];

$agent = $agentRepo->createAgent(['name' => 'Deploy Agent', 'slug' => 'deploy-bot'], 'usr_alice');
$projectRepo->upsertMember($pid, (string)$agent['id'], 'member', 'agent');
$agentTok = $tokenService->mintToken((string)$agent['id'], 'Agent Key', ['pm:read', 'pm:write', 'pm:claim'], [$pid], 7, 'usr_alice')['plaintext_token'];

$session->start();
$csrfTok = $csrf->generateToken($session->getId());

// 1. AI agent submits HITL approval request (201, owner notified)
$resReq = $ctrl->requestApproval(new Request('POST', "/api/v1/pm/projects/{$pid}/approvals", ['authorization' => 'Bearer ' . $agentTok], [], [
    'task_id' => $tid,
    'action_type' => 'status_transition',
    'summary' => 'Move release task to done and elevate priority to high',
    'proposal' => ['status_slug' => 'done', 'priority' => 'high'],
]), $pid);
$apr = json_decode($resReq->getContent(), true)['data']['approval'] ?? [];
$aprId = (string)($apr['id'] ?? '');
$aliceNotifs = $collabRepo->listNotificationsByRecipient('usr_alice', false, 10);

$assert(
    'AI agent queues HITL approval request (201) with before/after diff and notifies human project owner',
    $resReq->getStatusCode() === 201
    && ($apr['status'] ?? '') === 'pending'
    && ($apr['before_state']['status_slug'] ?? '') === 'review'
    && ($apr['proposal']['status_slug'] ?? '') === 'done'
    && count($aliceNotifs) >= 1
);

// 2. AI agent is strictly blocked from approving HITL gate (403)
$resAgentApprove = $ctrl->approve(new Request('POST', "/api/v1/pm/approvals/{$aprId}/approve", ['authorization' => 'Bearer ' . $agentTok], [], [
    'reason' => 'Self-approving as agent',
]), $aprId);
$assert('AI agent cannot self-approve or approve any HITL gate (403 Forbidden)', $resAgentApprove->getStatusCode() === 403);

// 3. Human requester cannot self-approve their own proposal (403)
$fakeAuth->stubUser = ['id' => 'usr_bob', 'roles' => ['Developer'], 'guard' => 'session'];
$resBobReq = $ctrl->requestApproval(new Request('POST', "/api/v1/pm/projects/{$pid}/approvals", ['x-csrf-token' => $csrfTok], [], [
    'task_id' => $tid,
    'action_type' => 'priority_override',
    'summary' => 'Bob requests critical priority',
    'proposal' => ['priority' => 'critical'],
]), $pid);
$bobAprId = (string)(json_decode($resBobReq->getContent(), true)['data']['approval']['id'] ?? '');
$resBobSelfApprove = $ctrl->approve(new Request('POST', "/api/v1/pm/approvals/{$bobAprId}/approve", ['x-csrf-token' => $csrfTok], [], [
    'reason' => 'Approving my own request',
]), $bobAprId);
$assert('Human requester cannot self-approve their own HITL request (403 separation of duties)', $resBobSelfApprove->getStatusCode() === 403);

// 4. Human owner approves agent proposal (200) and applies proposed fields to task
$fakeAuth->stubUser = ['id' => 'usr_alice', 'roles' => ['Developer'], 'guard' => 'session'];
$resAliceApprove = $ctrl->approve(new Request('POST', "/api/v1/pm/approvals/{$aprId}/approve", ['x-csrf-token' => $csrfTok], [], [
    'reason' => 'Verified green CI and compliance checks.',
]), $aprId);
$bAliceApprove = json_decode($resAliceApprove->getContent(), true)['data'] ?? [];
$refreshedTask = $taskRepo->findById($tid);

$assert(
    'Human reviewer approves agent HITL gate (200) and atomically applies proposed status_slug & priority',
    $resAliceApprove->getStatusCode() === 200
    && ($bAliceApprove['approval']['status'] ?? '') === 'approved'
    && ($bAliceApprove['approval']['reviewer_id'] ?? '') === 'usr_alice'
    && ($refreshedTask['status_slug'] ?? '') === 'done'
    && ($refreshedTask['priority'] ?? '') === 'high'
);

// 5. Rejection enforces non-empty reason (422) and succeeds with reason (200)
$resRejectEmpty = $ctrl->reject(new Request('POST', "/api/v1/pm/approvals/{$bobAprId}/reject", ['x-csrf-token' => $csrfTok], [], [
    'reason' => '',
]), $bobAprId);
$resRejectOk = $ctrl->reject(new Request('POST', "/api/v1/pm/approvals/{$bobAprId}/reject", ['x-csrf-token' => $csrfTok], [], [
    'reason' => 'Not warranted for this release window.',
]), $bobAprId);
$assert(
    'HITL rejection requires a non-empty reason (422) and records rejected status with reason (200)',
    $resRejectEmpty->getStatusCode() === 422
    && $resRejectOk->getStatusCode() === 200
    && (json_decode($resRejectOk->getContent(), true)['data']['approval']['status'] ?? '') === 'rejected'
);

// 6. Time Entries & AI Agent Token/Cost Ledger Rollup Accuracy
$ctrl->logTimeEntry(new Request('POST', "/api/v1/pm/tasks/{$tid}/time-entries", ['x-csrf-token' => $csrfTok], [], [
    'minutes' => 90,
    'billable' => true,
    'note' => 'Architecture & security review',
]), $tid);
$ctrl->logTimeEntry(new Request('POST', "/api/v1/pm/tasks/{$tid}/time-entries", ['x-csrf-token' => $csrfTok], [], [
    'minutes' => 30,
    'billable' => false,
    'note' => 'Internal sync',
]), $tid);

$ctrl->logAgentUsage(new Request('POST', "/api/v1/pm/tasks/{$tid}/agent-usage", ['authorization' => 'Bearer ' . $agentTok], [], [
    'model_name' => 'gemini-2.5-pro',
    'prompt_tokens' => 4200,
    'completion_tokens' => 800,
    'cost_usd' => 0.01525,
    'duration_ms' => 1450,
]), $tid);
$ctrl->logAgentUsage(new Request('POST', "/api/v1/pm/tasks/{$tid}/agent-usage", ['authorization' => 'Bearer ' . $agentTok], [], [
    'model_name' => 'gemini-2.5-flash',
    'prompt_tokens' => 2000,
    'completion_tokens' => 500,
    'cost_usd' => 0.00175,
    'duration_ms' => 420,
]), $tid);

$resLedger = $ctrl->projectLedger(new Request('GET', "/api/v1/pm/projects/{$pid}/ledger"), $pid);
$ledger = json_decode($resLedger->getContent(), true)['data'] ?? [];
$totals = $ledger['totals'] ?? [];

$assert(
    'Time & AI Cost Ledger accurately aggregates minutes/hours, billable minutes, tokens, USD cost, and per-model breakdown',
    $resLedger->getStatusCode() === 200
    && ($totals['total_minutes'] ?? 0) === 120
    && (float)($totals['total_hours'] ?? 0) === 2.0
    && ($totals['billable_minutes'] ?? 0) === 90
    && ($totals['total_tokens'] ?? 0) === 7500
    && abs((float)($totals['total_cost_usd'] ?? 0) - 0.017) < 0.000001
    && isset($ledger['by_model']['gemini-2.5-pro'], $ledger['by_model']['gemini-2.5-flash'])
);

// 7. GDPR Art 20 Export & Art 17 Erasure / Anonymization of PM Comments, Tasks & Time Entries
$db->mongoInsert('users', ['id' => 'usr_alice', 'name' => 'Alice Dev', 'email' => 'alice@example.test', 'status' => 'active']);
$cmtSvc = new CommentService($collabRepo, new NotificationService($collabRepo), $agentRepo);
$cmtSvc->postComment($task, 'Sensitive human note by Alice', 'usr_alice', 'human');
$taskRepo->update($tid, ['assignee_id' => 'usr_alice']);

$storage = new Storage($tmpDir . '/storage');
$gdpr = new GdprManager($db, $storage);
$exported = $gdpr->exportData('usr_alice');
$hasPmExport = count($exported['pm_data']['comments'] ?? []) >= 1
    && count($exported['pm_data']['tasks'] ?? []) >= 1
    && count($exported['pm_data']['time_entries'] ?? []) >= 2;

$gdpr->eraseData('usr_alice', false);
$erasedComments = $db->mongoFind('pm_comments', ['task_id' => $tid]);
$erasedTask = $db->mongoFindOne('pm_tasks', ['id' => $tid]);
$erasedNotifs = $db->mongoFind('pm_notifications', ['recipient_id' => 'usr_alice']);

$assert(
    'GdprManager exports PM comments/tasks/time entries (Art 20) and anonymizes them on erasure (Art 17)',
    $hasPmExport
    && ($erasedComments[0]['body_raw'] ?? '') === '[REDACTED BY GDPR ERASURE]'
    && ($erasedComments[0]['author_id'] ?? '') !== 'usr_alice'
    && is_array($erasedTask) && array_key_exists('assignee_id', $erasedTask) && $erasedTask['assignee_id'] === null
    && ($erasedTask['created_by'] ?? '') !== 'usr_alice'
    && count($erasedNotifs) === 0
);

// 8. MonitorController::overview() includes live pm_health telemetry
$monCtrl = new MonitorController($db, new Router());
$resMon = $monCtrl->overview(new Request('GET', '/api/v1/monitor/overview'));
$monData = json_decode($resMon->getContent(), true)['data'] ?? [];
$pmHealth = $monData['pm_health'] ?? [];

$assert(
    'MonitorController::overview() reports live pm_health (pending_approvals, agent_calls, total_ai_cost_usd)',
    $resMon->getStatusCode() === 200
    && ($pmHealth['status'] ?? '') === 'healthy'
    && ($pmHealth['pending_approvals'] ?? -1) === 0
    && ($pmHealth['agent_calls'] ?? 0) === 2
    && abs((float)($pmHealth['total_ai_cost_usd'] ?? 0) - 0.017) < 0.000001
);

// 9. AuditLogger chain integrity
$chain = $audit->verifyChain();
$assert('AuditLogger cryptographic hash chain remains intact after Sprint 7 governance mutations', ($chain['intact'] ?? false) === true && ($chain['total_verified'] ?? 0) >= 5, json_encode($chain));

// 10. OpenAPI 3.0.3 & Frontend CSP/XSS Invariants
$openApi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$aprView = (string)file_get_contents($baseDir . '/resources/views/pm/approvals.php');
$govJs = (string)file_get_contents($baseDir . '/js/pm-governance.js');
$monView = (string)file_get_contents($baseDir . '/resources/views/monitor/dashboard.php');

$assert(
    'OpenAPI declares Sprint 7 governance/ledger contracts; Approvals & Monitor views pass CSP/XSS invariants',
    str_contains($openApi, '/api/v1/pm/projects/{projectId}/approvals:')
    && str_contains($openApi, '/api/v1/pm/approvals/{id}/approve:')
    && str_contains($openApi, '/api/v1/pm/tasks/{id}/time-entries:')
    && str_contains($openApi, '/api/v1/pm/tasks/{id}/agent-usage:')
    && str_contains($openApi, 'PmApproval:')
    && str_contains($openApi, 'PmTimeEntry:')
    && str_contains($openApi, 'PmAgentUsageLog:')
    && !str_contains($aprView, '<style')
    && !preg_match('/\sstyle="/i', $aprView)
    && !preg_match('/\.innerHTML\s*=|document\.write|\beval\s*\(/', $govJs)
    && str_contains($monView, 'card-pm-health')
);

// 11. Phase 2 Regression Tests: F-15 (Viewer & pm:read Agent Blocked from Governance Mutations) & F-12 (Member Cannot Approve Vetting Task)
$projectRepo->upsertMember($pid, 'usr_viewer', 'viewer', 'human');
$readOnlyAgentTok = $tokenService->mintToken((string)$agent['id'], 'ReadOnly Key', ['pm:read'], [$pid], 7, 'usr_alice')['plaintext_token'];

$fakeAuth->stubUser = ['id' => 'usr_viewer', 'roles' => ['Member'], 'guard' => 'session'];
$resViewerApr = $ctrl->requestApproval(new Request('POST', "/api/v1/pm/projects/{$pid}/approvals", ['x-csrf-token' => $csrfTok], [], [
    'task_id' => $tid,
    'action_type' => 'status_transition',
    'summary' => 'Viewer attempting approval request',
    'proposal' => ['priority' => 'low'],
]), $pid);
$resViewerTime = $ctrl->logTimeEntry(new Request('POST', "/api/v1/pm/tasks/{$tid}/time-entries", ['x-csrf-token' => $csrfTok], [], [
    'minutes' => 15,
]), $tid);
$resViewerUsage = $ctrl->logAgentUsage(new Request('POST', "/api/v1/pm/tasks/{$tid}/agent-usage", ['x-csrf-token' => $csrfTok], [], [
    'model_name' => 'gemini-2.5-flash',
    'prompt_tokens' => 100,
]), $tid);
$assert(
    'F-15: Read-only viewer is blocked (403) from requesting approvals, logging time, or logging agent usage',
    $resViewerApr->getStatusCode() === 403
    && $resViewerTime->getStatusCode() === 403
    && $resViewerUsage->getStatusCode() === 403
);

$resRoAgentApr = $ctrl->requestApproval(new Request('POST', "/api/v1/pm/projects/{$pid}/approvals", ['authorization' => 'Bearer ' . $readOnlyAgentTok], [], [
    'task_id' => $tid,
    'action_type' => 'status_transition',
    'summary' => 'pm:read agent attempting approval request',
    'proposal' => ['priority' => 'low'],
]), $pid);
$resRoAgentTime = $ctrl->logTimeEntry(new Request('POST', "/api/v1/pm/tasks/{$tid}/time-entries", ['authorization' => 'Bearer ' . $readOnlyAgentTok], [], [
    'minutes' => 15,
]), $tid);
$resRoAgentUsage = $ctrl->logAgentUsage(new Request('POST', "/api/v1/pm/tasks/{$tid}/agent-usage", ['authorization' => 'Bearer ' . $readOnlyAgentTok], [], [
    'model_name' => 'gemini-2.5-flash',
    'prompt_tokens' => 100,
]), $tid);
$assert(
    'F-15: pm:read-only agent token is blocked (403) from requesting approvals, logging time, or logging agent usage',
    $resRoAgentApr->getStatusCode() === 403
    && $resRoAgentTime->getStatusCode() === 403
    && $resRoAgentUsage->getStatusCode() === 403
);

// F-12: Regular member cannot approve a vetting task transition via GovernanceController::approve()
$vetTask = $taskRepo->create($pid, 'GOV', [
    'title' => 'Pending Vetting Ticket',
    'status_slug' => 'vetting',
    'metadata' => ['vetting_status' => 'pending'],
], 'usr_alice');
$vetTid = (string)$vetTask['id'];
$resVetAprReq = $ctrl->requestApproval(new Request('POST', "/api/v1/pm/projects/{$pid}/approvals", ['authorization' => 'Bearer ' . $agentTok], [], [
    'task_id' => $vetTid,
    'action_type' => 'status_transition',
    'summary' => 'Move vetting task to todo',
    'proposal' => ['status_slug' => 'todo'],
]), $pid);
$vetAprId = (string)(json_decode($resVetAprReq->getContent(), true)['data']['approval']['id'] ?? '');
$fakeAuth->stubUser = ['id' => 'usr_bob', 'roles' => ['Developer'], 'guard' => 'session'];
$resBobApproveVet = $ctrl->approve(new Request('POST', "/api/v1/pm/approvals/{$vetAprId}/approve", ['x-csrf-token' => $csrfTok], [], [
    'reason' => 'Member attempting to bypass vetting',
]), $vetAprId);
$assert(
    'F-12: Regular project member is blocked (403) from approving a pending vetting task transition',
    $resVetAprReq->getStatusCode() === 201 && $resBobApproveVet->getStatusCode() === 403
);

// Cleanup temp directory
$cleanDir = static function (string $dir) use (&$cleanDir): void {
    if (!is_dir($dir)) {
        return;
    }
    foreach (scandir($dir) ?: [] as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $p = $dir . '/' . $item;
        is_dir($p) ? $cleanDir($p) : @unlink($p);
    }
    @rmdir($dir);
};
$cleanDir($tmpDir);

echo "\n\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n";
echo "  \033[1;37mSPRINT 7 SUMMARY:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n";
echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n\n";

exit($failed > 0 ? 1 : 0);
