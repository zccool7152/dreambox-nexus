<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Nexus PM — Pillar 1: Live Agent Mission Control + 1-Click Agent Brief Verification Suite
 * Tests:
 *  - missionControlData() telemetry (leases, agents, token/USD burn per task & agent, pending HITL approvals)
 *  - missionControlPage() HTML rendering & auth redirect
 *  - revokeLease() CSRF guard, lease release, and ActivityService logging
 *  - decideApproval() AI-agent separation-of-duties block, reject-reason validation, approve/reject + ActivityService logging
 *  - taskAgentBrief() structured MCP execution prompt brief (workspace, ticket, checked/unchecked criteria, blockers, dependents, lease & budget)
 *  - Strict frontend CSP / zero-inline-style / zero-innerHTML / zero-eval invariants
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Autoloader;
use Nexus\Core\Request;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Pm\AgentMissionController;
use Nexus\Pm\AgentRepository;
use Nexus\Pm\AgentTokenService;
use Nexus\Pm\ApprovalService;
use Nexus\Pm\CollaborationRepository;
use Nexus\Pm\GovernanceRepository;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskLeaseService;
use Nexus\Pm\TaskRepository;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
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

echo "\n\033[1;36m[Nexus PM — Pillar 1: Live Agent Mission Control & 1-Click Brief Verification]\033[0m\n";

$tmpDir = sys_get_temp_dir() . '/nexus_pm_mc_' . bin2hex(random_bytes(5));
@mkdir($tmpDir . '/locks', 0700, true);

// In-memory MongoDB Database double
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
            if ($col === 'cache_store') {
                $query = (array)($command['query'] ?? []);
                $update = (array)($command['update'] ?? []);
                $existing = $this->mongoFindOne('cache_store', $query);
                if ($existing !== null) {
                    if (isset($update['$set'])) {
                        $this->mongoUpdate('cache_store', $query, ['$set' => $update['$set']]);
                        $existing = array_merge($existing, $update['$set']);
                    }
                    return [(object)['value' => (object)$existing]];
                }
                if (!empty($command['upsert']) && isset($update['$setOnInsert'])) {
                    $doc = (array)$update['$setOnInsert'];
                    $this->cols['cache_store'][] = $doc;
                    return [(object)['value' => (object)$doc]];
                }
                return [(object)['value' => null]];
            }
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
            if (is_array($v)) {
                $val = $doc[$k] ?? null;
                if (array_key_exists('$gt', $v) && !($val > $v['$gt'])) {
                    return false;
                }
                if (array_key_exists('$lte', $v) && !($val <= $v['$lte'])) {
                    return false;
                }
                continue;
            }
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
$govRepo = new GovernanceRepository($db, $tmpDir);
$collabRepo = new CollaborationRepository($db, $tmpDir);
$tokenService = new AgentTokenService($agentRepo);
$leaseService = new TaskLeaseService($agentRepo, $taskRepo, $db, $tmpDir . '/locks');
$approvalService = new ApprovalService($govRepo, $taskRepo, $projectRepo);

$roleMgr = new RoleManager(null);
$session = new Session(null);
$csrf = new Csrf('test_app_key_mission_ctrl_secret_9876');
$audit = new AuditLogger(null, $tmpDir . '/audit_mc.json');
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

$ctrl = new AgentMissionController(
    $projectRepo,
    $taskRepo,
    $agentRepo,
    $govRepo,
    $fakeAuth,
    $roleMgr,
    $db,
    $view,
    $csrf,
    $session,
    $audit,
    $collabRepo,
    $tmpDir . '/locks'
);

// Seed project, tasks, dependencies, agent, active lease, usage logs, and pending HITL approvals
$proj = $projectRepo->create([
    'project_key' => 'MCT',
    'name' => 'Mission Control Workspace',
    'visibility' => 'private',
    'settings' => ['ai_budget_usd' => 25.00],
], 'usr_alice');
$pid = (string)$proj['id'];

$blockerTask = $taskRepo->create($pid, 'MCT', [
    'title' => 'Provision Vault KMS Key',
    'status_slug' => 'in_progress',
    'priority' => 'high',
], 'usr_alice');

$mainTask = $taskRepo->create($pid, 'MCT', [
    'title' => 'Implement Zero-Trust MCP Lease Auditor',
    'description' => 'Audit all active AI agent leases and emit telemetry.',
    'acceptance_criteria' => "- [x] Define lease schema\n- [ ] Enforce 1-click revoke with ActivityService log\n- [ ] Verify 100% CSP compliance",
    'status_slug' => 'in_progress',
    'priority' => 'critical',
], 'usr_alice');

$downstreamTask = $taskRepo->create($pid, 'MCT', [
    'title' => 'Roll Out Executive Telemetry Digest',
    'status_slug' => 'todo',
    'priority' => 'medium',
], 'usr_alice');

$taskRepo->addDependency($pid, (string)$blockerTask['id'], (string)$mainTask['id'], 'usr_alice');
$taskRepo->addDependency($pid, (string)$mainTask['id'], (string)$downstreamTask['id'], 'usr_alice');

$agent = $agentRepo->createAgent([
    'name' => 'Sentinel Coder',
    'slug' => 'sentinel-coder',
    'model_hint' => 'gemini-2.5-pro',
    'capabilities' => ['backend', 'security', 'qa'],
], 'usr_alice');
$agentId = (string)$agent['id'];
$projectRepo->upsertMember($pid, $agentId, 'agent', 'agent');
$agentTok = $tokenService->mintToken($agentId, 'Sentinel Key', ['pm:read', 'pm:write', 'pm:claim'], [$pid], 7, 'usr_alice')['plaintext_token'];

$leaseService->claim($proj, $mainTask, $agentId, 'agent', 600);

$govRepo->createAgentUsage([
    'project_id' => $pid,
    'task_id' => (string)$mainTask['id'],
    'agent_id' => $agentId,
    'model_name' => 'gemini-2.5-pro',
    'prompt_tokens' => 1200,
    'completion_tokens' => 450,
    'cost_usd' => 0.0425,
    'duration_ms' => 1850,
]);

$apr1 = $approvalService->requestApproval($proj, $mainTask, ['id' => $agentId, 'is_agent' => true], 'status_transition', 'Promote lease auditor to in_review', ['status_slug' => 'in_review']);
$apr2 = $approvalService->requestApproval($proj, $downstreamTask, ['id' => $agentId, 'is_agent' => true], 'priority_override', 'Escalate digest to critical', ['priority' => 'critical']);

$session->start();
$csrfTok = $csrf->generateToken($session->getId());

// 1. Auth & Access Control checks
$fakeAuth->stubUser = null;
$resUnauth = $ctrl->missionControlData(new Request('GET', "/api/v1/pm/projects/{$pid}/mission-control"), $pid);
$assert('Unauthenticated missionControlData returns 401', $resUnauth->getStatusCode() === 401);

$fakeAuth->stubUser = ['id' => 'usr_outsider', 'roles' => ['Viewer'], 'guard' => 'session'];
$resForbidden = $ctrl->missionControlData(new Request('GET', "/api/v1/pm/projects/{$pid}/mission-control"), $pid);
$assert('Unauthorized outsider missionControlData returns 403', $resForbidden->getStatusCode() === 403);

// 2. missionControlData returns valid envelope + full telemetry
$fakeAuth->stubUser = ['id' => 'usr_alice', 'name' => 'Alice Owner', 'roles' => ['Admin'], 'guard' => 'session'];
$resData = $ctrl->missionControlData(new Request('GET', "/api/v1/pm/projects/{$pid}/mission-control"), $pid);
$decodedData = json_decode($resData->getContent(), true);
$payload = $decodedData['data'] ?? [];
$assert(
    'missionControlData returns 200 with Uniform API Envelope (data, meta.trace_id, active_leases, agents, burn, pending_approvals)',
    $resData->getStatusCode() === 200
    && !empty($decodedData['meta']['trace_id'])
    && count($payload['active_leases'] ?? []) === 1
    && ($payload['active_leases'][0]['task_key'] ?? '') === $mainTask['task_key']
    && ($payload['active_leases'][0]['remaining_seconds'] ?? 0) > 0
    && count($payload['agents'] ?? []) === 1
    && (int)($payload['burn']['totals']['total_tokens'] ?? 0) === 1650
    && abs((float)($payload['burn']['totals']['total_cost_usd'] ?? 0) - 0.0425) < 0.0001
    && count($payload['burn']['by_task'] ?? []) === 1
    && count($payload['burn']['by_agent'] ?? []) === 1
    && count($payload['pending_approvals'] ?? []) === 2
);

// 3. missionControlPage renders HTML with project key & sections
$resPage = $ctrl->missionControlPage(new Request('GET', "/projects/{$pid}/mission-control"), $pid);
$pageHtml = $resPage->getContent();
$assert(
    'missionControlPage renders 200 HTML containing workspace key, active lease, agent roster, and HITL queue',
    $resPage->getStatusCode() === 200
    && str_contains($pageHtml, 'MCT')
    && str_contains($pageHtml, 'Sentinel Coder')
    && str_contains($pageHtml, 'Promote lease auditor to in_review')
    && str_contains($pageHtml, 'data-mc-countdown="1"')
);

// 4. taskAgentBrief returns structured MCP prompt brief
$resBrief = $ctrl->taskAgentBrief(new Request('GET', "/api/v1/pm/projects/{$pid}/tasks/{$mainTask['id']}/agent-brief"), $pid, (string)$mainTask['id']);
$briefData = json_decode($resBrief->getContent(), true)['data'] ?? [];
$brief = $briefData['brief'] ?? [];
$md = (string)($briefData['prompt_markdown'] ?? '');
$assert(
    'taskAgentBrief compiles workspace, ticket, checked/unchecked criteria, blockers, dependents, lease & budget status',
    $resBrief->getStatusCode() === 200
    && ($brief['workspace']['project_key'] ?? '') === 'MCT'
    && ($brief['ticket']['task_key'] ?? '') === $mainTask['task_key']
    && count($brief['acceptance_criteria']['checked'] ?? []) === 1
    && count($brief['acceptance_criteria']['unchecked'] ?? []) === 2
    && count($brief['upstream_blockers'] ?? []) === 1
    && ($brief['upstream_blockers'][0]['task_key'] ?? '') === $blockerTask['task_key']
    && count($brief['downstream_dependents'] ?? []) === 1
    && ($brief['downstream_dependents'][0]['task_key'] ?? '') === $downstreamTask['task_key']
    && ($brief['lease_status']['state'] ?? '') === 'leased'
    && (float)($brief['budget_status']['project_budget_usd'] ?? 0) === 25.0
    && str_contains($md, 'MCP Agent Execution Brief')
    && str_contains($md, 'pm_claim_task')
);

// 5. revokeLease enforces CSRF (419) and revokes active lease + logs via ActivityService
$resNoCsrf = $ctrl->revokeLease(
    new Request('POST', "/api/v1/pm/projects/{$pid}/mission-control/leases/{$mainTask['id']}/revoke", [], [], []),
    $pid,
    (string)$mainTask['id']
);
$assert('revokeLease rejects missing CSRF token with 419', $resNoCsrf->getStatusCode() === 419);

$resRevoke = $ctrl->revokeLease(
    new Request('POST', "/api/v1/pm/projects/{$pid}/mission-control/leases/{$mainTask['id']}/revoke", ['x-csrf-token' => $csrfTok], [], ['reason' => 'Operator takeover']),
    $pid,
    (string)$mainTask['id']
);
$leaseAfter = $agentRepo->getActiveLeaseForTask((string)$mainTask['id']);
$activitiesAfterRevoke = $collabRepo->listActivityByProject($pid, 20);
$hasLeaseRevokeActivity = false;
foreach ($activitiesAfterRevoke as $act) {
    if (($act['event_type'] ?? '') === 'lease.revoked') {
        $hasLeaseRevokeActivity = true;
        break;
    }
}
$assert(
    'revokeLease releases active lease (200) and records lease.revoked via ActivityService',
    $resRevoke->getStatusCode() === 200 && $leaseAfter === null && $hasLeaseRevokeActivity
);

// 6. decideApproval blocks AI agents (403), validates reject reason (422), approves & rejects with ActivityService logs
$resAgentDecide = $ctrl->decideApproval(
    new Request('POST', "/api/v1/pm/projects/{$pid}/mission-control/approvals/{$apr1['id']}/decide", ['authorization' => 'Bearer ' . $agentTok], [], ['decision' => 'approve']),
    $pid,
    (string)$apr1['id']
);
$assert('decideApproval blocks AI agent from approving HITL gate (403)', $resAgentDecide->getStatusCode() === 403);

$resRejectNoReason = $ctrl->decideApproval(
    new Request('POST', "/api/v1/pm/projects/{$pid}/mission-control/approvals/{$apr2['id']}/decide", ['x-csrf-token' => $csrfTok], [], ['decision' => 'reject', 'reason' => '']),
    $pid,
    (string)$apr2['id']
);
$assert('decideApproval rejects empty rejection reason with 422', $resRejectNoReason->getStatusCode() === 422);

$resApprove = $ctrl->decideApproval(
    new Request('POST', "/api/v1/pm/projects/{$pid}/mission-control/approvals/{$apr1['id']}/decide", ['x-csrf-token' => $csrfTok], [], ['decision' => 'approve', 'reason' => 'Checks green']),
    $pid,
    (string)$apr1['id']
);
$refreshedMain = $taskRepo->findById((string)$mainTask['id']);

$resReject = $ctrl->decideApproval(
    new Request('POST', "/api/v1/pm/projects/{$pid}/mission-control/approvals/{$apr2['id']}/decide", ['x-csrf-token' => $csrfTok], [], ['decision' => 'reject', 'reason' => 'Out of sprint scope']),
    $pid,
    (string)$apr2['id']
);

$activitiesFinal = $collabRepo->listActivityByProject($pid, 50);
$eventTypes = array_map(static fn(array $a): string => (string)($a['event_type'] ?? ''), $activitiesFinal);
$assert(
    'decideApproval approves gate (applying status_slug) & rejects gate, logging both via ActivityService',
    $resApprove->getStatusCode() === 200
    && ($refreshedMain['status_slug'] ?? '') === 'in_review'
    && $resReject->getStatusCode() === 200
    && in_array('approval.approved', $eventTypes, true)
    && in_array('approval.rejected', $eventTypes, true)
);

// 7. Strict CSP / Zero-Inline-Style / Zero-innerHTML / Zero-eval Invariants
$viewSrc = (string)file_get_contents($baseDir . '/resources/views/pm/mission_control.php');
$jsSrc = (string)file_get_contents($baseDir . '/js/pm-mission.js');

$assert(
    'View mission_control.php has zero inline style= attributes and zero inline <script> blocks',
    preg_match('/\sstyle\s*=/i', $viewSrc) !== 1
    && preg_match('/<script(?![^>]*\bsrc=)[^>]*>/i', $viewSrc) !== 1
    && str_contains($viewSrc, 'filemtime(')
    && str_contains($viewSrc, 'nonce=')
);

$assert(
    'Script js/pm-mission.js has zero innerHTML, outerHTML, insertAdjacentHTML, eval, new Function, or document.write',
    !str_contains($jsSrc, 'innerHTML')
    && !str_contains($jsSrc, 'outerHTML')
    && !str_contains($jsSrc, 'insertAdjacentHTML')
    && preg_match('/\beval\s*\(/', $jsSrc) !== 1
    && !str_contains($jsSrc, 'new Function')
    && !str_contains($jsSrc, 'document.write')
);

// Cleanup temp directory
@unlink($tmpDir . '/audit_mc.json');
@rmdir($tmpDir . '/locks');
@rmdir($tmpDir);

echo "\n\033[1mSummary:\033[0m {$passed} passed, {$failed} failed.\n";
exit($failed > 0 ? 1 : 0);
