<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Nexus PM — Sprint 6 Automated Verification Suite
 * Tests: Native JSON-RPC 2.0 MCP Server (initialize, tools/list, tools/call, resources/list, resources/read),
 *        MCP Scoped Agent Token & RBAC Enforcement (-32003), Webhook HMAC-SHA256 Signing/Verification,
 *        SSRF Blocking (loopback & 169.254.169.254 at registration & delivery), AutomationEngine Rule Execution,
 *        Deterministic Loop Prevention (skipped_loop), Audit Chain, OpenAPI Parity & Frontend CSP/XSS Invariants.
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Autoloader;
use Nexus\Core\HttpClient;
use Nexus\Core\Request;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Pm\AgentRepository;
use Nexus\Pm\AgentTokenService;
use Nexus\Pm\Automation\AutomationEngine;
use Nexus\Pm\AutomationController;
use Nexus\Pm\AutomationRepository;
use Nexus\Pm\CollaborationRepository;
use Nexus\Pm\Mcp\McpServerController;
use Nexus\Pm\NotificationService;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskRepository;
use Nexus\Pm\Webhooks\WebhookDispatcherJob;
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

echo "\n\033[1;36m[Nexus PM — Sprint 6 Automated Verification]\033[0m\n";

$tmpDir = sys_get_temp_dir() . '/nexus_pm_s6_' . bin2hex(random_bytes(5));
$tmpLockDir = $tmpDir . '/locks';
@mkdir($tmpLockDir, 0700, true);

$db = new Database(['driver' => 'sqlite', 'database' => ':memory:']);
$projectRepo = new ProjectRepository($db, $tmpDir);
$taskRepo = new TaskRepository($db, $tmpDir);
$agentRepo = new AgentRepository($db, $tmpDir);
$collabRepo = new CollaborationRepository($db, $tmpDir);
$autoRepo = new AutomationRepository($db, $tmpDir);
$tokenService = new AgentTokenService($agentRepo);
$roleMgr = new RoleManager(null);
$session = new Session(null);
$csrf = new Csrf('test_app_key_sprint6_secret_1234');
$audit = new AuditLogger(null, $tmpDir . '/audit_s6.json');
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

$capturedDelivery = null;
$mockTransport = static function (string $url, string $payloadJson, array $headers) use (&$capturedDelivery): array {
    $capturedDelivery = ['url' => $url, 'payload' => $payloadJson, 'headers' => $headers];
    return ['status' => 200, 'body' => '{"ok":true}'];
};
$dispatcher = new WebhookDispatcherJob($autoRepo, new HttpClient(5, 2, false), $mockTransport);

$mcpCtrl = new McpServerController($projectRepo, $taskRepo, $agentRepo, $collabRepo, $fakeAuth, $roleMgr, $db, $audit, $tmpLockDir);
$autoCtrl = new AutomationController($projectRepo, $autoRepo, $fakeAuth, $roleMgr, $view, $csrf, $session, $audit, $dispatcher);

// Seed two private projects, a task, and two AI agents (full-scope vs read-only)
$projA = $projectRepo->create(['project_key' => 'MCPA', 'name' => 'MCP Alpha', 'visibility' => 'private'], 'usr_alice');
$pidA = (string)$projA['id'];
$projB = $projectRepo->create(['project_key' => 'MCPB', 'name' => 'MCP Beta', 'visibility' => 'private'], 'usr_bob');
$pidB = (string)$projB['id'];

$taskA = $taskRepo->create($pidA, 'MCPA', ['title' => 'Build MCP Bridge', 'priority' => 'high'], 'usr_alice');
$tidA = (string)$taskA['id'];

$agentFull = $agentRepo->createAgent(['name' => 'Worker Agent', 'slug' => 'worker-bot'], 'usr_alice');
$projectRepo->upsertMember($pidA, (string)$agentFull['id'], 'member', 'agent');
$tokFull = $tokenService->mintToken((string)$agentFull['id'], 'Full Key', ['pm:read', 'pm:claim', 'pm:write', 'pm:handoff'], [$pidA], 7, 'usr_alice')['plaintext_token'];

$agentRead = $agentRepo->createAgent(['name' => 'Observer Agent', 'slug' => 'observer-bot'], 'usr_alice');
$projectRepo->upsertMember($pidA, (string)$agentRead['id'], 'viewer', 'agent');
$tokRead = $tokenService->mintToken((string)$agentRead['id'], 'ReadOnly Key', ['pm:read'], [$pidA], 7, 'usr_alice')['plaintext_token'];

// 1. Unauthenticated MCP request returns 401
$resUnauth = $mcpCtrl->handle(new Request('POST', '/api/v1/pm/mcp', [], [], [
    'jsonrpc' => '2.0',
    'id' => 1,
    'method' => 'initialize',
]));
$assert('MCP rejects unauthenticated requests with HTTP 401', $resUnauth->getStatusCode() === 401);

// 2. MCP initialize + tools/list
$resInit = $mcpCtrl->handle(new Request('POST', '/api/v1/pm/mcp', ['authorization' => 'Bearer ' . $tokFull], [], [
    'jsonrpc' => '2.0',
    'id' => 1,
    'method' => 'initialize',
]));
$bInit = json_decode($resInit->getContent(), true);

$resTools = $mcpCtrl->handle(new Request('POST', '/api/v1/pm/mcp', ['authorization' => 'Bearer ' . $tokFull], [], [
    'jsonrpc' => '2.0',
    'id' => 2,
    'method' => 'tools/list',
]));
$bTools = json_decode($resTools->getContent(), true);
$toolNames = array_column($bTools['result']['tools'] ?? [], 'name');

$assert(
    'MCP initialize returns protocolVersion 2025-03-26 and tools/list exposes all 12 PM tools',
    ($bInit['result']['protocolVersion'] ?? '') === '2025-03-26'
    && ($bInit['result']['serverInfo']['name'] ?? '') === 'dreambox-nexus-pm'
    && count($toolNames) === 12
    && in_array('pm_claim_task', $toolNames, true)
    && in_array('pm_get_task_context', $toolNames, true)
    && in_array('pm_log_time', $toolNames, true)
    && in_array('pm_request_approval', $toolNames, true)
);

// 3. MCP tools/call: pm_list_projects, pm_list_ready_tasks, pm_get_task_context, pm_claim_task, pm_post_comment, pm_release_task
$callTool = static function (string $tok, string $name, array $args) use ($mcpCtrl): array {
    $res = $mcpCtrl->handle(new Request('POST', '/api/v1/pm/mcp', ['authorization' => 'Bearer ' . $tok], [], [
        'jsonrpc' => '2.0',
        'id' => 10,
        'method' => 'tools/call',
        'params' => ['name' => $name, 'arguments' => $args],
    ]));
    return json_decode($res->getContent(), true) ?: [];
};

$pList = json_decode((string)($callTool($tokFull, 'pm_list_projects', [])['result']['content'][0]['text'] ?? '{}'), true);
$ready = json_decode((string)($callTool($tokFull, 'pm_list_ready_tasks', ['project_id' => $pidA])['result']['content'][0]['text'] ?? '{}'), true);
$ctx = json_decode((string)($callTool($tokFull, 'pm_get_task_context', ['task_id' => $tidA])['result']['content'][0]['text'] ?? '{}'), true);
$claim = json_decode((string)($callTool($tokFull, 'pm_claim_task', ['task_id' => $tidA, 'lease_seconds' => 300])['result']['content'][0]['text'] ?? '{}'), true);
$cmt = json_decode((string)($callTool($tokFull, 'pm_post_comment', ['task_id' => $tidA, 'body' => 'Agent claimed via MCP.'])['result']['content'][0]['text'] ?? '{}'), true);
$rel = json_decode((string)($callTool($tokFull, 'pm_release_task', ['task_id' => $tidA])['result']['content'][0]['text'] ?? '{}'), true);

$assert(
    'MCP tools/call executes end-to-end agent workflow (list -> ready -> context -> claim -> comment -> release)',
    count($pList['projects'] ?? []) === 1
    && ($pList['projects'][0]['id'] ?? '') === $pidA
    && count($ready['ready_tasks'] ?? []) === 1
    && ($ctx['schema_version'] ?? '') === 'nexus.pm.context.v1'
    && !empty($claim['lease']['lease_token'])
    && !empty($cmt['comment']['id'])
    && ($rel['released']['status'] ?? '') === 'released'
);

// 3b. MCP tools/call: pm_release_task with handoff, pm_log_time, pm_log_agent_usage, pm_request_approval, pm_list_sprints
$claim2 = json_decode((string)($callTool($tokFull, 'pm_claim_task', ['task_id' => $tidA, 'lease_seconds' => 300])['result']['content'][0]['text'] ?? '{}'), true);
$timeLog = json_decode((string)($callTool($tokFull, 'pm_log_time', [
    'task_id' => $tidA,
    'minutes' => 15,
    'billable' => true,
    'note' => 'Implemented MCP handoff fix',
])['result']['content'][0]['text'] ?? '{}'), true);
$usageLog = json_decode((string)($callTool($tokFull, 'pm_log_agent_usage', [
    'task_id' => $tidA,
    'model' => 'gemini-pro',
    'prompt_tokens' => 1200,
    'completion_tokens' => 450,
    'cost_usd' => 0.012,
])['result']['content'][0]['text'] ?? '{}'), true);
$approvalReq = json_decode((string)($callTool($tokFull, 'pm_request_approval', [
    'project_id' => $pidA,
    'task_id' => $tidA,
    'action_type' => 'status_transition',
    'summary' => 'Approve transition to in_review',
])['result']['content'][0]['text'] ?? '{}'), true);
$sprintList = json_decode((string)($callTool($tokFull, 'pm_list_sprints', ['project_id' => $pidA])['result']['content'][0]['text'] ?? '{}'), true);
$relWithHandoff = json_decode((string)($callTool($tokFull, 'pm_release_task', [
    'task_id' => $tidA,
    'summary' => 'Completed MCP bridge implementation.',
    'next_steps' => 'Review PR and merge into main.',
])['result']['content'][0]['text'] ?? '{}'), true);
$handoffs = $agentRepo->listHandoffsForTask($tidA);

$assert(
    'MCP governance, time, sprint, and release-with-handoff tools execute cleanly',
    !empty($claim2['lease']['lease_token'])
    && (int)($timeLog['time_entry']['minutes'] ?? 0) === 15
    && ($usageLog['usage']['model_name'] ?? '') === 'gemini-pro'
    && (int)($usageLog['usage']['total_tokens'] ?? 0) === 1650
    && !empty($approvalReq['approval']['id'])
    && isset($sprintList['sprints']) && is_array($sprintList['sprints'])
    && ($relWithHandoff['released']['status'] ?? '') === 'released'
    && !empty($relWithHandoff['handoff']['id'])
    && count($handoffs) === 1
    && ($handoffs[0]['next_steps'] ?? '') === 'Review PR and merge into main.'
);

// 3c. MCP tools/call: git_branch persistence & validation on pm_create_task and pm_update_task
$createdWithBranch = json_decode((string)($callTool($tokFull, 'pm_create_task', [
    'project_id' => $pidA,
    'title' => 'Branch-linked MCP task',
    'git_branch' => 'feat/MCPA-2-branch-link',
])['result']['content'][0]['text'] ?? '{}'), true);
$branchTaskId = (string)($createdWithBranch['task']['id'] ?? '');
$updatedWithBranch = json_decode((string)($callTool($tokFull, 'pm_update_task', [
    'task_id' => $branchTaskId,
    'git_branch' => 'fix/MCPA-2-branch-link-v2',
])['result']['content'][0]['text'] ?? '{}'), true);
$invalidBranchErr = $callTool($tokFull, 'pm_update_task', [
    'task_id' => $branchTaskId,
    'git_branch' => 'invalid..branch',
]);

$assert(
    'MCP pm_create_task and pm_update_task persist validated git_branch and reject invalid refs',
    ($createdWithBranch['task']['git_branch'] ?? '') === 'feat/MCPA-2-branch-link'
    && ($updatedWithBranch['task']['git_branch'] ?? '') === 'fix/MCPA-2-branch-link-v2'
    && !empty($invalidBranchErr['result']['isError'])
);

// 4. MCP resources/list and resources/read
$resResList = json_decode($mcpCtrl->handle(new Request('POST', '/api/v1/pm/mcp', ['authorization' => 'Bearer ' . $tokFull], [], [
    'jsonrpc' => '2.0',
    'id' => 3,
    'method' => 'resources/list',
]))->getContent(), true);

$resResRead = json_decode($mcpCtrl->handle(new Request('POST', '/api/v1/pm/mcp', ['authorization' => 'Bearer ' . $tokFull], [], [
    'jsonrpc' => '2.0',
    'id' => 4,
    'method' => 'resources/read',
    'params' => ['uri' => "nexus://tasks/{$tidA}/context"],
]))->getContent(), true);
$resReadPayload = json_decode((string)($resResRead['result']['contents'][0]['text'] ?? '{}'), true);

$assert(
    'MCP resources/list and resources/read serve nexus://projects and nexus://tasks/{id}/context',
    count($resResList['result']['resources'] ?? []) === 2
    && ($resReadPayload['schema_version'] ?? '') === 'nexus.pm.context.v1'
);

// 5. MCP RBAC & Token Scope Enforcement (-32003)
$readClaimErr = $callTool($tokRead, 'pm_claim_task', ['task_id' => $tidA]);
$readCreateErr = $callTool($tokRead, 'pm_create_task', ['project_id' => $pidA, 'title' => 'Unauthorized']);
$crossProjErr = $callTool($tokFull, 'pm_list_ready_tasks', ['project_id' => $pidB]);

$assert(
    'MCP enforces token scopes & project isolation with JSON-RPC -32003 (read-only blocked on claim/create; cross-project blocked)',
    ($readClaimErr['error']['code'] ?? 0) === -32003
    && ($readCreateErr['error']['code'] ?? 0) === -32003
    && ($crossProjErr['error']['code'] ?? 0) === -32003
);

// 6. Webhook HMAC-SHA256 Signing & Replay Guard
$sampleJson = '{"event":"task.created","id":"tsk_1"}';
$sampleSecret = 'whsec_test_secret_12345';
$validSig = WebhookDispatcherJob::signPayload($sampleJson, $sampleSecret);
$expiredSig = WebhookDispatcherJob::signPayload($sampleJson, $sampleSecret, time() - 600);

$assert(
    'Webhook HMAC-SHA256 signPayload/verifySignature accepts valid signature and rejects tampered or expired (>300s) signatures',
    WebhookDispatcherJob::verifySignature($sampleJson, $validSig, $sampleSecret) === true
    && WebhookDispatcherJob::verifySignature($sampleJson . ' ', $validSig, $sampleSecret) === false
    && WebhookDispatcherJob::verifySignature($sampleJson, $expiredSig, $sampleSecret) === false
);

// 7. Webhook SSRF Protection at Registration (422) and Delivery (blocked_ssrf)
$session->start();
$aliceCsrf = $csrf->generateToken($session->getId());
$fakeAuth->stubUser = ['id' => 'usr_alice', 'roles' => ['Developer'], 'guard' => 'session'];

$resSsrfLoop = $autoCtrl->createWebhook(new Request('POST', '/api/v1/pm/webhooks', ['x-csrf-token' => $aliceCsrf], [], [
    'project_id' => $pidA,
    'name' => 'Loopback Hook',
    'target_url' => 'http://127.0.0.1:8080/internal',
]));
$resSsrfMeta = $autoCtrl->createWebhook(new Request('POST', '/api/v1/pm/webhooks', ['x-csrf-token' => $aliceCsrf], [], [
    'project_id' => $pidA,
    'name' => 'AWS Metadata Hook',
    'target_url' => 'http://169.254.169.254/latest/meta-data/',
]));
$directBlocked = $dispatcher->deliver([
    'id' => 'whk_ssrf',
    'project_id' => $pidA,
    'target_url' => 'http://169.254.169.254/latest/meta-data/',
    'signing_secret' => $sampleSecret,
], 'task.created', ['task_id' => $tidA]);

$assert(
    'SSRF protection blocks 127.0.0.1 and 169.254.169.254 at webhook registration (422) and delivery (blocked_ssrf)',
    $resSsrfLoop->getStatusCode() === 422
    && $resSsrfMeta->getStatusCode() === 422
    && ($directBlocked['status'] ?? '') === 'blocked_ssrf'
);

// 8. Webhook Registration (one-time secret), Redacted List & Signed Ping Delivery
$resWhCreate = $autoCtrl->createWebhook(new Request('POST', '/api/v1/pm/webhooks', ['x-csrf-token' => $aliceCsrf], [], [
    'project_id' => $pidA,
    'name' => 'CI Build Hook',
    'target_url' => 'https://example.com/nexus-webhook',
    'events' => ['task.created', 'task.status_changed'],
]));
$bWhCreate = json_decode($resWhCreate->getContent(), true)['data'] ?? [];
$whId = (string)($bWhCreate['webhook']['id'] ?? '');
$whSecret = (string)($bWhCreate['signing_secret'] ?? '');

$resWhList = $autoCtrl->listWebhooks(new Request('GET', '/api/v1/pm/webhooks', [], ['project_id' => $pidA]));
$bWhList = json_decode($resWhList->getContent(), true)['data']['webhooks'] ?? [];

$resPing = $autoCtrl->pingWebhook(new Request('POST', "/api/v1/pm/webhooks/{$whId}/ping", ['x-csrf-token' => $aliceCsrf]), $whId);
$bPing = json_decode($resPing->getContent(), true)['data']['delivery'] ?? [];
$sigVerified = is_array($capturedDelivery)
    && WebhookDispatcherJob::verifySignature(
        (string)$capturedDelivery['payload'],
        (string)($capturedDelivery['headers']['X-Nexus-Signature'] ?? ''),
        $whSecret
    );

$assert(
    'Webhook creation reveals signing_secret once, redacts it in list, and ping delivers valid HMAC-SHA256 signed payload',
    $resWhCreate->getStatusCode() === 201
    && str_starts_with($whSecret, 'whsec_')
    && !isset($bWhList[0]['signing_secret'])
    && ($bPing['status'] ?? '') === 'delivered'
    && ($bPing['http_status'] ?? 0) === 200
    && $sigVerified
);

// 9. AutomationEngine Rule Evaluation (task.created -> add_label + set_priority + notify)
$notifSvc = new NotificationService($collabRepo);
$engine = new AutomationEngine($autoRepo, $taskRepo, $notifSvc);

$resRule = $autoCtrl->createRule(new Request('POST', "/api/v1/pm/projects/{$pidA}/automations", ['x-csrf-token' => $aliceCsrf], [], [
    'name' => 'Triage Bugs',
    'trigger_event' => 'task.created',
    'conditions' => ['item_type' => 'bug'],
    'actions' => [
        ['type' => 'add_label', 'value' => 'triage'],
        ['type' => 'set_priority', 'value' => 'critical'],
        ['type' => 'notify', 'value' => 'usr_alice'],
    ],
]), $pidA);
$bugTask = $taskRepo->create($pidA, 'MCPA', ['title' => 'Null pointer in webhook', 'item_type' => 'bug', 'priority' => 'low'], 'usr_alice');
$runs = $engine->evaluate($pidA, 'task.created', $bugTask);
$updatedBug = $taskRepo->findById((string)$bugTask['id']);
$aliceNotifs = $collabRepo->listNotificationsByRecipient('usr_alice', false, 10);

$assert(
    'AutomationEngine evaluates matching rule and applies add_label, set_priority, and notify actions',
    $resRule->getStatusCode() === 201
    && count($runs) === 1
    && ($runs[0]['status'] ?? '') === 'executed'
    && ($updatedBug['priority'] ?? '') === 'critical'
    && in_array('triage', (array)($updatedBug['labels'] ?? []), true)
    && count($aliceNotifs) >= 1
);

// 10. AutomationEngine Deterministic Loop Prevention (mutually triggering rules halt with skipped_loop)
$autoRepo->createRule($pidA, [
    'name' => 'Ping-Pong A (todo -> review)',
    'trigger_event' => 'task.status_changed',
    'conditions' => ['status_slug' => 'todo'],
    'actions' => [['type' => 'set_status', 'value' => 'review']],
], 'usr_alice');
$autoRepo->createRule($pidA, [
    'name' => 'Ping-Pong B (review -> todo)',
    'trigger_event' => 'task.status_changed',
    'conditions' => ['status_slug' => 'review'],
    'actions' => [['type' => 'set_status', 'value' => 'todo']],
], 'usr_alice');

$loopTask = $taskRepo->create($pidA, 'MCPA', ['title' => 'Loop Test Task', 'status_slug' => 'todo'], 'usr_alice');
$loopRuns = $engine->evaluate($pidA, 'task.status_changed', $loopTask);
$skippedLoops = array_values(array_filter($loopRuns, static fn(array $r): bool => ($r['status'] ?? '') === 'skipped_loop'));

$assert(
    'AutomationEngine loop prevention halts mutually recursive rules with skipped_loop instead of infinite recursion',
    count($loopRuns) <= 6 && count($skippedLoops) >= 1
);

// 11. AuditLogger chain integrity
$chainCheck = $audit->verifyChain();
$assert('AuditLogger cryptographic hash chain remains valid after MCP, webhook, and automation mutations', ($chainCheck['intact'] ?? false) === true && ($chainCheck['total_verified'] ?? 0) >= 4);

// 12. OpenAPI 3.0.3 & Frontend CSP/XSS Invariants
$openApi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$autoView = (string)file_get_contents($baseDir . '/resources/views/pm/automations.php');
$autoJs = (string)file_get_contents($baseDir . '/js/pm-automations.js');

$assert(
    'OpenAPI declares Sprint 6 endpoints & schemas; Automations UI has zero inline styles and zero innerHTML/eval',
    str_contains($openApi, '/api/v1/pm/mcp:')
    && str_contains($openApi, '/api/v1/pm/webhooks:')
    && str_contains($openApi, '/api/v1/pm/projects/{projectId}/automations:')
    && str_contains($openApi, 'PmWebhook:')
    && str_contains($openApi, 'PmAutomationRule:')
    && !str_contains($autoView, '<style')
    && !preg_match('/\sstyle="/i', $autoView)
    && !preg_match('/\.innerHTML\s*=|document\.write|\beval\s*\(/', $autoJs)
);

// 13. F-33 / F-34 / F-35 Security Regression Tests
$mcpCsrfCtrl = new McpServerController($projectRepo, $taskRepo, $agentRepo, $collabRepo, $fakeAuth, $roleMgr, $db, $audit, $tmpLockDir, $csrf, $session);
$fakeAuth->stubUser = ['id' => 'usr_alice', 'roles' => ['Developer'], 'guard' => 'session'];
$resMcpNoCsrf = $mcpCsrfCtrl->handle(new Request('POST', '/api/v1/pm/mcp', [], [], [
    'jsonrpc' => '2.0', 'id' => 101, 'method' => 'ping', 'params' => [],
]));
$resMcpWithCsrf = $mcpCsrfCtrl->handle(new Request('POST', '/api/v1/pm/mcp', ['x-csrf-token' => $aliceCsrf], [], [
    'jsonrpc' => '2.0', 'id' => 102, 'method' => 'ping', 'params' => [],
]));
$assert(
    'F-33: MCP endpoint blocks session-cookie POST without CSRF token (419) and allows valid CSRF token (200)',
    $resMcpNoCsrf->getStatusCode() === 419 && $resMcpWithCsrf->getStatusCode() === 200
);

// F-34: Webhook signing_secret encrypted at rest when APP_KEY is set, transparently decrypted on read
$prevAppKey = getenv('APP_KEY');
putenv('APP_KEY=base64:' . base64_encode(str_repeat('k', 32)));
$_ENV['APP_KEY'] = (string)getenv('APP_KEY');
$encWh = $autoRepo->createWebhook($pidA, ['name' => 'Encrypted Hook', 'target_url' => 'https://example.com/enc'], 'usr_alice');
$rawStoredSecret = '';
if ($db->isAlive() && $db->isMongo()) {
    $rawDoc = $db->mongoFindOne('pm_webhooks', ['id' => $encWh['id']]);
    $rawStoredSecret = (string)($rawDoc['signing_secret'] ?? '');
} elseif ($db->isAlive() && $db->isSql()) {
    $rawWhRow = $db->fetch('SELECT signing_secret FROM pm_webhooks WHERE id = ?', [$encWh['id']]);
    $rawStoredSecret = (string)($rawWhRow['signing_secret'] ?? '');
} else {
    $fileStore = json_decode((string)@file_get_contents($tmpDir . '/automations_store.json'), true);
    foreach ((array)($fileStore['webhooks'] ?? []) as $whItem) {
        if (($whItem['id'] ?? '') === $encWh['id']) {
            $rawStoredSecret = (string)($whItem['signing_secret'] ?? '');
            break;
        }
    }
}
$hydratedWh = $autoRepo->findWebhookById((string)$encWh['id']);
if ($prevAppKey === false) {
    putenv('APP_KEY');
    unset($_ENV['APP_KEY']);
} else {
    putenv('APP_KEY=' . $prevAppKey);
    $_ENV['APP_KEY'] = $prevAppKey;
}
$assert(
    'F-34: Webhook signing_secret is stored encrypted (enc:v1:) at rest and transparently decrypted on read',
    str_starts_with($rawStoredSecret, AutomationRepository::SECRET_ENC_PREFIX)
    && !str_starts_with($rawStoredSecret, 'whsec_')
    && ($hydratedWh['signing_secret'] ?? '') === $encWh['signing_secret']
);

// F-35: CSV formula injection neutralized for leading space, tab, CR, and LF
$csvSafe = \Nexus\Pm\ReportService::toCsv([
    'rows' => [
        ['task_key' => 'T-1', 'title' => " =CMD()", 'status' => 'todo', 'priority' => 'low', 'item_type' => 'task', 'assignee' => "\n+1+1", 'story_points' => '1', 'due_date' => '', 'overdue' => 'NO', 'logged_hours' => '0', 'created_at' => ''],
    ],
]);
$assert(
    'F-35: ReportService::toCsv() neutralizes leading space and newline formula cells via PortabilityService',
    str_contains($csvSafe, "\"' =CMD()\"") && str_contains($csvSafe, "\"'\n+1+1\"")
);

// Cleanup temp directory
foreach (glob($tmpDir . '/*') ?: [] as $f) {
    if (is_file($f)) {
        @unlink($f);
    }
}
@rmdir($tmpLockDir);
@rmdir($tmpDir);

echo "\n\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n";
echo "  \033[1;37mSPRINT 6 SUMMARY:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n";
echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n\n";

exit($failed > 0 ? 1 : 0);
