<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Dreambox Nexus PM (Sprint 3): AI Agent Identity, Scoped Tokens, Atomic Task Leasing & Context Pack Tests
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Pm\AgentController;
use Nexus\Pm\AgentRepository;
use Nexus\Pm\AgentTokenService;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskRepository;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\View\View;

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

echo "\n\033[1;36m[Nexus PM — Sprint 3 Automated Verification]\033[0m\n";

$db = new Database(['driver' => 'sqlite', 'database' => ':memory:']);
$tmpDir = sys_get_temp_dir() . '/nexus_pm_s3_' . bin2hex(random_bytes(6));
$tmpLockDir = sys_get_temp_dir() . '/nexus_pm_s3_locks_' . bin2hex(random_bytes(6));
@mkdir($tmpLockDir, 0700, true);
$tmpAudit = sys_get_temp_dir() . '/nexus_pm_s3_audit_' . bin2hex(random_bytes(6)) . '.json';

$projectRepo = new ProjectRepository($db, $tmpDir);
$taskRepo = new TaskRepository($db, $tmpDir);
$agentRepo = new AgentRepository($db, $tmpDir);
$tokenService = new AgentTokenService($agentRepo);
$roleMgr = new RoleManager(null);
$audit = new AuditLogger(null, $tmpAudit);

$fakeAuth = new class(new Session($db), new Hasher(), $db, $tokenService) extends Auth {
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

$controller = new AgentController(
    $projectRepo,
    $taskRepo,
    $agentRepo,
    $fakeAuth,
    $roleMgr,
    $db,
    new View($baseDir . '/resources/views'),
    new Csrf('test_secret_key_at_least_16_bytes'),
    new Session($db),
    $audit,
    $tmpLockDir
);

// Setup 2 projects & tasks
$projA = $projectRepo->create(['project_key' => 'ALPHA', 'name' => 'Alpha AI Project', 'visibility' => 'private'], 'usr_dev_1');
$projB = $projectRepo->create(['project_key' => 'BETA', 'name' => 'Beta Restricted Project', 'visibility' => 'private'], 'usr_dev_1');

$tLow = $taskRepo->create($projA['id'], 'ALPHA', ['title' => 'Low Priority Cleanup', 'priority' => 'low', 'acceptance_criteria' => '- Zero lint warnings'], 'usr_dev_1');
$tCrit = $taskRepo->create($projA['id'], 'ALPHA', ['title' => 'Critical Auth Fix', 'priority' => 'critical', 'acceptance_criteria' => '- Pass 100% auth tests'], 'usr_dev_1');
$tBlocked = $taskRepo->create($projA['id'], 'ALPHA', ['title' => 'Blocked Downstream Task', 'priority' => 'critical', 'parent_id' => $tCrit['id']], 'usr_dev_1');
$tDone = $taskRepo->create($projA['id'], 'ALPHA', ['title' => 'Already Done', 'status_slug' => 'done', 'priority' => 'high'], 'usr_dev_1');
$taskRepo->addDependency($projA['id'], $tCrit['id'], $tBlocked['id'], 'usr_dev_1');

// 1. Register AI Agents A and B as Developer
$fakeAuth->stubUser = ['id' => 'usr_dev_1', 'roles' => ['Developer'], 'guard' => 'bearer'];

$regA = $controller->createAgent(new Request('POST', '/api/v1/pm/agents', [], [], [
    'name' => 'Worker Agent Alpha',
    'slug' => 'worker-alpha',
    'model_hint' => 'gemini-2.5-pro',
    'capabilities' => ['backend', 'qa'],
]));
$agentA = json_decode($regA->getBody(), true)['data']['agent'];

$regB = $controller->createAgent(new Request('POST', '/api/v1/pm/agents', [], [], [
    'name' => 'Worker Agent Beta',
    'slug' => 'worker-beta',
    'model_hint' => 'claude-sonnet-4',
]));
$agentB = json_decode($regB->getBody(), true)['data']['agent'];

$regDup = $controller->createAgent(new Request('POST', '/api/v1/pm/agents', [], [], [
    'name' => 'Dup',
    'slug' => 'worker-alpha',
]));
$assert('AI agents registered (201) and duplicate slug rejected (409)', $regA->getStatusCode() === 201 && $regB->getStatusCode() === 201 && $regDup->getStatusCode() === 409);

// Add agents to Project A roster
$projectRepo->upsertMember($projA['id'], $agentA['id'], 'agent', 'agent', 'usr_dev_1');
$projectRepo->upsertMember($projA['id'], $agentB['id'], 'agent', 'agent', 'usr_dev_1');

// 2. Mint Scoped Tokens: Agent A (full claim/read/handoff pinned to projA), Agent A Readonly (pm:read only), Agent B (claim/read)
$mintA = $controller->mintToken(new Request('POST', '/api/v1/pm/tokens', [], [], [
    'agent_id' => $agentA['id'],
    'name' => 'Alpha Full Key',
    'scopes' => ['pm:read', 'pm:claim', 'pm:handoff'],
    'project_ids' => [$projA['id']],
    'expires_in_days' => 14,
]));
$mintABody = json_decode($mintA->getBody(), true);
$rawTokenA = (string)($mintABody['data']['plaintext_token'] ?? '');
$tokenAId = (string)($mintABody['data']['token']['id'] ?? '');
$assert('Scoped token minted with nxpm_ prefix and raw token never exposed in listTokens()', $mintA->getStatusCode() === 201 && str_starts_with($rawTokenA, 'nxpm_') && !isset($agentRepo->listTokens($agentA['id'])[0]['token_hash']));

$mintReadonly = $controller->mintToken(new Request('POST', '/api/v1/pm/tokens', [], [], [
    'agent_id' => $agentA['id'],
    'name' => 'Alpha Readonly Key',
    'scopes' => ['pm:read'],
    'project_ids' => [$projA['id']],
]));
$rawTokenReadonly = (string)json_decode($mintReadonly->getBody(), true)['data']['plaintext_token'];

$mintB = $controller->mintToken(new Request('POST', '/api/v1/pm/tokens', [], [], [
    'agent_id' => $agentB['id'],
    'name' => 'Beta Claim Key',
    'scopes' => ['pm:read', 'pm:claim', 'pm:handoff'],
    'project_ids' => [$projA['id']],
]));
$rawTokenB = (string)json_decode($mintB->getBody(), true)['data']['plaintext_token'];

// 3. Scope & Project Allowlist Enforcement via Bearer Header
$fakeAuth->stubUser = null; // Force Bearer token authentication

$roReady = $controller->readyTasks(new Request('GET', '/api/v1/pm/projects/' . $projA['id'] . '/ready-tasks', ['authorization' => 'Bearer ' . $rawTokenReadonly]), $projA['id']);
$roClaim = $controller->claim(new Request('POST', '/api/v1/pm/tasks/' . $tCrit['id'] . '/claim', ['authorization' => 'Bearer ' . $rawTokenReadonly]), $tCrit['id']);
$assert('Read-only token (pm:read) reads ready-tasks (200) but is blocked from claiming (403)', $roReady->getStatusCode() === 200 && $roClaim->getStatusCode() === 403);

$crossProjRes = $controller->readyTasks(new Request('GET', '/api/v1/pm/projects/' . $projB['id'] . '/ready-tasks', ['authorization' => 'Bearer ' . $rawTokenA]), $projB['id']);
$assert('Project-pinned agent token denied access to out-of-scope Project B (403)', $crossProjRes->getStatusCode() === 403);

// 4. Ready-Tasks Queue Ordering & Filtering
$readyBody = json_decode($roReady->getBody(), true);
$readyKeys = array_map(static fn(array $t): string => (string)$t['task_key'], $readyBody['data']['tasks'] ?? []);
$assert(
    'ready-tasks excludes blocked & done items and orders critical before low',
    $readyKeys === ['ALPHA-2', 'ALPHA-1']
);

// 5. Atomic Task Leasing (Claim, Conflict, Heartbeat, Release & Re-claim)
$claimA = $controller->claim(new Request('POST', '/api/v1/pm/tasks/' . $tCrit['id'] . '/claim', ['authorization' => 'Bearer ' . $rawTokenA], [], ['lease_seconds' => 600]), $tCrit['id']);
$assert('Agent A atomically claims ALPHA-2 (200)', $claimA->getStatusCode() === 200);

// Once claimed, ALPHA-2 disappears from ready-tasks
$readyAfterClaim = json_decode($controller->readyTasks(new Request('GET', '/api/v1/pm/projects/' . $projA['id'] . '/ready-tasks', ['authorization' => 'Bearer ' . $rawTokenB]), $projA['id'])->getBody(), true);
$readyKeysAfter = array_map(static fn(array $t): string => (string)$t['task_key'], $readyAfterClaim['data']['tasks'] ?? []);
$assert('Actively leased task is excluded from ready-tasks queue', $readyKeysAfter === ['ALPHA-1']);

// Agent B concurrent claim -> 409 Conflict
$claimBConflict = $controller->claim(new Request('POST', '/api/v1/pm/tasks/' . $tCrit['id'] . '/claim', ['authorization' => 'Bearer ' . $rawTokenB]), $tCrit['id']);
$assert('Agent B concurrent claim on leased task rejected with 409 Conflict', $claimBConflict->getStatusCode() === 409);

// Agent A heartbeat -> 200; Agent B heartbeat -> 403
$hbA = $controller->heartbeat(new Request('POST', '/api/v1/pm/tasks/' . $tCrit['id'] . '/heartbeat', ['authorization' => 'Bearer ' . $rawTokenA], [], ['lease_seconds' => 1200]), $tCrit['id']);
$hbB = $controller->heartbeat(new Request('POST', '/api/v1/pm/tasks/' . $tCrit['id'] . '/heartbeat', ['authorization' => 'Bearer ' . $rawTokenB]), $tCrit['id']);
$assert('Lease holder heartbeat succeeds (200) while non-holder heartbeat is forbidden (403)', $hbA->getStatusCode() === 200 && $hbB->getStatusCode() === 403);

// Agent B release -> 403; Agent A release with handoff -> 200
$relB = $controller->release(new Request('POST', '/api/v1/pm/tasks/' . $tCrit['id'] . '/release', ['authorization' => 'Bearer ' . $rawTokenB]), $tCrit['id']);
$relA = $controller->release(new Request('POST', '/api/v1/pm/tasks/' . $tCrit['id'] . '/release', ['authorization' => 'Bearer ' . $rawTokenA], [], [
    'summary' => 'Implemented Argon2id timing guard and verified unit tests.',
    'next_steps' => 'Ready for security review by Agent Beta.',
    'status_hint' => 'in_review',
    'artifacts' => [['label' => 'Patch', 'path' => 'src/Auth/Auth.php', 'kind' => 'file']],
]), $tCrit['id']);
$relABody = json_decode($relA->getBody(), true);
$assert('Non-holder release forbidden (403); holder release succeeds (200) and records handoff', $relB->getStatusCode() === 403 && $relA->getStatusCode() === 200 && !empty($relABody['data']['handoff']['id']));

// Agent B can now claim released task
$claimBAfter = $controller->claim(new Request('POST', '/api/v1/pm/tasks/' . $tCrit['id'] . '/claim', ['authorization' => 'Bearer ' . $rawTokenB]), $tCrit['id']);
$assert('Agent B successfully claims task after Agent A releases lease (200)', $claimBAfter->getStatusCode() === 200);

// 6. Single-Call Token-Efficient Context Pack
$ctxRes = $controller->context(new Request('GET', '/api/v1/pm/tasks/' . $tCrit['id'] . '/context', ['authorization' => 'Bearer ' . $rawTokenB]), $tCrit['id']);
$ctx = json_decode($ctxRes->getBody(), true)['data']['context'] ?? [];
$assert(
    'GET /context compiles complete Context Pack (project policy, task, subtasks, active lease, handoffs)',
    $ctxRes->getStatusCode() === 200
    && ($ctx['schema_version'] ?? '') === 'nexus.pm.context.v1'
    && ($ctx['task']['task_key'] ?? '') === 'ALPHA-2'
    && count($ctx['subtasks'] ?? []) === 1
    && ($ctx['active_lease']['holder_id'] ?? '') === $agentB['id']
    && count($ctx['handoffs'] ?? []) === 1
);

// 7. Token Revocation immediately blocks Bearer auth (401)
$fakeAuth->stubUser = ['id' => 'usr_dev_1', 'roles' => ['Developer'], 'guard' => 'bearer'];
$revRes = $controller->revokeToken(new Request('DELETE', '/api/v1/pm/tokens/' . $tokenAId), $tokenAId);
$fakeAuth->stubUser = null;
$afterRevRes = $controller->readyTasks(new Request('GET', '/api/v1/pm/projects/' . $projA['id'] . '/ready-tasks', ['authorization' => 'Bearer ' . $rawTokenA]), $projA['id']);
$assert('Revoked agent token immediately fails authentication with 401', $revRes->getStatusCode() === 200 && $afterRevRes->getStatusCode() === 401);

// 8. Audit Chain, OpenAPI Contract & Zero-Inline-Style View Conformance
$chain = $audit->verifyChain();
$assert('AuditLogger cryptographic hash chain remains intact with agent attributions', !empty($chain['intact']) && (int)($chain['total_verified'] ?? 0) >= 6);

$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'OpenAPI 3.0.3 defines Sprint 3 agents, tokens, ready-tasks, claim, heartbeat, release, context & handoffs',
    str_contains($openapi, '/api/v1/pm/agents:')
    && str_contains($openapi, '/api/v1/pm/tokens:')
    && str_contains($openapi, '/api/v1/pm/projects/{projectId}/ready-tasks:')
    && str_contains($openapi, '/api/v1/pm/tasks/{id}/claim:')
    && str_contains($openapi, '/api/v1/pm/tasks/{id}/context:')
);

$agentsView = (string)file_get_contents($baseDir . '/resources/views/pm/agents.php');
$assert('agents.php view enforces zero inline style attributes (100% CSP conformance)', !preg_match('/\sstyle\s*=/i', $agentsView));

// 9. F-02 Security Regression Tests: Scoped Token Minting/Revocation & Agent Membership Enforcement
$projPrivate = $projectRepo->create(['project_key' => 'SECRET', 'name' => 'Private Executive Project', 'visibility' => 'private'], 'usr_exec_owner');
$tSecret = $taskRepo->create($projPrivate['id'], 'SECRET', ['title' => 'Confidential Task', 'priority' => 'high'], 'usr_exec_owner');

// Developer (usr_dev_1, non-SystemAdmin) cannot mint pm:admin or wildcard [] tokens
$fakeAuth->stubUser = ['id' => 'usr_dev_1', 'roles' => ['Developer'], 'guard' => 'bearer'];
$devMintAdminScope = $controller->mintToken(new Request('POST', '/api/v1/pm/tokens', [], [], [
    'agent_id' => $agentA['id'],
    'name' => 'Illegal Admin Scope',
    'scopes' => ['pm:admin'],
    'project_ids' => [$projA['id']],
]));
$devMintWildcard = $controller->mintToken(new Request('POST', '/api/v1/pm/tokens', [], [], [
    'agent_id' => $agentA['id'],
    'name' => 'Illegal Wildcard',
    'scopes' => ['pm:read', 'pm:claim'],
    'project_ids' => [],
]));
$devMintCrossProj = $controller->mintToken(new Request('POST', '/api/v1/pm/tokens', [], [], [
    'agent_id' => $agentA['id'],
    'name' => 'Illegal Cross-Project',
    'scopes' => ['pm:read'],
    'project_ids' => [$projPrivate['id']],
]));
$assert(
    'F-02: Non-SystemAdmin blocked from minting pm:admin (403), wildcard [] (403), or unmanaged project (403) tokens',
    $devMintAdminScope->getStatusCode() === 403
    && $devMintWildcard->getStatusCode() === 403
    && $devMintCrossProj->getStatusCode() === 403
);

// Non-SystemAdmin blocked from minting token for an agent associated with another project they do not manage
$agentExec = $agentRepo->createAgent(['name' => 'Exec Agent', 'slug' => 'exec-agent'], 'usr_exec_owner');
$projectRepo->upsertMember($projPrivate['id'], $agentExec['id'], 'agent', 'agent', 'usr_exec_owner');
$devMintForeignAgent = $controller->mintToken(new Request('POST', '/api/v1/pm/tokens', [], [], [
    'agent_id' => $agentExec['id'],
    'name' => 'Hijack Exec Agent',
    'scopes' => ['pm:read'],
    'project_ids' => [$projA['id']],
]));
$assert('F-02: Non-SystemAdmin blocked from minting token for agent belonging to unmanaged project (403)', $devMintForeignAgent->getStatusCode() === 403);

// SystemAdmin CAN mint pm:admin pinned & wildcard tokens; agent tokens cannot call mintToken/revokeToken
$fakeAuth->stubUser = ['id' => 'usr_sys_admin', 'roles' => ['Admin'], 'guard' => 'bearer'];
$sysMintPinnedAdmin = $controller->mintToken(new Request('POST', '/api/v1/pm/tokens', [], [], [
    'agent_id' => $agentA['id'],
    'name' => 'Pinned Admin Agent Key',
    'scopes' => ['pm:admin'],
    'project_ids' => [$projA['id']],
]));
$sysMintPinnedBody = json_decode($sysMintPinnedAdmin->getBody(), true);
$rawPinnedAdminTok = (string)($sysMintPinnedBody['data']['plaintext_token'] ?? '');
$pinnedAdminTokId = (string)($sysMintPinnedBody['data']['token']['id'] ?? '');

$sysMintWildcard = $controller->mintToken(new Request('POST', '/api/v1/pm/tokens', [], [], [
    'agent_id' => $agentA['id'],
    'name' => 'Wildcard Read Key',
    'scopes' => ['pm:read'],
    'project_ids' => [],
]));
$wildcardTokId = (string)(json_decode($sysMintWildcard->getBody(), true)['data']['token']['id'] ?? '');
$assert('F-02: SystemAdmin can mint pm:admin and wildcard tokens (201)', $sysMintPinnedAdmin->getStatusCode() === 201 && $sysMintWildcard->getStatusCode() === 201);

// Non-SystemAdmin blocked from revoking SystemAdmin pm:admin or wildcard tokens
$fakeAuth->stubUser = ['id' => 'usr_dev_1', 'roles' => ['Developer'], 'guard' => 'bearer'];
$devRevokeAdminTok = $controller->revokeToken(new Request('DELETE', '/api/v1/pm/tokens/' . $pinnedAdminTokId), $pinnedAdminTokId);
$devRevokeWildcardTok = $controller->revokeToken(new Request('DELETE', '/api/v1/pm/tokens/' . $wildcardTokId), $wildcardTokId);
$assert('F-02: Non-SystemAdmin blocked from revoking pm:admin or wildcard tokens (403)', $devRevokeAdminTok->getStatusCode() === 403 && $devRevokeWildcardTok->getStatusCode() === 403);

// Agent token with pm:admin scope denied canManageAgents() — cannot mint or revoke tokens
$fakeAuth->stubUser = null;
$agentSelfEscalate = $controller->mintToken(new Request('POST', '/api/v1/pm/tokens', ['authorization' => 'Bearer ' . $rawPinnedAdminTok], [], [
    'agent_id' => $agentA['id'],
    'name' => 'Self-Escalated Wildcard',
    'scopes' => ['pm:admin'],
    'project_ids' => [],
]));
$agentRevokeOther = $controller->revokeToken(new Request('DELETE', '/api/v1/pm/tokens/' . $wildcardTokId, ['authorization' => 'Bearer ' . $rawPinnedAdminTok]), $wildcardTokId);
$assert('F-02: Agent token with pm:admin scope denied mintToken (403) and revokeToken (403)', $agentSelfEscalate->getStatusCode() === 403 && $agentRevokeOther->getStatusCode() === 403);

// Agent pinned to projPrivate via token_project_ids WITHOUT project membership cannot claim or post handoff
$nonMemberToken = $tokenService->mintToken($agentA['id'], 'Unrostered Secret Key', ['pm:read', 'pm:claim', 'pm:handoff'], [$projPrivate['id']], 7, 'usr_sys_admin')['plaintext_token'];
$nonMemberClaim = $controller->claim(new Request('POST', '/api/v1/pm/tasks/' . $tSecret['id'] . '/claim', ['authorization' => 'Bearer ' . $nonMemberToken]), $tSecret['id']);
$nonMemberHandoff = $controller->addHandoff(new Request('POST', '/api/v1/pm/tasks/' . $tSecret['id'] . '/handoffs', ['authorization' => 'Bearer ' . $nonMemberToken], [], [
    'summary' => 'Unauthorized handoff attempt',
]), $tSecret['id']);
$assert('F-02: Non-member agent denied claim (403) and addHandoff (403) even with project-pinned token', $nonMemberClaim->getStatusCode() === 403 && $nonMemberHandoff->getStatusCode() === 403);

// Cleanup
@unlink($tmpAudit);
@unlink($tmpAudit . '.lock');
foreach (glob($tmpLockDir . '/*') ?: [] as $f) { @unlink($f); }
@rmdir($tmpLockDir);
foreach (glob($tmpDir . '/*') ?: [] as $f) { @unlink($f); }
@rmdir($tmpDir);

echo "\n  Sprint 3 PM Tests: \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n";
exit($failed > 0 ? 1 : 0);
