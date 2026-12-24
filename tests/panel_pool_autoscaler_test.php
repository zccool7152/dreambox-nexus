<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

$passed = 0;
$failed = 0;

$assert = static function (string $label, bool $condition, string $detail = '') use (&$passed, &$failed): void {
    if ($condition) {
        $passed++;
        echo "  \033[0;32m✔\033[0m {$label}\n";
    } else {
        $failed++;
        echo "  \033[0;31m✘\033[0m {$label}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
};

echo "\n\033[1;36mDBPanel Horizontal Auto-Scaling & Cloudflare LB Pool Test Suite (DBPANEL-19)\033[0m\n\n";

$accountId = 'abcdef0123456789abcdef0123456789';
$poolId = '11223344556677889900aabbccddeeff';

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines pools, policies & scale endpoints',
    str_contains($openapi, '  /api/v1/edge/cloudflare/pools:')
        && str_contains($openapi, '  /api/v1/edge/cloudflare/pools/policies:')
        && str_contains($openapi, '  /api/v1/edge/cloudflare/pools/scale:')
);

// 2. Metric evaluation & clamping
$polSample = ['min_replicas' => 1, 'max_replicas' => 3, 'current_replicas' => 3, 'cpu_scale_up_pct' => 75, 'ram_scale_up_pct' => 80];
$eUpClamped = \Nexus\Panel\Edge\Cloudflare\PoolScaler::evaluateMetrics($polSample, 90, 50);
$eDown = \Nexus\Panel\Edge\Cloudflare\PoolScaler::evaluateMetrics($polSample, 10, 20);
$eHold = \Nexus\Panel\Edge\Cloudflare\PoolScaler::evaluateMetrics($polSample, 55, 60);
$assert(
    'evaluateMetrics handles scale_up clamping, scale_down & hold',
    $eUpClamped['decision'] === 'hold' && $eUpClamped['clamped'] === true && $eUpClamped['recommended_replicas'] === 3
        && $eDown['decision'] === 'scale_down' && $eDown['recommended_replicas'] === 2
        && $eHold['decision'] === 'hold'
);

// 3. Setup repositories & controllable clock / health / drain hooks
$tmpDir = sys_get_temp_dir() . '/dbpanel_d19_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$auditFile = $tmpDir . '/audit.jsonl';
$masterKey = 'base64:' . base64_encode(random_bytes(32));
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$vault = new \Nexus\Panel\SecretsVault(null, $masterKey, $audit, $tmpDir . '/vault.json');
$cfVault = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenVault($vault);
$repo = new \Nexus\Panel\Edge\Cloudflare\ScalingPolicyRepository(null, $tmpDir . '/policies.json');
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt_a', 'acme_web', 'user', 'usr_admin', 'tr_g');

$tokLb = $cfVault->storeToken(['tenant_id' => 'acme_web', 'name' => 'lb_edit', 'scope' => 'account:lb:edit', 'value' => 'cf_lb_SECRET_TOK'], 'usr_admin');
$tokRead = $cfVault->storeToken(['tenant_id' => 'acme_web', 'name' => 'dns_read', 'scope' => 'zone:dns:read', 'value' => 'cf_dns_SECRET_TOK'], 'usr_admin');

$fakeNow = 1700000000;
$nextHealthy = true;
$drainWaits = [];
$patchBodies = [];

$scaler = new \Nexus\Panel\Edge\Cloudflare\PoolScaler(
    $cfVault,
    $repo,
    $audit,
    static function () use (&$fakeNow): int { return $fakeNow; },
    static function () use (&$nextHealthy): bool { return $nextHealthy; },
    static function (int $s) use (&$drainWaits): void { $drainWaits[] = $s; }
);

$mockHttp = static function (string $m, string $u, array $h, ?string $b) use (&$patchBodies): array {
    if ($m === 'PATCH') {
        $patchBodies[] = json_decode((string)$b, true) ?: [];
    }
    return ['status' => 200, 'headers' => ['CF-RAY' => 'r_lb'], 'body' => '{"success":true,"result":{}}', 'error' => ''];
};

$makeAuth = static function (?array $u): \Nexus\Auth\Auth {
    $s = new \Nexus\Security\Session(null);
    $h = new \Nexus\Crypto\Hasher();
    return new class($s, $h, null, $u) extends \Nexus\Auth\Auth {
        /** @var array<string, mixed>|null */
        private ?array $u;
        public function __construct(\Nexus\Security\Session $s, \Nexus\Crypto\Hasher $h, ?\Nexus\Database\Database $d, ?array $u)
        {
            parent::__construct($s, $h, $d);
            $this->u = $u;
        }
        public function user(\Nexus\Core\Request $request): ?array { return $this->u; }
    };
};

$admin = ['id' => 'usr_admin', 'roles' => ['SuperAdmin'], 'guard' => 'api'];
$tenantA = ['id' => 'usr_tnt_a', 'roles' => ['Member'], 'guard' => 'api'];

$ctrlAnon = new \Nexus\Panel\Edge\Cloudflare\PoolScalerController($makeAuth(null), $scaler, $repo, $ctxMgr, null, null, null, $mockHttp);
$ctrlAdmin = new \Nexus\Panel\Edge\Cloudflare\PoolScalerController($makeAuth($admin), $scaler, $repo, $ctxMgr, null, null, null, $mockHttp);
$ctrlTenantA = new \Nexus\Panel\Edge\Cloudflare\PoolScalerController($makeAuth($tenantA), $scaler, $repo, $ctxMgr, null, null, null, $mockHttp);

$assert('GET /api/v1/edge/cloudflare/pools unauthenticated returns 401', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/edge/cloudflare/pools'))->getStatusCode() === 401);
$assert('Cross-tenant POST /pools/policies returns 403', $ctrlTenantA->savePolicy(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/pools/policies', [], [], [
    'tenant_id' => 'other_tenant', 'account_id' => $accountId, 'pool_id' => $poolId, 'token_secret_id' => $tokLb['id'], 'app_slug' => 'web',
]))->getStatusCode() === 403);
$assert('Missing account:lb:edit scope rejected (422)', $ctrlAdmin->savePolicy(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/pools/policies', [], [], [
    'tenant_id' => 'acme_web', 'account_id' => $accountId, 'pool_id' => $poolId, 'token_secret_id' => $tokRead['id'], 'app_slug' => 'web',
]))->getStatusCode() === 422);
$assert('Cloud metadata SSRF origin 169.254.169.254 rejected (422)', $ctrlAdmin->savePolicy(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/pools/policies', [], [], [
    'tenant_id' => 'acme_web', 'account_id' => $accountId, 'pool_id' => $poolId, 'token_secret_id' => $tokLb['id'], 'app_slug' => 'web',
    'origins' => [['name' => 'bad', 'address' => '169.254.169.254']],
]))->getStatusCode() === 422);

$saveRes = $ctrlAdmin->savePolicy(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/pools/policies', [], [], [
    'tenant_id' => 'acme_web',
    'account_id' => $accountId,
    'pool_id' => $poolId,
    'token_secret_id' => $tokLb['id'],
    'app_slug' => 'web-app',
    'min_replicas' => 1,
    'max_replicas' => 3,
    'current_replicas' => 1,
    'cooldown_seconds' => 120,
    'drain_seconds' => 15,
    'origins' => [['name' => 'web-app-r1', 'address' => '203.0.113.10', 'weight' => 1, 'enabled' => true]],
]));
$policyId = (string)(json_decode($saveRes->getBody(), true)['data']['policy']['id'] ?? '');
$assert('POST /pools/policies saves policy cleanly (201)', $saveRes->getStatusCode() === 201 && $policyId !== '');

// 4. Failed health check aborts scale-up with 0 Cloudflare PATCH calls
$nextHealthy = false;
$failHealthRes = $ctrlAdmin->scale(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/pools/scale', [], [], [
    'policy_id' => $policyId, 'action' => 'scale_up',
    'new_origins' => [['name' => 'web-app-r2', 'address' => '203.0.113.11', 'weight' => 1, 'enabled' => true]],
]));
$assert('Unhealthy replica aborts scale-up (422) with 0 PATCH calls', $failHealthRes->getStatusCode() === 422 && count($patchBodies) === 0);

// 5. Healthy scale-up succeeds (1 -> 2)
$nextHealthy = true;
$upRes = $ctrlAdmin->scale(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/pools/scale', [], [], [
    'policy_id' => $policyId, 'action' => 'scale_up',
    'new_origins' => [['name' => 'web-app-r2', 'address' => '203.0.113.11', 'weight' => 1, 'enabled' => true]],
]));
$upData = json_decode($upRes->getBody(), true)['data'] ?? [];
$assert(
    'Healthy scale-up patches CF LB pool (1->2) and records diff_hash',
    $upRes->getStatusCode() === 200
        && ($upData['scaled'] ?? false) === true
        && count($patchBodies) === 1
        && count($patchBodies[0]['origins'] ?? []) === 2
        && strlen((string)($upData['diff_hash'] ?? '')) === 64
);

// 6. Cooldown suppresses immediate scale-down (0 new PATCH calls)
$fakeNow += 30;
$cdRes = $ctrlAdmin->scale(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/pools/scale', [], [], [
    'policy_id' => $policyId, 'action' => 'scale_down',
]));
$cdData = json_decode($cdRes->getBody(), true)['data'] ?? [];
$assert(
    'Cooldown timer suppresses flapping (cooldown_active, 0 new PATCH calls)',
    $cdRes->getStatusCode() === 200
        && ($cdData['scaled'] ?? true) === false
        && ($cdData['reason'] ?? '') === 'cooldown_active'
        && (int)($cdData['cooldown_remaining_sec'] ?? 0) === 90
        && count($patchBodies) === 1
);

// 7. After cooldown expires, graceful drain executes 2 ordered PATCH calls
$fakeNow += 120;
$downRes = $ctrlAdmin->scale(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/pools/scale', [], [], [
    'policy_id' => $policyId, 'action' => 'scale_down',
]));
$drainPatch = $patchBodies[1]['origins'][1] ?? [];
$finalOrigins = $patchBodies[2]['origins'] ?? [];
$assert(
    'Graceful drain sends disable/weight=0 PATCH, waits drain_seconds, then removes origin',
    $downRes->getStatusCode() === 200
        && count($patchBodies) === 3
        && ($drainPatch['enabled'] ?? true) === false
        && (int)($drainPatch['weight'] ?? 1) === 0
        && $drainWaits === [15]
        && count($finalOrigins) === 1
);

// 8. UI card verification
$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d19_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$panelCfg = ['enabled' => true, 'version' => '0.4.0-alpha', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock', 'privilege_tiers' => []];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

$panelCtrl = new \Nexus\Panel\PanelController(
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view, null, null, null, null, null, $cfVault, null, $repo
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders scaling policy UI card with zero inline handlers',
    str_contains($html, 'id="dbpScalePolicyForm"')
        && str_contains($html, 'id="dbpScalePoolsTable"')
        && str_contains($html, 'web-app')
        && !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
);

$rawAudit = (string)file_get_contents($auditFile);
$chain = $audit->verifyChain();
$assert(
    'AuditLedger records health_failed, scale.up, cooldown_suppressed, scale.down with valid chain',
    $chain['valid'] === true
        && str_contains($rawAudit, 'cloudflare.pool.scale.health_failed')
        && str_contains($rawAudit, 'cloudflare.pool.scale.up')
        && str_contains($rawAudit, 'cloudflare.pool.scale.cooldown_suppressed')
        && str_contains($rawAudit, 'cloudflare.pool.scale.down')
);

// Cleanup
foreach (['audit.jsonl', 'vault.json', 'policies.json', 'contexts.json'] as $fn) {
    @unlink($tmpDir . '/' . $fn);
}
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
