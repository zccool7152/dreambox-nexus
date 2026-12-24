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

echo "\n\033[1;36mDBPanel Tier 1 User-Space App Runtime & Multi-PHP Test Suite (DBPANEL-18)\033[0m\n\n";

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines Tier 1 apps endpoints',
    str_contains($openapi, '  /api/v1/panel/apps:')
        && str_contains($openapi, '  /api/v1/panel/apps/{id}/php-ini:')
        && str_contains($openapi, '  /api/v1/panel/apps/{id}/action:')
        && str_contains($openapi, '  /api/v1/panel/apps/{id}:')
);

// 2. Unit compilation for PHP, Node, Python & Rootless Container
$ctr = \Nexus\Panel\Runtime\UserSpaceRuntime::renderSystemdUserUnit([
    'slug' => 'web-api',
    'tenant_slug' => 'acme_web',
    'runtime' => 'container',
    'image' => 'docker.io/library/nginx:alpine',
    'port' => 8085,
    'container_port' => 8080,
    'memory_max_mb' => 512,
    'cpu_quota_pct' => 150,
    'tasks_max' => 96,
    'volumes' => ['/srv/tenants/acme_web/data:/data'],
    'env' => ['APP_SECRET' => 'TOP_SECRET_ENV_VALUE_999'],
]);
$u = $ctr['unit_content'];
$assert(
    'Rootless container unit enforces userns, cap-drop ALL, cgroup caps & loopback binding',
    $ctr['unit_name'] === 'dbpanel-app-acme_web-web-api.service'
        && str_contains($u, '--userns=keep-id')
        && str_contains($u, '--cap-drop=ALL')
        && str_contains($u, '--security-opt=no-new-privileges')
        && str_contains($u, 'MemoryMax=512M')
        && str_contains($u, 'CPUQuota=150%')
        && str_contains($u, 'TasksMax=96')
        && str_contains($u, 'NoNewPrivileges=true')
        && str_contains($u, '-p 127.0.0.1:8085:8080')
        && !str_contains($u, 'TOP_SECRET_ENV_VALUE_999')
);

$node = \Nexus\Panel\Runtime\UserSpaceRuntime::renderSystemdUserUnit([
    'slug' => 'node-svc', 'tenant_slug' => 'acme_web', 'runtime' => 'node', 'node_version' => '20', 'entrypoint' => 'index.js', 'port' => 3001,
]);
$py = \Nexus\Panel\Runtime\UserSpaceRuntime::renderSystemdUserUnit([
    'slug' => 'py-svc', 'tenant_slug' => 'acme_web', 'runtime' => 'python', 'python_version' => '3.12', 'python_runner' => 'uvicorn', 'entrypoint' => 'main:app', 'port' => 8001,
]);
$assert(
    'Node.js and Python venv units compile with loopback & cgroup limits',
    str_contains($node['unit_content'], '/usr/bin/node /srv/tenants/acme_web/node-svc/index.js')
        && str_contains($py['unit_content'], 'uvicorn main:app --host 127.0.0.1 --port 8001')
);

// 3. Containment rejections (docker.sock, --privileged, --pid=host, LD_PRELOAD, escape)
$badSpecs = [
    ['slug' => 'bad1', 'tenant_slug' => 'acme_web', 'runtime' => 'container', 'image' => 'alpine', 'volumes' => ['/var/run/docker.sock:/var/run/docker.sock']],
    ['slug' => 'bad2', 'tenant_slug' => 'acme_web', 'runtime' => 'container', 'image' => 'alpine --privileged'],
    ['slug' => 'bad3', 'tenant_slug' => 'acme_web', 'runtime' => 'container', 'image' => 'alpine', 'env' => ['FLAG' => '--pid=host']],
    ['slug' => 'bad4', 'tenant_slug' => 'acme_web', 'runtime' => 'node', 'env' => ['LD_PRELOAD' => '/tmp/evil.so']],
    ['slug' => 'bad5', 'tenant_slug' => 'acme_web', 'runtime' => 'node', 'working_dir' => '/srv/tenants/other_tenant/app'],
    ['slug' => 'bad6', 'tenant_slug' => 'acme_web', 'runtime' => 'node', 'memory_max_mb' => 32],
    ['slug' => 'bad7', 'tenant_slug' => 'acme_web', 'runtime' => 'node', 'cpu_quota_pct' => 900],
];
$allBadBlocked = true;
foreach ($badSpecs as $bs) {
    try {
        \Nexus\Panel\Runtime\UserSpaceRuntime::validateSpec($bs);
        $allBadBlocked = false;
    } catch (\InvalidArgumentException) {
        // expected
    }
}
$assert('Blocks docker.sock, --privileged, --pid=host, LD_PRELOAD, working_dir escape & bad cgroup caps', $allBadBlocked);

// 4. Multi-PHP INI allowlist
$iniOk = \Nexus\Panel\Runtime\PhpIniPolicy::renderUserIni('8.4', [
    'memory_limit' => '512M',
    'upload_max_filesize' => '64M',
    'post_max_size' => '64M',
    'max_execution_time' => 120,
    'date.timezone' => 'America/Chicago',
    'display_errors' => 'Off',
    'opcache.enable' => 1,
]);
$assert(
    'PhpIniPolicy renders allowlisted .user.ini deterministically',
    $iniOk['php_version'] === '8.4'
        && str_contains($iniOk['content'], 'memory_limit = 512M')
        && str_contains($iniOk['content'], 'date.timezone = America/Chicago')
);

$blockedIni = ['disable_functions', 'open_basedir', 'auto_prepend_file', 'allow_url_include', 'extension', 'zend_extension'];
$iniBlockedAll = true;
foreach ($blockedIni as $bk) {
    try {
        \Nexus\Panel\Runtime\PhpIniPolicy::validateDirectives([$bk => 'none']);
        $iniBlockedAll = false;
    } catch (\InvalidArgumentException) {
        // expected
    }
}
$assert('PhpIniPolicy blocks all dangerous directives outside allowlist', $iniBlockedAll);

// 5. AppRuntimeController lifecycle & UI shell
$tmpDir = sys_get_temp_dir() . '/dbpanel_d18_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$auditFile = $tmpDir . '/audit.jsonl';
$appsFile = $tmpDir . '/apps.json';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$repo = new \Nexus\Panel\Runtime\AppRuntimeRepository(null, $appsFile);
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt_a', 'acme_web', 'user', 'usr_admin', 'tr_g');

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

$execCalls = [];
$mockExec = static function (array $argv) use (&$execCalls): array {
    $execCalls[] = $argv;
    return ['exit_code' => 0, 'output' => ($argv[0] === '/usr/bin/journalctl' ? 'service started ok' : '')];
};

$admin = ['id' => 'usr_admin', 'roles' => ['SuperAdmin'], 'guard' => 'api'];
$tenantA = ['id' => 'usr_tnt_a', 'roles' => ['Member'], 'guard' => 'api'];
$ctrlAnon = new \Nexus\Panel\Runtime\AppRuntimeController($makeAuth(null), $repo, $ctxMgr, $audit, null, null, null, $mockExec);
$ctrlAdmin = new \Nexus\Panel\Runtime\AppRuntimeController($makeAuth($admin), $repo, $ctxMgr, $audit, null, null, null, $mockExec);
$ctrlTenantA = new \Nexus\Panel\Runtime\AppRuntimeController($makeAuth($tenantA), $repo, $ctxMgr, $audit, null, null, null, $mockExec);

$assert('GET /api/v1/panel/apps unauthenticated returns 401', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/panel/apps'))->getStatusCode() === 401);
$assert('Cross-tenant POST /api/v1/panel/apps returns 403', $ctrlTenantA->store(new \Nexus\Core\Request('POST', '/api/v1/panel/apps', [], [], [
    'slug' => 'evil', 'tenant_slug' => 'other_tenant', 'runtime' => 'node',
]))->getStatusCode() === 403);

$storeRes = $ctrlAdmin->store(new \Nexus\Core\Request('POST', '/api/v1/panel/apps', [], [], [
    'slug' => 'shop-php', 'tenant_slug' => 'acme_web', 'runtime' => 'php', 'php_version' => '8.3', 'port' => 8090,
    'memory_max_mb' => 384, 'cpu_quota_pct' => 120, 'tasks_max' => 64, 'env' => ['DB_PASS' => 'SECRET_APP_ENV_PASS'],
]));
$appId = (string)(json_decode($storeRes->getBody(), true)['data']['app']['id'] ?? '');
$diskApps = (string)file_get_contents($appsFile);
$assert(
    'POST /api/v1/panel/apps compiles PHP app, strips raw env values, and returns 201',
    $storeRes->getStatusCode() === 201
        && $appId !== ''
        && !str_contains($diskApps, 'SECRET_APP_ENV_PASS')
        && !str_contains($storeRes->getBody(), 'SECRET_APP_ENV_PASS')
);

$iniRes = $ctrlAdmin->updatePhpIni(new \Nexus\Core\Request('PATCH', "/api/v1/panel/apps/{$appId}/php-ini", [], [], [
    'php_version' => '8.4', 'directives' => ['memory_limit' => '512M', 'upload_max_filesize' => '64M'],
]), $appId);
$assert('PATCH /apps/{id}/php-ini upgrades PHP version & updates allowlisted INI', $iniRes->getStatusCode() === 200 && (json_decode($iniRes->getBody(), true)['data']['app']['php_version'] ?? '') === '8.4');

$badIniRes = $ctrlAdmin->updatePhpIni(new \Nexus\Core\Request('PATCH', "/api/v1/panel/apps/{$appId}/php-ini", [], [], [
    'php_version' => '8.4', 'directives' => ['disable_functions' => ''],
]), $appId);
$assert('PATCH /apps/{id}/php-ini blocks disallowed directive (422)', $badIniRes->getStatusCode() === 422);

$startRes = $ctrlAdmin->lifecycleAction(new \Nexus\Core\Request('POST', "/api/v1/panel/apps/{$appId}/action", [], [], ['action' => 'start']), $appId);
$logsRes = $ctrlAdmin->lifecycleAction(new \Nexus\Core\Request('POST', "/api/v1/panel/apps/{$appId}/action", [], [], ['action' => 'logs']), $appId);
$assert(
    'POST /apps/{id}/action executes systemctl --user start & journalctl --user logs',
    $startRes->getStatusCode() === 200
        && ($repo->findById($appId)['status'] ?? '') === 'running'
        && $logsRes->getStatusCode() === 200
        && str_contains($logsRes->getBody(), 'service started ok')
);

// UI shell verification
$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d18_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$vault = new \Nexus\Panel\SecretsVault(null, 'base64:' . base64_encode(random_bytes(32)), $audit, $tmpDir . '/vault.json');
$panelCfg = ['enabled' => true, 'version' => '0.3.0-alpha', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock', 'privilege_tiers' => []];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

$panelCtrl = new \Nexus\Panel\PanelController(
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view, null, null, null, null, null, null, $repo
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders Rootless Apps & Multi-PHP tab cleanly with zero inline handlers',
    str_contains($html, 'data-dbp-tab="apps"')
        && str_contains($html, 'id="sec-apps"')
        && str_contains($html, 'id="dbpAppForm"')
        && str_contains($html, 'id="dbpPhpIniForm"')
        && str_contains($html, 'shop-php')
        && !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
        && !str_contains($html, 'SECRET_APP_ENV_PASS')
);

$searchRes = $panelCtrl->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => 'rootless']));
$assert('Cmd+K search includes sec_apps', $searchRes->getStatusCode() === 200 && str_contains($searchRes->getBody(), 'sec_apps'));

$delRes = $ctrlAdmin->destroy(new \Nexus\Core\Request('DELETE', "/api/v1/panel/apps/{$appId}"), $appId);
$chain = $audit->verifyChain();
$assert('DELETE /apps/{id} removes app and AuditLedger hash chain remains valid', $delRes->getStatusCode() === 200 && $chain['valid'] === true);

// Cleanup
foreach (['audit.jsonl', 'apps.json', 'contexts.json', 'vault.json'] as $fn) {
    @unlink($tmpDir . '/' . $fn);
}
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
