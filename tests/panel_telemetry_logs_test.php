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

echo "\n\033[1;36mDBPanel Tier 0 Telemetry & Scoped Log Viewer Test Suite (DBPANEL-24)\033[0m\n\n";

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines telemetry metrics, logs & sources endpoints',
    str_contains($openapi, '  /api/v1/panel/telemetry/metrics:')
        && str_contains($openapi, '  /api/v1/panel/telemetry/logs:')
        && str_contains($openapi, '  /api/v1/panel/telemetry/sources:')
);

// Setup isolated fixtures
$tmpDir = sys_get_temp_dir() . '/dbpanel_d24_' . bin2hex(random_bytes(6));
$procDir = $tmpDir . '/proc';
$cgDir = $tmpDir . '/cgroup/user.slice/user-20010.slice';
$tenantsDir = $tmpDir . '/tenants';
$nginxLogs = $tmpDir . '/nginx_logs';
mkdir($procDir, 0700, true);
mkdir($cgDir, 0700, true);
mkdir($tenantsDir . '/acme_web/logs/containers', 0700, true);
mkdir($tenantsDir . '/other_tnt/logs', 0700, true);
mkdir($nginxLogs, 0700, true);

file_put_contents($procDir . '/loadavg', "1.50 1.20 0.90 2/300 12345\n");
file_put_contents($procDir . '/cpuinfo', "processor\t: 0\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\n");
file_put_contents($procDir . '/meminfo', "MemTotal:       8192000 kB\nMemAvailable:   4096000 kB\nSwapTotal:      2048000 kB\nSwapFree:       1024000 kB\n");
file_put_contents($procDir . '/uptime', "86400.55 12345.00\n");

file_put_contents($cgDir . '/memory.current', "268435456\n"); // 256 MB
file_put_contents($cgDir . '/memory.max', "536870912\n");     // 512 MB
file_put_contents($cgDir . '/cpu.stat', "usage_usec 987654\n");

file_put_contents($tenantsDir . '/acme_web/app.bin', str_repeat('Z', 4096));
file_put_contents($tenantsDir . '/acme_web/logs/app.log', implode("\n", [
    '2026-12-24 INFO request started GET /api/orders',
    '2026-12-24 WARN header Authorization: Bearer super_secret_token_999',
    '2026-12-24 WARN header Cookie: sessionid=abc123def456; other=val',
    '2026-12-24 WARN header X-API-Key: api_key_live_secret_xyz',
    '2026-12-24 INFO hit /callback?token=query_secret_777&ok=1',
    '2026-12-24 INFO jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSIsInJvbGUiOiJhZG1pbiJ9.signature_abcdef123',
    '2026-12-24 INFO request finished 200 OK',
]) . "\n");
file_put_contents($tenantsDir . '/other_tnt/logs/app.log', "OTHER_TENANT_SECRET_LOG\n");
file_put_contents($nginxLogs . '/acme_web.access.log', "127.0.0.1 - GET /home 200\n");
file_put_contents($nginxLogs . '/access.log', "HOST_GLOBAL_NGINX_LOG\n");
@symlink('/etc/passwd', $tenantsDir . '/acme_web/logs/evil.log');

$audit = new \Nexus\Panel\AuditLedger(null, $tmpDir . '/audit.jsonl');
$tenantRepo = new \Nexus\Panel\TenantRepository(null, $tmpDir . '/tenants.json');
$tenantRepo->create([
    'slug' => 'acme_web',
    'os_username' => 'acme_web',
    'uid' => 20010,
    'home_dir' => $tenantsDir . '/acme_web',
    'quota_soft_mb' => 10,
    'quota_hard_mb' => 10,
]);

$tunnelRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelRepository(null, $tmpDir . '/tunnels.json');
$tunnelRepo->upsertTunnel([
    'tenant_id' => 'acme_web',
    'cf_tunnel_id' => 'tun_acme_1',
    'name' => 'acme-edge',
    'status' => 'active',
]);

$appRepo = new \Nexus\Panel\Runtime\AppRuntimeRepository(null, $tmpDir . '/apps.json');
$metrics = new \Nexus\Panel\Telemetry\MetricsReader($tenantRepo, $tunnelRepo, $appRepo, $procDir, $tmpDir . '/cgroup', $tenantsDir, '/');
$logs = new \Nexus\Panel\Telemetry\ScopedLogViewer($nginxLogs, $tenantsDir);

// 2. Host metrics parsing
$host = $metrics->readHostMetrics();
$assert(
    'MetricsReader parses /proc load, cores, RAM, swap & uptime accurately',
    $host['cpu_cores'] === 4
        && $host['cpu_load_pct'] === 37.5
        && $host['mem_used_pct'] === 50.0
        && $host['uptime_seconds'] === 86400
);

// 3. Tenant cgroup v2 + disk quota + tunnels
$tSnap = $metrics->readTenantMetrics('acme_web');
$assert(
    'MetricsReader reads tenant cgroup v2, disk quota & Cloudflare tunnel health',
    $tSnap['cgroup']['available'] === true
        && $tSnap['cgroup']['memory_current_mb'] === 256.0
        && $tSnap['cgroup']['memory_max_mb'] === 512.0
        && $tSnap['cgroup']['cpu_usage_usec'] === 987654
        && $tSnap['tunnels_total'] === 1
        && $tSnap['tunnels_active'] === 1
);

// 4. Context scope enforcement (tenant user never sees host /proc metrics)
$ctxAdmin = ['context_role' => 'admin', 'tenant_id' => 'global', 'can_access_admin_broker' => true];
$ctxUser = ['context_role' => 'user', 'tenant_id' => 'acme_web', 'can_access_admin_broker' => false];
$adminSnap = $metrics->buildSnapshot($ctxAdmin);
$userSnap = $metrics->buildSnapshot($ctxUser);
$assert(
    'buildSnapshot hides host metrics from tenant users while returning full snapshot to admin',
    $adminSnap['host'] !== null
        && $userSnap['host'] === null
        && ($userSnap['tenant']['tenant_slug'] ?? '') === 'acme_web'
);

// 5. ScopedLogViewer path allowlist & escaping symlink blocking
$badCases = [
    ['source' => 'app', 'tenant' => 'acme_web', 'file' => '/etc/shadow'],
    ['source' => 'app', 'tenant' => 'acme_web', 'file' => '../../etc/passwd'],
    ['source' => 'app', 'tenant' => 'acme_web', 'file' => '..%2F..%2Fetc%2Fshadow'],
    ['source' => 'app', 'tenant' => 'acme_web', 'file' => "app.log\0.txt"],
    ['source' => 'app', 'tenant' => 'acme_web', 'file' => 'evil.log'], // escaping symlink
    ['source' => 'app', 'tenant' => 'other_tnt', 'file' => 'app.log'], // cross-tenant
    ['source' => 'nginx_access', 'tenant' => 'other_tnt', 'file' => null], // cross-tenant nginx
];
$allBlocked = true;
$badHit = '';
foreach ($badCases as $idx => $bc) {
    try {
        $logs->resolveLogPath($ctxUser, $bc['source'], $bc['tenant'], $bc['file']);
        $allBlocked = false;
        $badHit = "case {$idx} allowed";
        break;
    } catch (\RuntimeException $e) {
        if ($e->getCode() !== 403) {
            $allBlocked = false;
            $badHit = "case {$idx} wrong code {$e->getCode()}";
            break;
        }
    }
}
$assert('ScopedLogViewer blocks /etc/shadow, traversal, null bytes, escaping symlink & cross-tenant logs (403)', $allBlocked, $badHit);

// 6. Redaction BEFORE search (zero secret-oracle leak)
$tailRes = $logs->tailLog($ctxUser, 'app', 'acme_web', 'app.log', 50, '');
$joined = implode("\n", $tailRes['lines']);
$oracleRes = $logs->tailLog($ctxUser, 'app', 'acme_web', 'app.log', 50, 'super_secret_token_999');
$assert(
    'Redacts Authorization, Cookie, X-API-Key, query token & JWTs and blocks secret-oracle search',
    $tailRes['exists'] === true
        && $tailRes['redacted_count'] === 5
        && !str_contains($joined, 'super_secret_token_999')
        && !str_contains($joined, 'abc123def456')
        && !str_contains($joined, 'api_key_live_secret_xyz')
        && !str_contains($joined, 'query_secret_777')
        && !str_contains($joined, 'signature_abcdef123')
        && str_contains($joined, 'Authorization: [REDACTED]')
        && str_contains($joined, '[REDACTED_JWT]')
        && $oracleRes['total_returned'] === 0
);

// 7. Controller + UI SVG gauges + zero external charting libs + Cmd+K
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

$admin = ['id' => 'usr_admin', 'roles' => ['SuperAdmin'], 'guard' => 'api'];
$tenantA = ['id' => 'usr_tnt_a', 'roles' => ['Member'], 'guard' => 'api'];
$ctrlAnon = new \Nexus\Panel\Telemetry\TelemetryController($makeAuth(null), $metrics, $logs, $ctxMgr);
$ctrlAdmin = new \Nexus\Panel\Telemetry\TelemetryController($makeAuth($admin), $metrics, $logs, $ctxMgr);
$ctrlTenantA = new \Nexus\Panel\Telemetry\TelemetryController($makeAuth($tenantA), $metrics, $logs, $ctxMgr);

$assert('GET /api/v1/panel/telemetry/metrics unauthenticated returns 401', $ctrlAnon->metrics(new \Nexus\Core\Request('GET', '/api/v1/panel/telemetry/metrics'))->getStatusCode() === 401);
$assert('Cross-tenant GET /telemetry/logs returns 403', $ctrlTenantA->logs(new \Nexus\Core\Request('GET', '/api/v1/panel/telemetry/logs', [], ['source' => 'app', 'tenant_slug' => 'other_tnt', 'file' => 'app.log']))->getStatusCode() === 403);
$okMetrics = $ctrlAdmin->metrics(new \Nexus\Core\Request('GET', '/api/v1/panel/telemetry/metrics'));
$assert('Admin GET /telemetry/metrics returns 200 with uniform trace_id envelope', $okMetrics->getStatusCode() === 200 && str_contains($okMetrics->getBody(), '"trace_id"'));

$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d24_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$vault = new \Nexus\Panel\SecretsVault(null, 'base64:' . base64_encode(random_bytes(32)), $audit, $tmpDir . '/vault.json');
$panelCfg = ['enabled' => true, 'version' => '0.5.0-alpha', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock', 'privilege_tiers' => []];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

$panelCtrl = new \Nexus\Panel\PanelController(
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view,
    null, null, null, null, null, null, null, null, null, null, null, null, null, null, $metrics, $logs
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders Telemetry & Logs tab, native SVG gauges & zero external chart libs',
    str_contains($html, 'data-dbp-tab="telemetry"')
        && str_contains($html, 'id="sec-telemetry"')
        && str_contains($html, 'class="dbp-svg-gauge"')
        && str_contains($html, 'id="dbpLogViewerForm"')
        && !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
        && !stripos($html, 'chart.js')
        && !stripos($html, 'echarts')
        && !stripos($html, 'apexcharts')
);

$searchRes = $panelCtrl->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => 'cgroup']));
$assert('Cmd+K search includes sec_telemetry', $searchRes->getStatusCode() === 200 && str_contains($searchRes->getBody(), 'sec_telemetry'));

// Cleanup (never follow symlinks)
$safeRm = static function (string $p) use (&$safeRm): void {
    if (is_link($p) || is_file($p)) {
        @unlink($p);
        return;
    }
    if (!is_dir($p)) {
        return;
    }
    foreach ((array)@scandir($p) as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        $safeRm($p . DIRECTORY_SEPARATOR . $entry);
    }
    @rmdir($p);
};
$safeRm($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
