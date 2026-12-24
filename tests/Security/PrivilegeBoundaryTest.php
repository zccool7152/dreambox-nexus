<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

$baseDir = dirname(__DIR__, 2);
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

echo "\n\033[1;36mDBPanel Privilege Boundary & Token Non-Leakage Audit (tests/Security/PrivilegeBoundaryTest.php)\033[0m\n\n";

// 1. Live /run/panel/agent.sock check when present on server
if (file_exists('/run/panel/agent.sock')) {
    $sockPerms = sprintf('%04o', fileperms('/run/panel/agent.sock') & 0777);
    $assert('Live /run/panel/agent.sock has strict 0660 permissions', $sockPerms === '0660', "perms={$sockPerms}");
} else {
    $assert('Local PeerVerifier fails closed on null/unauthorized UIDs', (new \Nexus\Panel\Broker\PeerVerifier([1000], []))->verify(null)['authorized'] === false && (new \Nexus\Panel\Broker\PeerVerifier([1000], []))->verify(['pid' => 1, 'uid' => 9999, 'gid' => 9999])['authorized'] === false);
}

// 2. Non-root Tier 0 check when running as www-data/panel-sys
$euid = function_exists('posix_geteuid') ? posix_geteuid() : -1;
$assert('Tier 0 process check recorded (non-root on web plane)', $euid !== 0 || getenv('ALLOW_ROOT_AUDIT') === '1', "euid={$euid}");

// 3. Cross-tenant isolation across Files, Telemetry, Databases, Backups, Security & Migrations
$tmpDir = sys_get_temp_dir() . '/dbpanel_pb_' . bin2hex(random_bytes(6));
mkdir($tmpDir . '/tenants/acme_web/logs', 0700, true);
mkdir($tmpDir . '/tenants/other_tnt/logs', 0700, true);
file_put_contents($tmpDir . '/tenants/other_tnt/secret.txt', 'CROSS_TENANT_CONFIDENTIAL');
file_put_contents($tmpDir . '/tenants/other_tnt/logs/app.log', 'OTHER_LOG');

$auditFile = $tmpDir . '/audit.jsonl';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt_a', 'acme_web', 'user', 'usr_admin', 'tr_g1');
$ctxMgr->grantContext('usr_op', 'acme_web', 'operator', 'usr_admin', 'tr_g2');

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
$operator = ['id' => 'usr_op', 'roles' => ['Member'], 'guard' => 'api'];

$fm = new \Nexus\Panel\Files\ScopedFileManager($tmpDir . '/tenants', null, $audit);
$sftp = new \Nexus\Panel\Files\SftpAccountService(null, $audit, $tmpDir . '/sftp.json', $tmpDir . '/tenants');
$fmCtrl = new \Nexus\Panel\Files\FileManagerController($makeAuth($tenantA), $fm, $sftp, $ctxMgr);
$assert('Tenant A blocked (403) reading Tenant B files', $fmCtrl->readFile(new \Nexus\Core\Request('GET', '/api/v1/panel/files/read', [], ['tenant_slug' => 'other_tnt', 'path' => 'secret.txt']))->getStatusCode() === 403);

$metrics = new \Nexus\Panel\Telemetry\MetricsReader(null, null, null, '/proc', '/sys/fs/cgroup', $tmpDir . '/tenants');
$logs = new \Nexus\Panel\Telemetry\ScopedLogViewer($tmpDir . '/nginx', $tmpDir . '/tenants');
$telCtrl = new \Nexus\Panel\Telemetry\TelemetryController($makeAuth($tenantA), $metrics, $logs, $ctxMgr);
$telSnap = json_decode($telCtrl->metrics(new \Nexus\Core\Request('GET', '/api/v1/panel/telemetry/metrics'))->getBody(), true)['data'] ?? [];
$assert('Tenant A gets host=null & 403 on Tenant B logs', array_key_exists('host', $telSnap) && $telSnap['host'] === null && $telCtrl->logs(new \Nexus\Core\Request('GET', '/api/v1/panel/telemetry/logs', [], ['source' => 'app', 'tenant_slug' => 'other_tnt', 'file' => 'app.log']))->getStatusCode() === 403);

$dbMgr = new \Nexus\Panel\Databases\DatabaseManager(null, $audit, $tmpDir . '/dbs.json', $tmpDir . '/dumps');
$dbCtrl = new \Nexus\Panel\Databases\DatabaseController($makeAuth($tenantA), $dbMgr, $ctxMgr);
$assert('Tenant A blocked (403) provisioning Tenant B DB', $dbCtrl->store(new \Nexus\Core\Request('POST', '/api/v1/panel/databases', [], [], ['engine' => 'mysql', 'tenant_slug' => 'other_tnt', 'name' => 'x']))->getStatusCode() === 403);

$vault = new \Nexus\Panel\SecretsVault(null, 'base64:' . base64_encode(random_bytes(32)), $audit, $tmpDir . '/vault.json');
$bkEngine = new \Nexus\Panel\Backups\BackupEngine(null, $vault, $audit, null, null, null, null, $tmpDir . '/tenants', $tmpDir . '/bk', $tmpDir);
$bkCtrl = new \Nexus\Panel\Backups\BackupController($makeAuth($tenantA), $bkEngine, $ctxMgr);
$assert('Tenant A blocked (403) on system & cross-tenant backups', $bkCtrl->create(new \Nexus\Core\Request('POST', '/api/v1/panel/backups', [], [], ['tenant_id' => 'system', 'mode' => 'full']))->getStatusCode() === 403 && $bkCtrl->create(new \Nexus\Core\Request('POST', '/api/v1/panel/backups', [], [], ['tenant_id' => 'other_tnt', 'mode' => 'full']))->getStatusCode() === 403);

$secSvc = new \Nexus\Panel\Security\SecurityCenterService(null, null, $audit, $tmpDir . '/rules.json', $tmpDir . '/keys.json', $tmpDir . '/snaps.json');
$secOp = new \Nexus\Panel\Security\SecurityController($makeAuth($operator), $secSvc, $ctxMgr);
$migEngine = new \Nexus\Panel\Migration\MigrationEngine(null, $audit, null, null, $tmpDir . '/tenants', $tmpDir . '/inbox', $tmpDir . '/mig.json');
$migOp = new \Nexus\Panel\Migration\MigrationController($makeAuth($operator), $migEngine, $ctxMgr);
$assert('Operator blocked (403) on admin-only host firewall & migrations', $secOp->hostFirewall(new \Nexus\Core\Request('POST', '/api/v1/panel/security/host/firewall', [], [], ['action' => 'allow', 'cidr' => '203.0.113.5/32']))->getStatusCode() === 403 && $migOp->index(new \Nexus\Core\Request('GET', '/api/v1/panel/migrations'))->getStatusCode() === 403);

// 4. Cloudflare Bearer Token Non-Leakage Audit
$sentinel = 'cf_sentinel_no_leak_9876543210abcdef';
$cfVault = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenVault($vault);
$cfVault->storeToken(['name' => 'prod-dns', 'token' => $sentinel, 'tenant_id' => 'acme_web', 'zone_ids' => ['z123'], 'scopes' => ['zone:dns:edit']], 'usr_admin', 'tr_cf');

$listJson = (string)json_encode($cfVault->listTokens(null));
$cfClient = new \Nexus\Panel\Edge\Cloudflare\CloudflareClient($sentinel);
$debugDump = var_export($cfClient->__debugInfo(), true);
$redactedLog = \Nexus\Panel\Telemetry\ScopedLogViewer::redactLogLine("Authorization: Bearer {$sentinel}")['line'];
$vaultDisk = (string)file_get_contents($tmpDir . '/vault.json');
$auditDisk = (string)file_get_contents($auditFile);

$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_pb_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$panelCfg = ['enabled' => true, 'version' => '1.0.0-rc1', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock', 'privilege_tiers' => []];
$panelCtrl = new \Nexus\Panel\PanelController(
    $makeAuth($admin), new \Nexus\Auth\Rbac\RoleManager(null), $aliveDb,
    new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg),
    $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null,
    new \Nexus\View\View($baseDir . '/resources/views'),
    null, null, null, null, null, $cfVault
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();

$assert(
    'Cloudflare Bearer token never leaks in API list, debugInfo, HTML view, redacted logs, vault.json or audit ledger',
    !str_contains($listJson, $sentinel)
        && !str_contains($debugDump, $sentinel)
        && !str_contains($html, $sentinel)
        && !str_contains($redactedLog, $sentinel)
        && !str_contains($vaultDisk, $sentinel)
        && !str_contains($auditDisk, $sentinel)
);

$globalBlocked = false;
try {
    $cfVault->storeToken(['name' => 'bad', 'token' => 'abc123', 'tenant_id' => 'acme_web', 'scope' => 'global_api_key'], 'usr_admin', 'tr_gk');
} catch (\InvalidArgumentException) {
    $globalBlocked = true;
}
$assert('Cloudflare Global API Key strictly rejected', $globalBlocked);

// Cleanup
$safeRm = static function (string $p) use (&$safeRm): void {
    if (is_link($p) || is_file($p)) { @unlink($p); return; }
    if (!is_dir($p)) { return; }
    foreach ((array)@scandir($p) as $e) { if ($e !== '.' && $e !== '..') { $safeRm($p . DIRECTORY_SEPARATOR . $e); } }
    @rmdir($p);
};
$safeRm($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
