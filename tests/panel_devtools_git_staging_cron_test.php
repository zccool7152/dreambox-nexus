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

echo "\n\033[1;36mDBPanel Git Deploys, Staging Cloning & Cron Manager Test Suite (DBPANEL-20)\033[0m\n\n";

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines all devtools endpoints',
    str_contains($openapi, '  /api/v1/panel/devtools:')
        && str_contains($openapi, '  /api/v1/panel/devtools/git:')
        && str_contains($openapi, '  /api/v1/panel/devtools/git/{id}/webhook:')
        && str_contains($openapi, '  /api/v1/panel/devtools/git/{id}/rollback:')
        && str_contains($openapi, '  /api/v1/panel/devtools/staging:')
        && str_contains($openapi, '  /api/v1/panel/devtools/cron:')
);

$tmpDir = sys_get_temp_dir() . '/dbpanel_d20_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$tenantsRoot = $tmpDir . '/tenants';
mkdir($tenantsRoot, 0700, true);
$masterKey = 'base64:' . base64_encode(random_bytes(32));
$auditFile = $tmpDir . '/audit.jsonl';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$vault = new \Nexus\Panel\SecretsVault(null, $masterKey, $audit, $tmpDir . '/vault.json');
$gitSvc = new \Nexus\Panel\DevTools\GitDeployService(null, $vault, $audit, $tmpDir . '/git.json', $tenantsRoot);

$brokerStub = new class extends \Nexus\Panel\Broker\BrokerClient {
    /** @var list<string> */
    public array $calls = [];
    public function __construct() { parent::__construct('/nonexistent.sock'); }
    public function call(string $method, array $params = [], string $actor = 'panel-web', string $traceId = '', int $timeoutSec = 5): array
    {
        $this->calls[] = $method;
        return ['syntax_check' => 'pass', 'exit_code' => 0, 'rolled_back' => false];
    }
};
$stagingSvc = new \Nexus\Panel\DevTools\StagingService(null, $brokerStub, $audit, $tmpDir . '/staging.json');
$cronSvc = new \Nexus\Panel\DevTools\CronService(null, $audit, $tmpDir . '/cron.json');
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt_a', 'acme_web', 'user', 'usr_admin', 'tr_g');

// 2. GitDeployService: encrypted webhook secret, HMAC check, atomic symlink deploy & rollback
$whSecret = 'whsec_SUPERSECRET_HMAC_998877';
$pipeline = $gitSvc->savePipeline([
    'slug' => 'web-repo',
    'tenant_slug' => 'acme_web',
    'repo_url' => 'https://github.com/acme/web.git',
    'branch' => 'main',
    'auth_type' => 'https_pat',
    'webhook_secret' => $whSecret,
], 'usr_admin', 'tr_git1');
$gitDisk = (string)file_get_contents($tmpDir . '/git.json');
$assert(
    'Git pipeline stores webhook secret in SecretsVault only (zero plaintext on disk or return)',
    !str_contains($gitDisk, $whSecret) && !str_contains((string)json_encode($pipeline), $whSecret)
);

$dep1 = $gitSvc->triggerDeploy($pipeline['id'], ['apply_fs' => true, 'branch' => 'main'], 'usr_admin', 'tr_d1');
$dep2 = $gitSvc->triggerDeploy($pipeline['id'], ['apply_fs' => true, 'branch' => 'release/v2'], 'usr_admin', 'tr_d2');
$currentLink = $pipeline['deploy_path'] . '/current';
$assert(
    'Git deploy creates atomic release symlinks (v1 -> v2)',
    is_link($currentLink) && basename((string)readlink($currentLink)) === $dep2['release']['id']
);

$rb = $gitSvc->rollback($pipeline['id'], null, 'usr_admin', 'tr_rb', true);
$assert(
    'Git rollback atomically repoints current symlink back to v1',
    $rb['active_release']['id'] === $dep1['release']['id']
        && basename((string)readlink($currentLink)) === $dep1['release']['id']
);

// 3. DevToolsController HMAC webhook verification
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
$ctrlAnon = new \Nexus\Panel\DevTools\DevToolsController($makeAuth(null), $gitSvc, $stagingSvc, $cronSvc, $ctxMgr);
$ctrlAdmin = new \Nexus\Panel\DevTools\DevToolsController($makeAuth($admin), $gitSvc, $stagingSvc, $cronSvc, $ctxMgr);
$ctrlTenantA = new \Nexus\Panel\DevTools\DevToolsController($makeAuth($tenantA), $gitSvc, $stagingSvc, $cronSvc, $ctxMgr);

$whPayload = ['branch' => 'main'];
$rawWh = (string)json_encode($whPayload, JSON_UNESCAPED_SLASHES);
$goodSig = 'sha256=' . hash_hmac('sha256', $rawWh, $whSecret);
$badWh = $ctrlAnon->webhook(new \Nexus\Core\Request('POST', '/api/v1/panel/devtools/git/' . $pipeline['id'] . '/webhook', ['X-Hub-Signature-256' => 'sha256=' . str_repeat('0', 64)], [], $whPayload), $pipeline['id']);
$okWh = $ctrlAnon->webhook(new \Nexus\Core\Request('POST', '/api/v1/panel/devtools/git/' . $pipeline['id'] . '/webhook', ['X-Hub-Signature-256' => $goodSig], [], $whPayload), $pipeline['id']);
$assert('HMAC webhook rejects invalid signature (401) and accepts valid sha256 signature (200)', $badWh->getStatusCode() === 401 && $okWh->getStatusCode() === 200);

// 4. StagingService clone, reserved block & promote
$stgRes = $ctrlAdmin->createStaging(new \Nexus\Core\Request('POST', '/api/v1/panel/devtools/staging', [], [], [
    'tenant_slug' => 'acme_web', 'source_domain' => 'app.example.test', 'staging_domain' => 'staging.example.test', 'mode' => 'static', 'dry_run' => true,
]));
$stgId = (string)(json_decode($stgRes->getBody(), true)['data']['staging']['id'] ?? '');
$prevReservedDom = getenv('DBPANEL_RESERVED_DOMAINS');
putenv('DBPANEL_RESERVED_DOMAINS=control.example.test');
$stgBad = $ctrlAdmin->createStaging(new \Nexus\Core\Request('POST', '/api/v1/panel/devtools/staging', [], [], [
    'tenant_slug' => 'acme_web', 'source_domain' => 'control.example.test', 'staging_domain' => 'staging.example.test',
]));
$prevReservedDom === false ? putenv('DBPANEL_RESERVED_DOMAINS') : putenv('DBPANEL_RESERVED_DOMAINS=' . $prevReservedDom);
$promRes = $ctrlAdmin->promoteStaging(new \Nexus\Core\Request('POST', "/api/v1/panel/devtools/staging/{$stgId}/promote"), $stgId);
$assert(
    'Staging creates clone + calls reload_vhost, blocks control.example.test (422), and promotes cleanly',
    $stgRes->getStatusCode() === 201
        && in_array('reload_vhost', $brokerStub->calls, true)
        && $stgBad->getStatusCode() === 422
        && $promRes->getStatusCode() === 200
        && (json_decode($promRes->getBody(), true)['data']['staging']['status'] ?? '') === 'promoted'
);

// 5. CronService schedule validation & privilege-escalation block
$okSched = \Nexus\Panel\DevTools\CronService::validateCronExpression('*/15 * * * *');
$okPreset = \Nexus\Panel\DevTools\CronService::validateCronExpression('@daily');
$badSchedThrew = false;
try {
    \Nexus\Panel\DevTools\CronService::validateCronExpression('99 * * * *');
} catch (\InvalidArgumentException) {
    $badSchedThrew = true;
}
$sudoRes = $ctrlAdmin->saveCron(new \Nexus\Core\Request('POST', '/api/v1/panel/devtools/cron', [], [], [
    'slug' => 'evil-cron', 'tenant_slug' => 'acme_web', 'schedule' => '0 2 * * 1-5', 'command' => 'sudo rm -rf /tmp/x',
]));
$cronRes = $ctrlAdmin->saveCron(new \Nexus\Core\Request('POST', '/api/v1/panel/devtools/cron', [], [], [
    'slug' => 'nightly-job', 'tenant_slug' => 'acme_web', 'schedule' => '0 2 * * 1-5', 'command' => '/usr/bin/php /srv/tenants/acme_web/cron.php',
]));
$cronId = (string)(json_decode($cronRes->getBody(), true)['data']['job']['id'] ?? '');
$assert(
    'CronService validates 5-field & @daily schedules, rejects bad cron & sudo, generates systemd --user timer',
    $okSched['normalized'] === '*/15 * * * *'
        && $okPreset['on_calendar'] === 'daily'
        && $badSchedThrew
        && $sudoRes->getStatusCode() === 422
        && $cronRes->getStatusCode() === 201
        && str_contains((string)(json_decode($cronRes->getBody(), true)['data']['job']['timer_unit'] ?? ''), '[Timer]')
);

// 6. Auth & cross-tenant isolation + UI card + AuditLedger chain
$assert('GET /api/v1/panel/devtools unauthenticated returns 401', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/panel/devtools'))->getStatusCode() === 401);
$assert('Cross-tenant POST /devtools/cron returns 403', $ctrlTenantA->saveCron(new \Nexus\Core\Request('POST', '/api/v1/panel/devtools/cron', [], [], [
    'slug' => 'x', 'tenant_slug' => 'other_tenant', 'schedule' => '@hourly', 'command' => '/usr/bin/php /srv/tenants/other_tenant/x.php',
]))->getStatusCode() === 403);

$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d20_test'; }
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
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view, null, null, null, null, null, null, null, null, $gitSvc, $stagingSvc, $cronSvc
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders Git Deploy, Staging & Cron UI cards with zero inline handlers or secrets',
    str_contains($html, 'id="dbpGitDeployForm"')
        && str_contains($html, 'id="dbpStagingForm"')
        && str_contains($html, 'id="dbpCronForm"')
        && str_contains($html, 'web-repo')
        && !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
        && !str_contains($html, $whSecret)
);

$chain = $audit->verifyChain();
$assert('AuditLedger hash chain intact across all DevTools operations', $chain['valid'] === true && $chain['checked'] >= 6);

// Cleanup
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmpDir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $file) {
    ($file->isDir() && !$file->isLink()) ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
}
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
