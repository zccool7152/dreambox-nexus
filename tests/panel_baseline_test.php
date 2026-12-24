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

echo "\n\033[1;36mDBPanel Tier 0 Baseline Test Suite (DBPANEL-7)\033[0m\n\n";

// 1. Autoloading
$assert('Autoloads Nexus\\Panel\\PanelDatabase', class_exists(\Nexus\Panel\PanelDatabase::class));
$assert('Autoloads Nexus\\Panel\\PanelEnvironmentChecker', class_exists(\Nexus\Panel\PanelEnvironmentChecker::class));
$assert('Autoloads Nexus\\Panel\\PanelController', class_exists(\Nexus\Panel\PanelController::class));

// 2. Redacted DB config
$secretPw = 'TestOnlySecret_DoNotLeak!';
$mockDb = new \Nexus\Panel\PanelDatabase([
    'driver' => 'mongodb',
    'host' => '127.0.0.1',
    'port' => 27017,
    'database' => 'dbpanel',
    'username' => 'dbpanel_app',
    'password' => $secretPw,
    'auth_source' => 'dbpanel',
]);
$redacted = $mockDb->getRedactedConfig();
$assert('PanelDatabase targets dbpanel', $redacted['database'] === 'dbpanel' && $redacted['driver'] === 'mongodb');
$assert(
    'PanelDatabase::getRedactedConfig() omits raw password',
    !array_key_exists('password', $redacted)
        && $redacted['password_configured'] === true
        && !str_contains((string)json_encode($redacted), $secretPw)
);

// 3. Environment checker (storage perms & broker socket safety)
$tmpBase = sys_get_temp_dir() . '/dbpanel_test_' . bin2hex(random_bytes(6));
$tmpStorage = $tmpBase . '/storage_0700';
$tmpBadStorage = $tmpBase . '/storage_0755';
$tmpGoodSock = $tmpBase . '/agent_good.sock';
$tmpBadSock = $tmpBase . '/agent_bad.sock';
mkdir($tmpStorage, 0700, true);
chmod($tmpStorage, 0700);
mkdir($tmpBadStorage, 0755, true);
chmod($tmpBadStorage, 0755);
file_put_contents($tmpGoodSock, '');
chmod($tmpGoodSock, 0660);
file_put_contents($tmpBadSock, '');
chmod($tmpBadSock, 0666);

$checkerOk = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $mockDb, [
    'storage_path' => $tmpStorage,
    'broker_socket' => $tmpBase . '/not_yet.sock',
]);
$repOk = $checkerOk->runChecks(false, false);
$mapOk = [];
foreach ($repOk['checks'] as $c) {
    $mapOk[$c['id']] = $c;
}
$assert('Checker passes PHP >= 8.2', !empty($mapOk['php_version']['passed']));
$assert('Checker passes required extensions', !empty($mapOk['php_extensions']['passed']), $mapOk['php_extensions']['details'] ?? '');
$assert('Checker verifies zero Composer vendor/ deps', !empty($mapOk['zero_dependencies']['passed']));
$assert('Checker accepts 0700 private storage', !empty($mapOk['storage_permissions']['passed']));
$assert('Checker marks missing Sprint 2 broker socket as info pass', !empty($mapOk['broker_socket']['passed']) && $mapOk['broker_socket']['severity'] === 'info');

$checkerGoodSock = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $mockDb, [
    'storage_path' => $tmpStorage,
    'broker_socket' => $tmpGoodSock,
]);
$repGoodSock = $checkerGoodSock->runChecks(false, false);
$sockGoodCheck = current(array_filter($repGoodSock['checks'], static fn (array $c): bool => $c['id'] === 'broker_socket'));
$assert('Checker accepts 0660 broker socket', is_array($sockGoodCheck) && $sockGoodCheck['passed'] === true);

if (DIRECTORY_SEPARATOR !== '\\') {
    $checkerBadStorage = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $mockDb, [
        'storage_path' => $tmpBadStorage,
        'broker_socket' => $tmpBase . '/not_yet.sock',
    ]);
    $repBadStorage = $checkerBadStorage->runChecks(false, false);
    $badStorageCheck = current(array_filter($repBadStorage['checks'], static fn (array $c): bool => $c['id'] === 'storage_permissions'));
    $assert('Checker rejects insecure 0755 storage permissions', is_array($badStorageCheck) && $badStorageCheck['passed'] === false);

    $checkerBadSock = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $mockDb, [
        'storage_path' => $tmpStorage,
        'broker_socket' => $tmpBadSock,
    ]);
    $repBadSock = $checkerBadSock->runChecks(false, false);
    $badSockCheck = current(array_filter($repBadSock['checks'], static fn (array $c): bool => $c['id'] === 'broker_socket'));
    $assert('Checker rejects world-writable 0666 broker socket', is_array($badSockCheck) && $badSockCheck['passed'] === false);
}

// 4. RBAC permissions
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$perms = $roleMgr->getPermissions();
$assert('RoleManager registers panel.view, panel.manage, panel.admin', isset($perms['panel.view'], $perms['panel.manage'], $perms['panel.admin']));
$assert('SuperAdmin has panel.admin', $roleMgr->userHasPermission(['roles' => ['SuperAdmin']], 'panel.admin'));
$assert('Developer has panel.view but NOT panel.admin', $roleMgr->userHasPermission(['roles' => ['Developer']], 'panel.view') && !$roleMgr->userHasPermission(['roles' => ['Developer']], 'panel.admin'));
$assert('SecurityOfficer has panel.view but NOT panel.admin', $roleMgr->userHasPermission(['roles' => ['SecurityOfficer']], 'panel.view') && !$roleMgr->userHasPermission(['roles' => ['SecurityOfficer']], 'panel.admin'));
$assert('ComplianceAuditor has panel.view but NOT panel.admin', $roleMgr->userHasPermission(['roles' => ['ComplianceAuditor']], 'panel.view') && !$roleMgr->userHasPermission(['roles' => ['ComplianceAuditor']], 'panel.admin'));
$assert('Member lacks panel.view and panel.admin', !$roleMgr->userHasPermission(['roles' => ['Member']], 'panel.view') && !$roleMgr->userHasPermission(['roles' => ['Member']], 'panel.admin'));

// 5. Controller HTTP contract (401, 403, 200 uniform envelope + X-Trace-Id)
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct()
    {
        parent::__construct([
            'driver' => 'mongodb',
            'host' => '127.0.0.1',
            'port' => 27017,
            'database' => 'dbpanel',
            'username' => 'dbpanel_app',
            'password' => 'hidden',
            'auth_source' => 'dbpanel',
        ]);
    }
    public function isAlive(): bool
    {
        return true;
    }
};

$panelCfg = [
    'enabled' => true,
    'version' => '0.1.0-alpha',
    'storage_path' => $tmpStorage,
    'broker_socket' => $tmpBase . '/not_yet.sock',
    'privilege_tiers' => [['tier' => 0, 'name' => 'panel-web']],
];
$testChecker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);

$makeAuth = static function (?array $fakeUser): \Nexus\Auth\Auth {
    $session = new \Nexus\Security\Session(null);
    $hasher = new \Nexus\Crypto\Hasher();
    return new class($session, $hasher, null, $fakeUser) extends \Nexus\Auth\Auth {
        /** @var array<string, mixed>|null */
        private ?array $fakeUser;
        public function __construct(\Nexus\Security\Session $s, \Nexus\Crypto\Hasher $h, ?\Nexus\Database\Database $d, ?array $u)
        {
            parent::__construct($s, $h, $d);
            $this->fakeUser = $u;
        }
        public function user(?\Nexus\Core\Request $request = null): ?array
        {
            return $this->fakeUser;
        }
    };
};

$req = new \Nexus\Core\Request('GET', '/api/v1/panel/health');

$ctrlAnon = new \Nexus\Panel\PanelController($makeAuth(null), $roleMgr, $aliveDb, $testChecker, $panelCfg);
$res401 = $ctrlAnon->health($req);
$assert('GET /api/v1/panel/health returns 401 when unauthenticated', $res401->getStatusCode() === 401 && isset($res401->getHeaders()['X-Trace-Id']));

$ctrlMember = new \Nexus\Panel\PanelController($makeAuth(['id' => 'usr_m', 'roles' => ['Member']]), $roleMgr, $aliveDb, $testChecker, $panelCfg);
$res403 = $ctrlMember->health($req);
$assert('GET /api/v1/panel/health returns 403 for Member without panel.view', $res403->getStatusCode() === 403);

$ctrlAdmin = new \Nexus\Panel\PanelController($makeAuth(['id' => 'usr_a', 'roles' => ['SuperAdmin']]), $roleMgr, $aliveDb, $testChecker, $panelCfg);
$res200 = $ctrlAdmin->health($req);
$body200 = json_decode($res200->getBody(), true);
$assert(
    'GET /api/v1/panel/health returns 200 with uniform envelope and X-Trace-Id for SuperAdmin',
    $res200->getStatusCode() === 200
        && isset($res200->getHeaders()['X-Trace-Id'])
        && is_array($body200)
        && isset($body200['data'], $body200['meta']['trace_id'], $body200['meta']['timestamp'], $body200['message'])
        && ($body200['data']['module'] ?? '') === 'DBPanel'
        && ($body200['data']['database']['database'] ?? '') === 'dbpanel'
        && !array_key_exists('password', $body200['data']['database'] ?? [])
);

// 6. Systemd unit templates
$webSvc = @file_get_contents($baseDir . '/deploy/systemd/panel-web.service') ?: '';
$agentSvc = @file_get_contents($baseDir . '/deploy/systemd/panel-agent.service') ?: '';
$assert(
    'panel-web.service contains non-root hardening directives',
    str_contains($webSvc, 'User=panel-sys') && str_contains($webSvc, 'NoNewPrivileges=true') && str_contains($webSvc, 'ProtectSystem=strict')
);
$assert(
    'panel-agent.service references /run/panel/agent.sock and panel-sys group',
    str_contains($agentSvc, '/run/panel/agent.sock') && str_contains($agentSvc, 'Group=panel-sys')
);

// Cleanup temp directory
@unlink($tmpGoodSock);
@unlink($tmpBadSock);
@rmdir($tmpStorage);
@rmdir($tmpBadStorage);
@rmdir($tmpBase);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
