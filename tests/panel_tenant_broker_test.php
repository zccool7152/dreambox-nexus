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

echo "\n\033[1;36mDBPanel Tier 2 Tenant Provisioning & Quota Broker Test Suite (DBPANEL-12)\033[0m\n\n";

// 1. SafeProcessRunner allowlist tests
$recordedArgv = [];
$mockRunner = new \Nexus\Panel\Broker\SafeProcessRunner(static function (array $argv) use (&$recordedArgv): array {
    $recordedArgv[] = $argv;
    return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
});
$okRun = $mockRunner->run(['/usr/sbin/setquota', '-u', 'acme_web', '1024', '1024', '1000', '1000', '/']);
$assert('SafeProcessRunner allows allowlisted binary argv', $okRun['exit_code'] === 0 && count($recordedArgv) === 1);

foreach (['/bin/sh', '/bin/bash', '/usr/bin/rm'] as $badBin) {
    $blocked = false;
    try {
        $mockRunner->run([$badBin, '-c', 'id']);
    } catch (\InvalidArgumentException) {
        $blocked = true;
    }
    $assert("SafeProcessRunner blocks disallowed binary {$badBin}", $blocked);
}

$nulBlocked = false;
try {
    $mockRunner->run(['/usr/sbin/setquota', "acme\0bad"]);
} catch (\InvalidArgumentException) {
    $nulBlocked = true;
}
$assert('SafeProcessRunner blocks NUL byte in argv', $nulBlocked);

// 2. TenantActionHandler via ActionRegistry
$tmpDir = sys_get_temp_dir() . '/dbpanel_d12_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$audit = new \Nexus\Panel\AuditLedger(null, $tmpDir . '/audit.jsonl');
$registry = new \Nexus\Panel\Broker\ActionRegistry($audit);
$recordedArgv = [];
$handler = new \Nexus\Panel\Broker\TenantActionHandler($mockRunner, $tmpDir . '/tenants');
$handler->registerOn($registry);
$peer = ['pid' => getmypid(), 'uid' => 0, 'gid' => 0];

// Reserved usernames rejected
$prevReservedUsers = getenv('DBPANEL_RESERVED_OS_USERS');
putenv('DBPANEL_RESERVED_OS_USERS=ops_owner');
foreach (['root', 'www-data', 'panel-sys', 'nexus', 'ops_owner'] as $resName) {
    $r = $registry->dispatch([
        'jsonrpc' => '2.0',
        'id' => 'res_' . $resName,
        'method' => 'provision_tenant',
        'params' => ['slug' => 'test_tnt', 'os_username' => $resName, 'uid' => 20001, 'quota_mb' => 1024],
    ], $peer);
    $assert("provision_tenant rejects reserved username '{$resName}'", isset($r['error']));
}
$prevReservedUsers === false ? putenv('DBPANEL_RESERVED_OS_USERS') : putenv('DBPANEL_RESERVED_OS_USERS=' . $prevReservedUsers);

// Out-of-range UIDs rejected
foreach ([0, 1000, 19999, 60000] as $badUid) {
    $r = $registry->dispatch([
        'jsonrpc' => '2.0',
        'id' => 'uid_' . $badUid,
        'method' => 'provision_tenant',
        'params' => ['slug' => 'acme', 'os_username' => 'acme_web', 'uid' => $badUid, 'quota_mb' => 1024],
    ], $peer);
    $assert("provision_tenant rejects out-of-range UID {$badUid}", ($r['error']['code'] ?? 0) === -32602);
}

// Valid provision_tenant executes expected 4 binaries (groupadd, useradd, loginctl, setquota)
$recordedArgv = [];
$rProv = $registry->dispatch([
    'jsonrpc' => '2.0',
    'id' => 'prov_1',
    'method' => 'provision_tenant',
    'params' => ['slug' => 'acme-site', 'os_username' => 'acme_web', 'uid' => 20005, 'quota_mb' => 2048, 'inode_limit' => 50000],
    'meta' => ['actor' => 'usr_admin', 'trace_id' => 'trc_d12_1'],
], $peer);
$bins = array_map(static fn (array $a): string => $a[0], $recordedArgv);
$assert(
    'provision_tenant dispatches groupadd, useradd, loginctl, setquota in exact order',
    !isset($rProv['error']) && $bins === ['/usr/sbin/groupadd', '/usr/sbin/useradd', '/usr/bin/loginctl', '/usr/sbin/setquota'],
    implode(',', $bins)
);

// set_quota rejects hard_mb < soft_mb
$rBadQuota = $registry->dispatch([
    'jsonrpc' => '2.0',
    'id' => 'q_bad',
    'method' => 'set_quota',
    'params' => ['os_username' => 'acme_web', 'uid' => 20005, 'soft_mb' => 2048, 'hard_mb' => 1024],
], $peer);
$assert('set_quota rejects hard_mb < soft_mb', isset($rBadQuota['error']));

// Valid set_quota
$recordedArgv = [];
$rQuota = $registry->dispatch([
    'jsonrpc' => '2.0',
    'id' => 'q_ok',
    'method' => 'set_quota',
    'params' => ['os_username' => 'acme_web', 'uid' => 20005, 'soft_mb' => 4096, 'hard_mb' => 5120, 'soft_inodes' => 60000, 'hard_inodes' => 80000],
    'meta' => ['actor' => 'usr_admin', 'trace_id' => 'trc_d12_2'],
], $peer);
$assert('set_quota dispatches exact /usr/sbin/setquota argv', !isset($rQuota['error']) && ($recordedArgv[0][0] ?? '') === '/usr/sbin/setquota' && ($recordedArgv[0][3] ?? '') === '4194304');

// 3. TenantController RBAC + CRUD via mocked BrokerClient
$repo = new \Nexus\Panel\TenantRepository(null, $tmpDir . '/tenants.json');
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$fakeBroker = new class($registry, $peer) extends \Nexus\Panel\Broker\BrokerClient {
    private \Nexus\Panel\Broker\ActionRegistry $reg;
    /** @var array{pid: int, uid: int, gid: int} */
    private array $peer;
    public function __construct(\Nexus\Panel\Broker\ActionRegistry $reg, array $peer)
    {
        parent::__construct('/nonexistent');
        $this->reg = $reg;
        $this->peer = $peer;
    }
    public function call(string $method, array $params = [], string $actor = 'panel-web', string $traceId = '', int $timeoutSec = 5): array
    {
        $res = $this->reg->dispatch(['jsonrpc' => '2.0', 'id' => 'mock', 'method' => $method, 'params' => $params, 'meta' => ['actor' => $actor, 'trace_id' => $traceId]], $this->peer);
        if (isset($res['error'])) {
            throw new \RuntimeException((string)$res['error']['message'], (int)$res['error']['code']);
        }
        return (array)($res['result'] ?? []);
    }
};
$makeAuth = static function (?array $fakeUser): \Nexus\Auth\Auth {
    $s = new \Nexus\Security\Session(null);
    $h = new \Nexus\Crypto\Hasher();
    return new class($s, $h, null, $fakeUser) extends \Nexus\Auth\Auth {
        /** @var array<string, mixed>|null */
        private ?array $fakeUser;
        public function __construct(\Nexus\Security\Session $s, \Nexus\Crypto\Hasher $h, ?\Nexus\Database\Database $d, ?array $u)
        {
            parent::__construct($s, $h, $d);
            $this->fakeUser = $u;
        }
        public function user(\Nexus\Core\Request $request): ?array { return $this->fakeUser; }
    };
};

$devCtrl = new \Nexus\Panel\TenantController($makeAuth(['id' => 'usr_dev', 'roles' => ['Developer'], 'guard' => 'bearer']), $repo, $ctxMgr, $fakeBroker);
$resOpDenied = $devCtrl->store(new \Nexus\Core\Request('POST', '/api/v1/panel/tenants', [], [], ['slug' => 'beta', 'os_username' => 'beta_web', 'quota_mb' => 1024]));
$assert('Operator blocked from POST /api/v1/panel/tenants (403)', $resOpDenied->getStatusCode() === 403);

$adminCtrl = new \Nexus\Panel\TenantController($makeAuth(['id' => 'usr_admin', 'roles' => ['SuperAdmin'], 'guard' => 'bearer']), $repo, $ctxMgr, $fakeBroker);
$resCreate = $adminCtrl->store(new \Nexus\Core\Request('POST', '/api/v1/panel/tenants', [], [], ['slug' => 'beta-app', 'os_username' => 'beta_web', 'quota_mb' => 1024]));
$createBody = json_decode($resCreate->getBody(), true);
$createdId = (string)($createBody['data']['tenant']['id'] ?? '');
$assert('Admin POST /api/v1/panel/tenants provisions UID 20000 and returns 201', $resCreate->getStatusCode() === 201 && ($createBody['data']['tenant']['uid'] ?? 0) === 20000 && $createdId !== '');

$res404 = $adminCtrl->updateQuota(new \Nexus\Core\Request('PATCH', '/api/v1/panel/tenants/missing/quota', [], [], ['soft_mb' => 2048, 'hard_mb' => 4096]), 'missing');
$assert('PATCH /api/v1/panel/tenants/{id}/quota returns 404 for unknown tenant', $res404->getStatusCode() === 404);

$resUpd = $adminCtrl->updateQuota(new \Nexus\Core\Request('PATCH', "/api/v1/panel/tenants/{$createdId}/quota", [], [], ['soft_mb' => 2048, 'hard_mb' => 4096]), $createdId);
$updBody = json_decode($resUpd->getBody(), true);
$assert('Admin PATCH /api/v1/panel/tenants/{id}/quota updates quota (200)', $resUpd->getStatusCode() === 200 && ($updBody['data']['tenant']['quota_hard_mb'] ?? 0) === 4096);

$chain = $audit->verifyChain();
$assert('AuditLedger hash chain intact across all tenant broker operations', $chain['valid'] === true && $chain['checked'] >= 10, "checked={$chain['checked']}");

// Cleanup
@unlink($tmpDir . '/audit.jsonl');
@unlink($tmpDir . '/tenants.json');
@unlink($tmpDir . '/contexts.json');
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
