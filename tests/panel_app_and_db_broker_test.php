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

use Nexus\Panel\Broker\ActionRegistry;
use Nexus\Panel\Broker\AppServiceActionHandler;
use Nexus\Panel\Broker\DatabaseRootActionHandler;
use Nexus\Panel\Broker\SafeProcessRunner;

$passed = 0;
$failed = 0;
$assert = static function (string $label, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  [PASS] {$label}\n";
    } else {
        $failed++;
        echo "  [FAIL] {$label}" . ($detail !== '' ? " -- {$detail}" : '') . "\n";
    }
};

echo "\nDBPanel v2 Phase 3: App Services, PHP Tuning & MongoDB/Engine Broker Test Suite (DBPANEL-36)\n\n";

$tmpRoot = sys_get_temp_dir() . '/nexus_p3_' . bin2hex(random_bytes(5));
$phpDir = $tmpRoot . '/php_conf';
$sysDir = $tmpRoot . '/systemd';
$dumpDir = $tmpRoot . '/dumps';
mkdir($phpDir, 0755, true);
mkdir($sysDir, 0755, true);
mkdir($dumpDir, 0700, true);

$mockFpmFail = false;
$runner = new SafeProcessRunner(function (array $argv) use (&$mockFpmFail): array {
    if ($argv[0] === '/usr/sbin/php-fpm8.4' && $argv[1] === '-t') {
        return $mockFpmFail
            ? ['exit_code' => 1, 'stdout' => '', 'stderr' => 'syntax error in ini']
            : ['exit_code' => 0, 'stdout' => '', 'stderr' => 'test is successful'];
    }
    return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
});

// 1. AppServiceActionHandler — PHP tuning + rollback
$appHandler = new AppServiceActionHandler($runner, $phpDir, $sysDir);

$okTune = $appHandler->tunePhpPool([
    'memory_limit' => '512M',
    'upload_max_filesize' => '64M',
    'post_max_size' => '64M',
    'max_execution_time' => 120,
    'max_input_vars' => 5000,
    'display_errors' => 'Off',
]);
$assert('php_pool_tune writes 99-dbpanel-tuning.ini and reloads on test pass',
    ($okTune['applied'] ?? false) === true
    && ($okTune['syntax_check'] ?? '') === 'pass'
    && str_contains((string)file_get_contents($phpDir . '/99-dbpanel-tuning.ini'), 'memory_limit = 512M')
);

$mockFpmFail = true;
$badTune = $appHandler->tunePhpPool([
    'memory_limit' => '1024M',
    'upload_max_filesize' => '256M',
    'post_max_size' => '256M',
    'max_execution_time' => 300,
    'max_input_vars' => 10000,
    'display_errors' => 'On',
]);
$assert('php_pool_tune rolls back previous ini on php-fpm8.4 -t failure',
    ($badTune['applied'] ?? true) === false
    && ($badTune['rolled_back'] ?? false) === true
    && str_contains((string)file_get_contents($phpDir . '/99-dbpanel-tuning.ini'), 'memory_limit = 512M')
);

$badMem = false;
try { $appHandler->tunePhpPool(['memory_limit' => '999G', 'upload_max_filesize' => '32M', 'post_max_size' => '32M', 'max_execution_time' => 60, 'max_input_vars' => 2000, 'display_errors' => 'Off']); } catch (\InvalidArgumentException) { $badMem = true; }
$assert('php_pool_tune rejects invalid memory_limit enum', $badMem);

// 2. AppServiceActionHandler — systemd app deploy & remove
$blockRoot = false;
try {
    $appHandler->deploySystemdApp([
        'slug' => 'bad_root', 'tenant_slug' => 'acme_web', 'runtime' => 'python',
        'working_dir' => '/srv/tenants/acme/app', 'exec_start' => '/usr/bin/python3 app.py',
        'port' => 8090, 'memory_max_mb' => 256, 'cpu_quota_pct' => 100, 'run_user' => 'root',
    ]);
} catch (\InvalidArgumentException) { $blockRoot = true; }
$assert('app_deploy_systemd blocks root run_user', $blockRoot);

$blockShell = false;
try {
    $appHandler->deploySystemdApp([
        'slug' => 'bad_cmd', 'tenant_slug' => 'acme_web', 'runtime' => 'python',
        'working_dir' => '/srv/tenants/acme/app', 'exec_start' => '/usr/bin/python3 app.py; id',
        'port' => 8090, 'memory_max_mb' => 256, 'cpu_quota_pct' => 100, 'run_user' => 'www-data',
    ]);
} catch (\InvalidArgumentException) { $blockShell = true; }
$assert('app_deploy_systemd rejects shell metacharacters in exec_start', $blockShell);

$blockTrav = false;
try {
    $appHandler->deploySystemdApp([
        'slug' => 'bad_dir', 'tenant_slug' => 'acme_web', 'runtime' => 'python',
        'working_dir' => '/etc/passwd', 'exec_start' => '/usr/bin/python3 app.py',
        'port' => 8090, 'memory_max_mb' => 256, 'cpu_quota_pct' => 100, 'run_user' => 'www-data',
    ]);
} catch (\InvalidArgumentException) { $blockTrav = true; }
$assert('app_deploy_systemd rejects working_dir outside /srv/tenants/ or /opt/', $blockTrav);

$dep = $appHandler->deploySystemdApp([
    'slug' => 'demo_api', 'tenant_slug' => 'acme_web', 'runtime' => 'python',
    'working_dir' => '/srv/tenants/acme/app', 'exec_start' => '/usr/bin/python3 /srv/tenants/acme/app/server.py',
    'port' => 8091, 'memory_max_mb' => 512, 'cpu_quota_pct' => 200, 'run_user' => 'www-data',
]);
$unitFile = $sysDir . '/dbpanel-app-demo_api.service';
$assert('app_deploy_systemd writes hardened unit file',
    is_file($unitFile) && str_contains((string)file_get_contents($unitFile), 'NoNewPrivileges=true') && str_contains((string)file_get_contents($unitFile), 'MemoryMax=512M')
);

$rem = $appHandler->removeSystemdApp(['slug' => 'demo_api']);
$assert('app_remove_systemd deletes managed unit file', ($rem['deleted'] ?? false) === true && !is_file($unitFile));

// 3. DatabaseRootActionHandler
$dbHandler = new DatabaseRootActionHandler($runner, $dumpDir);

$blockProt = false;
try { $dbHandler->provisionMongo(['db_name' => 'dreambox_nexus', 'username' => 'x_user', 'password' => 'StrongPass1234!']); } catch (\InvalidArgumentException) { $blockProt = true; }
$assert('db_mongo_provision hard-blocks protected dreambox_nexus database', $blockProt);

$blockAdminDrop = false;
try { $dbHandler->dropMongo(['db_name' => 'dbpanel']); } catch (\InvalidArgumentException) { $blockAdminDrop = true; }
$assert('db_mongo_drop hard-blocks protected dbpanel database', $blockAdminDrop);

$provDry = $dbHandler->provisionMongo(['db_name' => 'acme_shop', 'username' => 'acme_shop', 'password' => 'StrongPass1234!', 'dry_run' => true]);
$assert('db_mongo_provision dry-run succeeds without leaking password', ($provDry['dry_run'] ?? false) === true && !isset($provDry['password']));

$dumpDry = $dbHandler->dumpMongo(['db_name' => 'acme_shop', 'tenant_slug' => 'acme_web', 'dry_run' => true]);
$assert('db_mongo_dump dry-run targets 0600 archive', ($dumpDry['perms'] ?? '') === '0600' && str_ends_with((string)($dumpDry['file'] ?? ''), '.archive.gz'));

$instDry = $dbHandler->installEngine(['engine' => 'mariadb', 'dry_run' => true]);
$assert('db_engine_install validates allowlisted mariadb engine', ($instDry['package'] ?? '') === 'mariadb-server');

$reg = new ActionRegistry(null);
$appHandler->registerOn($reg);
$dbHandler->registerOn($reg);
$denied = $reg->dispatch([
    'jsonrpc' => '2.0',
    'id' => 1,
    'method' => 'db_mongo_provision',
    'params' => ['db_name' => 'acme_shop', 'username' => 'acme_shop', 'password' => 'StrongPass1234!'],
    'meta' => ['actor' => 'op1', 'context_role' => 'operator'],
], ['pid' => 1, 'uid' => 33, 'gid' => 33]);
$assert('ActionRegistry denies operator on admin-only db_mongo_provision', ($denied['error']['code'] ?? 0) === -32003);

// Cleanup
foreach ([$phpDir, $sysDir, $dumpDir] as $d) {
    foreach ((array)@scandir($d) as $e) { if ($e !== '.' && $e !== '..') { @unlink($d . '/' . $e); } }
    @rmdir($d);
}
@rmdir($tmpRoot);

echo "\nRESULT: {$passed} Passed | {$failed} Failed\n";
exit($failed > 0 ? 1 : 0);
