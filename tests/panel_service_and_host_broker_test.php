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
use Nexus\Panel\Broker\HostSystemActionHandler;
use Nexus\Panel\Broker\SafeProcessRunner;
use Nexus\Panel\Broker\ServiceActionHandler;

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

echo "\nDBPanel v2 Phase 2: Service Manager, Host Firewall & Cron Broker Test Suite (DBPANEL-35)\n\n";

// 1. Pill CSS regression check
$css = (string)file_get_contents($baseDir . '/css/dbpanel.css');
$assert('css/dbpanel.css keeps .dbp-pill centered single-line and .dbp-actions-cell vertically centered',
    str_contains($css, 'white-space: nowrap;')
    && str_contains($css, 'display: inline-flex;')
    && str_contains($css, 'vertical-align: middle;')
    && str_contains($css, '.dbp-actions-cell { display: flex; align-items: center;')
);

// 2. ServiceActionHandler with mock SafeProcessRunner
$calls = [];
$mockNginxFail = false;
$runner = new SafeProcessRunner(function (array $argv) use (&$calls, &$mockNginxFail): array {
    $calls[] = $argv;
    if ($argv[0] === '/usr/bin/systemctl' && $argv[1] === 'show') {
        return ['exit_code' => 0, 'stdout' => "LoadState=loaded\nActiveState=active\nSubState=running\nMemoryCurrent=10485760\n", 'stderr' => ''];
    }
    if ($argv[0] === '/usr/sbin/nginx' && $argv[1] === '-t') {
        return $mockNginxFail
            ? ['exit_code' => 1, 'stdout' => '', 'stderr' => 'nginx: configuration file test failed']
            : ['exit_code' => 0, 'stdout' => '', 'stderr' => 'syntax is ok'];
    }
    if ($argv[0] === '/usr/bin/systemctl' && $argv[1] === 'is-active') {
        return ['exit_code' => 0, 'stdout' => "active\n", 'stderr' => ''];
    }
    if ($argv[0] === '/usr/bin/journalctl') {
        return ['exit_code' => 0, 'stdout' => "2026-12-25T00:00:00Z nginx started Authorization: Bearer secret123 token=abc\n", 'stderr' => ''];
    }
    if ($argv[0] === '/usr/sbin/ufw' && $argv[1] === 'status') {
        return ['exit_code' => 0, 'stdout' => "Status: active\n[ 1] 22/tcp ALLOW IN Anywhere # SSH\n[ 2] 443/tcp ALLOW IN Anywhere # HTTPS\n[ 3] 587/tcp ALLOW IN Anywhere # Mail\n", 'stderr' => ''];
    }
    if ($argv[0] === '/usr/bin/timedatectl' && $argv[1] === 'show') {
        return ['exit_code' => 0, 'stdout' => "UTC\n", 'stderr' => ''];
    }
    return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
});

$svcHandler = new ServiceActionHandler($runner);
$list = $svcHandler->listServices();
$assert('service_list returns structured allowlisted services', count($list['services']) >= 10 && ($list['services'][0]['memory_mb'] ?? 0) === 10.0);

$blockedSsh = false;
try { $svcHandler->controlService(['unit' => 'ssh', 'action' => 'stop']); } catch (\InvalidArgumentException) { $blockedSsh = true; }
$assert('service_control hard-blocks stopping protected ssh', $blockedSsh);

$blockedAgent = false;
try { $svcHandler->controlService(['unit' => 'panel-agent', 'action' => 'restart']); } catch (\InvalidArgumentException) { $blockedAgent = true; }
$assert('service_control hard-blocks restarting protected panel-agent', $blockedAgent);

$blockedNginxStop = false;
try { $svcHandler->controlService(['unit' => 'nginx', 'action' => 'stop']); } catch (\InvalidArgumentException) { $blockedNginxStop = true; }
$assert('service_control hard-blocks stopping nginx', $blockedNginxStop);

$blockedUnknown = false;
try { $svcHandler->controlService(['unit' => 'evil-unit', 'action' => 'restart']); } catch (\InvalidArgumentException) { $blockedUnknown = true; }
$assert('service_control rejects non-allowlisted unit', $blockedUnknown);

$mockNginxFail = true;
$ngFail = $svcHandler->controlService(['unit' => 'nginx', 'action' => 'reload']);
$assert('service_control aborts nginx reload when nginx -t fails', ($ngFail['applied'] ?? true) === false && ($ngFail['syntax_check'] ?? '') === 'fail');

$mockNginxFail = false;
$ngOk = $svcHandler->controlService(['unit' => 'nginx', 'action' => 'reload']);
$assert('service_control reloads nginx when nginx -t passes', ($ngOk['applied'] ?? false) === true && ($ngOk['syntax_check'] ?? '') === 'pass');

$logs = $svcHandler->getServiceLogs(['unit' => 'nginx', 'lines' => 20]);
$assert('service_logs scrubs bearer tokens and secret params',
    !str_contains($logs['logs'], 'secret123')
    && !str_contains($logs['logs'], 'token=abc')
    && str_contains($logs['logs'], '[REDACTED]')
);

// 3. HostSystemActionHandler
$tmpCron = sys_get_temp_dir() . '/nexus_cron_' . bin2hex(random_bytes(5));
mkdir($tmpCron, 0755, true);
file_put_contents($tmpCron . '/system-job', "0 * * * * root /bin/true\n");

$hostHandler = new HostSystemActionHandler($runner, $tmpCron);
$info = $hostHandler->getHostInfo();
$assert('host_info returns hostname, cpu_cores, memory, disk, and timezone',
    !empty($info['hostname']) && ($info['cpu_cores'] ?? 0) >= 1 && isset($info['memory']['percent'], $info['disk']['percent']) && ($info['timezone'] ?? '') === 'UTC'
);

$badTz = false;
try { $hostHandler->setTimezone(['timezone' => 'Mars/Phobos']); } catch (\InvalidArgumentException) { $badTz = true; }
$assert('host_set_timezone rejects invalid timezone', $badTz);

$fw = $hostHandler->listFirewall();
$assert('host_firewall_list parses active UFW rules and marks ports 22/443 protected',
    $fw['active'] === true && count($fw['rules']) === 3 && $fw['rules'][0]['protected'] === true && $fw['rules'][1]['protected'] === true && $fw['rules'][2]['protected'] === false
);

$blockDel22 = false;
try { $hostHandler->manageFirewallRule(['action' => 'delete', 'rule_num' => 1]); } catch (\InvalidArgumentException) { $blockDel22 = true; }
$assert('host_firewall_rule blocks deleting protected SSH rule #1', $blockDel22);

$blockDeny443 = false;
try { $hostHandler->manageFirewallRule(['action' => 'deny', 'port' => 443]); } catch (\InvalidArgumentException) { $blockDeny443 = true; }
$assert('host_firewall_rule blocks global deny on HTTPS port 443', $blockDeny443);

$savedCron = $hostHandler->saveCronJob([
    'slug' => 'nightly_test',
    'schedule' => '0 2 * * *',
    'user' => 'www-data',
    'command' => '/usr/bin/php /var/www/dreambox-nexus/bin/nexus schedule:run',
    'description' => 'Nightly test task',
]);
$cronList = $hostHandler->listCronJobs();
$assert('host_cron_save writes dbpanel-* file and list separates managed vs system',
    ($savedCron['file'] ?? '') === 'dbpanel-nightly_test' && count($cronList['jobs']) === 2
);

$delOk = $hostHandler->deleteCronJob(['slug' => 'nightly_test']);
$assert('host_cron_delete removes managed dbpanel-* job', ($delOk['deleted'] ?? false) === true);

$delSysBlocked = false;
try { $hostHandler->deleteCronJob(['slug' => '../system-job']); } catch (\InvalidArgumentException) { $delSysBlocked = true; }
$assert('host_cron_delete rejects path traversal / non-dbpanel cron jobs', $delSysBlocked);

// 4. ActionRegistry admin_only enforcement
$reg = new ActionRegistry(null);
$svcHandler->registerOn($reg);
$hostHandler->registerOn($reg);
$denied = $reg->dispatch([
    'jsonrpc' => '2.0',
    'id' => 1,
    'method' => 'service_control',
    'params' => ['unit' => 'nginx', 'action' => 'reload'],
    'meta' => ['actor' => 'op1', 'context_role' => 'operator'],
], ['pid' => 1, 'uid' => 33, 'gid' => 33]);
$assert('ActionRegistry denies operator on admin-only service_control', ($denied['error']['code'] ?? 0) === -32003);

foreach ((array)@scandir($tmpCron) as $e) { if ($e !== '.' && $e !== '..') { @unlink($tmpCron . '/' . $e); } }
@rmdir($tmpCron);

echo "\nRESULT: {$passed} Passed | {$failed} Failed\n";
exit($failed > 0 ? 1 : 0);
