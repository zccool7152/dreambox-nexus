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

echo "\n\033[1;36mDBPanel Broker Fuzzing Security Suite (tests/Security/BrokerFuzzTest.php)\033[0m\n\n";

$tmpDir = sys_get_temp_dir() . '/dbpanel_fuzz_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$auditFile = $tmpDir . '/audit.jsonl';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$runner = new \Nexus\Panel\Broker\SafeProcessRunner(static fn (array $argv): array => ['exit_code' => 0, 'stdout' => 'ok', 'stderr' => '']);

$registry = new \Nexus\Panel\Broker\ActionRegistry($audit);
(new \Nexus\Panel\Broker\TenantActionHandler($runner, $tmpDir . '/tenants'))->registerOn($registry);
(new \Nexus\Panel\Broker\VhostActionHandler($runner, $tmpDir . '/vhosts'))->registerOn($registry);
(new \Nexus\Panel\Broker\SslActionHandler($runner, $tmpDir . '/ssl', $tmpDir . '/le', $tmpDir . '/webroot'))->registerOn($registry);
(new \Nexus\Panel\Broker\MailActionHandler($runner, $tmpDir . '/mail'))->registerOn($registry);
(new \Nexus\Panel\Broker\SecurityActionHandler($runner, $tmpDir . '/snaps'))->registerOn($registry);
(new \Nexus\Panel\Broker\DiscoveryActionHandler([$tmpDir . '/certs'], []))->registerOn($registry);

$actions = $registry->getActionNames();
$assert('All 12 production panel-agent actions registered', count($actions) === 12, 'count=' . count($actions));

$peer = ['pid' => getmypid(), 'uid' => 0, 'gid' => 0];
$fuzzStrings = [
    '; id',
    '| cat /etc/passwd',
    '$(whoami)',
    '`id`',
    'a & b',
    'a > /tmp/pwn',
    "ok\0bad",
    "ok\nbad",
    "ok\r\nbad",
    '../../etc/passwd',
    '/srv/tenants/../etc/shadow',
    '/etc/shadow',
    str_repeat('A', 70000),
];

// 1. Unknown / disallowed methods must return -32601
$unknowns = ['shell.exec', 'bash', 'eval', '../reload_vhost', 'broker.destroy'];
$unknownOk = true;
foreach ($unknowns as $m) {
    $res = $registry->dispatch(['jsonrpc' => '2.0', 'id' => 'u', 'method' => $m, 'params' => []], $peer);
    if (($res['error']['code'] ?? 0) !== -32601) {
        $unknownOk = false;
        break;
    }
}
$assert('Unknown/disallowed methods rejected with -32601', $unknownOk);

// 2. Extra unexpected keys rejected on 100% of registered actions
$extraKeyOk = true;
$extraFail = '';
foreach ($actions as $act) {
    $res = $registry->dispatch([
        'jsonrpc' => '2.0', 'id' => 'ex', 'method' => $act,
        'params' => ['__extra_evil' => '1'],
        'meta' => ['actor' => 'fuzzer', 'context_role' => 'admin'],
    ], $peer);
    if (($res['error']['code'] ?? 0) !== -32602) {
        $extraKeyOk = false;
        $extraFail = "{$act} => " . json_encode($res);
        break;
    }
}
$assert('Unexpected extra keys rejected (-32602) across 100% of actions', $extraKeyOk, $extraFail);

// 3. Fuzz primary parameters of every mutating action with shell metacharacters, null/CRLF, traversal, oversize
$fuzzTargets = [
    'provision_tenant' => ['username' => 'acme_ok', 'uid' => 20010, 'quota_mb' => 1024],
    'set_quota' => ['username' => 'acme_ok', 'quota_mb' => 2048],
    'reload_vhost' => ['domain' => 'acme.example', 'tenant_slug' => 'acme_ok', 'mode' => 'static'],
    'issue_ssl' => ['domain' => 'acme.example', 'tenant_slug' => 'acme_ok', 'mode' => 'acme', 'email' => 'ops@acme.example'],
    'sync_mailbox' => ['domain' => 'acme.example', 'tenant_slug' => 'acme_ok', 'mail_spec_b64' => base64_encode('{"mailboxes":[]}')],
    'security_fail2ban' => ['action' => 'ban', 'jail' => 'sshd', 'ip' => '203.0.113.10'],
    'host_firewall' => ['action' => 'allow', 'cidr' => '203.0.113.10/32'],
    'host_sysctl' => ['key' => 'net.ipv4.tcp_syncookies', 'value' => 1],
    'host_packages' => ['action' => 'status'],
    'discover_host_inventory' => ['include_certs' => true, 'include_databases' => true],
];
$fuzzRejected = 0;
$fuzzTotal = 0;
$fuzzLeaks = [];
foreach ($fuzzTargets as $method => $baseParams) {
    foreach (array_keys($baseParams) as $paramKey) {
        foreach ($fuzzStrings as $badVal) {
            $fuzzTotal++;
            $p = $baseParams;
            $p[$paramKey] = $badVal;
            $res = $registry->dispatch([
                'jsonrpc' => '2.0', 'id' => 'fz', 'method' => $method,
                'params' => $p,
                'meta' => ['actor' => 'fuzzer', 'context_role' => 'admin'],
            ], $peer);
            if (isset($res['error'])) {
                $fuzzRejected++;
            } else {
                $fuzzLeaks[] = "{$method}.{$paramKey}";
            }
        }
    }
}
$assert(
    "Fuzz harness rejected 100% of malicious payloads ({$fuzzRejected}/{$fuzzTotal})",
    $fuzzRejected === $fuzzTotal && $fuzzLeaks === [],
    'leaked=' . implode(',', array_unique($fuzzLeaks))
);

// 4. Invalid types rejected across all mutating actions
$typeRejected = 0;
$typeTotal = 0;
foreach ($fuzzTargets as $method => $baseParams) {
    foreach (array_keys($baseParams) as $paramKey) {
        $typeTotal++;
        $p = $baseParams;
        $p[$paramKey] = ['invalid' => true];
        $res = $registry->dispatch([
            'jsonrpc' => '2.0', 'id' => 'tp', 'method' => $method,
            'params' => $p,
            'meta' => ['actor' => 'fuzzer', 'context_role' => 'admin'],
        ], $peer);
        if (($res['error']['code'] ?? 0) === -32602) {
            $typeRejected++;
        }
    }
}
$assert("Invalid parameter types rejected ({$typeRejected}/{$typeTotal})", $typeRejected === $typeTotal);

// 5. Non-admin context_role blocked (-32003) on ALL 5 admin_only actions
$adminOnlyActions = ['security_fail2ban', 'host_firewall', 'host_sysctl', 'host_packages', 'discover_host_inventory'];
$nonAdminBlocked = true;
foreach ($adminOnlyActions as $ao) {
    foreach (['operator', 'user'] as $role) {
        $res = $registry->dispatch([
            'jsonrpc' => '2.0', 'id' => 'ao', 'method' => $ao,
            'params' => $fuzzTargets[$ao],
            'meta' => ['actor' => "usr_{$role}", 'context_role' => $role],
        ], $peer);
        if (($res['error']['code'] ?? 0) !== -32003) {
            $nonAdminBlocked = false;
            break 2;
        }
    }
}
$assert('All 5 admin_only broker actions reject operator & user roles (-32003)', $nonAdminBlocked);

// 6. Static scan: zero raw shell calls in src/Panel/**/*.php (proc_open isolated to SafeProcessRunner.php)
$forbiddenPattern = '/\b(?:shell_exec|exec|system|passthru|popen)\s*\(/';
$badHit = '';
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($baseDir . '/src/Panel', FilesystemIterator::SKIP_DOTS));
foreach ($it as $fi) {
    if (!$fi->isFile() || $fi->getExtension() !== 'php') {
        continue;
    }
    $src = (string)file_get_contents($fi->getPathname());
    $bn = $fi->getFilename();
    if (preg_match($forbiddenPattern, $src, $m) === 1) {
        $badHit = "{$bn}:{$m[0]}";
        break;
    }
    if (!in_array($bn, ['SafeProcessRunner.php', 'UserSpaceRuntime.php'], true) && preg_match('/\bproc_open\s*\(/', $src) === 1) {
        $badHit = "{$bn}:proc_open(";
        break;
    }
}
$assert('Static audit: zero raw shell calls across src/Panel/**/*.php', $badHit === '', $badHit);

// 7. AuditLedger chain integrity after heavy fuzzing
$chain = $audit->verifyChain();
$assert('AuditLedger hash chain remains valid after full fuzz suite', $chain['valid'] === true && $chain['checked'] > 100);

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
