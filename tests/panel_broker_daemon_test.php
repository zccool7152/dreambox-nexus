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

echo "\n\033[1;36mDBPanel Tier 2 panel-agent Broker Daemon Test Suite (DBPANEL-11)\033[0m\n\n";

// 1. Static check: zero raw shell execution calls in src/Panel/Broker/ (array-argv proc_open allowed ONLY in SafeProcessRunner.php)
$forbiddenFuncs = ['shell_exec(', 'exec(', 'system(', 'passthru(', 'popen('];
$noShellExec = true;
$badHit = '';
foreach (glob($baseDir . '/src/Panel/Broker/*.php') ?: [] as $file) {
    $src = (string)file_get_contents($file);
    $bn = basename($file);
    foreach ($forbiddenFuncs as $fn) {
        if (str_contains($src, $fn)) {
            $noShellExec = false;
            $badHit = $bn . ':' . $fn;
        }
    }
    if ($bn !== 'SafeProcessRunner.php' && str_contains($src, 'proc_open(')) {
        $noShellExec = false;
        $badHit = $bn . ':proc_open(';
    }
}
$assert('Zero raw shell execution calls in src/Panel/Broker/ (proc_open isolated to SafeProcessRunner)', $noShellExec, $badHit);

// 2. PeerVerifier
$myUid = function_exists('posix_geteuid') ? posix_geteuid() : 1000;
$verifier = new \Nexus\Panel\Broker\PeerVerifier([$myUid], []);
$assert('PeerVerifier allows explicitly allowlisted UID', $verifier->verify(['pid' => 123, 'uid' => $myUid, 'gid' => 1000])['authorized'] === true);
$assert('PeerVerifier denies non-allowlisted UID', $verifier->verify(['pid' => 123, 'uid' => 999999, 'gid' => 999])['authorized'] === false);
$assert('PeerVerifier fails closed on missing credentials', $verifier->verify(null)['authorized'] === false);

// 3. SchemaValidator
$schema = [
    'username' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 32, 'pattern' => '/^[a-z][a-z0-9_]+$/'],
    'quota_mb' => ['type' => 'int', 'required' => true, 'min' => 100, 'max' => 100000],
    'mode' => ['type' => 'string', 'required' => false, 'enum' => ['soft', 'hard']],
    'path' => ['type' => 'string', 'required' => false, 'allow_abs_prefix' => ['/srv/tenants/']],
];
$assert('SchemaValidator accepts valid params', \Nexus\Panel\Broker\SchemaValidator::validate(['username' => 'acme_web', 'quota_mb' => 2048, 'mode' => 'hard', 'path' => '/srv/tenants/acme'], $schema)['valid'] === true);
$assert('SchemaValidator rejects unexpected extra parameter', \Nexus\Panel\Broker\SchemaValidator::validate(['username' => 'acme_web', 'quota_mb' => 2048, 'extra' => 'bad'], $schema)['valid'] === false);
$assert('SchemaValidator rejects shell injection (; rm -rf /)', \Nexus\Panel\Broker\SchemaValidator::validate(['username' => 'acme; rm -rf /', 'quota_mb' => 2048], $schema)['valid'] === false);
$assert('SchemaValidator rejects subshell $(whoami)', \Nexus\Panel\Broker\SchemaValidator::validate(['username' => '$(whoami)', 'quota_mb' => 2048], $schema)['valid'] === false);
$assert('SchemaValidator rejects backtick injection', \Nexus\Panel\Broker\SchemaValidator::validate(['username' => '`id`', 'quota_mb' => 2048], $schema)['valid'] === false);
$assert('SchemaValidator rejects pipe injection', \Nexus\Panel\Broker\SchemaValidator::validate(['username' => 'a|cat /etc/passwd', 'quota_mb' => 2048], $schema)['valid'] === false);
$assert('SchemaValidator rejects newline & null byte injection', \Nexus\Panel\Broker\SchemaValidator::validate(['username' => "acme\nevil", 'quota_mb' => 2048], $schema)['valid'] === false && \Nexus\Panel\Broker\SchemaValidator::validate(['username' => "acme\0evil", 'quota_mb' => 2048], $schema)['valid'] === false);
$assert('SchemaValidator rejects path traversal (..)', \Nexus\Panel\Broker\SchemaValidator::validate(['username' => 'acme_web', 'quota_mb' => 2048, 'path' => '/srv/tenants/../etc/shadow'], $schema)['valid'] === false);
$assert('SchemaValidator rejects disallowed absolute path', \Nexus\Panel\Broker\SchemaValidator::validate(['username' => 'acme_web', 'quota_mb' => 2048, 'path' => '/etc/passwd'], $schema)['valid'] === false);
$assert('SchemaValidator rejects out-of-range int & invalid enum', \Nexus\Panel\Broker\SchemaValidator::validate(['username' => 'acme_web', 'quota_mb' => 1, 'mode' => 'invalid'], $schema)['valid'] === false);

// 4. ActionRegistry + AuditLedger integration
$tmpDir = sys_get_temp_dir() . '/dbpanel_d11_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$auditFile = $tmpDir . '/audit.jsonl';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$registry = new \Nexus\Panel\Broker\ActionRegistry($audit);
$registry->register('test.echo', ['msg' => ['type' => 'string', 'required' => true, 'max' => 64]], static fn (array $p): array => ['echo' => $p['msg'], 'target' => 'test:echo']);

$peer = ['pid' => getmypid(), 'uid' => $myUid, 'gid' => 1000];
$rPing = $registry->dispatch(['jsonrpc' => '2.0', 'id' => '1', 'method' => 'broker.ping', 'params' => []], $peer);
$assert('ActionRegistry dispatches broker.ping', ($rPing['result']['status'] ?? '') === 'ok' && ($rPing['result']['daemon'] ?? '') === 'panel-agent');

$rUnk = $registry->dispatch(['jsonrpc' => '2.0', 'id' => '2', 'method' => 'shell.exec', 'params' => ['cmd' => '; id']], $peer);
$assert('ActionRegistry rejects unknown method (-32601)', ($rUnk['error']['code'] ?? 0) === -32601);

$rBad = $registry->dispatch(['jsonrpc' => '2.0', 'id' => '3', 'method' => 'test.echo', 'params' => ['msg' => 'hi; ls']], $peer);
$assert('ActionRegistry rejects shell metacharacters (-32602)', ($rBad['error']['code'] ?? 0) === -32602);

// 5. Real AF_UNIX socket + kernel SCM_CREDENTIALS end-to-end test via pcntl_fork
if (extension_loaded('sockets') && extension_loaded('pcntl')) {
    $sockOk = $tmpDir . '/agent_ok.sock';
    $pid = pcntl_fork();
    if ($pid === 0) {
        $daemon = new \Nexus\Panel\Broker\AgentDaemon($sockOk, $verifier, $registry, $audit, null);
        $daemon->bind();
        $daemon->handleOneConnection(3);
        $daemon->handleOneConnection(3);
        $daemon->handleOneConnection(3);
        $daemon->close();
        exit(0);
    }

    for ($i = 0; $i < 40 && !file_exists($sockOk); $i++) {
        usleep(50000);
    }
    clearstatcache(true, $sockOk);
    $sockPerms = file_exists($sockOk) ? sprintf('%04o', fileperms($sockOk) & 0777) : 'missing';
    $assert('AgentDaemon binds Unix socket with 0660 permissions', $sockPerms === '0660', "perms={$sockPerms}");

    $client = new \Nexus\Panel\Broker\BrokerClient($sockOk);
    $pingRes = $client->ping('test-suite', 'trc_d11_1');
    $assert('Live BrokerClient::ping succeeds via kernel SCM_CREDENTIALS', ($pingRes['status'] ?? '') === 'ok');

    $listRes = $client->call('broker.list_actions', [], 'test-suite', 'trc_d11_2');
    $assert('Live BrokerClient::call(broker.list_actions) succeeds', is_array($listRes['actions'] ?? null) && count($listRes['actions']) >= 2);

    $deniedShell = false;
    try {
        $client->call('shell.exec', ['cmd' => '; id'], 'test-suite', 'trc_d11_3');
    } catch (\RuntimeException $e) {
        $deniedShell = ($e->getCode() === -32601);
    }
    $assert('Live BrokerClient rejects unknown shell.exec (-32601)', $deniedShell);
    pcntl_waitpid($pid, $status);

    // Second fork: unauthorized peer UID rejected via real SCM_CREDENTIALS (-32001)
    $sockDeny = $tmpDir . '/agent_deny.sock';
    $denyVerifier = new \Nexus\Panel\Broker\PeerVerifier([999999], []);
    $pid2 = pcntl_fork();
    if ($pid2 === 0) {
        $daemon2 = new \Nexus\Panel\Broker\AgentDaemon($sockDeny, $denyVerifier, $registry, $audit, null);
        $daemon2->bind();
        $daemon2->handleOneConnection(3);
        $daemon2->close();
        exit(0);
    }
    for ($i = 0; $i < 40 && !file_exists($sockDeny); $i++) {
        usleep(50000);
    }
    $denyClient = new \Nexus\Panel\Broker\BrokerClient($sockDeny);
    $peerDenied = false;
    try {
        $denyClient->ping('evil-peer', 'trc_d11_deny');
    } catch (\RuntimeException $e) {
        $peerDenied = ($e->getCode() === -32001);
    }
    $assert('Live AgentDaemon denies unauthorized peer UID via SCM_CREDENTIALS (-32001)', $peerDenied);
    pcntl_waitpid($pid2, $status2);
}

$chain = $audit->verifyChain();
$assert('AuditLedger hash chain remains intact across all Tier 2 broker events', $chain['valid'] === true && $chain['checked'] >= 6, "checked={$chain['checked']}");

// Cleanup
@unlink($tmpDir . '/agent_ok.sock');
@unlink($tmpDir . '/agent_deny.sock');
@unlink($auditFile);
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
