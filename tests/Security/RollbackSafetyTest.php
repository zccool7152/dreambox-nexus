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

echo "\n\033[1;36mDBPanel Rollback Safety & Abort Verification (tests/Security/RollbackSafetyTest.php)\033[0m\n\n";

$tmpDir = sys_get_temp_dir() . '/dbpanel_rb_' . bin2hex(random_bytes(6));
mkdir($tmpDir . '/vhosts/enabled', 0700, true);
mkdir($tmpDir . '/vhosts/staging', 0700, true);
mkdir($tmpDir . '/vhosts/backups', 0700, true);

// 1. Nginx failed `nginx -t` aborts before reload and leaves live config untouched
$liveConf = $tmpDir . '/vhosts/enabled/prod.example.conf';
$knownGood = "# KNOWN_GOOD_VHOST_V1\nserver { server_name prod.example; }\n";
file_put_contents($liveConf, $knownGood);

$nginxCalls = [];
$nginxFailRunner = new \Nexus\Panel\Broker\SafeProcessRunner(static function (array $argv) use (&$nginxCalls): array {
    $cmd = implode(' ', $argv);
    $nginxCalls[] = $cmd;
    if (str_contains($cmd, '-t')) {
        return ['exit_code' => 1, 'stdout' => '', 'stderr' => 'nginx: configuration file test failed'];
    }
    return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
});
$vhHandler = new \Nexus\Panel\Broker\VhostActionHandler($nginxFailRunner, $tmpDir . '/vhosts');
$vhRes = $vhHandler->reloadVhost([
    'domain' => 'prod.example',
    'tenant_slug' => 'acme_web',
    'mode' => 'static',
    'docroot' => '/srv/tenants/acme_web/public_html',
]);
$reloaded = false;
foreach ($nginxCalls as $c) {
    if (str_contains($c, 'reload')) {
        $reloaded = true;
    }
}
$assert(
    'Failed nginx -t aborts before reload & leaves live production vhost byte-for-byte untouched',
    ($vhRes['syntax_check'] ?? '') === 'fail'
        && !$reloaded
        && (string)file_get_contents($liveConf) === $knownGood
);

// 2. Postfix failed `postfix check` aborts before reload and preserves live mail config
$mailDir = $tmpDir . '/mail';
mkdir($mailDir . '/enabled/mail.example', 0700, true);
$liveMail = $mailDir . '/enabled/mail.example/dovecot_passwd';
$knownGoodMail = "# KNOWN_GOOD_MAIL_V1\n";
file_put_contents($liveMail, $knownGoodMail);

$mailCalls = [];
$mailFailRunner = new \Nexus\Panel\Broker\SafeProcessRunner(static function (array $argv) use (&$mailCalls): array {
    $cmd = implode(' ', $argv);
    $mailCalls[] = $cmd;
    if ($argv[0] === '/usr/sbin/postfix' && ($argv[1] ?? '') === 'check') {
        return ['exit_code' => 1, 'stdout' => '', 'stderr' => 'fatal: syntax error'];
    }
    return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
});
$mailHandler = new \Nexus\Panel\Broker\MailActionHandler($mailFailRunner, $mailDir);
$mailRes = $mailHandler->syncMailbox([
    'domain' => 'mail.example',
    'tenant_slug' => 'acme_web',
    'mail_spec_b64' => base64_encode('{"mailboxes":[]}'),
]);
$mailReloaded = false;
foreach ($mailCalls as $c) {
    if (str_contains($c, 'reload')) {
        $mailReloaded = true;
    }
}
$assert(
    'Failed postfix check aborts before reload & leaves live dovecot_passwd untouched',
    ($mailRes['syntax_check'] ?? '') === 'fail'
        && !$mailReloaded
        && (string)file_get_contents($liveMail) === $knownGoodMail
);

// 3. Corrupted backup archive aborts restore (422) without touching tenant files
$tenantsDir = $tmpDir . '/tenants';
mkdir($tenantsDir . '/acme_web', 0700, true);
file_put_contents($tenantsDir . '/acme_web/live.txt', 'ORIGINAL_LIVE_DATA');
$audit = new \Nexus\Panel\AuditLedger(null, $tmpDir . '/audit.jsonl');
$vault = new \Nexus\Panel\SecretsVault(null, 'base64:' . base64_encode(random_bytes(32)), $audit, $tmpDir . '/vault.json');
$bkEngine = new \Nexus\Panel\Backups\BackupEngine(null, $vault, $audit, null, null, null, null, $tenantsDir, $tmpDir . '/bk', $tmpDir);
$bk = $bkEngine->createBackup(['tenant_id' => 'acme_web', 'mode' => 'full', 'components' => ['files']], 'usr_admin', 'tr_rb1');
$encPath = (string)$bk['archive_path'];
$raw = (string)file_get_contents($encPath);
$raw[5] = $raw[5] === 'X' ? 'Y' : 'X';
file_put_contents($encPath, $raw);

$aborted = false;
try {
    $bkEngine->restoreBackup((string)$bk['id'], ['files'], 'usr_admin', 'tr_rb2');
} catch (\RuntimeException $e) {
    $aborted = ($e->getCode() === 422);
}
$assert(
    'Tampered backup archive aborts restore (422) & preserves live tenant files',
    $aborted && (string)file_get_contents($tenantsDir . '/acme_web/live.txt') === 'ORIGINAL_LIVE_DATA'
);

// 4. Host firewall & sysctl write 0600 pre-change rollback snapshots before mutation
$snapDir = $tmpDir . '/snaps';
$okRunner = new \Nexus\Panel\Broker\SafeProcessRunner(static fn (array $argv): array => ['exit_code' => 0, 'stdout' => 'ok', 'stderr' => '']);
$secHandler = new \Nexus\Panel\Broker\SecurityActionHandler($okRunner, $snapDir);
$secHandler->handleFirewall(['action' => 'allow', 'cidr' => '203.0.113.1/32', 'port' => 443]);
$secHandler->handleSysctl(['key' => 'net.ipv4.tcp_syncookies', 'value' => 1]);
$snaps = glob($snapDir . '/*.json') ?: [];
$assert(
    'Host firewall & sysctl write 0600 pre-change rollback snapshots',
    count($snaps) === 2 && ((fileperms($snaps[0]) & 0777) === 0600)
);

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
