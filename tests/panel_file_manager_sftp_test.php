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

echo "\n\033[1;36mDBPanel Scoped File Manager, Trash, Disk Usage & SFTP Test Suite (DBPANEL-22)\033[0m\n\n";

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines file manager, trash, disk-usage & sftp endpoints',
    str_contains($openapi, '  /api/v1/panel/files:')
        && str_contains($openapi, '  /api/v1/panel/files/read:')
        && str_contains($openapi, '  /api/v1/panel/files/write:')
        && str_contains($openapi, '  /api/v1/panel/files/rename:')
        && str_contains($openapi, '  /api/v1/panel/files/chmod:')
        && str_contains($openapi, '  /api/v1/panel/files/trash:')
        && str_contains($openapi, '  /api/v1/panel/files/trash/restore:')
        && str_contains($openapi, '  /api/v1/panel/files/trash/empty:')
        && str_contains($openapi, '  /api/v1/panel/files/disk-usage:')
        && str_contains($openapi, '  /api/v1/panel/sftp:')
        && str_contains($openapi, '  /api/v1/panel/sftp/{id}:')
        && str_contains($openapi, '  /api/v1/panel/sftp/{id}/rotate:')
);

// Setup isolated POSIX temp jail
$tmpDir = sys_get_temp_dir() . '/dbpanel_d22_' . bin2hex(random_bytes(6));
$tenantsDir = $tmpDir . '/tenants';
$outsideDir = $tmpDir . '/outside';
mkdir($tenantsDir . '/acme_web', 0700, true);
mkdir($tenantsDir . '/other_tnt', 0700, true);
mkdir($outsideDir, 0700, true);
$outsideFile = $outsideDir . '/secret.txt';
file_put_contents($outsideFile, 'TOP_SECRET_OUTSIDE');
file_put_contents($tenantsDir . '/other_tnt/private.txt', 'OTHER_TENANT_DATA');

$auditFile = $tmpDir . '/audit.jsonl';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$tenantRepo = new \Nexus\Panel\TenantRepository(null, $tmpDir . '/tenants.json');
$tenantRepo->create([
    'slug' => 'acme_web',
    'os_username' => 'acme_web',
    'uid' => 20010,
    'home_dir' => $tenantsDir . '/acme_web',
    'quota_soft_mb' => 1,
    'quota_hard_mb' => 1,
]);

$fm = new \Nexus\Panel\Files\ScopedFileManager($tenantsDir, $tenantRepo, $audit, 1);
$sftp = new \Nexus\Panel\Files\SftpAccountService(null, $audit, $tmpDir . '/sftp_accounts.json', $tenantsDir);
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
$ctrlAnon = new \Nexus\Panel\Files\FileManagerController($makeAuth(null), $fm, $sftp, $ctxMgr);
$ctrlAdmin = new \Nexus\Panel\Files\FileManagerController($makeAuth($admin), $fm, $sftp, $ctxMgr);
$ctrlTenantA = new \Nexus\Panel\Files\FileManagerController($makeAuth($tenantA), $fm, $sftp, $ctxMgr);

// 2. Traversal, encoding, null-byte, backslash & internal trash blocking
$evilPaths = [
    '../other_tnt/private.txt',
    'sub/../../outside/secret.txt',
    '..%2Fother_tnt%2Fprivate.txt',
    '%2e%2e%2fother_tnt/private.txt',
    '%252e%252e/other_tnt/private.txt',
    "index.php\0.txt",
    '..\\other_tnt\\private.txt',
    '.dbpanel_trash/.manifest.json',
];
$allBlocked = true;
$blockedDetail = '';
foreach ($evilPaths as $bad) {
    try {
        $fm->resolveJailedPath('acme_web', $bad, false, false, false);
        $allBlocked = false;
        $blockedDetail = "Allowed: {$bad}";
        break;
    } catch (\RuntimeException $e) {
        if ($e->getCode() !== 403) {
            $allBlocked = false;
            $blockedDetail = "Wrong code {$e->getCode()} for {$bad}";
            break;
        }
    } catch (\InvalidArgumentException) {
        // acceptable 422 fallback
    }
}
$assert('Blocks ../, URL/double-encoded traversal, null bytes, backslashes & trash manifest tampering', $allBlocked, $blockedDetail);

// 3. Real POSIX escaping symlink blocking (file & dir)
$linkFile = $tenantsDir . '/acme_web/escape_link';
$linkDir = $tenantsDir . '/acme_web/escape_dir';
@symlink($outsideFile, $linkFile);
@symlink($outsideDir, $linkDir);
$symFileBlocked = false;
$symDirWriteBlocked = false;
try {
    $fm->readFile('acme_web', 'escape_link');
} catch (\RuntimeException $e) {
    $symFileBlocked = ($e->getCode() === 403);
}
try {
    $fm->writeFile('acme_web', 'escape_dir/pwn.txt', 'owned', false, 'usr_admin', 'tr_sym');
} catch (\RuntimeException $e) {
    $symDirWriteBlocked = ($e->getCode() === 403);
}
$assert(
    'Blocks escaping POSIX file symlink read (403) & dir symlink write (403)',
    $symFileBlocked && $symDirWriteBlocked && !is_file($outsideDir . '/pwn.txt')
);

// 4. Write, upload (base64), browse, read, quota enforcement
$w1 = $fm->writeFile('acme_web', 'public/index.html', '<h1>Hello DBPanel</h1>', false, 'usr_admin', 'tr_w1');
$w2 = $fm->writeFile('acme_web', 'public/assets/data.bin', base64_encode(str_repeat('A', 2048)), true, 'usr_admin', 'tr_w2');
$listing = $fm->listDirectory('acme_web', 'public');
$readBack = $fm->readFile('acme_web', 'public/index.html');
$assert(
    'Write text, base64 upload, browse & read work strictly inside tenant jail',
    $w1['bytes_written'] === 22
        && $w2['bytes_written'] === 2048
        && count($listing['entries']) === 2
        && $readBack['content'] === '<h1>Hello DBPanel</h1>'
);

// Ensure escaping symlink does NOT appear in directory listing
$rootList = $fm->listDirectory('acme_web', '');
$rootNames = array_column($rootList['entries'], 'name');
$assert('Directory listing hides escaping symlinks', !in_array('escape_link', $rootNames, true) && !in_array('escape_dir', $rootNames, true));

// Quota exceeded check (quota_hard_mb = 1 MB)
$quotaBlocked = false;
try {
    $fm->writeFile('acme_web', 'big.bin', str_repeat('X', 1100000), false, 'usr_admin', 'tr_q');
} catch (\RuntimeException $e) {
    $quotaBlocked = ($e->getCode() === 422);
}
$assert('Write exceeding tenant disk quota is rejected (422)', $quotaBlocked);

// 5. Rename & safe chmod (reject 0777 & 4755 SUID)
$fm->renamePath('acme_web', 'public/index.html', 'public/home.html', 'usr_admin', 'tr_rn');
$cm = $fm->chmodPath('acme_web', 'public/home.html', '0640', 'usr_admin', 'tr_cm');
$unsafeBlocked = true;
foreach (['0777', '0666', '4755', '2755', '0000'] as $badMode) {
    try {
        $fm->chmodPath('acme_web', 'public/home.html', $badMode, 'usr_admin', 'tr_cm_bad');
        $unsafeBlocked = false;
    } catch (\InvalidArgumentException) {
        // expected
    }
}
$assert('Rename & safe chmod (0640) succeed while 0777/0666/4755/2755/0000 rejected', $cm['new_mode'] === '0640' && $unsafeBlocked);

// 6. Trash move, list, restore, and empty/purge
$trItem = $fm->moveToTrash('acme_web', 'public/home.html', 'usr_admin', 'tr_del');
$trashList = $fm->listTrash('acme_web');
$restored = $fm->restoreFromTrash('acme_web', (string)$trItem['id'], 'usr_admin', 'tr_res');
$restoredContent = $fm->readFile('acme_web', 'public/home.html')['content'];
$trItem2 = $fm->moveToTrash('acme_web', 'public/home.html', 'usr_admin', 'tr_del2');
$purged = $fm->emptyTrash('acme_web', null, 'usr_admin', 'tr_emp');
$assert(
    'Trash move -> list -> restore -> empty cycle preserves content then purges cleanly',
    count($trashList) === 1
        && $restored['restored_path'] === 'public/home.html'
        && $restoredContent === '<h1>Hello DBPanel</h1>'
        && $purged['purged_count'] === 1
        && $fm->listTrash('acme_web') === []
);

// 7. Disk Usage analyzer (nested files, ignores escaping symlinks)
$usage = $fm->analyzeDiskUsage('acme_web', '', 2);
$nonTrashBytes = (int)$usage['total_bytes'] - (int)$usage['trash_bytes'];
$assert(
    'Disk Usage analyzer calculates nested bytes accurately without following escaping symlinks',
    $nonTrashBytes === 2048
        && $usage['file_count'] >= 1
        && $usage['quota_bytes'] === 1048576
        && count($usage['breakdown']) >= 1
        && ($usage['breakdown'][0]['path'] ?? '') === 'public'
        && (int)($usage['breakdown'][0]['bytes'] ?? 0) === 2048
);

// 8. Chrooted SFTP & SSH public key manager
$validKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl deploy@acme';
$sftpCreated = $sftp->createAccount([
    'tenant_slug' => 'acme_web',
    'username' => 'deploy',
    'auth_mode' => 'ssh_key',
    'start_dir' => 'public',
    'ssh_public_keys' => [$validKey],
], 'usr_admin', 'tr_sftp1');
$acct = $sftpCreated['account'];
$assert(
    'SFTP account created with chroot, ForceCommand internal-sftp, fingerprint & no forwarding',
    $acct['username'] === 'acme_web_deploy'
        && str_starts_with((string)$acct['ssh_public_keys'][0]['fingerprint'], 'SHA256:')
        && str_contains((string)$acct['sshd_snippet'], 'ForceCommand internal-sftp -d /public')
        && str_contains((string)$acct['sshd_snippet'], 'AllowTcpForwarding no')
);

$keyInjBlocked = true;
foreach ([
    'command="/bin/sh" ' . $validKey,
    $validKey . "\nssh-ed25519 AAAA",
    'not-a-valid-key',
] as $badKey) {
    try {
        \Nexus\Panel\Files\SftpAccountService::validateSshPublicKeys([$badKey]);
        $keyInjBlocked = false;
    } catch (\InvalidArgumentException) {
        // expected
    }
}
$assert('Rejects malicious SSH keys (command= directive, newline injection, malformed)', $keyInjBlocked);

$sftpPwCreated = $sftp->createAccount([
    'tenant_slug' => 'acme_web',
    'username' => 'batch',
    'auth_mode' => 'both',
    'ssh_public_keys' => [$validKey],
], 'usr_admin', 'tr_sftp2');
$sftpPw = (string)($sftpPwCreated['generated_password'] ?? '');
$sftpId = (string)$sftpPwCreated['account']['id'];
$sftpDisk = (string)file_get_contents($tmpDir . '/sftp_accounts.json');
$assert(
    'SFTP password/both mode returns one-time strong password & never stores plaintext',
    strlen($sftpPw) >= 12 && !str_contains($sftpDisk, $sftpPw) && !isset($sftpPwCreated['account']['password_hash'])
);

$sftp->setStatus($sftpId, 'disabled', 'usr_admin', 'tr_sftp_dis');
$rotOut = $sftp->rotateCredentials($sftpId, ['rotate_password' => true], 'usr_admin', 'tr_sftp_rot');
$rotPw = (string)($rotOut['generated_password'] ?? '');
$assert(
    'SFTP disable & password rotate work cleanly with zero leaked passwords',
    $sftp->findById($sftpId)['status'] === 'disabled'
        && strlen($rotPw) >= 12
        && !str_contains((string)file_get_contents($tmpDir . '/sftp_accounts.json'), $rotPw)
);

// 9. Controller auth/context/traversal checks + UI rendering + Cmd+K
$assert('GET /api/v1/panel/files unauthenticated returns 401', $ctrlAnon->listFiles(new \Nexus\Core\Request('GET', '/api/v1/panel/files'))->getStatusCode() === 401);
$assert('Cross-tenant GET /api/v1/panel/files returns 403', $ctrlTenantA->listFiles(new \Nexus\Core\Request('GET', '/api/v1/panel/files', [], ['tenant_slug' => 'other_tnt']))->getStatusCode() === 403);
$travHttp = $ctrlAdmin->readFile(new \Nexus\Core\Request('GET', '/api/v1/panel/files/read', [], ['tenant_slug' => 'acme_web', 'path' => '../other_tnt/private.txt']));
$assert('HTTP GET /files/read traversal returns 403 uniform error envelope', $travHttp->getStatusCode() === 403 && str_contains($travHttp->getBody(), '"trace_id"'));

$sftpDelRes = $ctrlAdmin->deleteSftp(new \Nexus\Core\Request('DELETE', "/api/v1/panel/sftp/{$sftpId}"), $sftpId);
$assert('HTTP DELETE /sftp/{id} deletes account (200)', $sftpDelRes->getStatusCode() === 200);

// UI tab + Cmd+K
$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d22_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$vault = new \Nexus\Panel\SecretsVault(null, 'base64:' . base64_encode(random_bytes(32)), $audit, $tmpDir . '/vault.json');
$panelCfg = ['enabled' => true, 'version' => '0.4.0-alpha', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock', 'privilege_tiers' => []];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

$panelCtrl = new \Nexus\Panel\PanelController(
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view,
    null, null, null, null, null, null, null, null, null, null, null, null, $sftp
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders File Manager & SFTP tab cleanly with zero inline handlers or leaked passwords',
    str_contains($html, 'data-dbp-tab="files"')
        && str_contains($html, 'id="sec-files"')
        && str_contains($html, 'id="dbpFilesBrowseForm"')
        && str_contains($html, 'id="dbpSftpCreateForm"')
        && str_contains($html, 'acme_web_deploy')
        && !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
        && !str_contains($html, $sftpPw)
        && !str_contains($html, $rotPw)
        && !str_contains($html, 'password_hash')
);

$searchRes = $panelCtrl->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => 'sftp']));
$assert('Cmd+K search includes sec_files and SFTP accounts', $searchRes->getStatusCode() === 200 && str_contains($searchRes->getBody(), 'sec_files'));

// 10. AuditLedger hash chain & required events
$chain = $audit->verifyChain();
$rawAudit = (string)file_get_contents($auditFile);
$expectedEvents = ['files.write', 'files.chmod', 'files.trash', 'files.trash.restore', 'files.trash.purge', 'sftp.create', 'sftp.rotate', 'sftp.delete'];
$allEventsLogged = true;
foreach ($expectedEvents as $ev) {
    if (!str_contains($rawAudit, $ev)) {
        $allEventsLogged = false;
        break;
    }
}
$assert(
    'AuditLedger hash chain valid, records all required events & leaks zero passwords',
    $chain['valid'] === true
        && $allEventsLogged
        && !str_contains($rawAudit, $sftpPw)
        && !str_contains($rawAudit, $rotPw)
);

// Recursive cleanup (never follow symlinks)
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
