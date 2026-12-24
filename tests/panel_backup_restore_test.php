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

echo "\n\033[1;36mDBPanel Scheduled Incremental Backup & Guided Restore Test Suite (DBPANEL-26)\033[0m\n\n";

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines backup, verify, restore, targets & schedules endpoints',
    str_contains($openapi, '  /api/v1/panel/backups:')
        && str_contains($openapi, '  /api/v1/panel/backups/{id}/verify:')
        && str_contains($openapi, '  /api/v1/panel/backups/{id}/restore:')
        && str_contains($openapi, '  /api/v1/panel/backups/targets:')
        && str_contains($openapi, '  /api/v1/panel/backups/schedules:')
);

// Setup isolated tenant + backup storage
$tmpDir = sys_get_temp_dir() . '/dbpanel_d26_' . bin2hex(random_bytes(6));
$tenantsDir = $tmpDir . '/tenants';
$storageDir = $tmpDir . '/bk_storage';
$fbDir = $tmpDir . '/fb';
mkdir($tenantsDir . '/acme_web/public', 0700, true);
mkdir($fbDir, 0700, true);
file_put_contents($tenantsDir . '/acme_web/public/index.html', '<h1>Original Home</h1>');
file_put_contents($tenantsDir . '/acme_web/public/static.txt', 'UNCHANGED_CONTENT_ABC');

$auditFile = $fbDir . '/audit.jsonl';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$vault = new \Nexus\Panel\SecretsVault(null, 'base64:' . base64_encode(random_bytes(32)), $audit, $fbDir . '/vault.json');
$engine = new \Nexus\Panel\Backups\BackupEngine(null, $vault, $audit, null, null, null, null, $tenantsDir, $storageDir, $fbDir);
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $fbDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt', 'acme_web', 'user', 'usr_admin', 'tr_g');

// 2. Storage targets (local 0700 + S3/B2 encrypted credentials + SSRF block)
$localTgt = $engine->saveTarget(['name' => 'local-vault', 'type' => 'local', 'tenant_id' => 'global'], 'usr_admin', 'tr_t1');
$b2Tgt = $engine->saveTarget([
    'name' => 'b2-offsite',
    'type' => 'b2',
    'tenant_id' => 'acme_web',
    'endpoint' => 'https://s3.us-west-004.backblazeb2.com',
    'bucket' => 'acme-backups-prod',
    'access_key' => 'K001TESTACCESSKEY',
    'secret_key' => 'S001SUPERSECRETB2KEY',
], 'usr_admin', 'tr_t2');
$ssrfBlocked = false;
try {
    $engine->saveTarget([
        'name' => 'bad-ssrf', 'type' => 's3', 'tenant_id' => 'acme_web',
        'endpoint' => 'https://169.254.169.254/latest', 'bucket' => 'meta-bucket',
        'access_key' => 'a', 'secret_key' => 'b',
    ], 'usr_admin', 'tr_ssrf');
} catch (\InvalidArgumentException) {
    $ssrfBlocked = true;
}
$tgtDisk = (string)file_get_contents($fbDir . '/backup_targets.json');
$assert(
    'Storage targets encrypt S3/B2 credentials in SecretsVault & block SSRF endpoints',
    $localTgt['type'] === 'local'
        && !empty($b2Tgt['credentials_secret_id'])
        && !str_contains($tgtDisk, 'S001SUPERSECRETB2KEY')
        && $ssrfBlocked
);

// 3. Schedule creation
$sched = $engine->saveSchedule(['tenant_id' => 'acme_web', 'cadence' => '@daily', 'mode' => 'incremental', 'retention_days' => 14], 'usr_admin', 'tr_s1');
$assert('Backup schedule created cleanly', $sched['cadence'] === '@daily' && $sched['retention_days'] === 14);

// 4. Full baseline backup + incremental deduped backup
$full = $engine->createBackup(['tenant_id' => 'acme_web', 'mode' => 'full', 'components' => ['files', 'vhosts', 'dns', 'mail']], 'usr_admin', 'tr_b1');
$encBytes = (string)file_get_contents((string)$full['archive_path']);
$assert(
    'Full backup writes 0600 AEAD-encrypted archive (plaintext unreadable) & SHA-256 manifest',
    $full['mode'] === 'full'
        && $full['files_stored'] === 2
        && !str_contains($encBytes, 'Original Home')
        && !str_contains($encBytes, 'UNCHANGED_CONTENT_ABC')
        && is_file((string)$full['manifest_path'])
        && ((fileperms((string)$full['archive_path']) & 0777) === 0600)
);

// Add new file & modify existing, leave static.txt unchanged -> incremental should dedupe static.txt
file_put_contents($tenantsDir . '/acme_web/public/index.html', '<h1>Updated Home v2</h1>');
file_put_contents($tenantsDir . '/acme_web/public/extra.txt', 'EXTRA_NEW_FILE');
$inc = $engine->createBackup(['tenant_id' => 'acme_web', 'mode' => 'incremental', 'components' => ['files', 'vhosts', 'mail']], 'usr_admin', 'tr_b2');
$assert(
    'Incremental backup links parent_backup_id & deduplicates unchanged files',
    $inc['mode'] === 'incremental'
        && $inc['parent_backup_id'] === $full['id']
        && $inc['files_count'] === 3
        && $inc['files_stored'] === 2
        && $inc['files_deduped'] === 1
);

// 5. Integrity verify passes
$vOk = $engine->verifyBackup((string)$inc['id'], 'usr_admin', 'tr_v1');
$assert('verifyBackup passes SHA-256 & AEAD integrity check', $vOk['valid'] === true);

// 6. Clean granular restore drill (wipe tenant files, restore from incremental -> gets BOTH base & inc files!)
@unlink($tenantsDir . '/acme_web/public/index.html');
@unlink($tenantsDir . '/acme_web/public/static.txt');
@unlink($tenantsDir . '/acme_web/public/extra.txt');
$rest = $engine->restoreBackup((string)$inc['id'], ['files', 'vhosts', 'mail'], 'usr_admin', 'tr_r1');
$assert(
    'Granular restore from incremental restores both deduped base file & updated/new files byte-for-byte',
    $rest['verified'] === true
        && (int)($rest['restored']['files'] ?? 0) === 3
        && file_get_contents($tenantsDir . '/acme_web/public/index.html') === '<h1>Updated Home v2</h1>'
        && file_get_contents($tenantsDir . '/acme_web/public/static.txt') === 'UNCHANGED_CONTENT_ABC'
        && file_get_contents($tenantsDir . '/acme_web/public/extra.txt') === 'EXTRA_NEW_FILE'
);

// 7. Corrupt / tamper rejection test (flip 1 byte of full archive)
$fullArchive = (string)$full['archive_path'];
$origRaw = (string)file_get_contents($fullArchive);
$tamperedRaw = $origRaw;
$tamperedRaw[10] = $tamperedRaw[10] === 'A' ? 'B' : 'A';
file_put_contents($fullArchive, $tamperedRaw);
$vBad = $engine->verifyBackup((string)$full['id'], 'usr_admin', 'tr_vbad');
$restoreRejected = false;
file_put_contents($tenantsDir . '/acme_web/public/index.html', 'LIVE_UNTOUCHED');
try {
    $engine->restoreBackup((string)$full['id'], ['files'], 'usr_admin', 'tr_rbad');
} catch (\RuntimeException $e) {
    $restoreRejected = ($e->getCode() === 422);
}
$assert(
    'Corrupted archive fails verifyBackup & restoreBackup unconditionally aborts (422) without touching files',
    $vBad['valid'] === false
        && $restoreRejected
        && file_get_contents($tenantsDir . '/acme_web/public/index.html') === 'LIVE_UNTOUCHED'
);

// 8. Controller RBAC + UI tab + Cmd+K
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
$tenant = ['id' => 'usr_tnt', 'roles' => ['Member'], 'guard' => 'api'];
$ctrlAnon = new \Nexus\Panel\Backups\BackupController($makeAuth(null), $engine, $ctxMgr);
$ctrlTnt = new \Nexus\Panel\Backups\BackupController($makeAuth($tenant), $engine, $ctxMgr);

$assert('GET /api/v1/panel/backups unauthenticated returns 401', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/panel/backups'))->getStatusCode() === 401);
$assert('Tenant POST system backup returns 403', $ctrlTnt->create(new \Nexus\Core\Request('POST', '/api/v1/panel/backups', [], [], ['tenant_id' => 'system', 'mode' => 'full']))->getStatusCode() === 403);
$assert('Tenant cross-tenant backup returns 403', $ctrlTnt->create(new \Nexus\Core\Request('POST', '/api/v1/panel/backups', [], [], ['tenant_id' => 'other_tnt', 'mode' => 'full']))->getStatusCode() === 403);

$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d26_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$panelCfg = ['enabled' => true, 'version' => '0.6.0-alpha', 'storage_path' => $fbDir, 'broker_socket' => $fbDir . '/none.sock', 'privilege_tiers' => []];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

$panelCtrl = new \Nexus\Panel\PanelController(
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view,
    null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, $engine
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders Backups & Restore tab cleanly with zero inline handlers or leaked cloud keys',
    str_contains($html, 'data-dbp-tab="backups"')
        && str_contains($html, 'id="sec-backups"')
        && str_contains($html, 'id="dbpBackupRestoreForm"')
        && !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
        && !str_contains($html, 'S001SUPERSECRETB2KEY')
);

$searchRes = $panelCtrl->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => 'restore']));
$assert('Cmd+K search includes sec_backups', $searchRes->getStatusCode() === 200 && str_contains($searchRes->getBody(), 'sec_backups'));

$chain = $audit->verifyChain();
$rawAudit = (string)file_get_contents($auditFile);
$assert(
    'AuditLedger hash chain valid & logs create, verify.failed, restore with zero cloud secrets',
    $chain['valid'] === true
        && str_contains($rawAudit, 'backup.create')
        && str_contains($rawAudit, 'backup.verify.failed')
        && str_contains($rawAudit, 'backup.restore')
        && !str_contains($rawAudit, 'S001SUPERSECRETB2KEY')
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
