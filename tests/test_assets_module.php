<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Dreambox Nexus: Asset Manager Automated QA Suite
 *
 * Covers:
 *  1. Migration 032_create_assets_tables.sql on isolated SQLite DB (foreign keys ON)
 *  2. Default Vault seeding (General, Confidential [encrypted], Ticket Attachments) + custom vault
 *  3. AssetStorageService: plaintext & AES-256-GCM AEAD encryption at rest, magic-byte MIME sniffing,
 *     disallowed extension/script rejection, SVG XSS sanitization, live rekey toggle, SHA-256 verify
 *     & tamper detection, disk metadata inspection, and cryptographic shred
 *  4. AssetPermissionService: owner/admin bypass, team visibility, granular user/role/group ACLs,
 *     and expired ACL rejection
 *  5. AssetShareService: one-time burn-after-first-download (second redemption returns 410),
 *     custom max_downloads, Argon2id passphrase enforcement, IP/CIDR allowlist, instant revoke
 *  6. AssetDiskTelemetryService: live partition stats, per-vault quotas, encryption coverage,
 *     share counts, and orphan disk file detection
 *  7. AssetPmSyncService: unified indexing of PM ticket attachments with task backlinks
 *  8. Deep access logging & static CSP/XSS security scan on views + JS
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

use Nexus\Assets\AssetDiskTelemetryService;
use Nexus\Assets\AssetPermissionService;
use Nexus\Assets\AssetPmSyncService;
use Nexus\Assets\AssetRepository;
use Nexus\Assets\AssetShareService;
use Nexus\Assets\AssetStorageService;
use Nexus\Crypto\Crypto;
use Nexus\Database\Database;

$passed = 0;
$failed = 0;

$assertTest = static function (string $label, bool $cond, ?string $details = null) use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  \033[0;32m✔\033[0m {$label}\n";
    } else {
        $failed++;
        echo "  \033[0;31m✘\033[0m {$label}\n";
        if ($details !== null) {
            echo "     └─ \033[0;90m{$details}\033[0m\n";
        }
    }
};

$tmpRoot = sys_get_temp_dir() . '/nexus_assets_qa_' . bin2hex(random_bytes(5));
@mkdir($tmpRoot . '/assets', 0700, true);
@mkdir($tmpRoot . '/pm/attachments', 0700, true);

register_shutdown_function(static function () use ($tmpRoot): void {
    if (!is_dir($tmpRoot)) {
        return;
    }
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmpRoot, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $f) {
        if ($f->isDir()) {
            @rmdir($f->getPathname());
        } else {
            @unlink($f->getPathname());
        }
    }
    @rmdir($tmpRoot);
});

echo "\n\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n";
echo "\033[1;36m  DREAMBOX NEXUS ASSET MANAGER QA SUITE                         \033[0m\n";
echo "\033[1;36m════════════════════════════════════════════════════════════════\033[0m\n\n";

// ── 1. Migration & Default Vaults ────────────────────────────────────────────
echo "\033[1;37m[1] SQLite Migration & Vault Seeding\033[0m\n";
$sqlFile = $baseDir . '/database/migrations/032_create_assets_tables.sql';
$assertTest('Migration file 032_create_assets_tables.sql exists', is_file($sqlFile));

$hasPdoSqlite = in_array('sqlite', \PDO::getAvailableDrivers(), true);
$db = null;
$tables = [];
if ($hasPdoSqlite) {
    $db = new Database(['driver' => 'sqlite', 'database' => ':memory:']);
    $db->connect();
    $pdo = $db->getPdo();
    $pdo->exec((string)file_get_contents($sqlFile));
    $tables = $pdo->query("SELECT name FROM sqlite_master WHERE type='table'")->fetchAll(PDO::FETCH_COLUMN);
} else {
    $pyScript = 'import json, sqlite3, sys; '
        . 'sql = open(sys.argv[1], "r", encoding="utf-8").read(); '
        . 'conn = sqlite3.connect(":memory:"); '
        . 'conn.execute("PRAGMA foreign_keys = ON;"); '
        . 'conn.executescript(sql); '
        . 'rows = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type=\'table\'").fetchall()]; '
        . 'print(json.dumps(rows))';
    $proc = proc_open(['python3', '-c', $pyScript, $sqlFile], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (is_resource($proc)) {
        fclose($pipes[0]);
        $out = (string)stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        if (proc_close($proc) === 0) {
            $tables = json_decode(trim($out), true) ?: [];
        }
    }
}

foreach (['asset_vaults', 'assets', 'asset_permissions', 'asset_share_links', 'asset_access_logs'] as $tbl) {
    $assertTest("Table {$tbl} created cleanly", in_array($tbl, $tables, true));
}

$repo = new AssetRepository($db, $tmpRoot . '/assets');
$vaults = $repo->listVaults();
$assertTest('3 default system vaults seeded automatically', count($vaults) === 3);
$confVault = $repo->findVaultById('vlt_confidential');
$assertTest('Confidential Vault defaults to AES-256-GCM encryption ON', $confVault !== null && $confVault['default_encrypted'] === true);

$customVault = $repo->createVault([
    'name' => 'Audit Evidence',
    'slug' => 'audit-evidence',
    'default_encrypted' => true,
    'visibility' => 'private',
    'quota_bytes' => 52428800,
    'created_by' => 'usr_admin',
]);
$assertTest('Custom vault created cleanly', $customVault['slug'] === 'audit-evidence' && $customVault['default_encrypted'] === true);

// ── 2. AssetStorageService: Encryption, MIME Sniffing, SVG Sanitization & Integrity ──
echo "\n\033[1;37m[2] Storage Engine, AES-256-GCM Encryption & Integrity\033[0m\n";
$crypto = new Crypto('base64:' . base64_encode(random_bytes(32)));
$storage = new AssetStorageService($tmpRoot, $crypto);

$secretPayload = "Top-Secret Compliance Evidence Report\nAccount: SAFE-TEST-001\n";
$encId = AssetRepository::generateId('ast');
$storedEnc = $storage->storeBytes($confVault, $encId, 'compliance-report.txt', $secretPayload, true);

$assertTest('Encrypted asset marked aes-256-gcm', $storedEnc['is_encrypted'] === true && $storedEnc['encryption_algo'] === 'aes-256-gcm');
$encAbs = $tmpRoot . '/' . $storedEnc['storage_rel_path'];
$rawOnDisk = (string)file_get_contents($encAbs);
$assertTest('Encrypted bytes on disk do NOT contain plaintext', str_starts_with($rawOnDisk, "NXENC1\n") && !str_contains($rawOnDisk, 'Top-Secret'));

$encAsset = $repo->createAsset(array_merge($storedEnc, [
    'id' => $encId,
    'vault_id' => 'vlt_confidential',
    'owner_id' => 'usr_owner',
    'visibility' => 'private',
    'classification' => 'confidential',
    'tags' => ['compliance', 'audit'],
]));

$decrypted = $storage->readPlaintextBytes($encAsset);
$assertTest('Transparent AES-256-GCM decryption matches original bytes', $decrypted === $secretPayload);

$verifyOk = $storage->verifyIntegrity($encAsset);
$assertTest('SHA-256 + AEAD integrity verification passes', $verifyOk['status'] === 'verified' && $verifyOk['actual_sha256'] === $encAsset['sha256_hash']);

$diskMeta = $storage->inspectDiskMetadata($encAsset);
$assertTest('Disk metadata reports exists, inode, octal perms & disk_bytes', $diskMeta['exists'] === true && $diskMeta['disk_bytes'] > 0 && $diskMeta['permissions_octal'] !== null);

// Live rekey (decrypt -> encrypt)
$rekeyPlain = $storage->rekeyEncryption($encAsset, false);
$encAsset = $repo->updateAsset($encId, ['is_encrypted' => 0, 'encryption_algo' => null, 'disk_bytes' => $rekeyPlain['disk_bytes']]);
$assertTest('In-place rekey decrypts file cleanly while keeping SHA-256 valid', $storage->verifyIntegrity($encAsset)['status'] === 'verified' && str_contains((string)file_get_contents($encAbs), 'Top-Secret'));

$rekeyBack = $storage->rekeyEncryption($encAsset, true);
$encAsset = $repo->updateAsset($encId, ['is_encrypted' => 1, 'encryption_algo' => 'aes-256-gcm', 'disk_bytes' => $rekeyBack['disk_bytes']]);
$assertTest('In-place rekey re-encrypts file cleanly', $storage->verifyIntegrity($encAsset)['status'] === 'verified' && !str_contains((string)file_get_contents($encAbs), 'Top-Secret'));

// Tamper detection test
$tamperId = AssetRepository::generateId('ast');
$genVault = $repo->findVaultById('vlt_general');
$storedPlain = $storage->storeBytes($genVault, $tamperId, 'notes.txt', 'Original untampered content', false);
$tamperAsset = $repo->createAsset(array_merge($storedPlain, [
    'id' => $tamperId,
    'vault_id' => 'vlt_general',
    'owner_id' => 'usr_owner',
    'visibility' => 'team',
]));
file_put_contents($tmpRoot . '/' . $storedPlain['storage_rel_path'], 'Tampered bytes on disk!');
$verifyBad = $storage->verifyIntegrity($tamperAsset);
$assertTest('SHA-256 integrity verification catches on-disk tampering', $verifyBad['status'] === 'mismatch');

// Security rejections: PHP shell & embedded script
$phpBlocked = false;
try {
    $storage->storeBytes($genVault, AssetRepository::generateId('ast'), 'shell.php', '<?php system($_GET["c"]); ?>', false);
} catch (InvalidArgumentException) {
    $phpBlocked = true;
}
$assertTest('Disallowed .php executable upload rejected', $phpBlocked);

$scriptBlocked = false;
try {
    $storage->storeBytes($genVault, AssetRepository::generateId('ast'), 'payload.txt', 'hello <script>alert(1)</script>', false);
} catch (InvalidArgumentException) {
    $scriptBlocked = true;
}
$assertTest('Embedded <script> inside text file rejected', $scriptBlocked);

// SVG sanitization
$svgId = AssetRepository::generateId('ast');
$dirtySvg = '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect width="10" height="10" onclick="evil()"/></svg>';
$storedSvg = $storage->storeBytes($genVault, $svgId, 'icon.svg', $dirtySvg, false);
$cleanSvg = (string)file_get_contents($tmpRoot . '/' . $storedSvg['storage_rel_path']);
$assertTest('SVG upload sanitized (script & onclick stripped)', !str_contains($cleanSvg, '<script') && !str_contains($cleanSvg, 'onclick'));

// ── 3. Granular ACL Permissions ──────────────────────────────────────────────
echo "\n\033[1;37m[3] Granular ACL Permission Evaluator\033[0m\n";
$permSvc = new AssetPermissionService($repo);
$ownerUser = ['id' => 'usr_owner', 'role' => 'user'];
$otherUser = ['id' => 'usr_bob', 'role' => 'developer'];
$adminUser = ['id' => 'usr_admin', 'role' => 'admin'];

$assertTest('Owner holds full capabilities on private asset', $permSvc->can($encAsset, $ownerUser, 'shred'));
$assertTest('Admin holds full capabilities on private asset', $permSvc->can($encAsset, $adminUser, 'manage'));
$assertTest('SuperAdmin role array (Dreambox Nexus format) recognized as admin', $permSvc->isAdmin(['id' => 'usr_admin_tim', 'roles' => ['SuperAdmin']]));
$assertTest('Unauthorized user denied view/download on private asset', !$permSvc->can($encAsset, $otherUser, 'view'));
$assertTest('Team visibility grants view/download but NOT manage/shred', $permSvc->can($tamperAsset, $otherUser, 'download') && !$permSvc->can($tamperAsset, $otherUser, 'shred'));

// Grant explicit user ACL (view + download + share, no manage/shred)
$aclRow = $repo->upsertPermission([
    'asset_id' => $encId,
    'subject_type' => 'user',
    'subject_id' => 'usr_bob',
    'can_view' => 1,
    'can_download' => 1,
    'can_share' => 1,
    'can_manage' => 0,
    'can_shred' => 0,
    'granted_by' => 'usr_owner',
]);
$assertTest('Explicit user ACL grants download & share while denying shred', $permSvc->can($encAsset, $otherUser, 'share') && !$permSvc->can($encAsset, $otherUser, 'shred'));

// Expired ACL ignored
$repo->deletePermission($aclRow['id'], $encId);
$repo->upsertPermission([
    'asset_id' => $encId,
    'subject_type' => 'role',
    'subject_id' => 'developer',
    'can_view' => 1,
    'can_download' => 1,
    'granted_by' => 'usr_owner',
    'expires_at' => gmdate('Y-m-d H:i:s', time() - 300),
]);
$assertTest('Expired role ACL is rejected automatically', !$permSvc->can($encAsset, $otherUser, 'view'));

// ── 4. One-Time Burn-After-Download & Protected Share Links ──────────────────
echo "\n\033[1;37m[4] One-Time Burn-After-Download & Protected Share Links\033[0m\n";
$shareSvc = new AssetShareService($repo, $tmpRoot . '/assets');

// One-time link with passphrase + IP restriction
$oneTime = $shareSvc->createShareLink($encAsset, 'usr_owner', [
    'label' => 'Auditor Burn Link',
    'is_one_time' => true,
    'ttl_minutes' => 60,
    'passphrase' => 'S3curePass!',
    'allowed_ip_cidr' => '10.20.0.0/16',
]);
$rawTok = (string)$oneTime['raw_token'];
$assertTest('One-time share link created with 64-char hex CSPRNG token', strlen($rawTok) === 64 && $oneTime['is_one_time'] === true);

// Inspect does NOT burn the link
$insp = $shareSvc->inspectToken($rawTok);
$assertTest('Inspecting share link returns valid metadata without burning', $insp['valid'] === true && $insp['requires_passphrase'] === true && $insp['download_count'] === 0);

// Wrong IP denied (403)
$badIp = $shareSvc->redeemToken($rawTok, 'S3curePass!', '192.168.1.99');
$assertTest('Share link denies unauthorized client IP (403)', !$badIp['ok'] && $badIp['http_status'] === 403);

// Wrong passphrase denied (403)
$badPass = $shareSvc->redeemToken($rawTok, 'WrongPass', '10.20.5.8');
$assertTest('Share link denies incorrect passphrase (403)', !$badPass['ok'] && $badPass['http_status'] === 403);

// Valid first redemption succeeds and BURNS link
$firstUse = $shareSvc->redeemToken($rawTok, 'S3curePass!', '10.20.5.8');
$assertTest('First redemption succeeds and marks one-time link as burned', $firstUse['ok'] === true && $firstUse['burned'] === true && $firstUse['share']['status'] === 'burned');

// Second redemption MUST fail with 410 Gone
$secondUse = $shareSvc->redeemToken($rawTok, 'S3curePass!', '10.20.5.8');
$assertTest('Second redemption of one-time link rejected with 410 Gone', !$secondUse['ok'] && $secondUse['http_status'] === 410);

// Instant revoke test
$multiLink = $shareSvc->createShareLink($encAsset, 'usr_owner', [
    'is_one_time' => false,
    'max_downloads' => 5,
    'ttl_minutes' => 120,
]);
$revoked = $shareSvc->revokeShareLink($multiLink['id'], $encId, 'usr_owner');
$afterRevoke = $shareSvc->redeemToken($multiLink['raw_token'], null, '127.0.0.1');
$assertTest('Instant revoke invalidates active multi-use share link (410)', $revoked !== null && $revoked['status'] === 'revoked' && !$afterRevoke['ok'] && $afterRevoke['http_status'] === 410);

// ── 5. PM Ticket Attachment Unified Sync ─────────────────────────────────────
echo "\n\033[1;37m[5] PM Ticket Attachment Auto-Indexing\033[0m\n";
$pmFile = 'pm_sample_' . bin2hex(random_bytes(4)) . '.txt';
file_put_contents($tmpRoot . '/pm/attachments/' . $pmFile, 'Screenshot metadata notes');
$pmSync = new AssetPmSyncService($repo, $storage);
$indexedPm = $pmSync->indexSinglePmAttachment([
    'id' => 'att_demo1234',
    'project_id' => 'prj_9bb58f07516f0deadb5f',
    'task_id' => 'tsk_demo',
    'uploader_id' => 'usr_admin',
    'uploader_type' => 'human',
    'original_filename' => 'ticket-screenshot.txt',
    'stored_filename' => $pmFile,
    'mime_type' => 'text/plain',
    'size_bytes' => 25,
    'sha256_hash' => hash('sha256', 'Screenshot metadata notes'),
], 'NEXUS-99');
$assertTest('PM attachment auto-indexed into Ticket Attachments vault with backlink & restricted visibility', $indexedPm !== null && $indexedPm['vault_id'] === 'vlt_pm_attachments' && $indexedPm['linked_task_key'] === 'NEXUS-99' && ($indexedPm['visibility'] ?? '') === 'restricted');
$dupPm = $pmSync->indexSinglePmAttachment(['id' => 'att_demo1234', 'stored_filename' => $pmFile], 'NEXUS-99');
$assertTest('Duplicate PM sync is idempotent (returns null)', $dupPm === null);

// ── 6. Disk Telemetry HUD & Orphan Scanner ───────────────────────────────────
echo "\n\033[1;37m[6] Disk & Storage Telemetry HUD\033[0m\n";
file_put_contents($tmpRoot . '/assets/vaults/general/orphan_file.txt', 'orphaned bytes');
$telemetrySvc = new AssetDiskTelemetryService($repo, $storage);
$snap = $telemetrySvc->snapshot();
$assertTest('Telemetry reports positive partition total & free bytes', $snap['partition']['total_bytes'] > 0 && $snap['partition']['free_bytes'] >= 0);
$assertTest('Telemetry counts assets, encryption coverage, and burned shares', $snap['catalog']['total_assets'] >= 3 && $snap['catalog']['encrypted_count'] >= 1 && $snap['shares']['burned'] >= 1);
$assertTest('Telemetry orphan scanner detects unindexed file on disk', $snap['catalog']['orphaned_disk_files'] >= 1);

// ── 7. Deep Access Logging & Cryptographic Shred ─────────────────────────────
echo "\n\033[1;37m[7] Deep Access Logs & Cryptographic Shred\033[0m\n";
$repo->insertAccessLog([
    'asset_id' => $encId,
    'vault_id' => 'vlt_confidential',
    'event_type' => 'share.burned',
    'actor_id' => null,
    'actor_type' => 'public_share',
    'ip_address' => '10.20.5.8',
    'user_agent' => 'NexusQA/1.0',
    'trace_id' => 'trace-qa-001',
    'status_code' => 200,
    'bytes_transferred' => strlen($secretPayload),
    'details' => ['reason' => 'one_time_consumed'],
]);
$logs = $repo->listAccessLogs($encId);
$assertTest('Deep access log persisted with IP, UA, trace_id, bytes & details', count($logs) === 1 && $logs[0]['event_type'] === 'share.burned' && $logs[0]['bytes_transferred'] === strlen($secretPayload));

$shredOk = $storage->shredFile($encAsset);
$repo->softDeleteAsset($encId);
$assertTest('Cryptographic shred removes file from disk and hides catalog record', $shredOk === true && !is_file($encAbs) && $repo->findAssetById($encId) === null);

// ── 8. AssetController HTTP Dispatch & Request/CSRF Integration ──────────────
echo "\n\033[1;37m[8] AssetController HTTP Dispatch & Request/Csrf Integration\033[0m\n";
$mockAuth = new class extends \Nexus\Auth\Auth {
    public ?array $fakeUser = ['id' => 'usr_admin', 'role' => 'admin', 'roles' => ['Admin']];
    public function __construct() {}
    public function user(\Nexus\Core\Request $request): ?array { return $this->fakeUser; }
};
$mockSession = new class extends \Nexus\Security\Session {
    public function __construct() {}
    public function start(): void {}
    public function getId(): string { return 'sess_qa_assets_12345'; }
};
$csrfKey = 'base64:' . base64_encode(random_bytes(32));
$csrfSvc = new \Nexus\Security\Csrf($csrfKey);
$validCsrf = $csrfSvc->generateToken('sess_qa_assets_12345');
$roleMgr = new \Nexus\Auth\Rbac\RoleManager($db);
$viewEngine = new \Nexus\View\View($baseDir . '/resources/views');

$ctrl = new \Nexus\Assets\AssetController(
    $repo,
    $storage,
    $permSvc,
    $shareSvc,
    $telemetrySvc,
    $pmSync,
    $mockAuth,
    $roleMgr,
    $viewEngine,
    $csrfSvc,
    $mockSession,
    null
);

$listReq = new \Nexus\Core\Request('GET', '/api/v1/assets?vault_id=vlt_pm_attachments&limit=50', [], ['vault_id' => 'vlt_pm_attachments', 'limit' => '50']);
$listResp = $ctrl->listAssets($listReq);
$listJson = json_decode($listResp->getContent(), true);
$assertTest('AssetController::listAssets() handles vault_id query filter (HTTP 200)', $listResp->getStatusCode() === 200 && ($listJson['data']['count'] ?? 0) >= 1);

$logsReq = new \Nexus\Core\Request('GET', '/api/v1/assets/logs?event_type=share.burned&limit=20', [], ['event_type' => 'share.burned', 'limit' => '20']);
$logsResp = $ctrl->listGlobalLogs($logsReq);
$logsJson = json_decode($logsResp->getContent(), true);
$assertTest('AssetController::listGlobalLogs() handles event_type & limit query params (HTTP 200)', $logsResp->getStatusCode() === 200 && count($logsJson['data']['logs'] ?? []) >= 1);

// F-06: Non-admin denied GET /api/v1/assets/logs (HTTP 403)
$savedLogsUser = $mockAuth->fakeUser;
$mockAuth->fakeUser = ['id' => 'usr_bob', 'role' => 'developer', 'roles' => ['Developer']];
$nonAdminLogsResp = $ctrl->listGlobalLogs($logsReq);
$assertTest('F-06: Non-admin denied global asset access logs (HTTP 403)', $nonAdminLogsResp->getStatusCode() === 403);
$mockAuth->fakeUser = $savedLogsUser;

// F-05: Private PM project attachment enforces ProjectPolicy::canView() in AssetPermissionService
$pmProjRepo = new \Nexus\Pm\ProjectRepository(null, $tmpRoot . '/pm');
$privProj = $pmProjRepo->create([
    'project_key' => 'PRIV',
    'name' => 'Private Secret Project',
    'visibility' => 'private',
], 'usr_owner');
$pmProjRepo->upsertMember((string)$privProj['id'], 'usr_member', 'member', 'human', 'usr_owner');
$pmPermSvc = new AssetPermissionService($repo, $roleMgr, $pmProjRepo, new \Nexus\Pm\ProjectPolicy($roleMgr));
$privPmFile = 'pm_priv_' . bin2hex(random_bytes(4)) . '.txt';
file_put_contents($tmpRoot . '/pm/attachments/' . $privPmFile, 'Private project attachment bytes');
$privPmAsset = $pmSync->indexSinglePmAttachment([
    'id' => 'att_priv_f05',
    'project_id' => (string)$privProj['id'],
    'task_id' => 'tsk_priv',
    'uploader_id' => 'usr_owner',
    'uploader_type' => 'human',
    'original_filename' => 'secret-spec.txt',
    'stored_filename' => $privPmFile,
    'mime_type' => 'text/plain',
    'size_bytes' => 32,
    'sha256_hash' => hash('sha256', 'Private project attachment bytes'),
], 'PRIV-1');
$outsiderUser = ['id' => 'usr_outsider', 'role' => 'developer', 'roles' => ['Developer']];
$memberUser = ['id' => 'usr_member', 'role' => 'developer', 'roles' => ['Developer']];
$assertTest('F-05: Synced private PM attachment has restricted visibility', $privPmAsset !== null && ($privPmAsset['visibility'] ?? '') === 'restricted');
$assertTest('F-05: Outsider denied view/download on private PM attachment (even if legacy team visibility)', !$pmPermSvc->can($privPmAsset, $outsiderUser, 'view') && !$pmPermSvc->can(array_merge($privPmAsset, ['visibility' => 'team']), $outsiderUser, 'download'));
$assertTest('F-05: Authorized private PM project member granted view/download but not shred', $pmPermSvc->can($privPmAsset, $memberUser, 'view') && $pmPermSvc->can($privPmAsset, $memberUser, 'download') && !$pmPermSvc->can($privPmAsset, $memberUser, 'shred'));
$assertTest('F-05: Unknown linked_project_id fails closed for non-admin', !$pmPermSvc->can(array_merge($privPmAsset, ['linked_project_id' => 'prj_nonexistent']), $memberUser, 'view'));
$assertTest('F-05: SystemAdmin retains full access on private PM attachment', $pmPermSvc->can($privPmAsset, $adminUser, 'download'));

$uploadBody = [
    'filename' => 'controller-upload.txt',
    'content_base64' => base64_encode('Controller JSON upload test'),
    'vault_id' => 'vlt_confidential',
    'encrypt' => true,
];
$badCsrfReq = new \Nexus\Core\Request('POST', '/api/v1/assets', ['x-csrf-token' => 'invalid'], [], $uploadBody);
$assertTest('AssetController::uploadAsset() rejects invalid CSRF (HTTP 403)', $ctrl->uploadAsset($badCsrfReq)->getStatusCode() === 403);

$goodUpReq = new \Nexus\Core\Request('POST', '/api/v1/assets', ['x-csrf-token' => $validCsrf, 'user-agent' => 'NexusQA'], [], $uploadBody);
$goodUpResp = $ctrl->uploadAsset($goodUpReq);
$goodUpJson = json_decode($goodUpResp->getContent(), true);
$uploadedId = (string)($goodUpJson['data']['asset']['id'] ?? '');
$assertTest('AssetController::uploadAsset() stores encrypted asset with valid CSRF (HTTP 201)', $goodUpResp->getStatusCode() === 201 && $uploadedId !== '');

$dlReq = new \Nexus\Core\Request('GET', '/api/v1/assets/' . $uploadedId . '/download?inline=1', [], ['inline' => '1']);
$dlResp = $ctrl->downloadAsset($dlReq, $uploadedId);
$assertTest('AssetController::downloadAsset() decrypts and streams inline bytes (HTTP 200)', $dlResp->getStatusCode() === 200 && $dlResp->getContent() === 'Controller JSON upload test');
$assertTest('F-53: Inline asset download emits sandbox CSP header', str_contains((string)$dlResp->getHeader('Content-Security-Policy', ''), "default-src 'none'; sandbox"));

// F-54: Public share landing page emits no-referrer, no-store, X-Robots-Tag, and noindex meta
$shareLandingResp = $ctrl->shareLanding(new \Nexus\Core\Request('GET', '/s/' . $oneTime['raw_token']), (string)$oneTime['raw_token']);
$assertTest(
    'F-54: Public share landing page sets no-referrer, Cache-Control no-store, X-Robots-Tag & meta noindex',
    $shareLandingResp->getHeader('Referrer-Policy') === 'no-referrer'
    && str_contains((string)$shareLandingResp->getHeader('Cache-Control', ''), 'no-store')
    && $shareLandingResp->getHeader('X-Robots-Tag') === 'noindex, nofollow'
    && str_contains($shareLandingResp->getContent(), 'name="robots" content="noindex, nofollow"')
);

// F-42: Share passphrase min length (8+), metadata withholding & per-share failed-passphrase lockout
$shortPassBlocked = false;
try {
    $shareSvc->createShareLink($repo->findAssetById($uploadedId), 'usr_admin', ['passphrase' => '1234', 'ttl_minutes' => 30]);
} catch (InvalidArgumentException) {
    $shortPassBlocked = true;
}
$assertTest('F-42: Share link rejects weak passphrases shorter than 8 characters', $shortPassBlocked);

$lockedShare = $shareSvc->createShareLink($repo->findAssetById($uploadedId), 'usr_admin', [
    'label' => 'Secret Passphrase Share',
    'is_one_time' => false,
    'max_downloads' => 5,
    'ttl_minutes' => 30,
    'passphrase' => 'Str0ngPass!99',
]);
$lockedTok = (string)$lockedShare['raw_token'];
$withheldInsp = $shareSvc->inspectToken($lockedTok, '127.0.0.1', null);
$assertTest('F-42: inspectToken() withholds filename/SHA-256/classification for passphrase-protected share', !empty($withheldInsp['metadata_withheld']) && ($withheldInsp['asset']['filename'] ?? '') === 'Protected File' && ($withheldInsp['asset']['sha256_hash'] ?? '') === '');

for ($pf = 0; $pf < 5; $pf++) {
    $shareSvc->redeemToken($lockedTok, 'WrongPass999', '127.0.0.1', null);
}
$throttledRes = $shareSvc->redeemToken($lockedTok, 'Str0ngPass!99', '127.0.0.1', null);
$assertTest('F-42: Per-share passphrase brute-force lockout returns HTTP 429 after 5 failed attempts', !$throttledRes['ok'] && $throttledRes['http_status'] === 429);

// F-42: Vault quota_bytes enforcement on uploadAsset()
$tinyVault = $repo->createVault([
    'name' => 'Tiny Quota Vault',
    'slug' => 'tiny-quota',
    'default_encrypted' => false,
    'visibility' => 'team',
    'quota_bytes' => 1048576,
    'created_by' => 'usr_admin',
]);
$repo->updateVault((string)$tinyVault['id'], ['quota_bytes' => 10]);
$overQuotaResp = $ctrl->uploadAsset(new \Nexus\Core\Request('POST', '/api/v1/assets', ['x-csrf-token' => $validCsrf], [], [
    'filename' => 'too-big.txt',
    'content_base64' => base64_encode('This payload is definitely larger than ten bytes'),
    'vault_id' => $tinyVault['id'],
    'encrypt' => false,
]));
$assertTest('F-42: Upload exceeding vault quota_bytes rejected with HTTP 413', $overQuotaResp->getStatusCode() === 413);

// F-57: Defense-in-depth JSON_HEX_* in monitor/dashboard.php and escaping in mail/index.php
$monDashSrc = (string)file_get_contents($baseDir . '/resources/views/monitor/dashboard.php');
$mailIdxSrc = (string)file_get_contents($baseDir . '/resources/views/mail/index.php');
$assertTest(
    'F-57: monitor/dashboard.php uses JSON_HEX_TAG flags and mail/index.php escapes encryption/protocol fields',
    str_contains($monDashSrc, 'JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT')
    && str_contains($mailIdxSrc, "htmlspecialchars(strtoupper((string)\$acc['smtp_encryption'])")
    && str_contains($mailIdxSrc, "htmlspecialchars(strtoupper((string)\$acc['incoming_encryption'])")
);

// F-36: Public share link redemption enforces CSRF for browser/session requests
$uploadedAssetRow = $repo->findAssetById($uploadedId);
$csrfShare = $shareSvc->createShareLink($uploadedAssetRow, 'usr_admin', [
    'label' => 'F-36 CSRF Burn Link',
    'is_one_time' => true,
    'ttl_minutes' => 30,
]);
$csrfShareTok = (string)$csrfShare['raw_token'];
$badShareCsrfReq = new \Nexus\Core\Request('POST', '/api/v1/assets/share/' . $csrfShareTok . '/redeem', [], [], []);
$badShareCsrfResp = $ctrl->redeemPublicShare($badShareCsrfReq, $csrfShareTok);
$stillValidAfterBadCsrf = $shareSvc->inspectToken($csrfShareTok);
$assertTest('F-36: Share link redemption rejects missing CSRF (HTTP 403) without burning link', $badShareCsrfResp->getStatusCode() === 403 && !empty($stillValidAfterBadCsrf['valid']));

$goodShareCsrfReq = new \Nexus\Core\Request('POST', '/api/v1/assets/share/' . $csrfShareTok . '/redeem', ['x-csrf-token' => $validCsrf], [], []);
$goodShareCsrfResp = $ctrl->redeemPublicShare($goodShareCsrfReq, $csrfShareTok);
$assertTest('F-36: Share link redemption succeeds with valid X-CSRF-Token (HTTP 200)', $goodShareCsrfResp->getStatusCode() === 200 && $goodShareCsrfResp->getContent() === 'Controller JSON upload test');

// F-37: CSP hardening (no X-CSP-Nonce header, no unsafe-eval, report-uri present, no data-csp-nonce)
$f37HdrRes = (new \Nexus\Security\Headers())->handle(
    new \Nexus\Core\Request('GET', '/health/', [], [], [], '', '127.0.0.1'),
    static fn() => \Nexus\Core\Response::html('<html></html>')
);
$f37Csp = (string)$f37HdrRes->getHeader('Content-Security-Policy', '');
$sharedRoadmapSrc = (string)file_get_contents($baseDir . '/resources/views/pm/shared_roadmap.php');
$healthViewSrc = (string)file_get_contents($baseDir . '/resources/views/health.php');
$assertTest(
    'F-37: Headers removes X-CSP-Nonce & unsafe-eval, sets report-uri, and views omit nonce leakage',
    $f37HdrRes->getHeader('X-CSP-Nonce') === null
    && !str_contains($f37Csp, "'unsafe-eval'")
    && str_contains($f37Csp, 'report-uri ')
    && str_contains($f37Csp, '/api/v1/security/csp-reports')
    && !str_contains($sharedRoadmapSrc, 'data-csp-nonce')
    && !str_contains($healthViewSrc, 'X-CSP-Nonce')
);

// ── 9. External Storage Providers, Zero-Knowledge Hybrid Vaults & SSRF ───────
echo "\n\033[1;37m[9] External Storage Providers, Zero-Knowledge Hybrid Vaults & SSRF\033[0m\n";
$mig033 = $baseDir . '/database/migrations/033_create_asset_storage_connections.sql';
$assertTest('Migration 033_create_asset_storage_connections.sql exists', is_file($mig033));

$mig033Ok = false;
$py033 = 'import sqlite3, sys; '
    . 'conn = sqlite3.connect(":memory:"); '
    . 'conn.executescript(open(sys.argv[1], "r", encoding="utf-8").read()); '
    . 'conn.executescript(open(sys.argv[2], "r", encoding="utf-8").read()); '
    . 'cols = [r[1] for r in conn.execute("PRAGMA table_info(asset_storage_connections)").fetchall()]; '
    . 'assert "encrypted_credentials" in cols and "provider" in cols';
$p033 = proc_open(['python3', '-c', $py033, $sqlFile, $mig033], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes033);
if (is_resource($p033)) {
    fclose($pipes033[0]);
    stream_get_contents($pipes033[1]);
    fclose($pipes033[1]);
    fclose($pipes033[2]);
    $mig033Ok = proc_close($p033) === 0;
}
$assertTest('Migration 033 executes cleanly on top of 032 in SQLite3', $mig033Ok);

// AWS SigV4 canonical signing & XML parsing
$sigv4 = \Nexus\Assets\Providers\S3StorageAdapter::buildSigV4Request(
    'PUT',
    'https://s3.us-east-1.amazonaws.com',
    'nexus-test-bucket',
    'us-east-1',
    'AKIAIOSFODNN7EXAMPLE',
    'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    '/vaults/test.enc',
    [],
    'ciphertext-bytes',
    ['Content-Type' => 'application/octet-stream'],
    '20261212T120000Z',
    false
);
$assertTest('AWS SigV4 produces valid AWS4-HMAC-SHA256 Authorization header', str_starts_with($sigv4['headers']['Authorization'] ?? '', 'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261212/us-east-1/s3/aws4_request'));
$s3Xml = '<?xml version="1.0"?><ListBucketResult><Contents><Key>docs/audit.pdf</Key><Size>4096</Size><LastModified>2026-12-12T10:00:00Z</LastModified></Contents></ListBucketResult>';
$s3Items = \Nexus\Assets\Providers\S3StorageAdapter::parseListObjectsXml($s3Xml);
$assertTest('S3 ListObjectsV2 XML parser extracts objects safely', count($s3Items) === 1 && $s3Items[0]['remote_key'] === 'docs/audit.pdf' && $s3Items[0]['size_bytes'] === 4096);

// Google Drive RS256 JWT signing with ephemeral RSA keypair
$rsaRes = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$rsaPriv = '';
openssl_pkey_export($rsaRes, $rsaPriv);
$rsaPub = openssl_pkey_get_details($rsaRes)['key'];
$gdJwt = \Nexus\Assets\Providers\GoogleDriveStorageAdapter::buildServiceAccountJwt([
    'client_email' => 'nexus-sa@project.iam.gserviceaccount.com',
    'private_key' => $rsaPriv,
], 1797000000);
$jwtParts = explode('.', $gdJwt);
$jwtSigBin = base64_decode(strtr($jwtParts[2] ?? '', '-_', '+/'));
$jwtVerified = count($jwtParts) === 3 && openssl_verify($jwtParts[0] . '.' . $jwtParts[1], $jwtSigBin, $rsaPub, OPENSSL_ALGO_SHA256) === 1;
$assertTest('Google Drive Service Account RS256 JWT signs & verifies cleanly', $jwtVerified);

// Azure Blob SharedKey HMAC-SHA256 & XML parsing
$azAuth = \Nexus\Assets\Providers\AzureBlobStorageAdapter::buildSharedKeyAuthorization(
    'GET',
    'nexusacct',
    base64_encode('0123456789abcdef0123456789abcdef'),
    'vaults',
    ['comp' => 'list', 'restype' => 'container'],
    ['x-ms-date' => 'Sat, 12 Dec 2026 12:00:00 GMT', 'x-ms-version' => '2020-10-02']
);
$assertTest('Azure Blob SharedKey HMAC-SHA256 Authorization header generated', str_starts_with($azAuth, 'SharedKey nexusacct:'));
$azXml = '<?xml version="1.0"?><EnumerationResults><Blobs><Blob><Name>evidence/scan.png</Name><Properties><Content-Length>1024</Content-Length><Content-Type>image/png</Content-Type></Properties></Blob></Blobs></EnumerationResults>';
$azItems = \Nexus\Assets\Providers\AzureBlobStorageAdapter::parseListBlobsXml($azXml);
$assertTest('Azure Blob XML parser extracts blob metadata', count($azItems) === 1 && $azItems[0]['name'] === 'scan.png');

// WebDAV PROPFIND XML parsing
$davXml = '<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav/root/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response><d:response><d:href>/dav/root/report.pdf</d:href><d:propstat><d:prop><d:getcontentlength>8192</d:getcontentlength><d:getcontenttype>application/pdf</d:getcontenttype></d:prop></d:propstat></d:response></d:multistatus>';
$davItems = \Nexus\Assets\Providers\WebDavStorageAdapter::parsePropfindXml($davXml, '/dav/root');
$assertTest('WebDAV PROPFIND XML parser extracts files and skips root self-entry', count($davItems) === 1 && $davItems[0]['remote_key'] === 'report.pdf' && $davItems[0]['size_bytes'] === 8192);

// SFTP listing parser & path traversal rejection
$sftpItems = \Nexus\Assets\Providers\SftpStorageAdapter::parseUnixListing("-rw-r--r-- 1 nexus nexus 2048 Dec 12 10:00 backup.zip\ndrwxr-xr-x 2 nexus nexus 4096 Dec 12 10:00 archive\n");
$assertTest('SFTP Unix listing parser distinguishes files and directories', count($sftpItems) === 2 && !$sftpItems[0]['is_dir'] && $sftpItems[1]['is_dir']);
$sftpTravBlocked = false;
try {
    \Nexus\Assets\Providers\SftpStorageAdapter::sanitizePath('../../etc/passwd');
} catch (InvalidArgumentException) {
    $sftpTravBlocked = true;
}
$assertTest('SFTP path sanitizer rejects directory traversal', $sftpTravBlocked);

// SSRF metadata endpoint defense
$ssrfMetaBlocked = false;
try {
    \Nexus\Assets\Providers\ExternalStorageRegistry::assertSafeEndpoint('s3', 'https://169.254.169.254/latest/meta-data/', true);
} catch (InvalidArgumentException) {
    $ssrfMetaBlocked = true;
}
$assertTest('SSRF defense blocks cloud metadata IP 169.254.169.254 even when private allowed', $ssrfMetaBlocked);

// Hybrid Vault Mounting + Client-Side Zero-Knowledge AES-256-GCM + Mirror + Remote Import
$extReg = new \Nexus\Assets\Providers\ExternalStorageRegistry($crypto);
$mockCloudBucket = [];
$mockS3Adapter = new class($mockCloudBucket) implements \Nexus\Assets\Providers\ExternalStorageAdapterInterface {
    public array $bucket;
    public function __construct(array &$bucket) { $this->bucket = &$bucket; }
    public function getProviderKey(): string { return 's3'; }
    public function verify(array $c, array $k): array { return ['ok' => true, 'latency_ms' => 12, 'message' => 'Mock S3 OK']; }
    public function putObject(array $c, array $k, string $key, string $bytes, string $ct = 'application/octet-stream'): array {
        $this->bucket[$key] = $bytes;
        return ['remote_key' => $key, 'etag' => md5($bytes), 'size_bytes' => strlen($bytes)];
    }
    public function getObject(array $c, array $k, string $key): string {
        if (!isset($this->bucket[$key])) { throw new \RuntimeException('Missing remote object', 404); }
        return $this->bucket[$key];
    }
    public function deleteObject(array $c, array $k, string $key): bool { unset($this->bucket[$key]); return true; }
    public function listObjects(array $c, array $k, string $prefix = '', int $limit = 100): array {
        $out = [];
        foreach ($this->bucket as $rk => $b) {
            if ($prefix !== '' && !str_starts_with($rk, $prefix)) { continue; }
            $out[] = ['remote_key' => $rk, 'name' => basename($rk), 'size_bytes' => strlen($b), 'mime_type' => 'text/plain', 'is_dir' => false, 'modified_at' => gmdate('Y-m-d H:i:s')];
        }
        return $out;
    }
};
$extReg->register($mockS3Adapter);

$extStorage = new AssetStorageService($tmpRoot, $crypto, $repo, $extReg);
$extCtrl = new \Nexus\Assets\AssetController(
    $repo,
    $extStorage,
    $permSvc,
    $shareSvc,
    $telemetrySvc,
    $pmSync,
    $mockAuth,
    $roleMgr,
    $viewEngine,
    $csrfSvc,
    $mockSession,
    null,
    $extReg
);

$createConnReq = new \Nexus\Core\Request('POST', '/api/v1/assets/connections', ['x-csrf-token' => $validCsrf], [], [
    'name' => 'Mock AWS Vault',
    'provider' => 's3',
    'bucket_or_root' => 'mock-bucket',
    'region' => 'us-east-1',
    'credentials' => ['access_key_id' => 'AKIA_TEST_1234', 'secret_access_key' => 'SUPER_SECRET_VALUE'],
]);
$connResp = $extCtrl->createConnection($createConnReq);
$connJson = json_decode($connResp->getContent(), true);
$connId = (string)($connJson['data']['connection']['id'] ?? '');
$assertTest('External connection created with AES-256-GCM credentials (raw secret never returned)', $connResp->getStatusCode() === 201 && $connId !== '' && !isset($connJson['data']['connection']['encrypted_credentials']) && !str_contains($connResp->getContent(), 'SUPER_SECRET_VALUE'));

// Edit connection: rename & merge partial credential while preserving existing secret_access_key
$editConnReq = new \Nexus\Core\Request('PUT', '/api/v1/assets/connections/' . $connId, ['x-csrf-token' => $validCsrf], [], [
    'name' => 'Mock AWS Vault Updated',
    'region' => 'us-west-2',
    'credentials' => ['access_key_id' => 'AKIA_UPDATED_9999', 'secret_access_key' => ''],
]);
$editConnResp = $extCtrl->updateConnection($editConnReq, $connId);
$editConnJson = json_decode($editConnResp->getContent(), true);
$storedAfterEdit = $repo->findConnectionWithSecrets($connId);
$mergedCreds = $extReg->decryptCredentials($connId, $storedAfterEdit['encrypted_credentials'] ?? null);
$assertTest('PUT /connections/{id} updates metadata & merges credentials without wiping blank secret fields', $editConnResp->getStatusCode() === 200 && ($editConnJson['data']['connection']['name'] ?? '') === 'Mock AWS Vault Updated' && ($mergedCreds['access_key_id'] ?? '') === 'AKIA_UPDATED_9999' && ($mergedCreds['secret_access_key'] ?? '') === 'SUPER_SECRET_VALUE');

// List connections exposes non-secret public_identifiers + masked credential_status without leaking raw secret
$listConnResp = $extCtrl->listConnections(new \Nexus\Core\Request('GET', '/api/v1/assets/connections'));
$listConnJson = json_decode($listConnResp->getContent(), true);
$listedConn = $listConnJson['data']['connections'][0] ?? [];
$assertTest('GET /connections returns non-secret public_identifiers & masked credential_status without leaking raw secret', ($listedConn['public_identifiers']['access_key_id'] ?? '') === 'AKIA_UPDATED_9999' && !empty($listedConn['credential_status']['secret_access_key']) && !str_contains($listConnResp->getContent(), 'SUPER_SECRET_VALUE'));

// Mount external connection onto customVault
$mountReq = new \Nexus\Core\Request('PATCH', '/api/v1/assets/vaults/' . $customVault['id'] . '/mount', ['x-csrf-token' => $validCsrf], [], [
    'storage_connection_id' => $connId,
    'remote_prefix' => 'prod-evidence',
]);
$mountResp = $extCtrl->mountVaultStorage($mountReq, $customVault['id']);
$assertTest('Hybrid Vault mounted to external S3 connection (HTTP 200)', $mountResp->getStatusCode() === 200);

// Simulate 5 TB cloud storage quota on external connection & verify telemetry reflects it
$fiveTb = 5 * 1099511627776;
$usedCloud = 120 * 1073741824;
$repo->updateConnection($connId, ['config' => ['quota_limit_bytes' => $fiveTb, 'quota_used_bytes' => $usedCloud, 'quota_free_bytes' => $fiveTb - $usedCloud, 'quota_updated_at' => gmdate('Y-m-d H:i:s')]]);
$cloudSnap = $telemetrySvc->snapshot();
$mountedVaultSnap = null;
foreach ($cloudSnap['vaults'] as $vs) {
    if ($vs['id'] === $customVault['id']) { $mountedVaultSnap = $vs; break; }
}
$assertTest('Telemetry aggregates 5 TB cloud storage quota & computes net folder capacity excluding other Drive usage',
    ($cloudSnap['cloud_storage']['total_bytes'] ?? 0) === $fiveTb
    && $mountedVaultSnap !== null
    && $mountedVaultSnap['quota_is_cloud'] === true
    && $mountedVaultSnap['cloud_other_used_bytes'] === max(0, $usedCloud - (int)$mountedVaultSnap['disk_bytes'])
    && $mountedVaultSnap['vault_available_capacity_bytes'] === ($fiveTb - max(0, $usedCloud - (int)$mountedVaultSnap['disk_bytes']))
    && $mountedVaultSnap['cloud_free_bytes'] === ($fiveTb - $usedCloud)
);

// Upload into mounted vault (Zero-Knowledge AES-256-GCM before upload!)
$zkPlain = 'Zero-Knowledge Secret Document For Cloud';
$zkUpReq = new \Nexus\Core\Request('POST', '/api/v1/assets', ['x-csrf-token' => $validCsrf], [], [
    'filename' => 'cloud-secret.txt',
    'content_base64' => base64_encode($zkPlain),
    'vault_id' => $customVault['id'],
    'encrypt' => true,
]);
$zkUpResp = $extCtrl->uploadAsset($zkUpReq);
$zkAsset = json_decode($zkUpResp->getContent(), true)['data']['asset'] ?? [];
$zkRemoteKey = (string)($zkAsset['remote_key'] ?? '');
$rawInCloud = (string)($mockCloudBucket[$zkRemoteKey] ?? '');
$assertTest('Zero-Knowledge Hybrid upload sends AES-256-GCM ciphertext to cloud (zero plaintext in bucket)', $zkUpResp->getStatusCode() === 201 && str_starts_with($rawInCloud, "NXENC1\n") && !str_contains($rawInCloud, 'Zero-Knowledge Secret'));

// Download back through Nexus decrypts transparently
$zkDlResp = $extCtrl->downloadAsset(new \Nexus\Core\Request('GET', '/api/v1/assets/' . $zkAsset['id'] . '/download'), (string)$zkAsset['id']);
$assertTest('Hybrid external download transparently fetches & decrypts original bytes', $zkDlResp->getStatusCode() === 200 && $zkDlResp->getContent() === $zkPlain);

// Mirror existing local asset to external storage with Zero-Knowledge encryption
$mirReq = new \Nexus\Core\Request('POST', '/api/v1/assets/' . $uploadedId . '/mirror', ['x-csrf-token' => $validCsrf], [], [
    'connection_id' => $connId,
    'remote_prefix' => 'dr-backup',
    'encrypt_remote' => true,
]);
$mirResp = $extCtrl->mirrorAsset($mirReq, $uploadedId);
$mirJson = json_decode($mirResp->getContent(), true);
$mirKey = (string)($mirJson['data']['mirror']['remote_key'] ?? '');
$assertTest('Push/Mirror encrypts local asset and pushes to external provider (HTTP 200)', $mirResp->getStatusCode() === 200 && isset($mockCloudBucket[$mirKey]) && str_starts_with($mockCloudBucket[$mirKey], "NXENC1\n"));

// Remote browse & import into Nexus
$mockCloudBucket['incoming/external-note.txt'] = 'Imported directly from AWS S3!';
$browseResp = $extCtrl->browseConnection(new \Nexus\Core\Request('GET', '/api/v1/assets/connections/' . $connId . '/browse?prefix=incoming', [], ['prefix' => 'incoming']), $connId);
$browseJson = json_decode($browseResp->getContent(), true);
$assertTest('Remote storage browser lists objects under prefix (HTTP 200)', $browseResp->getStatusCode() === 200 && count($browseJson['data']['items'] ?? []) === 1);

$impReq = new \Nexus\Core\Request('POST', '/api/v1/assets/connections/' . $connId . '/import', ['x-csrf-token' => $validCsrf], [], [
    'remote_key' => 'incoming/external-note.txt',
    'filename' => 'external-note.txt',
    'vault_id' => 'vlt_general',
    'mode' => 'copy',
]);
$impResp = $extCtrl->importFromConnection($impReq, $connId);
$assertTest('Remote import copies & indexes external file into local Nexus vault (HTTP 201)', $impResp->getStatusCode() === 201);

// F-01 Security Regressions: Admin RBAC on External Storage Endpoints
$savedAdminUser = $mockAuth->fakeUser;
$mockAuth->fakeUser = ['id' => 'usr_bob', 'role' => 'developer', 'roles' => ['Developer']];
$assertTest('F-01: Non-admin denied GET /connections (HTTP 403)', $extCtrl->listConnections(new \Nexus\Core\Request('GET', '/api/v1/assets/connections'))->getStatusCode() === 403);
$assertTest('F-01: Non-admin denied POST /connections/{id}/verify (HTTP 403)', $extCtrl->verifyConnection(new \Nexus\Core\Request('POST', '/api/v1/assets/connections/' . $connId . '/verify', ['x-csrf-token' => $validCsrf]), $connId)->getStatusCode() === 403);
$assertTest('F-01: Non-admin denied GET /connections/{id}/browse (HTTP 403)', $extCtrl->browseConnection(new \Nexus\Core\Request('GET', '/api/v1/assets/connections/' . $connId . '/browse'), $connId)->getStatusCode() === 403);
$assertTest('F-01: Non-admin denied POST /connections/{id}/import (HTTP 403)', $extCtrl->importFromConnection(new \Nexus\Core\Request('POST', '/api/v1/assets/connections/' . $connId . '/import', ['x-csrf-token' => $validCsrf], [], ['remote_key' => 'incoming/external-note.txt', 'mode' => 'mount']), $connId)->getStatusCode() === 403);
$assertTest('F-01: Non-admin denied POST /assets/{id}/mirror (HTTP 403)', $extCtrl->mirrorAsset(new \Nexus\Core\Request('POST', '/api/v1/assets/' . $uploadedId . '/mirror', ['x-csrf-token' => $validCsrf], [], ['connection_id' => $connId]), $uploadedId)->getStatusCode() === 403);

// F-42: Non-admin denied upload to private vault without vault write ACL (HTTP 403)
$bobBlockedUpResp = $extCtrl->uploadAsset(new \Nexus\Core\Request('POST', '/api/v1/assets', ['x-csrf-token' => $validCsrf], [], [
    'filename' => 'bob-unauth.txt',
    'content_base64' => base64_encode('Unauthorized vault write'),
    'vault_id' => $customVault['id'],
    'encrypt' => true,
]));
$assertTest('F-42: Non-admin denied upload to private vault without vault ACL (HTTP 403)', $bobBlockedUpResp->getStatusCode() === 403);

// Grant usr_bob explicit vault manage ACL to test F-01 non-admin external shred protection
$bobVaultAcl = $repo->upsertPermission([
    'vault_id' => $customVault['id'],
    'subject_type' => 'user',
    'subject_id' => 'usr_bob',
    'can_view' => 1,
    'can_download' => 1,
    'can_manage' => 1,
    'granted_by' => 'usr_admin',
]);

// F-01: Non-admin owner shredding a hybrid external asset preserves the remote cloud object
$bobExtUpResp = $extCtrl->uploadAsset(new \Nexus\Core\Request('POST', '/api/v1/assets', ['x-csrf-token' => $validCsrf], [], [
    'filename' => 'bob-cloud-doc.txt',
    'content_base64' => base64_encode('Bob uploaded to mounted vault'),
    'vault_id' => $customVault['id'],
    'encrypt' => true,
]));
$bobExtAsset = json_decode($bobExtUpResp->getContent(), true)['data']['asset'] ?? [];
$bobExtKey = (string)($bobExtAsset['remote_key'] ?? '');
$bobShredResp = $extCtrl->shredAsset(new \Nexus\Core\Request('DELETE', '/api/v1/assets/' . ($bobExtAsset['id'] ?? ''), ['x-csrf-token' => $validCsrf]), (string)($bobExtAsset['id'] ?? ''));
$bobShredJson = json_decode($bobShredResp->getContent(), true);
$assertTest('F-01: Non-admin shredding external asset detaches catalog only & preserves remote object', $bobExtUpResp->getStatusCode() === 201 && $bobShredResp->getStatusCode() === 200 && ($bobShredJson['data']['remote_deleted'] ?? true) === false && isset($mockCloudBucket[$bobExtKey]));
$repo->deletePermission((string)$bobVaultAcl['id'], null);
$mockAuth->fakeUser = $savedAdminUser;

// F-01: Mount mode enforces extension, active-script, and SVG safety validation
$mockCloudBucket['incoming/shell.php'] = '<?php echo "pwn"; ?>';
$mountPhpResp = $extCtrl->importFromConnection(new \Nexus\Core\Request('POST', '/api/v1/assets/connections/' . $connId . '/import', ['x-csrf-token' => $validCsrf], [], [
    'remote_key' => 'incoming/shell.php',
    'filename' => 'shell.php',
    'vault_id' => 'vlt_general',
    'mode' => 'mount',
]), $connId);
$assertTest('F-01: Mount mode rejects disallowed .php extension (HTTP 422)', $mountPhpResp->getStatusCode() === 422);

$mockCloudBucket['incoming/xss.txt'] = 'hello <script>alert(1)</script>';
$mountScriptResp = $extCtrl->importFromConnection(new \Nexus\Core\Request('POST', '/api/v1/assets/connections/' . $connId . '/import', ['x-csrf-token' => $validCsrf], [], [
    'remote_key' => 'incoming/xss.txt',
    'filename' => 'xss.txt',
    'vault_id' => 'vlt_general',
    'mode' => 'mount',
]), $connId);
$assertTest('F-01: Mount mode rejects active <script> in text payload (HTTP 422)', $mountScriptResp->getStatusCode() === 422);

$mockCloudBucket['incoming/dirty.svg'] = '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect width="10" height="10" onclick="evil()"/></svg>';
$mountDirtySvgResp = $extCtrl->importFromConnection(new \Nexus\Core\Request('POST', '/api/v1/assets/connections/' . $connId . '/import', ['x-csrf-token' => $validCsrf], [], [
    'remote_key' => 'incoming/dirty.svg',
    'filename' => 'dirty.svg',
    'vault_id' => 'vlt_general',
    'mode' => 'mount',
]), $connId);
$assertTest('F-01: Mount mode rejects unsanitized SVG with script/event handler (HTTP 422)', $mountDirtySvgResp->getStatusCode() === 422);

$mockCloudBucket['incoming/mounted-doc.txt'] = 'Safe remote document mounted by reference';
$mountSafeResp = $extCtrl->importFromConnection(new \Nexus\Core\Request('POST', '/api/v1/assets/connections/' . $connId . '/import', ['x-csrf-token' => $validCsrf], [], [
    'remote_key' => 'incoming/mounted-doc.txt',
    'filename' => 'mounted-doc.txt',
    'vault_id' => 'vlt_general',
    'mode' => 'mount',
]), $connId);
$mountedAsset = json_decode($mountSafeResp->getContent(), true)['data']['asset'] ?? [];
$assertTest('F-01: Mount mode accepts clean remote file (HTTP 201)', $mountSafeResp->getStatusCode() === 201 && !empty($mountedAsset['id']));

// F-01: Deleting a mounted external import detaches catalog record without deleting remote object
$shredMountedResp = $extCtrl->shredAsset(new \Nexus\Core\Request('DELETE', '/api/v1/assets/' . ($mountedAsset['id'] ?? ''), ['x-csrf-token' => $validCsrf]), (string)($mountedAsset['id'] ?? ''));
$shredMountedJson = json_decode($shredMountedResp->getContent(), true);
$assertTest('F-01: Deleting mounted external import preserves remote object in provider', $shredMountedResp->getStatusCode() === 200 && ($shredMountedJson['data']['remote_deleted'] ?? true) === false && isset($mockCloudBucket['incoming/mounted-doc.txt']));

// F-01: Google Drive q escaping (backslash + quote) & folder ID validation
$escapedDriveQ = \Nexus\Assets\Providers\GoogleDriveStorageAdapter::escapeDriveQueryLiteral("dir\\sub'id");
$assertTest('F-01: Google Drive query literal escapes backslash before single quote', $escapedDriveQ === "dir\\\\sub\\'id");
$driveFolderInvalidBlocked = false;
try {
    \Nexus\Assets\Providers\GoogleDriveStorageAdapter::assertValidDriveId("abc\\' or '1'='1", 'folder');
} catch (InvalidArgumentException) {
    $driveFolderInvalidBlocked = true;
}
$driveFolderShortBlocked = false;
try {
    \Nexus\Assets\Providers\GoogleDriveStorageAdapter::assertValidDriveId('ab1', 'folder');
} catch (InvalidArgumentException) {
    $driveFolderShortBlocked = true;
}
$assertTest('F-01: Google Drive folder ID validator enforces /^[a-zA-Z0-9_-]{4,128}$/', $driveFolderInvalidBlocked && $driveFolderShortBlocked && \Nexus\Assets\Providers\GoogleDriveStorageAdapter::assertValidDriveId('1A2b_3C-4d5E', 'folder') === '1A2b_3C-4d5E');

// Shredding external asset deletes object from cloud bucket (admin deleting Nexus-owned hybrid upload)
$shredExtResp = $extCtrl->shredAsset(new \Nexus\Core\Request('DELETE', '/api/v1/assets/' . $zkAsset['id'], ['x-csrf-token' => $validCsrf]), (string)$zkAsset['id']);
$assertTest('Shredding external asset removes object from remote provider', $shredExtResp->getStatusCode() === 200 && !isset($mockCloudBucket[$zkRemoteKey]));

// Deleting connection scrubs secrets & unmounts vault
$delConnResp = $extCtrl->deleteConnection(new \Nexus\Core\Request('DELETE', '/api/v1/assets/connections/' . $connId, ['x-csrf-token' => $validCsrf]), $connId);
$unmountedVault = $repo->findVaultById($customVault['id']);
$assertTest('Deleting external connection scrubs credentials and unmounts vault cleanly', $delConnResp->getStatusCode() === 200 && ($unmountedVault['storage_connection_id'] ?? null) === null);

// ── 10. Static CSP & Security Audit on Assets Frontend ───────────────────────
echo "\n\033[1;37m[10] Static CSP / XSS Guardrail Scan\033[0m\n";
foreach (['js/assets.js', 'js/assets-share.js', 'resources/views/assets/index.php', 'resources/views/assets/share.php'] as $rel) {
    $src = (string)file_get_contents($baseDir . '/' . $rel);
    $hasUnsafe = (bool)preg_match('/\.innerHTML\s*=|eval\s*\(|document\.write\s*\(|style\s*=\s*"/i', $src);
    $assertTest("CSP-safe (zero innerHTML/eval/inline style): {$rel}", !$hasUnsafe);
}

echo "\n\033[1;36m────────────────────────────────────────────────────────────────\033[0m\n";
echo "  ASSET MANAGER QA RESULT: \033[0;32m{$passed} PASSED\033[0m | \033[0;31m{$failed} FAILED\033[0m\n";
echo "\033[1;36m────────────────────────────────────────────────────────────────\033[0m\n\n";

exit($failed > 0 ? 1 : 0);
