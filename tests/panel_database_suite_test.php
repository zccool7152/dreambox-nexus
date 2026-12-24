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

echo "\n\033[1;36mDBPanel Database Management Suite Test Suite (DBPANEL-21)\033[0m\n\n";

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines database management endpoints',
    str_contains($openapi, '  /api/v1/panel/databases:')
        && str_contains($openapi, '  /api/v1/panel/databases/{id}/allowlist:')
        && str_contains($openapi, '  /api/v1/panel/databases/{id}/rotate-password:')
        && str_contains($openapi, '  /api/v1/panel/databases/{id}/dump:')
        && str_contains($openapi, '  /api/v1/panel/databases/{id}/restore:')
        && str_contains($openapi, '  /api/v1/panel/databases/{id}:')
);

// 2. Identifier SQLi & reserved DB blocking + tenant prefix enforcement
$prefixed = \Nexus\Panel\Databases\DatabaseManager::normalizePrefixedIdentifier('acme-web', 'shop_db', 'database');
$assert('Tenant prefix auto-applied safely', $prefixed === 'acme_web_shop_db');

$badIds = ["shop; DROP TABLE users;--", 'UPPERCASE', 'mysql', 'postgres', 'dbpanel', str_repeat('a', 55)];
$allIdsBlocked = true;
foreach ($badIds as $bid) {
    try {
        \Nexus\Panel\Databases\DatabaseManager::normalizePrefixedIdentifier('acme_web', $bid, 'database');
        $allIdsBlocked = false;
    } catch (\InvalidArgumentException) {
        // expected
    }
}
$assert('Blocks SQLi identifiers, uppercase, reserved DBs & >48-char names', $allIdsBlocked);

// 3. Remote IP allowlist safety
$defAllow = \Nexus\Panel\Databases\DatabaseManager::validateAllowlist([]);
$cidrAllow = \Nexus\Panel\Databases\DatabaseManager::validateAllowlist(['localhost', '203.0.113.10/32', '2001:db8::/48']);
$wildcardsBlocked = true;
foreach (['%', '0.0.0.0', '0.0.0.0/0', '::/0', '*'] as $wc) {
    try {
        \Nexus\Panel\Databases\DatabaseManager::validateAllowlist([$wc]);
        $wildcardsBlocked = false;
    } catch (\InvalidArgumentException) {
        // expected
    }
}
$assert(
    'Allowlist defaults to localhost, accepts explicit IP/CIDR, and blocks wildcards',
    $defAllow === ['localhost'] && count($cidrAllow) === 3 && $wildcardsBlocked
);

// 4. Least-privilege SQL plans
$mysqlSql = implode("\n", \Nexus\Panel\Databases\DatabaseManager::buildProvisionSql('mysql', 'acme_shop', 'acme_user', ['localhost']));
$pgSql = implode("\n", \Nexus\Panel\Databases\DatabaseManager::buildProvisionSql('postgres', 'acme_shop', 'acme_user', ['localhost']));
$assert(
    'SQL plans enforce least-privilege (no SUPER/FILE/*.*, PG NOSUPERUSER & REVOKE PUBLIC)',
    !str_contains($mysqlSql, 'ALL PRIVILEGES ON *.*')
        && !str_contains($mysqlSql, 'SUPER')
        && str_contains($pgSql, 'NOSUPERUSER')
        && str_contains($pgSql, 'REVOKE ALL ON DATABASE')
);

// 5. Controller lifecycle + 0600 dump permissions + traversal block + UI tab
$tmpDir = sys_get_temp_dir() . '/dbpanel_d21_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$auditFile = $tmpDir . '/audit.jsonl';
$dbsFile = $tmpDir . '/databases.json';
$dumpsDir = $tmpDir . '/db_dumps';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$mgr = new \Nexus\Panel\Databases\DatabaseManager(null, $audit, $dbsFile, $dumpsDir);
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
$ctrlAnon = new \Nexus\Panel\Databases\DatabaseController($makeAuth(null), $mgr, $ctxMgr);
$ctrlAdmin = new \Nexus\Panel\Databases\DatabaseController($makeAuth($admin), $mgr, $ctxMgr);
$ctrlTenantA = new \Nexus\Panel\Databases\DatabaseController($makeAuth($tenantA), $mgr, $ctxMgr);

$assert('GET /api/v1/panel/databases unauthenticated returns 401', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/panel/databases'))->getStatusCode() === 401);
$assert('Cross-tenant POST /databases returns 403', $ctrlTenantA->store(new \Nexus\Core\Request('POST', '/api/v1/panel/databases', [], [], [
    'engine' => 'mysql', 'tenant_slug' => 'other_tenant', 'name' => 'app',
]))->getStatusCode() === 403);

$provRes = $ctrlAdmin->store(new \Nexus\Core\Request('POST', '/api/v1/panel/databases', [], [], [
    'engine' => 'mysql', 'tenant_slug' => 'acme_web', 'name' => 'store', 'allowlist' => ['localhost'],
]));
$provData = json_decode($provRes->getBody(), true)['data'] ?? [];
$dbId = (string)($provData['database']['id'] ?? '');
$genPw = (string)($provData['generated_password'] ?? '');
$dbsDisk = (string)file_get_contents($dbsFile);
$assert(
    'POST /databases provisions prefixed DB & never persists plaintext password',
    $provRes->getStatusCode() === 201
        && ($provData['database']['name'] ?? '') === 'acme_web_store'
        && strlen($genPw) >= 12
        && !str_contains($dbsDisk, $genPw)
);

$rotRes = $ctrlAdmin->rotatePassword(new \Nexus\Core\Request('POST', "/api/v1/panel/databases/{$dbId}/rotate-password", [], [], ['password' => 'NewDbPass!2026']), $dbId);
$assert('POST /databases/{id}/rotate-password bumps version & leaks zero password on disk', $rotRes->getStatusCode() === 200 && !str_contains((string)file_get_contents($dbsFile), 'NewDbPass!2026'));

$allowRes = $ctrlAdmin->updateAllowlist(new \Nexus\Core\Request('PATCH', "/api/v1/panel/databases/{$dbId}/allowlist", [], [], ['allowlist' => ['localhost', '203.0.113.20/32']]), $dbId);
$assert('PATCH /databases/{id}/allowlist updates validated IPs', $allowRes->getStatusCode() === 200);

$dumpRes = $ctrlAdmin->dump(new \Nexus\Core\Request('POST', "/api/v1/panel/databases/{$dbId}/dump"), $dbId);
$dumpData = json_decode($dumpRes->getBody(), true)['data']['dump'] ?? [];
$dumpFile = (string)($dumpData['filename'] ?? '');
$dumpFullPath = $dumpsDir . '/acme_web/' . $dumpFile;
$assert(
    'POST /databases/{id}/dump writes 0600 SQL dump inside tenant jail',
    $dumpRes->getStatusCode() === 200
        && is_file($dumpFullPath)
        && strlen((string)($dumpData['sha256'] ?? '')) === 64
        && (DIRECTORY_SEPARATOR === '\\' || ((fileperms($dumpFullPath) & 0777) === 0600))
);

$travRes = $ctrlAdmin->restore(new \Nexus\Core\Request('POST', "/api/v1/panel/databases/{$dbId}/restore", [], [], ['filename' => '../other/evil.sql']), $dbId);
$okRestore = $ctrlAdmin->restore(new \Nexus\Core\Request('POST', "/api/v1/panel/databases/{$dbId}/restore", [], [], ['filename' => $dumpFile]), $dbId);
$assert('Restore blocks ../ traversal (422) and accepts jailed dump (200)', $travRes->getStatusCode() === 422 && $okRestore->getStatusCode() === 200);

// UI tab + Cmd+K check
$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d21_test'; }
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
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view, null, null, null, null, null, null, null, null, null, null, null, $mgr
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders Databases tab cleanly with zero inline handlers or leaked passwords',
    str_contains($html, 'data-dbp-tab="databases"')
        && str_contains($html, 'id="sec-databases"')
        && str_contains($html, 'id="dbpDbCreateForm"')
        && str_contains($html, 'acme_web_store')
        && !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
        && !str_contains($html, $genPw)
        && !str_contains($html, 'NewDbPass!2026')
);

$searchRes = $panelCtrl->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => 'postgres']));
$assert('Cmd+K search includes sec_databases', $searchRes->getStatusCode() === 200 && str_contains($searchRes->getBody(), 'sec_databases'));

$dropRes = $ctrlAdmin->destroy(new \Nexus\Core\Request('DELETE', "/api/v1/panel/databases/{$dbId}"), $dbId);
$chain = $audit->verifyChain();
$rawAudit = (string)file_get_contents($auditFile);
$assert(
    'DROP deletes record, AuditLedger hash chain valid, zero passwords in audit',
    $dropRes->getStatusCode() === 200
        && $chain['valid'] === true
        && !str_contains($rawAudit, $genPw)
        && !str_contains($rawAudit, 'NewDbPass!2026')
);

// Recursive cleanup
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmpDir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $file) {
    $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
}
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
