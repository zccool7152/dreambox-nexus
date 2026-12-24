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

echo "\n\033[1;36mDBPanel cPanel, DirectAdmin & Plesk Migration Importer Test Suite (DBPANEL-27)\033[0m\n\n";

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines migration endpoints',
    str_contains($openapi, '  /api/v1/panel/migrations:')
        && str_contains($openapi, '  /api/v1/panel/migrations/analyze:')
        && str_contains($openapi, '  /api/v1/panel/migrations/{id}/execute:')
);

$tmpDir = sys_get_temp_dir() . '/dbpanel_d27_' . bin2hex(random_bytes(6));
$tenantsDir = $tmpDir . '/tenants';
$inboxDir = $tmpDir . '/inbox';
mkdir($tenantsDir, 0700, true);
mkdir($inboxDir, 0700, true);

$auditFile = $tmpDir . '/audit.jsonl';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$domainRepo = new \Nexus\Panel\DomainRepository(null, $tmpDir . '/domains.json');
$engine = new \Nexus\Panel\Migration\MigrationEngine(null, $audit, null, $domainRepo, $tenantsDir, $inboxDir, $tmpDir . '/migrations.json');

// 2. Synthetic cPanel archive (with .htaccess warning + 04755 SUID file)
$cpArchive = $tmpDir . '/cpmove-acme.tar.gz';
\Nexus\Panel\Migration\SafeTarExtractor::createTarGz($cpArchive, [
    ['path' => 'cpmove-acme/cp/acme', 'content' => "DNS=acme.example\nCONTACTEMAIL=ops@acme.example\n"],
    ['path' => 'cpmove-acme/addons', 'content' => "shop.acme.example=shop.acme.example\n"],
    ['path' => 'cpmove-acme/mysql/acme_wp.sql', 'content' => "CREATE TABLE t (id INT);\n"],
    ['path' => 'cpmove-acme/homedir/etc/acme.example/passwd', 'content' => "info:x:1000:1000:::\nsales:x:1001:1001:::\n"],
    ['path' => 'cpmove-acme/va/acme.example', 'content' => "support@acme.example: info@acme.example\n"],
    ['path' => 'cpmove-acme/dnszones/acme.example.db', 'content' => "@ IN A 203.0.113.50\nwww IN CNAME acme.example.\n"],
    ['path' => 'cpmove-acme/cron/acme', 'content' => "0 * * * * /usr/bin/php /home/acme/cron.php\n"],
    ['path' => 'cpmove-acme/sslcerts/acme.example.crt', 'content' => 'CERT'],
    ['path' => 'cpmove-acme/homedir/public_html/index.php', 'content' => '<?php echo "cpanel";', 'mode' => 04755],
    ['path' => 'cpmove-acme/homedir/public_html/.htaccess', 'content' => "RewriteEngine On\nphp_flag display_errors off\n"],
]);
$cpJob = $engine->analyzeArchive($cpArchive, 'auto', 'usr_admin', 'tr_cp1');
$assert(
    'cPanel cpmove archive auto-detected, mapped, warns on .htaccess & strips SUID bit',
    $cpJob['source_panel'] === 'cpanel'
        && $cpJob['summary']['domains'] === 2
        && $cpJob['summary']['databases'] === 1
        && $cpJob['summary']['mailboxes'] === 2
        && $cpJob['summary']['forwarders'] === 1
        && $cpJob['summary']['dns_records'] === 2
        && $cpJob['summary']['cron_jobs'] === 1
        && $cpJob['stripped_suid_count'] === 1
        && count($cpJob['warnings']) >= 2
);

// 3. Synthetic DirectAdmin archive
$daArchive = $tmpDir . '/da-beta.tar.gz';
\Nexus\Panel\Migration\SafeTarExtractor::createTarGz($daArchive, [
    ['path' => 'backup/user.conf', 'content' => "username=betauser\ndomain=beta.example\nemail=owner@beta.example\n"],
    ['path' => 'backup/domains.list', 'content' => "beta.example\nblog.beta.example\n"],
    ['path' => 'backup/beta_db.sql', 'content' => "SELECT 1;\n"],
    ['path' => 'backup/beta.example/email/passwd', 'content' => "admin:hash\n"],
    ['path' => 'backup/beta.example/beta.example.db', 'content' => "@ 300 IN A 198.51.100.20\n"],
    ['path' => 'backup/beta.example/crontab.conf', 'content' => "*/5 * * * * /usr/bin/true\n"],
    ['path' => 'domains/beta.example/public_html/index.html', 'content' => '<h1>DA</h1>'],
]);
$daJob = $engine->analyzeArchive($daArchive, 'auto', 'usr_admin', 'tr_da1');
$assert(
    'DirectAdmin archive auto-detected & accurately mapped',
    $daJob['source_panel'] === 'directadmin'
        && $daJob['summary']['domains'] === 2
        && $daJob['summary']['databases'] === 1
        && $daJob['summary']['mailboxes'] === 1
        && $daJob['summary']['dns_records'] === 1
        && $daJob['summary']['cron_jobs'] === 1
);

// 4. Synthetic Plesk XML archive + XXE rejection
$pleskXml = '<backup><client name="gamma" email="ops@gamma.example"/><domain name="gamma.example" hosting_type="iis"/><database name="gamma_db" type="mysql" dump="g.sql" size="1024"/><mailname email="hi@gamma.example"/><dnsrec host="gamma.example" type="A" value="203.0.113.77" ttl="300"/><crontab>0 2 * * * /bin/echo hi</crontab><certificate name="gamma-tls"/></backup>';
$plArchive = $tmpDir . '/plesk-gamma.tar.gz';
\Nexus\Panel\Migration\SafeTarExtractor::createTarGz($plArchive, [
    ['path' => 'backup_info_261224.xml', 'content' => $pleskXml],
    ['path' => 'httpdocs/index.html', 'content' => '<h1>Plesk</h1>'],
]);
$plJob = $engine->analyzeArchive($plArchive, 'auto', 'usr_admin', 'tr_pl1');
$assert(
    'Plesk XML archive auto-detected, mapped & flags IIS warning',
    $plJob['source_panel'] === 'plesk'
        && $plJob['summary']['domains'] === 1
        && $plJob['summary']['databases'] === 1
        && $plJob['summary']['mailboxes'] === 1
        && $plJob['summary']['ssl_certs'] === 1
        && count($plJob['warnings']) >= 1
);

$xxeArchive = $tmpDir . '/plesk-xxe.tar.gz';
\Nexus\Panel\Migration\SafeTarExtractor::createTarGz($xxeArchive, [
    ['path' => 'manifest.xml', 'content' => '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><backup>&xxe;</backup>'],
]);
$xxeBlocked = false;
try {
    $engine->analyzeArchive($xxeArchive, 'plesk', 'usr_admin', 'tr_xxe');
} catch (\InvalidArgumentException) {
    $xxeBlocked = true;
}
$assert('Plesk XXE <!DOCTYPE/<!ENTITY payload blocked (422)', $xxeBlocked);

// 5. Zip-slip & escaping symlink rejection
$slipArchive = $tmpDir . '/evil-slip.tar.gz';
\Nexus\Panel\Migration\SafeTarExtractor::createTarGz($slipArchive, [
    ['path' => '../../etc/pwned.txt', 'content' => 'OWNED'],
]);
$slipBlocked = false;
try {
    \Nexus\Panel\Migration\SafeTarExtractor::extractSafely($slipArchive, $tmpDir . '/stage_slip');
} catch (\RuntimeException $e) {
    $slipBlocked = ($e->getCode() === 422);
}

$symArchive = $tmpDir . '/evil-sym.tar.gz';
\Nexus\Panel\Migration\SafeTarExtractor::createTarGz($symArchive, [
    ['path' => 'link_passwd', 'type' => '2', 'linkname' => '/etc/passwd'],
]);
$symBlocked = false;
try {
    \Nexus\Panel\Migration\SafeTarExtractor::extractSafely($symArchive, $tmpDir . '/stage_sym');
} catch (\RuntimeException $e) {
    $symBlocked = ($e->getCode() === 422);
}
$assert('SafeTarExtractor blocks zip-slip (../../) & escaping symlinks (422)', $slipBlocked && $symBlocked);

// 6. Stage 2 Staged Execution (cPanel job -> imports homedir without SUID bit + registers domains + DNS diff)
$doneJob = $engine->executeImport((string)$cpJob['id'], ['tenant_slug' => 'acme_mig'], 'usr_admin', 'tr_imp1');
$importedFile = $tenantsDir . '/acme_mig/public_html/index.php';
$assert(
    'Stage 2 executeImport copies files safely (SUID stripped), registers domains & builds DNS diff',
    $doneJob['status'] === 'imported'
        && is_file($importedFile)
        && ((fileperms($importedFile) & 06000) === 0)
        && ($doneJob['imported_counts']['domains'] ?? 0) === 2
        && strlen((string)($doneJob['imported_counts']['dns_diff_hash'] ?? '')) === 64
);

// 7. Controller RBAC + UI (zero roadmap pills remaining!) + Cmd+K + AuditLedger
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt', 'acme_web', 'user', 'usr_admin', 'tr_g');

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
$ctrlAnon = new \Nexus\Panel\Migration\MigrationController($makeAuth(null), $engine, $ctxMgr);
$ctrlTnt = new \Nexus\Panel\Migration\MigrationController($makeAuth($tenant), $engine, $ctxMgr);
$ctrlAdmin = new \Nexus\Panel\Migration\MigrationController($makeAuth($admin), $engine, $ctxMgr);

$assert('Migration endpoints return 401 unauth & 403 for non-admin', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/panel/migrations'))->getStatusCode() === 401 && $ctrlTnt->index(new \Nexus\Core\Request('GET', '/api/v1/panel/migrations'))->getStatusCode() === 403);
$assert('Admin GET /migrations returns 200', $ctrlAdmin->index(new \Nexus\Core\Request('GET', '/api/v1/panel/migrations'))->getStatusCode() === 200);

$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d27_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$vault = new \Nexus\Panel\SecretsVault(null, 'base64:' . base64_encode(random_bytes(32)), $audit, $tmpDir . '/vault.json');
$panelCfg = ['enabled' => true, 'version' => '0.6.0-alpha', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock', 'privilege_tiers' => []];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

$panelCtrl = new \Nexus\Panel\PanelController(
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view,
    $domainRepo, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, $engine
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders Migrator tab with ZERO remaining roadmap pills & zero inline handlers',
    str_contains($html, 'data-dbp-tab="migrator"')
        && str_contains($html, 'id="sec-migrator"')
        && !str_contains($html, 'dbp-tab-roadmap')
        && !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
);

$searchRes = $panelCtrl->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => 'cpanel']));
$assert('Cmd+K search includes sec_migrator', $searchRes->getStatusCode() === 200 && str_contains($searchRes->getBody(), 'sec_migrator'));

$chain = $audit->verifyChain();
$rawAudit = (string)file_get_contents($auditFile);
$assert(
    'AuditLedger hash chain valid & records migration.analyze + migration.import',
    $chain['valid'] === true && str_contains($rawAudit, 'migration.analyze') && str_contains($rawAudit, 'migration.import')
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
