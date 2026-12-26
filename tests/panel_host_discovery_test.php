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

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\Broker\ActionRegistry;
use Nexus\Panel\Broker\DiscoveryActionHandler;
use Nexus\Panel\ContextManager;
use Nexus\Panel\Discovery\DiscoveryController;
use Nexus\Panel\Discovery\HostInventoryService;
use Nexus\Panel\PanelController;
use Nexus\Panel\PanelDatabase;
use Nexus\Panel\PanelEnvironmentChecker;
use Nexus\Panel\PanelJwtService;
use Nexus\View\View;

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

echo "\n\033[1;36mDBPanel Live Host Discovery Test Suite (tests/panel_host_discovery_test.php)\033[0m\n\n";

$prevReservedDom = getenv('DBPANEL_RESERVED_DOMAINS');
putenv('DBPANEL_RESERVED_DOMAINS=panel.example.test,www.panel.example.test,brain.example.test,mail.example.test');
$tmpDir = sys_get_temp_dir() . '/dbpanel_disc_' . bin2hex(random_bytes(6));
$nginxDir = $tmpDir . '/nginx';
$certsDir = $tmpDir . '/certs';
$sqliteDir = $tmpDir . '/opt/second-brain-mcp/data';
mkdir($nginxDir, 0700, true);
mkdir($certsDir . '/panel.example.test', 0700, true);
mkdir($certsDir . '/brain.example.test', 0700, true);
mkdir($certsDir . '/mail.example.test', 0700, true);
$cronDir = $tmpDir . '/cron.d';
mkdir($sqliteDir, 0700, true);
mkdir($cronDir, 0700, true);
file_put_contents($cronDir . '/dreambox-nexus', "# comment line\n* * * * * www-data /usr/bin/php /var/www/dreambox-nexus/bin/nexus schedule:run\n");

// 1. Write fixture Nginx configs mimicking a typical production VPS host
file_put_contents($nginxDir . '/dreambox-nexus', <<<'NGX'
server {
    listen 80 default_server;
    server_name _;
    return 444;
}
server {
    listen 80;
    server_name panel.example.test www.panel.example.test;
    location /.well-known/acme-challenge/ { root /var/www/certbot; }
}
server {
    listen 443 ssl;
    server_name www.panel.example.test;
    ssl_certificate /etc/letsencrypt/live/panel.example.test/fullchain.pem;
    return 301 https://panel.example.test$request_uri;
}
server {
    listen 443 ssl;
    root /var/www/dreambox-nexus/public;
    server_name panel.example.test;
    ssl_certificate /etc/letsencrypt/live/panel.example.test/fullchain.pem;
    location ~ \.php$ { fastcgi_pass unix:/run/php/php8.4-fpm.sock; }
}
NGX);

file_put_contents($nginxDir . '/second-brain-mcp', <<<'NGX'
server {
    listen 80;
    server_name brain.example.test;
    location /.well-known/acme-challenge/ { root /var/www/certbot; }
}
server {
    listen 443 ssl;
    server_name brain.example.test;
    ssl_certificate /etc/letsencrypt/live/brain.example.test/fullchain.pem;
    location / { proxy_pass http://127.0.0.1:8080; }
}
NGX);

file_put_contents($nginxDir . '/mail-acme', <<<'NGX'
server {
    listen 80;
    server_name mail.example.test;
    location /.well-known/acme-challenge/ { root /var/www/certbot; }
}
NGX);

// 2. Generate real self-signed X.509 test certs + dummy privkey.pem to assert zero key leakage
$privSecretMarker = 'SUPER_SECRET_PRIVATE_KEY_DO_NOT_EXPOSE_987654';
$makeCert = static function (string $dir, string $cn, array $sans) use ($privSecretMarker): void {
    $privKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $extFile = $dir . '/ext.cnf';
    $sanList = implode(',', array_map(static fn (string $s): string => 'DNS:' . $s, $sans));
    file_put_contents($extFile, "[v3_req]\nsubjectAltName={$sanList}\n");
    $csr = openssl_csr_new(['commonName' => $cn, 'organizationName' => 'Test CA'], $privKey);
    $x509 = openssl_csr_sign($csr, null, $privKey, 90, ['config' => $extFile, 'x509_extensions' => 'v3_req']);
    $certPem = '';
    openssl_x509_export($x509, $certPem);
    file_put_contents($dir . '/cert.pem', $certPem);
    file_put_contents($dir . '/privkey.pem', "-----BEGIN PRIVATE KEY-----\n{$privSecretMarker}\n-----END PRIVATE KEY-----\n");
    @unlink($extFile);
};

$makeCert($certsDir . '/panel.example.test', 'panel.example.test', ['panel.example.test', 'www.panel.example.test']);
$makeCert($certsDir . '/brain.example.test', 'brain.example.test', ['brain.example.test']);
$makeCert($certsDir . '/mail.example.test', 'mail.example.test', ['mail.example.test']);

// 3. Create fixture SQLite DB
$sqliteFile = $sqliteDir . '/brain.db';
if (class_exists(\SQLite3::class)) {
    $s3 = new \SQLite3($sqliteFile);
    $s3->exec('CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT)');
    $s3->exec('CREATE TABLE state (k TEXT PRIMARY KEY, v TEXT)');
    $s3->close();
} else {
    file_put_contents($sqliteFile, str_repeat('S', 4096));
}

// ── Test Tier 2 DiscoveryActionHandler ───────────────────────────────────────
$audit = new AuditLedger(null, $tmpDir . '/audit.jsonl');
$registry = new ActionRegistry($audit);
$mockRunner = new \Nexus\Panel\Broker\SafeProcessRunner(static function (array $argv): array {
    if ($argv === ['/usr/bin/fail2ban-client', 'status']) {
        return ['exit_code' => 0, 'stdout' => "Status\n|- Number of jail:\t2\n`- Jail list:\tpostfix, sshd\n", 'stderr' => ''];
    }
    if ($argv === ['/usr/bin/fail2ban-client', 'status', 'sshd']) {
        return ['exit_code' => 0, 'stdout' => "Status for the jail: sshd\n|- Currently failed: 1\n|- Total failed: 264\n|- Currently banned: 1\n|- Total banned: 36\n`- Banned IP list: 203.0.113.42\n", 'stderr' => ''];
    }
    if ($argv === ['/usr/bin/fail2ban-client', 'status', 'postfix']) {
        return ['exit_code' => 0, 'stdout' => "Status for the jail: postfix\n|- Currently failed: 0\n|- Total failed: 12\n|- Currently banned: 0\n|- Total banned: 1\n`- Banned IP list: \n", 'stderr' => ''];
    }
    return ['exit_code' => 1, 'stdout' => '', 'stderr' => 'unknown'];
});
$handler = new DiscoveryActionHandler([$certsDir], [$tmpDir . '/opt/*/data/*.db'], $mockRunner);
$handler->registerOn($registry);

$peer = ['pid' => getmypid(), 'uid' => 0, 'gid' => 0];
$opRes = $registry->dispatch([
    'jsonrpc' => '2.0', 'id' => 'op1', 'method' => 'discover_host_inventory',
    'params' => ['include_certs' => true, 'include_databases' => true],
    'meta' => ['actor' => 'usr_op', 'context_role' => 'operator'],
], $peer);
$assert('Tier 2 discover_host_inventory denies operator (-32003)', ($opRes['error']['code'] ?? 0) === -32003);

$badRes = $registry->dispatch([
    'jsonrpc' => '2.0', 'id' => 'bad1', 'method' => 'discover_host_inventory',
    'params' => ['evil_key' => 1],
    'meta' => ['actor' => 'usr_admin', 'context_role' => 'admin'],
], $peer);
$assert('Tier 2 discover_host_inventory rejects extra params (-32602)', ($badRes['error']['code'] ?? 0) === -32602);

$okRes = $registry->dispatch([
    'jsonrpc' => '2.0', 'id' => 'ok1', 'method' => 'discover_host_inventory',
    'params' => ['include_certs' => true, 'include_databases' => true],
    'meta' => ['actor' => 'usr_admin', 'context_role' => 'admin'],
], $peer);
$okJson = (string)json_encode($okRes);
$assert('Tier 2 discover_host_inventory succeeds for admin', isset($okRes['result']['certificates'], $okRes['result']['databases']));
$assert('Tier 2 returns 3 parsed public TLS certs', count($okRes['result']['certificates'] ?? []) === 3);
$assert('Tier 2 NEVER leaks privkey.pem contents', !str_contains($okJson, $privSecretMarker) && !str_contains($okJson, 'PRIVATE KEY'));
$assert('Tier 2 discovers SQLite brain.db', count($okRes['result']['databases'] ?? []) === 1 && ($okRes['result']['databases'][0]['name'] ?? '') === 'brain.db');
$assert('Tier 2 parses live Fail2Ban jails & banned IPs',
    ($okRes['result']['fail2ban']['active'] ?? false) === true
    && count($okRes['result']['fail2ban']['jails'] ?? []) === 2
    && ($okRes['result']['fail2ban']['jails'][1]['banned_ips'] ?? []) === ['203.0.113.42']
);

// ── Test Tier 0 HostInventoryService ─────────────────────────────────────────
$svc = new HostInventoryService(
    null,
    null,
    null,
    null,
    null,
    [$nginxDir],
    [$certsDir],
    [$tmpDir . '/opt/*/data/*.db'],
    [$cronDir]
);

$nonAdminBlocked = false;
try {
    $svc->buildInventory(['context_role' => 'operator', 'tenant_id' => 'global', 'can_access_admin_broker' => false]);
} catch (\RuntimeException) {
    $nonAdminBlocked = true;
}
$assert('HostInventoryService blocks non-admin context', $nonAdminBlocked);

$adminCtx = ['context_role' => 'admin', 'tenant_id' => 'global', 'can_access_admin_broker' => true];
$inv = $svc->buildInventory($adminCtx, 'usr_admin', 'trc_test');
$domsByFqdn = [];
foreach ($inv['domains'] as $d) {
    $domsByFqdn[$d['fqdn']] = $d;
}

$assert('Nginx parser discovers 4 FQDNs and ignores catch-all _', count($domsByFqdn) === 4 && !isset($domsByFqdn['_']), 'found=' . implode(',', array_keys($domsByFqdn)));
$assert('panel.example.test parsed as php_fpm with ports 80/443 and protected=true',
    ($domsByFqdn['panel.example.test']['mode'] ?? '') === 'php_fpm'
    && ($domsByFqdn['panel.example.test']['ports'] ?? []) === [80, 443]
    && ($domsByFqdn['panel.example.test']['protected'] ?? false) === true
    && ($domsByFqdn['panel.example.test']['tls']['expiry_status'] ?? '') === 'valid'
);
$assert('www.panel.example.test matched SAN cert from panel.example.test', ($domsByFqdn['www.panel.example.test']['tls']['days_remaining'] ?? -1) >= 80);
$assert('brain.example.test parsed as reverse_proxy to 127.0.0.1:8080',
    ($domsByFqdn['brain.example.test']['mode'] ?? '') === 'reverse_proxy'
    && ($domsByFqdn['brain.example.test']['upstream'] ?? '') === 'http://127.0.0.1:8080'
);
$assert('mail.example.test parsed as acme with matched Let\'s Encrypt cert',
    ($domsByFqdn['mail.example.test']['mode'] ?? '') === 'acme'
    && ($domsByFqdn['mail.example.test']['tls']['expiry_status'] ?? '') === 'valid'
);
$prevReservedDom === false ? putenv('DBPANEL_RESERVED_DOMAINS') : putenv('DBPANEL_RESERVED_DOMAINS=' . $prevReservedDom);
$assert('HostInventoryService output NEVER leaks private keys', !str_contains((string)json_encode($inv), $privSecretMarker));

// ── Test DiscoveryController RBAC & Uniform API Envelope ─────────────────────
$jwtSvc = new PanelJwtService('test_secret_key_for_discovery_suite_1234567890');
$adminJwt = $jwtSvc->issue(['id' => 'usr_admin', 'email' => 'admin@example.test'], ['context_role' => 'admin', 'tenant_id' => 'global', 'tier_max' => 2], 900, true)['token'];
$opJwt = $jwtSvc->issue(['id' => 'usr_op', 'email' => 'op@example.test'], ['context_role' => 'operator', 'tenant_id' => 'global', 'tier_max' => 1], 900, true)['token'];
$userJwt = $jwtSvc->issue(['id' => 'usr_u1', 'email' => 'u1@example.test'], ['context_role' => 'user', 'tenant_id' => 'acme_web', 'tier_max' => 0], 900, true)['token'];

$authMock = new class () extends Auth {
    public function __construct() {}
    public function user(Request $request): ?array { return null; }
};
$ctxMock = new class () extends ContextManager {
    public function __construct() {}
    public function resolveActiveContext(array $user, ?\Nexus\Security\Session $session = null, ?array $jwtClaims = null): ?array {
        $role = (string)($jwtClaims['ctx_role'] ?? 'user');
        return [
            'context_role' => $role,
            'tenant_id' => (string)($jwtClaims['tenant_id'] ?? 'global'),
            'tier_max' => $role === 'admin' ? 2 : ($role === 'operator' ? 1 : 0),
            'can_access_admin_broker' => $role === 'admin',
        ];
    }
    public function listAvailableContexts(array $user): array {
        return [['context_role' => 'admin', 'tenant_id' => 'global', 'tier_max' => 2, 'can_access_admin_broker' => true]];
    }
};

$ctrl = new DiscoveryController($authMock, $svc, $ctxMock, $jwtSvc);
$rUnauth = $ctrl->index(new Request('GET', '/api/v1/panel/discovery'));
$assert('GET /api/v1/panel/discovery returns 401 when unauthenticated', $rUnauth->getStatusCode() === 401);

$rOp = $ctrl->index(new Request('GET', '/api/v1/panel/discovery', ['Authorization' => 'Bearer ' . $opJwt]));
$assert('GET /api/v1/panel/discovery returns 403 for operator', $rOp->getStatusCode() === 403);

$rUser = $ctrl->index(new Request('GET', '/api/v1/panel/discovery', ['Authorization' => 'Bearer ' . $userJwt]));
$assert('GET /api/v1/panel/discovery returns 403 for tenant user', $rUser->getStatusCode() === 403);

$rAdm = $ctrl->index(new Request('GET', '/api/v1/panel/discovery', ['Authorization' => 'Bearer ' . $adminJwt]));
$admBody = json_decode($rAdm->getBody(), true);
$assert('GET /api/v1/panel/discovery returns 200 Uniform Envelope for admin',
    $rAdm->getStatusCode() === 200
    && isset($admBody['data']['domains'], $admBody['data']['databases'], $admBody['meta']['trace_id'], $admBody['meta']['timestamp'], $admBody['message'])
);

// ── Test PanelController::index() & search() rendering ───────────────────────
$roleMock = new class () extends RoleManager {
    public function __construct() {}
    public function userHasPermission(array $user, string $permission): bool { return true; }
};
$panelDb = new PanelDatabase(['driver' => 'mongodb', 'database' => 'dbpanel', 'host' => '127.0.0.1', 'port' => 27017]);
$checker = new class ($baseDir, $panelDb) extends PanelEnvironmentChecker {
    public function runChecks(bool $checkDb = true, bool $checkBroker = false): array {
        return ['ok' => true, 'checks' => []];
    }
};
$view = new View($baseDir . '/resources/views');

$authAdmin = new class () extends Auth {
    public function __construct() {}
    public function user(Request $request): ?array { return ['id' => 'usr_admin', 'email' => 'admin@example.test']; }
};
$ctxAdmin = new class () extends ContextManager {
    public function __construct() {}
    public function resolveActiveContext(array $user, ?\Nexus\Security\Session $session = null, ?array $jwtClaims = null): ?array {
        return ['context_role' => 'admin', 'tenant_id' => 'global', 'tier_max' => 2, 'can_access_admin_broker' => true];
    }
    public function listAvailableContexts(array $user): array {
        return [['context_role' => 'admin', 'tenant_id' => 'global', 'tier_max' => 2, 'can_access_admin_broker' => true]];
    }
};

$panelCtrlAdmin = new PanelController(
    $authAdmin, $roleMock, $panelDb, $checker, ['version' => '1.0.0'],
    null, null, $ctxAdmin, $jwtSvc, null, null, null, $view,
    null, null, null, null, null, null, null, null, null, null, null, null,
    null, null, null, null, null, null, null, $svc
);
$htmlAdmin = $panelCtrlAdmin->index(new Request('GET', '/panel'))->getBody();
$assert('Admin /panel renders live host domains card & panel.example.test / brain.example.test',
    str_contains($htmlAdmin, 'dbpHostDomainsCard')
    && str_contains($htmlAdmin, 'panel.example.test')
    && str_contains($htmlAdmin, 'brain.example.test')
    && str_contains($htmlAdmin, 'CONTROL PLANE · PROTECTED')
);
$assert('Admin /panel renders live server databases card & brain.db',
    str_contains($htmlAdmin, 'dbpHostDatabasesCard')
    && str_contains($htmlAdmin, 'brain.db')
    && str_contains($htmlAdmin, 'PROTECTED · READ-ONLY')
);
$assert('Admin /panel SSL table (#dbpSslTable) displays discovered Let\'s Encrypt certs',
    str_contains($htmlAdmin, 'HOST · PROTECTED')
    && str_contains($htmlAdmin, 'SAN: panel.example.test, www.panel.example.test')
    && str_contains($htmlAdmin, '3 certs')
);
$assert('Admin /panel renders live Mail, Apps/Cron cards',
    str_contains($htmlAdmin, 'dbpHostMailCard')
    && str_contains($htmlAdmin, 'dbpHostAppsCard')
    && str_contains($htmlAdmin, 'bin/nexus schedule:run')
);
$assert('Rendered HTML has zero inline JS event handlers', preg_match('/\bon(?:click|change|submit|load|error)\s*=/i', $htmlAdmin) !== 1);

$searchAdmin = json_decode($panelCtrlAdmin->search(new Request('GET', '/api/v1/panel/search', ['q' => 'brain']))->getBody(), true);
$searchTypes = array_column($searchAdmin['data']['items'] ?? [], 'type');
$assert('Cmd+K search indexes discovered host_domain & host_database for admin',
    in_array('host_domain', $searchTypes, true) && in_array('host_database', $searchTypes, true)
);

// Tenant user must NEVER see host discovery cards or Cmd+K host items
$ctxTenant = new class () extends ContextManager {
    public function __construct() {}
    public function resolveActiveContext(array $user, ?\Nexus\Security\Session $session = null, ?array $jwtClaims = null): ?array {
        return ['context_role' => 'user', 'tenant_id' => 'acme_web', 'tier_max' => 0, 'can_access_admin_broker' => false];
    }
    public function listAvailableContexts(array $user): array {
        return [['context_role' => 'user', 'tenant_id' => 'acme_web', 'tier_max' => 0, 'can_access_admin_broker' => false]];
    }
};
$panelCtrlUser = new PanelController(
    $authAdmin, $roleMock, $panelDb, $checker, ['version' => '1.0.0'],
    null, null, $ctxTenant, $jwtSvc, null, null, null, $view,
    null, null, null, null, null, null, null, null, null, null, null, null,
    null, null, null, null, null, null, null, $svc
);
$htmlUser = $panelCtrlUser->index(new Request('GET', '/panel'))->getBody();
$assert('Tenant /panel omits live host discovery cards completely',
    !str_contains($htmlUser, 'dbpHostDomainsCard')
    && !str_contains($htmlUser, 'dbpHostDatabasesCard')
    && !str_contains($htmlUser, 'dbpHostMailCard')
    && !str_contains($htmlUser, 'dbpHostAppsCard')
    && !str_contains($htmlUser, 'dbpHostFail2BanTable')
    && !str_contains($htmlUser, 'HOST · PROTECTED')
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
