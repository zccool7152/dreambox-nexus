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

echo "\n\033[1;36mDBPanel AutoSSL, Manual SSL & Domains/Vhosts UI Test Suite (DBPANEL-14)\033[0m\n\n";

$tmpDir = sys_get_temp_dir() . '/dbpanel_d14_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$sslBase = $tmpDir . '/ssl';
$leLive = $tmpDir . '/le';
$vhostBase = $tmpDir . '/vhosts';
mkdir($sslBase, 0750, true);
mkdir($leLive, 0750, true);
mkdir($vhostBase, 0750, true);

// Generate two ephemeral RSA keypairs and a self-signed certificate for deterministic OpenSSL testing
$keyResA = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$keyResB = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$certPem = '';
$keyPemA = '';
$keyPemB = '';
openssl_pkey_export($keyResA, $keyPemA);
openssl_pkey_export($keyResB, $keyPemB);
$csr = openssl_csr_new(['commonName' => 'app.example.test', 'organizationName' => 'DBPanel Test'], $keyResA);
$x509 = openssl_csr_sign($csr, null, $keyResA, 365);
openssl_x509_export($x509, $certPem);

$certB64 = base64_encode($certPem);
$keyB64A = base64_encode($keyPemA);
$keyB64B = base64_encode($keyPemB);

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines domains and ssl endpoints',
    str_contains($openapi, '  /api/v1/panel/domains:')
        && str_contains($openapi, '  /api/v1/panel/domains/{id}:')
        && str_contains($openapi, '  /api/v1/panel/ssl:')
        && str_contains($openapi, '  /api/v1/panel/ssl/issue:')
);

// 2. SslActionHandler — manual valid cert/key/chain
$recordedArgv = [];
$runner = new \Nexus\Panel\Broker\SafeProcessRunner(static function (array $argv) use (&$recordedArgv): array {
    $recordedArgv[] = $argv;
    return ['exit_code' => 0, 'stdout' => 'ok', 'stderr' => ''];
});

$sslHandler = new \Nexus\Panel\Broker\SslActionHandler($runner, $sslBase, $leLive, '/var/www/certbot');
$manualRes = $sslHandler->issueSsl([
    'domain' => 'app.example.test',
    'tenant_slug' => 'acme_web',
    'mode' => 'manual',
    'cert_pem_b64' => $certB64,
    'chain_pem_b64' => $certB64,
    'key_pem_b64' => $keyB64A,
    'dry_run' => false,
]);

$certPath = $sslBase . '/app.example.test/fullchain.pem';
$keyPath = $sslBase . '/app.example.test/privkey.pem';
$assert(
    'Manual SSL writes fullchain.pem (0644) and privkey.pem (0600) with metadata',
    ($manualRes['syntax_check'] ?? '') === 'pass'
        && ($manualRes['exit_code'] ?? 1) === 0
        && is_file($certPath)
        && is_file($keyPath)
        && strlen((string)($manualRes['fingerprint_sha256'] ?? '')) === 64
        && (int)($manualRes['days_remaining'] ?? 0) > 300
        && (DIRECTORY_SEPARATOR === '\\' || ((fileperms($keyPath) & 0777) === 0600))
        && (DIRECTORY_SEPARATOR === '\\' || ((fileperms($certPath) & 0777) === 0644))
);
$assert('Manual SSL response never contains private key PEM', !str_contains((string)json_encode($manualRes), 'PRIVATE KEY'));

// 3. Reject mismatched key BEFORE writing
$mismatchThrew = false;
try {
    $sslHandler->issueSsl([
        'domain' => 'mismatch.example.test',
        'tenant_slug' => 'acme_web',
        'mode' => 'manual',
        'cert_pem_b64' => $certB64,
        'key_pem_b64' => $keyB64B,
    ]);
} catch (\InvalidArgumentException $e) {
    $mismatchThrew = str_contains($e->getMessage(), 'does not match');
}
$assert('Mismatched cert/key pair rejected before touching disk', $mismatchThrew && !is_dir($sslBase . '/mismatch.example.test'));

// 4. Reject expired cert deterministically via future clock
$futureHandler = new \Nexus\Panel\Broker\SslActionHandler($runner, $sslBase, $leLive, '/var/www/certbot', static fn (): int => time() + (400 * 86400));
$expiredThrew = false;
try {
    $futureHandler->issueSsl([
        'domain' => 'expired.example.test',
        'tenant_slug' => 'acme_web',
        'mode' => 'manual',
        'cert_pem_b64' => $certB64,
        'key_pem_b64' => $keyB64A,
    ]);
} catch (\InvalidArgumentException $e) {
    $expiredThrew = str_contains(strtolower($e->getMessage()), 'expired');
}
$assert('Expired certificate rejected before touching disk', $expiredThrew && !is_dir($sslBase . '/expired.example.test'));

// 5. Reject reserved control-plane domain & path traversal
$prevReservedDom = getenv('DBPANEL_RESERVED_DOMAINS');
putenv('DBPANEL_RESERVED_DOMAINS=control.example.test');
$reservedThrew = false;
try {
    $sslHandler->issueSsl(['domain' => 'control.example.test', 'tenant_slug' => 'acme_web', 'mode' => 'acme', 'email' => 'ops@example.test']);
} catch (\InvalidArgumentException) {
    $reservedThrew = true;
}
$prevReservedDom === false ? putenv('DBPANEL_RESERVED_DOMAINS') : putenv('DBPANEL_RESERVED_DOMAINS=' . $prevReservedDom);
$traversalThrew = false;
try {
    $sslHandler->issueSsl(['domain' => '../etc/passwd', 'tenant_slug' => 'acme_web', 'mode' => 'acme', 'email' => 'ops@example.test']);
} catch (\InvalidArgumentException) {
    $traversalThrew = true;
}
$assert('Reserved domain control.example.test and path traversal rejected', $reservedThrew && $traversalThrew);

// 6. ACME AutoSSL argv verification
$recordedArgv = [];
$acmeRes = $sslHandler->issueSsl([
    'domain' => 'acme.example.test',
    'tenant_slug' => 'acme_web',
    'mode' => 'acme',
    'email' => 'ops@example.test',
    'san_domains' => ['www.acme.example.test'],
    'force_renewal' => true,
]);
$argv0 = $recordedArgv[0] ?? [];
$assert(
    'ACME AutoSSL invokes allowlisted /usr/bin/certbot with webroot, SAN & force-renewal',
    ($acmeRes['syntax_check'] ?? '') === 'pass'
        && ($argv0[0] ?? '') === '/usr/bin/certbot'
        && in_array('--webroot', $argv0, true)
        && in_array('/var/www/certbot', $argv0, true)
        && in_array('--force-renewal', $argv0, true)
        && in_array('www.acme.example.test', $argv0, true)
);

// 7. ActionRegistry audit redaction check (zero key_pem_b64 leakage)
$auditFile = $tmpDir . '/audit.jsonl';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$registry = new \Nexus\Panel\Broker\ActionRegistry($audit);
$sslHandler->registerOn($registry);
(new \Nexus\Panel\Broker\VhostActionHandler($runner, $vhostBase))->registerOn($registry);

$rpcRes = $registry->dispatch([
    'jsonrpc' => '2.0',
    'id' => 1,
    'method' => 'issue_ssl',
    'params' => [
        'domain' => 'audit.example.test',
        'tenant_slug' => 'acme_web',
        'mode' => 'manual',
        'cert_pem_b64' => $certB64,
        'key_pem_b64' => $keyB64A,
    ],
    'meta' => ['actor' => 'usr_admin', 'trace_id' => 'tr_ssl_1'],
], ['pid' => 123, 'uid' => 33, 'gid' => 33]);
$rawAuditLog = (string)file_get_contents($auditFile);
$assert(
    'ActionRegistry dispatches issue_ssl and redacts private key from AuditLedger',
    isset($rpcRes['result']['syntax_check'])
        && $rpcRes['result']['syntax_check'] === 'pass'
        && !str_contains($rawAuditLog, substr($keyB64A, 20, 40))
        && !str_contains($rawAuditLog, 'PRIVATE KEY')
);

// 8. DomainSslController CRUD, tenant isolation, auto_reload_vhost & non-leakage
$domainRepo = new \Nexus\Panel\DomainRepository(null, $tmpDir . '/domains.json');
$sslRepo = new \Nexus\Panel\SslCertificateRepository(null, $tmpDir . '/ssl_certs.json');
$vhostRepo = new \Nexus\Panel\VhostRepository(null, $tmpDir . '/vhosts.json');
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt_a', 'acme_web', 'user', 'usr_admin', 'tr_g1');

$brokerStub = new class($registry) extends \Nexus\Panel\Broker\BrokerClient {
    private \Nexus\Panel\Broker\ActionRegistry $reg;
    public function __construct(\Nexus\Panel\Broker\ActionRegistry $reg)
    {
        parent::__construct('/nonexistent.sock');
        $this->reg = $reg;
    }
    public function call(string $method, array $params = [], string $actor = 'panel-web', string $traceId = '', int $timeoutSec = 5): array
    {
        $res = $this->reg->dispatch(
            ['jsonrpc' => '2.0', 'id' => 1, 'method' => $method, 'params' => $params, 'meta' => ['actor' => $actor, 'trace_id' => $traceId]],
            ['pid' => 1, 'uid' => 33, 'gid' => 33]
        );
        if (isset($res['error'])) {
            throw new \RuntimeException((string)($res['error']['message'] ?? 'error'), (int)($res['error']['code'] ?? -32000));
        }
        $result = (array)($res['result'] ?? []);
        if ($method === 'issue_ssl' && isset($result['domain'])) {
            // Return canonical production-prefixed paths so VhostTemplateEngine's strict prefix guard passes in unit test
            $d = (string)$result['domain'];
            $result['cert_path'] = '/etc/ssl/dbpanel/' . $d . '/fullchain.pem';
            $result['key_path'] = '/etc/ssl/dbpanel/' . $d . '/privkey.pem';
        }
        return $result;
    }
};

$makeAuth = static function (?array $fakeUser): \Nexus\Auth\Auth {
    $s = new \Nexus\Security\Session(null);
    $h = new \Nexus\Crypto\Hasher();
    return new class($s, $h, null, $fakeUser) extends \Nexus\Auth\Auth {
        /** @var array<string, mixed>|null */
        private ?array $fakeUser;
        public function __construct(\Nexus\Security\Session $s, \Nexus\Crypto\Hasher $h, ?\Nexus\Database\Database $d, ?array $u)
        {
            parent::__construct($s, $h, $d);
            $this->fakeUser = $u;
        }
        public function user(\Nexus\Core\Request $request): ?array { return $this->fakeUser; }
    };
};

$adminUser = ['id' => 'usr_admin', 'name' => 'Admin', 'roles' => ['SuperAdmin'], 'guard' => 'api'];
$tenantA = ['id' => 'usr_tnt_a', 'name' => 'TenantA', 'roles' => ['Member'], 'guard' => 'api'];

$ctrlAnon = new \Nexus\Panel\DomainSslController($makeAuth(null), $domainRepo, $sslRepo, $vhostRepo, $ctxMgr, $brokerStub, $audit);
$ctrlAdmin = new \Nexus\Panel\DomainSslController($makeAuth($adminUser), $domainRepo, $sslRepo, $vhostRepo, $ctxMgr, $brokerStub, $audit);
$ctrlTenantA = new \Nexus\Panel\DomainSslController($makeAuth($tenantA), $domainRepo, $sslRepo, $vhostRepo, $ctxMgr, $brokerStub, $audit);

$assert('GET /api/v1/panel/domains unauthenticated returns 401', $ctrlAnon->listDomains(new \Nexus\Core\Request('GET', '/api/v1/panel/domains'))->getStatusCode() === 401);

$resSaveDom = $ctrlAdmin->saveDomain(new \Nexus\Core\Request('POST', '/api/v1/panel/domains', [], [], [
    'fqdn' => 'app.example.test',
    'type' => 'primary',
    'tenant_id' => 'acme_web',
    'docroot' => '/srv/tenants/acme_web/public',
    'aliases' => ['www.app.example.test'],
    'redirects' => [['from' => '/legacy', 'to' => 'https://app.example.test/new', 'code' => 301]],
]));
$savedDomId = (string)(json_decode($resSaveDom->getBody(), true)['data']['domain']['id'] ?? '');
$assert('POST /api/v1/panel/domains creates primary domain with alias & redirect', $resSaveDom->getStatusCode() === 201 && $savedDomId !== '');

$resCross = $ctrlTenantA->saveDomain(new \Nexus\Core\Request('POST', '/api/v1/panel/domains', [], [], [
    'fqdn' => 'evil.example.test',
    'type' => 'addon',
    'tenant_id' => 'other_tenant',
]));
$assert('Cross-tenant POST /api/v1/panel/domains returns 403', $resCross->getStatusCode() === 403);

$prevReservedDom2 = getenv('DBPANEL_RESERVED_DOMAINS');
putenv('DBPANEL_RESERVED_DOMAINS=control.example.test');
$resReservedDom = $ctrlAdmin->saveDomain(new \Nexus\Core\Request('POST', '/api/v1/panel/domains', [], [], [
    'fqdn' => 'control.example.test',
    'type' => 'primary',
    'tenant_id' => 'acme_web',
]));
$prevReservedDom2 === false ? putenv('DBPANEL_RESERVED_DOMAINS') : putenv('DBPANEL_RESERVED_DOMAINS=' . $prevReservedDom2);
$assert('Reserved domain control.example.test returns 422', $resReservedDom->getStatusCode() === 422);

// Pre-seed vhost so auto_reload_vhost updates TLS
$vhSpec = \Nexus\Panel\WebServer\VhostTemplateEngine::render([
    'domain' => 'app.example.test',
    'tenant_slug' => 'acme_web',
    'mode' => 'static',
    'docroot' => '/srv/tenants/acme_web/public',
    'tls_mode' => 'http_only',
]);
$vhostRepo->upsertVhost($vhSpec['spec'], $vhSpec['config'], $vhSpec['diff_hash'], 'usr_admin');

$resIssue = $ctrlAdmin->issueSsl(new \Nexus\Core\Request('POST', '/api/v1/panel/ssl/issue', [], [], [
    'domain' => 'app.example.test',
    'tenant_slug' => 'acme_web',
    'mode' => 'manual',
    'cert_pem' => $certPem,
    'key_pem' => $keyPemA,
    'auto_reload_vhost' => true,
]));
$issueData = json_decode($resIssue->getBody(), true)['data'] ?? [];
$updatedVh = $vhostRepo->findByDomain('app.example.test');
$assert(
    'POST /api/v1/panel/ssl/issue installs manual SSL, auto-reloads vhost TLS, and leaks zero private keys',
    $resIssue->getStatusCode() === 201
        && ($issueData['vhost_reloaded'] ?? false) === true
        && ($updatedVh['spec']['tls_mode'] ?? '') === 'https_redirect'
        && !str_contains($resIssue->getBody(), 'PRIVATE KEY')
        && !str_contains($resIssue->getBody(), substr($keyB64A, 20, 40))
);

$resListSsl = $ctrlAdmin->listSsl(new \Nexus\Core\Request('GET', '/api/v1/panel/ssl'));
$assert(
    'GET /api/v1/panel/ssl returns certificate metadata with zero private keys',
    $resListSsl->getStatusCode() === 200
        && str_contains($resListSsl->getBody(), 'app.example.test')
        && !str_contains($resListSsl->getBody(), 'PRIVATE KEY')
);

// 9. UI Shell check: #sec-domains, forms, diff preview, CSP nonce, zero inline handlers, Cmd+K search
$vault = new \Nexus\Panel\SecretsVault(null, 'base64:' . base64_encode(random_bytes(32)), $audit, $tmpDir . '/vault.json');
$jwtSvc = new \Nexus\Panel\PanelJwtService('base64:' . base64_encode(random_bytes(32)));
$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d14_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$panelCfg = ['enabled' => true, 'version' => '0.2.0-alpha', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock', 'privilege_tiers' => []];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

$panelCtrl = new \Nexus\Panel\PanelController(
    $makeAuth($adminUser), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, $jwtSvc, $audit, $vault, null, $view, $domainRepo, $vhostRepo, $sslRepo
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders interactive Domains, Vhosts & SSL tab with diff preview & SSL form',
    str_contains($html, 'data-dbp-tab="domains"')
        && str_contains($html, 'id="sec-domains"')
        && str_contains($html, 'id="dbpDomainForm"')
        && str_contains($html, 'id="dbpVhostForm"')
        && str_contains($html, 'id="dbpVhostPreviewBtn"')
        && str_contains($html, 'id="dbpSslForm"')
        && str_contains($html, 'app.example.test')
);
$assert(
    'Rendered Domains/SSL UI has zero inline handlers and zero leaked private keys',
    !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
        && !str_contains($html, 'PRIVATE KEY')
        && !str_contains($html, substr($keyB64A, 20, 40))
);

$searchRes = $panelCtrl->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => 'app.example']));
$assert(
    'Cmd+K search indexes domains and vhosts scoped to context',
    $searchRes->getStatusCode() === 200 && str_contains($searchRes->getBody(), 'app.example.test')
);

$delRes = $ctrlAdmin->deleteDomain(new \Nexus\Core\Request('DELETE', '/api/v1/panel/domains/' . $savedDomId), $savedDomId);
$assert('DELETE /api/v1/panel/domains/{id} removes domain cleanly', $delRes->getStatusCode() === 200 && $domainRepo->findById($savedDomId) === null);

// Recursive temp cleanup
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmpDir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $file) {
    $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
}
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
