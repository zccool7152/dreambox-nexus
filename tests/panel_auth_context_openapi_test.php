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

echo "\n\033[1;36mDBPanel OpenAPI 3.0.3, JWT, TOTP 2FA & Unified Context Test Suite (DBPANEL-9)\033[0m\n\n";

// 1. OpenAPI 3.0.3 contract checks
$yaml = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert('docs/openapi.yaml declares OpenAPI 3.0.3', str_starts_with(ltrim($yaml), 'openapi: 3.0.3'));
foreach (['BearerAuth', 'SessionCookie', 'CsrfToken', 'MetaEnvelope', 'StandardSuccessResponse', 'StandardErrorResponse', 'PanelContext', 'PanelAuditEntry', 'PanelSecretPublic', 'PanelJwtResponse'] as $token) {
    $assert("OpenAPI includes {$token}", str_contains($yaml, $token));
}
$requiredPaths = [
    '/api/v1/panel/health:',
    '/api/v1/panel/auth/jwt:',
    '/api/v1/panel/contexts:',
    '/api/v1/panel/contexts/switch:',
    '/api/v1/panel/contexts/grant:',
    '/api/v1/panel/audit:',
    '/api/v1/panel/secrets:',
    '/api/v1/panel/tenants:',
    '/api/v1/panel/tenants/{id}/quota:',
    '/api/v1/panel/telemetry:',
    '/api/v1/edge/cloudflare/tunnels:',
    '/api/v1/edge/cloudflare/tunnels/{id}/routes:',
    '/api/v1/edge/cloudflare/dns/sync:',
    '/api/v1/edge/cloudflare/pools/scale:',
];
foreach ($requiredPaths as $p) {
    $assert("OpenAPI defines path {$p}", str_contains($yaml, "  {$p}"));
}

// 2. PanelJwtService (HS256)
$masterKey = 'base64:' . base64_encode(random_bytes(32));
$jwtSvc = new \Nexus\Panel\PanelJwtService($masterKey);
$issued = $jwtSvc->issue(
    ['id' => 'usr_admin_tim', 'roles' => ['SuperAdmin']],
    ['context_role' => 'admin', 'tenant_id' => 'global', 'tier_max' => 2],
    900,
    true
);
$claims = $jwtSvc->verify($issued['token']);
$assert('PanelJwtService issues and verifies HS256 JWT', is_array($claims) && $claims['sub'] === 'usr_admin_tim' && $claims['ctx_role'] === 'admin' && $claims['mfa_verified'] === true);

$parts = explode('.', $issued['token']);
$noneHeader = \Nexus\Panel\PanelJwtService::base64UrlEncode('{"alg":"none","typ":"JWT"}');
$assert('PanelJwtService rejects alg:none token', $jwtSvc->verify("{$noneHeader}.{$parts[1]}.{$parts[2]}") === null);
$assert('PanelJwtService rejects tampered signature', $jwtSvc->verify("{$parts[0]}.{$parts[1]}.AAAA") === null);
$expired = $jwtSvc->issue(['id' => 'usr_admin_tim', 'roles' => ['SuperAdmin']], ['context_role' => 'admin', 'tenant_id' => 'global', 'tier_max' => 2], 60, false, time() - 120);
$assert('PanelJwtService rejects expired JWT', $jwtSvc->verify($expired['token']) === null);

// 3. ContextManager (unified admin/operator/user + isolation + audit)
$tmpDir = sys_get_temp_dir() . '/dbpanel_d9_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$audit = new \Nexus\Panel\AuditLedger(null, $tmpDir . '/audit.jsonl');
$vault = new \Nexus\Panel\SecretsVault(null, $masterKey, $audit, $tmpDir . '/vault.json');
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');

$adminUser = ['id' => 'usr_admin', 'roles' => ['SuperAdmin'], 'guard' => 'session'];
$devUser = ['id' => 'usr_dev', 'roles' => ['Developer'], 'guard' => 'session'];
$memberUser = ['id' => 'usr_tenant_a', 'roles' => ['Member'], 'guard' => 'session'];

$adminCtxs = $ctxMgr->listAvailableContexts($adminUser);
$assert('SuperAdmin receives implicit admin and operator contexts', count($adminCtxs) >= 2 && $adminCtxs[0]['context_role'] === 'admin');

$ctxMgr->grantContext('usr_tenant_a', 'tnt_alpha', 'user', 'usr_admin', 'trc_g1');
$tenantCtxs = $ctxMgr->listAvailableContexts($memberUser);
$assert('Granted tenant user receives scoped user context', count($tenantCtxs) === 1 && $tenantCtxs[0]['tenant_id'] === 'tnt_alpha' && $tenantCtxs[0]['can_access_admin_broker'] === false);

$escalationBlocked = false;
try {
    $ctxMgr->switchContext($memberUser, 'admin', 'global', null, 'trc_esc');
} catch (\RuntimeException $e) {
    $escalationBlocked = ($e->getCode() === 403);
}
$assert('ContextManager blocks unauthorized escalation to admin (403)', $escalationBlocked);

$crossTenantBlocked = false;
try {
    $ctxMgr->assertTenantAccess($tenantCtxs[0], 'tnt_bravo', 'usr_tenant_a', 'trc_ct');
} catch (\RuntimeException $e) {
    $crossTenantBlocked = ($e->getCode() === 403);
}
$assert('ContextManager blocks cross-tenant access (403)', $crossTenantBlocked);

$devCtx = $ctxMgr->resolveActiveContext($devUser);
$opAdminBlocked = false;
try {
    $ctxMgr->assertAdminOnly($devCtx ?? [], 'usr_dev', 'trc_op');
} catch (\RuntimeException $e) {
    $opAdminBlocked = ($e->getCode() === 403);
}
$assert('ContextManager blocks operator from Tier 2 admin-only actions (403)', $opAdminBlocked);

// 4. PanelController (Session+CSRF, TOTP 2FA, HS256 JWT, Secrets, Audit)
$csrfKey = 'base64:' . base64_encode(random_bytes(32));
$csrf = new \Nexus\Security\Csrf($csrfKey);
$session = new class extends \Nexus\Security\Session {
    /** @var array<string, mixed> */
    private array $mem = [];
    public function __construct() { parent::__construct(null); }
    public function getId(): string { return 'sess_d9_test'; }
    public function get(string $key, mixed $default = null): mixed { return $this->mem[$key] ?? $default; }
    public function set(string $key, mixed $value): void { $this->mem[$key] = $value; }
};
$validCsrf = $csrf->generateToken('sess_d9_test');

$mfa = new \Nexus\Auth\Mfa();
$totpSecret = $mfa->generateSecret();
$validTotp = $mfa->getOtp($totpSecret);

$mfaAdminUser = [
    'id' => 'usr_admin',
    'roles' => ['SuperAdmin'],
    'guard' => 'session',
    'totp_enabled' => true,
    'totp_secret' => $totpSecret,
];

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
        public function user(\Nexus\Core\Request $request): ?array
        {
            return $this->fakeUser;
        }
    };
};

$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$panelCfg = ['enabled' => true, 'version' => '0.1.0-alpha', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock'];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);

$ctrlMfa = new \Nexus\Panel\PanelController($makeAuth($mfaAdminUser), new \Nexus\Auth\Rbac\RoleManager(null), $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, $jwtSvc, $audit, $vault, $mfa);

// Missing CSRF on session mutation -> 419
$reqNoCsrf = new \Nexus\Core\Request('POST', '/api/v1/panel/auth/jwt', [], [], ['totp_code' => $validTotp]);
$assert('Session POST without X-CSRF-Token returns 419', $ctrlMfa->issueJwt($reqNoCsrf)->getStatusCode() === 419);

// Wrong TOTP -> 403
$reqBadTotp = new \Nexus\Core\Request('POST', '/api/v1/panel/auth/jwt', ['X-CSRF-Token' => $validCsrf], [], ['totp_code' => '000000']);
$assert('POST /api/v1/panel/auth/jwt rejects invalid TOTP code (403)', $ctrlMfa->issueJwt($reqBadTotp)->getStatusCode() === 403);

// Valid CSRF + valid TOTP -> 200 JWT
$reqGoodJwt = new \Nexus\Core\Request('POST', '/api/v1/panel/auth/jwt', ['X-CSRF-Token' => $validCsrf], [], ['totp_code' => $validTotp, 'context_role' => 'admin', 'tenant_id' => 'global']);
$resJwt = $ctrlMfa->issueJwt($reqGoodJwt);
$jwtBody = json_decode($resJwt->getBody(), true);
$mintedJwt = (string)($jwtBody['data']['token'] ?? '');
$assert('POST /api/v1/panel/auth/jwt succeeds with valid CSRF + TOTP (200)', $resJwt->getStatusCode() === 200 && $mintedJwt !== '');

// Authenticate GET /api/v1/panel/contexts using ONLY the minted HS256 JWT (auth returns null!)
$ctrlAnonWithJwt = new \Nexus\Panel\PanelController($makeAuth(null), new \Nexus\Auth\Rbac\RoleManager(null), $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, $jwtSvc, $audit, $vault, $mfa);
$reqJwtCtx = new \Nexus\Core\Request('GET', '/api/v1/panel/contexts', ['Authorization' => 'Bearer ' . $mintedJwt]);
$resJwtCtx = $ctrlAnonWithJwt->listContexts($reqJwtCtx);
$ctxBody = json_decode($resJwtCtx->getBody(), true);
$assert('Minted HS256 JWT authenticates GET /api/v1/panel/contexts (200)', $resJwtCtx->getStatusCode() === 200 && ($ctxBody['data']['active_context']['context_role'] ?? '') === 'admin');

// Store secret: Global API key rejected (422), scoped token succeeds (201, metadata only)
$reqBadSecret = new \Nexus\Core\Request('POST', '/api/v1/panel/secrets', ['Authorization' => 'Bearer ' . $mintedJwt], [], [
    'tenant_id' => 'global',
    'provider' => 'cloudflare',
    'name' => 'bad',
    'scope' => 'global_api_key',
    'value' => 'nope',
]);
$assert('POST /api/v1/panel/secrets rejects global_api_key (422)', $ctrlAnonWithJwt->storeSecret($reqBadSecret)->getStatusCode() === 422);

$reqGoodSecret = new \Nexus\Core\Request('POST', '/api/v1/panel/secrets', ['Authorization' => 'Bearer ' . $mintedJwt], [], [
    'tenant_id' => 'global',
    'provider' => 'cloudflare',
    'name' => 'edge_tunnel_token',
    'scope' => 'account:tunnel:edit',
    'value' => 'cf_test_scoped_value_12345',
]);
$resSec = $ctrlAnonWithJwt->storeSecret($reqGoodSecret);
$secBody = json_decode($resSec->getBody(), true);
$assert('POST /api/v1/panel/secrets stores scoped token returning metadata only (201)', $resSec->getStatusCode() === 201 && !isset($secBody['data']['secret']['ciphertext']) && !isset($secBody['data']['secret']['value']));

// Audit endpoint returns intact chain
$reqAudit = new \Nexus\Core\Request('GET', '/api/v1/panel/audit', ['Authorization' => 'Bearer ' . $mintedJwt]);
$resAudit = $ctrlAnonWithJwt->listAudit($reqAudit);
$audBody = json_decode($resAudit->getBody(), true);
$assert('GET /api/v1/panel/audit returns intact hash chain', $resAudit->getStatusCode() === 200 && ($audBody['data']['chain']['valid'] ?? false) === true && count((array)($audBody['data']['entries'] ?? [])) >= 5);

// Cleanup
@unlink($tmpDir . '/audit.jsonl');
@unlink($tmpDir . '/vault.json');
@unlink($tmpDir . '/contexts.json');
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
