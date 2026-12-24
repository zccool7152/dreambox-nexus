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

echo "\n\033[1;36mDBPanel UI Shell, Context Switcher & Cmd+K Palette Test Suite (DBPANEL-10)\033[0m\n\n";

// 1. Static asset & nav checks
$assert('public/panel/index.php bridge exists', is_file($baseDir . '/public/panel/index.php'));
$assert('css/dbpanel.css exists', is_file($baseDir . '/css/dbpanel.css'));
$assert('js/dbpanel.js exists', is_file($baseDir . '/js/dbpanel.js'));
$wsNav = (string)file_get_contents($baseDir . '/resources/views/partials/workspace_nav.php');
$assert('workspace_nav.php includes /panel DBPanel link', str_contains($wsNav, "'/panel'") && str_contains($wsNav, "'DBPanel'"));
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert('docs/openapi.yaml defines /api/v1/panel/search', str_contains($openapi, '  /api/v1/panel/search:'));

// 2. Test harness
$tmpDir = sys_get_temp_dir() . '/dbpanel_d10_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$masterKey = 'base64:' . base64_encode(random_bytes(32));
$audit = new \Nexus\Panel\AuditLedger(null, $tmpDir . '/audit.jsonl');
$vault = new \Nexus\Panel\SecretsVault(null, $masterKey, $audit, $tmpDir . '/vault.json');
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$jwtSvc = new \Nexus\Panel\PanelJwtService($masterKey);
$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d10_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$panelCfg = [
    'enabled' => true,
    'version' => '0.1.0-alpha',
    'storage_path' => $tmpDir,
    'broker_socket' => $tmpDir . '/none.sock',
    'privilege_tiers' => [
        ['tier' => 0, 'name' => 'panel-web', 'execution_context' => 'non-root', 'responsibilities' => ['UI']],
    ],
];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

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

// Seed secrets and audit for search scoping verification
$secretValGlobal = 'cf_global_secret_must_never_leak_999';
$secretValTenantA = 'cf_tenant_a_secret_must_never_leak_111';
$vault->storeSecret(['tenant_id' => 'global', 'provider' => 'cloudflare', 'name' => 'global_edge_tok', 'scope' => 'zone:dns:read', 'value' => $secretValGlobal], 'usr_admin', 't1');
$vault->storeSecret(['tenant_id' => 'tnt_alpha', 'provider' => 'cloudflare', 'name' => 'alpha_tunnel_tok', 'scope' => 'account:tunnel:edit', 'value' => $secretValTenantA], 'usr_tenant_a', 't2');
$ctxMgr->grantContext('usr_tenant_a', 'tnt_alpha', 'user', 'usr_admin', 't3');

$adminUser = ['id' => 'usr_admin', 'name' => 'Admin', 'roles' => ['SuperAdmin'], 'guard' => 'session'];
$memberNoCtx = ['id' => 'usr_plain', 'name' => 'Plain', 'roles' => ['Member'], 'guard' => 'session'];
$tenantUser = ['id' => 'usr_tenant_a', 'name' => 'TenantA', 'roles' => ['Member'], 'guard' => 'session'];

$ctrlAnon = new \Nexus\Panel\PanelController($makeAuth(null), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, $jwtSvc, $audit, $vault, null, $view);
$res302 = $ctrlAnon->index(new \Nexus\Core\Request('GET', '/panel'));
$assert('GET /panel unauthenticated redirects 302 to login', $res302->getStatusCode() === 302 && str_contains((string)($res302->getHeaders()['Location'] ?? ''), '/auth/login/'));

$ctrlPlain = new \Nexus\Panel\PanelController($makeAuth($memberNoCtx), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, $jwtSvc, $audit, $vault, null, $view);
$assert('GET /panel unauthorized Member returns 403', $ctrlPlain->index(new \Nexus\Core\Request('GET', '/panel'))->getStatusCode() === 403);

$ctrlAdmin = new \Nexus\Panel\PanelController($makeAuth($adminUser), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, $jwtSvc, $audit, $vault, null, $view);
$resHtml = $ctrlAdmin->index(new \Nexus\Core\Request('GET', '/panel'));
$html = $resHtml->getBody();
$assert('GET /panel as SuperAdmin returns 200 HTML', $resHtml->getStatusCode() === 200 && str_contains($html, 'DBPanel Control Plane'));
$assert('Rendered HTML includes CSP nonce and assets', str_contains($html, 'nonce="') && str_contains($html, '/css/dbpanel.css') && str_contains($html, '/js/dbpanel.js'));
$assert('Rendered HTML includes Context Switcher, Cmd+K modal, Secrets & Audit sections',
    str_contains($html, 'id="dbpContextSelect"')
        && str_contains($html, 'id="dbpCmdKModal"')
        && str_contains($html, 'id="sec-secrets"')
        && str_contains($html, 'id="sec-audit"')
);
$assert('Rendered HTML has zero inline event handlers and zero leaked secrets',
    !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
        && !str_contains($html, $secretValGlobal)
        && !str_contains($html, $secretValTenantA)
);

// Search API scoping tests
$assert('GET /api/v1/panel/search unauthenticated returns 401', $ctrlAnon->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search'))->getStatusCode() === 401);

$resAdminSearch = $ctrlAdmin->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => '']));
$adminItems = (array)(json_decode($resAdminSearch->getBody(), true)['data']['items'] ?? []);
$adminIds = array_column($adminItems, 'id');
$assert('Admin Cmd+K search includes admin-only actions and global secret metadata',
    $resAdminSearch->getStatusCode() === 200
        && isset($resAdminSearch->getHeaders()['X-Trace-Id'])
        && in_array('grant_context', $adminIds, true)
        && in_array('tier2_broker', $adminIds, true)
        && !str_contains($resAdminSearch->getBody(), $secretValGlobal)
);

$ctrlTenant = new \Nexus\Panel\PanelController($makeAuth($tenantUser), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, $jwtSvc, $audit, $vault, null, $view);
$resTenantSearch = $ctrlTenant->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => '']));
$tenantItems = (array)(json_decode($resTenantSearch->getBody(), true)['data']['items'] ?? []);
$tenantIds = array_column($tenantItems, 'id');
$tenantTitles = implode(' ', array_column($tenantItems, 'title'));
$assert('Tenant Cmd+K search hides admin actions and cross-tenant secrets',
    $resTenantSearch->getStatusCode() === 200
        && !in_array('grant_context', $tenantIds, true)
        && !in_array('tier2_broker', $tenantIds, true)
        && str_contains($tenantTitles, 'alpha_tunnel_tok')
        && !str_contains($tenantTitles, 'global_edge_tok')
        && !str_contains($resTenantSearch->getBody(), $secretValTenantA)
);

// Cleanup
@unlink($tmpDir . '/audit.jsonl');
@unlink($tmpDir . '/vault.json');
@unlink($tmpDir . '/contexts.json');
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
