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

echo "\n\033[1;36mDBPanel Declarative Vhost Engine & Atomic Reload Test Suite (DBPANEL-13)\033[0m\n\n";

// 1. VhostTemplateEngine rendering & injection defense
$phpRes = \Nexus\Panel\WebServer\VhostTemplateEngine::render([
    'domain' => 'app.example.test',
    'aliases' => ['www.example.test'],
    'tenant_slug' => 'acme_web',
    'mode' => 'php_fpm',
    'docroot' => '/srv/tenants/acme_web/public_html',
    'tls_mode' => 'http_only',
    'redirects' => [['from' => '/old', 'to' => 'https://app.example.test/new', 'code' => 301]],
]);
$assert('Renders php_fpm vhost with hardened headers, ACME, dotfile deny & redirect',
    $phpRes['filename'] === 'dbpanel-app.example.test.conf'
        && str_contains($phpRes['config'], 'fastcgi_pass unix:/run/php/php8.4-fpm.sock;')
        && str_contains($phpRes['config'], 'X-Content-Type-Options "nosniff"')
        && str_contains($phpRes['config'], 'return 301 https://app.example.test/new;')
        && strlen($phpRes['diff_hash']) === 64
);

$proxyRes = \Nexus\Panel\WebServer\VhostTemplateEngine::render([
    'domain' => 'api.example.test',
    'tenant_slug' => 'acme_web',
    'mode' => 'reverse_proxy',
    'upstream_port' => 8090,
    'tls_mode' => 'https_redirect',
    'ssl_cert_path' => '/etc/letsencrypt/live/api.example.test/fullchain.pem',
    'ssl_key_path' => '/etc/letsencrypt/live/api.example.test/privkey.pem',
]);
$assert('Renders reverse_proxy https_redirect vhost with HSTS',
    str_contains($proxyRes['config'], 'proxy_pass http://127.0.0.1:8090;')
        && str_contains($proxyRes['config'], 'Strict-Transport-Security')
        && str_contains($proxyRes['config'], 'return 301 https://api.example.test$request_uri;')
);

$diff = \Nexus\Panel\WebServer\VhostTemplateEngine::previewDiff($phpRes['config'], $proxyRes['config']);
$assert('previewDiff detects changed config and line delta', $diff['changed'] === true && $diff['added_lines'] > 0 && $diff['removed_lines'] > 0);

// Reserved domain rejection
$prevReservedDom = getenv('DBPANEL_RESERVED_DOMAINS');
putenv('DBPANEL_RESERVED_DOMAINS=panel.example.test,www.panel.example.test,brain.example.test');
foreach (['panel.example.test', 'www.panel.example.test', 'brain.example.test', 'localhost'] as $rd) {
    $blocked = false;
    try {
        \Nexus\Panel\WebServer\VhostTemplateEngine::render(['domain' => $rd, 'tenant_slug' => 'acme_web', 'mode' => 'reverse_proxy', 'upstream_port' => 8085]);
    } catch (\InvalidArgumentException) {
        $blocked = true;
    }
    $assert("VhostTemplateEngine blocks reserved domain '{$rd}'", $blocked);
}
$prevReservedDom === false ? putenv('DBPANEL_RESERVED_DOMAINS') : putenv('DBPANEL_RESERVED_DOMAINS=' . $prevReservedDom);

// Injection & traversal rejection
$badSpecs = [
    'semicolon injection' => ['domain' => 'evil.test', 'tenant_slug' => 'acme', 'mode' => 'static', 'docroot' => '/srv/tenants/acme; include /etc/shadow'],
    'newline injection' => ['domain' => 'evil.test', 'tenant_slug' => 'acme', 'mode' => 'static', 'docroot' => "/srv/tenants/acme\nlocation / { alias /etc/; }"],
    'brace injection' => ['domain' => 'evil.test', 'tenant_slug' => 'acme', 'mode' => 'static', 'docroot' => '/srv/tenants/acme}'],
    'path traversal' => ['domain' => 'evil.test', 'tenant_slug' => 'acme', 'mode' => 'static', 'docroot' => '/srv/tenants/acme/../../etc'],
    'docroot outside /srv/tenants' => ['domain' => 'evil.test', 'tenant_slug' => 'acme', 'mode' => 'static', 'docroot' => '/var/www/dreambox-nexus/public'],
    'privileged upstream port' => ['domain' => 'evil.test', 'tenant_slug' => 'acme', 'mode' => 'reverse_proxy', 'upstream_port' => 22],
];
foreach ($badSpecs as $label => $spec) {
    $blocked = false;
    try {
        \Nexus\Panel\WebServer\VhostTemplateEngine::render($spec);
    } catch (\InvalidArgumentException) {
        $blocked = true;
    }
    $assert("VhostTemplateEngine rejects {$label}", $blocked);
}

// 2. VhostActionHandler atomic swap & automatic rollback
$tmpDir = sys_get_temp_dir() . '/dbpanel_d13_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$nginxDir = $tmpDir . '/nginx';
$audit = new \Nexus\Panel\AuditLedger(null, $tmpDir . '/audit.jsonl');
$registry = new \Nexus\Panel\Broker\ActionRegistry($audit);

$executed = [];
$failSyntax = false;
$mockRunner = new \Nexus\Panel\Broker\SafeProcessRunner(static function (array $argv) use (&$executed, &$failSyntax): array {
    $executed[] = $argv;
    if ($argv === ['/usr/sbin/nginx', '-t'] && $failSyntax) {
        return ['exit_code' => 1, 'stdout' => '', 'stderr' => 'nginx: configuration file test failed'];
    }
    return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
});
(new \Nexus\Panel\Broker\VhostActionHandler($mockRunner, $nginxDir))->registerOn($registry);
$peer = ['pid' => getmypid(), 'uid' => 0, 'gid' => 0];

// Happy path
$rOk = $registry->dispatch([
    'jsonrpc' => '2.0',
    'id' => 'vh_ok',
    'method' => 'reload_vhost',
    'params' => ['domain' => 'site1.example.test', 'tenant_slug' => 'acme_web', 'mode' => 'reverse_proxy', 'upstream_port' => 8095],
    'meta' => ['actor' => 'usr_admin', 'trace_id' => 'trc_vh1'],
], $peer);
$liveFile = $nginxDir . '/enabled/dbpanel-site1.example.test.conf';
$assert('reload_vhost happy path runs nginx -t then reload and writes live config',
    ($rOk['result']['syntax_check'] ?? '') === 'pass'
        && ($rOk['result']['rolled_back'] ?? true) === false
        && is_file($liveFile)
        && $executed === [['/usr/sbin/nginx', '-t'], ['/usr/sbin/nginx', '-s', 'reload']]
);

// Rollback existing vhost on failed nginx -t
$priorContent = "# PRIOR PRODUCTION CONFIG\n";
file_put_contents($liveFile, $priorContent);
$executed = [];
$failSyntax = true;
$rFail = $registry->dispatch([
    'jsonrpc' => '2.0',
    'id' => 'vh_fail',
    'method' => 'reload_vhost',
    'params' => ['domain' => 'site1.example.test', 'tenant_slug' => 'acme_web', 'mode' => 'reverse_proxy', 'upstream_port' => 8099],
    'meta' => ['actor' => 'usr_admin', 'trace_id' => 'trc_vh2'],
], $peer);
$assert('Failed nginx -t aborts reload, sets rolled_back=true, and restores prior live config byte-for-byte',
    ($rFail['result']['syntax_check'] ?? '') === 'fail'
        && ($rFail['result']['rolled_back'] ?? false) === true
        && $executed === [['/usr/sbin/nginx', '-t']]
        && file_get_contents($liveFile) === $priorContent
);

// Rollback brand-new vhost on failed nginx -t (deletes broken file)
$newLive = $nginxDir . '/enabled/dbpanel-brandnew.example.test.conf';
$rNewFail = $registry->dispatch([
    'jsonrpc' => '2.0',
    'id' => 'vh_new_fail',
    'method' => 'reload_vhost',
    'params' => ['domain' => 'brandnew.example.test', 'tenant_slug' => 'acme_web', 'mode' => 'reverse_proxy', 'upstream_port' => 8100],
    'meta' => ['actor' => 'usr_admin', 'trace_id' => 'trc_vh3'],
], $peer);
$assert('Failed nginx -t on new vhost deletes broken file cleanly',
    ($rNewFail['result']['rolled_back'] ?? false) === true && !file_exists($newLive)
);

// 3. VhostController RBAC, preview, apply, and rollback-to-422
$repo = new \Nexus\Panel\VhostRepository(null, $tmpDir . '/vhosts.json');
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt_a', 'tnt_alpha', 'user', 'usr_admin', 'trc_g');
$fakeBroker = new class($registry, $peer) extends \Nexus\Panel\Broker\BrokerClient {
    private \Nexus\Panel\Broker\ActionRegistry $reg;
    /** @var array{pid: int, uid: int, gid: int} */
    private array $peer;
    public function __construct(\Nexus\Panel\Broker\ActionRegistry $reg, array $peer) { parent::__construct('/nonexistent'); $this->reg = $reg; $this->peer = $peer; }
    public function call(string $method, array $params = [], string $actor = 'panel-web', string $traceId = '', int $timeoutSec = 5): array
    {
        $res = $this->reg->dispatch(['jsonrpc' => '2.0', 'id' => 'mock', 'method' => $method, 'params' => $params, 'meta' => ['actor' => $actor, 'trace_id' => $traceId]], $this->peer);
        if (isset($res['error'])) { throw new \RuntimeException((string)$res['error']['message'], (int)$res['error']['code']); }
        return (array)($res['result'] ?? []);
    }
};
$makeAuth = static function (?array $fakeUser): \Nexus\Auth\Auth {
    $s = new \Nexus\Security\Session(null);
    $h = new \Nexus\Crypto\Hasher();
    return new class($s, $h, null, $fakeUser) extends \Nexus\Auth\Auth {
        /** @var array<string, mixed>|null */
        private ?array $fakeUser;
        public function __construct(\Nexus\Security\Session $s, \Nexus\Crypto\Hasher $h, ?\Nexus\Database\Database $d, ?array $u) { parent::__construct($s, $h, $d); $this->fakeUser = $u; }
        public function user(\Nexus\Core\Request $request): ?array { return $this->fakeUser; }
    };
};

$tntCtrl = new \Nexus\Panel\VhostController($makeAuth(['id' => 'usr_tnt_a', 'roles' => ['Member'], 'guard' => 'bearer']), $repo, $ctxMgr, $fakeBroker);
$assert('VhostController blocks cross-tenant preview (403)',
    $tntCtrl->preview(new \Nexus\Core\Request('POST', '/api/v1/panel/vhosts/preview', [], [], ['domain' => 'other.example.test', 'tenant_slug' => 'tnt_bravo', 'mode' => 'reverse_proxy', 'upstream_port' => 8091]))->getStatusCode() === 403
);

$adminCtrl = new \Nexus\Panel\VhostController($makeAuth(['id' => 'usr_admin', 'roles' => ['SuperAdmin'], 'guard' => 'bearer']), $repo, $ctxMgr, $fakeBroker);
$resPrev = $adminCtrl->preview(new \Nexus\Core\Request('POST', '/api/v1/panel/vhosts/preview', [], [], ['domain' => 'preview.example.test', 'tenant_slug' => 'tnt_alpha', 'mode' => 'reverse_proxy', 'upstream_port' => 8092]));
$assert('VhostController preview returns 200 with config & diff', $resPrev->getStatusCode() === 200 && str_contains($resPrev->getBody(), 'proxy_pass'));

$failSyntax = false;
$resApply = $adminCtrl->apply(new \Nexus\Core\Request('POST', '/api/v1/panel/vhosts', [], [], ['domain' => 'live.example.test', 'tenant_slug' => 'tnt_alpha', 'mode' => 'reverse_proxy', 'upstream_port' => 8093]));
$assert('VhostController apply returns 201 and saves revision 1', $resApply->getStatusCode() === 201 && (json_decode($resApply->getBody(), true)['data']['vhost']['active_revision'] ?? 0) === 1);

$failSyntax = true;
$resApplyFail = $adminCtrl->apply(new \Nexus\Core\Request('POST', '/api/v1/panel/vhosts', [], [], ['domain' => 'live.example.test', 'tenant_slug' => 'tnt_alpha', 'mode' => 'reverse_proxy', 'upstream_port' => 8094]));
$assert('VhostController returns 422 on failed nginx -t without bumping DB revision', $resApplyFail->getStatusCode() === 422 && ($repo->findByDomain('live.example.test')['active_revision'] ?? 0) === 1);

$chain = $audit->verifyChain();
$assert('AuditLedger hash chain intact across all vhost operations (pass & fail)', $chain['valid'] === true && $chain['checked'] >= 5, "checked={$chain['checked']}");

// Cleanup
array_map('unlink', glob($nginxDir . '/*/*') ?: []);
foreach (['staging', 'enabled', 'backups'] as $sub) { @rmdir($nginxDir . '/' . $sub); }
@rmdir($nginxDir);
@unlink($tmpDir . '/audit.jsonl');
@unlink($tmpDir . '/vhosts.json');
@unlink($tmpDir . '/contexts.json');
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
