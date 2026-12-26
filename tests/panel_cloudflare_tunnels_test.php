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

echo "\n\033[1;36mDBPanel Cloudflare Tunnel Provisioning, Routing & Runner Test Suite (DBPANEL-16)\033[0m\n\n";

// 1. Systemd user-space cloudflared@.service checks
$unitPath = $baseDir . '/deploy/systemd/cloudflared@.service';
$unit = is_file($unitPath) ? (string)file_get_contents($unitPath) : '';
$assert(
    'deploy/systemd/cloudflared@.service is isolated, uses EnvironmentFile, and documents port 7844',
    $unit !== ''
        && str_contains($unit, 'EnvironmentFile=')
        && str_contains($unit, 'NoNewPrivileges=true')
        && str_contains($unit, '7844')
        && !str_contains($unit, '--token')
);

// 2. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines tunnel list, create, preflight, inspect, routes & delete',
    str_contains($openapi, '  /api/v1/edge/cloudflare/tunnels:')
        && str_contains($openapi, '  /api/v1/edge/cloudflare/tunnels/preflight:')
        && str_contains($openapi, '  /api/v1/edge/cloudflare/tunnels/{id}:')
        && str_contains($openapi, '  /api/v1/edge/cloudflare/tunnels/{id}/routes:')
);

// 3. Ingress route validation (valid + SSRF/reserved blocks)
$valid = \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelService::validateRoutes([
    ['hostname' => 'app.example.test', 'service' => 'http://127.0.0.1:8080'],
    ['hostname' => 'api.example.test', 'path' => '/v1', 'service' => 'https://localhost:8443'],
    ['hostname' => 'sock.example.test', 'service' => 'unix:/srv/tenants/acme_web/app.sock'],
    ['hostname' => 'maint.example.test', 'service' => 'http_status:503'],
]);
$assert(
    'validateRoutes accepts loopback, tenant unix socket, http_status:503 & appends 404 catch-all',
    count($valid['routes']) === 4
        && count($valid['ingress']) === 5
        && ($valid['ingress'][4]['service'] ?? '') === 'http_status:404'
);

$prevReservedDom = getenv('DBPANEL_RESERVED_DOMAINS');
putenv('DBPANEL_RESERVED_DOMAINS=control.example.test');
$badServices = [
    ['hostname' => 'meta.example.test', 'service' => 'http://169.254.169.254:80'],
    ['hostname' => 'lan.example.test', 'service' => 'http://10.0.0.5:8080'],
    ['hostname' => 'ext.example.test', 'service' => 'https://evil.example.com:443'],
    ['hostname' => 'priv.example.test', 'service' => 'http://127.0.0.1:80'],
    ['hostname' => 'control.example.test', 'service' => 'http://127.0.0.1:8080'],
    ['hostname' => 'trav.example.test', 'service' => 'unix:/srv/tenants/../etc/passwd.sock'],
];
$allRejected = true;
foreach ($badServices as $bad) {
    try {
        \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelService::validateRoutes([$bad]);
        $allRejected = false;
    } catch (\InvalidArgumentException) {
        // expected
    }
}
$prevReservedDom === false ? putenv('DBPANEL_RESERVED_DOMAINS') : putenv('DBPANEL_RESERVED_DOMAINS=' . $prevReservedDom);
$assert('validateRoutes blocks metadata SSRF, RFC1918 LAN, external host, port <1024, control.example.test & traversal', $allRejected);

$dupRejected = false;
try {
    \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelService::validateRoutes([
        ['hostname' => 'dup.example.test', 'service' => 'http://127.0.0.1:8080'],
        ['hostname' => 'dup.example.test', 'service' => 'http://127.0.0.1:8081'],
    ]);
} catch (\InvalidArgumentException) {
    $dupRejected = true;
}
$assert('validateRoutes rejects duplicate (hostname, path) ingress rules', $dupRejected);

// 4. Outbound port 7844 preflight probe
$pOk = \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelService::probeConnectivity(static fn (): array => ['reachable' => true, 'latency_ms' => 12.5]);
$pFail = \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelService::probeConnectivity(static fn (): array => ['reachable' => false, 'error' => 'Connection timed out']);
$assert(
    'probeConnectivity reports port 7844 reachability with zero inbound ports',
    $pOk['reachable'] === true && $pOk['port'] === 7844 && $pOk['inbound_ports_required'] === 0 && $pFail['reachable'] === false
);

// 5. End-to-end controller lifecycle against mocked Cloudflare v4 API
$tmpDir = sys_get_temp_dir() . '/dbpanel_d16_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$masterKey = 'base64:' . base64_encode(random_bytes(32));
$auditFile = $tmpDir . '/audit.jsonl';
$tunnelsFile = $tmpDir . '/cf_tunnels.json';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$vault = new \Nexus\Panel\SecretsVault(null, $masterKey, $audit, $tmpDir . '/vault.json');
$cfVault = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenVault($vault);
$repo = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelRepository(null, $tunnelsFile);
$svc = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelService($cfVault, $repo, $audit);
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt_a', 'acme_web', 'user', 'usr_admin', 'tr_g');

$apiToken = 'cf_api_tok_SECRET_1122334455';
$runnerTok = 'cf_runner_tok_SECRET_AABBCCDDEE';
$cfTunnelId = '01234567-89ab-cdef-0123-456789abcdef';
$accountId = 'abcdef0123456789abcdef0123456789';

$tokEdit = $cfVault->storeToken(['tenant_id' => 'acme_web', 'name' => 'tun_edit', 'scope' => 'account:tunnel:edit', 'value' => $apiToken], 'usr_admin');
$tokDnsOnly = $cfVault->storeToken(['tenant_id' => 'acme_web', 'name' => 'dns_only', 'scope' => 'zone:dns:read', 'value' => $apiToken], 'usr_admin');

$seenCalls = [];
$mockHttp = static function (string $m, string $u, array $h, ?string $b) use (&$seenCalls, $cfTunnelId, $runnerTok): array {
    $path = (string)parse_url($u, PHP_URL_PATH);
    $seenCalls[] = $m . ' ' . $path;
    if ($m === 'POST' && str_ends_with($path, '/cfd_tunnel')) {
        return ['status' => 200, 'headers' => ['CF-RAY' => 'r1'], 'body' => json_encode(['success' => true, 'result' => ['id' => $cfTunnelId, 'status' => 'inactive', 'token' => $runnerTok]]), 'error' => ''];
    }
    if ($m === 'PUT' && str_ends_with($path, '/configurations')) {
        return ['status' => 200, 'headers' => ['CF-RAY' => 'r2'], 'body' => json_encode(['success' => true, 'result' => ['version' => 1]]), 'error' => ''];
    }
    if ($m === 'GET' && str_ends_with($path, '/connections')) {
        return ['status' => 200, 'headers' => ['CF-RAY' => 'r3'], 'body' => json_encode(['success' => true, 'result' => [['id' => 'c1', 'colo_name' => 'DFW'], ['id' => 'c2', 'colo_name' => 'ORD']]]), 'error' => ''];
    }
    if ($m === 'GET' && str_ends_with($path, $cfTunnelId)) {
        return ['status' => 200, 'headers' => ['CF-RAY' => 'r4'], 'body' => json_encode(['success' => true, 'result' => ['id' => $cfTunnelId, 'status' => 'healthy']]), 'error' => ''];
    }
    if ($m === 'DELETE' && str_ends_with($path, $cfTunnelId)) {
        return ['status' => 200, 'headers' => ['CF-RAY' => 'r5'], 'body' => json_encode(['success' => true, 'result' => ['id' => $cfTunnelId]]), 'error' => ''];
    }
    return ['status' => 404, 'headers' => [], 'body' => '{"success":false,"errors":[{"code":404,"message":"not found"}]}', 'error' => ''];
};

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

$ctrlAnon = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelController($makeAuth(null), $svc, $repo, $ctxMgr, null, null, null, $mockHttp, null, static fn (): array => ['reachable' => true]);
$ctrlAdmin = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelController($makeAuth($admin), $svc, $repo, $ctxMgr, null, null, null, $mockHttp, null, static fn (): array => ['reachable' => true]);
$ctrlTenantA = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelController($makeAuth($tenantA), $svc, $repo, $ctxMgr, null, null, null, $mockHttp, null, static fn (): array => ['reachable' => true]);

$assert('GET /api/v1/edge/cloudflare/tunnels unauthenticated returns 401', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/edge/cloudflare/tunnels'))->getStatusCode() === 401);

$crossRes = $ctrlTenantA->store(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/tunnels', [], [], [
    'token_secret_id' => $tokEdit['id'], 'account_id' => $accountId, 'tenant_id' => 'other_tenant', 'name' => 'bad-tun',
]));
$assert('Cross-tenant POST /tunnels returns 403', $crossRes->getStatusCode() === 403);

$badScopeRes = $ctrlAdmin->store(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/tunnels', [], [], [
    'token_secret_id' => $tokDnsOnly['id'], 'account_id' => $accountId, 'tenant_id' => 'acme_web', 'name' => 'bad-scope',
]));
$assert('Insufficient token scope (zone:dns:read) rejected with 422', $badScopeRes->getStatusCode() === 422);

$createRes = $ctrlAdmin->store(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/tunnels', [], [], [
    'token_secret_id' => $tokEdit['id'], 'account_id' => $accountId, 'tenant_id' => 'acme_web', 'name' => 'acme-edge',
]));
$createData = json_decode($createRes->getBody(), true)['data'] ?? [];
$localId = (string)($createData['tunnel']['id'] ?? '');
$diskContent = (string)file_get_contents($tunnelsFile);
$assert(
    'POST /tunnels creates tunnel, returns runner_token once, and persists zero token on disk',
    $createRes->getStatusCode() === 201
        && $localId !== ''
        && ($createData['runner_token'] ?? '') === $runnerTok
        && !str_contains($diskContent, $runnerTok)
);

$routeRes = $ctrlAdmin->updateRoutes(new \Nexus\Core\Request('PUT', "/api/v1/edge/cloudflare/tunnels/{$localId}/routes", [], [], [
    'routes' => [['hostname' => 'app.example.test', 'service' => 'http://127.0.0.1:8080']],
]), $localId);
$assert(
    'PUT /tunnels/{id}/routes updates Cloudflare ingress with 404 catch-all',
    $routeRes->getStatusCode() === 200
        && count(json_decode($routeRes->getBody(), true)['data']['ingress'] ?? []) === 2
);

$showRes = $ctrlAdmin->show(new \Nexus\Core\Request('GET', "/api/v1/edge/cloudflare/tunnels/{$localId}"), $localId);
$showData = json_decode($showRes->getBody(), true)['data'] ?? [];
$assert(
    'GET /tunnels/{id} inspects status and active edge connections',
    $showRes->getStatusCode() === 200
        && ($showData['tunnel']['status'] ?? '') === 'healthy'
        && (int)($showData['tunnel']['connections_count'] ?? 0) === 2
);

$pfRes = $ctrlAdmin->preflight(new \Nexus\Core\Request('GET', '/api/v1/edge/cloudflare/tunnels/preflight'));
$assert('GET /tunnels/preflight returns port 7844 reachability', $pfRes->getStatusCode() === 200 && !empty(json_decode($pfRes->getBody(), true)['data']['reachable']));

$delRes = $ctrlAdmin->destroy(new \Nexus\Core\Request('DELETE', "/api/v1/edge/cloudflare/tunnels/{$localId}"), $localId);
$assert('DELETE /tunnels/{id} deletes remotely and marks deleted locally', $delRes->getStatusCode() === 200 && ($repo->findById($localId)['status'] ?? '') === 'deleted');

$rawAudit = (string)file_get_contents($auditFile);
$chain = $audit->verifyChain();
$assert(
    'AuditLedger records create/routes/delete with valid hash chain and ZERO token leakage',
    $chain['valid'] === true
        && str_contains($rawAudit, 'cloudflare.tunnel.create')
        && str_contains($rawAudit, 'cloudflare.tunnel.routes.update')
        && str_contains($rawAudit, 'cloudflare.tunnel.delete')
        && !str_contains($rawAudit, $runnerTok)
        && !str_contains($rawAudit, $apiToken)
);

// Cleanup
@unlink($auditFile);
@unlink($tunnelsFile);
@unlink($tmpDir . '/vault.json');
@unlink($tmpDir . '/contexts.json');
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
