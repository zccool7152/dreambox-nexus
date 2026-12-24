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

echo "\n\033[1;36mDBPanel Cloudflare v4 Client & Scoped Bearer Token Vault Test Suite (DBPANEL-15)\033[0m\n\n";

$secretToken = 'cf_test_scoped_tok_SUPERSECRET_8f9a1b2c3d4e';
$rotatedToken = 'cf_test_rotated_tok_SUPERSECRET_9z8y7x6w5v4u';

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines Cloudflare token lifecycle endpoints',
    str_contains($openapi, '  /api/v1/edge/cloudflare/tokens:')
        && str_contains($openapi, '  /api/v1/edge/cloudflare/tokens/{id}/verify:')
        && str_contains($openapi, '  /api/v1/edge/cloudflare/tokens/{id}/rotate:')
        && str_contains($openapi, '  /api/v1/edge/cloudflare/tokens/{id}:')
);

// 2. CloudflareClient header, HTTPS, and __debugInfo() guards
$nonHttpsThrew = false;
try {
    new \Nexus\Panel\Edge\Cloudflare\CloudflareClient($secretToken, 5, 2, 0, 10, null, null, 'http://api.cloudflare.com/client/v4');
} catch (\InvalidArgumentException) {
    $nonHttpsThrew = true;
}
$assert('CloudflareClient rejects non-HTTPS base URL', $nonHttpsThrew);

$captured = [];
$client = new \Nexus\Panel\Edge\Cloudflare\CloudflareClient(
    $secretToken,
    10,
    3,
    2,
    50,
    static function (string $method, string $url, array $headers, ?string $body) use (&$captured): array {
        $captured[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body];
        return [
            'status' => 200,
            'headers' => ['CF-RAY' => 'ray_test_123'],
            'body' => json_encode(['success' => true, 'result' => ['status' => 'active'], 'errors' => [], 'messages' => []]),
            'error' => '',
        ];
    },
    static function (int $ms): void {}
);

$dbg = var_export($client->__debugInfo(), true);
$assert('CloudflareClient::__debugInfo() redacts raw token', !str_contains($dbg, $secretToken) && str_contains($dbg, '[REDACTED]'));

$verifyRes = $client->verifyToken();
$hdrJoined = implode("\n", $captured[0]['headers'] ?? []);
$assert(
    'CloudflareClient sends Bearer header and parses v4 envelope + CF-RAY',
    ($verifyRes['result']['status'] ?? '') === 'active'
        && ($verifyRes['ray_id'] ?? '') === 'ray_test_123'
        && str_contains($hdrJoined, 'Authorization: Bearer ' . $secretToken)
        && str_contains($captured[0]['url'] ?? '', '/user/tokens/verify')
);

$globalHdrThrew = false;
try {
    $client->request('GET', '/zones', [], null, ['X-Auth-Key' => 'evil', 'X-Auth-Email' => 'ops@example.test']);
} catch (\InvalidArgumentException) {
    $globalHdrThrew = true;
}
$assert('CloudflareClient unconditionally blocks X-Auth-Key / X-Auth-Email headers', $globalHdrThrew);

// 3. 429 Retry-After backoff
$sleeps = [];
$attempt429 = 0;
$retryClient = new \Nexus\Panel\Edge\Cloudflare\CloudflareClient(
    $secretToken,
    10,
    3,
    2,
    100,
    static function () use (&$attempt429): array {
        $attempt429++;
        if ($attempt429 === 1) {
            return [
                'status' => 429,
                'headers' => ['Retry-After' => '2', 'CF-RAY' => 'ray_429'],
                'body' => json_encode(['success' => false, 'errors' => [['code' => 10000, 'message' => 'Rate limited']]]),
                'error' => '',
            ];
        }
        return [
            'status' => 200,
            'headers' => ['CF-RAY' => 'ray_ok'],
            'body' => json_encode(['success' => true, 'result' => [['id' => 'z1']], 'errors' => []]),
            'error' => '',
        ];
    },
    static function (int $ms) use (&$sleeps): void { $sleeps[] = $ms; }
);
$zonesRes = $retryClient->listZones('acc_1', 'example.test');
$assert(
    'CloudflareClient honors 429 Retry-After header and succeeds on retry',
    $attempt429 === 2 && $sleeps === [2000] && ($zonesRes['result'][0]['id'] ?? '') === 'z1'
);

// 4. Exhausted 503 + timeout retries throw CloudflareApiException with scrubbed token
$sleeps503 = [];
$failClient = new \Nexus\Panel\Edge\Cloudflare\CloudflareClient(
    $secretToken,
    10,
    3,
    2,
    50,
    static function () use ($secretToken): array {
        return [
            'status' => 503,
            'headers' => ['CF-RAY' => 'ray_503'],
            'body' => json_encode(['success' => false, 'errors' => [['code' => 503, 'message' => "Bad token Bearer {$secretToken}"]]]),
            'error' => '',
        ];
    },
    static function (int $ms) use (&$sleeps503): void { $sleeps503[] = $ms; }
);
$caughtEx = null;
try {
    $failClient->listTunnels('acc_1');
} catch (\Nexus\Panel\Edge\Cloudflare\CloudflareApiException $e) {
    $caughtEx = $e;
}
$assert(
    'CloudflareClient exponential backoff (50ms, 100ms) throws scrubbed CloudflareApiException',
    $caughtEx !== null
        && $sleeps503 === [50, 100]
        && $caughtEx->getHttpStatus() === 503
        && $caughtEx->isRetryable() === true
        && $caughtEx->getRayId() === 'ray_503'
        && !str_contains($caughtEx->getMessage(), $secretToken)
        && !str_contains((string)json_encode($caughtEx->toPublicArray()), $secretToken)
);

// 5. Typed v4 REST path/method verification
$calls = [];
$typedClient = new \Nexus\Panel\Edge\Cloudflare\CloudflareClient(
    $secretToken,
    10,
    3,
    0,
    10,
    static function (string $m, string $u) use (&$calls): array {
        $calls[] = $m . ' ' . parse_url($u, PHP_URL_PATH);
        return ['status' => 200, 'headers' => [], 'body' => '{"success":true,"result":{}}', 'error' => ''];
    }
);
$typedClient->listDnsRecords('z1', ['name' => 'app.example.test']);
$typedClient->createDnsRecord('z1', ['type' => 'A', 'name' => 'app.example.test', 'content' => '203.0.113.10']);
$typedClient->updateDnsRecord('z1', 'r1', ['type' => 'A', 'name' => 'app.example.test', 'content' => '203.0.113.11']);
$typedClient->deleteDnsRecord('z1', 'r1');
$typedClient->createTunnel('acc1', 'dbp-tun');
$typedClient->getTunnelToken('acc1', 'tun1');
$typedClient->putTunnelConfiguration('acc1', 'tun1', ['ingress' => []]);
$typedClient->listLoadBalancerPools('acc1');
$typedClient->patchLoadBalancerPool('acc1', 'pool1', ['enabled' => true]);
$assert(
    'Typed v4 REST helpers hit exact Cloudflare DNS, Tunnel, and LB Pool paths',
    $calls === [
        'GET /client/v4/zones/z1/dns_records',
        'POST /client/v4/zones/z1/dns_records',
        'PUT /client/v4/zones/z1/dns_records/r1',
        'DELETE /client/v4/zones/z1/dns_records/r1',
        'POST /client/v4/accounts/acc1/cfd_tunnel',
        'GET /client/v4/accounts/acc1/cfd_tunnel/tun1/token',
        'PUT /client/v4/accounts/acc1/cfd_tunnel/tun1/configurations',
        'GET /client/v4/accounts/acc1/load_balancers/pools',
        'PATCH /client/v4/accounts/acc1/load_balancers/pools/pool1',
    ]
);

// 6. CloudflareTokenVault wrapping SecretsVault + AuditLedger
$tmpDir = sys_get_temp_dir() . '/dbpanel_d15_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$masterKey = 'base64:' . base64_encode(random_bytes(32));
$auditFile = $tmpDir . '/audit.jsonl';
$vaultFile = $tmpDir . '/vault.json';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$vault = new \Nexus\Panel\SecretsVault(null, $masterKey, $audit, $vaultFile);
$cfVault = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenVault($vault);

$rejectGlobal = false;
try {
    $cfVault->storeToken(['tenant_id' => 'acme_web', 'name' => 'bad', 'auth_type' => 'global_api_key', 'scope' => 'zone:dns:edit', 'value' => $secretToken], 'usr_admin');
} catch (\InvalidArgumentException) {
    $rejectGlobal = true;
}
$rejectWildcard = false;
try {
    $cfVault->storeToken(['tenant_id' => 'acme_web', 'name' => 'bad2', 'scope' => '*', 'value' => $secretToken], 'usr_admin');
} catch (\InvalidArgumentException) {
    $rejectWildcard = true;
}
$rejectCidr = false;
try {
    $cfVault->storeToken(['tenant_id' => 'acme_web', 'name' => 'bad3', 'scope' => 'zone:dns:edit', 'ip_conditions' => ['not-an-ip/99'], 'value' => $secretToken], 'usr_admin');
} catch (\InvalidArgumentException) {
    $rejectCidr = true;
}
$rejectPastExp = false;
try {
    $cfVault->storeToken(['tenant_id' => 'acme_web', 'name' => 'bad4', 'scope' => 'zone:dns:edit', 'expires_at' => gmdate('c', time() - 3600), 'value' => $secretToken], 'usr_admin');
} catch (\InvalidArgumentException) {
    $rejectPastExp = true;
}
$assert('CloudflareTokenVault rejects Global API Key, wildcard scope, bad CIDR, and past expiry', $rejectGlobal && $rejectWildcard && $rejectCidr && $rejectPastExp);

$stored = $cfVault->storeToken([
    'tenant_id' => 'acme_web',
    'name' => 'cf_edge_prod',
    'scopes' => ['zone:dns:edit', 'account:tunnel:edit'],
    'ip_conditions' => ['203.0.113.10/32', '2001:db8::/48'],
    'expires_at' => gmdate('c', time() + (90 * 86400)),
    'value' => $secretToken,
], 'usr_admin', 'tr_store');
$tokId = (string)($stored['id'] ?? '');
$rawVaultDisk = (string)file_get_contents($vaultFile);
$assert(
    'CloudflareTokenVault encrypts scoped token at rest with zero plaintext on disk or return',
    $tokId !== ''
        && ($stored['key_version'] ?? 0) === 1
        && !str_contains($rawVaultDisk, $secretToken)
        && !str_contains((string)json_encode($stored), $secretToken)
);

// 7. CloudflareTokenController full lifecycle + zero token leakage
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt_a', 'acme_web', 'user', 'usr_admin', 'tr_ctx');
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

$mockVerify = static function (string $m, string $u, array $hdrs): array {
    return [
        'status' => 200,
        'headers' => ['CF-RAY' => 'ray_ctrl_ok'],
        'body' => json_encode(['success' => true, 'result' => ['status' => 'active']]),
        'error' => '',
    ];
};

$admin = ['id' => 'usr_admin', 'roles' => ['SuperAdmin'], 'guard' => 'api'];
$tenantA = ['id' => 'usr_tnt_a', 'roles' => ['Member'], 'guard' => 'api'];

$ctrlAnon = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenController($makeAuth(null), $cfVault, $ctxMgr, $audit, null, null, null, $mockVerify);
$ctrlAdmin = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenController($makeAuth($admin), $cfVault, $ctxMgr, $audit, null, null, null, $mockVerify);
$ctrlTenantA = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenController($makeAuth($tenantA), $cfVault, $ctxMgr, $audit, null, null, null, $mockVerify);

$assert('GET /api/v1/edge/cloudflare/tokens unauthenticated returns 401', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/edge/cloudflare/tokens'))->getStatusCode() === 401);

$crossRes = $ctrlTenantA->store(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/tokens', [], [], [
    'tenant_id' => 'other_tenant', 'name' => 'x', 'scope' => 'zone:read', 'value' => $secretToken,
]));
$assert('Cross-tenant POST /api/v1/edge/cloudflare/tokens returns 403', $crossRes->getStatusCode() === 403);

$verRes = $ctrlAdmin->verify(new \Nexus\Core\Request('POST', "/api/v1/edge/cloudflare/tokens/{$tokId}/verify"), $tokId);
$verJson = json_decode($verRes->getBody(), true);
$assert(
    'POST /tokens/{id}/verify decrypts in memory, verifies live, and leaks zero token',
    $verRes->getStatusCode() === 200
        && ($verJson['data']['verified'] ?? false) === true
        && ($verJson['data']['ray_id'] ?? '') === 'ray_ctrl_ok'
        && !str_contains($verRes->getBody(), $secretToken)
);

$rotRes = $ctrlAdmin->rotate(new \Nexus\Core\Request('POST', "/api/v1/edge/cloudflare/tokens/{$tokId}/rotate", [], [], [
    'value' => $rotatedToken,
]), $tokId);
$assert(
    'POST /tokens/{id}/rotate increments key_version and leaks zero token',
    $rotRes->getStatusCode() === 200
        && (int)(json_decode($rotRes->getBody(), true)['data']['token']['key_version'] ?? 0) === 2
        && !str_contains($rotRes->getBody(), $rotatedToken)
);

$revRes = $ctrlAdmin->revoke(new \Nexus\Core\Request('DELETE', "/api/v1/edge/cloudflare/tokens/{$tokId}"), $tokId);
$assert('DELETE /tokens/{id} revokes token and wipes ciphertext', $revRes->getStatusCode() === 200 && !empty(json_decode($revRes->getBody(), true)['data']['token']['is_revoked']));

$verAfterRev = $ctrlAdmin->verify(new \Nexus\Core\Request('POST', "/api/v1/edge/cloudflare/tokens/{$tokId}/verify"), $tokId);
$assert('Verifying revoked token returns 422', $verAfterRev->getStatusCode() === 422);

$rawAudit = (string)file_get_contents($auditFile);
$chain = $audit->verifyChain();
$assert(
    'AuditLedger hash chain intact with ZERO raw Cloudflare tokens logged',
    $chain['valid'] === true
        && !str_contains($rawAudit, $secretToken)
        && !str_contains($rawAudit, $rotatedToken)
);

// Cleanup
@unlink($auditFile);
@unlink($vaultFile);
@unlink($tmpDir . '/contexts.json');
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
