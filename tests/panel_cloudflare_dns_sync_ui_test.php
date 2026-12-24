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

echo "\n\033[1;36mDBPanel Cloudflare Idempotent DNS Sync & Zone Editor UI Test Suite (DBPANEL-17)\033[0m\n\n";

$zoneId = 'abcdef0123456789abcdef0123456789';

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines DNS sync, records & DDNS endpoints',
    str_contains($openapi, '  /api/v1/edge/cloudflare/dns/sync:')
        && str_contains($openapi, '  /api/v1/edge/cloudflare/dns/records:')
        && str_contains($openapi, '  /api/v1/edge/cloudflare/dns/ddns:')
);

// 2. Validate all 7 DNS record types & proxy coercion
$validSamples = [
    ['type' => 'A', 'name' => 'app.example.test', 'content' => '203.0.113.10', 'ttl' => 1, 'proxied' => true],
    ['type' => 'AAAA', 'name' => 'app.example.test', 'content' => '2001:db8::10', 'ttl' => 120, 'proxied' => true],
    ['type' => 'CNAME', 'name' => 'www.example.test', 'content' => 'app.example.test.', 'ttl' => 1, 'proxied' => true],
    ['type' => 'MX', 'name' => 'example.test', 'content' => 'mail.example.test', 'priority' => 10, 'ttl' => 300, 'proxied' => true],
    ['type' => 'TXT', 'name' => 'example.test', 'content' => 'v=spf1 -all', 'ttl' => 300, 'proxied' => true],
    ['type' => 'SRV', 'name' => 'sip.example.test', 'content' => '10 60 5060 sipserver.example.test', 'ttl' => 300, 'proxied' => true],
    ['type' => 'CAA', 'name' => 'example.test', 'content' => '0 issue "letsencrypt.org"', 'ttl' => 300, 'proxied' => true],
];
$validatedAll = true;
$coercedOk = true;
foreach ($validSamples as $s) {
    try {
        $norm = \Nexus\Panel\Edge\Cloudflare\CloudflareDnsService::validateRecord($s);
        if (in_array($s['type'], ['MX', 'TXT', 'SRV', 'CAA'], true) && $norm['proxied'] !== false) {
            $coercedOk = false;
        }
    } catch (\InvalidArgumentException) {
        $validatedAll = false;
    }
}
$assert('Validates all 7 DNS types (A/AAAA/CNAME/MX/TXT/SRV/CAA) and coerces proxied=false for non-proxyable', $validatedAll && $coercedOk);

// 3. Deterministic diff_hash independent of input order + safety guards
$diffA = \Nexus\Panel\Edge\Cloudflare\CloudflareDnsService::computeDiff($zoneId, [], [$validSamples[0], $validSamples[1]], false);
$diffB = \Nexus\Panel\Edge\Cloudflare\CloudflareDnsService::computeDiff($zoneId, [], [$validSamples[1], $validSamples[0]], false);
$assert('computeDiff produces identical deterministic diff_hash regardless of input ordering', $diffA['diff_hash'] === $diffB['diff_hash']);

$wipeBlocked = false;
try {
    \Nexus\Panel\Edge\Cloudflare\CloudflareDnsService::computeDiff($zoneId, [['id' => 'r1', 'type' => 'A', 'name' => 'a.example.test', 'content' => '203.0.113.1']], [], true);
} catch (\InvalidArgumentException) {
    $wipeBlocked = true;
}
$assert('Accidental empty-zone prune wipe is blocked', $wipeBlocked);

$remoteMany = [];
for ($i = 1; $i <= 5; $i++) {
    $remoteMany[] = ['id' => "r{$i}", 'type' => 'A', 'name' => "h{$i}.example.test", 'content' => "203.0.113.{$i}", 'ttl' => 120, 'proxied' => false];
}
$capBlocked = false;
try {
    \Nexus\Panel\Edge\Cloudflare\CloudflareDnsService::computeDiff($zoneId, $remoteMany, [$validSamples[0]], true, 3);
} catch (\InvalidArgumentException) {
    $capBlocked = true;
}
$assert('Bulk DNS delete safety cap blocks excessive deletions', $capBlocked);

// 4. Stateful mock Cloudflare API: dry-run -> apply -> idempotent re-run -> DDNS
$tmpDir = sys_get_temp_dir() . '/dbpanel_d17_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$masterKey = 'base64:' . base64_encode(random_bytes(32));
$auditFile = $tmpDir . '/audit.jsonl';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$vault = new \Nexus\Panel\SecretsVault(null, $masterKey, $audit, $tmpDir . '/vault.json');
$cfVault = new \Nexus\Panel\Edge\Cloudflare\CloudflareTokenVault($vault);
$dnsRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsRepository(null, $tmpDir . '/records.json', $tmpDir . '/jobs.json');
$dnsSvc = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsService($cfVault, $dnsRepo, $audit);
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt_a', 'acme_web', 'user', 'usr_admin', 'tr_g');

$tokEdit = $cfVault->storeToken(['tenant_id' => 'acme_web', 'name' => 'dns_edit', 'scope' => 'zone:dns:edit', 'value' => 'cf_tok_SECRET_EDIT'], 'usr_admin');
$tokRead = $cfVault->storeToken(['tenant_id' => 'acme_web', 'name' => 'dns_read', 'scope' => 'zone:dns:read', 'value' => 'cf_tok_SECRET_READ'], 'usr_admin');

$remoteState = [
    ['id' => 'rem_1', 'type' => 'A', 'name' => 'app.example.test', 'content' => '203.0.113.1', 'ttl' => 120, 'proxied' => false],
    ['id' => 'rem_old', 'type' => 'TXT', 'name' => 'old.example.test', 'content' => 'stale', 'ttl' => 120, 'proxied' => false],
];
$writeCount = 0;
$nextId = 100;

$mockHttp = static function (string $m, string $u, array $h, ?string $b) use (&$remoteState, &$writeCount, &$nextId): array {
    $path = (string)parse_url($u, PHP_URL_PATH);
    $body = is_string($b) ? (json_decode($b, true) ?: []) : [];
    if ($m === 'GET' && str_ends_with($path, '/dns_records')) {
        return ['status' => 200, 'headers' => ['CF-RAY' => 'r_list'], 'body' => json_encode(['success' => true, 'result' => $remoteState]), 'error' => ''];
    }
    if ($m === 'POST' && str_ends_with($path, '/dns_records')) {
        $writeCount++;
        $body['id'] = 'rem_' . (++$nextId);
        $remoteState[] = $body;
        return ['status' => 200, 'headers' => ['CF-RAY' => 'r_post'], 'body' => json_encode(['success' => true, 'result' => $body]), 'error' => ''];
    }
    if ($m === 'PUT' && preg_match('#/dns_records/([^/]+)$#', $path, $mm) === 1) {
        $writeCount++;
        foreach ($remoteState as &$row) {
            if ($row['id'] === $mm[1]) {
                $row = array_merge($row, $body, ['id' => $mm[1]]);
                return ['status' => 200, 'headers' => ['CF-RAY' => 'r_put'], 'body' => json_encode(['success' => true, 'result' => $row]), 'error' => ''];
            }
        }
    }
    if ($m === 'DELETE' && preg_match('#/dns_records/([^/]+)$#', $path, $mm) === 1) {
        $writeCount++;
        $remoteState = array_values(array_filter($remoteState, static fn (array $r): bool => $r['id'] !== $mm[1]));
        return ['status' => 200, 'headers' => ['CF-RAY' => 'r_del'], 'body' => json_encode(['success' => true, 'result' => ['id' => $mm[1]]]), 'error' => ''];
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

$ctrlAnon = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsController($makeAuth(null), $dnsSvc, $dnsRepo, $ctxMgr, null, null, null, $mockHttp);
$ctrlAdmin = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsController($makeAuth($admin), $dnsSvc, $dnsRepo, $ctxMgr, null, null, null, $mockHttp);
$ctrlTenantA = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsController($makeAuth($tenantA), $dnsSvc, $dnsRepo, $ctxMgr, null, null, null, $mockHttp);

$desired = [
    ['type' => 'A', 'name' => 'app.example.test', 'content' => '203.0.113.10', 'ttl' => 1, 'proxied' => true],
    ['type' => 'CNAME', 'name' => 'www.example.test', 'content' => 'app.example.test', 'ttl' => 1, 'proxied' => true],
];

$assert('GET /dns/records unauthenticated returns 401', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/edge/cloudflare/dns/records'))->getStatusCode() === 401);
$assert('Cross-tenant POST /dns/sync returns 403', $ctrlTenantA->sync(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/dns/sync', [], [], [
    'token_secret_id' => $tokEdit['id'], 'zone_id' => $zoneId, 'tenant_id' => 'other_tenant', 'records' => $desired,
]))->getStatusCode() === 403);
$assert('Read-only token rejected on dry_run=false (422)', $ctrlAdmin->sync(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/dns/sync', [], [], [
    'token_secret_id' => $tokRead['id'], 'zone_id' => $zoneId, 'tenant_id' => 'acme_web', 'dry_run' => false, 'records' => $desired,
]))->getStatusCode() === 422);

// Dry-run: computes 1 create + 1 update + 1 delete, 0 writes
$dryRes = $ctrlAdmin->sync(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/dns/sync', [], [], [
    'token_secret_id' => $tokEdit['id'], 'zone_id' => $zoneId, 'tenant_id' => 'acme_web', 'dry_run' => true, 'prune' => true, 'records' => $desired,
]));
$dryData = json_decode($dryRes->getBody(), true)['data'] ?? [];
$assert(
    'Dry-run computes exact create/update/delete diff with ZERO Cloudflare writes',
    $dryRes->getStatusCode() === 200
        && $writeCount === 0
        && ($dryData['plan']['summary']['create'] ?? -1) === 1
        && ($dryData['plan']['summary']['update'] ?? -1) === 1
        && ($dryData['plan']['summary']['delete'] ?? -1) === 1
);

// Destructive apply without confirm_destructive blocked
$unconfirmedRes = $ctrlAdmin->sync(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/dns/sync', [], [], [
    'token_secret_id' => $tokEdit['id'], 'zone_id' => $zoneId, 'tenant_id' => 'acme_web', 'dry_run' => false, 'prune' => true, 'confirm_destructive' => false, 'records' => $desired,
]));
$assert('Destructive deletion without confirm_destructive returns 422 and 0 writes', $unconfirmedRes->getStatusCode() === 422 && $writeCount === 0);

// Confirmed apply: 3 writes
$apply1 = $ctrlAdmin->sync(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/dns/sync', [], [], [
    'token_secret_id' => $tokEdit['id'], 'zone_id' => $zoneId, 'tenant_id' => 'acme_web', 'dry_run' => false, 'prune' => true, 'confirm_destructive' => true, 'records' => $desired,
]));
$assert('Confirmed DNS sync executes 3 ops (create+update+delete)', $apply1->getStatusCode() === 200 && $writeCount === 3);

// Second identical apply: STRICT IDEMPOTENCY (0 writes!)
$apply2 = $ctrlAdmin->sync(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/dns/sync', [], [], [
    'token_secret_id' => $tokEdit['id'], 'zone_id' => $zoneId, 'tenant_id' => 'acme_web', 'dry_run' => false, 'prune' => true, 'confirm_destructive' => true, 'records' => $desired,
]));
$apply2Data = json_decode($apply2->getBody(), true)['data'] ?? [];
$assert(
    'Re-running identical DNS sync is strictly idempotent (0 writes, changed=false)',
    $apply2->getStatusCode() === 200
        && $writeCount === 3
        && ($apply2Data['plan']['changed'] ?? true) === false
        && ($apply2Data['plan']['summary']['total_changes'] ?? -1) === 0
);

// DDNS idempotent update
$ddns1 = $ctrlAdmin->ddns(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/dns/ddns', [], [], [
    'token_secret_id' => $tokEdit['id'], 'zone_id' => $zoneId, 'tenant_id' => 'acme_web', 'hostname' => 'home.example.test', 'ip' => '203.0.113.55', 'proxied' => false,
]));
$ddns2 = $ctrlAdmin->ddns(new \Nexus\Core\Request('POST', '/api/v1/edge/cloudflare/dns/ddns', [], [], [
    'token_secret_id' => $tokEdit['id'], 'zone_id' => $zoneId, 'tenant_id' => 'acme_web', 'hostname' => 'home.example.test', 'ip' => '203.0.113.55', 'proxied' => false,
]));
$assert('DDNS creates record once and second identical call performs 0 writes', $ddns1->getStatusCode() === 200 && $ddns2->getStatusCode() === 200 && $writeCount === 4);

// 5. UI shell check: #sec-cloudflare, DNS Zone Editor, Visual Diff Modal, DDNS, Cmd+K
$tunnelRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareTunnelRepository(null, $tmpDir . '/cf_tunnels.json');
$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d17_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$panelCfg = ['enabled' => true, 'version' => '0.3.0-alpha', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock', 'privilege_tiers' => []];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

$panelCtrl = new \Nexus\Panel\PanelController(
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view, null, null, null, $dnsRepo, $tunnelRepo, $cfVault
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders Cloudflare Edge & DNS Zone Editor tab with Diff Modal & DDNS',
    str_contains($html, 'data-dbp-tab="cloudflare"')
        && str_contains($html, 'id="sec-cloudflare"')
        && str_contains($html, 'id="dbpDnsRecordForm"')
        && str_contains($html, 'id="dbpDnsDiffModal"')
        && str_contains($html, 'id="dbpDdnsForm"')
        && !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
        && !str_contains($html, 'cf_tok_SECRET_EDIT')
);

$searchRes = $panelCtrl->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => 'cloudflare']));
$assert('Cmd+K search includes sec_cloudflare', $searchRes->getStatusCode() === 200 && str_contains($searchRes->getBody(), 'sec_cloudflare'));

$rawAudit = (string)file_get_contents($auditFile);
$chain = $audit->verifyChain();
$assert('AuditLedger records cloudflare.dns.sync with valid hash chain', $chain['valid'] === true && str_contains($rawAudit, 'cloudflare.dns.sync'));

// Cleanup
foreach (['audit.jsonl', 'vault.json', 'records.json', 'jobs.json', 'contexts.json', 'cf_tunnels.json'] as $fn) {
    @unlink($tmpDir . '/' . $fn);
}
@rmdir($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
