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

echo "\n\033[1;36mDBPanel Security Center & Admin-Only Host Controls Test Suite (DBPANEL-25)\033[0m\n\n";

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines all security center & host control endpoints',
    str_contains($openapi, '  /api/v1/panel/security:')
        && str_contains($openapi, '  /api/v1/panel/security/domains/{domain}/rules:')
        && str_contains($openapi, '  /api/v1/panel/security/ssh-keys:')
        && str_contains($openapi, '  /api/v1/panel/security/ssh-keys/{id}:')
        && str_contains($openapi, '  /api/v1/panel/security/fail2ban:')
        && str_contains($openapi, '  /api/v1/panel/security/host/firewall:')
        && str_contains($openapi, '  /api/v1/panel/security/host/sysctl:')
        && str_contains($openapi, '  /api/v1/panel/security/host/packages:')
);

// 2. IP/CIDR validation (rejects malformed CIDRs, wildcards & shell metacharacters)
$okV4 = \Nexus\Panel\Security\SecurityCenterService::validateIpOrCidr('203.0.113.10/32');
$okV6 = \Nexus\Panel\Security\SecurityCenterService::validateIpOrCidr('2001:db8::/48');
$badCidrsBlocked = true;
foreach (['0.0.0.0/0', '::/0', '*', '999.1.1.1', '1.2.3.4/99', '1.2.3.4; rm -rf /', '$(whoami)', "1.2.3.4\n"] as $bc) {
    try {
        \Nexus\Panel\Security\SecurityCenterService::validateIpOrCidr($bc);
        $badCidrsBlocked = false;
    } catch (\InvalidArgumentException) {
        // expected
    }
}
$assert('IP/CIDR validator accepts valid v4/v6 CIDRs & blocks wildcards/malformed/shell injection', $okV4 === '203.0.113.10/32' && $okV6 === '2001:db8::/48' && $badCidrsBlocked);

// 3. Setup isolated services & RBAC contexts
$tmpDir = sys_get_temp_dir() . '/dbpanel_d25_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$auditFile = $tmpDir . '/audit.jsonl';
$snapDir = $tmpDir . '/snapshots';
$modsecLog = $tmpDir . '/modsec_audit.log';
file_put_contents($modsecLog, "ModSecurity: Access denied Authorization: Bearer secret_waf_tok_123 rule 942100\n");

$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_op', 'acme_web', 'operator', 'usr_admin', 'tr_g1');
$ctxMgr->grantContext('usr_tnt', 'acme_web', 'user', 'usr_admin', 'tr_g2');

$secSvc = new \Nexus\Panel\Security\SecurityCenterService(
    null, null, $audit,
    $tmpDir . '/rules.json',
    $tmpDir . '/keys.json',
    $tmpDir . '/host_snaps.json',
    $modsecLog
);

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
$operator = ['id' => 'usr_op', 'roles' => ['Member'], 'guard' => 'api'];
$tenant = ['id' => 'usr_tnt', 'roles' => ['Member'], 'guard' => 'api'];

$ctrlAnon = new \Nexus\Panel\Security\SecurityController($makeAuth(null), $secSvc, $ctxMgr);
$ctrlAdmin = new \Nexus\Panel\Security\SecurityController($makeAuth($admin), $secSvc, $ctxMgr);
$ctrlOp = new \Nexus\Panel\Security\SecurityController($makeAuth($operator), $secSvc, $ctxMgr);
$ctrlTnt = new \Nexus\Panel\Security\SecurityController($makeAuth($tenant), $secSvc, $ctxMgr);

// 4. Domain IP blocker + hotlink protection + SSH key manager + WAF redaction
$ruleRes = $ctrlTnt->saveDomainRules(new \Nexus\Core\Request('PUT', '/api/v1/panel/security/domains/acme.example/rules', [], [], [
    'tenant_slug' => 'acme_web',
    'deny_ips' => ['198.51.100.25/32'],
    'allow_ips' => ['203.0.113.10/32'],
    'hotlink_protection' => ['enabled' => true, 'allowed_referers' => ['acme.example']],
]), 'acme.example');
$ruleBody = json_decode($ruleRes->getBody(), true)['data']['rule'] ?? [];
$assert(
    'Declarative IP Blocker & Hotlink Protection compiles Nginx snippet',
    $ruleRes->getStatusCode() === 200
        && str_contains((string)($ruleBody['nginx_snippet'] ?? ''), 'deny 198.51.100.25/32;')
        && str_contains((string)($ruleBody['nginx_snippet'] ?? ''), 'valid_referers none blocked acme.example;')
);

$validKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@acme';
$keyRes = $ctrlTnt->addSshKey(new \Nexus\Core\Request('POST', '/api/v1/panel/security/ssh-keys', [], [], [
    'tenant_slug' => 'acme_web', 'label' => 'laptop-2026', 'public_key' => $validKey,
]));
$keyId = (string)(json_decode($keyRes->getBody(), true)['data']['ssh_key']['id'] ?? '');
$injKeyRes = $ctrlTnt->addSshKey(new \Nexus\Core\Request('POST', '/api/v1/panel/security/ssh-keys', [], [], [
    'tenant_slug' => 'acme_web', 'label' => 'bad', 'public_key' => 'command="/bin/sh" ' . $validKey,
]));
$assert('SSH Key Manager adds valid key with fingerprint & blocks command= injection (422)', $keyRes->getStatusCode() === 201 && $injKeyRes->getStatusCode() === 422);

$waf = $secSvc->getWafVisibility();
$assert('WAF visibility redacts Bearer tokens in ModSecurity events', count($waf['recent_events']) === 1 && !str_contains($waf['recent_events'][0], 'secret_waf_tok_123'));

// 5. STRICT RBAC: BOTH operator AND tenant roles rejected (403) on all host controls
$assert('GET /api/v1/panel/security unauthenticated returns 401', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/panel/security'))->getStatusCode() === 401);
$opBlocked = $ctrlOp->fail2ban(new \Nexus\Core\Request('POST', '/api/v1/panel/security/fail2ban', [], [], ['action' => 'status', 'jail' => 'sshd']))->getStatusCode() === 403
    && $ctrlOp->hostFirewall(new \Nexus\Core\Request('POST', '/api/v1/panel/security/host/firewall', [], [], ['action' => 'allow', 'cidr' => '203.0.113.5/32']))->getStatusCode() === 403
    && $ctrlOp->hostSysctl(new \Nexus\Core\Request('POST', '/api/v1/panel/security/host/sysctl', [], [], ['key' => 'vm.swappiness', 'value' => 10]))->getStatusCode() === 403
    && $ctrlOp->hostPackages(new \Nexus\Core\Request('POST', '/api/v1/panel/security/host/packages', [], [], ['action' => 'status']))->getStatusCode() === 403;
$tntBlocked = $ctrlTnt->fail2ban(new \Nexus\Core\Request('POST', '/api/v1/panel/security/fail2ban', [], [], ['action' => 'status', 'jail' => 'sshd']))->getStatusCode() === 403
    && $ctrlTnt->hostFirewall(new \Nexus\Core\Request('POST', '/api/v1/panel/security/host/firewall', [], [], ['action' => 'allow', 'cidr' => '203.0.113.5/32']))->getStatusCode() === 403
    && $ctrlTnt->hostSysctl(new \Nexus\Core\Request('POST', '/api/v1/panel/security/host/sysctl', [], [], ['key' => 'vm.swappiness', 'value' => 10]))->getStatusCode() === 403
    && $ctrlTnt->hostPackages(new \Nexus\Core\Request('POST', '/api/v1/panel/security/host/packages', [], [], ['action' => 'status']))->getStatusCode() === 403;
$assert('Operator & tenant roles unconditionally blocked (403) on fail2ban, firewall, sysctl & packages', $opBlocked && $tntBlocked);

// 6. Tier 2 SecurityActionHandler + ActionRegistry admin_only enforcement + 0600 snapshots
$calls = [];
$runner = new \Nexus\Panel\Broker\SafeProcessRunner(static function (array $argv) use (&$calls): array {
    $calls[] = implode(' ', $argv);
    return ['exit_code' => 0, 'stdout' => 'ok', 'stderr' => ''];
});
$reg = new \Nexus\Panel\Broker\ActionRegistry($audit);
(new \Nexus\Panel\Broker\SecurityActionHandler($runner, $snapDir))->registerOn($reg);
$peer = ['pid' => getmypid(), 'uid' => 0, 'gid' => 0];

$denyRpc = $reg->dispatch([
    'jsonrpc' => '2.0', 'id' => 's0', 'method' => 'host_firewall',
    'params' => ['action' => 'allow', 'cidr' => '203.0.113.5/32'],
    'meta' => ['actor' => 'usr_op', 'context_role' => 'operator'],
], $peer);
$assert('Tier 2 ActionRegistry rejects non-admin context_role on admin_only action (-32003)', ($denyRpc['error']['code'] ?? 0) === -32003);

$fwRpc = $reg->dispatch([
    'jsonrpc' => '2.0', 'id' => 's1', 'method' => 'host_firewall',
    'params' => ['action' => 'allow', 'cidr' => '203.0.113.5/32', 'port' => 443, 'proto' => 'tcp'],
    'meta' => ['actor' => 'usr_admin', 'context_role' => 'admin'],
], $peer);
$sysRpc = $reg->dispatch([
    'jsonrpc' => '2.0', 'id' => 's2', 'method' => 'host_sysctl',
    'params' => ['key' => 'net.ipv4.tcp_syncookies', 'value' => 1],
    'meta' => ['actor' => 'usr_admin', 'context_role' => 'admin'],
], $peer);
$badSysRpc = $reg->dispatch([
    'jsonrpc' => '2.0', 'id' => 's3', 'method' => 'host_sysctl',
    'params' => ['key' => 'kernel.core_pattern', 'value' => 1],
    'meta' => ['actor' => 'usr_admin', 'context_role' => 'admin'],
], $peer);
$loopBanRpc = $reg->dispatch([
    'jsonrpc' => '2.0', 'id' => 's4', 'method' => 'security_fail2ban',
    'params' => ['action' => 'ban', 'jail' => 'sshd', 'ip' => '127.0.0.1'],
    'meta' => ['actor' => 'usr_admin', 'context_role' => 'admin'],
], $peer);
$snapFiles = glob($snapDir . '/*.json') ?: [];
$assert(
    'Admin Tier 2 host actions create 0600 rollback snapshots & reject non-allowlisted sysctl/loopback ban',
    ($fwRpc['result']['status'] ?? '') === 'applied'
        && ($sysRpc['result']['status'] ?? '') === 'applied'
        && isset($badSysRpc['error'])
        && isset($loopBanRpc['error'])
        && count($snapFiles) === 2
        && ((fileperms($snapFiles[0]) & 0777) === 0600)
);

// 7. Admin controller host action + UI visibility (hidden for tenant, shown for admin) + Cmd+K
$adminFw = $ctrlAdmin->hostFirewall(new \Nexus\Core\Request('POST', '/api/v1/panel/security/host/firewall', [], [], [
    'action' => 'allow', 'cidr' => '198.51.100.10/32', 'port' => 8443,
]));
$assert('Admin POST /host/firewall records rollback snapshot (200)', $adminFw->getStatusCode() === 200 && count($secSvc->listSnapshots()) === 1);

$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d25_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$vault = new \Nexus\Panel\SecretsVault(null, 'base64:' . base64_encode(random_bytes(32)), $audit, $tmpDir . '/vault.json');
$panelCfg = ['enabled' => true, 'version' => '0.5.0-alpha', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock', 'privilege_tiers' => []];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

$adminPanelHtml = (new \Nexus\Panel\PanelController(
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view,
    null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, $secSvc
))->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();

$tntPanelHtml = (new \Nexus\Panel\PanelController(
    $makeAuth($tenant), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view,
    null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, $secSvc
))->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();

$assert(
    'GET /panel shows Admin-Only Host Controls to admin, hides them from tenant, zero inline handlers',
    str_contains($adminPanelHtml, 'data-dbp-tab="security"')
        && str_contains($adminPanelHtml, 'id="sec-security"')
        && str_contains($adminPanelHtml, 'id="dbpAdminHostControls"')
        && !str_contains($tntPanelHtml, 'id="dbpAdminHostControls"')
        && !str_contains($adminPanelHtml, 'onclick=')
        && !str_contains($adminPanelHtml, 'onchange=')
);

$searchRes = (new \Nexus\Panel\PanelController(
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view,
    null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, $secSvc
))->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => 'fail2ban']));
$assert('Cmd+K search includes sec_security', $searchRes->getStatusCode() === 200 && str_contains($searchRes->getBody(), 'sec_security'));

// Revoke SSH key + verify AuditLedger chain
$revRes = $ctrlTnt->revokeSshKey(new \Nexus\Core\Request('DELETE', "/api/v1/panel/security/ssh-keys/{$keyId}"), $keyId);
$chain = $audit->verifyChain();
$rawAudit = (string)file_get_contents($auditFile);
$assert(
    'SSH key revoke succeeds, AuditLedger hash chain valid & logs admin.access.denied',
    $revRes->getStatusCode() === 200
        && $chain['valid'] === true
        && str_contains($rawAudit, 'admin.access.denied')
        && str_contains($rawAudit, 'security.domain_rules.save')
        && str_contains($rawAudit, 'security.ssh_key.add')
        && str_contains($rawAudit, 'security.ssh_key.revoke')
        && str_contains($rawAudit, 'host.firewall.allow')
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
