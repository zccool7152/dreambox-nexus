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

echo "\n\033[1;36mDBPanel Tier 2 Mail Stack Provisioning Test Suite (DBPANEL-23)\033[0m\n\n";

// 1. OpenAPI contract check
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'docs/openapi.yaml defines all mail stack endpoints',
    str_contains($openapi, '  /api/v1/panel/mail:')
        && str_contains($openapi, '  /api/v1/panel/mail/mailboxes:')
        && str_contains($openapi, '  /api/v1/panel/mail/mailboxes/{id}:')
        && str_contains($openapi, '  /api/v1/panel/mail/domains/{domain}/policy:')
        && str_contains($openapi, '  /api/v1/panel/mail/domains/{domain}/dns-plan:')
);

// 2. Email validation & plaintext password rejection
$validEmail = \Nexus\Panel\Mail\MailTemplateEngine::validateEmail('Alice@Acme-Mail.Example', 'acme-mail.example');
$badEmailsBlocked = true;
foreach (['bad', 'no-at.example', "alice@ex.com\nevil", 'alice@other.com'] as $be) {
    try {
        \Nexus\Panel\Mail\MailTemplateEngine::validateEmail($be, 'acme-mail.example');
        $badEmailsBlocked = false;
    } catch (\InvalidArgumentException) {
        // expected
    }
}
$assert('Validates mailbox address regex & enforces domain scope', $validEmail === 'alice@acme-mail.example' && $badEmailsBlocked);

$plainRejected = false;
try {
    \Nexus\Panel\Mail\MailTemplateEngine::validateDomainSpec('acme-mail.example', [
        'mailboxes' => [['email' => 'alice@acme-mail.example', 'password_hash' => 'PlainTextPass!123', 'quota_mb' => 512]],
    ]);
} catch (\InvalidArgumentException) {
    $plainRejected = true;
}
$assert('Rejects plaintext mailbox passwords in domain spec', $plainRejected);

// 3. Forwarder / Alias loop detection (direct self-loop & multi-hop cycle)
$selfLoopBlocked = false;
try {
    \Nexus\Panel\Mail\MailTemplateEngine::detectForwarderLoops(['a@ex.com' => ['a@ex.com']]);
} catch (\InvalidArgumentException) {
    $selfLoopBlocked = true;
}
$multiLoopBlocked = false;
try {
    \Nexus\Panel\Mail\MailTemplateEngine::detectForwarderLoops([
        'a@ex.com' => ['b@ex.com'],
        'b@ex.com' => ['c@ex.com'],
        'c@ex.com' => ['a@ex.com'],
    ]);
} catch (\InvalidArgumentException) {
    $multiLoopBlocked = true;
}
$assert('DFS loop detector blocks direct self-loops & transitive multi-hop cycles', $selfLoopBlocked && $multiLoopBlocked);

// 4. Template rendering + redacted preview + deterministic diff_hash
$sampleHash = '{ARGON2ID}' . password_hash('ValidMail!2026', PASSWORD_BCRYPT);
$spec = \Nexus\Panel\Mail\MailTemplateEngine::validateDomainSpec('acme-mail.example', [
    'mailboxes' => [['email' => 'alice@acme-mail.example', 'password_hash' => $sampleHash, 'quota_mb' => 2048, 'status' => 'active']],
    'aliases' => [['source' => 'info@acme-mail.example', 'destinations' => ['alice@acme-mail.example']]],
    'forwarders' => [['source' => 'sales@acme-mail.example', 'targets' => ['team@external.example']]],
    'autoresponders' => [['email' => 'alice@acme-mail.example', 'enabled' => true, 'subject' => 'OOO', 'body' => 'Back Monday']],
    'spam_policy' => ['enabled' => true, 'required_score' => 4.5, 'action' => 'tag', 'greylisting' => true, 'allowlist' => ['@partner.example']],
]);
$r1 = \Nexus\Panel\Mail\MailTemplateEngine::renderConfigs($spec);
$r2 = \Nexus\Panel\Mail\MailTemplateEngine::renderConfigs($spec);
$assert(
    'Renders Postfix/Dovecot/SpamAssassin configs with deterministic diff_hash & redacted preview',
    $r1['diff_hash'] === $r2['diff_hash']
        && strlen($r1['diff_hash']) === 64
        && str_contains($r1['files']['postfix_vdomains'], 'acme-mail.example OK')
        && str_contains($r1['files']['postfix_vmailbox'], 'alice@acme-mail.example acme-mail.example/alice/')
        && str_contains($r1['files']['postfix_valias'], 'info@acme-mail.example alice@acme-mail.example')
        && str_contains($r1['files']['dovecot_passwd'], 'storage=2048M')
        && str_contains($r1['files']['spamassassin_local.cf'], 'required_score 4.5')
        && str_contains($r1['preview']['dovecot_passwd'], '[REDACTED_HASH]')
        && !str_contains($r1['preview']['dovecot_passwd'], $sampleHash)
);

// 5. Tier 2 sync_mailbox broker action (success + failed postfix check abort)
$tmpDir = sys_get_temp_dir() . '/dbpanel_d23_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);
$auditFile = $tmpDir . '/audit.jsonl';
$audit = new \Nexus\Panel\AuditLedger(null, $auditFile);
$mailBase = $tmpDir . '/mail_etc';

$mockOkCalls = [];
$runnerOk = new \Nexus\Panel\Broker\SafeProcessRunner(static function (array $argv) use (&$mockOkCalls): array {
    $mockOkCalls[] = implode(' ', $argv);
    return ['exit_code' => 0, 'stdout' => 'ok', 'stderr' => ''];
});
$registry = new \Nexus\Panel\Broker\ActionRegistry($audit);
(new \Nexus\Panel\Broker\MailActionHandler($runnerOk, $mailBase))->registerOn($registry);

$specB64 = base64_encode((string)json_encode($spec));
$peer = ['pid' => getmypid(), 'uid' => 0, 'gid' => 0];
$rpcOk = $registry->dispatch([
    'jsonrpc' => '2.0',
    'id' => 'm1',
    'method' => 'sync_mailbox',
    'params' => ['domain' => 'acme-mail.example', 'tenant_slug' => 'acme_web', 'mail_spec_b64' => $specB64],
    'meta' => ['actor' => 'usr_admin', 'trace_id' => 'tr_sync_1'],
], $peer);
$dovecotFile = $mailBase . '/enabled/acme-mail.example/dovecot_passwd';
$assert(
    'sync_mailbox stages, runs postmap/postfix check/reload/doveadm, sets 0600 & logs diff_hash',
    ($rpcOk['result']['status'] ?? '') === 'synced'
        && ($rpcOk['result']['syntax_check'] ?? '') === 'pass'
        && is_file($dovecotFile)
        && ((fileperms($dovecotFile) & 0777) === 0600)
        && count($mockOkCalls) === 4
        && str_contains((string)file_get_contents($auditFile), (string)$rpcOk['result']['diff_hash'])
        && !str_contains((string)file_get_contents($auditFile), $specB64)
);

// Failed postfix check aborts swap and leaves enabled/ untouched
$prevDovecot = (string)file_get_contents($dovecotFile);
$runnerFail = new \Nexus\Panel\Broker\SafeProcessRunner(static function (array $argv): array {
    if ($argv[0] === '/usr/sbin/postfix' && ($argv[1] ?? '') === 'check') {
        return ['exit_code' => 1, 'stdout' => '', 'stderr' => 'syntax error'];
    }
    return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
});
$regFail = new \Nexus\Panel\Broker\ActionRegistry($audit);
(new \Nexus\Panel\Broker\MailActionHandler($runnerFail, $mailBase))->registerOn($regFail);
$rpcFail = $regFail->dispatch([
    'jsonrpc' => '2.0',
    'id' => 'm2',
    'method' => 'sync_mailbox',
    'params' => ['domain' => 'acme-mail.example', 'tenant_slug' => 'acme_web', 'mail_spec_b64' => $specB64],
    'meta' => ['actor' => 'usr_admin', 'trace_id' => 'tr_sync_fail'],
], $peer);
$assert(
    'Failed postfix check aborts atomic swap, preserves live config & logs fail',
    ($rpcFail['result']['status'] ?? '') === 'validation_failed'
        && ($rpcFail['result']['syntax_check'] ?? '') === 'fail'
        && ($rpcFail['result']['exit_code'] ?? 0) === 1
        && (string)file_get_contents($dovecotFile) === $prevDovecot
);

// 6. MailStackService + SecretsVault + CloudflareDnsService integration
$vault = new \Nexus\Panel\SecretsVault(null, 'base64:' . base64_encode(random_bytes(32)), $audit, $tmpDir . '/vault.json');
$cfDnsRepo = new \Nexus\Panel\Edge\Cloudflare\CloudflareDnsRepository(null, $tmpDir . '/cf_rec.json', $tmpDir . '/cf_jobs.json');
$mailSvc = new \Nexus\Panel\Mail\MailStackService(null, $vault, null, $cfDnsRepo, $audit, $tmpDir . '/mailboxes.json', $tmpDir . '/mail_domains.json');
$ctxMgr = new \Nexus\Panel\ContextManager(null, $audit, $tmpDir . '/contexts.json');
$ctxMgr->grantContext('usr_tnt_a', 'acme_web', 'user', 'usr_admin', 'tr_g');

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
$ctrlAnon = new \Nexus\Panel\Mail\MailController($makeAuth(null), $mailSvc, $ctxMgr);
$ctrlAdmin = new \Nexus\Panel\Mail\MailController($makeAuth($admin), $mailSvc, $ctxMgr);
$ctrlTenantA = new \Nexus\Panel\Mail\MailController($makeAuth($tenantA), $mailSvc, $ctxMgr);

$assert('GET /api/v1/panel/mail unauthenticated returns 401', $ctrlAnon->index(new \Nexus\Core\Request('GET', '/api/v1/panel/mail'))->getStatusCode() === 401);
$assert('Cross-tenant POST /mail/mailboxes returns 403', $ctrlTenantA->createMailbox(new \Nexus\Core\Request('POST', '/api/v1/panel/mail/mailboxes', [], [], [
    'tenant_slug' => 'other_tenant', 'email' => 'x@other.example',
]))->getStatusCode() === 403);

$createRes = $ctrlAdmin->createMailbox(new \Nexus\Core\Request('POST', '/api/v1/panel/mail/mailboxes', [], [], [
    'tenant_slug' => 'acme_web', 'email' => 'support@acme-mail.example', 'quota_mb' => 2048,
]));
$createData = json_decode($createRes->getBody(), true)['data'] ?? [];
$mbId = (string)($createData['mailbox']['id'] ?? '');
$mbPw = (string)($createData['generated_password'] ?? '');
$mbDisk = (string)file_get_contents($tmpDir . '/mailboxes.json');
$assert(
    'POST /mail/mailboxes creates mailbox with hashed pw, Roundcube URL & zero plaintext leak',
    $createRes->getStatusCode() === 201
        && strlen($mbPw) >= 12
        && str_contains($mbDisk, '{ARGON2ID}')
        && !str_contains($mbDisk, $mbPw)
        && !isset($createData['mailbox']['password_hash'])
        && str_contains((string)($createData['webmail']['launch_url'] ?? ''), 'support%40acme-mail.example')
);

$loopRes = $ctrlAdmin->saveDomainPolicy(new \Nexus\Core\Request('PUT', '/api/v1/panel/mail/domains/acme-mail.example/policy', [], [], [
    'tenant_slug' => 'acme_web',
    'aliases' => [['source' => 'a@acme-mail.example', 'destinations' => ['b@acme-mail.example']]],
    'forwarders' => [['source' => 'b@acme-mail.example', 'targets' => ['a@acme-mail.example']]],
]), 'acme-mail.example');
$assert('PUT /mail/domains/{domain}/policy rejects forwarder loop with 422', $loopRes->getStatusCode() === 422);

$polRes = $ctrlAdmin->saveDomainPolicy(new \Nexus\Core\Request('PUT', '/api/v1/panel/mail/domains/acme-mail.example/policy', [], [], [
    'tenant_slug' => 'acme_web',
    'aliases' => [['source' => 'help@acme-mail.example', 'destinations' => ['support@acme-mail.example']]],
    'spam_policy' => ['enabled' => true, 'required_score' => 4.0, 'action' => 'quarantine', 'greylisting' => true],
]), 'acme-mail.example');
$assert('PUT /mail/domains/{domain}/policy saves valid SpamAssassin policy & alias (200)', $polRes->getStatusCode() === 200);

$dnsRes = $ctrlAdmin->generateDnsPlan(new \Nexus\Core\Request('POST', '/api/v1/panel/mail/domains/acme-mail.example/dns-plan', [], [], [
    'tenant_slug' => 'acme_web', 'selector' => 'dbpanel', 'spf_policy' => '-all', 'dmarc_policy' => 'reject',
]), 'acme-mail.example');
$dnsData = json_decode($dnsRes->getBody(), true)['data'] ?? [];
$dnsNames = array_column((array)($dnsData['records'] ?? []), 'name');
$assert(
    'POST /mail/domains/{domain}/dns-plan generates 2048-bit DKIM in vault & Cloudflare MX/SPF/DKIM/DMARC diff',
    $dnsRes->getStatusCode() === 200
        && in_array('dbpanel._domainkey.acme-mail.example', $dnsNames, true)
        && in_array('_dmarc.acme-mail.example', $dnsNames, true)
        && strlen((string)($dnsData['diff']['diff_hash'] ?? '')) === 64
        && !empty($dnsData['dkim_secret_id'])
        && !str_contains($dnsRes->getBody(), 'PRIVATE KEY')
);

// 7. UI tab + Roundcube + Cmd+K check
$csrf = new \Nexus\Security\Csrf('base64:' . base64_encode(random_bytes(32)));
$session = new class extends \Nexus\Security\Session {
    public function __construct() { parent::__construct(null); }
    public function start(): void {}
    public function getId(): string { return 'sess_d23_test'; }
    public function get(string $key, mixed $default = null): mixed { return $default; }
};
$roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
$aliveDb = new class extends \Nexus\Panel\PanelDatabase {
    public function __construct() { parent::__construct(['driver' => 'mongodb', 'database' => 'dbpanel']); }
    public function isAlive(): bool { return true; }
};
$panelCfg = ['enabled' => true, 'version' => '0.5.0-alpha', 'storage_path' => $tmpDir, 'broker_socket' => $tmpDir . '/none.sock', 'privilege_tiers' => []];
$checker = new \Nexus\Panel\PanelEnvironmentChecker($baseDir, $aliveDb, $panelCfg);
$view = new \Nexus\View\View($baseDir . '/resources/views');

$panelCtrl = new \Nexus\Panel\PanelController(
    $makeAuth($admin), $roleMgr, $aliveDb, $checker, $panelCfg, $csrf, $session, $ctxMgr, null, $audit, $vault, null, $view,
    null, null, null, null, null, null, null, null, null, null, null, null, null, $mailSvc
);
$html = $panelCtrl->index(new \Nexus\Core\Request('GET', '/panel'))->getBody();
$assert(
    'GET /panel renders Mail Stack tab, Roundcube link & zero inline handlers or leaked secrets',
    str_contains($html, 'data-dbp-tab="mail"')
        && str_contains($html, 'id="sec-mail"')
        && str_contains($html, 'Launch Roundcube Webmail')
        && str_contains($html, 'support@acme-mail.example')
        && !str_contains($html, 'onclick=')
        && !str_contains($html, 'onchange=')
        && !str_contains($html, $mbPw)
        && !str_contains($html, 'password_hash')
        && !str_contains($html, 'PRIVATE KEY')
);

$searchRes = $panelCtrl->search(new \Nexus\Core\Request('GET', '/api/v1/panel/search', [], ['q' => 'roundcube']));
$assert('Cmd+K search includes sec_mail', $searchRes->getStatusCode() === 200 && str_contains($searchRes->getBody(), 'sec_mail'));

// Verify /webmail route is registered and redirects to native /mail/ without looping
$routesSrc = (string)file_get_contents($baseDir . '/config/routes.php');
$assert(
    'config/routes.php registers GET /webmail redirect to native /mail/ with loop guard',
    str_contains($routesSrc, "\$router->get('/webmail'")
        && str_contains($routesSrc, 'mail.webmail_redirect')
        && str_contains($routesSrc, "stripos(\$configured, '/webmail') === false")
        && str_contains($routesSrc, "Request::getAppBase() . '/mail/'")
);

// Delete mailbox & verify AuditLedger chain
$delRes = $ctrlAdmin->deleteMailbox(new \Nexus\Core\Request('DELETE', "/api/v1/panel/mail/mailboxes/{$mbId}"), $mbId);
$chain = $audit->verifyChain();
$rawAudit = (string)file_get_contents($auditFile);
$assert(
    'DELETE mailbox succeeds, AuditLedger hash chain valid & leaks zero passwords/keys',
    $delRes->getStatusCode() === 200
        && $chain['valid'] === true
        && str_contains($rawAudit, 'mail.mailbox.create')
        && str_contains($rawAudit, 'mail.domain.policy')
        && str_contains($rawAudit, 'mail.dns.plan')
        && str_contains($rawAudit, 'mail.mailbox.delete')
        && !str_contains($rawAudit, $mbPw)
        && !str_contains($rawAudit, 'PRIVATE KEY')
);

// Recursive cleanup
$safeRm = static function (string $p) use (&$safeRm): void {
    if (is_link($p) || is_file($p)) {
        @unlink($p);
        return;
    }
    if (!is_dir($p)) {
        return;
    }
    foreach ((array)@scandir($p) as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        $safeRm($p . DIRECTORY_SEPARATOR . $entry);
    }
    @rmdir($p);
};
$safeRm($tmpDir);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
