<?php
declare(strict_types=1);

namespace Nexus\Panel;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Auth\Mfa;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Security\Csrf;
use Nexus\Security\Headers;
use Nexus\Security\Session;
use Nexus\View\View;
use RuntimeException;

/**
 * DBPanel Tier 0 Control Plane Controller
 *
 * Supports dual authentication (hardened Session+CSRF or stateless Bearer/HS256 JWT),
 * RFC 6238 TOTP 2FA verification for JWT minting, unified admin/operator/user
 * context switching, immutable AuditLedger querying, and metadata-only SecretsVault APIs.
 */
class PanelController
{
    private Auth $auth;
    private RoleManager $roleMgr;
    private PanelDatabase $panelDb;
    private PanelEnvironmentChecker $checker;
    /** @var array<string, mixed> */
    private array $panelConfig;
    private ?Csrf $csrf;
    private ?Session $session;
    private ?ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?AuditLedger $audit;
    private ?SecretsVault $vault;
    private ?Mfa $mfa;
    private ?View $view;
    private ?DomainRepository $domainRepo;
    private ?VhostRepository $vhostRepo;
    private ?SslCertificateRepository $sslRepo;
    private ?Edge\Cloudflare\CloudflareDnsRepository $cfDnsRepo;
    private ?Edge\Cloudflare\CloudflareTunnelRepository $cfTunnelRepo;
    private ?Edge\Cloudflare\CloudflareTokenVault $cfTokenVault;
    private ?Runtime\AppRuntimeRepository $appRepo;
    private ?Edge\Cloudflare\ScalingPolicyRepository $scalingRepo;
    private ?DevTools\GitDeployService $gitDeploySvc;
    private ?DevTools\StagingService $stagingSvc;
    private ?DevTools\CronService $cronSvc;
    private ?Databases\DatabaseManager $dbManager;
    private ?Files\SftpAccountService $sftpSvc;
    private ?Mail\MailStackService $mailSvc;
    private ?Telemetry\MetricsReader $metricsReader;
    private ?Telemetry\ScopedLogViewer $logViewer;
    private ?Security\SecurityCenterService $securitySvc;
    private ?Backups\BackupEngine $backupEngine;
    private ?Migration\MigrationEngine $migrationEngine;
    private ?Discovery\HostInventoryService $inventorySvc;
    private TenantRepository $tenantRepo;

    /**
     * @param array<string, mixed> $panelConfig
     */
    public function __construct(
        Auth $auth,
        RoleManager $roleMgr,
        PanelDatabase $panelDb,
        PanelEnvironmentChecker $checker,
        array $panelConfig = [],
        ?Csrf $csrf = null,
        ?Session $session = null,
        ?ContextManager $contextMgr = null,
        ?PanelJwtService $jwtService = null,
        ?AuditLedger $audit = null,
        ?SecretsVault $vault = null,
        ?Mfa $mfa = null,
        ?View $view = null,
        ?DomainRepository $domainRepo = null,
        ?VhostRepository $vhostRepo = null,
        ?SslCertificateRepository $sslRepo = null,
        ?Edge\Cloudflare\CloudflareDnsRepository $cfDnsRepo = null,
        ?Edge\Cloudflare\CloudflareTunnelRepository $cfTunnelRepo = null,
        ?Edge\Cloudflare\CloudflareTokenVault $cfTokenVault = null,
        ?Runtime\AppRuntimeRepository $appRepo = null,
        ?Edge\Cloudflare\ScalingPolicyRepository $scalingRepo = null,
        ?DevTools\GitDeployService $gitDeploySvc = null,
        ?DevTools\StagingService $stagingSvc = null,
        ?DevTools\CronService $cronSvc = null,
        ?Databases\DatabaseManager $dbManager = null,
        ?Files\SftpAccountService $sftpSvc = null,
        ?Mail\MailStackService $mailSvc = null,
        ?Telemetry\MetricsReader $metricsReader = null,
        ?Telemetry\ScopedLogViewer $logViewer = null,
        ?Security\SecurityCenterService $securitySvc = null,
        ?Backups\BackupEngine $backupEngine = null,
        ?Migration\MigrationEngine $migrationEngine = null,
        ?Discovery\HostInventoryService $inventorySvc = null,
        ?TenantRepository $tenantRepo = null
    ) {
        $this->auth = $auth;
        $this->roleMgr = $roleMgr;
        $this->panelDb = $panelDb;
        $this->checker = $checker;
        $this->panelConfig = $panelConfig;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->contextMgr = $contextMgr;
        $this->jwtService = $jwtService;
        $this->audit = $audit;
        $this->vault = $vault;
        $this->mfa = $mfa ?? new Mfa();
        $this->view = $view;
        $this->domainRepo = $domainRepo;
        $this->vhostRepo = $vhostRepo;
        $this->sslRepo = $sslRepo;
        $this->cfDnsRepo = $cfDnsRepo;
        $this->cfTunnelRepo = $cfTunnelRepo;
        $this->cfTokenVault = $cfTokenVault;
        $this->appRepo = $appRepo;
        $this->scalingRepo = $scalingRepo;
        $this->gitDeploySvc = $gitDeploySvc;
        $this->stagingSvc = $stagingSvc;
        $this->cronSvc = $cronSvc;
        $this->dbManager = $dbManager;
        $this->sftpSvc = $sftpSvc;
        $this->mailSvc = $mailSvc;
        $this->metricsReader = $metricsReader;
        $this->logViewer = $logViewer;
        $this->securitySvc = $securitySvc;
        $this->backupEngine = $backupEngine;
        $this->migrationEngine = $migrationEngine;
        $this->inventorySvc = $inventorySvc;
        $this->tenantRepo = $tenantRepo ?? new TenantRepository($this->panelDb);
    }

    /**
     * GET /panel — Render the DBPanel Platinum Sapphire UI Shell.
     */
    public function index(Request $request): Response
    {
        $user = $this->auth->user($request);
        $appBase = Request::getAppBase();
        if ($user === null) {
            return Response::redirect($appBase . '/auth/login/?next=' . rawurlencode($appBase . '/panel/'));
        }

        $hasPerm = $this->roleMgr->userHasPermission($user, 'panel.view');
        $availableContexts = $this->contextMgr !== null ? $this->contextMgr->listAvailableContexts($user) : [];
        $activeContext = $this->contextMgr !== null ? $this->contextMgr->resolveActiveContext($user, $this->session) : null;
        if (!$hasPerm && $activeContext === null) {
            return Response::error('Forbidden: panel.view permission required.', [], 403, [], $request->getTraceId());
        }

        $this->session?->start();
        $sessionId = $this->session?->getId() ?? '';
        $csrfToken = ($this->csrf !== null && $sessionId !== '') ? $this->csrf->generateToken($sessionId) : '';

        $environment = $this->checker->runChecks(true, false);
        $auditFilters = [];
        if (($activeContext['context_role'] ?? '') === 'user') {
            $auditFilters['actor'] = (string)($user['id'] ?? '');
        }
        $auditEntries = $this->audit !== null ? $this->audit->listEntries($auditFilters, 50) : [];
        $auditChain = $this->audit !== null ? $this->audit->verifyChain() : ['valid' => true, 'checked' => 0, 'broken_at_seq' => null, 'reason' => null];

        $secrets = [];
        if ($this->vault !== null && $activeContext !== null) {
            $secrets = $this->vault->listSecrets((string)($activeContext['tenant_id'] ?? 'global'));
        }

        $onlyTenant = (($activeContext['context_role'] ?? '') === 'user') ? (string)($activeContext['tenant_id'] ?? '') : null;
        $tenants = [];
        try {
            $tenants = $this->tenantRepo->listAll($onlyTenant);
        } catch (\Throwable) {
            $tenants = [];
        }
        $domains = $this->domainRepo !== null ? $this->domainRepo->listAll($onlyTenant) : [];
        $vhosts = $this->vhostRepo !== null ? $this->vhostRepo->listAll($onlyTenant) : [];
        $sslCerts = $this->sslRepo !== null ? $this->sslRepo->listAll($onlyTenant) : [];
        $cfTokens = $this->cfTokenVault !== null ? $this->cfTokenVault->listTokens($onlyTenant) : [];
        $cfTunnels = $this->cfTunnelRepo !== null ? $this->cfTunnelRepo->listAll($onlyTenant) : [];
        $cfDnsRecords = $this->cfDnsRepo !== null ? $this->cfDnsRepo->listRecords($onlyTenant) : [];
        $cfDnsJobs = $this->cfDnsRepo !== null ? $this->cfDnsRepo->listSyncJobs($onlyTenant, 15) : [];
        $apps = $this->appRepo !== null ? $this->appRepo->listAll($onlyTenant) : [];
        $runtimeCaps = Runtime\UserSpaceRuntime::detectCapabilities();
        $scalingPolicies = $this->scalingRepo !== null ? $this->scalingRepo->listAll($onlyTenant) : [];
        $gitPipelines = $this->gitDeploySvc !== null ? $this->gitDeploySvc->listAll($onlyTenant) : [];
        $stagingEnvs = $this->stagingSvc !== null ? $this->stagingSvc->listAll($onlyTenant) : [];
        $cronJobs = $this->cronSvc !== null ? $this->cronSvc->listAll($onlyTenant) : [];
        $databases = $this->dbManager !== null ? $this->dbManager->listAll($onlyTenant) : [];
        $dbEngines = Databases\DatabaseManager::detectEngines();
        $sftpAccounts = $this->sftpSvc !== null ? $this->sftpSvc->listAll($onlyTenant) : [];
        $mailboxes = $this->mailSvc !== null ? $this->mailSvc->listMailboxes($onlyTenant) : [];
        $mailDomains = $this->mailSvc !== null ? $this->mailSvc->listDomains($onlyTenant) : [];
        $webmailConfig = $this->mailSvc !== null ? $this->mailSvc->getWebmailConfig() : ['client' => 'Roundcube', 'launch_url' => '/webmail/'];
        $telemetrySnapshot = ($this->metricsReader !== null && $activeContext !== null)
            ? $this->metricsReader->buildSnapshot($activeContext)
            : null;
        $securityOverview = ($this->securitySvc !== null && $activeContext !== null)
            ? $this->securitySvc->getOverview($activeContext)
            : null;
        $backupsOverview = ($this->backupEngine !== null && $activeContext !== null)
            ? $this->backupEngine->getOverview($activeContext)
            : null;
        $isAdminCtx = (($activeContext['context_role'] ?? '') === 'admin' && !empty($activeContext['can_access_admin_broker']));
        $migrations = ($this->migrationEngine !== null && $isAdminCtx)
            ? $this->migrationEngine->listJobs()
            : [];
        $hostInventory = null;
        if ($isAdminCtx && $this->inventorySvc !== null) {
            try {
                $hostInventory = $this->inventorySvc->buildInventory(
                    $activeContext,
                    (string)($user['id'] ?? 'admin'),
                    $request->getTraceId()
                );
            } catch (\Throwable) {
                $hostInventory = null;
            }
        }

        $view = $this->view ?? new View(dirname(__DIR__, 2) . '/resources/views');
        $html = $view->render('panel.index', [
            'appBase' => $appBase,
            'currentUser' => $user,
            'csrfToken' => $csrfToken,
            'nonce' => Headers::getNonce(),
            'panelVersion' => (string)($this->panelConfig['version'] ?? '0.1.0-alpha'),
            'database' => $this->panelDb->getRedactedConfig(),
            'privilegeTiers' => is_array($this->panelConfig['privilege_tiers'] ?? null) ? $this->panelConfig['privilege_tiers'] : [],
            'environment' => $environment,
            'activeContext' => $activeContext,
            'availableContexts' => $availableContexts,
            'auditEntries' => $auditEntries,
            'auditChain' => $auditChain,
            'secrets' => $secrets,
            'tenants' => $tenants,
            'adminEmail' => (string)($user['email'] ?? ''),
            'domains' => $domains,
            'vhosts' => $vhosts,
            'sslCerts' => $sslCerts,
            'cfTokens' => $cfTokens,
            'cfTunnels' => $cfTunnels,
            'cfDnsRecords' => $cfDnsRecords,
            'cfDnsJobs' => $cfDnsJobs,
            'apps' => $apps,
            'runtimeCaps' => $runtimeCaps,
            'scalingPolicies' => $scalingPolicies,
            'gitPipelines' => $gitPipelines,
            'stagingEnvs' => $stagingEnvs,
            'cronJobs' => $cronJobs,
            'databases' => $databases,
            'dbEngines' => $dbEngines,
            'sftpAccounts' => $sftpAccounts,
            'mailboxes' => $mailboxes,
            'mailDomains' => $mailDomains,
            'webmailConfig' => $webmailConfig,
            'telemetrySnapshot' => $telemetrySnapshot,
            'securityOverview' => $securityOverview,
            'backupsOverview' => $backupsOverview,
            'migrations' => $migrations,
            'hostInventory' => $hostInventory,
            'wsActive' => '/panel',
        ]);

        return Response::html($html);
    }

    /**
     * GET /api/v1/panel/search — RBAC- & context-scoped Cmd+K command palette search.
     */
    public function search(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $active = $this->contextMgr?->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        $hasPerm = $this->roleMgr->userHasPermission($user, 'panel.view');
        if ($active === null && !$hasPerm) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $role = (string)($active['context_role'] ?? 'user');
        $tenantId = (string)($active['tenant_id'] ?? '');
        $isAdmin = ($role === 'admin' && !empty($active['can_access_admin_broker']));
        $q = strtolower(trim($request->getString('q', '')));

        $candidates = [
            ['id' => 'sec_overview', 'type' => 'section', 'title' => 'Overview & Tier 0 Health', 'subtitle' => 'Runtime checks, MongoDB dbpanel, and privilege tiers', 'action' => 'section:overview'],
            ['id' => 'sec_server', 'type' => 'section', 'title' => 'Server Manager (WHM)', 'subtitle' => 'Live systemd services, UFW firewall, cron builder, timezone & updates', 'action' => 'section:server'],
            ['id' => 'sec_accounts', 'type' => 'section', 'title' => 'Customer Accounts (WHM)', 'subtitle' => 'Provision isolated cPanel-style accounts, UIDs & disk quotas', 'action' => 'section:accounts'],
            ['id' => 'sec_domains', 'type' => 'section', 'title' => 'Websites, Domains & SSL', 'subtitle' => 'Guided website wizard, Nginx vhosts & Free AutoSSL', 'action' => 'section:domains'],
            ['id' => 'sec_cloudflare', 'type' => 'section', 'title' => 'Cloudflare Edge & DNS', 'subtitle' => 'Tunnels, idempotent DNS sync, dry-run diff & DDNS', 'action' => 'section:cloudflare'],
            ['id' => 'sec_apps', 'type' => 'section', 'title' => 'Rootless Apps & Multi-PHP', 'subtitle' => 'systemd --user, rootless Podman, Node/Python & INI editor', 'action' => 'section:apps'],
            ['id' => 'sec_databases', 'type' => 'section', 'title' => 'Databases (MySQL & Postgres)', 'subtitle' => 'Tenant-prefixed DBs, allowlists, 0600 dumps & restores', 'action' => 'section:databases'],
            ['id' => 'sec_files', 'type' => 'section', 'title' => 'File Manager & SFTP', 'subtitle' => 'realpath()-jailed files, Trash, Disk Usage & chrooted SFTP', 'action' => 'section:files'],
            ['id' => 'sec_mail', 'type' => 'section', 'title' => 'Mail Stack (Postfix/Dovecot/Roundcube)', 'subtitle' => 'Mailboxes, quotas, SpamAssassin, DKIM/SPF/DMARC & webmail', 'action' => 'section:mail'],
            ['id' => 'sec_telemetry', 'type' => 'section', 'title' => 'Telemetry & Scoped Logs', 'subtitle' => 'Tier 0 CPU/RAM/disk SVG gauges, cgroup v2 & redacted logs', 'action' => 'section:telemetry'],
            ['id' => 'sec_security', 'type' => 'section', 'title' => 'Security Center & Host Controls', 'subtitle' => 'Fail2Ban, IP Blocker, Hotlink, WAF, SSH Keys & Admin Controls', 'action' => 'section:security'],
            ['id' => 'sec_backups', 'type' => 'section', 'title' => 'Backups & Guided Restore', 'subtitle' => 'Incremental AES-256-GCM backups, SHA-256 verify & S3/B2 targets', 'action' => 'section:backups'],
            ['id' => 'sec_migrator', 'type' => 'section', 'title' => 'Panel Migrator (cPanel / DA / Plesk)', 'subtitle' => 'Dry-run compatibility analyzer & safe staged import', 'action' => 'section:migrator'],
            ['id' => 'sec_secrets', 'type' => 'section', 'title' => 'Secrets Vault', 'subtitle' => 'Scoped Bearer tokens encrypted with AES-256-GCM', 'action' => 'section:secrets'],
            ['id' => 'sec_audit', 'type' => 'section', 'title' => 'Audit Ledger', 'subtitle' => 'Immutable hash-chained operational audit trail', 'action' => 'section:audit'],
            ['id' => 'sec_contexts', 'type' => 'section', 'title' => 'Contexts & Access', 'subtitle' => 'Switch active admin / operator / user scope', 'action' => 'section:contexts'],
        ];

        $onlyTenant = ($role === 'user') ? $tenantId : null;
        if ($this->domainRepo !== null) {
            foreach ($this->domainRepo->listAll($onlyTenant) as $dom) {
                $candidates[] = [
                    'id' => 'dom_' . (string)($dom['id'] ?? ''),
                    'type' => 'domain',
                    'title' => (string)($dom['fqdn'] ?? ''),
                    'subtitle' => strtoupper((string)($dom['type'] ?? 'primary')) . ' · ' . (string)($dom['tenant_id'] ?? ''),
                    'action' => 'section:domains',
                ];
            }
        }
        if ($this->vhostRepo !== null) {
            foreach ($this->vhostRepo->listAll($onlyTenant) as $vh) {
                $candidates[] = [
                    'id' => 'vh_' . (string)($vh['id'] ?? ''),
                    'type' => 'vhost',
                    'title' => (string)($vh['domain'] ?? ''),
                    'subtitle' => strtoupper((string)($vh['spec']['mode'] ?? '')) . ' · ' . (string)($vh['spec']['tls_mode'] ?? 'http_only'),
                    'action' => 'section:domains',
                ];
            }
        }

        if ($isAdmin) {
            $candidates[] = ['id' => 'grant_context', 'type' => 'admin_action', 'title' => 'Grant Context Role', 'subtitle' => 'Admin-only: assign user/operator/admin context', 'action' => 'section:contexts'];
            $candidates[] = ['id' => 'tier2_broker', 'type' => 'admin_action', 'title' => 'Tier 2 Broker (panel-agent)', 'subtitle' => 'Admin-only: /run/panel/agent.sock', 'action' => 'section:overview'];
            if ($this->inventorySvc !== null && $active !== null) {
                try {
                    $inv = $this->inventorySvc->buildInventory($active, (string)($user['id'] ?? 'admin'), $request->getTraceId());
                    foreach ((array)($inv['domains'] ?? []) as $hd) {
                        $fqdn = (string)($hd['fqdn'] ?? '');
                        if ($fqdn === '') {
                            continue;
                        }
                        $candidates[] = [
                            'id' => 'hdom_' . $fqdn,
                            'type' => 'host_domain',
                            'title' => $fqdn,
                            'subtitle' => 'LIVE HOST · ' . strtoupper((string)($hd['mode'] ?? 'static')) . ' · ' . (string)($hd['source_file'] ?? ''),
                            'action' => 'section:domains',
                        ];
                    }
                    foreach ((array)($inv['databases'] ?? []) as $hdb) {
                        $dName = (string)($hdb['name'] ?? '');
                        if ($dName === '') {
                            continue;
                        }
                        $candidates[] = [
                            'id' => 'hdb_' . (string)($hdb['engine'] ?? 'db') . '_' . $dName,
                            'type' => 'host_database',
                            'title' => $dName,
                            'subtitle' => 'LIVE DB · ' . strtoupper((string)($hdb['engine'] ?? '')) . ' · ' . (string)($hdb['role'] ?? ''),
                            'action' => 'section:databases',
                        ];
                    }
                    $hMail = is_array($inv['mail'] ?? null) ? $inv['mail'] : [];
                    foreach ((array)($hMail['mailboxes'] ?? []) as $hm) {
                        $addr = (string)($hm['address'] ?? '');
                        if ($addr !== '') {
                            $candidates[] = ['id' => 'hmb_' . $addr, 'type' => 'host_mail', 'title' => $addr, 'subtitle' => 'LIVE MAILBOX · ' . (string)($hm['domain'] ?? ''), 'action' => 'section:mail'];
                        }
                    }
                    foreach ((array)($hMail['accounts'] ?? []) as $ha) {
                        $addr = (string)($ha['email_address'] ?? '');
                        if ($addr !== '') {
                            $candidates[] = ['id' => 'hma_' . $addr, 'type' => 'host_mail', 'title' => $addr, 'subtitle' => 'LIVE ACCOUNT · ' . (string)($ha['incoming_host'] ?? ''), 'action' => 'section:mail'];
                        }
                    }
                    foreach ((array)($inv['git_repos'] ?? []) as $hr) {
                        $rName = (string)($hr['full_name'] ?? $hr['name'] ?? '');
                        if ($rName !== '') {
                            $candidates[] = ['id' => 'hrepo_' . $rName, 'type' => 'host_repo', 'title' => $rName, 'subtitle' => 'LIVE GIT · ' . strtoupper((string)($hr['provider'] ?? 'git')), 'action' => 'section:apps'];
                        }
                    }
                    foreach ((array)($inv['fail2ban']['jails'] ?? []) as $fj) {
                        $jName = (string)($fj['name'] ?? '');
                        if ($jName !== '') {
                            $candidates[] = ['id' => 'hf2b_' . $jName, 'type' => 'host_fail2ban', 'title' => 'Fail2Ban: ' . $jName, 'subtitle' => (int)($fj['currently_banned'] ?? 0) . ' banned · ' . (int)($fj['total_failed'] ?? 0) . ' failed', 'action' => 'section:security'];
                        }
                    }
                } catch (\Throwable) {
                    // Non-fatal
                }
            }
        }

        if ($this->contextMgr !== null) {
            foreach ($this->contextMgr->listAvailableContexts($user) as $ctx) {
                $cr = (string)($ctx['context_role'] ?? 'user');
                $tid = (string)($ctx['tenant_id'] ?? '');
                $candidates[] = [
                    'id' => 'ctx_' . $cr . '_' . $tid,
                    'type' => 'context',
                    'title' => "Switch to " . strtoupper($cr) . " ({$tid})",
                    'subtitle' => "Max Tier {$ctx['tier_max']}",
                    'action' => "switch_context:{$cr}:{$tid}",
                    'context_role' => $cr,
                    'tenant_id' => $tid,
                ];
            }
        }

        if ($this->vault !== null && $tenantId !== '') {
            foreach ($this->vault->listSecrets($tenantId) as $sec) {
                $candidates[] = [
                    'id' => 'sec_' . (string)($sec['id'] ?? ''),
                    'type' => 'secret',
                    'title' => (string)($sec['name'] ?? ''),
                    'subtitle' => strtoupper((string)($sec['provider'] ?? '')) . ' · ' . (string)($sec['scope'] ?? ''),
                    'action' => 'section:secrets',
                ];
            }
        }

        if ($this->audit !== null) {
            $auditFilters = ($role === 'user') ? ['actor' => (string)($user['id'] ?? '')] : [];
            foreach ($this->audit->listEntries($auditFilters, 15) as $entry) {
                $candidates[] = [
                    'id' => 'aud_' . (string)($entry['id'] ?? ''),
                    'type' => 'audit',
                    'title' => (string)($entry['action'] ?? ''),
                    'subtitle' => (string)($entry['target'] ?? '') . ' · ' . (string)($entry['actor'] ?? ''),
                    'action' => 'section:audit',
                ];
            }
        }
        if ($this->sftpSvc !== null) {
            foreach ($this->sftpSvc->listAll($onlyTenant) as $acct) {
                $candidates[] = [
                    'id' => 'sftp_' . (string)($acct['id'] ?? ''),
                    'type' => 'sftp',
                    'title' => (string)($acct['username'] ?? ''),
                    'subtitle' => strtoupper((string)($acct['auth_mode'] ?? 'ssh_key')) . ' · ' . (string)($acct['tenant_slug'] ?? ''),
                    'action' => 'section:files',
                ];
            }
        }
        if ($this->mailSvc !== null) {
            foreach ($this->mailSvc->listMailboxes($onlyTenant) as $mb) {
                $candidates[] = [
                    'id' => 'mbx_' . (string)($mb['id'] ?? ''),
                    'type' => 'mailbox',
                    'title' => (string)($mb['email'] ?? ''),
                    'subtitle' => (int)($mb['quota_mb'] ?? 0) . ' MB · ' . strtoupper((string)($mb['status'] ?? 'active')),
                    'action' => 'section:mail',
                ];
            }
        }

        $items = [];
        foreach ($candidates as $item) {
            if ($q === '') {
                $items[] = $item;
            } else {
                $haystack = strtolower($item['title'] . ' ' . $item['subtitle'] . ' ' . $item['type']);
                if (str_contains($haystack, $q)) {
                    $items[] = $item;
                }
            }
            if (count($items) >= 30) {
                break;
            }
        }

        return Response::json(
            ['query' => $q, 'context' => $active, 'items' => $items],
            'Search results retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/panel/health — Authenticated DBPanel Tier 0 health & readiness check.
     */
    public function health(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $hasPerm = $this->roleMgr->userHasPermission($user, 'panel.view');
        $hasCtx = $this->contextMgr !== null && $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null) !== null;
        if (!$hasPerm && !$hasCtx) {
            return Response::error('Forbidden: panel.view permission required.', [], 403, [], $request->getTraceId());
        }

        $report = $this->checker->runChecks(true, false);
        $status = $report['ok'] ? 200 : 503;
        $message = $report['ok']
            ? 'DBPanel Tier 0 health checks passed.'
            : 'DBPanel Tier 0 health checks reported issues.';

        return Response::json(
            [
                'module' => 'DBPanel',
                'version' => (string)($this->panelConfig['version'] ?? '0.1.0-alpha'),
                'enabled' => (bool)($this->panelConfig['enabled'] ?? true),
                'app_base' => Request::getAppBase(),
                'database' => $this->panelDb->getRedactedConfig(),
                'privilege_tiers' => is_array($this->panelConfig['privilege_tiers'] ?? null)
                    ? $this->panelConfig['privilege_tiers']
                    : [],
                'environment' => $report,
            ],
            $message,
            $status,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/panel/auth/jwt — Issue a scoped HS256 Bearer JWT (with TOTP 2FA gate when enabled).
     */
    public function issueJwt(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        if ($this->jwtService === null || $this->contextMgr === null) {
            return Response::error('DBPanel JWT service is not configured.', [], 500, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $mfaVerified = false;
        $mfaRequired = !empty($user['totp_enabled']) || !empty($user['mfa_enabled']);
        if ($mfaRequired) {
            $totpSecret = (string)($user['totp_secret'] ?? '');
            $totpCode = trim((string)($body['totp_code'] ?? ''));
            if ($totpSecret === '' || $totpCode === '' || $this->mfa->verifyCodeWithTimeStep($totpSecret, $totpCode, 1, 0) === null) {
                $this->audit?->record([
                    'actor' => (string)($user['id'] ?? 'unknown'),
                    'action' => 'auth.jwt.mfa_denied',
                    'target' => 'jwt:issue',
                    'diff' => ['mfa_required' => true],
                    'syntax_check' => 'n/a',
                    'exit_code' => 403,
                    'trace_id' => $request->getTraceId(),
                    'tier' => 0,
                ]);
                return Response::error('Forbidden: valid 6-digit TOTP verification code required.', [], 403, [], $request->getTraceId());
            }
            $mfaVerified = true;
        }

        try {
            $reqRole = trim((string)($body['context_role'] ?? ''));
            $reqTenant = trim((string)($body['tenant_id'] ?? ''));
            if ($reqRole !== '' && $reqTenant !== '') {
                $context = $this->contextMgr->switchContext($user, $reqRole, $reqTenant, null, $request->getTraceId());
            } else {
                $context = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
                if ($context === null) {
                    return Response::error('Forbidden: no authorized DBPanel context available.', [], 403, [], $request->getTraceId());
                }
            }

            $ttl = isset($body['ttl_seconds']) ? (int)$body['ttl_seconds'] : 900;
            $issued = $this->jwtService->issue($user, $context, $ttl, $mfaVerified);

            $this->audit?->record([
                'actor' => (string)($user['id'] ?? 'unknown'),
                'action' => 'auth.jwt.issue',
                'target' => "context:{$context['context_role']}:{$context['tenant_id']}",
                'diff' => ['expires_in' => $issued['expires_in'], 'mfa_verified' => $mfaVerified],
                'syntax_check' => 'n/a',
                'exit_code' => 0,
                'trace_id' => $request->getTraceId(),
                'tier' => 0,
            ]);

            return Response::json(
                [
                    'token' => $issued['token'],
                    'token_type' => $issued['token_type'],
                    'expires_in' => $issued['expires_in'],
                    'expires_at' => $issued['expires_at'],
                    'context' => $context,
                ],
                'Scoped DBPanel JWT issued.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['context' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 403 ? 403 : 500, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/panel/contexts — List available & active unified contexts.
     */
    public function listContexts(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        if ($this->contextMgr === null) {
            return Response::error('DBPanel context manager is not configured.', [], 500, [], $request->getTraceId());
        }

        $available = $this->contextMgr->listAvailableContexts($user);
        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);

        return Response::json(
            [
                'active_context' => $active,
                'available_contexts' => $available,
            ],
            'DBPanel contexts retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/panel/contexts/switch — Switch active unified context (admin/operator/user).
     */
    public function switchContext(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        if ($this->contextMgr === null) {
            return Response::error('DBPanel context manager is not configured.', [], 500, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $role = trim((string)($body['context_role'] ?? ''));
        $tenantId = trim((string)($body['tenant_id'] ?? ''));

        if ($role === '' || $tenantId === '') {
            return Response::error(
                'Validation failed.',
                [
                    'context_role' => $role === '' ? ['context_role is required.'] : [],
                    'tenant_id' => $tenantId === '' ? ['tenant_id is required.'] : [],
                ],
                422,
                [],
                $request->getTraceId()
            );
        }

        try {
            $active = $this->contextMgr->switchContext($user, $role, $tenantId, $this->session, $request->getTraceId());
            return Response::json(['active_context' => $active], 'DBPanel context switched.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['context_role' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 403 ? 403 : 500, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/contexts/grant — Grant a context role to a user (admin-only).
     */
    public function grantContext(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        if ($this->contextMgr === null) {
            return Response::error('DBPanel context manager is not configured.', [], 500, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: admin context required.', [], 403, [], $request->getTraceId());
        }

        try {
            $this->contextMgr->assertAdminOnly($active, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $targetUserId = trim((string)($body['user_id'] ?? ''));
        $tenantId = trim((string)($body['tenant_id'] ?? ''));
        $role = trim((string)($body['context_role'] ?? ''));

        if ($targetUserId === '' || $tenantId === '' || $role === '') {
            return Response::error('Validation failed: user_id, tenant_id, and context_role are required.', [], 422, [], $request->getTraceId());
        }

        try {
            $grant = $this->contextMgr->grantContext($targetUserId, $tenantId, $role, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
            return Response::json(['context' => $grant], 'DBPanel context granted.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['context' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/panel/audit — List immutable AuditLedger entries and hash-chain status.
     */
    public function listAudit(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        if ($this->audit === null || $this->contextMgr === null) {
            return Response::error('DBPanel audit ledger is not configured.', [], 500, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $filters = [
            'actor' => $request->getString('actor', ''),
            'action' => $request->getString('action', ''),
            'target' => $request->getString('target', ''),
            'syntax_check' => $request->getString('syntax_check', ''),
        ];
        if (($active['context_role'] ?? '') === 'user') {
            $filters['actor'] = (string)($user['id'] ?? '');
        }

        $limit = max(1, min(500, (int)$request->get('limit', 100)));
        $entries = $this->audit->listEntries($filters, $limit);
        $chain = $this->audit->verifyChain();

        return Response::json(
            ['entries' => $entries, 'chain' => $chain],
            'DBPanel audit ledger retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/panel/secrets — List metadata-only encrypted secret summaries.
     */
    public function listSecrets(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        if ($this->vault === null || $this->contextMgr === null) {
            return Response::error('DBPanel secrets vault is not configured.', [], 500, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $tenantId = $request->getString('tenant_id', (string)($active['tenant_id'] ?? 'global'));
        $provider = $request->getString('provider', '');

        try {
            $this->contextMgr->assertTenantAccess($active, $tenantId, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $secrets = $this->vault->listSecrets($tenantId, $provider !== '' ? $provider : null);
        return Response::json(['secrets' => $secrets], 'Secret metadata retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/panel/secrets — Store a scoped secret encrypted at rest (rejects Global API Keys).
     */
    public function storeSecret(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        if ($this->vault === null || $this->contextMgr === null) {
            return Response::error('DBPanel secrets vault is not configured.', [], 500, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $tenantId = trim((string)($body['tenant_id'] ?? ($active['tenant_id'] ?? 'global')));

        try {
            $this->contextMgr->assertTenantAccess($active, $tenantId, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body['tenant_id'] = $tenantId;
        try {
            $secret = $this->vault->storeSecret($body, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
            return Response::json(['secret' => $secret], 'Scoped secret encrypted and stored.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['secret' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 409, [], $request->getTraceId());
        }
    }

    /**
     * Authenticate via DBPanel HS256 JWT first, falling back to Nexus Auth (Bearer token or SessionCookie).
     *
     * @return array<string, mixed>|null
     */
    private function authenticate(Request $request): ?array
    {
        $bearer = $request->getBearerToken();
        if ($bearer !== null && $this->jwtService !== null) {
            $claims = $this->jwtService->verify($bearer);
            if ($claims !== null) {
                return [
                    'id' => (string)$claims['sub'],
                    'roles' => array_values((array)($claims['roles'] ?? ['Member'])),
                    'guard' => 'jwt',
                    'jwt_claims' => $claims,
                ];
            }
        }

        return $this->auth->user($request);
    }

    /**
     * Enforce X-CSRF-Token on state-changing requests authenticated via SessionCookie.
     *
     * @param array<string, mixed> $user
     */
    private function verifyMutationCsrf(Request $request, array $user): ?Response
    {
        $guard = (string)($user['guard'] ?? 'session');
        if ($guard !== 'session' || $this->csrf === null) {
            return null;
        }

        $token = (string)($request->getHeader('X-CSRF-Token') ?? '');
        $sessionId = $this->session?->getId() ?? '';
        if ($token === '' || !$this->csrf->validateToken($token, $sessionId !== '' ? $sessionId : null)) {
            return Response::error('CSRF token missing or invalid.', [], 419, [], $request->getTraceId());
        }

        return null;
    }

    private function unauthorized(Request $request): Response
    {
        return Response::error(
            'Unauthorized: authentication required.',
            [],
            401,
            [],
            $request->getTraceId()
        );
    }
}
