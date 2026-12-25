<?php
declare(strict_types=1);

use Nexus\Security\Headers;
use Nexus\View\View;

$appBase = (string)($appBase ?? \Nexus\Core\Request::getAppBase());
$baseEsc = View::escape($appBase);
$nonceAttr = View::escape((string)($nonce ?? Headers::getNonce()));
$csrfTokenStr = (string)($csrfToken ?? '');
$panelVersion = (string)($panelVersion ?? '0.1.0-alpha');
$database = is_array($database ?? null) ? $database : [];
$privilegeTiers = is_array($privilegeTiers ?? null) ? $privilegeTiers : [];
$environment = is_array($environment ?? null) ? $environment : ['ok' => false, 'checks' => []];
$activeContext = is_array($activeContext ?? null) ? $activeContext : null;
$availableContexts = is_array($availableContexts ?? null) ? $availableContexts : [];
$auditEntries = is_array($auditEntries ?? null) ? $auditEntries : [];
$auditChain = is_array($auditChain ?? null) ? $auditChain : ['valid' => true, 'checked' => 0];
$secrets = is_array($secrets ?? null) ? $secrets : [];
$domains = is_array($domains ?? null) ? $domains : [];
$vhosts = is_array($vhosts ?? null) ? $vhosts : [];
$sslCerts = is_array($sslCerts ?? null) ? $sslCerts : [];
$cfTokens = is_array($cfTokens ?? null) ? $cfTokens : [];
$cfTunnels = is_array($cfTunnels ?? null) ? $cfTunnels : [];
$cfDnsRecords = is_array($cfDnsRecords ?? null) ? $cfDnsRecords : [];
$cfDnsJobs = is_array($cfDnsJobs ?? null) ? $cfDnsJobs : [];
$apps = is_array($apps ?? null) ? $apps : [];
$runtimeCaps = is_array($runtimeCaps ?? null) ? $runtimeCaps : [];
$scalingPolicies = is_array($scalingPolicies ?? null) ? $scalingPolicies : [];
$gitPipelines = is_array($gitPipelines ?? null) ? $gitPipelines : [];
$stagingEnvs = is_array($stagingEnvs ?? null) ? $stagingEnvs : [];
$cronJobs = is_array($cronJobs ?? null) ? $cronJobs : [];
$databases = is_array($databases ?? null) ? $databases : [];
$dbEngines = is_array($dbEngines ?? null) ? $dbEngines : [];
$sftpAccounts = is_array($sftpAccounts ?? null) ? $sftpAccounts : [];
$mailboxes = is_array($mailboxes ?? null) ? $mailboxes : [];
$mailDomains = is_array($mailDomains ?? null) ? $mailDomains : [];
$webmailConfig = is_array($webmailConfig ?? null) ? $webmailConfig : ['client' => 'Roundcube', 'launch_url' => '/webmail/'];
$telemetrySnapshot = is_array($telemetrySnapshot ?? null) ? $telemetrySnapshot : null;
$securityOverview = is_array($securityOverview ?? null) ? $securityOverview : null;
$backupsOverview = is_array($backupsOverview ?? null) ? $backupsOverview : null;
$migrations = is_array($migrations ?? null) ? $migrations : [];
$hostInventory = is_array($hostInventory ?? null) ? $hostInventory : null;

$cssFile = dirname(__DIR__, 3) . '/css/dbpanel.css';
$jsFile = dirname(__DIR__, 3) . '/js/dbpanel.js';
$cssVer = is_file($cssFile) ? (string)filemtime($cssFile) : '1';
$jsVer = is_file($jsFile) ? (string)filemtime($jsFile) : '1';

$activeRole = (string)($activeContext['context_role'] ?? 'user');
$activeTenant = (string)($activeContext['tenant_id'] ?? 'global');
$isAdminCtx = ($activeRole === 'admin' && !empty($activeContext['can_access_admin_broker']));
$envOk = !empty($environment['ok']);
$chainOk = !empty($auditChain['valid']);

$tenants = is_array($tenants ?? null) ? $tenants : [];
$adminEmail = (string)($adminEmail ?? '');
$clientCfgJson = json_encode([
    'appBase' => $appBase,
    'csrfToken' => $csrfTokenStr,
    'activeContext' => $activeContext,
    'isAdmin' => $isAdminCtx,
    'adminEmail' => $adminEmail,
    'tenants' => array_map(static fn(array $t): array => [
        'slug' => (string)($t['slug'] ?? ''),
        'os_username' => (string)($t['os_username'] ?? ''),
        'quota_hard_mb' => (int)($t['quota_hard_mb'] ?? $t['quota_soft_mb'] ?? 0),
    ], $tenants),
], JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // DBPanel Control Panel</title>
    <link rel="icon" type="image/x-icon" href="<?= $baseEsc ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= $baseEsc ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= $baseEsc ?>/brand/favicon-16x16.png">
    <link rel="stylesheet" href="<?= $baseEsc ?>/css/theme.css">
    <link rel="stylesheet" href="<?= $baseEsc ?>/css/dbpanel.css?v=<?= View::escape($cssVer) ?>">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php
    $wsSubmenu = [
        'parent' => '/panel',
        'heading' => 'DBPanel Control Plane',
        'items' => [
            ['divider' => true, 'label' => 'Server (WHM)'],
            ['label' => 'Overview & Health', 'active' => true, 'attrs' => ['data-dbp-tab' => 'overview']],
            ['label' => 'Server Manager', 'attrs' => ['data-dbp-tab' => 'server']],
            ['label' => 'Customer Accounts', 'attrs' => ['data-dbp-tab' => 'accounts']],
            ['label' => 'Security & Firewall', 'attrs' => ['data-dbp-tab' => 'security']],
            ['label' => 'Telemetry & Logs', 'attrs' => ['data-dbp-tab' => 'telemetry']],
            ['label' => 'Secrets Vault', 'attrs' => ['data-dbp-tab' => 'secrets']],
            ['label' => 'Audit Ledger', 'attrs' => ['data-dbp-tab' => 'audit']],
            ['label' => 'Access & Contexts', 'attrs' => ['data-dbp-tab' => 'contexts']],
            ['divider' => true, 'label' => 'Websites & Apps (cPanel)'],
            ['label' => 'Websites, Domains & SSL', 'attrs' => ['data-dbp-tab' => 'domains']],
            ['label' => 'Cloudflare Edge & DNS', 'attrs' => ['data-dbp-tab' => 'cloudflare']],
            ['label' => 'Apps & PHP', 'attrs' => ['data-dbp-tab' => 'apps']],
            ['label' => 'Databases', 'attrs' => ['data-dbp-tab' => 'databases']],
            ['label' => 'File Manager & SFTP', 'attrs' => ['data-dbp-tab' => 'files']],
            ['label' => 'Mail Stack', 'attrs' => ['data-dbp-tab' => 'mail']],
            ['label' => 'Backups & Restore', 'attrs' => ['data-dbp-tab' => 'backups']],
            ['label' => 'Migrator', 'attrs' => ['data-dbp-tab' => 'migrator']],
        ],
    ];
            include dirname(__DIR__) . '/partials/workspace_nav.php';
        ?>
        <main class="nx-admin-main dbp-main">
            <div class="dbp-container">
                <header class="dbp-header">
                    <div class="dbp-brand">
                        <span class="dbp-badge">NO-ROOT PANEL</span>
                        <div>
                            <h1 class="dbp-title">DBPanel Control Plane</h1>
                            <p class="dbp-subtitle">v<?= View::escape($panelVersion) ?> · Tier 0 Unprivileged Shell · MongoDB <code><?= View::escape((string)($database['database'] ?? 'dbpanel')) ?></code></p>
                        </div>
                    </div>

                    <div class="dbp-controls">
                        <div class="dbp-context-box">
                            <span id="dbpRoleBadge" class="dbp-role-badge dbp-role-<?= View::escape($activeRole) ?>"><?= View::escape(strtoupper($activeRole)) ?></span>
                            <label for="dbpContextSelect" class="sr-only">Switch DBPanel context</label>
                            <select id="dbpContextSelect" class="dbp-select" aria-label="Active DBPanel context">
                                <?php foreach ($availableContexts as $ctx): ?>
                                    <?php
                                        $cr = (string)($ctx['context_role'] ?? 'user');
                                        $tid = (string)($ctx['tenant_id'] ?? '');
                                        $val = $cr . ':' . $tid;
                                        $isSel = ($cr === $activeRole && $tid === $activeTenant);
                                    ?>
                                    <option value="<?= View::escape($val) ?>"<?= $isSel ? ' selected' : '' ?>>
                                        <?= View::escape(strtoupper($cr) . ' · ' . $tid . ' (Tier ' . (int)($ctx['tier_max'] ?? 0) . ')') ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <button type="button" id="dbpCmdKBtn" class="dbp-cmdk-btn" aria-label="Open Command Palette (Cmd+K)">
                            <span>Search…</span>
                            <kbd>⌘K</kbd>
                        </button>
                    </div>
                </header>

                <div id="dbpToast" class="dbp-toast" role="status" aria-live="polite" hidden></div>

                <!-- Overview & Tier 0 Health -->
                <section id="sec-overview" class="dbp-section is-active">
                    <div class="dbp-stats-grid">
                        <div class="dbp-stat-card">
                            <span class="dbp-stat-label">Tier 0 Status</span>
                            <strong class="dbp-stat-value <?= $envOk ? 'is-ok' : 'is-bad' ?>"><?= $envOk ? 'HEALTHY' : 'DEGRADED' ?></strong>
                            <span class="dbp-stat-hint">Zero-sudo web plane</span>
                        </div>
                        <div class="dbp-stat-card">
                            <span class="dbp-stat-label">Database Target</span>
                            <strong class="dbp-stat-value dbp-mono"><?= View::escape((string)($database['database'] ?? 'dbpanel')) ?></strong>
                            <span class="dbp-stat-hint"><?= View::escape(strtoupper((string)($database['driver'] ?? 'mongodb'))) ?> 8.0 · least privilege</span>
                        </div>
                        <div class="dbp-stat-card">
                            <span class="dbp-stat-label">Audit Hash Chain</span>
                            <strong id="dbpStatChain" class="dbp-stat-value <?= $chainOk ? 'is-ok' : 'is-bad' ?>"><?= $chainOk ? 'VERIFIED' : 'BROKEN' ?></strong>
                            <span class="dbp-stat-hint"><?= (int)($auditChain['checked'] ?? 0) ?> chained entries</span>
                        </div>
                        <div class="dbp-stat-card">
                            <span class="dbp-stat-label">Active Scope</span>
                            <strong id="dbpStatScope" class="dbp-stat-value dbp-mono"><?= View::escape($activeRole . ':' . $activeTenant) ?></strong>
                            <span class="dbp-stat-hint">Max Tier <?= (int)($activeContext['tier_max'] ?? 0) ?></span>
                        </div>
                        <?php if ($isAdminCtx && $hostInventory !== null): ?>
                            <?php
                                $invCounts = is_array($hostInventory['counts'] ?? null) ? $hostInventory['counts'] : [];
                                $invEngines = is_array($invCounts['engines'] ?? null) ? implode(' · ', $invCounts['engines']) : '—';
                            ?>
                            <div class="dbp-stat-card">
                                <span class="dbp-stat-label">Live Host Domains</span>
                                <strong id="dbpStatHostDomains" class="dbp-stat-value is-ok"><?= (int)($invCounts['domains'] ?? 0) ?></strong>
                                <span class="dbp-stat-hint"><?= (int)($invCounts['certificates'] ?? 0) ?> Let's Encrypt certs</span>
                            </div>
                            <div class="dbp-stat-card">
                                <span class="dbp-stat-label">Live Server Databases</span>
                                <strong id="dbpStatHostDbs" class="dbp-stat-value is-ok"><?= (int)($invCounts['databases'] ?? 0) ?></strong>
                                <span class="dbp-stat-hint"><?= View::escape($invEngines) ?></span>
                            </div>
                            <div class="dbp-stat-card">
                                <span class="dbp-stat-label">Live Mail &amp; Aliases</span>
                                <strong id="dbpStatHostMail" class="dbp-stat-value is-ok"><?= (int)($invCounts['mail_items'] ?? 0) ?></strong>
                                <span class="dbp-stat-hint"><?= (int)($hostInventory['mail']['messages_count'] ?? 0) ?> messages</span>
                            </div>
                            <div class="dbp-stat-card">
                                <span class="dbp-stat-label">Host Services / Fail2Ban</span>
                                <strong id="dbpStatHostServices" class="dbp-stat-value is-ok"><?= (int)($invCounts['services'] ?? 0) ?></strong>
                                <span class="dbp-stat-hint"><?= (int)($invCounts['fail2ban_jails'] ?? 0) ?> jails · <?= (int)($invCounts['fail2ban_banned'] ?? 0) ?> banned</span>
                            </div>
                        <?php endif; ?>
                    </div>

                    <div class="dbp-card">
                        <div class="dbp-card-head">
                            <h2>Tier 0 Environment &amp; Privilege Checks</h2>
                        </div>
                        <div class="dbp-table-wrap">
                            <table class="dbp-table">
                                <thead>
                                    <tr>
                                        <th>Status</th>
                                        <th>Check</th>
                                        <th>Details</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ((array)($environment['checks'] ?? []) as $chk): ?>
                                        <?php
                                            $passed = !empty($chk['passed']);
                                            $sev = (string)($chk['severity'] ?? 'required');
                                            $pillClass = $passed ? ($sev === 'info' ? 'pill-info' : 'pill-ok') : 'pill-bad';
                                            $pillText = $passed ? ($sev === 'info' ? 'INFO' : 'PASS') : 'FAIL';
                                        ?>
                                        <tr>
                                            <td><span class="dbp-pill <?= $pillClass ?>"><?= $pillText ?></span></td>
                                            <td><strong><?= View::escape((string)($chk['name'] ?? '')) ?></strong></td>
                                            <td class="dbp-muted"><?= View::escape((string)($chk['details'] ?? '')) ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>

                    <div class="dbp-tiers-grid">
                        <?php foreach ($privilegeTiers as $tier): ?>
                            <article class="dbp-card dbp-tier-card">
                                <span class="dbp-tier-tag">TIER <?= (int)($tier['tier'] ?? 0) ?></span>
                                <h3><?= View::escape((string)($tier['name'] ?? '')) ?></h3>
                                <p class="dbp-muted dbp-small"><?= View::escape((string)($tier['execution_context'] ?? '')) ?></p>
                                <ul class="dbp-tier-list">
                                    <?php foreach ((array)($tier['responsibilities'] ?? []) as $resp): ?>
                                        <li><?= View::escape((string)$resp) ?></li>
                                    <?php endforeach; ?>
                                </ul>
                            </article>
                        <?php endforeach; ?>
                    </div>
                </section>

                <?php include __DIR__ . '/server.php'; ?>

                <?php include __DIR__ . '/accounts.php'; ?>

                <?php include __DIR__ . '/domains.php'; ?>

                <?php include __DIR__ . '/cloudflare.php'; ?>

                <?php include __DIR__ . '/apps.php'; ?>

                <?php include __DIR__ . '/databases.php'; ?>

                <?php include __DIR__ . '/files.php'; ?>

                <?php include __DIR__ . '/mail.php'; ?>

                <?php include __DIR__ . '/telemetry.php'; ?>

                <?php include __DIR__ . '/security.php'; ?>

                <?php include __DIR__ . '/backups.php'; ?>

                <?php include __DIR__ . '/migrator.php'; ?>

                <!-- Secrets Vault -->
                <section id="sec-secrets" class="dbp-section" hidden>
                    <div class="dbp-card">
                        <div class="dbp-card-head">
                            <div>
                                <h2>Encrypted Secrets Vault (Metadata Only)</h2>
                                <p class="dbp-muted dbp-small">AES-256-GCM with per-record AAD binding. Cloudflare Global API Keys are strictly rejected; raw tokens are never returned to the browser.</p>
                            </div>
                        </div>

                        <form id="dbpSecretForm" class="dbp-inline-form">
                            <input type="text" name="name" placeholder="Secret name (e.g. cf_dns_prod)" required maxlength="80" class="dbp-input">
                            <select name="provider" class="dbp-select">
                                <option value="cloudflare">Cloudflare</option>
                                <option value="proxmox">Proxmox</option>
                                <option value="s3">S3</option>
                                <option value="b2">Backblaze B2</option>
                                <option value="git">Git</option>
                                <option value="smtp">SMTP</option>
                                <option value="custom">Custom</option>
                            </select>
                            <input type="text" name="scope" placeholder="Scope (e.g. zone:dns:edit)" required class="dbp-input">
                            <input type="password" name="value" placeholder="Scoped Bearer Token" required autocomplete="new-password" class="dbp-input">
                            <button type="submit" class="dbp-btn-primary">Store Secret</button>
                        </form>

                        <div class="dbp-table-wrap">
                            <table class="dbp-table">
                                <thead>
                                    <tr>
                                        <th>Name</th>
                                        <th>Provider</th>
                                        <th>Scope</th>
                                        <th>Tenant</th>
                                        <th>Key Ver</th>
                                        <th>Expires</th>
                                        <th>Status</th>
                                    </tr>
                                </thead>
                                <tbody id="dbpSecretsBody">
                                    <?php if ($secrets === []): ?>
                                        <tr><td colspan="7" class="dbp-empty">No scoped secrets stored for this context yet.</td></tr>
                                    <?php else: ?>
                                        <?php foreach ($secrets as $sec): ?>
                                            <tr>
                                                <td class="dbp-mono"><?= View::escape((string)($sec['name'] ?? '')) ?></td>
                                                <td><?= View::escape(strtoupper((string)($sec['provider'] ?? ''))) ?></td>
                                                <td class="dbp-mono"><?= View::escape((string)($sec['scope'] ?? '')) ?></td>
                                                <td class="dbp-mono"><?= View::escape((string)($sec['tenant_id'] ?? '')) ?></td>
                                                <td>v<?= (int)($sec['key_version'] ?? 1) ?></td>
                                                <td class="dbp-muted"><?= View::escape((string)($sec['expires_at'] ?? '—')) ?></td>
                                                <td><span class="dbp-pill <?= !empty($sec['is_revoked']) ? 'pill-bad' : 'pill-ok' ?>"><?= !empty($sec['is_revoked']) ? 'REVOKED' : 'ACTIVE' ?></span></td>
                                            </tr>
                                        <?php endforeach; ?>
                                    <?php endif; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </section>

                <!-- Audit Ledger -->
                <section id="sec-audit" class="dbp-section" hidden>
                    <div class="dbp-card">
                        <div class="dbp-card-head">
                            <div>
                                <h2>Immutable Audit Ledger</h2>
                                <p class="dbp-muted dbp-small">Append-only hash-chained ledger. All privileged handshakes, context switches, and secret mutations are recorded.</p>
                            </div>
                            <span id="dbpAuditChainBanner" class="dbp-pill <?= $chainOk ? 'pill-ok' : 'pill-bad' ?>">
                                <?= $chainOk ? 'CHAIN VERIFIED (' . (int)($auditChain['checked'] ?? 0) . ')' : 'CHAIN BROKEN' ?>
                            </span>
                        </div>

                        <form id="dbpAuditFilterForm" class="dbp-inline-form">
                            <input type="text" name="actor" placeholder="Actor" class="dbp-input">
                            <input type="text" name="action" placeholder="Action (e.g. context.switch)" class="dbp-input">
                            <input type="text" name="target" placeholder="Target" class="dbp-input">
                            <select name="syntax_check" class="dbp-select">
                                <option value="">Any syntax_check</option>
                                <option value="pass">pass</option>
                                <option value="fail">fail</option>
                                <option value="n/a">n/a</option>
                            </select>
                            <button type="submit" class="dbp-btn-primary">Filter</button>
                        </form>

                        <div class="dbp-table-wrap">
                            <table class="dbp-table">
                                <thead>
                                    <tr>
                                        <th>#</th>
                                        <th>Timestamp</th>
                                        <th>Actor</th>
                                        <th>Action</th>
                                        <th>Target</th>
                                        <th>Diff Hash</th>
                                        <th>Syntax</th>
                                        <th>Exit</th>
                                        <th>Tier</th>
                                    </tr>
                                </thead>
                                <tbody id="dbpAuditBody">
                                    <?php if ($auditEntries === []): ?>
                                        <tr><td colspan="9" class="dbp-empty">No audit ledger entries recorded yet.</td></tr>
                                    <?php else: ?>
                                        <?php foreach ($auditEntries as $row): ?>
                                            <tr>
                                                <td class="dbp-mono"><?= (int)($row['seq'] ?? 0) ?></td>
                                                <td class="dbp-mono dbp-small"><?= View::escape((string)($row['timestamp'] ?? '')) ?></td>
                                                <td class="dbp-mono"><?= View::escape((string)($row['actor'] ?? '')) ?></td>
                                                <td class="dbp-mono"><?= View::escape((string)($row['action'] ?? '')) ?></td>
                                                <td class="dbp-mono dbp-small"><?= View::escape((string)($row['target'] ?? '')) ?></td>
                                                <td class="dbp-mono dbp-small"><?= View::escape(substr((string)($row['diff_hash'] ?? ''), 0, 12)) ?>…</td>
                                                <td><span class="dbp-pill pill-info"><?= View::escape((string)($row['syntax_check'] ?? 'n/a')) ?></span></td>
                                                <td class="dbp-mono"><?= (int)($row['exit_code'] ?? 0) ?></td>
                                                <td>T<?= (int)($row['tier'] ?? 0) ?></td>
                                            </tr>
                                        <?php endforeach; ?>
                                    <?php endif; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </section>

                <!-- Contexts & Access -->
                <section id="sec-contexts" class="dbp-section" hidden>
                    <div class="dbp-card">
                        <div class="dbp-card-head">
                            <h2>Unified Contexts &amp; Access</h2>
                        </div>
                        <div class="dbp-table-wrap">
                            <table class="dbp-table">
                                <thead>
                                    <tr>
                                        <th>Role</th>
                                        <th>Tenant Scope</th>
                                        <th>Max Tier</th>
                                        <th>Admin Broker</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($availableContexts as $ctx): ?>
                                        <tr>
                                            <td><span class="dbp-role-badge dbp-role-<?= View::escape((string)($ctx['context_role'] ?? 'user')) ?>"><?= View::escape(strtoupper((string)($ctx['context_role'] ?? 'user'))) ?></span></td>
                                            <td class="dbp-mono"><?= View::escape((string)($ctx['tenant_id'] ?? '')) ?></td>
                                            <td>Tier <?= (int)($ctx['tier_max'] ?? 0) ?></td>
                                            <td><?= !empty($ctx['can_access_admin_broker']) ? 'Allowed' : 'Denied' ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>

                        <?php if ($isAdminCtx): ?>
                            <div class="dbp-divider-top">
                                <h3>Grant Context Role (Admin Only)</h3>
                                <form id="dbpGrantForm" class="dbp-inline-form">
                                    <input type="text" name="user_id" placeholder="Target User ID (e.g. usr_...)" required class="dbp-input">
                                    <input type="text" name="tenant_id" placeholder="Tenant ID or global" required class="dbp-input">
                                    <select name="context_role" class="dbp-select">
                                        <option value="user">user (Tier 0)</option>
                                        <option value="operator">operator (Tier 1)</option>
                                        <option value="admin">admin (Tier 2, global only)</option>
                                    </select>
                                    <button type="submit" class="dbp-btn-primary">Grant Context</button>
                                </form>
                            </div>
                        <?php endif; ?>
                    </div>
                </section>
            </div>
        </main>
    </div>

    <!-- Cmd+K Command Palette Modal -->
    <div id="dbpCmdKModal" class="dbp-modal-backdrop" role="dialog" aria-modal="true" aria-label="DBPanel Command Palette" hidden>
        <div class="dbp-modal">
            <div class="dbp-modal-search">
                <input type="text" id="dbpCmdKInput" placeholder="Search sections, contexts, secrets, or audit actions…" autocomplete="off">
                <kbd>Esc</kbd>
            </div>
            <ul id="dbpCmdKResults" class="dbp-modal-results" role="listbox"></ul>
            <div class="dbp-modal-foot">
                <span>↑↓ Navigate</span>
                <span>↵ Execute</span>
                <span>Esc Close</span>
            </div>
        </div>
    </div>

    <!-- Shared Floating Help Popover -->
    <div id="dbpHelpPopover" class="dbp-help-popover" role="dialog" aria-modal="false" hidden>
        <div class="dbp-help-pop-head">
            <strong id="dbpHelpPopTitle">Help</strong>
            <button type="button" id="dbpHelpPopClose" class="dbp-help-pop-close" aria-label="Close help">×</button>
        </div>
        <p id="dbpHelpPopBody" class="dbp-help-pop-body"></p>
    </div>

    <!-- Quick + New Customer Account Modal (WHM) -->
    <div id="dbpNewAccountModal" class="dbp-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="dbpNewAccModalTitle" hidden>
        <div class="dbp-modal dbp-modal-form">
            <div class="dbp-card-head">
                <div>
                    <h2 id="dbpNewAccModalTitle">Create Customer Account (WHM)</h2>
                    <p class="dbp-muted dbp-small">Creates an isolated Linux account, private folder, and disk quota — then selects it automatically.</p>
                </div>
                <button type="button" id="dbpNewAccCloseBtn" class="dbp-btn-secondary dbp-btn-sm" aria-label="Close modal">×</button>
            </div>
            <form id="dbpQuickAccountForm" class="dbp-guided-form">
                <div class="dbp-field">
                    <div class="dbp-label-row">
                        <label class="dbp-label" for="dbpQuickAccSlug">Account Name (Slug) <span class="dbp-req">*</span></label>
                    </div>
                    <input type="text" id="dbpQuickAccSlug" name="slug" data-dbp-sanitize="slug" placeholder="e.g. my_sites or client_acme" required minlength="3" maxlength="32" class="dbp-input">
                    <span class="dbp-hint">Lowercase letters, numbers, underscores, or hyphens (3–32 chars).</span>
                </div>
                <div class="dbp-field">
                    <div class="dbp-label-row">
                        <label class="dbp-label" for="dbpQuickAccUser">Linux Username <span class="dbp-req">*</span></label>
                    </div>
                    <input type="text" id="dbpQuickAccUser" name="os_username" data-dbp-sanitize="osuser" placeholder="Auto-filled from Account Name" required minlength="3" maxlength="28" class="dbp-input dbp-mono">
                    <span class="dbp-hint">Owns files under <code>/srv/tenants/&lt;username&gt;</code>.</span>
                </div>
                <div class="dbp-field">
                    <div class="dbp-label-row">
                        <label class="dbp-label" for="dbpQuickAccQuota">Disk Space Limit</label>
                    </div>
                    <select id="dbpQuickAccQuota" name="quota_mb" class="dbp-select">
                        <option value="1024">Starter — 1 GB (1,024 MB)</option>
                        <option value="5120" selected>Standard — 5 GB (5,120 MB)</option>
                        <option value="20480">Pro — 20 GB (20,480 MB)</option>
                        <option value="51200">Enterprise — 50 GB (51,200 MB)</option>
                    </select>
                </div>
                <div id="dbpQuickAccError" class="dbp-preflight-card is-warn" hidden></div>
                <div class="dbp-form-actions">
                    <button type="button" id="dbpNewAccCancelBtn" class="dbp-btn-secondary">Cancel</button>
                    <button type="submit" id="dbpQuickAccSubmitBtn" class="dbp-btn-primary">Create &amp; Select Account</button>
                </div>
            </form>
        </div>
    </div>

    <script id="dbpanelConfig" type="application/json" nonce="<?= $nonceAttr ?>"><?= $clientCfgJson ?></script>
    <script src="<?= $baseEsc ?>/js/dbpanel.js?v=<?= View::escape($jsVer) ?>" nonce="<?= $nonceAttr ?>" defer></script>
</body>
</html>
