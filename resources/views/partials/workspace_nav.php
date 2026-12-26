<?php
declare(strict_types=1);

/**
 * Dreambox Nexus: Vertical Workspace Menu Bar (Admin / SecOps consoles)
 *
 * Collapsible, RBAC-aware vertical sidebar rail with complete inline SVG
 * iconography, grouped navigation, Command Palette launcher, and Active
 * Identity summary. Visibility here is a UX affordance only; every
 * destination enforces its own server-side authorization gate.
 */

$wsAppBase = (string)($appBase ?? \Nexus\Core\Request::getAppBase());
$wsUser = (isset($currentUser) && is_array($currentUser)) ? $currentUser : ((isset($user) && is_array($user)) ? $user : []);
$wsRoles = (array)($wsUser['roles'] ?? ($_SESSION['user_roles'] ?? []));
$wsGroups = (array)($wsUser['groups'] ?? ($_SESSION['user_groups'] ?? []));

$wsSuper = in_array('SuperAdmin', $wsRoles, true);
$wsAdmin = $wsSuper || in_array('Admin', $wsRoles, true);
$wsSecOps = $wsSuper || in_array('SecurityOfficer', $wsRoles, true) || in_array('SecOps', $wsGroups, true);
$wsMail = $wsAdmin || $wsSecOps || !empty($wsUser['mail_access']) || !empty($_SESSION['mail_access']);
// Fallback: anyone who reached an admin console but carries no recognised role flag still gets the full rail
if (!$wsAdmin && !$wsSecOps) {
    $wsAdmin = true;
}

$wsPath = rawurldecode((string)(parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/'));
if ($wsAppBase !== '' && str_starts_with($wsPath, $wsAppBase)) {
    $wsPath = substr($wsPath, strlen($wsAppBase));
}
$wsPath = '/' . trim($wsPath, '/');
if (isset($wsActive) && is_string($wsActive) && $wsActive !== '') {
    $wsPath = $wsActive;
}

$wsEmail = (string)($wsUser['email'] ?? ($_SESSION['user_email'] ?? ''));
$wsName = (string)($wsUser['name'] ?? ($_SESSION['user_name'] ?? ($wsEmail !== '' ? $wsEmail : 'Operator')));
$wsInitial = strtoupper(substr($wsName !== '' ? $wsName : 'U', 0, 1));
$wsPrimaryRole = (string)($wsRoles[0] ?? 'Member');

/** @var array<string, string> $wsIcons Static SVG path markup (no user input). */
$wsIcons = [
    'users'  => '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    'key'    => '<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>',
    'layers' => '<path d="M12 2 2 7l10 5 10-5-10-5z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/>',
    'user'   => '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
    'inbox'  => '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    'scroll' => '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M16 13H8"/><path d="M16 17H8"/>',
    'server' => '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/>',
    'brain'  => '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>',
    'radar'  => '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><path d="m12 12 7-7"/>',
    'mail'   => '<path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><path d="m22 6-10 7L2 6"/>',
    'check'  => '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="M22 4 12 14.01l-3-3"/>',
    'pulse'  => '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    'book'   => '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>',
    'code'   => '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>',
    'kanban' => '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M9 3v18"/><path d="M15 3v12"/>',
    'git'    => '<circle cx="18" cy="18" r="3"/><circle cx="6" cy="6" r="3"/><path d="M6 21V9a9 9 0 0 0 9 9"/><path d="M18 15V9a3 3 0 0 0-3-3h-3"/>',
    'vault'  => '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="12" cy="12" r="3.5"/><path d="M12 8.5v-1"/><path d="M12 16.5v-1"/><path d="M8.5 12h-1"/><path d="M16.5 12h-1"/>',
];

$wsGroupsDef = [
    'Project Management' => [
        ['/projects', 'Projects Hub', 'kanban', true],
        ['/projects/dashboard', 'Executive Dashboard', 'pulse', true],
        ['/projects/portfolio', 'Portfolio', 'layers', true],
        ['/projects/reports', 'Reports Studio', 'scroll', true],
        ['/projects/issues', 'Report Issue', 'inbox', true],
        ['/projects/agents', 'AI Agents & Tokens', 'key', $wsAdmin || $wsSecOps || in_array('Developer', $wsRoles, true)],
    ],
    'Identity & Access' => [
        ['/admin/users', 'Users', 'users', $wsAdmin],
        ['/admin/roles', 'Roles & Matrix', 'key', $wsAdmin],
        ['/admin/groups', 'Identity Groups', 'layers', $wsAdmin],
        ['/account', 'Account & MFA', 'user', true],
    ],
    'Operations & SecOps' => [
        ['/panel', 'DBPanel', 'server', $wsAdmin || $wsSecOps || in_array('Developer', $wsRoles, true)],
        ['/admin/inquiries', 'Inquiries Vault', 'inbox', $wsAdmin || $wsSecOps],
        ['/admin/audit', 'Audit Trail', 'scroll', $wsAdmin],
        ['/admin/server-security', 'Server Security', 'server', $wsAdmin || $wsSecOps],
        ['/admin/second-brain', 'Second Brain DB', 'brain', $wsAdmin || $wsSecOps],
        ['/nexus/monitor', 'SecOps Cockpit', 'radar', $wsSecOps || $wsSuper],
    ],
    'Platform & Tools' => [
        ['/assets', 'Asset Manager', 'vault', true],
        ['/git', 'Git Workspace', 'git', true],
        ['/mail', 'Webmail', 'mail', $wsMail],
        ['/compliance', 'Compliance', 'check', true],
        ['/health', 'System Health', 'pulse', true],
        ['/docs', 'OpenAPI Docs', 'book', true],
        ['/ui', 'UI System', 'code', true],
    ],
];

// Auto-build folder-tree submenu for Project Hub views when inside a specific project
$wsActiveSubmenu = (isset($wsSubmenu) && is_array($wsSubmenu)) ? $wsSubmenu : null;
if ($wsActiveSubmenu === null && isset($project) && is_array($project) && !empty($project['id']) && str_starts_with($wsPath, '/projects')) {
    $pmPid = rawurlencode((string)$project['id']);
    $pmCur = (string)($pmSubnavActive ?? '');
    if ($pmCur === '') {
        foreach (['board', 'backlog', 'roadmap', 'workload', 'timesheets', 'mission-control', 'automations', 'approvals'] as $pmSlug) {
            if (str_contains($wsPath, '/' . $pmSlug)) {
                $pmCur = $pmSlug;
                break;
            }
        }
    }
    $pmKey = trim((string)($project['project_key'] ?? ''));
    $wsActiveSubmenu = [
        'parent' => '/projects',
        'heading' => $pmKey !== '' ? $pmKey : 'Project Views',
        'items' => [
            ['label' => 'Board & Sheet', 'href' => '/projects/' . $pmPid . '/board', 'active' => $pmCur === 'board'],
            ['label' => 'Sprints', 'href' => '/projects/' . $pmPid . '/backlog', 'active' => $pmCur === 'backlog'],
            ['label' => 'Gantt & Roadmap', 'href' => '/projects/' . $pmPid . '/roadmap', 'active' => $pmCur === 'roadmap'],
            ['label' => 'Workload', 'href' => '/projects/' . $pmPid . '/workload', 'active' => $pmCur === 'workload'],
            ['label' => 'Timesheets', 'href' => '/projects/' . $pmPid . '/timesheets', 'active' => $pmCur === 'timesheets'],
            ['label' => 'Portfolio', 'href' => '/projects/portfolio', 'active' => $pmCur === 'portfolio'],
            ['label' => 'Reports', 'href' => '/projects/reports?project_id=' . $pmPid, 'active' => $pmCur === 'reports'],
            ['label' => 'Mission Control', 'href' => '/projects/' . $pmPid . '/mission-control', 'active' => $pmCur === 'mission-control'],
            ['label' => 'MCP', 'href' => '/projects/' . $pmPid . '/automations', 'active' => $pmCur === 'automations'],
            ['label' => 'Approvals', 'href' => '/projects/' . $pmPid . '/approvals', 'active' => $pmCur === 'approvals'],
        ],
    ];
}
$wsSubmenuParent = is_array($wsActiveSubmenu) ? (string)($wsActiveSubmenu['parent'] ?? '') : '';
$wsSubmenuItems = (is_array($wsActiveSubmenu) && is_array($wsActiveSubmenu['items'] ?? null)) ? $wsActiveSubmenu['items'] : [];
$wsSubmenuHeading = is_array($wsActiveSubmenu) ? trim((string)($wsActiveSubmenu['heading'] ?? '')) : '';

// Central catalog of deep-link submenus so every multi-section app shows the `>` folder arrow
$wsCatalogSubmenus = [
    '/panel' => [
        'heading' => 'DBPanel Control Plane',
        'items' => [
            ['divider' => true, 'label' => 'Server (WHM)'],
            ['label' => 'Overview & Health', 'href' => '/panel/?tab=overview'],
            ['label' => 'Server Manager', 'href' => '/panel/?tab=server'],
            ['label' => 'Customer Accounts', 'href' => '/panel/?tab=accounts'],
            ['label' => 'Security & Firewall', 'href' => '/panel/?tab=security'],
            ['label' => 'Telemetry & Logs', 'href' => '/panel/?tab=telemetry'],
            ['label' => 'Secrets Vault', 'href' => '/panel/?tab=secrets'],
            ['label' => 'Audit Ledger', 'href' => '/panel/?tab=audit'],
            ['label' => 'Access & Contexts', 'href' => '/panel/?tab=contexts'],
            ['divider' => true, 'label' => 'Websites & Apps (cPanel)'],
            ['label' => 'Websites, Domains & SSL', 'href' => '/panel/?tab=domains'],
            ['label' => 'Cloudflare Edge & DNS', 'href' => '/panel/?tab=cloudflare'],
            ['label' => 'Apps & PHP', 'href' => '/panel/?tab=apps'],
            ['label' => 'Databases', 'href' => '/panel/?tab=databases'],
            ['label' => 'File Manager & SFTP', 'href' => '/panel/?tab=files'],
            ['label' => 'Mail Stack', 'href' => '/panel/?tab=mail'],
            ['label' => 'Backups & Restore', 'href' => '/panel/?tab=backups'],
            ['label' => 'Migrator', 'href' => '/panel/?tab=migrator'],
        ],
    ],
    '/admin/server-security' => [
        'heading' => 'Audit Domains',
        'items' => [
            ['label' => 'All Checks', 'href' => '/admin/server-security/?tab=all'],
            ['label' => 'PHP Runtime', 'href' => '/admin/server-security/?tab=php_runtime'],
            ['label' => 'Web Server', 'href' => '/admin/server-security/?tab=web_server'],
            ['label' => 'TLS & Transport', 'href' => '/admin/server-security/?tab=transport_tls'],
            ['label' => 'Filesystem', 'href' => '/admin/server-security/?tab=filesystem_perms'],
            ['label' => 'OS & Kernel', 'href' => '/admin/server-security/?tab=os_kernel'],
            ['label' => 'Network & Ports', 'href' => '/admin/server-security/?tab=network_ports'],
            ['label' => 'Remediation Queue', 'href' => '/admin/server-security/?tab=remediation'],
        ],
    ],
    '/admin/second-brain' => [
        'heading' => 'Monitor Views',
        'items' => [
            ['label' => 'Overview & Audit', 'href' => '/admin/second-brain/?tab=overview'],
            ['label' => 'Documents', 'href' => '/admin/second-brain/?tab=docs'],
            ['label' => 'KV State', 'href' => '/admin/second-brain/?tab=state'],
            ['label' => 'Hybrid Search', 'href' => '/admin/second-brain/?tab=search'],
        ],
    ],
    '/nexus/monitor' => [
        'heading' => 'Subsystems',
        'items' => [
            ['label' => 'System Vitals', 'href' => '/nexus/monitor/?tab=vitals'],
            ['label' => 'Security & SOC', 'href' => '/nexus/monitor/?tab=security'],
            ['label' => 'Traffic & Ingress', 'href' => '/nexus/monitor/?tab=traffic'],
            ['label' => 'Database & Schema', 'href' => '/nexus/monitor/?tab=database'],
            ['label' => 'Queue & Workers', 'href' => '/nexus/monitor/?tab=queue'],
            ['label' => 'Audit Hash-Chain', 'href' => '/nexus/monitor/?tab=audit'],
            ['label' => 'Privacy & GDPR', 'href' => '/nexus/monitor/?tab=gdpr'],
            ['label' => 'Route Registry', 'href' => '/nexus/monitor/?tab=routes'],
        ],
    ],
    '/assets' => [
        'heading' => 'Asset Vault',
        'items' => [
            ['label' => 'Asset Catalog', 'href' => '/assets/?tab=catalog'],
            ['label' => 'External Storage', 'href' => '/assets/?tab=external'],
            ['label' => 'Deep Access Logs', 'href' => '/assets/?tab=logs'],
        ],
    ],
    '/git' => [
        'heading' => 'Git Views',
        'items' => [
            ['label' => 'Repositories', 'href' => '/git/?tab=repos'],
            ['label' => 'Connections', 'href' => '/git/?tab=connections'],
        ],
    ],
    '/mail' => [
        'heading' => 'Mailbox',
        'items' => [
            ['label' => 'Inbox', 'href' => '/mail/?folder=inbox'],
            ['label' => 'Starred', 'href' => '/mail/?folder=starred'],
            ['label' => 'Sent', 'href' => '/mail/?folder=sent'],
            ['label' => 'Drafts', 'href' => '/mail/?folder=drafts'],
            ['label' => 'Archive', 'href' => '/mail/?folder=archive'],
            ['label' => 'Trash', 'href' => '/mail/?folder=trash'],
        ],
    ],
    '/compliance' => [
        'heading' => 'Frameworks',
        'items' => [
            ['label' => 'Live Runtime Audit', 'href' => '/compliance/?tab=live'],
            ['label' => 'PCI-DSS v4.0', 'href' => '/compliance/?tab=pci_dss'],
            ['label' => 'HIPAA Security', 'href' => '/compliance/?tab=hipaa'],
            ['label' => 'NIST CSF 2.0', 'href' => '/compliance/?tab=nist_csf'],
            ['label' => 'EU GDPR', 'href' => '/compliance/?tab=eu_gdpr'],
            ['label' => 'OWASP Defense', 'href' => '/compliance/?tab=owasp_top10'],
        ],
    ],
    '/account' => [
        'heading' => 'Identity',
        'items' => [
            ['label' => 'Security Posture', 'href' => '/account/#account-posture'],
            ['label' => 'Activity Heatmap', 'href' => '/account/#account-activity'],
            ['label' => 'Profile & Identity', 'href' => '/account/#account-profile'],
            ['label' => 'Password Security', 'href' => '/account/#account-password'],
            ['label' => '2FA Setup', 'href' => '/auth/2fa/setup/'],
        ],
    ],
    '/health' => [
        'heading' => 'Probes',
        'items' => [
            ['label' => 'Live Telemetry', 'href' => '/health/'],
            ['label' => 'Raw JSON', 'href' => '/health/?format=json'],
        ],
    ],
    '/docs' => [
        'heading' => 'OpenAPI',
        'items' => [
            ['label' => 'Endpoints Explorer', 'href' => '/docs/'],
            ['label' => 'Download YAML', 'href' => '/docs/?format=yaml'],
        ],
    ],
    '/ui' => [
        'heading' => 'Components',
        'items' => [
            ['label' => 'Overview & Quick Start', 'href' => '/ui/#overview'],
            ['label' => 'Brand Assets & Logos', 'href' => '/ui/#branding'],
            ['label' => 'Executive Patterns', 'href' => '/ui/#executive'],
            ['label' => '12-Column Grid', 'href' => '/ui/#grid'],
            ['label' => 'Typography', 'href' => '/ui/#typography'],
            ['label' => 'Light Color Tokens', 'href' => '/ui/#colors'],
            ['label' => 'Buttons & Groups', 'href' => '/ui/#buttons'],
            ['label' => 'Form Controls', 'href' => '/ui/#forms'],
            ['label' => 'Cards & Metrics', 'href' => '/ui/#cards'],
            ['label' => 'Navs & Tabs', 'href' => '/ui/#navigation'],
            ['label' => 'Tables & Grids', 'href' => '/ui/#tables'],
            ['label' => 'Alerts & Badges', 'href' => '/ui/#alerts'],
            ['label' => 'Modals & Offcanvas', 'href' => '/ui/#modals'],
            ['label' => 'Progress & Spinners', 'href' => '/ui/#progress'],
            ['label' => 'Utilities', 'href' => '/ui/#utilities'],
        ],
    ],
];
?>
<aside class="nx-ws-rail nx-no-print" id="nxWsSidebar" aria-label="Workspace navigation">
    <div class="nx-ws-head">
        <span class="nx-ws-brand">
            <span class="nx-ws-brand-dot" aria-hidden="true"></span>
            <span class="nx-ws-brand-text">Console Menu</span>
        </span>
        <button type="button" class="nx-ws-mobile-toggle" data-nx-ws-mobile-toggle aria-expanded="false" aria-controls="nxWsSidebar" aria-label="Toggle console menu">
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
            <span>Menu</span>
        </button>
        <button type="button" class="nx-ws-toggle" data-nx-ws-toggle aria-label="Collapse workspace menu" title="Collapse / expand menu">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/><path d="m15 15-3-3 3-3"/></svg>
        </button>
    </div>

    <div class="nx-ws-scroll">
        <?php foreach ($wsGroupsDef as $wsGroupLabel => $wsItems): ?>
            <?php $wsVisible = array_filter($wsItems, static fn(array $i): bool => (bool)$i[3]); ?>
            <?php if ($wsVisible === []) { continue; } ?>
            <div class="nx-ws-group" role="group" aria-label="<?= htmlspecialchars($wsGroupLabel, ENT_QUOTES, 'UTF-8') ?>">
                <span class="nx-ws-group-label" aria-hidden="true"><?= htmlspecialchars($wsGroupLabel, ENT_QUOTES, 'UTF-8') ?></span>
                <div class="nx-ws-items">
                    <?php foreach ($wsVisible as [$wsHref, $wsLabel, $wsIcon]): ?>
                        <?php
                            $wsIsActive = ($wsPath === $wsHref) || str_starts_with($wsPath, $wsHref . '/');
                            $wsIsActiveBranch = ($wsSubmenuParent !== '' && $wsHref === $wsSubmenuParent && $wsSubmenuItems !== []);
                            $wsHasSubmenu = $wsIsActiveBranch || isset($wsCatalogSubmenus[$wsHref]);
                            $wsBranchItems = $wsIsActiveBranch
                                ? $wsSubmenuItems
                                : ($wsCatalogSubmenus[$wsHref]['items'] ?? []);
                            $wsBranchHeading = $wsIsActiveBranch
                                ? $wsSubmenuHeading
                                : (string)($wsCatalogSubmenus[$wsHref]['heading'] ?? '');
                            if ($wsIsActiveBranch) {
                                $wsIsActive = true;
                            }
                            $wsBranchOpen = $wsIsActiveBranch;
                            $wsBranchCls = 'nx-ws-branch' . ($wsBranchOpen ? ' is-open' : '') . ($wsIsActiveBranch ? ' is-active-branch' : '');
                            $wsParentLinkCls = 'nx-ws-link is-branch-parent' . ($wsIsActive ? ' is-active' : '');
                        ?>
                        <?php if ($wsHasSubmenu): ?>
                            <div class="<?= $wsBranchCls ?>" data-nx-ws-branch="<?= htmlspecialchars($wsHref, ENT_QUOTES, 'UTF-8') ?>">
                                <div class="nx-ws-branch-row">
                                    <a href="<?= htmlspecialchars($wsAppBase . $wsHref . '/', ENT_QUOTES, 'UTF-8') ?>"
                                       class="<?= $wsParentLinkCls ?>"
                                       data-tooltip="<?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?>"
                                       title="<?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?>"<?= $wsIsActive ? ' aria-current="page"' : '' ?>>
                                        <svg class="nx-ws-ico" viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><?= $wsIcons[$wsIcon] ?? '' ?></svg>
                                        <span class="nx-ws-link-label"><?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?></span>
                                    </a>
                                    <button type="button" class="nx-ws-branch-toggle" data-nx-ws-branch-toggle aria-expanded="<?= $wsBranchOpen ? 'true' : 'false' ?>" aria-label="Toggle <?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?> submenu" title="Expand / collapse folder">
                                        <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="m6 9 6 6 6-6"/></svg>
                                    </button>
                                </div>
                                <div class="nx-ws-submenu" role="group" aria-label="<?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?> views">
                                    <?php if ($wsBranchHeading !== ''): ?>
                                        <span class="nx-ws-submenu-heading"><?= htmlspecialchars($wsBranchHeading, ENT_QUOTES, 'UTF-8') ?></span>
                                    <?php endif; ?>
                                    <?php foreach ($wsBranchItems as $sub): ?>
                                        <?php if (!empty($sub['divider'])): ?>
                                            <span class="nx-ws-submenu-subhead"><?= htmlspecialchars((string)($sub['label'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
                                            <?php continue; ?>
                                        <?php endif; ?>
                                        <?php
                                            $subLabel = (string)($sub['label'] ?? '');
                                            $subHref = isset($sub['href']) ? (string)$sub['href'] : '';
                                            $subActive = !empty($sub['active']);
                                            $subId = isset($sub['id']) ? trim((string)$sub['id']) : '';
                                            $subExtraCls = isset($sub['class']) ? trim((string)$sub['class']) : '';
                                            $subCls = trim('nx-ws-subitem' . ($subActive ? ' is-active' : '') . ($subExtraCls !== '' ? ' ' . $subExtraCls : ''));
                                            $subHidden = !empty($sub['hidden']);
                                            $subBadgeId = isset($sub['badge_id']) ? trim((string)$sub['badge_id']) : '';
                                            $subBadgeText = isset($sub['badge_text']) ? (string)$sub['badge_text'] : '';
                                            $subSpanId = isset($sub['label_span_id']) ? trim((string)$sub['label_span_id']) : '';
                                            $subSpanText = isset($sub['label_span_text']) ? (string)$sub['label_span_text'] : 'None';
                                            $subAttrsStr = '';
                                            if (is_array($sub['attrs'] ?? null)) {
                                                foreach ($sub['attrs'] as $ak => $av) {
                                                    if (is_string($ak) && preg_match('/^[a-zA-Z_:][a-zA-Z0-9_.:-]*$/', $ak) === 1) {
                                                        $subAttrsStr .= ' ' . $ak . '="' . htmlspecialchars((string)$av, ENT_QUOTES, 'UTF-8') . '"';
                                                    }
                                                }
                                            }
                                            $subIdAttr = $subId !== '' ? ' id="' . htmlspecialchars($subId, ENT_QUOTES, 'UTF-8') . '"' : '';
                                            $subHiddenAttr = $subHidden ? ' hidden' : '';
                                            $subAriaCur = $subActive ? ($subHref !== '' ? ' aria-current="page"' : ' aria-selected="true"') : ($subHref === '' ? ' aria-selected="false"' : '');
                                        ?>
                                        <?php if ($subHref !== ''): ?>
                                            <?php
                                                $subFullHref = (str_starts_with($subHref, '#') || str_starts_with($subHref, '?') || preg_match('#^https?://#i', $subHref) === 1)
                                                    ? $subHref
                                                    : ($wsAppBase . $subHref);
                                            ?>
                                            <a href="<?= htmlspecialchars($subFullHref, ENT_QUOTES, 'UTF-8') ?>"<?= $subIdAttr ?> class="<?= htmlspecialchars($subCls, ENT_QUOTES, 'UTF-8') ?>"<?= $subAttrsStr . $subAriaCur . $subHiddenAttr ?>>
                                                <span class="nx-ws-subitem-label"><?= htmlspecialchars($subLabel, ENT_QUOTES, 'UTF-8') ?><?php if ($subSpanId !== ''): ?> <span id="<?= htmlspecialchars($subSpanId, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($subSpanText, ENT_QUOTES, 'UTF-8') ?></span><?php endif; ?></span>
                                                <?php if ($subBadgeId !== ''): ?><span class="nx-ws-subbadge" id="<?= htmlspecialchars($subBadgeId, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($subBadgeText, ENT_QUOTES, 'UTF-8') ?></span><?php endif; ?>
                                            </a>
                                        <?php else: ?>
                                            <button type="button"<?= $subIdAttr ?> class="<?= htmlspecialchars($subCls, ENT_QUOTES, 'UTF-8') ?>"<?= $subAttrsStr . $subAriaCur . $subHiddenAttr ?>>
                                                <span class="nx-ws-subitem-label"><?= htmlspecialchars($subLabel, ENT_QUOTES, 'UTF-8') ?><?php if ($subSpanId !== ''): ?> <span id="<?= htmlspecialchars($subSpanId, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($subSpanText, ENT_QUOTES, 'UTF-8') ?></span><?php endif; ?></span>
                                                <?php if ($subBadgeId !== ''): ?><span class="nx-ws-subbadge" id="<?= htmlspecialchars($subBadgeId, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($subBadgeText, ENT_QUOTES, 'UTF-8') ?></span><?php endif; ?>
                                            </button>
                                        <?php endif; ?>
                                    <?php endforeach; ?>
                                </div>
                            </div>
                        <?php else: ?>
                            <a href="<?= htmlspecialchars($wsAppBase . $wsHref . '/', ENT_QUOTES, 'UTF-8') ?>"
                               class="nx-ws-link<?= $wsIsActive ? ' is-active' : '' ?>"
                               data-tooltip="<?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?>"
                               title="<?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?>"<?= $wsIsActive ? ' aria-current="page"' : '' ?>>
                                <svg class="nx-ws-ico" viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><?= $wsIcons[$wsIcon] ?? '' ?></svg>
                                <span class="nx-ws-link-label"><?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?></span>
                            </a>
                        <?php endif; ?>
                    <?php endforeach; ?>
                </div>
            </div>
        <?php endforeach; ?>
    </div>

    <div class="nx-ws-foot">
        <button type="button" class="nx-ws-jump" data-nx-cmd-open data-tooltip="Command Palette (Ctrl K)" aria-haspopup="dialog" aria-expanded="false" title="Open command palette (Ctrl K)">
            <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>
            <span class="nx-ws-jump-label">Jump to</span>
            <kbd class="nx-kbd" data-nx-cmd-kbd>Ctrl K</kbd>
        </button>

        <?php if ($wsEmail !== ''): ?>
            <a href="<?= htmlspecialchars($wsAppBase . '/account/', ENT_QUOTES, 'UTF-8') ?>" class="nx-ws-identity" data-tooltip="<?= htmlspecialchars($wsName, ENT_QUOTES, 'UTF-8') ?>" title="Active Identity: <?= htmlspecialchars($wsEmail, ENT_QUOTES, 'UTF-8') ?>">
                <span class="user-avatar" aria-hidden="true"><?= htmlspecialchars($wsInitial, ENT_QUOTES, 'UTF-8') ?></span>
                <span class="nx-ws-identity-meta">
                    <span class="nx-ws-identity-email"><?= htmlspecialchars($wsEmail, ENT_QUOTES, 'UTF-8') ?></span>
                    <span class="nx-ws-identity-role"><?= htmlspecialchars($wsPrimaryRole, ENT_QUOTES, 'UTF-8') ?></span>
                </span>
            </a>
        <?php endif; ?>
    </div>
</aside>
