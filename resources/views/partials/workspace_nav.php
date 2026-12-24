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
?>
<aside class="nx-ws-rail nx-no-print" id="nxWsSidebar" aria-label="Workspace navigation">
    <div class="nx-ws-head">
        <span class="nx-ws-brand">
            <span class="nx-ws-brand-dot" aria-hidden="true"></span>
            <span class="nx-ws-brand-text">Console Menu</span>
        </span>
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
                        <?php $wsIsActive = ($wsPath === $wsHref) || str_starts_with($wsPath, $wsHref . '/'); ?>
                        <a href="<?= htmlspecialchars($wsAppBase . $wsHref . '/', ENT_QUOTES, 'UTF-8') ?>"
                           class="nx-ws-link<?= $wsIsActive ? ' is-active' : '' ?>"
                           data-tooltip="<?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?>"
                           title="<?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?>"<?= $wsIsActive ? ' aria-current="page"' : '' ?>>
                            <svg class="nx-ws-ico" viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><?= $wsIcons[$wsIcon] ?? '' ?></svg>
                            <span class="nx-ws-link-label"><?= htmlspecialchars($wsLabel, ENT_QUOTES, 'UTF-8') ?></span>
                        </a>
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
