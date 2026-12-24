<?php
declare(strict_types=1);

/**
 * Dreambox Nexus: Universal Light-Theme Navigation Top Bar, Dynamic User Dropdown & Command Layer Data Island
 */

$user = $user ?? $currentUser ?? null;
if ($user !== null && is_array($user)) {
    $isLoggedIn = !empty($user['id']);
    $userEmail = (string)($user['email'] ?? '');
    $userName = (string)($user['name'] ?? 'User');
    $userUsername = (string)($user['username'] ?? '');
    $userDisplayPref = (string)($user['display_preference'] ?? 'name');
    $userRoles = (array)($user['roles'] ?? ['Member']);
    $userGroups = (array)($user['groups'] ?? []);
    $userAvatar = (string)($user['avatar_url'] ?? '');
} else {
    if (session_status() !== PHP_SESSION_ACTIVE && isset($_COOKIE['nexus_session'])) {
        @session_start();
    }
    $isLoggedIn = !empty($_SESSION['user_id']);
    $userEmail = (string)($_SESSION['user_email'] ?? '');
    $userName = (string)($_SESSION['user_name'] ?? 'User');
    $userUsername = (string)($_SESSION['user_username'] ?? '');
    $userDisplayPref = (string)($_SESSION['user_display_preference'] ?? 'name');
    $userRoles = (array)($_SESSION['user_roles'] ?? ['Member']);
    $userGroups = (array)($_SESSION['user_groups'] ?? []);
    $userAvatar = (string)($_SESSION['user_avatar'] ?? '');
}

$appBase = $appBase ?? \Nexus\Core\Request::getAppBase();

$logoutCsrfToken = isset($csrfToken) && is_string($csrfToken) ? $csrfToken : '';
if ($logoutCsrfToken === '' && $isLoggedIn && class_exists(\Nexus\Security\Csrf::class)) {
    try {
        $appKey = (string)\Nexus\Core\Env::get('APP_KEY', '');
        if (strlen($appKey) >= 16) {
            if (session_status() === PHP_SESSION_NONE && !headers_sent() && isset($_COOKIE['nexus_session'])) {
                @session_start();
            }
            $sid = session_status() === PHP_SESSION_ACTIVE ? session_id() : (string)($_COOKIE['nexus_session'] ?? '');
            if ($sid !== '' && $sid !== 'default_session') {
                $logoutCsrfToken = (new \Nexus\Security\Csrf($appKey))->generate($sid);
            }
        }
    } catch (\Throwable) {
        $logoutCsrfToken = '';
    }
}

// Determine display name based on user's preference ("let the user decide")
$primaryDisplay = ($userDisplayPref === 'username' && $userUsername !== '') ? $userUsername : $userName;
$secondaryDisplay = ($userDisplayPref === 'username' && $userUsername !== '') ? $userName : ($userUsername !== '' ? '@' . $userUsername : $userEmail);

// Format user groups & roles for sub-header
$rolesStr = implode(', ', $userRoles);
$groupsStr = !empty($userGroups) ? implode(', ', $userGroups) : 'General';
$subHeaderText = $rolesStr . ($groupsStr !== '' ? ' • ' . $groupsStr : '');

// Compute initials for avatar fallback
$initials = '';
$nameParts = explode(' ', trim($userName));
if (!empty($nameParts[0])) $initials .= strtoupper(substr($nameParts[0], 0, 1));
if (count($nameParts) > 1 && !empty($nameParts[count($nameParts) - 1])) {
    $initials .= strtoupper(substr($nameParts[count($nameParts) - 1], 0, 1));
}
if ($initials === '') $initials = 'U';

// Check role permissions for menus
$isSuperAdmin = in_array('SuperAdmin', $userRoles, true);
$isAdmin = $isSuperAdmin || in_array('Admin', $userRoles, true);
$isSecOps = $isSuperAdmin || in_array('SecurityOfficer', $userRoles, true) || in_array('SecOps', $userGroups, true);
$isDeveloper = $isSuperAdmin || in_array('Developer', $userRoles, true) || in_array('Engineering', $userGroups, true);
$hasMailAccess = $isAdmin || $isSecOps || !empty($user['mail_access']) || !empty($_SESSION['mail_access']);
if (!$hasMailAccess && $isLoggedIn) {
    $topbarUid = (string)($user['id'] ?? $_SESSION['user_id'] ?? '');
    $overlayFile = dirname(__DIR__, 3) . '/storage/app/private/mail/user_mail_permissions.json';
    if ($topbarUid !== '' && is_file($overlayFile)) {
        $overlayMap = json_decode((string)file_get_contents($overlayFile), true);
        if (is_array($overlayMap) && !empty($overlayMap[$topbarUid]['mail_access'])) {
            $hasMailAccess = true;
        }
    }
}

// Resolve active route for Gateway Quick-Navigation highlighting
$rawReqPath = rawurldecode((string)(parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/'));
if ($appBase !== '' && str_starts_with($rawReqPath, $appBase)) {
    $rawReqPath = substr($rawReqPath, strlen($appBase));
}
$normNavPath = '/' . trim($rawReqPath, '/');
if ($normNavPath === '/index.php') {
    $normNavPath = '/';
}
$topbarNonce = htmlspecialchars((string)($nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8');
$themeVer = file_exists(dirname(__DIR__, 2) . '/css/theme.css') ? filemtime(dirname(__DIR__, 2) . '/css/theme.css') : time();
$cmdJsVer = file_exists(dirname(__DIR__, 2) . '/js/nexus-command.js') ? filemtime(dirname(__DIR__, 2) . '/js/nexus-command.js') : time();
$uxJsVer = file_exists(dirname(__DIR__, 2) . '/js/nexus-ux.js') ? filemtime(dirname(__DIR__, 2) . '/js/nexus-ux.js') : time();
$sentinelSessionMins = max(1, min(240, (int)(class_exists(\Nexus\Core\Env::class) ? \Nexus\Core\Env::get('SESSION_LIFETIME', 15) : 15)));
$sentinelTraceId = (isset($traceId) && is_string($traceId) && $traceId !== '') ? $traceId : 'trace-active';

// Build RBAC-filtered Command Layer catalogue (server-authoritative; zero privileged route leaks to guests)
$nxCommands = [
    [
        'id' => 'home',
        'group' => 'Gateway',
        'label' => 'Architect Profile & Resume',
        'hint' => 'Timothy Dunn // Systems Architect & DevSecOps Profile',
        'href' => $appBase . '/',
        'icon' => 'home',
        'keywords' => 'home profile resume architect skills experience projects',
        'chord' => 'g h',
    ],
    [
        'id' => 'apps-showcase',
        'group' => 'Gateway',
        'label' => 'Projects & Apps Showcase',
        'hint' => 'Public showcase of Dreambox apps — starting with PocketPDF',
        'href' => $appBase . '/apps/',
        'icon' => 'layers',
        'keywords' => 'projects apps showcase pocketpdf android offline pdf',
        'chord' => 'g w',
    ],
    [
        'id' => 'sandbox',
        'group' => 'Gateway',
        'label' => 'Zero-Trust Security Sandbox',
        'hint' => 'Live PCI/HIPAA scrubbing, ephemeral AES-256-GCM & XSS defense',
        'href' => $appBase . '/#sandbox',
        'icon' => 'shield',
        'keywords' => 'sandbox security crypto aead pii pci hipaa gdpr xss',
        'chord' => 'g x',
    ],
    [
        'id' => 'ui',
        'group' => 'Gateway',
        'label' => 'Nexus UI Component Framework',
        'hint' => 'Platinum Sapphire design system, tokens, grid & components',
        'href' => $appBase . '/ui/',
        'icon' => 'code',
        'keywords' => 'ui framework css design components showcase',
        'chord' => 'g f',
    ],
    [
        'id' => 'docs',
        'group' => 'Gateway',
        'label' => 'Interactive OpenAPI 3.0.3 Explorer',
        'hint' => 'Filter operations, inspect guards, copy cURL & run live probes',
        'href' => $appBase . '/docs/',
        'icon' => 'book',
        'keywords' => 'api openapi docs swagger yaml endpoints curl',
        'chord' => 'g d',
    ],
    [
        'id' => 'health',
        'group' => 'Gateway',
        'label' => 'System Health & Live Readiness HUD',
        'hint' => 'Real-time liveness, readiness, SVG latency chart & header audit',
        'href' => $appBase . '/health/',
        'icon' => 'pulse',
        'keywords' => 'health status probe liveness readiness latency',
        'chord' => 'g p',
    ],
    [
        'id' => 'act-briefing',
        'group' => 'Actions',
        'label' => 'Schedule Encrypted Architecture Briefing',
        'hint' => 'Open AES-256-GCM executive inquiry vault',
        'action' => 'briefing',
        'icon' => 'calendar',
        'keywords' => 'contact hire briefing inquiry consult message',
    ],
    [
        'id' => 'act-print',
        'group' => 'Actions',
        'label' => 'Print / Export PDF View',
        'hint' => 'Render clean US Letter print stylesheet',
        'action' => 'print',
        'icon' => 'printer',
        'keywords' => 'print pdf resume export',
    ],
    [
        'id' => 'act-copy-link',
        'group' => 'Actions',
        'label' => 'Copy Clean Page Link',
        'hint' => 'Copy current URL with query string stripped',
        'action' => 'copyLink',
        'icon' => 'hash',
        'keywords' => 'copy link url share',
    ],
    [
        'id' => 'act-top',
        'group' => 'Actions',
        'label' => 'Scroll to Top',
        'hint' => 'Smoothly return to top of current view',
        'action' => 'top',
        'icon' => 'arrowUp',
        'keywords' => 'top scroll up',
    ],
];

if (!$isLoggedIn) {
    $nxCommands[] = [
        'id' => 'login',
        'group' => 'Identity',
        'label' => 'Log In to CIA IAM Gateway',
        'hint' => 'Argon2id, RFC 6238 TOTP, Google & GitHub OAuth',
        'href' => $appBase . '/auth/login/',
        'icon' => 'login',
        'keywords' => 'login signin auth oauth 2fa totp',
        'chord' => 'g l',
    ];
} else {
    $nxCommands[] = [
        'id' => 'pm-projects',
        'group' => 'Project Management',
        'label' => 'Nexus PM — Project Workspaces',
        'hint' => 'AI-Agent-Native Project Management, Workflows & Rosters',
        'href' => $appBase . '/projects/',
        'icon' => 'layers',
        'keywords' => 'projects pm kanban tasks sprints agents workspaces',
        'chord' => 'g p',
    ];
    if ($isAdmin || $isSecOps || $isDeveloper) {
        $nxCommands[] = [
            'id' => 'pm-agents',
            'group' => 'Project Management',
            'label' => 'Nexus PM — AI Agents & Scoped Tokens',
            'hint' => 'Register AI agents, mint nxpm_ Bearer tokens & inspect task leases',
            'href' => $appBase . '/projects/agents/',
            'icon' => 'key',
            'keywords' => 'ai agents tokens bearer leases handoffs context pack pm',
            'chord' => 'g a',
        ];
    }
    $nxCommands[] = [
        'id' => 'act-theme-cycle',
        'group' => 'Atmosphere & Sentinel',
        'label' => 'Cycle Visual Atmosphere (Sapphire / Cyber-Noir / Audit)',
        'hint' => 'Switch instantly between Light, Obsidian Dark & High-Contrast AAA (Alt+Shift+T)',
        'action' => 'themeCycle',
        'icon' => 'moon',
        'keywords' => 'theme dark light noir contrast mode atmosphere appearance',
    ];
    $nxCommands[] = [
        'id' => 'act-theme-dark',
        'group' => 'Atmosphere & Sentinel',
        'label' => 'Switch to Obsidian Cyber-Noir (Dark Mode)',
        'hint' => 'Midnight slate glassmorphism with electric cyan telemetry',
        'action' => 'themeDark',
        'icon' => 'moon',
        'keywords' => 'dark mode cyber noir obsidian night theme',
    ];
    $nxCommands[] = [
        'id' => 'act-theme-light',
        'group' => 'Atmosphere & Sentinel',
        'label' => 'Switch to Platinum Sapphire (Light Mode)',
        'hint' => 'Luminous executive light glassmorphism',
        'action' => 'themeLight',
        'icon' => 'sliders',
        'keywords' => 'light mode platinum sapphire day theme',
    ];
    $nxCommands[] = [
        'id' => 'act-theme-contrast',
        'group' => 'Atmosphere & Sentinel',
        'label' => 'Switch to High-Contrast Audit Mode (WCAG AAA)',
        'hint' => 'Ultra-crisp monochrome-sapphire surfaces for compliance inspection',
        'action' => 'themeContrast',
        'icon' => 'check',
        'keywords' => 'contrast accessibility wcag aaa audit mode',
    ];
    $nxCommands[] = [
        'id' => 'act-theme-generator',
        'group' => 'Atmosphere & Sentinel',
        'label' => 'Open Custom Theme Generator (2–3 Colors)',
        'hint' => 'Pick 2 or 3 colors to generate a WCAG-checked custom theme',
        'action' => 'themeGenerator',
        'icon' => 'sliders',
        'keywords' => 'theme generator custom colors palette builder creator',
    ];
    $nxCommands[] = [
        'id' => 'act-privacy-veil',
        'group' => 'Atmosphere & Sentinel',
        'label' => 'Engage HIPAA / PCI Privacy Veil',
        'hint' => 'Instantly blur viewport to shield sensitive telemetry & PII (Alt+Shift+L)',
        'action' => 'privacyVeil',
        'icon' => 'eyeOff',
        'keywords' => 'privacy veil blur lock screen hipaa pci shoulder surf',
    ];
    $nxCommands[] = [
        'id' => 'act-sentinel',
        'group' => 'Atmosphere & Sentinel',
        'label' => 'Open Sentinel Security & Atmosphere Studio',
        'hint' => 'Inspect live X-Trace-Id, CSP posture, HIPAA timer & visual studio (Alt+Shift+S)',
        'action' => 'sentinelDrawer',
        'icon' => 'shield',
        'keywords' => 'sentinel studio hud posture trace csp session drawer',
    ];
    $nxCommands[] = [
        'id' => 'act-density',
        'group' => 'Atmosphere & Sentinel',
        'label' => 'Toggle Compact / Comfortable Layout Density',
        'hint' => 'Switch between spacious executive view and high-density SecOps grid',
        'action' => 'densityToggle',
        'icon' => 'sliders',
        'keywords' => 'density compact comfortable spacing layout',
    ];
    $nxCommands[] = [
        'id' => 'act-shortcuts',
        'group' => 'Atmosphere & Sentinel',
        'label' => 'Open Keyboard Shortcut Atlas',
        'hint' => 'View all global shortcuts and RBAC navigation chords (?)',
        'action' => 'shortcuts',
        'icon' => 'keyboard',
        'keywords' => 'keyboard shortcuts keys help chords atlas',
    ];
    if ($isAdmin) {
        $nxCommands[] = [
            'id' => 'users',
            'group' => 'Identity & Governance',
            'label' => 'IAM Users Directory',
            'hint' => 'Provision, update, lock or revoke user identities',
            'href' => $appBase . '/admin/users/',
            'icon' => 'users',
            'keywords' => 'admin users directory provision iam',
            'chord' => 'g u',
        ];
        $nxCommands[] = [
            'id' => 'roles',
            'group' => 'Identity & Governance',
            'label' => 'Roles & RBAC Permissions',
            'hint' => 'Inspect granular permission scope matrix',
            'href' => $appBase . '/admin/roles/',
            'icon' => 'key',
            'keywords' => 'admin roles permissions rbac',
            'chord' => 'g r',
        ];
        $nxCommands[] = [
            'id' => 'groups',
            'group' => 'Identity & Governance',
            'label' => 'Organizational Identity Groups',
            'hint' => 'Manage SecOps, Engineering & Operations groups',
            'href' => $appBase . '/admin/groups/',
            'icon' => 'layers',
            'keywords' => 'admin groups teams',
            'chord' => 'g g',
        ];
        $nxCommands[] = [
            'id' => 'audit',
            'group' => 'SecOps & Operations',
            'label' => 'Cryptographic Merkle Audit Trail',
            'hint' => 'Verify immutable SHA-256 hash-chained ledger',
            'href' => $appBase . '/admin/audit/',
            'icon' => 'scroll',
            'keywords' => 'audit trail logs sha256 merkle chain',
            'chord' => 'g a',
        ];
    }

    if ($isAdmin || $isSecOps) {
        $nxCommands[] = [
            'id' => 'inquiries',
            'group' => 'SecOps & Operations',
            'label' => 'Executive Briefing Vault',
            'hint' => 'Decrypt & triage AES-256-GCM architecture inquiries',
            'href' => $appBase . '/admin/inquiries/',
            'icon' => 'inbox',
            'keywords' => 'inquiries leads briefings vault contact',
            'chord' => 'g i',
        ];
        $nxCommands[] = [
            'id' => 'server',
            'group' => 'SecOps & Operations',
            'label' => 'Host & Server Security Dashboard',
            'hint' => 'Audit PHP runtime, Nginx, TLS, sysctls & listening sockets',
            'href' => $appBase . '/admin/server-security/',
            'icon' => 'server',
            'keywords' => 'server security host nginx tls ports sysctl',
            'chord' => 'g s',
        ];
        $nxCommands[] = [
            'id' => 'second-brain',
            'group' => 'SecOps & Operations',
            'label' => 'Second Brain Database Monitor',
            'hint' => 'Inspect SQLite WAL, sqlite-vec coverage, docs, KV state & hybrid search',
            'href' => $appBase . '/admin/second-brain/',
            'icon' => 'layers',
            'keywords' => 'second brain mcp sqlite vector fts5 memory knowledge',
            'chord' => 'g b',
        ];
    }

    if ($isSecOps) {
        $nxCommands[] = [
            'id' => 'cockpit',
            'group' => 'SecOps & Operations',
            'label' => 'SecOps Observability Cockpit',
            'hint' => 'Real-time CPU/RAM vitals, rate-limit radar & queues',
            'href' => $appBase . '/nexus/monitor/',
            'icon' => 'radar',
            'keywords' => 'monitor cockpit telemetry soc vitals queues',
            'chord' => 'g o',
        ];
        $nxCommands[] = [
            'id' => 'compliance',
            'group' => 'SecOps & Operations',
            'label' => 'Regulatory Compliance Matrix',
            'hint' => 'PCI-DSS v4.0, HIPAA, NIST CSF 2.0, EU GDPR & OWASP',
            'href' => $appBase . '/compliance/',
            'icon' => 'check',
            'keywords' => 'compliance pci hipaa nist gdpr owasp',
            'chord' => 'g c',
        ];
    }

    $nxCommands[] = [
        'id' => 'assets-manager',
        'group' => 'Platform & Tools',
        'label' => 'Nexus Asset Manager & Vault',
        'hint' => 'Unified file uploads, ticket screenshots, disk telemetry, ACLs & one-time share links',
        'href' => $appBase . '/assets/',
        'icon' => 'lock',
        'keywords' => 'assets files uploads vault screenshots disk telemetry share link one-time burn acl permissions',
        'chord' => 'g v',
    ];

    if ($hasMailAccess) {
        $nxCommands[] = [
            'id' => 'mail',
            'group' => 'Messaging',
            'label' => 'Nexus Encrypted Webmail & Reader Jail',
            'hint' => 'ClamAV + Rspamd scanned inbox & isolated HTML reader',
            'href' => $appBase . '/mail/',
            'icon' => 'mail',
            'keywords' => 'mail webmail email inbox clamav jail',
            'chord' => 'g m',
        ];
    }

    $nxCommands[] = [
        'id' => 'account',
        'group' => 'Identity',
        'label' => 'Account Profile & Password Security',
        'hint' => 'Display preferences, 2FA setup & Argon2id rotation',
        'href' => $appBase . '/account/',
        'icon' => 'user',
        'keywords' => 'account profile password 2fa settings',
        'chord' => 'g k',
    ];
    $nxCommands[] = [
        'id' => 'act-logout',
        'group' => 'Identity',
        'label' => 'Log Out of Active Session',
        'hint' => 'Terminate current session and revoke cookie token',
        'action' => 'logout',
        'icon' => 'logout',
        'keywords' => 'logout signout exit session',
        'danger' => true,
    ];
}

$nxCommandPayloadJson = json_encode(
    [
        'base' => $appBase,
        'signedIn' => $isLoggedIn,
        'commands' => $nxCommands,
    ],
    JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES
);

$nxSentinelPayloadJson = json_encode(
    [
        'base' => $appBase,
        'signedIn' => $isLoggedIn,
        'sessionMinutes' => $sentinelSessionMins,
        'traceId' => $sentinelTraceId,
        'cspActive' => $topbarNonce !== '',
        'clearance' => $isLoggedIn ? (string)($userRoles[0] ?? 'Member') : 'Public Gateway',
        'roles' => $isLoggedIn ? array_values($userRoles) : [],
    ],
    JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES
);
?>

<link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase) ?>/favicon.ico">
<link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase) ?>/brand/favicon-32x32.png">
<link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase) ?>/brand/favicon-16x16.png">
<link rel="apple-touch-icon" sizes="180x180" href="<?= htmlspecialchars($appBase) ?>/brand/apple-touch-icon.png">
<link rel="manifest" href="<?= htmlspecialchars($appBase) ?>/brand/site.webmanifest">
<link rel="stylesheet" href="<?= htmlspecialchars($appBase) ?>/css/theme.css?v=<?= $themeVer ?>">
<?php if ($isLoggedIn): ?>
<script nonce="<?= $topbarNonce ?>">
(function(){
    var th = 'light', dn = 'comfortable', mo = 'full', ws = '0';
    try {
        var st = localStorage.getItem('nx-th');
        if (st === 'light' || st === 'dark' || st === 'contrast' || st === 'custom') { th = st; }
        var sd = localStorage.getItem('nx-density');
        if (sd === 'comfortable' || sd === 'compact') { dn = sd; }
        var sm = localStorage.getItem('nx-motion');
        if (sm === 'full' || sm === 'reduced') { mo = sm; }
        if (localStorage.getItem('nx-ws-collapsed') === '1') { ws = '1'; }
        if (th === 'custom') {
            var rawVars = localStorage.getItem('nx-custom-vars');
            var rawCfg = localStorage.getItem('nx-custom-theme');
            var parsedVars = rawVars ? JSON.parse(rawVars) : null;
            var parsedCfg = rawCfg ? JSON.parse(rawCfg) : null;
            var keyRe = /^--(bg|bg2|card|card2|line|tx|mu|pri|primary|primary-d|primary-s|pri2|in|pu|ink|canvas|code|sh|g1|g2|primary-subtle|primary-border|color-cyan|color-purple|nx-cg1|nx-cg2|nx-cg3|nx-cbg-grad|nx-ctop-bg|nx-csurf|nx-csurf-alt|nx-cinput-bg|nx-cpill-bg)$/;
            var valRe = /^(#[0-9a-fA-F]{6}|rgba?\([0-9.,\s]+\)|linear-gradient\(180deg,\s*#[0-9a-fA-F]{6}\s+0%,\s*#[0-9a-fA-F]{6}\s+52%,\s*#[0-9a-fA-F]{6}\s+100%\)|0\s+[0-9px\s,-]+rgba\([0-9.,\s]+\),\s*0\s+1px\s+0\s+(#[0-9a-fA-F]{6}|rgba\([0-9.,\s]+\))\s+inset)$/;
            var applied = 0;
            if (parsedVars && typeof parsedVars === 'object') {
                for (var k in parsedVars) {
                    if (Object.prototype.hasOwnProperty.call(parsedVars, k) && keyRe.test(k) && typeof parsedVars[k] === 'string' && valRe.test(parsedVars[k])) {
                        document.documentElement.style.setProperty(k, parsedVars[k]);
                        applied++;
                    }
                }
            }
            if (applied > 0) {
                document.documentElement.dataset.themePolarity = (parsedCfg && parsedCfg.polarity === 'dark') ? 'dark' : 'light';
            } else {
                th = 'light';
            }
        }
    } catch(e){ th = 'light'; }
    document.documentElement.dataset.theme = th;
    document.documentElement.dataset.density = dn;
    document.documentElement.dataset.motion = mo;
    if (ws === '1') { document.documentElement.dataset.wsCollapsed = '1'; }
})();
</script>
<?php endif; ?>

<div class="nx-hex-stage" aria-hidden="true"><div class="nx-hex-layer nx-hex-layer-facets"></div><div class="nx-hex-layer nx-hex-layer-pulses"></div></div>
<header class="nexus-topbar nx-no-print">
    <div class="nexus-topbar-inner">
        <!-- Brand / Logo on Left -->
        <a href="<?= $appBase ?>/" class="nexus-brand" title="Dreambox Nexus Application Gateway">
            <div class="nexus-logo-icon">
                <img src="<?= htmlspecialchars($appBase) ?>/brand/logo-64.png" alt="Dreambox Nexus Logo" class="nexus-brand-img">
            </div>
            <div class="nexus-brand-text">
                <span class="nexus-brand-title">Dreambox Nexus</span>
                <span class="nexus-brand-badge">Core v0.1 Alpha</span>
            </div>
        </a>

        <!-- Center: Public Application Gateway Discovery Strip -->
        <nav class="nexus-gateway-nav" aria-label="Application Gateway Navigation">
            <a href="<?= htmlspecialchars($appBase) ?>/" class="nexus-gw-link<?= $normNavPath === '/' ? ' is-active' : '' ?>">
                <span>Architect Profile</span>
            </a>
            <a href="<?= htmlspecialchars($appBase) ?>/apps/" class="nexus-gw-link<?= str_starts_with($normNavPath, '/apps') ? ' is-active' : '' ?>">
                <span>Projects</span>
            </a>
            <a href="<?= htmlspecialchars($appBase) ?>/#sandbox" class="nexus-gw-link" data-gw-sandbox>
                <span class="nexus-gw-dot" aria-hidden="true"></span>
                <span>Security Sandbox</span>
            </a>
            <a href="<?= htmlspecialchars($appBase) ?>/ui/" class="nexus-gw-link<?= ($normNavPath === '/ui' || $normNavPath === '/framework') ? ' is-active' : '' ?>">
                <span>UI Framework</span>
            </a>
            <a href="<?= htmlspecialchars($appBase) ?>/docs/" class="nexus-gw-link<?= str_starts_with($normNavPath, '/docs') ? ' is-active' : '' ?>">
                <span>API Explorer</span>
            </a>
            <a href="<?= htmlspecialchars($appBase) ?>/health/" class="nexus-gw-link<?= str_starts_with($normNavPath, '/health') ? ' is-active' : '' ?>">
                <span>System Health</span>
            </a>
        </nav>

        <!-- Right Side: Command Layer Trigger + Mobile Nav + Login or User Dropdown -->
        <div class="nexus-topbar-right">
            <button type="button" class="nx-cmd-trigger" data-nx-cmd-open aria-haspopup="dialog" aria-expanded="false" title="Search pages, sections &amp; actions (Ctrl+K)">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <circle cx="11" cy="11" r="8"></circle>
                    <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
                </svg>
                <span class="nx-cmd-trigger-label">Search &amp; jump&hellip;</span>
                <kbd class="nx-kbd" data-nx-cmd-kbd>Ctrl K</kbd>
            </button>

            <button type="button" class="nx-mobile-nav-btn" data-nx-mobile-nav aria-expanded="false" aria-controls="nxMobileNavSheet" aria-label="Toggle gateway navigation">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <line x1="3" y1="7" x2="21" y2="7"></line>
                    <line x1="3" y1="12" x2="21" y2="12"></line>
                    <line x1="3" y1="17" x2="21" y2="17"></line>
                </svg>
            </button>

            <?php if (!$isLoggedIn): ?>
                <!-- When Logged Out: Login Action -->
                <a href="<?= $appBase ?>/auth/login/" class="nexus-btn-login">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"></path>
                        <polyline points="10 17 15 12 10 7"></polyline>
                        <line x1="15" y1="12" x2="3" y2="12"></line>
                    </svg>
                    <span>Log In</span>
                </a>
            <?php else: ?>
                <!-- When Logged In: PM Notification Bell + Dynamic User Dropdown -->
                <div class="nx-notif-wrap" id="nxNotifWrap" data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>" data-csrf="<?= htmlspecialchars((string)($csrfToken ?? ''), ENT_QUOTES, 'UTF-8') ?>">
                    <button type="button" class="nx-notif-bell" id="nxNotifBell" aria-haspopup="true" aria-expanded="false" aria-label="Notifications" title="Notifications">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                            <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path>
                            <path d="M13.73 21a2 2 0 0 1-3.46 0"></path>
                        </svg>
                        <span class="nx-notif-badge" id="nxNotifBadge" hidden>0</span>
                    </button>
                    <div class="nx-notif-popover" id="nxNotifPopover" role="region" aria-label="Notification center" hidden>
                        <div class="nx-notif-head">
                            <strong>Notifications</strong>
                            <button type="button" class="nx-notif-mark-all" id="nxNotifMarkAll">Mark all read</button>
                        </div>
                        <div class="nx-notif-list" id="nxNotifList">
                            <div class="nx-notif-empty">Loading notifications…</div>
                        </div>
                    </div>
                </div>
                <div class="nexus-user-menu" id="nexusUserMenu">
                    <div class="nexus-user-trigger" id="nexusUserTrigger" role="button" tabindex="0" aria-haspopup="true" aria-expanded="false" title="User Menu">
                        <div class="nexus-avatar">
                            <?php if ($userAvatar !== ''): ?>
                                <img src="<?= htmlspecialchars($userAvatar) ?>" alt="<?= htmlspecialchars($primaryDisplay) ?>" class="nexus-avatar-img">
                            <?php else: ?>
                                <?= htmlspecialchars($initials) ?>
                            <?php endif; ?>
                        </div>
                        <div class="nexus-trigger-info">
                            <span class="nexus-trigger-name"><?= htmlspecialchars($primaryDisplay) ?></span>
                        </div>
                        <svg class="nexus-trigger-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                            <polyline points="6 9 12 15 18 9"></polyline>
                        </svg>
                    </div>

                    <!-- Dropdown Content -->
                    <div class="nexus-dropdown" id="nexusDropdown" role="menu">
                        <!-- Dropdown Header: Name or Username + Smaller font Groups/Roles -->
                        <div class="nexus-dropdown-header">
                            <div class="nexus-dropdown-title">
                                <span><?= htmlspecialchars($primaryDisplay) ?></span>
                                <span class="nexus-role-pill"><?= htmlspecialchars($userRoles[0] ?? 'Member') ?></span>
                            </div>
                            <div class="nexus-dropdown-sub" title="Assigned Roles & Groups">
                                <?= htmlspecialchars($subHeaderText) ?>
                            </div>
                        </div>

                        <!-- Group's & Role's Dynamic Navigation Menus -->
                        <?php if ($isAdmin): ?>
                            <div class="nexus-dropdown-section">
                                <div class="nexus-section-label">Administration</div>
                                <a href="<?= $appBase ?>/admin/" class="nexus-menu-item" role="menuitem">
                                    <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"></rect><rect x="14" y="3" width="7" height="7"></rect><rect x="14" y="14" width="7" height="7"></rect><rect x="3" y="14" width="7" height="7"></rect></svg>
                                    <span>Admin Area</span>
                                </a>
                                <a href="<?= $appBase ?>/admin/inquiries/" class="nexus-menu-item" role="menuitem">
                                    <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"></path></svg>
                                    <span>Executive Inquiries</span>
                                </a>
                                <?php if (!$isSecOps): ?>
                                    <a href="<?= $appBase ?>/admin/server-security/" class="nexus-menu-item" role="menuitem">
                                        <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"></rect><line x1="8" y1="21" x2="16" y2="21"></line><line x1="12" y1="17" x2="12" y2="21"></line></svg>
                                        <span>Server Security</span>
                                    </a>
                                    <a href="<?= $appBase ?>/admin/second-brain/" class="nexus-menu-item" role="menuitem">
                                        <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"></ellipse><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"></path><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"></path></svg>
                                        <span>Second Brain DB</span>
                                    </a>
                                <?php endif; ?>
                            </div>
                            <div class="nexus-divider"></div>
                        <?php endif; ?>

                        <?php if ($isSecOps): ?>
                            <div class="nexus-dropdown-section">
                                <div class="nexus-section-label">SecOps Telemetry</div>
                                <a href="<?= $appBase ?>/nexus/monitor/" class="nexus-menu-item" role="menuitem">
                                    <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline></svg>
                                    <span>Security Cockpit</span>
                                </a>
                                <?php if (!$isAdmin): ?>
                                    <a href="<?= $appBase ?>/admin/inquiries/" class="nexus-menu-item" role="menuitem">
                                        <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"></path></svg>
                                        <span>Executive Inquiries</span>
                                    </a>
                                <?php endif; ?>
                                <a href="<?= $appBase ?>/admin/server-security/" class="nexus-menu-item" role="menuitem">
                                    <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"></rect><line x1="8" y1="21" x2="16" y2="21"></line><line x1="12" y1="17" x2="12" y2="21"></line></svg>
                                    <span>Server Security</span>
                                </a>
                                <a href="<?= $appBase ?>/admin/second-brain/" class="nexus-menu-item" role="menuitem">
                                    <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"></ellipse><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"></path><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"></path></svg>
                                    <span>Second Brain DB</span>
                                </a>
                                <a href="<?= $appBase ?>/compliance/" class="nexus-menu-item" role="menuitem">
                                    <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>
                                    <span>Compliance Matrix</span>
                                </a>
                            </div>
                            <div class="nexus-divider"></div>
                        <?php endif; ?>

                        <?php if ($isDeveloper): ?>
                            <div class="nexus-dropdown-section">
                                <div class="nexus-section-label">Developer Suite</div>
                                <a href="<?= $appBase ?>/ui/" class="nexus-menu-item" role="menuitem">
                                    <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="16 18 22 12 16 6"></polyline><polyline points="8 6 2 12 8 18"></polyline></svg>
                                    <span>Nexus UI Framework</span>
                                </a>
                                <a href="<?= $appBase ?>/docs/" class="nexus-menu-item" role="menuitem">
                                    <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"></path><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"></path></svg>
                                    <span>OpenAPI Contract</span>
                                </a>
                            </div>
                            <div class="nexus-divider"></div>
                        <?php endif; ?>

                        <!-- Link to Nexus Webmail & Accounts Page -->
                        <?php if ($hasMailAccess): ?>
                            <div class="nexus-dropdown-section">
                                <div class="nexus-section-label">Messaging &amp; Containment</div>
                                <a href="<?= $appBase ?>/mail/" class="nexus-menu-item" role="menuitem">
                                    <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"></path><polyline points="22,6 12,13 2,6"></polyline></svg>
                                    <span>Nexus Webmail</span>
                                </a>
                            </div>
                            <div class="nexus-divider"></div>
                        <?php endif; ?>

                        <div class="nexus-dropdown-section">
                            <div class="nexus-section-label">Workspaces &amp; Vaults</div>
                            <a href="<?= $appBase ?>/projects/" class="nexus-menu-item" role="menuitem">
                                <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"></rect><path d="M9 3v18"></path><path d="M15 3v12"></path></svg>
                                <span>Projects Hub</span>
                            </a>
                            <a href="<?= $appBase ?>/assets/" class="nexus-menu-item" role="menuitem">
                                <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="16" rx="2"></rect><circle cx="12" cy="12" r="3.5"></circle></svg>
                                <span>Asset Manager</span>
                            </a>
                            <a href="<?= $appBase ?>/git/" class="nexus-menu-item" role="menuitem">
                                <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="18" cy="18" r="3"></circle><circle cx="6" cy="6" r="3"></circle><path d="M6 21V9a9 9 0 0 0 9 9"></path></svg>
                                <span>Git Workspace</span>
                            </a>
                        </div>
                        <div class="nexus-divider"></div>

                        <div class="nexus-dropdown-section">
                            <a href="<?= $appBase ?>/account/" class="nexus-menu-item" role="menuitem">
                                <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path><circle cx="12" cy="7" r="4"></circle></svg>
                                <span>Account & Password</span>
                            </a>
                        </div>
                        <div class="nexus-divider"></div>

                        <!-- Logout Button at the bottom -->
                        <div class="nexus-dropdown-section">
                            <form id="nxTopbarLogout" method="POST" action="<?= htmlspecialchars($appBase) ?>/auth/logout/" class="nexus-logout-form">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($logoutCsrfToken) ?>">
                                <button type="submit" class="nexus-menu-item nexus-menu-logout nexus-menu-btn" role="menuitem">
                                    <svg class="nexus-menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path><polyline points="16 17 21 12 16 7"></polyline><line x1="21" y1="12" x2="9" y2="12"></line></svg>
                                    <span>Log Out</span>
                                </button>
                            </form>
                        </div>
                    </div>
                </div>
            <?php endif; ?>
        </div>
    </div>
    <nav id="nxMobileNavSheet" class="nx-mobile-nav-sheet" aria-label="Mobile Gateway Navigation" hidden>
        <a href="<?= htmlspecialchars($appBase) ?>/" class="nx-mobile-nav-link<?= $normNavPath === '/' ? ' is-active' : '' ?>">Architect Profile</a>
        <a href="<?= htmlspecialchars($appBase) ?>/apps/" class="nx-mobile-nav-link<?= str_starts_with($normNavPath, '/apps') ? ' is-active' : '' ?>">Projects &amp; Apps</a>
        <a href="<?= htmlspecialchars($appBase) ?>/#sandbox" class="nx-mobile-nav-link">Live Security Sandbox</a>
        <a href="<?= htmlspecialchars($appBase) ?>/ui/" class="nx-mobile-nav-link<?= ($normNavPath === '/ui' || $normNavPath === '/framework') ? ' is-active' : '' ?>">UI Framework</a>
        <a href="<?= htmlspecialchars($appBase) ?>/docs/" class="nx-mobile-nav-link<?= str_starts_with($normNavPath, '/docs') ? ' is-active' : '' ?>">API Explorer</a>
        <a href="<?= htmlspecialchars($appBase) ?>/health/" class="nx-mobile-nav-link<?= str_starts_with($normNavPath, '/health') ? ' is-active' : '' ?>">System Health</a>
    </nav>
</header>

<script type="application/json" id="nxCommandData"><?= $nxCommandPayloadJson ?></script>
<script src="<?= htmlspecialchars($appBase) ?>/js/nexus-command.js?v=<?= $cmdJsVer ?>" nonce="<?= $topbarNonce ?>" defer></script>
<?php if ($isLoggedIn): ?>
<script type="application/json" id="nxSentinelData"><?= $nxSentinelPayloadJson ?></script>
<script src="<?= htmlspecialchars($appBase) ?>/js/nexus-ux.js?v=<?= $uxJsVer ?>" nonce="<?= $topbarNonce ?>" defer></script>
<?php endif; ?>

<script nonce="<?= $topbarNonce ?>">
(function() {
    var mobileToggle = document.querySelector('[data-nx-mobile-nav]');
    var mobileSheet = document.getElementById('nxMobileNavSheet');
    if (mobileToggle && mobileSheet) {
        var setMobileOpen = function(open) {
            mobileSheet.hidden = !open;
            mobileSheet.classList.toggle('is-open', open);
            mobileToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        };
        mobileToggle.addEventListener('click', function(e) {
            e.stopPropagation();
            setMobileOpen(mobileSheet.hidden);
        });
        document.addEventListener('click', function(e) {
            if (!mobileSheet.hidden && !mobileSheet.contains(e.target) && !mobileToggle.contains(e.target)) {
                setMobileOpen(false);
            }
        });
        document.addEventListener('keydown', function(e) {
            if (e.key === 'Escape' && !mobileSheet.hidden) { setMobileOpen(false); }
        });
    }

    var briefingLinks = document.querySelectorAll('[data-open-briefing]');
    briefingLinks.forEach(function(link) {
        link.addEventListener('click', function(e) {
            var targetId = link.getAttribute('data-open-briefing') || 'contact';
            var modal = document.getElementById(targetId);
            if (modal) {
                e.preventDefault();
                modal.classList.add('open');
                modal.removeAttribute('aria-hidden');
                document.dispatchEvent(new CustomEvent('nexus:briefing-open'));
            }
        });
    });

    document.addEventListener('click', function(e) {
        var closeBtn = e.target && e.target.closest ? e.target.closest('[data-close], .nx-modal-close') : null;
        if (!closeBtn) return;
        var openBds = document.querySelectorAll('.bd.open');
        if (openBds.length > 0) {
            e.preventDefault();
            openBds.forEach(function(bd) {
                bd.classList.remove('open');
                bd.setAttribute('aria-hidden', 'true');
            });
            if (window.location.hash === '#contact' && window.history && window.history.replaceState) {
                window.history.replaceState(null, '', window.location.pathname + window.location.search);
            }
        }
    });

    const trigger = document.getElementById('nexusUserTrigger');
    const dropdown = document.getElementById('nexusDropdown');
    if (!trigger || !dropdown) return;

    function toggleDropdown(e) {
        e.stopPropagation();
        const isOpen = dropdown.classList.contains('show');
        if (isOpen) {
            closeDropdown();
        } else {
            openDropdown();
        }
    }

    function openDropdown() {
        dropdown.classList.add('show');
        trigger.classList.add('active');
        trigger.setAttribute('aria-expanded', 'true');
    }

    function closeDropdown() {
        dropdown.classList.remove('show');
        trigger.classList.remove('active');
        trigger.setAttribute('aria-expanded', 'false');
    }

    trigger.addEventListener('click', toggleDropdown);
    trigger.addEventListener('keydown', function(e) {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            toggleDropdown(e);
        } else if (e.key === 'Escape') {
            closeDropdown();
        }
    });

    document.addEventListener('click', function(e) {
        if (!trigger.contains(e.target) && !dropdown.contains(e.target)) {
            closeDropdown();
        }
    });

    document.addEventListener('keydown', function(e) {
        if (e.key === 'Escape') {
            closeDropdown();
        }
    });
})();
</script>
