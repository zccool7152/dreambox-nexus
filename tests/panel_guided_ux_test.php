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

require_once $baseDir . '/resources/views/panel/partials/field_helpers.php';

$passed = 0;
$failed = 0;
$assert = static function (string $label, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  [PASS] {$label}\n";
    } else {
        $failed++;
        echo "  [FAIL] {$label}" . ($detail !== '' ? " -- {$detail}" : '') . "\n";
    }
};

echo "\nDBPanel v2 Phase 1: Guided UX, WHM Accounts & Website Wizard Test Suite (DBPANEL-34)\n\n";

// 1. field_helpers.php escaping & structure
$helpHtml = dbp_help_btn('Test <Title>', 'Body "quoted" & safe');
$assert('dbp_help_btn renders accessible button with XSS-escaped attrs',
    str_contains($helpHtml, 'data-dbp-help-title="Test &lt;Title&gt;"')
    && str_contains($helpHtml, 'data-dbp-help-body="Body &quot;quoted&quot; &amp; safe"')
    && str_contains($helpHtml, 'class="dbp-help-btn"')
);

$badgeHtml = dbp_impact_badge('reload', 'Zero-Downtime Reload');
$assert('dbp_impact_badge renders reload badge class',
    str_contains($badgeHtml, 'dbp-impact-badge is-reload')
    && str_contains($badgeHtml, 'Zero-Downtime Reload')
);

$accEmptyHtml = dbp_account_select([], '', 'tenant_slug', 'testSel', true, true);
$assert('dbp_account_select handles empty accounts list with + New button',
    str_contains($accEmptyHtml, 'No customer accounts yet')
    && str_contains($accEmptyHtml, 'data-dbp-open-new-account')
    && str_contains($accEmptyHtml, 'id="testSel"')
);

$accPopHtml = dbp_account_select([
    ['slug' => 'acme_web', 'os_username' => 'acme_web', 'quota_hard_mb' => 5120],
], 'acme_web', 'tenant_slug', 'testSel2', true, true);
$assert('dbp_account_select renders and pre-selects tenant option',
    str_contains($accPopHtml, '<option value="acme_web" selected>')
    && str_contains($accPopHtml, '5120 MB')
);

// 2. CSS [hidden] fix
$css = (string)file_get_contents($baseDir . '/css/dbpanel.css');
$assert('css/dbpanel.css forces [hidden] display:none on .dbp-manual-grid',
    str_contains($css, '.dbp-manual-grid[hidden]')
    && str_contains($css, 'display: none !important;')
);

// 3. domains.php wizard & SSL hidden defaults
$domainsPhp = (string)file_get_contents($baseDir . '/resources/views/panel/domains.php');
$assert('domains.php includes Website Wizard and keeps #dbpSslManualFields hidden by default',
    str_contains($domainsPhp, 'wizard_website.php')
    && str_contains($domainsPhp, 'id="dbpSslManualFields" class="dbp-manual-grid" hidden')
    && str_contains($domainsPhp, 'id="dbpSslDnsCheckBtn"')
);

// 4. workspace_nav.php WHM / cPanel grouping
$wsNav = (string)file_get_contents($baseDir . '/resources/views/partials/workspace_nav.php');
$assert('workspace_nav.php groups DBPanel into Server (WHM) and Websites & Apps (cPanel)',
    str_contains($wsNav, "'label' => 'Server (WHM)'")
    && str_contains($wsNav, "'label' => 'Websites & Apps (cPanel)'")
    && str_contains($wsNav, "'href' => '/panel/?tab=accounts'")
);

// 5. accounts.php & wizard_website.php present with key IDs
$accPhp = (string)file_get_contents($baseDir . '/resources/views/panel/accounts.php');
$wizPhp = (string)file_get_contents($baseDir . '/resources/views/panel/partials/wizard_website.php');
$assert('accounts.php and wizard_website.php contain expected WHM/Wizard IDs',
    str_contains($accPhp, 'id="sec-accounts"')
    && str_contains($accPhp, 'id="dbpCreateAccountForm"')
    && str_contains($wizPhp, 'id="dbpWebsiteWizard"')
    && str_contains($wizPhp, 'id="dbpWizLaunchBtn"')
);

// 6. Zero raw Tenant slug text inputs remaining in primary upgraded views
$primaryViews = ['domains.php', 'apps.php', 'databases.php', 'mail.php', 'cloudflare.php', 'security.php'];
$rawFound = [];
foreach ($primaryViews as $vf) {
    $src = (string)file_get_contents($baseDir . '/resources/views/panel/' . $vf);
    if (preg_match('/<input[^>]*placeholder="Tenant slug"/i', $src) === 1) {
        $rawFound[] = $vf;
    }
}
$assert('Zero bare Tenant slug text inputs remain in upgraded primary DBPanel views',
    $rawFound === [],
    'found in: ' . implode(', ', $rawFound)
);

// 7. Route & controller DNS pre-flight check registered
$routesSrc = (string)file_get_contents($baseDir . '/config/routes.php');
$ctrlSrc = (string)file_get_contents($baseDir . '/src/Panel/DomainSslController.php');
$assert('DNS pre-flight endpoint registered in routes.php and DomainSslController',
    str_contains($routesSrc, '/api/v1/panel/domains/dns-check')
    && str_contains($ctrlSrc, 'function dnsCheck(')
);

echo "\nRESULT: {$passed} Passed | {$failed} Failed\n";
exit($failed > 0 ? 1 : 0);
