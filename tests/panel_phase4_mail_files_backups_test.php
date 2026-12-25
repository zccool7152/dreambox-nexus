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
$assert = static function (string $label, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  [PASS] {$label}\n";
    } else {
        $failed++;
        echo "  [FAIL] {$label}" . ($detail !== '' ? " -- {$detail}" : '') . "\n";
    }
};

echo "\nDBPanel v2 Phase 4: Mail DNS Helper, File Guardrails, Backups & WHM Quotas Test Suite (DBPANEL-37)\n\n";

// 1. Live Mail DNS verify endpoint & controller
$routes = (string)file_get_contents($baseDir . '/config/routes.php');
$mailCtrl = (string)file_get_contents($baseDir . '/src/Panel/Mail/MailController.php');
$assert('Mail DNS verify route and controller method registered',
    str_contains($routes, '/api/v1/panel/mail/domains/{domain}/dns-verify')
    && str_contains($mailCtrl, 'function verifyDns(')
    && str_contains($mailCtrl, 'DNS_MX')
    && str_contains($mailCtrl, 'v=DMARC1')
);

// 2. Mail DNS Verify UI
$mailView = (string)file_get_contents($baseDir . '/resources/views/panel/mail.php');
$assert('mail.php includes Live Email Deliverability Check card',
    str_contains($mailView, 'id="dbpMailDnsVerifyForm"')
    && str_contains($mailView, 'id="dbpMailDnsVerifyTable"')
);

// 3. File Manager chmod presets
$filesView = (string)file_get_contents($baseDir . '/resources/views/panel/files.php');
$assert('files.php includes human-friendly #dbpChmodPreset selector',
    str_contains($filesView, 'id="dbpChmodPreset"')
    && str_contains($filesView, 'Website File (Recommended)')
    && str_contains($filesView, 'Private Secret / Key (Owner Only)')
);

// 4. Backup Schedules table
$backupsView = (string)file_get_contents($baseDir . '/resources/views/panel/backups.php');
$assert('backups.php renders #dbpBackupSchedulesTable',
    str_contains($backupsView, 'id="dbpBackupSchedulesTable"')
);

// 5. WHM Edit Quota modal
$accView = (string)file_get_contents($baseDir . '/resources/views/panel/accounts.php');
$assert('accounts.php includes Edit Quota buttons and #dbpEditQuotaModal',
    str_contains($accView, 'data-dbp-acc-quota-id')
    && str_contains($accView, 'id="dbpEditQuotaModal"')
    && str_contains($accView, 'id="dbpEditQuotaForm"')
);

// 6. Zero bare Tenant slug <input> traps remain across upgraded Phase 4 views
$viewsToCheck = ['mail.php', 'files.php', 'backups.php', 'devtools.php', 'scaling.php'];
$foundRaw = [];
foreach ($viewsToCheck as $vf) {
    $src = (string)file_get_contents($baseDir . '/resources/views/panel/' . $vf);
    if (preg_match('/<input[^>]*placeholder="Tenant slug/i', $src) === 1) {
        $foundRaw[] = $vf;
    }
}
$assert('Zero bare Tenant slug text inputs remain across ALL Phase 4 DBPanel views',
    $foundRaw === [],
    'found in: ' . implode(', ', $foundRaw)
);

echo "\nRESULT: {$passed} Passed | {$failed} Failed\n";
exit($failed > 0 ? 1 : 0);
