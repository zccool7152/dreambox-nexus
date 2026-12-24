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

echo "\n\033[1;36mDBPanel v1.0 Release, Installer & Documentation Verification (DBPANEL-29)\033[0m\n\n";

// 1. Version bumped to 1.0.0
$cfg = require $baseDir . '/config/panel.php';
$assert('config/panel.php version is 1.0.0', is_array($cfg) && ($cfg['version'] ?? '') === '1.0.0');

// 2. Self-hosted installer checks
$installer = $baseDir . '/bin/install-dbpanel.sh';
$instSrc = is_file($installer) ? (string)file_get_contents($installer) : '';
$syntaxOut = [];
$syntaxRc = 1;
$dryRc = 1;
$dryOut = [];
if (is_file($installer)) {
    exec('bash -n ' . escapeshellarg($installer) . ' 2>&1', $syntaxOut, $syntaxRc);
    exec('bash ' . escapeshellarg($installer) . ' --dry-run --skip-systemd --app-dir=' . escapeshellarg($baseDir) . ' 2>&1', $dryOut, $dryRc);
}
$assert('bin/install-dbpanel.sh passes bash -n syntax check', $syntaxRc === 0, implode(' ', $syntaxOut));
$assert(
    'bin/install-dbpanel.sh --dry-run exits 0 & configures panel-sys, 0700 storage & 0660 socket checks',
    $dryRc === 0
        && str_contains($instSrc, 'panel-sys')
        && str_contains($instSrc, 'chmod 700')
        && str_contains($instSrc, '0660')
        && str_contains($instSrc, 'panel-agent.service')
);

// 3. All 5 v1.0 operator docs present & complete
$docs = [
    'OPERATOR_GUIDE.md' => ['42.67 MB', '243.23 MB', 'install-dbpanel.sh', 'compliance:verify'],
    'PRIVILEGE_MATRIX.md' => ['panel-agent', 'SO_PEERCRED', '0660', 'Admin-Only', 'host_firewall'],
    'CLOUDFLARE_SCOPED_TOKENS.md' => ['Global API Keys', '7844', 'SecretsVault', 'diff_hash'],
    'BACKUP_RESTORE_RUNBOOK.md' => ['AES-256-GCM', 'Backblaze B2', '169.254.169.254', 'SHA-256'],
    'MIGRATION_GUIDE.md' => ['cPanel', 'DirectAdmin', 'Plesk', 'Zip-slip', 'XXE'],
];
foreach ($docs as $file => $keywords) {
    $path = $baseDir . '/docs/dbpanel/' . $file;
    $content = is_file($path) ? (string)file_get_contents($path) : '';
    $ok = $content !== '';
    foreach ($keywords as $kw) {
        if (stripos($content, $kw) === false) {
            $ok = false;
            break;
        }
    }
    $assert("docs/dbpanel/{$file} exists and covers required v1.0 sections", $ok);
}

// 4. Zero per-account/per-domain licensing dependencies & zero Composer vendor/ imports
$badLic = '';
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($baseDir . '/src/Panel', FilesystemIterator::SKIP_DOTS));
foreach ($it as $fi) {
    if (!$fi->isFile() || $fi->getExtension() !== 'php') {
        continue;
    }
    $src = (string)file_get_contents($fi->getPathname());
    if (preg_match('/(license_key|ioncube|require(?:_once)?\s+.*vendor\/autoload\.php)/i', $src, $m) === 1) {
        $badLic = $fi->getFilename() . ':' . $m[0];
        break;
    }
}
$assert('Zero per-account/per-domain licensing or Composer vendor/ dependencies in src/Panel/', $badLic === '', $badLic);

echo "\n\033[1;37mRESULT:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
