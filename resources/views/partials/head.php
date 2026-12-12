<?php
declare(strict_types=1);

/**
 * Dreambox Nexus — Standardized Document <head> Partial
 * Ensures uniform favicons, manifest, viewport, and filemtime cache-busted stylesheets.
 *
 * Expected optional variables:
 *   $pageTitle    (string) Page title
 *   $appBase      (string) Application base path
 *   $includePmCss (bool)   Whether to also load css/pm.css
 */

$appBase = $appBase ?? \Nexus\Core\Request::getAppBase();
$pageTitle = $pageTitle ?? 'Dreambox Nexus';
$includePmCss = (bool)($includePmCss ?? false);
$nxRootDir = dirname(__DIR__, 3);
$nxThemeVer = is_file($nxRootDir . '/css/theme.css') ? (int)filemtime($nxRootDir . '/css/theme.css') : time();
$nxPmVer = $includePmCss && is_file($nxRootDir . '/css/pm.css') ? (int)filemtime($nxRootDir . '/css/pm.css') : 0;
$escBase = htmlspecialchars((string)$appBase, ENT_QUOTES, 'UTF-8');
?>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= htmlspecialchars((string)$pageTitle, ENT_QUOTES, 'UTF-8') ?></title>
<link rel="icon" type="image/x-icon" href="<?= $escBase ?>/favicon.ico">
<link rel="icon" type="image/png" sizes="32x32" href="<?= $escBase ?>/brand/favicon-32x32.png">
<link rel="icon" type="image/png" sizes="16x16" href="<?= $escBase ?>/brand/favicon-16x16.png">
<link rel="apple-touch-icon" sizes="180x180" href="<?= $escBase ?>/brand/apple-touch-icon.png">
<link rel="manifest" href="<?= $escBase ?>/brand/site.webmanifest">
