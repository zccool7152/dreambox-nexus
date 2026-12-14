<?php
declare(strict_types=1);

$appBase = (string)($appBase ?? \Nexus\Core\Request::getAppBase());
$token = (string)($token ?? '');
$csrfToken = (string)($csrfToken ?? '');
$shareInfo = (isset($shareInfo) && is_array($shareInfo)) ? $shareInfo : ['valid' => false, 'status' => 'not_found'];
$user = (isset($user) && is_array($user)) ? $user : null;
$pageTitle = 'Secure Asset Share — Dreambox Nexus';

$rootDir = dirname(__DIR__, 3);
$themeVer = is_file($rootDir . '/css/theme.css') ? (int)filemtime($rootDir . '/css/theme.css') : time();
$cssVer = is_file($rootDir . '/css/assets.css') ? (int)filemtime($rootDir . '/css/assets.css') : time();
$jsVer = is_file($rootDir . '/js/assets-share.js') ? (int)filemtime($rootDir . '/js/assets-share.js') : time();
$shareNonce = (string)($nonce ?? (\Nexus\Security\Headers::getNonce() ?: ''));
$escBase = htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8');

$isValid = !empty($shareInfo['valid']);
$status = (string)($shareInfo['status'] ?? 'not_found');
$asset = is_array($shareInfo['asset'] ?? null) ? $shareInfo['asset'] : [];
$filename = (string)($asset['filename'] ?? 'Secure File');
$mime = (string)($asset['mime_type'] ?? '');
$sizeBytes = (int)($asset['size_bytes'] ?? 0);
$sha256 = (string)($asset['sha256_hash'] ?? '');
$isOneTime = !empty($shareInfo['is_one_time']);
$requiresPass = !empty($shareInfo['requires_passphrase']);
$requireAuth = !empty($shareInfo['require_auth']);
$expiresAt = (string)($shareInfo['expires_at'] ?? '');
$remaining = $shareInfo['remaining_downloads'] ?? null;

$fmtSize = static function (int $b): string {
    if ($b >= 1048576) {
        return number_format($b / 1048576, 2) . ' MB';
    }
    if ($b >= 1024) {
        return number_format($b / 1024, 1) . ' KB';
    }
    return $b . ' B';
};
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <?php include dirname(__DIR__) . '/partials/head.php'; ?>
    <meta name="robots" content="noindex, nofollow">
    <meta name="referrer" content="no-referrer">
    <link rel="stylesheet" href="<?= $escBase ?>/css/theme.css?v=<?= $themeVer ?>">
    <link rel="stylesheet" href="<?= $escBase ?>/css/assets.css?v=<?= $cssVer ?>">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <main class="nx-share-shell"
          id="assetShareRoot"
          data-app-base="<?= $escBase ?>"
          data-token="<?= htmlspecialchars($token, ENT_QUOTES, 'UTF-8') ?>"
          data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
          data-filename="<?= htmlspecialchars($filename, ENT_QUOTES, 'UTF-8') ?>"
          data-one-time="<?= $isOneTime ? '1' : '0' ?>">
        <section class="nx-share-card">
            <div class="nx-share-card-top">
                <div class="nx-share-eyebrow">DREAMBOX NEXUS // ZERO-TRUST ASSET SHARE</div>
                <h1 class="nx-share-heading"><?= $isValid ? htmlspecialchars($filename, ENT_QUOTES, 'UTF-8') : 'Share Link Unavailable' ?></h1>
            </div>

            <div class="nx-share-card-body">
                <div id="shareBanner" class="nx-ast-banner" role="alert" hidden></div>

                <?php if ($isValid): ?>
                    <?php if ($isOneTime): ?>
                        <div class="nx-share-burn-alert" id="shareBurnWarning">
                            <strong>Burn After First Download:</strong> This is a one-time cryptographic link. As soon as you download this file, the link will be permanently destroyed and cannot be reused.
                        </div>
                    <?php endif; ?>

                    <div class="nx-ast-kv-grid">
                        <div class="nx-ast-kv">
                            <span class="nx-ast-kv-label">File Size</span>
                            <span class="nx-ast-kv-val"><?= htmlspecialchars($fmtSize($sizeBytes), ENT_QUOTES, 'UTF-8') ?></span>
                        </div>
                        <div class="nx-ast-kv">
                            <span class="nx-ast-kv-label">Verified MIME</span>
                            <span class="nx-ast-kv-val nx-ast-mono"><?= htmlspecialchars($mime, ENT_QUOTES, 'UTF-8') ?></span>
                        </div>
                        <div class="nx-ast-kv">
                            <span class="nx-ast-kv-label">Expires (UTC)</span>
                            <span class="nx-ast-kv-val"><?= htmlspecialchars($expiresAt !== '' ? $expiresAt : 'Never', ENT_QUOTES, 'UTF-8') ?></span>
                        </div>
                        <div class="nx-ast-kv">
                            <span class="nx-ast-kv-label">Remaining Downloads</span>
                            <span class="nx-ast-kv-val" id="shareRemainingVal"><?= $remaining === null ? 'Unlimited' : (string)$remaining ?></span>
                        </div>
                    </div>

                    <?php if ($sha256 !== ''): ?>
                        <div class="nx-ast-kv">
                            <span class="nx-ast-kv-label">SHA-256 Integrity Fingerprint</span>
                            <span class="nx-ast-kv-val nx-ast-mono"><?= htmlspecialchars($sha256, ENT_QUOTES, 'UTF-8') ?></span>
                        </div>
                    <?php endif; ?>

                    <?php if ($requireAuth && $user === null): ?>
                        <div class="nx-share-burned-box">
                            You must sign in to Dreambox Nexus to redeem this protected link.
                        </div>
                        <a class="btn btn-primary nx-share-btn-full" href="<?= $escBase ?>/auth/login/?next=<?= rawurlencode($appBase . '/s/' . $token) ?>">Sign In to Download</a>
                    <?php else: ?>
                        <form id="shareRedeemForm">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
                            <?php if ($requiresPass): ?>
                                <div class="nx-ast-form-row">
                                    <label class="nx-ast-label" for="sharePassphrase">Passphrase Required</label>
                                    <input type="password" id="sharePassphrase" class="nx-ast-input" required autocomplete="off" placeholder="Enter share passphrase…">
                                </div>
                            <?php endif; ?>
                            <button type="submit" id="shareDownloadBtn" class="btn btn-primary nx-share-btn-full">
                                <?= $isOneTime ? 'Download & Burn Link' : 'Download Secure File' ?>
                            </button>
                        </form>
                    <?php endif; ?>

                    <div class="nx-share-burned-box" id="shareBurnedNotice" hidden>
                        Download complete — this one-time link has been permanently burned and logged.
                    </div>
                <?php else: ?>
                    <div class="nx-share-burned-box">
                        <?php
                        echo match ($status) {
                            'burned' => 'This one-time share link has already been used and permanently burned.',
                            'expired' => 'This share link has expired and can no longer be accessed.',
                            'revoked' => 'This share link was revoked by its owner.',
                            'shredded' => 'The underlying asset has been cryptographically shredded.',
                            default => 'This share link is invalid or does not exist.',
                        };
                        ?>
                    </div>
                <?php endif; ?>
            </div>
        </section>
    </main>

    <script src="<?= $escBase ?>/js/assets-share.js?v=<?= $jsVer ?>" nonce="<?= htmlspecialchars($shareNonce, ENT_QUOTES, 'UTF-8') ?>" defer></script>
</body>
</html>
