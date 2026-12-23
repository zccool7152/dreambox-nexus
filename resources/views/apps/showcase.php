<?php
declare(strict_types=1);

$appBase = $appBase ?? \Nexus\Core\Request::getAppBase();
$user = $user ?? $currentUser ?? null;
$apps = isset($apps) && is_array($apps) ? $apps : [];
$cspNonce = htmlspecialchars((string)($nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8');
$themeVer = file_exists(__DIR__ . '/../../../css/theme.css') ? (string)filemtime(__DIR__ . '/../../../css/theme.css') : (string)time();
$showcaseVer = file_exists(__DIR__ . '/../../../css/apps-showcase.css') ? (string)filemtime(__DIR__ . '/../../../css/apps-showcase.css') : (string)time();

$renderEngineIcon = static function (string $key): string {
    return match ($key) {
        'scan' => '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/><line x1="7" y1="12" x2="17" y2="12"/></svg>',
        'merge' => '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="8.5" y="14" width="7" height="7" rx="1"/><path d="M6.5 10v2a2 2 0 0 0 2 2h7a2 2 0 0 0 2-2v-2"/></svg>',
        'compress' => '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 14 10 14 10 20"/><polyline points="20 10 14 10 14 4"/><line x1="14" y1="10" x2="21" y2="3"/><line x1="3" y1="21" x2="10" y2="14"/></svg>',
        default => '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>',
    };
};
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Projects &amp; Apps Showcase // PocketPDF // Dreambox Nexus</title>
    <meta name="description" content="Explore the Dreambox app lineup — starting with PocketPDF, a 100% offline, ad-free, no-subscription Android PDF scanner and document utility.">
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-16x16.png">
    <link rel="apple-touch-icon" sizes="180x180" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/apple-touch-icon.png">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/css/theme.css?v=<?= htmlspecialchars($themeVer, ENT_QUOTES, 'UTF-8') ?>">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/css/apps-showcase.css?v=<?= htmlspecialchars($showcaseVer, ENT_QUOTES, 'UTF-8') ?>">
</head>
<body>
    <?php include __DIR__ . '/../partials/topbar.php'; ?>

    <main class="nx-apps-page">
        <section class="nx-apps-hero" aria-labelledby="nxAppsTitle">
            <div class="nx-apps-hero-copy">
                <div class="nx-apps-eyebrow">
                    <span class="nx-apps-eyebrow-dot" aria-hidden="true"></span>
                    <span>Dreambox Software &bull; Public App Showcase</span>
                </div>
                <h1 id="nxAppsTitle" class="nx-apps-title">
                    Built for <span>Privacy, Speed &amp; Ownership</span>
                </h1>
                <p class="nx-apps-subtitle">
                    Practical software designed to respect your data and your wallet. No bloated accounts, no ad trackers, and no endless subscriptions — starting with our flagship Android utility, <strong>PocketPDF</strong>.
                </p>
            </div>
            <div class="nx-apps-stats" aria-label="Showcase Highlights">
                <div class="nx-apps-stat">
                    <strong><?= count($apps) ?></strong>
                    <span>Featured App</span>
                </div>
                <div class="nx-apps-stat">
                    <strong>0</strong>
                    <span>Subscriptions</span>
                </div>
                <div class="nx-apps-stat">
                    <strong>100%</strong>
                    <span>Offline First</span>
                </div>
            </div>
        </section>

        <?php foreach ($apps as $appItem):
            $slug = (string)($appItem['slug'] ?? 'app');
            $name = (string)($appItem['name'] ?? 'App');
            $wordBold = (string)($appItem['wordmark_bold'] ?? $name);
            $wordLight = (string)($appItem['wordmark_light'] ?? '');
            $tagline = (string)($appItem['tagline'] ?? '');
            $status = (string)($appItem['status'] ?? '');
            $isLive = !empty($appItem['is_live']);
            $playStoreUrl = (string)($appItem['play_store_url'] ?? '');
            $platform = (string)($appItem['platform'] ?? '');
            $pricing = (string)($appItem['pricing'] ?? '');
            $packageId = (string)($appItem['package_id'] ?? '');
            $summary = (string)($appItem['summary'] ?? '');
            $iconUrl = $appBase . (string)($appItem['icon'] ?? '');
            $heroUrl = $appBase . (string)($appItem['hero'] ?? '');
            $promises = (array)($appItem['promises'] ?? []);
            $engines = (array)($appItem['engines'] ?? []);
            $privacyProof = (array)($appItem['privacy_proof'] ?? []);
            $screenshots = (array)($appItem['screenshots'] ?? []);
            $firstShot = $screenshots[0] ?? null;
            $firstShotUrl = $firstShot ? ($appBase . (string)$firstShot['src']) : $heroUrl;
            $firstShotCaption = $firstShot ? (string)$firstShot['caption'] : $name;
        ?>
        <article class="nx-app-card" id="app-<?= htmlspecialchars($slug, ENT_QUOTES, 'UTF-8') ?>" data-nx-app-card>
            <!-- Left Visual Stage: Hero Graphic + Interactive Phone Preview -->
            <div class="nx-app-stage">
                <button
                    type="button"
                    class="nx-app-hero-banner"
                    data-nx-zoom-hero
                    data-zoom-src="<?= htmlspecialchars($heroUrl, ENT_QUOTES, 'UTF-8') ?>"
                    data-zoom-caption="<?= htmlspecialchars($name . ' — ' . $tagline, ENT_QUOTES, 'UTF-8') ?>"
                    aria-label="Preview <?= htmlspecialchars($name, ENT_QUOTES, 'UTF-8') ?> hero graphic full size"
                >
                    <img src="<?= htmlspecialchars($heroUrl, ENT_QUOTES, 'UTF-8') ?>" alt="<?= htmlspecialchars($name, ENT_QUOTES, 'UTF-8') ?> feature graphic">
                </button>

                <?php if (!empty($screenshots)): ?>
                <div class="nx-app-stage-viewer" data-nx-gallery>
                    <div class="nx-phone-row">
                        <button type="button" class="nx-phone-nav-btn" data-nx-prev aria-label="Previous screenshot">
                            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="15 18 9 12 15 6"/></svg>
                        </button>

                        <button type="button" class="nx-phone-frame" data-nx-open-lightbox aria-label="Open screenshot full size">
                            <img src="<?= htmlspecialchars($firstShotUrl, ENT_QUOTES, 'UTF-8') ?>" alt="<?= htmlspecialchars($firstShotCaption, ENT_QUOTES, 'UTF-8') ?>" data-nx-main-img>
                        </button>

                        <button type="button" class="nx-phone-nav-btn" data-nx-next aria-label="Next screenshot">
                            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>
                        </button>
                    </div>

                    <div class="nx-phone-caption-bar">
                        <span class="nx-phone-caption" data-nx-main-caption><?= htmlspecialchars($firstShotCaption, ENT_QUOTES, 'UTF-8') ?></span>
                        <button type="button" class="nx-phone-zoom-btn" data-nx-open-lightbox>
                            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/><line x1="11" y1="8" x2="11" y2="14"/><line x1="8" y1="11" x2="14" y2="11"/></svg>
                            <span>Full Size</span>
                        </button>
                    </div>

                    <div class="nx-thumb-strip" role="tablist" aria-label="<?= htmlspecialchars($name, ENT_QUOTES, 'UTF-8') ?> Screenshots">
                        <?php foreach ($screenshots as $idx => $shot):
                            $shotUrl = $appBase . (string)$shot['src'];
                            $shotLabel = (string)($shot['label'] ?? ('Screen ' . ($idx + 1)));
                            $shotCaption = (string)($shot['caption'] ?? $shotLabel);
                        ?>
                        <button
                            type="button"
                            class="nx-thumb-btn<?= $idx === 0 ? ' is-active' : '' ?>"
                            role="tab"
                            aria-selected="<?= $idx === 0 ? 'true' : 'false' ?>"
                            data-nx-thumb
                            data-idx="<?= (int)$idx ?>"
                            data-src="<?= htmlspecialchars($shotUrl, ENT_QUOTES, 'UTF-8') ?>"
                            data-caption="<?= htmlspecialchars($shotCaption, ENT_QUOTES, 'UTF-8') ?>"
                        >
                            <img src="<?= htmlspecialchars($shotUrl, ENT_QUOTES, 'UTF-8') ?>" alt="<?= htmlspecialchars($shotLabel, ENT_QUOTES, 'UTF-8') ?> thumbnail" loading="lazy">
                            <span><?= htmlspecialchars($shotLabel, ENT_QUOTES, 'UTF-8') ?></span>
                        </button>
                        <?php endforeach; ?>
                    </div>
                </div>
                <?php endif; ?>
            </div>

            <!-- Right Details & Architecture -->
            <div class="nx-app-details">
                <div class="nx-app-identity">
                    <img src="<?= htmlspecialchars($iconUrl, ENT_QUOTES, 'UTF-8') ?>" alt="<?= htmlspecialchars($name, ENT_QUOTES, 'UTF-8') ?> app icon" class="nx-app-icon">
                    <div>
                        <?php if ($status !== ''): ?>
                        <div class="nx-app-status-pill<?= $isLive ? ' is-live' : '' ?>"><?= htmlspecialchars($status, ENT_QUOTES, 'UTF-8') ?></div>
                        <?php endif; ?>
                        <h2 class="nx-app-wordmark">
                            <strong><?= htmlspecialchars($wordBold, ENT_QUOTES, 'UTF-8') ?></strong><span><?= htmlspecialchars($wordLight, ENT_QUOTES, 'UTF-8') ?></span>
                        </h2>
                        <?php if ($tagline !== ''): ?>
                        <p class="nx-app-tagline"><?= htmlspecialchars($tagline, ENT_QUOTES, 'UTF-8') ?></p>
                        <?php endif; ?>
                    </div>
                </div>

                <p class="nx-app-summary"><?= htmlspecialchars($summary, ENT_QUOTES, 'UTF-8') ?></p>

                <div class="nx-app-meta-row">
                    <?php if ($platform !== ''): ?>
                    <div class="nx-app-meta-item"><strong>Platform:</strong><span><?= htmlspecialchars($platform, ENT_QUOTES, 'UTF-8') ?></span></div>
                    <?php endif; ?>
                    <?php if ($pricing !== ''): ?>
                    <div class="nx-app-meta-item"><strong>Pricing:</strong><span><?= htmlspecialchars($pricing, ENT_QUOTES, 'UTF-8') ?></span></div>
                    <?php endif; ?>
                    <?php if ($packageId !== ''): ?>
                    <div class="nx-app-meta-item"><strong>Package:</strong><span><code><?= htmlspecialchars($packageId, ENT_QUOTES, 'UTF-8') ?></code></span></div>
                    <?php endif; ?>
                </div>

                <?php if (!empty($promises)): ?>
                <div class="nx-app-promises">
                    <?php foreach ($promises as $promise): ?>
                    <span class="nx-app-promise">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>
                        <span><?= htmlspecialchars((string)$promise, ENT_QUOTES, 'UTF-8') ?></span>
                    </span>
                    <?php endforeach; ?>
                </div>
                <?php endif; ?>

                <?php if (!empty($engines)): ?>
                <div class="nx-app-engines">
                    <?php foreach ($engines as $eng): ?>
                    <div class="nx-engine-card">
                        <div class="nx-engine-head">
                            <span class="nx-engine-title-wrap">
                                <span class="nx-engine-icon"><?= $renderEngineIcon((string)($eng['icon'] ?? 'scan')) ?></span>
                                <span><?= htmlspecialchars((string)($eng['title'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
                            </span>
                            <span class="nx-engine-metric"><?= htmlspecialchars((string)($eng['metric'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
                        </div>
                        <p><?= htmlspecialchars((string)($eng['description'] ?? ''), ENT_QUOTES, 'UTF-8') ?></p>
                    </div>
                    <?php endforeach; ?>
                </div>
                <?php endif; ?>

                <?php if (!empty($privacyProof)): ?>
                <div class="nx-app-proof">
                    <h3>
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                        <span>Privacy by Architecture</span>
                    </h3>
                    <ul>
                        <?php foreach ($privacyProof as $proofLine): ?>
                        <li><?= htmlspecialchars((string)$proofLine, ENT_QUOTES, 'UTF-8') ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
                <?php endif; ?>

                <div class="nx-app-actions">
                    <?php if ($playStoreUrl !== ''): ?>
                    <a href="<?= htmlspecialchars($playStoreUrl, ENT_QUOTES, 'UTF-8') ?>" target="_blank" rel="noopener noreferrer" class="nx-app-btn nx-app-btn-primary">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M3.609 1.814L13.792 12 3.61 22.186a.996.996 0 0 1-.61-.92V2.734a1 1 0 0 1 .609-.92zm10.89 10.893l2.302 2.302-10.937 6.333 8.635-8.635zm3.199-3.198l2.807 1.626a1 1 0 0 1 0 1.73l-2.808 1.626L15.206 12l2.492-2.491zM5.864 2.658L16.802 8.99l-2.303 2.303-8.635-8.635z"/></svg>
                        <span>Get it on Google Play</span>
                    </a>
                    <button type="button" class="nx-app-btn nx-app-btn-secondary" data-nx-open-lightbox>
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>
                        <span>Inspect All <?= count($screenshots) ?> Screens</span>
                    </button>
                    <?php else: ?>
                    <button type="button" class="nx-app-btn nx-app-btn-primary" data-nx-open-lightbox>
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>
                        <span>Inspect All <?= count($screenshots) ?> Screens</span>
                    </button>
                    <?php endif; ?>
                    <a href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/" class="nx-app-btn nx-app-btn-secondary">
                        <span>Meet the Architect</span>
                    </a>
                </div>
            </div>
        </article>
        <?php endforeach; ?>

        <section class="nx-apps-roadmap" aria-label="Upcoming apps">
            <div>
                <h2>More Dreambox Apps Are on the Way</h2>
                <p>PocketPDF is the first release in our growing lineup of offline-friendly, privacy-first tools. New projects will appear here as they enter development.</p>
            </div>
            <span class="nx-apps-roadmap-pill">Roadmap Expanding</span>
        </section>
    </main>

    <!-- Full-Size Screenshot Lightbox -->
    <div id="nxAppLightbox" class="nx-app-lightbox" role="dialog" aria-modal="true" aria-label="App image preview" hidden>
        <div class="nx-app-lb-inner">
            <button type="button" class="nx-app-lb-close" id="nxLbClose" aria-label="Close preview">&times;</button>
            <div class="nx-app-lb-stage">
                <button type="button" class="nx-phone-nav-btn" id="nxLbPrev" aria-label="Previous image">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="15 18 9 12 15 6"/></svg>
                </button>
                <img id="nxLbImg" class="nx-app-lb-img" src="" alt="">
                <button type="button" class="nx-phone-nav-btn" id="nxLbNext" aria-label="Next image">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>
                </button>
            </div>
            <div id="nxLbCaption" class="nx-app-lb-caption"></div>
        </div>
    </div>

    <script nonce="<?= $cspNonce ?>">
    (function () {
        var lightbox = document.getElementById('nxAppLightbox');
        var lbImg = document.getElementById('nxLbImg');
        var lbCaption = document.getElementById('nxLbCaption');
        var lbClose = document.getElementById('nxLbClose');
        var lbPrev = document.getElementById('nxLbPrev');
        var lbNext = document.getElementById('nxLbNext');
        var activeGallery = null;
        var heroMode = false;

        function setGalleryIndex(state, idx) {
            var total = state.items.length;
            if (!total) return;
            state.index = (idx + total) % total;
            var item = state.items[state.index];
            if (state.mainImg) {
                state.mainImg.setAttribute('src', item.src);
                state.mainImg.setAttribute('alt', item.caption);
            }
            if (state.mainCaption) {
                state.mainCaption.textContent = item.caption;
            }
            state.thumbs.forEach(function (btn, i) {
                var selected = i === state.index;
                btn.classList.toggle('is-active', selected);
                btn.setAttribute('aria-selected', selected ? 'true' : 'false');
            });
            if (!lightbox.hidden && activeGallery === state && !heroMode) {
                lbImg.setAttribute('src', item.src);
                lbImg.setAttribute('alt', item.caption);
                lbCaption.textContent = item.caption;
            }
        }

        function openLightbox(src, caption, state, isHero) {
            activeGallery = state || null;
            heroMode = Boolean(isHero);
            lbImg.setAttribute('src', src);
            lbImg.setAttribute('alt', caption);
            lbCaption.textContent = caption;
            lbPrev.hidden = heroMode || !activeGallery || activeGallery.items.length < 2;
            lbNext.hidden = heroMode || !activeGallery || activeGallery.items.length < 2;
            lightbox.hidden = false;
        }

        function closeLightbox() {
            lightbox.hidden = true;
            lbImg.setAttribute('src', '');
        }

        var cards = document.querySelectorAll('[data-nx-app-card]');
        cards.forEach(function (card) {
            var thumbs = Array.prototype.slice.call(card.querySelectorAll('[data-nx-thumb]'));
            var items = thumbs.map(function (btn) {
                return {
                    src: btn.getAttribute('data-src') || '',
                    caption: btn.getAttribute('data-caption') || ''
                };
            });
            var state = {
                index: 0,
                items: items,
                thumbs: thumbs,
                mainImg: card.querySelector('[data-nx-main-img]'),
                mainCaption: card.querySelector('[data-nx-main-caption]')
            };

            thumbs.forEach(function (btn, i) {
                btn.addEventListener('click', function () {
                    setGalleryIndex(state, i);
                });
            });

            var prevBtn = card.querySelector('[data-nx-prev]');
            var nextBtn = card.querySelector('[data-nx-next]');
            if (prevBtn) prevBtn.addEventListener('click', function () { setGalleryIndex(state, state.index - 1); });
            if (nextBtn) nextBtn.addEventListener('click', function () { setGalleryIndex(state, state.index + 1); });

            var zoomTriggers = card.querySelectorAll('[data-nx-open-lightbox]');
            zoomTriggers.forEach(function (el) {
                el.addEventListener('click', function () {
                    var item = state.items[state.index];
                    if (item) openLightbox(item.src, item.caption, state, false);
                });
            });

            var heroBtn = card.querySelector('[data-nx-zoom-hero]');
            if (heroBtn) {
                heroBtn.addEventListener('click', function () {
                    openLightbox(
                        heroBtn.getAttribute('data-zoom-src') || '',
                        heroBtn.getAttribute('data-zoom-caption') || '',
                        state,
                        true
                    );
                });
            }
        });

        lbClose.addEventListener('click', closeLightbox);
        lbPrev.addEventListener('click', function () {
            if (activeGallery && !heroMode) setGalleryIndex(activeGallery, activeGallery.index - 1);
        });
        lbNext.addEventListener('click', function () {
            if (activeGallery && !heroMode) setGalleryIndex(activeGallery, activeGallery.index + 1);
        });
        lightbox.addEventListener('click', function (e) {
            if (e.target === lightbox) closeLightbox();
        });
        document.addEventListener('keydown', function (e) {
            if (lightbox.hidden) return;
            if (e.key === 'Escape') closeLightbox();
            if (e.key === 'ArrowLeft' && activeGallery && !heroMode) setGalleryIndex(activeGallery, activeGallery.index - 1);
            if (e.key === 'ArrowRight' && activeGallery && !heroMode) setGalleryIndex(activeGallery, activeGallery.index + 1);
        });
    })();
    </script>
</body>
</html>
