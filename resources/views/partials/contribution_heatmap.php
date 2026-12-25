<?php
declare(strict_types=1);

/**
 * Reusable Dreambox Nexus 52-Week Contribution Activity Heatmap Partial
 *
 * Expected optional variables:
 *   $hmId         (string) DOM element ID
 *   $hmEndpoint   (string) API endpoint path (relative to $appBase)
 *   $hmScope      (string) portfolio | git | pm | account
 *   $hmTitle      (string) Section heading
 *   $hmSubtitle   (string) Optional subtitle
 *   $hmBadge      (string) Optional scope pill text
 *   $hmShowFilters (bool)  Show source filter pills (All / Git / PM / Time & AI)
 *   $hmLearnCopy  (string) Explanation text for "Learn how we count contributions"
 *   $hmAppBase    (string) Base URL prefix (defaults to $appBase / Request::getAppBase())
 *   $hmExtraParams (array<string, string>) Extra query parameters
 *   $hmDeferLoad  (bool)   Skip initial auto-fetch (e.g. Git inspector loads on repo select)
 */

$hmEsc = static fn(string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$hmResolvedBase = (string)($hmAppBase ?? $appBase ?? \Nexus\Core\Request::getAppBase());
$hmResolvedId = (string)($hmId ?? 'nexusHeatmap');
$hmResolvedEndpoint = (string)($hmEndpoint ?? '/api/v1/account/activity/heatmap');
$hmResolvedScope = (string)($hmScope ?? 'account');
$hmResolvedTitle = (string)($hmTitle ?? 'Contribution Activity');
$hmResolvedSubtitle = (string)($hmSubtitle ?? '');
$hmResolvedBadge = (string)($hmBadge ?? '');
$hmResolvedFilters = (bool)($hmShowFilters ?? true);
$hmResolvedLearn = (string)($hmLearnCopy ?? 'Counts synced Git mirror commits, PM task creations/completions & activity events, plus logged time entries and AI agent runs.');
$hmResolvedParams = is_array($hmExtraParams ?? null) ? $hmExtraParams : [];
$hmResolvedDefer = (bool)($hmDeferLoad ?? false);
$hmParamsJson = json_encode($hmResolvedParams, JSON_UNESCAPED_SLASHES) ?: '{}';
?>
<section class="nx-hm-card"
         id="<?= $hmEsc($hmResolvedId) ?>"
         data-nx-heatmap
         data-app-base="<?= $hmEsc($hmResolvedBase) ?>"
         data-endpoint="<?= $hmEsc($hmResolvedEndpoint) ?>"
         data-scope="<?= $hmEsc($hmResolvedScope) ?>"
         data-extra-params="<?= $hmEsc($hmParamsJson) ?>"
         data-defer-load="<?= $hmResolvedDefer ? 'true' : 'false' ?>"
         aria-label="<?= $hmEsc($hmResolvedTitle) ?>">

    <div class="nx-hm-header">
        <div class="nx-hm-title-group">
            <div class="nx-hm-title-row">
                <h2 class="nx-hm-title"><?= $hmEsc($hmResolvedTitle) ?></h2>
                <?php if ($hmResolvedBadge !== ''): ?>
                    <span class="nx-hm-badge" data-hm-badge><?= $hmEsc($hmResolvedBadge) ?></span>
                <?php endif; ?>
            </div>
            <?php if ($hmResolvedSubtitle !== ''): ?>
                <p class="nx-hm-sub"><?= $hmEsc($hmResolvedSubtitle) ?></p>
            <?php endif; ?>
        </div>

        <div class="nx-hm-controls">
            <?php if ($hmResolvedFilters): ?>
                <div class="nx-hm-filters" role="group" aria-label="Filter contribution sources">
                    <button type="button" class="nx-hm-filter-btn is-active" data-hm-source="all" aria-pressed="true">All</button>
                    <button type="button" class="nx-hm-filter-btn" data-hm-source="git" aria-pressed="false">Git</button>
                    <button type="button" class="nx-hm-filter-btn" data-hm-source="pm" aria-pressed="false">PM</button>
                    <button type="button" class="nx-hm-filter-btn" data-hm-source="time_ai" aria-pressed="false">Time &amp; AI</button>
                </div>
            <?php endif; ?>
            <span class="nx-hm-total" data-hm-total aria-live="polite">
                <?= $hmResolvedDefer ? 'Select a repository to view activity' : 'Loading activity…' ?>
            </span>
        </div>
    </div>

    <div class="nx-hm-status" data-hm-status role="status" aria-live="polite" hidden></div>

    <div class="nx-hm-scroll">
        <div class="nx-hm-canvas">
            <div class="nx-hm-months" data-hm-months aria-hidden="true"></div>
            <div class="nx-hm-body">
                <div class="nx-hm-days" aria-hidden="true">
                    <span></span>
                    <span>Mon</span>
                    <span></span>
                    <span>Wed</span>
                    <span></span>
                    <span>Fri</span>
                    <span></span>
                </div>
                <div class="nx-hm-grid" data-hm-grid role="grid" aria-label="<?= $hmEsc($hmResolvedTitle) ?> 52-week grid"></div>
            </div>
        </div>
    </div>

    <div class="nx-hm-footer">
        <button type="button" class="nx-hm-learn-btn" data-hm-learn-btn aria-expanded="false">
            Learn how we count contributions
        </button>
        <div class="nx-hm-legend" aria-label="Contribution intensity legend">
            <span>Less</span>
            <span class="nx-hm-legend-cells" aria-hidden="true">
                <?php for ($hmLvl = 0; $hmLvl <= 4; $hmLvl++): ?>
                    <span class="nx-hm-legend-box" data-level="<?= $hmLvl ?>">
                        <svg class="nx-hm-hex-svg" viewBox="0 0 12 14" focusable="false" aria-hidden="true">
                            <polygon class="nx-hm-hex-poly" points="6,0.7 11.45,3.85 11.45,10.15 6,13.3 0.55,10.15 0.55,3.85"/>
                        </svg>
                    </span>
                <?php endfor; ?>
            </span>
            <span>More</span>
        </div>
    </div>

    <div class="nx-hm-learn-panel" data-hm-learn-panel hidden>
        <?= $hmEsc($hmResolvedLearn) ?>
    </div>

    <div class="nx-hm-tooltip" data-hm-tooltip role="tooltip" hidden>
        <div class="nx-hm-tt-date" data-hm-tt-date></div>
        <div class="nx-hm-tt-count" data-hm-tt-count></div>
        <div class="nx-hm-tt-breakdown" data-hm-tt-breakdown></div>
    </div>
</section>
