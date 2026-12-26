<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/field_helpers.php';

$wizTenants = is_array($tenants ?? null) ? $tenants : [];
$wizDefaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
$wizAdminEmail = (string)($adminEmail ?? '');
?>
<!-- 3-Step Guided Add Website + Free HTTPS Wizard -->
<div id="dbpWebsiteWizard" class="dbp-card dbp-wizard">
    <div class="dbp-card-head">
        <div>
            <h2>Quick Start: Add a New Website + Free HTTPS</h2>
            <p class="dbp-muted dbp-small">Launch a website in 3 plain-English steps — no Nginx config editing or certificate commands required.</p>
        </div>
        <div class="dbp-actions-cell">
            <span class="dbp-pill pill-info" id="dbpWizStepBadge">Step 1 of 3</span>
            <?= dbp_impact_badge('reload', 'Zero-Downtime Reload') ?>
        </div>
    </div>

    <div class="dbp-wiz-steps-nav" role="tablist" aria-label="Website wizard steps">
        <button type="button" class="dbp-wiz-step-tab is-active" data-dbp-wiz-goto="1">1. Choose Site Type</button>
        <button type="button" class="dbp-wiz-step-tab" data-dbp-wiz-goto="2">2. Account &amp; Domain</button>
        <button type="button" class="dbp-wiz-step-tab" data-dbp-wiz-goto="3">3. Review &amp; Launch</button>
    </div>

    <!-- Step 1: Visual Preset Cards -->
    <div class="dbp-wizard-step" data-dbp-wiz-step="1">
        <p class="dbp-small dbp-muted">Pick what kind of website you want to run. You can change advanced settings later.</p>
        <div class="dbp-preset-grid">
            <button type="button" class="dbp-preset-card is-selected" data-dbp-wiz-type="php_fpm">
                <strong>PHP Website</strong>
                <span>Best for WordPress, Laravel, custom PHP sites, or upload-based web apps.</span>
            </button>
            <button type="button" class="dbp-preset-card" data-dbp-wiz-type="static">
                <strong>Static HTML Site</strong>
                <span>Fastest option for plain HTML, CSS, JavaScript, landing pages, or portfolios.</span>
            </button>
            <button type="button" class="dbp-preset-card" data-dbp-wiz-type="reverse_proxy">
                <strong>App / Reverse Proxy</strong>
                <span>Forward traffic to a Node.js, Python, Go, or container app running on a local port.</span>
            </button>
            <button type="button" class="dbp-preset-card" data-dbp-wiz-type="redirect">
                <strong>Simple Redirect</strong>
                <span>Automatically send visitors from this domain to another web address.</span>
            </button>
        </div>
        <div class="dbp-form-actions">
            <button type="button" class="dbp-btn-primary" data-dbp-wiz-goto="2">Next: Account &amp; Domain →</button>
        </div>
    </div>

    <!-- Step 2: Account, Domain, DNS Pre-Flight & SSL -->
    <div class="dbp-wizard-step" data-dbp-wiz-step="2" hidden>
        <div class="dbp-form-grid">
            <?= dbp_account_select($wizTenants, $wizDefaultTenant, 'wiz_tenant_slug', 'dbpWizTenant', true, true, 'Every website belongs to an isolated Customer Account.') ?>

            <?= dbp_field_open(
                'Website Address (Domain)',
                'dbpWizDomain',
                'Website Address (Domain Name)',
                'The web address visitors type into their browser (for example: mysite.com or shop.example.com). Do not include https:// or trailing slashes — we will clean them automatically if pasted.',
                true
            ) ?>
            <input type="text" id="dbpWizDomain" name="wiz_domain" data-dbp-sanitize="domain" placeholder="e.g. blog.example.com" maxlength="253" class="dbp-input">
            <?= dbp_field_close('Example: mysite.com or app.example.com (no https:// needed).') ?>

            <div id="dbpWizProxyPortWrap" class="dbp-field" hidden>
                <div class="dbp-label-row">
                    <label class="dbp-label" for="dbpWizPort">Local App Port <span class="dbp-req">*</span></label>
                    <?= dbp_help_btn('Local App Port', 'The port your Node.js, Python, or container app listens on inside this server (127.0.0.1). Example: 3000 for Next.js/Express or 8000 for Python/FastAPI.') ?>
                </div>
                <input type="number" id="dbpWizPort" name="wiz_port" min="1024" max="65535" value="3000" class="dbp-input">
                <span class="dbp-hint">Example: 3000 (Node.js) or 8000 (Python).</span>
            </div>

            <div id="dbpWizRedirectWrap" class="dbp-field" hidden>
                <div class="dbp-label-row">
                    <label class="dbp-label" for="dbpWizRedirectTo">Redirect Destination URL <span class="dbp-req">*</span></label>
                    <?= dbp_help_btn('Redirect Destination', 'The full web address where visitors should be sent automatically. Example: https://example.org') ?>
                </div>
                <input type="url" id="dbpWizRedirectTo" name="wiz_redirect_to" placeholder="https://example.org" class="dbp-input">
                <span class="dbp-hint">Example: https://your-main-site.com</span>
            </div>
        </div>

        <div class="dbp-wiz-options-row">
            <label class="dbp-checkbox-label">
                <input type="checkbox" id="dbpWizWww" checked>
                <span>Also handle <code>www.</code> subdomain</span>
            </label>
            <label class="dbp-checkbox-label">
                <input type="checkbox" id="dbpWizAutoSsl" checked>
                <span><strong>Enable Free HTTPS</strong> (Let's Encrypt AutoSSL)</span>
            </label>
            <button type="button" id="dbpWizDnsCheckBtn" class="dbp-btn-secondary dbp-btn-sm">Check DNS Now</button>
        </div>

        <div id="dbpWizSslEmailWrap" class="dbp-form-grid">
            <?= dbp_field_open(
                'HTTPS Renewal Alert Email',
                'dbpWizEmail',
                'Expiry Alert Email',
                'Let\'s Encrypt uses this email only to notify you if an automatic certificate renewal ever fails. It is never shown publicly.',
                false
            ) ?>
            <input type="email" id="dbpWizEmail" name="wiz_email" value="<?= View::escape($wizAdminEmail) ?>" placeholder="admin@example.com" class="dbp-input">
            <?= dbp_field_close('Pre-filled from your Nexus admin email.') ?>
        </div>

        <div id="dbpWizDnsResult" class="dbp-preflight-card" hidden></div>

        <div class="dbp-form-actions">
            <button type="button" class="dbp-btn-secondary" data-dbp-wiz-goto="1">← Back</button>
            <button type="button" class="dbp-btn-primary" data-dbp-wiz-goto="3">Next: Review &amp; Launch →</button>
        </div>
    </div>

    <!-- Step 3: Plain-English Preview & Launch -->
    <div class="dbp-wizard-step" data-dbp-wiz-step="3" hidden>
        <div class="dbp-wiz-summary" id="dbpWizSummary">
            <p class="dbp-small"><strong>What DBPanel will do automatically:</strong></p>
            <ol class="dbp-wiz-checklist" id="dbpWizChecklist"></ol>
        </div>
        <div id="dbpWizProgress" class="dbp-preflight-card" role="status" aria-live="polite" hidden></div>
        <div class="dbp-form-actions">
            <button type="button" class="dbp-btn-secondary" data-dbp-wiz-goto="2">← Back</button>
            <button type="button" id="dbpWizLaunchBtn" class="dbp-btn-primary">Launch Website</button>
        </div>
    </div>
</div>
