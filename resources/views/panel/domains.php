<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/partials/field_helpers.php';

$domainsList = is_array($domains ?? null) ? $domains : [];
$vhostsList = is_array($vhosts ?? null) ? $vhosts : [];
$sslList = is_array($sslCerts ?? null) ? $sslCerts : [];
$tenantsList = is_array($tenants ?? null) ? $tenants : [];
$adminEmail = (string)($adminEmail ?? '');
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';

$knownDomains = [];
foreach ($domainsList as $_dm) {
    $_f = strtolower((string)($_dm['fqdn'] ?? ''));
    if ($_f !== '') { $knownDomains[$_f] = true; }
}
if (!empty($isAdminCtx) && is_array($hostInventory['domains'] ?? null)) {
    foreach ($hostInventory['domains'] as $_hd) {
        $_f = strtolower((string)($_hd['fqdn'] ?? ''));
        if ($_f !== '') { $knownDomains[$_f] = true; }
    }
}

$vhostsByDomain = [];
foreach ($vhostsList as $vh) {
    $d = strtolower((string)($vh['domain'] ?? ''));
    if ($d !== '') {
        $vhostsByDomain[$d] = $vh;
    }
}
$sslByDomain = [];
foreach ($sslList as $sc) {
    $d = strtolower((string)($sc['domain'] ?? ''));
    if ($d !== '') {
        $sslByDomain[$d] = $sc;
    }
}
?>
<!-- Domains, Declarative Vhosts & SSL Management -->
<section id="sec-domains" class="dbp-section" hidden>
    <?php if (!empty($isAdminCtx) && is_array($hostInventory ?? null)): ?>
        <?php $hostDomains = is_array($hostInventory['domains'] ?? null) ? $hostInventory['domains'] : []; ?>
        <div id="dbpHostDomainsCard" class="dbp-card">
            <div class="dbp-card-head">
                <div>
                    <h2>Live Server Domains, Nginx Vhosts &amp; SSL (Discovered on Host)</h2>
                    <p class="dbp-muted dbp-small">Read-only inventory parsed from active host Nginx configs and public TLS certificates (<code>cert.pem</code> only; private keys are never read). Control-plane domains remain strictly protected.</p>
                </div>
                <div class="dbp-actions-cell">
                    <span id="dbpHostDomainsCount" class="dbp-pill pill-ok"><?= count($hostDomains) ?> active</span>
                    <button type="button" id="dbpRefreshDomainsDiscoveryBtn" class="dbp-btn-secondary dbp-btn-sm">Refresh Inventory</button>
                </div>
            </div>

            <div class="dbp-table-wrap">
                <table id="dbpHostDomainsTable" class="dbp-table">
                    <thead>
                        <tr>
                            <th>Domain</th>
                            <th>Source Config</th>
                            <th>Mode &amp; Ports</th>
                            <th>Docroot / Upstream</th>
                            <th>Live TLS / Expiry</th>
                            <th>Protection</th>
                        </tr>
                    </thead>
                    <tbody id="dbpHostDomainsBody">
                        <?php if ($hostDomains === []): ?>
                            <tr><td colspan="6" class="dbp-empty">No live host Nginx domains discovered.</td></tr>
                        <?php else: ?>
                            <?php foreach ($hostDomains as $hd): ?>
                                <?php
                                    $hdPorts = is_array($hd['ports'] ?? null) ? implode('/', $hd['ports']) : '—';
                                    $hdTls = is_array($hd['tls'] ?? null) ? $hd['tls'] : null;
                                    $tlsClass = 'pill-info';
                                    $tlsText = 'NONE';
                                    $tlsMeta = '';
                                    if ($hdTls !== null) {
                                        $tStatus = (string)($hdTls['expiry_status'] ?? 'unknown');
                                        $tDays = $hdTls['days_remaining'] ?? null;
                                        $tlsClass = $tStatus === 'expired' ? 'pill-bad' : ($tStatus === 'expiring_soon' ? 'pill-warn' : 'pill-ok');
                                        $tlsText = strtoupper($tStatus) . ($tDays !== null ? ' (' . (int)$tDays . 'd)' : '');
                                        $validDate = !empty($hdTls['valid_to']) ? substr((string)$hdTls['valid_to'], 0, 10) : '';
                                        $tlsMeta = trim((string)($hdTls['issuer'] ?? '') . ($validDate !== '' ? ' · exp ' . $validDate : ''));
                                    }
                                ?>
                                <tr>
                                    <td class="dbp-mono"><strong><?= View::escape((string)($hd['fqdn'] ?? '')) ?></strong></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape((string)($hd['source_file'] ?? '')) ?></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape(strtoupper((string)($hd['mode'] ?? 'static')) . ' · ' . $hdPorts) ?></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape((string)($hd['target'] ?? '—')) ?></td>
                                    <td>
                                        <span class="dbp-pill <?= $tlsClass ?>"><?= View::escape($tlsText) ?></span>
                                        <?php if ($tlsMeta !== ''): ?>
                                            <div class="dbp-muted dbp-small"><?= View::escape($tlsMeta) ?></div>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if (!empty($hd['protected'])): ?>
                                            <span class="dbp-pill pill-warn">CONTROL PLANE · PROTECTED</span>
                                        <?php else: ?>
                                            <span class="dbp-pill pill-info">MANAGED</span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>

    <datalist id="dbpKnownDomainsList">
        <?php foreach (array_keys($knownDomains) as $kd): ?>
            <option value="<?= View::escape($kd) ?>"></option>
        <?php endforeach; ?>
    </datalist>

    <?php include __DIR__ . '/partials/wizard_website.php'; ?>

    <!-- 1. Domains, Addons, Subdomains, Aliases & Redirects -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Domains, Addons, Subdomains &amp; Aliases</h2>
                <p class="dbp-muted dbp-small">Register a domain under a Customer Account before setting up hosting or SSL. Control-plane domains remain protected.</p>
            </div>
            <div class="dbp-actions-cell">
                <span class="dbp-pill pill-info"><?= count($domainsList) ?> domains</span>
                <?= dbp_impact_badge('safe', 'Safe · Metadata') ?>
            </div>
        </div>

        <form id="dbpDomainForm" class="dbp-guided-form">
            <div class="dbp-form-grid">
                <?= dbp_field_open('Website Address (Domain)', 'dbpDomFqdn', 'Website Address (Domain Name)', 'The domain or subdomain you want to register. Example: shop.example.com or blog.example.com. Do not include https://.', true) ?>
                <input type="text" id="dbpDomFqdn" name="fqdn" data-dbp-sanitize="domain" placeholder="e.g. app.example.com" required maxlength="253" class="dbp-input">
                <?= dbp_field_close('Example: app.example.com (we strip https:// automatically).') ?>

                <?= dbp_field_open('Domain Type', 'dbpDomType', 'Domain Type', 'Primary = main website for an account. Addon = separate domain with its own site. Subdomain = prefix like blog.mysite.com. Alias = extra name pointing to the same site. Redirect = forwards to another URL.') ?>
                <select id="dbpDomType" name="type" class="dbp-select" aria-label="Domain type">
                    <option value="primary">Primary website</option>
                    <option value="addon">Addon domain (separate site)</option>
                    <option value="subdomain">Subdomain (e.g. blog.site.com)</option>
                    <option value="alias">Alias (points to same site)</option>
                    <option value="redirect">Redirect (forwards to URL)</option>
                </select>
                <?= dbp_field_close('Choose "Primary" for a brand-new standalone site.') ?>

                <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_id', 'dbpDomTenant', true, true) ?>
            </div>

            <details class="dbp-advanced">
                <summary>Advanced Domain Options (Docroot, Aliases &amp; Redirects)</summary>
                <div class="dbp-form-grid">
                    <?= dbp_field_open('Website Folder (Docroot)', 'dbpDomDocroot', 'Document Root Folder', 'Where your website files live on disk. Leave blank to use the account\'s default folder automatically.') ?>
                    <input type="text" id="dbpDomDocroot" name="docroot" placeholder="Auto: /srv/tenants/<account>/public_html" maxlength="180" class="dbp-input dbp-mono">
                    <?= dbp_field_close('Optional. Auto-set if left blank.') ?>

                    <?= dbp_field_open('Extra Names (Aliases)', 'dbpDomAliases', 'Domain Aliases', 'Additional domains separated by commas that should load the exact same website (for example: www.example.com, example.org).') ?>
                    <input type="text" id="dbpDomAliases" name="aliases" placeholder="e.g. www.example.com" class="dbp-input">
                    <?= dbp_field_close('Comma-separated, optional.') ?>

                    <?= dbp_field_open('Redirect From Path', 'dbpDomRedirFrom', 'Redirect From Path', 'Optional starting path to forward (for example: /old-page). Leave blank unless setting up a redirect.') ?>
                    <input type="text" id="dbpDomRedirFrom" name="redirect_from" placeholder="e.g. /old-page" class="dbp-input">
                    <?= dbp_field_close('Only used for redirects.') ?>

                    <?= dbp_field_open('Redirect To URL', 'dbpDomRedirTo', 'Redirect Destination URL', 'Full destination URL (for example: https://example.com/new-page).') ?>
                    <input type="text" id="dbpDomRedirTo" name="redirect_to" placeholder="https://example.com/new-page" class="dbp-input">
                    <?= dbp_field_close('Only used for redirects.') ?>

                    <?= dbp_field_open('Redirect Type', 'dbpDomRedirCode', 'HTTP Redirect Code', '301 tells Google the move is permanent (best for SEO). 302 is temporary.') ?>
                    <select id="dbpDomRedirCode" name="redirect_code" class="dbp-select" aria-label="Redirect HTTP status">
                        <option value="301">301 Permanent (SEO friendly)</option>
                        <option value="302">302 Temporary</option>
                    </select>
                    <?= dbp_field_close('Use 301 for permanent moves.') ?>
                </div>
            </details>

            <div class="dbp-form-actions">
                <button type="submit" class="dbp-btn-primary">Save Domain</button>
            </div>
        </form>

        <div class="dbp-table-wrap">
            <table id="dbpDomainsTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Domain</th>
                        <th>Type</th>
                        <th>Tenant</th>
                        <th>Aliases</th>
                        <th>Vhost Mode</th>
                        <th>SSL Status</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody id="dbpDomainsBody">
                    <?php if ($domainsList === []): ?>
                        <tr><td colspan="7" class="dbp-empty">No domains configured for this context yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($domainsList as $dom): ?>
                            <?php
                                $fqdn = (string)($dom['fqdn'] ?? '');
                                $fqdnKey = strtolower($fqdn);
                                $vh = $vhostsByDomain[$fqdnKey] ?? null;
                                $sc = $sslByDomain[$fqdnKey] ?? null;
                                $vhMode = $vh !== null ? strtoupper((string)($vh['spec']['mode'] ?? '')) . ' / ' . (string)($vh['spec']['tls_mode'] ?? 'http_only') : '—';
                                $expStatus = (string)($sc['expiry_status'] ?? 'none');
                                $daysRem = $sc['days_remaining'] ?? null;
                                $sslBadgeClass = 'pill-info';
                                $sslBadgeText = 'NONE';
                                if ($sc !== null) {
                                    if ($expStatus === 'expired') {
                                        $sslBadgeClass = 'pill-bad';
                                        $sslBadgeText = 'EXPIRED';
                                    } elseif ($expStatus === 'expiring_soon') {
                                        $sslBadgeClass = 'pill-warn';
                                        $sslBadgeText = 'EXPIRING (' . (int)$daysRem . 'd)';
                                    } else {
                                        $sslBadgeClass = 'pill-ok';
                                        $sslBadgeText = 'VALID' . ($daysRem !== null ? ' (' . (int)$daysRem . 'd)' : '');
                                    }
                                }
                                $aliasesArr = is_array($dom['aliases'] ?? null) ? $dom['aliases'] : [];
                            ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape($fqdn) ?></strong></td>
                                <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($dom['type'] ?? 'primary'))) ?></span></td>
                                <td class="dbp-mono"><?= View::escape((string)($dom['tenant_id'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= $aliasesArr !== [] ? View::escape(implode(', ', $aliasesArr)) : '—' ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape($vhMode) ?></td>
                                <td><span class="dbp-pill <?= $sslBadgeClass ?>"><?= View::escape($sslBadgeText) ?></span></td>
                                <td class="dbp-actions-cell">
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-load-vhost="<?= View::escape($fqdn) ?>" data-dbp-tenant="<?= View::escape((string)($dom['tenant_id'] ?? '')) ?>" data-dbp-docroot="<?= View::escape((string)($dom['docroot'] ?? '')) ?>" data-dbp-aliases="<?= View::escape(implode(',', $aliasesArr)) ?>">Vhost</button>
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-load-ssl="<?= View::escape($fqdn) ?>" data-dbp-tenant="<?= View::escape((string)($dom['tenant_id'] ?? '')) ?>">SSL</button>
                                    <button type="button" class="dbp-btn-danger dbp-btn-sm" data-dbp-del-domain="<?= View::escape((string)($dom['id'] ?? '')) ?>" data-dbp-fqdn="<?= View::escape($fqdn) ?>">Delete</button>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <!-- 2. Declarative Nginx Vhost Editor & Live Diff Preview -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Web Server Configuration (Nginx Vhost Editor)</h2>
                <p class="dbp-muted dbp-small">Builds a hardened Nginx site config safely. <code>panel-agent</code> always tests with <code>nginx -t</code> and rolls back automatically on any error.</p>
            </div>
            <?= dbp_impact_badge('reload', 'Zero-Downtime Reload') ?>
        </div>

        <form id="dbpVhostForm" class="dbp-guided-form">
            <div class="dbp-form-grid">
                <?= dbp_field_open('Website Address (Domain)', 'dbpVhDomain', 'Website Address', 'Pick an existing domain from the list or type a new domain name without https://.', true) ?>
                <input type="text" id="dbpVhDomain" name="domain" list="dbpKnownDomainsList" data-dbp-sanitize="domain" placeholder="e.g. app.example.com" required maxlength="253" class="dbp-input">
                <?= dbp_field_close('Pick from your domains or type a new one.') ?>

                <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', 'dbpVhTenant', true, true) ?>

                <?= dbp_field_open('Website Mode', 'dbpVhMode', 'How Should Nginx Serve This Site?', 'Static = HTML/CSS/JS files. PHP-FPM = WordPress or PHP apps. Reverse Proxy = forward traffic to a Node.js, Python, or Docker app listening on a local port.') ?>
                <select id="dbpVhMode" name="mode" class="dbp-select" aria-label="Vhost mode">
                    <option value="static">Static HTML / JS site</option>
                    <option value="php_fpm">PHP Website (WordPress / PHP)</option>
                    <option value="reverse_proxy">App / Reverse Proxy (local port)</option>
                </select>
                <?= dbp_field_close('Only fields needed for this mode are shown.') ?>

                <?= dbp_field_open('HTTPS / TLS Mode', 'dbpVhTlsMode', 'HTTPS Behavior', 'HTTP only = no SSL yet. Redirect HTTP to HTTPS = recommended once SSL is installed. HTTPS only = reject plain HTTP.') ?>
                <select id="dbpVhTlsMode" name="tls_mode" class="dbp-select" aria-label="TLS mode">
                    <option value="http_only">HTTP only (before SSL is issued)</option>
                    <option value="https_redirect">Redirect HTTP → HTTPS (recommended)</option>
                    <option value="https_only">HTTPS only (strict)</option>
                </select>
                <?= dbp_field_close('Use "Redirect HTTP → HTTPS" after issuing SSL.') ?>

                <div id="dbpVhDocrootWrap" class="dbp-field">
                    <div class="dbp-label-row">
                        <label class="dbp-label" for="dbpVhDocroot">Website Folder (Docroot)</label>
                        <?= dbp_help_btn('Document Root', 'The folder on the server containing index.html or index.php. Must start with /srv/tenants/.') ?>
                    </div>
                    <input type="text" id="dbpVhDocroot" name="docroot" placeholder="/srv/tenants/account/public_html" class="dbp-input dbp-mono">
                    <span class="dbp-hint">Example: /srv/tenants/my_site/public_html</span>
                </div>

                <div id="dbpVhPortWrap" class="dbp-field" hidden>
                    <div class="dbp-label-row">
                        <label class="dbp-label" for="dbpVhPort">Local App Port</label>
                        <?= dbp_help_btn('Upstream Port', 'The local port (1024–65535) where your Node.js, Python, or container app runs on 127.0.0.1.') ?>
                    </div>
                    <input type="number" id="dbpVhPort" name="upstream_port" placeholder="e.g. 3000" min="1024" max="65535" class="dbp-input">
                    <span class="dbp-hint">Example: 3000 (Node) or 8000 (Python).</span>
                </div>
            </div>

            <details class="dbp-advanced">
                <summary>Advanced Nginx Options (PHP Socket, SSL Paths, Upload Size &amp; Headers)</summary>
                <div class="dbp-form-grid">
                    <div id="dbpVhPhpSocketWrap" class="dbp-field">
                        <div class="dbp-label-row">
                            <label class="dbp-label" for="dbpVhPhpSocket">PHP-FPM Socket Path</label>
                            <?= dbp_help_btn('PHP-FPM Socket', 'Leave default unless you run a separate PHP version pool.') ?>
                        </div>
                        <input type="text" id="dbpVhPhpSocket" name="php_socket" placeholder="/run/php/php8.4-fpm.sock" class="dbp-input dbp-mono">
                        <span class="dbp-hint">Default on this server: /run/php/php8.4-fpm.sock</span>
                    </div>

                    <?= dbp_field_open('SSL Certificate Path', 'dbpVhCertPath', 'SSL Certificate Path', 'Auto-filled by Let\'s Encrypt AutoSSL when enabled. Only enter manually for custom certificate files.') ?>
                    <input type="text" id="dbpVhCertPath" name="ssl_cert_path" placeholder="/etc/letsencrypt/live/domain/fullchain.pem" class="dbp-input dbp-mono">
                    <?= dbp_field_close('Leave blank if using AutoSSL.') ?>

                    <?= dbp_field_open('SSL Private Key Path', 'dbpVhKeyPath', 'SSL Key Path', 'Auto-filled by AutoSSL. Must live under /etc/letsencrypt/live/ or /etc/ssl/dbpanel/.') ?>
                    <input type="text" id="dbpVhKeyPath" name="ssl_key_path" placeholder="/etc/ssl/dbpanel/domain/privkey.pem" class="dbp-input dbp-mono">
                    <?= dbp_field_close('Leave blank if using AutoSSL.') ?>

                    <?= dbp_field_open('Extra Domains (Aliases)', 'dbpVhAliases', 'Aliases', 'Additional hostnames (comma-separated) served by this same config, like www.example.com.') ?>
                    <input type="text" id="dbpVhAliases" name="aliases" placeholder="e.g. www.example.com" class="dbp-input">
                    <?= dbp_field_close('Comma-separated, optional.') ?>

                    <?= dbp_field_open('Max Upload Size (MB)', 'dbpVhMaxBody', 'Maximum Upload Size', 'Largest file size Nginx will accept in HTTP uploads (maps to client_max_body_size). Increase for WordPress video/backup uploads.') ?>
                    <input type="number" id="dbpVhMaxBody" name="client_max_body_mb" value="32" min="1" max="512" class="dbp-input">
                    <?= dbp_field_close('Default: 32 MB (range 1–512 MB).') ?>

                    <label class="dbp-checkbox-label dbp-field-check">
                        <input type="checkbox" id="dbpVhSecHeaders" name="security_headers" checked>
                        <span><strong>Enable security headers</strong> (recommended: HSTS, X-Frame-Options, nosniff)</span>
                    </label>
                </div>
            </details>

            <div class="dbp-form-actions">
                <button type="button" id="dbpVhostPreviewBtn" class="dbp-btn-secondary">Preview Changes (Safe)</button>
                <button type="submit" id="dbpVhostApplyBtn" class="dbp-btn-primary">Apply &amp; Atomic Reload</button>
            </div>
        </form>

        <div id="dbpVhostPreviewBox" class="dbp-preview-box" hidden>
            <div id="dbpVhostDiffMeta" class="dbp-diff-meta"></div>
            <pre id="dbpVhostPreviewCode" class="dbp-code-preview"></pre>
        </div>
    </div>

    <?php
        $hostCertsForTable = (!empty($isAdminCtx) && is_array($hostInventory['certificates'] ?? null))
            ? $hostInventory['certificates']
            : [];
        $extraHostCerts = [];
        foreach ($hostCertsForTable as $hc) {
            $hDom = strtolower((string)($hc['domain'] ?? ''));
            if ($hDom !== '' && !isset($sslByDomain[$hDom])) {
                $extraHostCerts[] = $hc;
            }
        }
    ?>
    <!-- 3. SSL / TLS Certificates (AutoSSL & Manual Upload) -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>SSL / TLS Certificates (Free HTTPS &amp; Manual Upload)</h2>
                <p class="dbp-muted dbp-small">Turns <code>http://</code> into secure padlock <code>https://</code> automatically using free Let's Encrypt certificates. Private keys are stored strictly <code>0600</code> and never returned to the browser.</p>
            </div>
            <div class="dbp-actions-cell">
                <span class="dbp-pill pill-info"><?= count($sslList) + count($extraHostCerts) ?> certs</span>
                <?= dbp_impact_badge('reload', 'Auto-Reloads HTTPS') ?>
            </div>
        </div>

        <form id="dbpSslForm" class="dbp-ssl-form dbp-guided-form">
            <div class="dbp-form-grid">
                <?= dbp_field_open('Website Address (Domain)', 'dbpSslDomain', 'Website Address for HTTPS', 'The domain name you want to secure with a padlock (https://). Pick from your domains or type one — do not include https:// or paths.', true) ?>
                <input type="text" id="dbpSslDomain" name="domain" list="dbpKnownDomainsList" data-dbp-sanitize="domain" placeholder="e.g. blog.example.com" required maxlength="253" class="dbp-input">
                <?= dbp_field_close('Example: blog.example.com (must point to this server in DNS).') ?>

                <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', 'dbpSslTenant', true, true) ?>

                <?= dbp_field_open('How to Get the Certificate', 'dbpSslMode', 'AutoSSL vs Manual Upload', 'AutoSSL (recommended) requests and auto-renews a free Let\'s Encrypt certificate for you. Choose Manual only if you already bought a certificate from a provider like DigiCert or Cloudflare Origin CA.') ?>
                <select id="dbpSslMode" name="mode" class="dbp-select" aria-label="SSL mode">
                    <option value="acme">Free AutoSSL (Let's Encrypt — Recommended)</option>
                    <option value="manual">Upload My Own Certificate (Manual PEM)</option>
                </select>
                <?= dbp_field_close('Recommended: keep Free AutoSSL selected.') ?>

                <label class="dbp-checkbox-label dbp-field-check">
                    <input type="checkbox" id="dbpSslAutoReload" name="auto_reload_vhost" checked>
                    <span><strong>Auto-enable HTTPS on website</strong> (reloads Nginx safely)</span>
                </label>
            </div>

            <div id="dbpSslAcmeFields" class="dbp-ssl-subpanel">
                <div class="dbp-form-grid">
                    <?= dbp_field_open('Renewal Alert Email', 'dbpSslEmail', 'ACME Contact Email', 'Let\'s Encrypt sends a warning email here only if automatic renewal ever fails. Pre-filled from your admin account.') ?>
                    <input type="email" id="dbpSslEmail" name="email" value="<?= View::escape($adminEmail) ?>" placeholder="e.g. admin@example.com" class="dbp-input">
                    <?= dbp_field_close('Used only for expiry warnings (never made public).') ?>

                    <div class="dbp-field">
                        <div class="dbp-label-row">
                            <span class="dbp-label">DNS Pre-Flight Check</span>
                            <?= dbp_help_btn('Why Check DNS First?', 'Let\'s Encrypt verifies you own the domain by connecting to it over the internet. Checking DNS first prevents failed requests and Let\'s Encrypt rate-limit lockouts.') ?>
                        </div>
                        <button type="button" id="dbpSslDnsCheckBtn" class="dbp-btn-secondary">Check If Domain Points Here</button>
                        <span class="dbp-hint">Avoids Let's Encrypt rate-limit lockouts.</span>
                    </div>
                </div>

                <div id="dbpSslDnsResult" class="dbp-preflight-card" hidden></div>

                <details class="dbp-advanced">
                    <summary>Advanced SSL Options (Extra Domains / SAN &amp; Force Renewal)</summary>
                    <div class="dbp-form-grid">
                        <?= dbp_field_open('Extra Domains to Include (SAN)', 'dbpSslSan', 'SAN (Subject Alternative Names)', 'Additional domain names covered by this single certificate, separated by commas. Example: www.example.com, api.example.com. Leave blank for just one domain.') ?>
                        <input type="text" id="dbpSslSan" name="san_domains" placeholder="e.g. www.example.com, app.example.com" class="dbp-input">
                        <?= dbp_field_close('Optional. Every extra domain must also point to this server.') ?>

                        <label class="dbp-checkbox-label dbp-field-check">
                            <input type="checkbox" id="dbpSslForceRenew" name="force_renewal">
                            <span><strong>Force renewal</strong> — replace certificate even if not near expiry</span>
                        </label>
                    </div>
                </details>
            </div>

            <div id="dbpSslManualFields" class="dbp-manual-grid" hidden>
                <?= dbp_field_open('1. Website Certificate (Leaf PEM)', 'dbpSslCertPem', 'Website Certificate', 'Paste the certificate text provided by your SSL vendor starting with -----BEGIN CERTIFICATE-----.') ?>
                <textarea id="dbpSslCertPem" name="cert_pem" rows="4" placeholder="-----BEGIN CERTIFICATE----- (leaf cert PEM)" class="dbp-textarea dbp-mono"></textarea>
                <?= dbp_field_close('Starts with -----BEGIN CERTIFICATE-----.') ?>

                <?= dbp_field_open('2. Certificate Chain (Optional CA Bundle)', 'dbpSslChainPem', 'CA Chain Bundle', 'Intermediate certificates from your SSL vendor so browsers trust the padlock. Optional if already included in the leaf file.') ?>
                <textarea id="dbpSslChainPem" name="chain_pem" rows="4" placeholder="-----BEGIN CERTIFICATE----- (optional CA chain PEM)" class="dbp-textarea dbp-mono"></textarea>
                <?= dbp_field_close('Optional CA intermediate bundle.') ?>

                <?= dbp_field_open('3. Private Key (Stored 0600, Never Shown Again)', 'dbpSslKeyPem', 'Private Key PEM', 'The secret key matching your certificate. Stored strictly root-readable (0600) in Tier 2 and never returned to the browser or logged.') ?>
                <textarea id="dbpSslKeyPem" name="key_pem" rows="4" placeholder="Paste PEM key here (stored 0600, never returned)" class="dbp-textarea dbp-mono"></textarea>
                <?= dbp_field_close('Never share this key. Stored strictly 0600.') ?>
            </div>

            <div class="dbp-form-actions">
                <button type="submit" id="dbpSslSubmitBtn" class="dbp-btn-primary">Issue / Install SSL Certificate</button>
            </div>
        </form>

        <div class="dbp-table-wrap">
            <table id="dbpSslTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Domain</th>
                        <th>Provider / Issuer</th>
                        <th>Expires</th>
                        <th>Status</th>
                        <th>Fingerprint</th>
                        <th>Auto-Renew</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody id="dbpSslBody">
                    <?php if ($sslList === [] && $extraHostCerts === []): ?>
                        <tr><td colspan="7" class="dbp-empty">No SSL certificates issued for this context yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($extraHostCerts as $hc): ?>
                            <?php
                                $hcDom = (string)($hc['domain'] ?? '');
                                $hcExp = (string)($hc['expiry_status'] ?? 'unknown');
                                $hcDays = $hc['days_remaining'] ?? null;
                                $hcClass = $hcExp === 'expired' ? 'pill-bad' : ($hcExp === 'expiring_soon' ? 'pill-warn' : 'pill-ok');
                                $hcLabel = strtoupper($hcExp) . ($hcDays !== null ? ' (' . (int)$hcDays . 'd)' : '');
                                $hcSans = is_array($hc['san_domains'] ?? null) ? implode(', ', $hc['san_domains']) : '';
                                $hcExpDate = !empty($hc['valid_to']) ? substr((string)$hc['valid_to'], 0, 10) : '—';
                            ?>
                            <tr>
                                <td class="dbp-mono">
                                    <strong><?= View::escape($hcDom) ?></strong>
                                    <?php if ($hcSans !== ''): ?>
                                        <div class="dbp-muted dbp-small">SAN: <?= View::escape($hcSans) ?></div>
                                    <?php endif; ?>
                                </td>
                                <td class="dbp-small"><?= View::escape((string)($hc['issuer'] ?? "Let's Encrypt")) ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape($hcExpDate) ?></td>
                                <td><span class="dbp-pill <?= $hcClass ?>"><?= View::escape($hcLabel) ?></span></td>
                                <td class="dbp-mono dbp-small"><?= View::escape(substr((string)($hc['fingerprint_sha256'] ?? ''), 0, 12)) ?>…</td>
                                <td>Certbot</td>
                                <td><span class="dbp-pill pill-warn">HOST · PROTECTED</span></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php foreach ($sslList as $sc): ?>
                            <?php
                                $sDom = (string)($sc['domain'] ?? '');
                                $sExp = (string)($sc['expiry_status'] ?? 'unknown');
                                $sDays = $sc['days_remaining'] ?? null;
                                $sClass = $sExp === 'expired' ? 'pill-bad' : ($sExp === 'expiring_soon' ? 'pill-warn' : 'pill-ok');
                                $sLabel = strtoupper($sExp) . ($sDays !== null ? ' (' . (int)$sDays . 'd)' : '');
                            ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape($sDom) ?></strong></td>
                                <td class="dbp-small"><?= View::escape((string)($sc['issuer_cn'] ?? $sc['provider'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($sc['expires_at'] ?? '—')) ?></td>
                                <td><span class="dbp-pill <?= $sClass ?>"><?= View::escape($sLabel) ?></span></td>
                                <td class="dbp-mono dbp-small"><?= View::escape(substr((string)($sc['fingerprint_sha256'] ?? ''), 0, 12)) ?>…</td>
                                <td><?= !empty($sc['auto_renew']) ? 'Yes' : 'No' ?></td>
                                <td>
                                    <?php if (($sc['mode'] ?? '') === 'acme'): ?>
                                        <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-renew-ssl="<?= View::escape($sDom) ?>" data-dbp-tenant="<?= View::escape((string)($sc['tenant_id'] ?? '')) ?>">Renew</button>
                                    <?php else: ?>
                                        <span class="dbp-muted dbp-small">Manual</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</section>
