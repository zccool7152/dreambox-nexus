<?php
declare(strict_types=1);

use Nexus\View\View;

$domainsList = is_array($domains ?? null) ? $domains : [];
$vhostsList = is_array($vhosts ?? null) ? $vhosts : [];
$sslList = is_array($sslCerts ?? null) ? $sslCerts : [];
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';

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

    <!-- 1. Domains, Addons, Subdomains, Aliases & Redirects -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Domains, Addons, Subdomains &amp; Aliases</h2>
                <p class="dbp-muted dbp-small">Manage primary domains, addon domains, subdomains, aliases, and HTTP redirects. Control-plane domains are strictly protected.</p>
            </div>
            <span class="dbp-pill pill-info"><?= count($domainsList) ?> domains</span>
        </div>

        <form id="dbpDomainForm" class="dbp-form-grid">
            <input type="text" name="fqdn" placeholder="Domain FQDN (e.g. app.example.com)" required maxlength="253" class="dbp-input">
            <select name="type" class="dbp-select" aria-label="Domain type">
                <option value="primary">primary</option>
                <option value="addon">addon</option>
                <option value="subdomain">subdomain</option>
                <option value="alias">alias</option>
                <option value="redirect">redirect</option>
            </select>
            <input type="text" name="tenant_id" placeholder="Tenant slug (e.g. acme_web)" value="<?= View::escape($defaultTenant) ?>" required maxlength="32" class="dbp-input">
            <input type="text" name="docroot" placeholder="Docroot (/srv/tenants/...)" maxlength="180" class="dbp-input">
            <input type="text" name="aliases" placeholder="Aliases (comma-separated)" class="dbp-input">
            <input type="text" name="redirect_from" placeholder="Redirect path (e.g. /old)" class="dbp-input">
            <input type="text" name="redirect_to" placeholder="Redirect URL (https://...)" class="dbp-input">
            <select name="redirect_code" class="dbp-select" aria-label="Redirect HTTP status">
                <option value="301">301 Permanent</option>
                <option value="302">302 Temporary</option>
            </select>
            <button type="submit" class="dbp-btn-primary">Save Domain</button>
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
                <h2>Declarative Nginx Vhost Editor &amp; Diff Preview</h2>
                <p class="dbp-muted dbp-small">Compiles strictly validated specs into hardened server blocks. Tier 2 <code>panel-agent</code> stages, runs <code>nginx -t</code>, swaps atomically, and rolls back on failure.</p>
            </div>
        </div>

        <form id="dbpVhostForm" class="dbp-form-grid">
            <input type="text" id="dbpVhDomain" name="domain" placeholder="Domain FQDN" required maxlength="253" class="dbp-input">
            <input type="text" id="dbpVhTenant" name="tenant_slug" placeholder="Tenant slug" value="<?= View::escape($defaultTenant) ?>" required maxlength="32" class="dbp-input">
            <select id="dbpVhMode" name="mode" class="dbp-select" aria-label="Vhost mode">
                <option value="static">static</option>
                <option value="php_fpm">php_fpm</option>
                <option value="reverse_proxy">reverse_proxy</option>
            </select>
            <input type="text" id="dbpVhDocroot" name="docroot" placeholder="Docroot (/srv/tenants/...)" class="dbp-input">
            <input type="text" id="dbpVhPhpSocket" name="php_socket" placeholder="/run/php/php8.4-fpm.sock" class="dbp-input">
            <input type="number" id="dbpVhPort" name="upstream_port" placeholder="Upstream port (1024-65535)" min="1024" max="65535" class="dbp-input">
            <select id="dbpVhTlsMode" name="tls_mode" class="dbp-select" aria-label="TLS mode">
                <option value="http_only">http_only</option>
                <option value="https_redirect">https_redirect</option>
                <option value="https_only">https_only</option>
            </select>
            <input type="text" id="dbpVhCertPath" name="ssl_cert_path" placeholder="SSL cert path (/etc/letsencrypt/live/...)" class="dbp-input">
            <input type="text" id="dbpVhKeyPath" name="ssl_key_path" placeholder="SSL key path (/etc/ssl/dbpanel/...)" class="dbp-input">
            <input type="text" id="dbpVhAliases" name="aliases" placeholder="Aliases (comma-separated)" class="dbp-input">
            <input type="number" id="dbpVhMaxBody" name="client_max_body_mb" value="32" min="1" max="512" class="dbp-input" title="client_max_body_size (MB)">
            <label class="dbp-checkbox-label">
                <input type="checkbox" id="dbpVhSecHeaders" name="security_headers" checked>
                <span>Security headers</span>
            </label>
            <div class="dbp-form-actions">
                <button type="button" id="dbpVhostPreviewBtn" class="dbp-btn-secondary">Preview Diff</button>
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
                <h2>SSL / TLS Certificates (AutoSSL &amp; Manual Upload)</h2>
                <p class="dbp-muted dbp-small">Let's Encrypt webroot issuance via allowlisted <code>certbot</code> or validated manual PEM pairs. Private keys are stored strictly <code>0600</code> in Tier 2 and never returned to the browser.</p>
            </div>
            <span class="dbp-pill pill-info"><?= count($sslList) + count($extraHostCerts) ?> certs</span>
        </div>

        <form id="dbpSslForm" class="dbp-ssl-form">
            <div class="dbp-form-grid">
                <input type="text" id="dbpSslDomain" name="domain" placeholder="Domain FQDN" required maxlength="253" class="dbp-input">
                <input type="text" id="dbpSslTenant" name="tenant_slug" placeholder="Tenant slug" value="<?= View::escape($defaultTenant) ?>" required maxlength="32" class="dbp-input">
                <select id="dbpSslMode" name="mode" class="dbp-select" aria-label="SSL mode">
                    <option value="acme">AutoSSL (Let's Encrypt ACME)</option>
                    <option value="manual">Manual Certificate Upload (PEM)</option>
                </select>
                <label class="dbp-checkbox-label">
                    <input type="checkbox" id="dbpSslAutoReload" name="auto_reload_vhost" checked>
                    <span>Auto-reload vhost TLS</span>
                </label>
            </div>

            <div id="dbpSslAcmeFields" class="dbp-form-grid">
                <input type="email" id="dbpSslEmail" name="email" placeholder="ACME contact email" class="dbp-input">
                <input type="text" id="dbpSslSan" name="san_domains" placeholder="SAN domains (comma-separated)" class="dbp-input">
                <label class="dbp-checkbox-label">
                    <input type="checkbox" id="dbpSslForceRenew" name="force_renewal">
                    <span>Force renewal</span>
                </label>
            </div>

            <div id="dbpSslManualFields" class="dbp-manual-grid" hidden>
                <textarea id="dbpSslCertPem" name="cert_pem" rows="4" placeholder="-----BEGIN CERTIFICATE----- (leaf cert PEM)" class="dbp-textarea dbp-mono"></textarea>
                <textarea id="dbpSslChainPem" name="chain_pem" rows="4" placeholder="-----BEGIN CERTIFICATE----- (optional CA chain PEM)" class="dbp-textarea dbp-mono"></textarea>
                <textarea id="dbpSslKeyPem" name="key_pem" rows="4" placeholder="Paste PEM key here (stored 0600, never returned)" class="dbp-textarea dbp-mono"></textarea>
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
