<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/partials/field_helpers.php';

$cfTokensList = is_array($cfTokens ?? null) ? $cfTokens : [];
$tenantsList = is_array($tenants ?? null) ? $tenants : [];
$cfTunnelsList = is_array($cfTunnels ?? null) ? $cfTunnels : [];
$cfDnsRecordsList = is_array($cfDnsRecords ?? null) ? $cfDnsRecords : [];
$cfDnsJobsList = is_array($cfDnsJobs ?? null) ? $cfDnsJobs : [];
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
?>
<!-- Cloudflare Edge, Tunnels & Idempotent DNS Zone Editor -->
<section id="sec-cloudflare" class="dbp-section" hidden>
    <!-- 1. Scoped Cloudflare Tokens & Zero-Root Tunnels -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Cloudflare Edge &amp; Zero-Root Tunnels</h2>
                <p class="dbp-muted dbp-small">Scoped Bearer tokens only (Global API Keys blocked). Tunnels run unprivileged via outbound port <code>7844</code> with zero inbound open ports.</p>
            </div>
            <button type="button" id="dbpCfPreflightBtn" class="dbp-btn-secondary">Probe Port 7844</button>
        </div>

        <div id="dbpCfPreflightResult" class="dbp-diff-meta" hidden></div>

        <div class="dbp-table-wrap">
            <table class="dbp-table">
                <thead>
                    <tr>
                        <th>Tunnel</th>
                        <th>CF Tunnel ID</th>
                        <th>Tenant</th>
                        <th>Status</th>
                        <th>Connections</th>
                        <th>Routes</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if ($cfTunnelsList === []): ?>
                        <tr><td colspan="6" class="dbp-empty">No Cloudflare tunnels provisioned for this context yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($cfTunnelsList as $tun): ?>
                            <?php
                                $tStatus = (string)($tun['status'] ?? 'inactive');
                                $tPill = $tStatus === 'healthy' ? 'pill-ok' : 'pill-info';
                            ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($tun['name'] ?? '')) ?></strong></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($tun['cf_tunnel_id'] ?? '')) ?></td>
                                <td class="dbp-mono"><?= View::escape((string)($tun['tenant_id'] ?? '')) ?></td>
                                <td><span class="dbp-pill <?= $tPill ?>"><?= View::escape(strtoupper($tStatus)) ?></span></td>
                                <td class="dbp-mono"><?= (int)($tun['connections_count'] ?? 0) ?></td>
                                <td class="dbp-mono"><?= count((array)($tun['routes'] ?? [])) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <!-- 2. DNS Zone Editor & Idempotent Reconciliation -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>DNS Zone Editor &amp; Idempotent Sync</h2>
                <p class="dbp-muted dbp-small">Supports <code>A</code>, <code>AAAA</code>, <code>CNAME</code>, <code>MX</code>, <code>TXT</code>, <code>SRV</code>, and <code>CAA</code> records with Cloudflare proxy toggle, TTL, dry-run diff preview, and bulk-delete protection.</p>
            </div>
            <span class="dbp-pill pill-info" id="dbpDnsStagedCount">0 staged</span>
        </div>

        <form id="dbpDnsRecordForm" class="dbp-form-grid">
            <select id="dbpDnsType" name="type" class="dbp-select" aria-label="DNS record type">
                <option value="A">A</option>
                <option value="AAAA">AAAA</option>
                <option value="CNAME">CNAME</option>
                <option value="MX">MX</option>
                <option value="TXT">TXT</option>
                <option value="SRV">SRV</option>
                <option value="CAA">CAA</option>
            </select>
            <input type="text" id="dbpDnsName" name="name" placeholder="Name (e.g. app.example.com)" required class="dbp-input">
            <input type="text" id="dbpDnsContent" name="content" placeholder="Value / IP / Target" required class="dbp-input">
            <input type="number" id="dbpDnsTtl" name="ttl" value="1" min="1" max="86400" class="dbp-input" title="1 = Auto, or 60..86400s">
            <input type="number" id="dbpDnsPriority" name="priority" placeholder="MX Priority (10)" min="0" max="65535" class="dbp-input">
            <label class="dbp-checkbox-label">
                <input type="checkbox" id="dbpDnsProxied" name="proxied">
                <span>Cloudflare Proxy</span>
            </label>
            <button type="submit" class="dbp-btn-secondary">Stage Record</button>
        </form>

        <div class="dbp-table-wrap">
            <table id="dbpDnsStagedTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Type</th>
                        <th>Name</th>
                        <th>Content</th>
                        <th>TTL</th>
                        <th>Proxy</th>
                        <th>Priority</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody id="dbpDnsStagedBody">
                    <tr><td colspan="7" class="dbp-empty">Stage one or more DNS records above, then run Dry-Run Diff Preview.</td></tr>
                </tbody>
            </table>
        </div>

        <form id="dbpDnsSyncForm" class="dbp-divider-top dbp-form-grid">
            <select id="dbpDnsTokenId" name="token_secret_id" class="dbp-select" required aria-label="Cloudflare scoped token">
                <option value="">Select Scoped CF Token…</option>
                <?php foreach ($cfTokensList as $tok): ?>
                    <option value="<?= View::escape((string)($tok['id'] ?? '')) ?>">
                        <?= View::escape((string)($tok['name'] ?? '') . ' (' . (string)($tok['scope'] ?? '') . ')') ?>
                    </option>
                <?php endforeach; ?>
            </select>
            <input type="text" id="dbpDnsZoneId" name="zone_id" placeholder="Cloudflare Zone ID (hex)" required class="dbp-input">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_id', 'dbpDnsTenant', true, true) ?>
            <label class="dbp-checkbox-label">
                <input type="checkbox" id="dbpDnsPrune" name="prune">
                <span>Prune unmanaged records</span>
            </label>
            <button type="button" id="dbpDnsDryRunBtn" class="dbp-btn-primary">Preview Dry-Run Diff</button>
        </form>
    </div>

    <!-- 3. Dynamic DNS (DDNS) & Sync History -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Dynamic DNS (DDNS) &amp; Sync History</h2>
                <p class="dbp-muted dbp-small">Idempotently updates a single <code>A</code> or <code>AAAA</code> hostname record; identical IPs produce zero Cloudflare API writes.</p>
            </div>
        </div>

        <form id="dbpDdnsForm" class="dbp-form-grid">
            <select id="dbpDdnsTokenId" name="token_secret_id" class="dbp-select" required aria-label="DDNS Cloudflare token">
                <option value="">Select Scoped CF Token…</option>
                <?php foreach ($cfTokensList as $tok): ?>
                    <option value="<?= View::escape((string)($tok['id'] ?? '')) ?>">
                        <?= View::escape((string)($tok['name'] ?? '')) ?>
                    </option>
                <?php endforeach; ?>
            </select>
            <input type="text" name="zone_id" placeholder="Cloudflare Zone ID" required class="dbp-input">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_id', '', true, true) ?>
            <input type="text" name="hostname" placeholder="Hostname (e.g. home.example.com)" required class="dbp-input">
            <input type="text" name="ip" placeholder="IPv4 or IPv6 address" required class="dbp-input">
            <label class="dbp-checkbox-label">
                <input type="checkbox" name="proxied">
                <span>Proxied</span>
            </label>
            <button type="submit" class="dbp-btn-primary">Sync DDNS</button>
        </form>

        <div class="dbp-table-wrap">
            <table class="dbp-table">
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Zone</th>
                        <th>Mode</th>
                        <th>Diff Hash</th>
                        <th>+Create / ~Update / -Delete</th>
                        <th>Actor</th>
                    </tr>
                </thead>
                <tbody id="dbpDnsJobsBody">
                    <?php if ($cfDnsJobsList === []): ?>
                        <tr><td colspan="6" class="dbp-empty">No DNS reconciliation jobs recorded yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($cfDnsJobsList as $job): ?>
                            <?php $sum = is_array($job['summary'] ?? null) ? $job['summary'] : []; ?>
                            <tr>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($job['created_at'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape(substr((string)($job['zone_id'] ?? ''), 0, 12)) ?>…</td>
                                <td><span class="dbp-pill <?= !empty($job['dry_run']) ? 'pill-info' : 'pill-ok' ?>"><?= !empty($job['dry_run']) ? 'DRY-RUN' : 'APPLIED' ?></span></td>
                                <td class="dbp-mono dbp-small"><?= View::escape(substr((string)($job['diff_hash'] ?? ''), 0, 12)) ?>…</td>
                                <td class="dbp-mono dbp-small">+<?= (int)($sum['create'] ?? 0) ?> / ~<?= (int)($sum['update'] ?? 0) ?> / -<?= (int)($sum['delete'] ?? 0) ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($job['actor'] ?? '')) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>

        <div class="dbp-divider-top">
            <h3>Cached Zone Records (<?= count($cfDnsRecordsList) ?>)</h3>
            <div class="dbp-table-wrap">
                <table id="dbpDnsCachedTable" class="dbp-table">
                    <thead>
                        <tr>
                            <th>Type</th>
                            <th>Name</th>
                            <th>Content</th>
                            <th>TTL</th>
                            <th>Proxy</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if ($cfDnsRecordsList === []): ?>
                            <tr><td colspan="5" class="dbp-empty">No cached Cloudflare DNS records yet.</td></tr>
                        <?php else: ?>
                            <?php foreach ($cfDnsRecordsList as $rec): ?>
                                <tr>
                                    <td><span class="dbp-pill pill-info"><?= View::escape((string)($rec['type'] ?? '')) ?></span></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape((string)($rec['name'] ?? '')) ?></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape((string)($rec['content'] ?? '')) ?></td>
                                    <td class="dbp-mono dbp-small"><?= (int)($rec['ttl'] ?? 1) === 1 ? 'Auto' : (int)$rec['ttl'] . 's' ?></td>
                                    <td><?= !empty($rec['proxied']) ? 'Proxied' : 'DNS Only' ?></td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</section>

<!-- DNS Dry-Run Visual Diff Confirmation Modal -->
<div id="dbpDnsDiffModal" class="dbp-modal-backdrop" role="dialog" aria-modal="true" aria-label="Cloudflare DNS Diff Preview" hidden>
    <div class="dbp-modal dbp-modal-wide">
        <div class="dbp-modal-search">
            <strong>Cloudflare DNS Reconciliation Diff</strong>
            <button type="button" id="dbpDnsModalCloseBtn" class="dbp-btn-secondary dbp-btn-sm">Close</button>
        </div>
        <div class="dbp-modal-body">
            <div id="dbpDnsDiffSummary" class="dbp-diff-summary"></div>
            <div id="dbpDnsDiffHash" class="dbp-diff-meta"></div>
            <div id="dbpDnsDiffRows" class="dbp-diff-rows"></div>
            <label id="dbpDnsConfirmDeleteWrap" class="dbp-checkbox-label dbp-divider-top" hidden>
                <input type="checkbox" id="dbpDnsConfirmDelete">
                <span>I confirm destructive DNS record deletion(s) listed above.</span>
            </label>
        </div>
        <div class="dbp-modal-foot dbp-modal-actions">
            <button type="button" id="dbpDnsCancelBtn" class="dbp-btn-secondary">Cancel</button>
            <button type="button" id="dbpDnsApplyBtn" class="dbp-btn-primary">Confirm &amp; Apply Sync</button>
        </div>
    </div>
</div>
