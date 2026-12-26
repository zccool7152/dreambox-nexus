<?php
declare(strict_types=1);

use Nexus\View\View;

$snap = is_array($telemetrySnapshot ?? null) ? $telemetrySnapshot : [];
$host = is_array($snap['host'] ?? null) ? $snap['host'] : null;
$tsum = is_array($snap['tunnels_summary'] ?? null) ? $snap['tunnels_summary'] : ['total' => 0, 'active' => 0, 'health_pct' => 100.0];
$tList = is_array($snap['tenants'] ?? null) ? $snap['tenants'] : [];
$singleTenant = is_array($snap['tenant'] ?? null) ? $snap['tenant'] : null;

$cpuPct = $host !== null ? (float)($host['cpu_load_pct'] ?? 0) : 0.0;
$memPct = $host !== null ? (float)($host['mem_used_pct'] ?? 0) : ($singleTenant !== null ? (float)($singleTenant['quota_used_pct'] ?? 0) : 0.0);
$diskPct = $host !== null ? (float)($host['disk_used_pct'] ?? 0) : ($singleTenant !== null ? (float)($singleTenant['quota_used_pct'] ?? 0) : 0.0);
$tunTotal = (int)($tsum['total'] ?? 0);
$tunPct = $tunTotal > 0 ? (float)($tsum['health_pct'] ?? 0.0) : 0.0;
$circ = 282.74;
$offsetFor = static fn (float $pct) => number_format($circ * (1.0 - max(0.0, min(100.0, $pct)) / 100.0), 2, '.', '');
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
?>
<!-- Tier 0 Telemetry, Native SVG Gauges & Scoped Log Viewer -->
<section id="sec-telemetry" class="dbp-section" hidden>
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Tier 0 Resource Telemetry (Zero-Dependency SVG)</h2>
                <p class="dbp-muted dbp-small">Direct read-only metrics from <code>/proc</code>, cgroup v2 slices, disk quotas, and Cloudflare tunnel health. Tenant users see strictly their own scope.</p>
            </div>
            <button type="button" id="dbpTelemetryRefreshBtn" class="dbp-btn-secondary dbp-btn-sm">Refresh Metrics</button>
        </div>

        <div class="dbp-gauges-grid">
            <div class="dbp-gauge-card">
                <svg viewBox="0 0 120 120" class="dbp-svg-gauge" aria-label="CPU Load">
                    <circle cx="60" cy="60" r="45" class="dbp-gauge-track" />
                    <circle id="dbpGaugeCpu" cx="60" cy="60" r="45" class="dbp-gauge-fill" stroke-dasharray="282.74" stroke-dashoffset="<?= $offsetFor($cpuPct) ?>" />
                    <text id="dbpGaugeCpuText" x="60" y="65" text-anchor="middle" class="dbp-gauge-label"><?= $host !== null ? View::escape(number_format($cpuPct, 1) . '%') : 'N/A' ?></text>
                </svg>
                <span class="dbp-gauge-title">CPU Load</span>
                <span id="dbpGaugeCpuSub" class="dbp-muted dbp-small"><?= $host !== null ? View::escape(($host['load_1m'] ?? 0) . ' · ' . ($host['cpu_cores'] ?? 1) . ' cores') : 'Tenant scoped' ?></span>
            </div>

            <div class="dbp-gauge-card">
                <svg viewBox="0 0 120 120" class="dbp-svg-gauge" aria-label="Memory Used">
                    <circle cx="60" cy="60" r="45" class="dbp-gauge-track" />
                    <circle id="dbpGaugeMem" cx="60" cy="60" r="45" class="dbp-gauge-fill" stroke-dasharray="282.74" stroke-dashoffset="<?= $offsetFor($memPct) ?>" />
                    <text id="dbpGaugeMemText" x="60" y="65" text-anchor="middle" class="dbp-gauge-label"><?= View::escape(number_format($memPct, 1) . '%') ?></text>
                </svg>
                <span class="dbp-gauge-title"><?= $host !== null ? 'Host RAM' : 'Quota Usage' ?></span>
                <span id="dbpGaugeMemSub" class="dbp-muted dbp-small"><?= $host !== null ? View::escape(($host['mem_used_mb'] ?? 0) . ' / ' . ($host['mem_total_mb'] ?? 0) . ' MB') : 'Per-tenant slice' ?></span>
            </div>

            <div class="dbp-gauge-card">
                <svg viewBox="0 0 120 120" class="dbp-svg-gauge" aria-label="Disk Used">
                    <circle cx="60" cy="60" r="45" class="dbp-gauge-track" />
                    <circle id="dbpGaugeDisk" cx="60" cy="60" r="45" class="dbp-gauge-fill" stroke-dasharray="282.74" stroke-dashoffset="<?= $offsetFor($diskPct) ?>" />
                    <text id="dbpGaugeDiskText" x="60" y="65" text-anchor="middle" class="dbp-gauge-label"><?= View::escape(number_format($diskPct, 1) . '%') ?></text>
                </svg>
                <span class="dbp-gauge-title"><?= $host !== null ? 'Root Disk' : 'Tenant Disk' ?></span>
                <span id="dbpGaugeDiskSub" class="dbp-muted dbp-small"><?= $host !== null ? View::escape(($host['disk_used_gb'] ?? 0) . ' / ' . ($host['disk_total_gb'] ?? 0) . ' GB') : 'Quota enforced' ?></span>
            </div>

            <div class="dbp-gauge-card">
                <svg viewBox="0 0 120 120" class="dbp-svg-gauge" aria-label="Tunnel Health">
                    <circle cx="60" cy="60" r="45" class="dbp-gauge-track" />
                    <circle id="dbpGaugeTunnel" cx="60" cy="60" r="45" class="dbp-gauge-fill" stroke-dasharray="282.74" stroke-dashoffset="<?= $offsetFor($tunPct) ?>" />
                    <text id="dbpGaugeTunnelText" x="60" y="65" text-anchor="middle" class="dbp-gauge-label"><?= View::escape(number_format($tunPct, 0) . '%') ?></text>
                </svg>
                <span class="dbp-gauge-title">Edge Tunnels</span>
                <span id="dbpGaugeTunnelSub" class="dbp-muted dbp-small"><?= (int)($tsum['active'] ?? 0) ?> / <?= (int)($tsum['total'] ?? 0) ?> active</span>
            </div>
        </div>

        <div class="dbp-table-wrap">
            <table class="dbp-table">
                <thead>
                    <tr>
                        <th>Tenant</th>
                        <th>cgroup RAM</th>
                        <th>Disk / Quota</th>
                        <th>Apps</th>
                        <th>Tunnels</th>
                    </tr>
                </thead>
                <tbody id="dbpTelemetryTenantsBody">
                    <?php if ($tList === []): ?>
                        <tr><td colspan="5" class="dbp-empty">No tenant resource records available for this context yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($tList as $tr): ?>
                            <?php $cg = is_array($tr['cgroup'] ?? null) ? $tr['cgroup'] : []; ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($tr['tenant_slug'] ?? '')) ?></strong></td>
                                <td class="dbp-mono dbp-small"><?= !empty($cg['available']) ? View::escape((string)($cg['memory_current_mb'] ?? 0) . ' MB') : 'n/a' ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($tr['disk_used_mb'] ?? 0) . ' / ' . (string)($tr['quota_mb'] ?? 0) . ' MB (' . (string)($tr['quota_used_pct'] ?? 0) . '%)') ?></td>
                                <td class="dbp-mono dbp-small"><?= (int)($tr['apps_running'] ?? 0) ?> / <?= (int)($tr['apps_total'] ?? 0) ?></td>
                                <td class="dbp-mono dbp-small"><?= (int)($tr['tunnels_active'] ?? 0) ?> / <?= (int)($tr['tunnels_total'] ?? 0) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Scoped Read-Only Log Viewer</h2>
                <p class="dbp-muted dbp-small">Allowlisted Nginx, app, and rootless container logs only. <code>Authorization</code>, <code>Cookie</code>, API keys, query tokens, and JWTs are redacted before search.</p>
            </div>
        </div>

        <form id="dbpLogViewerForm" class="dbp-inline-form">
            <select name="source" class="dbp-select" aria-label="Log source">
                <option value="nginx_access">Nginx Access Log</option>
                <option value="nginx_error">Nginx Error Log</option>
                <option value="app">Tenant App Log</option>
                <option value="container">Container Log</option>
            </select>
            <input type="text" name="tenant_slug" placeholder="Tenant slug (optional)" value="<?= View::escape($defaultTenant) ?>" maxlength="32" class="dbp-input">
            <input type="text" name="file" placeholder="Log file (e.g. app.log)" maxlength="64" class="dbp-input">
            <input type="number" name="lines" value="100" min="1" max="500" class="dbp-input" aria-label="Lines">
            <input type="text" name="q" placeholder="Filter text (post-redaction)" class="dbp-input">
            <button type="submit" class="dbp-btn-primary">Tail Log</button>
        </form>

        <div id="dbpLogMeta" class="dbp-diff-meta" hidden></div>
        <pre id="dbpLogOutput" class="dbp-diff-meta dbp-mono" hidden></pre>
    </div>
</section>
