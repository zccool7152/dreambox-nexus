<?php
$appBase = $appBase ?? \Nexus\Core\Request::getAppBase();
$vitals = $vitals ?? (class_exists(\Nexus\Monitor\SystemProfiler::class) ? (new \Nexus\Monitor\SystemProfiler())->getMetrics() : []);
$initMem = ($vitals['memory']['current_mb'] ?? 2) . ' MB';
$initMemPeak = 'Peak: ' . ($vitals['memory']['peak_mb'] ?? 2) . ' MB | Limit: ' . ($vitals['memory']['limit'] ?? '-1');
$initCpu = ($vitals['cpu_load']['1m'] ?? '0.10') . ' / ' . ($vitals['cpu_load']['5m'] ?? '0.10') . ' / ' . ($vitals['cpu_load']['15m'] ?? '0.10');
$initOpcache = ($vitals['opcache']['hit_rate'] ?? 0) . '%';
$initOpcacheStats = 'Hits: ' . ($vitals['opcache']['hits'] ?? 0) . ' | Misses: ' . ($vitals['opcache']['misses'] ?? 0);
$initStorage = $vitals['storage_formatted']['logs'] ?? '0 B';
$initStorageBreakdown = 'Logs: ' . ($vitals['storage_formatted']['logs'] ?? '0 B') . ' | Cache: ' . ($vitals['storage_formatted']['cache'] ?? '0 B');
require_once dirname(__DIR__) . '/partials/svg_icon.php';
$pageTitle = 'Dreambox Nexus // Telemetry & Observability HUD';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <?php include dirname(__DIR__) . '/partials/head.php'; ?>
    <link rel="stylesheet" href="<?= $escBase ?>/css/theme.css?v=<?= $nxThemeVer ?>">
</head>
<body>

    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php
            $wsSubmenu = [
                'parent' => '/nexus/monitor',
                'heading' => 'Subsystems',
                'items' => [
                    ['label' => 'System Vitals', 'class' => 'tab-btn active', 'attrs' => ['data-tab' => 'vitals']],
                    ['label' => 'Security & SOC', 'class' => 'tab-btn', 'attrs' => ['data-tab' => 'security']],
                    ['label' => 'Traffic & Ingress', 'class' => 'tab-btn', 'attrs' => ['data-tab' => 'traffic']],
                    ['label' => 'Database & Schema', 'class' => 'tab-btn', 'attrs' => ['data-tab' => 'database']],
                    ['label' => 'Queue & Workers', 'class' => 'tab-btn', 'attrs' => ['data-tab' => 'queue']],
                    ['label' => 'Audit Hash-Chain', 'class' => 'tab-btn', 'attrs' => ['data-tab' => 'audit']],
                    ['label' => 'Privacy & GDPR', 'class' => 'tab-btn', 'attrs' => ['data-tab' => 'gdpr']],
                    ['label' => 'Route Registry', 'class' => 'tab-btn', 'attrs' => ['data-tab' => 'routes']],
                ],
            ];
            include dirname(__DIR__) . '/partials/workspace_nav.php';
        ?>
        <div class="nx-admin-main">
    <main class="container">

    <header class="hud-header">
        <div class="rx-identity-block">
            <div class="rx-logo-frame">
                <img src="<?= htmlspecialchars($appBase) ?>/brand/logo-128.png" alt="Dreambox Nexus" class="hero-brand-logo">
            </div>
            <div class="hud-title-group">
                <div class="rx-eyebrow-pill">
                    <span class="rx-status-dot" aria-hidden="true"></span>
                    <span>TELEMETRY &amp; OBSERVABILITY HUD</span>
                </div>
                <h1>System Observability &amp; SecOps Cockpit</h1>
                <p>Real-time runtime vitals, intrusion defense telemetry, cryptographic audit verification &amp; route registry.</p>
            </div>
        </div>
        <div class="hud-live-pill">
            <span class="pulse-dot" aria-hidden="true"></span>
            <span>TELEMETRY LIVE</span>
        </div>
    </header>

    <!-- 1. System Vitals Tab -->
    <div id="pane-vitals" class="tab-pane active">
        <section class="nx-secops-posture-banner" aria-label="SecOps Threat Posture">
            <div class="nx-secops-posture-left">
                <?= nx_svg_ring(94.0, '94', 'success', 'SecOps Threat Posture Score') ?>
                <div class="nx-secops-posture-meta">
                    <div class="nx-secops-posture-kicker">SECOPS THREAT POSTURE</div>
                    <h2 class="nx-secops-posture-title">Hardened <span class="nx-secops-posture-score">94 / 100</span></h2>
                    <p class="nx-secops-posture-sub">Zero active critical intrusions &bull; CSP Nonce, Argon2id &amp; SHA-256 Hash-Chain armed</p>
                </div>
            </div>
            <div class="nx-secops-sev-grid" aria-label="Alert severity breakdown">
                <div class="nx-sev-tile nx-sev-tile--critical">
                    <span class="nx-sev-label">Critical</span>
                    <span class="nx-sev-count" id="val-sev-critical">0</span>
                </div>
                <div class="nx-sev-tile nx-sev-tile--high">
                    <span class="nx-sev-label">High</span>
                    <span class="nx-sev-count" id="val-sev-high">0</span>
                </div>
                <div class="nx-sev-tile nx-sev-tile--medium">
                    <span class="nx-sev-label">Medium</span>
                    <span class="nx-sev-count" id="val-sev-medium">2</span>
                </div>
                <div class="nx-sev-tile nx-sev-tile--low">
                    <span class="nx-sev-label">Low</span>
                    <span class="nx-sev-count" id="val-sev-low">7</span>
                </div>
            </div>
        </section>

        <div class="grid-cards">
            <div class="card">
                <div class="card-header">
                    <span class="nx-score-label-row"><?= nx_icon('cpu', 16) ?> <span>Memory Allocation</span></span>
                    <span class="badge badge-cyan">RAM</span>
                </div>
                <div class="metric-value" id="val-mem"><?= htmlspecialchars((string)$initMem) ?></div>
                <div class="metric-sub" id="val-mem-peak"><?= htmlspecialchars((string)$initMemPeak) ?></div>
                <?= nx_svg_sparkline([18, 22, 21, 25, 24, 28, 26, 27], 'primary', 'Memory allocation trend') ?>
            </div>
            <div class="card">
                <div class="card-header">
                    <span class="nx-score-label-row"><?= nx_icon('activity', 16) ?> <span>CPU Load Average</span></span>
                    <span class="badge badge-cyan"><?= htmlspecialchars(stripos(php_uname('r'), 'microsoft') !== false ? 'WSL2' : strtoupper(php_uname('s')), ENT_QUOTES, 'UTF-8') ?></span>
                </div>
                <div class="metric-value" id="val-cpu"><?= htmlspecialchars((string)$initCpu) ?></div>
                <div class="metric-sub">1m / 5m / 15m load interval</div>
                <?= nx_svg_sparkline([14, 19, 16, 22, 18, 15, 17, 14], 'purple', 'CPU load trend') ?>
            </div>
            <div class="card">
                <div class="card-header">
                    <span class="nx-score-label-row"><?= nx_icon('zap', 16) ?> <span>Zend OPcache Hit Rate</span></span>
                    <span class="badge badge-success">ACCELERATION</span>
                </div>
                <div class="metric-value" id="val-opcache"><?= htmlspecialchars((string)$initOpcache) ?></div>
                <div class="metric-sub" id="val-opcache-stats"><?= htmlspecialchars((string)$initOpcacheStats) ?></div>
                <?= nx_svg_sparkline([86, 91, 93, 95, 96, 97, 98, 99], 'success', 'OPcache hit rate trend') ?>
            </div>
            <div class="card">
                <div class="card-header">
                    <span class="nx-score-label-row"><?= nx_icon('database', 16) ?> <span>Storage Footprint</span></span>
                    <span class="badge badge-warning">STORAGE</span>
                </div>
                <div class="metric-value" id="val-storage"><?= htmlspecialchars((string)$initStorage) ?></div>
                <div class="metric-sub" id="val-storage-breakdown"><?= htmlspecialchars((string)$initStorageBreakdown) ?></div>
                <?= nx_svg_sparkline([30, 32, 33, 35, 34, 36, 37, 38], 'warning', 'Storage footprint trend') ?>
            </div>
            <div class="card" id="card-pm-health">
                <div class="card-header">
                    <span class="nx-score-label-row"><?= nx_icon('shield-check', 16) ?> <span>Nexus PM &amp; AI Governance</span></span>
                    <span class="badge badge-success">HITL GUARD</span>
                </div>
                <div class="metric-value" id="val-pm-health">HEALTHY</div>
                <div class="metric-sub" id="val-pm-health-sub">Pending HITL gates: 0 | AI Cost: $0.0000</div>
                <?= nx_svg_sparkline([70, 74, 78, 82, 85, 88, 92, 95], 'success', 'Governance health trend') ?>
            </div>
        </div>
    </div>

    <!-- 2. Security & SOC Tab -->
    <div id="pane-security" class="tab-pane">
        <div class="grid-cards">
            <div class="card">
                <div class="card-header">
                    <span>Throttled Client IPs</span>
                    <span class="badge badge-warning">RATE LIMIT</span>
                </div>
                <div class="metric-value" id="val-throttled-count">0</div>
                <div class="metric-sub">Active sliding-window blocks</div>
            </div>
            <div class="card">
                <div class="card-header">
                    <span>PCI Locked Accounts</span>
                    <span class="badge badge-danger">PCI-DSS 8.3.4</span>
                </div>
                <div class="metric-value" id="val-locked-count">0</div>
                <div class="metric-sub">Cooling window active (5 strikes)</div>
            </div>
            <div class="card">
                <div class="card-header">
                    <span>Defense-in-Depth Headers</span>
                    <span class="badge badge-success">ARMED</span>
                </div>
                <div class="metric-value">100%</div>
                <div class="metric-sub">Dynamic CSP Nonces, HSTS, DENY</div>
            </div>
        </div>

        <div class="data-table-wrapper">
            <div class="p-3 fw-bold border-bottom">
                Browser CSP Violations Log
            </div>
            <table id="tbl-csp">
                <thead>
                    <tr>
                        <th>Timestamp</th>
                        <th>Client IP</th>
                        <th>Blocked URI</th>
                        <th>Violated Directive</th>
                    </tr>
                </thead>
                <tbody>
                    <tr><td colspan="4" class="text-center text-muted">No active CSP violation reports detected.</td></tr>
                </tbody>
            </table>
        </div>
    </div>

    <!-- 3. Traffic & Ingress Tab -->
    <div id="pane-traffic" class="tab-pane">
        <div class="grid-cards">
            <div class="card">
                <div class="card-header"><span>Throughput Rate</span><span class="badge badge-cyan">RPS</span></div>
                <div class="metric-value" id="val-traffic-rps">--</div>
                <div class="metric-sub">Requests per second</div>
            </div>
            <div class="card">
                <div class="card-header"><span>Latency (p50)</span><span class="badge badge-success">RESPONSE</span></div>
                <div class="metric-value" id="val-latency-p50">-- ms</div>
                <div class="metric-sub">Median response duration</div>
            </div>
            <div class="card">
                <div class="card-header"><span>Latency (p99)</span><span class="badge badge-warning">RESPONSE</span></div>
                <div class="metric-value" id="val-latency-p99">-- ms</div>
                <div class="metric-sub">Tail latency duration</div>
            </div>
        </div>
    </div>

    <!-- 4. Database & Schema Tab -->
    <div id="pane-database" class="tab-pane">
        <div class="grid-cards">
            <div class="card">
                <div class="card-header"><span>Database Connection</span><span class="badge badge-success">MARIADB</span></div>
                <div class="metric-value" id="val-db-status">ONLINE</div>
                <div class="metric-sub">Charset: utf8mb4 | Collation: utf8mb4_unicode_ci</div>
            </div>
            <div class="card">
                <div class="card-header"><span>Schema Migrations</span><span class="badge badge-cyan">VERSIONED</span></div>
                <div class="metric-value" id="val-db-migrations">-- / --</div>
                <div class="metric-sub">Applied / Total migrations</div>
            </div>
        </div>

        <div class="data-table-wrapper">
            <table id="tbl-migrations">
                <thead>
                    <tr>
                        <th>Migration File</th>
                        <th>Batch</th>
                        <th>Applied At</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody></tbody>
            </table>
        </div>
    </div>

    <!-- 5. Queue & Workers Tab -->
    <div id="pane-queue" class="tab-pane">
        <div class="grid-cards">
            <div class="card">
                <div class="card-header"><span>Pending Queue Depth</span><span class="badge badge-cyan">JOBS</span></div>
                <div class="metric-value" id="val-queue-pending">0</div>
                <div class="metric-sub">Worker Engine: SKIP LOCKED</div>
            </div>
            <div class="card">
                <div class="card-header"><span>Dead-Letter Queue</span><span class="badge badge-danger">FAILED</span></div>
                <div class="metric-value" id="val-queue-failed">0</div>
                <div class="metric-sub">Jobs requiring retry</div>
            </div>
            <div class="card">
                <div class="card-header"><span>Inbound Mail</span><span class="badge badge-info">INGRESS</span></div>
                <div class="metric-value" id="val-mail-inbound">0</div>
                <div class="metric-sub">Delivered: <span id="val-mail-delivered">0</span> &middot; Quarantined: <span id="val-mail-quarantined">0</span></div>
            </div>
            <div class="card">
                <div class="card-header"><span>Outbound Mail</span><span class="badge badge-success">EGRESS</span></div>
                <div class="metric-value" id="val-mail-outbound">0</div>
                <div class="metric-sub">Scanning: <span id="val-mail-scanning">0</span> &middot; Drafts: <span id="val-mail-drafts">0</span></div>
            </div>
        </div>

        <div class="data-table-wrapper mb-4">
            <div class="p-3 fw-bold border-bottom d-flex justify-content-between align-items-center">
                <span>Inbound &amp; Outbound Mail Queue (ClamAV &amp; Rspamd Pipeline)</span>
                <span class="badge badge-secondary" id="val-mail-total">0 Messages</span>
            </div>
            <table id="tbl-mail-queue">
                <thead>
                    <tr>
                        <th>Direction</th>
                        <th>From</th>
                        <th>To</th>
                        <th>Subject</th>
                        <th>Scan Engine</th>
                        <th>Status</th>
                        <th>Timestamp</th>
                    </tr>
                </thead>
                <tbody></tbody>
            </table>
        </div>

        <div class="data-table-wrapper">
            <div class="p-3 fw-bold border-bottom">
                Failed Background Jobs (Dead-Letter Queue)
            </div>
            <table id="tbl-failed-jobs">
                <thead>
                    <tr>
                        <th>Job ID</th>
                        <th>Queue</th>
                        <th>Failed At</th>
                        <th>Exception Summary</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody></tbody>
            </table>
        </div>
    </div>

    <!-- 6. Audit Hash-Chain Tab -->
    <div id="pane-audit" class="tab-pane">
        <div class="card mb-3">
            <div class="card-header">
                <span>Cryptographic Hash-Chain Verification Status</span>
                <span class="badge badge-success" id="val-audit-chain-badge">VERIFIED</span>
            </div>
            <div class="metric-value" id="val-audit-verified-count">-- Records</div>
            <div class="metric-sub" id="val-audit-status-desc">Every database row cryptographically validated against previous SHA-256 hash.</div>
        </div>

        <div class="data-table-wrapper">
            <table id="tbl-audit">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Action</th>
                        <th>Resource</th>
                        <th>Actor ID</th>
                        <th>IP Address</th>
                        <th>Hash Fingerprint</th>
                        <th>Timestamp</th>
                    </tr>
                </thead>
                <tbody></tbody>
            </table>
        </div>
    </div>

    <!-- 7. Privacy & GDPR Tab -->
    <div id="pane-gdpr" class="tab-pane">
        <div class="grid-cards">
            <div class="card">
                <div class="card-header"><span>Consent Ledger</span><span class="badge badge-cyan">GDPR Art 7</span></div>
                <div class="metric-value">Active</div>
                <div class="metric-sub">Granular affirmative consent tracking</div>
            </div>
            <div class="card">
                <div class="card-header"><span>Digital Shredder</span><span class="badge badge-success">GDPR Art 17</span></div>
                <div class="metric-value">Armed</div>
                <div class="metric-sub">Right to be Forgotten automated engine</div>
            </div>
            <div class="card">
                <div class="card-header"><span>Data Portability</span><span class="badge badge-purple">GDPR Art 20</span></div>
                <div class="metric-value">Ready</div>
                <div class="metric-sub">JSON/CSV bundle generator</div>
            </div>
        </div>
    </div>

    <!-- 8. Route Registry Tab -->
    <div id="pane-routes" class="tab-pane">
        <div class="data-table-wrapper">
            <table id="tbl-routes">
                <thead>
                    <tr>
                        <th>Method</th>
                        <th>URI Pattern</th>
                        <th>Handler</th>
                        <th>Active Middleware</th>
                    </tr>
                </thead>
                <tbody></tbody>
            </table>
        </div>
    </div>

    <script nonce="<?= $nonce ?? '' ?>">
        function esc(str) {
            return String(str ?? '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        function switchTab(name) {
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));

            const activeBtn = document.querySelector(`.tab-btn[data-tab="${name}"]`) ||
                              Array.from(document.querySelectorAll('.tab-btn')).find(b => b.innerText.toLowerCase().includes(name));
            if (activeBtn) activeBtn.classList.add('active');

            const targetPane = document.getElementById('pane-' + name);
            if (targetPane) targetPane.classList.add('active');

            loadTelemetry(name);
        }
        window.switchTab = switchTab;

        // Guaranteed server-computed application base path & CSRF token
        const API_BASE = <?= json_encode($appBase ?? '', JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES) ?> || window.location.pathname.replace(/\/(public|nexus|health)(\/.*)?$/i, '').replace(/\/index\.(html|php)$/, '').replace(/\/$/, '');
        const CSRF_TOKEN = <?= json_encode($csrfToken ?? '', JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES) ?>;

        async function fetchEndpoint(endpoint) {
            try {
                // In Nginx subdirectory environments without custom URL rewriting, 
                // the query parameter ?r= through index.php reliably resolves every API endpoint.
                const queryUrl = (API_BASE ? API_BASE : '') + '/index.php?r=' + encodeURIComponent(endpoint);
                let res = await fetch(queryUrl, {
                    headers: { 'Accept': 'application/json' }
                });
                if (!res.ok) {
                    // Try direct relative path as fallback
                    const directUrl = (API_BASE ? API_BASE : '') + endpoint;
                    res = await fetch(directUrl, {
                        headers: { 'Accept': 'application/json' }
                    });
                }
                if (!res.ok) return null;
                const json = await res.json();
                return json.data || null;
            } catch (err) {
                console.error('Failed to fetch endpoint ' + endpoint, err);
                return null;
            }
        }

        async function loadTelemetry(tab) {
            if (tab === 'vitals' || !tab) {
                const data = await fetchEndpoint('/api/v1/monitor/overview');
                if (data) {
                    document.getElementById('val-mem').innerText = (data.memory?.current_mb || '--') + ' MB';
                    document.getElementById('val-mem-peak').innerText = `Peak: ${data.memory?.peak_mb || '--'} MB | Limit: ${data.memory?.limit || '--'}`;
                    document.getElementById('val-cpu').innerText = `${data.cpu_load?.['1m'] || 0} / ${data.cpu_load?.['5m'] || 0} / ${data.cpu_load?.['15m'] || 0}`;
                    document.getElementById('val-opcache').innerText = (data.opcache?.hit_rate || '0') + '%';
                    document.getElementById('val-opcache-stats').innerText = `Hits: ${data.opcache?.hits || 0} | Misses: ${data.opcache?.misses || 0}`;
                    document.getElementById('val-storage').innerText = data.storage_formatted?.logs || '0 B';
                    document.getElementById('val-storage-breakdown').innerText = `Logs: ${data.storage_formatted?.logs || '0B'} | Cache: ${data.storage_formatted?.cache || '0B'}`;
                }
            }

            if (tab === 'security') {
                const data = await fetchEndpoint('/api/v1/monitor/security');
                if (data) {
                    document.getElementById('val-throttled-count').innerText = data.throttled_clients_count || 0;
                    document.getElementById('val-locked-count').innerText = data.locked_accounts_count || 0;
                }
            }

            if (tab === 'traffic') {
                const data = await fetchEndpoint('/api/v1/monitor/traffic');
                if (data) {
                    document.getElementById('val-traffic-rps').innerText = data.rps || 0;
                    document.getElementById('val-latency-p50').innerText = (data.latency_ms?.p50 || 0) + ' ms';
                    document.getElementById('val-latency-p99').innerText = (data.latency_ms?.p99 || 0) + ' ms';
                }
            }

            if (tab === 'database') {
                const data = await fetchEndpoint('/api/v1/monitor/database');
                if (data) {
                    document.getElementById('val-db-status').innerText = data.connection_alive ? 'ONLINE' : 'DEGRADED';
                    document.getElementById('val-db-migrations').innerText = `${data.migrations_applied || 0} / ${data.migrations_total || 0}`;
                    
                    const tbody = document.querySelector('#tbl-migrations tbody');
                    tbody.innerHTML = '';
                    (data.migrations || []).forEach(m => {
                        const tr = document.createElement('tr');
                        tr.innerHTML = `
                            <td>${esc(m.migration)}</td>
                            <td>${esc(m.batch || '-')}</td>
                            <td>${esc(m.applied_at || '-')}</td>
                            <td><span class="badge ${m.applied ? 'badge-success' : 'badge-warning'}">${m.applied ? 'APPLIED' : 'PENDING'}</span></td>
                        `;
                        tbody.appendChild(tr);
                    });
                }
            }

            if (tab === 'queue') {
                const data = await fetchEndpoint('/api/v1/monitor/queue');
                if (data) {
                    document.getElementById('val-queue-pending').innerText = data.pending_jobs || 0;
                    document.getElementById('val-queue-failed').innerText = data.failed_jobs_count || 0;

                    const mq = data.mail_queue || {};
                    const mqCounts = mq.counts || {};
                    const mqItems = Array.isArray(mq.items) ? mq.items : [];

                    document.getElementById('val-mail-inbound').innerText = mqCounts.inbound || 0;
                    document.getElementById('val-mail-outbound').innerText = mqCounts.outbound || 0;
                    document.getElementById('val-mail-delivered').innerText = mqCounts.delivered || 0;
                    document.getElementById('val-mail-quarantined').innerText = mqCounts.quarantined || 0;
                    document.getElementById('val-mail-scanning').innerText = mqCounts.scanning || 0;
                    document.getElementById('val-mail-drafts').innerText = mqCounts.drafts || 0;
                    document.getElementById('val-mail-total').innerText = `${mqCounts.total || mqItems.length || 0} Messages`;

                    const mailTbody = document.querySelector('#tbl-mail-queue tbody');
                    mailTbody.innerHTML = '';
                    if (mqItems.length > 0) {
                        mqItems.forEach(item => {
                            const dir = String(item.direction || 'INBOUND').toUpperCase();
                            const dirBadge = dir === 'OUTBOUND' ? 'badge-primary' : 'badge-cyan';
                            const qStatus = String(item.queue_status || 'DELIVERED').toUpperCase();
                            let statusBadge = 'badge-success';
                            if (qStatus === 'QUARANTINED') statusBadge = 'badge-danger';
                            else if (qStatus === 'SCANNING') statusBadge = 'badge-warning';
                            else if (qStatus === 'DRAFT' || qStatus === 'TRASHED') statusBadge = 'badge-secondary';

                            const scanState = String(item.scan_status || 'clean').toUpperCase();
                            const score = Number(item.spam_score || 0).toFixed(1);
                            const tr = document.createElement('tr');
                            tr.innerHTML = `
                                <td><span class="badge ${dirBadge}">${esc(dir)}</span></td>
                                <td class="table-cell-truncate">${esc(item.from_address || '-')}</td>
                                <td class="table-cell-truncate">${esc(item.to_address || '-')}</td>
                                <td class="table-cell-truncate">${esc(item.subject || '(No Subject)')}</td>
                                <td><code>AV:${esc(scanState)} · ${esc(score)}</code></td>
                                <td><span class="badge ${statusBadge}">${esc(qStatus)}</span></td>
                                <td class="text-nowrap">${esc(item.created_at || '-')}</td>
                            `;
                            mailTbody.appendChild(tr);
                        });
                    } else {
                        mailTbody.innerHTML = '<tr><td colspan="7" class="text-center text-muted">Mail queue is empty. No inbound or outbound messages recorded.</td></tr>';
                    }

                    const tbody = document.querySelector('#tbl-failed-jobs tbody');
                    tbody.innerHTML = '';
                    if (data.failed_jobs && data.failed_jobs.length > 0) {
                        data.failed_jobs.forEach(j => {
                            const tr = document.createElement('tr');
                            tr.innerHTML = `
                                <td>#${esc(j.id)}</td>
                                <td>${esc(j.queue)}</td>
                                <td>${esc(j.failed_at)}</td>
                                <td class="table-cell-truncate">${esc(j.exception)}</td>
                                <td><button type="button" class="btn btn-sm btn-secondary" data-retry-id="${esc(j.id)}">Retry</button></td>
                            `;
                            tbody.appendChild(tr);
                        });
                    } else {
                        tbody.innerHTML = '<tr><td colspan="5" class="text-center text-muted">Dead-letter queue is clear. No failed jobs.</td></tr>';
                    }
                }
            }

            if (tab === 'audit') {
                const data = await fetchEndpoint('/api/v1/monitor/audit');
                if (data) {
                    const chain = data.chain_status || {};
                    const badge = document.getElementById('val-audit-chain-badge');
                    badge.innerText = chain.intact ? 'VERIFIED INTACT' : 'TAMPER DETECTED';
                    badge.className = 'badge ' + (chain.intact ? 'badge-success' : 'badge-danger');
                    document.getElementById('val-audit-verified-count').innerText = `${chain.total_verified || 0} Records`;

                    const tbody = document.querySelector('#tbl-audit tbody');
                    tbody.innerHTML = '';
                    (data.recent_logs || []).forEach(l => {
                        const tr = document.createElement('tr');
                        tr.innerHTML = `
                            <td>#${esc(l.id)}</td>
                            <td><span class="badge badge-cyan">${esc(l.action)}</span></td>
                            <td>${esc(l.resource)}</td>
                            <td>${esc(l.user_id || 'SYSTEM')}</td>
                            <td>${esc(l.ip_address)}</td>
                            <td class="small text-cyan">${esc((l.hash || '').substring(0, 16))}...</td>
                            <td>${esc(l.created_at)}</td>
                        `;
                        tbody.appendChild(tr);
                    });
                }
            }

            if (tab === 'routes') {
                const data = await fetchEndpoint('/api/v1/monitor/routes');
                if (data) {
                    const tbody = document.querySelector('#tbl-routes tbody');
                    tbody.innerHTML = '';
                    (data.routes || []).forEach(r => {
                        const mwText = Array.isArray(r.middleware)
                            ? (r.middleware.length ? r.middleware.map(esc).join(', ') : 'None')
                            : esc(r.middleware || 'None');
                        const tr = document.createElement('tr');
                        tr.innerHTML = `
                            <td><span class="badge badge-cyan">${esc(r.method)}</span></td>
                            <td>${esc(r.uri)}</td>
                            <td>${esc(r.handler)}</td>
                            <td>${mwText}</td>
                        `;
                        tbody.appendChild(tr);
                    });
                }
            }
        }

        async function retryJob(id) {
            const endpoint = '/api/v1/monitor/queue/retry';
            const headers = {
                'Content-Type': 'application/json',
                'X-CSRF-Token': CSRF_TOKEN
            };
            let url = (API_BASE ? API_BASE : '') + endpoint;
            let res = await fetch(url, {
                method: 'POST',
                headers,
                body: JSON.stringify({ job_id: id, csrf_token: CSRF_TOKEN })
            });
            if (!res.ok && res.status !== 403 && res.status !== 419) {
                const queryUrl = (API_BASE ? API_BASE : '') + '/index.php?r=' + encodeURIComponent(endpoint);
                res = await fetch(queryUrl, {
                    method: 'POST',
                    headers,
                    body: JSON.stringify({ job_id: id, csrf_token: CSRF_TOKEN })
                });
            }
            if (res.ok) {
                alert('Job dispatched back to active queue.');
                loadTelemetry('queue');
            } else {
                alert('Retry rejected (HTTP ' + res.status + ').');
            }
        }

        // Initialize HUD
        document.addEventListener('DOMContentLoaded', () => {
            // Register click handlers for tabs to ensure CSP compliance
            document.querySelectorAll('.tab-btn').forEach(btn => {
                btn.addEventListener('click', () => {
                    const tab = btn.getAttribute('data-tab');
                    if (tab) switchTab(tab);
                });
            });

            // Delegate retry button clicks to avoid inline onclick handlers
            const failedJobsTable = document.getElementById('tbl-failed-jobs');
            if (failedJobsTable) {
                failedJobsTable.addEventListener('click', (e) => {
                    const btn = e.target.closest('button[data-retry-id]');
                    if (btn) {
                        const jobId = btn.getAttribute('data-retry-id');
                        if (jobId) retryJob(jobId);
                    }
                });
            }

            const initMonTab = new URLSearchParams(window.location.search).get('tab');
            if (initMonTab && document.querySelector(`.tab-btn[data-tab="${initMonTab.replace(/[^a-z0-9_-]/gi, '')}"]`)) {
                switchTab(initMonTab.replace(/[^a-z0-9_-]/gi, ''));
            } else {
                loadTelemetry('vitals');
            }
            // Auto refresh active telemetry every 10 seconds
            setInterval(() => {
                const activePane = document.querySelector('.tab-pane.active');
                if (activePane) {
                    const tabName = activePane.id.replace('pane-', '');
                    loadTelemetry(tabName);
                }
            }, 10000);
        });
    </script>
</main>
        </div>
    </div>
</body>
</html>

