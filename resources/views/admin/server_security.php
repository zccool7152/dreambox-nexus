<?php
declare(strict_types=1);

$appBase = $appBase ?? \Nexus\Core\Request::getAppBase();
$report = $report ?? [];
$host = $report['host'] ?? [];
$summary = $report['summary'] ?? [];
$categories = $report['categories'] ?? [];
$checks = $report['checks'] ?? [];
$listeningPorts = $report['listening_ports'] ?? [];
$remediationQueue = $report['remediation_queue'] ?? [];

$score = (int)($report['score'] ?? 0);
$grade = (string)($report['grade'] ?? 'F');
$status = (string)($report['status'] ?? 'ATTENTION REQUIRED');
$auditedAt = (string)($report['audited_at'] ?? gmdate('Y-m-d\TH:i:s\Z'));
$nonceAttr = htmlspecialchars((string)($nonce ?? \Nexus\Security\Headers::getNonce()), ENT_QUOTES, 'UTF-8');

$passedCount = (int)($summary['passed'] ?? 0);
$warnedCount = (int)($summary['warned'] ?? 0);
$failedCount = (int)($summary['failed'] ?? 0);
$totalCount = (int)($summary['total'] ?? count($checks));
$critFailCount = (int)($summary['critical_failures'] ?? 0);
$highFailCount = (int)($summary['high_failures'] ?? 0);
$portsTotal = (int)($summary['listening_ports_total'] ?? count($listeningPorts));
$publicPortsCount = (int)($summary['public_ports_count'] ?? 0);
$loopbackPortsCount = max(0, $portsTotal - $publicPortsCount);

$statusBadgeClass = match ($status) {
    'HARDENED' => 'badge-active',
    'CRITICAL EXPOSURE' => 'badge-suspended',
    default => 'badge-warning',
};

$scoreTextClass = match ($status) {
    'HARDENED' => 'text-success',
    'CRITICAL EXPOSURE' => 'text-danger',
    default => 'text-warning',
};

$checksByCat = [];
foreach ($checks as $chk) {
    $catKey = (string)($chk['category'] ?? 'other');
    $checksByCat[$catKey][] = $chk;
}

$tabLabels = [
    'php_runtime' => 'PHP Runtime',
    'web_server' => 'Web Server',
    'transport_tls' => 'TLS & Transport',
    'filesystem_perms' => 'Filesystem',
    'os_kernel' => 'OS & Kernel',
    'network_ports' => 'Network & Ports',
];

$lastScanTime = is_array($lastScan ?? null) ? (string)($lastScan['created_at'] ?? '') : '';
$lastScanHash = is_array($lastScan ?? null) ? (string)($lastScan['hash'] ?? '') : '';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // Host &amp; Server Security Dashboard</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-16x16.png">
    <link rel="apple-touch-icon" sizes="180x180" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/apple-touch-icon.png">
    <link rel="manifest" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/site.webmanifest">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/css/theme.css">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php
            $srvSubItems = [
                ['label' => 'All Checks', 'class' => 'tab-btn active', 'badge_text' => (string)$totalCount, 'attrs' => ['data-tab' => 'all']],
            ];
            foreach ($tabLabels as $catKey => $catShort) {
                $catScore = (int)($categories[$catKey]['score'] ?? 100);
                $srvSubItems[] = ['label' => $catShort, 'class' => 'tab-btn', 'badge_text' => $catScore . '%', 'attrs' => ['data-tab' => $catKey]];
            }
            $srvSubItems[] = ['label' => 'Remediation Queue', 'class' => 'tab-btn', 'badge_text' => (string)count($remediationQueue), 'attrs' => ['data-tab' => 'remediation']];
            $wsSubmenu = [
                'parent' => '/admin/server-security',
                'heading' => 'Audit Domains',
                'items' => $srvSubItems,
            ];
            include dirname(__DIR__) . '/partials/workspace_nav.php';
        ?>
        <div class="nx-admin-main">
            <div class="container">
                <header class="admin-header">
                    <div class="brand-area">
                        <span class="brand-badge">HOST POSTURE</span>
                        <div>
                            <h1 class="h4 mb-1">Host &amp; Server Security Dashboard</h1>
                            <span class="small text-muted">
                                Infrastructure Hardening // PHP Runtime, Nginx, TLS, Filesystem, Kernel Sysctls &amp; Socket Exposure
                            </span>
                        </div>
                    </div>

                    <div class="srv-sec-header-actions">
                        <span class="badge <?= $statusBadgeClass ?>"><?= htmlspecialchars($status, ENT_QUOTES, 'UTF-8') ?></span>
                        <form method="POST" action="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/server-security/" class="d-inline">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars((string)($csrfToken ?? ''), ENT_QUOTES, 'UTF-8') ?>">
                            <button type="submit" class="btn btn-primary btn-sm">Re-Scan &amp; Log Audit</button>
                        </form>
                        <a href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/server-security/?format=json" class="btn btn-secondary btn-sm" download="dreambox-server-security-audit.json">
                            Export JSON
                        </a>
                    </div>
                </header>

        <?php if (!empty($error)): ?>
            <div class="alert alert-error"><?= htmlspecialchars((string)$error, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>
        <?php if (!empty($success)): ?>
            <div class="alert alert-success"><?= htmlspecialchars((string)$success, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>

        <!-- Host Environment Telemetry Strip -->
        <section class="srv-sec-host-bar" aria-label="Host Environment Summary">
            <div class="srv-sec-host-item">
                <span class="srv-sec-host-label">Hostname</span>
                <strong class="srv-sec-host-val"><?= htmlspecialchars((string)($host['hostname'] ?? 'localhost'), ENT_QUOTES, 'UTF-8') ?></strong>
            </div>
            <div class="srv-sec-host-item">
                <span class="srv-sec-host-label">OS &amp; Kernel</span>
                <strong class="srv-sec-host-val"><?= htmlspecialchars((string)($host['os_name'] ?? 'Linux'), ENT_QUOTES, 'UTF-8') ?> (<?= htmlspecialchars((string)($host['kernel'] ?? ''), ENT_QUOTES, 'UTF-8') ?>)</strong>
            </div>
            <div class="srv-sec-host-item">
                <span class="srv-sec-host-label">PHP Runtime</span>
                <strong class="srv-sec-host-val">PHP <?= htmlspecialchars((string)($host['php_version'] ?? PHP_VERSION), ENT_QUOTES, 'UTF-8') ?> (<?= htmlspecialchars((string)($host['php_sapi'] ?? PHP_SAPI), ENT_QUOTES, 'UTF-8') ?>)</strong>
            </div>
            <div class="srv-sec-host-item">
                <span class="srv-sec-host-label">Process Identity</span>
                <strong class="srv-sec-host-val"><?= htmlspecialchars((string)($host['process_user'] ?? 'unknown'), ENT_QUOTES, 'UTF-8') ?> (UID <?= htmlspecialchars((string)($host['process_uid'] ?? '?'), ENT_QUOTES, 'UTF-8') ?>)</strong>
            </div>
            <div class="srv-sec-host-item">
                <span class="srv-sec-host-label">Web Server</span>
                <strong class="srv-sec-host-val"><?= htmlspecialchars((string)($host['web_server'] ?? 'Unknown'), ENT_QUOTES, 'UTF-8') ?></strong>
            </div>
            <div class="srv-sec-host-item">
                <span class="srv-sec-host-label">Uptime / Disk Free</span>
                <strong class="srv-sec-host-val"><?= htmlspecialchars((string)($host['uptime_human'] ?? 'N/A'), ENT_QUOTES, 'UTF-8') ?> • <?= htmlspecialchars((string)($host['disk_free_human'] ?? '0 B'), ENT_QUOTES, 'UTF-8') ?> free</strong>
            </div>
            <div class="srv-sec-host-item">
                <span class="srv-sec-host-label">App Environment</span>
                <strong class="srv-sec-host-val"><?= htmlspecialchars(strtoupper((string)($host['app_env'] ?? 'local')), ENT_QUOTES, 'UTF-8') ?></strong>
            </div>
            <div class="srv-sec-host-item">
                <span class="srv-sec-host-label">Audited At (UTC)</span>
                <strong class="srv-sec-host-val"><?= htmlspecialchars($auditedAt, ENT_QUOTES, 'UTF-8') ?></strong>
            </div>
        </section>

        <?php if ($lastScanTime !== ''): ?>
            <div class="srv-sec-audit-banner small text-muted">
                Last audited scan logged to cryptographic hash-chain at <strong><?= htmlspecialchars($lastScanTime, ENT_QUOTES, 'UTF-8') ?> UTC</strong>
                <?php if ($lastScanHash !== ''): ?>
                    • Block <code class="hash-code"><?= htmlspecialchars(substr($lastScanHash, 0, 16), ENT_QUOTES, 'UTF-8') ?>...</code>
                <?php endif; ?>
            </div>
        <?php endif; ?>

        <!-- 4 Executive Scorecards -->
        <div class="scorecard-grid">
            <div class="score-card">
                <div class="score-label">Server Security Score</div>
                <div class="score-value <?= $scoreTextClass ?> srv-sec-score-flex">
                    <span><?= $score ?>%</span>
                    <span class="srv-sec-grade-pill srv-sec-grade-<?= strtolower($grade) ?>">Grade <?= htmlspecialchars($grade, ENT_QUOTES, 'UTF-8') ?></span>
                </div>
                <div class="score-sub">Weighted across 6 server domains</div>
            </div>
            <div class="score-card">
                <div class="score-label">Hardening Checks Passed</div>
                <div class="score-value text-success"><?= $passedCount ?> / <?= $totalCount ?></div>
                <div class="score-sub"><?= $warnedCount ?> warnings • <?= $failedCount ?> failed</div>
            </div>
            <div class="score-card">
                <div class="score-label">Critical &amp; High Risks</div>
                <div class="score-value <?= ($critFailCount + $highFailCount) > 0 ? 'text-danger' : 'text-success' ?>"><?= $critFailCount + $highFailCount ?></div>
                <div class="score-sub"><?= $critFailCount ?> critical • <?= $highFailCount ?> high failures</div>
            </div>
            <div class="score-card">
                <div class="score-label">Listening TCP Sockets</div>
                <div class="score-value text-cyan"><?= $portsTotal ?></div>
                <div class="score-sub"><?= $publicPortsCount ?> wildcard/public • <?= $loopbackPortsCount ?> loopback</div>
            </div>
        </div>

        <!-- All Checks Pane -->
        <div id="pane-all" class="tab-pane active">
            <div class="srv-sec-filter-bar">
                <div class="srv-sec-status-pills" role="group" aria-label="Filter checks by status">
                    <button type="button" class="srv-sec-pill active" data-status-filter="all">All (<?= $totalCount ?>)</button>
                    <button type="button" class="srv-sec-pill" data-status-filter="fail">Failed (<?= $failedCount ?>)</button>
                    <button type="button" class="srv-sec-pill" data-status-filter="warn">Warnings (<?= $warnedCount ?>)</button>
                    <button type="button" class="srv-sec-pill" data-status-filter="pass">Passed (<?= $passedCount ?>)</button>
                </div>
                <div class="srv-sec-search-wrap">
                    <input type="search" id="srvSecSearchInput" class="form-control form-control-sm" placeholder="Filter checks by title, directive, or framework..." aria-label="Filter server security checks">
                </div>
            </div>

            <div class="table-card">
                <table id="srvSecAllTable">
                    <thead>
                        <tr>
                            <th>Severity</th>
                            <th>Security Check &amp; Standards</th>
                            <th>Observed vs Expected</th>
                            <th>Status</th>
                            <th>Diagnostics &amp; Remediation</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($checks as $chk): ?>
                            <?php
                                $sev = strtolower((string)($chk['severity'] ?? 'medium'));
                                $st = strtolower((string)($chk['status'] ?? 'warn'));
                                $fwStr = implode(' ', (array)($chk['frameworks'] ?? []));
                                $searchBlob = strtolower((string)$chk['title'] . ' ' . (string)$chk['id'] . ' ' . (string)$chk['actual'] . ' ' . (string)$chk['details'] . ' ' . $fwStr);
                            ?>
                            <tr class="srv-sec-check-row" data-status="<?= htmlspecialchars($st, ENT_QUOTES, 'UTF-8') ?>" data-search="<?= htmlspecialchars($searchBlob, ENT_QUOTES, 'UTF-8') ?>">
                                <td>
                                    <span class="badge srv-sec-sev-badge badge-sev-<?= htmlspecialchars($sev, ENT_QUOTES, 'UTF-8') ?>">
                                        <?= htmlspecialchars(strtoupper($sev), ENT_QUOTES, 'UTF-8') ?>
                                    </span>
                                </td>
                                <td>
                                    <div class="fw-semibold text-dark"><?= htmlspecialchars((string)$chk['title'], ENT_QUOTES, 'UTF-8') ?></div>
                                    <div class="srv-sec-tags-row">
                                        <span class="mandate-tag"><?= htmlspecialchars((string)($categories[$chk['category']]['label'] ?? $chk['category']), ENT_QUOTES, 'UTF-8') ?></span>
                                        <?php foreach ((array)($chk['frameworks'] ?? []) as $fw): ?>
                                            <span class="tag-pill"><?= htmlspecialchars((string)$fw, ENT_QUOTES, 'UTF-8') ?></span>
                                        <?php endforeach; ?>
                                    </div>
                                </td>
                                <td class="srv-sec-obs-cell">
                                    <div class="small"><strong>Observed:</strong> <code><?= htmlspecialchars((string)$chk['actual'], ENT_QUOTES, 'UTF-8') ?></code></div>
                                    <div class="small text-muted"><strong>Expected:</strong> <code><?= htmlspecialchars((string)$chk['expected'], ENT_QUOTES, 'UTF-8') ?></code></div>
                                </td>
                                <td>
                                    <?php if ($st === 'pass'): ?>
                                        <span class="badge badge-success">PASS</span>
                                    <?php elseif ($st === 'warn'): ?>
                                        <span class="badge badge-warning">WARN</span>
                                    <?php else: ?>
                                        <span class="badge badge-danger">FAIL</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <div class="small text-muted"><?= htmlspecialchars((string)$chk['details'], ENT_QUOTES, 'UTF-8') ?></div>
                                    <?php if ($st !== 'pass'): ?>
                                        <div class="srv-sec-remediation-hint">
                                            <strong>Fix:</strong> <?= htmlspecialchars((string)$chk['remediation'], ENT_QUOTES, 'UTF-8') ?>
                                        </div>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- Per-Category Panes -->
        <?php foreach ($tabLabels as $catKey => $catShort): ?>
            <?php
                $catInfo = $categories[$catKey] ?? ['label' => $catShort, 'description' => '', 'score' => 100, 'passed' => 0, 'total' => 0];
                $catChecks = $checksByCat[$catKey] ?? [];
            ?>
            <div id="pane-<?= htmlspecialchars($catKey, ENT_QUOTES, 'UTF-8') ?>" class="tab-pane">
                <div class="framework-summary">
                    <div class="framework-header">
                        <div>
                            <span class="framework-title"><?= htmlspecialchars((string)$catInfo['label'], ENT_QUOTES, 'UTF-8') ?></span>
                            <div class="small text-muted mt-1"><?= htmlspecialchars((string)$catInfo['description'], ENT_QUOTES, 'UTF-8') ?></div>
                        </div>
                        <span class="badge badge-cyan"><?= (int)($catInfo['score'] ?? 100) ?>% (<?= (int)($catInfo['passed'] ?? 0) ?>/<?= (int)($catInfo['total'] ?? 0) ?> Passed)</span>
                    </div>
                </div>

                <div class="table-card">
                    <table>
                        <thead>
                            <tr>
                                <th>Severity</th>
                                <th>Security Check &amp; Standards</th>
                                <th>Observed vs Expected</th>
                                <th>Status</th>
                                <th>Diagnostics &amp; Remediation</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($catChecks as $chk): ?>
                                <?php
                                    $sev = strtolower((string)($chk['severity'] ?? 'medium'));
                                    $st = strtolower((string)($chk['status'] ?? 'warn'));
                                ?>
                                <tr>
                                    <td>
                                        <span class="badge srv-sec-sev-badge badge-sev-<?= htmlspecialchars($sev, ENT_QUOTES, 'UTF-8') ?>">
                                            <?= htmlspecialchars(strtoupper($sev), ENT_QUOTES, 'UTF-8') ?>
                                        </span>
                                    </td>
                                    <td>
                                        <div class="fw-semibold text-dark"><?= htmlspecialchars((string)$chk['title'], ENT_QUOTES, 'UTF-8') ?></div>
                                        <div class="srv-sec-tags-row">
                                            <?php foreach ((array)($chk['frameworks'] ?? []) as $fw): ?>
                                                <span class="tag-pill"><?= htmlspecialchars((string)$fw, ENT_QUOTES, 'UTF-8') ?></span>
                                            <?php endforeach; ?>
                                        </div>
                                    </td>
                                    <td class="srv-sec-obs-cell">
                                        <div class="small"><strong>Observed:</strong> <code><?= htmlspecialchars((string)$chk['actual'], ENT_QUOTES, 'UTF-8') ?></code></div>
                                        <div class="small text-muted"><strong>Expected:</strong> <code><?= htmlspecialchars((string)$chk['expected'], ENT_QUOTES, 'UTF-8') ?></code></div>
                                    </td>
                                    <td>
                                        <?php if ($st === 'pass'): ?>
                                            <span class="badge badge-success">PASS</span>
                                        <?php elseif ($st === 'warn'): ?>
                                            <span class="badge badge-warning">WARN</span>
                                        <?php else: ?>
                                            <span class="badge badge-danger">FAIL</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <div class="small text-muted"><?= htmlspecialchars((string)$chk['details'], ENT_QUOTES, 'UTF-8') ?></div>
                                        <?php if ($st !== 'pass'): ?>
                                            <div class="srv-sec-remediation-hint">
                                                <strong>Fix:</strong> <?= htmlspecialchars((string)$chk['remediation'], ENT_QUOTES, 'UTF-8') ?>
                                            </div>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>

                <?php if ($catKey === 'network_ports'): ?>
                    <div class="section-header mt-4">
                        <div>
                            <h2 class="h5 mb-1">Active Listening TCP &amp; TCP6 Sockets (/proc/net)</h2>
                            <span class="small text-muted">Pure-PHP inspection of host listening sockets and interface exposure</span>
                        </div>
                    </div>
                    <div class="table-card">
                        <table>
                            <thead>
                                <tr>
                                    <th>Protocol</th>
                                    <th>Bind Address</th>
                                    <th>Port</th>
                                    <th>Exposure Scope</th>
                                    <th>Service</th>
                                    <th>Risk</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (empty($listeningPorts)): ?>
                                    <tr>
                                        <td colspan="6" class="text-muted small">
                                            No active TCP/TCP6 listening sockets detected in /proc/net/tcp or /proc/net/tcp6 from this process namespace.
                                        </td>
                                    </tr>
                                <?php else: ?>
                                    <?php foreach ($listeningPorts as $portInfo): ?>
                                        <?php
                                            $exposure = (string)($portInfo['exposure'] ?? 'loopback');
                                            $risk = (string)($portInfo['risk'] ?? 'ok');
                                        ?>
                                        <tr>
                                            <td><code><?= htmlspecialchars(strtoupper((string)$portInfo['protocol']), ENT_QUOTES, 'UTF-8') ?></code></td>
                                            <td><code><?= htmlspecialchars((string)$portInfo['address'], ENT_QUOTES, 'UTF-8') ?></code></td>
                                            <td><strong><?= (int)$portInfo['port'] ?></strong></td>
                                            <td>
                                                <?php if ($exposure === 'loopback'): ?>
                                                    <span class="badge badge-success">LOOPBACK</span>
                                                <?php elseif ($exposure === 'wildcard'): ?>
                                                    <span class="badge badge-warning">PUBLIC / WILDCARD</span>
                                                <?php else: ?>
                                                    <span class="badge badge-info">INTERFACE</span>
                                                <?php endif; ?>
                                            </td>
                                            <td class="text-dark"><?= htmlspecialchars((string)$portInfo['service_hint'], ENT_QUOTES, 'UTF-8') ?></td>
                                            <td>
                                                <?php if ($risk === 'high'): ?>
                                                    <span class="badge badge-danger">HIGH RISK</span>
                                                <?php elseif ($risk === 'review'): ?>
                                                    <span class="badge badge-warning">REVIEW</span>
                                                <?php else: ?>
                                                    <span class="badge badge-success">OK</span>
                                                <?php endif; ?>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>
        <?php endforeach; ?>

        <!-- Remediation Queue Pane -->
        <div id="pane-remediation" class="tab-pane">
            <div class="framework-summary">
                <div class="framework-header">
                    <div>
                        <span class="framework-title">Prioritized Server Remediation Queue</span>
                        <div class="small text-muted mt-1">Ordered by severity (Critical → High → Medium → Low) with concrete host hardening steps.</div>
                    </div>
                    <span class="badge <?= empty($remediationQueue) ? 'badge-success' : 'badge-warning' ?>">
                        <?= count($remediationQueue) ?> Action Item<?= count($remediationQueue) === 1 ? '' : 's' ?>
                    </span>
                </div>
            </div>

            <?php if (empty($remediationQueue)): ?>
                <div class="alert alert-success">
                    All server security checks passed with zero warnings or failures.
                </div>
            <?php else: ?>
                <div class="srv-sec-rem-list">
                    <?php foreach ($remediationQueue as $item): ?>
                        <?php
                            $sev = strtolower((string)($item['severity'] ?? 'medium'));
                            $st = strtolower((string)($item['status'] ?? 'warn'));
                        ?>
                        <article class="srv-sec-rem-card srv-sec-rem-<?= htmlspecialchars($st, ENT_QUOTES, 'UTF-8') ?>">
                            <div class="srv-sec-rem-top">
                                <div class="d-flex align-items-center gap-2 flex-wrap">
                                    <span class="badge srv-sec-sev-badge badge-sev-<?= htmlspecialchars($sev, ENT_QUOTES, 'UTF-8') ?>">
                                        <?= htmlspecialchars(strtoupper($sev), ENT_QUOTES, 'UTF-8') ?>
                                    </span>
                                    <span class="badge <?= $st === 'fail' ? 'badge-danger' : 'badge-warning' ?>">
                                        <?= htmlspecialchars(strtoupper($st), ENT_QUOTES, 'UTF-8') ?>
                                    </span>
                                    <strong class="text-dark"><?= htmlspecialchars((string)$item['title'], ENT_QUOTES, 'UTF-8') ?></strong>
                                </div>
                                <span class="mandate-tag"><?= htmlspecialchars((string)($categories[$item['category']]['label'] ?? $item['category']), ENT_QUOTES, 'UTF-8') ?></span>
                            </div>
                            <p class="small text-muted mb-2"><?= htmlspecialchars((string)$item['details'], ENT_QUOTES, 'UTF-8') ?></p>
                            <div class="srv-sec-rem-meta small">
                                <span><strong>Observed:</strong> <code><?= htmlspecialchars((string)$item['actual'], ENT_QUOTES, 'UTF-8') ?></code></span>
                                <span><strong>Expected:</strong> <code><?= htmlspecialchars((string)$item['expected'], ENT_QUOTES, 'UTF-8') ?></code></span>
                            </div>
                            <div class="srv-sec-rem-action">
                                <span class="small fw-semibold text-dark">Recommended Action:</span>
                                <code class="srv-sec-rem-cmd"><?= htmlspecialchars((string)$item['remediation'], ENT_QUOTES, 'UTF-8') ?></code>
                            </div>
                        </article>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </div>

        <!-- Raw JSON Audit Drawer -->
        <div class="mt-4 d-flex justify-content-between align-items-center flex-wrap gap-3">
            <div class="text-muted small">
                Machine-Readable Host Security Posture Feed (<code>/api/v1/admin/server-security</code>):
            </div>
            <div class="d-flex gap-2">
                <button type="button" id="btn-toggle-server-json" class="btn btn-secondary btn-sm">View Raw JSON Audit</button>
                <a href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/server-security/?format=json" class="btn btn-primary btn-sm" download="dreambox-server-security-audit.json">Download JSON Report</a>
            </div>
        </div>

        <div id="server-json-drawer" class="d-none mt-3">
            <pre class="json-preview"><?= htmlspecialchars(json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), ENT_QUOTES, 'UTF-8') ?></pre>
        </div>
            </div>
        </div>
    </div>

    <script nonce="<?= $nonceAttr ?>">
        document.addEventListener('DOMContentLoaded', function () {
            const tabButtons = document.querySelectorAll('.tab-btn');
            const tabPanes = document.querySelectorAll('.tab-pane');
            tabButtons.forEach(function (btn) {
                btn.addEventListener('click', function () {
                    const target = btn.getAttribute('data-tab');
                    tabButtons.forEach(function (b) { b.classList.remove('active'); });
                    tabPanes.forEach(function (p) { p.classList.remove('active'); });
                    btn.classList.add('active');
                    const pane = document.getElementById('pane-' + target);
                    if (pane) pane.classList.add('active');
                });
            });

            const initSrvTab = new URLSearchParams(window.location.search).get('tab');
            if (initSrvTab) {
                const targetBtn = document.querySelector('.tab-btn[data-tab="' + initSrvTab.replace(/[^a-z0-9_-]/gi, '') + '"]');
                if (targetBtn) targetBtn.click();
            }

            let activeStatus = 'all';
            const statusPills = document.querySelectorAll('.srv-sec-pill');
            const searchInput = document.getElementById('srvSecSearchInput');
            const rows = document.querySelectorAll('.srv-sec-check-row');

            function applyFilters() {
                const query = searchInput ? searchInput.value.trim().toLowerCase() : '';
                rows.forEach(function (row) {
                    const rowStatus = row.getAttribute('data-status') || '';
                    const rowSearch = row.getAttribute('data-search') || '';
                    const matchesStatus = activeStatus === 'all' || rowStatus === activeStatus;
                    const matchesText = query === '' || rowSearch.indexOf(query) !== -1;
                    row.style.display = (matchesStatus && matchesText) ? '' : 'none';
                });
            }

            statusPills.forEach(function (pill) {
                pill.addEventListener('click', function () {
                    activeStatus = pill.getAttribute('data-status-filter') || 'all';
                    statusPills.forEach(function (p) { p.classList.remove('active'); });
                    pill.classList.add('active');
                    applyFilters();
                });
            });

            if (searchInput) {
                searchInput.addEventListener('input', applyFilters);
            }

            const btnJson = document.getElementById('btn-toggle-server-json');
            const drawer = document.getElementById('server-json-drawer');
            if (btnJson && drawer) {
                btnJson.addEventListener('click', function () {
                    if (drawer.classList.contains('d-none')) {
                        drawer.classList.remove('d-none');
                        btnJson.textContent = 'Hide Raw JSON Audit';
                    } else {
                        drawer.classList.add('d-none');
                        btnJson.textContent = 'View Raw JSON Audit';
                    }
                });
            }
        });
    </script>
</body>
</html>
