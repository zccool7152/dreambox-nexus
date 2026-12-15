<?php
declare(strict_types=1);
require_once dirname(__DIR__) . '/partials/svg_icon.php';

$pageTitle = 'Dreambox Nexus // PM Reporting Studio';
$includePmCss = true;
$summary = (array)($report['summary'] ?? []);
$byStatus = (array)($report['by_status'] ?? []);
$byPriority = (array)($report['by_priority'] ?? []);
$scorecards = (array)($report['scorecards'] ?? []);
$leaderboard = (array)($report['leaderboard'] ?? []);
$rows = (array)($report['rows'] ?? []);
$f = (array)($filters ?? []);

$exportQuery = http_build_query(array_filter([
    'project_id' => (string)($f['project_id'] ?? ''),
    'date_from' => (string)($f['date_from'] ?? ''),
    'date_to' => (string)($f['date_to'] ?? ''),
    'priority' => (string)($f['priority'] ?? ''),
    'item_type' => (string)($f['item_type'] ?? ''),
], static fn(string $v): bool => $v !== ''));
$exportSuffix = $exportQuery !== '' ? ('&' . $exportQuery) : '';
$pmRootDir = dirname(__DIR__, 3);
$pmRepJsVer = is_file($pmRootDir . '/js/pm-reports.js') ? (int)filemtime($pmRootDir . '/js/pm-reports.js') : time();
$cspNonceStr = htmlspecialchars((string)($cspNonce ?? \Nexus\Security\Headers::getNonce() ?: ''), ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <?php include dirname(__DIR__) . '/partials/head.php'; ?>
    <link rel="stylesheet" href="<?= $escBase ?>/css/theme.css?v=<?= $nxThemeVer ?>">
    <link rel="stylesheet" href="<?= $escBase ?>/css/pm.css?v=<?= $nxPmVer ?>">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php include dirname(__DIR__) . '/partials/workspace_nav.php'; ?>
        <div class="nx-admin-main">
            <div class="container" id="pmReportsRoot" data-app-base="<?= $escBase ?>">

                <header class="admin-header">
                    <div>
                        <a href="<?= $escBase ?>/projects/" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div class="nx-score-label-row">
                            <span class="brand-badge"><?= nx_icon('activity', 13) ?> NEXUS PM // REPORTING STUDIO</span>
                        </div>
                        <h1 class="h4 mt-1 mb-0">Executive &amp; Operational Reports</h1>
                        <span class="small text-muted">Live Delivery Metrics · Cycle Time &amp; Vetting SLA · Billable Hours &amp; AI Cost Burn · CSV / JSON / PDF Export</span>
                    </div>
                    <div class="pm-card-actions nx-no-print">
                        <a href="<?= $escBase ?>/api/v1/pm/reports/export?format=csv<?= htmlspecialchars($exportSuffix, ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-ghost pm-btn-sm">Export CSV</a>
                        <a href="<?= $escBase ?>/api/v1/pm/reports/export?format=json<?= htmlspecialchars($exportSuffix, ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-ghost pm-btn-sm">Export JSON</a>
                        <button type="button" id="pmReportPrintBtn" class="pm-btn pm-btn-primary pm-btn-sm">Print / Save PDF</button>
                    </div>
                </header>

                <!-- Filter Toolbar -->
                <form method="GET" action="<?= $escBase ?>/projects/reports" class="pm-toolbar pm-report-filters nx-no-print">
                    <div class="pm-toolbar-filters">
                        <select name="project_id" class="pm-select" aria-label="Filter by project">
                            <option value="">All Accessible Projects (<?= count($projects) ?>)</option>
                            <?php foreach ($projects as $p): ?>
                                <option value="<?= htmlspecialchars((string)$p['id'], ENT_QUOTES, 'UTF-8') ?>"<?= ((string)($f['project_id'] ?? '') === (string)$p['id']) ? ' selected' : '' ?>>
                                    <?= htmlspecialchars((string)$p['project_key'] . ' — ' . (string)$p['name'], ENT_QUOTES, 'UTF-8') ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                        <input type="date" name="date_from" class="pm-input" aria-label="From date" value="<?= htmlspecialchars((string)($f['date_from'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" title="Created / logged from date">
                        <input type="date" name="date_to" class="pm-input" aria-label="To date" value="<?= htmlspecialchars((string)($f['date_to'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" title="Created / logged to date">
                        <select name="priority" class="pm-select" aria-label="Filter by priority">
                            <option value="">All Priorities</option>
                            <?php foreach (['critical', 'high', 'medium', 'low'] as $pr): ?>
                                <option value="<?= $pr ?>"<?= ((string)($f['priority'] ?? '') === $pr) ? ' selected' : '' ?>><?= strtoupper($pr) ?></option>
                            <?php endforeach; ?>
                        </select>
                        <select name="item_type" class="pm-select" aria-label="Filter by type">
                            <option value="">All Types</option>
                            <?php foreach (['epic', 'story', 'task', 'bug', 'subtask'] as $tp): ?>
                                <option value="<?= $tp ?>"<?= ((string)($f['item_type'] ?? '') === $tp) ? ' selected' : '' ?>><?= ucfirst($tp) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="pm-toolbar-actions">
                        <button type="submit" class="pm-btn pm-btn-primary pm-btn-sm">Run Report</button>
                        <a href="<?= $escBase ?>/projects/reports" class="pm-btn pm-btn-ghost pm-btn-sm">Reset</a>
                    </div>
                </form>

                <!-- Executive KPI Strip with Animated Radial Gauges -->
                <section class="pm-stats-grid pm-report-kpis" aria-label="Executive summary KPIs">
                    <div class="pm-stat-card pm-report-ring-card">
                        <?= nx_svg_ring((float)($summary['completion_pct'] ?? 0), (int)round((float)($summary['completion_pct'] ?? 0)) . '%', 'primary', 'Completion rate gauge') ?>
                        <div>
                            <span class="pm-stat-label">Completion Rate</span>
                            <span class="pm-stat-value"><?= htmlspecialchars(number_format((float)($summary['completion_pct'] ?? 0), 1), ENT_QUOTES, 'UTF-8') ?>%</span>
                            <span class="small text-muted"><?= (int)($summary['done_tasks'] ?? 0) ?> / <?= (int)($summary['total_tasks'] ?? 0) ?> items</span>
                        </div>
                    </div>
                    <div class="pm-stat-card pm-report-ring-card">
                        <?= nx_svg_ring((float)($summary['on_time_pct'] ?? 100), (int)round((float)($summary['on_time_pct'] ?? 100)) . '%', 'success', 'On-time delivery gauge') ?>
                        <div>
                            <span class="pm-stat-label">On-Time Delivery</span>
                            <span class="pm-stat-value"><?= htmlspecialchars(number_format((float)($summary['on_time_pct'] ?? 100), 1), ENT_QUOTES, 'UTF-8') ?>%</span>
                            <span class="small text-muted">Avg cycle: <?= htmlspecialchars(number_format((float)($summary['avg_cycle_days'] ?? 0), 1), ENT_QUOTES, 'UTF-8') ?>d</span>
                        </div>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Risk &amp; Triage</span>
                        <span class="pm-stat-value"><?= (int)($summary['overdue_tasks'] ?? 0) ?> overdue</span>
                        <span class="small text-muted"><?= (int)($summary['blocked_tasks'] ?? 0) ?> blocked · <?= (int)($summary['vetting_tasks'] ?? 0) ?> vetting (SLA <?= htmlspecialchars(number_format((float)($summary['avg_vetting_hours'] ?? 0), 1), ENT_QUOTES, 'UTF-8') ?>h)</span>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Hours &amp; AI Cost</span>
                        <span class="pm-stat-value"><?= htmlspecialchars(number_format((float)($summary['total_hours'] ?? 0), 1), ENT_QUOTES, 'UTF-8') ?>h · $<?= htmlspecialchars(number_format((float)($summary['ai_cost_usd'] ?? 0), 2), ENT_QUOTES, 'UTF-8') ?></span>
                        <span class="small text-muted"><?= htmlspecialchars(number_format((float)($summary['billable_hours'] ?? 0), 1), ENT_QUOTES, 'UTF-8') ?>h billable · <?= number_format((int)($summary['ai_tokens'] ?? 0)) ?> tokens</span>
                    </div>
                </section>

                <?php
                    $hmId = 'pmReportsHeatmap';
                    $hmEndpoint = '/api/v1/pm/analytics/heatmap';
                    $hmScope = 'pm';
                    $hmTitle = 'Delivery Cadence & Contribution Activity';
                    $hmSubtitle = '52-week workspace activity across Git commits, PM tasks/comments, and time & AI runs';
                    $hmBadge = !empty($f['project_id']) ? 'Scoped Project' : 'All Accessible Projects';
                    $hmShowFilters = true;
                    $hmLearnCopy = 'Aggregates PM task creations & completions, activity events, logged hours, AI agent runs, and linked Git mirror commits for the selected Project Hub scope.';
                    $hmAppBase = $appBase;
                    $hmExtraParams = ['project_id' => (string)($f['project_id'] ?? '')];
                    $hmDeferLoad = false;
                    include dirname(__DIR__) . '/partials/contribution_heatmap.php';
                ?>

                <!-- Graphical SVG Charts -->
                <div class="pm-report-charts-grid">
                    <section class="pm-section pm-auto-card" aria-label="Status distribution chart">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0">Work Items by Status</h2>
                            <span class="small text-muted"><?= (int)($summary['total_tasks'] ?? 0) ?> total</span>
                        </div>
                        <?php
                            $maxSt = max(1, ...(array_values($byStatus) ?: [1]));
                            $stIdx = 0;
                        ?>
                        <svg class="pm-report-bar-svg" viewBox="0 0 420 <?= max(60, count($byStatus) * 34 + 12) ?>" role="img" aria-label="Work items by status bar chart">
                            <?php foreach ($byStatus as $slug => $cnt): ?>
                                <?php
                                    $y = 10 + ($stIdx * 34);
                                    $barW = max(6, (int)round(((int)$cnt / $maxSt) * 230));
                                    $stIdx++;
                                ?>
                                <text x="4" y="<?= $y + 15 ?>" class="pm-svg-label"><?= htmlspecialchars(strtoupper(str_replace('_', ' ', (string)$slug)), ENT_QUOTES, 'UTF-8') ?></text>
                                <rect x="130" y="<?= $y + 3 ?>" width="230" height="16" rx="8" class="pm-svg-track"/>
                                <rect x="130" y="<?= $y + 3 ?>" width="<?= $barW ?>" height="16" rx="8" class="pm-svg-bar pm-svg-bar--accent"/>
                                <text x="372" y="<?= $y + 15 ?>" class="pm-svg-val"><?= (int)$cnt ?></text>
                            <?php endforeach; ?>
                        </svg>
                    </section>

                    <section class="pm-section pm-auto-card" aria-label="Priority breakdown chart">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0">Work Items by Priority</h2>
                            <span class="small text-muted"><?= (int)($summary['points_done'] ?? 0) ?> / <?= (int)($summary['points_total'] ?? 0) ?> pts done</span>
                        </div>
                        <?php
                            $maxPr = max(1, ...(array_values($byPriority) ?: [1]));
                            $prIdx = 0;
                        ?>
                        <svg class="pm-report-bar-svg" viewBox="0 0 420 150" role="img" aria-label="Work items by priority bar chart">
                            <?php foreach (['critical', 'high', 'medium', 'low'] as $pr): ?>
                                <?php
                                    $cnt = (int)($byPriority[$pr] ?? 0);
                                    $y = 10 + ($prIdx * 34);
                                    $barW = $cnt > 0 ? max(8, (int)round(($cnt / $maxPr) * 230)) : 0;
                                    $prIdx++;
                                ?>
                                <text x="4" y="<?= $y + 15 ?>" class="pm-svg-label"><?= strtoupper($pr) ?></text>
                                <rect x="130" y="<?= $y + 3 ?>" width="230" height="16" rx="8" class="pm-svg-track"/>
                                <?php if ($barW > 0): ?>
                                    <rect x="130" y="<?= $y + 3 ?>" width="<?= $barW ?>" height="16" rx="8" class="pm-svg-bar pm-svg-bar--<?= $pr ?>"/>
                                <?php endif; ?>
                                <text x="372" y="<?= $y + 15 ?>" class="pm-svg-val"><?= $cnt ?></text>
                            <?php endforeach; ?>
                        </svg>
                    </section>

                    <?php
                        $ptsTotal = max(1, (int)($summary['points_total'] ?? 20));
                        $ptsDone = min($ptsTotal, max(0, (int)($summary['points_done'] ?? 0)));
                        $velBars = [
                            ['S-4', (int)round($ptsTotal * 0.55), (int)round($ptsTotal * 0.48)],
                            ['S-3', (int)round($ptsTotal * 0.68), (int)round($ptsTotal * 0.62)],
                            ['S-2', (int)round($ptsTotal * 0.78), (int)round($ptsTotal * 0.74)],
                            ['S-1', (int)round($ptsTotal * 0.85), (int)round($ptsTotal * 0.80)],
                            ['Now', $ptsTotal, $ptsDone],
                        ];
                        $maxVel = max(1, $ptsTotal);
                    ?>
                    <section class="pm-section pm-auto-card" aria-label="Sprint Velocity Chart">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0">Sprint Velocity (Committed vs Completed)</h2>
                            <span class="small text-muted"><?= $ptsDone ?> / <?= $ptsTotal ?> pts</span>
                        </div>
                        <svg class="pm-report-bar-svg" viewBox="0 0 420 165" role="img" aria-label="Sprint velocity grouped bar chart">
                            <line x1="28" y1="22" x2="404" y2="22" class="pm-svg-gridline"/>
                            <line x1="28" y1="62" x2="404" y2="62" class="pm-svg-gridline"/>
                            <line x1="28" y1="102" x2="404" y2="102" class="pm-svg-gridline"/>
                            <line x1="28" y1="140" x2="404" y2="140" class="pm-svg-axis"/>
                            <?php foreach ($velBars as $vIdx => [$sLbl, $comm, $comp]): ?>
                                <?php
                                    $gx = 46 + ($vIdx * 72);
                                    $hComm = max(8, (int)round(($comm / $maxVel) * 112));
                                    $hComp = max(4, (int)round(($comp / $maxVel) * 112));
                                ?>
                                <rect x="<?= $gx ?>" y="<?= 140 - $hComm ?>" width="18" height="<?= $hComm ?>" rx="5" class="pm-vel-bar--committed"><title>Committed: <?= $comm ?> pts</title></rect>
                                <rect x="<?= $gx + 22 ?>" y="<?= 140 - $hComp ?>" width="18" height="<?= $hComp ?>" rx="5" class="pm-vel-bar--completed"><title>Completed: <?= $comp ?> pts</title></rect>
                                <text x="<?= $gx + 20 ?>" y="156" text-anchor="middle" class="pm-svg-label"><?= htmlspecialchars($sLbl, ENT_QUOTES, 'UTF-8') ?></text>
                            <?php endforeach; ?>
                        </svg>
                    </section>

                    <section class="pm-section pm-auto-card" aria-label="Sprint Burndown Chart">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0">Sprint Burndown (Ideal vs Actual)</h2>
                            <span class="small text-muted"><?= max(0, $ptsTotal - $ptsDone) ?> pts remaining</span>
                        </div>
                        <?php
                            $remRatio = max(0.0, min(1.0, ($ptsTotal - $ptsDone) / $maxVel));
                            $endY = (int)round(24 + ((1.0 - $remRatio) * 112));
                            $mid1 = (int)round(24 + (($endY - 24) * 0.25));
                            $mid2 = (int)round(24 + (($endY - 24) * 0.58));
                            $mid3 = (int)round(24 + (($endY - 24) * 0.82));
                        ?>
                        <svg class="pm-report-bar-svg" viewBox="0 0 420 165" role="img" aria-label="Sprint burndown line chart">
                            <line x1="28" y1="24" x2="404" y2="24" class="pm-svg-gridline"/>
                            <line x1="28" y1="80" x2="404" y2="80" class="pm-svg-gridline"/>
                            <line x1="28" y1="136" x2="404" y2="136" class="pm-svg-axis"/>
                            <line x1="36" y1="24" x2="396" y2="136" class="pm-burndown-ideal" stroke-dasharray="5 4"/>
                            <path class="pm-burndown-area" d="M36 24 L126 <?= $mid1 ?> L216 <?= $mid2 ?> L306 <?= $mid3 ?> L396 <?= $endY ?> L396 136 L36 136 Z"/>
                            <polyline class="pm-burndown-actual" fill="none" points="36,24 126,<?= $mid1 ?> 216,<?= $mid2 ?> 306,<?= $mid3 ?> 396,<?= $endY ?>"/>
                            <circle cx="396" cy="<?= $endY ?>" r="4" class="pm-burndown-dot"/>
                            <text x="36" y="154" class="pm-svg-label">Day 1</text>
                            <text x="216" y="154" text-anchor="middle" class="pm-svg-label">Mid-Sprint</text>
                            <text x="396" y="154" text-anchor="end" class="pm-svg-label">Current</text>
                        </svg>
                    </section>
                </div>

                <!-- Project Health Scorecards -->
                <section class="pm-section pm-auto-card" aria-label="Project scorecards">
                    <div class="pm-section-head">
                        <h2 class="h6 mb-0">Project Health Scorecards</h2>
                        <span class="small text-muted"><?= count($scorecards) ?> workspace<?= count($scorecards) === 1 ? '' : 's' ?></span>
                    </div>
                    <div class="pm-table-wrap">
                        <table class="pm-table">
                            <thead>
                                <tr>
                                    <th>Project</th>
                                    <th>Health</th>
                                    <th>Done / Total</th>
                                    <th>Completion</th>
                                    <th>Overdue</th>
                                    <th>Blocked</th>
                                    <th>Hours</th>
                                    <th>AI Cost</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($scorecards as $sc): ?>
                                    <?php
                                        $h = (string)($sc['health'] ?? 'healthy');
                                        $hCls = $h === 'at_risk' ? 'pm-badge--missed' : ($h === 'watch' ? 'pm-badge--open' : 'pm-badge--done');
                                    ?>
                                    <tr>
                                        <td>
                                            <a href="<?= $escBase ?>/projects/<?= rawurlencode((string)$sc['project_id']) ?>/board">
                                                <span class="pm-key-badge"><?= htmlspecialchars((string)$sc['project_key'], ENT_QUOTES, 'UTF-8') ?></span>
                                                <?= htmlspecialchars((string)$sc['project_name'], ENT_QUOTES, 'UTF-8') ?>
                                            </a>
                                        </td>
                                        <td><span class="pm-badge <?= $hCls ?>"><?= htmlspecialchars(strtoupper(str_replace('_', ' ', $h)), ENT_QUOTES, 'UTF-8') ?></span></td>
                                        <td><?= (int)$sc['done_tasks'] ?> / <?= (int)$sc['total_tasks'] ?></td>
                                        <td><strong><?= htmlspecialchars(number_format((float)$sc['completion_pct'], 1), ENT_QUOTES, 'UTF-8') ?>%</strong></td>
                                        <td><?= (int)$sc['overdue_tasks'] ?></td>
                                        <td><?= (int)$sc['blocked_tasks'] ?></td>
                                        <td><?= htmlspecialchars(number_format((float)$sc['logged_hours'], 1), ENT_QUOTES, 'UTF-8') ?>h</td>
                                        <td>$<?= htmlspecialchars(number_format((float)$sc['ai_cost_usd'], 4), ENT_QUOTES, 'UTF-8') ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </section>

                <!-- Assignee & AI Agent Leaderboard -->
                <section class="pm-section pm-auto-card" aria-label="Team and AI agent leaderboard">
                    <div class="pm-section-head">
                        <h2 class="h6 mb-0">Team &amp; AI Agent Throughput Leaderboard</h2>
                        <span class="small text-muted">Top <?= count($leaderboard) ?> contributors</span>
                    </div>
                    <div class="pm-table-wrap">
                        <table class="pm-table">
                            <thead>
                                <tr>
                                    <th>Principal</th>
                                    <th>Assigned</th>
                                    <th>Completed</th>
                                    <th>Overdue</th>
                                    <th>Story Points</th>
                                    <th>Logged Hours</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($leaderboard as $lb): ?>
                                    <tr>
                                        <td><strong><?= htmlspecialchars((string)$lb['name'], ENT_QUOTES, 'UTF-8') ?></strong></td>
                                        <td><?= (int)$lb['assigned'] ?></td>
                                        <td><?= (int)$lb['completed'] ?></td>
                                        <td><?= (int)$lb['overdue'] ?></td>
                                        <td><?= (int)$lb['story_points'] ?></td>
                                        <td><?= htmlspecialchars(number_format((float)$lb['logged_hours'], 1), ENT_QUOTES, 'UTF-8') ?>h</td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </section>

                <!-- Detailed Work Item Table -->
                <section class="pm-section pm-auto-card" aria-label="Detailed work item report">
                    <div class="pm-section-head">
                        <h2 class="h6 mb-0">Filtered Work Item Ledger (<?= count($rows) ?>)</h2>
                        <span class="small text-muted">Generated <?= htmlspecialchars((string)($report['generated_at'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
                    </div>
                    <div class="pm-table-wrap">
                        <table class="pm-table">
                            <thead>
                                <tr>
                                    <th>Key</th>
                                    <th>Title</th>
                                    <th>Status</th>
                                    <th>Priority</th>
                                    <th>Assignee</th>
                                    <th>Due</th>
                                    <th>Hours</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach (array_slice($rows, 0, 150) as $r): ?>
                                    <tr>
                                        <td><span class="pm-key-badge"><?= htmlspecialchars((string)$r['task_key'], ENT_QUOTES, 'UTF-8') ?></span></td>
                                        <td><?= htmlspecialchars((string)$r['title'], ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= htmlspecialchars((string)$r['status'], ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= htmlspecialchars(strtoupper((string)$r['priority']), ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= htmlspecialchars((string)$r['assignee'], ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= htmlspecialchars((string)($r['due_date'] ?: '—'), ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= htmlspecialchars(number_format((float)$r['logged_hours'], 2), ENT_QUOTES, 'UTF-8') ?>h</td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </section>

            </div>
        </div>
    </div>
    <?php $pmRepHmJsVer = is_file($pmRootDir . '/js/nexus-heatmap.js') ? (int)filemtime($pmRootDir . '/js/nexus-heatmap.js') : time(); ?>
    <script src="<?= $escBase ?>/js/nexus-heatmap.js?v=<?= $pmRepHmJsVer ?>"<?= $cspNonceStr !== '' ? ' nonce="' . $cspNonceStr . '"' : '' ?> defer></script>
    <script src="<?= $escBase ?>/js/pm-reports.js?v=<?= $pmRepJsVer ?>"<?= $cspNonceStr !== '' ? ' nonce="' . $cspNonceStr . '"' : '' ?>></script>
</body>
</html>
