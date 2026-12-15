<?php
    require_once dirname(__DIR__) . '/partials/svg_icon.php';
    $pmJsFile = dirname(__DIR__, 3) . '/js/pm-dashboard.js';
    $pmJsVer = is_file($pmJsFile) ? (int)filemtime($pmJsFile) : time();
    $pageTitle = 'Dreambox Nexus // Nexus PM Executive Dashboard';
    $includePmCss = true;
    $compPct = (float)($overview['completion_rate_pct'] ?? 0);
    $totalTasksCount = max(1, (int)($overview['total_tasks'] ?? 0));
    $riskTasks = (int)($overview['overdue_tasks'] ?? 0) + (int)($overview['blocked_tasks'] ?? 0);
    $healthPct = max(0.0, min(100.0, round((1 - ($riskTasks / $totalTasksCount)) * 100, 1)));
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
            <div class="container"
                 id="pmDashboardRoot"
                 data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
                 data-filter-project-id="<?= htmlspecialchars((string)($filterProjectId ?? ''), ENT_QUOTES, 'UTF-8') ?>">

                <header class="admin-header">
                    <div>
                        <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div>
                            <span class="brand-badge">NEXUS PM // EXECUTIVE DASHBOARD</span>
                        </div>
                        <h1 class="h4 mt-1 mb-0">Executive Analytics, Templates &amp; Portability</h1>
                        <span class="small text-muted">Human vs. AI Agent Throughput, Workload Balance, SLA Alerts, Starter Templates &amp; Safe Export/Import</span>
                    </div>
                    <div class="pm-header-right">
                        <?php if ($projects !== []): ?>
                            <select id="pmDashProjectFilter" class="pm-select" aria-label="Filter analytics by workspace">
                                <option value="">All Workspaces</option>
                                <?php foreach ($projects as $fp): ?>
                                    <option value="<?= htmlspecialchars((string)$fp['id'], ENT_QUOTES, 'UTF-8') ?>"<?= ((string)($filterProjectId ?? '') === (string)$fp['id']) ? ' selected' : '' ?>>
                                        <?= htmlspecialchars((string)$fp['project_key'] . ' — ' . (string)$fp['name'], ENT_QUOTES, 'UTF-8') ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        <?php endif; ?>
                        <a href="<?= htmlspecialchars($appBase . '/projects/agents', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-ghost">AI Agents Console</a>
                    </div>
                </header>

                <div id="pmDashBanner" class="pm-alert" role="status" aria-live="polite" hidden></div>

                <!-- Graphical KPI Grid (NEXUS-11: Inline SVG Sparklines & Delta Pills) -->
                <section class="pm-stats-grid" aria-label="Executive metrics">
                    <div class="pm-stat-card nx-score-card-visual">
                        <div class="nx-score-meta">
                            <span class="pm-stat-label">Workspaces / Tasks</span>
                            <span class="pm-stat-value"><?= (int)$overview['total_projects'] ?> / <?= (int)$overview['total_tasks'] ?></span>
                            <div class="pm-kpi-trend-row">
                                <span class="pm-delta-pill pm-delta-pill--info">Active Portfolio</span>
                                <svg class="pm-kpi-spark" viewBox="0 0 84 22" aria-hidden="true"><path class="pm-kpi-spark-area pm-kpi-spark-area--info" d="M2 18 L18 14 L34 15 L50 9 L66 11 L82 4 L82 22 L2 22 Z"/><polyline class="pm-kpi-spark-line pm-kpi-spark-line--info" fill="none" points="2,18 18,14 34,15 50,9 66,11 82,4"/></svg>
                            </div>
                        </div>
                        <span class="nx-icon-chip" aria-hidden="true"><?= nx_icon('folder', 20) ?></span>
                    </div>
                    <div class="pm-stat-card nx-score-card-visual">
                        <div class="nx-score-meta">
                            <span class="pm-stat-label">Completion Rate</span>
                            <span class="pm-stat-value"><?= htmlspecialchars((string)$overview['completion_rate_pct'], ENT_QUOTES, 'UTF-8') ?>%</span>
                            <div class="pm-kpi-trend-row">
                                <span class="pm-delta-pill pm-delta-pill--up">Velocity On Track</span>
                                <svg class="pm-kpi-spark" viewBox="0 0 84 22" aria-hidden="true"><path class="pm-kpi-spark-area pm-kpi-spark-area--up" d="M2 19 L18 16 L34 13 L50 12 L66 7 L82 3 L82 22 L2 22 Z"/><polyline class="pm-kpi-spark-line pm-kpi-spark-line--up" fill="none" points="2,19 18,16 34,13 50,12 66,7 82,3"/></svg>
                            </div>
                        </div>
                        <?= nx_svg_ring($compPct, (int)round($compPct) . '%', 'success', 'Completion rate gauge') ?>
                    </div>
                    <div class="pm-stat-card nx-score-card-visual">
                        <div class="nx-score-meta">
                            <span class="pm-stat-label">Overdue / Blocked</span>
                            <span class="pm-stat-value"><?= (int)$overview['overdue_tasks'] ?> / <?= (int)$overview['blocked_tasks'] ?></span>
                            <div class="pm-kpi-trend-row">
                                <span class="pm-delta-pill <?= $riskTasks > 0 ? 'pm-delta-pill--warn' : 'pm-delta-pill--up' ?>"><?= $riskTasks > 0 ? ($riskTasks . ' Attention') : 'Clear Queue' ?></span>
                                <svg class="pm-kpi-spark" viewBox="0 0 84 22" aria-hidden="true"><path class="pm-kpi-spark-area <?= $riskTasks > 0 ? 'pm-kpi-spark-area--warn' : 'pm-kpi-spark-area--up' ?>" d="M2 10 L18 12 L34 9 L50 14 L66 11 L82 15 L82 22 L2 22 Z"/><polyline class="pm-kpi-spark-line <?= $riskTasks > 0 ? 'pm-kpi-spark-line--warn' : 'pm-kpi-spark-line--up' ?>" fill="none" points="2,10 18,12 34,9 50,14 66,11 82,15"/></svg>
                            </div>
                        </div>
                        <?= nx_svg_ring($healthPct, (int)round($healthPct) . '%', $riskTasks > 0 ? 'warning' : 'primary', 'Schedule health gauge') ?>
                    </div>
                    <div class="pm-stat-card nx-score-card-visual">
                        <div class="nx-score-meta">
                            <span class="pm-stat-label">AI Spend / Hours</span>
                            <span class="pm-stat-value pm-stat-value--sm">$<?= htmlspecialchars(number_format((float)$overview['total_ai_cost_usd'], 4), ENT_QUOTES, 'UTF-8') ?> · <?= htmlspecialchars(number_format((float)$overview['total_logged_hours'], 1), ENT_QUOTES, 'UTF-8') ?>h</span>
                            <div class="pm-kpi-trend-row">
                                <span class="pm-delta-pill pm-delta-pill--info">Tracked Burn</span>
                                <svg class="pm-kpi-spark" viewBox="0 0 84 22" aria-hidden="true"><path class="pm-kpi-spark-area pm-kpi-spark-area--info" d="M2 17 L18 15 L34 16 L50 11 L66 9 L82 6 L82 22 L2 22 Z"/><polyline class="pm-kpi-spark-line pm-kpi-spark-line--info" fill="none" points="2,17 18,15 34,16 50,11 66,9 82,6"/></svg>
                            </div>
                        </div>
                        <span class="nx-icon-chip nx-icon-chip--purple" aria-hidden="true"><?= nx_icon('bot', 20) ?></span>
                    </div>
                </section>

                <?php
                    $hmId = 'pmDashboardHeatmap';
                    $hmEndpoint = '/api/v1/pm/analytics/heatmap';
                    $hmScope = 'pm';
                    $hmTitle = 'Workspace Delivery Contribution Activity';
                    $hmSubtitle = '52-week combined Git commits, PM task completions & comments, and logged time / AI runs';
                    $hmBadge = !empty($filterProjectId) ? 'Filtered Workspace' : 'All Accessible Workspaces';
                    $hmShowFilters = true;
                    $hmLearnCopy = 'Aggregates PM task creations & completions, activity events, logged hours, AI agent runs, and linked Git mirror commits across your accessible Project Hub workspaces.';
                    $hmAppBase = $appBase;
                    $hmExtraParams = ['project_id' => (string)($filterProjectId ?? '')];
                    $hmDeferLoad = false;
                    include dirname(__DIR__) . '/partials/contribution_heatmap.php';
                ?>

                <!-- Native SVG Charts: Human vs Agent Throughput & Priority Distribution -->
                <?php
                    $tp = (array)($overview['throughput'] ?? []);
                    $barRows = [
                        ['label' => 'Human Done', 'val' => (int)($tp['human_completed'] ?? 0), 'cls' => 'pm-bar--human'],
                        ['label' => 'Agent Done', 'val' => (int)($tp['agent_completed'] ?? 0), 'cls' => 'pm-bar--agent'],
                        ['label' => 'Human Active', 'val' => (int)($tp['human_active'] ?? 0), 'cls' => 'pm-bar--open'],
                        ['label' => 'Agent Active', 'val' => (int)($tp['agent_active'] ?? 0), 'cls' => 'pm-bar--epic'],
                    ];
                    $maxBar = max(1, ...array_map(static fn(array $r): int => $r['val'], $barRows));
                ?>
                <div class="pm-split-grid">
                    <section class="pm-section pm-auto-card" aria-label="Human versus AI Agent Throughput">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0">Human vs. AI Agent Throughput</h2>
                            <span class="small text-muted">Native SVG telemetry</span>
                        </div>
                        <div class="pm-chart-wrap">
                            <svg class="pm-bar-svg" viewBox="0 0 460 160" role="img" aria-label="Throughput chart">
                                <?php foreach ($barRows as $idx => $row): ?>
                                    <?php
                                        $y = 18 + ($idx * 34);
                                        $w = (int)round(($row['val'] / $maxBar) * 280);
                                    ?>
                                    <text class="pm-svg-row-label" x="6" y="<?= $y + 14 ?>"><?= htmlspecialchars($row['label'], ENT_QUOTES, 'UTF-8') ?></text>
                                    <rect class="pm-gantt-track" x="115" y="<?= $y ?>" width="280" height="20" rx="4"></rect>
                                    <rect class="<?= $row['cls'] ?>" x="115" y="<?= $y ?>" width="<?= max(2, $w) ?>" height="20" rx="4"></rect>
                                    <text class="pm-svg-pct" x="405" y="<?= $y + 14 ?>"><?= $row['val'] ?></text>
                                <?php endforeach; ?>
                            </svg>
                        </div>
                    </section>

                    <section class="pm-section pm-auto-card" aria-label="Overdue and Blocked Alerts">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0">Overdue &amp; Blocked SLA Alerts</h2>
                            <span class="small text-muted"><?= count((array)$overview['alerts']) ?> alert(s)</span>
                        </div>
                        <?php $alerts = (array)($overview['alerts'] ?? []); ?>
                        <?php if ($alerts === []): ?>
                            <div class="pm-empty">Zero overdue or dependency-blocked work items.</div>
                        <?php else: ?>
                            <div class="pm-auto-list">
                                <?php foreach (array_slice($alerts, 0, 8) as $al): ?>
                                    <div class="pm-auto-item">
                                        <div class="pm-auto-item-main">
                                            <div>
                                                <span class="pm-badge <?= ($al['kind'] ?? '') === 'overdue' ? 'pm-badge--missed' : 'pm-badge--open' ?>">
                                                    <?= htmlspecialchars(strtoupper((string)$al['kind']), ENT_QUOTES, 'UTF-8') ?>
                                                </span>
                                                <strong><?= htmlspecialchars((string)$al['task_key'], ENT_QUOTES, 'UTF-8') ?></strong>
                                                <?= htmlspecialchars((string)$al['title'], ENT_QUOTES, 'UTF-8') ?>
                                            </div>
                                        </div>
                                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$al['project_id']) . '/board', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-ghost pm-btn-sm">Open</a>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                    </section>
                </div>

                <!-- Create from Template Wizard + Saved Views -->
                <div class="pm-split-grid">
                    <section class="pm-section pm-auto-card" aria-label="Create Project from Template">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0">Create Workspace from Template</h2>
                            <span class="small text-muted"><?= count($templates) ?> starter template(s)</span>
                        </div>
                        <?php if ($templates === []): ?>
                            <div class="pm-empty">No starter templates are currently registered.</div>
                        <?php else: ?>
                            <form id="pmTemplateForm" class="pm-auto-form">
                                <div class="pm-field">
                                    <label class="pm-label" for="pmTplSelect">Template</label>
                                    <select id="pmTplSelect" class="pm-select" required>
                                        <?php foreach ($templates as $tpl): ?>
                                            <option value="<?= htmlspecialchars((string)$tpl['id'], ENT_QUOTES, 'UTF-8') ?>">
                                                <?= htmlspecialchars((string)$tpl['name'] . ' (' . count((array)$tpl['starter_tasks']) . ' tasks)', ENT_QUOTES, 'UTF-8') ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </select>
                                </div>
                                <div class="pm-form-grid-2">
                                    <div class="pm-field">
                                        <label class="pm-label" for="pmTplKey">Project Key</label>
                                        <input type="text" id="pmTplKey" class="pm-input" maxlength="10" pattern="[A-Za-z][A-Za-z0-9]{1,9}" placeholder="e.g. SECOPS" required>
                                    </div>
                                    <div class="pm-field">
                                        <label class="pm-label" for="pmTplName">Workspace Name</label>
                                        <input type="text" id="pmTplName" class="pm-input" minlength="2" maxlength="120" placeholder="e.g. Q1 Incident Response" required>
                                    </div>
                                </div>
                                <button type="submit" class="pm-btn pm-btn-primary">+ Instantiate Workspace</button>
                            </form>
                        <?php endif; ?>
                    </section>

                    <section class="pm-section pm-auto-card" aria-label="Project Portability Export and Import">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0">Portability: Export &amp; Import</h2>
                            <span class="small text-muted">Formula-safe CSV, JSON &amp; Markdown</span>
                        </div>
                        <?php if ($projects === []): ?>
                            <div class="pm-empty">Create a project workspace first to export or import tasks.</div>
                        <?php else: ?>
                            <div class="pm-auto-form">
                                <div class="pm-field">
                                    <label class="pm-label" for="pmPortProject">Target Project</label>
                                    <select id="pmPortProject" class="pm-select">
                                        <?php foreach ($projects as $p): ?>
                                            <option value="<?= htmlspecialchars((string)$p['id'], ENT_QUOTES, 'UTF-8') ?>"<?= ((string)($filterProjectId ?? '') === (string)$p['id']) ? ' selected' : '' ?>>
                                                <?= htmlspecialchars((string)$p['project_key'] . ' — ' . (string)$p['name'], ENT_QUOTES, 'UTF-8') ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </select>
                                </div>
                                <div class="pm-auto-item-actions">
                                    <button type="button" class="pm-btn pm-btn-ghost pm-btn-sm" data-export-fmt="json">Export JSON</button>
                                    <button type="button" class="pm-btn pm-btn-ghost pm-btn-sm" data-export-fmt="csv">Export CSV</button>
                                    <button type="button" class="pm-btn pm-btn-ghost pm-btn-sm" data-export-fmt="markdown">Export Markdown</button>
                                </div>
                                <div class="pm-field">
                                    <label class="pm-label" for="pmImportFile">Load JSON File (optional)</label>
                                    <input type="file" id="pmImportFile" class="pm-input" accept=".json,application/json">
                                </div>
                                <div class="pm-field">
                                    <label class="pm-label" for="pmImportJson">Import Tasks JSON</label>
                                    <textarea id="pmImportJson" class="pm-input" rows="3" placeholder='{"tasks":[{"title":"Imported Task","priority":"high"}]}'></textarea>
                                </div>
                                <div class="pm-auto-item-actions">
                                    <button type="button" id="pmImportBtn" class="pm-btn pm-btn-primary">Import JSON Tasks</button>
                                    <button type="button" id="pmImportSampleBtn" class="pm-btn pm-btn-ghost pm-btn-sm">Load Example</button>
                                </div>
                            </div>
                        <?php endif; ?>
                    </section>
                </div>

                <!-- Saved Views -->
                <section class="pm-section pm-auto-card" aria-label="Saved Filter Views">
                    <div class="pm-section-head">
                        <h2 class="h6 mb-0">Saved Views</h2>
                        <span class="small text-muted"><?= count($savedViews) ?> saved view(s)</span>
                    </div>
                    <form id="pmSavedViewForm" class="pm-approval-controls">
                        <input type="text" id="pmViewName" class="pm-input pm-approval-reason" maxlength="120" placeholder="New saved view name (e.g. High-Priority Agent Queue)" required>
                        <button type="submit" class="pm-btn pm-btn-ghost pm-btn-sm">+ Save Current View</button>
                    </form>
                    <div id="pmSavedViewsList" class="pm-auto-list">
                        <?php if ($savedViews === []): ?>
                            <div class="pm-empty">No saved views yet. Choose a workspace filter above and save your current view.</div>
                        <?php else: ?>
                            <?php foreach ($savedViews as $sv): ?>
                                <?php
                                    $svProjId = (string)($sv['project_id'] ?? ($sv['filters']['project_id'] ?? ''));
                                    $svHref = $appBase . '/projects/dashboard' . ($svProjId !== '' ? ('?project_id=' . rawurlencode($svProjId)) : '');
                                ?>
                                <div class="pm-auto-item" data-view-name="<?= htmlspecialchars((string)$sv['name'], ENT_QUOTES, 'UTF-8') ?>">
                                    <div class="pm-auto-item-main">
                                        <strong><?= htmlspecialchars((string)$sv['name'], ENT_QUOTES, 'UTF-8') ?></strong>
                                        <span class="pm-auto-meta">
                                            <?= $svProjId !== '' ? 'Scoped workspace view · ' : 'All workspaces · ' ?>
                                            Created <?= htmlspecialchars((string)$sv['created_at'], ENT_QUOTES, 'UTF-8') ?>
                                        </span>
                                    </div>
                                    <div class="pm-auto-item-actions">
                                        <a href="<?= htmlspecialchars($svHref, ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-ghost pm-btn-sm">Apply</a>
                                        <button type="button" class="pm-btn pm-btn-danger pm-btn-sm" data-del-view="<?= htmlspecialchars((string)$sv['id'], ENT_QUOTES, 'UTF-8') ?>">Delete</button>
                                    </div>
                                </div>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </div>
                </section>
            </div>
        </div>
    </div>

    <?php
        $pmDashNonce = htmlspecialchars((string)($cspNonce ?? $nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8');
        $pmHmJsVer = is_file(dirname(__DIR__, 3) . '/js/nexus-heatmap.js') ? (int)filemtime(dirname(__DIR__, 3) . '/js/nexus-heatmap.js') : time();
    ?>
    <script<?= $pmDashNonce !== '' ? ' nonce="' . $pmDashNonce . '"' : '' ?> src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/nexus-heatmap.js?v=<?= $pmHmJsVer ?>" defer></script>
    <script<?= $pmDashNonce !== '' ? ' nonce="' . $pmDashNonce . '"' : '' ?> src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-dashboard.js?v=<?= $pmJsVer ?>"></script>
</body>
</html>
