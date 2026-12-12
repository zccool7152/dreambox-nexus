<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // Multi-Project Portfolio &amp; Variance Reports</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <?php
        $pmRootDir = dirname(__DIR__, 3);
        $pmCssVer = is_file($pmRootDir . '/css/pm.css') ? (int)filemtime($pmRootDir . '/css/pm.css') : time();
        $pmChartsJsVer = is_file($pmRootDir . '/js/pm-portfolio-charts.js') ? (int)filemtime($pmRootDir . '/js/pm-portfolio-charts.js') : time();
        $tot = (array)($portfolio['totals'] ?? []);
        $projRows = (array)($portfolio['projects'] ?? []);
        $nonceAttr = htmlspecialchars((string)($cspNonce ?? ''), ENT_QUOTES, 'UTF-8');
    ?>
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/css/theme.css">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/css/pm.css?v=<?= $pmCssVer ?>">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php include dirname(__DIR__) . '/partials/workspace_nav.php'; ?>
        <div class="nx-admin-main">
            <div class="container" id="pmPortfolioRoot" data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>" data-csrf="<?= htmlspecialchars((string)($csrfToken ?? ''), ENT_QUOTES, 'UTF-8') ?>">
                <header class="admin-header">
                    <div>
                        <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div>
                            <span class="brand-badge">NEXUS PM // PORTFOLIO &amp; REPORTS</span>
                        </div>
                        <h1 class="h4 mt-1 mb-0">Portfolio Health, Budget Variance &amp; Executive Reports</h1>
                        <span class="small text-muted">Live RAG Status, Master Cross-Project Gantt, SaaS Unit Economics, Native SVG Analytics &amp; No-Code Automations</span>
                    </div>
                    <div class="pm-toolbar-actions">
                        <a href="<?= htmlspecialchars($appBase . '/api/v1/pm/portfolio/report?type=status&format=csv', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-secondary">Status Report (CSV)</a>
                        <a href="<?= htmlspecialchars($appBase . '/api/v1/pm/portfolio/report?type=variance&format=csv', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-secondary">Variance Report (CSV)</a>
                        <a href="<?= htmlspecialchars($appBase . '/api/v1/pm/portfolio/report?type=workload&format=csv', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-primary">Workload Report (CSV)</a>
                    </div>
                </header>

                <?php
                    $pfProjCount = max(0, (int)($tot['projects'] ?? 0));
                    $pfGreen = (int)($tot['green'] ?? 0);
                    $pfAmber = (int)($tot['amber'] ?? 0);
                    $pfRed = (int)($tot['red'] ?? 0);
                    $pfTasksDone = (int)($tot['tasks_done'] ?? 0);
                    $pfTasksTotal = (int)($tot['tasks_total'] ?? 0);
                    $pfTasksPct = $pfTasksTotal > 0 ? (int)round(($pfTasksDone / $pfTasksTotal) * 100) : 0;
                    $pfBudget = (float)($tot['budget_usd'] ?? 0.0);
                    $pfSpend = (float)($tot['actual_cost_usd'] ?? 0.0);
                    $pfBurnPct = $pfBudget > 0 ? min(100, (int)round(($pfSpend / $pfBudget) * 100)) : 0;
                    $pfActHrs = (float)($tot['actual_hours'] ?? 0.0);
                    $pfPlanHrs = (float)($tot['planned_hours'] ?? 0.0);
                    $pfHrsPct = $pfPlanHrs > 0 ? min(100, (int)round(($pfActHrs / $pfPlanHrs) * 100)) : 0;

                    $kpiCirc = 138.23; // 2 * pi * 22
                    $healthGreenArc = $pfProjCount > 0 ? round(($pfGreen / $pfProjCount) * $kpiCirc, 2) : 0;
                    $tasksOffset = round($kpiCirc * (1 - ($pfTasksPct / 100)), 2);
                    $burnBarW = round(($pfBurnPct / 100) * 180, 1);
                    $hrsBarW = round(($pfHrsPct / 100) * 180, 1);
                ?>
                <section class="pm-stats pm-stats-grid" aria-label="Portfolio KPIs">
                    <div class="pm-stat-card pm-kpi-visual pm-kpi-accent--green">
                        <div class="pm-kpi-main">
                            <span class="pm-stat-label">Active Projects</span>
                            <span class="pm-stat-value"><?= $pfProjCount ?></span>
                            <div class="pm-kpi-pills">
                                <span class="pm-rag-pill pm-rag-pill--green"><?= $pfGreen ?> On Track</span>
                                <?php if ($pfAmber > 0): ?><span class="pm-rag-pill pm-rag-pill--amber"><?= $pfAmber ?> At Risk</span><?php endif; ?>
                                <?php if ($pfRed > 0): ?><span class="pm-rag-pill pm-rag-pill--red"><?= $pfRed ?> Critical</span><?php endif; ?>
                            </div>
                        </div>
                        <svg class="pm-kpi-ring" viewBox="0 0 56 56" role="img" aria-label="Project health ring">
                            <circle class="pm-ring-track" cx="28" cy="28" r="22" fill="none" stroke-width="5"></circle>
                            <circle class="pm-kpi-ring-green" cx="28" cy="28" r="22" fill="none" stroke-width="5"
                                    stroke-linecap="round"
                                    stroke-dasharray="<?= $healthGreenArc ?> <?= $kpiCirc ?>"
                                    transform="rotate(-90 28 28)"></circle>
                            <text class="pm-kpi-ring-txt" x="28" y="31" text-anchor="middle"><?= $pfProjCount > 0 ? (int)round(($pfGreen / $pfProjCount) * 100) : 0 ?>%</text>
                        </svg>
                    </div>

                    <div class="pm-stat-card pm-kpi-visual pm-kpi-accent--blue">
                        <div class="pm-kpi-main">
                            <span class="pm-stat-label">Portfolio Tasks</span>
                            <span class="pm-stat-value"><?= $pfTasksDone ?> <span class="pm-stat-sub">/ <?= $pfTasksTotal ?></span></span>
                            <span class="small text-muted"><?= (int)($tot['overdue_total'] ?? 0) ?> overdue item(s)</span>
                        </div>
                        <svg class="pm-kpi-ring" viewBox="0 0 56 56" role="img" aria-label="Task completion ring">
                            <circle class="pm-ring-track" cx="28" cy="28" r="22" fill="none" stroke-width="5"></circle>
                            <circle class="pm-ring-fill" cx="28" cy="28" r="22" fill="none" stroke-width="5"
                                    stroke-linecap="round"
                                    stroke-dasharray="<?= $kpiCirc ?>"
                                    stroke-dashoffset="<?= $tasksOffset ?>"
                                    transform="rotate(-90 28 28)"></circle>
                            <text class="pm-kpi-ring-txt" x="28" y="31" text-anchor="middle"><?= $pfTasksPct ?>%</text>
                        </svg>
                    </div>

                    <div class="pm-stat-card pm-kpi-visual pm-kpi-accent--purple">
                        <div class="pm-kpi-main pm-kpi-main--full">
                            <div class="pm-kpi-top-row">
                                <span class="pm-stat-label">Portfolio Budget</span>
                                <span class="pm-rag-pill pm-rag-pill--green"><?= $pfBurnPct ?>% Burn</span>
                            </div>
                            <span class="pm-stat-value">$<?= number_format($pfBudget, 2) ?></span>
                            <svg class="pm-kpi-meter" viewBox="0 0 180 8" preserveAspectRatio="none" role="img" aria-label="Budget utilization bar">
                                <rect class="pm-seg-track" x="0" y="0" width="180" height="8" rx="4"></rect>
                                <?php if ($burnBarW > 0): ?>
                                    <rect class="pm-seg-review" x="0" y="0" width="<?= $burnBarW ?>" height="8" rx="4"></rect>
                                <?php endif; ?>
                            </svg>
                            <span class="small text-muted">Spent: $<?= number_format($pfSpend, 2) ?> • Left: $<?= number_format(max(0, $pfBudget - $pfSpend), 2) ?></span>
                        </div>
                    </div>

                    <div class="pm-stat-card pm-kpi-visual pm-kpi-accent--amber">
                        <div class="pm-kpi-main pm-kpi-main--full">
                            <div class="pm-kpi-top-row">
                                <span class="pm-stat-label">Planned vs Actual Hrs</span>
                                <span class="pm-rag-pill"><?= $pfHrsPct ?>% Logged</span>
                            </div>
                            <span class="pm-stat-value"><?= number_format($pfActHrs, 1) ?>h <span class="pm-stat-sub">/ <?= number_format($pfPlanHrs, 0) ?>h</span></span>
                            <svg class="pm-kpi-meter" viewBox="0 0 180 8" preserveAspectRatio="none" role="img" aria-label="Hours capacity bar">
                                <rect class="pm-seg-track" x="0" y="0" width="180" height="8" rx="4"></rect>
                                <?php if ($hrsBarW > 0): ?>
                                    <rect class="pm-seg-progress" x="0" y="0" width="<?= $hrsBarW ?>" height="8" rx="4"></rect>
                                <?php endif; ?>
                            </svg>
                            <span class="small text-muted"><?= number_format(max(0, $pfPlanHrs - $pfActHrs), 1) ?>h remaining capacity</span>
                        </div>
                    </div>
                </section>

                <section class="pm-portfolio-list" aria-label="Portfolio Workspaces">
                    <?php foreach ($projRows as $pr): ?>
                        <?php
                            $h = (string)($pr['health'] ?? 'green');
                            $varVal = (float)$pr['budget_variance_usd'];
                        ?>
                        <article class="pm-portfolio-row">
                            <div class="pm-portfolio-row-head">
                                <div class="pm-portfolio-row-title">
                                    <span class="pm-key-badge"><?= htmlspecialchars((string)$pr['project_key'], ENT_QUOTES, 'UTF-8') ?></span>
                                    <strong class="pm-portfolio-name"><?= htmlspecialchars((string)$pr['name'], ENT_QUOTES, 'UTF-8') ?></strong>
                                </div>
                                <span class="pm-rag-pill pm-rag-pill--<?= htmlspecialchars($h, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars(strtoupper($h), ENT_QUOTES, 'UTF-8') ?></span>
                            </div>
                            <div class="pm-portfolio-row-metrics">
                                <div class="pm-pf-metric">
                                    <span class="pm-pf-metric-lbl">Progress</span>
                                    <span class="pm-pf-metric-val"><?= (int)$pr['progress_pct'] ?>%</span>
                                </div>
                                <div class="pm-pf-metric">
                                    <span class="pm-pf-metric-lbl">Tasks</span>
                                    <span class="pm-pf-metric-val"><?= (int)$pr['tasks_done'] ?> / <?= (int)$pr['tasks_total'] ?></span>
                                </div>
                                <div class="pm-pf-metric">
                                    <span class="pm-pf-metric-lbl">Overdue / Blocked</span>
                                    <span class="pm-pf-metric-val"><?= (int)$pr['overdue_count'] ?> / <?= (int)$pr['blocked_count'] ?></span>
                                </div>
                                <div class="pm-pf-metric">
                                    <span class="pm-pf-metric-lbl">Budget</span>
                                    <span class="pm-pf-metric-val">$<?= number_format((float)$pr['budget_usd'], 2) ?></span>
                                </div>
                                <div class="pm-pf-metric">
                                    <span class="pm-pf-metric-lbl">Actual Cost</span>
                                    <span class="pm-pf-metric-val">$<?= number_format((float)$pr['actual_cost_usd'], 2) ?></span>
                                </div>
                                <div class="pm-pf-metric">
                                    <span class="pm-pf-metric-lbl">Variance</span>
                                    <span class="pm-pf-metric-val <?= $varVal < 0 ? 'pm-var-neg' : 'pm-var-pos' ?>">
                                        <?= ($varVal >= 0 ? '+' : '-') . '$' . number_format(abs($varVal), 2) ?>
                                    </span>
                                </div>
                                <div class="pm-pf-metric">
                                    <span class="pm-pf-metric-lbl">Hours (Act / Plan)</span>
                                    <span class="pm-pf-metric-val"><?= number_format((float)$pr['actual_hours'], 1) ?>h / <?= number_format((float)$pr['planned_hours'], 1) ?>h</span>
                                </div>
                                <div class="pm-table-actions pm-pf-actions">
                                    <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$pr['project_id']) . '/board', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-primary pm-btn-sm">Board</a>
                                    <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$pr['project_id']) . '/roadmap', ENT_QUOTES, 'UTF-8') ?>" class="pm-quick-chip">Gantt</a>
                                    <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$pr['project_id']) . '/workload', ENT_QUOTES, 'UTF-8') ?>" class="pm-quick-chip">Workload</a>
                                </div>
                            </div>
                        </article>
                    <?php endforeach; ?>
                </section>

                <!-- Master Cross-Project Portfolio Gantt -->
                <section class="pm-panel pm-intel-section" id="pmMasterGanttSection" aria-label="Master Cross-Project Gantt">
                    <div class="pm-panel-header">
                        <div>
                            <h2 class="h5 mb-0">Master Cross-Project Gantt (DB1–DB10 Roadmap)</h2>
                            <span class="small text-muted" id="pmMasterGanttMeta">Aggregating workspace timelines &amp; Phase 1–5 milestones...</span>
                        </div>
                    </div>
                    <div class="pm-gantt-scroll" id="pmMasterGanttCanvas">
                        <div class="pm-empty">Loading Master Portfolio Gantt...</div>
                    </div>
                </section>

                <!-- SaaS Unit-Economics & Customer #1 Break-Even Badges -->
                <section class="pm-panel pm-intel-section" id="pmUnitEconSection" aria-label="SaaS Unit Economics and Break-Even">
                    <div class="pm-panel-header">
                        <div>
                            <h2 class="h5 mb-0">SaaS Unit Economics &amp; Customer #1 Break-Even</h2>
                            <span class="small text-muted" id="pmUnitEconMeta">Computing human + AI spend, fixed infra &amp; break-even readiness...</span>
                        </div>
                    </div>
                    <div class="pm-unit-econ-grid" id="pmUnitEconGrid">
                        <div class="pm-empty">Loading unit economics...</div>
                    </div>
                </section>

                <!-- Native SVG Velocity, Burndown, Cycle-Time & Status Distribution -->
                <section class="pm-intel-charts-grid" aria-label="Native SVG Portfolio Analytics">
                    <div class="pm-panel">
                        <div class="pm-panel-header">
                            <div>
                                <h2 class="h5 mb-0">Weekly Velocity, Burndown &amp; Cycle Time</h2>
                                <span class="small text-muted" id="pmVelocityMeta">Loading throughput &amp; cycle metrics...</span>
                            </div>
                        </div>
                        <div class="pm-chart-host" id="pmVelocityBurndownCanvas">
                            <div class="pm-empty">Loading velocity chart...</div>
                        </div>
                    </div>
                    <div class="pm-panel">
                        <div class="pm-panel-header">
                            <div>
                                <h2 class="h5 mb-0">Portfolio Status Distribution</h2>
                                <span class="small text-muted">Live breakdown across all accessible workspaces</span>
                            </div>
                        </div>
                        <div class="pm-chart-host" id="pmStatusDistCanvas">
                            <div class="pm-empty">Loading status distribution...</div>
                        </div>
                    </div>
                </section>

                <!-- No-Code Workflow Automations Panel -->
                <section class="pm-panel pm-intel-section" id="pmAutomationsPanel" aria-label="No-Code Workflow Automations">
                    <div class="pm-panel-header">
                        <div>
                            <h2 class="h5 mb-0">No-Code Workflow Automations (IF → THEN)</h2>
                            <span class="small text-muted" id="pmAutoStatus">Select a workspace to manage built-in and custom rules.</span>
                        </div>
                        <div class="pm-toolbar-actions">
                            <label for="pmAutoProjectSelect" class="small text-muted">Workspace:</label>
                            <select id="pmAutoProjectSelect" class="pm-select"></select>
                        </div>
                    </div>
                    <div class="pm-auto-rules-list" id="pmAutoRulesList">
                        <div class="pm-empty">Loading automation rules...</div>
                    </div>
                    <form id="pmAutoCreateForm" class="pm-auto-create-form">
                        <input type="text" id="pmAutoRuleName" class="pm-input" placeholder="Rule name (e.g. Critical bug -> tag urgent)" required>
                        <select id="pmAutoRuleTrigger" class="pm-select">
                            <option value="task.updated">IF task updated</option>
                            <option value="task.status_changed">IF status changed</option>
                            <option value="task.created">IF task created</option>
                        </select>
                        <select id="pmAutoRuleCondField" class="pm-select">
                            <option value="priority">priority ==</option>
                            <option value="status_slug">status_slug ==</option>
                            <option value="item_type">item_type ==</option>
                        </select>
                        <input type="text" id="pmAutoRuleCondVal" class="pm-input" placeholder="Value (e.g. critical)">
                        <select id="pmAutoRuleActionType" class="pm-select">
                            <option value="add_label">THEN add label</option>
                            <option value="set_status">THEN set status</option>
                            <option value="record_activity">THEN log activity</option>
                        </select>
                        <input type="text" id="pmAutoRuleActionVal" class="pm-input" placeholder="Action value (e.g. urgent)">
                        <button type="submit" class="pm-btn pm-btn-primary pm-btn-sm">Add Rule</button>
                    </form>
                </section>
            </div>
        </div>
    </div>
    <script nonce="<?= $nonceAttr ?>" src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-portfolio-charts.js?v=<?= $pmChartsJsVer ?>"></script>
</body>
</html>
