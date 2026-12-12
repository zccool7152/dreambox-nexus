<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // <?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?> Backlog &amp; Sprints</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-16x16.png">
    <?php
        $pmCssFile = dirname(__DIR__, 3) . '/css/pm.css';
        $pmCssVer = is_file($pmCssFile) ? (int)filemtime($pmCssFile) : time();
        $pmJsFile = dirname(__DIR__, 3) . '/js/pm-roadmap.js';
        $pmJsVer = is_file($pmJsFile) ? (int)filemtime($pmJsFile) : time();
    ?>
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/css/theme.css">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/css/pm.css?v=<?= $pmCssVer ?>">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php include dirname(__DIR__) . '/partials/workspace_nav.php'; ?>
        <div class="nx-admin-main">
            <div class="container"
                 id="pmBacklogRoot"
                 data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
                 data-project-id="<?= htmlspecialchars((string)$project['id'], ENT_QUOTES, 'UTF-8') ?>"
                 data-can-manage="<?= !empty($canManage) ? '1' : '0' ?>">

                <header class="admin-header">
                    <div>
                        <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div>
                            <span class="pm-key-badge"><?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?></span>
                            <span class="brand-badge">NEXUS PM // SPRINT 4</span>
                        </div>
                        <h1 class="h4 mt-1 mb-0"><?= htmlspecialchars((string)$project['name'], ENT_QUOTES, 'UTF-8') ?> — Backlog &amp; Sprints</h1>
                        <span class="small text-muted">Sprint Lifecycle, Drag-and-Drop Planning, Rollover &amp; Native SVG Burndown</span>
                    </div>
                    <nav class="pm-subnav" aria-label="Project views">
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/board', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Kanban Board</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/backlog', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link is-active">Backlog &amp; Sprints</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/roadmap', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Roadmap</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/automations', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Automations &amp; MCP</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/approvals', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Approvals &amp; Ledger</a>
                    </nav>
                </header>

                <div id="pmSprintBanner" class="pm-alert" role="status" aria-live="polite" hidden></div>

                <!-- Summary Metrics -->
                <section class="pm-stats-grid" aria-label="Sprint metrics">
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Active Sprint</span>
                        <span class="pm-stat-value pm-stat-value--sm">
                            <?= $activeSprint !== null ? htmlspecialchars((string)$activeSprint['name'], ENT_QUOTES, 'UTF-8') : 'None Active' ?>
                        </span>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Remaining Points</span>
                        <span class="pm-stat-value">
                            <?= $burndown !== null ? (int)($burndown['current']['remaining_points'] ?? 0) : 0 ?>
                        </span>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Avg Velocity</span>
                        <span class="pm-stat-value"><?= htmlspecialchars((string)($velocity['average_velocity'] ?? 0), ENT_QUOTES, 'UTF-8') ?> pts</span>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Backlog Items</span>
                        <span class="pm-stat-value"><?= count($backlog) ?></span>
                    </div>
                </section>

                <!-- Active Sprint Burndown (Pure Native Inline SVG) -->
                <?php if ($activeSprint !== null && $burndown !== null): ?>
                    <?php
                        $ideal = (array)($burndown['ideal'] ?? []);
                        $snaps = (array)($burndown['snapshots'] ?? []);
                        $maxPts = max(1, (int)($activeSprint['committed_points'] ?? 0), (int)($burndown['current']['total_points'] ?? 0));
                        foreach ($snaps as $sn) {
                            $maxPts = max($maxPts, (int)($sn['total_points'] ?? 0), (int)($sn['remaining_points'] ?? 0));
                        }
                        $svgW = 600;
                        $svgH = 200;
                        $padL = 42;
                        $padR = 16;
                        $padT = 16;
                        $padB = 28;
                        $plotW = $svgW - $padL - $padR;
                        $plotH = $svgH - $padT - $padB;

                        $idealCount = max(1, count($ideal) - 1);
                        $idealPtsArr = [];
                        foreach ($ideal as $idx => $pt) {
                            $x = $padL + ($plotW * ($idx / $idealCount));
                            $y = $padT + $plotH - ($plotH * (((float)$pt['ideal_remaining']) / $maxPts));
                            $idealPtsArr[] = round($x, 1) . ',' . round($y, 1);
                        }
                        $idealPolyline = implode(' ', $idealPtsArr);

                        $dateToIdx = [];
                        foreach ($ideal as $idx => $pt) {
                            $dateToIdx[(string)$pt['date']] = $idx;
                        }
                        $actualPtsArr = [];
                        $actualDots = [];
                        foreach ($snaps as $sIdx => $sn) {
                            $d = (string)($sn['snapshot_date'] ?? '');
                            $idx = $dateToIdx[$d] ?? min($idealCount, $sIdx);
                            $x = $padL + ($plotW * ($idx / $idealCount));
                            $y = $padT + $plotH - ($plotH * (((float)($sn['remaining_points'] ?? 0)) / $maxPts));
                            $rx = round($x, 1);
                            $ry = round($y, 1);
                            $actualPtsArr[] = $rx . ',' . $ry;
                            $actualDots[] = ['x' => $rx, 'y' => $ry, 'date' => $d, 'rem' => (int)($sn['remaining_points'] ?? 0)];
                        }
                        $actualPolyline = implode(' ', $actualPtsArr);
                    ?>
                    <section class="pm-section" aria-label="Active sprint burndown chart">
                        <div class="pm-section-head">
                            <div>
                                <h2 class="h6 mb-0">Active Sprint Burndown — <?= htmlspecialchars((string)$activeSprint['name'], ENT_QUOTES, 'UTF-8') ?></h2>
                                <span class="small text-muted">
                                    <?= htmlspecialchars((string)($activeSprint['start_date'] ?? ''), ENT_QUOTES, 'UTF-8') ?>
                                    → <?= htmlspecialchars((string)($activeSprint['end_date'] ?? ''), ENT_QUOTES, 'UTF-8') ?>
                                    · Committed: <?= (int)($activeSprint['committed_points'] ?? 0) ?> pts
                                    · Completed: <?= (int)($burndown['current']['completed_points'] ?? 0) ?> pts
                                </span>
                            </div>
                            <div class="pm-chart-legend">
                                <span class="pm-legend-item"><span class="pm-legend-swatch pm-legend-swatch--ideal"></span>Ideal</span>
                                <span class="pm-legend-item"><span class="pm-legend-swatch pm-legend-swatch--actual"></span>Actual Remaining</span>
                            </div>
                        </div>
                        <div class="pm-chart-wrap">
                            <svg class="pm-burndown-svg" viewBox="0 0 600 200" role="img" aria-label="Sprint burndown chart">
                                <!-- Horizontal gridlines -->
                                <line class="pm-svg-grid" x1="42" y1="16" x2="584" y2="16"></line>
                                <line class="pm-svg-grid" x1="42" y1="94" x2="584" y2="94"></line>
                                <line class="pm-svg-axis" x1="42" y1="172" x2="584" y2="172"></line>
                                <line class="pm-svg-axis" x1="42" y1="16" x2="42" y2="172"></line>

                                <!-- Y-axis labels -->
                                <text class="pm-svg-label" x="36" y="20" text-anchor="end"><?= (int)$maxPts ?></text>
                                <text class="pm-svg-label" x="36" y="98" text-anchor="end"><?= (int)round($maxPts / 2) ?></text>
                                <text class="pm-svg-label" x="36" y="175" text-anchor="end">0</text>

                                <!-- Ideal Burndown -->
                                <?php if ($idealPolyline !== ''): ?>
                                    <polyline class="pm-svg-ideal" fill="none" points="<?= htmlspecialchars($idealPolyline, ENT_QUOTES, 'UTF-8') ?>"></polyline>
                                <?php endif; ?>

                                <!-- Actual Remaining -->
                                <?php if ($actualPolyline !== ''): ?>
                                    <polyline class="pm-svg-actual" fill="none" points="<?= htmlspecialchars($actualPolyline, ENT_QUOTES, 'UTF-8') ?>"></polyline>
                                <?php endif; ?>
                                <?php foreach ($actualDots as $dot): ?>
                                    <circle class="pm-svg-dot" cx="<?= htmlspecialchars((string)$dot['x'], ENT_QUOTES, 'UTF-8') ?>" cy="<?= htmlspecialchars((string)$dot['y'], ENT_QUOTES, 'UTF-8') ?>" r="4">
                                        <title><?= htmlspecialchars($dot['date'] . ': ' . $dot['rem'] . ' pts remaining', ENT_QUOTES, 'UTF-8') ?></title>
                                    </circle>
                                <?php endforeach; ?>

                                <!-- X-axis start/end labels -->
                                <text class="pm-svg-label" x="42" y="190" text-anchor="start"><?= htmlspecialchars((string)($activeSprint['start_date'] ?? ''), ENT_QUOTES, 'UTF-8') ?></text>
                                <text class="pm-svg-label" x="584" y="190" text-anchor="end"><?= htmlspecialchars((string)($activeSprint['end_date'] ?? ''), ENT_QUOTES, 'UTF-8') ?></text>
                            </svg>
                        </div>
                    </section>
                <?php endif; ?>

                <div class="pm-toolbar">
                    <div class="pm-toolbar-filters">
                        <span class="small text-muted">Drag work items between the Backlog and Planned/Active Sprints to plan capacity.</span>
                    </div>
                    <?php if (!empty($canManage)): ?>
                        <button type="button" id="pmOpenCreateSprintBtn" class="pm-btn pm-btn-primary">+ New Sprint</button>
                    <?php endif; ?>
                </div>

                <!-- Split View: Sprints + Backlog -->
                <div class="pm-split-grid">
                    <!-- Left: Sprints -->
                    <section class="pm-sprint-list" aria-label="Project sprints">
                        <h2 class="h6 mb-2">Sprints</h2>
                        <?php
                            $plannedSprints = array_values(array_filter($sprints, static fn(array $s): bool => ($s['status'] ?? '') === 'planned'));
                        ?>
                        <?php if ($sprints === []): ?>
                            <div class="pm-empty">No sprints yet. Create a sprint to start planning iterations.</div>
                        <?php else: ?>
                            <?php foreach ($sprints as $sp): ?>
                                <?php
                                    $sid = (string)$sp['id'];
                                    $st = (string)($sp['status'] ?? 'planned');
                                    $spTasks = (array)($sp['tasks'] ?? []);
                                    $incompleteCount = 0;
                                    foreach ($spTasks as $spTask) {
                                        if (($spTask['status_slug'] ?? '') !== 'done') {
                                            $incompleteCount++;
                                        }
                                    }
                                ?>
                                <article class="pm-sprint-bucket pm-sprint-bucket--<?= htmlspecialchars($st, ENT_QUOTES, 'UTF-8') ?>"
                                         data-pm-sprint-drop="<?= htmlspecialchars($sid, ENT_QUOTES, 'UTF-8') ?>"
                                         data-pm-sprint-status="<?= htmlspecialchars($st, ENT_QUOTES, 'UTF-8') ?>">
                                    <div class="pm-sprint-head">
                                        <div>
                                            <span class="pm-badge pm-badge--<?= $st === 'active' ? 'active' : ($st === 'completed' ? 'done' : 'planned') ?>">
                                                <?= htmlspecialchars(strtoupper($st), ENT_QUOTES, 'UTF-8') ?>
                                            </span>
                                            <strong class="pm-sprint-name"><?= htmlspecialchars((string)$sp['name'], ENT_QUOTES, 'UTF-8') ?></strong>
                                            <div class="small text-muted">
                                                <?= (int)($sp['task_count'] ?? 0) ?> items · <?= (int)($sp['total_points'] ?? 0) ?> pts
                                                <?php if (!empty($sp['start_date']) || !empty($sp['end_date'])): ?>
                                                    · <?= htmlspecialchars((string)($sp['start_date'] ?? 'TBD'), ENT_QUOTES, 'UTF-8') ?> → <?= htmlspecialchars((string)($sp['end_date'] ?? 'TBD'), ENT_QUOTES, 'UTF-8') ?>
                                                <?php endif; ?>
                                            </div>
                                        </div>
                                        <?php if (!empty($canManage)): ?>
                                            <div class="pm-sprint-actions">
                                                <?php if ($st === 'planned'): ?>
                                                    <button type="button" class="pm-btn pm-btn-primary pm-btn-sm" data-pm-start-sprint="<?= htmlspecialchars($sid, ENT_QUOTES, 'UTF-8') ?>">Start Sprint</button>
                                                    <button type="button" class="pm-btn pm-btn-danger pm-btn-sm" data-pm-delete-sprint="<?= htmlspecialchars($sid, ENT_QUOTES, 'UTF-8') ?>" data-sprint-name="<?= htmlspecialchars((string)$sp['name'], ENT_QUOTES, 'UTF-8') ?>">Delete</button>
                                                <?php elseif ($st === 'active'): ?>
                                                    <button type="button" class="pm-btn pm-btn-ghost pm-btn-sm" data-pm-complete-sprint="<?= htmlspecialchars($sid, ENT_QUOTES, 'UTF-8') ?>" data-sprint-name="<?= htmlspecialchars((string)$sp['name'], ENT_QUOTES, 'UTF-8') ?>" data-incomplete-count="<?= $incompleteCount ?>">Complete Sprint</button>
                                                <?php endif; ?>
                                            </div>
                                        <?php endif; ?>
                                    </div>
                                    <?php if (!empty($sp['goal'])): ?>
                                        <p class="pm-sprint-goal small text-muted"><?= htmlspecialchars((string)$sp['goal'], ENT_QUOTES, 'UTF-8') ?></p>
                                    <?php endif; ?>
                                    <div class="pm-sprint-items" data-pm-sprint-zone="<?= htmlspecialchars($sid, ENT_QUOTES, 'UTF-8') ?>">
                                        <?php if ($spTasks === []): ?>
                                            <div class="pm-drop-hint">Drop backlog items here</div>
                                        <?php else: ?>
                                            <?php foreach ($spTasks as $t): ?>
                                                <div class="pm-backlog-row"
                                                     draggable="<?= !empty($canManage) && $st !== 'completed' ? 'true' : 'false' ?>"
                                                     data-pm-drag-task="<?= htmlspecialchars((string)$t['id'], ENT_QUOTES, 'UTF-8') ?>"
                                                     data-version="<?= (int)($t['version'] ?? 1) ?>">
                                                    <span class="pm-key-badge"><?= htmlspecialchars((string)$t['task_key'], ENT_QUOTES, 'UTF-8') ?></span>
                                                    <span class="pm-backlog-title"><?= htmlspecialchars((string)$t['title'], ENT_QUOTES, 'UTF-8') ?></span>
                                                    <span class="pm-type-chip"><?= htmlspecialchars((string)$t['status_slug'], ENT_QUOTES, 'UTF-8') ?></span>
                                                    <span class="pm-points-pill"><?= isset($t['story_points']) && $t['story_points'] !== null ? (int)$t['story_points'] . ' pts' : '—' ?></span>
                                                </div>
                                            <?php endforeach; ?>
                                        <?php endif; ?>
                                    </div>
                                </article>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </section>

                    <!-- Right: Product Backlog -->
                    <section class="pm-backlog-pane" aria-label="Product backlog">
                        <h2 class="h6 mb-2">Product Backlog (<?= count($backlog) ?>)</h2>
                        <div class="pm-sprint-bucket pm-sprint-bucket--backlog" data-pm-sprint-drop="backlog">
                            <div class="pm-sprint-items" data-pm-sprint-zone="backlog">
                                <?php if ($backlog === []): ?>
                                    <div class="pm-drop-hint">Backlog is empty — all work items are scheduled in sprints.</div>
                                <?php else: ?>
                                    <?php foreach ($backlog as $t): ?>
                                        <div class="pm-backlog-row"
                                             draggable="<?= !empty($canManage) ? 'true' : 'false' ?>"
                                             data-pm-drag-task="<?= htmlspecialchars((string)$t['id'], ENT_QUOTES, 'UTF-8') ?>"
                                             data-version="<?= (int)($t['version'] ?? 1) ?>">
                                            <span class="pm-key-badge"><?= htmlspecialchars((string)$t['task_key'], ENT_QUOTES, 'UTF-8') ?></span>
                                            <span class="pm-backlog-title"><?= htmlspecialchars((string)$t['title'], ENT_QUOTES, 'UTF-8') ?></span>
                                            <span class="pm-type-chip"><?= htmlspecialchars((string)$t['priority'], ENT_QUOTES, 'UTF-8') ?></span>
                                            <span class="pm-points-pill"><?= isset($t['story_points']) && $t['story_points'] !== null ? (int)$t['story_points'] . ' pts' : '—' ?></span>
                                        </div>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </div>
                        </div>
                    </section>
                </div>
            </div>
        </div>
    </div>

    <!-- Create Sprint Modal -->
    <div id="pmCreateSprintModal" class="pm-modal-backdrop" hidden>
        <div class="pm-modal" role="dialog" aria-modal="true" aria-labelledby="pmCreateSprintTitle">
            <div class="pm-modal-head">
                <h2 id="pmCreateSprintTitle" class="h5 mb-0">Create New Sprint</h2>
                <button type="button" class="pm-btn pm-btn-ghost pm-btn-sm" data-pm-close-modal="pmCreateSprintModal" aria-label="Close">✕</button>
            </div>
            <div id="pmCreateSprintError" class="pm-alert pm-alert-error" hidden></div>
            <form id="pmCreateSprintForm" class="pm-form-grid">
                <div class="pm-field">
                    <label for="pmSprintNameInput">Sprint Name *</label>
                    <input type="text" id="pmSprintNameInput" name="name" class="pm-input" required minlength="2" maxlength="120" placeholder="e.g. Sprint 5 — Collaboration">
                </div>
                <div class="pm-field">
                    <label for="pmSprintGoalInput">Sprint Goal</label>
                    <textarea id="pmSprintGoalInput" name="goal" class="pm-input" rows="2" placeholder="What outcome defines sprint success?"></textarea>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmSprintStartInput">Start Date</label>
                        <input type="date" id="pmSprintStartInput" name="start_date" class="pm-input">
                    </div>
                    <div class="pm-field">
                        <label for="pmSprintEndInput">End Date</label>
                        <input type="date" id="pmSprintEndInput" name="end_date" class="pm-input">
                    </div>
                </div>
                <div class="pm-modal-foot">
                    <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-modal="pmCreateSprintModal">Cancel</button>
                    <button type="submit" class="pm-btn pm-btn-primary">Create Sprint</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Complete Sprint Modal -->
    <div id="pmCompleteSprintModal" class="pm-modal-backdrop" hidden>
        <div class="pm-modal" role="dialog" aria-modal="true" aria-labelledby="pmCompleteSprintTitle">
            <div class="pm-modal-head">
                <h2 id="pmCompleteSprintTitle" class="h5 mb-0">Complete Sprint</h2>
                <button type="button" class="pm-btn pm-btn-ghost pm-btn-sm" data-pm-close-modal="pmCompleteSprintModal" aria-label="Close">✕</button>
            </div>
            <div id="pmCompleteSprintError" class="pm-alert pm-alert-error" hidden></div>
            <form id="pmCompleteSprintForm" class="pm-form-grid">
                <input type="hidden" name="sprint_id" id="pmCompleteSprintId" value="">
                <p class="small text-muted" id="pmCompleteSprintSummary">Incomplete work items will be rolled over to your selected target.</p>
                <div class="pm-field">
                    <label for="pmRolloverTargetSelect">Move Incomplete Work Items To</label>
                    <select id="pmRolloverTargetSelect" name="rollover_target" class="pm-select">
                        <option value="backlog">Product Backlog</option>
                        <?php foreach ($plannedSprints as $ps): ?>
                            <option value="<?= htmlspecialchars((string)$ps['id'], ENT_QUOTES, 'UTF-8') ?>">
                                <?= htmlspecialchars((string)$ps['name'], ENT_QUOTES, 'UTF-8') ?> (Planned)
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="pm-modal-foot">
                    <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-modal="pmCompleteSprintModal">Cancel</button>
                    <button type="submit" class="pm-btn pm-btn-primary">Complete &amp; Roll Over</button>
                </div>
            </form>
        </div>
    </div>

    <?php $pmBacklogNonce = htmlspecialchars((string)($cspNonce ?? $nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8'); ?>
    <script<?= $pmBacklogNonce !== '' ? ' nonce="' . $pmBacklogNonce . '"' : '' ?> src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-roadmap.js?v=<?= $pmJsVer ?>"></script>
</body>
</html>
