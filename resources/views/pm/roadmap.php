<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // <?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?> Roadmap</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-16x16.png">
    <?php
        $pmCssFile = dirname(__DIR__, 3) . '/css/pm.css';
        $pmCssVer = is_file($pmCssFile) ? (int)filemtime($pmCssFile) : time();
        $pmJsFile = dirname(__DIR__, 3) . '/js/pm-roadmap.js';
        $pmJsVer = is_file($pmJsFile) ? (int)filemtime($pmJsFile) : time();
        $pmGanttJsFile = dirname(__DIR__, 3) . '/js/pm-gantt.js';
        $pmGanttJsVer = is_file($pmGanttJsFile) ? (int)filemtime($pmGanttJsFile) : time();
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
                 id="pmRoadmapRoot"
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
                        <h1 class="h4 mt-1 mb-0"><?= htmlspecialchars((string)$project['name'], ENT_QUOTES, 'UTF-8') ?> — Roadmap &amp; Milestones</h1>
                        <span class="small text-muted">Native SVG Gantt Timeline for Milestones, Epics &amp; Sprint Deliveries</span>
                    </div>
                    <nav class="pm-subnav" aria-label="Project views">
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/board', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Board &amp; Sheet</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/backlog', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Sprints</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/roadmap', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link is-active">Gantt &amp; Roadmap</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/workload', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Workload</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/timesheets', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Timesheets</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/portfolio', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Portfolio</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/approvals', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Approvals</a>
                    </nav>
                </header>

                <div id="pmRoadmapBanner" class="pm-alert" role="status" aria-live="polite" hidden></div>

                <!-- Interactive Task-Level Gantt Chart (Dependency Arrows, Critical Path & Baselines) -->
                <section id="pmInteractiveGanttSection" class="pm-section" aria-label="Interactive Gantt chart">
                    <div class="pm-toolbar">
                        <div class="pm-toolbar-filters">
                            <label class="pm-inline-check"><input type="checkbox" id="pmGanttCriticalToggle" class="pm-check-box" checked> Critical Path</label>
                            <label class="pm-inline-check"><input type="checkbox" id="pmGanttBaselineToggle" class="pm-check-box" checked> Baseline Variance</label>
                            <label class="pm-inline-check"><input type="checkbox" id="pmGanttArrowsToggle" class="pm-check-box" checked> Dependency Arrows</label>
                            <span id="pmGanttMeta" class="small text-muted"></span>
                        </div>
                        <div class="pm-toolbar-actions">
                            <span id="pmGanttStatus" class="pm-sheet-status"></span>
                            <?php if (!empty($canManage)): ?>
                                <button type="button" id="pmGanttCaptureBaselineBtn" class="pm-btn pm-btn-secondary">Capture Baseline</button>
                                <button type="button" id="pmOpenCreateMilestoneBtn" class="pm-btn pm-btn-primary">+ New Milestone</button>
                            <?php endif; ?>
                        </div>
                    </div>
                    <div id="pmInteractiveGanttCanvas" class="pm-chart-wrap"></div>
                </section>

                <!-- Native SVG Gantt Timeline -->
                <?php
                    $timelineRows = [];
                    $allDates = [];
                    $today = gmdate('Y-m-d');
                    foreach ($milestones as $m) {
                        $s = (string)($m['start_date'] ?: $today);
                        $e = (string)($m['due_date'] ?: gmdate('Y-m-d', strtotime($s . ' +14 days')));
                        $allDates[] = $s;
                        $allDates[] = $e;
                        $timelineRows[] = [
                            'kind' => 'Milestone',
                            'label' => (string)$m['title'],
                            'start' => $s,
                            'end' => $e,
                            'pct' => (int)($m['progress_pct'] ?? 0),
                            'cssClass' => 'pm-gantt-bar--milestone',
                        ];
                    }
                    foreach ($epics as $ep) {
                        $s = (string)($ep['start_date'] ?: $today);
                        $e = (string)($ep['due_date'] ?: gmdate('Y-m-d', strtotime($s . ' +21 days')));
                        $allDates[] = $s;
                        $allDates[] = $e;
                        $timelineRows[] = [
                            'kind' => (string)$ep['task_key'],
                            'label' => (string)$ep['title'],
                            'start' => $s,
                            'end' => $e,
                            'pct' => (int)($ep['progress_pct'] ?? 0),
                            'cssClass' => 'pm-gantt-bar--epic',
                        ];
                    }
                    $minTs = $allDates !== [] ? min(array_map(static fn(string $d): int => (int)strtotime($d . ' 00:00:00 UTC'), $allDates)) : (int)strtotime($today . ' 00:00:00 UTC');
                    $maxTs = $allDates !== [] ? max(array_map(static fn(string $d): int => (int)strtotime($d . ' 00:00:00 UTC'), $allDates)) : (int)strtotime($today . ' +30 days');
                    if ($maxTs <= $minTs) {
                        $maxTs = $minTs + (14 * 86400);
                    }
                    $spanSec = max(86400, $maxTs - $minTs);
                    $rowH = 34;
                    $topPad = 28;
                    $leftW = 190;
                    $chartW = 760;
                    $plotW = $chartW - $leftW - 20;
                    $svgHeight = max(120, $topPad + (count($timelineRows) * $rowH) + 20);
                ?>
                <section class="pm-section" aria-label="Roadmap timeline">
                    <div class="pm-section-head">
                        <h2 class="h6 mb-0">Timeline Overview</h2>
                        <span class="small text-muted">
                            <?= htmlspecialchars(gmdate('Y-m-d', $minTs), ENT_QUOTES, 'UTF-8') ?> → <?= htmlspecialchars(gmdate('Y-m-d', $maxTs), ENT_QUOTES, 'UTF-8') ?>
                        </span>
                    </div>
                    <?php if ($timelineRows === []): ?>
                        <div class="pm-empty">Add a Milestone or an Epic work item to visualize the project roadmap timeline.</div>
                    <?php else: ?>
                        <div class="pm-chart-wrap">
                            <svg class="pm-gantt-svg" viewBox="0 0 <?= $chartW ?> <?= $svgHeight ?>" role="img" aria-label="Project Gantt roadmap">
                                <line class="pm-svg-axis" x1="<?= $leftW ?>" y1="<?= $topPad ?>" x2="<?= $chartW - 20 ?>" y2="<?= $topPad ?>"></line>
                                <text class="pm-svg-label" x="<?= $leftW ?>" y="18" text-anchor="start"><?= htmlspecialchars(gmdate('M d', $minTs), ENT_QUOTES, 'UTF-8') ?></text>
                                <text class="pm-svg-label" x="<?= $leftW + (int)($plotW / 2) ?>" y="18" text-anchor="middle"><?= htmlspecialchars(gmdate('M d', (int)(($minTs + $maxTs) / 2)), ENT_QUOTES, 'UTF-8') ?></text>
                                <text class="pm-svg-label" x="<?= $chartW - 20 ?>" y="18" text-anchor="end"><?= htmlspecialchars(gmdate('M d', $maxTs), ENT_QUOTES, 'UTF-8') ?></text>

                                <?php foreach ($timelineRows as $idx => $row): ?>
                                    <?php
                                        $y = $topPad + 8 + ($idx * $rowH);
                                        $sTs = max($minTs, (int)strtotime($row['start'] . ' 00:00:00 UTC'));
                                        $eTs = max($sTs + 86400, (int)strtotime($row['end'] . ' 00:00:00 UTC'));
                                        $x = $leftW + (($sTs - $minTs) / $spanSec) * $plotW;
                                        $w = max(18, (($eTs - $sTs) / $spanSec) * $plotW);
                                        if ($x + $w > $chartW - 20) {
                                            $w = max(18, ($chartW - 20) - $x);
                                        }
                                        $fillW = round($w * ($row['pct'] / 100), 1);
                                        $shortLabel = strlen($row['label']) > 24 ? substr($row['label'], 0, 23) . '…' : $row['label'];
                                    ?>
                                    <text class="pm-svg-row-label" x="6" y="<?= $y + 14 ?>"><?= htmlspecialchars($row['kind'] . ': ' . $shortLabel, ENT_QUOTES, 'UTF-8') ?></text>
                                    <rect class="pm-gantt-track" x="<?= round($x, 1) ?>" y="<?= $y ?>" width="<?= round($w, 1) ?>" height="18" rx="9"></rect>
                                    <?php if ($fillW > 0): ?>
                                        <rect class="<?= htmlspecialchars($row['cssClass'], ENT_QUOTES, 'UTF-8') ?>" x="<?= round($x, 1) ?>" y="<?= $y ?>" width="<?= $fillW ?>" height="18" rx="9"></rect>
                                    <?php endif; ?>
                                    <?php if ($row['kind'] === 'Milestone'): ?>
                                        <?php $dx = round($x + $w, 1); $dy = $y + 9; ?>
                                        <polygon class="pm-gantt-diamond" points="<?= $dx ?>,<?= $dy - 7 ?> <?= $dx + 7 ?>,<?= $dy ?> <?= $dx ?>,<?= $dy + 7 ?> <?= $dx - 7 ?>,<?= $dy ?>"></polygon>
                                    <?php endif; ?>
                                    <text class="pm-svg-pct" x="<?= round($x + $w + 11, 1) ?>" y="<?= $y + 13 ?>"><?= (int)$row['pct'] ?>%</text>
                                <?php endforeach; ?>
                                <?php
                                    $todayTs = (int)strtotime($today . ' 00:00:00 UTC');
                                    $todayClamped = max($minTs, min($maxTs, $todayTs));
                                    $todayX = round($leftW + (($todayClamped - $minTs) / $spanSec) * $plotW, 1);
                                ?>
                                <line class="pm-gantt-today-line" x1="<?= $todayX ?>" y1="<?= $topPad - 4 ?>" x2="<?= $todayX ?>" y2="<?= $svgHeight - 8 ?>" stroke-dasharray="4 3"></line>
                                <rect class="pm-gantt-today-pill" x="<?= max($leftW, $todayX - 24) ?>" y="4" width="48" height="16" rx="8"></rect>
                                <text class="pm-gantt-today-text" x="<?= max($leftW, $todayX - 24) + 24 ?>" y="15" text-anchor="middle">TODAY</text>
                            </svg>
                        </div>
                    <?php endif; ?>
                </section>

                <!-- Milestones Directory -->
                <section class="pm-section" aria-label="Project milestones">
                    <h2 class="h6 mb-2">Milestones</h2>
                    <?php if ($milestones === []): ?>
                        <div class="pm-empty">No milestones defined yet.</div>
                    <?php else: ?>
                        <div class="pm-grid">
                            <?php foreach ($milestones as $m): ?>
                                <?php
                                    $mid = (string)$m['id'];
                                    $pct = max(0, min(100, (int)($m['progress_pct'] ?? 0)));
                                ?>
                                <article class="pm-card">
                                    <div class="pm-card-top">
                                        <span class="pm-badge pm-badge--<?= htmlspecialchars((string)$m['status'], ENT_QUOTES, 'UTF-8') ?>">
                                            <?= htmlspecialchars(strtoupper((string)$m['status']), ENT_QUOTES, 'UTF-8') ?>
                                        </span>
                                        <span class="small text-muted">Due: <?= htmlspecialchars((string)($m['due_date'] ?? 'Unscheduled'), ENT_QUOTES, 'UTF-8') ?></span>
                                    </div>
                                    <h3 class="pm-card-title"><?= htmlspecialchars((string)$m['title'], ENT_QUOTES, 'UTF-8') ?></h3>
                                    <?php if (!empty($m['description'])): ?>
                                        <p class="pm-card-desc"><?= htmlspecialchars((string)$m['description'], ENT_QUOTES, 'UTF-8') ?></p>
                                    <?php endif; ?>
                                    <div class="pm-progress-row">
                                        <svg class="pm-progress-svg" viewBox="0 0 100 8" preserveAspectRatio="none" role="img" aria-label="Milestone progress <?= $pct ?> percent">
                                            <rect class="pm-progress-track" x="0" y="0" width="100" height="8" rx="4"></rect>
                                            <rect class="pm-progress-fill" x="0" y="0" width="<?= $pct ?>" height="8" rx="4"></rect>
                                        </svg>
                                        <span class="small text-muted"><?= $pct ?>% (<?= (int)$m['completed_tasks'] ?>/<?= (int)$m['total_tasks'] ?> tasks · <?= (int)$m['completed_points'] ?>/<?= (int)$m['total_points'] ?> pts)</span>
                                    </div>
                                    <?php if (!empty($canManage)): ?>
                                        <div class="pm-card-actions">
                                            <?php if (($m['status'] ?? 'open') !== 'achieved'): ?>
                                                <button type="button" class="pm-btn pm-btn-ghost pm-btn-sm" data-pm-achieve-milestone="<?= htmlspecialchars($mid, ENT_QUOTES, 'UTF-8') ?>" data-version="<?= (int)($m['version'] ?? 1) ?>">Mark Achieved</button>
                                            <?php endif; ?>
                                            <button type="button" class="pm-btn pm-btn-danger pm-btn-sm" data-pm-delete-milestone="<?= htmlspecialchars($mid, ENT_QUOTES, 'UTF-8') ?>" data-milestone-title="<?= htmlspecialchars((string)$m['title'], ENT_QUOTES, 'UTF-8') ?>">Delete</button>
                                        </div>
                                    <?php endif; ?>
                                </article>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </section>
            </div>
        </div>
    </div>

    <!-- Create Milestone Modal -->
    <div id="pmCreateMilestoneModal" class="pm-modal-backdrop" hidden>
        <div class="pm-modal" role="dialog" aria-modal="true" aria-labelledby="pmCreateMilestoneTitle">
            <div class="pm-modal-head">
                <h2 id="pmCreateMilestoneTitle" class="h5 mb-0">Create Milestone</h2>
                <button type="button" class="pm-btn pm-btn-ghost pm-btn-sm" data-pm-close-modal="pmCreateMilestoneModal" aria-label="Close">✕</button>
            </div>
            <div id="pmCreateMilestoneError" class="pm-alert pm-alert-error" hidden></div>
            <form id="pmCreateMilestoneForm" class="pm-form-grid">
                <div class="pm-field">
                    <label for="pmMsTitleInput">Milestone Title *</label>
                    <input type="text" id="pmMsTitleInput" name="title" class="pm-input" required minlength="2" maxlength="160" placeholder="e.g. v1.0 General Availability">
                </div>
                <div class="pm-field">
                    <label for="pmMsDescInput">Description</label>
                    <textarea id="pmMsDescInput" name="description" class="pm-input" rows="2" placeholder="Key deliverables or release criteria..."></textarea>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmMsStartInput">Start Date</label>
                        <input type="date" id="pmMsStartInput" name="start_date" class="pm-input">
                    </div>
                    <div class="pm-field">
                        <label for="pmMsDueInput">Due Date</label>
                        <input type="date" id="pmMsDueInput" name="due_date" class="pm-input">
                    </div>
                </div>
                <div class="pm-modal-foot">
                    <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-modal="pmCreateMilestoneModal">Cancel</button>
                    <button type="submit" class="pm-btn pm-btn-primary">Create Milestone</button>
                </div>
            </form>
        </div>
    </div>

    <?php $pmRoadmapNonce = htmlspecialchars((string)($cspNonce ?? $nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8'); ?>
    <script<?= $pmRoadmapNonce !== '' ? ' nonce="' . $pmRoadmapNonce . '"' : '' ?> src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-roadmap.js?v=<?= $pmJsVer ?>"></script>
    <script<?= $pmRoadmapNonce !== '' ? ' nonce="' . $pmRoadmapNonce . '"' : '' ?> src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-gantt.js?v=<?= $pmGanttJsVer ?>"></script>
</body>
</html>
