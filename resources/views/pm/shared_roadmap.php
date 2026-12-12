<?php
declare(strict_types=1);

$isValid = !empty($valid) && is_array($payload ?? null);
$appBaseSafe = htmlspecialchars((string)($appBase ?? ''), ENT_QUOTES, 'UTF-8');
$pmCssFile = dirname(__DIR__, 3) . '/css/pm.css';
$pmCssVer = is_file($pmCssFile) ? (int)filemtime($pmCssFile) : time();
$cspNonceSafe = htmlspecialchars((string)($cspNonce ?? $nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8');

$project = $isValid && is_array($payload['project'] ?? null) ? $payload['project'] : [];
$summary = $isValid && is_array($payload['summary'] ?? null) ? $payload['summary'] : [];
$milestones = $isValid && is_array($payload['milestones'] ?? null) ? $payload['milestones'] : [];
$tasks = $isValid && is_array($payload['tasks'] ?? null) ? $payload['tasks'] : [];
$scope = $isValid ? (string)($payload['scope'] ?? 'roadmap') : 'roadmap';
$scopeTitle = $scope === 'status_report' ? 'Executive Status Report' : 'External Roadmap';
$pageTitle = $isValid
    ? ('Dreambox Nexus // ' . (string)($project['project_key'] ?? 'PM') . ' ' . $scopeTitle)
    : 'Dreambox Nexus // Shared Link Unavailable';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow">
    <meta name="referrer" content="no-referrer">
    <title><?= htmlspecialchars($pageTitle, ENT_QUOTES, 'UTF-8') ?></title>
    <link rel="icon" type="image/x-icon" href="<?= $appBaseSafe ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= $appBaseSafe ?>/brand/favicon-32x32.png">
    <link rel="stylesheet" href="<?= $appBaseSafe ?>/css/theme.css">
    <link rel="stylesheet" href="<?= $appBaseSafe ?>/css/pm.css?v=<?= $pmCssVer ?>">
</head>
<body>
    <main class="container" data-csp-nonce="<?= $cspNonceSafe ?>">
        <?php if (!$isValid): ?>
            <header class="admin-header">
                <div>
                    <span class="brand-badge">DREAMBOX NEXUS // READ-ONLY SHARE</span>
                    <h1 class="h4 mt-1 mb-0">Shared Link Unavailable</h1>
                    <p class="small text-muted mb-0">This stakeholder share link is invalid, has expired, or was revoked by the workspace owner.</p>
                </div>
            </header>
            <section class="pm-section" aria-label="Share link status">
                <div class="pm-alert pm-alert-error" role="alert">
                    Access denied: Please request a fresh read-only share link from your project manager.
                </div>
            </section>
        <?php else: ?>
            <?php
                $health = strtolower((string)($summary['health'] ?? 'green'));
                $healthLabel = $health === 'red' ? 'AT RISK' : ($health === 'amber' ? 'NEEDS ATTENTION' : 'ON TRACK');
                $overallPct = max(0, min(100, (int)($summary['progress_pct'] ?? 0)));
            ?>
            <header class="admin-header">
                <div>
                    <div>
                        <span class="pm-key-badge"><?= htmlspecialchars((string)($project['project_key'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
                        <span class="brand-badge">READ-ONLY // <?= htmlspecialchars(strtoupper(str_replace('_', ' ', $scope)), ENT_QUOTES, 'UTF-8') ?></span>
                        <span class="pm-badge pm-badge--<?= htmlspecialchars($health, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($healthLabel, ENT_QUOTES, 'UTF-8') ?></span>
                    </div>
                    <h1 class="h4 mt-1 mb-0"><?= htmlspecialchars((string)($project['name'] ?? 'Project Roadmap'), ENT_QUOTES, 'UTF-8') ?></h1>
                    <span class="small text-muted">
                        <?= htmlspecialchars($scopeTitle, ENT_QUOTES, 'UTF-8') ?>
                        <?php if (!empty($share['label'])): ?>
                            · <?= htmlspecialchars((string)$share['label'], ENT_QUOTES, 'UTF-8') ?>
                        <?php endif; ?>
                        · Snapshot <?= htmlspecialchars((string)($payload['generated_at'] ?? gmdate('Y-m-d H:i:s')), ENT_QUOTES, 'UTF-8') ?> UTC
                        <?php if (!empty($share['expires_at'])): ?>
                            · Link expires <?= htmlspecialchars(substr((string)$share['expires_at'], 0, 10), ENT_QUOTES, 'UTF-8') ?>
                        <?php endif; ?>
                    </span>
                </div>
            </header>

            <!-- Executive KPI Strip -->
            <section class="pm-section" aria-label="Executive summary">
                <div class="pm-grid">
                    <article class="pm-card">
                        <span class="small text-muted">Overall Completion</span>
                        <h2 class="h4 mt-1 mb-1"><?= $overallPct ?>%</h2>
                        <svg class="pm-progress-svg" viewBox="0 0 100 8" preserveAspectRatio="none" role="img" aria-label="Overall progress <?= $overallPct ?> percent">
                            <rect class="pm-progress-track" x="0" y="0" width="100" height="8" rx="4"></rect>
                            <rect class="pm-progress-fill" x="0" y="0" width="<?= $overallPct ?>" height="8" rx="4"></rect>
                        </svg>
                    </article>
                    <article class="pm-card">
                        <span class="small text-muted">Deliverables Completed</span>
                        <h2 class="h4 mt-1 mb-0"><?= (int)($summary['tasks_done'] ?? 0) ?> / <?= (int)($summary['tasks_total'] ?? 0) ?></h2>
                        <span class="small text-muted"><?= (int)($summary['tasks_in_progress'] ?? 0) ?> in progress</span>
                    </article>
                    <article class="pm-card">
                        <span class="small text-muted">Schedule Attention</span>
                        <h2 class="h4 mt-1 mb-0"><?= (int)($summary['tasks_overdue'] ?? 0) ?> Overdue</h2>
                        <span class="small text-muted"><?= (int)($summary['tasks_blocked'] ?? 0) ?> blocked items</span>
                    </article>
                    <article class="pm-card">
                        <span class="small text-muted">Milestones</span>
                        <h2 class="h4 mt-1 mb-0"><?= (int)($summary['milestones_total'] ?? 0) ?></h2>
                        <span class="small text-muted">Status: <?= htmlspecialchars(strtoupper((string)($project['status'] ?? 'active')), ENT_QUOTES, 'UTF-8') ?></span>
                    </article>
                </div>
            </section>

            <!-- Native SVG Timeline Overview -->
            <?php
                $timelineRows = [];
                $allDates = [];
                $today = gmdate('Y-m-d');
                foreach ($milestones as $m) {
                    $s = (string)($m['start_date'] ?: $today);
                    $e = (string)($m['due_date'] ?: gmdate('Y-m-d', (int)strtotime($s . ' +14 days')));
                    $allDates[] = $s;
                    $allDates[] = $e;
                    $timelineRows[] = [
                        'kind' => 'Milestone',
                        'label' => (string)($m['title'] ?? ''),
                        'start' => $s,
                        'end' => $e,
                        'pct' => (int)($m['progress_pct'] ?? 0),
                        'cssClass' => 'pm-gantt-bar--milestone',
                    ];
                }
                if ($scope === 'roadmap') {
                    foreach (array_slice($tasks, 0, 25) as $t) {
                        if (empty($t['start_date']) && empty($t['due_date'])) {
                            continue;
                        }
                        $s = (string)($t['start_date'] ?: $today);
                        $e = (string)($t['due_date'] ?: gmdate('Y-m-d', (int)strtotime($s . ' +7 days')));
                        $allDates[] = $s;
                        $allDates[] = $e;
                        $timelineRows[] = [
                            'kind' => (string)($t['task_key'] ?? 'TASK'),
                            'label' => (string)($t['title'] ?? ''),
                            'start' => $s,
                            'end' => $e,
                            'pct' => (int)($t['progress_pct'] ?? 0),
                            'cssClass' => !empty($t['is_critical']) ? 'pm-gantt-bar--critical' : 'pm-gantt-bar--epic',
                        ];
                    }
                }
                $minTs = $allDates !== [] ? min(array_map(static fn(string $d): int => (int)strtotime($d . ' 00:00:00 UTC'), $allDates)) : (int)strtotime($today . ' 00:00:00 UTC');
                $maxTs = $allDates !== [] ? max(array_map(static fn(string $d): int => (int)strtotime($d . ' 00:00:00 UTC'), $allDates)) : (int)strtotime($today . ' +30 days');
                if ($maxTs <= $minTs) {
                    $maxTs = $minTs + (14 * 86400);
                }
                $spanSec = max(86400, $maxTs - $minTs);
                $rowH = 34;
                $topPad = 28;
                $leftW = 200;
                $chartW = 780;
                $plotW = $chartW - $leftW - 24;
                $svgHeight = max(120, $topPad + (count($timelineRows) * $rowH) + 20);
            ?>
            <section class="pm-section" aria-label="Roadmap timeline">
                <div class="pm-section-head">
                    <h2 class="h6 mb-0">Delivery Timeline</h2>
                    <span class="small text-muted">
                        <?= htmlspecialchars(gmdate('Y-m-d', $minTs), ENT_QUOTES, 'UTF-8') ?> → <?= htmlspecialchars(gmdate('Y-m-d', $maxTs), ENT_QUOTES, 'UTF-8') ?>
                    </span>
                </div>
                <?php if ($timelineRows === []): ?>
                    <div class="pm-empty">No scheduled milestones or roadmap items are published yet.</div>
                <?php else: ?>
                    <div class="pm-chart-wrap">
                        <svg class="pm-gantt-svg" viewBox="0 0 <?= $chartW ?> <?= $svgHeight ?>" role="img" aria-label="Shared project timeline">
                            <line class="pm-svg-axis" x1="<?= $leftW ?>" y1="<?= $topPad ?>" x2="<?= $chartW - 24 ?>" y2="<?= $topPad ?>"></line>
                            <text class="pm-svg-label" x="<?= $leftW ?>" y="18" text-anchor="start"><?= htmlspecialchars(gmdate('M d', $minTs), ENT_QUOTES, 'UTF-8') ?></text>
                            <text class="pm-svg-label" x="<?= $leftW + (int)($plotW / 2) ?>" y="18" text-anchor="middle"><?= htmlspecialchars(gmdate('M d', (int)(($minTs + $maxTs) / 2)), ENT_QUOTES, 'UTF-8') ?></text>
                            <text class="pm-svg-label" x="<?= $chartW - 24 ?>" y="18" text-anchor="end"><?= htmlspecialchars(gmdate('M d', $maxTs), ENT_QUOTES, 'UTF-8') ?></text>
                            <?php foreach ($timelineRows as $idx => $row): ?>
                                <?php
                                    $y = $topPad + 8 + ($idx * $rowH);
                                    $sTs = max($minTs, (int)strtotime($row['start'] . ' 00:00:00 UTC'));
                                    $eTs = max($sTs + 86400, (int)strtotime($row['end'] . ' 00:00:00 UTC'));
                                    $x = $leftW + (($sTs - $minTs) / $spanSec) * $plotW;
                                    $w = max(18, (($eTs - $sTs) / $spanSec) * $plotW);
                                    if ($x + $w > $chartW - 24) {
                                        $w = max(18, ($chartW - 24) - $x);
                                    }
                                    $fillW = round($w * ($row['pct'] / 100), 1);
                                    $shortLabel = strlen($row['label']) > 24 ? substr($row['label'], 0, 23) . '…' : $row['label'];
                                ?>
                                <text class="pm-svg-row-label" x="6" y="<?= $y + 14 ?>"><?= htmlspecialchars($row['kind'] . ': ' . $shortLabel, ENT_QUOTES, 'UTF-8') ?></text>
                                <rect class="pm-gantt-track" x="<?= round($x, 1) ?>" y="<?= $y ?>" width="<?= round($w, 1) ?>" height="18" rx="4"></rect>
                                <?php if ($fillW > 0): ?>
                                    <rect class="<?= htmlspecialchars($row['cssClass'], ENT_QUOTES, 'UTF-8') ?>" x="<?= round($x, 1) ?>" y="<?= $y ?>" width="<?= $fillW ?>" height="18" rx="4"></rect>
                                <?php endif; ?>
                                <text class="pm-svg-pct" x="<?= round($x + $w + 6, 1) ?>" y="<?= $y + 13 ?>"><?= (int)$row['pct'] ?>%</text>
                            <?php endforeach; ?>
                        </svg>
                    </div>
                <?php endif; ?>
            </section>

            <!-- Milestones -->
            <section class="pm-section" aria-label="Milestones">
                <h2 class="h6 mb-2">Milestones</h2>
                <?php if ($milestones === []): ?>
                    <div class="pm-empty">No milestones published for this workspace.</div>
                <?php else: ?>
                    <div class="pm-grid">
                        <?php foreach ($milestones as $m): ?>
                            <?php $mpct = max(0, min(100, (int)($m['progress_pct'] ?? 0))); ?>
                            <article class="pm-card">
                                <div class="pm-card-top">
                                    <span class="pm-badge pm-badge--<?= htmlspecialchars((string)($m['status'] ?? 'open'), ENT_QUOTES, 'UTF-8') ?>">
                                        <?= htmlspecialchars(strtoupper((string)($m['status'] ?? 'open')), ENT_QUOTES, 'UTF-8') ?>
                                    </span>
                                    <span class="small text-muted">Due: <?= htmlspecialchars((string)($m['due_date'] ?? 'Unscheduled'), ENT_QUOTES, 'UTF-8') ?></span>
                                </div>
                                <h3 class="pm-card-title"><?= htmlspecialchars((string)($m['title'] ?? ''), ENT_QUOTES, 'UTF-8') ?></h3>
                                <?php if (!empty($m['description'])): ?>
                                    <p class="pm-card-desc"><?= htmlspecialchars((string)$m['description'], ENT_QUOTES, 'UTF-8') ?></p>
                                <?php endif; ?>
                                <div class="pm-progress-row">
                                    <svg class="pm-progress-svg" viewBox="0 0 100 8" preserveAspectRatio="none" role="img" aria-label="Milestone progress <?= $mpct ?> percent">
                                        <rect class="pm-progress-track" x="0" y="0" width="100" height="8" rx="4"></rect>
                                        <rect class="pm-progress-fill" x="0" y="0" width="<?= $mpct ?>" height="8" rx="4"></rect>
                                    </svg>
                                    <span class="small text-muted"><?= $mpct ?>%</span>
                                </div>
                            </article>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </section>

            <!-- Deliverables Summary Table -->
            <section class="pm-section" aria-label="Deliverables">
                <h2 class="h6 mb-2">Key Deliverables</h2>
                <?php if ($tasks === []): ?>
                    <div class="pm-empty">No deliverables listed.</div>
                <?php else: ?>
                    <div class="pm-chart-wrap">
                        <table class="pm-sheet-table">
                            <thead>
                                <tr>
                                    <th>Key</th>
                                    <th>Deliverable</th>
                                    <th>Status</th>
                                    <th>Target Due</th>
                                    <th>Progress</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($tasks as $t): ?>
                                    <tr>
                                        <td><span class="pm-key-badge"><?= htmlspecialchars((string)($t['task_key'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span></td>
                                        <td>
                                            <?= htmlspecialchars((string)($t['title'] ?? ''), ENT_QUOTES, 'UTF-8') ?>
                                            <?php if (!empty($t['is_critical'])): ?>
                                                <span class="pm-badge pm-badge--high">CRITICAL</span>
                                            <?php endif; ?>
                                        </td>
                                        <td><?= htmlspecialchars(strtoupper(str_replace('_', ' ', (string)($t['status_slug'] ?? 'backlog'))), ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= htmlspecialchars((string)($t['due_date'] ?? '—'), ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= (int)($t['progress_pct'] ?? 0) ?>%</td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </section>

            <footer class="small text-muted mt-3 mb-3">
                Published securely via Dreambox Nexus Read-Only Stakeholder Share · Internal comments and private workspace data are excluded.
            </footer>
        <?php endif; ?>
    </main>
</body>
</html>
