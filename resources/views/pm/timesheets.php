<!DOCTYPE html>
<html lang="en">
<head>
    <?php
        $pageTitle = 'Dreambox Nexus // ' . (string)$project['project_key'] . ' Weekly Timesheets';
        $includePmCss = true;
        include dirname(__DIR__) . '/partials/head.php';
        $pmRootDir = dirname(__DIR__, 3);
        $pmTsJsVer = is_file($pmRootDir . '/js/pm-timesheets.js') ? (int)filemtime($pmRootDir . '/js/pm-timesheets.js') : time();
        $prevWeek = gmdate('Y-m-d', strtotime((string)$timesheet['week_start'] . ' -7 days'));
        $nextWeek = gmdate('Y-m-d', strtotime((string)$timesheet['week_start'] . ' +7 days'));
    ?>
    <link rel="stylesheet" href="<?= $escBase ?>/css/theme.css?v=<?= $nxThemeVer ?>">
    <link rel="stylesheet" href="<?= $escBase ?>/css/pm.css?v=<?= $nxPmVer ?>">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php include dirname(__DIR__) . '/partials/workspace_nav.php'; ?>
        <div class="nx-admin-main">
            <div class="container"
                 id="pmTimesheetRoot"
                 data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
                 data-project-id="<?= htmlspecialchars((string)$project['id'], ENT_QUOTES, 'UTF-8') ?>"
                 data-can-manage="<?= !empty($canManage) ? '1' : '0' ?>">

                <header class="admin-header">
                    <div>
                        <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div>
                            <span class="pm-key-badge"><?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?></span>
                            <span class="brand-badge">NEXUS PM // TIMESHEETS</span>
                        </div>
                        <h1 class="h4 mt-1 mb-0"><?= htmlspecialchars((string)$project['name'], ENT_QUOTES, 'UTF-8') ?> — Weekly Timesheet Grid</h1>
                        <span class="small text-muted">Mon–Sun Time Matrix · Planned vs Actual Hours · Live Cost Ledger Sync</span>
                    </div>
                    <?php $pmSubnavActive = 'timesheets'; include __DIR__ . '/partials/pm_subnav.php'; ?>
                </header>

                <div class="pm-toolbar">
                    <div class="pm-toolbar-filters">
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/timesheets?week_start=' . rawurlencode($prevWeek), ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-ghost pm-btn-sm">← Prev Week</a>
                        <strong><?= htmlspecialchars((string)$timesheet['week_start'], ENT_QUOTES, 'UTF-8') ?> → <?= htmlspecialchars((string)$timesheet['week_end'], ENT_QUOTES, 'UTF-8') ?></strong>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/timesheets?week_start=' . rawurlencode($nextWeek), ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-ghost pm-btn-sm">Next Week →</a>
                    </div>
                    <div class="pm-toolbar-actions">
                        <label class="pm-checkbox-row" title="Mark newly edited cells as billable">
                            <input type="checkbox" id="pmTsBillableToggle" checked>
                            Billable
                        </label>
                        <span id="pmTimesheetStatus" class="pm-sheet-status" aria-live="polite"></span>
                        <span class="pm-badge pm-badge--active">Week Total: <?= number_format((float)$timesheet['grand_week_hours'], 2) ?>h</span>
                    </div>
                </div>

                <div class="pm-table-wrap">
                    <table class="pm-table pm-sheet-table">
                        <thead>
                            <tr>
                                <th>Key</th>
                                <th>Task</th>
                                <?php foreach (($timesheet['days'] ?? []) as $day): ?>
                                    <th><?= htmlspecialchars((string)$day['short'] . ' ' . (string)$day['label'], ENT_QUOTES, 'UTF-8') ?></th>
                                <?php endforeach; ?>
                                <th>Week</th>
                                <th>Planned</th>
                                <th>Actual</th>
                                <th>Variance</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach (($timesheet['rows'] ?? []) as $row): ?>
                                <tr>
                                    <td><span class="pm-key-badge"><?= htmlspecialchars((string)$row['task_key'], ENT_QUOTES, 'UTF-8') ?></span></td>
                                    <td class="pm-ts-title"><?= htmlspecialchars((string)$row['title'], ENT_QUOTES, 'UTF-8') ?></td>
                                    <?php foreach (($timesheet['days'] ?? []) as $day): ?>
                                        <?php
                                            $dIso = (string)$day['date'];
                                            $hrs = (float)($row['days'][$dIso] ?? 0.0);
                                        ?>
                                        <td>
                                            <input type="number"
                                                   step="0.25"
                                                   min="0"
                                                   max="24"
                                                   class="pm-sheet-input pm-sheet-num pm-ts-input"
                                                   data-ts-task-id="<?= htmlspecialchars((string)$row['task_id'], ENT_QUOTES, 'UTF-8') ?>"
                                                   data-ts-date="<?= htmlspecialchars($dIso, ENT_QUOTES, 'UTF-8') ?>"
                                                   data-ts-existing="<?= number_format($hrs, 2, '.', '') ?>"
                                                   value="<?= $hrs > 0 ? number_format($hrs, 2, '.', '') : '' ?>"
                                                   placeholder="0"
                                                   <?= empty($canManage) ? 'disabled' : '' ?>>
                                        </td>
                                    <?php endforeach; ?>
                                    <td><strong><?= number_format((float)$row['week_hours'], 2) ?>h</strong></td>
                                    <td><?= number_format((float)$row['planned_hours'], 1) ?>h</td>
                                    <td><?= number_format((float)$row['actual_total_hours'], 2) ?>h</td>
                                    <td class="<?= (float)$row['variance_hours'] < 0 ? 'pm-var-neg' : 'pm-var-pos' ?>">
                                        <?= ((float)$row['variance_hours'] >= 0 ? '+' : '') . number_format((float)$row['variance_hours'], 1) ?>h
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                        <tfoot>
                            <tr class="pm-sheet-summary">
                                <td colspan="2">TOTALS</td>
                                <?php foreach (($timesheet['days'] ?? []) as $day): ?>
                                    <?php $dIso = (string)$day['date']; ?>
                                    <td><?= number_format((float)($timesheet['daily_totals'][$dIso] ?? 0.0), 2) ?>h</td>
                                <?php endforeach; ?>
                                <td><?= number_format((float)$timesheet['grand_week_hours'], 2) ?>h</td>
                                <td><?= number_format((float)$timesheet['grand_planned_hours'], 1) ?>h</td>
                                <td><?= number_format((float)$timesheet['grand_actual_hours'], 2) ?>h</td>
                                <td><?= number_format((float)$timesheet['grand_planned_hours'] - (float)$timesheet['grand_actual_hours'], 1) ?>h</td>
                            </tr>
                        </tfoot>
                    </table>
                </div>
            </div>
        </div>
    </div>

    <?php $pmTsNonce = htmlspecialchars((string)($cspNonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8'); ?>
    <script<?= $pmTsNonce !== '' ? ' nonce="' . $pmTsNonce . '"' : '' ?> src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-timesheets.js?v=<?= $pmTsJsVer ?>"></script>
</body>
</html>
