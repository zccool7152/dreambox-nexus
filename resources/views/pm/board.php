<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // <?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?> Board</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-16x16.png">
    <?php
        $pmRootDir = dirname(__DIR__, 3);
        $pmCssVer = is_file($pmRootDir . '/css/pm.css') ? (int)filemtime($pmRootDir . '/css/pm.css') : time();
        $pmBoardJsVer = is_file($pmRootDir . '/js/pm-board.js') ? (int)filemtime($pmRootDir . '/js/pm-board.js') : time();
        $pmViewsJsVer = is_file($pmRootDir . '/js/pm-views.js') ? (int)filemtime($pmRootDir . '/js/pm-views.js') : time();
        $pmCollabJsVer = is_file($pmRootDir . '/js/pm-collab.js') ? (int)filemtime($pmRootDir . '/js/pm-collab.js') : time();
        $pmPaletteJsVer = is_file($pmRootDir . '/js/pm-palette.js') ? (int)filemtime($pmRootDir . '/js/pm-palette.js') : time();
        $pmNotifJsVer = is_file($pmRootDir . '/js/pm-notifications.js') ? (int)filemtime($pmRootDir . '/js/pm-notifications.js') : time();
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
                 id="pmBoardRoot"
                 data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
                 data-project-id="<?= htmlspecialchars((string)$project['id'], ENT_QUOTES, 'UTF-8') ?>"
                 data-can-manage="<?= !empty($canManage) ? '1' : '0' ?>">

                <header class="admin-header">
                    <div>
                        <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div>
                            <span class="pm-key-badge"><?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?></span>
                            <span class="brand-badge">NEXUS PM // SPRINT 2</span>
                            <?php if (!empty($linkedGitRepo) && !empty($linkedGitRepo['id'])): ?>
                                <a href="<?= htmlspecialchars($appBase . '/git?repo=' . rawurlencode((string)$linkedGitRepo['id']), ENT_QUOTES, 'UTF-8') ?>"
                                   class="pm-quick-chip pm-quick-chip--git"
                                   title="Open linked Git repository: <?= htmlspecialchars((string)$linkedGitRepo['remote_url'], ENT_QUOTES, 'UTF-8') ?>">
                                    ⎇ <?= htmlspecialchars((string)$linkedGitRepo['name'], ENT_QUOTES, 'UTF-8') ?> (<?= htmlspecialchars((string)$linkedGitRepo['default_branch'], ENT_QUOTES, 'UTF-8') ?>)
                                </a>
                            <?php endif; ?>
                        </div>
                        <h1 class="h4 mt-1 mb-0"><?= htmlspecialchars((string)$project['name'], ENT_QUOTES, 'UTF-8') ?></h1>
                        <span class="small text-muted">Kanban Workflow, Dependency DAG, Optimistic Concurrency &amp; AI-Ready Work Items</span>
                    </div>
                    <div class="pm-header-right">
                        <?php $pmSubnavActive = 'board'; include __DIR__ . '/partials/pm_subnav.php'; ?>
                        <div class="pm-view-toggle" role="group" aria-label="Workspace view mode">
                            <button type="button" class="pm-view-btn is-active" data-pm-view="kanban">Kanban</button>
                            <button type="button" class="pm-view-btn" data-pm-view="sheet">Sheet</button>
                            <button type="button" class="pm-view-btn" data-pm-view="calendar">Calendar</button>
                            <button type="button" class="pm-view-btn" data-pm-view="list">List</button>
                        </div>
                    </div>
                </header>

                <div id="pmBoardBanner" class="pm-alert" role="status" aria-live="polite" hidden></div>

                <div class="pm-toolbar">
                    <div class="pm-toolbar-filters">
                        <input type="search" id="pmTaskSearch" class="pm-input pm-search" placeholder="Search by key, title, or label..." aria-label="Search work items">
                        <select id="pmPriorityFilter" class="pm-select" aria-label="Filter by priority">
                            <option value="">All Priorities</option>
                            <option value="critical">Critical</option>
                            <option value="high">High</option>
                            <option value="medium">Medium</option>
                            <option value="low">Low</option>
                        </select>
                        <select id="pmTypeFilter" class="pm-select" aria-label="Filter by item type">
                            <option value="">All Types</option>
                            <option value="epic">Epic</option>
                            <option value="story">Story</option>
                            <option value="task">Task</option>
                            <option value="bug">Bug</option>
                            <option value="subtask">Subtask</option>
                        </select>
                        <select id="pmAssigneeFilter" class="pm-select" aria-label="Filter by assignee">
                            <option value="">All Assignees</option>
                            <option value="__unassigned__">Unassigned</option>
                            <?php if (!empty($assignees['humans'])): ?>
                                <optgroup label="Team Members">
                                    <?php foreach ($assignees['humans'] as $h): ?>
                                        <option value="<?= htmlspecialchars((string)$h['id'], ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars((string)$h['name'], ENT_QUOTES, 'UTF-8') ?></option>
                                    <?php endforeach; ?>
                                </optgroup>
                            <?php endif; ?>
                            <?php if (!empty($assignees['agents'])): ?>
                                <optgroup label="AI Agents">
                                    <?php foreach ($assignees['agents'] as $ag): ?>
                                        <option value="<?= htmlspecialchars((string)$ag['id'], ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars((string)$ag['name'] . ' [AI]', ENT_QUOTES, 'UTF-8') ?></option>
                                    <?php endforeach; ?>
                                </optgroup>
                            <?php endif; ?>
                        </select>
                    </div>
                    <div class="pm-toolbar-actions">
                        <div id="pmNotifMount" class="pm-notif-mount"></div>
                        <button type="button" id="pmOpenProjectActivityBtn" class="pm-btn pm-btn-ghost">
                            Activity Log
                        </button>
                        <div class="pm-density-switch" role="group" aria-label="Card density">
                            <button type="button" class="pm-density-btn is-active" data-pm-density="comfortable" aria-pressed="true" title="Comfortable card spacing">Comfortable</button>
                            <button type="button" class="pm-density-btn" data-pm-density="compact" aria-pressed="false" title="Compact card spacing">Compact</button>
                        </div>
                        <?php if (!empty($canManage)): ?>
                            <button type="button" id="pmOpenCreateTaskBtn" class="pm-btn pm-btn-primary">
                                + New Work Item
                            </button>
                        <?php endif; ?>
                    </div>
                </div>

                <?php
                    $tasksByStatus = [];
                    foreach ($statuses as $st) {
                        $tasksByStatus[(string)$st['slug']] = [];
                    }
                    foreach ($tasks as $t) {
                        $slug = (string)($t['status_slug'] ?? 'todo');
                        if (!isset($tasksByStatus[$slug])) {
                            $tasksByStatus[$slug] = [];
                        }
                        $tasksByStatus[$slug][] = $t;
                    }
                ?>

                <!-- Kanban View -->
                <section id="pmKanbanView" class="pm-board" aria-label="Kanban workflow board">
                    <?php foreach ($statuses as $st): ?>
                        <?php
                            $slug = (string)$st['slug'];
                            $cat = preg_replace('/[^a-z0-9_]/', '', strtolower((string)($st['category'] ?? 'todo'))) ?: 'todo';
                            $colTasks = $tasksByStatus[$slug] ?? [];
                            $isVettingCol = ($slug === 'vetting');
                            $wipLimit = isset($st['wip_limit']) && $st['wip_limit'] !== null ? (int)$st['wip_limit'] : 0;
                            $isWipOver = $wipLimit > 0 && count($colTasks) > $wipLimit;
                        ?>
                        <div class="pm-column<?= $isVettingCol ? ' pm-column--vetting' : '' ?><?= $isWipOver ? ' is-wip-exceeded' : '' ?>"
                             data-pm-column="<?= htmlspecialchars($slug, ENT_QUOTES, 'UTF-8') ?>"
                             data-pm-col-name="<?= htmlspecialchars((string)$st['name'], ENT_QUOTES, 'UTF-8') ?>"
                             data-wip-limit="<?= $wipLimit ?>">
                            <div class="pm-column-head" title="Double-click to expand or restore this column">
                                <span class="pm-column-title">
                                    <span class="pm-stage-dot pm-stage-dot--<?= htmlspecialchars($cat, ENT_QUOTES, 'UTF-8') ?>"></span>
                                    <?= htmlspecialchars((string)$st['name'], ENT_QUOTES, 'UTF-8') ?>
                                    <?php if ($isVettingCol): ?>
                                        <span class="pm-vet-lock-badge" title="Locked until approved by an Admin or Project Owner">LOCKED</span>
                                    <?php endif; ?>
                                </span>
                                <span class="pm-column-head-actions">
                                    <span class="pm-column-count<?= $isWipOver ? ' is-wip-exceeded' : '' ?>" data-pm-col-count title="<?= $wipLimit > 0 ? 'WIP Limit: ' . $wipLimit : 'No WIP limit' ?>"><?= count($colTasks) ?><?= $wipLimit > 0 ? ' / ' . $wipLimit : '' ?></span>
                                    <button type="button"
                                            class="pm-col-expand-btn"
                                            data-pm-col-expand="<?= htmlspecialchars($slug, ENT_QUOTES, 'UTF-8') ?>"
                                            aria-label="Expand <?= htmlspecialchars((string)$st['name'], ENT_QUOTES, 'UTF-8') ?> column"
                                            aria-pressed="false"
                                            title="Expand column (or double-click header)">
                                        <svg class="pm-col-expand-ico" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="15 3 21 3 21 9"/><polyline points="9 21 3 21 3 15"/><line x1="21" y1="3" x2="14" y2="10"/><line x1="3" y1="21" x2="10" y2="14"/></svg>
                                        <svg class="pm-col-restore-ico" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 14 10 14 10 20"/><polyline points="20 10 14 10 14 4"/><line x1="14" y1="10" x2="21" y2="3"/><line x1="3" y1="21" x2="10" y2="14"/></svg>
                                    </button>
                                </span>
                            </div>
                            <?php if ($wipLimit > 0): ?>
                                <?php
                                    $wipRatio = count($colTasks) / max(1, $wipLimit);
                                    $wipState = $wipRatio > 1 ? 'over' : ($wipRatio >= 0.85 ? 'warn' : 'ok');
                                ?>
                                <div class="pm-wip-meter" title="WIP Capacity: <?= count($colTasks) ?> / <?= $wipLimit ?>">
                                    <progress class="pm-wip-progress pm-wip-progress--<?= $wipState ?>" value="<?= min(count($colTasks), $wipLimit) ?>" max="<?= $wipLimit ?>" aria-label="WIP limit usage"></progress>
                                </div>
                            <?php endif; ?>
                            <div class="pm-column-cards" data-pm-dropzone="<?= htmlspecialchars($slug, ENT_QUOTES, 'UTF-8') ?>">
                                <div class="pm-column-empty" data-pm-col-empty<?= !empty($colTasks) ? ' hidden' : '' ?>><?= $isVettingCol ? 'No pending issues' : 'No items' ?></div>
                                <?php foreach ($colTasks as $t): ?>
                                    <?php
                                        $tid = (string)$t['id'];
                                        $prio = preg_replace('/[^a-z]/', '', strtolower((string)($t['priority'] ?? 'medium'))) ?: 'medium';
                                        $type = (string)($t['item_type'] ?? 'task');
                                        $labels = (array)($t['labels'] ?? []);
                                        $assigneeId = trim((string)($t['assignee_id'] ?? ''));
                                        $assigneeLabel = $assigneeId !== '' ? (string)($assignees['labels'][$assigneeId] ?? $assigneeId) : 'Unassigned';
                                        $searchBlob = strtolower((string)$t['task_key'] . ' ' . (string)$t['title'] . ' ' . implode(' ', $labels) . ' ' . $assigneeLabel);
                                        $isLockedCard = $isVettingCol || (($t['metadata']['vetting_status'] ?? '') === 'pending');
                                    ?>
                                    <article class="pm-task-card pm-task-card--<?= htmlspecialchars($prio, ENT_QUOTES, 'UTF-8') ?><?= $isLockedCard ? ' pm-task-card--vetting-locked' : '' ?>"
                                             tabindex="0"
                                             draggable="<?= (!empty($canManage) && !$isLockedCard) ? 'true' : 'false' ?>"
                                             data-pm-task-card="<?= htmlspecialchars($tid, ENT_QUOTES, 'UTF-8') ?>"
                                             data-vetting-locked="<?= $isLockedCard ? '1' : '0' ?>"
                                             data-version="<?= (int)($t['version'] ?? 1) ?>"
                                             data-status="<?= htmlspecialchars($slug, ENT_QUOTES, 'UTF-8') ?>"
                                             data-priority="<?= htmlspecialchars($prio, ENT_QUOTES, 'UTF-8') ?>"
                                             data-type="<?= htmlspecialchars($type, ENT_QUOTES, 'UTF-8') ?>"
                                             data-assignee="<?= htmlspecialchars($assigneeId, ENT_QUOTES, 'UTF-8') ?>"
                                             data-search="<?= htmlspecialchars($searchBlob, ENT_QUOTES, 'UTF-8') ?>">
                                        <div class="pm-task-top">
                                            <span class="pm-key-badge"><?= htmlspecialchars((string)$t['task_key'], ENT_QUOTES, 'UTF-8') ?></span>
                                            <span class="pm-type-chip"><?= $isLockedCard ? 'VETTING' : htmlspecialchars($type, ENT_QUOTES, 'UTF-8') ?></span>
                                        </div>
                                        <h3 class="pm-task-title"><?= htmlspecialchars((string)$t['title'], ENT_QUOTES, 'UTF-8') ?></h3>
                                        <?php if (!empty($t['git_branch'])): ?>
                                            <div class="pm-card-branch-row" data-pm-card-branch>
                                                <span class="pm-branch-chip" title="Git branch: <?= htmlspecialchars((string)$t['git_branch'], ENT_QUOTES, 'UTF-8') ?>">⎇ <?= htmlspecialchars((string)$t['git_branch'], ENT_QUOTES, 'UTF-8') ?></span>
                                            </div>
                                        <?php endif; ?>
                                        <?php if ($isLockedCard && !empty($canVet)): ?>
                                            <div class="pm-vet-actions" data-pm-vet-bar>
                                                <button type="button" class="pm-vet-btn pm-vet-btn--approve" data-pm-vet-action="approve" data-task-id="<?= htmlspecialchars($tid, ENT_QUOTES, 'UTF-8') ?>">Approve</button>
                                                <button type="button" class="pm-vet-btn pm-vet-btn--decline" data-pm-vet-action="decline" data-task-id="<?= htmlspecialchars($tid, ENT_QUOTES, 'UTF-8') ?>">Decline</button>
                                            </div>
                                        <?php endif; ?>
                                        <div class="pm-task-foot">
                                            <span><?= htmlspecialchars(strtoupper($prio), ENT_QUOTES, 'UTF-8') ?><?= isset($t['story_points']) && $t['story_points'] !== null ? ' • ' . (int)$t['story_points'] . 'pt' : '' ?></span>
                                            <?php if (!empty($t['active_lease'])): ?>
                                                <?php $leaseHolder = (string)$t['active_lease']['holder_id']; $leaseLabel = (string)($assignees['labels'][$leaseHolder] ?? $leaseHolder); ?>
                                                <span class="pm-lease-chip" title="Leased by <?= htmlspecialchars($leaseLabel, ENT_QUOTES, 'UTF-8') ?>">Claimed: <?= htmlspecialchars($leaseLabel, ENT_QUOTES, 'UTF-8') ?></span>
                                            <?php elseif (!empty($t['is_blocked'])): ?>
                                                <span class="pm-blocked-chip" title="Blocked by <?= htmlspecialchars(implode(', ', (array)($t['open_blockers'] ?? [])), ENT_QUOTES, 'UTF-8') ?>">Blocked</span>
                                            <?php elseif ($assigneeId !== ''): ?>
                                                <span><?= htmlspecialchars($assigneeLabel, ENT_QUOTES, 'UTF-8') ?></span>
                                            <?php else: ?>
                                                <span>Unassigned</span>
                                            <?php endif; ?>
                                        </div>
                                    </article>
                                <?php endforeach; ?>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </section>

                <!-- List / Table View -->
                <section id="pmListView" class="pm-table-wrap" hidden aria-label="Work items list view">
                    <table class="pm-table">
                        <thead>
                            <tr>
                                <th>Key</th>
                                <th>Type</th>
                                <th>Title</th>
                                <th>Status</th>
                                <th>Priority</th>
                                <th>Assignee</th>
                                <th>Points</th>
                            </tr>
                        </thead>
                        <tbody id="pmListBody">
                            <?php foreach ($tasks as $t): ?>
                                <?php
                                    $tid = (string)$t['id'];
                                    $prio = strtolower((string)($t['priority'] ?? 'medium'));
                                    $type = (string)($t['item_type'] ?? 'task');
                                    $labels = (array)($t['labels'] ?? []);
                                    $assigneeId = trim((string)($t['assignee_id'] ?? ''));
                                    $assigneeLabel = $assigneeId !== '' ? (string)($assignees['labels'][$assigneeId] ?? $assigneeId) : 'Unassigned';
                                    $searchBlob = strtolower((string)$t['task_key'] . ' ' . (string)$t['title'] . ' ' . implode(' ', $labels) . ' ' . $assigneeLabel);
                                ?>
                                <tr tabindex="0"
                                    data-pm-task-row="<?= htmlspecialchars($tid, ENT_QUOTES, 'UTF-8') ?>"
                                    data-priority="<?= htmlspecialchars($prio, ENT_QUOTES, 'UTF-8') ?>"
                                    data-type="<?= htmlspecialchars($type, ENT_QUOTES, 'UTF-8') ?>"
                                    data-assignee="<?= htmlspecialchars($assigneeId, ENT_QUOTES, 'UTF-8') ?>"
                                    data-search="<?= htmlspecialchars($searchBlob, ENT_QUOTES, 'UTF-8') ?>">
                                    <td><span class="pm-key-badge"><?= htmlspecialchars((string)$t['task_key'], ENT_QUOTES, 'UTF-8') ?></span></td>
                                    <td><span class="pm-type-chip"><?= htmlspecialchars($type, ENT_QUOTES, 'UTF-8') ?></span></td>
                                    <td>
                                        <?= htmlspecialchars((string)$t['title'], ENT_QUOTES, 'UTF-8') ?>
                                        <?php if (!empty($t['git_branch'])): ?>
                                            <span class="pm-branch-chip" title="Git branch: <?= htmlspecialchars((string)$t['git_branch'], ENT_QUOTES, 'UTF-8') ?>">⎇ <?= htmlspecialchars((string)$t['git_branch'], ENT_QUOTES, 'UTF-8') ?></span>
                                        <?php endif; ?>
                                        <?php if (!empty($t['is_blocked'])): ?>
                                            <span class="pm-blocked-chip">Blocked</span>
                                        <?php endif; ?>
                                    </td>
                                    <td data-pm-row-status><?= htmlspecialchars((string)$t['status_slug'], ENT_QUOTES, 'UTF-8') ?></td>
                                    <td><?= htmlspecialchars(strtoupper($prio), ENT_QUOTES, 'UTF-8') ?></td>
                                    <td><?= htmlspecialchars($assigneeLabel, ENT_QUOTES, 'UTF-8') ?></td>
                                    <td><?= isset($t['story_points']) && $t['story_points'] !== null ? (int)$t['story_points'] : '—' ?></td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </section>

                <!-- Sheet (Editable Spreadsheet) View -->
                <section id="pmSheetView" class="pm-sheet-wrap" hidden aria-label="Work items spreadsheet view">
                    <div class="pm-sheet-bar">
                        <span class="small text-muted">Inline Spreadsheet — edit any cell to save immediately (live synced with Kanban &amp; Calendar).</span>
                        <span id="pmSheetSaveStatus" class="pm-sheet-status" aria-live="polite"></span>
                    </div>
                    <div class="pm-table-wrap">
                        <table class="pm-table pm-sheet-table">
                            <thead>
                                <tr>
                                    <th class="pm-sheet-sort" data-sheet-sort="task_key">Key</th>
                                    <th class="pm-sheet-sort" data-sheet-sort="title">Task Name</th>
                                    <th class="pm-sheet-sort" data-sheet-sort="status_slug">Status</th>
                                    <th class="pm-sheet-sort" data-sheet-sort="priority">Priority</th>
                                    <th class="pm-sheet-sort" data-sheet-sort="assignee_id">Assignee</th>
                                    <th class="pm-sheet-sort" data-sheet-sort="start_date">Start</th>
                                    <th class="pm-sheet-sort" data-sheet-sort="due_date">Due</th>
                                    <th class="pm-sheet-sort" data-sheet-sort="progress_pct">% Done</th>
                                    <th class="pm-sheet-sort" data-sheet-sort="estimated_hours">Est. Hrs</th>
                                    <th class="pm-sheet-sort" data-sheet-sort="story_points">Pts</th>
                                    <th>MS</th>
                                </tr>
                            </thead>
                            <tbody id="pmSheetBody"></tbody>
                            <tfoot id="pmSheetFoot"></tfoot>
                        </table>
                    </div>
                </section>

                <!-- Calendar Schedule View -->
                <section id="pmCalendarView" class="pm-cal-wrap" hidden aria-label="Work items calendar view">
                    <div class="pm-cal-head">
                        <div class="pm-cal-nav">
                            <button type="button" id="pmCalPrevBtn" class="pm-btn pm-btn-ghost pm-btn-sm">← Prev</button>
                            <button type="button" id="pmCalTodayBtn" class="pm-btn pm-btn-ghost pm-btn-sm">Today</button>
                            <button type="button" id="pmCalNextBtn" class="pm-btn pm-btn-ghost pm-btn-sm">Next →</button>
                        </div>
                        <h2 id="pmCalMonthLabel" class="h5 mb-0">Calendar</h2>
                        <span class="small text-muted">Click a task to open, or + on any day to schedule</span>
                    </div>
                    <div class="pm-cal-weekdays">
                        <span>Sun</span><span>Mon</span><span>Tue</span><span>Wed</span><span>Thu</span><span>Fri</span><span>Sat</span>
                    </div>
                    <div id="pmCalGrid" class="pm-cal-grid"></div>
                    <div id="pmCalUnscheduled" class="pm-cal-unscheduled"></div>
                </section>

                <div id="pmBoardFilterEmpty" class="pm-empty pm-filter-empty" hidden>
                    <h2 class="h5 mb-1">No Matching Work Items</h2>
                    <p class="small mb-2">No work items match your active search, priority, or type filters.</p>
                    <button type="button" id="pmBoardClearFiltersBtn" class="pm-btn pm-btn-ghost">Clear Filters</button>
                </div>
            </div>
        </div>
    </div>

    <!-- Create Work Item Modal -->
    <div id="pmCreateTaskModal" class="pm-modal-backdrop" hidden>
        <div class="pm-modal pm-modal-wide" role="dialog" aria-modal="true" aria-labelledby="pmCreateTaskHeading">
            <div class="pm-modal-head">
                <h2 id="pmCreateTaskHeading" class="h5 mb-0">New Work Item</h2>
                <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-task-modal aria-label="Close">✕</button>
            </div>
            <div id="pmCreateTaskError" class="pm-alert pm-alert-error" role="alert" aria-live="assertive" hidden></div>
            <form id="pmCreateTaskForm" class="pm-form-grid">
                <div class="pm-field">
                    <label for="pmNewTitle">Title</label>
                    <input id="pmNewTitle" name="title" class="pm-input" required minlength="2" maxlength="255" placeholder="Implement scoped agent lease heartbeat">
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmNewType">Item Type</label>
                        <select id="pmNewType" name="item_type" class="pm-select">
                            <option value="task">Task</option>
                            <option value="story">Story</option>
                            <option value="epic">Epic</option>
                            <option value="bug">Bug</option>
                            <option value="subtask">Subtask</option>
                        </select>
                    </div>
                    <div class="pm-field">
                        <label for="pmNewPriority">Priority</label>
                        <select id="pmNewPriority" name="priority" class="pm-select">
                            <option value="medium">Medium</option>
                            <option value="high">High</option>
                            <option value="critical">Critical</option>
                            <option value="low">Low</option>
                        </select>
                    </div>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmNewStatus">Workflow Status</label>
                        <select id="pmNewStatus" name="status_slug" class="pm-select">
                            <?php foreach ($statuses as $st): ?>
                                <option value="<?= htmlspecialchars((string)$st['slug'], ENT_QUOTES, 'UTF-8') ?>"<?= !empty($st['is_default']) ? ' selected' : '' ?>>
                                    <?= htmlspecialchars((string)$st['name'], ENT_QUOTES, 'UTF-8') ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="pm-field">
                        <label for="pmNewPoints">Story Points</label>
                        <input id="pmNewPoints" name="story_points" type="number" min="0" max="100" class="pm-input" placeholder="3">
                        <div class="pm-pts-pills" data-pm-pts-target="pmNewPoints">
                            <button type="button" class="pm-pts-pill" data-pm-pts="1">1</button>
                            <button type="button" class="pm-pts-pill" data-pm-pts="2">2</button>
                            <button type="button" class="pm-pts-pill" data-pm-pts="3">3</button>
                            <button type="button" class="pm-pts-pill" data-pm-pts="5">5</button>
                            <button type="button" class="pm-pts-pill" data-pm-pts="8">8</button>
                            <button type="button" class="pm-pts-pill" data-pm-pts="13">13</button>
                        </div>
                    </div>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmNewAssignee">Assignee</label>
                        <select id="pmNewAssignee" name="assignee_id" class="pm-select">
                            <option value="" data-assignee-type="human">Unassigned</option>
                            <?php if (!empty($assignees['humans'])): ?>
                                <optgroup label="Team Members">
                                    <?php foreach ($assignees['humans'] as $h): ?>
                                        <option value="<?= htmlspecialchars((string)$h['id'], ENT_QUOTES, 'UTF-8') ?>" data-assignee-type="human">
                                            <?= htmlspecialchars((string)$h['name'] . ' (' . (string)$h['role'] . ')', ENT_QUOTES, 'UTF-8') ?>
                                        </option>
                                    <?php endforeach; ?>
                                </optgroup>
                            <?php endif; ?>
                            <?php if (!empty($assignees['agents'])): ?>
                                <optgroup label="AI Agents">
                                    <?php foreach ($assignees['agents'] as $ag): ?>
                                        <option value="<?= htmlspecialchars((string)$ag['id'], ENT_QUOTES, 'UTF-8') ?>" data-assignee-type="agent">
                                            <?= htmlspecialchars((string)$ag['name'] . ($ag['slug'] !== '' ? ' (@' . (string)$ag['slug'] . ')' : '') . ' [AI]', ENT_QUOTES, 'UTF-8') ?>
                                        </option>
                                    <?php endforeach; ?>
                                </optgroup>
                            <?php endif; ?>
                        </select>
                        <input type="hidden" id="pmNewAssigneeType" name="assignee_type" value="human">
                    </div>
                    <div class="pm-field">
                        <label for="pmNewDueDate">Due Date</label>
                        <input id="pmNewDueDate" name="due_date" type="date" class="pm-input">
                    </div>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmNewSprint">Sprint</label>
                        <select id="pmNewSprint" name="sprint_id" class="pm-select">
                            <option value="">Backlog (No Sprint)</option>
                            <?php foreach (($sprints ?? []) as $sp): ?>
                                <option value="<?= htmlspecialchars((string)$sp['id'], ENT_QUOTES, 'UTF-8') ?>">
                                    <?= htmlspecialchars((string)$sp['name'] . ' (' . (string)$sp['status'] . ')', ENT_QUOTES, 'UTF-8') ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="pm-field">
                        <label for="pmNewParent">Parent Item (Optional)</label>
                        <select id="pmNewParent" name="parent_id" class="pm-select">
                            <option value="">None</option>
                            <?php foreach ($tasks as $t): ?>
                                <option value="<?= htmlspecialchars((string)$t['id'], ENT_QUOTES, 'UTF-8') ?>">
                                    <?= htmlspecialchars((string)$t['task_key'] . ' — ' . (string)$t['title'], ENT_QUOTES, 'UTF-8') ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                </div>
                <div class="pm-field">
                    <label for="pmNewDesc">Description</label>
                    <textarea id="pmNewDesc" name="description" class="pm-textarea" rows="3" placeholder="Context, design notes, and links..."></textarea>
                </div>
                <div class="pm-field">
                    <div class="pm-field-head">
                        <label for="pmNewAc">Acceptance Criteria</label>
                        <div class="pm-mode-switch" role="group" aria-label="New acceptance criteria editor mode">
                            <button type="button" class="pm-mode-btn is-active" data-pm-ac-mode="checklist" data-pm-ac-scope="new">Checkboxes</button>
                            <button type="button" class="pm-mode-btn" data-pm-ac-mode="text" data-pm-ac-scope="new">Text</button>
                        </div>
                    </div>
                    <textarea id="pmNewAc" name="acceptance_criteria" class="pm-textarea" rows="3" placeholder="- [ ] First requirement&#10;- [ ] Second requirement" hidden></textarea>
                    <div id="pmNewAcChecklistWrap" class="pm-checklist-wrap">
                        <div id="pmNewAcChecklist" class="pm-checklist"></div>
                        <div class="pm-check-add">
                            <input type="text" id="pmNewAcAddInput" class="pm-input" placeholder="Add checklist item...">
                            <button type="button" id="pmNewAcAddBtn" class="pm-btn pm-btn-ghost pm-btn-sm">+ Add</button>
                        </div>
                    </div>
                </div>
                <div class="pm-field">
                    <label for="pmNewLabels">Labels (comma-separated)</label>
                    <input id="pmNewLabels" name="labels" class="pm-input" placeholder="backend, ai-ready, security">
                </div>
                <div class="pm-modal-foot">
                    <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-task-modal>Cancel</button>
                    <button type="submit" id="pmCreateTaskSubmitBtn" class="pm-btn pm-btn-primary">Create Work Item</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Dynamic Centered Work Item Modal -->
    <div id="pmTaskDrawer" class="pm-drawer-backdrop" hidden>
        <div id="pmTaskDialog" class="pm-drawer" role="dialog" aria-modal="true" aria-labelledby="pmDrawerTitle">
            <div class="pm-modal-head pm-ticket-modal-head">
                <div class="pm-ticket-head-id">
                    <span id="pmTicketIdBadge" class="pm-ticket-id-pill" title="Ticket ID (also usable as Git branch name)">—</span>
                    <button type="button" id="pmCopyTicketIdBtn" class="pm-btn pm-btn-ghost pm-btn-sm" title="Copy Ticket ID">Copy ID</button>
                    <h2 id="pmDrawerTitle" class="h5 mb-0">Work Item</h2>
                </div>
                <div class="pm-ticket-head-actions">
                    <button type="button" id="pmTaskTimerBtn" class="pm-btn pm-btn-ghost pm-btn-sm" data-timer-running="0" title="Start or stop live work timer for this ticket">▶ Timer</button>
                    <button type="button" id="pmTaskWatchBtn" class="pm-btn pm-btn-ghost pm-btn-sm" aria-pressed="false" title="Watch this ticket for comment notifications">Watch</button>
                    <button type="button" id="pmCopyAgentBriefBtn" class="pm-btn pm-btn-ghost pm-btn-sm" title="Copy structured MCP Agent Brief for this ticket">Copy Agent Brief</button>
                    <button type="button" id="pmDrawerExpandBtn" class="pm-btn pm-btn-ghost pm-btn-sm" aria-pressed="false" title="Expand or restore ticket window">Expand</button>
                    <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-drawer aria-label="Close">✕</button>
                </div>
            </div>
            <div id="pmDrawerError" class="pm-alert pm-alert-error" role="alert" aria-live="assertive" hidden></div>

            <div class="pm-ticket-modal-body">
                <nav id="pmStatusStepper" class="pm-status-stepper" aria-label="Workflow status stepper">
                    <?php foreach ($statuses as $st): ?>
                        <?php $stSlug = (string)$st['slug']; ?>
                        <button type="button"
                                class="pm-stepper-step"
                                data-pm-step-status="<?= htmlspecialchars($stSlug, ENT_QUOTES, 'UTF-8') ?>"
                                aria-pressed="false">
                            <span class="pm-stepper-dot" aria-hidden="true"></span>
                            <span class="pm-stepper-label"><?= htmlspecialchars((string)$st['name'], ENT_QUOTES, 'UTF-8') ?></span>
                        </button>
                    <?php endforeach; ?>
                </nav>
                <form id="pmEditTaskForm" class="pm-ticket-grid">
                    <div class="pm-ticket-main">
                        <div class="pm-field">
                            <label for="pmEditTitle">Title</label>
                            <input id="pmEditTitle" name="title" class="pm-input pm-input-title" required minlength="2" maxlength="255">
                        </div>
                        <div class="pm-field">
                            <div class="pm-field-head">
                                <label for="pmEditDesc">Description</label>
                                <div class="pm-mode-switch" role="group" aria-label="Description display mode">
                                    <button type="button" class="pm-mode-btn is-active" data-pm-desc-mode="preview">Formatted Preview</button>
                                    <button type="button" class="pm-mode-btn" data-pm-desc-mode="text">Text</button>
                                </div>
                            </div>
                            <textarea id="pmEditDesc" name="description" class="pm-textarea" rows="7" hidden></textarea>
                            <div id="pmEditDescPreview" class="pm-md-preview"></div>
                        </div>
                        <div class="pm-field">
                            <div class="pm-field-head">
                                <label for="pmEditAc">Acceptance Criteria <span id="pmEditAcProgress" class="pm-check-progress" hidden></span></label>
                                <div class="pm-mode-switch" role="group" aria-label="Acceptance criteria editor mode">
                                    <button type="button" class="pm-mode-btn is-active" data-pm-ac-mode="checklist" data-pm-ac-scope="edit">Checkboxes</button>
                                    <button type="button" class="pm-mode-btn" data-pm-ac-mode="text" data-pm-ac-scope="edit">Text</button>
                                </div>
                            </div>
                            <textarea id="pmEditAc" name="acceptance_criteria" class="pm-textarea" rows="5" hidden></textarea>
                            <div id="pmEditAcChecklistWrap" class="pm-checklist-wrap">
                                <div id="pmEditAcChecklist" class="pm-checklist"></div>
                                <?php if (!empty($canManage)): ?>
                                    <div class="pm-check-add">
                                        <input type="text" id="pmEditAcAddInput" class="pm-input" placeholder="Add checklist item...">
                                        <button type="button" id="pmEditAcAddBtn" class="pm-btn pm-btn-ghost pm-btn-sm">+ Add</button>
                                    </div>
                                <?php endif; ?>
                            </div>
                        </div>
                    </div>

                    <aside class="pm-ticket-sidebar" aria-label="Work item details">
                        <div class="pm-form-row">
                            <div class="pm-field">
                                <label for="pmEditStatus">Status</label>
                                <select id="pmEditStatus" name="status_slug" class="pm-select">
                                    <?php foreach ($statuses as $st): ?>
                                        <option value="<?= htmlspecialchars((string)$st['slug'], ENT_QUOTES, 'UTF-8') ?>">
                                            <?= htmlspecialchars((string)$st['name'], ENT_QUOTES, 'UTF-8') ?>
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="pm-field">
                                <label for="pmEditPriority">Priority</label>
                                <select id="pmEditPriority" name="priority" class="pm-select">
                                    <option value="critical">Critical</option>
                                    <option value="high">High</option>
                                    <option value="medium">Medium</option>
                                    <option value="low">Low</option>
                                </select>
                            </div>
                        </div>
                        <div class="pm-form-row">
                            <div class="pm-field">
                                <label for="pmEditType">Item Type</label>
                                <select id="pmEditType" name="item_type" class="pm-select">
                                    <option value="epic">Epic</option>
                                    <option value="story">Story</option>
                                    <option value="task">Task</option>
                                    <option value="bug">Bug</option>
                                    <option value="subtask">Subtask</option>
                                </select>
                            </div>
                            <div class="pm-field">
                                <label for="pmEditPoints">Story Points</label>
                                <input id="pmEditPoints" name="story_points" type="number" min="0" max="100" class="pm-input">
                                <div class="pm-pts-pills" data-pm-pts-target="pmEditPoints">
                                    <button type="button" class="pm-pts-pill" data-pm-pts="1">1</button>
                                    <button type="button" class="pm-pts-pill" data-pm-pts="2">2</button>
                                    <button type="button" class="pm-pts-pill" data-pm-pts="3">3</button>
                                    <button type="button" class="pm-pts-pill" data-pm-pts="5">5</button>
                                    <button type="button" class="pm-pts-pill" data-pm-pts="8">8</button>
                                    <button type="button" class="pm-pts-pill" data-pm-pts="13">13</button>
                                </div>
                            </div>
                        </div>
                        <div class="pm-field">
                            <label for="pmEditAssignee">Assignee</label>
                            <select id="pmEditAssignee" name="assignee_id" class="pm-select">
                                <option value="" data-assignee-type="human">Unassigned</option>
                                <?php if (!empty($assignees['humans'])): ?>
                                    <optgroup label="Team Members">
                                        <?php foreach ($assignees['humans'] as $h): ?>
                                            <option value="<?= htmlspecialchars((string)$h['id'], ENT_QUOTES, 'UTF-8') ?>" data-assignee-type="human">
                                                <?= htmlspecialchars((string)$h['name'] . ' (' . (string)$h['role'] . ')', ENT_QUOTES, 'UTF-8') ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </optgroup>
                                <?php endif; ?>
                                <?php if (!empty($assignees['agents'])): ?>
                                    <optgroup label="AI Agents">
                                        <?php foreach ($assignees['agents'] as $ag): ?>
                                            <option value="<?= htmlspecialchars((string)$ag['id'], ENT_QUOTES, 'UTF-8') ?>" data-assignee-type="agent">
                                                <?= htmlspecialchars((string)$ag['name'] . ($ag['slug'] !== '' ? ' (@' . (string)$ag['slug'] . ')' : '') . ' [AI]', ENT_QUOTES, 'UTF-8') ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </optgroup>
                                <?php endif; ?>
                            </select>
                            <input type="hidden" id="pmEditAssigneeType" name="assignee_type" value="human">
                        </div>
                        <div class="pm-form-row">
                            <div class="pm-field">
                                <label for="pmEditStartDate">Start Date</label>
                                <input id="pmEditStartDate" name="start_date" type="date" class="pm-input">
                            </div>
                            <div class="pm-field">
                                <label for="pmEditDueDate">Due Date</label>
                                <input id="pmEditDueDate" name="due_date" type="date" class="pm-input">
                            </div>
                        </div>
                        <div class="pm-form-row">
                            <div class="pm-field">
                                <label for="pmEditProgress">% Complete</label>
                                <input id="pmEditProgress" name="progress_pct" type="number" min="0" max="100" class="pm-input" placeholder="0">
                            </div>
                            <div class="pm-field">
                                <label for="pmEditEstHours">Est. Hours</label>
                                <input id="pmEditEstHours" name="estimated_hours" type="number" min="0" max="1000" step="0.5" class="pm-input" placeholder="4.0">
                            </div>
                        </div>
                        <div class="pm-form-row">
                            <div class="pm-field">
                                <label for="pmEditSprint">Sprint</label>
                                <select id="pmEditSprint" name="sprint_id" class="pm-select">
                                    <option value="">Backlog (No Sprint)</option>
                                    <?php foreach (($sprints ?? []) as $sp): ?>
                                        <option value="<?= htmlspecialchars((string)$sp['id'], ENT_QUOTES, 'UTF-8') ?>">
                                            <?= htmlspecialchars((string)$sp['name'] . ' (' . (string)$sp['status'] . ')', ENT_QUOTES, 'UTF-8') ?>
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="pm-field">
                                <label for="pmEditMilestone">Milestone</label>
                                <label class="pm-inline-check"><input id="pmEditMilestone" name="is_milestone" type="checkbox" class="pm-check-box"> Mark as Milestone ◆</label>
                            </div>
                        </div>
                        <div class="pm-field">
                            <label for="pmEditParent">Parent Item</label>
                            <select id="pmEditParent" name="parent_id" class="pm-select">
                                <option value="">None</option>
                                <?php foreach ($tasks as $t): ?>
                                    <option value="<?= htmlspecialchars((string)$t['id'], ENT_QUOTES, 'UTF-8') ?>">
                                        <?= htmlspecialchars((string)$t['task_key'] . ' — ' . (string)$t['title'], ENT_QUOTES, 'UTF-8') ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="pm-field">
                            <label for="pmEditLabels">Labels (comma-separated)</label>
                            <div id="pmEditLabelChips" class="pm-label-chips"></div>
                            <input id="pmEditLabels" name="labels" class="pm-input" placeholder="backend, security, sprint-01">
                        </div>

                        <div id="pmGitBranchSection" class="pm-git-box" aria-label="Git branch integration">
                            <div class="pm-git-box-head">
                                <span class="pm-git-box-title">⎇ Git &amp; Branch</span>
                                <span id="pmGitTicketId" class="pm-key-badge">—</span>
                            </div>
                            <div id="pmGitRepoLabel" class="small text-muted">No Git repository linked to this project.</div>
                            <div id="pmGitActiveBranchWrap" class="pm-git-active-branch" hidden>
                                <div class="pm-git-branch-pill-row">
                                    <span id="pmGitActiveBranchName" class="pm-branch-chip"></span>
                                    <span id="pmGitActiveBranchBase" class="small text-muted"></span>
                                </div>
                                <div class="pm-git-branch-actions">
                                    <button type="button" id="pmCopyCheckoutBtn" class="pm-btn pm-btn-ghost pm-btn-sm">Copy Checkout</button>
                                    <a id="pmOpenGitWorkspaceLink" href="<?= htmlspecialchars($appBase . '/git', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-ghost pm-btn-sm">Git Workspace</a>
                                    <a id="pmOpenGitRemoteLink" href="#" target="_blank" rel="noopener noreferrer" class="pm-btn pm-btn-ghost pm-btn-sm" hidden>Remote ↗</a>
                                </div>
                            </div>
                            <?php if (!empty($canManage)): ?>
                                <div id="pmGitBranchControls" class="pm-git-branch-controls" hidden>
                                    <div class="pm-form-row">
                                        <div class="pm-field">
                                            <label for="pmGitBranchInput">Branch Name</label>
                                            <input id="pmGitBranchInput" type="text" class="pm-input pm-mono-input" placeholder="NEXUS-1" autocomplete="off">
                                        </div>
                                        <div class="pm-field">
                                            <label for="pmGitBaseBranchInput">Base Branch</label>
                                            <input id="pmGitBaseBranchInput" type="text" class="pm-input pm-mono-input" placeholder="main" autocomplete="off">
                                        </div>
                                    </div>
                                    <div class="pm-git-branch-actions">
                                        <button type="button" id="pmGenerateBranchBtn" class="pm-btn pm-btn-primary pm-btn-sm">Generate Branch</button>
                                        <button type="button" id="pmLinkBranchOnlyBtn" class="pm-btn pm-btn-ghost pm-btn-sm" title="Record branch name on this ticket without pushing to remote">Link Name Only</button>
                                    </div>
                                </div>
                            <?php endif; ?>
                            <div id="pmGitBranchUnlinkedHint" class="small text-muted" hidden>
                                Tie a Git repository to this project in <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>">Project Settings</a> to generate ticket branches.
                            </div>
                            <div id="pmGitBranchMsg" class="small" role="status" aria-live="polite" hidden></div>
                        </div>

                        <?php if (!empty($canManage)): ?>
                            <div class="pm-modal-foot pm-ticket-sidebar-foot">
                                <button type="button" id="pmDeleteTaskBtn" class="pm-btn pm-btn-danger">Delete Item</button>
                                <button type="submit" id="pmEditTaskSubmitBtn" class="pm-btn pm-btn-primary">Save Changes</button>
                            </div>
                        <?php endif; ?>
                    </aside>
                </form>

                <div class="pm-ticket-bottom-grid">
                    <div class="pm-ticket-collab-col">
                        <?php include __DIR__ . '/partials/task_drawer.php'; ?>
                    </div>
                    <aside class="pm-ticket-deps-col" aria-label="Task dependencies">
                        <hr class="pm-divider">
                        <h3 class="h6 mb-1">Dependencies (DAG Cycle-Protected)</h3>
                        <div id="pmDepList" class="pm-dep-list"></div>

                        <?php if (!empty($canManage)): ?>
                            <form id="pmAddDepForm" class="pm-form-grid">
                                <div class="pm-field">
                                    <label for="pmDepDir">Relation</label>
                                    <select id="pmDepDir" name="direction" class="pm-select">
                                        <option value="blocks">This item blocks</option>
                                        <option value="blocked_by">This item is blocked by</option>
                                    </select>
                                </div>
                                <div class="pm-field">
                                    <label for="pmDepTarget">Target Task</label>
                                    <select id="pmDepTarget" name="target_task_id" class="pm-select" required>
                                        <option value="">Select task...</option>
                                        <?php foreach ($tasks as $t): ?>
                                            <option value="<?= htmlspecialchars((string)$t['id'], ENT_QUOTES, 'UTF-8') ?>">
                                                <?= htmlspecialchars((string)$t['task_key'] . ' — ' . (string)$t['title'], ENT_QUOTES, 'UTF-8') ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </select>
                                </div>
                                <button type="submit" id="pmAddDepSubmitBtn" class="pm-btn pm-btn-ghost pm-btn-full">Add Dependency Edge</button>
                            </form>
                        <?php endif; ?>
                    </aside>
                </div>
            </div>
        </div>
    </div>

    <!-- Workspace Activity Stream Modal -->
    <div id="pmProjectActivityModal" class="pm-modal-backdrop" hidden>
        <div class="pm-modal pm-modal-wide" role="dialog" aria-modal="true" aria-labelledby="pmProjectActivityHeading">
            <div class="pm-modal-head">
                <h2 id="pmProjectActivityHeading" class="h5 mb-0">Workspace Activity Stream</h2>
                <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-activity-modal aria-label="Close">✕</button>
            </div>
            <div class="pm-activity-toolbar">
                <div class="pm-mode-switch" role="group" aria-label="Filter activity by actor type">
                    <button type="button" class="pm-mode-btn is-active" data-pm-act-filter="all">All</button>
                    <button type="button" class="pm-mode-btn" data-pm-act-filter="agent">AI Agents</button>
                    <button type="button" class="pm-mode-btn" data-pm-act-filter="human">Humans</button>
                </div>
                <button type="button" id="pmRefreshProjectActivityBtn" class="pm-btn pm-btn-ghost pm-btn-sm">Refresh</button>
            </div>
            <div id="pmProjectActivityList" class="pm-activity-list pm-activity-scroll"></div>
        </div>
    </div>

    <?php $pmBoardNonce = htmlspecialchars((string)(\Nexus\Security\Headers::getNonce() ?: ''), ENT_QUOTES, 'UTF-8'); ?>
    <script id="pmAssigneeLabelsData" type="application/json"<?= $pmBoardNonce !== '' ? ' nonce="' . $pmBoardNonce . '"' : '' ?>><?= json_encode($assignees['labels'] ?? [], JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_SLASHES) ?></script>
    <script id="pmBoardStateData" type="application/json"<?= $pmBoardNonce !== '' ? ' nonce="' . $pmBoardNonce . '"' : '' ?>><?= json_encode(['tasks' => $tasks, 'statuses' => $statuses, 'assignees' => $assignees], JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_SLASHES) ?></script>
    <script src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-board.js?v=<?= $pmBoardJsVer ?>"<?= $pmBoardNonce !== '' ? ' nonce="' . $pmBoardNonce . '"' : '' ?>></script>
    <script src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-views.js?v=<?= $pmViewsJsVer ?>"<?= $pmBoardNonce !== '' ? ' nonce="' . $pmBoardNonce . '"' : '' ?>></script>
    <script src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-collab.js?v=<?= $pmCollabJsVer ?>"<?= $pmBoardNonce !== '' ? ' nonce="' . $pmBoardNonce . '"' : '' ?>></script>
    <script src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-palette.js?v=<?= $pmPaletteJsVer ?>"<?= $pmBoardNonce !== '' ? ' nonce="' . $pmBoardNonce . '"' : '' ?>></script>
    <script src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-notifications.js?v=<?= $pmNotifJsVer ?>"<?= $pmBoardNonce !== '' ? ' nonce="' . $pmBoardNonce . '"' : '' ?>></script>
</body>
</html>
