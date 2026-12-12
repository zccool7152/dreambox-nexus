<!DOCTYPE html>
<html lang="en">
<head>
    <?php
        $pageTitle = 'Dreambox Nexus // ' . (string)$project['project_key'] . ' Approvals & Ledger';
        $includePmCss = true;
        include dirname(__DIR__) . '/partials/head.php';
        $pmJsFile = dirname(__DIR__, 3) . '/js/pm-governance.js';
        $pmJsVer = is_file($pmJsFile) ? (int)filemtime($pmJsFile) : time();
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
                 id="pmGovRoot"
                 data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
                 data-project-id="<?= htmlspecialchars((string)$project['id'], ENT_QUOTES, 'UTF-8') ?>"
                 data-can-manage="<?= !empty($canManage) ? '1' : '0' ?>">

                <header class="admin-header">
                    <div>
                        <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div>
                            <span class="pm-key-badge"><?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?></span>
                            <span class="brand-badge">NEXUS PM // SPRINT 7</span>
                        </div>
                        <h1 class="h4 mt-1 mb-0"><?= htmlspecialchars((string)$project['name'], ENT_QUOTES, 'UTF-8') ?> — HITL Governance &amp; Ledger</h1>
                        <span class="small text-muted">Human-in-the-Loop Approval Gates, Time Tracking &amp; AI Agent Token/Cost Accounting</span>
                    </div>
                    <?php $pmSubnavActive = 'approvals'; include __DIR__ . '/partials/pm_subnav.php'; ?>
                </header>

                <div id="pmGovBanner" class="pm-alert" role="status" aria-live="polite" hidden></div>

                <?php
                    $totals = (array)($ledger['totals'] ?? []);
                    $pendingCount = 0;
                    foreach ($approvals as $ap) {
                        if (($ap['status'] ?? '') === 'pending') {
                            $pendingCount++;
                        }
                    }
                ?>

                <!-- Summary Metrics -->
                <section class="pm-stats-grid" aria-label="Governance and cost metrics">
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Pending HITL Gates</span>
                        <span class="pm-stat-value"><?= $pendingCount ?></span>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Logged Human Hours</span>
                        <span class="pm-stat-value"><?= htmlspecialchars(number_format((float)($totals['total_hours'] ?? 0), 2), ENT_QUOTES, 'UTF-8') ?> h</span>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">AI Agent Tokens</span>
                        <span class="pm-stat-value"><?= number_format((int)($totals['total_tokens'] ?? 0)) ?></span>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Total AI Cost (USD)</span>
                        <span class="pm-stat-value">$<?= htmlspecialchars(number_format((float)($totals['total_cost_usd'] ?? 0), 4), ENT_QUOTES, 'UTF-8') ?></span>
                    </div>
                </section>

                <!-- 0. Pending Vetting Queue (Non-Admin Issue Intake Triage) -->
                <?php $vettingList = (array)($vettingTasks ?? []); ?>
                <section class="pm-section pm-auto-card" aria-label="Pending Vetting Queue">
                    <div class="pm-section-head">
                        <div>
                            <h2 class="h6 mb-0">Issue Intake Vetting Queue (<?= count($vettingList) ?>)</h2>
                            <span class="small text-muted">Non-admin reported issues remain locked until approved or declined by an Admin or Project Owner.</span>
                        </div>
                    </div>
                    <?php if ($vettingList === []): ?>
                        <div class="pm-empty">No issues waiting in the Vetting Queue.</div>
                    <?php else: ?>
                        <div id="pmVettingTriageList" class="pm-auto-list">
                            <?php foreach ($vettingList as $vt): ?>
                                <article class="pm-approval-card" data-vet-task-id="<?= htmlspecialchars((string)$vt['id'], ENT_QUOTES, 'UTF-8') ?>">
                                    <div class="pm-section-head">
                                        <div>
                                            <span class="pm-key-badge"><?= htmlspecialchars((string)$vt['task_key'], ENT_QUOTES, 'UTF-8') ?></span>
                                            <strong><?= htmlspecialchars((string)$vt['title'], ENT_QUOTES, 'UTF-8') ?></strong>
                                            <span class="pm-badge pm-badge--open">VETTING LOCKED</span>
                                            <div class="pm-auto-meta">
                                                Type: <code><?= htmlspecialchars((string)($vt['item_type'] ?? 'bug'), ENT_QUOTES, 'UTF-8') ?></code>
                                                · Priority: <code><?= htmlspecialchars(strtoupper((string)($vt['priority'] ?? 'medium')), ENT_QUOTES, 'UTF-8') ?></code>
                                                · Submitted <?= htmlspecialchars((string)($vt['created_at'] ?? ''), ENT_QUOTES, 'UTF-8') ?>
                                            </div>
                                        </div>
                                        <?php if (!empty($canVet)): ?>
                                            <div class="pm-card-actions">
                                                <button type="button" class="pm-btn pm-btn-primary pm-btn-sm" data-vet-action="approve" data-vet-id="<?= htmlspecialchars((string)$vt['id'], ENT_QUOTES, 'UTF-8') ?>">Approve to Board</button>
                                                <button type="button" class="pm-btn pm-btn-danger pm-btn-sm" data-vet-action="decline" data-vet-id="<?= htmlspecialchars((string)$vt['id'], ENT_QUOTES, 'UTF-8') ?>">Decline</button>
                                            </div>
                                        <?php endif; ?>
                                    </div>
                                </article>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </section>

                <!-- 1. HITL Approval Queue -->
                <section class="pm-section pm-auto-card" aria-label="Human-in-the-Loop Approval Queue">
                    <div class="pm-section-head">
                        <div>
                            <h2 class="h6 mb-0">Human-in-the-Loop (HITL) Approval Queue</h2>
                            <span class="small text-muted">AI agents cannot self-approve or sign off on guarded transitions. Review before/after diffs below.</span>
                        </div>
                        <?php if ($approvals !== []): ?>
                            <div class="pm-view-toggle" role="tablist" aria-label="Filter approvals by status">
                                <button type="button" class="pm-view-btn is-active" data-apr-filter="all">All (<?= count($approvals) ?>)</button>
                                <button type="button" class="pm-view-btn" data-apr-filter="pending">Pending (<?= $pendingCount ?>)</button>
                                <button type="button" class="pm-view-btn" data-apr-filter="approved">Approved</button>
                                <button type="button" class="pm-view-btn" data-apr-filter="rejected">Rejected</button>
                            </div>
                        <?php endif; ?>
                    </div>

                    <?php if ($approvals === []): ?>
                        <div class="pm-empty">No approval requests have been submitted for this project yet.</div>
                    <?php else: ?>
                        <div id="pmApprovalFilterEmpty" class="pm-empty" hidden>No approval requests match this status filter.</div>
                        <div id="pmApprovalList" class="pm-auto-list">
                            <?php foreach ($approvals as $ap): ?>
                                <?php
                                    $st = (string)($ap['status'] ?? 'pending');
                                    $badgeClass = $st === 'approved' ? 'pm-badge--done' : ($st === 'rejected' ? 'pm-badge--missed' : 'pm-badge--open');
                                    $beforeJson = json_encode($ap['before_state'] ?? [], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
                                    $propJson = json_encode($ap['proposal'] ?? [], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
                                ?>
                                <article class="pm-approval-card" data-approval-id="<?= htmlspecialchars((string)$ap['id'], ENT_QUOTES, 'UTF-8') ?>" data-approval-status="<?= htmlspecialchars($st, ENT_QUOTES, 'UTF-8') ?>">
                                    <div class="pm-section-head">
                                        <div>
                                            <strong><?= htmlspecialchars((string)$ap['summary'], ENT_QUOTES, 'UTF-8') ?></strong>
                                            <span class="pm-badge <?= $badgeClass ?>"><?= htmlspecialchars(strtoupper($st), ENT_QUOTES, 'UTF-8') ?></span>
                                            <div class="pm-auto-meta">
                                                Action: <code><?= htmlspecialchars((string)$ap['action_type'], ENT_QUOTES, 'UTF-8') ?></code>
                                                · Requested by <code><?= htmlspecialchars((string)$ap['requester_id'], ENT_QUOTES, 'UTF-8') ?></code> (<?= htmlspecialchars((string)$ap['requester_type'], ENT_QUOTES, 'UTF-8') ?>)
                                                · <?= htmlspecialchars((string)$ap['created_at'], ENT_QUOTES, 'UTF-8') ?>
                                            </div>
                                        </div>
                                    </div>
                                    <div class="pm-diff-grid">
                                        <div>
                                            <span class="pm-label">Current State (Before)</span>
                                            <pre class="pm-code-block pm-code-block--sm"><?= htmlspecialchars((string)$beforeJson, ENT_QUOTES, 'UTF-8') ?></pre>
                                        </div>
                                        <div>
                                            <span class="pm-label">Proposed Change (After)</span>
                                            <pre class="pm-code-block pm-code-block--sm"><?= htmlspecialchars((string)$propJson, ENT_QUOTES, 'UTF-8') ?></pre>
                                        </div>
                                    </div>
                                    <?php if ($st === 'pending' && !empty($canManage)): ?>
                                        <div class="pm-approval-controls">
                                            <input type="text" class="pm-input pm-approval-reason" placeholder="Decision note or rejection reason...">
                                            <button type="button" class="pm-btn pm-btn-primary pm-btn-sm" data-apr-action="approve" data-apr-id="<?= htmlspecialchars((string)$ap['id'], ENT_QUOTES, 'UTF-8') ?>">Approve</button>
                                            <button type="button" class="pm-btn pm-btn-danger pm-btn-sm" data-apr-action="reject" data-apr-id="<?= htmlspecialchars((string)$ap['id'], ENT_QUOTES, 'UTF-8') ?>">Reject</button>
                                        </div>
                                    <?php elseif (!empty($ap['reviewer_id'])): ?>
                                        <div class="pm-auto-meta">
                                            Decided by <code><?= htmlspecialchars((string)$ap['reviewer_id'], ENT_QUOTES, 'UTF-8') ?></code>
                                            <?php if (!empty($ap['decision_reason'])): ?>
                                                — <?= htmlspecialchars((string)$ap['decision_reason'], ENT_QUOTES, 'UTF-8') ?>
                                            <?php endif; ?>
                                        </div>
                                    <?php endif; ?>
                                </article>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </section>

                <!-- 2. Time Tracking & AI Cost Breakdown -->
                <div class="pm-split-grid">
                    <section class="pm-section pm-auto-card" aria-label="Log Time Entry">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0">Log Time Entry</h2>
                            <span class="small text-muted"><?= (int)($totals['total_minutes'] ?? 0) ?> total min</span>
                        </div>
                        <?php if ($tasks === []): ?>
                            <div class="pm-empty">Create a work item on the Kanban Board first to log time entries.</div>
                        <?php else: ?>
                            <form id="pmTimeForm" class="pm-auto-form">
                                <div class="pm-field">
                                    <label class="pm-label" for="pmTimeTask">Work Item</label>
                                    <select id="pmTimeTask" class="pm-select" required>
                                        <?php foreach ($tasks as $t): ?>
                                            <option value="<?= htmlspecialchars((string)$t['id'], ENT_QUOTES, 'UTF-8') ?>">
                                                <?= htmlspecialchars((string)$t['task_key'] . ' — ' . (string)$t['title'], ENT_QUOTES, 'UTF-8') ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </select>
                                </div>
                                <div class="pm-form-grid-2">
                                    <div class="pm-field">
                                        <label class="pm-label" for="pmTimeMinutes">Minutes</label>
                                        <input type="number" id="pmTimeMinutes" class="pm-input" min="1" max="14400" value="30" required>
                                    </div>
                                    <div class="pm-field">
                                        <label class="pm-label" for="pmTimeNote">Note</label>
                                        <input type="text" id="pmTimeNote" class="pm-input" placeholder="e.g. Security review">
                                    </div>
                                </div>
                                <button type="submit" class="pm-btn pm-btn-primary">+ Log Time</button>
                            </form>
                        <?php endif; ?>
                    </section>

                    <section class="pm-section pm-auto-card" aria-label="AI Model Cost Breakdown">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0">AI Agent Cost by Model</h2>
                            <span class="small text-muted"><?= (int)($totals['agent_calls'] ?? 0) ?> recorded run(s)</span>
                        </div>
                        <?php $byModel = (array)($ledger['by_model'] ?? []); ?>
                        <?php if ($byModel === []): ?>
                            <div class="pm-empty">No AI agent token/cost usage logs recorded yet.</div>
                        <?php else: ?>
                            <div class="pm-auto-list">
                                <?php foreach ($byModel as $modelName => $mStats): ?>
                                    <div class="pm-auto-item">
                                        <div class="pm-auto-item-main">
                                            <strong><?= htmlspecialchars((string)$modelName, ENT_QUOTES, 'UTF-8') ?></strong>
                                            <div class="pm-auto-meta">
                                                <?= (int)$mStats['calls'] ?> call(s) · <?= number_format((int)$mStats['total_tokens']) ?> tokens
                                            </div>
                                        </div>
                                        <span class="pm-points-pill">$<?= htmlspecialchars(number_format((float)$mStats['cost_usd'], 4), ENT_QUOTES, 'UTF-8') ?></span>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                    </section>
                </div>
            </div>
        </div>
    </div>

    <?php $pmGovNonce = htmlspecialchars((string)($cspNonce ?? $nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8'); ?>
    <script<?= $pmGovNonce !== '' ? ' nonce="' . $pmGovNonce . '"' : '' ?> src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-governance.js?v=<?= $pmJsVer ?>"></script>
</body>
</html>
