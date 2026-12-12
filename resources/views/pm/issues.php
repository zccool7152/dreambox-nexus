<?php
require_once dirname(__DIR__) . '/partials/svg_icon.php';
$pageTitle = 'Dreambox Nexus // Report Issue & Status Tracker';
$includePmCss = true;
$pmIssuesJsFile = dirname(__DIR__, 3) . '/js/pm-issues.js';
$pmIssuesJsVer = is_file($pmIssuesJsFile) ? (int)filemtime($pmIssuesJsFile) : time();
$cspNonceAttr = htmlspecialchars((string)($nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8');
$stageOrder = ['vetting' => 0, 'queued' => 1, 'in_progress' => 2, 'review' => 3, 'resolved' => 4];
$stageLabels = ['Vetting', 'Queued', 'In Progress', 'In Review', 'Resolved'];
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
                 id="pmIssuesRoot"
                 data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">

                <header class="admin-header">
                    <div>
                        <span class="brand-badge">NEXUS PM // ISSUE INTAKE &amp; VETTING</span>
                        <h1 class="h4 mt-1 mb-0 nx-score-label-row"><?= nx_icon('inbox', 20) ?> <span>Report an Issue &amp; Track Progress</span></h1>
                        <span class="small text-muted">Submit issues directly into the project Vetting Queue and monitor general status updates here.</span>
                    </div>
                    <div class="pm-header-right">
                        <button type="button" id="pmIssuesRefreshBtn" class="pm-btn pm-btn-secondary">
                            <?= nx_icon('activity', 15) ?>
                            <span>Refresh Status</span>
                        </button>
                    </div>
                </header>

                <div id="pmIssuesBanner" class="pm-alert" role="status" aria-live="polite" hidden></div>

                <div class="pm-intake-grid">
                    <!-- Left: Issue Intake Form -->
                    <section class="pm-section pm-auto-card" aria-label="Report an issue">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0 nx-score-label-row"><?= nx_icon('plus', 16) ?> <span>Submit New Issue</span></h2>
                            <span class="pm-vet-lock-badge">VETTED INTAKE</span>
                        </div>

                        <form id="pmIssueReportForm" class="pm-form-stack">
                            <div class="pm-field">
                                <label for="pmIssueProject" class="form-label">Project</label>
                                <select id="pmIssueProject" name="project_id" class="pm-select" required>
                                    <?php if (empty($intakeProjects)): ?>
                                        <option value="">No active projects available</option>
                                    <?php else: ?>
                                        <?php foreach ($intakeProjects as $proj): ?>
                                            <option value="<?= htmlspecialchars((string)$proj['id'], ENT_QUOTES, 'UTF-8') ?>">
                                                <?= htmlspecialchars((string)$proj['project_key'] . ' — ' . (string)$proj['name'], ENT_QUOTES, 'UTF-8') ?>
                                            </option>
                                        <?php endforeach; ?>
                                    <?php endif; ?>
                                </select>
                            </div>

                            <div class="pm-field">
                                <label for="pmIssueTitle" class="form-label">Issue Summary</label>
                                <input type="text" id="pmIssueTitle" name="title" class="pm-input" minlength="3" maxlength="255" placeholder="Brief summary of the issue or request" required>
                            </div>

                            <div class="pm-field-row">
                                <div class="pm-field">
                                    <label for="pmIssueType" class="form-label">Category</label>
                                    <select id="pmIssueType" name="item_type" class="pm-select">
                                        <option value="bug">Bug / Defect</option>
                                        <option value="task">Task / Support</option>
                                        <option value="story">Feature Request</option>
                                    </select>
                                </div>
                                <div class="pm-field">
                                    <label for="pmIssuePriority" class="form-label">Urgency</label>
                                    <select id="pmIssuePriority" name="priority" class="pm-select">
                                        <option value="low">Low</option>
                                        <option value="medium" selected>Medium</option>
                                        <option value="high">High</option>
                                        <option value="critical">Critical</option>
                                    </select>
                                </div>
                            </div>

                            <div class="pm-field">
                                <label for="pmIssueDesc" class="form-label">Details (Optional)</label>
                                <textarea id="pmIssueDesc" name="description" class="pm-textarea" rows="4" maxlength="4000" placeholder="Steps to reproduce, expected behavior, or context..."></textarea>
                            </div>

                            <div class="pm-field">
                                <label for="pmIssueAttachment" class="form-label">Screenshot or Log File (Optional)</label>
                                <input type="file" id="pmIssueAttachment" name="attachment" class="pm-input" accept=".png,.jpg,.jpeg,.gif,.webp,.pdf,.txt,.log,.csv,.json">
                            </div>

                            <p class="small text-muted">
                                <?= nx_icon('shield-check', 14) ?>
                                Non-admin submissions are held in a locked Vetting Queue until an Admin or Project Owner approves them.
                            </p>

                            <button type="submit" id="pmIssueSubmitBtn" class="pm-btn pm-btn-primary"<?= empty($intakeProjects) ? ' disabled' : '' ?>>
                                <span>Submit to Vetting Queue</span>
                                <?= nx_icon('arrow-right', 15) ?>
                            </button>
                        </form>
                    </section>

                    <!-- Right: Privacy-Preserving Progress Tracker -->
                    <section class="pm-section pm-auto-card" aria-label="My reported issues">
                        <div class="pm-section-head">
                            <h2 class="h6 mb-0 nx-score-label-row"><?= nx_icon('layers', 16) ?> <span>My Reported Issues</span></h2>
                            <span class="small text-muted" id="pmIssuesCount"><?= count($myIssues) ?> tracked</span>
                        </div>

                        <div id="pmIssuesList" class="pm-issue-list">
                            <?php if (empty($myIssues)): ?>
                                <div class="pm-column-empty" id="pmIssuesEmpty">You haven't reported any issues yet. Submit one on the left to track its status here.</div>
                            <?php else: ?>
                                <?php foreach ($myIssues as $iss): ?>
                                    <?php
                                        $stage = (string)($iss['public_stage'] ?? 'vetting');
                                        $stepIdx = $stageOrder[$stage] ?? 0;
                                        $isDeclined = ($stage === 'declined');
                                    ?>
                                    <article class="pm-issue-tracker-card">
                                        <div class="pm-issue-tracker-top">
                                            <div>
                                                <div class="nx-score-label-row">
                                                    <span class="pm-key-badge"><?= htmlspecialchars((string)$iss['task_key'], ENT_QUOTES, 'UTF-8') ?></span>
                                                    <span class="small text-muted"><?= htmlspecialchars((string)$iss['project_name'], ENT_QUOTES, 'UTF-8') ?></span>
                                                </div>
                                                <h3 class="pm-task-title mt-1 mb-0"><?= htmlspecialchars((string)$iss['title'], ENT_QUOTES, 'UTF-8') ?></h3>
                                            </div>
                                            <span class="pm-issue-stage-pill pm-issue-stage--<?= htmlspecialchars($stage, ENT_QUOTES, 'UTF-8') ?>">
                                                <?= htmlspecialchars((string)$iss['public_status'], ENT_QUOTES, 'UTF-8') ?>
                                            </span>
                                        </div>

                                        <?php if (!$isDeclined): ?>
                                            <div class="pm-issue-steps" aria-label="Progress stages">
                                                <?php foreach ($stageLabels as $idx => $lbl): ?>
                                                    <?php
                                                        $cls = 'pm-issue-step';
                                                        if ($idx < $stepIdx) {
                                                            $cls .= ' is-done';
                                                        } elseif ($idx === $stepIdx) {
                                                            $cls .= ' is-current';
                                                        }
                                                    ?>
                                                    <div class="<?= $cls ?>">
                                                        <span class="pm-issue-step-bar"></span>
                                                        <span><?= htmlspecialchars($lbl, ENT_QUOTES, 'UTF-8') ?></span>
                                                    </div>
                                                <?php endforeach; ?>
                                            </div>
                                        <?php endif; ?>

                                        <div class="pm-task-foot">
                                            <span>Type: <?= htmlspecialchars(strtoupper((string)$iss['item_type']), ENT_QUOTES, 'UTF-8') ?> • Urgency: <?= htmlspecialchars(strtoupper((string)$iss['priority']), ENT_QUOTES, 'UTF-8') ?></span>
                                            <span>Updated: <?= htmlspecialchars((string)$iss['updated_at'], ENT_QUOTES, 'UTF-8') ?></span>
                                        </div>
                                    </article>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </div>
                    </section>
                </div>
            </div>
        </div>
    </div>

    <script nonce="<?= $cspNonceAttr ?>" src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-issues.js?v=<?= $pmIssuesJsVer ?>"></script>
</body>
</html>
