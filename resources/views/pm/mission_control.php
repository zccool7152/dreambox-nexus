<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // <?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?> Agent Mission Control</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-16x16.png">
    <?php
        $pmRootDir = dirname(__DIR__, 3);
        $pmCssFile = $pmRootDir . '/css/pm.css';
        $pmCssVer = is_file($pmCssFile) ? (int)filemtime($pmCssFile) : time();
        $pmJsFile = $pmRootDir . '/js/pm-mission.js';
        $pmJsVer = is_file($pmJsFile) ? (int)filemtime($pmJsFile) : time();

        $activeLeases = (array)($mission['active_leases'] ?? []);
        $agents = (array)($mission['agents'] ?? []);
        $burn = (array)($mission['burn'] ?? []);
        $burnTotals = (array)($burn['totals'] ?? []);
        $burnByTask = (array)($burn['by_task'] ?? []);
        $pendingApprovals = (array)($mission['pending_approvals'] ?? []);
        $briefTasks = (array)($mission['tasks'] ?? []);
        $projectIdEsc = htmlspecialchars((string)$project['id'], ENT_QUOTES, 'UTF-8');
        $projectIdUrl = rawurlencode((string)$project['id']);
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
                 id="pmMissionRoot"
                 data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
                 data-project-id="<?= $projectIdEsc ?>"
                 data-can-manage="<?= !empty($canManage) ? '1' : '0' ?>">

                <header class="admin-header">
                    <div>
                        <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div>
                            <span class="pm-key-badge"><?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?></span>
                            <span class="brand-badge">NEXUS PM // MISSION CONTROL</span>
                        </div>
                        <h1 class="h4 mt-1 mb-0"><?= htmlspecialchars((string)$project['name'], ENT_QUOTES, 'UTF-8') ?> — Live AI Agent Mission Control</h1>
                        <span class="small text-muted">Active Lease Countdowns, HITL Governance Gates, AI Token/USD Burn &amp; 1-Click MCP Agent Briefs</span>
                    </div>
                    <nav class="pm-subnav" aria-label="Project views">
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . $projectIdUrl . '/board', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Board &amp; Sheet</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . $projectIdUrl . '/backlog', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Sprints</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . $projectIdUrl . '/roadmap', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Gantt &amp; Roadmap</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . $projectIdUrl . '/workload', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Workload</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . $projectIdUrl . '/approvals', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Approvals</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . $projectIdUrl . '/mission-control', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link is-active">Mission Control</a>
                    </nav>
                </header>

                <div id="pmMissionBanner" class="pm-alert" role="status" aria-live="polite" hidden></div>

                <div class="pm-toolbar">
                    <div class="pm-toolbar-filters">
                        <span class="pm-pill pm-pill-active">LIVE TELEMETRY</span>
                        <span class="small text-muted">
                            Agent Claims: <strong><?= !empty($project['agent_policy']['allow_agent_claims']) ? 'ENABLED' : 'DISABLED' ?></strong>
                            · HITL Gate: <strong><?= !empty($project['agent_policy']['require_human_approval']) ? 'REQUIRED' : 'POLICY-DRIVEN' ?></strong>
                            · Default Lease TTL: <strong><?= (int)($project['agent_policy']['default_lease_seconds'] ?? 900) ?>s</strong>
                        </span>
                    </div>
                    <div class="pm-toolbar-actions">
                        <a href="<?= htmlspecialchars($appBase . '/projects/agents', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-ghost">Manage Agent Tokens</a>
                        <button type="button" id="pmMissionRefreshBtn" class="pm-btn pm-btn-primary">Refresh Telemetry</button>
                    </div>
                </div>

                <!-- Summary KPI Cards -->
                <section class="pm-stats-grid" aria-label="Mission control metrics">
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Active Agent Leases</span>
                        <span class="pm-stat-value" id="mcStatLeases"><?= count($activeLeases) ?></span>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Registered AI Agents</span>
                        <span class="pm-stat-value" id="mcStatAgents"><?= count($agents) ?></span>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">Pending HITL Gates</span>
                        <span class="pm-stat-value" id="mcStatApprovals"><?= count($pendingApprovals) ?></span>
                    </div>
                    <div class="pm-stat-card">
                        <span class="pm-stat-label">AI Token / USD Burn</span>
                        <span class="pm-stat-value" id="mcStatBurn">
                            $<?= htmlspecialchars(number_format((float)($burnTotals['total_cost_usd'] ?? 0.0), 4), ENT_QUOTES, 'UTF-8') ?>
                        </span>
                        <span class="small text-muted" id="mcStatTokens">
                            <?= number_format((int)($burnTotals['total_tokens'] ?? 0)) ?> tokens (<?= (int)($burnTotals['agent_calls'] ?? 0) ?> calls)
                        </span>
                    </div>
                </section>

                <!-- 0. Live AI Agent Telemetry Cards (NEXUS-13) -->
                <?php if ($agents !== []): ?>
                    <?php
                        $leasesByAgent = [];
                        foreach ($activeLeases as $ls) {
                            $leasesByAgent[(string)($ls['holder_id'] ?? '')] = $ls;
                        }
                        $defaultTtl = max(60, (int)($project['agent_policy']['default_lease_seconds'] ?? 900));
                    ?>
                    <section class="pm-section" aria-label="Live AI Agent Telemetry">
                        <div class="pm-mc-telemetry-grid">
                            <?php foreach ($agents as $ag): ?>
                                <?php
                                    $agId = (string)($ag['id'] ?? '');
                                    $agLease = $leasesByAgent[$agId] ?? null;
                                    $isLeased = $agLease !== null;
                                    $remSec = $isLeased ? max(0, (int)($agLease['remaining_seconds'] ?? 0)) : 0;
                                    $ttlPct = $isLeased ? max(0, min(100, (int)round(($remSec / $defaultTtl) * 100))) : 0;
                                    $ttlCirc = 113.1;
                                    $ttlOffset = round($ttlCirc * (1 - ($ttlPct / 100)), 2);
                                    $ttlLabel = $isLeased ? (intdiv($remSec, 60) . 'm') : 'Idle';
                                ?>
                                <article class="pm-mc-agent-card<?= $isLeased ? ' is-leased' : '' ?>">
                                    <div class="pm-mc-agent-head">
                                        <div class="pm-mc-agent-id">
                                            <span class="pm-mc-pulse-dot<?= $isLeased ? ' is-leased' : ' is-idle' ?>" aria-hidden="true"></span>
                                            <div>
                                                <h3 class="pm-mc-agent-name"><?= htmlspecialchars((string)$ag['name'], ENT_QUOTES, 'UTF-8') ?></h3>
                                                <span class="small text-muted"><code><?= htmlspecialchars((string)$ag['slug'], ENT_QUOTES, 'UTF-8') ?></code></span>
                                            </div>
                                        </div>
                                        <div class="pm-mc-ttl-ring-wrap" title="<?= $isLeased ? 'Lease TTL remaining: ' . $remSec . 's' : 'No active lease' ?>">
                                            <svg class="pm-mc-ttl-ring" viewBox="0 0 44 44" role="img" aria-label="Lease TTL <?= htmlspecialchars($ttlLabel, ENT_QUOTES, 'UTF-8') ?>">
                                                <circle class="pm-ring-track" cx="22" cy="22" r="18" fill="none" stroke-width="4"></circle>
                                                <circle class="pm-ring-fill<?= $isLeased ? ' is-leased' : '' ?>" cx="22" cy="22" r="18" fill="none" stroke-width="4" stroke-linecap="round" stroke-dasharray="<?= $ttlCirc ?>" stroke-dashoffset="<?= $ttlOffset ?>" transform="rotate(-90 22 22)"></circle>
                                                <text class="pm-mc-ttl-text" x="22" y="25" text-anchor="middle"><?= htmlspecialchars($ttlLabel, ENT_QUOTES, 'UTF-8') ?></text>
                                            </svg>
                                        </div>
                                    </div>
                                    <div class="pm-mc-agent-body">
                                        <?php if ($isLeased): ?>
                                            <span class="pm-key-badge"><?= htmlspecialchars((string)($agLease['task_key'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
                                            <span class="pm-mc-agent-task"><?= htmlspecialchars((string)($agLease['task_title'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
                                        <?php else: ?>
                                            <span class="small text-muted">Standing by for next ready ticket</span>
                                        <?php endif; ?>
                                    </div>
                                    <div class="pm-mc-agent-foot">
                                        <span class="pm-mini-chip"><?= (int)($ag['calls'] ?? 0) ?> calls</span>
                                        <span class="pm-mini-chip"><?= number_format((int)($ag['total_tokens'] ?? 0)) ?> tok</span>
                                        <span class="pm-mini-chip pm-mini-chip--prog">$<?= htmlspecialchars(number_format((float)($ag['cost_usd'] ?? 0.0), 3), ENT_QUOTES, 'UTF-8') ?></span>
                                    </div>
                                </article>
                            <?php endforeach; ?>
                        </div>
                    </section>
                <?php endif; ?>

                <!-- 1. Active AI Agent Leases (with Live 1s Countdown & 1-Click Revoke) -->
                <section class="pm-section pm-auto-card" aria-label="Active AI Agent Leases">
                    <div class="pm-section-head">
                        <div>
                            <h2 class="h6 mb-0">Active AI Agent Leases (<span id="mcLeaseHeadingCount"><?= count($activeLeases) ?></span>)</h2>
                            <span class="small text-muted">Distributed mutex leases currently held on work items in this workspace. Countdowns update live every second.</span>
                        </div>
                    </div>
                    <div class="pm-table-wrap">
                        <table class="pm-table">
                            <thead>
                                <tr>
                                    <th>Ticket</th>
                                    <th>Agent / Holder</th>
                                    <th>Model</th>
                                    <th>Claimed (UTC)</th>
                                    <th>Expires In</th>
                                    <th>Action</th>
                                </tr>
                            </thead>
                            <tbody id="mcLeasesTbody">
                                <?php if ($activeLeases === []): ?>
                                    <tr id="mcLeasesEmptyRow">
                                        <td colspan="6" class="small text-muted">No active AI agent leases in this workspace right now.</td>
                                    </tr>
                                <?php else: ?>
                                    <?php foreach ($activeLeases as $ls): ?>
                                        <?php
                                            $rem = max(0, (int)($ls['remaining_seconds'] ?? 0));
                                            $mins = intdiv($rem, 60);
                                            $secs = $rem % 60;
                                            $countdownLabel = $rem > 0 ? sprintf('%dm %02ds', $mins, $secs) : 'Expired';
                                        ?>
                                        <tr data-mc-lease-row="<?= htmlspecialchars((string)$ls['task_id'], ENT_QUOTES, 'UTF-8') ?>">
                                            <td>
                                                <span class="pm-key-badge"><?= htmlspecialchars((string)$ls['task_key'], ENT_QUOTES, 'UTF-8') ?></span>
                                                <strong><?= htmlspecialchars((string)$ls['task_title'], ENT_QUOTES, 'UTF-8') ?></strong>
                                            </td>
                                            <td>
                                                <span class="pm-pill pm-pill-agent"><?= htmlspecialchars((string)$ls['agent_name'], ENT_QUOTES, 'UTF-8') ?></span>
                                                <span class="small text-muted"><?= htmlspecialchars((string)$ls['holder_type'], ENT_QUOTES, 'UTF-8') ?></span>
                                            </td>
                                            <td><code><?= htmlspecialchars((string)($ls['model_hint'] ?? '—'), ENT_QUOTES, 'UTF-8') ?></code></td>
                                            <td><?= htmlspecialchars((string)$ls['claimed_at'], ENT_QUOTES, 'UTF-8') ?></td>
                                            <td>
                                                <span class="pm-badge pm-badge--open"
                                                      data-mc-countdown="1"
                                                      data-expires-at="<?= (int)$ls['expires_at'] ?>"><?= htmlspecialchars($countdownLabel, ENT_QUOTES, 'UTF-8') ?></span>
                                            </td>
                                            <td>
                                                <?php if (!empty($canManage)): ?>
                                                    <button type="button"
                                                            class="pm-btn pm-btn-danger"
                                                            data-mc-revoke-lease="<?= htmlspecialchars((string)$ls['task_id'], ENT_QUOTES, 'UTF-8') ?>"
                                                            data-mc-task-key="<?= htmlspecialchars((string)$ls['task_key'], ENT_QUOTES, 'UTF-8') ?>">Revoke Lease</button>
                                                <?php else: ?>
                                                    <span class="small text-muted">Read-only</span>
                                                <?php endif; ?>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </section>

                <!-- 2. Pending HITL Approvals Queue -->
                <section class="pm-section pm-auto-card" aria-label="Pending HITL Approvals Queue">
                    <div class="pm-section-head">
                        <div>
                            <h2 class="h6 mb-0">Pending HITL Approvals Queue (<span id="mcApprovalHeadingCount"><?= count($pendingApprovals) ?></span>)</h2>
                            <span class="small text-muted">Human-in-the-Loop separation of duties: AI agents cannot self-approve guarded transitions.</span>
                        </div>
                    </div>
                    <div id="mcApprovalsList" class="pm-auto-list">
                        <?php if ($pendingApprovals === []): ?>
                            <div id="mcApprovalsEmpty" class="pm-empty">No pending HITL approvals in this workspace.</div>
                        <?php else: ?>
                            <?php foreach ($pendingApprovals as $ap): ?>
                                <?php
                                    $apIdEsc = htmlspecialchars((string)$ap['id'], ENT_QUOTES, 'UTF-8');
                                    $propJson = json_encode($ap['proposal'] ?? [], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}';
                                ?>
                                <article class="pm-approval-card" data-mc-approval-card="<?= $apIdEsc ?>">
                                    <div class="pm-section-head">
                                        <div>
                                            <span class="pm-key-badge"><?= htmlspecialchars((string)($ap['task_key'] ?? $ap['task_id']), ENT_QUOTES, 'UTF-8') ?></span>
                                            <strong><?= htmlspecialchars((string)$ap['summary'], ENT_QUOTES, 'UTF-8') ?></strong>
                                            <span class="pm-badge pm-badge--open">PENDING</span>
                                            <div class="pm-auto-meta">
                                                Action: <code><?= htmlspecialchars((string)$ap['action_type'], ENT_QUOTES, 'UTF-8') ?></code>
                                                · Requested by <strong><?= htmlspecialchars((string)($ap['requester_name'] ?? $ap['requester_id']), ENT_QUOTES, 'UTF-8') ?></strong> (<?= htmlspecialchars((string)$ap['requester_type'], ENT_QUOTES, 'UTF-8') ?>)
                                                · <?= htmlspecialchars((string)$ap['created_at'], ENT_QUOTES, 'UTF-8') ?>
                                            </div>
                                        </div>
                                    </div>
                                    <pre class="pm-code-block"><?= htmlspecialchars($propJson, ENT_QUOTES, 'UTF-8') ?></pre>
                                    <?php if (!empty($canManage)): ?>
                                        <div class="pm-toolbar">
                                            <input type="text"
                                                   class="pm-input pm-search"
                                                   data-mc-approval-reason="<?= $apIdEsc ?>"
                                                   placeholder="Decision note (required for rejection, optional for approval)"
                                                   aria-label="Decision reason for <?= $apIdEsc ?>">
                                            <div class="pm-card-actions">
                                                <button type="button"
                                                        class="pm-btn pm-btn-primary"
                                                        data-mc-decide-approval="<?= $apIdEsc ?>"
                                                        data-mc-decision="approve">Approve</button>
                                                <button type="button"
                                                        class="pm-btn pm-btn-danger"
                                                        data-mc-decide-approval="<?= $apIdEsc ?>"
                                                        data-mc-decision="reject">Reject</button>
                                            </div>
                                        </div>
                                    <?php endif; ?>
                                </article>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </div>
                </section>

                <!-- 3. 1-Click MCP Agent Brief Dispatcher -->
                <section class="pm-section pm-auto-card" aria-label="1-Click Agent Brief Dispatcher">
                    <div class="pm-section-head">
                        <div>
                            <h2 class="h6 mb-0">1-Click MCP Agent Execution Brief</h2>
                            <span class="small text-muted">Compile workspace rules, acceptance criteria, dependency blockers, lease &amp; budget status into a copy-ready agent prompt.</span>
                        </div>
                    </div>
                    <div class="pm-toolbar">
                        <div class="pm-toolbar-filters">
                            <label for="mcBriefTaskSelect" class="small text-muted">Target Work Item</label>
                            <select id="mcBriefTaskSelect" class="pm-select pm-search">
                                <option value="">Select a work item…</option>
                                <?php foreach ($briefTasks as $bt): ?>
                                    <option value="<?= htmlspecialchars((string)$bt['id'], ENT_QUOTES, 'UTF-8') ?>">
                                        <?= htmlspecialchars((string)$bt['task_key'] . ' — ' . (string)$bt['title'] . ' [' . (string)$bt['status_slug'] . ']', ENT_QUOTES, 'UTF-8') ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="pm-toolbar-actions">
                            <button type="button" id="mcLoadBriefBtn" class="pm-btn pm-btn-secondary">Preview Brief</button>
                            <button type="button" id="mcCopyBriefBtn" class="pm-btn pm-btn-primary">1-Click Copy Brief</button>
                        </div>
                    </div>
                    <pre id="mcBriefPreview" class="pm-code-block" hidden></pre>
                </section>

                <!-- 4. Token & USD Burn Per Task -->
                <section class="pm-section pm-auto-card" aria-label="AI Token and Cost Burn Per Task">
                    <div class="pm-section-head">
                        <div>
                            <h2 class="h6 mb-0">AI Token &amp; USD Burn Per Work Item</h2>
                            <span class="small text-muted">Aggregated LLM token consumption and USD spend attributed to each ticket.</span>
                        </div>
                    </div>
                    <div class="pm-table-wrap">
                        <table class="pm-table">
                            <thead>
                                <tr>
                                    <th>Ticket</th>
                                    <th>Status</th>
                                    <th>Agent Calls</th>
                                    <th>Total Tokens</th>
                                    <th>Spend (USD)</th>
                                    <th>Brief</th>
                                </tr>
                            </thead>
                            <tbody id="mcBurnByTaskTbody">
                                <?php if ($burnByTask === []): ?>
                                    <tr><td colspan="6" class="small text-muted">No AI agent usage has been logged for tasks in this workspace yet.</td></tr>
                                <?php else: ?>
                                    <?php foreach ($burnByTask as $row): ?>
                                        <tr>
                                            <td>
                                                <span class="pm-key-badge"><?= htmlspecialchars((string)$row['task_key'], ENT_QUOTES, 'UTF-8') ?></span>
                                                <strong><?= htmlspecialchars((string)$row['title'], ENT_QUOTES, 'UTF-8') ?></strong>
                                            </td>
                                            <td><code><?= htmlspecialchars((string)$row['status_slug'], ENT_QUOTES, 'UTF-8') ?></code></td>
                                            <td><?= (int)$row['calls'] ?></td>
                                            <td><?= number_format((int)$row['total_tokens']) ?></td>
                                            <td><strong>$<?= htmlspecialchars(number_format((float)$row['cost_usd'], 4), ENT_QUOTES, 'UTF-8') ?></strong></td>
                                            <td>
                                                <button type="button"
                                                        class="pm-btn pm-btn-ghost"
                                                        data-mc-copy-task-brief="<?= htmlspecialchars((string)$row['task_id'], ENT_QUOTES, 'UTF-8') ?>">Copy Brief</button>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </section>

                <!-- 5. Registered AI Agents & Per-Agent Burn -->
                <section class="pm-section pm-auto-card" aria-label="Registered AI Agent Roster and Burn">
                    <div class="pm-section-head">
                        <div>
                            <h2 class="h6 mb-0">Registered AI Agent Roster &amp; Burn (<?= count($agents) ?>)</h2>
                            <span class="small text-muted">Workspace membership, active lease count, and token/USD attribution per agent identity.</span>
                        </div>
                    </div>
                    <div class="pm-table-wrap">
                        <table class="pm-table">
                            <thead>
                                <tr>
                                    <th>Agent</th>
                                    <th>Model Hint</th>
                                    <th>Capabilities</th>
                                    <th>Active Leases</th>
                                    <th>Calls / Tokens</th>
                                    <th>Spend (USD)</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody id="mcAgentsTbody">
                                <?php if ($agents === []): ?>
                                    <tr><td colspan="7" class="small text-muted">No AI agents registered yet.</td></tr>
                                <?php else: ?>
                                    <?php foreach ($agents as $ag): ?>
                                        <tr>
                                            <td>
                                                <strong><?= htmlspecialchars((string)$ag['name'], ENT_QUOTES, 'UTF-8') ?></strong>
                                                <div class="small text-muted"><code><?= htmlspecialchars((string)$ag['slug'], ENT_QUOTES, 'UTF-8') ?></code></div>
                                            </td>
                                            <td><code><?= htmlspecialchars((string)($ag['model_hint'] ?? '—'), ENT_QUOTES, 'UTF-8') ?></code></td>
                                            <td><?= htmlspecialchars(implode(', ', (array)($ag['capabilities'] ?? [])) ?: '—', ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><?= (int)($ag['active_lease_count'] ?? 0) ?></td>
                                            <td><?= (int)($ag['calls'] ?? 0) ?> · <?= number_format((int)($ag['total_tokens'] ?? 0)) ?></td>
                                            <td><strong>$<?= htmlspecialchars(number_format((float)($ag['cost_usd'] ?? 0.0), 4), ENT_QUOTES, 'UTF-8') ?></strong></td>
                                            <td><span class="pm-pill pm-pill-active"><?= htmlspecialchars((string)$ag['status'], ENT_QUOTES, 'UTF-8') ?></span></td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </section>
            </div>
        </div>
    </div>

    <?php $pmMissionNonce = htmlspecialchars((string)($cspNonce ?? $nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8'); ?>
    <script src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-mission.js?v=<?= $pmJsVer ?>"<?= $pmMissionNonce !== '' ? ' nonce="' . $pmMissionNonce . '"' : '' ?>></script>
</body>
</html>
