<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // <?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?> Automations &amp; MCP</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-16x16.png">
    <?php
        $pmCssFile = dirname(__DIR__, 3) . '/css/pm.css';
        $pmCssVer = is_file($pmCssFile) ? (int)filemtime($pmCssFile) : time();
        $pmJsFile = dirname(__DIR__, 3) . '/js/pm-automations.js';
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
                 id="pmAutomationsRoot"
                 data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
                 data-project-id="<?= htmlspecialchars((string)$project['id'], ENT_QUOTES, 'UTF-8') ?>"
                 data-project-key="<?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?>"
                 data-mcp-url="<?= htmlspecialchars($mcpUrl, ENT_QUOTES, 'UTF-8') ?>"
                 data-can-manage="<?= !empty($canManage) ? '1' : '0' ?>">

                <header class="admin-header">
                    <div>
                        <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div>
                            <span class="pm-key-badge"><?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?></span>
                            <span class="brand-badge">NEXUS PM // SPRINT 6</span>
                        </div>
                        <h1 class="h4 mt-1 mb-0"><?= htmlspecialchars((string)$project['name'], ENT_QUOTES, 'UTF-8') ?> — Automations, Webhooks &amp; MCP</h1>
                        <span class="small text-muted">Native JSON-RPC 2.0 MCP Endpoint, Signed Outbound Webhooks &amp; Loop-Safe Workflow Rules</span>
                    </div>
                    <nav class="pm-subnav" aria-label="Project views">
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/board', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Kanban Board</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/backlog', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Backlog &amp; Sprints</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/roadmap', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Roadmap</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/automations', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link is-active">Automations &amp; MCP</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/approvals', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Approvals &amp; Ledger</a>
                    </nav>
                </header>

                <div id="pmAutoBanner" class="pm-alert" role="status" aria-live="polite" hidden></div>

                <!-- One-time Webhook Signing Secret Reveal -->
                <div id="pmWebhookSecretReveal" class="pm-token-reveal" hidden>
                    <div>
                        <strong>Webhook Signing Secret (shown once — save now):</strong>
                        <code id="pmWebhookSecretCode" class="pm-token-code"></code>
                    </div>
                    <div class="pm-card-actions">
                        <button type="button" id="pmCopyWebhookSecretBtn" class="pm-btn pm-btn-primary">Copy Secret</button>
                        <button type="button" id="pmDismissWebhookSecretBtn" class="pm-btn pm-btn-ghost">Dismiss</button>
                    </div>
                </div>

                <!-- 1. Native MCP Server Connection Config Generator -->
                <section class="pm-section pm-auto-card" aria-label="Native MCP Server Configuration">
                    <div class="pm-section-head">
                        <div>
                            <h2 class="h6 mb-0">Native MCP Server (JSON-RPC 2.0)</h2>
                            <span class="small text-muted">Connect Claude Desktop, Cursor, or Antigravity directly to Nexus PM using a scoped <code>nxpm_</code> Bearer token.</span>
                        </div>
                        <button type="button" id="pmCopyMcpConfigBtn" class="pm-btn pm-btn-ghost">Copy MCP JSON</button>
                    </div>
                    <?php
                        $mcpConfigSnippet = json_encode([
                            'mcpServers' => [
                                'dreambox-nexus-pm' => [
                                    'transport' => 'http',
                                    'url' => $mcpUrl,
                                    'headers' => [
                                        'Authorization' => 'Bearer nxpm_YOUR_SCOPED_AGENT_TOKEN',
                                        'Content-Type' => 'application/json',
                                    ],
                                ],
                            ],
                        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
                    ?>
                    <pre id="pmMcpConfigCode" class="pm-code-block"><?= htmlspecialchars((string)$mcpConfigSnippet, ENT_QUOTES, 'UTF-8') ?></pre>
                    <div class="pm-mcp-tools-strip">
                        <span class="pm-pill">pm_list_projects</span>
                        <span class="pm-pill">pm_list_ready_tasks</span>
                        <span class="pm-pill">pm_get_task_context</span>
                        <span class="pm-pill">pm_claim_task</span>
                        <span class="pm-pill">pm_release_task</span>
                        <span class="pm-pill">pm_create_task</span>
                        <span class="pm-pill">pm_update_task</span>
                        <span class="pm-pill">pm_post_comment</span>
                    </div>
                </section>

                <div class="pm-split-grid">
                    <!-- 2. Outbound Webhooks Manager -->
                    <section class="pm-section pm-auto-card" aria-label="Outbound Webhooks">
                        <div class="pm-section-head">
                            <div>
                                <h2 class="h6 mb-0">Outbound Webhooks</h2>
                                <span class="small text-muted">HMAC-SHA256 signed (<code>X-Nexus-Signature</code>) with strict SSRF protection.</span>
                            </div>
                        </div>

                        <?php if (!empty($canManage)): ?>
                            <form id="pmWebhookForm" class="pm-auto-form">
                                <div class="pm-field">
                                    <label class="pm-label" for="pmWhName">Webhook Name</label>
                                    <input type="text" id="pmWhName" class="pm-input" maxlength="120" placeholder="e.g. CI/CD Build Trigger" required>
                                </div>
                                <div class="pm-field">
                                    <label class="pm-label" for="pmWhUrl">Target HTTPS URL</label>
                                    <input type="url" id="pmWhUrl" class="pm-input" maxlength="512" placeholder="https://hooks.example.com/nexus" required>
                                </div>
                                <div class="pm-field">
                                    <span class="pm-label">Subscribed Events</span>
                                    <div class="pm-scope-grid" id="pmWhEventsGrid">
                                        <label class="pm-check-label"><input type="checkbox" value="task.created" checked> task.created</label>
                                        <label class="pm-check-label"><input type="checkbox" value="task.status_changed" checked> task.status_changed</label>
                                        <label class="pm-check-label"><input type="checkbox" value="task.claimed"> task.claimed</label>
                                        <label class="pm-check-label"><input type="checkbox" value="comment.created"> comment.created</label>
                                    </div>
                                </div>
                                <button type="submit" class="pm-btn pm-btn-primary">+ Register Webhook</button>
                            </form>
                        <?php endif; ?>

                        <div id="pmWebhookList" class="pm-auto-list">
                            <?php if ($webhooks === []): ?>
                                <div class="pm-empty">No outbound webhooks registered for this project yet.</div>
                            <?php else: ?>
                                <?php foreach ($webhooks as $wh): ?>
                                    <div class="pm-auto-item" data-webhook-id="<?= htmlspecialchars((string)$wh['id'], ENT_QUOTES, 'UTF-8') ?>" data-webhook-name="<?= htmlspecialchars((string)$wh['name'], ENT_QUOTES, 'UTF-8') ?>">
                                        <div class="pm-auto-item-main">
                                            <strong><?= htmlspecialchars((string)$wh['name'], ENT_QUOTES, 'UTF-8') ?></strong>
                                            <code class="pm-auto-url"><?= htmlspecialchars((string)$wh['target_url'], ENT_QUOTES, 'UTF-8') ?></code>
                                            <div class="pm-auto-meta">
                                                Events: <?= htmlspecialchars(implode(', ', (array)($wh['events'] ?? ['*'])), ENT_QUOTES, 'UTF-8') ?>
                                            </div>
                                        </div>
                                        <div class="pm-auto-item-actions">
                                            <button type="button" class="pm-btn pm-btn-ghost pm-btn-sm" data-wh-action="deliveries" data-wh-id="<?= htmlspecialchars((string)$wh['id'], ENT_QUOTES, 'UTF-8') ?>">Logs</button>
                                            <?php if (!empty($canManage)): ?>
                                                <button type="button" class="pm-btn pm-btn-ghost pm-btn-sm" data-wh-action="ping" data-wh-id="<?= htmlspecialchars((string)$wh['id'], ENT_QUOTES, 'UTF-8') ?>">Test Ping</button>
                                                <button type="button" class="pm-btn pm-btn-danger pm-btn-sm" data-wh-action="delete" data-wh-id="<?= htmlspecialchars((string)$wh['id'], ENT_QUOTES, 'UTF-8') ?>">Delete</button>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </div>

                        <div id="pmDeliveriesPanel" class="pm-deliveries-panel" hidden>
                            <div class="pm-section-head">
                                <h3 id="pmDeliveriesHeading" class="h6 mb-0">Recent Delivery Logs</h3>
                                <button type="button" id="pmCloseDeliveriesBtn" class="pm-btn pm-btn-ghost pm-btn-sm">Close</button>
                            </div>
                            <div id="pmDeliveriesList" class="pm-auto-list"></div>
                        </div>
                    </section>

                    <!-- 3. If-This-Then-That Workflow Automation Builder -->
                    <section class="pm-section pm-auto-card" aria-label="Workflow Automation Rules">
                        <div class="pm-section-head">
                            <div>
                                <h2 class="h6 mb-0">If-This-Then-That Rule Builder</h2>
                                <span class="small text-muted">Declarative project automations with automatic loop prevention (max depth 2).</span>
                            </div>
                        </div>

                        <?php if (!empty($canManage)): ?>
                            <form id="pmRuleForm" class="pm-auto-form">
                                <div class="pm-field">
                                    <label class="pm-label" for="pmRuleName">Rule Name</label>
                                    <input type="text" id="pmRuleName" class="pm-input" maxlength="140" placeholder="e.g. Auto-tag Critical Bugs" required>
                                </div>
                                <div class="pm-field">
                                    <label class="pm-label" for="pmRuleTrigger">WHEN (Trigger Event)</label>
                                    <select id="pmRuleTrigger" class="pm-select">
                                        <?php foreach ($validTriggers as $trig): ?>
                                            <option value="<?= htmlspecialchars($trig, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($trig, ENT_QUOTES, 'UTF-8') ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                </div>
                                <div class="pm-form-grid-2">
                                    <div class="pm-field">
                                        <label class="pm-label" for="pmRuleCondType">IF Item Type (optional)</label>
                                        <select id="pmRuleCondType" class="pm-select">
                                            <option value="">Any type</option>
                                            <option value="bug">bug</option>
                                            <option value="task">task</option>
                                            <option value="story">story</option>
                                            <option value="epic">epic</option>
                                            <option value="subtask">subtask</option>
                                        </select>
                                    </div>
                                    <div class="pm-field">
                                        <label class="pm-label" for="pmRuleCondPrio">IF Priority (optional)</label>
                                        <select id="pmRuleCondPrio" class="pm-select">
                                            <option value="">Any priority</option>
                                            <option value="critical">critical</option>
                                            <option value="high">high</option>
                                            <option value="medium">medium</option>
                                            <option value="low">low</option>
                                        </select>
                                    </div>
                                </div>
                                <div class="pm-form-grid-2">
                                    <div class="pm-field">
                                        <label class="pm-label" for="pmRuleCondStatus">IF Status Slug (optional)</label>
                                        <input type="text" id="pmRuleCondStatus" class="pm-input" placeholder="e.g. review">
                                    </div>
                                    <div class="pm-field">
                                        <label class="pm-label" for="pmRuleCondLabel">IF Label (optional)</label>
                                        <input type="text" id="pmRuleCondLabel" class="pm-input" placeholder="e.g. security">
                                    </div>
                                </div>
                                <div class="pm-form-grid-2">
                                    <div class="pm-field">
                                        <label class="pm-label" for="pmRuleActionType">THEN Action</label>
                                        <select id="pmRuleActionType" class="pm-select">
                                            <?php foreach ($validActions as $act): ?>
                                                <option value="<?= htmlspecialchars($act, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($act, ENT_QUOTES, 'UTF-8') ?></option>
                                            <?php endforeach; ?>
                                        </select>
                                    </div>
                                    <div class="pm-field">
                                        <label class="pm-label" for="pmRuleActionValue">Action Value</label>
                                        <input type="text" id="pmRuleActionValue" class="pm-input" placeholder="e.g. triage, security" required>
                                    </div>
                                </div>
                                <button type="submit" class="pm-btn pm-btn-primary">+ Create Rule</button>
                            </form>
                        <?php endif; ?>

                        <div id="pmRuleList" class="pm-auto-list">
                            <?php if ($rules === []): ?>
                                <div class="pm-empty">No workflow automation rules configured yet.</div>
                            <?php else: ?>
                                <?php foreach ($rules as $rule): ?>
                                    <div class="pm-auto-item" data-rule-id="<?= htmlspecialchars((string)$rule['id'], ENT_QUOTES, 'UTF-8') ?>" data-rule-name="<?= htmlspecialchars((string)$rule['name'], ENT_QUOTES, 'UTF-8') ?>">
                                        <div class="pm-auto-item-main">
                                            <div>
                                                <strong><?= htmlspecialchars((string)$rule['name'], ENT_QUOTES, 'UTF-8') ?></strong>
                                                <span class="pm-badge <?= !empty($rule['is_active']) ? 'pm-badge--done' : 'pm-badge--planned' ?>">
                                                    <?= !empty($rule['is_active']) ? 'Active' : 'Paused' ?>
                                                </span>
                                            </div>
                                            <div class="pm-auto-meta">
                                                WHEN <code><?= htmlspecialchars((string)$rule['trigger_event'], ENT_QUOTES, 'UTF-8') ?></code>
                                                → <?= count((array)($rule['actions'] ?? [])) ?> action(s)
                                            </div>
                                        </div>
                                        <?php if (!empty($canManage)): ?>
                                            <div class="pm-auto-item-actions">
                                                <button type="button"
                                                        class="pm-btn pm-btn-ghost pm-btn-sm"
                                                        data-rule-action="toggle"
                                                        data-rule-id="<?= htmlspecialchars((string)$rule['id'], ENT_QUOTES, 'UTF-8') ?>"
                                                        data-rule-active="<?= !empty($rule['is_active']) ? '1' : '0' ?>">
                                                    <?= !empty($rule['is_active']) ? 'Pause' : 'Enable' ?>
                                                </button>
                                                <button type="button"
                                                        class="pm-btn pm-btn-danger pm-btn-sm"
                                                        data-rule-action="delete"
                                                        data-rule-id="<?= htmlspecialchars((string)$rule['id'], ENT_QUOTES, 'UTF-8') ?>">
                                                    Delete
                                                </button>
                                            </div>
                                        <?php endif; ?>
                                    </div>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </div>
                    </section>
                </div>

                <!-- 4. Recent Automation Runs Log -->
                <section class="pm-section pm-auto-card" aria-label="Automation Execution History">
                    <div class="pm-section-head">
                        <h2 class="h6 mb-0">Recent Automation Runs</h2>
                        <span class="small text-muted"><?= count($runs) ?> recent execution(s)</span>
                    </div>
                    <?php if ($runs === []): ?>
                        <div class="pm-empty">No automation runs recorded yet.</div>
                    <?php else: ?>
                        <div class="pm-auto-list">
                            <?php foreach ($runs as $run): ?>
                                <div class="pm-auto-item">
                                    <div class="pm-auto-item-main">
                                        <strong><?= htmlspecialchars((string)$run['trigger_event'], ENT_QUOTES, 'UTF-8') ?></strong>
                                        <span class="pm-badge <?= ($run['status'] ?? '') === 'executed' ? 'pm-badge--done' : 'pm-badge--missed' ?>">
                                            <?= htmlspecialchars((string)$run['status'], ENT_QUOTES, 'UTF-8') ?>
                                        </span>
                                        <div class="pm-auto-meta">
                                            Rule: <code><?= htmlspecialchars((string)$run['rule_id'], ENT_QUOTES, 'UTF-8') ?></code>
                                            <?php if (!empty($run['actions_applied'])): ?>
                                                · Applied: <?= htmlspecialchars(implode(', ', (array)$run['actions_applied']), ENT_QUOTES, 'UTF-8') ?>
                                            <?php endif; ?>
                                            <?php if (!empty($run['error_message'])): ?>
                                                · <?= htmlspecialchars((string)$run['error_message'], ENT_QUOTES, 'UTF-8') ?>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                    <span class="small text-muted"><?= htmlspecialchars((string)$run['created_at'], ENT_QUOTES, 'UTF-8') ?></span>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </section>
            </div>
        </div>
    </div>

    <?php $pmAutoNonce = htmlspecialchars((string)($cspNonce ?? $nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8'); ?>
    <script<?= $pmAutoNonce !== '' ? ' nonce="' . $pmAutoNonce . '"' : '' ?> src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-automations.js?v=<?= $pmJsVer ?>"></script>
</body>
</html>
