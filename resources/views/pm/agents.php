<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // AI Agents, Scoped Tokens &amp; Task Leases</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-16x16.png">
    <?php
        $pmCssFile = dirname(__DIR__, 3) . '/css/pm.css';
        $pmCssVer = is_file($pmCssFile) ? (int)filemtime($pmCssFile) : time();
        $pmJsFile = dirname(__DIR__, 3) . '/js/pm-agents.js';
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
                 id="pmAgentsRoot"
                 data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">

                <header class="admin-header">
                    <div>
                        <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div>
                            <span class="brand-badge">NEXUS PM // SPRINT 3</span>
                        </div>
                        <h1 class="h4 mt-1 mb-0">AI Agents, Scoped Tokens &amp; Active Leases</h1>
                        <span class="small text-muted">Least-Privilege Bearer Tokens (nxpm_), Atomic Task Leasing &amp; Context Packs</span>
                    </div>
                    <div class="pm-card-actions">
                        <a href="<?= htmlspecialchars($appBase . '/projects/dashboard', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-ghost">Executive Dashboard</a>
                        <button type="button" id="pmOpenAgentModalBtn" class="pm-btn pm-btn-ghost">+ Register Agent</button>
                        <button type="button" id="pmOpenTokenModalBtn" class="pm-btn pm-btn-primary">+ Mint Scoped Token</button>
                    </div>
                </header>

                <div id="pmAgentsBanner" class="pm-alert" role="status" aria-live="polite" hidden></div>

                <!-- One-Time Token Reveal Banner -->
                <div id="pmTokenReveal" class="pm-token-reveal" hidden>
                    <div>
                        <strong>One-Time Scoped Bearer Token (Store Now — Never Shown Again):</strong>
                        <code id="pmTokenPlaintext" class="pm-token-code"></code>
                    </div>
                    <div class="pm-card-actions">
                        <button type="button" id="pmCopyTokenBtn" class="pm-btn pm-btn-primary">Copy Token</button>
                        <button type="button" id="pmDismissTokenBtn" class="pm-btn pm-btn-ghost">Dismiss</button>
                    </div>
                </div>

                <!-- Registered AI Agents -->
                <section class="pm-section">
                    <h2 class="h5 mb-2">Registered AI Agent Identities (<?= count($agents) ?>)</h2>
                    <div class="pm-table-wrap">
                        <table class="pm-table">
                            <thead>
                                <tr>
                                    <th>Agent ID</th>
                                    <th>Name</th>
                                    <th>Slug</th>
                                    <th>Model Hint</th>
                                    <th>Capabilities</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (empty($agents)): ?>
                                    <tr><td colspan="6" class="small text-muted">No AI agents registered yet. Click "+ Register Agent" to onboard your first agent.</td></tr>
                                <?php else: ?>
                                    <?php foreach ($agents as $ag): ?>
                                        <tr>
                                            <td><span class="pm-key-badge"><?= htmlspecialchars((string)$ag['id'], ENT_QUOTES, 'UTF-8') ?></span></td>
                                            <td><strong><?= htmlspecialchars((string)$ag['name'], ENT_QUOTES, 'UTF-8') ?></strong></td>
                                            <td><code><?= htmlspecialchars((string)$ag['slug'], ENT_QUOTES, 'UTF-8') ?></code></td>
                                            <td><?= htmlspecialchars((string)($ag['model_hint'] ?? '—'), ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><?= htmlspecialchars(implode(', ', (array)($ag['capabilities'] ?? [])) ?: '—', ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><span class="pm-pill pm-pill-active"><?= htmlspecialchars((string)$ag['status'], ENT_QUOTES, 'UTF-8') ?></span></td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </section>

                <!-- Scoped API Tokens -->
                <section class="pm-section">
                    <h2 class="h5 mb-2">Scoped Bearer Tokens (<span id="pmTokenCount"><?= count($tokens) ?></span>)</h2>
                    <div class="pm-table-wrap">
                        <table class="pm-table">
                            <thead>
                                <tr>
                                    <th>Prefix</th>
                                    <th>Name</th>
                                    <th>Agent ID</th>
                                    <th>Scopes</th>
                                    <th>Last Used</th>
                                    <th>State</th>
                                    <th>Action</th>
                                </tr>
                            </thead>
                            <tbody id="pmTokensTbody">
                                <?php if (empty($tokens)): ?>
                                    <tr id="pmTokensEmptyRow"><td colspan="7" class="small text-muted">No scoped tokens issued yet.</td></tr>
                                <?php else: ?>
                                    <?php foreach ($tokens as $tk): ?>
                                        <?php
                                            $isRevoked = !empty($tk['revoked_at']);
                                            $isExpired = !empty($tk['expires_at']) && (int)$tk['expires_at'] <= time();
                                            $stateLabel = $isRevoked ? 'revoked' : ($isExpired ? 'expired' : 'active');
                                        ?>
                                        <tr>
                                            <td><code><?= htmlspecialchars((string)$tk['token_prefix'], ENT_QUOTES, 'UTF-8') ?>…</code></td>
                                            <td><?= htmlspecialchars((string)$tk['name'], ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><?= htmlspecialchars((string)$tk['agent_id'], ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><?= htmlspecialchars(implode(', ', (array)($tk['scopes'] ?? [])), ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><?= htmlspecialchars((string)($tk['last_used_at'] ?? 'Never'), ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><span class="pm-pill pm-pill-<?= $stateLabel === 'active' ? 'active' : 'archived' ?>"><?= htmlspecialchars($stateLabel, ENT_QUOTES, 'UTF-8') ?></span></td>
                                            <td>
                                                <?php if ($stateLabel === 'active'): ?>
                                                    <button type="button" class="pm-btn pm-btn-danger" data-pm-revoke-token="<?= htmlspecialchars((string)$tk['id'], ENT_QUOTES, 'UTF-8') ?>">Revoke</button>
                                                <?php else: ?>
                                                    <span class="small text-muted">—</span>
                                                <?php endif; ?>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </section>

                <!-- Active Task Leases -->
                <section class="pm-section">
                    <h2 class="h5 mb-2">Active Task Leases (<?= count($leases) ?>)</h2>
                    <div class="pm-table-wrap">
                        <table class="pm-table">
                            <thead>
                                <tr>
                                    <th>Task ID</th>
                                    <th>Project ID</th>
                                    <th>Holder</th>
                                    <th>Claimed At</th>
                                    <th>Expires At (UTC)</th>
                                    <th>Action</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (empty($leases)): ?>
                                    <tr><td colspan="6" class="small text-muted">No active task leases right now.</td></tr>
                                <?php else: ?>
                                    <?php foreach ($leases as $ls): ?>
                                        <tr>
                                            <td><span class="pm-key-badge"><?= htmlspecialchars((string)$ls['task_id'], ENT_QUOTES, 'UTF-8') ?></span></td>
                                            <td><?= htmlspecialchars((string)$ls['project_id'], ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><span class="pm-pill pm-pill-agent"><?= htmlspecialchars((string)$ls['holder_type'] . ' • ' . (string)$ls['holder_id'], ENT_QUOTES, 'UTF-8') ?></span></td>
                                            <td><?= htmlspecialchars((string)$ls['claimed_at'], ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><?= htmlspecialchars(gmdate('Y-m-d H:i:s', (int)$ls['expires_at']) . 'Z', ENT_QUOTES, 'UTF-8') ?></td>
                                            <td>
                                                <button type="button" class="pm-btn pm-btn-danger" data-pm-release-lease="<?= htmlspecialchars((string)$ls['task_id'], ENT_QUOTES, 'UTF-8') ?>">Force Release</button>
                                            </td>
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

    <!-- Register Agent Modal -->
    <div id="pmRegisterAgentModal" class="pm-modal-backdrop" hidden>
        <div class="pm-modal" role="dialog" aria-modal="true" aria-labelledby="pmRegAgentHeading">
            <div class="pm-modal-head">
                <h2 id="pmRegAgentHeading" class="h5 mb-0">Register AI Agent Identity</h2>
                <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-agent-modal aria-label="Close">✕</button>
            </div>
            <div id="pmRegAgentError" class="pm-alert pm-alert-error" hidden></div>
            <form id="pmRegisterAgentForm" class="pm-form-grid">
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmAgentName">Display Name</label>
                        <input id="pmAgentName" name="name" class="pm-input" required minlength="2" maxlength="120" placeholder="Code Reviewer Agent">
                    </div>
                    <div class="pm-field">
                        <label for="pmAgentSlug">Slug (lowercase)</label>
                        <input id="pmAgentSlug" name="slug" class="pm-input" required minlength="2" maxlength="64" pattern="[a-z0-9][a-z0-9_-]{1,63}" placeholder="code-reviewer">
                    </div>
                </div>
                <div class="pm-field">
                    <label for="pmAgentModel">Model Hint (optional)</label>
                    <input id="pmAgentModel" name="model_hint" class="pm-input" placeholder="gemini-2.5-pro">
                </div>
                <div class="pm-field">
                    <label for="pmAgentCaps">Capabilities (comma-separated)</label>
                    <input id="pmAgentCaps" name="capabilities" class="pm-input" placeholder="backend, security, qa, docs">
                </div>
                <div class="pm-modal-foot">
                    <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-agent-modal>Cancel</button>
                    <button type="submit" class="pm-btn pm-btn-primary">Register Agent</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Mint Scoped Token Modal -->
    <div id="pmMintTokenModal" class="pm-modal-backdrop" hidden>
        <div class="pm-modal" role="dialog" aria-modal="true" aria-labelledby="pmMintTokenHeading">
            <div class="pm-modal-head">
                <h2 id="pmMintTokenHeading" class="h5 mb-0">Mint Scoped Bearer Token</h2>
                <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-agent-modal aria-label="Close">✕</button>
            </div>
            <div id="pmMintTokenError" class="pm-alert pm-alert-error" hidden></div>
            <form id="pmMintTokenForm" class="pm-form-grid">
                <div class="pm-field">
                    <label for="pmTokenAgent">Target AI Agent</label>
                    <select id="pmTokenAgent" name="agent_id" class="pm-select" required<?= empty($agents) ? ' disabled' : '' ?>>
                        <option value=""><?= empty($agents) ? 'Register an AI agent first...' : 'Select agent...' ?></option>
                        <?php foreach ($agents as $ag): ?>
                            <option value="<?= htmlspecialchars((string)$ag['id'], ENT_QUOTES, 'UTF-8') ?>">
                                <?= htmlspecialchars((string)$ag['name'] . ' (' . (string)$ag['slug'] . ')', ENT_QUOTES, 'UTF-8') ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmTokenName">Token Label</label>
                        <input id="pmTokenName" name="name" class="pm-input" required placeholder="CI Runner Key">
                    </div>
                    <div class="pm-field">
                        <label for="pmTokenExpiry">Expires In (days)</label>
                        <input id="pmTokenExpiry" name="expires_in_days" type="number" min="1" max="365" value="30" class="pm-input">
                    </div>
                </div>
                <div class="pm-field">
                    <label>Least-Privilege Scopes</label>
                    <div class="pm-scope-grid">
                        <?php foreach ($validScopes as $sc): ?>
                            <label class="pm-checkbox-row">
                                <input type="checkbox" name="scopes" value="<?= htmlspecialchars($sc, ENT_QUOTES, 'UTF-8') ?>"<?= in_array($sc, ['pm:read', 'pm:claim', 'pm:handoff'], true) ? ' checked' : '' ?>>
                                <code><?= htmlspecialchars($sc, ENT_QUOTES, 'UTF-8') ?></code>
                            </label>
                        <?php endforeach; ?>
                    </div>
                </div>
                <div class="pm-field">
                    <label for="pmTokenProject">Project Allowlist (optional — leave blank for member projects)</label>
                    <select id="pmTokenProject" name="project_id" class="pm-select">
                        <option value="">Any project where agent is a member</option>
                        <?php foreach ($projects as $p): ?>
                            <option value="<?= htmlspecialchars((string)$p['id'], ENT_QUOTES, 'UTF-8') ?>">
                                <?= htmlspecialchars((string)$p['project_key'] . ' — ' . (string)$p['name'], ENT_QUOTES, 'UTF-8') ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="pm-modal-foot">
                    <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-agent-modal>Cancel</button>
                    <button type="submit" id="pmMintTokenSubmitBtn" class="pm-btn pm-btn-primary"<?= empty($agents) ? ' disabled' : '' ?>>Mint Token</button>
                </div>
            </form>
        </div>
    </div>

    <?php $pmAgentsNonce = htmlspecialchars((string)($cspNonce ?? $nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8'); ?>
    <script src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-agents.js?v=<?= $pmJsVer ?>"<?= $pmAgentsNonce !== '' ? ' nonce="' . $pmAgentsNonce . '"' : '' ?>></script>
</body>
</html>
