<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // Nexus PM — Project Workspaces</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-16x16.png">
    <?php
        $pmRootDir = dirname(__DIR__, 3);
        $pmCssVer = is_file($pmRootDir . '/css/pm.css') ? (int)filemtime($pmRootDir . '/css/pm.css') : time();
        $pmJsVer = is_file($pmRootDir . '/js/pm-projects.js') ? (int)filemtime($pmRootDir . '/js/pm-projects.js') : time();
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
                 id="pmProjectsRoot"
                 data-app-base="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">

                <header class="admin-header">
                    <div>
                        <span class="brand-badge">NEXUS PM // SPRINT 1</span>
                        <h1 class="h4 mt-1 mb-0">Project Workspaces</h1>
                        <span class="small text-muted">AI-Agent-Native Project Management, RBAC Isolation &amp; Optimistic Concurrency</span>
                    </div>
                    <div class="user-pill">
                        <div class="user-avatar" aria-hidden="true"><?= htmlspecialchars(strtoupper(substr((string)($currentUser['name'] ?? ($currentUser['email'] ?? 'U')), 0, 1)), ENT_QUOTES, 'UTF-8') ?></div>
                        <span class="user-pill-email"><?= htmlspecialchars((string)($currentUser['email'] ?? ''), ENT_QUOTES, 'UTF-8') ?></span>
                        <span class="badge badge-role"><?= htmlspecialchars(implode(', ', (array)($currentUser['roles'] ?? ['Member'])), ENT_QUOTES, 'UTF-8') ?></span>
                    </div>
                </header>

                <div id="pmGlobalBanner" class="pm-alert" role="status" aria-live="polite" hidden></div>

                <div class="pm-toolbar">
                    <div class="pm-toolbar-filters">
                        <input type="search" id="pmSearchInput" class="pm-input pm-search" placeholder="Filter by key, name, or description..." aria-label="Filter projects">
                        <select id="pmStatusFilter" class="pm-select" aria-label="Filter by status">
                            <option value="">All Statuses</option>
                            <option value="active">Active</option>
                            <option value="paused">Paused</option>
                            <option value="archived">Archived</option>
                        </select>
                    </div>
                    <div class="pm-header-right">
                        <a href="<?= htmlspecialchars($appBase . '/projects/portfolio', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-secondary">Portfolio &amp; Reports</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/dashboard', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-secondary">Executive Dashboard</a>
                        <?php if (!empty($canCreate)): ?>
                            <button type="button" id="pmOpenCreateBtn" class="pm-btn pm-btn-primary">
                                + New Project Workspace
                            </button>
                        <?php endif; ?>
                    </div>
                </div>

                <div id="pmEmptyState" class="pm-empty"<?= !empty($projects) ? ' hidden' : '' ?>>
                    <h2 class="h5 mb-1">No Project Workspaces Yet</h2>
                    <p class="small mb-2">Create your first workspace to configure workflow stages, human/agent rosters, and AI claim policies.</p>
                    <?php if (!empty($canCreate)): ?>
                        <button type="button" class="pm-btn pm-btn-primary" data-pm-open-create>
                            + Create First Workspace
                        </button>
                    <?php endif; ?>
                </div>

                <div id="pmProjectGrid" class="pm-grid"<?= empty($projects) ? ' hidden' : '' ?>>
                    <?php foreach ($projects as $proj): ?>
                        <?php
                            $pId = (string)$proj['id'];
                            $pKey = (string)$proj['project_key'];
                            $pName = (string)$proj['name'];
                            $pDesc = (string)($proj['description'] ?? 'No description provided.');
                            $pStatus = (string)($proj['status'] ?? 'active');
                            $pVis = (string)($proj['visibility'] ?? 'private');
                            $pVer = (int)($proj['version'] ?? 1);
                            $pPolicy = (array)($proj['agent_policy'] ?? []);
                            $pStatuses = (array)($proj['statuses'] ?? []);
                            $pMembers = (array)($proj['members'] ?? []);
                            $pSearch = strtolower($pKey . ' ' . $pName . ' ' . $pDesc);
                        ?>
                        <article class="pm-card"
                                 data-project-card
                                 data-project-id="<?= htmlspecialchars($pId, ENT_QUOTES, 'UTF-8') ?>"
                                 data-status="<?= htmlspecialchars($pStatus, ENT_QUOTES, 'UTF-8') ?>"
                                 data-search="<?= htmlspecialchars($pSearch, ENT_QUOTES, 'UTF-8') ?>">
                            <div class="pm-card-head">
                                <div>
                                    <span class="pm-key-badge"><?= htmlspecialchars($pKey, ENT_QUOTES, 'UTF-8') ?></span>
                                    <span class="pm-pill pm-pill-<?= htmlspecialchars($pStatus, ENT_QUOTES, 'UTF-8') ?>" data-card-status-pill><?= htmlspecialchars($pStatus, ENT_QUOTES, 'UTF-8') ?></span>
                                </div>
                                <span class="pm-pill pm-pill-agent" data-card-ai-pill title="AI agents are permitted to claim tasks in this workspace"<?= empty($pPolicy['allow_agent_claims']) ? ' hidden' : '' ?>>AI Ready</span>
                            </div>

                            <div>
                                <h2 class="pm-card-title" data-card-title><?= htmlspecialchars($pName, ENT_QUOTES, 'UTF-8') ?></h2>
                                <p class="pm-card-desc" data-card-desc><?= htmlspecialchars($pDesc, ENT_QUOTES, 'UTF-8') ?></p>
                            </div>

                            <?php
                                $stats = (array)($proj['stats'] ?? []);
                                $stTotal = (int)($stats['total'] ?? 0);
                                $stCounts = (array)($stats['counts'] ?? []);
                                $stDone = (int)($stCounts['done'] ?? 0);
                                $stReview = (int)($stCounts['in_review'] ?? 0);
                                $stProg = (int)($stCounts['in_progress'] ?? 0);
                                $stTodo = (int)($stCounts['todo'] ?? 0);
                                $stBacklog = (int)($stCounts['backlog'] ?? 0);
                                $stBlocked = (int)($stCounts['blocked'] ?? 0);
                                $stPct = max(0, min(100, (int)($stats['progress_pct'] ?? 0)));
                                $stMilestones = (int)($stats['milestones_count'] ?? 0);
                                $stBudget = $stats['budget_usd'] ?? null;
                                $stCritical = (int)($stats['critical_open'] ?? 0);
                                $ringCirc = 163.36;
                                $ringOffset = round($ringCirc * (1 - ($stPct / 100)), 2);

                                $barW = 240.0;
                                $segments = [
                                    ['key' => 'done', 'label' => 'Done', 'count' => $stDone],
                                    ['key' => 'review', 'label' => 'In Review', 'count' => $stReview],
                                    ['key' => 'progress', 'label' => 'In Progress', 'count' => $stProg],
                                    ['key' => 'todo', 'label' => 'To Do', 'count' => $stTodo],
                                    ['key' => 'backlog', 'label' => 'Backlog', 'count' => $stBacklog],
                                    ['key' => 'blocked', 'label' => 'Blocked', 'count' => $stBlocked],
                                ];
                            ?>
                            <div class="pm-card-visual" aria-label="Workspace progress overview">
                                <div class="pm-card-ring-wrap" title="<?= $stPct ?>% complete (<?= $stDone ?> of <?= $stTotal ?> tickets done)">
                                    <svg class="pm-card-ring" viewBox="0 0 68 68" role="img" aria-label="<?= $stPct ?> percent complete">
                                        <circle class="pm-ring-track" cx="34" cy="34" r="26" fill="none" stroke-width="6"></circle>
                                        <circle class="pm-ring-fill" cx="34" cy="34" r="26" fill="none" stroke-width="6"
                                                stroke-linecap="round"
                                                stroke-dasharray="<?= $ringCirc ?>"
                                                stroke-dashoffset="<?= $ringOffset ?>"
                                                transform="rotate(-90 34 34)"></circle>
                                        <text class="pm-ring-pct" x="34" y="37" text-anchor="middle"><?= $stPct ?>%</text>
                                    </svg>
                                </div>
                                <div class="pm-card-visual-body">
                                    <div class="pm-card-kpis">
                                        <div class="pm-card-kpi">
                                            <span class="pm-card-kpi-val"><?= $stTotal ?></span>
                                            <span class="pm-card-kpi-lbl">Tickets</span>
                                        </div>
                                        <div class="pm-card-kpi">
                                            <span class="pm-card-kpi-val"><?= $stMilestones ?></span>
                                            <span class="pm-card-kpi-lbl">Phases</span>
                                        </div>
                                        <div class="pm-card-kpi">
                                            <?php if ($stBudget !== null): ?>
                                                <span class="pm-card-kpi-val">$<?= number_format((float)$stBudget, 0) ?></span>
                                                <span class="pm-card-kpi-lbl">Budget</span>
                                            <?php else: ?>
                                                <span class="pm-card-kpi-val"><?= $stCritical ?></span>
                                                <span class="pm-card-kpi-lbl">Critical</span>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                    <svg class="pm-card-segbar" viewBox="0 0 240 10" preserveAspectRatio="none" role="img" aria-label="Ticket distribution bar">
                                        <rect class="pm-seg-track" x="0" y="0" width="240" height="10" rx="5"></rect>
                                        <?php if ($stTotal > 0): ?>
                                            <?php $cursorX = 0.0; ?>
                                            <?php foreach ($segments as $seg): ?>
                                                <?php if ($seg['count'] <= 0) continue; ?>
                                                <?php $segW = max(3.0, ($seg['count'] / $stTotal) * $barW); ?>
                                                <rect class="pm-seg-<?= $seg['key'] ?>" x="<?= round($cursorX, 2) ?>" y="0" width="<?= round(min($segW, $barW - $cursorX), 2) ?>" height="10" rx="2">
                                                    <title><?= htmlspecialchars($seg['label'] . ': ' . $seg['count'] . ' / ' . $stTotal, ENT_QUOTES, 'UTF-8') ?></title>
                                                </rect>
                                                <?php $cursorX += $segW; ?>
                                            <?php endforeach; ?>
                                        <?php endif; ?>
                                    </svg>
                                    <div class="pm-card-meta-strip">
                                        <div class="pm-avatar-stack" aria-label="Workspace contributors">
                                            <?php
                                                $projInitials = strtoupper(substr(preg_replace('/[^A-Za-z0-9]/', '', $pKey) ?: 'NX', 0, 2));
                                            ?>
                                            <span class="pm-avatar-pill pm-avatar-pill--pri" title="Workspace Lead"><?= htmlspecialchars($projInitials, ENT_QUOTES, 'UTF-8') ?></span>
                                            <?php if (!empty($pPolicy['allow_agent_claims'])): ?>
                                                <span class="pm-avatar-pill pm-avatar-pill--ai" title="AI Agent Enabled">AI</span>
                                            <?php endif; ?>
                                        </div>
                                        <div class="pm-card-status-chips">
                                            <span class="pm-mini-chip pm-mini-chip--prog"><?= $stProg ?> Active</span>
                                            <span class="pm-mini-chip pm-mini-chip--todo"><?= $stTodo ?> To Do</span>
                                            <?php if ($stReview > 0): ?>
                                                <span class="pm-mini-chip pm-mini-chip--rev"><?= $stReview ?> Review</span>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                    <div class="pm-card-quicklinks">
                                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode($pId) . '/roadmap', ENT_QUOTES, 'UTF-8') ?>" class="pm-quick-chip">Gantt</a>
                                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode($pId) . '/workload', ENT_QUOTES, 'UTF-8') ?>" class="pm-quick-chip">Workload</a>
                                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode($pId) . '/mission-control', ENT_QUOTES, 'UTF-8') ?>" class="pm-quick-chip">Mission Control</a>
                                        <?php if (!empty($proj['git_repo']) && !empty($proj['git_repo']['id'])): ?>
                                            <a href="<?= htmlspecialchars($appBase . '/git?repo=' . rawurlencode((string)$proj['git_repo']['id']), ENT_QUOTES, 'UTF-8') ?>"
                                               class="pm-quick-chip pm-quick-chip--git"
                                               title="Open linked Git repository: <?= htmlspecialchars((string)$proj['git_repo']['remote_url'], ENT_QUOTES, 'UTF-8') ?>">
                                                ⎇ <?= htmlspecialchars((string)$proj['git_repo']['name'], ENT_QUOTES, 'UTF-8') ?>
                                            </a>
                                        <?php endif; ?>
                                    </div>
                                </div>
                            </div>

                            <div class="pm-card-meta">
                                <span data-card-meta><?= count($pMembers) ?> member<?= count($pMembers) === 1 ? '' : 's' ?> • <?= htmlspecialchars($pVis, ENT_QUOTES, 'UTF-8') ?> • v<?= $pVer ?></span>
                                <div class="pm-card-actions">
                                    <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode($pId) . '/board', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-primary">
                                        Open Board
                                    </a>
                                    <button type="button" class="pm-btn pm-btn-ghost" data-pm-manage="<?= htmlspecialchars($pId, ENT_QUOTES, 'UTF-8') ?>">
                                        Settings
                                    </button>
                                </div>
                            </div>
                        </article>
                    <?php endforeach; ?>
                </div>

                <div id="pmFilterEmpty" class="pm-empty pm-filter-empty" hidden>
                    <h2 class="h5 mb-1">No Matching Workspaces</h2>
                    <p class="small mb-2">No project workspaces match your current search or status filter.</p>
                    <button type="button" id="pmClearFiltersBtn" class="pm-btn pm-btn-ghost">Clear Filters</button>
                </div>
            </div>
        </div>
    </div>

    <!-- Create Project Modal -->
    <div id="pmCreateModal" class="pm-modal-backdrop" hidden>
        <div class="pm-modal" role="dialog" aria-modal="true" aria-labelledby="pmCreateHeading">
            <div class="pm-modal-head">
                <h2 id="pmCreateHeading" class="h5 mb-0">Create Project Workspace</h2>
                <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-modal aria-label="Close">✕</button>
            </div>
            <div id="pmCreateError" class="pm-alert pm-alert-error" role="alert" aria-live="assertive" hidden></div>
            <form id="pmCreateForm" class="pm-form-grid">
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmCreateKey">Project Key (e.g. NEXUS)</label>
                        <input id="pmCreateKey" name="project_key" class="pm-input" required minlength="2" maxlength="16" pattern="[A-Za-z][A-Za-z0-9_\-]{1,15}" title="2-16 characters: start with a letter, then letters, digits, underscores, or hyphens" autocomplete="off" placeholder="NEXUS">
                    </div>
                    <div class="pm-field">
                        <label for="pmCreateVis">Visibility</label>
                        <select id="pmCreateVis" name="visibility" class="pm-select">
                            <option value="private">Private (Members Only)</option>
                            <option value="internal">Internal (All Authenticated)</option>
                            <option value="public">Public</option>
                        </select>
                    </div>
                </div>
                <div class="pm-field">
                    <label for="pmCreateName">Workspace Name</label>
                    <input id="pmCreateName" name="name" class="pm-input" required minlength="2" maxlength="160" placeholder="Dreambox Nexus Core">
                </div>
                <div class="pm-field">
                    <label for="pmCreateDesc">Description</label>
                    <textarea id="pmCreateDesc" name="description" class="pm-textarea" rows="3" placeholder="Scope, goals, and guardrails for humans and AI agents..."></textarea>
                </div>
                <div class="pm-field">
                    <label for="pmCreateGitRepo">Linked Git Repository (Optional)</label>
                    <select id="pmCreateGitRepo" name="git_repo_id" class="pm-select">
                        <option value="">None (Not linked to a repository)</option>
                        <?php foreach (($gitRepos ?? []) as $gr): ?>
                            <option value="<?= htmlspecialchars((string)$gr['id'], ENT_QUOTES, 'UTF-8') ?>">
                                <?= htmlspecialchars((string)$gr['name'] . ' (' . strtoupper((string)$gr['provider']) . ' • ' . (string)$gr['default_branch'] . ')', ENT_QUOTES, 'UTF-8') ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="pm-form-row">
                    <label class="pm-checkbox-row">
                        <input type="checkbox" name="allow_agent_claims" checked>
                        Allow AI agent task claims
                    </label>
                    <label class="pm-checkbox-row">
                        <input type="checkbox" name="require_human_approval">
                        Require human approval gate
                    </label>
                </div>
                <div class="pm-field">
                    <label for="pmCreateLease">Default Agent Lease TTL (seconds)</label>
                    <input id="pmCreateLease" name="default_lease_seconds" type="number" class="pm-input" min="60" max="86400" value="900">
                </div>
                <div class="pm-modal-foot">
                    <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-modal>Cancel</button>
                    <button type="submit" id="pmCreateSubmitBtn" class="pm-btn pm-btn-primary">Create Workspace</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Project Settings & Roster Modal -->
    <div id="pmDetailModal" class="pm-modal-backdrop" hidden>
        <div class="pm-modal" role="dialog" aria-modal="true" aria-labelledby="pmDetailTitle">
            <div class="pm-modal-head">
                <h2 id="pmDetailTitle" class="h5 mb-0">Project Settings</h2>
                <button type="button" class="pm-btn pm-btn-ghost" data-pm-close-modal aria-label="Close">✕</button>
            </div>
            <div id="pmDetailError" class="pm-alert pm-alert-error" role="alert" aria-live="assertive" hidden></div>

            <form id="pmDetailForm" class="pm-form-grid">
                <div class="pm-field">
                    <label for="pmEditName">Workspace Name</label>
                    <input id="pmEditName" name="name" class="pm-input" required minlength="2" maxlength="160">
                </div>
                <div class="pm-field">
                    <label for="pmEditDesc">Description</label>
                    <textarea id="pmEditDesc" name="description" class="pm-textarea" rows="2"></textarea>
                </div>
                <div class="pm-field">
                    <label for="pmEditGitRepo">Linked Git Repository</label>
                    <select id="pmEditGitRepo" name="git_repo_id" class="pm-select">
                        <option value="">None (Not linked to a repository)</option>
                        <?php foreach (($gitRepos ?? []) as $gr): ?>
                            <option value="<?= htmlspecialchars((string)$gr['id'], ENT_QUOTES, 'UTF-8') ?>">
                                <?= htmlspecialchars((string)$gr['name'] . ' (' . strtoupper((string)$gr['provider']) . ' • ' . (string)$gr['default_branch'] . ')', ENT_QUOTES, 'UTF-8') ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmEditStatus">Status</label>
                        <select id="pmEditStatus" name="status" class="pm-select">
                            <option value="active">Active</option>
                            <option value="paused">Paused</option>
                            <option value="archived">Archived</option>
                        </select>
                    </div>
                    <div class="pm-field">
                        <label for="pmEditVis">Visibility</label>
                        <select id="pmEditVis" name="visibility" class="pm-select">
                            <option value="private">Private</option>
                            <option value="internal">Internal</option>
                            <option value="public">Public</option>
                        </select>
                    </div>
                </div>
                <div class="pm-form-row">
                    <label class="pm-checkbox-row">
                        <input type="checkbox" name="allow_agent_claims">
                        Allow AI agent claims
                    </label>
                    <label class="pm-checkbox-row">
                        <input type="checkbox" name="require_human_approval">
                        Require human approval
                    </label>
                </div>
                <div class="pm-field">
                    <label for="pmEditLease">Default Agent Lease TTL (seconds)</label>
                    <input id="pmEditLease" name="default_lease_seconds" type="number" class="pm-input" min="60" max="86400" value="900">
                </div>
                <div class="pm-modal-foot">
                    <button type="button" id="pmArchiveProjectBtn" class="pm-btn pm-btn-danger">Archive Project</button>
                    <button type="submit" id="pmDetailSubmitBtn" class="pm-btn pm-btn-primary">Save Settings</button>
                </div>
            </form>

            <hr class="pm-divider">

            <h3 class="h6 mb-1">Workspace Roster (Humans &amp; AI Agents)</h3>
            <div id="pmMemberList" class="pm-member-list"></div>

            <form id="pmMemberForm" class="pm-form-grid">
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmMemberUserId">User or AI Agent</label>
                        <input id="pmMemberUserId" name="user_id" list="pmDirectoryList" class="pm-input" required autocomplete="off" placeholder="Search name, username, or ID...">
                        <datalist id="pmDirectoryList"></datalist>
                    </div>
                    <div class="pm-field">
                        <label for="pmMemberType">Principal Type</label>
                        <select id="pmMemberType" name="member_type" class="pm-select">
                            <option value="human">Human</option>
                            <option value="agent">AI Agent</option>
                        </select>
                    </div>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmMemberRole">Project Role</label>
                        <select id="pmMemberRole" name="role" class="pm-select">
                            <option value="member">Member</option>
                            <option value="agent">Agent</option>
                            <option value="admin">Admin</option>
                            <option value="viewer">Viewer</option>
                            <option value="owner">Owner</option>
                        </select>
                    </div>
                    <div class="pm-field pm-field-end">
                        <button type="submit" id="pmMemberSubmitBtn" class="pm-btn pm-btn-primary pm-btn-full">Add / Update Member</button>
                    </div>
                </div>
            </form>

            <hr class="pm-divider">

            <h3 class="h6 mb-1">Workflow Columns &amp; WIP Limits</h3>
            <div id="pmStatusList" class="pm-member-list"></div>

            <form id="pmAddStatusForm" class="pm-form-grid">
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmNewStatusName">Column Name</label>
                        <input id="pmNewStatusName" name="name" class="pm-input" required minlength="2" maxlength="48" placeholder="e.g. QA Testing">
                    </div>
                    <div class="pm-field">
                        <label for="pmNewStatusCat">Category</label>
                        <select id="pmNewStatusCat" name="category" class="pm-select">
                            <option value="backlog">Backlog</option>
                            <option value="todo">To Do</option>
                            <option value="in_progress" selected>In Progress</option>
                            <option value="review">Review</option>
                            <option value="blocked">Blocked</option>
                            <option value="done">Done</option>
                        </select>
                    </div>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmNewStatusColor">Accent Color</label>
                        <input id="pmNewStatusColor" name="color" type="color" class="pm-input" value="#38bdf8">
                    </div>
                    <div class="pm-field">
                        <label for="pmNewStatusWip">WIP Limit (optional)</label>
                        <input id="pmNewStatusWip" name="wip_limit" type="number" min="1" max="500" class="pm-input" placeholder="Unlimited">
                    </div>
                    <div class="pm-field pm-field-end">
                        <button type="submit" id="pmAddStatusBtn" class="pm-btn pm-btn-primary pm-btn-full">+ Add Column</button>
                    </div>
                </div>
            </form>

            <hr class="pm-divider">

            <h3 class="h6 mb-1">Custom Work Item Fields</h3>
            <div id="pmCustomFieldList" class="pm-member-list"></div>
            <form id="pmAddCustomFieldForm" class="pm-form-grid">
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmCfLabel">Field Label</label>
                        <input id="pmCfLabel" name="label" class="pm-input" required maxlength="64" placeholder="e.g. Environment">
                    </div>
                    <div class="pm-field">
                        <label for="pmCfType">Type</label>
                        <select id="pmCfType" name="type" class="pm-select">
                            <option value="text">Text</option>
                            <option value="number">Number</option>
                            <option value="select">Select (CSV options)</option>
                            <option value="date">Date</option>
                            <option value="url">URL</option>
                        </select>
                    </div>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmCfOptions">Options (for Select)</label>
                        <input id="pmCfOptions" name="options" class="pm-input" placeholder="Prod, Staging, Dev">
                    </div>
                    <div class="pm-field pm-field-end">
                        <button type="submit" id="pmAddCfBtn" class="pm-btn pm-btn-primary pm-btn-full">+ Add Field</button>
                    </div>
                </div>
            </form>

            <hr class="pm-divider">

            <div class="pm-modal-head">
                <h3 class="h6 mb-0">Recurring Task Schedules</h3>
                <button type="button" id="pmRunRecurringBtn" class="pm-btn pm-btn-ghost pm-btn-sm">Run Due Now</button>
            </div>
            <div id="pmRecurringList" class="pm-member-list"></div>
            <form id="pmAddRecurringForm" class="pm-form-grid">
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmRecTitle">Task Title Template</label>
                        <input id="pmRecTitle" name="title" class="pm-input" required minlength="2" maxlength="180" placeholder="e.g. Weekly Security Audit">
                    </div>
                    <div class="pm-field">
                        <label for="pmRecCadence">Cadence</label>
                        <select id="pmRecCadence" name="cadence" class="pm-select">
                            <option value="daily">Daily</option>
                            <option value="weekly" selected>Weekly</option>
                            <option value="biweekly">Biweekly</option>
                            <option value="monthly">Monthly</option>
                        </select>
                    </div>
                </div>
                <div class="pm-form-row">
                    <div class="pm-field">
                        <label for="pmRecNextDate">Next Run Date</label>
                        <input id="pmRecNextDate" name="next_run_date" type="date" class="pm-input" required value="<?= htmlspecialchars(gmdate('Y-m-d'), ENT_QUOTES, 'UTF-8') ?>">
                    </div>
                    <div class="pm-field">
                        <label for="pmRecPriority">Priority</label>
                        <select id="pmRecPriority" name="priority" class="pm-select">
                            <option value="low">Low</option>
                            <option value="medium" selected>Medium</option>
                            <option value="high">High</option>
                            <option value="critical">Critical</option>
                        </select>
                    </div>
                    <div class="pm-field pm-field-end">
                        <button type="submit" id="pmAddRecBtn" class="pm-btn pm-btn-primary pm-btn-full">+ Schedule</button>
                    </div>
                </div>
            </form>
        </div>
    </div>

    <?php $pmJsNonce = htmlspecialchars((string)(\Nexus\Security\Headers::getNonce() ?: ''), ENT_QUOTES, 'UTF-8'); ?>
    <script src="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/js/pm-projects.js?v=<?= $pmJsVer ?>"<?= $pmJsNonce !== '' ? ' nonce="' . $pmJsNonce . '"' : '' ?>></script>
</body>
</html>
