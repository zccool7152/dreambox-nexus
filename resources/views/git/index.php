<?php
declare(strict_types=1);

$appBase = (string)($appBase ?? \Nexus\Core\Request::getAppBase());
$csrfToken = (string)($csrfToken ?? '');
$currentUser = (isset($currentUser) && is_array($currentUser))
    ? $currentUser
    : ((isset($user) && is_array($user)) ? $user : []);
$user = $currentUser;
$wsActive = '/git';
$pageTitle = 'Dreambox Nexus // Git Workspace';

$gitRootDir = dirname(__DIR__, 3);
$gitThemeVer = is_file($gitRootDir . '/css/theme.css') ? (int)filemtime($gitRootDir . '/css/theme.css') : time();
$gitCssVer = is_file($gitRootDir . '/css/git.css') ? (int)filemtime($gitRootDir . '/css/git.css') : time();
$gitJsVer = is_file($gitRootDir . '/js/git.js') ? (int)filemtime($gitRootDir . '/js/git.js') : time();
$gitNonce = (string)($nonce ?? (\Nexus\Security\Headers::getNonce() ?: ''));
$escBase = htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <?php include dirname(__DIR__) . '/partials/head.php'; ?>
    <link rel="stylesheet" href="<?= $escBase ?>/css/theme.css?v=<?= $gitThemeVer ?>">
    <link rel="stylesheet" href="<?= $escBase ?>/css/git.css?v=<?= $gitCssVer ?>">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php include dirname(__DIR__) . '/partials/workspace_nav.php'; ?>
        <div class="nx-admin-main">
            <div class="container nx-git-wrap"
                 id="gitWorkspaceRoot"
                 data-app-base="<?= $escBase ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">

                <header class="nx-git-header">
                    <svg id="gitHeroTopologySvg" class="nx-git-hero-graph" viewBox="0 0 420 130" fill="none" aria-hidden="true"></svg>
                    <div class="nx-git-header-copy">
                        <span class="nx-git-eyebrow"><span class="nx-git-beacon" aria-hidden="true"></span> NEXUS GIT // MULTI-HOST FRONT END</span>
                        <h1 class="nx-git-title">Git Workspace</h1>
                        <p class="nx-git-sub">Manage GitHub &amp; multi-host Git connections, sync isolated bare mirrors, browse source trees, and inspect commit diffs.</p>
                    </div>
                    <div class="nx-git-header-actions">
                        <button type="button" id="gitOpenConnModalBtn" class="btn btn-secondary btn-sm">+ Add Connection</button>
                        <button type="button" id="gitOpenDiscoverModalBtn" class="btn btn-secondary btn-sm">Discover GitHub Repos</button>
                        <button type="button" id="gitOpenRepoModalBtn" class="btn btn-primary btn-sm">+ Add Git Repository</button>
                    </div>
                </header>

                <div id="gitGlobalBanner" class="nx-git-banner" role="status" aria-live="polite" hidden></div>

                <section class="nx-git-stats" aria-label="Git workspace summary">
                    <div class="nx-git-stat-card nx-git-stat-card--pri">
                        <svg class="nx-git-stat-ring" viewBox="0 0 48 48" aria-hidden="true">
                            <circle class="nx-git-ring-track" cx="24" cy="24" r="19"/>
                            <circle class="nx-git-ring-fill nx-git-ring-fill--pri" id="gitRingRepos" cx="24" cy="24" r="19" stroke-dasharray="119.38" stroke-dashoffset="119.38"/>
                        </svg>
                        <div class="nx-git-stat-body">
                            <span class="nx-git-stat-label">Repositories</span>
                            <span class="nx-git-stat-val" id="gitStatRepos">0</span>
                            <span class="nx-git-stat-sub" id="gitStatReposSub">Connected targets</span>
                        </div>
                    </div>
                    <div class="nx-git-stat-card nx-git-stat-card--ok">
                        <svg class="nx-git-stat-ring" viewBox="0 0 48 48" aria-hidden="true">
                            <circle class="nx-git-ring-track" cx="24" cy="24" r="19"/>
                            <circle class="nx-git-ring-fill nx-git-ring-fill--ok" id="gitRingSynced" cx="24" cy="24" r="19" stroke-dasharray="119.38" stroke-dashoffset="119.38"/>
                        </svg>
                        <div class="nx-git-stat-body">
                            <span class="nx-git-stat-label">Synced Mirrors</span>
                            <span class="nx-git-stat-val" id="gitStatSynced">0</span>
                            <span class="nx-git-stat-sub" id="gitStatSyncedPct">0% up to date</span>
                        </div>
                    </div>
                    <div class="nx-git-stat-card nx-git-stat-card--cyan">
                        <svg class="nx-git-stat-ring" viewBox="0 0 48 48" aria-hidden="true">
                            <circle class="nx-git-ring-track" cx="24" cy="24" r="19"/>
                            <circle class="nx-git-ring-fill nx-git-ring-fill--cyan" id="gitRingConns" cx="24" cy="24" r="19" stroke-dasharray="119.38" stroke-dashoffset="119.38"/>
                        </svg>
                        <div class="nx-git-stat-body">
                            <span class="nx-git-stat-label">Host Connections</span>
                            <span class="nx-git-stat-val" id="gitStatConns">0</span>
                            <span class="nx-git-stat-sub" id="gitStatConnsSub">AES-256-GCM vaults</span>
                        </div>
                    </div>
                    <div class="nx-git-stat-card nx-git-stat-card--emerald">
                        <svg class="nx-git-stat-ring" viewBox="0 0 48 48" aria-hidden="true">
                            <circle class="nx-git-ring-track" cx="24" cy="24" r="19"/>
                            <circle class="nx-git-ring-fill nx-git-ring-fill--ok" id="gitRingVerified" cx="24" cy="24" r="19" stroke-dasharray="119.38" stroke-dashoffset="119.38"/>
                        </svg>
                        <div class="nx-git-stat-body">
                            <span class="nx-git-stat-label">Verified Hosts</span>
                            <span class="nx-git-stat-val" id="gitStatVerified">0</span>
                            <span class="nx-git-stat-sub" id="gitStatVerifiedPct">0% authenticated</span>
                        </div>
                    </div>
                </section>

                <?php
                    $hmId = 'gitWorkspaceHeatmap';
                    $hmEndpoint = '/api/v1/git/activity/heatmap';
                    $hmScope = 'git';
                    $hmTitle = 'Workspace Contribution Activity';
                    $hmSubtitle = 'Combined Git commits, linked PM tasks/comments, and logged time across accessible repositories';
                    $hmBadge = 'All Synced Mirrors';
                    $hmShowFilters = true;
                    $hmLearnCopy = 'Counts commits from synced bare Git mirrors, linked PM task completions & comments, and logged engineering time / AI runs across your accessible workspaces.';
                    $hmAppBase = $appBase;
                    $hmExtraParams = [];
                    $hmDeferLoad = false;
                    include dirname(__DIR__) . '/partials/contribution_heatmap.php';
                ?>

                <div class="nx-git-tabs-bar">
                    <div class="nx-git-tabs" role="tablist" aria-label="Git workspace sections">
                        <button type="button" class="nx-git-tab is-active" id="gitTabBtnRepos" data-git-tab="repos" role="tab" aria-selected="true" aria-controls="gitPanelRepos">
                            <span>Repositories</span>
                            <span class="nx-git-tab-count" id="gitTabCountRepos">0</span>
                        </button>
                        <button type="button" class="nx-git-tab" id="gitTabBtnConns" data-git-tab="connections" role="tab" aria-selected="false" aria-controls="gitPanelConns">
                            <span>Connections</span>
                            <span class="nx-git-tab-count" id="gitTabCountConns">0</span>
                        </button>
                        <button type="button" class="nx-git-tab" id="gitTabBtnInspector" data-git-tab="inspector" role="tab" aria-selected="false" aria-controls="gitPanelInspector" hidden>
                            <span>Inspector:</span>
                            <span id="gitInspectorTabName">None</span>
                        </button>
                    </div>

                    <div class="nx-git-filters" id="gitRepoFilters">
                        <input type="search" id="gitRepoSearch" class="nx-git-input nx-git-search" placeholder="Filter repositories..." aria-label="Filter repositories">
                        <select id="gitProviderFilter" class="nx-git-select" aria-label="Filter by provider">
                            <option value="">All Providers</option>
                            <option value="github">GitHub</option>
                            <option value="gitlab">GitLab</option>
                            <option value="gitea">Gitea</option>
                            <option value="bitbucket">Bitbucket</option>
                            <option value="generic">Generic Git</option>
                        </select>
                        <select id="gitSyncFilter" class="nx-git-select" aria-label="Filter by sync status">
                            <option value="">All Sync States</option>
                            <option value="synced">Synced</option>
                            <option value="pending">Pending</option>
                            <option value="syncing">Syncing</option>
                            <option value="error">Error</option>
                        </select>
                        <button type="button" id="gitRefreshBtn" class="btn btn-secondary btn-sm" title="Refresh workspace">Refresh</button>
                    </div>
                </div>

                <!-- Panel 1: Repositories -->
                <section id="gitPanelRepos" class="nx-git-panel is-active" role="tabpanel" aria-labelledby="gitTabBtnRepos">
                    <div id="gitReposLoading" class="nx-git-empty">
                        <h3>Loading Repositories&hellip;</h3>
                        <p>Fetching connected Git repositories and mirror telemetry.</p>
                    </div>
                    <div id="gitReposEmpty" class="nx-git-empty" hidden>
                        <h3>No Git Repositories Connected</h3>
                        <p>Import repositories from a verified GitHub connection or paste any HTTPS/SSH Git URL from GitLab, Gitea, Bitbucket, or a self-hosted server.</p>
                        <div class="nx-git-header-actions nx-git-actions-center">
                            <button type="button" class="btn btn-secondary btn-sm" data-git-open-discover>Discover GitHub Repos</button>
                            <button type="button" class="btn btn-primary btn-sm" data-git-open-repo>+ Add Git Repository</button>
                        </div>
                    </div>
                    <div id="gitRepoGrid" class="nx-git-grid" hidden></div>
                </section>

                <!-- Panel 2: Connections -->
                <section id="gitPanelConns" class="nx-git-panel" role="tabpanel" aria-labelledby="gitTabBtnConns">
                    <div id="gitConnsLoading" class="nx-git-empty">
                        <h3>Loading Connections&hellip;</h3>
                        <p>Fetching encrypted provider connections.</p>
                    </div>
                    <div id="gitConnsEmpty" class="nx-git-empty" hidden>
                        <h3>No Git Host Connections Yet</h3>
                        <p>Add a GitHub Personal Access Token (PAT) for 1-click repository discovery, or store encrypted credentials for GitLab, Gitea, Bitbucket, or any custom Git host.</p>
                        <button type="button" class="btn btn-primary btn-sm" data-git-open-conn>+ Add First Connection</button>
                    </div>
                    <div id="gitConnList" class="nx-git-conn-list" hidden></div>
                </section>

                <!-- Panel 3: Repository Inspector -->
                <section id="gitPanelInspector" class="nx-git-panel" role="tabpanel" aria-labelledby="gitTabBtnInspector">
                    <div class="nx-git-inspector-head">
                        <div class="nx-git-inspector-title-wrap">
                            <button type="button" id="gitInspectorBackBtn" class="btn btn-secondary btn-sm">&larr; Repositories</button>
                            <div>
                                <div class="nx-git-inspector-title-wrap">
                                    <h2 class="h4 mb-0" id="gitInspectorRepoName">Repository</h2>
                                    <span class="nx-git-pill nx-git-pill-pri" id="gitInspectorProvider">generic</span>
                                    <span class="nx-git-pill" id="gitInspectorStatus">synced</span>
                                </div>
                                <div class="nx-git-card-url" id="gitInspectorRemoteUrl"></div>
                            </div>
                        </div>
                        <div class="nx-git-inspector-controls">
                            <label for="gitRefSelect" class="small text-muted">Ref:</label>
                            <select id="gitRefSelect" class="nx-git-select" aria-label="Select branch or tag"></select>
                            <button type="button" id="gitInspectorSyncBtn" class="btn btn-primary btn-sm">Sync Now</button>
                        </div>
                    </div>

                    <section id="gitLiveTopologyCard" class="nx-git-topology-card" aria-label="Live branch and commit topology">
                        <div class="nx-git-topology-head">
                            <div class="nx-git-topology-title-wrap">
                                <span class="nx-git-beacon" aria-hidden="true"></span>
                                <span class="nx-git-topology-title">Live Branch &amp; Commit Graph</span>
                                <span class="nx-git-pill" id="gitTopologySummaryPill">Loading refs&hellip;</span>
                            </div>
                            <div class="nx-git-topology-branches" id="gitTopologyBranchPills" aria-label="Repository branches"></div>
                        </div>
                        <div class="nx-git-topology-canvas-wrap" id="gitTopologyCanvasWrap">
                            <svg id="gitInspectorTopologySvg" class="nx-git-topology-svg" viewBox="0 0 880 120" fill="none" role="img" aria-label="Interactive repository branch and commit graph"></svg>
                        </div>
                        <div class="nx-git-topology-foot" id="gitTopologyHint">
                            Click any branch pill to switch refs, or click any commit node to inspect its diff.
                        </div>
                    </section>

                    <?php
                        $hmId = 'gitInspectorHeatmap';
                        $hmEndpoint = '/api/v1/git/activity/heatmap';
                        $hmScope = 'git';
                        $hmTitle = 'Repository Contribution Activity';
                        $hmSubtitle = 'Commit activity for the selected repository & ref plus linked PM workspace delivery';
                        $hmBadge = 'Selected Repository';
                        $hmShowFilters = true;
                        $hmLearnCopy = 'Counts commits on the selected repository & branch/tag along with PM tasks, comments, and time/AI runs from any Project Hub workspace linked to this repository.';
                        $hmAppBase = $appBase;
                        $hmExtraParams = [];
                        $hmDeferLoad = true;
                        include dirname(__DIR__) . '/partials/contribution_heatmap.php';
                    ?>

                    <div class="nx-git-subtabs" role="tablist" aria-label="Repository inspector views">
                        <button type="button" class="nx-git-tab is-active" id="gitSubTabCode" data-git-subtab="code" role="tab" aria-selected="true" aria-controls="gitSubPanelCode">Code &amp; Tree</button>
                        <button type="button" class="nx-git-tab" id="gitSubTabCommits" data-git-subtab="commits" role="tab" aria-selected="false" aria-controls="gitSubPanelCommits">Commits &amp; Diffs</button>
                    </div>

                    <!-- Sub-panel A: Code & Tree -->
                    <div id="gitSubPanelCode" class="nx-git-panel is-active" role="tabpanel" aria-labelledby="gitSubTabCode">
                        <div class="nx-git-split">
                            <div class="nx-git-pane">
                                <div class="nx-git-pane-head">
                                    <nav class="nx-git-crumbs" id="gitTreeBreadcrumbs" aria-label="Directory path"></nav>
                                </div>
                                <ul class="nx-git-tree" id="gitTreeList" aria-label="Repository files"></ul>
                            </div>

                            <div class="nx-git-pane">
                                <div class="nx-git-pane-head">
                                    <span id="gitBlobTitle">Select a file to inspect</span>
                                    <div class="nx-git-card-actions">
                                        <span class="nx-git-pill" id="gitBlobMeta" hidden></span>
                                        <button type="button" id="gitBlobCopyBtn" class="btn btn-secondary btn-sm" hidden>Copy</button>
                                    </div>
                                </div>
                                <div id="gitBlobPlaceholder" class="nx-git-blob-notice">
                                    Choose any file from the directory tree on the left to inspect its contents with line numbers.
                                </div>
                                <div id="gitBlobNotice" class="nx-git-blob-notice" hidden></div>
                                <div id="gitBlobViewer" class="nx-git-code-wrap" hidden>
                                    <table class="nx-git-code-table" aria-label="File content">
                                        <tbody id="gitBlobLines"></tbody>
                                    </table>
                                </div>
                            </div>
                        </div>
                    </div>

                    <!-- Sub-panel B: Commits & Diffs -->
                    <div id="gitSubPanelCommits" class="nx-git-panel" role="tabpanel" aria-labelledby="gitSubTabCommits">
                        <div class="nx-git-split">
                            <div class="nx-git-pane">
                                <div class="nx-git-pane-head">
                                    <span>Commit History</span>
                                    <span class="nx-git-pill" id="gitCommitCountPill">0 commits</span>
                                </div>
                                <ul class="nx-git-commit-list" id="gitCommitList" aria-label="Commit history"></ul>
                            </div>

                            <div class="nx-git-pane">
                                <div class="nx-git-pane-head">
                                    <span>Commit Diff</span>
                                    <span class="nx-git-sha" id="gitDiffShaBadge" hidden></span>
                                </div>
                                <div id="gitDiffPlaceholder" class="nx-git-blob-notice">
                                    Select a commit from the history list to view its metadata, file summary, and unified diff.
                                </div>
                                <div id="gitDiffContainer" hidden>
                                    <div class="nx-git-diff-meta">
                                        <strong id="gitDiffSubject"></strong>
                                        <div class="nx-git-commit-meta" id="gitDiffAuthorMeta"></div>
                                        <div class="small text-muted" id="gitDiffBody" hidden></div>
                                        <div class="nx-git-diff-stats" id="gitDiffStats"></div>
                                    </div>
                                    <div class="nx-git-diff-files" id="gitDiffFiles"></div>
                                    <div class="nx-git-diff-lines" id="gitDiffLines" aria-label="Unified diff output"></div>
                                </div>
                            </div>
                        </div>
                    </div>
                </section>
            </div>
        </div>
    </div>

    <!-- Modal 1: Add / Edit Git Connection -->
    <div class="nx-git-modal" id="gitConnModal" role="dialog" aria-modal="true" aria-labelledby="gitConnModalTitle" hidden>
        <div class="nx-git-modal-card">
            <div class="nx-git-modal-head">
                <h2 id="gitConnModalTitle">Add Git Connection</h2>
                <button type="button" class="btn btn-secondary btn-sm" data-git-close-modal="gitConnModal" aria-label="Close">✕</button>
            </div>
            <form id="gitConnForm" class="nx-git-form-grid">
                <input type="hidden" id="gitConnId" name="id" value="">

                <div class="nx-git-form-row">
                    <div class="nx-git-field">
                        <label for="gitConnLabel">Connection Label *</label>
                        <input type="text" id="gitConnLabel" name="label" class="nx-git-input" required maxlength="128" placeholder="e.g. Personal GitHub PAT">
                    </div>
                    <div class="nx-git-field">
                        <label for="gitConnProvider">Provider *</label>
                        <select id="gitConnProvider" name="provider" class="nx-git-select" required>
                            <option value="github">GitHub (github.com / Enterprise)</option>
                            <option value="gitlab">GitLab</option>
                            <option value="gitea">Gitea</option>
                            <option value="bitbucket">Bitbucket</option>
                            <option value="generic">Generic Git Host</option>
                        </select>
                    </div>
                </div>

                <div class="nx-git-field">
                    <label for="gitConnBaseUrl">Base URL</label>
                    <input type="url" id="gitConnBaseUrl" name="base_url" class="nx-git-input" maxlength="512" placeholder="https://api.github.com (optional for GitHub)">
                    <span class="nx-git-field-hint">For GitHub.com leave blank or use <code>https://api.github.com</code>. For self-hosted GitLab/Gitea/Generic, enter the host URL.</span>
                </div>

                <div class="nx-git-form-row">
                    <div class="nx-git-field">
                        <label for="gitConnAuthType">Authentication Type</label>
                        <select id="gitConnAuthType" name="auth_type" class="nx-git-select">
                            <option value="pat">Personal Access Token (PAT)</option>
                            <option value="basic">HTTP Basic (Username + Password)</option>
                            <option value="none">None (Public / Unauthenticated)</option>
                        </select>
                    </div>
                    <div class="nx-git-field">
                        <label for="gitConnVisibility">Visibility</label>
                        <select id="gitConnVisibility" name="visibility" class="nx-git-select">
                            <option value="private">Private (Owner / Admin only)</option>
                            <option value="workspace">Workspace (Authenticated team)</option>
                        </select>
                    </div>
                </div>

                <div class="nx-git-form-row">
                    <div class="nx-git-field">
                        <label for="gitConnUsername">Username (Optional for PAT)</label>
                        <input type="text" id="gitConnUsername" name="username" class="nx-git-input" maxlength="191" autocomplete="off" placeholder="octocat">
                    </div>
                    <div class="nx-git-field">
                        <label for="gitConnScopes">Scopes (Informational)</label>
                        <input type="text" id="gitConnScopes" name="scopes" class="nx-git-input" maxlength="512" placeholder="repo, read:user">
                    </div>
                </div>

                <div class="nx-git-field" id="gitConnSecretWrap">
                    <label for="gitConnSecret">Token / Password (AES-256-GCM Encrypted at Rest)</label>
                    <input type="password" id="gitConnSecret" name="secret" class="nx-git-input" autocomplete="new-password" placeholder="ghp_... or host token">
                    <span class="nx-git-field-hint" id="gitConnSecretHint">Stored with AES-256-GCM. Raw credentials are never returned to the browser.</span>
                </div>

                <div class="nx-git-check-row" id="gitConnClearSecretRow" hidden>
                    <label class="nx-git-check-label">
                        <input type="checkbox" id="gitConnClearSecret" name="clear_secret">
                        <span>Clear currently stored secret</span>
                    </label>
                </div>

                <div class="nx-git-modal-foot">
                    <button type="button" class="btn btn-secondary btn-sm" data-git-close-modal="gitConnModal">Cancel</button>
                    <button type="submit" id="gitConnSubmitBtn" class="btn btn-primary btn-sm">Save Connection</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Modal 2: Add Any Git Repository -->
    <div class="nx-git-modal" id="gitRepoModal" role="dialog" aria-modal="true" aria-labelledby="gitRepoModalTitle" hidden>
        <div class="nx-git-modal-card">
            <div class="nx-git-modal-head">
                <h2 id="gitRepoModalTitle">Add Git Repository</h2>
                <button type="button" class="btn btn-secondary btn-sm" data-git-close-modal="gitRepoModal" aria-label="Close">✕</button>
            </div>
            <form id="gitRepoForm" class="nx-git-form-grid">
                <div class="nx-git-field">
                    <label for="gitRepoUrl">Remote Git URL *</label>
                    <input type="text" id="gitRepoUrl" name="remote_url" class="nx-git-input" required maxlength="1024" placeholder="https://github.com/org/repo.git or git@host:org/repo.git">
                    <span class="nx-git-field-hint">Supports any standard HTTPS, HTTP, or SSH Git URL. Never embed credentials directly in the URL.</span>
                </div>

                <div class="nx-git-form-row">
                    <div class="nx-git-field">
                        <label for="gitRepoConn">Connection (Optional)</label>
                        <select id="gitRepoConn" name="connection_id" class="nx-git-select">
                            <option value="">None (Public / Anonymous)</option>
                        </select>
                    </div>
                    <div class="nx-git-field">
                        <label for="gitRepoProvider">Provider</label>
                        <select id="gitRepoProvider" name="provider" class="nx-git-select">
                            <option value="generic">Generic Git</option>
                            <option value="github">GitHub</option>
                            <option value="gitlab">GitLab</option>
                            <option value="gitea">Gitea</option>
                            <option value="bitbucket">Bitbucket</option>
                        </select>
                    </div>
                </div>

                <div class="nx-git-form-row">
                    <div class="nx-git-field">
                        <label for="gitRepoName">Display Name (Optional)</label>
                        <input type="text" id="gitRepoName" name="name" class="nx-git-input" maxlength="160" placeholder="Auto-derived from URL if blank">
                    </div>
                    <div class="nx-git-field">
                        <label for="gitRepoBranch">Default Branch</label>
                        <input type="text" id="gitRepoBranch" name="default_branch" class="nx-git-input" maxlength="128" value="main" placeholder="main">
                    </div>
                </div>

                <div class="nx-git-field">
                    <label for="gitRepoDesc">Description</label>
                    <textarea id="gitRepoDesc" name="description" rows="2" class="nx-git-textarea" placeholder="Optional repository summary"></textarea>
                </div>

                <div class="nx-git-form-row">
                    <div class="nx-git-field">
                        <label for="gitRepoVisibility">Workspace Visibility</label>
                        <select id="gitRepoVisibility" name="visibility" class="nx-git-select">
                            <option value="private">Private (Owner / Admin only)</option>
                            <option value="workspace">Workspace (Authenticated team)</option>
                        </select>
                    </div>
                    <div class="nx-git-field nx-git-field-end">
                        <div class="nx-git-check-row">
                            <label class="nx-git-check-label">
                                <input type="checkbox" id="gitRepoPrivateRemote" name="is_private_remote">
                                <span>Private Remote</span>
                            </label>
                            <label class="nx-git-check-label">
                                <input type="checkbox" id="gitRepoAutoSync" name="auto_sync" checked>
                                <span>Sync Immediately</span>
                            </label>
                        </div>
                    </div>
                </div>

                <div class="nx-git-modal-foot">
                    <button type="button" class="btn btn-secondary btn-sm" data-git-close-modal="gitRepoModal">Cancel</button>
                    <button type="submit" id="gitRepoSubmitBtn" class="btn btn-primary btn-sm">Connect Repository</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Modal 3: GitHub Remote Repo Discovery -->
    <div class="nx-git-modal" id="gitDiscoverModal" role="dialog" aria-modal="true" aria-labelledby="gitDiscoverModalTitle" hidden>
        <div class="nx-git-modal-card nx-git-modal-wide">
            <div class="nx-git-modal-head">
                <h2 id="gitDiscoverModalTitle">Discover Remote GitHub Repositories</h2>
                <button type="button" class="btn btn-secondary btn-sm" data-git-close-modal="gitDiscoverModal" aria-label="Close">✕</button>
            </div>

            <div class="nx-git-discover-bar">
                <select id="gitDiscoverConnSelect" class="nx-git-select nx-git-discover-conn" aria-label="Select GitHub connection"></select>
                <input type="search" id="gitDiscoverSearchInput" class="nx-git-input nx-git-discover-query" placeholder="Search repository name..." aria-label="Search remote repositories">
                <select id="gitDiscoverVisSelect" class="nx-git-select" aria-label="Import visibility">
                    <option value="private">Import as Private</option>
                    <option value="workspace">Import as Workspace</option>
                </select>
                <button type="button" id="gitDiscoverSearchBtn" class="btn btn-primary btn-sm">Search</button>
            </div>

            <div id="gitDiscoverStatus" class="nx-git-blob-notice" hidden></div>
            <div id="gitDiscoverList" class="nx-git-discover-list"></div>

            <div class="nx-git-discover-pager">
                <span class="small text-muted" id="gitDiscoverPageInfo">Page 1</span>
                <div class="nx-git-card-actions">
                    <button type="button" id="gitDiscoverPrevBtn" class="btn btn-secondary btn-sm" disabled>Previous</button>
                    <button type="button" id="gitDiscoverNextBtn" class="btn btn-secondary btn-sm" disabled>Next</button>
                </div>
            </div>
        </div>
    </div>

    <div id="gitToast" class="nx-git-toast" role="status" aria-live="polite" hidden></div>

    <?php $gitHmJsVer = is_file($gitRootDir . '/js/nexus-heatmap.js') ? (int)filemtime($gitRootDir . '/js/nexus-heatmap.js') : time(); ?>
    <script src="<?= $escBase ?>/js/nexus-heatmap.js?v=<?= $gitHmJsVer ?>"<?= $gitNonce !== '' ? ' nonce="' . htmlspecialchars($gitNonce, ENT_QUOTES, 'UTF-8') . '"' : '' ?> defer></script>
    <script src="<?= $escBase ?>/js/git.js?v=<?= $gitJsVer ?>"<?= $gitNonce !== '' ? ' nonce="' . htmlspecialchars($gitNonce, ENT_QUOTES, 'UTF-8') . '"' : '' ?> defer></script>
</body>
</html>
