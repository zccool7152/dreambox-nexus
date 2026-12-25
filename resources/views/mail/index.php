<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // Secure Webmail</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase) ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase) ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase) ?>/brand/favicon-16x16.png">
    <link rel="apple-touch-icon" sizes="180x180" href="<?= htmlspecialchars($appBase) ?>/brand/apple-touch-icon.png">
    <link rel="manifest" href="<?= htmlspecialchars($appBase) ?>/brand/site.webmanifest">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase) ?>/css/theme.css?v=<?= file_exists(dirname(__DIR__, 3) . '/css/theme.css') ? filemtime(dirname(__DIR__, 3) . '/css/theme.css') : time() ?>">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase) ?>/css/mail-workspace.css?v=<?= file_exists(dirname(__DIR__, 3) . '/css/mail-workspace.css') ? filemtime(dirname(__DIR__, 3) . '/css/mail-workspace.css') : time() ?>">
</head>
<body>
    <?php include dirname(__DIR__) . "/partials/topbar.php"; ?>
    <div class="nx-admin-shell">
        <?php
            $wsActive = '/mail';
            $wsMailFolder = isset($folder) && is_string($folder) ? $folder : 'inbox';
            $wsSubmenu = [
                'parent' => '/mail',
                'heading' => 'Mailbox',
                'items' => [
                    ['label' => 'Inbox', 'href' => '/mail/?folder=inbox', 'active' => $wsMailFolder === 'inbox'],
                    ['label' => 'Starred', 'href' => '/mail/?folder=starred', 'active' => $wsMailFolder === 'starred'],
                    ['label' => 'Sent', 'href' => '/mail/?folder=sent', 'active' => $wsMailFolder === 'sent'],
                    ['label' => 'Drafts', 'href' => '/mail/?folder=drafts', 'active' => $wsMailFolder === 'drafts'],
                    ['label' => 'Archive', 'href' => '/mail/?folder=archive', 'active' => $wsMailFolder === 'archive'],
                    ['label' => 'Trash', 'href' => '/mail/?folder=trash', 'active' => $wsMailFolder === 'trash'],
                ],
            ];
            include dirname(__DIR__) . '/partials/workspace_nav.php';
        ?>
        <div class="nx-admin-main">

    <div class="container nx-mail-wrap">
        <?php if (!empty($error)): ?>
            <div class="alert alert-error"><?= htmlspecialchars($error) ?></div>
        <?php endif; ?>
        <?php if (!empty($success)): ?>
            <div class="alert alert-success"><?= htmlspecialchars($success) ?></div>
        <?php endif; ?>

        <?php if (empty($hasMailAccess)): ?>
            <!-- State 1: Mail Permission Not Granted -->
            <div class="nx-mail-onboarding-card">
                <div class="nx-mail-onboarding-badge nx-badge-danger">MAIL.ACCESS REQUIRED</div>
                <h1 class="h3 mt-2 mb-2">Webmail Access Not Yet Enabled</h1>
                <p class="text-muted mb-3">
                    Your account (<strong><?= htmlspecialchars($currentUser['email'] ?? '') ?></strong>) does not currently hold the
                    <code>mail.access</code> permission. Ask a SuperAdmin or SecurityOfficer to click <strong>Grant Mail</strong>
                    next to your user record inside the Admin Console.
                </p>
                <div class="d-flex gap-2 flex-wrap">
                    <a href="<?= htmlspecialchars($appBase) ?>/" class="btn btn-secondary">Back to Gateway</a>
                    <a href="<?= htmlspecialchars($appBase) ?>/account/" class="btn btn-primary">My Account</a>
                </div>
            </div>

        <?php elseif (!empty($needsClaim)): ?>
            <!-- State 2: First-Visit Mailbox Address Onboarding -->
            <div class="nx-mail-onboarding-card">
                <div class="nx-mail-onboarding-badge">FIRST-TIME MAILBOX SETUP</div>
                <h1 class="h3 mt-2 mb-2">Choose Your Nexus Email Address</h1>
                <p class="text-muted mb-4">
                    Webmail access has been enabled for your account. Pick your email handle on
                    <code>@<?= htmlspecialchars($mailDomain) ?></code> to initialize your mailbox, activate real-time antivirus
                    scanning, and enable the Ephemeral Reader Jail.
                </p>

                <form method="POST" action="<?= htmlspecialchars($appBase) ?>/mail/" class="nx-mail-claim-form">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                    <input type="hidden" name="_action" value="claim">
                    <label for="claimLocalPart" class="nx-mail-label">Desired Email Address</label>
                    <div class="nx-mail-claim-row">
                        <input
                            type="text"
                            id="claimLocalPart"
                            name="local_part"
                            class="form-input nx-mail-claim-input"
                            value="<?= htmlspecialchars($suggestedLocal) ?>"
                            placeholder="your.name"
                            pattern="[a-zA-Z0-9][a-zA-Z0-9._-]{0,30}[a-zA-Z0-9]"
                            required
                        >
                        <span class="nx-mail-domain-addon">@<?= htmlspecialchars($mailDomain) ?></span>
                    </div>
                    <div class="small text-muted mt-2 mb-2">
                        Allowed: 2–32 lowercase letters, numbers, dots (<code>.</code>), underscores (<code>_</code>), or hyphens (<code>-</code>).
                    </div>
                    <?php
                        $onbInternal = $internalDomain ?? 'nexus.local';
                        $onbPublic = $publicDomain ?? null;
                        $onbPerms = $mailPermissions ?? ['internal' => true, 'external' => false, 'aliases' => false, 'catchall' => false];
                    ?>
                    <div class="nx-claim-preview-grid">
                        <div class="nx-claim-preview-card <?= !empty($onbPerms['internal']) ? 'is-enabled' : 'is-disabled' ?>">
                            <div class="nx-claim-preview-label">Internal Comms <?= !empty($onbPerms['internal']) ? '• Enabled' : '• Restricted' ?></div>
                            <div class="nx-claim-preview-addr" data-claim-domain="<?= htmlspecialchars($onbInternal) ?>"><?= htmlspecialchars($suggestedLocal . '@' . $onbInternal) ?></div>
                        </div>
                        <?php if ($onbPublic !== null): ?>
                        <div class="nx-claim-preview-card <?= !empty($onbPerms['external']) ? 'is-enabled' : 'is-disabled' ?>">
                            <div class="nx-claim-preview-label">Public Domain <?= !empty($onbPerms['external']) ? '• Enabled' : '• Ask Admin' ?></div>
                            <div class="nx-claim-preview-addr" data-claim-domain="<?= htmlspecialchars($onbPublic) ?>"><?= htmlspecialchars($suggestedLocal . '@' . $onbPublic) ?></div>
                        </div>
                        <?php endif; ?>
                    </div>
                    <button type="submit" class="btn btn-primary">Claim Mailbox &amp; Open Inbox</button>
                </form>
            </div>

        <?php else: ?>
            <?php
                $wsInternalDom = $internalDomain ?? 'nexus.local';
                $wsPublicDom = $publicDomain ?? null;
                $wsPerms = $mailPermissions ?? ['internal' => true, 'external' => false, 'aliases' => false, 'catchall' => false];
                $wsAliases = is_array($aliases ?? null) ? $aliases : [];
                $wsFolders = is_array($customFolders ?? null) ? $customFolders : [];
                $wsTags = is_array($customTags ?? null) ? $customTags : [];
                $wsFilters = is_array($filters ?? null) ? $filters : [];
                $wsDomainSettings = is_array($domainSettings ?? null) ? $domainSettings : ['domain' => ($wsPublicDom ?? $wsInternalDom), 'catchall_enabled' => false, 'catchall_user_id' => null, 'catchall_address' => null];
                $wsAllMailboxes = is_array($allMailboxes ?? null) ? $allMailboxes : [];
                $wsSenderAddrs = is_array($senderAddresses ?? null) ? $senderAddresses : [];
                $wsActiveTagId = (string)($activeTagId ?? '');
                $wsTagLookup = [];
                foreach ($wsTags as $_t) {
                    $wsTagLookup[(string)$_t['id']] = $_t;
                }
                $wsFolderTitle = ucfirst($folder);
                if (str_starts_with($folder, 'folder:')) {
                    $_fid = substr($folder, 7);
                    foreach ($wsFolders as $_cf) {
                        if ($_cf['id'] === $_fid) {
                            $wsFolderTitle = (string)$_cf['name'];
                            break;
                        }
                    }
                }
                if ($wsActiveTagId !== '' && isset($wsTagLookup[$wsActiveTagId])) {
                    $wsFolderTitle = 'Tag: ' . $wsTagLookup[$wsActiveTagId]['name'];
                }
                $wsPrimaryDisplay = !empty($mailbox['domain_address']) ? $mailbox['domain_address'] : ($mailbox['address'] ?? '');
                $wsSecondaryDisplay = (!empty($mailbox['internal_address']) && $mailbox['internal_address'] !== $wsPrimaryDisplay) ? $mailbox['internal_address'] : '';
                $wsJson = json_encode([
                    'tags' => $wsTags,
                    'folders' => $wsFolders,
                    'aliases' => $wsAliases,
                    'filters' => $wsFilters,
                    'domainSettings' => $wsDomainSettings,
                    'permissions' => $wsPerms,
                    'internalDomain' => $wsInternalDom,
                    'publicDomain' => $wsPublicDom,
                ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
            ?>
            <!-- State 3: Gmail-Style Webmail Workspace + Ephemeral Reader Jail -->
            <div class="nx-mail-topbar">
                <div class="nx-mail-topbar-left">
                    <span class="nx-mail-brand-pill">Nexus Mail</span>
                    <div class="nx-mail-addr-stack">
                        <span class="nx-mail-address-pill" title="Primary Mail Address">
                            <?= htmlspecialchars($wsPrimaryDisplay) ?>
                        </span>
                        <?php if ($wsSecondaryDisplay !== ''): ?>
                            <span class="nx-mail-addr-sub" title="Internal Nexus Comms Address">
                                Internal: <?= htmlspecialchars($wsSecondaryDisplay) ?>
                            </span>
                        <?php endif; ?>
                    </div>
                </div>

                <form method="GET" action="<?= htmlspecialchars($appBase) ?>/mail/" class="nx-mail-search-form" id="nxMailSearchForm">
                    <input type="hidden" name="folder" value="<?= htmlspecialchars($folder) ?>">
                    <input
                        type="search"
                        name="q"
                        id="nxMailSearchInput"
                        class="nx-mail-search-input"
                        value="<?= htmlspecialchars($search) ?>"
                        placeholder="Search mail (subject, sender, keywords)..."
                        aria-label="Search mail"
                    >
                    <button type="submit" class="btn btn-secondary nx-mail-search-btn">Search</button>
                </form>

                <div class="nx-mail-topbar-right">
                    <span class="nx-mail-shield-pill" title="Messages are scanned by ClamAV + Rspamd and isolated in an ephemeral sandbox jail on read">
                        <span class="nx-shield-dot"></span> ClamAV + Rspamd + Jail Protected
                    </span>
                </div>
            </div>

            <div class="nx-mail-shell<?= $activeMessage !== null ? ' is-reading-mail' : '' ?>"
                 id="nxMailShell"
                 data-app-base="<?= htmlspecialchars($appBase) ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken) ?>"
                 data-folder="<?= htmlspecialchars($folder) ?>"
                 data-active-jail-id="<?= htmlspecialchars($activeJail['jail_id'] ?? '') ?>">

                <!-- Left Folder Sidebar -->
                <aside class="nx-mail-sidebar">
                    <button type="button" class="nx-mail-compose-btn" id="btnOpenCompose">
                        + Compose
                    </button>

                    <nav class="nx-mail-folders" aria-label="Mail Folders">
                        <?php
                            $folders = [
                                'inbox' => ['label' => 'Inbox', 'count' => (int)($counts['inbox_unread'] ?? 0)],
                                'starred' => ['label' => 'Starred', 'count' => (int)($counts['starred'] ?? 0)],
                                'sent' => ['label' => 'Sent', 'count' => (int)($counts['sent'] ?? 0)],
                                'drafts' => ['label' => 'Drafts', 'count' => (int)($counts['drafts'] ?? 0)],
                                'archive' => ['label' => 'Archive', 'count' => (int)($counts['archive'] ?? 0)],
                                'trash' => ['label' => 'Trash', 'count' => (int)($counts['trash'] ?? 0)],
                            ];
                        ?>
                        <?php foreach ($folders as $key => $meta): ?>
                            <a href="<?= htmlspecialchars($appBase) ?>/mail/?folder=<?= urlencode($key) ?>"
                               class="nx-mail-folder-item <?= ($wsActiveTagId === '' && $folder === $key) ? 'active' : '' ?>">
                                <span><?= htmlspecialchars($meta['label']) ?></span>
                                <?php if ($meta['count'] > 0): ?>
                                    <span class="nx-mail-folder-badge"><?= $meta['count'] ?></span>
                                <?php endif; ?>
                            </a>
                        <?php endforeach; ?>
                    </nav>

                    <div class="nx-mail-side-group">
                        <div class="nx-mail-side-head">
                            <span>Folders</span>
                            <button type="button" class="btn btn-secondary btn-xs nx-mail-btn-compact" data-open-mail-settings="folders" title="Manage Custom Folders">+</button>
                        </div>
                        <?php if (empty($wsFolders)): ?>
                            <div class="px-2 small text-muted">No custom folders.</div>
                        <?php else: ?>
                            <?php foreach ($wsFolders as $cf):
                                $cfKey = 'folder:' . $cf['id'];
                                $cfCnt = (int)($counts['custom'][$cfKey] ?? 0);
                            ?>
                                <a href="<?= htmlspecialchars($appBase) ?>/mail/?folder=<?= urlencode($cfKey) ?>"
                                   class="nx-mail-folder-item <?= ($wsActiveTagId === '' && $folder === $cfKey) ? 'active' : '' ?>">
                                    <span class="nx-mail-folder-label-wrap">
                                        <span class="nx-mail-color-dot" style="background-color: <?= htmlspecialchars($cf['color']) ?>;"></span>
                                        <span><?= htmlspecialchars($cf['name']) ?></span>
                                    </span>
                                    <?php if ($cfCnt > 0): ?>
                                        <span class="nx-mail-folder-badge"><?= $cfCnt ?></span>
                                    <?php endif; ?>
                                </a>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </div>

                    <div class="nx-mail-side-group">
                        <div class="nx-mail-side-head">
                            <span>Tags</span>
                            <button type="button" class="btn btn-secondary btn-xs nx-mail-btn-compact" data-open-mail-settings="folders" title="Manage Custom Tags">+</button>
                        </div>
                        <?php if (empty($wsTags)): ?>
                            <div class="px-2 small text-muted">No custom tags.</div>
                        <?php else: ?>
                            <?php foreach ($wsTags as $tg):
                                $tgCnt = (int)($counts['tags'][$tg['id']] ?? 0);
                            ?>
                                <a href="<?= htmlspecialchars($appBase) ?>/mail/?tag=<?= urlencode($tg['id']) ?>"
                                   class="nx-mail-tag-nav-item <?= $wsActiveTagId === $tg['id'] ? 'active' : '' ?>">
                                    <span class="nx-mail-folder-label-wrap">
                                        <span class="nx-mail-color-dot" style="background-color: <?= htmlspecialchars($tg['color']) ?>;"></span>
                                        <span><?= htmlspecialchars($tg['name']) ?></span>
                                    </span>
                                    <?php if ($tgCnt > 0): ?>
                                        <span class="nx-mail-folder-badge"><?= $tgCnt ?></span>
                                    <?php endif; ?>
                                </a>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </div>

                    <button type="button" class="nx-mail-settings-launch-btn" id="btnOpenMailSettings" data-open-mail-settings="general">
                        <span>⚙ Mail Settings</span>
                    </button>
                    <div id="nxAutoSyncStatus" class="nx-autosync-status" hidden></div>

                    <div class="nx-mail-security-card">
                        <div class="nx-mail-sec-title">Zero-Trust Containment</div>
                        <p class="nx-mail-sec-copy">
                            Every email is scanned by <strong>ClamAV &amp; Rspamd</strong> and opened inside a temporary sandbox jail under
                            <code>storage/cache/jails/</code> that destroys itself on close.
                        </p>
                    </div>
                </aside>

                <!-- Center Message List -->
                <section class="nx-mail-list-pane" aria-label="Message List">
                    <?php
                        $tabStatsMap = is_array($folderTabStats ?? null) ? $folderTabStats : [];
                        $activeCustomFolderId = str_starts_with($folder, 'folder:') ? substr($folder, 7) : '';
                    ?>
                    <!-- Gmail-Style Bulk Action Toolbar -->
                    <div class="nx-mail-bulkbar" id="nxMailBulkbar">
                        <div class="nx-mail-bulk-left">
                            <div class="nx-split-btn nx-bulk-select-split" id="nxBulkSelectSplit">
                                <label class="btn btn-secondary btn-xs nx-split-main nx-bulk-check-wrap" title="Select all on page">
                                    <input type="checkbox" id="nxBulkSelectAll" aria-label="Select all visible messages">
                                </label>
                                <button type="button" class="btn btn-secondary btn-xs nx-split-caret" id="nxBulkSelectMenuBtn" aria-haspopup="menu" aria-expanded="false" aria-label="Selection presets">
                                    <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>
                                </button>
                                <div class="nx-split-menu nx-split-menu--left" id="nxBulkSelectMenu" role="menu" hidden>
                                    <button type="button" class="nx-split-menu-item" role="menuitem" data-select-preset="all">All (this page)</button>
                                    <?php if (count($messages) > 0): ?>
                                        <button type="button" class="nx-split-menu-item" role="menuitem" data-select-preset="all_folder">All in <?= htmlspecialchars($wsFolderTitle) ?> (<?= count($messages) ?>)</button>
                                    <?php endif; ?>
                                    <button type="button" class="nx-split-menu-item" role="menuitem" data-select-preset="none">None</button>
                                    <div class="nx-split-menu-sep" role="separator"></div>
                                    <button type="button" class="nx-split-menu-item" role="menuitem" data-select-preset="read">Read</button>
                                    <button type="button" class="nx-split-menu-item" role="menuitem" data-select-preset="unread">Unread</button>
                                    <button type="button" class="nx-split-menu-item" role="menuitem" data-select-preset="starred">Starred</button>
                                    <button type="button" class="nx-split-menu-item" role="menuitem" data-select-preset="unstarred">Unstarred</button>
                                </div>
                            </div>

                            <button type="button" class="btn btn-secondary btn-xs nx-mail-icon-btn" id="btnMailRefresh" title="Refresh folder" aria-label="Refresh folder">↻</button>

                            <div class="nx-mail-bulk-actions" id="nxBulkActionsGroup" hidden>
                                <span class="nx-mail-bulk-count" id="nxBulkCountLabel">0 selected</span>
                                <div class="nx-split-btn" id="nxBulkArchiveSplit">
                                    <button type="button" class="btn btn-secondary btn-xs nx-split-main" id="btnBulkArchive"><?= $folder === 'archive' ? 'Move to Inbox' : 'Archive' ?></button>
                                    <button type="button" class="btn btn-secondary btn-xs nx-split-caret" id="btnBulkMoveToggle" aria-haspopup="menu" aria-expanded="false" aria-label="Move selected to folder" title="Move selected to folder">
                                        <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>
                                    </button>
                                    <div class="nx-split-menu nx-split-menu--left" id="nxBulkMoveMenu" role="menu" hidden>
                                        <div class="nx-split-menu-head">Move selected to</div>
                                        <button type="button" class="nx-split-menu-item" role="menuitem" data-bulk-move="inbox">Inbox</button>
                                        <button type="button" class="nx-split-menu-item" role="menuitem" data-bulk-move="archive">Archive</button>
                                        <button type="button" class="nx-split-menu-item" role="menuitem" data-bulk-move="trash">Trash</button>
                                        <?php if (!empty($wsFolders)): ?>
                                            <div class="nx-split-menu-sep" role="separator"></div>
                                            <?php foreach ($wsFolders as $cf): ?>
                                                <button type="button" class="nx-split-menu-item" role="menuitem" data-bulk-move="folder:<?= htmlspecialchars((string)$cf['id'], ENT_QUOTES, 'UTF-8') ?>">
                                                    <span class="nx-mail-color-dot" style="background-color: <?= htmlspecialchars((string)$cf['color'], ENT_QUOTES, 'UTF-8') ?>;"></span>
                                                    <span><?= htmlspecialchars((string)$cf['name'], ENT_QUOTES, 'UTF-8') ?></span>
                                                </button>
                                            <?php endforeach; ?>
                                        <?php endif; ?>
                                    </div>
                                </div>
                                <button type="button" class="btn btn-secondary btn-xs" id="btnBulkMarkRead">Mark Read</button>
                                <button type="button" class="btn btn-secondary btn-xs" id="btnBulkMarkUnread">Mark Unread</button>
                                <button type="button" class="btn btn-secondary btn-xs" id="btnBulkStar" title="Star selected">★ Star</button>
                                <button type="button" class="btn btn-danger btn-xs" id="btnBulkTrash"><?= $folder === 'trash' ? 'Delete Forever' : 'Trash' ?></button>
                            </div>
                            <span class="nx-mail-busy-pill" id="nxBulkBusyStatus" role="status" aria-live="polite" hidden>
                                <span class="nx-spinner" aria-hidden="true"></span>
                                <span id="nxBulkBusyText">Working…</span>
                            </span>
                        </div>

                        <div class="nx-mail-bulk-right">
                            <span class="nx-mail-folder-title"><?= htmlspecialchars($wsFolderTitle) ?></span>
                            <span class="small text-muted"><?= count($messages) ?> <?= count($messages) === 1 ? 'msg' : 'msgs' ?></span>
                            <?php if ($activeCustomFolderId !== ''): ?>
                                <button type="button" class="btn btn-secondary btn-xs" data-edit-folder-view="<?= htmlspecialchars($activeCustomFolderId, ENT_QUOTES, 'UTF-8') ?>" title="Configure folder view filters &amp; archive inclusion">⚙ Filter</button>
                            <?php endif; ?>
                        </div>
                    </div>

                    <!-- Gmail-Style Top Folder-View Tabs -->
                    <?php if ($folder === 'inbox' || $activeCustomFolderId !== '' || $wsActiveTagId === ''): ?>
                        <nav class="nx-mail-view-tabs" aria-label="Folder view tabs">
                            <a href="<?= htmlspecialchars($appBase) ?>/mail/?folder=inbox"
                               class="nx-mail-view-tab<?= ($wsActiveTagId === '' && $folder === 'inbox') ? ' is-active' : '' ?>">
                                <span>Primary</span>
                                <?php if ((int)($counts['inbox_unread'] ?? 0) > 0): ?>
                                    <span class="nx-mail-tab-new-pill"><?= (int)$counts['inbox_unread'] ?> new</span>
                                <?php endif; ?>
                            </a>
                            <?php foreach ($wsFolders as $cf): ?>
                                <?php if (empty($cf['show_as_tab'])) { continue; } ?>
                                <?php
                                    $cfId = (string)$cf['id'];
                                    $cfKey = 'folder:' . $cfId;
                                    $cfStat = $tabStatsMap[$cfId] ?? ['total' => 0, 'unread' => 0, 'has_rules' => false];
                                    $cfActive = ($wsActiveTagId === '' && $folder === $cfKey);
                                ?>
                                <div class="nx-mail-view-tab-wrap<?= $cfActive ? ' is-active' : '' ?>">
                                    <a href="<?= htmlspecialchars($appBase) ?>/mail/?folder=<?= urlencode($cfKey) ?>"
                                       class="nx-mail-view-tab<?= $cfActive ? ' is-active' : '' ?>">
                                        <span class="nx-mail-color-dot" style="background-color: <?= htmlspecialchars((string)$cf['color'], ENT_QUOTES, 'UTF-8') ?>;"></span>
                                        <span><?= htmlspecialchars((string)$cf['name'], ENT_QUOTES, 'UTF-8') ?></span>
                                        <?php if ((int)$cfStat['unread'] > 0): ?>
                                            <span class="nx-mail-tab-new-pill"><?= (int)$cfStat['unread'] ?> new</span>
                                        <?php elseif ((int)$cfStat['total'] > 0): ?>
                                            <span class="nx-mail-tab-count"><?= (int)$cfStat['total'] ?></span>
                                        <?php endif; ?>
                                        <?php if (!empty($cf['include_archived'])): ?>
                                            <span class="nx-mail-tab-arch-pill" title="Includes archived messages">+Archive</span>
                                        <?php endif; ?>
                                    </a>
                                    <button type="button" class="nx-mail-tab-gear" data-edit-folder-view="<?= htmlspecialchars($cfId, ENT_QUOTES, 'UTF-8') ?>" title="Edit <?= htmlspecialchars((string)$cf['name'], ENT_QUOTES, 'UTF-8') ?> filter" aria-label="Edit <?= htmlspecialchars((string)$cf['name'], ENT_QUOTES, 'UTF-8') ?> filter">⚙</button>
                                </div>
                            <?php endforeach; ?>
                            <button type="button" class="nx-mail-view-tab nx-mail-view-tab--add" id="btnNewFolderViewTab" title="Create folder view tab with filters">+ New Tab</button>
                        </nav>
                    <?php endif; ?>

                    <div class="nx-mail-select-banner" id="nxBulkSelectBanner" data-folder-title="<?= htmlspecialchars($wsFolderTitle, ENT_QUOTES, 'UTF-8') ?>" hidden></div>
                    <div class="nx-mail-rows" id="nxMailRows">
                        <?php if (empty($messages)): ?>
                            <div class="nx-mail-empty">
                                No messages in <strong><?= htmlspecialchars($wsFolderTitle) ?></strong><?= $search !== '' ? ' matching your search' : '' ?>.
                            </div>
                        <?php else: ?>
                            <?php foreach ($messages as $m): ?>
                                <?php
                                    $isSelected = $activeMessage !== null && ($activeMessage['id'] ?? '') === ($m['id'] ?? '');
                                    $scanStatus = strtolower((string)($m['scan_status'] ?? 'clean'));
                                    $displayParty = ($folder === 'sent' || $folder === 'drafts')
                                        ? ('To: ' . ($m['to_address'] ?: '(No recipient)'))
                                        : (($m['from_name'] ?: $m['from_address']));
                                    $snippet = mb_strimwidth(trim(preg_replace('/\s+/', ' ', (string)($m['body_text'] ?? ''))), 0, 90, '...');
                                ?>
                                <div class="nx-mail-row <?= empty($m['is_read']) ? 'is-unread' : '' ?> <?= $isSelected ? 'is-active' : '' ?>"
                                     data-msg-id="<?= htmlspecialchars($m['id']) ?>"
                                     data-folder="<?= htmlspecialchars($m['folder']) ?>"
                                     data-is-read="<?= !empty($m['is_read']) ? '1' : '0' ?>"
                                     data-is-starred="<?= !empty($m['is_starred']) ? '1' : '0' ?>"
                                     data-tags="<?= htmlspecialchars(implode(',', (array)($m['tags'] ?? []))) ?>"
                                     role="button"
                                     tabindex="0">
                                    <input type="checkbox"
                                           class="nx-mail-row-check"
                                           data-bulk-id="<?= htmlspecialchars($m['id']) ?>"
                                           aria-label="Select message">
                                    <button type="button"
                                            class="nx-mail-star-btn <?= !empty($m['is_starred']) ? 'is-starred' : '' ?>"
                                            data-star-id="<?= htmlspecialchars($m['id']) ?>"
                                            title="Toggle Star"
                                            aria-label="Toggle Star">★</button>

                                    <div class="nx-mail-row-main">
                                        <div class="nx-mail-row-top">
                                            <span class="nx-mail-sender"><?= htmlspecialchars($displayParty) ?></span>
                                            <?php if (!empty($m['is_external'])): ?>
                                                <span class="nx-mail-scan-pill nx-mail-ext-pill">EXT</span>
                                            <?php endif; ?>
                                            <span class="nx-mail-scan-pill nx-scan-<?= htmlspecialchars($scanStatus) ?>">
                                                <?= htmlspecialchars(strtoupper($scanStatus)) ?>
                                            </span>
                                        </div>
                                        <div class="nx-mail-subject"><?= htmlspecialchars($m['subject']) ?></div>
                                        <div class="nx-mail-snippet"><?= htmlspecialchars($snippet) ?></div>
                                        <?php if (!empty($m['tags'])): ?>
                                            <div class="nx-mail-row-tags">
                                                <?php foreach ((array)$m['tags'] as $_tid):
                                                    if (!isset($wsTagLookup[(string)$_tid])) continue;
                                                    $_tg = $wsTagLookup[(string)$_tid];
                                                ?>
                                                    <span class="nx-mail-tag-chip" style="background-color: <?= htmlspecialchars($_tg['color']) ?>;"><?= htmlspecialchars($_tg['name']) ?></span>
                                                <?php endforeach; ?>
                                            </div>
                                        <?php endif; ?>
                                    </div>

                                    <div class="nx-mail-row-time">
                                        <?= htmlspecialchars(substr((string)($m['created_at'] ?? ''), 5, 11)) ?>
                                    </div>
                                </div>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </div>
                </section>

                <!-- Right Controlled Ephemeral Reader Jail Pane -->
                <section class="nx-mail-reader-pane" id="nxMailReaderPane" aria-label="Controlled Ephemeral Reader Jail">
                    <div class="nx-mail-reader-placeholder <?= $activeMessage !== null ? 'hidden' : '' ?>" id="nxMailPlaceholder">
                        <div class="nx-hex-emblem" aria-hidden="true"><span class="nx-hex-ring nx-hex-ring-outer"></span><span class="nx-hex-ring nx-hex-ring-mid"></span><div class="nx-mail-placeholder-icon nx-hex-core">🔒</div></div>
                        <h2 class="h5 mb-2">Controlled Ephemeral Reader Jail</h2>
                        <p class="text-muted small">
                            Select any email from the list to launch an isolated zero-privilege sandbox container.
                            Scripts, trackers, forms, and hazardous payloads remain locked out, and the container is shredded as soon as you close the message.
                        </p>
                    </div>

                    <div class="nx-mail-reader-active <?= $activeMessage === null ? 'hidden' : '' ?>" id="nxMailReaderActive">
                        <div class="nx-mail-message-head">
                            <div class="nx-mail-back-bar">
                                <button type="button" class="btn btn-secondary btn-xs nx-mail-back-btn" id="btnBackToMailList" title="Back to <?= htmlspecialchars($wsFolderTitle, ENT_QUOTES, 'UTF-8') ?>">
                                    <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M19 12H5"/><path d="m12 19-7-7 7-7"/></svg>
                                    <span>Back to <?= htmlspecialchars($wsFolderTitle, ENT_QUOTES, 'UTF-8') ?></span>
                                </button>
                                <div class="nx-mail-jail-actions">
                                    <button type="button" class="btn btn-primary btn-xs <?= ($activeMessage['folder'] ?? $folder) === 'drafts' ? '' : 'hidden' ?>" id="btnEditDraft">Edit Draft</button>
                                    <div class="nx-split-btn" id="nxArchiveSplit">
                                        <button type="button" class="btn btn-secondary btn-xs nx-split-main" id="btnArchiveMail"><?= $folder === 'archive' ? 'Move to Inbox' : 'Archive' ?></button>
                                        <button type="button" class="btn btn-secondary btn-xs nx-split-caret" id="btnArchiveMenuToggle" aria-haspopup="menu" aria-expanded="false" aria-controls="nxArchiveFolderMenu" aria-label="Move to folder" title="Move to folder">
                                            <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="m6 9 6 6 6-6"/></svg>
                                        </button>
                                        <div class="nx-split-menu" id="nxArchiveFolderMenu" role="menu" aria-label="Move to folder" hidden>
                                            <div class="nx-split-menu-head">Move to folder</div>
                                            <button type="button" class="nx-split-menu-item" role="menuitem" data-move-folder="inbox">Inbox</button>
                                            <button type="button" class="nx-split-menu-item" role="menuitem" data-move-folder="archive">Archive</button>
                                            <button type="button" class="nx-split-menu-item" role="menuitem" data-move-folder="trash">Trash</button>
                                            <?php if (!empty($wsFolders)): ?>
                                                <div class="nx-split-menu-sep" role="separator"></div>
                                                <?php foreach ($wsFolders as $cf): ?>
                                                    <button type="button" class="nx-split-menu-item" role="menuitem" data-move-folder="folder:<?= htmlspecialchars((string)$cf['id'], ENT_QUOTES, 'UTF-8') ?>">
                                                        <span class="nx-mail-color-dot" style="background-color: <?= htmlspecialchars((string)$cf['color'], ENT_QUOTES, 'UTF-8') ?>;"></span>
                                                        <span><?= htmlspecialchars((string)$cf['name'], ENT_QUOTES, 'UTF-8') ?></span>
                                                    </button>
                                                <?php endforeach; ?>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                    <button type="button" class="btn btn-secondary btn-xs" id="btnReplyMail">Reply</button>
                                    <button type="button" class="btn btn-secondary btn-xs" id="btnTrashMail">
                                        <?= $folder === 'trash' ? 'Delete Forever' : 'Trash' ?>
                                    </button>
                                    <button type="button" class="btn btn-danger btn-xs" id="btnCloseJail" title="End Ephemeral Reader Jail &amp; Close">Close</button>
                                </div>
                            </div>
                            <div class="nx-mail-head-top">
                                <h2 class="nx-mail-reader-subject" id="nxReaderSubject"><?= htmlspecialchars($activeMessage['subject'] ?? '') ?></h2>
                            </div>
                            <div class="nx-mail-reader-orgbar">
                                <?php if (!empty($wsTags)): ?>
                                    <select id="nxReaderAddTag" class="nx-mail-org-select" aria-label="Add tag">
                                        <option value="">+ Add tag…</option>
                                        <?php foreach ($wsTags as $tg): ?>
                                            <option value="<?= htmlspecialchars($tg['id']) ?>"><?= htmlspecialchars($tg['name']) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                <?php endif; ?>
                                <div class="nx-mail-active-tags" id="nxReaderActiveTags"></div>
                            </div>
                            <div class="nx-mail-head-meta">
                                <div class="nx-mail-head-from-row">
                                    <span class="nx-mail-head-from" id="nxReaderFrom"><?= htmlspecialchars(($activeMessage['from_name'] ?? '') . ' <' . ($activeMessage['from_address'] ?? '') . '>') ?></span>
                                    <span class="nx-mail-head-time" id="nxReaderTime"><?= htmlspecialchars($activeMessage['created_at'] ?? '') ?></span>
                                </div>
                                <div class="nx-mail-head-to">
                                    <span>To:</span>
                                    <span id="nxReaderTo"><?= htmlspecialchars($activeMessage['to_address'] ?? '') ?></span>
                                </div>
                            </div>
                        </div>

                        <div class="nx-mail-reader-tabs" role="tablist" aria-label="Email view tabs">
                            <button type="button"
                                    class="nx-mail-tab-btn is-active"
                                    id="tabBtnMessage"
                                    role="tab"
                                    aria-selected="true"
                                    aria-controls="tabPanelMessage"
                                    tabindex="0">Message</button>
                            <button type="button"
                                    class="nx-mail-tab-btn"
                                    id="tabBtnSecurity"
                                    role="tab"
                                    aria-selected="false"
                                    aria-controls="tabPanelSecurity"
                                    tabindex="-1">
                                <span>Security</span>
                                <span class="nx-sec-tab-pill nx-sec-status-neutral" id="nxSecurityTabBadge">
                                    <span class="nx-sec-tab-dot" aria-hidden="true"></span>
                                    <span id="nxSecurityTabLabel">Inspect</span>
                                </span>
                            </button>
                        </div>

                        <div class="nx-mail-tab-panel nx-mail-tab-panel-message"
                             id="tabPanelMessage"
                             role="tabpanel"
                             aria-labelledby="tabBtnMessage">
                            <div class="nx-mail-iframe-wrap" id="nxMailIframeWrap">
                                <div class="nx-mail-jail-loader hidden" id="nxMailJailLoader" role="status" aria-live="polite" aria-label="Loading isolated message">
                                    <div class="nx-jail-loader-orb" aria-hidden="true">
                                        <svg class="nx-jail-loader-svg" viewBox="0 0 88 88" width="84" height="84" fill="none">
                                            <circle class="nx-jl-ring-outer" cx="44" cy="44" r="38" stroke-width="2" stroke-dasharray="18 10 42 10"/>
                                            <circle class="nx-jl-ring-inner" cx="44" cy="44" r="28" stroke-width="2" stroke-dasharray="12 8 28 8"/>
                                            <polygon class="nx-jl-hex" points="44,18 65,30 65,58 44,70 23,58 23,30" stroke-width="2"/>
                                            <path class="nx-jl-shield" d="M44 30l11 4.5v8.5c0 7.2-4.8 13.4-11 15.5-6.2-2.1-11-8.3-11-15.5v-8.5L44 30z" stroke-width="2"/>
                                        </svg>
                                        <span class="nx-jail-loader-glow"></span>
                                    </div>
                                    <div class="nx-jail-loader-title" id="nxMailLoaderTitle">Initializing Ephemeral Reader Jail</div>
                                    <div class="nx-jail-loader-sub" id="nxMailLoaderSub">Scanning message with ClamAV + Rspamd &amp; mounting sandbox&hellip;</div>
                                    <div class="nx-jail-loader-steps" aria-hidden="true">
                                        <span class="nx-jl-step is-active" id="nxJlStep1">01 Isolate</span>
                                        <span class="nx-jl-step" id="nxJlStep2">02 AV &amp; Spam Scan</span>
                                        <span class="nx-jl-step" id="nxJlStep3">03 Mount Sandbox</span>
                                    </div>
                                    <div class="nx-jail-skeleton" aria-hidden="true">
                                        <span class="nx-jl-skel nx-jl-skel-w70"></span>
                                        <span class="nx-jl-skel nx-jl-skel-w100"></span>
                                        <span class="nx-jl-skel nx-jl-skel-w85"></span>
                                        <span class="nx-jl-skel nx-jl-skel-w55"></span>
                                    </div>
                                </div>
                                <iframe
                                    id="nxMailJailFrame"
                                    class="nx-mail-jail-frame"
                                    sandbox=""
                                    referrerpolicy="no-referrer"
                                    title="Sandboxed Email Reader Jail"
                                    <?php if (!empty($activeJail['sandbox_html'])): ?>
                                    srcdoc="<?= htmlspecialchars((string)$activeJail['sandbox_html'], ENT_QUOTES, 'UTF-8') ?>"
                                    <?php endif; ?>
                                ></iframe>
                            </div>
                            <div class="nx-mail-att-tray" id="nxReaderAttachmentsTray" hidden>
                                <div class="nx-mail-att-tray-head">
                                    <span class="nx-mail-att-tray-title" id="nxAttTrayTitle">Attachments</span>
                                    <span class="nx-mail-att-tray-badge">Scanned by Nexus AV</span>
                                </div>
                                <div class="nx-mail-att-grid" id="nxReaderAttachmentsGrid"></div>
                            </div>
                        </div>

                        <div class="nx-mail-tab-panel nx-mail-security-panel hidden"
                             id="tabPanelSecurity"
                             role="tabpanel"
                             aria-labelledby="tabBtnSecurity">
                            <div class="nx-sec-card">
                                <div class="nx-sec-card-head">
                                    <div class="nx-sec-card-title">
                                        <span class="nx-mail-jail-dot" aria-hidden="true"></span>
                                        <span>Ephemeral Reader Jail</span>
                                    </div>
                                    <span class="nx-sec-chip">Active</span>
                                </div>
                                <div class="nx-sec-kv-grid">
                                    <div class="nx-sec-kv">
                                        <span class="nx-sec-kv-label">Jail Container ID</span>
                                        <code class="nx-sec-kv-code" id="nxJailIdBadge"><?= htmlspecialchars($activeJail['jail_id'] ?? '') ?></code>
                                    </div>
                                    <div class="nx-sec-kv">
                                        <span class="nx-sec-kv-label">Isolation Policy</span>
                                        <span class="nx-sec-kv-val">Zero-privilege iframe (<code>sandbox=""</code>, <code>no-referrer</code>)</span>
                                    </div>
                                </div>
                                <p class="nx-sec-note">Scripts, forms, trackers, and active payloads remain blocked and the temporary jail is shredded when closed.</p>
                            </div>

                            <div class="nx-sec-card">
                                <div class="nx-sec-card-head">
                                    <div class="nx-sec-card-title">Antivirus &amp; Spam Analysis</div>
                                    <span class="nx-mail-scan-pill nx-scan-<?= htmlspecialchars($activeMessage['scan_status'] ?? 'clean') ?>" id="nxReaderScanPill">
                                        AV: <?= htmlspecialchars(strtoupper((string)($activeMessage['scan_status'] ?? 'clean'))) ?> &middot; RSPAMD: <?= number_format((float)($activeMessage['spam_score'] ?? 0.0), 1) ?>
                                    </span>
                                </div>
                                <div class="nx-sec-kv-grid">
                                    <div class="nx-sec-kv">
                                        <span class="nx-sec-kv-label">ClamAV Status</span>
                                        <span class="nx-sec-kv-val" id="nxSecAvStatus"><?= htmlspecialchars(strtoupper((string)($activeMessage['scan_status'] ?? 'clean'))) ?></span>
                                    </div>
                                    <div class="nx-sec-kv">
                                        <span class="nx-sec-kv-label">Rspamd Score</span>
                                        <span class="nx-sec-kv-val" id="nxSecSpamScore"><?= number_format((float)($activeMessage['spam_score'] ?? 0.0), 1) ?></span>
                                    </div>
                                    <div class="nx-sec-kv">
                                        <span class="nx-sec-kv-label">Remote Assets</span>
                                        <span class="nx-sec-kv-val" id="nxSecAssetCount">0 scanned</span>
                                    </div>
                                </div>
                                <div class="nx-sec-engines-box" id="nxSecEnginesBox">
                                    <strong>Engines:</strong> <span id="nxSecEnginesText">ClamAV · Rspamd</span>
                                </div>
                            </div>

                            <div class="nx-sec-card">
                                <div class="nx-sec-card-head">
                                    <div class="nx-sec-card-title">Sender Authentication</div>
                                </div>
                                <div class="nx-mail-auth-row" id="nxReaderAuthRow">
                                    <span class="nx-auth-pill nx-auth-neutral" id="nxAuthSpfPill">SPF: NONE</span>
                                    <span class="nx-auth-pill nx-auth-neutral" id="nxAuthDkimPill">DKIM: NONE</span>
                                    <span class="nx-auth-pill nx-auth-neutral" id="nxAuthDmarcPill">DMARC: NONE</span>
                                    <span class="nx-auth-pill nx-auth-neutral" id="nxAuthOverallPill">UNVERIFIED</span>
                                </div>
                                <p class="nx-sec-note" id="nxSecAuthSummary">Sender authentication checks evaluate SPF, DKIM, and DMARC alignment.</p>
                            </div>

                            <div class="nx-sec-card">
                                <div class="nx-sec-card-head">
                                    <div class="nx-sec-card-title">Image Privacy &amp; Trusted Senders</div>
                                    <button type="button" class="btn btn-secondary btn-xs" id="btnQuickManageTrust">Manage Whitelist</button>
                                </div>
                                <div class="nx-mail-trusted-banner nx-sec-trust-row nx-sec-trust-neutral" id="nxTrustedImgBanner">
                                    <span class="nx-mail-trusted-banner-text" id="nxTrustedBannerText">External image privacy guard is active for this message.</span>
                                </div>
                                <div class="nx-mail-remote-banner nx-sec-remote-box hidden" id="nxRemoteImgBanner" role="status">
                                    <span class="nx-mail-remote-banner-text" id="nxRemoteBannerText">External images are blocked to protect your privacy.</span>
                                    <div class="nx-mail-remote-banner-actions">
                                        <button type="button" class="btn btn-primary btn-xs" id="btnLoadRemoteImages">Load Images</button>
                                        <button type="button" class="btn btn-secondary btn-xs hidden" id="btnTrustExactSender">Trust Sender</button>
                                        <button type="button" class="btn btn-secondary btn-xs hidden" id="btnTrustDomain">Trust *@Domain</button>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                </section>
            </div>

            <!-- Compose / Reply Modal -->
            <div class="nx-mail-modal" id="composeModal" aria-hidden="true">
                <div class="nx-mail-modal-card">
                    <div class="nx-mail-modal-head">
                        <h3 class="h5 mb-0">New Message <span class="small text-muted fw-normal">(AV Scanned on Send)</span></h3>
                        <button type="button" class="btn btn-secondary btn-xs" id="btnCloseCompose">✕</button>
                    </div>
                    <form method="POST" action="<?= htmlspecialchars($appBase) ?>/mail/" id="composeForm">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                        <input type="hidden" name="draft_id" id="composeDraftId" value="">
                        <input type="hidden" name="account_id" id="composeAccountId" value="">
                        <input type="hidden" name="from_address" id="composeFromAddress" value="">
                        <?php if (!empty($wsSenderAddrs) || !empty($accounts)): ?>
                            <div class="mb-3">
                                <label for="composeFrom" class="nx-mail-label">From Address</label>
                                <select id="composeFrom" class="form-input">
                                    <?php $defFrom = (string)($mailbox['default_from_address'] ?? ''); ?>
                                    <?php foreach ($wsSenderAddrs as $sa): ?>
                                        <option value="addr:<?= htmlspecialchars($sa['address']) ?>" <?= $sa['address'] === $defFrom ? 'selected' : '' ?>>
                                            <?= htmlspecialchars($sa['label']) ?>: <?= htmlspecialchars($sa['address']) ?>
                                        </option>
                                    <?php endforeach; ?>
                                    <?php foreach ($accounts as $acc): ?>
                                        <option value="ext:<?= htmlspecialchars($acc['id']) ?>"><?= htmlspecialchars($acc['name']) ?> &lt;<?= htmlspecialchars($acc['email_address']) ?>&gt; (External SMTP)</option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                        <?php endif; ?>
                        <div class="mb-3">
                            <label for="composeTo" class="nx-mail-label">To</label>
                            <input type="email" id="composeTo" name="to" class="form-input" placeholder="colleague@<?= htmlspecialchars($mailDomain) ?>" required>
                        </div>
                        <div class="mb-3">
                            <label for="composeSubject" class="nx-mail-label">Subject</label>
                            <input type="text" id="composeSubject" name="subject" class="form-input" placeholder="Message subject" required>
                        </div>
                        <div class="mb-3">
                            <label for="composeBody" class="nx-mail-label">Message</label>
                            <textarea id="composeBody" name="body" rows="7" class="form-input" placeholder="Write your message..." required></textarea>
                        </div>
                        <div class="d-flex justify-content-between align-items-center gap-2">
                            <button type="submit" name="_action" value="draft" class="btn btn-secondary" formnovalidate>Save Draft</button>
                            <div class="d-flex gap-2">
                                <button type="button" class="btn btn-secondary" id="btnCancelCompose">Cancel</button>
                                <button type="submit" name="_action" value="send" class="btn btn-primary">Scan &amp; Send</button>
                            </div>
                        </div>
                    </form>
                </div>
            </div>

            <!-- External Mail Accounts Management Modal -->
            <div class="nx-mail-modal" id="accountsModal" aria-hidden="true">
                <div class="nx-mail-modal-card nx-mail-modal-card-wide">
                    <div class="nx-mail-modal-head">
                        <div>
                            <h3 class="h5 mb-0">External Mail Accounts</h3>
                            <span class="small text-muted">Connect outside SMTP &amp; IMAP/POP3 servers</span>
                        </div>
                        <button type="button" class="btn btn-secondary btn-xs" id="btnCloseAccounts">✕</button>
                    </div>

                    <!-- Configured Accounts List -->
                    <div class="mb-4">
                        <h4 class="h6 mb-2">Connected Accounts</h4>
                        <?php if (empty($accounts)): ?>
                            <div class="text-muted small py-2">No external accounts configured yet.</div>
                        <?php else: ?>
                            <div class="d-flex flex-column gap-2 mb-3">
                                <?php foreach ($accounts as $acc): ?>
                                    <div class="p-3 rounded border d-flex justify-content-between align-items-center nx-mail-account-card" data-account-id="<?= htmlspecialchars($acc['id']) ?>">
                                        <div>
                                            <div class="fw-bold"><?= htmlspecialchars($acc['name']) ?></div>
                                            <div class="small text-muted"><?= htmlspecialchars($acc['email_address']) ?></div>
                                            <div class="small text-muted nx-mail-account-meta">
                                                <span>SMTP: <?= htmlspecialchars((string)$acc['smtp_host'], ENT_QUOTES, 'UTF-8') ?>:<?= htmlspecialchars((string)$acc['smtp_port'], ENT_QUOTES, 'UTF-8') ?> (<?= htmlspecialchars(strtoupper((string)$acc['smtp_encryption']), ENT_QUOTES, 'UTF-8') ?>)</span> &middot;
                                                <span><?= htmlspecialchars(strtoupper((string)$acc['incoming_protocol']), ENT_QUOTES, 'UTF-8') ?>: <?= htmlspecialchars((string)$acc['incoming_host'], ENT_QUOTES, 'UTF-8') ?>:<?= htmlspecialchars((string)$acc['incoming_port'], ENT_QUOTES, 'UTF-8') ?> (<?= htmlspecialchars(strtoupper((string)$acc['incoming_encryption']), ENT_QUOTES, 'UTF-8') ?>)</span>
                                            </div>
                                            <?php if (!empty($acc['last_synced_at'])): ?>
                                                <div class="text-muted nx-mail-account-sync-time">Last synced: <?= htmlspecialchars($acc['last_synced_at']) ?></div>
                                            <?php endif; ?>
                                        </div>
                                        <div class="d-flex gap-2 align-items-center">
                                            <button type="button" class="btn btn-secondary btn-xs btn-edit-account" data-account-id="<?= htmlspecialchars($acc['id']) ?>">Edit</button>
                                            <button type="button" class="btn btn-secondary btn-xs btn-test-account" data-account-id="<?= htmlspecialchars($acc['id']) ?>">Test</button>
                                            <button type="button" class="btn btn-primary btn-xs btn-sync-account" data-account-id="<?= htmlspecialchars($acc['id']) ?>">Sync</button>
                                            <form method="POST" action="<?= htmlspecialchars($appBase) ?>/mail/" class="nx-delete-account-form" data-nx-confirm="This removes the connected mailbox and its stored (encrypted) credentials from Nexus. Your messages on the provider are not touched." data-nx-confirm-title="Delete external account" data-nx-confirm-label="Delete account" data-nx-confirm-tone="danger">
                                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                                                <input type="hidden" name="_action" value="delete_account">
                                                <input type="hidden" name="account_id" value="<?= htmlspecialchars($acc['id']) ?>">
                                                <button type="submit" class="btn btn-danger btn-xs">Delete</button>
                                            </form>
                                        </div>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                    </div>

                    <!-- Connect New Account Form -->
                    <form method="POST" action="<?= htmlspecialchars($appBase) ?>/mail/" id="accountForm" class="border-top pt-3">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                        <input type="hidden" name="_action" value="save_account">
                        <input type="hidden" name="id" id="accFormId" value="">

                        <div class="nx-mail-account-form-head mb-3">
                            <h4 class="h6 mb-0" id="accFormHeading">Add Outside Account</h4>
                            <button type="button" class="btn btn-secondary btn-xs d-none" id="btnResetAccountForm">+ Add New Account</button>
                        </div>
                        <div class="small text-muted mb-3 d-none nx-mail-account-edit-hint" id="accPasswordKeepHint">
                            Editing saved account — leave password fields blank to keep your existing encrypted passwords.
                        </div>

                        <div class="row mb-3">
                            <div class="c6">
                                <label for="accName" class="nx-mail-label">Account Label</label>
                                <input type="text" id="accName" name="name" class="form-input" placeholder="e.g. Work Email, Personal SMTP" required>
                            </div>
                            <div class="c6">
                                <label for="accEmail" class="nx-mail-label">Email Address</label>
                                <input type="email" id="accEmail" name="email_address" class="form-input" placeholder="user@example.com" required>
                            </div>
                        </div>

                        <div class="row mb-3">
                            <div class="c12">
                                <label for="accFromName" class="nx-mail-label">Sender Display Name</label>
                                <input type="text" id="accFromName" name="from_name" class="form-input" placeholder="John Doe">
                            </div>
                        </div>

                        <div class="small fw-bold text-muted mb-2">OUTGOING SMTP SETTINGS</div>
                        <div class="row mb-2">
                            <div class="c6">
                                <label for="accSmtpHost" class="nx-mail-label">SMTP Host / IP</label>
                                <input type="text" id="accSmtpHost" name="smtp_host" class="form-input" placeholder="smtp.example.com or 203.0.113.10" required>
                            </div>
                            <div class="c3">
                                <label for="accSmtpPort" class="nx-mail-label">Port</label>
                                <input type="number" id="accSmtpPort" name="smtp_port" class="form-input" value="587" min="1" max="65535" required>
                            </div>
                            <div class="c3">
                                <label for="accSmtpEnc" class="nx-mail-label">Encryption</label>
                                <select id="accSmtpEnc" name="smtp_encryption" class="form-input">
                                    <option value="tls" selected>TLS (STARTTLS)</option>
                                    <option value="ssl">SSL</option>
                                    <option value="none">None</option>
                                </select>
                            </div>
                        </div>
                        <div class="row mb-3">
                            <div class="c6">
                                <label for="accSmtpUser" class="nx-mail-label">SMTP Username</label>
                                <input type="text" id="accSmtpUser" name="smtp_username" class="form-input" placeholder="user@example.com (optional for IP relay)">
                            </div>
                            <div class="c6">
                                <label for="accSmtpPass" class="nx-mail-label">SMTP Password</label>
                                <input type="password" id="accSmtpPass" name="smtp_password" class="form-input" placeholder="••••••••" autocomplete="new-password">
                            </div>
                        </div>

                        <div class="small fw-bold text-muted mb-2">INCOMING MAIL SETTINGS</div>
                        <div class="row mb-2">
                            <div class="c3">
                                <label for="accIncomingProto" class="nx-mail-label">Protocol</label>
                                <select id="accIncomingProto" name="incoming_protocol" class="form-input">
                                    <option value="imap" selected>IMAP</option>
                                    <option value="pop3">POP3</option>
                                </select>
                            </div>
                            <div class="c3">
                                <label for="accIncomingHost" class="nx-mail-label">Incoming Host / IP</label>
                                <input type="text" id="accIncomingHost" name="incoming_host" class="form-input" placeholder="imap.example.com or IP" required>
                            </div>
                            <div class="c3">
                                <label for="accIncomingPort" class="nx-mail-label">Port</label>
                                <input type="number" id="accIncomingPort" name="incoming_port" class="form-input" value="993" min="1" max="65535" required>
                            </div>
                            <div class="c3">
                                <label for="accIncomingEnc" class="nx-mail-label">Encryption</label>
                                <select id="accIncomingEnc" name="incoming_encryption" class="form-input">
                                    <option value="ssl" selected>SSL</option>
                                    <option value="tls">TLS (STARTTLS)</option>
                                    <option value="none">None</option>
                                </select>
                            </div>
                        </div>
                        <div class="row mb-3">
                            <div class="c6">
                                <label for="accIncomingUser" class="nx-mail-label">Incoming Username</label>
                                <input type="text" id="accIncomingUser" name="incoming_username" class="form-input" placeholder="user@example.com" required>
                            </div>
                            <div class="c6">
                                <label for="accIncomingPass" class="nx-mail-label">Incoming Password</label>
                                <input type="password" id="accIncomingPass" name="incoming_password" class="form-input" placeholder="••••••••" autocomplete="new-password">
                            </div>
                        </div>

                        <div class="mb-3 d-flex align-items-center gap-2">
                            <input type="checkbox" id="accAllowSelfSigned" name="allow_self_signed" value="1">
                            <label for="accAllowSelfSigned" class="small text-muted mb-0">
                                Allow self-signed / IP-mismatched TLS certificates (for custom mail server IPs)
                            </label>
                        </div>

                        <div id="accTestFeedback" class="small mb-3 d-none p-2 rounded"></div>

                        <div class="d-flex justify-content-between align-items-center">
                            <button type="button" class="btn btn-secondary" id="btnTestAdHoc">⚡ Test Connection</button>
                            <div class="d-flex gap-2">
                                <button type="button" class="btn btn-secondary" id="btnCancelAccount">Cancel</button>
                                <button type="submit" class="btn btn-primary" id="btnSaveAccountSubmit">Save Account</button>
                            </div>
                        </div>
                    </form>
                </div>
            </div>

            <!-- Trusted Senders Image Whitelist Modal -->
            <div class="nx-mail-modal" id="trustedSendersModal" aria-hidden="true">
                <div class="nx-mail-modal-card nx-mail-modal-card-wide">
                    <div class="nx-mail-modal-head">
                        <h3 class="h5 mb-0">Trusted Senders (Auto-Scan &amp; Load Images)</h3>
                        <button type="button" class="btn btn-secondary btn-xs" id="btnCloseTrustedModal">✕</button>
                    </div>

                    <p class="small text-muted mb-3">
                        Whitelisted email addresses (<code>orders@wgu.edu</code>) and domain wildcards (<code>*@wgu.edu</code>)
                        automatically download remote images into the isolated Reader Jail and scan them through ClamAV before rendering.
                    </p>

                    <form id="trustedAddForm" class="mb-3">
                        <div class="d-flex gap-2">
                            <input type="text" id="trustedPatternInput" class="form-input" placeholder="e.g. *@wgu.edu or orders@shopify.com" required>
                            <button type="submit" class="btn btn-primary" id="btnAddTrustedRule">Add Rule</button>
                        </div>
                        <div id="trustedModalFeedback" class="small mt-2 d-none p-2 rounded"></div>
                    </form>

                    <div id="trustedSendersList" class="d-flex flex-column gap-2">
                        <?php if (empty($trustedSenders)): ?>
                            <p class="small text-muted mb-0" id="trustedEmptyNotice">No trusted senders configured yet.</p>
                        <?php else: ?>
                            <?php foreach ($trustedSenders as $rule): ?>
                                <div class="nx-trust-rule-item" data-rule-id="<?= htmlspecialchars($rule['id']) ?>">
                                    <code><?= htmlspecialchars($rule['pattern']) ?></code>
                                    <button type="button" class="btn btn-danger btn-xs btn-remove-trust" data-rule-id="<?= htmlspecialchars($rule['id']) ?>">Remove</button>
                                </div>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </div>
                </div>
            </div>

            <!-- Unified Tabbed Mail Settings Hub Modal -->
            <?php
                $wsExtSyncInterval = (int)($externalSyncInterval ?? ($mailbox['settings']['external_sync_interval_seconds'] ?? 0));
                $wsJsonPayload = [
                    'tags' => array_values($wsTags),
                    'folders' => array_values($wsFolders),
                    'aliases' => array_values($wsAliases),
                    'filters' => array_values($wsFilters),
                    'domainSettings' => $wsDomainSettings,
                    'permissions' => $wsPerms,
                    'externalSyncInterval' => $wsExtSyncInterval,
                    'externalAccountCount' => count($accounts ?? []),
                    'initialAttachments' => $activeMessage !== null ? array_values((array)($activeMessage['attachments'] ?? [])) : [],
                    'initialScanStatus' => $activeMessage !== null ? (string)($activeMessage['scan_status'] ?? 'clean') : 'clean',
                ];
                $wsJson = json_encode($wsJsonPayload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
                $wsOwnedDefaultFrom = (string)($mailbox['default_from_address'] ?? ($mailbox['address'] ?? ''));
                $wsSignature = (string)($mailbox['signature'] ?? '');
                $wsCatchDomain = (string)($wsDomainSettings['domain'] ?? ($wsPublicDom ?? $wsInternalDom));
                $wsCatchEnabled = !empty($wsDomainSettings['catchall_enabled']);
                $wsCatchUid = (string)($wsDomainSettings['catchall_user_id'] ?? '');
                $wsCanAliases = !empty($wsPerms['aliases']);
                $wsCanCatchAll = !empty($wsPerms['catchall']);
                $wsAllowedDomains = [];
                if (!empty($wsPerms['internal']) || empty($wsPublicDom)) {
                    $wsAllowedDomains[] = $wsInternalDom;
                }
                if ($wsPublicDom !== null && !empty($wsPerms['external'])) {
                    $wsAllowedDomains[] = $wsPublicDom;
                }
                if (empty($wsAllowedDomains)) {
                    $wsAllowedDomains[] = $wsInternalDom;
                }
            ?>
            <div class="nx-mail-modal" id="mailSettingsModal" aria-hidden="true">
                <div class="nx-mail-modal-card nx-settings-modal-card" role="dialog" aria-modal="true" aria-labelledby="nxMailSettingsTitle">
                    <div class="nx-settings-head">
                        <div>
                            <h3 class="h5 mb-0" id="nxMailSettingsTitle">Mail Settings</h3>
                            <span class="small text-muted">Addresses, aliases, catch-all routing, external accounts, trusted senders, filters &amp; organization</span>
                        </div>
                        <button type="button" class="btn btn-secondary btn-xs" id="btnCloseMailSettings" aria-label="Close Mail Settings">✕</button>
                    </div>

                    <div class="nx-settings-layout">
                        <nav class="nx-settings-rail" role="tablist" aria-label="Mail settings sections">
                            <button type="button" class="nx-settings-tab is-active" role="tab" aria-selected="true" data-settings-tab="general">
                                <span>General &amp; Addresses</span>
                            </button>
                            <button type="button" class="nx-settings-tab" role="tab" aria-selected="false" data-settings-tab="aliases">
                                <span>Aliases</span>
                                <span class="nx-settings-badge<?= $wsCanAliases ? '' : ' is-muted' ?>"><?= count($wsAliases) ?></span>
                            </button>
                            <button type="button" class="nx-settings-tab" role="tab" aria-selected="false" data-settings-tab="catchall">
                                <span>Catch-All &amp; Domain</span>
                                <span class="nx-settings-badge<?= $wsCatchEnabled ? '' : ' is-muted' ?>"><?= $wsCatchEnabled ? 'On' : 'Off' ?></span>
                            </button>
                            <button type="button" class="nx-settings-tab" role="tab" aria-selected="false" data-settings-tab="accounts">
                                <span>External Accounts</span>
                                <span class="nx-settings-badge"><?= count($accounts ?? []) ?></span>
                            </button>
                            <button type="button" class="nx-settings-tab" role="tab" aria-selected="false" data-settings-tab="trusted">
                                <span>Trusted Senders</span>
                                <span class="nx-settings-badge"><?= count($trustedSenders ?? []) ?></span>
                            </button>
                            <button type="button" class="nx-settings-tab" role="tab" aria-selected="false" data-settings-tab="filters">
                                <span>Email Filters</span>
                                <span class="nx-settings-badge"><?= count($wsFilters) ?></span>
                            </button>
                            <button type="button" class="nx-settings-tab" role="tab" aria-selected="false" data-settings-tab="folders">
                                <span>Folders &amp; Tags</span>
                                <span class="nx-settings-badge"><?= count($wsFolders) + count($wsTags) ?></span>
                            </button>
                        </nav>

                        <div class="nx-settings-body">
                            <!-- Panel: General & Addresses -->
                            <section class="nx-settings-panel" data-settings-panel="general" role="tabpanel">
                                <h4 class="h6 mb-1">General &amp; Addresses</h4>
                                <p class="small text-muted mb-3">
                                    Internal communications use <code>@<?= htmlspecialchars($wsInternalDom) ?></code>.
                                    <?php if ($wsPublicDom !== null): ?>
                                        Public domain email uses <code>@<?= htmlspecialchars($wsPublicDom) ?></code>.
                                    <?php endif; ?>
                                </p>

                                <div class="nx-settings-card mb-3">
                                    <div class="small fw-bold text-muted mb-2">ACTIVE ADDRESSES</div>
                                    <div class="d-flex flex-column gap-2">
                                        <?php if (!empty($mailbox['internal_address'])): ?>
                                            <div class="d-flex justify-content-between align-items-center">
                                                <code><?= htmlspecialchars((string)$mailbox['internal_address']) ?></code>
                                                <span class="nx-settings-badge">Internal</span>
                                            </div>
                                        <?php endif; ?>
                                        <?php if (!empty($mailbox['domain_address'])): ?>
                                            <div class="d-flex justify-content-between align-items-center">
                                                <code><?= htmlspecialchars((string)$mailbox['domain_address']) ?></code>
                                                <span class="nx-settings-badge">Public Domain</span>
                                            </div>
                                        <?php endif; ?>
                                        <?php if (empty($mailbox['internal_address']) && empty($mailbox['domain_address']) && !empty($mailbox['address'])): ?>
                                            <div class="d-flex justify-content-between align-items-center">
                                                <code><?= htmlspecialchars((string)$mailbox['address']) ?></code>
                                                <span class="nx-settings-badge">Primary</span>
                                            </div>
                                        <?php endif; ?>
                                    </div>
                                </div>

                                <form id="nxGeneralSettingsForm" class="nx-settings-card">
                                    <div class="mb-3">
                                        <label for="nxDefaultFromSelect" class="nx-mail-label">Default From Address</label>
                                        <select id="nxDefaultFromSelect" class="form-input">
                                            <?php
                                                $fromOptions = $wsSenderAddrs;
                                                if (empty($fromOptions) && !empty($mailbox['address'])) {
                                                    $fromOptions[] = ['address' => (string)$mailbox['address'], 'label' => 'Primary'];
                                                }
                                            ?>
                                            <?php foreach ($fromOptions as $opt): ?>
                                                <?php
                                                    $optAddr = is_array($opt) ? (string)($opt['address'] ?? '') : (string)$opt;
                                                    $optLabel = is_array($opt) ? (string)($opt['label'] ?? '') : '';
                                                ?>
                                                <?php if ($optAddr !== ''): ?>
                                                    <option value="<?= htmlspecialchars($optAddr) ?>" <?= $optAddr === $wsOwnedDefaultFrom ? 'selected' : '' ?>>
                                                        <?= htmlspecialchars($optAddr . ($optLabel !== '' ? ' (' . $optLabel . ')' : '')) ?>
                                                    </option>
                                                <?php endif; ?>
                                            <?php endforeach; ?>
                                        </select>
                                    </div>
                                    <div class="mb-3">
                                        <label for="nxMailSignature" class="nx-mail-label">Email Signature</label>
                                        <textarea id="nxMailSignature" class="form-input" rows="4" placeholder="Best regards,&#10;Your Name"><?= htmlspecialchars($wsSignature) ?></textarea>
                                    </div>
                                    <div class="d-flex align-items-center justify-content-between gap-2">
                                        <div id="nxGeneralFeedback" class="nx-settings-feedback" hidden></div>
                                        <button type="submit" class="btn btn-primary btn-sm">Save General Settings</button>
                                    </div>
                                </form>
                            </section>

                            <!-- Panel: Aliases -->
                            <section class="nx-settings-panel hidden" data-settings-panel="aliases" role="tabpanel">
                                <h4 class="h6 mb-1">Email Aliases</h4>
                                <p class="small text-muted mb-3">
                                    Create additional email addresses routed straight into your mailbox. Aliases can also be chosen as your From address when composing.
                                </p>

                                <?php if (!$wsCanAliases): ?>
                                    <div class="nx-settings-card">
                                        <div class="small text-muted">
                                            Alias management requires the <code>mail.aliases.manage</code> permission. Ask a SuperAdmin or SecurityOfficer to enable it in Admin &rarr; Users.
                                        </div>
                                    </div>
                                <?php else: ?>
                                    <form id="nxAliasForm" class="nx-settings-card mb-3">
                                        <div class="row align-items-end">
                                            <div class="c5">
                                                <label for="nxAliasLocal" class="nx-mail-label">Alias Name</label>
                                                <input type="text" id="nxAliasLocal" class="form-input" placeholder="e.g. billing or support" pattern="[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}" required>
                                            </div>
                                            <div class="c4">
                                                <label for="nxAliasDomain" class="nx-mail-label">Domain</label>
                                                <select id="nxAliasDomain" class="form-input">
                                                    <?php foreach ($wsAllowedDomains as $dom): ?>
                                                        <option value="<?= htmlspecialchars($dom) ?>">@<?= htmlspecialchars($dom) ?></option>
                                                    <?php endforeach; ?>
                                                </select>
                                            </div>
                                            <div class="c3">
                                                <button type="submit" class="btn btn-primary w-100">Add Alias</button>
                                            </div>
                                        </div>
                                        <div id="nxAliasFeedback" class="nx-settings-feedback mt-2" hidden></div>
                                    </form>
                                <?php endif; ?>

                                <div id="nxAliasesList" class="d-flex flex-column gap-2"></div>
                            </section>

                            <!-- Panel: Catch-All & Domain -->
                            <section class="nx-settings-panel hidden" data-settings-panel="catchall" role="tabpanel">
                                <h4 class="h6 mb-1">Catch-All &amp; Domain Routing</h4>
                                <p class="small text-muted mb-3">
                                    Deliver mail sent to any unmatched address on your domain directly to a selected mailbox. Resolution priority: direct mailbox &rarr; active alias &rarr; catch-all.
                                </p>

                                <?php if (!$wsCanCatchAll): ?>
                                    <div class="nx-settings-card">
                                        <div class="small text-muted">
                                            Catch-all routing requires the <code>mail.catchall.manage</code> permission. Ask a SuperAdmin or SecurityOfficer to enable it in Admin &rarr; Users.
                                        </div>
                                    </div>
                                <?php else: ?>
                                    <form id="nxCatchAllForm" class="nx-settings-card">
                                        <div class="mb-3">
                                            <label for="nxCatchAllDomain" class="nx-mail-label">Target Domain</label>
                                            <input type="text" id="nxCatchAllDomain" class="form-input" value="<?= htmlspecialchars($wsCatchDomain) ?>" readonly>
                                        </div>
                                        <div class="mb-3 d-flex align-items-center gap-2">
                                            <input type="checkbox" id="nxCatchAllEnabled" <?= $wsCatchEnabled ? 'checked' : '' ?>>
                                            <label for="nxCatchAllEnabled" class="small mb-0">Enable catch-all routing for <code>@<?= htmlspecialchars($wsCatchDomain) ?></code></label>
                                        </div>
                                        <div class="mb-3">
                                            <label for="nxCatchAllUser" class="nx-mail-label">Deliver Unmatched Mail To</label>
                                            <select id="nxCatchAllUser" class="form-input">
                                                <option value="">— Select mailbox —</option>
                                                <?php foreach ($wsAllMailboxes as $mbItem): ?>
                                                    <?php
                                                        $mbUid = (string)($mbItem['user_id'] ?? '');
                                                        $mbAddr = (string)($mbItem['domain_address'] ?? $mbItem['internal_address'] ?? $mbItem['address'] ?? '');
                                                    ?>
                                                    <?php if ($mbUid !== ''): ?>
                                                        <option value="<?= htmlspecialchars($mbUid) ?>" <?= $mbUid === $wsCatchUid ? 'selected' : '' ?>>
                                                            <?= htmlspecialchars($mbAddr !== '' ? $mbAddr : $mbUid) ?>
                                                        </option>
                                                    <?php endif; ?>
                                                <?php endforeach; ?>
                                            </select>
                                        </div>
                                        <div class="d-flex align-items-center justify-content-between gap-2">
                                            <div id="nxCatchAllFeedback" class="nx-settings-feedback" hidden></div>
                                            <button type="submit" class="btn btn-primary btn-sm">Save Catch-All</button>
                                        </div>
                                    </form>
                                <?php endif; ?>
                            </section>

                            <!-- Panel: External Accounts -->
                            <section class="nx-settings-panel hidden" data-settings-panel="accounts" role="tabpanel">
                                <div class="d-flex justify-content-between align-items-start gap-2 mb-3">
                                    <div>
                                        <h4 class="h6 mb-1">External Mail Accounts</h4>
                                        <p class="small text-muted mb-0">Connect outside SMTP &amp; IMAP/POP3 accounts with encrypted credentials.</p>
                                    </div>
                                    <button type="button" class="btn btn-primary btn-sm" id="btnOpenAccountsModal">Manage Accounts</button>
                                </div>

                                <form id="nxExtAutoSyncForm" class="nx-settings-card mb-3">
                                    <div class="small fw-bold text-muted mb-2">AUTO-REFRESH SCHEDULE</div>
                                    <label for="nxExtSyncInterval" class="nx-mail-label">Refresh Interval</label>
                                    <div class="nx-settings-inline-row">
                                        <select id="nxExtSyncInterval" class="form-input nx-settings-inline-grow">
                                            <?php
                                                $syncOptions = [
                                                    0 => 'Off (Manual only)',
                                                    30 => 'Every 30 seconds',
                                                    60 => 'Every 1 minute',
                                                    300 => 'Every 5 minutes',
                                                    600 => 'Every 10 minutes',
                                                    1800 => 'Every 30 minutes',
                                                    3600 => 'Every 1 hour',
                                                    86400 => 'Every 24 hours',
                                                ];
                                            ?>
                                            <?php foreach ($syncOptions as $sec => $label): ?>
                                                <option value="<?= $sec ?>" <?= $wsExtSyncInterval === $sec ? 'selected' : '' ?>><?= htmlspecialchars($label) ?></option>
                                            <?php endforeach; ?>
                                        </select>
                                        <button type="submit" class="btn btn-primary btn-sm">Save Schedule</button>
                                        <button type="button" class="btn btn-secondary btn-sm" id="btnSyncAllExternalNow">↻ Sync All Now</button>
                                    </div>
                                    <div class="small text-muted mt-2">
                                        Active webmail tabs refresh automatically at this interval (down to 30 seconds). Background server sync also runs every minute when your browser is closed.
                                    </div>
                                    <div id="nxExtSyncFeedback" class="nx-settings-feedback mt-2" hidden></div>
                                </form>

                                <div class="d-flex flex-column gap-2">
                                    <?php if (empty($accounts)): ?>
                                        <div class="nx-settings-card small text-muted">No external accounts connected yet. Click <strong>Manage Accounts</strong> to add one.</div>
                                    <?php else: ?>
                                        <?php foreach ($accounts as $accItem): ?>
                                            <div class="nx-settings-list-row">
                                                <div class="nx-settings-list-meta">
                                                    <strong><?= htmlspecialchars((string)$accItem['name']) ?></strong>
                                                    <div class="small text-muted"><?= htmlspecialchars((string)$accItem['email_address']) ?></div>
                                                </div>
                                                <span class="nx-settings-badge"><?= htmlspecialchars(strtoupper((string)($accItem['incoming_protocol'] ?? 'IMAP'))) ?></span>
                                            </div>
                                        <?php endforeach; ?>
                                    <?php endif; ?>
                                </div>
                            </section>

                            <!-- Panel: Trusted Senders -->
                            <section class="nx-settings-panel hidden" data-settings-panel="trusted" role="tabpanel">
                                <div class="d-flex justify-content-between align-items-start gap-2 mb-3">
                                    <div>
                                        <h4 class="h6 mb-1">Trusted Senders</h4>
                                        <p class="small text-muted mb-0">Whitelist verified addresses or domain wildcards to auto-scan and load remote images inside the Reader Jail.</p>
                                    </div>
                                    <button type="button" class="btn btn-primary btn-sm" id="btnOpenTrustedModal">Manage Trusted List</button>
                                </div>
                                <div class="d-flex flex-column gap-2">
                                    <?php if (empty($trustedSenders)): ?>
                                        <div class="nx-settings-card small text-muted">No trusted sender rules configured yet.</div>
                                    <?php else: ?>
                                        <?php foreach ($trustedSenders as $tsRule): ?>
                                            <div class="nx-settings-list-row">
                                                <code><?= htmlspecialchars((string)$tsRule['pattern']) ?></code>
                                                <span class="nx-settings-badge">Trusted</span>
                                            </div>
                                        <?php endforeach; ?>
                                    <?php endif; ?>
                                </div>
                            </section>

                            <!-- Panel: Email Filters -->
                            <section class="nx-settings-panel hidden" data-settings-panel="filters" role="tabpanel">
                                <div class="d-flex justify-content-between align-items-start gap-2 mb-3">
                                    <div>
                                        <h4 class="h6 mb-1">Email Filters</h4>
                                        <p class="small text-muted mb-0">Automatically organize incoming mail into folders, apply tags, archive, star, or mark as read.</p>
                                    </div>
                                    <button type="button" class="btn btn-secondary btn-sm" id="btnRunFiltersNow">Run Filters Now</button>
                                </div>

                                <form id="nxFilterForm" class="nx-settings-card mb-3">
                                    <div class="row mb-2">
                                        <div class="c12">
                                            <label for="nxFilterName" class="nx-mail-label">Rule Name</label>
                                            <input type="text" id="nxFilterName" class="form-input" placeholder="e.g. Archive Receipts" required>
                                        </div>
                                    </div>
                                    <div class="row mb-2">
                                        <div class="c4">
                                            <label for="nxFilterField" class="nx-mail-label">If Field</label>
                                            <select id="nxFilterField" class="form-input">
                                                <option value="from">From</option>
                                                <option value="to">To</option>
                                                <option value="subject">Subject</option>
                                                <option value="body">Body</option>
                                            </select>
                                        </div>
                                        <div class="c3">
                                            <label for="nxFilterOp" class="nx-mail-label">Condition</label>
                                            <select id="nxFilterOp" class="form-input">
                                                <option value="contains">Contains</option>
                                                <option value="equals">Equals</option>
                                                <option value="ends_with">Ends With</option>
                                                <option value="starts_with">Starts With</option>
                                            </select>
                                        </div>
                                        <div class="c5">
                                            <label for="nxFilterValue" class="nx-mail-label">Value</label>
                                            <input type="text" id="nxFilterValue" class="form-input" placeholder="e.g. @receipts.example" required>
                                        </div>
                                    </div>
                                    <div class="row mb-2 align-items-end">
                                        <div class="c5">
                                            <label for="nxFilterActionType" class="nx-mail-label">Then Action</label>
                                            <select id="nxFilterActionType" class="form-input">
                                                <option value="archive">Archive message</option>
                                                <option value="move_to_folder">Move to folder</option>
                                                <option value="add_tag">Add tag</option>
                                                <option value="mark_read">Mark as read</option>
                                                <option value="star">Star message</option>
                                                <option value="mark_spam">Move to spam</option>
                                            </select>
                                        </div>
                                        <div class="c4" id="nxFilterMoveWrap" hidden>
                                            <label for="nxFilterMoveFolder" class="nx-mail-label">Target Folder</label>
                                            <select id="nxFilterMoveFolder" class="form-input">
                                                <option value="inbox">Inbox</option>
                                                <option value="archive">Archive</option>
                                                <option value="spam">Spam</option>
                                                <option value="trash">Trash</option>
                                                <?php foreach ($wsFolders as $cf): ?>
                                                    <option value="folder:<?= htmlspecialchars((string)$cf['id']) ?>"><?= htmlspecialchars((string)$cf['name']) ?></option>
                                                <?php endforeach; ?>
                                            </select>
                                        </div>
                                        <div class="c4" id="nxFilterTagWrap" hidden>
                                            <label for="nxFilterAddTag" class="nx-mail-label">Tag to Apply</label>
                                            <select id="nxFilterAddTag" class="form-input">
                                                <?php foreach ($wsTags as $ct): ?>
                                                    <option value="<?= htmlspecialchars((string)$ct['id']) ?>"><?= htmlspecialchars((string)$ct['name']) ?></option>
                                                <?php endforeach; ?>
                                            </select>
                                        </div>
                                        <div class="c3">
                                            <button type="submit" class="btn btn-primary w-100">Save Rule</button>
                                        </div>
                                    </div>
                                    <div id="nxFilterFeedback" class="nx-settings-feedback mt-2" hidden></div>
                                </form>

                                <div id="nxFiltersList" class="d-flex flex-column gap-2"></div>
                            </section>

                            <!-- Panel: Folders & Tags -->
                            <section class="nx-settings-panel hidden" data-settings-panel="folders" role="tabpanel">
                                <h4 class="h6 mb-1">Custom Folders &amp; Tags</h4>
                                <p class="small text-muted mb-3">Organize messages with color-coded custom folders and multi-tag labels.</p>

                                <div class="nx-settings-card mb-3">
                                    <div class="small fw-bold text-muted mb-2">CUSTOM FOLDERS</div>
                                    <form id="nxFolderForm" class="mb-3">
                                        <div class="row align-items-end">
                                            <div class="c6">
                                                <label for="nxFolderName" class="nx-mail-label">Folder Name</label>
                                                <input type="text" id="nxFolderName" class="form-input" placeholder="e.g. Receipts" required>
                                            </div>
                                            <div class="c3">
                                                <label for="nxFolderColor" class="nx-mail-label">Color</label>
                                                <input type="color" id="nxFolderColor" class="form-input" value="#0369a1">
                                            </div>
                                            <div class="c3">
                                                <button type="submit" class="btn btn-primary w-100">Add Folder</button>
                                            </div>
                                        </div>
                                        <div id="nxFolderFeedback" class="nx-settings-feedback mt-2" hidden></div>
                                    </form>
                                    <div id="nxSettingsFoldersList" class="d-flex flex-column gap-2"></div>
                                </div>

                                <div class="nx-settings-card">
                                    <div class="small fw-bold text-muted mb-2">CUSTOM TAGS</div>
                                    <form id="nxTagForm" class="mb-3">
                                        <div class="row align-items-end">
                                            <div class="c6">
                                                <label for="nxTagName" class="nx-mail-label">Tag Name</label>
                                                <input type="text" id="nxTagName" class="form-input" placeholder="e.g. Urgent" required>
                                            </div>
                                            <div class="c3">
                                                <label for="nxTagColor" class="nx-mail-label">Color</label>
                                                <input type="color" id="nxTagColor" class="form-input" value="#087068">
                                            </div>
                                            <div class="c3">
                                                <button type="submit" class="btn btn-primary w-100">Add Tag</button>
                                            </div>
                                        </div>
                                        <div id="nxTagFeedback" class="nx-settings-feedback mt-2" hidden></div>
                                    </form>
                                    <div id="nxSettingsTagsList" class="d-flex flex-column gap-2"></div>
                                </div>
                            </section>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Gmail-Style Attachment Lightbox Modal -->
            <div class="nx-att-lightbox" id="nxAttachmentLightbox" aria-hidden="true" role="dialog" aria-modal="true" aria-labelledby="nxLightboxTitle">
                <div class="nx-att-lightbox-bar">
                    <div class="nx-att-lightbox-info">
                        <div class="nx-att-lightbox-title" id="nxLightboxTitle">Attachment</div>
                        <div class="nx-att-lightbox-meta" id="nxLightboxMeta"></div>
                    </div>
                    <div class="nx-att-lightbox-controls">
                        <button type="button" class="nx-att-lb-btn" id="nxLightboxZoomOut" title="Zoom out (-)" aria-label="Zoom out">−</button>
                        <button type="button" class="nx-att-lb-btn" id="nxLightboxZoomReset" title="Reset zoom (0)" aria-label="Reset zoom">100%</button>
                        <button type="button" class="nx-att-lb-btn" id="nxLightboxZoomIn" title="Zoom in (+)" aria-label="Zoom in">+</button>
                        <a class="nx-att-lb-btn nx-att-lb-download" id="nxLightboxDownload" href="#" download="attachment">↓ Download</a>
                        <button type="button" class="nx-att-lb-btn nx-att-lb-close" id="nxLightboxClose" title="Close (Esc)" aria-label="Close preview">✕</button>
                    </div>
                </div>
                <div class="nx-att-lightbox-stage" id="nxLightboxStage">
                    <button type="button" class="nx-att-lightbox-nav nx-att-lightbox-prev" id="nxLightboxPrev" aria-label="Previous image">‹</button>
                    <div class="nx-att-lightbox-viewport">
                        <img id="nxLightboxImg" src="" alt="">
                    </div>
                    <button type="button" class="nx-att-lightbox-nav nx-att-lightbox-next" id="nxLightboxNext" aria-label="Next image">›</button>
                </div>
            </div>
        <?php endif; ?>
    </div>

    <script nonce="<?= htmlspecialchars($nonce ?? '') ?>">
    (function() {
        const shell = document.querySelector('.nx-mail-shell');
        if (!shell) return;

        const appBase = shell.dataset.appBase || '';
        const csrf = shell.dataset.csrf || '';
        const folder = shell.dataset.folder || 'inbox';

        let activeJailId = shell.dataset.activeJailId || '';
        let activeMessage = <?= $activeMessage !== null ? json_encode($activeMessage, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) : 'null' ?>;

        const placeholderEl = document.getElementById('nxMailPlaceholder');
        const readerActiveEl = document.getElementById('nxMailReaderActive');
        const jailIdBadge = document.getElementById('nxJailIdBadge');
        const readerScanPill = document.getElementById('nxReaderScanPill');
        const readerSubject = document.getElementById('nxReaderSubject');
        const readerFrom = document.getElementById('nxReaderFrom');
        const readerTo = document.getElementById('nxReaderTo');
        const readerTime = document.getElementById('nxReaderTime');
        const authSpfPill = document.getElementById('nxAuthSpfPill');
        const authDkimPill = document.getElementById('nxAuthDkimPill');
        const authDmarcPill = document.getElementById('nxAuthDmarcPill');
        const authOverallPill = document.getElementById('nxAuthOverallPill');
        const iframeWrap = document.getElementById('nxMailIframeWrap');
        let jailFrame = document.getElementById('nxMailJailFrame');
        const jailLoader = document.getElementById('nxMailJailLoader');
        const jailLoaderTitle = document.getElementById('nxMailLoaderTitle');
        const jailLoaderSub = document.getElementById('nxMailLoaderSub');
        const jlSteps = [
            document.getElementById('nxJlStep1'),
            document.getElementById('nxJlStep2'),
            document.getElementById('nxJlStep3')
        ];
        let activeLoadSeq = 0;
        let loaderStageTimer = null;
        let loaderHideTimer = null;
        const btnEditDraft = document.getElementById('btnEditDraft');
        const remoteBanner = document.getElementById('nxRemoteImgBanner');
        const remoteBannerText = document.getElementById('nxRemoteBannerText');
        const trustedBanner = document.getElementById('nxTrustedImgBanner');
        const trustedBannerText = document.getElementById('nxTrustedBannerText');
        const btnLoadRemoteImages = document.getElementById('btnLoadRemoteImages');
        const btnTrustExactSender = document.getElementById('btnTrustExactSender');
        const btnTrustDomain = document.getElementById('btnTrustDomain');
        const btnQuickManageTrust = document.getElementById('btnQuickManageTrust');
        const tabBtnMessage = document.getElementById('tabBtnMessage');
        const tabBtnSecurity = document.getElementById('tabBtnSecurity');
        const tabPanelMessage = document.getElementById('tabPanelMessage');
        const tabPanelSecurity = document.getElementById('tabPanelSecurity');
        const readerTabList = document.querySelector('.nx-mail-reader-tabs');
        const securityTabBadge = document.getElementById('nxSecurityTabBadge');
        const securityTabLabel = document.getElementById('nxSecurityTabLabel');
        const secAvStatus = document.getElementById('nxSecAvStatus');
        const secSpamScore = document.getElementById('nxSecSpamScore');
        const secAssetCount = document.getElementById('nxSecAssetCount');
        const secEnginesText = document.getElementById('nxSecEnginesText');
        const secAuthSummary = document.getElementById('nxSecAuthSummary');
        let activeFromDomain = '';

        const composeModal = document.getElementById('composeModal');
        const composeDraftId = document.getElementById('composeDraftId');
        const composeTo = document.getElementById('composeTo');
        const composeSubject = document.getElementById('composeSubject');
        const composeBody = document.getElementById('composeBody');

        function setModalOpen(isOpen) {
            if (!composeModal) return;
            composeModal.classList.toggle('show', isOpen);
            composeModal.setAttribute('aria-hidden', isOpen ? 'false' : 'true');
        }

        const btnOpenCompose = document.getElementById('btnOpenCompose');
        const btnCloseCompose = document.getElementById('btnCloseCompose');
        const btnCancelCompose = document.getElementById('btnCancelCompose');

        if (btnOpenCompose) {
            btnOpenCompose.addEventListener('click', function() {
                if (composeDraftId) composeDraftId.value = '';
                composeTo.value = '';
                composeSubject.value = '';
                composeBody.value = '';
                setModalOpen(true);
            });
        }
        if (btnCloseCompose) btnCloseCompose.addEventListener('click', () => setModalOpen(false));
        if (btnCancelCompose) btnCancelCompose.addEventListener('click', () => setModalOpen(false));

        function setActiveReaderTab(tabName) {
            const isSecurity = tabName === 'security';
            if (tabBtnMessage) {
                tabBtnMessage.classList.toggle('is-active', !isSecurity);
                tabBtnMessage.setAttribute('aria-selected', isSecurity ? 'false' : 'true');
                tabBtnMessage.setAttribute('tabindex', isSecurity ? '-1' : '0');
            }
            if (tabBtnSecurity) {
                tabBtnSecurity.classList.toggle('is-active', isSecurity);
                tabBtnSecurity.setAttribute('aria-selected', isSecurity ? 'true' : 'false');
                tabBtnSecurity.setAttribute('tabindex', isSecurity ? '0' : '-1');
            }
            if (tabPanelMessage) tabPanelMessage.classList.toggle('hidden', isSecurity);
            if (tabPanelSecurity) tabPanelSecurity.classList.toggle('hidden', !isSecurity);
        }

        if (tabBtnMessage) {
            tabBtnMessage.addEventListener('click', function() {
                setActiveReaderTab('message');
            });
        }
        if (tabBtnSecurity) {
            tabBtnSecurity.addEventListener('click', function() {
                setActiveReaderTab('security');
            });
        }
        if (readerTabList) {
            readerTabList.addEventListener('keydown', function(e) {
                if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
                e.preventDefault();
                const isMsgFocused = document.activeElement === tabBtnMessage;
                const nextTab = isMsgFocused ? 'security' : 'message';
                setActiveReaderTab(nextTab);
                const nextBtn = nextTab === 'security' ? tabBtnSecurity : tabBtnMessage;
                if (nextBtn) nextBtn.focus();
            });
        }

        function authStatusClass(status) {
            const s = String(status || 'none').toLowerCase();
            if (s === 'pass') return 'nx-auth-pass';
            if (s === 'fail' || s === 'permerror') return 'nx-auth-fail';
            if (s === 'softfail' || s === 'neutral' || s === 'temperror') return 'nx-auth-warn';
            return 'nx-auth-neutral';
        }

        function setAuthPill(el, label, status) {
            if (!el) return;
            const cleanStatus = String(status || 'none').toUpperCase();
            el.textContent = label + ': ' + cleanStatus;
            el.className = 'nx-auth-pill ' + authStatusClass(status);
        }

        function renderAuthBadges(authResults, authVerified) {
            const auth = authResults && typeof authResults === 'object' ? authResults : {};
            const isInternal = Boolean(auth.internal);
            const isVerified = typeof authVerified === 'boolean' ? authVerified : Boolean(auth.sender_verified);

            if (authSpfPill) authSpfPill.classList.toggle('hidden', isInternal);
            if (authDkimPill) authDkimPill.classList.toggle('hidden', isInternal);
            if (authDmarcPill) authDmarcPill.classList.toggle('hidden', isInternal);

            if (!isInternal) {
                setAuthPill(authSpfPill, 'SPF', auth.spf || 'none');
                setAuthPill(authDkimPill, 'DKIM', auth.dkim || 'none');
                setAuthPill(authDmarcPill, 'DMARC', auth.dmarc || 'none');
            }

            const anyExplicitFail = ['spf', 'dkim', 'dmarc'].some(k => String(auth[k] || '').toLowerCase() === 'fail');

            if (authOverallPill) {
                if (isInternal) {
                    authOverallPill.textContent = '✓ INTERNAL VERIFIED';
                    authOverallPill.className = 'nx-auth-pill nx-auth-pass';
                } else if (isVerified) {
                    authOverallPill.textContent = '✓ CRYPTO VERIFIED';
                    authOverallPill.className = 'nx-auth-pill nx-auth-pass';
                } else {
                    authOverallPill.textContent = anyExplicitFail ? '✗ AUTH FAILED' : '⚠ UNVERIFIED';
                    authOverallPill.className = 'nx-auth-pill ' + (anyExplicitFail ? 'nx-auth-fail' : 'nx-auth-warn');
                }
            }

            if (secAuthSummary) {
                if (isInternal) {
                    secAuthSummary.textContent = 'Internal Nexus Mail message verified by platform mailbox identity.';
                } else if (isVerified) {
                    secAuthSummary.textContent = 'Cryptographic sender authentication checks passed (SPF/DKIM/DMARC verified).';
                } else if (anyExplicitFail) {
                    secAuthSummary.textContent = 'One or more sender authentication checks failed. Treat sender identity with caution.';
                } else {
                    secAuthSummary.textContent = 'Sender authentication is unverified (no passing SPF/DKIM/DMARC alignment recorded).';
                }
            }
        }

        function updateSecurityTabBadge(scanStatus, authResults, authVerified, infectedImgCount, trustedSpoofBlocked) {
            if (!securityTabBadge || !securityTabLabel) return;
            const auth = authResults && typeof authResults === 'object' ? authResults : {};
            const isInternal = Boolean(auth.internal);
            const isVerified = typeof authVerified === 'boolean' ? authVerified : Boolean(auth.sender_verified);
            const anyExplicitFail = !isInternal && ['spf', 'dkim', 'dmarc'].some(k => String(auth[k] || '').toLowerCase() === 'fail');

            let tier = 'pass';
            let label = 'Verified';

            if (scanStatus === 'infected') {
                tier = 'fail';
                label = 'Infected';
            } else if (infectedImgCount > 0) {
                tier = 'fail';
                label = 'Blocked Asset';
            } else if (trustedSpoofBlocked) {
                tier = 'fail';
                label = 'Spoof Blocked';
            } else if (anyExplicitFail) {
                tier = 'fail';
                label = 'Auth Failed';
            } else if (scanStatus === 'suspicious') {
                tier = 'warn';
                label = 'Suspicious';
            } else if (!isInternal && !isVerified) {
                tier = 'warn';
                label = 'Unverified';
            }

            securityTabBadge.className = 'nx-sec-tab-pill nx-sec-status-' + tier;
            securityTabLabel.textContent = label;
        }

        function applyJailRender(payload) {
            if (!payload || !payload.jail) return;
            if (payload.message) activeMessage = payload.message;
            activeJailId = payload.jail.jail_id || activeJailId;
            shell.dataset.activeJailId = activeJailId;
            if (typeof payload.from_domain === 'string') {
                activeFromDomain = payload.from_domain;
            }
            const resolvedAuth = payload.auth_results || activeMessage?.auth_results || {};
            if (activeMessage && payload.auth_results) {
                activeMessage.auth_results = payload.auth_results;
            }
            renderAuthBadges(resolvedAuth, payload.auth_verified);

            const rawScanStatus = String(payload.scan?.status || activeMessage?.scan_status || 'clean').toLowerCase();
            const scanStatus = ['clean', 'suspicious', 'infected'].includes(rawScanStatus) ? rawScanStatus : 'clean';
            const rawScore = Number(payload.scan?.spam_score ?? activeMessage?.spam_score ?? 0);
            const spamScoreLabel = Number.isFinite(rawScore) ? rawScore.toFixed(1) : '0.0';
            const assetCount = Number(payload.asset_count || 0);
            const blockedCount = Number(payload.blocked_count || 0);
            const infectedImgCount = Number(payload.infected_image_count || 0);

            jailIdBadge.textContent = activeJailId;
            readerScanPill.textContent = 'AV: ' + scanStatus.toUpperCase()
                + (assetCount > 0 ? (' (' + assetCount + ' IMG SCANNED)') : '')
                + ' · RSPAMD: ' + spamScoreLabel;
            readerScanPill.className = 'nx-mail-scan-pill nx-scan-' + scanStatus;

            if (secAvStatus) secAvStatus.textContent = scanStatus.toUpperCase();
            if (secSpamScore) secSpamScore.textContent = spamScoreLabel;
            if (secAssetCount) {
                let assetText = assetCount + ' scanned';
                if (blockedCount > 0) assetText += ' · ' + blockedCount + ' blocked';
                if (infectedImgCount > 0) assetText += ' · ' + infectedImgCount + ' infected';
                secAssetCount.textContent = assetText;
            }
            if (secEnginesText) {
                const clam = (payload.scan && typeof payload.scan.clamav === 'object' && payload.scan.clamav) ? payload.scan.clamav : {};
                const rspamd = (payload.scan && typeof payload.scan.rspamd === 'object' && payload.scan.rspamd) ? payload.scan.rspamd : {};
                const clamState = clam.infected ? 'INFECTED' : 'CLEAN';
                const clamDriver = String(clam.driver || 'builtin_signatures');
                const reqRaw = Number(rspamd.required_score ?? 6.0);
                const reqScore = Number.isFinite(reqRaw) ? reqRaw.toFixed(1) : '6.0';
                const spamAction = String(payload.scan?.spam_action || rspamd.action || 'no action');
                const rspamdDriver = String(rspamd.driver || 'heuristic_fallback');
                let engineStr = 'ClamAV (' + clamState + ' / ' + clamDriver + ') · Rspamd (' + spamScoreLabel + ' / ' + reqScore + ' [' + spamAction + '] / ' + rspamdDriver + ')';
                if (assetCount > 0) {
                    engineStr += ' · Jailed Images (' + assetCount + ' ClamAV verified)';
                }
                secEnginesText.textContent = engineStr;
            }
            updateSecurityTabBadge(scanStatus, resolvedAuth, payload.auth_verified, infectedImgCount, Boolean(payload.trusted_spoof_blocked));

            if (activeMessage) {
                readerSubject.textContent = activeMessage.subject || '(No Subject)';
                readerFrom.textContent = (activeMessage.from_name || '') + ' <' + (activeMessage.from_address || '') + '>';
                readerTo.textContent = activeMessage.to_address || '';
                readerTime.textContent = activeMessage.created_at || '';
                if (btnEditDraft) {
                    btnEditDraft.classList.toggle('hidden', (activeMessage.folder || folder) !== 'drafts');
                }
            }

            if (btnLoadRemoteImages) {
                btnLoadRemoteImages.disabled = false;
                btnLoadRemoteImages.textContent = 'Load Images';
            }

            const hasBlocked = Boolean(payload.has_blocked_images) && scanStatus !== 'infected';
            if (remoteBanner) {
                remoteBanner.classList.toggle('hidden', !hasBlocked);
                if (remoteBannerText) {
                    if (infectedImgCount > 0) {
                        remoteBannerText.textContent = 'Blocked ' + infectedImgCount + ' unsafe remote image(s). External images remain blocked.';
                    } else if (payload.trusted_spoof_blocked) {
                        remoteBannerText.textContent = 'Sender matches whitelist, but email failed SPF/DKIM/DMARC authentication — external images blocked to prevent spoofing.';
                    } else {
                        remoteBannerText.textContent = 'External images are blocked to protect your privacy.';
                    }
                }
                const exactAddr = activeMessage && activeMessage.from_address ? String(activeMessage.from_address).trim() : '';
                if (btnTrustExactSender) {
                    btnTrustExactSender.disabled = false;
                    const canTrustExact = exactAddr.includes('@') && !Boolean(payload.trusted_spoof_blocked);
                    btnTrustExactSender.classList.toggle('hidden', !canTrustExact);
                    if (canTrustExact) btnTrustExactSender.textContent = 'Trust ' + exactAddr;
                }
                if (btnTrustDomain) {
                    btnTrustDomain.disabled = false;
                    const canTrustDomain = activeFromDomain && activeFromDomain.includes('.') && !Boolean(payload.trusted_spoof_blocked);
                    btnTrustDomain.classList.toggle('hidden', !canTrustDomain);
                    if (canTrustDomain) btnTrustDomain.textContent = 'Trust *@' + activeFromDomain;
                }
            }

            if (trustedBanner) {
                const matchRule = payload.trusted_match ? String(payload.trusted_match) : '';
                if (matchRule) {
                    trustedBanner.className = 'nx-mail-trusted-banner nx-sec-trust-row nx-sec-trust-matched';
                    if (trustedBannerText) {
                        trustedBannerText.textContent = 'Trusted via ' + matchRule + ' — remote images downloaded & ClamAV scanned in Jail.';
                    }
                } else if (payload.trusted_spoof_blocked) {
                    trustedBanner.className = 'nx-mail-trusted-banner nx-sec-trust-row nx-sec-trust-blocked';
                    if (trustedBannerText) {
                        trustedBannerText.textContent = 'Sender matches whitelist, but authentication failed — auto-load blocked to prevent spoofing.';
                    }
                } else if (payload.remote_images_loaded) {
                    trustedBanner.className = 'nx-mail-trusted-banner nx-sec-trust-row nx-sec-trust-matched';
                    if (trustedBannerText) {
                        trustedBannerText.textContent = 'Remote images manually downloaded & ClamAV scanned inside Reader Jail (' + assetCount + ' asset(s)).';
                    }
                } else if (hasBlocked) {
                    trustedBanner.className = 'nx-mail-trusted-banner nx-sec-trust-row nx-sec-trust-neutral';
                    if (trustedBannerText) {
                        trustedBannerText.textContent = 'External images are blocked by default. Use the controls below to load images for this session or whitelist the sender.';
                    }
                } else {
                    trustedBanner.className = 'nx-mail-trusted-banner nx-sec-trust-row nx-sec-trust-neutral';
                    if (trustedBannerText) {
                        trustedBannerText.textContent = 'No external remote images detected; inline privacy guard remains active.';
                    }
                }
            }

            placeholderEl.classList.add('hidden');
            readerActiveEl.classList.remove('hidden');

            const sandboxHtml = payload.jail.sandbox_html || '';
            mountSandboxFrame(sandboxHtml);
            document.dispatchEvent(new CustomEvent('nx:mail-opened', {
                detail: { message: activeMessage, scanStatus: scanStatus }
            }));
        }

        function setLoaderStage(stageIndex, subText) {
            jlSteps.forEach(function(stepEl, idx) {
                if (!stepEl) return;
                stepEl.classList.toggle('is-done', idx < stageIndex);
                stepEl.classList.toggle('is-active', idx === stageIndex);
            });
            if (jailLoaderSub && subText) {
                jailLoaderSub.textContent = subText;
            }
        }

        function showJailLoader(previewSubject, previewFrom, customTitle) {
            window.clearTimeout(loaderStageTimer);
            window.clearTimeout(loaderHideTimer);
            if (placeholderEl) placeholderEl.classList.add('hidden');
            if (readerActiveEl) readerActiveEl.classList.remove('hidden');
            setActiveReaderTab('message');

            if (previewSubject && subjectEl) subjectEl.textContent = previewSubject;
            if (previewFrom && fromEl) fromEl.textContent = previewFrom;
            if (jailLoaderTitle) {
                jailLoaderTitle.textContent = customTitle || 'Initializing Ephemeral Reader Jail';
            }
            setLoaderStage(0, 'Spinning up zero-privilege sandbox container…');
            if (jailLoader) {
                jailLoader.classList.remove('hidden', 'is-fading');
            }
            loaderStageTimer = window.setTimeout(function() {
                setLoaderStage(1, 'Scanning payload with ClamAV + Rspamd…');
            }, 260);
        }

        function hideJailLoader() {
            window.clearTimeout(loaderStageTimer);
            window.clearTimeout(loaderHideTimer);
            if (!jailLoader || jailLoader.classList.contains('hidden')) return;
            jailLoader.classList.add('is-fading');
            loaderHideTimer = window.setTimeout(function() {
                if (jailLoader) {
                    jailLoader.classList.add('hidden');
                    jailLoader.classList.remove('is-fading');
                }
            }, 220);
        }

        function mountSandboxFrame(sandboxHtml) {
            if (!iframeWrap) {
                if (jailFrame) jailFrame.srcdoc = sandboxHtml;
                hideJailLoader();
                return;
            }

            setLoaderStage(2, 'Sanitizing HTML & rendering isolated message…');

            // Recreate the sandboxed iframe on the next paint frame after the
            // container is guaranteed visible so Chromium/Edge never stalls on a
            // blank compositor layer or double-srcdoc navigation.
            window.requestAnimationFrame(function() {
                if (!iframeWrap) return;
                const fresh = document.createElement('iframe');
                fresh.id = 'nxMailJailFrame';
                fresh.className = 'nx-mail-jail-frame';
                fresh.setAttribute('sandbox', '');
                fresh.setAttribute('referrerpolicy', 'no-referrer');
                fresh.setAttribute('title', 'Sandboxed Email Reader Jail');

                let settled = false;
                const finish = function() {
                    if (settled) return;
                    settled = true;
                    hideJailLoader();
                };
                fresh.addEventListener('load', finish, { once: true });

                const prev = document.getElementById('nxMailJailFrame');
                if (prev && prev.parentNode === iframeWrap) {
                    iframeWrap.replaceChild(fresh, prev);
                } else {
                    iframeWrap.appendChild(fresh);
                }
                jailFrame = fresh;

                // Force layout calculation before assigning srcdoc once
                void fresh.offsetHeight;
                fresh.srcdoc = sandboxHtml;

                // Safety fallback if browser completes empty/inline srcdoc synchronously
                window.setTimeout(finish, 450);
            });
        }

        async function closeActiveJail(useKeepalive, preserveView = false) {
            if (!activeJailId) return;
            const targetId = activeJailId;
            activeJailId = '';
            activeMessage = null;
            activeFromDomain = '';
            shell.dataset.activeJailId = '';

            if (!preserveView) {
                hideJailLoader();
                renderAuthBadges({}, false);
                setActiveReaderTab('message');

                if (securityTabBadge) securityTabBadge.className = 'nx-sec-tab-pill nx-sec-status-neutral';
                if (securityTabLabel) securityTabLabel.textContent = 'Inspect';
                if (secAvStatus) secAvStatus.textContent = 'CLEAN';
                if (secSpamScore) secSpamScore.textContent = '0.0';
                if (secAssetCount) secAssetCount.textContent = '0 scanned';
                if (secEnginesText) secEnginesText.textContent = 'ClamAV · Rspamd';
                if (secAuthSummary) secAuthSummary.textContent = 'Sender authentication checks evaluate SPF, DKIM, and DMARC alignment.';

                if (jailFrame) jailFrame.removeAttribute('srcdoc');
                if (remoteBanner) remoteBanner.classList.add('hidden');
                if (trustedBanner) {
                    trustedBanner.className = 'nx-mail-trusted-banner nx-sec-trust-row nx-sec-trust-neutral';
                    if (trustedBannerText) trustedBannerText.textContent = 'External image privacy guard is active for this message.';
                }
                if (btnLoadRemoteImages) {
                    btnLoadRemoteImages.disabled = false;
                    btnLoadRemoteImages.textContent = 'Load Images';
                }
                if (readerActiveEl) readerActiveEl.classList.add('hidden');
                if (placeholderEl) placeholderEl.classList.remove('hidden');

                document.querySelectorAll('.nx-mail-row.is-active').forEach(r => r.classList.remove('is-active'));
                document.dispatchEvent(new CustomEvent('nx:mail-closed'));
                restoreListPosition();
            }

            try {
                await fetch(appBase + '/mail/', {
                    method: 'POST',
                    keepalive: Boolean(useKeepalive),
                    headers: {
                        'Accept': 'application/json',
                        'Content-Type': 'application/json',
                        'X-CSRF-Token': csrf
                    },
                    body: JSON.stringify({ _action: 'close_jail', jail_id: targetId, csrf_token: csrf })
                });
            } catch (e) {}
        }

        const mailShellEl = document.getElementById('nxMailShell');
        const mailRowsEl = document.getElementById('nxMailRows');
        let savedListScrollTop = 0;
        let lastOpenedRowEl = null;

        function restoreListPosition() {
            if (mailShellEl) {
                mailShellEl.classList.remove('is-reading-mail');
            }
            window.requestAnimationFrame(function () {
                if (mailRowsEl) {
                    mailRowsEl.scrollTop = savedListScrollTop;
                }
                if (lastOpenedRowEl) {
                    const rowRef = lastOpenedRowEl;
                    if (savedListScrollTop === 0 && typeof rowRef.scrollIntoView === 'function') {
                        rowRef.scrollIntoView({ block: 'nearest' });
                    }
                    rowRef.classList.remove('is-last-viewed');
                    void rowRef.offsetWidth;
                    rowRef.classList.add('is-last-viewed');
                    window.setTimeout(function () {
                        rowRef.classList.remove('is-last-viewed');
                    }, 1650);
                }
            });
            try {
                const curUrl = new URL(window.location.href);
                if (curUrl.searchParams.has('msg')) {
                    curUrl.searchParams.delete('msg');
                    window.history.replaceState(null, '', curUrl.pathname + curUrl.search);
                }
            } catch (_e) {}
        }

        function returnToMailList() {
            if (activeJailId) {
                closeActiveJail(false);
            } else {
                if (readerActiveEl) readerActiveEl.classList.add('hidden');
                if (placeholderEl) placeholderEl.classList.remove('hidden');
            }
            restoreListPosition();
        }

        async function openMessageInJail(msgId, rowEl, loadImages = false) {
            const seq = ++activeLoadSeq;

            if (mailShellEl && !mailShellEl.classList.contains('is-reading-mail')) {
                savedListScrollTop = mailRowsEl ? mailRowsEl.scrollTop : 0;
                lastOpenedRowEl = rowEl || lastOpenedRowEl;
            }
            if (mailShellEl) {
                mailShellEl.classList.add('is-reading-mail');
            }
            if (rowEl) {
                lastOpenedRowEl = rowEl;
            }

            const previewSubjEl = rowEl ? rowEl.querySelector('.nx-mail-row-subject') : null;
            const previewFromEl = rowEl ? rowEl.querySelector('.nx-mail-row-from') : null;
            const previewSubject = previewSubjEl ? previewSubjEl.textContent.trim() : '';
            const previewFrom = previewFromEl ? previewFromEl.textContent.trim() : '';

            document.querySelectorAll('.nx-mail-row.is-active').forEach(r => r.classList.remove('is-active'));
            if (rowEl) {
                rowEl.classList.add('is-active');
                rowEl.classList.add('is-loading');
            }

            showJailLoader(
                previewSubject,
                previewFrom,
                loadImages ? 'Scanning & Loading Remote Images in Jail' : 'Initializing Ephemeral Reader Jail'
            );

            if (activeJailId) {
                closeActiveJail(false, true);
            }

            try {
                const { res, json } = await postMailJson({
                    _action: 'open_jail',
                    message_id: msgId,
                    load_images: loadImages ? 1 : 0
                });

                if (seq !== activeLoadSeq) {
                    return;
                }

                if (!res.ok || !json.data || !json.data.jail) {
                    hideJailLoader();
                    if (readerActiveEl) readerActiveEl.classList.add('hidden');
                    if (placeholderEl) {
                        placeholderEl.classList.remove('hidden');
                        const msgText = json && json.message ? String(json.message) : 'Unable to open isolated reader jail.';
                        let errBanner = document.getElementById('nxJailLoadError');
                        if (!errBanner) {
                            errBanner = document.createElement('p');
                            errBanner.id = 'nxJailLoadError';
                            errBanner.className = 'text-danger mt-2';
                            placeholderEl.appendChild(errBanner);
                        }
                        errBanner.textContent = msgText;
                    }
                    return;
                }

                if (rowEl) {
                    rowEl.classList.remove('is-unread');
                }

                setActiveReaderTab('message');
                applyJailRender(json.data);
            } catch (e) {
                if (seq !== activeLoadSeq) {
                    return;
                }
                hideJailLoader();
                if (readerActiveEl) readerActiveEl.classList.add('hidden');
                if (placeholderEl) {
                    placeholderEl.classList.remove('hidden');
                    let errBanner = document.getElementById('nxJailLoadError');
                    if (!errBanner) {
                        errBanner = document.createElement('p');
                        errBanner.id = 'nxJailLoadError';
                        errBanner.className = 'text-danger mt-2';
                        placeholderEl.appendChild(errBanner);
                    }
                    errBanner.textContent = 'Failed to load isolated reader jail. Please refresh and try again.';
                }
            } finally {
                if (rowEl) {
                    rowEl.classList.remove('is-loading');
                }
            }
        }

        document.querySelectorAll('.nx-mail-row').forEach(function(row) {
            row.addEventListener('click', function() {
                const msgId = row.dataset.msgId;
                if (msgId) openMessageInJail(msgId, row);
            });
            row.addEventListener('keydown', function(e) {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    const msgId = row.dataset.msgId;
                    if (msgId) openMessageInJail(msgId, row);
                }
            });
        });

        document.querySelectorAll('.nx-mail-star-btn').forEach(function(btn) {
            btn.addEventListener('click', async function(e) {
                e.stopPropagation();
                const id = btn.dataset.starId;
                if (!id) return;
                try {
                    const res = await fetch(appBase + '/mail/', {
                        method: 'POST',
                        headers: {
                            'Accept': 'application/json',
                            'Content-Type': 'application/json',
                            'X-CSRF-Token': csrf
                        },
                        body: JSON.stringify({ _action: 'toggle_star', message_id: id, csrf_token: csrf })
                    });
                    const json = await res.json();
                    if (res.ok && json.data && json.data.message) {
                        btn.classList.toggle('is-starred', Boolean(json.data.message.is_starred));
                    }
                } catch (err) {}
            });
        });

        const btnBackToMailList = document.getElementById('btnBackToMailList');
        if (btnBackToMailList) {
            btnBackToMailList.addEventListener('click', function() {
                returnToMailList();
            });
        }

        const btnCloseJail = document.getElementById('btnCloseJail');
        if (btnCloseJail) {
            btnCloseJail.addEventListener('click', function() {
                returnToMailList();
            });
        }

        if (btnLoadRemoteImages) {
            btnLoadRemoteImages.addEventListener('click', async function() {
                if (!activeJailId) return;
                btnLoadRemoteImages.disabled = true;
                btnLoadRemoteImages.textContent = 'Downloading & Scanning...';
                setActiveReaderTab('message');
                showJailLoader('', '', 'Downloading & ClamAV-Scanning Remote Images');
                try {
                    const { res, json } = await postMailJson({ _action: 'load_jail_images', jail_id: activeJailId });
                    if (res.ok && json.data && json.data.jail) {
                        setActiveReaderTab('message');
                        applyJailRender(json.data);
                        btnLoadRemoteImages.disabled = false;
                        btnLoadRemoteImages.textContent = 'Load Images';
                        const loadedCount = Number(json.data.asset_count || 0);
                        if (window.NexusCommand && typeof window.NexusCommand.toast === 'function') {
                            window.NexusCommand.toast(
                                loadedCount > 0
                                    ? 'Loaded & scanned ' + loadedCount + ' image(s) inside Reader Jail'
                                    : (json.message || 'No additional remote images could be fetched from external hosts')
                            );
                        }
                    } else {
                        hideJailLoader();
                        alert('✗ Could not load remote images: ' + (json?.message || 'Error'));
                        btnLoadRemoteImages.disabled = false;
                        btnLoadRemoteImages.textContent = 'Load Images';
                    }
                } catch (err) {
                    hideJailLoader();
                    alert('✗ Network error loading images: ' + err.message);
                    btnLoadRemoteImages.disabled = false;
                    btnLoadRemoteImages.textContent = 'Load Images';
                }
            });
        }

        async function quickTrustPattern(pattern, btnEl) {
            if (!pattern || !activeJailId) return;
            const origText = btnEl ? btnEl.textContent : '';
            if (btnEl) {
                btnEl.disabled = true;
                btnEl.textContent = 'Trusting...';
            }
            try {
                const { res, json } = await postMailJson({
                    _action: 'add_trusted_sender',
                    pattern: pattern,
                    jail_id: activeJailId
                });
                if (res.ok && json.data) {
                    if (Array.isArray(json.data.trusted_senders)) {
                        renderTrustedSendersList(json.data.trusted_senders);
                    }
                    if (json.data.jail) {
                        applyJailRender(json.data);
                    } else if (json.data.trusted_spoof_blocked) {
                        applyJailRender({
                            jail: { jail_id: activeJailId, sandbox_html: jailFrame.getAttribute('srcdoc') || '' },
                            has_blocked_images: true,
                            trusted_spoof_blocked: true
                        });
                    }
                } else {
                    alert('✗ Unable to trust sender: ' + (json?.message || 'Validation error'));
                }
            } catch (err) {
                alert('✗ Network error adding trusted sender: ' + err.message);
            } finally {
                if (btnEl) {
                    btnEl.disabled = false;
                    btnEl.textContent = origText;
                }
            }
        }

        if (btnTrustExactSender) {
            btnTrustExactSender.addEventListener('click', function() {
                const addr = activeMessage && activeMessage.from_address ? String(activeMessage.from_address).trim() : '';
                if (addr) quickTrustPattern(addr, btnTrustExactSender);
            });
        }

        if (btnTrustDomain) {
            btnTrustDomain.addEventListener('click', function() {
                if (activeFromDomain) quickTrustPattern('*@' + activeFromDomain, btnTrustDomain);
            });
        }

        if (btnEditDraft) {
            btnEditDraft.addEventListener('click', function() {
                if (!activeMessage) return;
                if (composeDraftId) composeDraftId.value = activeMessage.id || '';
                composeTo.value = activeMessage.to_address || '';
                composeSubject.value = (activeMessage.subject === '(Untitled Draft)') ? '' : (activeMessage.subject || '');
                composeBody.value = activeMessage.body_text || '';
                setModalOpen(true);
            });
        }

        const btnReplyMail = document.getElementById('btnReplyMail');
        if (btnReplyMail) {
            btnReplyMail.addEventListener('click', function() {
                if (!activeMessage) return;
                if (composeDraftId) composeDraftId.value = '';
                composeTo.value = activeMessage.from_address || '';
                const subj = activeMessage.subject || '';
                composeSubject.value = /^re:/i.test(subj) ? subj : ('Re: ' + subj);
                composeBody.value = "\n\n--- On " + (activeMessage.created_at || '') + ", " + (activeMessage.from_address || '') + " wrote ---\n" + (activeMessage.body_text || '');
                setModalOpen(true);
            });
        }

        const btnTrashMail = document.getElementById('btnTrashMail');
        if (btnTrashMail) {
            btnTrashMail.addEventListener('click', async function() {
                const msgId = activeMessage?.id || '';
                if (!msgId) return;
                const action = folder === 'trash' ? 'delete_forever' : 'trash';
                await closeActiveJail(false);
                try {
                    await fetch(appBase + '/mail/', {
                        method: 'POST',
                        headers: {
                            'Accept': 'application/json',
                            'Content-Type': 'application/json',
                            'X-CSRF-Token': csrf
                        },
                        body: JSON.stringify({ _action: action, message_id: msgId, csrf_token: csrf })
                    });
                    window.location.href = appBase + '/mail/?folder=' + encodeURIComponent(folder);
                } catch (err) {}
            });
        }

        // Shred active ephemeral reader jail when navigating away or closing tab
        window.addEventListener('pagehide', function() {
            if (activeJailId) {
                closeActiveJail(true);
            }
        });

        // ── External Accounts UI & Connectivity Handlers ──────────────────
        const accountsModal = document.getElementById('accountsModal');
        const btnOpenAccountsModal = document.getElementById('btnOpenAccountsModal');
        const btnCloseAccounts = document.getElementById('btnCloseAccounts');
        const btnCancelAccount = document.getElementById('btnCancelAccount');
        const btnTestAdHoc = document.getElementById('btnTestAdHoc');
        const accTestFeedback = document.getElementById('accTestFeedback');
        const configuredAccounts = <?= json_encode($accounts ?? [], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
        const accountForm = document.getElementById('accountForm');
        const accFormId = document.getElementById('accFormId');
        const accFormHeading = document.getElementById('accFormHeading');
        const btnResetAccountForm = document.getElementById('btnResetAccountForm');
        const accPasswordKeepHint = document.getElementById('accPasswordKeepHint');
        const btnSaveAccountSubmit = document.getElementById('btnSaveAccountSubmit');
        const accName = document.getElementById('accName');
        const accEmail = document.getElementById('accEmail');
        const accFromName = document.getElementById('accFromName');
        const accSmtpHost = document.getElementById('accSmtpHost');
        const accSmtpPort = document.getElementById('accSmtpPort');
        const accSmtpEnc = document.getElementById('accSmtpEnc');
        const accSmtpUser = document.getElementById('accSmtpUser');
        const accSmtpPass = document.getElementById('accSmtpPass');
        const accIncomingProto = document.getElementById('accIncomingProto');
        const accIncomingHost = document.getElementById('accIncomingHost');
        const accIncomingPort = document.getElementById('accIncomingPort');
        const accIncomingEnc = document.getElementById('accIncomingEnc');
        const accIncomingUser = document.getElementById('accIncomingUser');
        const accIncomingPass = document.getElementById('accIncomingPass');
        const accAllowSelfSigned = document.getElementById('accAllowSelfSigned');

        function setAccountsModal(isOpen) {
            if (!accountsModal) return;
            accountsModal.classList.toggle('show', isOpen);
            accountsModal.setAttribute('aria-hidden', isOpen ? 'false' : 'true');
            if (!isOpen && accTestFeedback) {
                accTestFeedback.classList.add('d-none');
                accTestFeedback.textContent = '';
            }
        }

        function resetAccountForm() {
            if (accountForm) accountForm.reset();
            if (accFormId) accFormId.value = '';
            if (accSmtpPort) accSmtpPort.value = '587';
            if (accSmtpEnc) accSmtpEnc.value = 'tls';
            if (accIncomingProto) accIncomingProto.value = 'imap';
            if (accIncomingPort) accIncomingPort.value = '993';
            if (accIncomingEnc) accIncomingEnc.value = 'ssl';
            if (accAllowSelfSigned) accAllowSelfSigned.checked = false;
            if (accSmtpPass) {
                accSmtpPass.value = '';
                accSmtpPass.placeholder = '••••••••';
            }
            if (accIncomingPass) {
                accIncomingPass.value = '';
                accIncomingPass.placeholder = '••••••••';
            }
            if (accFormHeading) accFormHeading.textContent = 'Add Outside Account';
            if (btnResetAccountForm) btnResetAccountForm.classList.add('d-none');
            if (accPasswordKeepHint) accPasswordKeepHint.classList.add('d-none');
            if (btnSaveAccountSubmit) btnSaveAccountSubmit.textContent = 'Save Account';
            document.querySelectorAll('.nx-mail-account-card.is-editing').forEach(c => c.classList.remove('is-editing'));
            if (accTestFeedback) {
                accTestFeedback.classList.add('d-none');
                accTestFeedback.textContent = '';
            }
        }

        function startEditAccount(accId) {
            const acc = Array.isArray(configuredAccounts)
                ? configuredAccounts.find(a => String(a.id) === String(accId))
                : null;
            if (!acc) return;

            setAccountsModal(true);

            if (accFormId) accFormId.value = String(acc.id || '');
            if (accName) accName.value = String(acc.name || '');
            if (accEmail) accEmail.value = String(acc.email_address || '');
            if (accFromName) accFromName.value = String(acc.from_name || '');
            if (accSmtpHost) accSmtpHost.value = String(acc.smtp_host || '');
            if (accSmtpPort) accSmtpPort.value = String(acc.smtp_port || 587);
            if (accSmtpEnc) accSmtpEnc.value = String(acc.smtp_encryption || 'tls');
            if (accSmtpUser) accSmtpUser.value = String(acc.smtp_username || '');
            if (accSmtpPass) {
                accSmtpPass.value = '';
                accSmtpPass.placeholder = acc.smtp_password_configured ? 'Leave blank to keep current password' : '••••••••';
            }
            if (accIncomingProto) accIncomingProto.value = String(acc.incoming_protocol || 'imap');
            if (accIncomingHost) accIncomingHost.value = String(acc.incoming_host || '');
            if (accIncomingPort) accIncomingPort.value = String(acc.incoming_port || 993);
            if (accIncomingEnc) accIncomingEnc.value = String(acc.incoming_encryption || 'ssl');
            if (accIncomingUser) accIncomingUser.value = String(acc.incoming_username || '');
            if (accIncomingPass) {
                accIncomingPass.value = '';
                accIncomingPass.placeholder = acc.incoming_password_configured ? 'Leave blank to keep current password' : '••••••••';
            }
            if (accAllowSelfSigned) accAllowSelfSigned.checked = Boolean(acc.allow_self_signed);

            if (accFormHeading) {
                accFormHeading.textContent = 'Edit Account: ' + (acc.name || acc.email_address || '');
            }
            if (btnResetAccountForm) btnResetAccountForm.classList.remove('d-none');
            if (accPasswordKeepHint) accPasswordKeepHint.classList.remove('d-none');
            if (btnSaveAccountSubmit) btnSaveAccountSubmit.textContent = 'Update Account';

            document.querySelectorAll('.nx-mail-account-card').forEach(function(card) {
                card.classList.toggle('is-editing', card.dataset.accountId === String(acc.id));
            });

            if (accTestFeedback) {
                accTestFeedback.classList.add('d-none');
                accTestFeedback.textContent = '';
            }
            if (accountForm && typeof accountForm.scrollIntoView === 'function') {
                accountForm.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            }
            if (accName) accName.focus();
        }

        async function postMailJson(payload) {
            const headers = {
                'Accept': 'application/json',
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrf
            };
            const body = JSON.stringify({ csrf_token: csrf, ...payload });
            let res = await fetch(appBase + '/mail/', { method: 'POST', headers, body });

            if (!res.ok && (res.status === 404 || res.status === 405)) {
                res = await fetch(appBase + '/index.php?r=' + encodeURIComponent('/mail'), { method: 'POST', headers, body });
            }

            const raw = await res.text();
            let json = null;
            try {
                json = raw ? JSON.parse(raw) : {};
            } catch (parseErr) {
                throw new Error('Server returned HTTP ' + res.status + ' (non-JSON response).');
            }
            return { res, json };
        }

        if (btnOpenAccountsModal) {
            btnOpenAccountsModal.addEventListener('click', () => {
                resetAccountForm();
                setAccountsModal(true);
            });
        }
        if (btnCloseAccounts) {
            btnCloseAccounts.addEventListener('click', () => {
                setAccountsModal(false);
                resetAccountForm();
            });
        }
        if (btnCancelAccount) {
            btnCancelAccount.addEventListener('click', () => {
                setAccountsModal(false);
                resetAccountForm();
            });
        }
        if (btnResetAccountForm) {
            btnResetAccountForm.addEventListener('click', () => {
                resetAccountForm();
                if (accName) accName.focus();
            });
        }

        document.querySelectorAll('.btn-edit-account').forEach(function(btn) {
            btn.addEventListener('click', function() {
                const accId = btn.dataset.accountId;
                if (accId) startEditAccount(accId);
            });
        });


        if (accSmtpEnc && accSmtpPort) {
            accSmtpEnc.addEventListener('change', function() {
                if (['587', '465', '25', ''].includes(String(accSmtpPort.value))) {
                    accSmtpPort.value = accSmtpEnc.value === 'ssl' ? '465' : (accSmtpEnc.value === 'none' ? '25' : '587');
                }
            });
        }

        function syncIncomingDefaultPort() {
            if (!accIncomingProto || !accIncomingEnc || !accIncomingPort) return;
            if (!['993', '143', '995', '110', ''].includes(String(accIncomingPort.value))) return;
            if (accIncomingProto.value === 'pop3') {
                accIncomingPort.value = accIncomingEnc.value === 'ssl' ? '995' : '110';
            } else {
                accIncomingPort.value = accIncomingEnc.value === 'ssl' ? '993' : '143';
            }
        }
        if (accIncomingProto) accIncomingProto.addEventListener('change', syncIncomingDefaultPort);
        if (accIncomingEnc) accIncomingEnc.addEventListener('change', syncIncomingDefaultPort);

        if (btnTestAdHoc) {
            btnTestAdHoc.addEventListener('click', async function() {
                if (!accTestFeedback) return;
                accTestFeedback.className = 'small mb-3 p-2 rounded alert alert-info';
                accTestFeedback.textContent = 'Testing SMTP and incoming socket connections...';
                accTestFeedback.classList.remove('d-none');

                const payload = {
                    _action: 'test_account',
                    smtp_host: document.getElementById('accSmtpHost')?.value || '',
                    smtp_port: parseInt(document.getElementById('accSmtpPort')?.value || '587', 10),
                    smtp_encryption: document.getElementById('accSmtpEnc')?.value || 'tls',
                    smtp_username: document.getElementById('accSmtpUser')?.value || '',
                    smtp_password: document.getElementById('accSmtpPass')?.value || '',
                    incoming_protocol: document.getElementById('accIncomingProto')?.value || 'imap',
                    incoming_host: document.getElementById('accIncomingHost')?.value || '',
                    incoming_port: parseInt(document.getElementById('accIncomingPort')?.value || '993', 10),
                    incoming_encryption: document.getElementById('accIncomingEnc')?.value || 'ssl',
                    incoming_username: document.getElementById('accIncomingUser')?.value || '',
                    incoming_password: document.getElementById('accIncomingPass')?.value || '',
                    allow_self_signed: Boolean(document.getElementById('accAllowSelfSigned')?.checked)
                };
                const editingId = accFormId ? accFormId.value.trim() : '';
                if (editingId) {
                    payload.account_id = editingId;
                }

                try {
                    const { res, json } = await postMailJson(payload);
                    if (res.ok) {
                        accTestFeedback.className = 'small mb-3 p-2 rounded alert alert-success';
                        accTestFeedback.textContent = '✓ ' + (json.message || 'Both SMTP and incoming connections succeeded.');
                    } else {
                        accTestFeedback.className = 'small mb-3 p-2 rounded alert alert-danger';
                        accTestFeedback.textContent = '✗ ' + (json.message || 'Connection test failed.');
                    }
                } catch (e) {
                    accTestFeedback.className = 'small mb-3 p-2 rounded alert alert-danger';
                    accTestFeedback.textContent = '✗ Network error testing account: ' + e.message;
                }
            });
        }

        document.querySelectorAll('.btn-test-account').forEach(function(btn) {
            btn.addEventListener('click', async function() {
                const accId = btn.dataset.accountId;
                if (!accId) return;
                const origText = btn.textContent;
                btn.textContent = '...';
                btn.disabled = true;
                try {
                    const { res, json } = await postMailJson({ _action: 'test_account', account_id: accId });
                    alert(res.ok ? ('✓ ' + json.message) : ('✗ Test failed: ' + (json.message || 'Connection error')));
                } catch (e) {
                    alert('✗ Network error testing account: ' + e.message);
                } finally {
                    btn.textContent = origText;
                    btn.disabled = false;
                }
            });
        });

        document.querySelectorAll('.btn-sync-account').forEach(function(btn) {
            btn.addEventListener('click', async function() {
                const accId = btn.dataset.accountId;
                if (!accId) return;
                const origText = btn.textContent;
                btn.textContent = '⏳';
                btn.disabled = true;
                try {
                    const { res, json } = await postMailJson({ _action: 'sync_account', account_id: accId });
                    if (res.ok) {
                        window.location.href = appBase + '/mail/?folder=inbox';
                    } else {
                        alert('✗ Sync failed: ' + (json.message || 'Unknown error'));
                    }
                } catch (e) {
                    alert('✗ Network error during mail sync: ' + e.message);
                } finally {
                    btn.textContent = origText;
                    btn.disabled = false;
                }
            });
        });

        // ── Trusted Senders Whitelist UI Handlers ───────────────────────────
        const trustedModal = document.getElementById('trustedSendersModal');
        const btnOpenTrustedModal = document.getElementById('btnOpenTrustedModal');
        const btnCloseTrustedModal = document.getElementById('btnCloseTrustedModal');
        const trustedAddForm = document.getElementById('trustedAddForm');
        const trustedPatternInput = document.getElementById('trustedPatternInput');
        const trustedModalFeedback = document.getElementById('trustedModalFeedback');
        const trustedSendersList = document.getElementById('trustedSendersList');
        const nxTrustedCount = document.getElementById('nxTrustedCount');

        function setTrustedModal(isOpen) {
            if (!trustedModal) return;
            trustedModal.classList.toggle('show', isOpen);
            trustedModal.setAttribute('aria-hidden', isOpen ? 'false' : 'true');
            if (!isOpen && trustedModalFeedback) {
                trustedModalFeedback.classList.add('d-none');
                trustedModalFeedback.textContent = '';
            }
        }

        function renderTrustedSendersList(rules) {
            if (!trustedSendersList) return;
            const safeRules = Array.isArray(rules) ? rules : [];
            if (nxTrustedCount) {
                nxTrustedCount.textContent = String(safeRules.length);
            }
            while (trustedSendersList.firstChild) {
                trustedSendersList.removeChild(trustedSendersList.firstChild);
            }
            if (safeRules.length === 0) {
                const emptyP = document.createElement('p');
                emptyP.className = 'small text-muted mb-0';
                emptyP.textContent = 'No trusted senders configured yet.';
                trustedSendersList.appendChild(emptyP);
                return;
            }
            safeRules.forEach(function(rule) {
                const row = document.createElement('div');
                row.className = 'nx-trust-rule-item';
                row.dataset.ruleId = String(rule.id || '');

                const codeEl = document.createElement('code');
                codeEl.textContent = String(rule.pattern || '');

                const remBtn = document.createElement('button');
                remBtn.type = 'button';
                remBtn.className = 'btn btn-danger btn-xs btn-remove-trust';
                remBtn.dataset.ruleId = String(rule.id || '');
                remBtn.textContent = 'Remove';

                row.appendChild(codeEl);
                row.appendChild(remBtn);
                trustedSendersList.appendChild(row);
            });
        }

        if (btnOpenTrustedModal) btnOpenTrustedModal.addEventListener('click', () => setTrustedModal(true));
        if (btnCloseTrustedModal) btnCloseTrustedModal.addEventListener('click', () => setTrustedModal(false));

        if (trustedAddForm && trustedPatternInput) {
            trustedAddForm.addEventListener('submit', async function(e) {
                e.preventDefault();
                const pat = trustedPatternInput.value.trim();
                if (!pat) return;
                try {
                    const { res, json } = await postMailJson({
                        _action: 'add_trusted_sender',
                        pattern: pat
                    });
                    if (res.ok && json.data) {
                        trustedPatternInput.value = '';
                        renderTrustedSendersList(json.data.trusted_senders);
                        if (trustedModalFeedback) {
                            trustedModalFeedback.className = 'small mt-2 p-2 rounded alert alert-success';
                            trustedModalFeedback.textContent = '✓ ' + (json.message || 'Added trusted rule.');
                            trustedModalFeedback.classList.remove('d-none');
                        }
                    } else if (trustedModalFeedback) {
                        trustedModalFeedback.className = 'small mt-2 p-2 rounded alert alert-danger';
                        trustedModalFeedback.textContent = '✗ ' + (json?.message || 'Invalid rule.');
                        trustedModalFeedback.classList.remove('d-none');
                    }
                } catch (err) {
                    if (trustedModalFeedback) {
                        trustedModalFeedback.className = 'small mt-2 p-2 rounded alert alert-danger';
                        trustedModalFeedback.textContent = '✗ Network error: ' + err.message;
                        trustedModalFeedback.classList.remove('d-none');
                    }
                }
            });
        }

        if (trustedSendersList) {
            trustedSendersList.addEventListener('click', async function(e) {
                const targetBtn = e.target && e.target.closest ? e.target.closest('.btn-remove-trust') : null;
                if (!targetBtn) return;
                const ruleId = targetBtn.dataset.ruleId;
                if (!ruleId) return;
                targetBtn.disabled = true;
                try {
                    const { res, json } = await postMailJson({ _action: 'remove_trusted_sender', rule_id: ruleId });
                    if (res.ok && json.data) {
                        renderTrustedSendersList(json.data.trusted_senders);
                    }
                } catch (err) {
                    targetBtn.disabled = false;
                }
            });
        }
    })();
    </script>
    <!-- Folder View & Dynamic Filter Modal (NEXUS-66 / NEXUS-67) -->
    <div class="nx-mail-modal" id="nxFolderViewModal" role="dialog" aria-modal="true" aria-labelledby="nxFvModalTitle" aria-hidden="true">
        <div class="nx-mail-modal-card nx-mail-fv-modal">
            <div class="nx-mail-modal-head">
                <h2 class="h5 mb-0" id="nxFvModalTitle">Folder View &amp; Filters</h2>
                <button type="button" class="btn btn-secondary btn-xs" id="btnCloseFvModal" aria-label="Close">×</button>
            </div>
            <form id="nxFolderViewForm" class="nx-mail-fv-form">
                <input type="hidden" id="nxFvId" value="">
                <div class="nx-fv-grid">
                    <label class="nx-fv-field">
                        <span>Tab / Folder Name</span>
                        <input type="text" id="nxFvName" class="form-control form-control-sm" maxlength="48" placeholder="e.g. Promotions, Receipts, Alerts" required>
                    </label>
                    <label class="nx-fv-field">
                        <span>Color</span>
                        <input type="color" id="nxFvColor" class="form-control form-control-sm nx-fv-color" value="#0284c7">
                    </label>
                </div>
                <div class="nx-fv-toggles">
                    <label class="nx-fv-check">
                        <input type="checkbox" id="nxFvShowAsTab" checked>
                        <span>Show as top folder tab</span>
                    </label>
                    <label class="nx-fv-check">
                        <input type="checkbox" id="nxFvIncludeArchived">
                        <span><strong>Include archived messages</strong> matching these filters</span>
                    </label>
                </div>
                <div class="nx-fv-rules-head">
                    <div>
                        <strong>Filter Rules</strong>
                        <span class="small text-muted"> — match</span>
                        <select id="nxFvMatchMode" class="nx-mail-org-select">
                            <option value="any">ANY rule</option>
                            <option value="all">ALL rules</option>
                        </select>
                    </div>
                    <button type="button" class="btn btn-secondary btn-xs" id="btnFvAddRule">+ Add Rule</button>
                </div>
                <div id="nxFvRulesList" class="nx-fv-rules-list"></div>
                <div id="nxFvStatus" class="small text-muted" role="status" aria-live="polite"></div>
                <div class="nx-mail-fv-foot">
                    <button type="button" class="btn btn-danger btn-xs" id="btnFvDelete" hidden>Delete Folder</button>
                    <div class="d-flex gap-2">
                        <button type="button" class="btn btn-secondary btn-sm" id="btnFvCancel">Cancel</button>
                        <button type="submit" class="btn btn-primary btn-sm" id="btnFvSave">Save Folder View</button>
                    </div>
                </div>
            </form>
        </div>
    </div>

    <?php if (!empty($hasMailAccess) && empty($needsClaim) && isset($wsJson)): ?>
        <script type="application/json" id="nxMailWorkspaceData"><?= $wsJson ?></script>
    <?php endif; ?>
    <script src="<?= htmlspecialchars($appBase) ?>/js/mail-workspace.js?v=<?= file_exists(dirname(__DIR__, 3) . '/js/mail-workspace.js') ? filemtime(dirname(__DIR__, 3) . '/js/mail-workspace.js') : time() ?>" nonce="<?= htmlspecialchars($nonce ?? '') ?>" defer></script>
        </div>
    </div>
</body>
</html>

