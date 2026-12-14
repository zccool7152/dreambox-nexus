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
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase) ?>/css/theme.css?v=<?= file_exists(dirname(__DIR__, 2) . '/css/theme.css') ? filemtime(dirname(__DIR__, 2) . '/css/theme.css') : time() ?>">
</head>
<body>
    <?php include dirname(__DIR__) . "/partials/topbar.php"; ?>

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
                    <div class="small text-muted mt-2 mb-3">
                        Allowed: 2–32 lowercase letters, numbers, dots (<code>.</code>), underscores (<code>_</code>), or hyphens (<code>-</code>).
                    </div>
                    <button type="submit" class="btn btn-primary">Claim Mailbox &amp; Open Inbox</button>
                </form>
            </div>

        <?php else: ?>
            <!-- State 3: Gmail-Style Webmail Workspace + Ephemeral Reader Jail -->
            <div class="nx-mail-topbar">
                <div class="nx-mail-topbar-left">
                    <span class="nx-mail-brand-pill">Nexus Mail</span>
                    <span class="nx-mail-address-pill" title="Your Claimed Nexus Address">
                        <?= htmlspecialchars($mailbox['address'] ?? '') ?>
                    </span>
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

            <div class="nx-mail-shell"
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
                                'trash' => ['label' => 'Trash', 'count' => (int)($counts['trash'] ?? 0)],
                            ];
                        ?>
                        <?php foreach ($folders as $key => $meta): ?>
                            <a href="<?= htmlspecialchars($appBase) ?>/mail/?folder=<?= urlencode($key) ?>"
                               class="nx-mail-folder-item <?= $folder === $key ? 'active' : '' ?>">
                                <span><?= htmlspecialchars($meta['label']) ?></span>
                                <?php if ($meta['count'] > 0): ?>
                                    <span class="nx-mail-folder-badge"><?= $meta['count'] ?></span>
                                <?php endif; ?>
                            </a>
                        <?php endforeach; ?>
                    </nav>

                    <div class="nx-mail-accounts-section mt-3 pt-3">
                        <div class="d-flex justify-content-between align-items-center mb-2 px-2">
                            <span class="small fw-bold text-muted nx-mail-accounts-heading">EXTERNAL ACCOUNTS</span>
                            <button type="button" class="btn btn-secondary btn-xs nx-mail-btn-compact" id="btnOpenAccountsModal" title="Manage External Accounts">+ Manage</button>
                        </div>
                        <?php if (empty($accounts)): ?>
                            <div class="px-2 small text-muted nx-mail-accounts-empty">
                                No external SMTP/IMAP connected. Click <strong>+ Manage</strong> to connect outside mail.
                            </div>
                        <?php else: ?>
                            <div class="nx-mail-accounts-list d-flex flex-column gap-1">
                                <?php foreach ($accounts as $acc): ?>
                                    <div class="d-flex justify-content-between align-items-center px-2 py-1 rounded nx-mail-account-item">
                                        <div class="text-truncate nx-mail-account-name-wrap" title="<?= htmlspecialchars($acc['name']) ?> (<?= htmlspecialchars($acc['email_address']) ?>)">
                                            <span class="fw-semibold"><?= htmlspecialchars($acc['name']) ?></span>
                                            <div class="text-muted small text-truncate"><?= htmlspecialchars($acc['email_address']) ?></div>
                                        </div>
                                        <div class="d-flex gap-1 align-items-center">
                                            <button type="button" class="btn btn-secondary btn-xs btn-edit-account nx-mail-btn-compact" data-account-id="<?= htmlspecialchars($acc['id']) ?>" title="Edit Account" aria-label="Edit <?= htmlspecialchars($acc['name']) ?>">✎</button>
                                            <button type="button" class="btn btn-secondary btn-xs btn-sync-account nx-mail-btn-compact" data-account-id="<?= htmlspecialchars($acc['id']) ?>" title="Sync Unread Mail" aria-label="Sync <?= htmlspecialchars($acc['name']) ?>">↻</button>
                                        </div>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                    </div>

                    <div class="nx-mail-accounts-section mt-3 pt-3">
                        <div class="d-flex justify-content-between align-items-center mb-2 px-2">
                            <span class="small fw-bold text-muted nx-mail-accounts-heading">TRUSTED SENDERS (<span id="nxTrustedCount"><?= count($trustedSenders ?? []) ?></span>)</span>
                            <button type="button" class="btn btn-secondary btn-xs nx-mail-btn-compact" id="btnOpenTrustedModal" title="Manage Trusted Sender Whitelist">Whitelist</button>
                        </div>
                        <div class="px-2 small text-muted nx-mail-accounts-empty">
                            Auto-scan &amp; load images for trusted emails or <code>*@domain.com</code>.
                        </div>
                    </div>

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
                    <div class="nx-mail-list-header">
                        <span class="nx-mail-folder-title"><?= htmlspecialchars(ucfirst($folder)) ?></span>
                        <span class="small text-muted"><?= count($messages) ?> <?= count($messages) === 1 ? 'message' : 'messages' ?></span>
                    </div>

                    <div class="nx-mail-rows" id="nxMailRows">
                        <?php if (empty($messages)): ?>
                            <div class="nx-mail-empty">
                                No messages in <strong><?= htmlspecialchars(ucfirst($folder)) ?></strong><?= $search !== '' ? ' matching your search' : '' ?>.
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
                                     role="button"
                                     tabindex="0">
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
                            <div class="nx-mail-head-top">
                                <h2 class="nx-mail-reader-subject" id="nxReaderSubject"><?= htmlspecialchars($activeMessage['subject'] ?? '') ?></h2>
                                <div class="nx-mail-jail-actions">
                                    <button type="button" class="btn btn-primary btn-xs <?= ($activeMessage['folder'] ?? $folder) === 'drafts' ? '' : 'hidden' ?>" id="btnEditDraft">Edit Draft</button>
                                    <button type="button" class="btn btn-secondary btn-xs" id="btnReplyMail">Reply</button>
                                    <button type="button" class="btn btn-secondary btn-xs" id="btnTrashMail">
                                        <?= $folder === 'trash' ? 'Delete Forever' : 'Trash' ?>
                                    </button>
                                    <button type="button" class="btn btn-danger btn-xs" id="btnCloseJail" title="End Ephemeral Reader Jail &amp; Close">Close</button>
                                </div>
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
                        <?php if (!empty($accounts)): ?>
                            <div class="mb-3">
                                <label for="composeFrom" class="nx-mail-label">From Account</label>
                                <select id="composeFrom" name="account_id" class="form-input">
                                    <option value="">Primary: <?= htmlspecialchars($mailbox['address'] ?? '') ?></option>
                                    <?php foreach ($accounts as $acc): ?>
                                        <option value="<?= htmlspecialchars($acc['id']) ?>"><?= htmlspecialchars($acc['name']) ?> &lt;<?= htmlspecialchars($acc['email_address']) ?>&gt; (SMTP)</option>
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

        async function openMessageInJail(msgId, rowEl, loadImages = false) {
            const seq = ++activeLoadSeq;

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

        const btnCloseJail = document.getElementById('btnCloseJail');
        if (btnCloseJail) {
            btnCloseJail.addEventListener('click', function() {
                closeActiveJail(false);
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
        if (btnQuickManageTrust) btnQuickManageTrust.addEventListener('click', () => setTrustedModal(true));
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
</body>
</html>

