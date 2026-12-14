<?php
declare(strict_types=1);

$appBase = (string)($appBase ?? \Nexus\Core\Request::getAppBase());
$csrfToken = (string)($csrfToken ?? '');
$currentUser = (isset($user) && is_array($user)) ? $user : [];
$isAdmin = !empty($isAdmin);
$wsActive = '/assets';
$pageTitle = 'Dreambox Nexus // Asset Manager';

$rootDir = dirname(__DIR__, 3);
$themeVer = is_file($rootDir . '/css/theme.css') ? (int)filemtime($rootDir . '/css/theme.css') : time();
$cssVer = is_file($rootDir . '/css/assets.css') ? (int)filemtime($rootDir . '/css/assets.css') : time();
$jsVer = is_file($rootDir . '/js/assets.js') ? (int)filemtime($rootDir . '/js/assets.js') : time();
$astNonce = (string)($nonce ?? (\Nexus\Security\Headers::getNonce() ?: ''));
$escBase = htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <?php include dirname(__DIR__) . '/partials/head.php'; ?>
    <link rel="stylesheet" href="<?= $escBase ?>/css/theme.css?v=<?= $themeVer ?>">
    <link rel="stylesheet" href="<?= $escBase ?>/css/assets.css?v=<?= $cssVer ?>">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php include dirname(__DIR__) . '/partials/workspace_nav.php'; ?>
        <div class="nx-admin-main">
            <div class="nx-ast-wrap"
                 id="assetManagerRoot"
                 data-app-base="<?= $escBase ?>"
                 data-csrf="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"
                 data-is-admin="<?= $isAdmin ? '1' : '0' ?>">

                <header class="nx-ast-header">
                    <div>
                        <span class="nx-ast-eyebrow"><span class="nx-ast-beacon" aria-hidden="true"></span> NEXUS VAULT // UNIFIED ASSET MANAGER</span>
                        <h1 class="nx-ast-title">Asset Manager</h1>
                        <p class="nx-ast-sub">Manage file uploads, Project Hub screenshots, AES-256-GCM encrypted vaults, live disk telemetry, granular ACLs, one-time burn-after-download shares, and deep access logs.</p>
                    </div>
                    <div class="nx-ast-header-actions">
                        <button type="button" id="astSyncPmBtn" class="btn btn-secondary btn-sm">Sync Ticket Files</button>
                        <?php if ($isAdmin): ?>
                            <button type="button" id="astOpenConnModalBtn" class="btn btn-secondary btn-sm">+ External Storage</button>
                            <button type="button" id="astOpenVaultModalBtn" class="btn btn-secondary btn-sm">+ New Vault</button>
                        <?php endif; ?>
                        <button type="button" id="astOpenUploadModalBtn" class="btn btn-primary btn-sm">+ Upload Asset</button>
                    </div>
                </header>

                <div id="astBanner" class="nx-ast-banner" role="status" aria-live="polite" hidden></div>

                <!-- Live Disk & Storage Telemetry HUD -->
                <section class="nx-ast-telemetry" aria-label="Disk and storage telemetry">
                    <div class="nx-ast-kpi">
                        <svg class="nx-ast-ring" viewBox="0 0 48 48" aria-hidden="true">
                            <circle class="nx-ast-ring-track" cx="24" cy="24" r="19"/>
                            <circle class="nx-ast-ring-fill nx-ast-ring-fill--pri" id="astRingDisk" cx="24" cy="24" r="19" stroke-dasharray="119.38" stroke-dashoffset="119.38"/>
                        </svg>
                        <div class="nx-ast-kpi-body">
                            <span class="nx-ast-kpi-label" id="astKpiDiskLabel">Storage Capacity</span>
                            <span class="nx-ast-kpi-val" id="astKpiDiskPct">—</span>
                            <span class="nx-ast-kpi-sub" id="astKpiDiskSub">Scanning storage…</span>
                        </div>
                    </div>

                    <div class="nx-ast-kpi">
                        <svg class="nx-ast-ring" viewBox="0 0 48 48" aria-hidden="true">
                            <circle class="nx-ast-ring-track" cx="24" cy="24" r="19"/>
                            <circle class="nx-ast-ring-fill nx-ast-ring-fill--violet" id="astRingCatalog" cx="24" cy="24" r="19" stroke-dasharray="119.38" stroke-dashoffset="119.38"/>
                        </svg>
                        <div class="nx-ast-kpi-body">
                            <span class="nx-ast-kpi-label">Unified Assets</span>
                            <span class="nx-ast-kpi-val" id="astKpiTotal">0</span>
                            <span class="nx-ast-kpi-sub" id="astKpiCatalogSub">0 B stored · 0 downloads</span>
                        </div>
                    </div>

                    <div class="nx-ast-kpi">
                        <svg class="nx-ast-ring" viewBox="0 0 48 48" aria-hidden="true">
                            <circle class="nx-ast-ring-track" cx="24" cy="24" r="19"/>
                            <circle class="nx-ast-ring-fill nx-ast-ring-fill--ok" id="astRingEnc" cx="24" cy="24" r="19" stroke-dasharray="119.38" stroke-dashoffset="119.38"/>
                        </svg>
                        <div class="nx-ast-kpi-body">
                            <span class="nx-ast-kpi-label">AES-256-GCM Encrypted</span>
                            <span class="nx-ast-kpi-val" id="astKpiEncPct">0%</span>
                            <span class="nx-ast-kpi-sub" id="astKpiEncSub">0 encrypted at rest</span>
                        </div>
                    </div>

                    <div class="nx-ast-kpi">
                        <svg class="nx-ast-ring" viewBox="0 0 48 48" aria-hidden="true">
                            <circle class="nx-ast-ring-track" cx="24" cy="24" r="19"/>
                            <circle class="nx-ast-ring-fill nx-ast-ring-fill--amber" id="astRingShares" cx="24" cy="24" r="19" stroke-dasharray="119.38" stroke-dashoffset="119.38"/>
                        </svg>
                        <div class="nx-ast-kpi-body">
                            <span class="nx-ast-kpi-label">Share Links</span>
                            <span class="nx-ast-kpi-val" id="astKpiShares">0</span>
                            <span class="nx-ast-kpi-sub" id="astKpiSharesSub">0 one-time · 0 burned</span>
                        </div>
                    </div>
                </section>

                <!-- Disk Integrity & Storage Root Strip -->
                <section class="nx-ast-disk-strip" aria-label="Storage root diagnostics">
                    <div class="nx-ast-disk-meta" id="astDiskStripMeta">
                        <span class="nx-ast-chip">Root: storage/app/private</span>
                        <span class="nx-ast-chip" id="astChipPerms">Mode: —</span>
                        <span class="nx-ast-chip" id="astChipVerified">Verified: 0</span>
                        <span class="nx-ast-chip nx-ast-chip--pm" id="astChipPm">Ticket Attachments: 0</span>
                        <span class="nx-ast-chip" id="astChipOrphans">Orphan Disk Files: 0</span>
                    </div>
                    <div class="nx-ast-disk-meta" id="astMimeStrip"></div>
                </section>

                <!-- Two-Column Workspace -->
                <div class="nx-ast-layout">
                    <!-- Vault Sidebar -->
                    <aside class="nx-ast-vault-rail" aria-label="Storage Vaults">
                        <div class="nx-ast-rail-head">
                            <h2 class="nx-ast-rail-title">Storage Vaults</h2>
                            <button type="button" id="astRefreshBtn" class="btn btn-secondary btn-sm">Refresh</button>
                        </div>
                        <div class="nx-ast-vault-list" id="astVaultList">
                            <div class="nx-ast-empty">Loading vaults…</div>
                        </div>
                    </aside>

                    <!-- Main Panel -->
                    <main class="nx-ast-main">
                        <div class="nx-ast-tabs">
                            <div class="nx-ast-tablist" role="tablist">
                                <button type="button" class="nx-ast-tab is-active" data-ast-tab="catalog" role="tab" aria-selected="true">
                                    <span>Asset Catalog</span>
                                    <span class="nx-ast-tab-count" id="astTabCountCatalog">0</span>
                                </button>
                                <button type="button" class="nx-ast-tab" data-ast-tab="external" role="tab" aria-selected="false">
                                    <span>External Storage</span>
                                    <span class="nx-ast-tab-count" id="astTabCountExt">0</span>
                                </button>
                                <button type="button" class="nx-ast-tab" data-ast-tab="logs" role="tab" aria-selected="false">
                                    <span>Deep Access Logs</span>
                                    <span class="nx-ast-tab-count" id="astTabCountLogs">0</span>
                                </button>
                            </div>
                        </div>

                        <!-- Catalog View -->
                        <section id="astPanelCatalog">
                            <div class="nx-ast-toolbar">
                                <input type="search" id="astSearch" class="nx-ast-input nx-ast-search" placeholder="Search filename, tag, ticket key (e.g. NEXUS-6)…">
                                <select id="astFilterSource" class="nx-ast-select" aria-label="Filter by source">
                                    <option value="">All Sources</option>
                                    <option value="upload">Direct Uploads</option>
                                    <option value="pm_attachment">Ticket Attachments</option>
                                    <option value="external_import">External Imports</option>
                                </select>
                                <select id="astFilterMime" class="nx-ast-select" aria-label="Filter by type">
                                    <option value="">All File Types</option>
                                    <option value="image">Images &amp; Screenshots</option>
                                    <option value="document">Documents (PDF)</option>
                                    <option value="text">Text / JSON / CSV</option>
                                    <option value="archive">Archives (ZIP/GZ)</option>
                                </select>
                                <select id="astFilterEnc" class="nx-ast-select" aria-label="Filter by encryption">
                                    <option value="">All Encryption</option>
                                    <option value="1">Encrypted Only</option>
                                    <option value="0">Standard Only</option>
                                </select>
                                <div class="nx-ast-view-toggle" role="group" aria-label="View layout">
                                    <button type="button" class="nx-ast-view-btn is-active" data-ast-view="grid">Grid</button>
                                    <button type="button" class="nx-ast-view-btn" data-ast-view="table">Table</button>
                                </div>
                            </div>

                            <div class="nx-ast-dropzone" id="astDropzone" tabindex="0" role="button" aria-label="Drop files here or click to upload">
                                <div>
                                    <span class="nx-ast-dropzone-text">Drop files here to upload directly into the active vault</span>
                                    <span class="nx-ast-dropzone-sub">Magic-byte verified · SVG sanitized · Optional AES-256-GCM encryption at rest · Max 25 MB</span>
                                </div>
                                <span class="btn btn-secondary btn-sm">Choose File</span>
                                <input type="file" id="astQuickFileInput" hidden multiple>
                            </div>

                            <div id="astUploadQueue" class="nx-ast-queue" aria-live="polite" hidden></div>

                            <div id="astCatalogGrid" class="nx-ast-grid"></div>
                            <div id="astCatalogTableWrap" class="nx-ast-table-wrap" hidden>
                                <table class="nx-ast-table">
                                    <thead>
                                        <tr>
                                            <th>Asset</th>
                                            <th>Source / Vault</th>
                                            <th>Size (Disk)</th>
                                            <th>Security</th>
                                            <th>Integrity</th>
                                            <th>Downloads</th>
                                            <th>Actions</th>
                                        </tr>
                                    </thead>
                                    <tbody id="astCatalogTableBody"></tbody>
                                </table>
                            </div>
                        </section>

                        <!-- External Storage Providers & Hybrid Vault Mounting -->
                        <section id="astPanelExternal" hidden>
                            <div class="nx-ast-toolbar">
                                <div class="nx-ast-list-sub">Connect AWS S3, Cloudflare R2, Backblaze B2, MinIO, Google Drive, Azure Blob, WebDAV / Nextcloud, or SFTP. Credentials are encrypted with AES-256-GCM at rest.</div>
                                <div class="nx-ast-action-bar">
                                    <button type="button" id="astReloadExtBtn" class="btn btn-secondary btn-sm">Refresh</button>
                                    <?php if ($isAdmin): ?>
                                        <button type="button" id="astAddExtInlineBtn" class="btn btn-primary btn-sm">+ Add Provider</button>
                                    <?php endif; ?>
                                </div>
                            </div>

                            <div id="astExtConnGrid" class="nx-ast-ext-grid">
                                <div class="nx-ast-empty">Loading external storage providers…</div>
                            </div>

                            <?php if ($isAdmin): ?>
                            <div class="nx-ast-section">
                                <h3 class="nx-ast-section-title">Hybrid Vault Mounting (Route Vault Uploads Directly to External Storage)</h3>
                                <div id="astVaultMountsList" class="nx-ast-list"></div>
                            </div>
                            <?php endif; ?>
                        </section>

                        <!-- Global Deep Access Logs View -->
                        <section id="astPanelLogs" hidden>
                            <div class="nx-ast-toolbar">
                                <select id="astLogEventFilter" class="nx-ast-select" aria-label="Filter by event">
                                    <option value="">All Audit Events</option>
                                    <option value="asset.uploaded">asset.uploaded</option>
                                    <option value="asset.viewed">asset.viewed</option>
                                    <option value="asset.downloaded">asset.downloaded</option>
                                    <option value="asset.previewed">asset.previewed</option>
                                    <option value="asset.encrypted">asset.encrypted</option>
                                    <option value="asset.integrity_verified">asset.integrity_verified</option>
                                    <option value="asset.integrity_failed">asset.integrity_failed</option>
                                    <option value="asset.shredded">asset.shredded</option>
                                    <option value="permission.granted">permission.granted</option>
                                    <option value="permission.revoked">permission.revoked</option>
                                    <option value="share.created">share.created</option>
                                    <option value="share.viewed">share.viewed</option>
                                    <option value="share.redeemed">share.redeemed</option>
                                    <option value="share.burned">share.burned</option>
                                    <option value="share.denied">share.denied</option>
                                    <option value="share.revoked">share.revoked</option>
                                    <option value="storage.connection_created">storage.connection_created</option>
                                    <option value="storage.connection_verified">storage.connection_verified</option>
                                    <option value="storage.remote_imported">storage.remote_imported</option>
                                    <option value="vault.storage_mounted">vault.storage_mounted</option>
                                    <option value="asset.mirrored">asset.mirrored</option>
                                </select>
                                <button type="button" id="astReloadLogsBtn" class="btn btn-secondary btn-sm">Refresh Logs</button>
                            </div>
                            <div class="nx-ast-table-wrap">
                                <table class="nx-ast-table">
                                    <thead>
                                        <tr>
                                            <th>Timestamp (UTC)</th>
                                            <th>Event</th>
                                            <th>Actor</th>
                                            <th>IP Address</th>
                                            <th>Status / Bytes</th>
                                            <th>Trace ID</th>
                                            <th>Details</th>
                                        </tr>
                                    </thead>
                                    <tbody id="astGlobalLogsBody"></tbody>
                                </table>
                            </div>
                        </section>
                    </main>
                </div>
            </div>
        </div>
    </div>

    <!-- Asset Inspector Slide-Over Drawer -->
    <div class="nx-ast-drawer-backdrop" id="astDrawerBackdrop" hidden>
        <aside class="nx-ast-drawer" role="dialog" aria-modal="true" aria-labelledby="astDrawerTitle">
            <div class="nx-ast-drawer-head">
                <div>
                    <h2 class="nx-ast-drawer-title" id="astDrawerTitle">Asset Inspector</h2>
                    <div id="astDrawerSub" class="nx-ast-list-sub"></div>
                </div>
                <button type="button" id="astDrawerCloseBtn" class="btn btn-secondary btn-sm">Close</button>
            </div>
            <div class="nx-ast-drawer-tabs" role="tablist">
                <button type="button" class="nx-ast-tab is-active" data-drawer-tab="overview">Overview &amp; Disk</button>
                <button type="button" class="nx-ast-tab" data-drawer-tab="permissions">Permissions</button>
                <button type="button" class="nx-ast-tab" data-drawer-tab="shares">Share Links</button>
                <button type="button" class="nx-ast-tab" data-drawer-tab="logs">Access Logs</button>
            </div>
            <div class="nx-ast-drawer-body" id="astDrawerBody"></div>
        </aside>
    </div>

    <!-- Upload Asset Modal -->
    <div class="nx-ast-modal-backdrop" id="astUploadModal" hidden>
        <div class="nx-ast-modal" role="dialog" aria-modal="true" aria-labelledby="astUploadModalTitle">
            <div class="nx-ast-modal-head">
                <h3 id="astUploadModalTitle">Upload Asset</h3>
                <button type="button" class="btn btn-secondary btn-sm" data-close-modal="astUploadModal">Close</button>
            </div>
            <form id="astUploadForm">
                <div class="nx-ast-modal-body">
                    <div class="nx-ast-form-row">
                        <label class="nx-ast-label" for="astUpFile">Select File (max 25 MB)</label>
                        <input type="file" id="astUpFile" class="nx-ast-input" required>
                    </div>
                    <div class="nx-ast-form-grid">
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astUpVault">Target Vault</label>
                            <select id="astUpVault" class="nx-ast-select"></select>
                        </div>
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astUpVisibility">Visibility</label>
                            <select id="astUpVisibility" class="nx-ast-select">
                                <option value="private">Private (Owner + Explicit ACLs)</option>
                                <option value="team">Team (Workspace Read/Download)</option>
                                <option value="restricted">Restricted (Strict ACLs)</option>
                            </select>
                        </div>
                    </div>
                    <div class="nx-ast-form-grid">
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astUpClassification">Classification</label>
                            <select id="astUpClassification" class="nx-ast-select">
                                <option value="internal">Internal</option>
                                <option value="confidential">Confidential</option>
                                <option value="restricted">Restricted</option>
                                <option value="public">Public</option>
                            </select>
                        </div>
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astUpTags">Tags (comma-separated)</label>
                            <input type="text" id="astUpTags" class="nx-ast-input" placeholder="e.g. screenshot, audit, q4">
                        </div>
                    </div>
                    <div class="nx-ast-form-row">
                        <div class="nx-ast-check-row">
                            <label><input type="checkbox" id="astUpEncrypt"> Encrypt at rest with AES-256-GCM (AEAD)</label>
                        </div>
                    </div>
                    <div class="nx-ast-form-row">
                        <label class="nx-ast-label" for="astUpNotes">Notes</label>
                        <textarea id="astUpNotes" class="nx-ast-textarea" placeholder="Optional context or retention notes…"></textarea>
                    </div>
                </div>
                <div class="nx-ast-modal-foot">
                    <button type="button" class="btn btn-secondary btn-sm" data-close-modal="astUploadModal">Cancel</button>
                    <button type="submit" class="btn btn-primary btn-sm" id="astUpSubmitBtn">Upload &amp; Verify</button>
                </div>
            </form>
        </div>
    </div>

    <!-- New Vault Modal (Admin Only) -->
    <?php if ($isAdmin): ?>
    <div class="nx-ast-modal-backdrop" id="astVaultModal" hidden>
        <div class="nx-ast-modal" role="dialog" aria-modal="true" aria-labelledby="astVaultModalTitle">
            <div class="nx-ast-modal-head">
                <h3 id="astVaultModalTitle">Create Storage Vault</h3>
                <button type="button" class="btn btn-secondary btn-sm" data-close-modal="astVaultModal">Close</button>
            </div>
            <form id="astVaultForm">
                <div class="nx-ast-modal-body">
                    <div class="nx-ast-form-row">
                        <label class="nx-ast-label" for="astVltName">Vault Name</label>
                        <input type="text" id="astVltName" class="nx-ast-input" required placeholder="e.g. Compliance Evidence">
                    </div>
                    <div class="nx-ast-form-grid">
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astVltVisibility">Default Visibility</label>
                            <select id="astVltVisibility" class="nx-ast-select">
                                <option value="private">Private</option>
                                <option value="team">Team</option>
                            </select>
                        </div>
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astVltQuotaMb">Quota (MB)</label>
                            <input type="number" id="astVltQuotaMb" class="nx-ast-input" value="1024" min="10" max="102400">
                        </div>
                    </div>
                    <div class="nx-ast-form-row">
                        <div class="nx-ast-check-row">
                            <label><input type="checkbox" id="astVltEncrypt" checked> Default AES-256-GCM encryption ON</label>
                        </div>
                    </div>
                    <div class="nx-ast-form-grid">
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astVltConn">Storage Backing (Optional External Mount)</label>
                            <select id="astVltConn" class="nx-ast-select">
                                <option value="">Local Private Disk (0700)</option>
                            </select>
                        </div>
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astVltPrefix">Remote Prefix / Folder</label>
                            <input type="text" id="astVltPrefix" class="nx-ast-input" placeholder="e.g. nexus/vaults">
                        </div>
                    </div>
                    <div class="nx-ast-form-row">
                        <label class="nx-ast-label" for="astVltDesc">Description</label>
                        <textarea id="astVltDesc" class="nx-ast-textarea" placeholder="Purpose of this vault…"></textarea>
                    </div>
                </div>
                <div class="nx-ast-modal-foot">
                    <button type="button" class="btn btn-secondary btn-sm" data-close-modal="astVaultModal">Cancel</button>
                    <button type="submit" class="btn btn-primary btn-sm">Create Vault</button>
                </div>
            </form>
        </div>
    </div>
    <?php endif; ?>

    <!-- Add External Storage Connection Modal (Admin Only) -->
    <?php if ($isAdmin): ?>
    <div class="nx-ast-modal-backdrop" id="astConnModal" hidden>
        <div class="nx-ast-modal-pair">
        <div class="nx-ast-modal nx-ast-modal--wide" role="dialog" aria-modal="true" aria-labelledby="astConnModalTitle">
            <div class="nx-ast-modal-head">
                <h3 id="astConnModalTitle">Add External Storage Provider</h3>
                <div class="nx-ast-modal-head-actions">
                    <button type="button" id="astConnHelpToggleBtn" class="btn btn-secondary btn-sm nx-ast-help-btn" aria-expanded="false" aria-controls="astConnHelpCard">? Setup Guide</button>
                    <button type="button" class="btn btn-secondary btn-sm" data-close-modal="astConnModal">Close</button>
                </div>
            </div>
            <form id="astConnForm">
                <div class="nx-ast-modal-body nx-ast-modal-body--scroll">
                    <div id="astConnEditNotice" class="nx-ast-help-callout nx-ast-help-callout--ok" hidden>
                        Editing existing connection — leave any secret/credential field blank to keep its saved AES-256-GCM encrypted value, or enter a new value to add/replace it.
                    </div>
                    <div class="nx-ast-form-grid">
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astConnName">Connection Label</label>
                            <input type="text" id="astConnName" class="nx-ast-input" required placeholder="e.g. AWS Production Bucket or Team Google Drive">
                        </div>
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astConnProvider">Storage Provider</label>
                            <select id="astConnProvider" class="nx-ast-select">
                                <option value="s3">AWS S3 &amp; S3-Compatible (R2, B2, MinIO, Wasabi, Spaces)</option>
                                <option value="gdrive">Google Drive (Service Account JSON / OAuth2)</option>
                                <option value="azure_blob">Azure Blob Storage (SharedKey / SAS Token)</option>
                                <option value="webdav">WebDAV / Nextcloud / OwnCloud</option>
                                <option value="sftp">SFTP / Remote SSH Server</option>
                            </select>
                        </div>
                    </div>

                    <!-- Dynamic Provider Fields -->
                    <div id="astConnFieldsS3">
                        <div class="nx-ast-form-grid">
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astS3Bucket">Bucket Name</label>
                                <input type="text" id="astS3Bucket" class="nx-ast-input" placeholder="my-nexus-assets">
                            </div>
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astS3Region">Region</label>
                                <input type="text" id="astS3Region" class="nx-ast-input" value="us-east-1" placeholder="us-east-1 or auto (R2)">
                            </div>
                        </div>
                        <div class="nx-ast-form-grid">
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astS3Endpoint">Custom Endpoint URL (blank = AWS S3)</label>
                                <input type="url" id="astS3Endpoint" class="nx-ast-input" placeholder="https://&lt;account&gt;.r2.cloudflarestorage.com">
                            </div>
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astS3Prefix">Base Key Prefix (optional)</label>
                                <input type="text" id="astS3Prefix" class="nx-ast-input" placeholder="dreambox-nexus">
                            </div>
                        </div>
                        <div class="nx-ast-form-grid">
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astS3AccessKey">Access Key ID</label>
                                <input type="text" id="astS3AccessKey" class="nx-ast-input" autocomplete="off">
                            </div>
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astS3SecretKey">Secret Access Key</label>
                                <input type="password" id="astS3SecretKey" class="nx-ast-input" autocomplete="new-password">
                            </div>
                        </div>
                        <div class="nx-ast-form-row">
                            <div class="nx-ast-check-row">
                                <label><input type="checkbox" id="astS3PathStyle"> Force Path-Style URLs (MinIO / R2 / B2)</label>
                                <label><input type="checkbox" id="astS3AllowPrivate"> Allow private/local IP endpoint (e.g. self-hosted MinIO)</label>
                            </div>
                        </div>
                    </div>

                    <div id="astConnFieldsGdrive" hidden>
                        <div class="nx-ast-form-grid">
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astGdFolder">Root Folder ID (optional, blank = My Drive)</label>
                                <input type="text" id="astGdFolder" class="nx-ast-input" placeholder="1AbCdEfGhIjKlMnOp...">
                            </div>
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astGdAuthMode">Authentication Method</label>
                                <select id="astGdAuthMode" class="nx-ast-select">
                                    <option value="service_account">Service Account JSON (Recommended)</option>
                                    <option value="oauth_refresh">OAuth2 Client + Refresh Token</option>
                                    <option value="access_token">Direct OAuth2 Access Token</option>
                                </select>
                            </div>
                        </div>
                        <div class="nx-ast-form-row" id="astGdSaRow">
                            <label class="nx-ast-label" for="astGdSaJson">Google Service Account JSON</label>
                            <textarea id="astGdSaJson" class="nx-ast-textarea nx-ast-mono" placeholder='{"type":"service_account","client_email":"...","private_key":"-----BEGIN PRIVATE KEY-----\n..."}'></textarea>
                        </div>
                        <div id="astGdOauthRow" hidden>
                            <div class="nx-ast-form-grid">
                                <div class="nx-ast-form-row">
                                    <label class="nx-ast-label" for="astGdClientId">OAuth Client ID</label>
                                    <input type="text" id="astGdClientId" class="nx-ast-input" autocomplete="off">
                                </div>
                                <div class="nx-ast-form-row">
                                    <label class="nx-ast-label" for="astGdClientSecret">OAuth Client Secret</label>
                                    <input type="password" id="astGdClientSecret" class="nx-ast-input" autocomplete="new-password">
                                </div>
                            </div>
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astGdRefreshToken">OAuth Refresh Token</label>
                                <input type="password" id="astGdRefreshToken" class="nx-ast-input" autocomplete="new-password">
                            </div>
                        </div>
                        <div class="nx-ast-form-row" id="astGdTokenRow" hidden>
                            <label class="nx-ast-label" for="astGdAccessToken">OAuth2 Bearer Access Token</label>
                            <input type="password" id="astGdAccessToken" class="nx-ast-input" autocomplete="new-password">
                        </div>
                    </div>

                    <div id="astConnFieldsAzure" hidden>
                        <div class="nx-ast-form-grid">
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astAzAccount">Storage Account Name</label>
                                <input type="text" id="astAzAccount" class="nx-ast-input" placeholder="mystorageaccount">
                            </div>
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astAzContainer">Blob Container Name</label>
                                <input type="text" id="astAzContainer" class="nx-ast-input" placeholder="nexus-assets">
                            </div>
                        </div>
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astAzKey">Shared Account Key (Base64) — OR leave blank if using SAS Token</label>
                            <input type="password" id="astAzKey" class="nx-ast-input" autocomplete="new-password">
                        </div>
                        <div class="nx-ast-form-row">
                            <label class="nx-ast-label" for="astAzSas">SAS Token (optional alternative to Shared Key)</label>
                            <input type="password" id="astAzSas" class="nx-ast-input" autocomplete="new-password" placeholder="sv=2020-10-02&amp;ss=b&amp;...">
                        </div>
                    </div>

                    <div id="astConnFieldsWebdav" hidden>
                        <div class="nx-ast-form-grid">
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astDavUrl">WebDAV / Nextcloud Base URL</label>
                                <input type="url" id="astDavUrl" class="nx-ast-input" placeholder="https://cloud.example.com/remote.php/dav/files/user">
                            </div>
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astDavRoot">Root Folder (optional)</label>
                                <input type="text" id="astDavRoot" class="nx-ast-input" placeholder="NexusAssets">
                            </div>
                        </div>
                        <div class="nx-ast-form-grid">
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astDavUser">Username</label>
                                <input type="text" id="astDavUser" class="nx-ast-input" autocomplete="off">
                            </div>
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astDavPass">App Password / Bearer Token</label>
                                <input type="password" id="astDavPass" class="nx-ast-input" autocomplete="new-password">
                            </div>
                        </div>
                        <div class="nx-ast-form-row">
                            <div class="nx-ast-check-row">
                                <label><input type="checkbox" id="astDavAllowPrivate"> Allow private/LAN Nextcloud endpoint</label>
                            </div>
                        </div>
                    </div>

                    <div id="astConnFieldsSftp" hidden>
                        <div class="nx-ast-form-grid">
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astSftpHost">Host &amp; Port</label>
                                <input type="text" id="astSftpHost" class="nx-ast-input" placeholder="sftp.example.com:22">
                            </div>
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astSftpRoot">Remote Base Path</label>
                                <input type="text" id="astSftpRoot" class="nx-ast-input" placeholder="/srv/nexus-assets">
                            </div>
                        </div>
                        <div class="nx-ast-form-grid">
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astSftpUser">SSH Username</label>
                                <input type="text" id="astSftpUser" class="nx-ast-input" autocomplete="off">
                            </div>
                            <div class="nx-ast-form-row">
                                <label class="nx-ast-label" for="astSftpPass">SSH Password</label>
                                <input type="password" id="astSftpPass" class="nx-ast-input" autocomplete="new-password">
                            </div>
                        </div>
                    </div>
                </div>
                <div class="nx-ast-modal-foot">
                    <button type="button" class="btn btn-secondary btn-sm" data-close-modal="astConnModal">Cancel</button>
                    <button type="submit" class="btn btn-primary btn-sm" id="astConnSubmitBtn">Save Encrypted Connection</button>
                </div>
            </form>
        </div>

        <!-- Side-by-Side Interactive Setup Guide Window -->
        <aside class="nx-ast-modal-help" id="astConnHelpCard" role="region" aria-labelledby="astConnHelpTitle" hidden>
            <div class="nx-ast-help-head">
                <h3 id="astConnHelpTitle">Setup Guide</h3>
                <button type="button" id="astConnHelpCloseBtn" class="btn btn-secondary btn-sm">Hide Guide</button>
            </div>
            <div class="nx-ast-help-body" id="astConnHelpBody"></div>
        </aside>
        </div>
    </div>
    <?php endif; ?>

    <!-- Remote External Storage Browser & Import Modal -->
    <div class="nx-ast-modal-backdrop" id="astBrowseModal" hidden>
        <div class="nx-ast-modal nx-ast-modal--wide" role="dialog" aria-modal="true" aria-labelledby="astBrowseModalTitle">
            <div class="nx-ast-modal-head">
                <h3 id="astBrowseModalTitle">Browse External Storage</h3>
                <button type="button" class="btn btn-secondary btn-sm" data-close-modal="astBrowseModal">Close</button>
            </div>
            <div class="nx-ast-modal-body nx-ast-modal-body--scroll">
                <div class="nx-ast-toolbar">
                    <input type="text" id="astBrowsePrefix" class="nx-ast-input nx-ast-search" placeholder="Prefix / Folder ID (leave blank for root)">
                    <button type="button" id="astBrowseGoBtn" class="btn btn-secondary btn-sm">List Files</button>
                </div>
                <div class="nx-ast-form-grid">
                    <div class="nx-ast-form-row">
                        <label class="nx-ast-label" for="astImportVault">Import Into Vault</label>
                        <select id="astImportVault" class="nx-ast-select"></select>
                    </div>
                    <div class="nx-ast-form-row">
                        <label class="nx-ast-label" for="astImportMode">Import Mode</label>
                        <select id="astImportMode" class="nx-ast-select">
                            <option value="copy">Copy into Nexus Vault (with Zero-Knowledge encryption option)</option>
                            <option value="mount">Mount Live Reference (stream directly from provider)</option>
                        </select>
                    </div>
                </div>
                <div id="astBrowseList" class="nx-ast-list">
                    <div class="nx-ast-empty">Select a connection to browse…</div>
                </div>
            </div>
        </div>
    </div>

    <script src="<?= $escBase ?>/js/assets.js?v=<?= $jsVer ?>" nonce="<?= htmlspecialchars($astNonce, ENT_QUOTES, 'UTF-8') ?>" defer></script>
</body>
</html>
