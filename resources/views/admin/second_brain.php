<?php
declare(strict_types=1);

use Nexus\Security\Headers;
use Nexus\View\View;

$appBase = (string)($appBase ?? \Nexus\Core\Request::getAppBase());
$canManage = !empty($canManage);
$configured = !empty($configured);
$endpointHost = (string)($endpointHost ?? '');
$overview = is_array($overview ?? null) ? $overview : [];
$stats = is_array($overview['stats'] ?? null) ? $overview['stats'] : null;
$health = is_array($overview['health'] ?? null) ? $overview['health'] : null;
$counts = is_array($stats['counts'] ?? null) ? $stats['counts'] : [];
$recentAudit = is_array($overview['recent_audit'] ?? null) ? $overview['recent_audit'] : [];
$statsLatencyMs = $overview['stats_latency_ms'] ?? null;
$upstreamError = (string)($overview['error'] ?? '');

$nonceAttr = View::escape((string)($nonce ?? Headers::getNonce()));
$baseEsc = View::escape($appBase);
$csrfTokenStr = (string)($csrfToken ?? '');
$sbCssFile = dirname(__DIR__, 3) . '/css/second-brain-admin.css';
$sbJsFile = dirname(__DIR__, 3) . '/js/second-brain-admin.js';
$sbCssVer = is_file($sbCssFile) ? (string)filemtime($sbCssFile) : (string)time();
$sbJsVer = is_file($sbJsFile) ? (string)filemtime($sbJsFile) : (string)time();

$formatBytes = static function (int|float $bytes): string {
    if ($bytes < 1024) {
        return (int)$bytes . ' B';
    }
    if ($bytes < 1024 * 1024) {
        return number_format($bytes / 1024, 1) . ' KB';
    }
    return number_format($bytes / (1024 * 1024), 2) . ' MB';
};

$docsTotal = (int)($counts['docs'] ?? 0);
$hasVec = !empty($stats['has_sqlite_vec']);
$vecCount = $hasVec ? (int)($counts['vec_docs'] ?? 0) : (int)($counts['doc_embeddings'] ?? 0);
$vecPct = $docsTotal > 0 ? (int)round(($vecCount / $docsTotal) * 100) : ($stats !== null ? 100 : 0);
$searchMode = (string)($stats['search_mode'] ?? 'fts5');
$isOnline = $stats !== null;

$statusLabel = !$configured ? 'NOT CONFIGURED' : ($isOnline ? strtoupper($searchMode) . ' ONLINE' : 'UNREACHABLE');
$statusClass = !$configured ? 'badge-warning' : ($isOnline ? 'badge-active' : 'badge-suspended');

$clientCfgJson = json_encode([
    'appBase' => $appBase,
    'csrfToken' => $csrfTokenStr,
    'canManage' => $canManage,
    'configured' => $configured,
], JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // Second Brain Database Monitor</title>
    <link rel="icon" type="image/x-icon" href="<?= $baseEsc ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= $baseEsc ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= $baseEsc ?>/brand/favicon-16x16.png">
    <link rel="stylesheet" href="<?= $baseEsc ?>/css/theme.css">
    <link rel="stylesheet" href="<?= $baseEsc ?>/css/second-brain-admin.css?v=<?= View::escape($sbCssVer) ?>">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php
            $wsSubmenu = [
                'parent' => '/admin/second-brain',
                'heading' => 'Monitor Views',
                'items' => [
                    ['label' => 'Overview & Audit', 'class' => 'sb-tab', 'active' => true, 'attrs' => ['data-sb-tab' => 'overview', 'role' => 'tab']],
                    ['label' => 'Documents', 'class' => 'sb-tab', 'attrs' => ['data-sb-tab' => 'docs', 'role' => 'tab']],
                    ['label' => 'KV State', 'class' => 'sb-tab', 'attrs' => ['data-sb-tab' => 'state', 'role' => 'tab']],
                    ['label' => 'Hybrid Search', 'class' => 'sb-tab', 'attrs' => ['data-sb-tab' => 'search', 'role' => 'tab']],
                ],
            ];
            include dirname(__DIR__) . '/partials/workspace_nav.php';
        ?>
        <div class="nx-admin-main">
            <div class="container">
                <header class="admin-header">
                    <div class="brand-area">
                        <span class="brand-badge">VECTOR DB</span>
                        <div>
                            <h1 class="h4 mb-1">Second Brain Database Monitor</h1>
                            <span class="small text-muted">
                                SQLite WAL + FTS5 + sqlite-vec // Remote MCP Telemetry, Knowledge Browser &amp; Hybrid Search
                            </span>
                        </div>
                    </div>

                    <div class="sb-header-actions">
                        <span id="sbStatusBadge" class="badge <?= $statusClass ?>"><?= View::escape($statusLabel) ?></span>
                        <label class="sb-auto-toggle">
                            <input type="checkbox" id="sbAutoRefresh">
                            <span>Auto 30s</span>
                        </label>
                        <button type="button" id="sbRefreshBtn" class="btn btn-primary btn-sm">Refresh</button>
                    </div>
                </header>

                <?php if (!$configured): ?>
                    <div class="sb-banner-warning" role="alert">
                        <strong>Second Brain integration not configured.</strong>
                        Set <code>SECOND_BRAIN_BASE_URL</code> and <code>SECOND_BRAIN_API_KEY</code> in your local <code>.env</code> file to enable live database monitoring and management.
                    </div>
                <?php elseif ($upstreamError !== ''): ?>
                    <div class="sb-banner-warning" role="alert">
                        <strong>Connection warning:</strong> <?= View::escape($upstreamError) ?>
                    </div>
                <?php endif; ?>

                <section class="sb-telemetry-strip" aria-label="Second Brain Database Telemetry">
                    <div class="sb-telemetry-item">
                        <span class="sb-telemetry-label">Endpoint</span>
                        <strong class="sb-telemetry-val sb-mono"><?= View::escape($endpointHost !== '' ? $endpointHost : 'Not set') ?></strong>
                    </div>
                    <div class="sb-telemetry-item">
                        <span class="sb-telemetry-label">API Latency</span>
                        <strong class="sb-telemetry-val sb-mono" id="sbStatLatency"><?= $statsLatencyMs !== null ? View::escape((string)$statsLatencyMs . ' ms') : '—' ?></strong>
                    </div>
                    <div class="sb-telemetry-item">
                        <span class="sb-telemetry-label">SQLite Engine</span>
                        <strong class="sb-telemetry-val" id="sbStatSqlite"><?= $stats !== null ? View::escape('SQLite ' . (string)($stats['sqlite_version'] ?? '?') . ' (' . strtoupper((string)($stats['journal_mode'] ?? '?')) . ')') : '—' ?></strong>
                    </div>
                    <div class="sb-telemetry-item">
                        <span class="sb-telemetry-label">DB File Size</span>
                        <strong class="sb-telemetry-val sb-mono" id="sbStatDbSize"><?= $stats !== null ? View::escape($formatBytes((int)($stats['db_size_bytes'] ?? 0))) : '—' ?></strong>
                    </div>
                    <div class="sb-telemetry-item">
                        <span class="sb-telemetry-label">WAL Size</span>
                        <strong class="sb-telemetry-val sb-mono" id="sbStatWalSize"><?= $stats !== null ? View::escape($formatBytes((int)($stats['wal_size_bytes'] ?? 0))) : '—' ?></strong>
                    </div>
                    <div class="sb-telemetry-item">
                        <span class="sb-telemetry-label">Embeddings</span>
                        <strong class="sb-telemetry-val" id="sbStatEmbed"><?= $stats !== null ? View::escape((string)($stats['embed_provider'] ?? 'none') . ($hasVec ? ' + sqlite-vec' : '')) : '—' ?></strong>
                    </div>
                    <div class="sb-telemetry-item">
                        <span class="sb-telemetry-label">Search Mode</span>
                        <strong class="sb-telemetry-val" id="sbStatMode"><?= $stats !== null ? View::escape(strtoupper($searchMode)) : '—' ?></strong>
                    </div>
                </section>

                <div class="scorecard-grid">
                    <div class="score-card">
                        <div class="score-label">Indexed Documents</div>
                        <div class="score-value" id="sbCardDocs"><?= $docsTotal ?></div>
                    </div>
                    <div class="score-card">
                        <div class="score-label">Vector Coverage</div>
                        <div class="score-value" id="sbCardVec"><?= $vecCount ?> / <?= $docsTotal ?> (<?= $vecPct ?>%)</div>
                    </div>
                    <div class="score-card">
                        <div class="score-label">KV State Keys</div>
                        <div class="score-value" id="sbCardState"><?= (int)($counts['kv_state'] ?? 0) ?></div>
                    </div>
                    <div class="score-card">
                        <div class="score-label">OAuth Clients / Active Tokens</div>
                        <div class="score-value" id="sbCardOAuth"><?= (int)($counts['oauth_clients'] ?? 0) ?> / <?= (int)($counts['oauth_access_tokens'] ?? 0) ?></div>
                    </div>
                </div>

                <!-- Overview Tab -->
                <section id="sbPanel-overview" class="sb-panel is-active" role="tabpanel">
                    <div class="sb-grid-2">
                        <div class="sb-card">
                            <h2>Engine &amp; Index Details</h2>
                            <dl class="sb-kv-list">
                                <dt>Health Check</dt>
                                <dd id="sbDetailHealth"><?= is_array($health) && !empty($health['ok']) ? View::escape('OK (' . ($health['latency_ms'] ?? '?') . ' ms)') : '—' ?></dd>
                                <dt>Vector Dimensions</dt>
                                <dd id="sbDetailVecDim"><?= !empty($stats['vec_dim']) ? View::escape((string)$stats['vec_dim'] . ' dims') : '—' ?></dd>
                                <dt>SHM Size</dt>
                                <dd id="sbDetailShmSize" class="sb-mono"><?= $stats !== null ? View::escape($formatBytes((int)($stats['shm_size_bytes'] ?? 0))) : '—' ?></dd>
                                <dt>Refresh Tokens</dt>
                                <dd id="sbDetailRefreshTokens"><?= (int)($counts['oauth_refresh_tokens'] ?? 0) ?></dd>
                                <dt>Pending Approvals</dt>
                                <dd id="sbDetailPendingAuth"><?= (int)($counts['oauth_pending'] ?? 0) ?></dd>
                                <dt>Latest Doc Update</dt>
                                <dd id="sbDetailLatestDoc" class="sb-mono"><?= View::escape((string)($stats['latest_doc_updated_at'] ?? '—')) ?></dd>
                                <dt>Latest State Update</dt>
                                <dd id="sbDetailLatestState" class="sb-mono"><?= View::escape((string)($stats['latest_state_updated_at'] ?? '—')) ?></dd>
                                <dt>Server Time (UTC)</dt>
                                <dd id="sbDetailServerTime" class="sb-mono"><?= View::escape((string)($stats['server_time_utc'] ?? '—')) ?></dd>
                            </dl>
                        </div>

                        <div class="sb-card">
                            <h2>Access &amp; Compliance</h2>
                            <dl class="sb-kv-list">
                                <dt>Your Role Access</dt>
                                <dd><?= $canManage ? 'Read &amp; Write (second_brain.manage)' : 'Read-Only (second_brain.view)' ?></dd>
                                <dt>Outbound Transport</dt>
                                <dd>Nexus HttpClient (TLS 1.2+, SSRF-blocked)</dd>
                                <dt>Credential Isolation</dt>
                                <dd>Bearer key kept strictly server-side in .env</dd>
                                <dt>Audit Policy</dt>
                                <dd>SHA-256 hash chain (metadata only; no raw bodies/values)</dd>
                            </dl>
                        </div>
                    </div>

                    <div class="sb-card" style="margin-top: 1rem;">
                        <h2>Recent Second Brain Admin Audit Events</h2>
                        <div class="sb-table-wrap">
                            <table class="sb-table">
                                <thead>
                                    <tr>
                                        <th>Timestamp (UTC)</th>
                                        <th>Action</th>
                                        <th>Resource ID</th>
                                        <th>Actor</th>
                                    </tr>
                                </thead>
                                <tbody id="sbAuditBody">
                                    <?php if ($recentAudit === []): ?>
                                        <tr><td colspan="4" class="sb-empty">No Second Brain admin mutations logged yet.</td></tr>
                                    <?php else: ?>
                                        <?php foreach ($recentAudit as $entry): ?>
                                            <tr>
                                                <td class="sb-mono"><?= View::escape((string)($entry['created_at'] ?? '')) ?></td>
                                                <td><?= View::escape((string)($entry['action'] ?? '')) ?></td>
                                                <td class="sb-mono"><?= View::escape((string)($entry['resource_id'] ?? '—')) ?></td>
                                                <td class="sb-mono"><?= View::escape((string)($entry['user_id'] ?? '—')) ?></td>
                                            </tr>
                                        <?php endforeach; ?>
                                    <?php endif; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </section>

                <!-- Documents Tab -->
                <section id="sbPanel-docs" class="sb-panel" role="tabpanel">
                    <div class="sb-toolbar">
                        <div class="sb-toolbar-left">
                            <input type="search" id="sbDocFilter" class="sb-input sb-input-grow" placeholder="Filter docs by title, body, or tag..." aria-label="Filter documents">
                            <button type="button" id="sbDocSearchBtn" class="btn btn-secondary btn-sm">Filter</button>
                            <span class="small text-muted" id="sbDocsCountLabel"></span>
                        </div>
                        <?php if ($canManage): ?>
                            <button type="button" id="sbNewDocBtn" class="btn btn-primary btn-sm">+ New Document</button>
                        <?php endif; ?>
                    </div>
                    <div class="sb-table-wrap">
                        <table class="sb-table">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Title &amp; Snippet</th>
                                    <th>Tags</th>
                                    <th>Index</th>
                                    <th>Size</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody id="sbDocsBody">
                                <tr><td colspan="6" class="sb-empty">Open this tab to load documents from Second Brain.</td></tr>
                            </tbody>
                        </table>
                    </div>
                </section>

                <!-- KV State Tab -->
                <section id="sbPanel-state" class="sb-panel" role="tabpanel">
                    <div class="sb-toolbar">
                        <div class="sb-toolbar-left">
                            <input type="search" id="sbStateFilter" class="sb-input sb-input-grow" placeholder="Filter by key prefix (e.g. codebase:)..." aria-label="Filter state keys by prefix">
                            <button type="button" id="sbStateSearchBtn" class="btn btn-secondary btn-sm">Filter</button>
                            <span class="small text-muted" id="sbStateCountLabel"></span>
                        </div>
                        <?php if ($canManage): ?>
                            <button type="button" id="sbNewStateBtn" class="btn btn-primary btn-sm">+ New State Key</button>
                        <?php endif; ?>
                    </div>
                    <div class="sb-table-wrap">
                        <table class="sb-table">
                            <thead>
                                <tr>
                                    <th>Key</th>
                                    <th>Value Preview</th>
                                    <th>Tags</th>
                                    <th>Size</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody id="sbStateBody">
                                <tr><td colspan="5" class="sb-empty">Open this tab to load KV state entries from Second Brain.</td></tr>
                            </tbody>
                        </table>
                    </div>
                </section>

                <!-- Hybrid Search Tab -->
                <section id="sbPanel-search" class="sb-panel" role="tabpanel">
                    <form id="sbSearchForm" class="sb-toolbar">
                        <div class="sb-toolbar-left">
                            <input type="search" id="sbSearchQuery" class="sb-input sb-input-grow" placeholder="Test hybrid FTS5 + sqlite-vec query..." aria-label="Hybrid search query">
                            <select id="sbSearchLimit" class="sb-select" aria-label="Result limit">
                                <option value="5">Top 5</option>
                                <option value="8" selected>Top 8</option>
                                <option value="15">Top 15</option>
                                <option value="25">Top 25</option>
                            </select>
                            <button type="submit" class="btn btn-primary btn-sm">Search</button>
                        </div>
                    </form>
                    <div id="sbSearchMeta" class="small text-muted"></div>
                    <div id="sbSearchResults" class="sb-search-results">
                        <div class="sb-empty">Enter a query above to test live hybrid search ranking and latency.</div>
                    </div>
                </section>
            </div>
        </div>
    </div>

    <!-- Document Modal -->
    <div id="sbDocModal" class="sb-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="sbDocModalHeading">
        <div class="sb-modal">
            <div class="sb-modal-head">
                <h2 id="sbDocModalHeading">Document</h2>
                <button type="button" class="btn btn-secondary btn-sm" data-sb-close="sbDocModal" aria-label="Close document modal">Close</button>
            </div>
            <div id="sbDocMeta" class="small text-muted" style="margin-bottom: 0.75rem;"></div>
            <form id="sbDocForm">
                <div class="sb-field">
                    <label for="sbDocTitle">Title (exact unique key)</label>
                    <input type="text" id="sbDocTitle" class="sb-input" required>
                </div>
                <div class="sb-field">
                    <label for="sbDocTags">Tags (comma-separated)</label>
                    <input type="text" id="sbDocTags" class="sb-input" placeholder="codebase, nexus, architecture">
                </div>
                <div class="sb-field">
                    <label for="sbDocBody">Body</label>
                    <textarea id="sbDocBody" class="sb-textarea" required></textarea>
                </div>
                <?php if ($canManage): ?>
                    <label class="sb-checkbox-row">
                        <input type="checkbox" id="sbDocOverwrite">
                        <span>Overwrite if exact title already exists</span>
                    </label>
                <?php endif; ?>
                <div class="sb-modal-foot">
                    <button type="button" class="btn btn-secondary btn-sm" data-sb-close="sbDocModal">Cancel</button>
                    <?php if ($canManage): ?>
                        <button type="submit" id="sbDocSaveBtn" class="btn btn-primary btn-sm">Save Document</button>
                    <?php endif; ?>
                </div>
            </form>
        </div>
    </div>

    <!-- State Modal -->
    <div id="sbStateModal" class="sb-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="sbStateModalHeading">
        <div class="sb-modal">
            <div class="sb-modal-head">
                <h2 id="sbStateModalHeading">KV State Key</h2>
                <button type="button" class="btn btn-secondary btn-sm" data-sb-close="sbStateModal" aria-label="Close state modal">Close</button>
            </div>
            <div id="sbStateMeta" class="small text-muted" style="margin-bottom: 0.75rem;"></div>
            <form id="sbStateForm">
                <div class="sb-field">
                    <label for="sbStateKey">Key (snake_case or namespace:name)</label>
                    <input type="text" id="sbStateKey" class="sb-input sb-mono" required>
                </div>
                <div class="sb-field">
                    <label for="sbStateTags">Tags (comma-separated)</label>
                    <input type="text" id="sbStateTags" class="sb-input" placeholder="workspace, status">
                </div>
                <div class="sb-field">
                    <label for="sbStateValue">Value</label>
                    <textarea id="sbStateValue" class="sb-textarea"></textarea>
                </div>
                <div class="sb-modal-foot">
                    <button type="button" class="btn btn-secondary btn-sm" data-sb-close="sbStateModal">Cancel</button>
                    <?php if ($canManage): ?>
                        <button type="submit" id="sbStateSaveBtn" class="btn btn-primary btn-sm">Save State</button>
                    <?php endif; ?>
                </div>
            </form>
        </div>
    </div>

    <div id="sbToast" class="sb-toast" role="status" aria-live="polite"></div>

    <script type="application/json" id="nxBrainConfig" nonce="<?= $nonceAttr ?>"><?= $clientCfgJson ?></script>
    <script src="<?= $baseEsc ?>/js/second-brain-admin.js?v=<?= View::escape($sbJsVer) ?>" defer nonce="<?= $nonceAttr ?>"></script>
</body>
</html>
