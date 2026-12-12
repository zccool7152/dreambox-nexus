<?php
declare(strict_types=1);

$appBase = $appBase ?? \Nexus\Core\Request::getAppBase();
$inquiries = $inquiries ?? [];
$counts = $counts ?? ['total' => 0, 'new' => 0, 'reviewed' => 0, 'archived' => 0];
$activeFilter = $activeFilter ?? 'all';
$nonceAttr = htmlspecialchars((string)($nonce ?? \Nexus\Security\Headers::getNonce()), ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // Executive Briefing Vault Console</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/favicon-16x16.png">
    <link rel="apple-touch-icon" sizes="180x180" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/apple-touch-icon.png">
    <link rel="manifest" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/brand/site.webmanifest">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/css/theme.css">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php include dirname(__DIR__) . '/partials/workspace_nav.php'; ?>
        <div class="nx-admin-main">
            <div class="container">
                <header class="admin-header">
                    <div class="brand-area">
                        <span class="brand-badge">AEAD VAULT</span>
                        <div>
                            <h1 class="h4 mb-1">Zero-Trust Executive Briefing Vault</h1>
                            <span class="small text-muted">
                                AES-256-GCM Decrypted Conversion Leads // Per-Record AAD Integrity &amp; SHA-256 Merkle Audit Verification
                            </span>
                        </div>
                    </div>

                    <div class="srv-sec-header-actions">
                        <span class="badge badge-success">HKDF-SHA256 ISOLATED</span>
                        <a href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/inquiries/?format=json" class="btn btn-secondary btn-sm" download="nexus-executive-inquiries.json">
                            Export JSON
                        </a>
                    </div>
                </header>

        <?php if (!empty($error)): ?>
            <div class="alert alert-danger mb-3"><?= htmlspecialchars((string)$error, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>
        <?php if (!empty($success)): ?>
            <div class="alert alert-success mb-3"><?= htmlspecialchars((string)$success, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>

        <!-- 4 Conversion & Triage Scorecards -->
        <div class="scorecard-grid mb-3">
            <div class="score-card">
                <div class="score-label">Total Briefings</div>
                <div class="score-value text-cyan"><?= (int)($counts['total'] ?? 0) ?></div>
                <div class="score-sub">AES-256-GCM sealed leads</div>
            </div>
            <div class="score-card">
                <div class="score-label">New / Actionable</div>
                <div class="score-value text-success"><?= (int)($counts['new'] ?? 0) ?></div>
                <div class="score-sub">Awaiting architect response</div>
            </div>
            <div class="score-card">
                <div class="score-label">Reviewed</div>
                <div class="score-value text-purple"><?= (int)($counts['reviewed'] ?? 0) ?></div>
                <div class="score-sub">Active engagement pipeline</div>
            </div>
            <div class="score-card">
                <div class="score-label">Archived</div>
                <div class="score-value text-muted"><?= (int)($counts['archived'] ?? 0) ?></div>
                <div class="score-sub">Retained under GDPR Art. 7</div>
            </div>
        </div>

        <!-- Status Filter Pills & Instant Search -->
        <div class="srv-sec-filter-bar">
            <div class="srv-sec-status-pills">
                <a href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/inquiries/?status=all" class="srv-sec-pill<?= $activeFilter === 'all' ? ' active' : '' ?>">
                    All (<?= (int)($counts['total'] ?? 0) ?>)
                </a>
                <a href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/inquiries/?status=new" class="srv-sec-pill<?= $activeFilter === 'new' ? ' active' : '' ?>">
                    New (<?= (int)($counts['new'] ?? 0) ?>)
                </a>
                <a href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/inquiries/?status=reviewed" class="srv-sec-pill<?= $activeFilter === 'reviewed' ? ' active' : '' ?>">
                    Reviewed (<?= (int)($counts['reviewed'] ?? 0) ?>)
                </a>
                <a href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/inquiries/?status=archived" class="srv-sec-pill<?= $activeFilter === 'archived' ? ' active' : '' ?>">
                    Archived (<?= (int)($counts['archived'] ?? 0) ?>)
                </a>
            </div>
            <div class="srv-sec-search-wrap">
                <input type="search" id="nxInqSearchInput" class="form-control" placeholder="Filter by reference, sender, track, or keyword...">
            </div>
        </div>

        <?php if (empty($inquiries)): ?>
            <div class="table-card p-4 text-center">
                <h3 class="h5 mb-1">No Executive Briefings in This View</h3>
                <p class="text-muted small mb-0">Encrypted inquiries submitted through the public Application Gateway will appear here automatically.</p>
            </div>
        <?php else: ?>
            <div class="nx-inq-list" id="nxInquiryList">
                <?php foreach ($inquiries as $inq): ?>
                    <?php
                        $inqStatus = (string)($inq['status'] ?? 'new');
                        $statusBadge = match ($inqStatus) {
                            'new' => 'badge-success',
                            'reviewed' => 'badge-info',
                            default => 'badge-secondary',
                        };
                        $isIntact = !empty($inq['integrity_verified']);
                    ?>
                    <article class="nx-inq-card" data-inq-card>
                        <div class="nx-inq-card-top">
                            <div class="nx-inq-identity">
                                <div class="nx-inq-title-row">
                                    <code class="nx-inq-ref"><?= htmlspecialchars((string)$inq['reference_code'], ENT_QUOTES, 'UTF-8') ?></code>
                                    <span class="badge <?= $statusBadge ?>"><?= htmlspecialchars(strtoupper($inqStatus), ENT_QUOTES, 'UTF-8') ?></span>
                                    <span class="badge badge-primary"><?= htmlspecialchars((string)$inq['track_label'], ENT_QUOTES, 'UTF-8') ?></span>
                                    <?php if ($isIntact): ?>
                                        <span class="badge badge-success">AEAD TAG VERIFIED</span>
                                    <?php else: ?>
                                        <span class="badge badge-danger">AEAD TAMPER ALERT</span>
                                    <?php endif; ?>
                                </div>
                                <div class="nx-inq-sender-row">
                                    <strong><?= htmlspecialchars((string)$inq['name'], ENT_QUOTES, 'UTF-8') ?></strong>
                                    <span>&bull;</span>
                                    <a href="mailto:<?= htmlspecialchars((string)$inq['email'], ENT_QUOTES, 'UTF-8') ?>" class="text-primary">
                                        <?= htmlspecialchars((string)$inq['email'], ENT_QUOTES, 'UTF-8') ?>
                                    </a>
                                    <?php if (!empty($inq['organization'])): ?>
                                        <span>&bull;</span>
                                        <span class="text-muted"><?= htmlspecialchars((string)$inq['organization'], ENT_QUOTES, 'UTF-8') ?></span>
                                    <?php endif; ?>
                                </div>
                            </div>
                            <div class="nx-inq-time">
                                <span class="small text-muted"><?= htmlspecialchars((string)$inq['created_at'], ENT_QUOTES, 'UTF-8') ?> UTC</span>
                            </div>
                        </div>

                        <div class="nx-inq-message"><?= nl2br(htmlspecialchars((string)$inq['message'], ENT_QUOTES, 'UTF-8')) ?></div>

                        <div class="nx-inq-card-foot">
                            <div class="nx-inq-crypto-meta">
                                <span class="small text-muted">Scan: <strong><?= htmlspecialchars(strtoupper((string)$inq['scan_status']), ENT_QUOTES, 'UTF-8') ?></strong></span>
                                <span class="small text-muted">Audit SHA-256: <code><?= htmlspecialchars(substr((string)$inq['audit_hash'], 0, 18), ENT_QUOTES, 'UTF-8') ?>&hellip;</code></span>
                            </div>

                            <div class="nx-inq-actions">
                                <?php if ($inqStatus !== 'reviewed'): ?>
                                    <form method="POST" action="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/inquiries/" class="d-inline">
                                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars((string)($csrfToken ?? ''), ENT_QUOTES, 'UTF-8') ?>">
                                        <input type="hidden" name="inquiry_id" value="<?= htmlspecialchars((string)$inq['id'], ENT_QUOTES, 'UTF-8') ?>">
                                        <input type="hidden" name="status" value="reviewed">
                                        <button type="submit" class="btn btn-primary btn-sm">Mark Reviewed</button>
                                    </form>
                                <?php endif; ?>
                                <?php if ($inqStatus !== 'archived'): ?>
                                    <form method="POST" action="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/inquiries/" class="d-inline">
                                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars((string)($csrfToken ?? ''), ENT_QUOTES, 'UTF-8') ?>">
                                        <input type="hidden" name="inquiry_id" value="<?= htmlspecialchars((string)$inq['id'], ENT_QUOTES, 'UTF-8') ?>">
                                        <input type="hidden" name="status" value="archived">
                                        <button type="submit" class="btn btn-secondary btn-sm">Archive</button>
                                    </form>
                                <?php else: ?>
                                    <form method="POST" action="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/admin/inquiries/" class="d-inline">
                                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars((string)($csrfToken ?? ''), ENT_QUOTES, 'UTF-8') ?>">
                                        <input type="hidden" name="inquiry_id" value="<?= htmlspecialchars((string)$inq['id'], ENT_QUOTES, 'UTF-8') ?>">
                                        <input type="hidden" name="status" value="new">
                                        <button type="submit" class="btn btn-secondary btn-sm">Reopen</button>
                                    </form>
                                <?php endif; ?>
                            </div>
                        </div>
                    </article>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>
            </div>
        </div>
    </div>

    <script nonce="<?= $nonceAttr ?>">
    (function () {
        var searchInput = document.getElementById('nxInqSearchInput');
        if (!searchInput) return;
        var cards = document.querySelectorAll('[data-inq-card]');
        searchInput.addEventListener('input', function () {
            var q = (searchInput.value || '').toLowerCase().trim();
            cards.forEach(function (card) {
                var match = !q || (card.textContent || '').toLowerCase().indexOf(q) !== -1;
                card.classList.toggle('is-hidden', !match);
            });
        });
    })();
    </script>
</body>
</html>
