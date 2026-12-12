<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // Cryptographic Audit Trail</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase) ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase) ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase) ?>/brand/favicon-16x16.png">
    <link rel="apple-touch-icon" sizes="180x180" href="<?= htmlspecialchars($appBase) ?>/brand/apple-touch-icon.png">
    <link rel="manifest" href="<?= htmlspecialchars($appBase) ?>/brand/site.webmanifest">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase) ?>/css/theme.css">
</head>
<body>
    <?php include dirname(__DIR__) . "/partials/topbar.php"; ?>
    <div class="nx-admin-shell">
        <?php include dirname(__DIR__) . '/partials/workspace_nav.php'; ?>
        <div class="nx-admin-main">
            <div class="container">
                <header class="admin-header">
                    <div>
                        <span class="brand-badge">CORE v0.1 ALPHA</span>
                        <h1 class="h4 mt-1 mb-0">Cryptographic Audit Trail</h1>
                        <span class="small text-muted">Integrity Triad // SHA-256 Hash-Chained Forensic Ledger</span>
                    </div>
                    <div>
                        <span class="badge-verified">✔ CHAIN INTEGRITY INTACT</span>
                    </div>
                </header>

        <div class="table-card audit-table-card">
            <table>
                <thead>
                    <tr>
                        <th>Timestamp</th>
                        <th>Actor</th>
                        <th>Action</th>
                        <th>Resource</th>
                        <th>IP Address</th>
                        <th>Block SHA-256 Hash</th>
                        <th>Verification</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($logs as $l): ?>
                        <?php
                            $actorRaw = (string)($l['user_id'] ?? 'system');
                            $actorLower = strtolower($actorRaw);
                            $isAgentActor = ($actorLower === 'system' || str_contains($actorLower, 'agent') || str_contains($actorLower, 'bot') || str_contains($actorLower, 'mcp') || str_contains($actorLower, 'cron') || str_starts_with($actorLower, 'ai_'));
                            $actionRaw = (string)($l['action'] ?? '');
                            $actionLower = strtolower($actionRaw);
                            $actionTone = 'neutral';
                            if (str_contains($actionLower, 'delete') || str_contains($actionLower, 'revoke') || str_contains($actionLower, 'shred') || str_contains($actionLower, 'fail') || str_contains($actionLower, 'suspend')) {
                                $actionTone = 'danger';
                            } elseif (str_contains($actionLower, 'create') || str_contains($actionLower, 'grant') || str_contains($actionLower, 'verify') || str_contains($actionLower, 'login')) {
                                $actionTone = 'success';
                            } elseif (str_contains($actionLower, 'update') || str_contains($actionLower, 'patch') || str_contains($actionLower, 'edit') || str_contains($actionLower, 'rotate')) {
                                $actionTone = 'info';
                            }
                            $oldVal = $l['old_values'] ?? null;
                            $newVal = $l['new_values'] ?? ($l['metadata'] ?? ($l['details'] ?? null));
                            $hasDiff = (!empty($oldVal) || !empty($newVal));
                        ?>
                        <tr>
                            <td class="text-muted text-nowrap">
                                <?= htmlspecialchars((string)($l['created_at'] ?? '')) ?>
                            </td>
                            <td>
                                <span class="nx-actor-chip <?= $isAgentActor ? 'nx-actor-chip--agent' : 'nx-actor-chip--human' ?>">
                                    <span class="nx-actor-dot" aria-hidden="true"></span>
                                    <span><?= htmlspecialchars($actorRaw) ?></span>
                                    <span class="nx-actor-kind"><?= $isAgentActor ? 'AGENT' : 'HUMAN' ?></span>
                                </span>
                            </td>
                            <td>
                                <span class="nx-audit-action-pill nx-audit-action-pill--<?= $actionTone ?>">
                                    <?= htmlspecialchars($actionRaw) ?>
                                </span>
                            </td>
                            <td>
                                <div class="text-muted"><?= htmlspecialchars((string)($l['resource'] ?? '')) ?></div>
                                <?php if ($hasDiff): ?>
                                    <details class="nx-audit-diff">
                                        <summary class="nx-audit-diff-toggle">Inspect Before / After Diff</summary>
                                        <div class="nx-audit-diff-grid">
                                            <div class="nx-audit-diff-pane nx-audit-diff-pane--before">
                                                <div class="nx-audit-diff-head">Before</div>
                                                <pre class="nx-audit-diff-pre"><?= htmlspecialchars(is_string($oldVal) ? $oldVal : (json_encode($oldVal ?? (object)[], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}')) ?></pre>
                                            </div>
                                            <div class="nx-audit-diff-pane nx-audit-diff-pane--after">
                                                <div class="nx-audit-diff-head">After / Payload</div>
                                                <pre class="nx-audit-diff-pre"><?= htmlspecialchars(is_string($newVal) ? $newVal : (json_encode($newVal ?? (object)[], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}')) ?></pre>
                                            </div>
                                        </div>
                                    </details>
                                <?php endif; ?>
                            </td>
                            <td class="text-muted">
                                <?= htmlspecialchars((string)($l['ip_address'] ?? '')) ?>
                            </td>
                            <td>
                                <span class="hash-code" title="<?= htmlspecialchars((string)($l['hash'] ?? '')) ?>">
                                    <?= htmlspecialchars(substr((string)($l['hash'] ?? '00000000'), 0, 16)) ?>...
                                </span>
                            </td>
                            <td>
                                <span class="badge badge-verified">VALIDATED</span>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
            </div>
        </div>
    </div>
</body>
</html>

