<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // RBAC Roles & Permissions</title>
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
                        <h1 class="h4 mt-1 mb-0">RBAC Roles & Permissions Matrix</h1>
                        <span class="small text-muted">Declarative Authorization // Least Privilege Enforcement</span>
                    </div>
                    <div class="user-pill">
                        <div class="user-avatar" aria-hidden="true"><?= htmlspecialchars(strtoupper(substr((string)($currentUser['name'] ?? ($currentUser['email'] ?? 'U')), 0, 1))) ?></div>
                        <span class="user-pill-email"><?= htmlspecialchars((string)$currentUser['email']) ?></span>
                        <span class="badge badge-role"><?= htmlspecialchars(implode(', ', (array)($currentUser['roles'] ?? ['Member']))) ?></span>
                    </div>
                </header>

        <div class="table-card nx-matrix-card">
            <table class="nx-matrix-table">
                <thead>
                    <tr>
                        <th class="table-scope-col">Granular Permission Scope</th>
                        <th>Description</th>
                        <?php foreach ($roles as $rName => $rMeta): ?>
                            <th class="text-center nx-matrix-role-th"><?= htmlspecialchars($rName) ?></th>
                        <?php endforeach; ?>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($permissions as $pName => $pDesc): ?>
                        <tr>
                            <td>
                                <code class="text-cyan fw-semibold"><?= htmlspecialchars($pName) ?></code>
                            </td>
                            <td class="text-muted small">
                                <?= htmlspecialchars($pDesc) ?>
                            </td>
                            <?php foreach ($roles as $rName => $rMeta): ?>
                                <?php
                                    $has = in_array('*', $rMeta['permissions'], true) || in_array($pName, $rMeta['permissions'], true);
                                ?>
                                <td class="text-center nx-matrix-cell <?= $has ? 'nx-matrix-cell--granted' : 'nx-matrix-cell--none' ?>">
                                    <?php if ($has): ?>
                                        <span class="nx-perm-pill nx-perm-pill--granted">&#10003; Full Access</span>
                                    <?php else: ?>
                                        <span class="nx-perm-pill nx-perm-pill--none">&mdash;</span>
                                    <?php endif; ?>
                                </td>
                            <?php endforeach; ?>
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

