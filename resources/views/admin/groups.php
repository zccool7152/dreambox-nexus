<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // Identity Groups Governance</title>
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
                        <h1 class="h4 mt-1 mb-0">Organizational Identity Groups</h1>
                        <span class="small text-muted">Relationship-Based Access Control (ReBAC) & Role Inheritance</span>
                    </div>
                    <div class="user-pill">
                        <div class="user-avatar" aria-hidden="true"><?= htmlspecialchars(strtoupper(substr((string)($currentUser['name'] ?? ($currentUser['email'] ?? 'U')), 0, 1))) ?></div>
                        <span class="user-pill-email"><?= htmlspecialchars((string)$currentUser['email']) ?></span>
                        <span class="badge badge-role"><?= htmlspecialchars(implode(', ', (array)($currentUser['roles'] ?? ['Member']))) ?></span>
                    </div>
                </header>

        <div class="grid-groups">
            <?php foreach ($groups as $gName => $gMeta): ?>
                <div class="group-card">
                    <div class="d-flex justify-content-between align-items-start mb-2">
                        <h3 class="h5 text-cyan mb-0"><?= htmlspecialchars($gName) ?></h3>
                        <span class="small text-muted">
                            <?= count((array)($gMeta['members'] ?? [])) ?> Members
                        </span>
                    </div>

                    <p class="small text-muted mb-3">
                        <?= htmlspecialchars($gMeta['description'] ?? '') ?>
                    </p>

                    <div class="mb-2">
                        <span class="small text-muted text-uppercase d-block mb-1">Inherited Roles:</span>
                        <?php foreach ((array)($gMeta['roles'] ?? []) as $r): ?>
                            <span class="badge-role"><?= htmlspecialchars($r) ?></span>
                        <?php endforeach; ?>
                    </div>

                    <div>
                        <span class="small text-muted text-uppercase d-block mb-1">Group Members:</span>
                        <?php if (!empty($gMeta['members'])): ?>
                            <?php foreach ((array)$gMeta['members'] as $m): ?>
                                <span class="badge-member"><?= htmlspecialchars($m) ?></span>
                            <?php endforeach; ?>
                        <?php else: ?>
                            <span class="small text-muted">No assigned members</span>
                        <?php endif; ?>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>
            </div>
        </div>
    </div>
</body>
</html>

