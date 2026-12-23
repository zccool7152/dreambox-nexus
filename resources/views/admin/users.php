<?php
require_once dirname(__DIR__) . '/partials/svg_icon.php';
$pageTitle = 'Dreambox Nexus // IAM Administration Console';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <?php include dirname(__DIR__) . '/partials/head.php'; ?>
    <link rel="stylesheet" href="<?= $escBase ?>/css/theme.css?v=<?= $nxThemeVer ?>">
</head>
<body>
    <?php include dirname(__DIR__) . "/partials/topbar.php"; ?>
    <div class="nx-admin-shell">
        <?php include dirname(__DIR__) . '/partials/workspace_nav.php'; ?>
        <div class="nx-admin-main">
            <div class="container">
                <header class="admin-header">
                    <div class="brand-area">
                        <span class="brand-badge">CORE v0.1 ALPHA</span>
                        <div>
                            <h1 class="h4 mb-1">CIA Triad // IAM Management Console</h1>
                            <span class="small text-muted">Confidentiality // Integrity // Availability</span>
                        </div>
                    </div>

                    <div class="user-pill">
                        <div class="user-avatar" aria-hidden="true"><?= htmlspecialchars(strtoupper(substr((string)($currentUser['name'] ?? 'U'), 0, 1))) ?></div>
                        <span class="user-pill-email"><?= htmlspecialchars((string)$currentUser['email']) ?></span>
                        <span class="badge badge-role"><?= htmlspecialchars(implode(', ', (array)($currentUser['roles'] ?? ['Member']))) ?></span>
                    </div>
                </header>

        <?php if (!empty($error)): ?>
            <div class="alert alert-error"><?= htmlspecialchars($error) ?></div>
        <?php endif; ?>
        <?php if (!empty($success)): ?>
            <div class="alert alert-success"><?= htmlspecialchars($success) ?></div>
        <?php endif; ?>

        <div class="section-header">
            <div>
                <h2 class="h5 mb-1 nx-score-label-row"><?= nx_icon('users', 18) ?> <span>Identity Directory &amp; Governance</span></h2>
                <span class="small text-muted"><?= count($users) ?> registered identities under active policy governance</span>
            </div>
            <button class="btn-action btn-primary" id="btnOpenModal">
                <?= nx_icon('plus', 16) ?>
                <span>Provision Identity</span>
            </button>
        </div>

        <div class="table-card">
            <table>
                <thead>
                    <tr>
                        <th>Identity</th>
                        <th>Auth Provider</th>
                        <th>Roles</th>
                        <th>Groups</th>
                        <th>2FA Status</th>
                        <th>Account State</th>
                        <th>Mail Access</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($users as $u): ?>
                        <?php
                            $uRoles = (array)($u['roles'] ?? ['Member']);
                            $uRoleGrantsMail = in_array('SuperAdmin', $uRoles, true) || in_array('SecurityOfficer', $uRoles, true);
                            $uHasMail = $uRoleGrantsMail || !empty($u['mail_access']);
                            $uMailbox = (string)($u['mailbox_address'] ?? '');
                            $uNameParts = preg_split('/\s+/', trim((string)($u['name'] ?? 'U'))) ?: ['U'];
                            $uInitials = strtoupper(substr($uNameParts[0], 0, 1) . (count($uNameParts) > 1 ? substr((string)end($uNameParts), 0, 1) : ''));
                            if ($uInitials === '') { $uInitials = 'U'; }
                        ?>
                        <tr>
                            <td>
                                <div class="nx-user-cell">
                                    <span class="nx-user-avatar-sm" aria-hidden="true"><?= htmlspecialchars($uInitials) ?></span>
                                    <div>
                                        <div class="fw-semibold text-dark"><?= htmlspecialchars($u['name']) ?></div>
                                        <div class="small text-muted"><?= htmlspecialchars($u['email']) ?></div>
                                    </div>
                                </div>
                            </td>
                            <td>
                                <span class="badge badge-provider"><?= htmlspecialchars(strtoupper((string)($u['auth_provider'] ?? 'local'))) ?></span>
                            </td>
                            <td>
                                <?php foreach ((array)$u['roles'] as $r): ?>
                                    <span class="badge badge-role"><?= htmlspecialchars($r) ?></span>
                                <?php endforeach; ?>
                            </td>
                            <td>
                                <?php if (!empty($u['groups'])): ?>
                                    <?php foreach ((array)$u['groups'] as $g): ?>
                                        <span class="badge badge-info"><?= htmlspecialchars($g) ?></span>
                                    <?php endforeach; ?>
                                <?php else: ?>
                                    <span class="small text-muted">--</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <?php if ($u['is_2fa_enabled']): ?>
                                    <span class="nx-mfa-badge nx-mfa-badge--on"><?= nx_icon('shield-check', 13) ?> <span>MFA VERIFIED</span></span>
                                <?php else: ?>
                                    <span class="nx-mfa-badge nx-mfa-badge--off">PENDING</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <?php if ($u['status'] === 'active'): ?>
                                    <span class="badge badge-active">ACTIVE</span>
                                <?php else: ?>
                                    <span class="badge badge-suspended">SUSPENDED</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <?php if ($uHasMail): ?>
                                    <span class="badge badge-2fa-on">GRANTED</span>
                                    <?php if ($uMailbox !== ''): ?>
                                        <div class="small text-muted"><?= htmlspecialchars($uMailbox) ?></div>
                                    <?php elseif ($uRoleGrantsMail): ?>
                                        <div class="small text-muted">Via RBAC Role</div>
                                    <?php endif; ?>
                                <?php else: ?>
                                    <span class="badge badge-2fa-off">REVOKED</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <form method="POST" action="<?= htmlspecialchars($appBase) ?>/admin/users/" class="d-inline">
                                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken ?? '') ?>">
                                    <input type="hidden" name="_action" value="update">
                                    <input type="hidden" name="user_id" value="<?= htmlspecialchars($u['id']) ?>">
                                    <input type="hidden" name="status" value="<?= $u['status'] === 'active' ? 'suspended' : 'active' ?>">
                                    <button type="submit" class="btn-table">
                                        <?= $u['status'] === 'active' ? 'Suspend' : 'Activate' ?>
                                    </button>
                                </form>
                                <?php if (!$uRoleGrantsMail): ?>
                                    <form method="POST" action="<?= htmlspecialchars($appBase) ?>/admin/users/" class="d-inline">
                                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken ?? '') ?>">
                                        <input type="hidden" name="_action" value="update">
                                        <input type="hidden" name="user_id" value="<?= htmlspecialchars($u['id']) ?>">
                                        <input type="hidden" name="toggle_mail_access" value="<?= $uHasMail ? '0' : '1' ?>">
                                        <button type="submit" class="btn-table">
                                            <?= $uHasMail ? 'Revoke Mail' : 'Grant Mail' ?>
                                        </button>
                                    </form>
                                <?php endif; ?>
                                <?php if ($u['is_2fa_enabled']): ?>
                                    <form method="POST" action="<?= htmlspecialchars($appBase) ?>/admin/users/" class="d-inline">
                                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken ?? '') ?>">
                                        <input type="hidden" name="_action" value="update">
                                        <input type="hidden" name="user_id" value="<?= htmlspecialchars($u['id']) ?>">
                                        <input type="hidden" name="reset_2fa" value="1">
                                        <button type="submit" class="btn-table" title="Reset Google Authenticator">
                                            Reset 2FA
                                        </button>
                                    </form>
                                <?php endif; ?>
                                <?php if ($u['id'] !== $currentUser['id']): ?>
                                    <form method="POST" action="<?= htmlspecialchars($appBase) ?>/admin/users/" class="d-inline" data-nx-confirm="This permanently revokes the identity, its sessions and its mail access. The action is written to the tamper-evident audit trail." data-nx-confirm-title="Revoke identity" data-nx-confirm-label="Revoke identity" data-nx-confirm-phrase="REVOKE" data-nx-confirm-tone="danger">
                                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken ?? '') ?>">
                                        <input type="hidden" name="_action" value="delete">
                                        <input type="hidden" name="user_id" value="<?= htmlspecialchars($u['id']) ?>">
                                        <button type="submit" class="btn-table text-danger">Delete</button>
                                    </form>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
            </div>
        </div>
    </div>

    <!-- Provision Identity Modal -->
    <div id="provisionModal" class="modal">
        <div class="modal-content">
            <h3 class="h5 mb-3 text-cyan">+ Provision Identity</h3>
            <form method="POST" action="<?= htmlspecialchars($appBase) ?>/admin/users/">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken ?? '') ?>">
                <input type="hidden" name="_action" value="create">
                <label for="name">Full Name</label>
                <input type="text" id="name" name="name" class="form-input" placeholder="Alex Vance" required>

                <label for="email">Email Address</label>
                <input type="email" id="email" name="email" class="form-input" placeholder="alex@company.com" required>

                <label for="role">Assigned Role</label>
                <select id="role" name="role" class="form-input">
                    <?php foreach ($roles as $rName => $rMeta): ?>
                        <option value="<?= htmlspecialchars($rName) ?>"><?= htmlspecialchars($rName) ?> (<?= htmlspecialchars($rMeta['description']) ?>)</option>
                    <?php endforeach; ?>
                </select>

                <label for="password">Initial Password</label>
                <input type="password" id="password" name="password" class="form-input" placeholder="Enter secure initial password" required autocomplete="new-password">

                <label class="d-flex align-items-center gap-2 mt-2 mb-2">
                    <input type="checkbox" name="mail_access" value="1">
                    <span>Grant Nexus Webmail Access (<code>mail.access</code>)</span>
                </label>
                <div class="small text-muted mb-2 ps-3 d-flex flex-column gap-1">
                    <label class="d-flex align-items-center gap-2">
                        <input type="checkbox" name="mail_perm_internal" value="1" checked>
                        <span>Internal Domain (<code>@nexus.local</code>)</span>
                    </label>
                    <label class="d-flex align-items-center gap-2">
                        <input type="checkbox" name="mail_perm_external" value="1">
                        <span>Public Domain Mail (<code>mail.domain.external</code>)</span>
                    </label>
                    <label class="d-flex align-items-center gap-2">
                        <input type="checkbox" name="mail_perm_aliases" value="1">
                        <span>Manage Email Aliases (<code>mail.aliases.manage</code>)</span>
                    </label>
                    <label class="d-flex align-items-center gap-2">
                        <input type="checkbox" name="mail_perm_catchall" value="1">
                        <span>Manage Catch-All Address (<code>mail.catchall.manage</code>)</span>
                    </label>
                </div>

                <div class="d-flex gap-2 mt-3">
                    <button type="submit" class="btn-action btn-primary flex-grow-1">Provision</button>
                    <button type="button" class="btn-action btn-table flex-grow-1" id="btnCloseModal">Cancel</button>
                </div>
            </form>
        </div>
    </div>

    <script nonce="<?= htmlspecialchars($nonce ?? '') ?>">
        const modal = document.getElementById('provisionModal');
        document.getElementById('btnOpenModal').addEventListener('click', () => modal.classList.add('show'));
        document.getElementById('btnCloseModal').addEventListener('click', () => modal.classList.remove('show'));
    </script>
</body>
</html>
