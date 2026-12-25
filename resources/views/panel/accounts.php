<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/partials/field_helpers.php';

$tenantsList = is_array($tenants ?? null) ? $tenants : [];
?>
<!-- WHM Customer Accounts & Isolated Workspaces -->
<section id="sec-accounts" class="dbp-section" hidden>
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Customer Accounts (WHM)</h2>
                <p class="dbp-muted dbp-small">
                    Create isolated hosting accounts for each client, brand, or project. Each account receives its own
                    Linux user, private folder (<code>/srv/tenants/&lt;user&gt;</code>), and disk limit so websites
                    cannot interfere with each other.
                </p>
            </div>
            <div class="dbp-actions-cell">
                <span id="dbpAccountsCount" class="dbp-pill pill-info"><?= count($tenantsList) ?> <?= count($tenantsList) === 1 ? 'account' : 'accounts' ?></span>
                <?= dbp_impact_badge('safe', 'Safe · Isolated') ?>
            </div>
        </div>

        <form id="dbpCreateAccountForm" class="dbp-guided-form">
            <div class="dbp-form-grid">
                <?= dbp_field_open(
                    'Account Name (Slug)',
                    'dbpAccSlug',
                    'Account Name (Slug)',
                    'A short, unique ID for this customer or project. Use lowercase letters, numbers, underscores, or hyphens. Example: acme_web or my_blog.',
                    true
                ) ?>
                <input type="text" id="dbpAccSlug" name="slug" data-dbp-sanitize="slug" placeholder="e.g. acme_web" required minlength="3" maxlength="32" class="dbp-input">
                <?= dbp_field_close('Example: my_site or client_acme (lowercase, 3-32 chars).') ?>

                <?= dbp_field_open(
                    'Linux Username',
                    'dbpAccOsUser',
                    'Linux Username',
                    'The system user that will own this account\'s files under /srv/tenants/. It is auto-filled from the Account Name using only lowercase letters, numbers, and underscores.',
                    true
                ) ?>
                <input type="text" id="dbpAccOsUser" name="os_username" data-dbp-sanitize="osuser" placeholder="e.g. acme_web" required minlength="3" maxlength="28" class="dbp-input dbp-mono">
                <?= dbp_field_close('Auto-filled safely from Account Name.') ?>

                <?= dbp_field_open(
                    'Disk Space Limit',
                    'dbpAccQuotaPreset',
                    'Disk Space Limit (Quota)',
                    'Maximum storage this account can use for websites, uploads, and backups. You can raise or adjust this limit anytime.',
                    true
                ) ?>
                <select id="dbpAccQuotaPreset" name="quota_preset" class="dbp-select" aria-label="Disk space preset">
                    <option value="1024">Starter — 1 GB (1,024 MB)</option>
                    <option value="5120" selected>Standard — 5 GB (5,120 MB)</option>
                    <option value="20480">Pro — 20 GB (20,480 MB)</option>
                    <option value="51200">Enterprise — 50 GB (51,200 MB)</option>
                    <option value="custom">Custom amount (MB)…</option>
                </select>
                <?= dbp_field_close('Recommended: 5 GB for most websites.') ?>

                <div id="dbpAccCustomQuotaWrap" class="dbp-field" hidden>
                    <div class="dbp-label-row">
                        <label class="dbp-label" for="dbpAccQuotaMb">Custom Quota (MB)</label>
                    </div>
                    <input type="number" id="dbpAccQuotaMb" name="quota_mb" value="5120" min="64" max="1048576" class="dbp-input">
                    <span class="dbp-hint">Minimum 64 MB. 1,024 MB = 1 GB.</span>
                </div>
            </div>

            <details class="dbp-advanced">
                <summary>Advanced Account Limits (Optional)</summary>
                <div class="dbp-form-grid">
                    <?= dbp_field_open(
                        'Max File Count (Inodes)',
                        'dbpAccInodes',
                        'Inode Limit (File Count)',
                        'Limits the total number of individual files and folders this account can create. Prevents runaway cache or log scripts from filling the server filesystem.',
                        false
                    ) ?>
                    <input type="number" id="dbpAccInodes" name="inode_limit" value="100000" min="1000" max="10000000" class="dbp-input">
                    <?= dbp_field_close('Default: 100,000 files (plenty for WordPress & apps).') ?>

                    <label class="dbp-checkbox-label dbp-field-check">
                        <input type="checkbox" id="dbpAccDryRun" name="dry_run">
                        <span><strong>Preview only (Dry Run)</strong> — validate without creating Linux folders yet</span>
                    </label>
                </div>
            </details>

            <div class="dbp-form-actions">
                <button type="submit" id="dbpCreateAccountBtn" class="dbp-btn-primary">Create Customer Account</button>
                <span class="dbp-hint">Auto-assigns a safe UID (20000–59999) via Tier 2 <code>panel-agent</code>.</span>
            </div>
        </form>
    </div>

    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Existing Customer Accounts</h2>
                <p class="dbp-muted dbp-small">Click <strong>+ Add Website</strong> on any account to open the guided website wizard pre-selected to that owner.</p>
            </div>
        </div>
        <div class="dbp-table-wrap">
            <table id="dbpAccountsTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Account Name</th>
                        <th>Linux User &amp; UID</th>
                        <th>Private Home Folder</th>
                        <th>Disk Quota</th>
                        <th>Status</th>
                        <th>Quick Action</th>
                    </tr>
                </thead>
                <tbody id="dbpAccountsBody">
                    <?php if ($tenantsList === []): ?>
                        <tr><td colspan="6" class="dbp-empty">No customer accounts created yet. Use the form above to create your first WHM account (for example: <code>my_sites</code>).</td></tr>
                    <?php else: ?>
                        <?php foreach ($tenantsList as $t): ?>
                            <?php
                                $tSlug = (string)($t['slug'] ?? '');
                                $tUser = (string)($t['os_username'] ?? $tSlug);
                                $tUid = (int)($t['uid'] ?? 0);
                                $tHome = (string)($t['home_dir'] ?? ('/srv/tenants/' . $tUser));
                                $tQuota = (int)($t['quota_hard_mb'] ?? $t['quota_soft_mb'] ?? 0);
                                $tStatus = strtolower((string)($t['status'] ?? 'active'));
                            ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape($tSlug) ?></strong></td>
                                <td class="dbp-mono dbp-small"><?= View::escape($tUser) ?> (UID <?= $tUid ?>)</td>
                                <td class="dbp-mono dbp-small"><?= View::escape($tHome) ?></td>
                                <td class="dbp-mono dbp-small"><?= $tQuota >= 1024 ? View::escape(round($tQuota / 1024, 1) . ' GB') : ($tQuota . ' MB') ?></td>
                                <td><span class="dbp-pill <?= $tStatus === 'active' ? 'pill-ok' : 'pill-warn' ?>"><?= View::escape(strtoupper($tStatus)) ?></span></td>
                                <td class="dbp-actions-cell">
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-acc-add-site="<?= View::escape($tSlug) ?>">+ Add Website</button>
                                    <button type="button"
                                            class="dbp-btn-secondary dbp-btn-sm"
                                            data-dbp-acc-quota-id="<?= View::escape((string)($t['id'] ?? '')) ?>"
                                            data-dbp-acc-quota-slug="<?= View::escape($tSlug) ?>"
                                            data-dbp-acc-quota-mb="<?= $tQuota ?>"
                                            data-dbp-acc-quota-inodes="<?= (int)($t['inode_hard'] ?? $t['inode_soft'] ?? 100000) ?>">Edit Quota</button>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <!-- WHM Edit Customer Account Quota Modal -->
    <div id="dbpEditQuotaModal" class="dbp-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="dbpQuotaModalTitle" hidden>
        <div class="dbp-modal dbp-modal-form">
            <div class="dbp-card-head">
                <div>
                    <h2 id="dbpQuotaModalTitle">Edit Disk &amp; File Quota</h2>
                    <p class="dbp-muted dbp-small">Account: <strong id="dbpQuotaModalSlug" class="dbp-mono">—</strong></p>
                </div>
                <button type="button" id="dbpQuotaCloseBtn" class="dbp-btn-secondary dbp-btn-sm" aria-label="Close modal">×</button>
            </div>
            <form id="dbpEditQuotaForm" class="dbp-guided-form">
                <input type="hidden" id="dbpQuotaTenantId" value="">
                <div class="dbp-field">
                    <div class="dbp-label-row">
                        <label class="dbp-label" for="dbpQuotaPresetSel">Disk Space Limit</label>
                    </div>
                    <select id="dbpQuotaPresetSel" class="dbp-select">
                        <option value="1024">Starter — 1 GB (1,024 MB)</option>
                        <option value="5120">Standard — 5 GB (5,120 MB)</option>
                        <option value="20480">Pro — 20 GB (20,480 MB)</option>
                        <option value="51200">Enterprise — 50 GB (51,200 MB)</option>
                        <option value="102400">Ultra — 100 GB (102,400 MB)</option>
                        <option value="custom">Custom MB…</option>
                    </select>
                </div>
                <div class="dbp-field">
                    <div class="dbp-label-row">
                        <label class="dbp-label" for="dbpQuotaHardMb">Hard Limit (MB)</label>
                    </div>
                    <input type="number" id="dbpQuotaHardMb" name="hard_mb" min="64" max="1048576" required class="dbp-input">
                </div>
                <div class="dbp-field">
                    <div class="dbp-label-row">
                        <label class="dbp-label" for="dbpQuotaInodes">Max File Count (Inodes)</label>
                    </div>
                    <input type="number" id="dbpQuotaInodes" name="hard_inodes" min="1000" max="10000000" required class="dbp-input">
                </div>
                <div id="dbpQuotaError" class="dbp-preflight-card is-error" hidden></div>
                <div class="dbp-form-actions">
                    <button type="button" id="dbpQuotaCancelBtn" class="dbp-btn-secondary">Cancel</button>
                    <button type="submit" id="dbpQuotaSaveBtn" class="dbp-btn-primary">Save Quota</button>
                </div>
            </form>
        </div>
    </div>
</section>
