<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/partials/field_helpers.php';

$sftpList = is_array($sftpAccounts ?? null) ? $sftpAccounts : [];
$tenantsList = is_array($tenants ?? null) ? $tenants : [];
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
?>
<!-- Scoped File Manager, Trash, Disk Usage & Chrooted SFTP -->
<section id="sec-files" class="dbp-section" hidden>
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Scoped File Manager (Strict <code>realpath()</code> Jail)</h2>
                <p class="dbp-muted dbp-small">Confined inside each tenant home directory. Blocks <code>../</code>, URL-encoded traversal, NUL bytes, and escaping symlinks. Respects tenant disk quotas and audits writes/chmod/trash.</p>
            </div>
        </div>

        <form id="dbpFilesBrowseForm" class="dbp-inline-form">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', '', true, true) ?>
            <input type="text" name="path" placeholder="Relative path (empty = account root)" class="dbp-input">
            <button type="submit" class="dbp-btn-primary">Browse</button>
            <button type="button" id="dbpFilesTrashRefreshBtn" class="dbp-btn-secondary">Load Trash</button>
            <button type="button" id="dbpFilesUsageRefreshBtn" class="dbp-btn-secondary">Analyze Disk Usage</button>
        </form>

        <div class="dbp-table-wrap">
            <table id="dbpFilesTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Name</th>
                        <th>Type</th>
                        <th>Size</th>
                        <th>Perms</th>
                        <th>Modified</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody id="dbpFilesBody">
                    <tr><td colspan="6" class="dbp-empty">Enter a tenant slug and click Browse to inspect jailed files.</td></tr>
                </tbody>
            </table>
        </div>

        <form id="dbpFileWriteForm" class="dbp-form-grid">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', '', true, true) ?>
            <?= dbp_field_open('File Path', '', 'File Path', 'Relative path inside the account folder. Example: public_html/index.html.', true) ?>
            <input type="text" name="path" placeholder="File path (e.g. public/index.html)" required class="dbp-input">
            <?= dbp_field_close('Example: public/index.html') ?>
            <input type="file" name="upload_file" class="dbp-input" aria-label="Optional file upload">
            <textarea name="content" rows="3" placeholder="UTF-8 file content (or select file above)" class="dbp-input"></textarea>
            <button type="submit" class="dbp-btn-primary">Save / Upload File</button>
        </form>

        <div class="dbp-form-grid">
            <form id="dbpFileRenameForm" class="dbp-inline-form">
                <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', '', true, true) ?>
                <input type="text" name="from" placeholder="From path" required class="dbp-input">
                <input type="text" name="to" placeholder="To path" required class="dbp-input">
                <button type="submit" class="dbp-btn-secondary">Rename</button>
            </form>
            <form id="dbpFileChmodForm" class="dbp-inline-form">
                <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', '', true, true) ?>
                <input type="text" name="path" placeholder="File or folder path" required class="dbp-input">
                <select id="dbpChmodPreset" class="dbp-select" aria-label="Permission preset">
                    <option value="0644">0644 — Website File (Recommended)</option>
                    <option value="0640">0640 — App Config (Owner + Group)</option>
                    <option value="0600">0600 — Private Secret / Key (Owner Only)</option>
                    <option value="0755">0755 — Folder or Script (Executable)</option>
                    <option value="custom">Custom Octal…</option>
                </select>
                <input type="text" name="mode" value="0644" placeholder="Octal (e.g. 0644)" required maxlength="4" class="dbp-input dbp-mono">
                <button type="submit" class="dbp-btn-secondary">Apply Permissions</button>
            </form>
        </div>
    </div>

    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Trash / Recycle Bin &amp; Disk Usage Analyzer</h2>
                <p class="dbp-muted dbp-small">Soft-deleted items remain restorable until explicitly purged. Disk usage excludes escaping symlinks.</p>
            </div>
            <button type="button" id="dbpTrashEmptyBtn" class="dbp-btn-danger dbp-btn-sm">Empty Trash</button>
        </div>

        <div id="dbpDiskUsageMeta" class="dbp-diff-meta" hidden></div>

        <div class="dbp-table-wrap">
            <table id="dbpTrashTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Original Path</th>
                        <th>Type</th>
                        <th>Size</th>
                        <th>Deleted At</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody id="dbpTrashBody">
                    <tr><td colspan="5" class="dbp-empty">Click Load Trash to view items in the Recycle Bin.</td></tr>
                </tbody>
            </table>
        </div>

        <div class="dbp-table-wrap">
            <table id="dbpDiskUsageTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Top-Level Path</th>
                        <th>Type</th>
                        <th>Size (Bytes)</th>
                    </tr>
                </thead>
                <tbody id="dbpDiskUsageBody">
                    <tr><td colspan="3" class="dbp-empty">Click Analyze Disk Usage to compute directory sizes.</td></tr>
                </tbody>
            </table>
        </div>
    </div>

    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Chrooted SFTP Accounts &amp; SSH Keys</h2>
                <p class="dbp-muted dbp-small">Pins every account with <code>ChrootDirectory</code> and <code>ForceCommand internal-sftp</code>. Rejects SSH key control/option injections and stores only password hashes.</p>
            </div>
        </div>

        <form id="dbpSftpCreateForm" class="dbp-form-grid">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', '', true, true) ?>
            <input type="text" name="username" placeholder="Username suffix (e.g. deploy)" required maxlength="24" class="dbp-input">
            <select name="auth_mode" class="dbp-select" aria-label="SFTP auth mode">
                <option value="ssh_key">SSH Public Key Only</option>
                <option value="password">Password Only (Auto-Generated)</option>
                <option value="both">SSH Key + Password</option>
            </select>
            <input type="text" name="start_dir" placeholder="Start subdir (optional, e.g. public)" class="dbp-input">
            <textarea name="ssh_public_keys" rows="2" placeholder="Paste ssh-ed25519 or ssh-rsa public key" class="dbp-input"></textarea>
            <button type="submit" class="dbp-btn-primary">Create SFTP Account</button>
        </form>

        <div id="dbpSftpSecretResult" class="dbp-diff-meta" hidden></div>

        <div class="dbp-table-wrap">
            <table id="dbpSftpTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Username</th>
                        <th>Tenant</th>
                        <th>Auth Mode</th>
                        <th>Chroot</th>
                        <th>Keys</th>
                        <th>Status</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody id="dbpSftpBody">
                    <?php if ($sftpList === []): ?>
                        <tr><td colspan="7" class="dbp-empty">No chrooted SFTP accounts configured for this context yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($sftpList as $acct): ?>
                            <?php
                                $sid = (string)($acct['id'] ?? '');
                                $status = (string)($acct['status'] ?? 'active');
                                $keys = is_array($acct['ssh_public_keys'] ?? null) ? $acct['ssh_public_keys'] : [];
                            ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($acct['username'] ?? '')) ?></strong></td>
                                <td class="dbp-mono"><?= View::escape((string)($acct['tenant_slug'] ?? '')) ?></td>
                                <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($acct['auth_mode'] ?? 'ssh_key'))) ?></span></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($acct['chroot_dir'] ?? '')) ?></td>
                                <td class="dbp-mono"><?= count($keys) ?></td>
                                <td><span class="dbp-pill <?= $status === 'active' ? 'pill-ok' : 'pill-warn' ?>"><?= View::escape(strtoupper($status)) ?></span></td>
                                <td class="dbp-actions-cell">
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-sftp-toggle="<?= View::escape($sid) ?>" data-dbp-sftp-next="<?= $status === 'active' ? 'disabled' : 'active' ?>"><?= $status === 'active' ? 'Disable' : 'Enable' ?></button>
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-sftp-rotate="<?= View::escape($sid) ?>">Rotate PW</button>
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-sftp-snippet="<?= View::escape((string)($acct['sshd_snippet'] ?? '')) ?>">sshd Config</button>
                                    <button type="button" class="dbp-btn-danger dbp-btn-sm" data-dbp-sftp-delete="<?= View::escape($sid) ?>">Delete</button>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>

        <pre id="dbpSftpSnippetBox" class="dbp-diff-meta dbp-mono" hidden></pre>
    </div>
</section>
