<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/partials/field_helpers.php';

$bk = is_array($backupsOverview ?? null) ? $backupsOverview : [];
$tenantsList = is_array($tenants ?? null) ? $tenants : [];
$bkList = is_array($bk['backups'] ?? null) ? $bk['backups'] : [];
$bkTargets = is_array($bk['targets'] ?? null) ? $bk['targets'] : [];
$bkScheds = is_array($bk['schedules'] ?? null) ? $bk['schedules'] : [];
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
?>
<!-- Scheduled Incremental Backups & Guided Restore -->
<section id="sec-backups" class="dbp-section" hidden>
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Encrypted Incremental &amp; Full Backups</h2>
                <p class="dbp-muted dbp-small">Packages tenant files, logical DB metadata/dumps, and declarative vhost/DNS/mail manifests into gzip + AES-256-GCM archives with SHA-256 integrity manifests (keys stored in <code>SecretsVault</code>).</p>
            </div>
        </div>

        <form id="dbpBackupCreateForm" class="dbp-form-grid">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_id', '', true, true) ?>
            <select name="mode" class="dbp-select" aria-label="Backup mode">
                <option value="incremental">Incremental (Deduped)</option>
                <option value="full">Full Baseline</option>
            </select>
            <select name="target_id" class="dbp-select" aria-label="Storage target">
                <option value="">Default Local (0700)</option>
                <?php foreach ($bkTargets as $tg): ?>
                    <option value="<?= View::escape((string)($tg['id'] ?? '')) ?>"><?= View::escape((string)($tg['name'] ?? '') . ' (' . strtoupper((string)($tg['type'] ?? 'local')) . ')') ?></option>
                <?php endforeach; ?>
            </select>
            <div class="dbp-actions-cell">
                <label class="dbp-check-label"><input type="checkbox" name="comp_files" checked> Files</label>
                <label class="dbp-check-label"><input type="checkbox" name="comp_databases" checked> DBs</label>
                <label class="dbp-check-label"><input type="checkbox" name="comp_vhosts" checked> Vhosts</label>
                <label class="dbp-check-label"><input type="checkbox" name="comp_dns" checked> DNS</label>
                <label class="dbp-check-label"><input type="checkbox" name="comp_mail" checked> Mail</label>
            </div>
            <button type="submit" class="dbp-btn-primary">Create Backup Now</button>
        </form>

        <form id="dbpBackupScheduleForm" class="dbp-inline-form">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_id', '', true, true) ?>
            <select name="cadence" class="dbp-select" aria-label="Schedule cadence">
                <option value="@daily">@daily</option>
                <option value="@hourly">@hourly</option>
                <option value="@weekly">@weekly</option>
                <option value="@monthly">@monthly</option>
            </select>
            <select name="mode" class="dbp-select" aria-label="Scheduled mode">
                <option value="incremental">Incremental</option>
                <option value="full">Full</option>
            </select>
            <input type="number" name="retention_days" value="30" min="1" max="365" class="dbp-input" aria-label="Retention days">
            <button type="submit" class="dbp-btn-secondary">Save Schedule</button>
        </form>

        <div class="dbp-table-wrap dbp-divider-top">
            <table id="dbpBackupSchedulesTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Account</th>
                        <th>Cadence</th>
                        <th>Mode</th>
                        <th>Retention</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if ($bkScheds === []): ?>
                        <tr><td colspan="5" class="dbp-empty">No automated backup schedules configured yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($bkScheds as $bs): ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($bs['tenant_id'] ?? '')) ?></strong></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($bs['cadence'] ?? '@daily')) ?></td>
                                <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($bs['mode'] ?? 'incremental'))) ?></span></td>
                                <td class="dbp-mono dbp-small"><?= (int)($bs['retention_days'] ?? 30) ?> days</td>
                                <td><span class="dbp-pill pill-ok">ACTIVE</span></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Backup Snapshots &amp; Guided Granular Restore</h2>
                <p class="dbp-muted dbp-small">Every restore unconditionally verifies the SHA-256 checksum &amp; AEAD authentication tag before touching tenant files or manifests.</p>
            </div>
        </div>

        <div class="dbp-table-wrap">
            <table class="dbp-table">
                <thead>
                    <tr>
                        <th>Backup ID</th>
                        <th>Tenant</th>
                        <th>Mode</th>
                        <th>Files</th>
                        <th>SHA-256 (Prefix)</th>
                        <th>Status</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody id="dbpBackupsBody">
                    <?php if ($bkList === []): ?>
                        <tr><td colspan="7" class="dbp-empty">No encrypted backups created for this context yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($bkList as $b): ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($b['id'] ?? '')) ?></strong></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($b['tenant_id'] ?? '')) ?></td>
                                <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($b['mode'] ?? 'full'))) ?></span></td>
                                <td class="dbp-mono dbp-small"><?= (int)($b['files_count'] ?? 0) ?> (<?= (int)($b['files_deduped'] ?? 0) ?> dedup)</td>
                                <td class="dbp-mono dbp-small"><?= View::escape(substr((string)($b['archive_sha256'] ?? ''), 0, 12)) ?>…</td>
                                <td><span class="dbp-pill pill-ok"><?= View::escape(strtoupper((string)($b['status'] ?? 'verified'))) ?></span></td>
                                <td><button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-bk-verify="<?= View::escape((string)($b['id'] ?? '')) ?>">Verify</button></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>

        <form id="dbpBackupRestoreForm" class="dbp-form-grid">
            <select name="backup_id" class="dbp-select" required aria-label="Select backup to restore">
                <option value="">Select Backup Snapshot…</option>
                <?php foreach ($bkList as $b): ?>
                    <option value="<?= View::escape((string)($b['id'] ?? '')) ?>"><?= View::escape((string)($b['id'] ?? '') . ' · ' . (string)($b['tenant_id'] ?? '') . ' (' . (string)($b['mode'] ?? '') . ')') ?></option>
                <?php endforeach; ?>
            </select>
            <div class="dbp-actions-cell">
                <label class="dbp-check-label"><input type="checkbox" name="r_files" checked> Files</label>
                <label class="dbp-check-label"><input type="checkbox" name="r_databases"> DBs</label>
                <label class="dbp-check-label"><input type="checkbox" name="r_vhosts"> Vhosts</label>
                <label class="dbp-check-label"><input type="checkbox" name="r_dns"> DNS</label>
                <label class="dbp-check-label"><input type="checkbox" name="r_mail"> Mail</label>
            </div>
            <button type="submit" class="dbp-btn-primary">Verify &amp; Restore Selected</button>
        </form>
        <pre id="dbpBackupResult" class="dbp-diff-meta dbp-mono" hidden></pre>
    </div>

    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Storage Targets (Local <code>0700</code>, S3 &amp; Backblaze B2)</h2>
                <p class="dbp-muted dbp-small">Cloud credentials are encrypted at rest in <code>SecretsVault</code> and never returned in API or UI responses.</p>
            </div>
        </div>

        <form id="dbpBackupTargetForm" class="dbp-form-grid">
            <input type="text" name="name" placeholder="Target name (e.g. b2-offsite)" required maxlength="64" class="dbp-input">
            <select name="type" class="dbp-select" aria-label="Target type">
                <option value="local">Local (0700)</option>
                <option value="s3">S3-Compatible</option>
                <option value="b2">Backblaze B2</option>
            </select>
            <input type="url" name="endpoint" placeholder="https://s3.us-west-004.backblazeb2.com" class="dbp-input">
            <input type="text" name="bucket" placeholder="Bucket name" class="dbp-input">
            <input type="text" name="access_key" placeholder="Access key (encrypted)" autocomplete="off" class="dbp-input">
            <input type="password" name="secret_key" placeholder="Secret key (encrypted)" autocomplete="new-password" class="dbp-input">
            <button type="submit" class="dbp-btn-primary">Save Target</button>
        </form>

        <div class="dbp-table-wrap">
            <table class="dbp-table">
                <thead>
                    <tr>
                        <th>Name</th>
                        <th>Type</th>
                        <th>Tenant</th>
                        <th>Bucket / Path</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if ($bkTargets === []): ?>
                        <tr><td colspan="4" class="dbp-empty">Using default local 0700 backup directory.</td></tr>
                    <?php else: ?>
                        <?php foreach ($bkTargets as $tg): ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($tg['name'] ?? '')) ?></strong></td>
                                <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($tg['type'] ?? 'local'))) ?></span></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($tg['tenant_id'] ?? 'global')) ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($tg['bucket'] ?? ($tg['path'] ?? ''))) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</section>
