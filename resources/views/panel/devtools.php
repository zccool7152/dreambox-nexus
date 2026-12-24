<?php
declare(strict_types=1);

use Nexus\View\View;

$gitList = is_array($gitPipelines ?? null) ? $gitPipelines : [];
$stgList = is_array($stagingEnvs ?? null) ? $stagingEnvs : [];
$cronList = is_array($cronJobs ?? null) ? $cronJobs : [];
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
?>
<!-- Developer Workflows: Git Deploys, One-Click Staging & User-Space Cron -->
<div class="dbp-card">
    <div class="dbp-card-head">
        <div>
            <h2>Git Deploy Pipelines (HMAC Webhooks &amp; Atomic Rollback)</h2>
            <p class="dbp-muted dbp-small">Runs strictly inside Tier 1 tenant space. Webhook secrets are encrypted in <code>SecretsVault</code> and never displayed.</p>
        </div>
        <span class="dbp-pill pill-info"><?= count($gitList) ?> pipelines</span>
    </div>

    <form id="dbpGitDeployForm" class="dbp-form-grid">
        <input type="text" name="slug" placeholder="Pipeline slug" required maxlength="40" class="dbp-input">
        <input type="text" name="tenant_slug" placeholder="Tenant slug" value="<?= View::escape($defaultTenant) ?>" required maxlength="32" class="dbp-input">
        <input type="text" name="repo_url" placeholder="https://github.com/org/repo.git" required class="dbp-input">
        <input type="text" name="branch" value="main" placeholder="Branch" required class="dbp-input">
        <select name="auth_type" class="dbp-select" aria-label="Git auth type">
            <option value="public">public</option>
            <option value="https_pat">https_pat</option>
            <option value="ssh_deploy_key">ssh_deploy_key</option>
        </select>
        <input type="password" name="webhook_secret" placeholder="Webhook HMAC secret (optional)" autocomplete="new-password" class="dbp-input">
        <button type="submit" class="dbp-btn-primary">Save Pipeline</button>
    </form>

    <div class="dbp-table-wrap">
        <table id="dbpGitDeploysTable" class="dbp-table">
            <thead>
                <tr>
                    <th>Slug</th>
                    <th>Branch</th>
                    <th>Active Release</th>
                    <th>Status</th>
                    <th>Actions</th>
                </tr>
            </thead>
            <tbody id="dbpGitDeploysBody">
                <?php if ($gitList === []): ?>
                    <tr><td colspan="5" class="dbp-empty">No Git deploy pipelines configured yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($gitList as $gp): ?>
                        <?php $gId = (string)($gp['id'] ?? ''); ?>
                        <tr>
                            <td class="dbp-mono"><strong><?= View::escape((string)($gp['slug'] ?? '')) ?></strong></td>
                            <td class="dbp-mono dbp-small"><?= View::escape((string)($gp['branch'] ?? 'main')) ?></td>
                            <td class="dbp-mono dbp-small"><?= View::escape((string)($gp['active_release_id'] ?? '—')) ?></td>
                            <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($gp['status'] ?? 'configured'))) ?></span></td>
                            <td class="dbp-actions-cell">
                                <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-git-deploy="<?= View::escape($gId) ?>">Deploy Now</button>
                                <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-git-rollback="<?= View::escape($gId) ?>">Rollback</button>
                            </td>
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
            <h2>One-Click Staging / Site Cloning</h2>
            <p class="dbp-muted dbp-small">Provisions an isolated staging subdomain and vhost via <code>reload_vhost</code> with controlled promote-to-production.</p>
        </div>
        <span class="dbp-pill pill-info"><?= count($stgList) ?> envs</span>
    </div>

    <form id="dbpStagingForm" class="dbp-form-grid">
        <input type="text" name="tenant_slug" placeholder="Tenant slug" value="<?= View::escape($defaultTenant) ?>" required class="dbp-input">
        <input type="text" name="source_domain" placeholder="Production domain" required class="dbp-input">
        <input type="text" name="staging_domain" placeholder="staging.example.com" required class="dbp-input">
        <select name="mode" class="dbp-select" aria-label="Staging vhost mode">
            <option value="static">static</option>
            <option value="php_fpm">php_fpm</option>
            <option value="reverse_proxy">reverse_proxy</option>
        </select>
        <input type="text" name="source_db" placeholder="Source DB (optional)" class="dbp-input">
        <input type="text" name="staging_db" placeholder="Staging DB (optional)" class="dbp-input">
        <button type="submit" class="dbp-btn-primary">Clone to Staging</button>
    </form>

    <div class="dbp-table-wrap">
        <table id="dbpStagingTable" class="dbp-table">
            <thead>
                <tr>
                    <th>Staging Domain</th>
                    <th>Source Domain</th>
                    <th>Status</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody id="dbpStagingBody">
                <?php if ($stgList === []): ?>
                    <tr><td colspan="4" class="dbp-empty">No staging environments provisioned yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($stgList as $se): ?>
                        <tr>
                            <td class="dbp-mono"><strong><?= View::escape((string)($se['staging_domain'] ?? '')) ?></strong></td>
                            <td class="dbp-mono dbp-small"><?= View::escape((string)($se['source_domain'] ?? '')) ?></td>
                            <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($se['status'] ?? 'active'))) ?></span></td>
                            <td>
                                <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-stg-promote="<?= View::escape((string)($se['id'] ?? '')) ?>">Promote</button>
                            </td>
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
            <h2>User-Space Cron / <code>systemd --user</code> Timers</h2>
            <p class="dbp-muted dbp-small">Validates 5-field POSIX schedules or <code>@hourly/@daily/@weekly/@monthly</code>; blocks privilege escalation.</p>
        </div>
        <span class="dbp-pill pill-info"><?= count($cronList) ?> jobs</span>
    </div>

    <form id="dbpCronForm" class="dbp-form-grid">
        <input type="text" name="slug" placeholder="Job slug" required maxlength="40" class="dbp-input">
        <input type="text" name="tenant_slug" placeholder="Tenant slug" value="<?= View::escape($defaultTenant) ?>" required class="dbp-input">
        <input type="text" name="schedule" placeholder="*/15 * * * * or @daily" required class="dbp-input">
        <input type="text" name="command" placeholder="/usr/bin/php /srv/tenants/.../cron.php" required class="dbp-input">
        <button type="submit" class="dbp-btn-primary">Save Cron Job</button>
    </form>

    <div class="dbp-table-wrap">
        <table id="dbpCronTable" class="dbp-table">
            <thead>
                <tr>
                    <th>Slug</th>
                    <th>Schedule</th>
                    <th>Command</th>
                    <th>Last Run</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody id="dbpCronBody">
                <?php if ($cronList === []): ?>
                    <tr><td colspan="5" class="dbp-empty">No scheduled jobs configured yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($cronList as $cj): ?>
                        <tr>
                            <td class="dbp-mono"><strong><?= View::escape((string)($cj['slug'] ?? '')) ?></strong></td>
                            <td class="dbp-mono dbp-small"><?= View::escape((string)($cj['schedule'] ?? '')) ?></td>
                            <td class="dbp-mono dbp-small"><?= View::escape((string)($cj['command'] ?? '')) ?></td>
                            <td class="dbp-mono dbp-small"><?= View::escape((string)($cj['last_run_at'] ?? '—')) ?></td>
                            <td>
                                <button type="button" class="dbp-btn-danger dbp-btn-sm" data-dbp-del-cron="<?= View::escape((string)($cj['id'] ?? '')) ?>">Delete</button>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
