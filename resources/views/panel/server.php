<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/partials/field_helpers.php';
?>
<!-- WHM Server Manager (Admin-Only, Powered by Tier 2 panel-agent Root Daemon) -->
<section id="sec-server" class="dbp-section" hidden>
    <?php if (empty($isAdminCtx)): ?>
        <div class="dbp-card">
            <h2>Server Manager (WHM) — Admin Only</h2>
            <p class="dbp-muted">Switch to the <code>admin:global</code> context to manage server services, firewall rules, cron tasks, timezone, and security updates.</p>
        </div>
    <?php else: ?>
        <!-- 1. Server Health, Resources & Timezone -->
        <div class="dbp-card">
            <div class="dbp-card-head">
                <div>
                    <h2>Server Health &amp; Specifications (WHM)</h2>
                    <p class="dbp-muted dbp-small">Live status retrieved directly from the root <code>panel-agent</code> daemon (zero sudo in web plane).</p>
                </div>
                <div class="dbp-actions-cell">
                    <?= dbp_impact_badge('safe', 'Live · Anti-Lockout') ?>
                    <button type="button" id="dbpSrvRefreshBtn" class="dbp-btn-secondary dbp-btn-sm">Refresh Server</button>
                </div>
            </div>

            <div class="dbp-stats-grid" id="dbpSrvStatsGrid">
                <div class="dbp-stat-card">
                    <span class="dbp-stat-label">Hostname / OS</span>
                    <strong id="dbpSrvHostname" class="dbp-stat-value dbp-mono">Loading…</strong>
                    <span id="dbpSrvOs" class="dbp-stat-hint">—</span>
                </div>
                <div class="dbp-stat-card">
                    <span class="dbp-stat-label">CPU Load &amp; Cores</span>
                    <strong id="dbpSrvLoad" class="dbp-stat-value dbp-mono">—</strong>
                    <span id="dbpSrvUptime" class="dbp-stat-hint">Uptime: —</span>
                </div>
                <div class="dbp-stat-card">
                    <span class="dbp-stat-label">Memory (RAM)</span>
                    <strong id="dbpSrvRam" class="dbp-stat-value dbp-mono">—</strong>
                    <div class="dbp-meter"><div id="dbpSrvRamBar" class="dbp-meter-fill"></div></div>
                </div>
                <div class="dbp-stat-card">
                    <span class="dbp-stat-label">Disk Usage (/)</span>
                    <strong id="dbpSrvDisk" class="dbp-stat-value dbp-mono">—</strong>
                    <div class="dbp-meter"><div id="dbpSrvDiskBar" class="dbp-meter-fill"></div></div>
                </div>
            </div>

            <div id="dbpSrvRebootBanner" class="dbp-preflight-card is-warn" hidden>
                A kernel or core security update requires a server reboot when you are ready.
            </div>

            <form id="dbpSrvTzForm" class="dbp-form-grid dbp-divider-top">
                <?= dbp_field_open(
                    'Server Timezone',
                    'dbpSrvTimezone',
                    'Server Timezone',
                    'Controls the clock used by server logs, scheduled cron jobs, and timestamps across the host. Recommended: UTC for servers, or your local zone such as America/Chicago.',
                    true
                ) ?>
                <select id="dbpSrvTimezone" name="timezone" class="dbp-select" aria-label="Server timezone">
                    <?php foreach (['UTC', 'America/Chicago', 'America/New_York', 'America/Denver', 'America/Los_Angeles', 'America/Phoenix', 'Europe/London', 'Europe/Berlin', 'Asia/Tokyo'] as $tzOpt): ?>
                        <option value="<?= View::escape($tzOpt) ?>"><?= View::escape($tzOpt) ?></option>
                    <?php endforeach; ?>
                </select>
                <?= dbp_field_close('Current timezone is synced automatically when loaded.') ?>
                <div class="dbp-form-actions dbp-align-end">
                    <button type="submit" id="dbpSrvTzSaveBtn" class="dbp-btn-primary">Update Timezone</button>
                </div>
            </form>
        </div>

        <!-- 2. Service Manager (Systemd) -->
        <div class="dbp-card">
            <div class="dbp-card-head">
                <div>
                    <h2>Service Manager (Systemd)</h2>
                    <p class="dbp-muted dbp-small">Safely reload, restart, or inspect live logs for server services. Critical services (<code>ssh</code>, <code>panel-agent</code>) are locked against accidental lockout; Nginx always passes <code>nginx -t</code> before reload.</p>
                </div>
                <?= dbp_impact_badge('reload', 'Pre-Check Protected') ?>
            </div>

            <div class="dbp-table-wrap">
                <table id="dbpSrvServicesTable" class="dbp-table">
                    <thead>
                        <tr>
                            <th>Service &amp; Purpose</th>
                            <th>Status</th>
                            <th>Memory</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody id="dbpSrvServicesBody">
                        <tr><td colspan="4" class="dbp-empty">Open this tab to load live services from <code>panel-agent</code>.</td></tr>
                    </tbody>
                </table>
            </div>

            <div id="dbpSrvLogsWrap" class="dbp-logs-wrap" hidden>
                <div class="dbp-card-head">
                    <strong id="dbpSrvLogsTitle">Service Logs</strong>
                    <button type="button" id="dbpSrvLogsCloseBtn" class="dbp-btn-secondary dbp-btn-sm">Close Logs</button>
                </div>
                <pre id="dbpSrvLogsBox" class="dbp-code-preview"></pre>
            </div>
        </div>

        <!-- 3. Host Firewall (UFW) -->
        <div class="dbp-card">
            <div class="dbp-card-head">
                <div>
                    <h2>Host Firewall (UFW)</h2>
                    <p class="dbp-muted dbp-small">Control which ports and IP addresses can reach your server. SSH (<code>22</code>) and HTTPS (<code>443</code>) are permanently protected from accidental deletion or global blocking.</p>
                </div>
                <span id="dbpSrvFwStatusPill" class="dbp-pill pill-info">LOADING</span>
            </div>

            <form id="dbpSrvFwForm" class="dbp-guided-form">
                <div class="dbp-form-grid">
                    <?= dbp_field_open('Action', 'dbpSrvFwAction', 'Allow vs Block', 'Allow opens a port or lets a trusted IP in. Block (Deny) stops an IP or unwanted port from connecting.') ?>
                    <select id="dbpSrvFwAction" name="action" class="dbp-select">
                        <option value="allow">Allow (Open Port / Trust IP)</option>
                        <option value="deny">Block (Deny IP / Close Port)</option>
                    </select>
                    <?= dbp_field_close('SSH 22 and HTTPS 443 cannot be blocked globally.') ?>

                    <?= dbp_field_open('Port (Optional)', 'dbpSrvFwPort', 'Network Port', 'Leave blank to block/allow an IP on all ports. Common ports: 80 (HTTP), 443 (HTTPS), 587 (SMTP), 993 (IMAP).') ?>
                    <input type="number" id="dbpSrvFwPort" name="port" min="1" max="65535" placeholder="e.g. 587" class="dbp-input">
                    <?= dbp_field_close('1–65535. Optional if blocking an IP.') ?>

                    <?= dbp_field_open('Protocol', 'dbpSrvFwProto', 'TCP vs UDP', 'Most web, mail, and database apps use TCP.') ?>
                    <select id="dbpSrvFwProto" name="proto" class="dbp-select">
                        <option value="tcp">TCP (recommended)</option>
                        <option value="udp">UDP</option>
                        <option value="any">Any</option>
                    </select>
                    <?= dbp_field_close('Use TCP unless instructed otherwise.') ?>

                    <?= dbp_field_open('IP Address (Optional)', 'dbpSrvFwIp', 'Specific IP / CIDR', 'Restrict a rule to one IP (example: 203.0.113.10). Leave blank for any IP.') ?>
                    <input type="text" id="dbpSrvFwIp" name="from_ip" placeholder="e.g. 203.0.113.10" class="dbp-input dbp-mono">
                    <?= dbp_field_close('Wildcards like 0.0.0.0/0 are blocked.') ?>

                    <?= dbp_field_open('Note / Label', 'dbpSrvFwComment', 'Rule Note', 'Short reminder of why this rule exists (example: Mail Submission).') ?>
                    <input type="text" id="dbpSrvFwComment" name="comment" maxlength="64" placeholder="e.g. Mail Submission" class="dbp-input">
                    <?= dbp_field_close('Optional note shown in the table.') ?>
                </div>
                <div class="dbp-form-actions">
                    <button type="submit" id="dbpSrvFwSubmitBtn" class="dbp-btn-primary">Apply Firewall Rule</button>
                </div>
            </form>

            <div class="dbp-table-wrap dbp-divider-top">
                <table id="dbpSrvFwTable" class="dbp-table">
                    <thead>
                        <tr>
                            <th>#</th>
                            <th>Port / Service</th>
                            <th>Action</th>
                            <th>From</th>
                            <th>Note</th>
                            <th>Manage</th>
                        </tr>
                    </thead>
                    <tbody id="dbpSrvFwBody">
                        <tr><td colspan="6" class="dbp-empty">Loading firewall rules…</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- 4. Visual Cron Schedule Builder -->
        <div class="dbp-card">
            <div class="dbp-card-head">
                <div>
                    <h2>Scheduled Tasks (Host Cron Jobs)</h2>
                    <p class="dbp-muted dbp-small">Run scripts automatically on a schedule without memorizing cron syntax. Managed jobs live safely inside <code>/etc/cron.d/dbpanel-*</code>; system jobs are read-only.</p>
                </div>
                <?= dbp_impact_badge('safe', 'Isolated Files') ?>
            </div>

            <form id="dbpSrvCronForm" class="dbp-guided-form">
                <div class="dbp-form-grid">
                    <?= dbp_field_open('Task Name (Slug)', 'dbpSrvCronSlug', 'Task Name', 'Short unique ID using lowercase letters, numbers, dashes, or underscores. Example: nightly_backup.', true) ?>
                    <input type="text" id="dbpSrvCronSlug" name="slug" data-dbp-sanitize="slug" required maxlength="32" placeholder="e.g. nightly_backup" class="dbp-input dbp-mono">
                    <?= dbp_field_close('Saved as /etc/cron.d/dbpanel-<name>.') ?>

                    <?= dbp_field_open('How Often Should It Run?', 'dbpSrvCronPreset', 'Schedule Preset', 'Pick a friendly schedule preset to automatically fill in the 5-field cron expression below.') ?>
                    <select id="dbpSrvCronPreset" class="dbp-select">
                        <option value="*/5 * * * *">Every 5 minutes</option>
                        <option value="*/15 * * * *">Every 15 minutes</option>
                        <option value="0 * * * *">Every hour</option>
                        <option value="0 2 * * *" selected>Daily at 2:00 AM</option>
                        <option value="0 3 * * 0">Weekly on Sunday at 3:00 AM</option>
                        <option value="custom">Custom cron schedule…</option>
                    </select>
                    <?= dbp_field_close('Auto-fills the cron expression.') ?>

                    <?= dbp_field_open('Cron Expression', 'dbpSrvCronSched', '5-Field Cron Expression', 'Format: minute hour day month weekday. Example: 0 2 * * * runs every day at 02:00.', true) ?>
                    <input type="text" id="dbpSrvCronSched" name="schedule" value="0 2 * * *" required class="dbp-input dbp-mono">
                    <?= dbp_field_close('Example: 0 2 * * * (Daily at 2:00 AM).') ?>

                    <?= dbp_field_open('Run As User', 'dbpSrvCronUser', 'Run As Linux User', 'Use www-data for PHP web tasks whenever possible. Only use root for system maintenance.') ?>
                    <select id="dbpSrvCronUser" name="user" class="dbp-select">
                        <option value="www-data" selected>www-data (recommended for web tasks)</option>
                        <option value="nexus">nexus</option>
                        <option value="root">root (system maintenance only)</option>
                    </select>
                    <?= dbp_field_close('Least privilege recommended.') ?>

                    <?= dbp_field_open('Command to Run', 'dbpSrvCronCmd', 'Command', 'Single-line command using full paths. Example: /usr/bin/php /var/www/dreambox-nexus/bin/nexus schedule:run', true) ?>
                    <input type="text" id="dbpSrvCronCmd" name="command" required maxlength="300" placeholder="/usr/bin/php /path/to/script.php" class="dbp-input dbp-mono">
                    <?= dbp_field_close('Always use full paths like /usr/bin/php.') ?>

                    <?= dbp_field_open('Description (Optional)', 'dbpSrvCronDesc', 'Task Description', 'Plain-English note describing what this scheduled task does.') ?>
                    <input type="text" id="dbpSrvCronDesc" name="description" maxlength="120" placeholder="e.g. Run Nexus scheduler" class="dbp-input">
                    <?= dbp_field_close('Shown in the task list below.') ?>
                </div>
                <div class="dbp-form-actions">
                    <button type="submit" id="dbpSrvCronSaveBtn" class="dbp-btn-primary">Save Scheduled Task</button>
                </div>
            </form>

            <div class="dbp-table-wrap dbp-divider-top">
                <table id="dbpSrvCronTable" class="dbp-table">
                    <thead>
                        <tr>
                            <th>File / Task</th>
                            <th>Schedule</th>
                            <th>User</th>
                            <th>Command</th>
                            <th>Manage</th>
                        </tr>
                    </thead>
                    <tbody id="dbpSrvCronBody">
                        <tr><td colspan="5" class="dbp-empty">Loading scheduled tasks…</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- 5. Debian Security Updates -->
        <div class="dbp-card">
            <div class="dbp-card-head">
                <div>
                    <h2>Software &amp; Security Updates (APT)</h2>
                    <p class="dbp-muted dbp-small">Check for pending Debian security patches and apply them safely via the allowlisted Tier 2 broker.</p>
                </div>
                <div class="dbp-actions-cell">
                    <button type="button" id="dbpSrvPkgCheckBtn" class="dbp-btn-secondary dbp-btn-sm">Check for Updates</button>
                    <button type="button" id="dbpSrvPkgApplyBtn" class="dbp-btn-primary dbp-btn-sm">Install Security Updates</button>
                </div>
            </div>
            <pre id="dbpSrvPkgOut" class="dbp-code-preview" hidden></pre>
        </div>
    <?php endif; ?>
</section>
