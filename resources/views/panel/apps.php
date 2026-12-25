<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/partials/field_helpers.php';

$appsList = is_array($apps ?? null) ? $apps : [];
$tenantsList = is_array($tenants ?? null) ? $tenants : [];
$caps = is_array($runtimeCaps ?? null) ? $runtimeCaps : [];
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
?>
<!-- Tier 1 User-Space Applications, Rootless Containers & Multi-PHP -->
<section id="sec-apps" class="dbp-section" hidden>
    <?php if (!empty($isAdminCtx) && is_array($hostInventory ?? null)): ?>
        <?php
            $hServices = is_array($hostInventory['services'] ?? null) ? $hostInventory['services'] : [];
            $hRepos = is_array($hostInventory['git_repos'] ?? null) ? $hostInventory['git_repos'] : [];
            $hCron = is_array($hostInventory['cron_jobs'] ?? null) ? $hostInventory['cron_jobs'] : [];
        ?>
        <div id="dbpHostAppsCard" class="dbp-card">
            <div class="dbp-card-head">
                <div>
                    <h2>Live Server Services, Connected Git Repos &amp; Host Cron (Discovered)</h2>
                    <p class="dbp-muted dbp-small">Read-only overview of running host daemons, their privilege tiers (root vs unprivileged), connected Nexus Git repositories (zero tokens), and <code>/etc/cron.d</code> schedules.</p>
                </div>
                <div class="dbp-actions-cell">
                    <span class="dbp-pill pill-ok"><?= count($hServices) ?> services</span>
                    <span class="dbp-pill pill-info"><?= count($hRepos) ?> repos</span>
                    <span class="dbp-pill pill-info"><?= count($hCron) ?> cron jobs</span>
                </div>
            </div>

            <h3>Active Host Services &amp; Privilege Tiers</h3>
            <div class="dbp-table-wrap">
                <table class="dbp-table">
                    <thead>
                        <tr>
                            <th>Service</th>
                            <th>Role</th>
                            <th>Run User</th>
                            <th>Privilege Tier</th>
                            <th>Endpoint</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if ($hServices === []): ?>
                            <tr><td colspan="6" class="dbp-empty">No host services detected.</td></tr>
                        <?php else: ?>
                            <?php foreach ($hServices as $hs): ?>
                                <tr>
                                    <td class="dbp-mono"><strong><?= View::escape((string)($hs['name'] ?? '')) ?></strong></td>
                                    <td class="dbp-small"><?= View::escape((string)($hs['runtime'] ?? '')) ?></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape((string)($hs['run_user'] ?? '')) ?></td>
                                    <td><span class="dbp-pill <?= str_contains((string)($hs['privilege_tier'] ?? ''), 'Tier 2') ? 'pill-warn' : 'pill-info' ?>"><?= View::escape((string)($hs['privilege_tier'] ?? '')) ?></span></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape((string)($hs['endpoint'] ?? '')) ?></td>
                                    <td><span class="dbp-pill <?= ($hs['status'] ?? '') === 'active' ? 'pill-ok' : 'pill-warn' ?>"><?= View::escape(strtoupper((string)($hs['status'] ?? 'unknown'))) ?></span></td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>

            <div class="dbp-divider-top">
                <h3>Connected Nexus Git Repositories</h3>
                <div class="dbp-table-wrap">
                    <table class="dbp-table">
                        <thead>
                            <tr>
                                <th>Repository</th>
                                <th>Provider</th>
                                <th>Branch</th>
                                <th>Visibility</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if ($hRepos === []): ?>
                                <tr><td colspan="4" class="dbp-empty">No connected Git repositories found.</td></tr>
                            <?php else: ?>
                                <?php foreach ($hRepos as $hr): ?>
                                    <tr>
                                        <td class="dbp-mono"><strong><?= View::escape((string)($hr['full_name'] ?? $hr['name'] ?? '')) ?></strong></td>
                                        <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($hr['provider'] ?? 'GIT'))) ?></span></td>
                                        <td class="dbp-mono dbp-small"><?= View::escape((string)($hr['default_branch'] ?? 'main')) ?></td>
                                        <td class="dbp-small"><?= View::escape(strtoupper((string)($hr['visibility'] ?? 'private'))) ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="dbp-divider-top">
                <h3>Active Host Cron Jobs (<code>/etc/cron.d</code>)</h3>
                <div class="dbp-table-wrap">
                    <table class="dbp-table">
                        <thead>
                            <tr>
                                <th>File</th>
                                <th>Schedule</th>
                                <th>User</th>
                                <th>Command</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if ($hCron === []): ?>
                                <tr><td colspan="4" class="dbp-empty">No cron entries found in <code>/etc/cron.d</code>.</td></tr>
                            <?php else: ?>
                                <?php foreach ($hCron as $hcj): ?>
                                    <tr>
                                        <td class="dbp-mono dbp-small"><?= View::escape((string)($hcj['file'] ?? '')) ?></td>
                                        <td class="dbp-mono dbp-small"><?= View::escape((string)($hcj['schedule'] ?? '')) ?></td>
                                        <td class="dbp-mono dbp-small"><?= View::escape((string)($hcj['user'] ?? '')) ?></td>
                                        <td class="dbp-mono dbp-small"><?= View::escape((string)($hcj['command'] ?? '')) ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    <?php endif; ?>

    <!-- 1. Tier 1 Capabilities & Managed Apps -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Tier 1 User-Space Apps &amp; Rootless Containers</h2>
                <p class="dbp-muted dbp-small">
                    Isolated <code>systemd --user</code> units &amp; rootless Podman with cgroup v2 CPU/RAM/Tasks limits.
                    Root <code>/var/run/docker.sock</code> is unconditionally blocked.
                </p>
            </div>
            <span class="dbp-pill <?= !empty($caps['cgroup_v2']) ? 'pill-ok' : 'pill-warn' ?>">
                cgroup v2: <?= !empty($caps['cgroup_v2']) ? 'READY' : 'UNAVAILABLE' ?>
            </span>
        </div>

        <div class="dbp-table-wrap">
            <table id="dbpAppsTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>App Slug</th>
                        <th>Runtime</th>
                        <th>Tenant</th>
                        <th>Cgroup Caps</th>
                        <th>Port / PHP</th>
                        <th>Status</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody id="dbpAppsBody">
                    <?php if ($appsList === []): ?>
                        <tr><td colspan="7" class="dbp-empty">No user-space apps or containers configured for this context yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($appsList as $appItem): ?>
                            <?php
                                $aId = (string)($appItem['id'] ?? '');
                                $aSlug = (string)($appItem['slug'] ?? '');
                                $aRt = (string)($appItem['runtime'] ?? '');
                                $aSpec = is_array($appItem['spec'] ?? null) ? $appItem['spec'] : [];
                                $aStatus = (string)($appItem['status'] ?? 'configured');
                                $aPill = $aStatus === 'running' ? 'pill-ok' : ($aStatus === 'stopped' ? 'pill-warn' : 'pill-info');
                                $portInfo = ':' . (int)($aSpec['port'] ?? 8080);
                                if ($aRt === 'php' && !empty($appItem['php_version'])) {
                                    $portInfo .= ' · PHP ' . (string)$appItem['php_version'];
                                }
                            ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape($aSlug) ?></strong></td>
                                <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper($aRt)) ?></span></td>
                                <td class="dbp-mono"><?= View::escape((string)($appItem['tenant_slug'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= (int)($aSpec['memory_max_mb'] ?? 256) ?>M · <?= (int)($aSpec['cpu_quota_pct'] ?? 100) ?>% · <?= (int)($aSpec['tasks_max'] ?? 128) ?> tasks</td>
                                <td class="dbp-mono dbp-small"><?= View::escape($portInfo) ?></td>
                                <td><span class="dbp-pill <?= $aPill ?>"><?= View::escape(strtoupper($aStatus)) ?></span></td>
                                <td class="dbp-actions-cell">
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-app-action="start" data-dbp-app-id="<?= View::escape($aId) ?>">Start</button>
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-app-action="restart" data-dbp-app-id="<?= View::escape($aId) ?>">Restart</button>
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-app-action="stop" data-dbp-app-id="<?= View::escape($aId) ?>">Stop</button>
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-app-action="logs" data-dbp-app-id="<?= View::escape($aId) ?>">Logs</button>
                                    <button type="button" class="dbp-btn-danger dbp-btn-sm" data-dbp-del-app="<?= View::escape($aId) ?>" data-dbp-app-slug="<?= View::escape($aSlug) ?>">Delete</button>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>

        <pre id="dbpAppLogsBox" class="dbp-code-preview" hidden></pre>
    </div>

    <?php if (!empty($isAdminCtx)): ?>
    <!-- Visual PHP 8.4 Server Tuning (Tier 2 Safe Test & Auto-Rollback) -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Visual PHP 8.4 Server Tuning</h2>
                <p class="dbp-muted dbp-small">Change upload limits, memory, and timeout safely with simple dropdowns. Every change is tested with <code>php-fpm8.4 -t</code> and automatically rolled back on error.</p>
            </div>
            <?= dbp_impact_badge('reload', 'Zero-Downtime Reload') ?>
        </div>

        <form id="dbpPhpServerTuneForm" class="dbp-guided-form">
            <div class="dbp-form-grid">
                <?= dbp_field_open('Max Upload Size', 'dbpPhpTuneUpload', 'Max File Upload Size', 'Largest single file a visitor or admin can upload in WordPress or PHP forms.', true) ?>
                <select id="dbpPhpTuneUpload" name="upload_max_filesize" class="dbp-select">
                    <option value="16M">16 MB (small sites)</option>
                    <option value="32M" selected>32 MB (recommended)</option>
                    <option value="64M">64 MB (WordPress media)</option>
                    <option value="128M">128 MB (large uploads)</option>
                    <option value="256M">256 MB (backups / video)</option>
                </select>
                <?= dbp_field_close('Keep Post Max Size equal or larger.') ?>

                <?= dbp_field_open('Post Max Size', 'dbpPhpTunePost', 'POST Max Size', 'Maximum total size of an HTTP form submission (including uploaded files). Usually matches or exceeds Max Upload Size.', true) ?>
                <select id="dbpPhpTunePost" name="post_max_size" class="dbp-select">
                    <option value="16M">16 MB</option>
                    <option value="32M" selected>32 MB (recommended)</option>
                    <option value="64M">64 MB</option>
                    <option value="128M">128 MB</option>
                    <option value="256M">256 MB</option>
                </select>
                <?= dbp_field_close('Should be >= Max Upload Size.') ?>

                <?= dbp_field_open('PHP Memory Limit', 'dbpPhpTuneMem', 'Memory Limit', 'Maximum RAM a single PHP request is allowed to use. Raise to 512M for heavy WordPress builders or imports.', true) ?>
                <select id="dbpPhpTuneMem" name="memory_limit" class="dbp-select">
                    <option value="128M">128 MB (lightweight)</option>
                    <option value="256M" selected>256 MB (recommended)</option>
                    <option value="512M">512 MB (heavy apps)</option>
                    <option value="1024M">1 GB (imports/exports)</option>
                </select>
                <?= dbp_field_close('Default: 256 MB.') ?>

                <?= dbp_field_open('Max Execution Time', 'dbpPhpTuneExec', 'Execution Timeout', 'How long a PHP script may run before stopping safely (in seconds).', true) ?>
                <select id="dbpPhpTuneExec" name="max_execution_time" class="dbp-select">
                    <option value="30">30 seconds</option>
                    <option value="60" selected>60 seconds (recommended)</option>
                    <option value="120">120 seconds</option>
                    <option value="300">300 seconds (5 min)</option>
                </select>
                <?= dbp_field_close('Default: 60s.') ?>

                <?= dbp_field_open('Max Input Vars', 'dbpPhpTuneVars', 'Max Input Variables', 'How many fields a single form can submit (increase to 5000 for large WordPress menus).', true) ?>
                <select id="dbpPhpTuneVars" name="max_input_vars" class="dbp-select">
                    <option value="2000" selected>2,000 (recommended)</option>
                    <option value="5000">5,000 (large forms/menus)</option>
                    <option value="10000">10,000</option>
                </select>
                <?= dbp_field_close('Default: 2,000.') ?>

                <?= dbp_field_open('Display Errors', 'dbpPhpTuneErr', 'Show Errors in Browser', 'Keep Off on live websites so attackers cannot see internal file paths.', true) ?>
                <select id="dbpPhpTuneErr" name="display_errors" class="dbp-select">
                    <option value="Off" selected>Off — Recommended (Secure)</option>
                    <option value="On">On — Temporary Debug Only</option>
                </select>
                <?= dbp_field_close('Always keep Off in production.') ?>
            </div>
            <div class="dbp-form-actions">
                <button type="submit" id="dbpPhpTuneSaveBtn" class="dbp-btn-primary">Test &amp; Apply PHP 8.4 Settings</button>
            </div>
        </form>
        <div id="dbpPhpTuneStatus" class="dbp-preflight-card" hidden></div>
    </div>

    <!-- 1-Click Systemd App Service Deployer (Admin-Only, Non-Root) -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>1-Click Background App Service Deployer (Non-Root)</h2>
                <p class="dbp-muted dbp-small">Deploy a Python, Node.js, or custom app as a managed <code>systemd</code> service running safely as <code>www-data</code> or <code>nexus</code> with memory/CPU caps and <code>127.0.0.1</code> binding.</p>
            </div>
            <?= dbp_impact_badge('safe', 'Isolated Service') ?>
        </div>

        <form id="dbpSystemdAppForm" class="dbp-guided-form">
            <div class="dbp-form-grid">
                <?= dbp_field_open('App Service Name', 'dbpSysAppSlug', 'App Slug', 'Short unique name (lowercase, numbers, dashes). Creates dbpanel-app-<name>.service.', true) ?>
                <input type="text" id="dbpSysAppSlug" name="slug" data-dbp-sanitize="slug" required maxlength="32" placeholder="e.g. my_api" class="dbp-input dbp-mono">
                <?= dbp_field_close('Example: billing_api or docs_bot') ?>

                <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', 'dbpSysAppTenant', true, true) ?>

                <?= dbp_field_open('Runtime', 'dbpSysAppRt', 'App Runtime', 'Type of application you are running.') ?>
                <select id="dbpSysAppRt" name="runtime" class="dbp-select">
                    <option value="python">Python (Flask / FastAPI / Uvicorn)</option>
                    <option value="node">Node.js (Express / Next.js)</option>
                    <option value="php">PHP Worker / Queue</option>
                    <option value="custom">Custom Binary / Script</option>
                </select>
                <?= dbp_field_close('Pick the runtime matching your app.') ?>

                <?= dbp_field_open('Resource Preset', 'dbpSysAppPreset', 'CPU & Memory Caps', 'Sets safe limits so one app can never exhaust server RAM.') ?>
                <select id="dbpSysAppPreset" class="dbp-select">
                    <option value="256:100" selected>Starter — 256 MB RAM / 100% CPU</option>
                    <option value="512:200">Standard — 512 MB RAM / 200% CPU</option>
                    <option value="1024:300">Pro — 1 GB RAM / 300% CPU</option>
                </select>
                <?= dbp_field_close('Default: Starter (256 MB).') ?>

                <?= dbp_field_open('App Folder Path', 'dbpSysAppDir', 'Working Directory', 'Must start with /srv/tenants/ or /opt/.', true) ?>
                <input type="text" id="dbpSysAppDir" name="working_dir" required placeholder="/srv/tenants/my_account/app" class="dbp-input dbp-mono">
                <?= dbp_field_close('Example: /srv/tenants/acme_web/api') ?>

                <?= dbp_field_open('Start Command (Full Path)', 'dbpSysAppExec', 'ExecStart Command', 'Absolute path to binary and arguments. Shell symbols like ; | & are blocked for safety.', true) ?>
                <input type="text" id="dbpSysAppExec" name="exec_start" required placeholder="/usr/bin/python3 app.py" class="dbp-input dbp-mono">
                <?= dbp_field_close('Example: /usr/bin/python3 /opt/myapp/server.py') ?>

                <?= dbp_field_open('Local Port', 'dbpSysAppPort', 'Loopback Port', 'Your app binds to 127.0.0.1:<port>, then wire a Website Reverse Proxy to it.') ?>
                <input type="number" id="dbpSysAppPort" name="port" value="8090" min="1024" max="65535" class="dbp-input">
                <?= dbp_field_close('Range: 1024–65535.') ?>

                <?= dbp_field_open('Run As User', 'dbpSysAppUser', 'Run As Non-Root User', 'Root execution is unconditionally blocked.') ?>
                <select id="dbpSysAppUser" name="run_user" class="dbp-select">
                    <option value="www-data" selected>www-data (recommended)</option>
                    <option value="nexus">nexus</option>
                </select>
                <?= dbp_field_close('Never runs as root.') ?>
            </div>
            <div class="dbp-form-actions">
                <button type="submit" id="dbpSysAppSubmitBtn" class="dbp-btn-primary">Deploy &amp; Start App Service</button>
            </div>
        </form>
        <div id="dbpSysAppStatus" class="dbp-preflight-card" hidden></div>
    </div>
    <?php endif; ?>

    <!-- 2. Deploy User-Space App / Rootless Container -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Deploy App or Rootless Container</h2>
                <p class="dbp-muted dbp-small">Compiles a hardened <code>systemd --user</code> unit with mandatory cgroup limits and loopback-only binding.</p>
            </div>
        </div>

        <form id="dbpAppForm" class="dbp-form-grid">
            <input type="text" name="slug" placeholder="App slug (e.g. api-svc)" required maxlength="40" class="dbp-input">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', 'dbpAppTenant', true, true) ?>
            <select id="dbpAppRuntime" name="runtime" class="dbp-select" aria-label="App runtime">
                <option value="php">PHP (Multi-PHP)</option>
                <option value="node">Node.js</option>
                <option value="python">Python (venv)</option>
                <option value="container">Rootless Container (Podman)</option>
            </select>
            <input type="text" name="working_dir" placeholder="Working dir (/srv/tenants/...)" class="dbp-input">
            <input type="number" name="port" value="8080" min="1024" max="65535" class="dbp-input" title="Loopback port (1024-65535)">
            <input type="number" name="memory_max_mb" value="256" min="64" max="8192" class="dbp-input" title="MemoryMax (MB)">
            <input type="number" name="cpu_quota_pct" value="100" min="10" max="400" class="dbp-input" title="CPUQuota (%)">
            <input type="number" name="tasks_max" value="128" min="16" max="1024" class="dbp-input" title="TasksMax">
            <select name="php_version" class="dbp-select" aria-label="PHP version">
                <option value="8.4">PHP 8.4</option>
                <option value="8.3">PHP 8.3</option>
                <option value="8.2">PHP 8.2</option>
            </select>
            <input type="text" name="entrypoint" placeholder="Entrypoint (server.js / app:app)" class="dbp-input">
            <input type="text" name="image" placeholder="Container image (docker.io/...)" class="dbp-input">
            <input type="number" name="container_port" placeholder="Container port" min="1" max="65535" class="dbp-input">
            <button type="submit" class="dbp-btn-primary">Compile &amp; Save App</button>
        </form>

        <pre id="dbpAppUnitPreview" class="dbp-code-preview" hidden></pre>
    </div>

    <!-- 3. Multi-PHP Version Switcher & Allowlisted php.ini Editor -->
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Multi-PHP Version Switcher &amp; Allowlisted <code>.user.ini</code> Editor</h2>
                <p class="dbp-muted dbp-small">Dangerous directives (<code>disable_functions</code>, <code>open_basedir</code>, <code>auto_prepend_file</code>, <code>extension</code>) are unconditionally blocked.</p>
            </div>
        </div>

        <form id="dbpPhpIniForm" class="dbp-form-grid">
            <select name="app_id" class="dbp-select" required aria-label="Select PHP app">
                <option value="">Select PHP App…</option>
                <?php foreach ($appsList as $appItem): ?>
                    <?php if (($appItem['runtime'] ?? '') === 'php'): ?>
                        <option value="<?= View::escape((string)($appItem['id'] ?? '')) ?>">
                            <?= View::escape((string)($appItem['slug'] ?? '') . ' (' . (string)($appItem['tenant_slug'] ?? '') . ')') ?>
                        </option>
                    <?php endif; ?>
                <?php endforeach; ?>
            </select>
            <select name="php_version" class="dbp-select" aria-label="Target PHP version">
                <option value="8.4">PHP 8.4</option>
                <option value="8.3">PHP 8.3</option>
                <option value="8.2">PHP 8.2</option>
            </select>
            <input type="text" name="memory_limit" value="256M" placeholder="memory_limit (e.g. 256M)" class="dbp-input">
            <input type="text" name="upload_max_filesize" value="32M" placeholder="upload_max_filesize" class="dbp-input">
            <input type="text" name="post_max_size" value="32M" placeholder="post_max_size" class="dbp-input">
            <input type="number" name="max_execution_time" value="60" min="10" max="300" class="dbp-input" title="max_execution_time (s)">
            <input type="number" name="max_input_vars" value="2000" min="100" max="10000" class="dbp-input" title="max_input_vars">
            <input type="text" name="date_timezone" value="UTC" placeholder="date.timezone (UTC)" class="dbp-input">
            <select name="display_errors" class="dbp-select" aria-label="display_errors">
                <option value="Off">display_errors: Off</option>
                <option value="On">display_errors: On</option>
            </select>
            <select name="opcache_enable" class="dbp-select" aria-label="opcache.enable">
                <option value="1">opcache.enable: 1</option>
                <option value="0">opcache.enable: 0</option>
            </select>
            <button type="submit" class="dbp-btn-primary">Update PHP &amp; INI</button>
        </form>
    </div>

    <?php include __DIR__ . '/scaling.php'; ?>

    <?php include __DIR__ . '/devtools.php'; ?>
</section>
