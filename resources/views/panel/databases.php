<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/partials/field_helpers.php';

$dbsList = is_array($databases ?? null) ? $databases : [];
$tenantsList = is_array($tenants ?? null) ? $tenants : [];
$engInfo = is_array($dbEngines ?? null) ? $dbEngines : [];
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
?>
<!-- Tenant Database Management Suite (MySQL/MariaDB & PostgreSQL) -->
<section id="sec-databases" class="dbp-section" hidden>
    <?php if (!empty($isAdminCtx) && is_array($hostInventory ?? null)): ?>
        <?php $hostDatabases = is_array($hostInventory['databases'] ?? null) ? $hostInventory['databases'] : []; ?>
        <div id="dbpHostDatabasesCard" class="dbp-card">
            <div class="dbp-card-head">
                <div>
                    <h2>Live Server Databases (Active on Host)</h2>
                    <p class="dbp-muted dbp-small">Read-only inventory of live databases actively serving this host (MongoDB, SQLite, and local MariaDB/PostgreSQL when running). Credentials are never displayed; system databases are strictly protected.</p>
                </div>
                <div class="dbp-actions-cell">
                    <span id="dbpHostDatabasesCount" class="dbp-pill pill-ok"><?= count($hostDatabases) ?> active</span>
                    <button type="button" id="dbpRefreshDbDiscoveryBtn" class="dbp-btn-secondary dbp-btn-sm">Refresh Inventory</button>
                </div>
            </div>

            <div class="dbp-table-wrap">
                <table id="dbpHostDatabasesTable" class="dbp-table">
                    <thead>
                        <tr>
                            <th>Database</th>
                            <th>Engine</th>
                            <th>Role / Service</th>
                            <th>Endpoint / Path</th>
                            <th>Collections / Tables</th>
                            <th>Storage Size</th>
                            <th>Status / Protection</th>
                        </tr>
                    </thead>
                    <tbody id="dbpHostDatabasesBody">
                        <?php if ($hostDatabases === []): ?>
                            <tr><td colspan="7" class="dbp-empty">No live host databases discovered.</td></tr>
                        <?php else: ?>
                            <?php foreach ($hostDatabases as $hdb): ?>
                                <?php
                                    $cnt = $hdb['collections_or_tables'] ?? null;
                                    $objCnt = $hdb['objects_count'] ?? null;
                                    $cntText = $cnt !== null ? (string)(int)$cnt : '—';
                                    if ($objCnt !== null) {
                                        $cntText .= ' (' . (int)$objCnt . ' docs)';
                                    }
                                    $isActive = strtolower((string)($hdb['status'] ?? 'active')) === 'active';
                                ?>
                                <tr>
                                    <td class="dbp-mono"><strong><?= View::escape((string)($hdb['name'] ?? '')) ?></strong></td>
                                    <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($hdb['engine'] ?? ''))) ?></span></td>
                                    <td class="dbp-small"><?= View::escape((string)($hdb['role'] ?? '')) ?></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape((string)($hdb['endpoint'] ?? '')) ?></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape($cntText) ?></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape((string)($hdb['size_human'] ?? '0 B')) ?></td>
                                    <td class="dbp-actions-cell">
                                        <span class="dbp-pill <?= $isActive ? 'pill-ok' : 'pill-warn' ?>"><?= $isActive ? 'ACTIVE' : View::escape(strtoupper((string)($hdb['status'] ?? 'OFFLINE'))) ?></span>
                                        <?php if (!empty($hdb['protected'])): ?>
                                            <span class="dbp-pill pill-warn">PROTECTED · READ-ONLY</span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>

    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Database Management Suite (MySQL/MariaDB &amp; PostgreSQL)</h2>
                <p class="dbp-muted dbp-small">Strict tenant-prefixed identifiers (<code>^[a-z0-9_]{1,48}$</code>), least-privilege grants, <code>localhost</code> default allowlist, and <code>0600</code> logical dumps.</p>
            </div>
            <div class="dbp-actions-cell">
                <span class="dbp-pill <?= !empty($engInfo['mongodb_ext']) ? 'pill-ok' : 'pill-warn' ?>">MongoDB 8.0: <?= !empty($engInfo['mongodb_ext']) ? 'READY' : 'N/A' ?></span>
                <span class="dbp-pill <?= !empty($engInfo['mysql_client']) ? 'pill-ok' : 'pill-warn' ?>">MySQL/MariaDB: <?= !empty($engInfo['mysql_client']) ? 'READY' : 'N/A' ?></span>
                <span class="dbp-pill <?= !empty($engInfo['psql_client']) ? 'pill-ok' : 'pill-warn' ?>">PostgreSQL: <?= !empty($engInfo['psql_client']) ? 'READY' : 'N/A' ?></span>
                <?php if (!empty($isAdminCtx) && empty($engInfo['mysql_client'])): ?>
                    <button type="button" id="dbpInstallMariaDbBtn" class="dbp-btn-secondary dbp-btn-sm">Install MariaDB</button>
                <?php endif; ?>
                <?php if (!empty($isAdminCtx) && empty($engInfo['psql_client'])): ?>
                    <button type="button" id="dbpInstallPostgresBtn" class="dbp-btn-secondary dbp-btn-sm">Install PostgreSQL</button>
                <?php endif; ?>
                <?php if (!empty($engInfo['db_admin_url'])): ?>
                    <a href="<?= View::escape((string)$engInfo['db_admin_url']) ?>" target="_blank" rel="noopener noreferrer" class="dbp-btn-secondary dbp-btn-sm">DB Admin UI</a>
                <?php endif; ?>
            </div>
        </div>

        <?php if (!empty($isAdminCtx)): ?>
            <div class="dbp-divider-top">
                <h3>Quick Create: MongoDB 8.0 Database + User (Recommended)</h3>
                <p class="dbp-muted dbp-small">Creates an isolated MongoDB database with a least-privilege <code>readWrite</code> user and a strong auto-generated password shown <strong>only once</strong>. Control-plane databases (<code>dreambox_nexus</code>, <code>dbpanel</code>) are protected.</p>
                <form id="dbpMongoCreateForm" class="dbp-guided-form">
                    <div class="dbp-form-grid">
                        <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', 'dbpMongoTenant', true, true) ?>
                        <?= dbp_field_open('Short Database Name', 'dbpMongoName', 'Database Name', 'We automatically prefix this with your Customer Account name so databases never collide. Example: "shop" becomes "acme_shop".', true) ?>
                        <input type="text" id="dbpMongoName" name="name" data-dbp-sanitize="osuser" placeholder="e.g. shop" required maxlength="36" class="dbp-input dbp-mono">
                        <?= dbp_field_close('Example: shop or crm (lowercase letters, numbers, underscores).') ?>
                        <?= dbp_field_open('Username Suffix (Optional)', 'dbpMongoUser', 'Database Username', 'Leave blank to match the database name automatically.') ?>
                        <input type="text" id="dbpMongoUser" name="username" data-dbp-sanitize="osuser" placeholder="Auto-matches DB name" maxlength="36" class="dbp-input dbp-mono">
                        <?= dbp_field_close('Optional. Auto-prefixed to your account.') ?>
                    </div>
                    <div class="dbp-form-actions">
                        <button type="submit" id="dbpMongoCreateBtn" class="dbp-btn-primary">Create MongoDB Database &amp; Show Credentials</button>
                    </div>
                </form>
                <div id="dbpMongoCredBox" class="dbp-preflight-card is-ok" hidden></div>
            </div>
        <?php endif; ?>

        <div class="dbp-divider-top">
            <h3>MySQL / MariaDB &amp; PostgreSQL Databases</h3>
        </div>

        <form id="dbpDbCreateForm" class="dbp-form-grid">
            <select name="engine" class="dbp-select" aria-label="Database engine">
                <option value="mysql">MySQL / MariaDB</option>
                <option value="postgres">PostgreSQL</option>
            </select>
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', 'dbpDbTenant', true, true) ?>
            <input type="text" name="name" placeholder="DB name suffix (e.g. app)" required maxlength="36" class="dbp-input">
            <input type="text" name="username" placeholder="Username suffix (optional)" maxlength="36" class="dbp-input">
            <input type="text" name="allowlist" value="localhost" placeholder="IP allowlist (default: localhost)" class="dbp-input">
            <button type="submit" class="dbp-btn-primary">Provision Database</button>
        </form>

        <div id="dbpDbSecretResult" class="dbp-diff-meta" hidden></div>

        <div class="dbp-table-wrap">
            <table id="dbpDatabasesTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Database</th>
                        <th>Engine</th>
                        <th>Tenant</th>
                        <th>User</th>
                        <th>Allowlist</th>
                        <th>Dumps</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody id="dbpDatabasesBody">
                    <?php if ($dbsList === []): ?>
                        <tr><td colspan="7" class="dbp-empty">No tenant databases provisioned for this context yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($dbsList as $dbItem): ?>
                            <?php
                                $dbId = (string)($dbItem['id'] ?? '');
                                $dbName = (string)($dbItem['name'] ?? '');
                                $allowArr = is_array($dbItem['allowlist'] ?? null) ? $dbItem['allowlist'] : ['localhost'];
                                $dumpsArr = is_array($dbItem['dumps'] ?? null) ? $dbItem['dumps'] : [];
                            ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape($dbName) ?></strong></td>
                                <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($dbItem['engine'] ?? 'mysql'))) ?></span></td>
                                <td class="dbp-mono"><?= View::escape((string)($dbItem['tenant_slug'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($dbItem['username'] ?? '')) ?> (v<?= (int)($dbItem['password_version'] ?? 1) ?>)</td>
                                <td class="dbp-mono dbp-small"><?= View::escape(implode(', ', $allowArr)) ?></td>
                                <td class="dbp-mono"><?= count($dumpsArr) ?></td>
                                <td class="dbp-actions-cell">
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-db-dump="<?= View::escape($dbId) ?>">Dump</button>
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-db-rotate="<?= View::escape($dbId) ?>">Rotate PW</button>
                                    <button type="button" class="dbp-btn-danger dbp-btn-sm" data-dbp-db-drop="<?= View::escape($dbId) ?>">Drop</button>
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
                <h2>Remote IP Allowlist &amp; Restore</h2>
                <p class="dbp-muted dbp-small">Wildcards (<code>%</code>, <code>0.0.0.0/0</code>) are unconditionally blocked. Restores are strictly jailed to the tenant's <code>0700</code> backup directory.</p>
            </div>
        </div>

        <form id="dbpDbAllowlistForm" class="dbp-form-grid">
            <select name="db_id" class="dbp-select" required aria-label="Select database">
                <option value="">Select Database…</option>
                <?php foreach ($dbsList as $dbItem): ?>
                    <option value="<?= View::escape((string)($dbItem['id'] ?? '')) ?>"><?= View::escape((string)($dbItem['name'] ?? '')) ?></option>
                <?php endforeach; ?>
            </select>
            <input type="text" name="allowlist" placeholder="localhost, 203.0.113.10/32" required class="dbp-input">
            <button type="submit" class="dbp-btn-primary">Update Allowlist</button>
        </form>

        <div class="dbp-table-wrap">
            <table id="dbpDbDumpsTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Database</th>
                        <th>Dump File</th>
                        <th>Size</th>
                        <th>Perms</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody id="dbpDbDumpsBody">
                    <?php $hasDump = false; ?>
                    <?php foreach ($dbsList as $dbItem): ?>
                        <?php foreach ((array)($dbItem['dumps'] ?? []) as $dm): $hasDump = true; ?>
                            <tr>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($dbItem['name'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($dm['filename'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= (int)($dm['size_bytes'] ?? 0) ?> B</td>
                                <td><span class="dbp-pill pill-ok"><?= View::escape((string)($dm['perms'] ?? '0600')) ?></span></td>
                                <td>
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-db-restore="<?= View::escape((string)($dbItem['id'] ?? '')) ?>" data-dbp-dump-file="<?= View::escape((string)($dm['filename'] ?? '')) ?>">Restore</button>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endforeach; ?>
                    <?php if (!$hasDump): ?>
                        <tr><td colspan="5" class="dbp-empty">No logical dumps created yet.</td></tr>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</section>
