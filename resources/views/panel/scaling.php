<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/partials/field_helpers.php';

$tenantsList = is_array($tenants ?? null) ? $tenants : [];

$policiesList = is_array($scalingPolicies ?? null) ? $scalingPolicies : [];
$cfToks = is_array($cfTokens ?? null) ? $cfTokens : [];
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
?>
<!-- Horizontal Auto-Scaling & Cloudflare LB Pool Steering -->
<div class="dbp-card">
    <div class="dbp-card-head">
        <div>
            <h2>Horizontal Auto-Scaling &amp; Cloudflare LB Pool Steering</h2>
            <p class="dbp-muted dbp-small">
                Enforces min/max replica bounds, cooldown timers, pre-traffic health checks, and graceful draining before termination.
            </p>
        </div>
        <span class="dbp-pill pill-info"><?= count($policiesList) ?> policies</span>
    </div>

    <form id="dbpScalePolicyForm" class="dbp-form-grid">
        <input type="text" name="app_slug" placeholder="App slug" required maxlength="40" class="dbp-input">
        <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_id', '', true, true) ?>
        <select name="token_secret_id" class="dbp-select" required aria-label="Cloudflare LB token">
            <option value="">Select CF LB Token…</option>
            <?php foreach ($cfToks as $tok): ?>
                <option value="<?= View::escape((string)($tok['id'] ?? '')) ?>">
                    <?= View::escape((string)($tok['name'] ?? '') . ' (' . (string)($tok['scope'] ?? '') . ')') ?>
                </option>
            <?php endforeach; ?>
        </select>
        <input type="text" name="account_id" placeholder="Cloudflare Account ID" required class="dbp-input">
        <input type="text" name="pool_id" placeholder="Cloudflare LB Pool ID" required class="dbp-input">
        <input type="number" name="min_replicas" value="1" min="1" max="50" class="dbp-input" title="Min replicas">
        <input type="number" name="max_replicas" value="4" min="1" max="50" class="dbp-input" title="Max replicas">
        <input type="number" name="cpu_scale_up_pct" value="75" min="50" max="95" class="dbp-input" title="CPU scale-up %">
        <input type="number" name="ram_scale_up_pct" value="80" min="50" max="95" class="dbp-input" title="RAM scale-up %">
        <input type="number" name="cooldown_seconds" value="120" min="30" max="3600" class="dbp-input" title="Cooldown seconds">
        <input type="number" name="drain_seconds" value="15" min="5" max="120" class="dbp-input" title="Drain seconds">
        <input type="text" name="health_check_path" value="/health" placeholder="/health" class="dbp-input">
        <button type="submit" class="dbp-btn-primary">Save Scaling Policy</button>
    </form>

    <div class="dbp-table-wrap">
        <table id="dbpScalePoolsTable" class="dbp-table">
            <thead>
                <tr>
                    <th>App</th>
                    <th>Pool ID</th>
                    <th>Replicas</th>
                    <th>Origins</th>
                    <th>Cooldown</th>
                    <th>Manual Override</th>
                </tr>
            </thead>
            <tbody id="dbpScalePoolsBody">
                <?php if ($policiesList === []): ?>
                    <tr><td colspan="6" class="dbp-empty">No auto-scaling policies configured yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($policiesList as $pol): ?>
                        <?php
                            $pId = (string)($pol['id'] ?? '');
                            $cdActive = !empty($pol['cooldown_active']);
                            $cdRem = (int)($pol['cooldown_remaining_sec'] ?? 0);
                            $originsCount = count(is_array($pol['origins'] ?? null) ? $pol['origins'] : []);
                        ?>
                        <tr>
                            <td class="dbp-mono"><strong><?= View::escape((string)($pol['app_slug'] ?? '')) ?></strong></td>
                            <td class="dbp-mono dbp-small"><?= View::escape(substr((string)($pol['pool_id'] ?? ''), 0, 12)) ?>…</td>
                            <td class="dbp-mono"><?= (int)($pol['current_replicas'] ?? 1) ?> / <?= (int)($pol['min_replicas'] ?? 1) ?>..<?= (int)($pol['max_replicas'] ?? 4) ?></td>
                            <td class="dbp-mono"><?= $originsCount ?></td>
                            <td>
                                <span class="dbp-pill <?= $cdActive ? 'pill-warn' : 'pill-ok' ?>">
                                    <?= $cdActive ? 'COOLDOWN ' . $cdRem . 's' : 'READY' ?>
                                </span>
                            </td>
                            <td class="dbp-actions-cell">
                                <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-scale-policy="<?= View::escape($pId) ?>" data-dbp-scale-action="scale_up">Scale +1</button>
                                <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-scale-policy="<?= View::escape($pId) ?>" data-dbp-scale-action="scale_down">Drain -1</button>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
