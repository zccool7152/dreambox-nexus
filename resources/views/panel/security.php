<?php
declare(strict_types=1);

use Nexus\View\View;

$sec = is_array($securityOverview ?? null) ? $securityOverview : [];
$secRules = is_array($sec['domain_rules'] ?? null) ? $sec['domain_rules'] : [];
$secKeys = is_array($sec['ssh_keys'] ?? null) ? $sec['ssh_keys'] : [];
$waf = is_array($sec['waf'] ?? null) ? $sec['waf'] : ['status' => 'not_installed', 'recent_events' => []];
$f2b = is_array($sec['fail2ban'] ?? null) ? $sec['fail2ban'] : ['installed' => false, 'managed_jails' => ['sshd']];
$snaps = is_array($sec['snapshots'] ?? null) ? $sec['snapshots'] : [];
$sysctlKeys = is_array($sec['allowed_sysctl_keys'] ?? null) ? $sec['allowed_sysctl_keys'] : [];
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
?>
<!-- Security Center UI & Admin-Only Allowlisted Host Controls -->
<section id="sec-security" class="dbp-section" hidden>
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>IP Blocker &amp; Hotlink Protection</h2>
                <p class="dbp-muted dbp-small">Per-domain allow/deny CIDR rules and hotlink guards compiled into declarative Nginx includes. Wildcards and shell metacharacters are rejected.</p>
            </div>
        </div>

        <form id="dbpSecDomainRulesForm" class="dbp-form-grid">
            <input type="text" name="tenant_slug" placeholder="Tenant slug" value="<?= View::escape($defaultTenant) ?>" required maxlength="32" class="dbp-input">
            <input type="text" name="domain" placeholder="Domain (e.g. example.com)" required class="dbp-input">
            <input type="text" name="deny_ips" placeholder="Deny IPs/CIDRs (comma-sep)" class="dbp-input">
            <input type="text" name="allow_ips" placeholder="Allow IPs/CIDRs (comma-sep)" class="dbp-input">
            <input type="text" name="allowed_referers" placeholder="Hotlink referers (comma-sep)" class="dbp-input">
            <label class="dbp-check-label"><input type="checkbox" name="hotlink_enabled"> Enable Hotlink Protection</label>
            <button type="submit" class="dbp-btn-primary">Save Domain Rules</button>
        </form>

        <pre id="dbpSecNginxPreview" class="dbp-diff-meta dbp-mono" hidden></pre>

        <div class="dbp-table-wrap">
            <table class="dbp-table">
                <thead>
                    <tr>
                        <th>Domain</th>
                        <th>Tenant</th>
                        <th>Deny Rules</th>
                        <th>Allow Rules</th>
                        <th>Hotlink</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if ($secRules === []): ?>
                        <tr><td colspan="5" class="dbp-empty">No per-domain IP or hotlink rules configured yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($secRules as $sr): ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($sr['domain'] ?? '')) ?></strong></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($sr['tenant_slug'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= count((array)($sr['deny_ips'] ?? [])) ?></td>
                                <td class="dbp-mono dbp-small"><?= count((array)($sr['allow_ips'] ?? [])) ?></td>
                                <td><span class="dbp-pill <?= !empty($sr['hotlink_protection']['enabled']) ? 'pill-ok' : 'pill-info' ?>"><?= !empty($sr['hotlink_protection']['enabled']) ? 'ON' : 'OFF' ?></span></td>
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
                <h2>SSH Authorized Keys Manager</h2>
                <p class="dbp-muted dbp-small">Upload, label, fingerprint, and revoke SSH public keys for tenant accounts. Option injections (<code>command=</code>, newlines) are unconditionally blocked.</p>
            </div>
        </div>

        <form id="dbpSecSshKeyForm" class="dbp-form-grid">
            <input type="text" name="tenant_slug" placeholder="Tenant slug" value="<?= View::escape($defaultTenant) ?>" required maxlength="32" class="dbp-input">
            <input type="text" name="label" placeholder="Key label (e.g. workstation-2026)" required maxlength="64" class="dbp-input">
            <textarea name="public_key" rows="2" placeholder="Paste ssh-ed25519 or ssh-rsa public key" required class="dbp-input"></textarea>
            <button type="submit" class="dbp-btn-primary">Add SSH Key</button>
        </form>

        <div class="dbp-table-wrap">
            <table class="dbp-table">
                <thead>
                    <tr>
                        <th>Label</th>
                        <th>Tenant</th>
                        <th>Type</th>
                        <th>Fingerprint</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody id="dbpSecSshKeysBody">
                    <?php if ($secKeys === []): ?>
                        <tr><td colspan="5" class="dbp-empty">No SSH keys registered for this context yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($secKeys as $sk): ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($sk['label'] ?? '')) ?></strong></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($sk['tenant_slug'] ?? '')) ?></td>
                                <td><span class="dbp-pill pill-info"><?= View::escape((string)($sk['type'] ?? '')) ?></span></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($sk['fingerprint'] ?? '')) ?></td>
                                <td><button type="button" class="dbp-btn-danger dbp-btn-sm" data-dbp-sec-revoke-key="<?= View::escape((string)($sk['id'] ?? '')) ?>">Revoke</button></td>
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
                <h2>ModSecurity / WAF Visibility &amp; Fail2Ban Monitor</h2>
                <p class="dbp-muted dbp-small">WAF events are automatically redacted through the Tier 0 secret scrubber.</p>
            </div>
            <?php
                $hF2b = (!empty($isAdminCtx) && is_array($hostInventory['fail2ban'] ?? null)) ? $hostInventory['fail2ban'] : null;
                $hF2bJails = is_array($hF2b['jails'] ?? null) ? $hF2b['jails'] : [];
                $f2bOk = ($hF2b !== null && !empty($hF2b['active'])) || !empty($f2b['installed']);
                $f2bLabel = ($hF2b !== null && !empty($hF2b['active']))
                    ? 'ACTIVE (' . count($hF2bJails) . ' jails)'
                    : (!empty($f2b['installed']) ? 'READY' : 'N/A');
            ?>
            <div class="dbp-actions-cell">
                <span class="dbp-pill <?= ($waf['status'] ?? '') === 'active' ? 'pill-ok' : 'pill-warn' ?>">WAF: <?= View::escape(strtoupper((string)($waf['status'] ?? 'not_installed'))) ?></span>
                <span class="dbp-pill <?= $f2bOk ? 'pill-ok' : 'pill-warn' ?>">Fail2Ban: <?= View::escape($f2bLabel) ?></span>
            </div>
        </div>
        <?php if ($hF2bJails !== []): ?>
            <div class="dbp-table-wrap">
                <table id="dbpHostFail2BanTable" class="dbp-table">
                    <thead>
                        <tr>
                            <th>Jail</th>
                            <th>Currently Failed</th>
                            <th>Total Failed</th>
                            <th>Currently Banned</th>
                            <th>Total Banned</th>
                            <th>Banned IPs</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($hF2bJails as $j): ?>
                            <?php $ips = is_array($j['banned_ips'] ?? null) ? $j['banned_ips'] : []; ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($j['name'] ?? '')) ?></strong></td>
                                <td class="dbp-mono dbp-small"><?= (int)($j['currently_failed'] ?? 0) ?></td>
                                <td class="dbp-mono dbp-small"><?= (int)($j['total_failed'] ?? 0) ?></td>
                                <td><span class="dbp-pill <?= ((int)($j['currently_banned'] ?? 0)) > 0 ? 'pill-warn' : 'pill-ok' ?>"><?= (int)($j['currently_banned'] ?? 0) ?></span></td>
                                <td class="dbp-mono dbp-small"><?= (int)($j['total_banned'] ?? 0) ?></td>
                                <td class="dbp-mono dbp-small"><?= $ips !== [] ? View::escape(implode(', ', $ips)) : '—' ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
        <?php $wafEvents = (array)($waf['recent_events'] ?? []); ?>
        <?php if ($wafEvents === []): ?>
            <p class="dbp-muted dbp-small">No recent ModSecurity blocked events recorded.</p>
        <?php else: ?>
            <pre class="dbp-diff-meta dbp-mono"><?= View::escape(implode("\n", $wafEvents)) ?></pre>
        <?php endif; ?>
    </div>

    <?php if ($isAdminCtx): ?>
    <div id="dbpAdminHostControls" class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Admin-Only Host Controls (Tier 2 Allowlisted + Rollback Snapshots)</h2>
                <p class="dbp-muted dbp-small">Unconditionally restricted to <code>admin:global</code>. Operator and tenant roles receive HTTP <code>403</code> + <code>admin.access.denied</code> audit entry.</p>
            </div>
            <button type="button" id="dbpSecPackagesBtn" class="dbp-btn-secondary dbp-btn-sm">Check Package Updates</button>
        </div>

        <div class="dbp-form-grid">
            <form id="dbpSecF2bForm" class="dbp-inline-form">
                <select name="action" class="dbp-select" aria-label="Fail2Ban action">
                    <option value="status">Fail2Ban Status</option>
                    <option value="ban">Ban IP</option>
                    <option value="unban">Unban IP</option>
                </select>
                <input type="text" name="jail" value="sshd" placeholder="Jail" required class="dbp-input">
                <input type="text" name="ip" placeholder="IP (for ban/unban)" class="dbp-input">
                <button type="submit" class="dbp-btn-secondary">Run Fail2Ban</button>
            </form>

            <form id="dbpSecFirewallForm" class="dbp-inline-form">
                <select name="action" class="dbp-select" aria-label="Firewall action">
                    <option value="allow">Allow</option>
                    <option value="deny">Deny</option>
                    <option value="delete">Delete Allow</option>
                </select>
                <input type="text" name="cidr" placeholder="IP or CIDR (no 0.0.0.0/0)" required class="dbp-input">
                <input type="number" name="port" placeholder="Port" min="1" max="65535" class="dbp-input">
                <button type="submit" class="dbp-btn-primary">Apply Firewall Rule</button>
            </form>

            <form id="dbpSecSysctlForm" class="dbp-inline-form">
                <select name="key" class="dbp-select" aria-label="Allowlisted sysctl key">
                    <?php foreach ($sysctlKeys as $sk): ?>
                        <option value="<?= View::escape((string)$sk) ?>"><?= View::escape((string)$sk) ?></option>
                    <?php endforeach; ?>
                </select>
                <input type="number" name="value" placeholder="Value" required class="dbp-input">
                <button type="submit" class="dbp-btn-secondary">Tune Sysctl</button>
            </form>
        </div>

        <div class="dbp-table-wrap">
            <table class="dbp-table">
                <thead>
                    <tr>
                        <th>Snapshot ID</th>
                        <th>Category</th>
                        <th>Target</th>
                        <th>Actor</th>
                        <th>Created At</th>
                    </tr>
                </thead>
                <tbody id="dbpSecSnapshotsBody">
                    <?php if ($snaps === []): ?>
                        <tr><td colspan="5" class="dbp-empty">No pre-change host rollback snapshots recorded yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($snaps as $sn): ?>
                            <tr>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($sn['id'] ?? '')) ?></td>
                                <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($sn['category'] ?? ''))) ?></span></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($sn['target'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($sn['actor'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($sn['created_at'] ?? '')) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php endif; ?>
</section>
