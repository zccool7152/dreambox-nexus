<?php
declare(strict_types=1);

use Nexus\View\View;

require_once __DIR__ . '/partials/field_helpers.php';

$mbList = is_array($mailboxes ?? null) ? $mailboxes : [];
$tenantsList = is_array($tenants ?? null) ? $tenants : [];
$mdList = is_array($mailDomains ?? null) ? $mailDomains : [];
$wm = is_array($webmailConfig ?? null) ? $webmailConfig : ['client' => 'Roundcube', 'launch_url' => '/webmail/'];
$defaultTenant = ($activeRole === 'user' && $activeTenant !== 'global') ? $activeTenant : '';
$wmLaunch = (string)($wm['launch_url'] ?? '/webmail/');
?>
<!-- Tier 2 Mail Stack (Postfix / Dovecot / Roundcube / SpamAssassin / DKIM/SPF/DMARC) -->
<section id="sec-mail" class="dbp-section" hidden>
    <?php if (!empty($isAdminCtx) && is_array($hostInventory['mail'] ?? null)): ?>
        <?php
            $hMail = $hostInventory['mail'];
            $hMbx = is_array($hMail['mailboxes'] ?? null) ? $hMail['mailboxes'] : [];
            $hAcc = is_array($hMail['accounts'] ?? null) ? $hMail['accounts'] : [];
            $hAliases = is_array($hMail['aliases'] ?? null) ? $hMail['aliases'] : [];
            $hMsgCount = (int)($hMail['messages_count'] ?? 0);
        ?>
        <div id="dbpHostMailCard" class="dbp-card">
            <div class="dbp-card-head">
                <div>
                    <h2>Live Nexus Mailboxes, Accounts &amp; Aliases (Discovered)</h2>
                    <p class="dbp-muted dbp-small">Read-only inventory from <code>dreambox_nexus</code>. All SMTP/IMAP passwords and secrets are strictly excluded.</p>
                </div>
                <div class="dbp-actions-cell">
                    <span class="dbp-pill pill-ok"><?= count($hMbx) ?> mailboxes</span>
                    <span class="dbp-pill pill-info"><?= count($hAcc) ?> accounts</span>
                    <span class="dbp-pill pill-info"><?= count($hAliases) ?> aliases</span>
                    <span class="dbp-pill pill-info"><?= $hMsgCount ?> msgs</span>
                    <a href="<?= View::escape($appBase . '/mail/') ?>" class="dbp-btn-primary dbp-btn-sm">Open Native Webmail (/mail/)</a>
                </div>
            </div>
            <div class="dbp-table-wrap">
                <table class="dbp-table">
                    <thead>
                        <tr>
                            <th>Type</th>
                            <th>Address / Name</th>
                            <th>Server / Domain</th>
                            <th>Status / Protection</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if ($hMbx === [] && $hAcc === [] && $hAliases === []): ?>
                            <tr><td colspan="4" class="dbp-empty">No live Nexus Mail records found.</td></tr>
                        <?php else: ?>
                            <?php foreach ($hMbx as $hm): ?>
                                <tr>
                                    <td><span class="dbp-pill pill-ok">MAILBOX</span></td>
                                    <td class="dbp-mono"><strong><?= View::escape((string)($hm['address'] ?? '')) ?></strong></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape((string)($hm['domain'] ?? '')) ?></td>
                                    <td><span class="dbp-pill pill-warn">LIVE · PROTECTED</span></td>
                                </tr>
                            <?php endforeach; ?>
                            <?php foreach ($hAcc as $ha): ?>
                                <?php
                                    $ep = trim((string)($ha['incoming_protocol'] ?? 'IMAP') . ' ' . (string)($ha['incoming_host'] ?? '') . ':' . (string)($ha['incoming_port'] ?? ''));
                                    $smtp = trim('SMTP ' . (string)($ha['smtp_host'] ?? '') . ':' . (string)($ha['smtp_port'] ?? ''));
                                ?>
                                <tr>
                                    <td><span class="dbp-pill pill-info">ACCOUNT</span></td>
                                    <td class="dbp-mono"><strong><?= View::escape((string)($ha['email_address'] ?? '')) ?></strong><?php if (!empty($ha['name'])): ?> <span class="dbp-muted dbp-small">(<?= View::escape((string)$ha['name']) ?>)</span><?php endif; ?></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape($ep . ' · ' . $smtp) ?></td>
                                    <td><span class="dbp-pill pill-warn">LIVE · PROTECTED</span></td>
                                </tr>
                            <?php endforeach; ?>
                            <?php foreach ($hAliases as $hal): ?>
                                <tr>
                                    <td><span class="dbp-pill pill-info">ALIAS</span></td>
                                    <td class="dbp-mono"><strong><?= View::escape((string)($hal['address'] ?? '')) ?></strong></td>
                                    <td class="dbp-mono dbp-small"><?= View::escape((string)($hal['domain'] ?? '')) ?></td>
                                    <td><span class="dbp-pill <?= !empty($hal['is_active']) ? 'pill-ok' : 'pill-warn' ?>"><?= !empty($hal['is_active']) ? 'ACTIVE' : 'PAUSED' ?></span></td>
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
                <h2>Mail Stack &amp; Mailboxes (Postfix / Dovecot / SpamAssassin)</h2>
                <p class="dbp-muted dbp-small">Provisioned via Tier 2 allowlisted <code>sync_mailbox</code> broker action with Argon2id hashes, atomic swaps, pre-reload checks, and <code>diff_hash</code> audit logging.</p>
            </div>
            <div class="dbp-actions-cell">
                <span class="dbp-pill pill-info">IMAP: <?= (int)($wm['imap_port'] ?? 993) ?>/TLS</span>
                <span class="dbp-pill pill-info">SMTP: <?= (int)($wm['smtp_port'] ?? 587) ?>/STARTTLS</span>
                <a href="<?= View::escape($wmLaunch) ?>" target="_blank" rel="noopener noreferrer" class="dbp-btn-primary dbp-btn-sm">Launch Roundcube Webmail</a>
            </div>
        </div>

        <form id="dbpMailCreateForm" class="dbp-form-grid">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', '', true, true) ?>
            <input type="email" name="email" placeholder="Mailbox address (e.g. info@example.com)" required class="dbp-input">
            <input type="number" name="quota_mb" value="1024" min="10" max="102400" placeholder="Quota (MB)" class="dbp-input">
            <button type="submit" class="dbp-btn-primary">Create Mailbox</button>
        </form>

        <div id="dbpMailSecretResult" class="dbp-diff-meta" hidden></div>

        <div class="dbp-table-wrap">
            <table id="dbpMailboxesTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Email</th>
                        <th>Domain</th>
                        <th>Tenant</th>
                        <th>Quota</th>
                        <th>Status</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody id="dbpMailboxesBody">
                    <?php if ($mbList === []): ?>
                        <tr><td colspan="6" class="dbp-empty">No mailboxes provisioned for this context yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($mbList as $mb): ?>
                            <?php
                                $mid = (string)($mb['id'] ?? '');
                                $status = (string)($mb['status'] ?? 'active');
                                $emailAddr = (string)($mb['email'] ?? '');
                                $mbLaunch = $wmLaunch . (str_contains($wmLaunch, '?') ? '&' : '?') . '_task=login&_user=' . rawurlencode($emailAddr);
                            ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape($emailAddr) ?></strong></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($mb['domain'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($mb['tenant_slug'] ?? '')) ?></td>
                                <td class="dbp-mono dbp-small"><?= (int)($mb['used_mb'] ?? 0) ?> / <?= (int)($mb['quota_mb'] ?? 0) ?> MB</td>
                                <td><span class="dbp-pill <?= $status === 'active' ? 'pill-ok' : 'pill-warn' ?>"><?= View::escape(strtoupper($status)) ?></span></td>
                                <td class="dbp-actions-cell">
                                    <a href="<?= View::escape($mbLaunch) ?>" target="_blank" rel="noopener noreferrer" class="dbp-btn-secondary dbp-btn-sm">Webmail</a>
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-mail-rotate="<?= View::escape($mid) ?>">Rotate PW</button>
                                    <button type="button" class="dbp-btn-secondary dbp-btn-sm" data-dbp-mail-toggle="<?= View::escape($mid) ?>" data-dbp-mail-next="<?= $status === 'active' ? 'suspended' : 'active' ?>"><?= $status === 'active' ? 'Suspend' : 'Activate' ?></button>
                                    <button type="button" class="dbp-btn-danger dbp-btn-sm" data-dbp-mail-delete="<?= View::escape($mid) ?>">Delete</button>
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
                <h2>Aliases, Forwarders, Autoresponders &amp; SpamAssassin Policy</h2>
                <p class="dbp-muted dbp-small">DFS loop detection blocks direct and transitive alias/forwarder cycles before saving or invoking <code>sync_mailbox</code>.</p>
            </div>
        </div>

        <form id="dbpMailPolicyForm" class="dbp-form-grid">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', '', true, true) ?>
            <input type="text" name="domain" placeholder="Mail domain (e.g. example.com)" required class="dbp-input">
            <select name="spam_action" class="dbp-select" aria-label="SpamAssassin action">
                <option value="tag">SpamAssassin: Tag Subject</option>
                <option value="quarantine">SpamAssassin: Quarantine</option>
                <option value="reject">SpamAssassin: Reject</option>
            </select>
            <input type="number" name="required_score" value="5.0" min="1.0" max="15.0" step="0.5" placeholder="Spam score" class="dbp-input">
            <label class="dbp-check-label"><input type="checkbox" name="spam_enabled" checked> Enable SpamAssassin</label>
            <label class="dbp-check-label"><input type="checkbox" name="greylisting"> Enable Greylisting</label>
            <input type="text" name="alias_source" placeholder="Alias source (optional)" class="dbp-input">
            <input type="text" name="alias_dests" placeholder="Alias destinations (comma-sep)" class="dbp-input">
            <input type="text" name="fwd_source" placeholder="Forwarder source (optional)" class="dbp-input">
            <input type="text" name="fwd_targets" placeholder="Forwarder targets (comma-sep)" class="dbp-input">
            <input type="email" name="auto_email" placeholder="Autoresponder email (optional)" class="dbp-input">
            <input type="text" name="auto_subject" placeholder="Autoresponder subject" class="dbp-input">
            <textarea name="auto_body" rows="2" placeholder="Autoresponder message body" class="dbp-input"></textarea>
            <button type="submit" class="dbp-btn-primary">Save &amp; Sync Policy</button>
        </form>
    </div>

    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Email Deliverability Check (Live MX / SPF / DKIM / DMARC)</h2>
                <p class="dbp-muted dbp-small">Verify whether your domain's DNS records are configured properly so your emails land in Inboxes instead of Spam.</p>
            </div>
            <?= dbp_impact_badge('safe', 'Read-Only Check') ?>
        </div>

        <form id="dbpMailDnsVerifyForm" class="dbp-guided-form">
            <div class="dbp-form-grid">
                <?= dbp_field_open('Email Domain', 'dbpMailVerifyDomain', 'Email Domain', 'The domain part after @ in your email addresses (example: t1md.com).', true) ?>
                <input type="text" id="dbpMailVerifyDomain" name="domain" data-dbp-sanitize="domain" placeholder="e.g. t1md.com" required class="dbp-input">
                <?= dbp_field_close('Example: t1md.com (do not include @ or https://).') ?>

                <?= dbp_field_open('DKIM Selector', 'dbpMailVerifySelector', 'DKIM Selector', 'Prefix used in your DKIM DNS record (<selector>._domainkey.domain). Default in DBPanel is dbpanel.') ?>
                <input type="text" id="dbpMailVerifySelector" name="selector" value="dbpanel" placeholder="dbpanel" class="dbp-input dbp-mono">
                <?= dbp_field_close('Default: dbpanel') ?>
            </div>
            <div class="dbp-form-actions">
                <button type="submit" id="dbpMailVerifyBtn" class="dbp-btn-primary">Verify MX / SPF / DKIM / DMARC</button>
            </div>
        </form>

        <div id="dbpMailVerifySummary" class="dbp-preflight-card" hidden></div>
        <div id="dbpMailVerifyWrap" class="dbp-table-wrap dbp-divider-top" hidden>
            <table id="dbpMailDnsVerifyTable" class="dbp-table">
                <thead>
                    <tr>
                        <th>Record</th>
                        <th>DNS Host</th>
                        <th>Status</th>
                        <th>Current Value</th>
                        <th>Recommended Value</th>
                    </tr>
                </thead>
                <tbody id="dbpMailVerifyBody"></tbody>
            </table>
        </div>
    </div>

    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Automated SPF, DKIM &amp; DMARC (Cloudflare DNS Dry-Run)</h2>
                <p class="dbp-muted dbp-small">Generates 2048-bit RSA DKIM keys stored in <code>SecretsVault</code> and builds deterministic MX/SPF/DKIM/DMARC diff plans.</p>
            </div>
        </div>

        <form id="dbpMailDnsPlanForm" class="dbp-inline-form">
            <?= dbp_account_select($tenantsList, $defaultTenant, 'tenant_slug', '', true, true) ?>
            <input type="text" name="domain" placeholder="Mail domain (e.g. example.com)" required class="dbp-input">
            <input type="text" name="selector" value="dbpanel" placeholder="DKIM selector" class="dbp-input">
            <select name="spf_policy" class="dbp-select" aria-label="SPF policy">
                <option value="~all">SPF Softfail (~all)</option>
                <option value="-all">SPF Hardfail (-all)</option>
                <option value="?all">SPF Neutral (?all)</option>
            </select>
            <select name="dmarc_policy" class="dbp-select" aria-label="DMARC policy">
                <option value="quarantine">DMARC Quarantine</option>
                <option value="reject">DMARC Reject</option>
                <option value="none">DMARC Monitor (none)</option>
            </select>
            <label class="dbp-check-label"><input type="checkbox" name="rotate_dkim"> Rotate DKIM Key</label>
            <button type="submit" class="dbp-btn-primary">Generate DNS Plan</button>
        </form>

        <pre id="dbpMailDnsPlanResult" class="dbp-diff-meta dbp-mono" hidden></pre>

        <?php if ($mdList !== []): ?>
            <div class="dbp-table-wrap">
                <table class="dbp-table">
                    <thead>
                        <tr>
                            <th>Domain</th>
                            <th>DKIM Selector</th>
                            <th>Key Version</th>
                            <th>Spam Policy</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($mdList as $md): ?>
                            <?php $sp = is_array($md['spam_policy'] ?? null) ? $md['spam_policy'] : []; ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($md['domain'] ?? '')) ?></strong></td>
                                <td class="dbp-mono dbp-small"><?= View::escape((string)($md['dkim_selector'] ?? 'dbpanel')) ?></td>
                                <td class="dbp-mono">v<?= (int)($md['dkim_key_version'] ?? 0) ?></td>
                                <td class="dbp-mono dbp-small"><?= !empty($sp['enabled']) ? ('ON · ' . strtoupper((string)($sp['action'] ?? 'tag')) . ' @ ' . (string)($sp['required_score'] ?? '5.0')) : 'OFF' ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>
</section>
