<?php
declare(strict_types=1);

use Nexus\View\View;

$migList = is_array($migrations ?? null) ? $migrations : [];
?>
<!-- cPanel, DirectAdmin & Plesk Two-Stage Migration Importer -->
<section id="sec-migrator" class="dbp-section" hidden>
    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Control Panel Migration Importer (cPanel / DirectAdmin / Plesk)</h2>
                <p class="dbp-muted dbp-small">Stage 1 parses archives inside an isolated <code>0700</code> temp dir, blocking zip-slip, escaping symlinks, and XXE while stripping SUID/SGID bits. Stage 2 executes safe staged import via allowlisted broker actions.</p>
            </div>
        </div>

        <form id="dbpMigAnalyzeForm" class="dbp-form-grid">
            <select name="source_panel" class="dbp-select" aria-label="Source control panel">
                <option value="auto">Auto-Detect Source Panel</option>
                <option value="cpanel">cPanel (cpmove-*.tar.gz)</option>
                <option value="directadmin">DirectAdmin Backup</option>
                <option value="plesk">Plesk XML Backup</option>
            </select>
            <input type="file" name="archive_file" accept=".tar,.gz,.tgz" required class="dbp-input" aria-label="Upload migration archive">
            <button type="submit" class="dbp-btn-primary">Stage 1: Analyze Archive</button>
        </form>

        <pre id="dbpMigReportBox" class="dbp-diff-meta dbp-mono" hidden></pre>
    </div>

    <div class="dbp-card">
        <div class="dbp-card-head">
            <div>
                <h2>Migration Jobs &amp; Stage 2 Execution</h2>
                <p class="dbp-muted dbp-small">Admin-only. Every import verifies the archive SHA-256 hash and records full entity counts and warnings to <code>AuditLedger</code>.</p>
            </div>
        </div>

        <div class="dbp-table-wrap">
            <table class="dbp-table">
                <thead>
                    <tr>
                        <th>Job ID</th>
                        <th>Panel</th>
                        <th>SHA-256</th>
                        <th>Domains / DBs / Mail</th>
                        <th>Warnings</th>
                        <th>Status</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody id="dbpMigJobsBody">
                    <?php if ($migList === []): ?>
                        <tr><td colspan="7" class="dbp-empty">No migration jobs analyzed yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($migList as $mj): ?>
                            <?php $sum = is_array($mj['summary'] ?? null) ? $mj['summary'] : []; ?>
                            <tr>
                                <td class="dbp-mono"><strong><?= View::escape((string)($mj['id'] ?? '')) ?></strong></td>
                                <td><span class="dbp-pill pill-info"><?= View::escape(strtoupper((string)($mj['source_panel'] ?? ''))) ?></span></td>
                                <td class="dbp-mono dbp-small"><?= View::escape(substr((string)($mj['archive_sha256'] ?? ''), 0, 12)) ?>…</td>
                                <td class="dbp-mono dbp-small"><?= (int)($sum['domains'] ?? 0) ?> / <?= (int)($sum['databases'] ?? 0) ?> / <?= (int)($sum['mailboxes'] ?? 0) ?></td>
                                <td class="dbp-mono"><?= count((array)($mj['warnings'] ?? [])) ?></td>
                                <td><span class="dbp-pill <?= ($mj['status'] ?? '') === 'imported' ? 'pill-ok' : 'pill-warn' ?>"><?= View::escape(strtoupper((string)($mj['status'] ?? 'analyzed'))) ?></span></td>
                                <td>
                                    <?php if (($mj['status'] ?? '') !== 'imported'): ?>
                                        <button type="button" class="dbp-btn-primary dbp-btn-sm" data-dbp-mig-execute="<?= View::escape((string)($mj['id'] ?? '')) ?>">Execute Import</button>
                                    <?php else: ?>
                                        <span class="dbp-muted dbp-small">Done</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</section>
