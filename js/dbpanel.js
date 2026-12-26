/* DBPanel Vanilla JS Control Plane — Zero External Dependencies, XSS-Safe DOM APIs */
(() => {
    'use strict';

    const cfgEl = document.getElementById('dbpanelConfig');
    if (!cfgEl) return;

    let cfg = {};
    try {
        cfg = JSON.parse(cfgEl.textContent || '{}');
    } catch (_e) {
        return;
    }

    const appBase = String(cfg.appBase || '');
    const csrfToken = String(cfg.csrfToken || '');

    const toastEl = document.getElementById('dbpToast');
    const contextSelect = document.getElementById('dbpContextSelect');
    const cmdKBtn = document.getElementById('dbpCmdKBtn');
    const cmdKModal = document.getElementById('dbpCmdKModal');
    const cmdKInput = document.getElementById('dbpCmdKInput');
    const cmdKResults = document.getElementById('dbpCmdKResults');

    let cmdKItems = [];
    let cmdKSelectedIdx = 0;
    let searchTimer = null;

    function showToast(msg, isError) {
        if (!toastEl) return;
        toastEl.textContent = String(msg || '');
        toastEl.classList.toggle('is-error', Boolean(isError));
        toastEl.hidden = false;
        window.clearTimeout(showToast._t);
        showToast._t = window.setTimeout(() => { toastEl.hidden = true; }, 4500);
    }

    function activateTab(tabName) {
        document.querySelectorAll('[data-dbp-tab]').forEach((btn) => {
            btn.classList.toggle('is-active', btn.getAttribute('data-dbp-tab') === tabName);
        });
        document.querySelectorAll('.dbp-section').forEach((sec) => {
            const match = sec.id === 'sec-' + tabName;
            sec.hidden = !match;
            sec.classList.toggle('is-active', match);
        });
    }

    async function apiFetch(path, options = {}) {
        const headers = Object.assign({ 'Accept': 'application/json' }, options.headers || {});
        if (options.method && options.method !== 'GET') {
            headers['Content-Type'] = 'application/json';
            if (csrfToken) {
                headers['X-CSRF-Token'] = csrfToken;
            }
        }
        const resp = await fetch(appBase + path, Object.assign({}, options, { headers, credentials: 'same-origin' }));
        const payload = await resp.json().catch(() => ({}));
        if (!resp.ok) {
            throw new Error(payload.message || ('Request failed (' + resp.status + ')'));
        }
        return payload;
    }

    async function switchContext(contextRole, tenantId) {
        try {
            await apiFetch('/api/v1/panel/contexts/switch', {
                method: 'POST',
                body: JSON.stringify({ context_role: contextRole, tenant_id: tenantId }),
            });
            window.location.reload();
        } catch (err) {
            showToast(err.message, true);
        }
    }

    // Tab clicks
    document.querySelectorAll('[data-dbp-tab]').forEach((btn) => {
        btn.addEventListener('click', () => {
            activateTab(btn.getAttribute('data-dbp-tab') || 'overview');
        });
    });

    // Honor ?tab=<slug> deep link from Console Menu folder submenus
    const initialDbpTab = new URLSearchParams(window.location.search).get('tab');
    if (initialDbpTab && document.querySelector('[data-dbp-tab="' + CSS.escape(initialDbpTab) + '"]')) {
        activateTab(initialDbpTab);
    }

    // Context switcher dropdown
    if (contextSelect) {
        contextSelect.addEventListener('change', () => {
            const raw = contextSelect.value || '';
            const idx = raw.indexOf(':');
            if (idx > 0) {
                switchContext(raw.slice(0, idx), raw.slice(idx + 1));
            }
        });
    }

    // Cmd+K Palette
    function openCmdK() {
        if (!cmdKModal || !cmdKInput) return;
        cmdKModal.hidden = false;
        cmdKInput.value = '';
        cmdKInput.focus();
        runSearch('');
    }

    function closeCmdK() {
        if (!cmdKModal) return;
        cmdKModal.hidden = true;
    }

    function renderCmdKResults(items) {
        if (!cmdKResults) return;
        cmdKItems = items;
        cmdKSelectedIdx = 0;
        cmdKResults.textContent = '';

        if (!items.length) {
            const li = document.createElement('li');
            li.className = 'dbp-empty';
            li.textContent = 'No matching results in current scope.';
            cmdKResults.appendChild(li);
            return;
        }

        items.forEach((item, idx) => {
            const li = document.createElement('li');
            li.className = 'dbp-modal-item' + (idx === 0 ? ' is-selected' : '');
            li.setAttribute('role', 'option');
            const title = document.createElement('strong');
            title.textContent = String(item.title || '');
            const sub = document.createElement('span');
            sub.textContent = '[' + String(item.type || '').toUpperCase() + '] ' + String(item.subtitle || '');
            li.appendChild(title);
            li.appendChild(sub);
            li.addEventListener('click', () => executeCmdKItem(item));
            cmdKResults.appendChild(li);
        });
    }

    function highlightCmdK() {
        if (!cmdKResults) return;
        cmdKResults.querySelectorAll('.dbp-modal-item').forEach((el, idx) => {
            el.classList.toggle('is-selected', idx === cmdKSelectedIdx);
        });
    }

    function executeCmdKItem(item) {
        closeCmdK();
        const act = String(item.action || '');
        if (act.startsWith('section:')) {
            activateTab(act.slice(8));
        } else if (act.startsWith('switch_context:') && item.context_role && item.tenant_id) {
            switchContext(String(item.context_role), String(item.tenant_id));
        }
    }

    async function runSearch(q) {
        try {
            const payload = await apiFetch('/api/v1/panel/search?q=' + encodeURIComponent(q));
            renderCmdKResults(Array.isArray(payload.data?.items) ? payload.data.items : []);
        } catch (err) {
            renderCmdKResults([]);
            showToast(err.message, true);
        }
    }

    if (cmdKBtn) cmdKBtn.addEventListener('click', openCmdK);
    if (cmdKModal) {
        cmdKModal.addEventListener('click', (e) => {
            if (e.target === cmdKModal) closeCmdK();
        });
    }
    if (cmdKInput) {
        cmdKInput.addEventListener('input', () => {
            window.clearTimeout(searchTimer);
            searchTimer = window.setTimeout(() => runSearch(cmdKInput.value.trim()), 120);
        });
        cmdKInput.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowDown' && cmdKItems.length) {
                e.preventDefault();
                cmdKSelectedIdx = (cmdKSelectedIdx + 1) % cmdKItems.length;
                highlightCmdK();
            } else if (e.key === 'ArrowUp' && cmdKItems.length) {
                e.preventDefault();
                cmdKSelectedIdx = (cmdKSelectedIdx - 1 + cmdKItems.length) % cmdKItems.length;
                highlightCmdK();
            } else if (e.key === 'Enter' && cmdKItems[cmdKSelectedIdx]) {
                e.preventDefault();
                executeCmdKItem(cmdKItems[cmdKSelectedIdx]);
            }
        });
    }

    document.addEventListener('keydown', (e) => {
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            if (cmdKModal && !cmdKModal.hidden) closeCmdK();
            else openCmdK();
        } else if (e.key === 'Escape' && cmdKModal && !cmdKModal.hidden) {
            closeCmdK();
        }
    });

    // Audit Ledger filter
    const auditForm = document.getElementById('dbpAuditFilterForm');
    const auditBody = document.getElementById('dbpAuditBody');
    const auditChainBanner = document.getElementById('dbpAuditChainBanner');

    function renderAuditRows(entries) {
        if (!auditBody) return;
        auditBody.textContent = '';
        if (!entries.length) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 9;
            td.className = 'dbp-empty';
            td.textContent = 'No matching audit entries.';
            tr.appendChild(td);
            auditBody.appendChild(tr);
            return;
        }
        entries.forEach((row) => {
            const tr = document.createElement('tr');
            const vals = [
                String(row.seq ?? 0),
                String(row.timestamp || ''),
                String(row.actor || ''),
                String(row.action || ''),
                String(row.target || ''),
                String(row.diff_hash || '').slice(0, 12) + '…',
                String(row.syntax_check || 'n/a'),
                String(row.exit_code ?? 0),
                'T' + String(row.tier ?? 0),
            ];
            vals.forEach((v) => {
                const td = document.createElement('td');
                td.className = 'dbp-mono dbp-small';
                td.textContent = v;
                tr.appendChild(td);
            });
            auditBody.appendChild(tr);
        });
    }

    if (auditForm) {
        auditForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(auditForm);
            const params = new URLSearchParams();
            for (const [k, v] of fd.entries()) {
                if (String(v).trim() !== '') params.set(k, String(v).trim());
            }
            try {
                const payload = await apiFetch('/api/v1/panel/audit?' + params.toString());
                renderAuditRows(Array.isArray(payload.data?.entries) ? payload.data.entries : []);
                const ch = payload.data?.chain;
                if (auditChainBanner && ch) {
                    auditChainBanner.textContent = ch.valid ? ('CHAIN VERIFIED (' + ch.checked + ')') : 'CHAIN BROKEN';
                    auditChainBanner.className = 'dbp-pill ' + (ch.valid ? 'pill-ok' : 'pill-bad');
                }
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // Secrets Vault store form
    const secretForm = document.getElementById('dbpSecretForm');
    if (secretForm) {
        secretForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(secretForm);
            const body = {
                name: String(fd.get('name') || '').trim(),
                provider: String(fd.get('provider') || 'cloudflare'),
                scope: String(fd.get('scope') || '').trim(),
                value: String(fd.get('value') || ''),
                tenant_id: String(cfg.activeContext?.tenant_id || 'global'),
            };
            try {
                await apiFetch('/api/v1/panel/secrets', { method: 'POST', body: JSON.stringify(body) });
                secretForm.reset();
                showToast('Scoped secret encrypted and stored.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // Grant context form (admin only)
    const grantForm = document.getElementById('dbpGrantForm');
    if (grantForm) {
        grantForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(grantForm);
            const body = {
                user_id: String(fd.get('user_id') || '').trim(),
                tenant_id: String(fd.get('tenant_id') || '').trim(),
                context_role: String(fd.get('context_role') || 'user'),
            };
            try {
                await apiFetch('/api/v1/panel/contexts/grant', { method: 'POST', body: JSON.stringify(body) });
                grantForm.reset();
                showToast('Context role granted and audited.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Domains, Declarative Vhosts & SSL (DBPANEL-14) ────────────────────────
    const domainForm = document.getElementById('dbpDomainForm');
    const domainsBody = document.getElementById('dbpDomainsBody');
    const vhostForm = document.getElementById('dbpVhostForm');
    const vhostPreviewBtn = document.getElementById('dbpVhostPreviewBtn');
    const vhostPreviewBox = document.getElementById('dbpVhostPreviewBox');
    const vhostDiffMeta = document.getElementById('dbpVhostDiffMeta');
    const vhostPreviewCode = document.getElementById('dbpVhostPreviewCode');
    const sslModeSelect = document.getElementById('dbpSslMode');
    const sslAcmeFields = document.getElementById('dbpSslAcmeFields');
    const sslManualFields = document.getElementById('dbpSslManualFields');
    const sslForm = document.getElementById('dbpSslForm');
    const sslBody = document.getElementById('dbpSslBody');

    function parseCsv(val) {
        return String(val || '').split(',').map((s) => s.trim()).filter(Boolean);
    }

    function buildVhostPayload() {
        const fd = new FormData(vhostForm);
        const mode = String(fd.get('mode') || 'static');
        const payload = {
            domain: String(fd.get('domain') || '').trim(),
            tenant_slug: String(fd.get('tenant_slug') || '').trim(),
            mode,
            tls_mode: String(fd.get('tls_mode') || 'http_only'),
            client_max_body_mb: Number(fd.get('client_max_body_mb') || 32),
            security_headers: Boolean(document.getElementById('dbpVhSecHeaders')?.checked),
        };
        const aliases = parseCsv(fd.get('aliases'));
        if (aliases.length) payload.aliases = aliases;

        const docroot = String(fd.get('docroot') || '').trim();
        if (docroot && (mode === 'static' || mode === 'php_fpm')) payload.docroot = docroot;

        const phpSocket = String(fd.get('php_socket') || '').trim();
        if (phpSocket && mode === 'php_fpm') payload.php_socket = phpSocket;

        const portRaw = String(fd.get('upstream_port') || '').trim();
        if (portRaw && mode === 'reverse_proxy') payload.upstream_port = Number(portRaw);

        const certPath = String(fd.get('ssl_cert_path') || '').trim();
        const keyPath = String(fd.get('ssl_key_path') || '').trim();
        if (payload.tls_mode !== 'http_only') {
            if (certPath) payload.ssl_cert_path = certPath;
            if (keyPath) payload.ssl_key_path = keyPath;
        }
        return payload;
    }

    if (domainForm) {
        domainForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(domainForm);
            const body = {
                fqdn: String(fd.get('fqdn') || '').trim(),
                type: String(fd.get('type') || 'primary'),
                tenant_id: String(fd.get('tenant_id') || '').trim(),
                docroot: String(fd.get('docroot') || '').trim(),
                aliases: parseCsv(fd.get('aliases')),
            };
            const rFrom = String(fd.get('redirect_from') || '').trim();
            const rTo = String(fd.get('redirect_to') || '').trim();
            if (rFrom && rTo) {
                body.redirects = [{ from: rFrom, to: rTo, code: Number(fd.get('redirect_code') || 301) }];
            }
            try {
                await apiFetch('/api/v1/panel/domains', { method: 'POST', body: JSON.stringify(body) });
                showToast('Domain saved.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    if (domainsBody) {
        domainsBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button');
            if (!btn) return;
            const loadVh = btn.getAttribute('data-dbp-load-vhost');
            const loadSsl = btn.getAttribute('data-dbp-load-ssl');
            const delId = btn.getAttribute('data-dbp-del-domain');

            if (loadVh) {
                const dEl = document.getElementById('dbpVhDomain');
                const tEl = document.getElementById('dbpVhTenant');
                const rEl = document.getElementById('dbpVhDocroot');
                const aEl = document.getElementById('dbpVhAliases');
                if (dEl) dEl.value = loadVh;
                if (tEl) tEl.value = btn.getAttribute('data-dbp-tenant') || '';
                if (rEl) rEl.value = btn.getAttribute('data-dbp-docroot') || '';
                if (aEl) aEl.value = btn.getAttribute('data-dbp-aliases') || '';
                vhostForm?.scrollIntoView({ behavior: 'smooth', block: 'center' });
            } else if (loadSsl) {
                const dEl = document.getElementById('dbpSslDomain');
                const tEl = document.getElementById('dbpSslTenant');
                if (dEl) dEl.value = loadSsl;
                if (tEl) tEl.value = btn.getAttribute('data-dbp-tenant') || '';
                sslForm?.scrollIntoView({ behavior: 'smooth', block: 'center' });
            } else if (delId) {
                const fqdn = btn.getAttribute('data-dbp-fqdn') || delId;
                try {
                    await apiFetch('/api/v1/panel/domains/' + encodeURIComponent(delId), { method: 'DELETE' });
                    showToast('Deleted domain ' + fqdn + '.');
                    window.location.reload();
                } catch (err) {
                    showToast(err.message, true);
                }
            }
        });
    }

    if (vhostPreviewBtn && vhostForm) {
        vhostPreviewBtn.addEventListener('click', async () => {
            try {
                const res = await apiFetch('/api/v1/panel/vhosts/preview', {
                    method: 'POST',
                    body: JSON.stringify(buildVhostPayload()),
                });
                const d = res.data || {};
                const diff = d.diff || {};
                if (vhostDiffMeta) {
                    vhostDiffMeta.textContent =
                        'File: ' + String(d.filename || '') +
                        ' | Hash: ' + String(d.diff_hash || '').slice(0, 12) +
                        ' | Changed: ' + (diff.changed ? 'yes' : 'no') +
                        ' (+' + String(diff.added_lines ?? 0) + ' / -' + String(diff.removed_lines ?? 0) + ' lines)';
                }
                if (vhostPreviewCode) {
                    vhostPreviewCode.textContent = String(d.config || '');
                }
                if (vhostPreviewBox) vhostPreviewBox.hidden = false;
                showToast('Vhost diff preview generated.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    if (vhostForm) {
        vhostForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                await apiFetch('/api/v1/panel/vhosts', {
                    method: 'POST',
                    body: JSON.stringify(buildVhostPayload()),
                });
                showToast('Vhost validated, swapped, and reloaded.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    function syncSslModeFields() {
        const mode = sslModeSelect ? sslModeSelect.value : 'acme';
        if (sslAcmeFields) sslAcmeFields.hidden = mode !== 'acme';
        if (sslManualFields) sslManualFields.hidden = mode !== 'manual';
    }
    if (sslModeSelect) {
        sslModeSelect.addEventListener('change', syncSslModeFields);
        syncSslModeFields();
    }

    if (sslForm) {
        sslForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(sslForm);
            const mode = String(fd.get('mode') || 'acme');
            const body = {
                domain: String(fd.get('domain') || '').trim(),
                tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                mode,
                auto_reload_vhost: Boolean(document.getElementById('dbpSslAutoReload')?.checked),
            };
            if (mode === 'acme') {
                body.email = String(fd.get('email') || '').trim();
                const sans = parseCsv(fd.get('san_domains'));
                if (sans.length) body.san_domains = sans;
                if (document.getElementById('dbpSslForceRenew')?.checked) body.force_renewal = true;
            } else {
                body.cert_pem = String(fd.get('cert_pem') || '');
                body.chain_pem = String(fd.get('chain_pem') || '');
                body.key_pem = String(fd.get('key_pem') || '');
            }
            try {
                await apiFetch('/api/v1/panel/ssl/issue', { method: 'POST', body: JSON.stringify(body) });
                sslForm.reset();
                syncSslModeFields();
                showToast('SSL certificate validated and installed.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    if (sslBody) {
        sslBody.addEventListener('click', (e) => {
            const btn = e.target.closest('button[data-dbp-renew-ssl]');
            if (!btn) return;
            const dEl = document.getElementById('dbpSslDomain');
            const tEl = document.getElementById('dbpSslTenant');
            const fEl = document.getElementById('dbpSslForceRenew');
            if (dEl) dEl.value = btn.getAttribute('data-dbp-renew-ssl') || '';
            if (tEl) tEl.value = btn.getAttribute('data-dbp-tenant') || '';
            if (sslModeSelect) {
                sslModeSelect.value = 'acme';
                syncSslModeFields();
            }
            if (fEl) fEl.checked = true;
            sslForm?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        });
    }

    // ── Cloudflare Edge, Tunnel Preflight & DNS Zone Editor (DBPANEL-17) ──────
    const cfPreflightBtn = document.getElementById('dbpCfPreflightBtn');
    const cfPreflightResult = document.getElementById('dbpCfPreflightResult');
    const dnsRecordForm = document.getElementById('dbpDnsRecordForm');
    const dnsStagedBody = document.getElementById('dbpDnsStagedBody');
    const dnsStagedCount = document.getElementById('dbpDnsStagedCount');
    const dnsDryRunBtn = document.getElementById('dbpDnsDryRunBtn');
    const dnsSyncForm = document.getElementById('dbpDnsSyncForm');
    const dnsDiffModal = document.getElementById('dbpDnsDiffModal');
    const dnsDiffSummary = document.getElementById('dbpDnsDiffSummary');
    const dnsDiffHash = document.getElementById('dbpDnsDiffHash');
    const dnsDiffRows = document.getElementById('dbpDnsDiffRows');
    const dnsConfirmDeleteWrap = document.getElementById('dbpDnsConfirmDeleteWrap');
    const dnsConfirmDelete = document.getElementById('dbpDnsConfirmDelete');
    const dnsApplyBtn = document.getElementById('dbpDnsApplyBtn');
    const dnsCancelBtn = document.getElementById('dbpDnsCancelBtn');
    const dnsModalCloseBtn = document.getElementById('dbpDnsModalCloseBtn');
    const ddnsForm = document.getElementById('dbpDdnsForm');

    const stagedDnsRecords = [];
    let pendingSyncPayload = null;

    if (cfPreflightBtn) {
        cfPreflightBtn.addEventListener('click', async () => {
            try {
                const res = await apiFetch('/api/v1/edge/cloudflare/tunnels/preflight');
                const p = res.data || {};
                if (cfPreflightResult) {
                    cfPreflightResult.hidden = false;
                    cfPreflightResult.textContent =
                        'Port ' + String(p.port ?? 7844) + ' (' + String(p.host || '') + '): ' +
                        (p.reachable ? 'REACHABLE' : 'UNREACHABLE') +
                        ' | Latency: ' + String(p.latency_ms ?? '?') + 'ms' +
                        ' | Inbound ports required: ' + String(p.inbound_ports_required ?? 0) +
                        (p.error ? ' | Error: ' + String(p.error) : '');
                }
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    function renderStagedDns() {
        if (!dnsStagedBody) return;
        dnsStagedBody.textContent = '';
        if (dnsStagedCount) dnsStagedCount.textContent = stagedDnsRecords.length + ' staged';
        if (!stagedDnsRecords.length) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 7;
            td.className = 'dbp-empty';
            td.textContent = 'Stage one or more DNS records above, then run Dry-Run Diff Preview.';
            tr.appendChild(td);
            dnsStagedBody.appendChild(tr);
            return;
        }
        stagedDnsRecords.forEach((rec, idx) => {
            const tr = document.createElement('tr');
            [rec.type, rec.name, rec.content, rec.ttl === 1 ? 'Auto' : rec.ttl + 's', rec.proxied ? 'Yes' : 'No', rec.priority ?? '—'].forEach((v) => {
                const td = document.createElement('td');
                td.className = 'dbp-mono dbp-small';
                td.textContent = String(v);
                tr.appendChild(td);
            });
            const tdAct = document.createElement('td');
            const rm = document.createElement('button');
            rm.type = 'button';
            rm.className = 'dbp-btn-danger dbp-btn-sm';
            rm.textContent = 'Remove';
            rm.addEventListener('click', () => {
                stagedDnsRecords.splice(idx, 1);
                renderStagedDns();
            });
            tdAct.appendChild(rm);
            tr.appendChild(tdAct);
            dnsStagedBody.appendChild(tr);
        });
    }

    if (dnsRecordForm) {
        dnsRecordForm.addEventListener('submit', (e) => {
            e.preventDefault();
            const fd = new FormData(dnsRecordForm);
            const type = String(fd.get('type') || 'A');
            const rec = {
                type,
                name: String(fd.get('name') || '').trim(),
                content: String(fd.get('content') || '').trim(),
                ttl: Number(fd.get('ttl') || 1),
                proxied: Boolean(document.getElementById('dbpDnsProxied')?.checked),
            };
            const prio = String(fd.get('priority') || '').trim();
            if (type === 'MX') rec.priority = prio !== '' ? Number(prio) : 10;
            stagedDnsRecords.push(rec);
            renderStagedDns();
            dnsRecordForm.reset();
        });
    }

    function closeDnsModal() {
        if (dnsDiffModal) dnsDiffModal.hidden = true;
    }

    function renderDnsDiffLine(cls, prefix, text) {
        const div = document.createElement('div');
        div.className = 'dbp-diff-line ' + cls;
        div.textContent = prefix + ' ' + text;
        return div;
    }

    if (dnsDryRunBtn && dnsSyncForm) {
        dnsDryRunBtn.addEventListener('click', async () => {
            const fd = new FormData(dnsSyncForm);
            const payload = {
                token_secret_id: String(fd.get('token_secret_id') || '').trim(),
                zone_id: String(fd.get('zone_id') || '').trim(),
                tenant_id: String(fd.get('tenant_id') || '').trim(),
                prune: Boolean(document.getElementById('dbpDnsPrune')?.checked),
                dry_run: true,
                records: stagedDnsRecords.slice(),
            };
            try {
                const res = await apiFetch('/api/v1/edge/cloudflare/dns/sync', { method: 'POST', body: JSON.stringify(payload) });
                const plan = res.data?.plan || {};
                const sum = plan.summary || {};
                pendingSyncPayload = payload;
                if (dnsDiffSummary) {
                    dnsDiffSummary.textContent =
                        'Create: ' + String(sum.create ?? 0) +
                        ' | Update: ' + String(sum.update ?? 0) +
                        ' | Delete: ' + String(sum.delete ?? 0) +
                        ' | Unchanged: ' + String(sum.unchanged ?? 0);
                }
                if (dnsDiffHash) {
                    dnsDiffHash.textContent = 'diff_hash: ' + String(plan.diff_hash || '');
                }
                if (dnsDiffRows) {
                    dnsDiffRows.textContent = '';
                    (plan.create || []).forEach((r) => dnsDiffRows.appendChild(renderDnsDiffLine('diff-add', '+', r.type + ' ' + r.name + ' -> ' + r.content)));
                    (plan.update || []).forEach((u) => dnsDiffRows.appendChild(renderDnsDiffLine('diff-upd', '~', u.after.type + ' ' + u.after.name + ' : ' + u.before.content + ' -> ' + u.after.content)));
                    (plan.delete || []).forEach((d) => dnsDiffRows.appendChild(renderDnsDiffLine('diff-del', '-', d.type + ' ' + d.name + ' (' + d.content + ')')));
                    if (!plan.changed) {
                        dnsDiffRows.appendChild(renderDnsDiffLine('diff-noop', '=', 'Zone already in sync (0 mutations required).'));
                    }
                }
                const hasDeletes = (plan.delete || []).length > 0;
                if (dnsConfirmDeleteWrap) dnsConfirmDeleteWrap.hidden = !hasDeletes;
                if (dnsConfirmDelete) dnsConfirmDelete.checked = false;
                if (dnsDiffModal) dnsDiffModal.hidden = false;
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    if (dnsCancelBtn) dnsCancelBtn.addEventListener('click', closeDnsModal);
    if (dnsModalCloseBtn) dnsModalCloseBtn.addEventListener('click', closeDnsModal);

    if (dnsApplyBtn) {
        dnsApplyBtn.addEventListener('click', async () => {
            if (!pendingSyncPayload) return;
            const applyPayload = Object.assign({}, pendingSyncPayload, {
                dry_run: false,
                confirm_destructive: Boolean(dnsConfirmDelete?.checked),
            });
            try {
                await apiFetch('/api/v1/edge/cloudflare/dns/sync', { method: 'POST', body: JSON.stringify(applyPayload) });
                closeDnsModal();
                showToast('Cloudflare DNS zone reconciled idempotently.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    if (ddnsForm) {
        ddnsForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(ddnsForm);
            const body = {
                token_secret_id: String(fd.get('token_secret_id') || '').trim(),
                zone_id: String(fd.get('zone_id') || '').trim(),
                tenant_id: String(fd.get('tenant_id') || '').trim(),
                hostname: String(fd.get('hostname') || '').trim(),
                ip: String(fd.get('ip') || '').trim(),
                proxied: Boolean(fd.get('proxied')),
            };
            try {
                await apiFetch('/api/v1/edge/cloudflare/dns/ddns', { method: 'POST', body: JSON.stringify(body) });
                ddnsForm.reset();
                showToast('Dynamic DNS record synchronized.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Tier 1 User-Space Apps & Multi-PHP (DBPANEL-18) ───────────────────────
    const appForm = document.getElementById('dbpAppForm');
    const appsBody = document.getElementById('dbpAppsBody');
    const appUnitPreview = document.getElementById('dbpAppUnitPreview');
    const appLogsBox = document.getElementById('dbpAppLogsBox');
    const phpIniForm = document.getElementById('dbpPhpIniForm');

    if (appForm) {
        appForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(appForm);
            const runtime = String(fd.get('runtime') || 'php');
            const body = {
                slug: String(fd.get('slug') || '').trim(),
                tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                runtime,
                port: Number(fd.get('port') || 8080),
                memory_max_mb: Number(fd.get('memory_max_mb') || 256),
                cpu_quota_pct: Number(fd.get('cpu_quota_pct') || 100),
                tasks_max: Number(fd.get('tasks_max') || 128),
            };
            const wd = String(fd.get('working_dir') || '').trim();
            if (wd) body.working_dir = wd;
            if (runtime === 'php') body.php_version = String(fd.get('php_version') || '8.4');
            if (runtime === 'node' || runtime === 'python') {
                const ep = String(fd.get('entrypoint') || '').trim();
                if (ep) body.entrypoint = ep;
            }
            if (runtime === 'container') {
                body.image = String(fd.get('image') || '').trim();
                const cp = String(fd.get('container_port') || '').trim();
                if (cp) body.container_port = Number(cp);
            }
            try {
                const res = await apiFetch('/api/v1/panel/apps', { method: 'POST', body: JSON.stringify(body) });
                if (appUnitPreview && res.data?.app?.unit_content) {
                    appUnitPreview.textContent = String(res.data.app.unit_content);
                    appUnitPreview.hidden = false;
                }
                showToast('Tier 1 app unit compiled and saved.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    if (appsBody) {
        appsBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button');
            if (!btn) return;
            const action = btn.getAttribute('data-dbp-app-action');
            const appId = btn.getAttribute('data-dbp-app-id');
            const delId = btn.getAttribute('data-dbp-del-app');

            if (action && appId) {
                try {
                    const res = await apiFetch('/api/v1/panel/apps/' + encodeURIComponent(appId) + '/action', {
                        method: 'POST',
                        body: JSON.stringify({ action, dry_run: false }),
                    });
                    if (action === 'logs' && appLogsBox) {
                        appLogsBox.textContent = String(res.data?.output || '(no log output)');
                        appLogsBox.hidden = false;
                    } else {
                        showToast('Executed ' + action + ' on app.');
                        window.location.reload();
                    }
                } catch (err) {
                    showToast(err.message, true);
                }
            } else if (delId) {
                try {
                    await apiFetch('/api/v1/panel/apps/' + encodeURIComponent(delId), { method: 'DELETE' });
                    showToast('Application removed.');
                    window.location.reload();
                } catch (err) {
                    showToast(err.message, true);
                }
            }
        });
    }

    if (phpIniForm) {
        phpIniForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(phpIniForm);
            const appId = String(fd.get('app_id') || '').trim();
            if (!appId) {
                showToast('Select a PHP app first.', true);
                return;
            }
            const body = {
                php_version: String(fd.get('php_version') || '8.4'),
                directives: {
                    memory_limit: String(fd.get('memory_limit') || '256M').trim(),
                    upload_max_filesize: String(fd.get('upload_max_filesize') || '32M').trim(),
                    post_max_size: String(fd.get('post_max_size') || '32M').trim(),
                    max_execution_time: Number(fd.get('max_execution_time') || 60),
                    max_input_vars: Number(fd.get('max_input_vars') || 2000),
                    'date.timezone': String(fd.get('date_timezone') || 'UTC').trim(),
                    display_errors: String(fd.get('display_errors') || 'Off'),
                    'opcache.enable': Number(fd.get('opcache_enable') ?? 1),
                },
            };
            try {
                await apiFetch('/api/v1/panel/apps/' + encodeURIComponent(appId) + '/php-ini', {
                    method: 'PATCH',
                    body: JSON.stringify(body),
                });
                showToast('PHP version and allowlisted .user.ini updated.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Horizontal Auto-Scaling & Cloudflare LB Pool Steering (DBPANEL-19) ────
    const scalePolicyForm = document.getElementById('dbpScalePolicyForm');
    const scalePoolsBody = document.getElementById('dbpScalePoolsBody');

    if (scalePolicyForm) {
        scalePolicyForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(scalePolicyForm);
            const body = {
                app_slug: String(fd.get('app_slug') || '').trim(),
                tenant_id: String(fd.get('tenant_id') || '').trim(),
                token_secret_id: String(fd.get('token_secret_id') || '').trim(),
                account_id: String(fd.get('account_id') || '').trim(),
                pool_id: String(fd.get('pool_id') || '').trim(),
                min_replicas: Number(fd.get('min_replicas') || 1),
                max_replicas: Number(fd.get('max_replicas') || 4),
                cpu_scale_up_pct: Number(fd.get('cpu_scale_up_pct') || 75),
                ram_scale_up_pct: Number(fd.get('ram_scale_up_pct') || 80),
                cooldown_seconds: Number(fd.get('cooldown_seconds') || 120),
                drain_seconds: Number(fd.get('drain_seconds') || 15),
                health_check_path: String(fd.get('health_check_path') || '/health').trim(),
            };
            try {
                await apiFetch('/api/v1/edge/cloudflare/pools/policies', { method: 'POST', body: JSON.stringify(body) });
                showToast('Scaling policy saved.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    if (scalePoolsBody) {
        scalePoolsBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button[data-dbp-scale-policy]');
            if (!btn) return;
            const policyId = btn.getAttribute('data-dbp-scale-policy') || '';
            const action = btn.getAttribute('data-dbp-scale-action') || '';
            try {
                const res = await apiFetch('/api/v1/edge/cloudflare/pools/scale', {
                    method: 'POST',
                    body: JSON.stringify({ policy_id: policyId, action, force_override: true }),
                });
                showToast(res.message || 'Pool scale request completed.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Developer Workflows: Git Deploys, Staging & Cron (DBPANEL-20) ─────────
    const gitForm = document.getElementById('dbpGitDeployForm');
    const gitBody = document.getElementById('dbpGitDeploysBody');
    const stgForm = document.getElementById('dbpStagingForm');
    const stgBody = document.getElementById('dbpStagingBody');
    const cronForm = document.getElementById('dbpCronForm');
    const cronBody = document.getElementById('dbpCronBody');

    if (gitForm) {
        gitForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(gitForm);
            const body = {
                slug: String(fd.get('slug') || '').trim(),
                tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                repo_url: String(fd.get('repo_url') || '').trim(),
                branch: String(fd.get('branch') || 'main').trim(),
                auth_type: String(fd.get('auth_type') || 'public'),
            };
            const wh = String(fd.get('webhook_secret') || '').trim();
            if (wh) body.webhook_secret = wh;
            try {
                await apiFetch('/api/v1/panel/devtools/git', { method: 'POST', body: JSON.stringify(body) });
                gitForm.reset();
                showToast('Git deploy pipeline saved.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (gitBody) {
        gitBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button');
            if (!btn) return;
            const depId = btn.getAttribute('data-dbp-git-deploy');
            const rbId = btn.getAttribute('data-dbp-git-rollback');
            try {
                if (depId) {
                    await apiFetch('/api/v1/panel/devtools/git/' + encodeURIComponent(depId) + '/deploy', { method: 'POST', body: '{}' });
                    showToast('Git release deployed.');
                    window.location.reload();
                } else if (rbId) {
                    await apiFetch('/api/v1/panel/devtools/git/' + encodeURIComponent(rbId) + '/rollback', { method: 'POST', body: '{}' });
                    showToast('Rolled back to previous release.');
                    window.location.reload();
                }
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (stgForm) {
        stgForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(stgForm);
            const body = {
                tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                source_domain: String(fd.get('source_domain') || '').trim(),
                staging_domain: String(fd.get('staging_domain') || '').trim(),
                mode: String(fd.get('mode') || 'static'),
                source_db: String(fd.get('source_db') || '').trim(),
                staging_db: String(fd.get('staging_db') || '').trim(),
                dry_run: true,
            };
            try {
                await apiFetch('/api/v1/panel/devtools/staging', { method: 'POST', body: JSON.stringify(body) });
                stgForm.reset();
                showToast('Staging environment provisioned.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (stgBody) {
        stgBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button[data-dbp-stg-promote]');
            if (!btn) return;
            try {
                await apiFetch('/api/v1/panel/devtools/staging/' + encodeURIComponent(btn.getAttribute('data-dbp-stg-promote') || '') + '/promote', { method: 'POST', body: '{}' });
                showToast('Staging promoted to production.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (cronForm) {
        cronForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(cronForm);
            const body = {
                slug: String(fd.get('slug') || '').trim(),
                tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                schedule: String(fd.get('schedule') || '').trim(),
                command: String(fd.get('command') || '').trim(),
            };
            try {
                await apiFetch('/api/v1/panel/devtools/cron', { method: 'POST', body: JSON.stringify(body) });
                cronForm.reset();
                showToast('Cron job and systemd --user timer saved.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (cronBody) {
        cronBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button[data-dbp-del-cron]');
            if (!btn) return;
            try {
                await apiFetch('/api/v1/panel/devtools/cron/' + encodeURIComponent(btn.getAttribute('data-dbp-del-cron') || ''), { method: 'DELETE' });
                showToast('Cron job deleted.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Database Management Suite (DBPANEL-21) ────────────────────────────────
    const dbCreateForm = document.getElementById('dbpDbCreateForm');
    const dbSecretResult = document.getElementById('dbpDbSecretResult');
    const dbsBody = document.getElementById('dbpDatabasesBody');
    const dbAllowForm = document.getElementById('dbpDbAllowlistForm');
    const dbDumpsBody = document.getElementById('dbpDbDumpsBody');

    if (dbCreateForm) {
        dbCreateForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(dbCreateForm);
            const body = {
                engine: String(fd.get('engine') || 'mysql'),
                tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                name: String(fd.get('name') || '').trim(),
                username: String(fd.get('username') || '').trim(),
                allowlist: parseCsv(fd.get('allowlist') || 'localhost'),
            };
            try {
                const res = await apiFetch('/api/v1/panel/databases', { method: 'POST', body: JSON.stringify(body) });
                if (dbSecretResult && res.data?.generated_password) {
                    dbSecretResult.hidden = false;
                    dbSecretResult.textContent = 'Provisioned ' + String(res.data?.database?.name || '') + ' (save one-time password now): ' + String(res.data.generated_password);
                }
                showToast('Database provisioned cleanly.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (dbsBody) {
        dbsBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button');
            if (!btn) return;
            const dumpId = btn.getAttribute('data-dbp-db-dump');
            const rotId = btn.getAttribute('data-dbp-db-rotate');
            const dropId = btn.getAttribute('data-dbp-db-drop');
            try {
                if (dumpId) {
                    await apiFetch('/api/v1/panel/databases/' + encodeURIComponent(dumpId) + '/dump', { method: 'POST', body: '{}' });
                    showToast('0600 logical dump created.');
                    window.location.reload();
                } else if (rotId) {
                    const res = await apiFetch('/api/v1/panel/databases/' + encodeURIComponent(rotId) + '/rotate-password', { method: 'POST', body: '{}' });
                    if (dbSecretResult && res.data?.generated_password) {
                        dbSecretResult.hidden = false;
                        dbSecretResult.textContent = 'Rotated password (save now): ' + String(res.data.generated_password);
                    }
                    showToast('Database password rotated.');
                } else if (dropId) {
                    await apiFetch('/api/v1/panel/databases/' + encodeURIComponent(dropId), { method: 'DELETE' });
                    showToast('Database dropped.');
                    window.location.reload();
                }
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (dbAllowForm) {
        dbAllowForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(dbAllowForm);
            const id = String(fd.get('db_id') || '').trim();
            if (!id) return;
            try {
                await apiFetch('/api/v1/panel/databases/' + encodeURIComponent(id) + '/allowlist', {
                    method: 'PATCH',
                    body: JSON.stringify({ allowlist: parseCsv(fd.get('allowlist')) }),
                });
                showToast('Remote IP allowlist updated.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (dbDumpsBody) {
        dbDumpsBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button[data-dbp-db-restore]');
            if (!btn) return;
            const id = btn.getAttribute('data-dbp-db-restore') || '';
            const filename = btn.getAttribute('data-dbp-dump-file') || '';
            try {
                await apiFetch('/api/v1/panel/databases/' + encodeURIComponent(id) + '/restore', {
                    method: 'POST',
                    body: JSON.stringify({ filename }),
                });
                showToast('Logical dump restored: ' + filename);
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Scoped File Manager, Trash, Disk Usage & SFTP (DBPANEL-22) ───────────
    const filesBrowseForm = document.getElementById('dbpFilesBrowseForm');
    const filesBody = document.getElementById('dbpFilesBody');
    const fileWriteForm = document.getElementById('dbpFileWriteForm');
    const fileRenameForm = document.getElementById('dbpFileRenameForm');
    const fileChmodForm = document.getElementById('dbpFileChmodForm');
    const trashBody = document.getElementById('dbpTrashBody');
    const trashRefreshBtn = document.getElementById('dbpFilesTrashRefreshBtn');
    const trashEmptyBtn = document.getElementById('dbpTrashEmptyBtn');
    const usageRefreshBtn = document.getElementById('dbpFilesUsageRefreshBtn');
    const usageMeta = document.getElementById('dbpDiskUsageMeta');
    const usageBody = document.getElementById('dbpDiskUsageBody');
    const sftpCreateForm = document.getElementById('dbpSftpCreateForm');
    const sftpSecretResult = document.getElementById('dbpSftpSecretResult');
    const sftpBody = document.getElementById('dbpSftpBody');
    const sftpSnippetBox = document.getElementById('dbpSftpSnippetBox');

    function getFmTenant() {
        const inp = filesBrowseForm?.querySelector('input[name="tenant_slug"]');
        return inp ? String(inp.value || '').trim() : '';
    }

    function appendCell(tr, text, cls) {
        const td = document.createElement('td');
        if (cls) td.className = cls;
        td.textContent = String(text ?? '');
        tr.appendChild(td);
        return td;
    }

    async function loadFiles(tenantSlug, relPath) {
        if (!filesBody || !tenantSlug) return;
        const qs = new URLSearchParams({ tenant_slug: tenantSlug, path: relPath || '' });
        const res = await apiFetch('/api/v1/panel/files?' + qs.toString());
        const entries = Array.isArray(res.data?.entries) ? res.data.entries : [];
        filesBody.textContent = '';
        if (entries.length === 0) {
            const tr = document.createElement('tr');
            const td = appendCell(tr, 'Directory is empty.', 'dbp-empty');
            td.colSpan = 6;
            filesBody.appendChild(tr);
            return;
        }
        entries.forEach((item) => {
            const tr = document.createElement('tr');
            appendCell(tr, item.name || '', 'dbp-mono');
            appendCell(tr, String(item.type || '').toUpperCase());
            appendCell(tr, String(item.size_bytes ?? 0) + ' B', 'dbp-mono dbp-small');
            appendCell(tr, item.perms || '', 'dbp-mono dbp-small');
            appendCell(tr, item.mtime || '', 'dbp-mono dbp-small');
            const act = document.createElement('td');
            act.className = 'dbp-actions-cell';
            if (item.type === 'file') {
                const editBtn = document.createElement('button');
                editBtn.type = 'button';
                editBtn.className = 'dbp-btn-secondary dbp-btn-sm';
                editBtn.textContent = 'Edit';
                editBtn.setAttribute('data-dbp-file-read', String(item.path || ''));
                act.appendChild(editBtn);
            } else if (item.type === 'dir') {
                const openBtn = document.createElement('button');
                openBtn.type = 'button';
                openBtn.className = 'dbp-btn-secondary dbp-btn-sm';
                openBtn.textContent = 'Open';
                openBtn.setAttribute('data-dbp-file-open', String(item.path || ''));
                act.appendChild(openBtn);
            }
            const trashBtn = document.createElement('button');
            trashBtn.type = 'button';
            trashBtn.className = 'dbp-btn-danger dbp-btn-sm';
            trashBtn.textContent = 'Trash';
            trashBtn.setAttribute('data-dbp-file-trash', String(item.path || ''));
            act.appendChild(trashBtn);
            tr.appendChild(act);
            filesBody.appendChild(tr);
        });
    }

    async function loadTrash(tenantSlug) {
        if (!trashBody || !tenantSlug) return;
        const qs = new URLSearchParams({ tenant_slug: tenantSlug });
        const res = await apiFetch('/api/v1/panel/files/trash?' + qs.toString());
        const items = Array.isArray(res.data?.items) ? res.data.items : [];
        trashBody.textContent = '';
        if (items.length === 0) {
            const tr = document.createElement('tr');
            const td = appendCell(tr, 'Trash is empty.', 'dbp-empty');
            td.colSpan = 5;
            trashBody.appendChild(tr);
            return;
        }
        items.forEach((item) => {
            const tr = document.createElement('tr');
            appendCell(tr, item.original_path || '', 'dbp-mono dbp-small');
            appendCell(tr, String(item.type || '').toUpperCase());
            appendCell(tr, String(item.size_bytes ?? 0) + ' B', 'dbp-mono dbp-small');
            appendCell(tr, item.deleted_at || '', 'dbp-mono dbp-small');
            const act = document.createElement('td');
            act.className = 'dbp-actions-cell';
            const restoreBtn = document.createElement('button');
            restoreBtn.type = 'button';
            restoreBtn.className = 'dbp-btn-secondary dbp-btn-sm';
            restoreBtn.textContent = 'Restore';
            restoreBtn.setAttribute('data-dbp-trash-restore', String(item.id || ''));
            const purgeBtn = document.createElement('button');
            purgeBtn.type = 'button';
            purgeBtn.className = 'dbp-btn-danger dbp-btn-sm';
            purgeBtn.textContent = 'Purge';
            purgeBtn.setAttribute('data-dbp-trash-purge', String(item.id || ''));
            act.appendChild(restoreBtn);
            act.appendChild(purgeBtn);
            tr.appendChild(act);
            trashBody.appendChild(tr);
        });
    }

    async function loadDiskUsage(tenantSlug) {
        if (!usageBody || !tenantSlug) return;
        const qs = new URLSearchParams({ tenant_slug: tenantSlug });
        const res = await apiFetch('/api/v1/panel/files/disk-usage?' + qs.toString());
        const d = res.data || {};
        if (usageMeta) {
            usageMeta.hidden = false;
            usageMeta.textContent = 'Total: ' + String(d.total_bytes ?? 0) + ' B | Trash: ' + String(d.trash_bytes ?? 0) + ' B | Files: ' + String(d.file_count ?? 0) + ' | Dirs: ' + String(d.dir_count ?? 0) + ' | Quota Used: ' + String(d.quota_used_pct ?? 0) + '%';
        }
        const rows = Array.isArray(d.breakdown) ? d.breakdown : [];
        usageBody.textContent = '';
        if (rows.length === 0) {
            const tr = document.createElement('tr');
            const td = appendCell(tr, 'No files found in tenant directory.', 'dbp-empty');
            td.colSpan = 3;
            usageBody.appendChild(tr);
            return;
        }
        rows.forEach((row) => {
            const tr = document.createElement('tr');
            appendCell(tr, row.path || '', 'dbp-mono dbp-small');
            appendCell(tr, String(row.type || '').toUpperCase());
            appendCell(tr, String(row.bytes ?? 0) + ' B', 'dbp-mono dbp-small');
            usageBody.appendChild(tr);
        });
    }

    if (filesBrowseForm) {
        filesBrowseForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(filesBrowseForm);
            try {
                await loadFiles(String(fd.get('tenant_slug') || '').trim(), String(fd.get('path') || '').trim());
                showToast('Directory loaded.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (filesBody) {
        filesBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button');
            if (!btn) return;
            const tenantSlug = getFmTenant();
            const readPath = btn.getAttribute('data-dbp-file-read');
            const openPath = btn.getAttribute('data-dbp-file-open');
            const trashPath = btn.getAttribute('data-dbp-file-trash');
            try {
                if (openPath !== null) {
                    const pathInp = filesBrowseForm?.querySelector('input[name="path"]');
                    if (pathInp) pathInp.value = openPath;
                    await loadFiles(tenantSlug, openPath);
                } else if (readPath !== null) {
                    const qs = new URLSearchParams({ tenant_slug: tenantSlug, path: readPath });
                    const res = await apiFetch('/api/v1/panel/files/read?' + qs.toString());
                    if (fileWriteForm) {
                        const tInp = fileWriteForm.querySelector('input[name="tenant_slug"]');
                        const pInp = fileWriteForm.querySelector('input[name="path"]');
                        const cInp = fileWriteForm.querySelector('textarea[name="content"]');
                        if (tInp) tInp.value = tenantSlug;
                        if (pInp) pInp.value = String(res.data?.path || readPath);
                        if (cInp) cInp.value = String(res.data?.content || '');
                    }
                    showToast('Loaded file into editor: ' + readPath);
                } else if (trashPath !== null) {
                    await apiFetch('/api/v1/panel/files/trash', {
                        method: 'POST',
                        body: JSON.stringify({ tenant_slug: tenantSlug, path: trashPath }),
                    });
                    showToast('Moved to Trash: ' + trashPath);
                    await loadFiles(tenantSlug, String(filesBrowseForm?.querySelector('input[name="path"]')?.value || ''));
                    await loadTrash(tenantSlug);
                }
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (fileWriteForm) {
        fileWriteForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(fileWriteForm);
            const tenantSlug = String(fd.get('tenant_slug') || '').trim();
            const relPath = String(fd.get('path') || '').trim();
            const fileObj = fileWriteForm.querySelector('input[name="upload_file"]')?.files?.[0] || null;
            let content = String(fd.get('content') || '');
            let encoding = 'utf-8';
            try {
                if (fileObj) {
                    const buf = await fileObj.arrayBuffer();
                    const bytes = new Uint8Array(buf);
                    let bin = '';
                    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
                    content = btoa(bin);
                    encoding = 'base64';
                }
                await apiFetch('/api/v1/panel/files/write', {
                    method: 'POST',
                    body: JSON.stringify({ tenant_slug: tenantSlug, path: relPath, content, encoding }),
                });
                showToast('File saved inside tenant jail.');
                if (getFmTenant() === tenantSlug) {
                    await loadFiles(tenantSlug, String(filesBrowseForm?.querySelector('input[name="path"]')?.value || ''));
                }
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (fileRenameForm) {
        fileRenameForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(fileRenameForm);
            const tenantSlug = String(fd.get('tenant_slug') || '').trim();
            try {
                await apiFetch('/api/v1/panel/files/rename', {
                    method: 'POST',
                    body: JSON.stringify({
                        tenant_slug: tenantSlug,
                        from: String(fd.get('from') || '').trim(),
                        to: String(fd.get('to') || '').trim(),
                    }),
                });
                showToast('Path renamed.');
                if (getFmTenant() === tenantSlug) {
                    await loadFiles(tenantSlug, String(filesBrowseForm?.querySelector('input[name="path"]')?.value || ''));
                }
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (fileChmodForm) {
        fileChmodForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(fileChmodForm);
            const tenantSlug = String(fd.get('tenant_slug') || '').trim();
            try {
                await apiFetch('/api/v1/panel/files/chmod', {
                    method: 'POST',
                    body: JSON.stringify({
                        tenant_slug: tenantSlug,
                        path: String(fd.get('path') || '').trim(),
                        mode: String(fd.get('mode') || '').trim(),
                    }),
                });
                showToast('Permissions updated.');
                if (getFmTenant() === tenantSlug) {
                    await loadFiles(tenantSlug, String(filesBrowseForm?.querySelector('input[name="path"]')?.value || ''));
                }
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (trashRefreshBtn) {
        trashRefreshBtn.addEventListener('click', async () => {
            try {
                await loadTrash(getFmTenant());
                showToast('Trash refreshed.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (usageRefreshBtn) {
        usageRefreshBtn.addEventListener('click', async () => {
            try {
                await loadDiskUsage(getFmTenant());
                showToast('Disk usage analyzed.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (trashEmptyBtn) {
        trashEmptyBtn.addEventListener('click', async () => {
            const tenantSlug = getFmTenant();
            if (!tenantSlug) return;
            try {
                await apiFetch('/api/v1/panel/files/trash/empty', {
                    method: 'POST',
                    body: JSON.stringify({ tenant_slug: tenantSlug }),
                });
                showToast('Trash emptied.');
                await loadTrash(tenantSlug);
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (trashBody) {
        trashBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button');
            if (!btn) return;
            const tenantSlug = getFmTenant();
            const restoreId = btn.getAttribute('data-dbp-trash-restore');
            const purgeId = btn.getAttribute('data-dbp-trash-purge');
            try {
                if (restoreId) {
                    await apiFetch('/api/v1/panel/files/trash/restore', {
                        method: 'POST',
                        body: JSON.stringify({ tenant_slug: tenantSlug, trash_id: restoreId }),
                    });
                    showToast('Item restored from Trash.');
                } else if (purgeId) {
                    await apiFetch('/api/v1/panel/files/trash/empty', {
                        method: 'POST',
                        body: JSON.stringify({ tenant_slug: tenantSlug, trash_id: purgeId }),
                    });
                    showToast('Trash item purged.');
                }
                await loadTrash(tenantSlug);
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (sftpCreateForm) {
        sftpCreateForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(sftpCreateForm);
            const rawKeys = String(fd.get('ssh_public_keys') || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
            const body = {
                tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                username: String(fd.get('username') || '').trim(),
                auth_mode: String(fd.get('auth_mode') || 'ssh_key'),
                start_dir: String(fd.get('start_dir') || '').trim(),
                ssh_public_keys: rawKeys,
            };
            try {
                const res = await apiFetch('/api/v1/panel/sftp', { method: 'POST', body: JSON.stringify(body) });
                if (sftpSecretResult && res.data?.generated_password) {
                    sftpSecretResult.hidden = false;
                    sftpSecretResult.textContent = 'Created ' + String(res.data?.account?.username || '') + ' (save one-time password now): ' + String(res.data.generated_password);
                }
                if (sftpSnippetBox && res.data?.account?.sshd_snippet) {
                    sftpSnippetBox.hidden = false;
                    sftpSnippetBox.textContent = String(res.data.account.sshd_snippet);
                }
                showToast('Chrooted SFTP account created.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (sftpBody) {
        sftpBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button');
            if (!btn) return;
            const toggleId = btn.getAttribute('data-dbp-sftp-toggle');
            const nextStatus = btn.getAttribute('data-dbp-sftp-next');
            const rotId = btn.getAttribute('data-dbp-sftp-rotate');
            const snip = btn.getAttribute('data-dbp-sftp-snippet');
            const delId = btn.getAttribute('data-dbp-sftp-delete');
            try {
                if (snip !== null && sftpSnippetBox) {
                    sftpSnippetBox.hidden = false;
                    sftpSnippetBox.textContent = snip;
                } else if (toggleId && nextStatus) {
                    await apiFetch('/api/v1/panel/sftp/' + encodeURIComponent(toggleId), {
                        method: 'PATCH',
                        body: JSON.stringify({ status: nextStatus }),
                    });
                    showToast('SFTP account updated.');
                    window.location.reload();
                } else if (rotId) {
                    const res = await apiFetch('/api/v1/panel/sftp/' + encodeURIComponent(rotId) + '/rotate', {
                        method: 'POST',
                        body: JSON.stringify({ rotate_password: true }),
                    });
                    if (sftpSecretResult && res.data?.generated_password) {
                        sftpSecretResult.hidden = false;
                        sftpSecretResult.textContent = 'Rotated SFTP password (save now): ' + String(res.data.generated_password);
                    }
                    showToast('SFTP password rotated.');
                } else if (delId) {
                    await apiFetch('/api/v1/panel/sftp/' + encodeURIComponent(delId), { method: 'DELETE' });
                    showToast('SFTP account deleted.');
                    window.location.reload();
                }
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Tier 2 Mail Stack (DBPANEL-23) ────────────────────────────────────────
    const mailCreateForm = document.getElementById('dbpMailCreateForm');
    const mailSecretResult = document.getElementById('dbpMailSecretResult');
    const mailBody = document.getElementById('dbpMailboxesBody');
    const mailPolicyForm = document.getElementById('dbpMailPolicyForm');
    const mailDnsPlanForm = document.getElementById('dbpMailDnsPlanForm');
    const mailDnsPlanResult = document.getElementById('dbpMailDnsPlanResult');

    if (mailCreateForm) {
        mailCreateForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(mailCreateForm);
            try {
                const res = await apiFetch('/api/v1/panel/mail/mailboxes', {
                    method: 'POST',
                    body: JSON.stringify({
                        tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                        email: String(fd.get('email') || '').trim(),
                        quota_mb: Number(fd.get('quota_mb') || 1024),
                    }),
                });
                if (mailSecretResult && res.data?.generated_password) {
                    mailSecretResult.hidden = false;
                    mailSecretResult.textContent = 'Created ' + String(res.data?.mailbox?.email || '') + ' (save one-time password now): ' + String(res.data.generated_password);
                }
                showToast('Mailbox created & synced.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (mailBody) {
        mailBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button');
            if (!btn) return;
            const rotId = btn.getAttribute('data-dbp-mail-rotate');
            const togId = btn.getAttribute('data-dbp-mail-toggle');
            const nextSt = btn.getAttribute('data-dbp-mail-next');
            const delId = btn.getAttribute('data-dbp-mail-delete');
            try {
                if (rotId) {
                    const res = await apiFetch('/api/v1/panel/mail/mailboxes/' + encodeURIComponent(rotId), {
                        method: 'PATCH',
                        body: JSON.stringify({ rotate_password: true }),
                    });
                    if (mailSecretResult && res.data?.generated_password) {
                        mailSecretResult.hidden = false;
                        mailSecretResult.textContent = 'Rotated mailbox password (save now): ' + String(res.data.generated_password);
                    }
                    showToast('Mailbox password rotated.');
                } else if (togId && nextSt) {
                    await apiFetch('/api/v1/panel/mail/mailboxes/' + encodeURIComponent(togId), {
                        method: 'PATCH',
                        body: JSON.stringify({ status: nextSt }),
                    });
                    showToast('Mailbox status updated.');
                    window.location.reload();
                } else if (delId) {
                    await apiFetch('/api/v1/panel/mail/mailboxes/' + encodeURIComponent(delId), { method: 'DELETE' });
                    showToast('Mailbox deleted.');
                    window.location.reload();
                }
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (mailPolicyForm) {
        mailPolicyForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(mailPolicyForm);
            const domain = String(fd.get('domain') || '').trim();
            if (!domain) return;
            const aliases = [];
            const aSrc = String(fd.get('alias_source') || '').trim();
            const aDst = parseCsv(fd.get('alias_dests'));
            if (aSrc && aDst.length > 0) aliases.push({ source: aSrc, destinations: aDst });
            const forwarders = [];
            const fSrc = String(fd.get('fwd_source') || '').trim();
            const fDst = parseCsv(fd.get('fwd_targets'));
            if (fSrc && fDst.length > 0) forwarders.push({ source: fSrc, targets: fDst });
            const autoresponders = [];
            const arEmail = String(fd.get('auto_email') || '').trim();
            if (arEmail) {
                autoresponders.push({
                    email: arEmail,
                    enabled: true,
                    subject: String(fd.get('auto_subject') || '').trim(),
                    body: String(fd.get('auto_body') || ''),
                });
            }
            const body = {
                tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                aliases,
                forwarders,
                autoresponders,
                spam_policy: {
                    enabled: mailPolicyForm.querySelector('input[name="spam_enabled"]')?.checked === true,
                    greylisting: mailPolicyForm.querySelector('input[name="greylisting"]')?.checked === true,
                    required_score: Number(fd.get('required_score') || 5.0),
                    action: String(fd.get('spam_action') || 'tag'),
                },
            };
            try {
                await apiFetch('/api/v1/panel/mail/domains/' + encodeURIComponent(domain) + '/policy', {
                    method: 'PUT',
                    body: JSON.stringify(body),
                });
                showToast('Mail policy saved & synced via sync_mailbox.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (mailDnsPlanForm) {
        mailDnsPlanForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(mailDnsPlanForm);
            const domain = String(fd.get('domain') || '').trim();
            if (!domain) return;
            try {
                const res = await apiFetch('/api/v1/panel/mail/domains/' + encodeURIComponent(domain) + '/dns-plan', {
                    method: 'POST',
                    body: JSON.stringify({
                        tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                        selector: String(fd.get('selector') || 'dbpanel').trim(),
                        spf_policy: String(fd.get('spf_policy') || '~all'),
                        dmarc_policy: String(fd.get('dmarc_policy') || 'quarantine'),
                        rotate_dkim: mailDnsPlanForm.querySelector('input[name="rotate_dkim"]')?.checked === true,
                    }),
                });
                if (mailDnsPlanResult) {
                    const recs = Array.isArray(res.data?.records) ? res.data.records : [];
                    const lines = ['diff_hash: ' + String(res.data?.diff?.diff_hash || '') + ' (DKIM v' + String(res.data?.dkim_key_version || 1) + ')'];
                    recs.forEach((r) => {
                        lines.push(String(r.type) + '  ' + String(r.name) + '  ->  ' + String(r.content));
                    });
                    mailDnsPlanResult.hidden = false;
                    mailDnsPlanResult.textContent = lines.join('\n');
                }
                showToast('SPF/DKIM/DMARC DNS dry-run plan ready.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Tier 0 Telemetry & Scoped Log Viewer (DBPANEL-24) ────────────────────
    const telRefreshBtn = document.getElementById('dbpTelemetryRefreshBtn');
    const logForm = document.getElementById('dbpLogViewerForm');
    const logMeta = document.getElementById('dbpLogMeta');
    const logOutput = document.getElementById('dbpLogOutput');

    function setGauge(circleId, textId, pct, labelText) {
        const c = document.getElementById(circleId);
        const t = document.getElementById(textId);
        const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
        if (c) c.setAttribute('stroke-dashoffset', (282.74 * (1 - clamped / 100)).toFixed(2));
        if (t && labelText !== undefined) t.textContent = String(labelText);
    }

    if (telRefreshBtn) {
        telRefreshBtn.addEventListener('click', async () => {
            try {
                const res = await apiFetch('/api/v1/panel/telemetry/metrics');
                const d = res.data || {};
                const h = d.host || null;
                const ts = d.tunnels_summary || { total: 0, active: 0, health_pct: 100 };
                if (h) {
                    setGauge('dbpGaugeCpu', 'dbpGaugeCpuText', h.cpu_load_pct, Number(h.cpu_load_pct || 0).toFixed(1) + '%');
                    setGauge('dbpGaugeMem', 'dbpGaugeMemText', h.mem_used_pct, Number(h.mem_used_pct || 0).toFixed(1) + '%');
                    setGauge('dbpGaugeDisk', 'dbpGaugeDiskText', h.disk_used_pct, Number(h.disk_used_pct || 0).toFixed(1) + '%');
                    const cpuSub = document.getElementById('dbpGaugeCpuSub');
                    const memSub = document.getElementById('dbpGaugeMemSub');
                    const diskSub = document.getElementById('dbpGaugeDiskSub');
                    if (cpuSub) cpuSub.textContent = String(h.load_1m ?? 0) + ' · ' + String(h.cpu_cores ?? 1) + ' cores';
                    if (memSub) memSub.textContent = String(h.mem_used_mb ?? 0) + ' / ' + String(h.mem_total_mb ?? 0) + ' MB';
                    if (diskSub) diskSub.textContent = String(h.disk_used_gb ?? 0) + ' / ' + String(h.disk_total_gb ?? 0) + ' GB';
                }
                const tunTotal = Number(ts.total ?? 0);
                const tunPct = tunTotal > 0 ? Number(ts.health_pct ?? 0) : 0;
                setGauge('dbpGaugeTunnel', 'dbpGaugeTunnelText', tunPct, Math.round(tunPct) + '%');
                const tunSub = document.getElementById('dbpGaugeTunnelSub');
                if (tunSub) tunSub.textContent = String(ts.active ?? 0) + ' / ' + String(tunTotal) + ' active';
                showToast('Telemetry refreshed.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (logForm) {
        logForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(logForm);
            const qs = new URLSearchParams({
                source: String(fd.get('source') || 'nginx_access'),
                tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                file: String(fd.get('file') || '').trim(),
                lines: String(fd.get('lines') || '100'),
                q: String(fd.get('q') || ''),
            });
            try {
                const res = await apiFetch('/api/v1/panel/telemetry/logs?' + qs.toString());
                const d = res.data || {};
                if (logMeta) {
                    logMeta.hidden = false;
                    logMeta.textContent = 'Source: ' + String(d.source || '') + ' | File: ' + String(d.log_name || '') + ' | Lines: ' + String(d.total_returned ?? 0) + ' | Redacted lines: ' + String(d.redacted_count ?? 0);
                }
                if (logOutput) {
                    logOutput.hidden = false;
                    const lines = Array.isArray(d.lines) ? d.lines : [];
                    logOutput.textContent = d.exists ? (lines.length ? lines.join('\n') : '(no matching lines)') : '(log file not present on host)';
                }
                showToast('Scoped log loaded.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Security Center & Admin-Only Host Controls (DBPANEL-25) ──────────────
    const secRulesForm = document.getElementById('dbpSecDomainRulesForm');
    const secNginxPreview = document.getElementById('dbpSecNginxPreview');
    const secSshKeyForm = document.getElementById('dbpSecSshKeyForm');
    const secSshKeysBody = document.getElementById('dbpSecSshKeysBody');
    const secF2bForm = document.getElementById('dbpSecF2bForm');
    const secFwForm = document.getElementById('dbpSecFirewallForm');
    const secSysctlForm = document.getElementById('dbpSecSysctlForm');
    const secPkgBtn = document.getElementById('dbpSecPackagesBtn');

    if (secRulesForm) {
        secRulesForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(secRulesForm);
            const domain = String(fd.get('domain') || '').trim();
            if (!domain) return;
            try {
                const res = await apiFetch('/api/v1/panel/security/domains/' + encodeURIComponent(domain) + '/rules', {
                    method: 'PUT',
                    body: JSON.stringify({
                        tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                        deny_ips: parseCsv(fd.get('deny_ips')),
                        allow_ips: parseCsv(fd.get('allow_ips')),
                        hotlink_protection: {
                            enabled: secRulesForm.querySelector('input[name="hotlink_enabled"]')?.checked === true,
                            allowed_referers: parseCsv(fd.get('allowed_referers')),
                        },
                    }),
                });
                if (secNginxPreview && res.data?.rule?.nginx_snippet) {
                    secNginxPreview.hidden = false;
                    secNginxPreview.textContent = String(res.data.rule.nginx_snippet);
                }
                showToast('Domain security rules saved.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (secSshKeyForm) {
        secSshKeyForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(secSshKeyForm);
            try {
                await apiFetch('/api/v1/panel/security/ssh-keys', {
                    method: 'POST',
                    body: JSON.stringify({
                        tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                        label: String(fd.get('label') || '').trim(),
                        public_key: String(fd.get('public_key') || '').trim(),
                    }),
                });
                showToast('SSH key added.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (secSshKeysBody) {
        secSshKeysBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button[data-dbp-sec-revoke-key]');
            if (!btn) return;
            const id = btn.getAttribute('data-dbp-sec-revoke-key') || '';
            try {
                await apiFetch('/api/v1/panel/security/ssh-keys/' + encodeURIComponent(id), { method: 'DELETE' });
                showToast('SSH key revoked.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (secF2bForm) {
        secF2bForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(secF2bForm);
            try {
                await apiFetch('/api/v1/panel/security/fail2ban', {
                    method: 'POST',
                    body: JSON.stringify({
                        action: String(fd.get('action') || 'status'),
                        jail: String(fd.get('jail') || 'sshd').trim(),
                        ip: String(fd.get('ip') || '').trim(),
                    }),
                });
                showToast('Fail2Ban action executed.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (secFwForm) {
        secFwForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(secFwForm);
            try {
                const portRaw = String(fd.get('port') || '').trim();
                await apiFetch('/api/v1/panel/security/host/firewall', {
                    method: 'POST',
                    body: JSON.stringify({
                        action: String(fd.get('action') || 'allow'),
                        cidr: String(fd.get('cidr') || '').trim(),
                        port: portRaw ? Number(portRaw) : undefined,
                    }),
                });
                showToast('Firewall rule applied with rollback snapshot.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (secSysctlForm) {
        secSysctlForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(secSysctlForm);
            try {
                await apiFetch('/api/v1/panel/security/host/sysctl', {
                    method: 'POST',
                    body: JSON.stringify({
                        key: String(fd.get('key') || ''),
                        value: Number(fd.get('value') || 0),
                    }),
                });
                showToast('sysctl updated with rollback snapshot.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (secPkgBtn) {
        secPkgBtn.addEventListener('click', async () => {
            try {
                await apiFetch('/api/v1/panel/security/host/packages', {
                    method: 'POST',
                    body: JSON.stringify({ action: 'status', dry_run: true }),
                });
                showToast('Package update status checked & snapshotted.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Incremental Backup & Guided Restore Engine (DBPANEL-26) ──────────────
    const bkCreateForm = document.getElementById('dbpBackupCreateForm');
    const bkSchedForm = document.getElementById('dbpBackupScheduleForm');
    const bkTargetForm = document.getElementById('dbpBackupTargetForm');
    const bkRestoreForm = document.getElementById('dbpBackupRestoreForm');
    const bkBody = document.getElementById('dbpBackupsBody');
    const bkResult = document.getElementById('dbpBackupResult');

    function selectedComps(form, prefix) {
        const list = [];
        ['files', 'databases', 'vhosts', 'dns', 'mail'].forEach((c) => {
            if (form.querySelector('input[name="' + prefix + c + '"]')?.checked) list.push(c);
        });
        return list;
    }

    if (bkCreateForm) {
        bkCreateForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(bkCreateForm);
            try {
                await apiFetch('/api/v1/panel/backups', {
                    method: 'POST',
                    body: JSON.stringify({
                        tenant_id: String(fd.get('tenant_id') || '').trim(),
                        mode: String(fd.get('mode') || 'incremental'),
                        target_id: String(fd.get('target_id') || '') || null,
                        components: selectedComps(bkCreateForm, 'comp_'),
                    }),
                });
                showToast('Encrypted backup created.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (bkSchedForm) {
        bkSchedForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(bkSchedForm);
            try {
                await apiFetch('/api/v1/panel/backups/schedules', {
                    method: 'POST',
                    body: JSON.stringify({
                        tenant_id: String(fd.get('tenant_id') || '').trim(),
                        cadence: String(fd.get('cadence') || '@daily'),
                        mode: String(fd.get('mode') || 'incremental'),
                        retention_days: Number(fd.get('retention_days') || 30),
                        components: ['files', 'databases', 'vhosts', 'dns', 'mail'],
                    }),
                });
                showToast('Backup schedule saved.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (bkTargetForm) {
        bkTargetForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(bkTargetForm);
            try {
                await apiFetch('/api/v1/panel/backups/targets', {
                    method: 'POST',
                    body: JSON.stringify({
                        name: String(fd.get('name') || '').trim(),
                        type: String(fd.get('type') || 'local'),
                        endpoint: String(fd.get('endpoint') || '').trim(),
                        bucket: String(fd.get('bucket') || '').trim(),
                        access_key: String(fd.get('access_key') || '').trim(),
                        secret_key: String(fd.get('secret_key') || ''),
                    }),
                });
                showToast('Storage target saved.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (bkBody) {
        bkBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button[data-dbp-bk-verify]');
            if (!btn) return;
            const id = btn.getAttribute('data-dbp-bk-verify') || '';
            try {
                const res = await apiFetch('/api/v1/panel/backups/' + encodeURIComponent(id) + '/verify', { method: 'POST', body: '{}' });
                if (bkResult) {
                    bkResult.hidden = false;
                    bkResult.textContent = 'VERIFIED OK: ' + id + ' sha256=' + String(res.data?.archive_sha256 || '');
                }
                showToast('Archive SHA-256 & AEAD tag verified.');
            } catch (err) {
                if (bkResult) {
                    bkResult.hidden = false;
                    bkResult.textContent = 'VERIFICATION FAILED: ' + err.message;
                }
                showToast(err.message, true);
            }
        });
    }
    if (bkRestoreForm) {
        bkRestoreForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(bkRestoreForm);
            const id = String(fd.get('backup_id') || '').trim();
            if (!id) return;
            try {
                const res = await apiFetch('/api/v1/panel/backups/' + encodeURIComponent(id) + '/restore', {
                    method: 'POST',
                    body: JSON.stringify({ components: selectedComps(bkRestoreForm, 'r_') }),
                });
                if (bkResult) {
                    bkResult.hidden = false;
                    bkResult.textContent = 'RESTORED: ' + JSON.stringify(res.data?.restored || {});
                }
                showToast('Checksum-verified granular restore complete.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Panel Migration Importer (DBPANEL-27) ────────────────────────────────
    const migAnalyzeForm = document.getElementById('dbpMigAnalyzeForm');
    const migReportBox = document.getElementById('dbpMigReportBox');
    const migJobsBody = document.getElementById('dbpMigJobsBody');

    if (migAnalyzeForm) {
        migAnalyzeForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(migAnalyzeForm);
            const fileObj = migAnalyzeForm.querySelector('input[name="archive_file"]')?.files?.[0] || null;
            if (!fileObj) return;
            try {
                const buf = await fileObj.arrayBuffer();
                const bytes = new Uint8Array(buf);
                let bin = '';
                for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
                const res = await apiFetch('/api/v1/panel/migrations/analyze', {
                    method: 'POST',
                    body: JSON.stringify({
                        source_panel: String(fd.get('source_panel') || 'auto'),
                        filename: fileObj.name,
                        archive_b64: btoa(bin),
                    }),
                });
                if (migReportBox) {
                    migReportBox.hidden = false;
                    migReportBox.textContent = JSON.stringify(res.data?.job || {}, null, 2);
                }
                showToast('Stage 1 compatibility report ready.');
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }
    if (migJobsBody) {
        migJobsBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('button[data-dbp-mig-execute]');
            if (!btn) return;
            const id = btn.getAttribute('data-dbp-mig-execute') || '';
            try {
                await apiFetch('/api/v1/panel/migrations/' + encodeURIComponent(id) + '/execute', { method: 'POST', body: '{}' });
                showToast('Stage 2 staged import completed.');
                window.location.reload();
            } catch (err) {
                showToast(err.message, true);
            }
        });
    }

    // ── Live Host Inventory Discovery Refresh (DBPANEL-30) ───────────────────
    const refreshDomainsDiscBtn = document.getElementById('dbpRefreshDomainsDiscoveryBtn');
    const refreshDbDiscBtn = document.getElementById('dbpRefreshDbDiscoveryBtn');

    function makeCell(text, cls) {
        const td = document.createElement('td');
        if (cls) td.className = cls;
        td.textContent = String(text ?? '');
        return td;
    }

    function makePill(text, cls) {
        const span = document.createElement('span');
        span.className = 'dbp-pill ' + cls;
        span.textContent = String(text ?? '');
        return span;
    }

    function renderHostInventory(inv) {
        const domBody = document.getElementById('dbpHostDomainsBody');
        const domCount = document.getElementById('dbpHostDomainsCount');
        const dbBody = document.getElementById('dbpHostDatabasesBody');
        const dbCount = document.getElementById('dbpHostDatabasesCount');

        const domains = Array.isArray(inv?.domains) ? inv.domains : [];
        const databases = Array.isArray(inv?.databases) ? inv.databases : [];

        if (domCount) domCount.textContent = domains.length + ' active';
        if (dbCount) dbCount.textContent = databases.length + ' active';

        if (domBody) {
            domBody.replaceChildren();
            if (domains.length === 0) {
                const tr = document.createElement('tr');
                const td = makeCell('No live host Nginx domains discovered.', 'dbp-empty');
                td.colSpan = 6;
                tr.appendChild(td);
                domBody.appendChild(tr);
            } else {
                domains.forEach((hd) => {
                    const tr = document.createElement('tr');
                    const tdFqdn = document.createElement('td');
                    tdFqdn.className = 'dbp-mono';
                    const strong = document.createElement('strong');
                    strong.textContent = String(hd.fqdn || '');
                    tdFqdn.appendChild(strong);
                    tr.appendChild(tdFqdn);
                    tr.appendChild(makeCell(hd.source_file || '', 'dbp-mono dbp-small'));
                    const ports = Array.isArray(hd.ports) ? hd.ports.join('/') : '—';
                    tr.appendChild(makeCell(String(hd.mode || 'static').toUpperCase() + ' · ' + ports, 'dbp-mono dbp-small'));
                    tr.appendChild(makeCell(hd.target || '—', 'dbp-mono dbp-small'));

                    const tdTls = document.createElement('td');
                    if (hd.tls) {
                        const st = String(hd.tls.expiry_status || 'unknown');
                        const days = hd.tls.days_remaining;
                        const cls = st === 'expired' ? 'pill-bad' : (st === 'expiring_soon' ? 'pill-warn' : 'pill-ok');
                        tdTls.appendChild(makePill(st.toUpperCase() + (days !== null && days !== undefined ? ' (' + days + 'd)' : ''), cls));
                        const validDate = hd.tls.valid_to ? String(hd.tls.valid_to).slice(0, 10) : '';
                        const metaStr = String(hd.tls.issuer || '') + (validDate ? ' · exp ' + validDate : '');
                        if (metaStr.trim()) {
                            const div = document.createElement('div');
                            div.className = 'dbp-muted dbp-small';
                            div.textContent = metaStr;
                            tdTls.appendChild(div);
                        }
                    } else {
                        tdTls.appendChild(makePill('NONE', 'pill-info'));
                    }
                    tr.appendChild(tdTls);

                    const tdProt = document.createElement('td');
                    tdProt.appendChild(hd.protected ? makePill('CONTROL PLANE · PROTECTED', 'pill-warn') : makePill('MANAGED', 'pill-info'));
                    tr.appendChild(tdProt);
                    domBody.appendChild(tr);
                });
            }
        }

        if (dbBody) {
            dbBody.replaceChildren();
            if (databases.length === 0) {
                const tr = document.createElement('tr');
                const td = makeCell('No live host databases discovered.', 'dbp-empty');
                td.colSpan = 7;
                tr.appendChild(td);
                dbBody.appendChild(tr);
            } else {
                databases.forEach((hdb) => {
                    const tr = document.createElement('tr');
                    const tdName = document.createElement('td');
                    tdName.className = 'dbp-mono';
                    const strong = document.createElement('strong');
                    strong.textContent = String(hdb.name || '');
                    tdName.appendChild(strong);
                    tr.appendChild(tdName);

                    const tdEng = document.createElement('td');
                    tdEng.appendChild(makePill(String(hdb.engine || '').toUpperCase(), 'pill-info'));
                    tr.appendChild(tdEng);
                    tr.appendChild(makeCell(hdb.role || '', 'dbp-small'));
                    tr.appendChild(makeCell(hdb.endpoint || '', 'dbp-mono dbp-small'));

                    let cntText = hdb.collections_or_tables !== null && hdb.collections_or_tables !== undefined
                        ? String(hdb.collections_or_tables)
                        : '—';
                    if (hdb.objects_count !== null && hdb.objects_count !== undefined) {
                        cntText += ' (' + String(hdb.objects_count) + ' docs)';
                    }
                    tr.appendChild(makeCell(cntText, 'dbp-mono dbp-small'));
                    tr.appendChild(makeCell(hdb.size_human || '0 B', 'dbp-mono dbp-small'));

                    const tdStatus = document.createElement('td');
                    tdStatus.className = 'dbp-actions-cell';
                    const isAct = String(hdb.status || 'active').toLowerCase() === 'active';
                    tdStatus.appendChild(makePill(isAct ? 'ACTIVE' : String(hdb.status || 'OFFLINE').toUpperCase(), isAct ? 'pill-ok' : 'pill-warn'));
                    if (hdb.protected) {
                        tdStatus.appendChild(makePill('PROTECTED · READ-ONLY', 'pill-warn'));
                    }
                    tr.appendChild(tdStatus);
                    dbBody.appendChild(tr);
                });
            }
        }
    }

    async function refreshHostDiscovery() {
        try {
            const res = await apiFetch('/api/v1/panel/discovery');
            renderHostInventory(res.data || {});
            showToast('Live host inventory refreshed.');
        } catch (err) {
            showToast(err.message, true);
        }
    }

    if (refreshDomainsDiscBtn) refreshDomainsDiscBtn.addEventListener('click', refreshHostDiscovery);
    if (refreshDbDiscBtn) refreshDbDiscBtn.addEventListener('click', refreshHostDiscovery);

    // ── DBPanel v2 Phase 1: Help Popovers, Sanitizers, WHM Accounts & Wizard ──
    const helpPop = document.getElementById('dbpHelpPopover');
    const helpPopTitle = document.getElementById('dbpHelpPopTitle');
    const helpPopBody = document.getElementById('dbpHelpPopBody');
    const helpPopClose = document.getElementById('dbpHelpPopClose');

    function closeHelpPopover() {
        if (helpPop) helpPop.hidden = true;
    }

    document.addEventListener('click', (e) => {
        const btn = e.target && e.target.closest ? e.target.closest('[data-dbp-help-body]') : null;
        if (btn && helpPop && helpPopTitle && helpPopBody) {
            e.preventDefault();
            e.stopPropagation();
            helpPopTitle.textContent = btn.getAttribute('data-dbp-help-title') || 'Help';
            helpPopBody.textContent = btn.getAttribute('data-dbp-help-body') || '';
            helpPop.hidden = false;
            const rect = btn.getBoundingClientRect();
            const top = Math.min(window.innerHeight - 180, Math.max(12, rect.bottom + 8));
            const left = Math.min(window.innerWidth - 356, Math.max(12, rect.left - 12));
            helpPop.style.top = top + 'px';
            helpPop.style.left = left + 'px';
            return;
        }
        if (helpPop && !helpPop.hidden && !helpPop.contains(e.target)) {
            closeHelpPopover();
        }
    });
    if (helpPopClose) helpPopClose.addEventListener('click', closeHelpPopover);

    // Input auto-sanitizers (strip https:// and paths from domain inputs; slugify account names)
    function sanitizeDomainValue(raw) {
        let v = String(raw || '').trim().toLowerCase();
        v = v.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').replace(/[?#].*$/, '');
        return v.replace(/^\.+|\.+$/g, '');
    }

    function sanitizeSlugValue(raw) {
        return String(raw || '').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 32);
    }

    function sanitizeOsUserValue(raw) {
        return String(raw || '').trim().toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 28);
    }

    document.querySelectorAll('[data-dbp-sanitize="domain"]').forEach((inp) => {
        inp.addEventListener('blur', () => {
            const cleaned = sanitizeDomainValue(inp.value);
            if (cleaned !== inp.value.trim()) {
                inp.value = cleaned;
                if (cleaned) showToast('Cleaned domain to: ' + cleaned);
            }
        });
    });

    // Conditional Vhost mode fields
    const vhModeSel = document.getElementById('dbpVhMode');
    const vhDocrootWrap = document.getElementById('dbpVhDocrootWrap');
    const vhPortWrap = document.getElementById('dbpVhPortWrap');
    const vhPhpWrap = document.getElementById('dbpVhPhpSocketWrap');
    function syncVhostModeFields() {
        if (!vhModeSel) return;
        const m = vhModeSel.value;
        if (vhDocrootWrap) vhDocrootWrap.hidden = (m === 'reverse_proxy');
        if (vhPortWrap) vhPortWrap.hidden = (m !== 'reverse_proxy');
        if (vhPhpWrap) vhPhpWrap.hidden = (m !== 'php_fpm');
    }
    if (vhModeSel) {
        vhModeSel.addEventListener('change', syncVhostModeFields);
        syncVhostModeFields();
    }

    // Ensure SSL AutoSSL vs Manual PEM toggle runs cleanly on load
    function syncSslModeFields() {
        if (!sslModeSelect) return;
        const isManual = sslModeSelect.value === 'manual';
        if (sslAcmeFields) sslAcmeFields.hidden = isManual;
        if (sslManualFields) sslManualFields.hidden = !isManual;
    }
    if (sslModeSelect) {
        syncSslModeFields();
    }

    // Live DNS Pre-Flight helper
    async function runDnsPreflight(domainInput, resultBox, triggerBtn) {
        if (!resultBox) return;
        const domain = sanitizeDomainValue(domainInput ? domainInput.value : '');
        if (domainInput) domainInput.value = domain;
        if (!domain) {
            resultBox.className = 'dbp-preflight-card is-warn';
            resultBox.textContent = 'Enter a domain name first (example: blog.example.com).';
            resultBox.hidden = false;
            return null;
        }
        const origLabel = triggerBtn ? triggerBtn.textContent : '';
        if (triggerBtn) { triggerBtn.disabled = true; triggerBtn.textContent = 'Checking DNS…'; }
        resultBox.className = 'dbp-preflight-card';
        resultBox.textContent = 'Checking DNS records for ' + domain + '…';
        resultBox.hidden = false;
        try {
            const payload = await apiFetch('/api/v1/panel/domains/dns-check?domain=' + encodeURIComponent(domain));
            const d = payload.data || {};
            resultBox.className = 'dbp-preflight-card ' + (d.points_to_server ? 'is-ok' : 'is-warn');
            resultBox.textContent = d.hint || 'DNS check completed.';
            return d;
        } catch (err) {
            resultBox.className = 'dbp-preflight-card is-error';
            resultBox.textContent = err.message || 'Could not check DNS right now.';
            return null;
        } finally {
            if (triggerBtn) { triggerBtn.disabled = false; triggerBtn.textContent = origLabel; }
        }
    }

    const sslDnsBtn = document.getElementById('dbpSslDnsCheckBtn');
    const sslDnsRes = document.getElementById('dbpSslDnsResult');
    if (sslDnsBtn) {
        sslDnsBtn.addEventListener('click', () => {
            runDnsPreflight(document.getElementById('dbpSslDomain'), sslDnsRes, sslDnsBtn);
        });
    }

    // WHM Customer Account creation & + New modal
    let pendingAccountSelect = null;
    const newAccModal = document.getElementById('dbpNewAccountModal');
    const quickAccForm = document.getElementById('dbpQuickAccountForm');
    const quickAccSlug = document.getElementById('dbpQuickAccSlug');
    const quickAccUser = document.getElementById('dbpQuickAccUser');
    const quickAccErr = document.getElementById('dbpQuickAccError');
    const accSlugInp = document.getElementById('dbpAccSlug');
    const accUserInp = document.getElementById('dbpAccOsUser');
    const accQuotaPreset = document.getElementById('dbpAccQuotaPreset');
    const accCustomQuotaWrap = document.getElementById('dbpAccCustomQuotaWrap');
    const accQuotaMbInp = document.getElementById('dbpAccQuotaMb');
    const createAccForm = document.getElementById('dbpCreateAccountForm');

    if (accSlugInp && accUserInp) {
        accSlugInp.addEventListener('input', () => {
            if (!accUserInp.dataset.touched) accUserInp.value = sanitizeOsUserValue(accSlugInp.value);
        });
        accUserInp.addEventListener('input', () => { accUserInp.dataset.touched = '1'; });
    }
    if (quickAccSlug && quickAccUser) {
        quickAccSlug.addEventListener('input', () => {
            if (!quickAccUser.dataset.touched) quickAccUser.value = sanitizeOsUserValue(quickAccSlug.value);
        });
        quickAccUser.addEventListener('input', () => { quickAccUser.dataset.touched = '1'; });
    }
    if (accQuotaPreset && accCustomQuotaWrap && accQuotaMbInp) {
        accQuotaPreset.addEventListener('change', () => {
            const isCustom = accQuotaPreset.value === 'custom';
            accCustomQuotaWrap.hidden = !isCustom;
            if (!isCustom) accQuotaMbInp.value = accQuotaPreset.value;
        });
    }

    function openNewAccountModal(targetSelect) {
        pendingAccountSelect = targetSelect || null;
        if (!newAccModal) return;
        if (quickAccErr) { quickAccErr.hidden = true; quickAccErr.textContent = ''; }
        if (quickAccForm) quickAccForm.reset();
        if (quickAccUser) delete quickAccUser.dataset.touched;
        newAccModal.hidden = false;
        if (quickAccSlug) quickAccSlug.focus();
    }

    function closeNewAccountModal() {
        if (newAccModal) newAccModal.hidden = true;
        pendingAccountSelect = null;
    }

    document.addEventListener('click', (e) => {
        const openBtn = e.target && e.target.closest ? e.target.closest('[data-dbp-open-new-account]') : null;
        if (openBtn) {
            const row = openBtn.closest('.dbp-account-picker-row');
            const sel = row ? row.querySelector('[data-dbp-account-select]') : null;
            openNewAccountModal(sel);
            return;
        }
        const addSiteBtn = e.target && e.target.closest ? e.target.closest('[data-dbp-acc-add-site]') : null;
        if (addSiteBtn) {
            const slug = addSiteBtn.getAttribute('data-dbp-acc-add-site') || '';
            const domTab = document.querySelector('[data-dbp-tab="domains"]');
            if (domTab) domTab.click();
            const wizTenant = document.getElementById('dbpWizTenant');
            if (wizTenant && slug) wizTenant.value = slug;
            setWizardStep(2);
            const wizDom = document.getElementById('dbpWizDomain');
            if (wizDom) wizDom.focus();
        }
    });

    const newAccClose = document.getElementById('dbpNewAccCloseBtn');
    const newAccCancel = document.getElementById('dbpNewAccCancelBtn');
    if (newAccClose) newAccClose.addEventListener('click', closeNewAccountModal);
    if (newAccCancel) newAccCancel.addEventListener('click', closeNewAccountModal);
    if (newAccModal) {
        newAccModal.addEventListener('click', (e) => { if (e.target === newAccModal) closeNewAccountModal(); });
    }

    function registerTenantInUI(tenant) {
        const slug = String(tenant.slug || '');
        if (!slug) return;
        const osUser = String(tenant.os_username || slug);
        const quotaMb = Number(tenant.quota_hard_mb || tenant.quota_soft_mb || 0);
        const optLabel = slug + ' (' + osUser + (quotaMb > 0 ? ', ' + quotaMb + ' MB' : '') + ')';

        document.querySelectorAll('[data-dbp-account-select]').forEach((sel) => {
            const exists = Array.prototype.some.call(sel.options, (o) => o.value === slug);
            if (!exists) {
                const opt = document.createElement('option');
                opt.value = slug;
                opt.textContent = optLabel;
                sel.appendChild(opt);
            }
        });
        if (pendingAccountSelect) {
            pendingAccountSelect.value = slug;
        }

        const tbody = document.getElementById('dbpAccountsBody');
        if (tbody) {
            const emptyRow = tbody.querySelector('.dbp-empty');
            if (emptyRow) tbody.textContent = '';
            const tr = document.createElement('tr');
            const c1 = document.createElement('td'); c1.className = 'dbp-mono'; const st = document.createElement('strong'); st.textContent = slug; c1.appendChild(st);
            const c2 = document.createElement('td'); c2.className = 'dbp-mono dbp-small'; c2.textContent = osUser + ' (UID ' + String(tenant.uid || 0) + ')';
            const c3 = document.createElement('td'); c3.className = 'dbp-mono dbp-small'; c3.textContent = String(tenant.home_dir || ('/srv/tenants/' + osUser));
            const c4 = document.createElement('td'); c4.className = 'dbp-mono dbp-small'; c4.textContent = quotaMb >= 1024 ? (Math.round(quotaMb / 102.4) / 10) + ' GB' : (quotaMb + ' MB');
            const c5 = document.createElement('td'); const sp = document.createElement('span'); sp.className = 'dbp-pill pill-ok'; sp.textContent = 'ACTIVE'; c5.appendChild(sp);
            const c6 = document.createElement('td'); c6.className = 'dbp-actions-cell';
            const bt = document.createElement('button'); bt.type = 'button'; bt.className = 'dbp-btn-secondary dbp-btn-sm';
            bt.setAttribute('data-dbp-acc-add-site', slug); bt.textContent = '+ Add Website'; c6.appendChild(bt);
            tr.appendChild(c1); tr.appendChild(c2); tr.appendChild(c3); tr.appendChild(c4); tr.appendChild(c5); tr.appendChild(c6);
            tbody.appendChild(tr);
        }
    }

    async function handleCreateTenant(formEl, submitBtn, errBox) {
        const fd = new FormData(formEl);
        const slug = sanitizeSlugValue(fd.get('slug'));
        const osUser = sanitizeOsUserValue(fd.get('os_username') || slug);
        const quotaPreset = String(fd.get('quota_preset') || '');
        const quotaMb = (quotaPreset && quotaPreset !== 'custom') ? Number(quotaPreset) : Number(fd.get('quota_mb') || 5120);
        const inodeLimit = Number(fd.get('inode_limit') || 100000);
        const dryRun = Boolean(fd.get('dry_run'));
        const origLabel = submitBtn ? submitBtn.textContent : '';
        if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = 'Creating Account…'; }
        if (errBox) { errBox.hidden = true; errBox.textContent = ''; }
        try {
            const payload = await apiFetch('/api/v1/panel/tenants', {
                method: 'POST',
                body: JSON.stringify({ slug, os_username: osUser, quota_mb: quotaMb, inode_limit: inodeLimit, dry_run: dryRun }),
            });
            const t = (payload.data && payload.data.tenant) ? payload.data.tenant : { slug, os_username: osUser, quota_hard_mb: quotaMb };
            if (!dryRun) registerTenantInUI(t);
            showToast(dryRun ? 'Dry-run passed: account config is valid.' : ('Customer account "' + slug + '" created.'));
            return true;
        } catch (err) {
            if (errBox) {
                errBox.className = 'dbp-preflight-card is-error';
                errBox.textContent = err.message || 'Could not create customer account.';
                errBox.hidden = false;
            }
            showToast(err.message || 'Could not create customer account.', true);
            return false;
        } finally {
            if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = origLabel; }
        }
    }

    if (quickAccForm) {
        quickAccForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const ok = await handleCreateTenant(quickAccForm, document.getElementById('dbpQuickAccSubmitBtn'), quickAccErr);
            if (ok) closeNewAccountModal();
        });
    }
    if (createAccForm) {
        createAccForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const ok = await handleCreateTenant(createAccForm, document.getElementById('dbpCreateAccountBtn'), null);
            if (ok) {
                createAccForm.reset();
                if (accUserInp) delete accUserInp.dataset.touched;
            }
        });
    }

    // 3-Step Guided Add Website + Free HTTPS Wizard
    const wizEl = document.getElementById('dbpWebsiteWizard');
    let wizType = 'php_fpm';
    let wizBusy = false;

    function setWizardStep(stepNum) {
        if (!wizEl) return;
        const s = String(stepNum);
        wizEl.querySelectorAll('[data-dbp-wiz-step]').forEach((el) => {
            el.hidden = el.getAttribute('data-dbp-wiz-step') !== s;
        });
        wizEl.querySelectorAll('.dbp-wiz-step-tab').forEach((tab) => {
            tab.classList.toggle('is-active', tab.getAttribute('data-dbp-wiz-goto') === s);
        });
        const badge = document.getElementById('dbpWizStepBadge');
        if (badge) badge.textContent = 'Step ' + s + ' of 3';
        if (s === '3') renderWizardSummary();
    }

    function syncWizardTypeUI() {
        const proxyWrap = document.getElementById('dbpWizProxyPortWrap');
        const redirWrap = document.getElementById('dbpWizRedirectWrap');
        if (proxyWrap) proxyWrap.hidden = (wizType !== 'reverse_proxy');
        if (redirWrap) redirWrap.hidden = (wizType !== 'redirect');
    }

    function renderWizardSummary() {
        const list = document.getElementById('dbpWizChecklist');
        if (!list) return;
        list.textContent = '';
        const domain = sanitizeDomainValue((document.getElementById('dbpWizDomain') || {}).value || '') || '(enter domain in Step 2)';
        const tenant = (document.getElementById('dbpWizTenant') || {}).value || '(select account in Step 2)';
        const wantWww = Boolean((document.getElementById('dbpWizWww') || {}).checked);
        const wantSsl = Boolean((document.getElementById('dbpWizAutoSsl') || {}).checked);
        const steps = [
            'Register domain "' + domain + '"' + (wantWww ? ' (with www.' + domain + ')' : '') + ' under Customer Account "' + tenant + '".',
        ];
        if (wizType === 'redirect') {
            const dest = (document.getElementById('dbpWizRedirectTo') || {}).value || 'https://...';
            steps.push('Create a 301 redirect sending visitors to ' + dest + '.');
        } else if (wizType === 'reverse_proxy') {
            const port = (document.getElementById('dbpWizPort') || {}).value || '3000';
            steps.push('Generate a hardened Nginx reverse proxy to local app port ' + port + ', test with nginx -t, and reload.');
        } else if (wizType === 'static') {
            steps.push('Generate a hardened Nginx static site block, test with nginx -t, and reload.');
        } else {
            steps.push('Generate a hardened PHP 8.4 Nginx site block, test with nginx -t, and reload.');
        }
        if (wantSsl && wizType !== 'redirect') {
            steps.push("Request a free Let's Encrypt HTTPS certificate and automatically enable padlock HTTPS.");
        }
        steps.forEach((txt) => {
            const li = document.createElement('li');
            li.textContent = txt;
            list.appendChild(li);
        });
    }

    if (wizEl) {
        wizEl.querySelectorAll('[data-dbp-wiz-type]').forEach((card) => {
            card.addEventListener('click', () => {
                wizType = card.getAttribute('data-dbp-wiz-type') || 'php_fpm';
                wizEl.querySelectorAll('[data-dbp-wiz-type]').forEach((c) => c.classList.toggle('is-selected', c === card));
                syncWizardTypeUI();
            });
        });
        wizEl.querySelectorAll('[data-dbp-wiz-goto]').forEach((btn) => {
            btn.addEventListener('click', () => setWizardStep(btn.getAttribute('data-dbp-wiz-goto') || '1'));
        });
        const wizSslChk = document.getElementById('dbpWizAutoSsl');
        const wizEmailWrap = document.getElementById('dbpWizSslEmailWrap');
        if (wizSslChk && wizEmailWrap) {
            wizSslChk.addEventListener('change', () => { wizEmailWrap.hidden = !wizSslChk.checked; });
        }
        const wizDnsBtn = document.getElementById('dbpWizDnsCheckBtn');
        if (wizDnsBtn) {
            wizDnsBtn.addEventListener('click', () => {
                runDnsPreflight(document.getElementById('dbpWizDomain'), document.getElementById('dbpWizDnsResult'), wizDnsBtn);
            });
        }
        const wizLaunchBtn = document.getElementById('dbpWizLaunchBtn');
        const wizProgress = document.getElementById('dbpWizProgress');
        if (wizLaunchBtn) {
            wizLaunchBtn.addEventListener('click', async () => {
                if (wizBusy) return;
                const domain = sanitizeDomainValue((document.getElementById('dbpWizDomain') || {}).value || '');
                const tenant = String((document.getElementById('dbpWizTenant') || {}).value || '').trim();
                const wantWww = Boolean((document.getElementById('dbpWizWww') || {}).checked);
                const wantSsl = Boolean((document.getElementById('dbpWizAutoSsl') || {}).checked);
                const email = String((document.getElementById('dbpWizEmail') || {}).value || '').trim();
                const port = Number((document.getElementById('dbpWizPort') || {}).value || 3000);
                const redirectTo = String((document.getElementById('dbpWizRedirectTo') || {}).value || '').trim();

                if (!tenant) {
                    setWizardStep(2);
                    showToast('Please select or create a Customer Account first.', true);
                    return;
                }
                if (!domain) {
                    setWizardStep(2);
                    showToast('Please enter a website address (for example: blog.example.com).', true);
                    return;
                }

                wizBusy = true;
                wizLaunchBtn.disabled = true;
                wizLaunchBtn.textContent = 'Launching Website…';
                if (wizProgress) {
                    wizProgress.hidden = false;
                    wizProgress.className = 'dbp-preflight-card';
                    wizProgress.textContent = '1/3 Registering domain ' + domain + '…';
                }

                try {
                    const aliases = wantWww && !domain.startsWith('www.') ? ['www.' + domain] : [];
                    const domPayload = { fqdn: domain, tenant_id: tenant, type: wizType === 'redirect' ? 'redirect' : 'primary', aliases };
                    if (wizType === 'redirect' && redirectTo) {
                        domPayload.redirect_from = '/';
                        domPayload.redirect_to = redirectTo;
                        domPayload.redirect_code = 301;
                    }
                    await apiFetch('/api/v1/panel/domains', { method: 'POST', body: JSON.stringify(domPayload) });

                    if (wizType !== 'redirect') {
                        if (wizProgress) wizProgress.textContent = '2/3 Creating hardened Nginx configuration and testing nginx -t…';
                        const vhPayload = {
                            domain,
                            tenant_slug: tenant,
                            mode: wizType,
                            tls_mode: 'http_only',
                            client_max_body_mb: 32,
                            security_headers: true,
                            aliases,
                        };
                        if (wizType === 'reverse_proxy') {
                            vhPayload.upstream_port = port;
                        } else {
                            vhPayload.docroot = '/srv/tenants/' + tenant + '/public_html';
                            if (wizType === 'php_fpm') vhPayload.php_socket = '/run/php/php8.4-fpm.sock';
                        }
                        await apiFetch('/api/v1/panel/vhosts', { method: 'POST', body: JSON.stringify(vhPayload) });

                        if (wantSsl) {
                            if (wizProgress) wizProgress.textContent = "3/3 Requesting free Let's Encrypt HTTPS certificate…";
                            await apiFetch('/api/v1/panel/ssl/issue', {
                                method: 'POST',
                                body: JSON.stringify({
                                    domain,
                                    tenant_slug: tenant,
                                    mode: 'acme',
                                    email,
                                    auto_reload_vhost: true,
                                    san_domains: aliases,
                                }),
                            });
                        }
                    }

                    if (wizProgress) {
                        wizProgress.className = 'dbp-preflight-card is-ok';
                        wizProgress.textContent = 'Website "' + domain + '" launched successfully! Reloading…';
                    }
                    showToast('Website "' + domain + '" is live!');
                    window.setTimeout(() => window.location.reload(), 900);
                } catch (err) {
                    if (wizProgress) {
                        wizProgress.className = 'dbp-preflight-card is-error';
                        wizProgress.textContent = 'Stopped safely: ' + (err.message || 'Unknown error');
                    }
                    showToast(err.message || 'Website launch stopped.', true);
                    wizBusy = false;
                    wizLaunchBtn.disabled = false;
                    wizLaunchBtn.textContent = 'Launch Website';
                }
            });
        }
        syncWizardTypeUI();
    }

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            closeHelpPopover();
            if (newAccModal && !newAccModal.hidden) closeNewAccountModal();
        }
    });

    // ── DBPanel v2 Phase 2: WHM Server Manager (DBPANEL-35) ──────────────────
    const srvSection = document.getElementById('sec-server');
    const srvRefreshBtn = document.getElementById('dbpSrvRefreshBtn');
    const srvTzForm = document.getElementById('dbpSrvTzForm');
    const srvTzSel = document.getElementById('dbpSrvTimezone');
    const srvLogsWrap = document.getElementById('dbpSrvLogsWrap');
    const srvLogsTitle = document.getElementById('dbpSrvLogsTitle');
    const srvLogsBox = document.getElementById('dbpSrvLogsBox');
    const srvLogsCloseBtn = document.getElementById('dbpSrvLogsCloseBtn');
    const srvFwForm = document.getElementById('dbpSrvFwForm');
    const srvCronForm = document.getElementById('dbpSrvCronForm');
    const srvCronPreset = document.getElementById('dbpSrvCronPreset');
    const srvCronSched = document.getElementById('dbpSrvCronSched');
    const srvPkgCheckBtn = document.getElementById('dbpSrvPkgCheckBtn');
    const srvPkgApplyBtn = document.getElementById('dbpSrvPkgApplyBtn');
    const srvPkgOut = document.getElementById('dbpSrvPkgOut');
    let srvLoadedOnce = false;

    function formatUptime(sec) {
        const s = Math.max(0, Number(sec || 0));
        const d = Math.floor(s / 86400);
        const h = Math.floor((s % 86400) / 3600);
        const m = Math.floor((s % 3600) / 60);
        return (d > 0 ? d + 'd ' : '') + h + 'h ' + m + 'm';
    }

    function setMeter(el, pct) {
        if (!el) return;
        const p = Math.max(0, Math.min(100, Number(pct || 0)));
        el.style.width = p + '%';
        el.classList.toggle('is-warn', p >= 75 && p < 90);
        el.classList.toggle('is-bad', p >= 90);
    }

    function renderServerOverview(data) {
        const host = data.host || {};
        const elHost = document.getElementById('dbpSrvHostname');
        const elOs = document.getElementById('dbpSrvOs');
        const elLoad = document.getElementById('dbpSrvLoad');
        const elUp = document.getElementById('dbpSrvUptime');
        const elRam = document.getElementById('dbpSrvRam');
        const elDisk = document.getElementById('dbpSrvDisk');
        const elReboot = document.getElementById('dbpSrvRebootBanner');

        if (elHost) elHost.textContent = host.hostname || '—';
        if (elOs) elOs.textContent = (host.os || 'Linux') + ' · kernel ' + (host.kernel || '—');
        if (elLoad) {
            const la = Array.isArray(host.load_avg) ? host.load_avg.join(' / ') : '—';
            elLoad.textContent = la + ' (' + String(host.cpu_cores || 1) + ' cores)';
        }
        if (elUp) elUp.textContent = 'Uptime: ' + formatUptime(host.uptime_seconds);
        if (host.memory && elRam) {
            elRam.textContent = host.memory.used_mb + ' / ' + host.memory.total_mb + ' MB (' + host.memory.percent + '%)';
            setMeter(document.getElementById('dbpSrvRamBar'), host.memory.percent);
        }
        if (host.disk && elDisk) {
            elDisk.textContent = host.disk.used_gb + ' / ' + host.disk.total_gb + ' GB (' + host.disk.percent + '%)';
            setMeter(document.getElementById('dbpSrvDiskBar'), host.disk.percent);
        }
        if (elReboot) elReboot.hidden = !host.reboot_required;
        if (srvTzSel && host.timezone) {
            const hasOpt = Array.prototype.some.call(srvTzSel.options, (o) => o.value === host.timezone);
            if (!hasOpt) {
                const opt = document.createElement('option');
                opt.value = host.timezone;
                opt.textContent = host.timezone;
                srvTzSel.appendChild(opt);
            }
            srvTzSel.value = host.timezone;
        }

        // Services table
        const svcBody = document.getElementById('dbpSrvServicesBody');
        if (svcBody) {
            svcBody.textContent = '';
            const svcs = Array.isArray(data.services) ? data.services : [];
            if (!svcs.length) {
                const tr = document.createElement('tr');
                const td = document.createElement('td');
                td.colSpan = 4; td.className = 'dbp-empty'; td.textContent = 'No services returned.';
                tr.appendChild(td); svcBody.appendChild(tr);
            } else {
                svcs.forEach((sv) => {
                    const tr = document.createElement('tr');
                    const tdName = document.createElement('td');
                    const st = document.createElement('strong'); st.textContent = sv.label || sv.unit;
                    const code = document.createElement('div'); code.className = 'dbp-mono dbp-small dbp-muted'; code.textContent = sv.unit + ' — ' + (sv.role || '');
                    tdName.appendChild(st); tdName.appendChild(code);

                    const tdState = document.createElement('td');
                    const pill = document.createElement('span');
                    const state = !sv.installed ? 'NOT INSTALLED' : String(sv.active_state || 'inactive').toUpperCase();
                    pill.className = 'dbp-pill ' + (!sv.installed ? 'pill-info' : (sv.active_state === 'active' ? 'pill-ok' : 'pill-warn'));
                    pill.textContent = state;
                    tdState.appendChild(pill);

                    const tdMem = document.createElement('td');
                    tdMem.className = 'dbp-mono dbp-small';
                    tdMem.textContent = sv.memory_mb !== null && sv.memory_mb !== undefined ? sv.memory_mb + ' MB' : '—';

                    const tdAct = document.createElement('td');
                    tdAct.className = 'dbp-actions-cell';
                    if (sv.installed) {
                        const logBtn = document.createElement('button');
                        logBtn.type = 'button'; logBtn.className = 'dbp-btn-secondary dbp-btn-sm';
                        logBtn.setAttribute('data-dbp-srv-logs', sv.unit);
                        logBtn.textContent = 'Logs';
                        tdAct.appendChild(logBtn);
                    }
                    if (sv.protected) {
                        const lock = document.createElement('span');
                        lock.className = 'dbp-pill pill-warn';
                        lock.textContent = 'PROTECTED';
                        tdAct.appendChild(lock);
                    } else if (sv.installed) {
                        if (sv.can_reload && sv.active_state === 'active') {
                            const b = document.createElement('button');
                            b.type = 'button'; b.className = 'dbp-btn-secondary dbp-btn-sm';
                            b.setAttribute('data-dbp-srv-unit', sv.unit); b.setAttribute('data-dbp-srv-act', 'reload');
                            b.textContent = 'Reload'; tdAct.appendChild(b);
                        }
                        if (sv.can_restart && sv.active_state === 'active') {
                            const b = document.createElement('button');
                            b.type = 'button'; b.className = 'dbp-btn-secondary dbp-btn-sm';
                            b.setAttribute('data-dbp-srv-unit', sv.unit); b.setAttribute('data-dbp-srv-act', 'restart');
                            b.textContent = 'Restart'; tdAct.appendChild(b);
                        }
                        if (sv.active_state !== 'active') {
                            const b = document.createElement('button');
                            b.type = 'button'; b.className = 'dbp-btn-primary dbp-btn-sm';
                            b.setAttribute('data-dbp-srv-unit', sv.unit); b.setAttribute('data-dbp-srv-act', 'start');
                            b.textContent = 'Start'; tdAct.appendChild(b);
                        } else if (sv.can_stop) {
                            const b = document.createElement('button');
                            b.type = 'button'; b.className = 'dbp-btn-danger dbp-btn-sm';
                            b.setAttribute('data-dbp-srv-unit', sv.unit); b.setAttribute('data-dbp-srv-act', 'stop');
                            b.textContent = 'Stop'; tdAct.appendChild(b);
                        }
                    }

                    tr.appendChild(tdName); tr.appendChild(tdState); tr.appendChild(tdMem); tr.appendChild(tdAct);
                    svcBody.appendChild(tr);
                });
            }
        }

        // Firewall table
        const fw = data.firewall || {};
        const fwPill = document.getElementById('dbpSrvFwStatusPill');
        if (fwPill) {
            fwPill.className = 'dbp-pill ' + (fw.active ? 'pill-ok' : 'pill-warn');
            fwPill.textContent = fw.active ? 'ACTIVE' : 'INACTIVE';
        }
        const fwBody = document.getElementById('dbpSrvFwBody');
        if (fwBody) {
            fwBody.textContent = '';
            const rules = Array.isArray(fw.rules) ? fw.rules : [];
            if (!rules.length) {
                const tr = document.createElement('tr');
                const td = document.createElement('td'); td.colSpan = 6; td.className = 'dbp-empty'; td.textContent = 'No UFW firewall rules found.';
                tr.appendChild(td); fwBody.appendChild(tr);
            } else {
                rules.forEach((r) => {
                    const tr = document.createElement('tr');
                    const mk = (t, cls) => { const td = document.createElement('td'); if (cls) td.className = cls; td.textContent = t; return td; };
                    tr.appendChild(mk(String(r.num), 'dbp-mono dbp-small'));
                    tr.appendChild(mk(String(r.to || ''), 'dbp-mono'));
                    const tdA = document.createElement('td');
                    const sp = document.createElement('span'); sp.className = 'dbp-pill ' + (String(r.action || '').startsWith('ALLOW') ? 'pill-ok' : 'pill-bad'); sp.textContent = String(r.action || '');
                    tdA.appendChild(sp); tr.appendChild(tdA);
                    tr.appendChild(mk(String(r.from || ''), 'dbp-mono dbp-small'));
                    tr.appendChild(mk(String(r.comment || '—'), 'dbp-small dbp-muted'));
                    const tdM = document.createElement('td'); tdM.className = 'dbp-actions-cell';
                    if (r.protected) {
                        const lk = document.createElement('span'); lk.className = 'dbp-pill pill-warn'; lk.textContent = 'PROTECTED';
                        tdM.appendChild(lk);
                    } else {
                        const del = document.createElement('button'); del.type = 'button'; del.className = 'dbp-btn-danger dbp-btn-sm';
                        del.setAttribute('data-dbp-fw-del', String(r.num)); del.textContent = 'Delete';
                        tdM.appendChild(del);
                    }
                    tr.appendChild(tdM);
                    fwBody.appendChild(tr);
                });
            }
        }

        // Cron table
        const cronBody = document.getElementById('dbpSrvCronBody');
        if (cronBody) {
            cronBody.textContent = '';
            const jobs = Array.isArray(data.cron_jobs) ? data.cron_jobs : [];
            if (!jobs.length) {
                const tr = document.createElement('tr');
                const td = document.createElement('td'); td.colSpan = 5; td.className = 'dbp-empty'; td.textContent = 'No scheduled tasks found in /etc/cron.d.';
                tr.appendChild(td); cronBody.appendChild(tr);
            } else {
                jobs.forEach((j) => {
                    const tr = document.createElement('tr');
                    const tdF = document.createElement('td'); tdF.className = 'dbp-mono dbp-small'; tdF.textContent = j.file || '';
                    if (j.description) {
                        const d = document.createElement('div'); d.className = 'dbp-muted dbp-small'; d.textContent = j.description;
                        tdF.appendChild(d);
                    }
                    const tdS = document.createElement('td'); tdS.className = 'dbp-mono dbp-small'; tdS.textContent = j.schedule || '';
                    const tdU = document.createElement('td'); tdU.className = 'dbp-mono dbp-small'; tdU.textContent = j.user || '';
                    const tdC = document.createElement('td'); tdC.className = 'dbp-mono dbp-small'; tdC.textContent = j.command || '';
                    const tdM = document.createElement('td'); tdM.className = 'dbp-actions-cell';
                    if (j.managed && j.slug) {
                        const del = document.createElement('button'); del.type = 'button'; del.className = 'dbp-btn-danger dbp-btn-sm';
                        del.setAttribute('data-dbp-cron-del', j.slug); del.textContent = 'Delete';
                        tdM.appendChild(del);
                    } else {
                        const lk = document.createElement('span'); lk.className = 'dbp-pill pill-info'; lk.textContent = 'SYSTEM · READ-ONLY';
                        tdM.appendChild(lk);
                    }
                    tr.appendChild(tdF); tr.appendChild(tdS); tr.appendChild(tdU); tr.appendChild(tdC); tr.appendChild(tdM);
                    cronBody.appendChild(tr);
                });
            }
        }
    }

    async function loadServerOverview(showMsg) {
        if (!srvSection) return;
        if (srvRefreshBtn) { srvRefreshBtn.disabled = true; srvRefreshBtn.textContent = 'Loading…'; }
        try {
            const payload = await apiFetch('/api/v1/panel/server/overview');
            renderServerOverview(payload.data || {});
            srvLoadedOnce = true;
            if (showMsg) showToast('Server status refreshed.');
        } catch (err) {
            showToast(err.message || 'Could not load server overview.', true);
        } finally {
            if (srvRefreshBtn) { srvRefreshBtn.disabled = false; srvRefreshBtn.textContent = 'Refresh Server'; }
        }
    }

    document.addEventListener('click', async (e) => {
        const tabBtn = e.target && e.target.closest ? e.target.closest('[data-dbp-tab="server"]') : null;
        if (tabBtn && !srvLoadedOnce) {
            loadServerOverview(false);
            return;
        }
        const actBtn = e.target && e.target.closest ? e.target.closest('[data-dbp-srv-unit]') : null;
        if (actBtn) {
            const unit = actBtn.getAttribute('data-dbp-srv-unit') || '';
            const act = actBtn.getAttribute('data-dbp-srv-act') || '';
            if ((act === 'stop' || act === 'restart') && !window.confirm('Are you sure you want to ' + act + ' "' + unit + '"?')) return;
            const orig = actBtn.textContent; actBtn.disabled = true; actBtn.textContent = 'Working…';
            try {
                const payload = await apiFetch('/api/v1/panel/server/services/' + encodeURIComponent(unit) + '/control', {
                    method: 'POST', body: JSON.stringify({ action: act }),
                });
                showToast((payload.message || 'Done.'));
                loadServerOverview(false);
            } catch (err) {
                showToast(err.message || 'Service action failed.', true);
                actBtn.disabled = false; actBtn.textContent = orig;
            }
            return;
        }
        const logBtn = e.target && e.target.closest ? e.target.closest('[data-dbp-srv-logs]') : null;
        if (logBtn) {
            const unit = logBtn.getAttribute('data-dbp-srv-logs') || '';
            logBtn.disabled = true;
            try {
                const payload = await apiFetch('/api/v1/panel/server/services/' + encodeURIComponent(unit) + '/logs?lines=80');
                const d = payload.data || {};
                if (srvLogsTitle) srvLogsTitle.textContent = (d.label || unit) + ' — Recent Logs';
                if (srvLogsBox) srvLogsBox.textContent = d.logs || '(No log lines returned)';
                if (srvLogsWrap) srvLogsWrap.hidden = false;
            } catch (err) {
                showToast(err.message || 'Could not load logs.', true);
            } finally {
                logBtn.disabled = false;
            }
            return;
        }
        const fwDel = e.target && e.target.closest ? e.target.closest('[data-dbp-fw-del]') : null;
        if (fwDel) {
            const num = Number(fwDel.getAttribute('data-dbp-fw-del') || 0);
            if (!window.confirm('Delete firewall rule #' + num + '?')) return;
            fwDel.disabled = true;
            try {
                await apiFetch('/api/v1/panel/server/firewall', { method: 'POST', body: JSON.stringify({ action: 'delete', rule_num: num }) });
                showToast('Deleted firewall rule #' + num + '.');
                loadServerOverview(false);
            } catch (err) {
                showToast(err.message || 'Could not delete rule.', true);
                fwDel.disabled = false;
            }
            return;
        }
        const cronDel = e.target && e.target.closest ? e.target.closest('[data-dbp-cron-del]') : null;
        if (cronDel) {
            const slug = cronDel.getAttribute('data-dbp-cron-del') || '';
            if (!window.confirm('Delete scheduled task "' + slug + '"?')) return;
            cronDel.disabled = true;
            try {
                await apiFetch('/api/v1/panel/server/cron/' + encodeURIComponent(slug), { method: 'DELETE' });
                showToast('Deleted scheduled task "' + slug + '".');
                loadServerOverview(false);
            } catch (err) {
                showToast(err.message || 'Could not delete task.', true);
                cronDel.disabled = false;
            }
        }
    });

    if (srvRefreshBtn) srvRefreshBtn.addEventListener('click', () => loadServerOverview(true));
    if (srvLogsCloseBtn) srvLogsCloseBtn.addEventListener('click', () => { if (srvLogsWrap) srvLogsWrap.hidden = true; });
    if (srvCronPreset && srvCronSched) {
        srvCronPreset.addEventListener('change', () => {
            if (srvCronPreset.value !== 'custom') srvCronSched.value = srvCronPreset.value;
        });
    }
    if (srvTzForm) {
        srvTzForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = document.getElementById('dbpSrvTzSaveBtn');
            const orig = btn ? btn.textContent : ''; if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
            try {
                const payload = await apiFetch('/api/v1/panel/server/timezone', { method: 'POST', body: JSON.stringify({ timezone: srvTzSel.value }) });
                showToast(payload.message || 'Timezone updated.');
            } catch (err) {
                showToast(err.message || 'Could not update timezone.', true);
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = orig; }
            }
        });
    }
    if (srvFwForm) {
        srvFwForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = document.getElementById('dbpSrvFwSubmitBtn');
            const orig = btn ? btn.textContent : ''; if (btn) { btn.disabled = true; btn.textContent = 'Applying…'; }
            const fd = new FormData(srvFwForm);
            const body = { action: String(fd.get('action') || 'allow'), proto: String(fd.get('proto') || 'tcp') };
            if (String(fd.get('port') || '').trim()) body.port = Number(fd.get('port'));
            if (String(fd.get('from_ip') || '').trim()) body.from_ip = String(fd.get('from_ip')).trim();
            if (String(fd.get('comment') || '').trim()) body.comment = String(fd.get('comment')).trim();
            try {
                const payload = await apiFetch('/api/v1/panel/server/firewall', { method: 'POST', body: JSON.stringify(body) });
                showToast(payload.message || 'Firewall rule applied.');
                srvFwForm.reset();
                loadServerOverview(false);
            } catch (err) {
                showToast(err.message || 'Could not apply firewall rule.', true);
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = orig; }
            }
        });
    }
    if (srvCronForm) {
        srvCronForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = document.getElementById('dbpSrvCronSaveBtn');
            const orig = btn ? btn.textContent : ''; if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
            const fd = new FormData(srvCronForm);
            try {
                const payload = await apiFetch('/api/v1/panel/server/cron', {
                    method: 'POST',
                    body: JSON.stringify({
                        slug: sanitizeSlugValue(fd.get('slug')),
                        schedule: String(fd.get('schedule') || '').trim(),
                        user: String(fd.get('user') || 'www-data'),
                        command: String(fd.get('command') || '').trim(),
                        description: String(fd.get('description') || '').trim(),
                    }),
                });
                showToast(payload.message || 'Scheduled task saved.');
                srvCronForm.reset();
                loadServerOverview(false);
            } catch (err) {
                showToast(err.message || 'Could not save scheduled task.', true);
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = orig; }
            }
        });
    }
    async function runPkgAction(action, btn) {
        const orig = btn ? btn.textContent : ''; if (btn) { btn.disabled = true; btn.textContent = action === 'status' ? 'Checking…' : 'Installing…'; }
        if (srvPkgOut) { srvPkgOut.hidden = false; srvPkgOut.textContent = 'Contacting root broker daemon…'; }
        try {
            const payload = await apiFetch('/api/v1/panel/security/host/packages', { method: 'POST', body: JSON.stringify({ action }) });
            const d = payload.data || {};
            if (srvPkgOut) srvPkgOut.textContent = d.output || JSON.stringify(d, null, 2);
            showToast(payload.message || 'Package operation finished.');
        } catch (err) {
            if (srvPkgOut) srvPkgOut.textContent = err.message || 'Package operation failed.';
            showToast(err.message || 'Package operation failed.', true);
        } finally {
            if (btn) { btn.disabled = false; btn.textContent = orig; }
        }
    }
    if (srvPkgCheckBtn) srvPkgCheckBtn.addEventListener('click', () => runPkgAction('status', srvPkgCheckBtn));
    if (srvPkgApplyBtn) {
        srvPkgApplyBtn.addEventListener('click', () => {
            if (window.confirm('Apply pending Debian security updates now?')) runPkgAction('security_upgrade', srvPkgApplyBtn);
        });
    }
    if (window.location.search.includes('tab=server') && srvSection) {
        loadServerOverview(false);
    }

    // ── DBPanel v2 Phase 3: Visual PHP Tuning, Systemd Apps & MongoDB Suite ──
    const phpTuneForm = document.getElementById('dbpPhpServerTuneForm');
    const phpTuneStatus = document.getElementById('dbpPhpTuneStatus');
    if (phpTuneForm) {
        phpTuneForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = document.getElementById('dbpPhpTuneSaveBtn');
            const orig = btn ? btn.textContent : '';
            if (btn) { btn.disabled = true; btn.textContent = 'Testing & Reloading…'; }
            const fd = new FormData(phpTuneForm);
            try {
                const payload = await apiFetch('/api/v1/panel/php/tuning', {
                    method: 'POST',
                    body: JSON.stringify({
                        upload_max_filesize: String(fd.get('upload_max_filesize') || '32M'),
                        post_max_size: String(fd.get('post_max_size') || '32M'),
                        memory_limit: String(fd.get('memory_limit') || '256M'),
                        max_execution_time: Number(fd.get('max_execution_time') || 60),
                        max_input_vars: Number(fd.get('max_input_vars') || 2000),
                        display_errors: String(fd.get('display_errors') || 'Off'),
                    }),
                });
                if (phpTuneStatus) {
                    phpTuneStatus.hidden = false;
                    phpTuneStatus.className = 'dbp-preflight-card is-ok';
                    phpTuneStatus.textContent = payload.message || 'PHP 8.4 settings applied safely.';
                }
                showToast(payload.message || 'PHP 8.4 settings applied.');
            } catch (err) {
                if (phpTuneStatus) {
                    phpTuneStatus.hidden = false;
                    phpTuneStatus.className = 'dbp-preflight-card is-error';
                    phpTuneStatus.textContent = err.message || 'PHP tuning rolled back.';
                }
                showToast(err.message || 'PHP tuning failed.', true);
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = orig; }
            }
        });
    }

    const sysAppForm = document.getElementById('dbpSystemdAppForm');
    const sysAppStatus = document.getElementById('dbpSysAppStatus');
    const sysAppPreset = document.getElementById('dbpSysAppPreset');
    if (sysAppForm) {
        sysAppForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = document.getElementById('dbpSysAppSubmitBtn');
            const orig = btn ? btn.textContent : '';
            if (btn) { btn.disabled = true; btn.textContent = 'Deploying Service…'; }
            const fd = new FormData(sysAppForm);
            const [memMb, cpuPct] = String(sysAppPreset ? sysAppPreset.value : '256:100').split(':').map(Number);
            try {
                const payload = await apiFetch('/api/v1/panel/apps/deploy-service', {
                    method: 'POST',
                    body: JSON.stringify({
                        slug: sanitizeSlugValue(fd.get('slug')),
                        tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                        runtime: String(fd.get('runtime') || 'custom'),
                        working_dir: String(fd.get('working_dir') || '').trim(),
                        exec_start: String(fd.get('exec_start') || '').trim(),
                        port: Number(fd.get('port') || 8090),
                        memory_max_mb: memMb || 256,
                        cpu_quota_pct: cpuPct || 100,
                        run_user: String(fd.get('run_user') || 'www-data'),
                    }),
                });
                if (sysAppStatus) {
                    sysAppStatus.hidden = false;
                    sysAppStatus.className = 'dbp-preflight-card is-ok';
                    sysAppStatus.textContent = payload.message || 'App service deployed.';
                }
                showToast(payload.message || 'App service deployed.');
            } catch (err) {
                if (sysAppStatus) {
                    sysAppStatus.hidden = false;
                    sysAppStatus.className = 'dbp-preflight-card is-error';
                    sysAppStatus.textContent = err.message || 'Could not deploy app service.';
                }
                showToast(err.message || 'Could not deploy app service.', true);
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = orig; }
            }
        });
    }

    const mongoCreateForm = document.getElementById('dbpMongoCreateForm');
    const mongoCredBox = document.getElementById('dbpMongoCredBox');
    if (mongoCreateForm) {
        mongoCreateForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = document.getElementById('dbpMongoCreateBtn');
            const orig = btn ? btn.textContent : '';
            if (btn) { btn.disabled = true; btn.textContent = 'Provisioning…'; }
            const fd = new FormData(mongoCreateForm);
            try {
                const payload = await apiFetch('/api/v1/panel/databases/mongo/provision', {
                    method: 'POST',
                    body: JSON.stringify({
                        tenant_slug: String(fd.get('tenant_slug') || '').trim(),
                        name: sanitizeOsUserValue(fd.get('name')),
                        username: sanitizeOsUserValue(fd.get('username') || fd.get('name')),
                    }),
                });
                const d = payload.data || {};
                const creds = d.one_time_credentials || {};
                if (mongoCredBox) {
                    mongoCredBox.textContent = '';
                    mongoCredBox.hidden = false;
                    mongoCredBox.className = 'dbp-preflight-card is-ok';
                    const head = document.createElement('strong');
                    head.textContent = 'Created ' + (d.database || '') + ' — Save this password NOW (shown once only):';
                    mongoCredBox.appendChild(head);
                    [
                        ['URI', creds.uri],
                        ['PHP', creds.php_snippet],
                        ['Node.js', creds.node_snippet],
                        ['Python', creds.python_snippet],
                    ].forEach(([label, val]) => {
                        if (!val) return;
                        const row = document.createElement('div');
                        row.className = 'dbp-small dbp-mono';
                        row.style.marginTop = '6px';
                        row.textContent = label + ': ' + val;
                        mongoCredBox.appendChild(row);
                    });
                }
                showToast(payload.message || 'MongoDB database provisioned.');
            } catch (err) {
                if (mongoCredBox) {
                    mongoCredBox.hidden = false;
                    mongoCredBox.className = 'dbp-preflight-card is-error';
                    mongoCredBox.textContent = err.message || 'Could not provision MongoDB database.';
                }
                showToast(err.message || 'Could not provision MongoDB database.', true);
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = orig; }
            }
        });
    }

    function wireInstallEngineBtn(btnId, engine, label) {
        const btn = document.getElementById(btnId);
        if (!btn) return;
        btn.addEventListener('click', async () => {
            if (!window.confirm('Install and enable ' + label + ' server on this host?')) return;
            const orig = btn.textContent;
            btn.disabled = true;
            btn.textContent = 'Installing…';
            try {
                const payload = await apiFetch('/api/v1/panel/databases/engines/install', {
                    method: 'POST',
                    body: JSON.stringify({ engine }),
                });
                showToast(payload.message || (label + ' installed.'));
                window.setTimeout(() => window.location.reload(), 900);
            } catch (err) {
                showToast(err.message || ('Could not install ' + label + '.'), true);
                btn.disabled = false;
                btn.textContent = orig;
            }
        });
    }
    wireInstallEngineBtn('dbpInstallMariaDbBtn', 'mariadb', 'MariaDB / MySQL');
    wireInstallEngineBtn('dbpInstallPostgresBtn', 'postgresql', 'PostgreSQL');

    // ── DBPanel v2 Phase 4: Mail DNS Verify, Chmod Presets & WHM Quotas ──────
    const mailVerifyForm = document.getElementById('dbpMailDnsVerifyForm');
    const mailVerifySummary = document.getElementById('dbpMailVerifySummary');
    const mailVerifyWrap = document.getElementById('dbpMailVerifyWrap');
    const mailVerifyBody = document.getElementById('dbpMailVerifyBody');
    if (mailVerifyForm) {
        mailVerifyForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = document.getElementById('dbpMailVerifyBtn');
            const orig = btn ? btn.textContent : '';
            if (btn) { btn.disabled = true; btn.textContent = 'Checking DNS…'; }
            const dom = sanitizeDomainValue((document.getElementById('dbpMailVerifyDomain') || {}).value || '');
            const sel = String((document.getElementById('dbpMailVerifySelector') || {}).value || 'dbpanel').trim();
            try {
                const payload = await apiFetch('/api/v1/panel/mail/domains/' + encodeURIComponent(dom) + '/dns-verify?selector=' + encodeURIComponent(sel));
                const d = payload.data || {};
                if (mailVerifySummary) {
                    mailVerifySummary.hidden = false;
                    mailVerifySummary.className = 'dbp-preflight-card ' + (d.passed === d.total ? 'is-ok' : 'is-warn');
                    mailVerifySummary.textContent = payload.message || ('Verified ' + d.passed + '/' + d.total + ' records.');
                }
                if (mailVerifyBody && mailVerifyWrap) {
                    mailVerifyBody.textContent = '';
                    (d.checks || []).forEach((c) => {
                        const tr = document.createElement('tr');
                        const mk = (t, cls) => { const td = document.createElement('td'); if (cls) td.className = cls; td.textContent = t; return td; };
                        const tdT = mk(String(c.type || ''), 'dbp-mono');
                        if (c.purpose) {
                            const p = document.createElement('div'); p.className = 'dbp-small dbp-muted'; p.textContent = c.purpose;
                            tdT.appendChild(p);
                        }
                        tr.appendChild(tdT);
                        tr.appendChild(mk(String(c.host || ''), 'dbp-mono dbp-small'));
                        const tdS = document.createElement('td');
                        const sp = document.createElement('span'); sp.className = 'dbp-pill ' + (c.status === 'pass' ? 'pill-ok' : 'pill-warn');
                        sp.textContent = c.status === 'pass' ? 'PASS' : 'MISSING';
                        tdS.appendChild(sp); tr.appendChild(tdS);
                        tr.appendChild(mk(String(c.found || ''), 'dbp-mono dbp-small'));
                        const tdR = document.createElement('td'); tdR.className = 'dbp-mono dbp-small';
                        tdR.textContent = String(c.recommended || '');
                        if (c.recommended && !String(c.recommended).startsWith('Use ')) {
                            const cp = document.createElement('button'); cp.type = 'button'; cp.className = 'dbp-btn-secondary dbp-btn-sm';
                            cp.style.marginLeft = '6px'; cp.textContent = 'Copy';
                            cp.addEventListener('click', () => {
                                if (navigator.clipboard) navigator.clipboard.writeText(String(c.recommended));
                                showToast('Copied ' + c.type + ' record.');
                            });
                            tdR.appendChild(cp);
                        }
                        tr.appendChild(tdR);
                        mailVerifyBody.appendChild(tr);
                    });
                    mailVerifyWrap.hidden = false;
                }
            } catch (err) {
                if (mailVerifySummary) {
                    mailVerifySummary.hidden = false;
                    mailVerifySummary.className = 'dbp-preflight-card is-error';
                    mailVerifySummary.textContent = err.message || 'DNS verification failed.';
                }
                showToast(err.message || 'DNS verification failed.', true);
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = orig; }
            }
        });
    }

    const chmodPreset = document.getElementById('dbpChmodPreset');
    const chmodModeInp = document.querySelector('#dbpFileChmodForm input[name="mode"]');
    if (chmodPreset && chmodModeInp) {
        chmodPreset.addEventListener('change', () => {
            if (chmodPreset.value !== 'custom') chmodModeInp.value = chmodPreset.value;
        });
    }

    const quotaModal = document.getElementById('dbpEditQuotaModal');
    const quotaForm = document.getElementById('dbpEditQuotaForm');
    const quotaTenantId = document.getElementById('dbpQuotaTenantId');
    const quotaModalSlug = document.getElementById('dbpQuotaModalSlug');
    const quotaPresetSel = document.getElementById('dbpQuotaPresetSel');
    const quotaHardMb = document.getElementById('dbpQuotaHardMb');
    const quotaInodes = document.getElementById('dbpQuotaInodes');
    const quotaErr = document.getElementById('dbpQuotaError');

    function closeQuotaModal() {
        if (quotaModal) quotaModal.hidden = true;
    }

    document.addEventListener('click', (e) => {
        const btn = e.target && e.target.closest ? e.target.closest('[data-dbp-acc-quota-id]') : null;
        if (!btn || !quotaModal) return;
        if (quotaTenantId) quotaTenantId.value = btn.getAttribute('data-dbp-acc-quota-id') || '';
        if (quotaModalSlug) quotaModalSlug.textContent = btn.getAttribute('data-dbp-acc-quota-slug') || '—';
        const mb = btn.getAttribute('data-dbp-acc-quota-mb') || '5120';
        if (quotaHardMb) quotaHardMb.value = mb;
        if (quotaInodes) quotaInodes.value = btn.getAttribute('data-dbp-acc-quota-inodes') || '100000';
        if (quotaPresetSel) {
            const has = Array.prototype.some.call(quotaPresetSel.options, (o) => o.value === mb);
            quotaPresetSel.value = has ? mb : 'custom';
        }
        if (quotaErr) { quotaErr.hidden = true; quotaErr.textContent = ''; }
        quotaModal.hidden = false;
    });

    if (quotaPresetSel && quotaHardMb) {
        quotaPresetSel.addEventListener('change', () => {
            if (quotaPresetSel.value !== 'custom') quotaHardMb.value = quotaPresetSel.value;
        });
    }
    const qClose = document.getElementById('dbpQuotaCloseBtn');
    const qCancel = document.getElementById('dbpQuotaCancelBtn');
    if (qClose) qClose.addEventListener('click', closeQuotaModal);
    if (qCancel) qCancel.addEventListener('click', closeQuotaModal);
    if (quotaModal) quotaModal.addEventListener('click', (e) => { if (e.target === quotaModal) closeQuotaModal(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && quotaModal && !quotaModal.hidden) closeQuotaModal(); });

    if (quotaForm) {
        quotaForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const tid = quotaTenantId ? quotaTenantId.value : '';
            if (!tid) return;
            const btn = document.getElementById('dbpQuotaSaveBtn');
            const orig = btn ? btn.textContent : '';
            if (btn) { btn.disabled = true; btn.textContent = 'Saving Quota…'; }
            if (quotaErr) { quotaErr.hidden = true; quotaErr.textContent = ''; }
            const hardMb = Number(quotaHardMb ? quotaHardMb.value : 5120);
            const hardInodes = Number(quotaInodes ? quotaInodes.value : 100000);
            try {
                await apiFetch('/api/v1/panel/tenants/' + encodeURIComponent(tid) + '/quota', {
                    method: 'PATCH',
                    body: JSON.stringify({ soft_mb: hardMb, hard_mb: hardMb, soft_inodes: hardInodes, hard_inodes: hardInodes }),
                });
                showToast('Account quota updated to ' + hardMb + ' MB.');
                closeQuotaModal();
                window.setTimeout(() => window.location.reload(), 600);
            } catch (err) {
                if (quotaErr) { quotaErr.hidden = false; quotaErr.textContent = err.message || 'Could not update quota.'; }
                showToast(err.message || 'Could not update quota.', true);
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = orig; }
            }
        });
    }
})();
