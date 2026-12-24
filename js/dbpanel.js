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
})();
