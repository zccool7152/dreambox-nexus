/* Dreambox Nexus PM (Sprint 3) — AI Agents, Scoped Tokens & Leases Console */
(function () {
    'use strict';

    var root = document.getElementById('pmAgentsRoot');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrfToken = root.getAttribute('data-csrf') || '';
    var apiBase = appBase + '/api/v1/pm';

    var banner = document.getElementById('pmAgentsBanner');
    var revealBox = document.getElementById('pmTokenReveal');
    var plaintextEl = document.getElementById('pmTokenPlaintext');
    var copyBtn = document.getElementById('pmCopyTokenBtn');
    var dismissTokenBtn = document.getElementById('pmDismissTokenBtn');
    var tokensTbody = document.getElementById('pmTokensTbody');
    var tokenCountEl = document.getElementById('pmTokenCount');

    var agentModal = document.getElementById('pmRegisterAgentModal');
    var openAgentBtn = document.getElementById('pmOpenAgentModalBtn');
    var agentForm = document.getElementById('pmRegisterAgentForm');
    var agentError = document.getElementById('pmRegAgentError');
    var agentNameInput = document.getElementById('pmAgentName');
    var agentSlugInput = document.getElementById('pmAgentSlug');

    var tokenModal = document.getElementById('pmMintTokenModal');
    var openTokenBtn = document.getElementById('pmOpenTokenModalBtn');
    var tokenForm = document.getElementById('pmMintTokenForm');
    var tokenError = document.getElementById('pmMintTokenError');
    var tokenAgentSelect = document.getElementById('pmTokenAgent');

    var slugManuallyEdited = false;

    function showBanner(msg, type) {
        if (!banner) return;
        banner.textContent = msg;
        banner.className = 'pm-alert ' + (type === 'error' ? 'pm-alert-error' : 'pm-alert-success');
        banner.hidden = false;
    }

    function showBoxError(el, msg) {
        if (!el) return;
        el.textContent = msg;
        el.hidden = !msg;
    }

    function setBusy(btn, busy, busyLabel) {
        if (!btn) return;
        if (busy) {
            btn.setAttribute('data-orig-label', btn.textContent || '');
            btn.textContent = busyLabel || 'Working...';
            btn.disabled = true;
        } else {
            var orig = btn.getAttribute('data-orig-label');
            if (orig !== null) btn.textContent = orig;
            btn.disabled = false;
        }
    }

    function copyText(text) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            return navigator.clipboard.writeText(text).catch(function () {
                return fallbackCopy(text);
            });
        }
        return fallbackCopy(text);
    }

    function fallbackCopy(text) {
        return new Promise(function (resolve, reject) {
            var ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            try {
                var ok = document.execCommand('copy');
                document.body.removeChild(ta);
                if (ok) resolve();
                else reject(new Error('Clipboard copy failed. Please copy manually.'));
            } catch (err) {
                document.body.removeChild(ta);
                reject(err);
            }
        });
    }

    function apiFetch(path, options) {
        var opts = Object.assign({ credentials: 'same-origin' }, options || {});
        var headers = Object.assign({ 'Accept': 'application/json' }, opts.headers || {});
        if (opts.method && opts.method !== 'GET') {
            headers['Content-Type'] = 'application/json';
            if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
        }
        opts.headers = headers;

        return fetch(apiBase + path, opts).then(function (res) {
            return res.json().catch(function () { return {}; }).then(function (json) {
                if (!res.ok) {
                    var msg = (json && json.message) ? json.message : ('Request failed (' + res.status + ')');
                    throw new Error(msg);
                }
                return json;
            });
        });
    }

    function closeAllModals() {
        if (agentModal) agentModal.hidden = true;
        if (tokenModal) tokenModal.hidden = true;
    }

    function appendTokenRow(tk) {
        if (!tokensTbody || !tk) return;
        var emptyRow = document.getElementById('pmTokensEmptyRow');
        if (emptyRow && emptyRow.parentNode) {
            emptyRow.parentNode.removeChild(emptyRow);
        }
        var tr = document.createElement('tr');

        var tdPrefix = document.createElement('td');
        var code = document.createElement('code');
        code.textContent = (tk.token_prefix || 'nxpm_') + '\u2026';
        tdPrefix.appendChild(code);

        var tdName = document.createElement('td');
        tdName.textContent = String(tk.name || '');

        var tdAgent = document.createElement('td');
        tdAgent.textContent = String(tk.agent_id || '');

        var tdScopes = document.createElement('td');
        tdScopes.textContent = Array.isArray(tk.scopes) ? tk.scopes.join(', ') : '';

        var tdLast = document.createElement('td');
        tdLast.textContent = tk.last_used_at ? String(tk.last_used_at) : 'Never';

        var tdState = document.createElement('td');
        var pill = document.createElement('span');
        pill.className = 'pm-pill pm-pill-active';
        pill.textContent = 'active';
        tdState.appendChild(pill);

        var tdAction = document.createElement('td');
        var revBtn = document.createElement('button');
        revBtn.type = 'button';
        revBtn.className = 'pm-btn pm-btn-danger';
        revBtn.setAttribute('data-pm-revoke-token', String(tk.id || ''));
        revBtn.textContent = 'Revoke';
        tdAction.appendChild(revBtn);

        tr.appendChild(tdPrefix);
        tr.appendChild(tdName);
        tr.appendChild(tdAgent);
        tr.appendChild(tdScopes);
        tr.appendChild(tdLast);
        tr.appendChild(tdState);
        tr.appendChild(tdAction);

        if (tokensTbody.firstChild) {
            tokensTbody.insertBefore(tr, tokensTbody.firstChild);
        } else {
            tokensTbody.appendChild(tr);
        }

        if (tokenCountEl) {
            var cur = parseInt(tokenCountEl.textContent || '0', 10) || 0;
            tokenCountEl.textContent = String(cur + 1);
        }
    }

    if (agentNameInput && agentSlugInput) {
        agentSlugInput.addEventListener('input', function () {
            slugManuallyEdited = agentSlugInput.value.trim() !== '';
        });
        agentNameInput.addEventListener('input', function () {
            if (slugManuallyEdited) return;
            var suggested = agentNameInput.value
                .toLowerCase()
                .replace(/[^a-z0-9_-]+/g, '-')
                .replace(/^-+|-+$/g, '')
                .slice(0, 64);
            agentSlugInput.value = suggested;
        });
    }

    if (openAgentBtn && agentModal) {
        openAgentBtn.addEventListener('click', function () {
            showBoxError(agentError, '');
            slugManuallyEdited = false;
            if (agentForm) agentForm.reset();
            agentModal.hidden = false;
            if (agentNameInput) agentNameInput.focus();
        });
    }

    if (openTokenBtn && tokenModal) {
        openTokenBtn.addEventListener('click', function () {
            showBoxError(tokenError, '');
            if (tokenForm) tokenForm.reset();
            if (tokenAgentSelect && tokenAgentSelect.disabled) {
                showBoxError(tokenError, 'Register at least one AI agent identity before minting a scoped token.');
            }
            tokenModal.hidden = false;
            if (tokenAgentSelect && !tokenAgentSelect.disabled) tokenAgentSelect.focus();
        });
    }

    document.querySelectorAll('[data-pm-close-agent-modal]').forEach(function (btn) {
        btn.addEventListener('click', closeAllModals);
    });

    [agentModal, tokenModal].forEach(function (backdrop) {
        if (!backdrop) return;
        backdrop.addEventListener('click', function (e) {
            if (e.target === backdrop) closeAllModals();
        });
    });

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') closeAllModals();
    });

    if (copyBtn && plaintextEl) {
        copyBtn.addEventListener('click', function () {
            var val = (plaintextEl.textContent || '').trim();
            if (!val) return;
            copyText(val).then(function () {
                var orig = copyBtn.textContent;
                copyBtn.textContent = 'Copied!';
                showBanner('Bearer token copied to clipboard.', 'success');
                setTimeout(function () { copyBtn.textContent = orig; }, 2000);
            }).catch(function (err) {
                showBanner(err.message || 'Unable to copy token.', 'error');
            });
        });
    }

    if (dismissTokenBtn && revealBox) {
        dismissTokenBtn.addEventListener('click', function () {
            if (plaintextEl) plaintextEl.textContent = '';
            revealBox.hidden = true;
        });
    }

    if (agentForm) {
        agentForm.addEventListener('submit', function (e) {
            e.preventDefault();
            showBoxError(agentError, '');
            var submitBtn = agentForm.querySelector('button[type="submit"]');
            var fd = new FormData(agentForm);
            var name = String(fd.get('name') || '').trim();
            var slug = String(fd.get('slug') || '').trim().toLowerCase();
            if (name.length < 2 || slug.length < 2) {
                showBoxError(agentError, 'Name and slug must each be at least 2 characters.');
                return;
            }
            var caps = String(fd.get('capabilities') || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);
            setBusy(submitBtn, true, 'Registering...');
            apiFetch('/agents', {
                method: 'POST',
                body: JSON.stringify({
                    name: name,
                    slug: slug,
                    model_hint: String(fd.get('model_hint') || '').trim(),
                    capabilities: caps
                })
            }).then(function () {
                agentModal.hidden = true;
                window.location.reload();
            }).catch(function (err) {
                showBoxError(agentError, err.message);
                setBusy(submitBtn, false);
            });
        });
    }

    if (tokenForm) {
        tokenForm.addEventListener('submit', function (e) {
            e.preventDefault();
            showBoxError(tokenError, '');
            var submitBtn = tokenForm.querySelector('button[type="submit"]');
            var fd = new FormData(tokenForm);
            var agentId = String(fd.get('agent_id') || '').trim();
            var name = String(fd.get('name') || '').trim();
            var scopes = fd.getAll('scopes').map(String);
            if (!agentId) {
                showBoxError(tokenError, 'Please select a target AI agent.');
                return;
            }
            if (!name) {
                showBoxError(tokenError, 'Please enter a token label.');
                return;
            }
            if (scopes.length === 0) {
                showBoxError(tokenError, 'Select at least one least-privilege scope.');
                return;
            }
            var pid = String(fd.get('project_id') || '').trim();
            setBusy(submitBtn, true, 'Minting...');
            apiFetch('/tokens', {
                method: 'POST',
                body: JSON.stringify({
                    agent_id: agentId,
                    name: name,
                    scopes: scopes,
                    project_ids: pid ? [pid] : [],
                    expires_in_days: parseInt(String(fd.get('expires_in_days') || '30'), 10) || 30
                })
            }).then(function (res) {
                tokenModal.hidden = true;
                setBusy(submitBtn, false);
                if (res && res.data && res.data.token) {
                    appendTokenRow(res.data.token);
                }
                if (revealBox && plaintextEl && res && res.data && res.data.plaintext_token) {
                    plaintextEl.textContent = res.data.plaintext_token;
                    revealBox.hidden = false;
                }
                showBanner('Scoped Bearer token minted. Copy it now before leaving this page.', 'success');
            }).catch(function (err) {
                showBoxError(tokenError, err.message);
                setBusy(submitBtn, false);
            });
        });
    }

    // Event delegation so newly minted token rows can also be revoked immediately
    root.addEventListener('click', function (e) {
        var revokeBtn = e.target.closest('button[data-pm-revoke-token]');
        if (revokeBtn) {
            var tid = revokeBtn.getAttribute('data-pm-revoke-token');
            if (!tid || !window.confirm('Revoke this AI agent Bearer token immediately?')) return;
            setBusy(revokeBtn, true, 'Revoking...');
            apiFetch('/tokens/' + encodeURIComponent(tid), { method: 'DELETE' })
                .then(function () { window.location.reload(); })
                .catch(function (err) {
                    showBanner(err.message, 'error');
                    setBusy(revokeBtn, false);
                });
            return;
        }

        var releaseBtn = e.target.closest('button[data-pm-release-lease]');
        if (releaseBtn) {
            var taskId = releaseBtn.getAttribute('data-pm-release-lease');
            if (!taskId || !window.confirm('Force-release this active task lease?')) return;
            setBusy(releaseBtn, true, 'Releasing...');
            apiFetch('/tasks/' + encodeURIComponent(taskId) + '/release', { method: 'POST', body: '{}' })
                .then(function () { window.location.reload(); })
                .catch(function (err) {
                    showBanner(err.message, 'error');
                    setBusy(releaseBtn, false);
                });
        }
    });
})();
