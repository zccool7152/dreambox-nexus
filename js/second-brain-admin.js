/*!
 * Dreambox Nexus: Second Brain Database Monitor & Manager (zero-dependency, CSP-safe)
 * Security invariant: zero innerHTML / eval / inline handlers; all text via textContent.
 */
(function () {
    'use strict';

    var cfgNode = document.getElementById('nxBrainConfig');
    if (!cfgNode) { return; }

    var cfg = { appBase: '', csrfToken: '', canManage: false, configured: false };
    try {
        cfg = Object.assign(cfg, JSON.parse(cfgNode.textContent || '{}'));
    } catch (e) {
        return;
    }

    var state = {
        docs: [],
        kv: [],
        autoTimer: null,
        docsLoaded: false,
        kvLoaded: false,
        activeTab: 'overview'
    };

    var doc = document;

    function byId(id) {
        return doc.getElementById(id);
    }

    function el(tag, cls, text) {
        var node = doc.createElement(tag);
        if (cls) { node.className = cls; }
        if (text !== undefined && text !== null) { node.textContent = String(text); }
        return node;
    }

    function clear(node) {
        while (node && node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function formatBytes(bytes) {
        var n = Number(bytes || 0);
        if (n < 1024) { return n + ' B'; }
        if (n < 1024 * 1024) { return (n / 1024).toFixed(1) + ' KB'; }
        return (n / (1024 * 1024)).toFixed(2) + ' MB';
    }

    var toastTimer = null;
    function showToast(msg, kind) {
        var toast = byId('sbToast');
        if (!toast) { return; }
        toast.textContent = msg;
        toast.className = 'sb-toast is-visible' + (kind === 'error' ? ' is-error' : (kind === 'success' ? ' is-success' : ''));
        if (toastTimer) { clearTimeout(toastTimer); }
        toastTimer = setTimeout(function () {
            toast.className = 'sb-toast';
        }, 3800);
    }

    function api(method, path, body) {
        var headers = { 'Accept': 'application/json' };
        if (cfg.csrfToken) {
            headers['X-CSRF-Token'] = cfg.csrfToken;
        }
        var opts = { method: method, headers: headers, credentials: 'same-origin' };
        if (body !== undefined && body !== null) {
            headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(body);
        }
        return fetch(cfg.appBase + path, opts).then(function (resp) {
            return resp.json().catch(function () {
                return { message: 'Unexpected non-JSON response (HTTP ' + resp.status + ').', data: {} };
            }).then(function (payload) {
                return { ok: resp.ok, status: resp.status, payload: payload };
            });
        });
    }

    function renderTags(tags) {
        var wrap = el('div', 'sb-tag-list');
        (tags || []).forEach(function (t) {
            wrap.appendChild(el('span', 'sb-tag', t));
        });
        return wrap;
    }

    function setText(id, val) {
        var node = byId(id);
        if (node) { node.textContent = String(val); }
    }

    function refreshOverview() {
        if (!cfg.configured) { return Promise.resolve(); }
        return api('GET', '/api/v1/admin/second-brain/overview').then(function (res) {
            if (!res.ok) {
                showToast(res.payload.message || 'Failed to refresh overview.', 'error');
                return;
            }
            var data = res.payload.data || {};
            var stats = data.stats || null;
            var health = data.health || null;
            var statusBadge = byId('sbStatusBadge');

            if (stats) {
                var counts = stats.counts || {};
                var docsTotal = Number(counts.docs || 0);
                var vecCount = stats.has_sqlite_vec ? Number(counts.vec_docs || 0) : Number(counts.doc_embeddings || 0);
                var pct = docsTotal > 0 ? Math.round((vecCount / docsTotal) * 100) : 100;

                if (statusBadge) {
                    statusBadge.textContent = (stats.search_mode || 'fts5').toUpperCase() + ' ONLINE';
                    statusBadge.className = 'badge badge-active';
                }
                setText('sbStatLatency', (data.stats_latency_ms !== null && data.stats_latency_ms !== undefined ? data.stats_latency_ms + ' ms' : 'N/A'));
                setText('sbStatSqlite', 'SQLite ' + (stats.sqlite_version || '?') + ' (' + (stats.journal_mode || '?').toUpperCase() + ')');
                setText('sbStatDbSize', formatBytes(stats.db_size_bytes));
                setText('sbStatWalSize', formatBytes(stats.wal_size_bytes));
                setText('sbStatEmbed', (stats.embed_provider || 'none') + (stats.has_sqlite_vec ? ' + sqlite-vec' : ''));
                setText('sbStatMode', (stats.search_mode || 'fts5').toUpperCase());

                setText('sbCardDocs', docsTotal);
                setText('sbCardVec', vecCount + ' / ' + docsTotal + ' (' + pct + '%)');
                setText('sbCardState', Number(counts.kv_state || 0));
                setText('sbCardOAuth', Number(counts.oauth_clients || 0) + ' / ' + Number(counts.oauth_access_tokens || 0));

                setText('sbDetailLatestDoc', stats.latest_doc_updated_at || '—');
                setText('sbDetailLatestState', stats.latest_state_updated_at || '—');
                setText('sbDetailShmSize', formatBytes(stats.shm_size_bytes));
                setText('sbDetailVecDim', stats.vec_dim ? String(stats.vec_dim) + ' dims' : '—');
                setText('sbDetailRefreshTokens', String(counts.oauth_refresh_tokens || 0));
                setText('sbDetailPendingAuth', String(counts.oauth_pending || 0));
                setText('sbDetailHealth', health && health.ok ? 'OK (' + health.latency_ms + ' ms)' : 'Degraded');
                setText('sbDetailServerTime', stats.server_time_utc || '—');
            } else {
                if (statusBadge) {
                    statusBadge.textContent = 'UNREACHABLE';
                    statusBadge.className = 'badge badge-suspended';
                }
                showToast(data.error || 'Second Brain service unreachable.', 'error');
            }

            renderAuditTable(data.recent_audit || []);
        }).catch(function () {
            showToast('Network error refreshing Second Brain overview.', 'error');
        });
    }

    function renderAuditTable(entries) {
        var tbody = byId('sbAuditBody');
        if (!tbody) { return; }
        clear(tbody);
        if (!entries.length) {
            var tr = el('tr');
            var td = el('td', 'sb-empty', 'No Second Brain admin mutations logged yet.');
            td.colSpan = 4;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }
        entries.forEach(function (entry) {
            var tr = el('tr');
            tr.appendChild(el('td', 'sb-mono', entry.created_at || ''));
            tr.appendChild(el('td', '', entry.action || ''));
            tr.appendChild(el('td', 'sb-mono', entry.resource_id || '—'));
            tr.appendChild(el('td', 'sb-mono', entry.user_id || '—'));
            tbody.appendChild(tr);
        });
    }

    function loadDocs() {
        if (!cfg.configured) { return; }
        var q = (byId('sbDocFilter') && byId('sbDocFilter').value || '').trim();
        var tbody = byId('sbDocsBody');
        if (tbody) {
            clear(tbody);
            var loadingTr = el('tr');
            var loadingTd = el('td', 'sb-empty', 'Loading documents...');
            loadingTd.colSpan = 6;
            loadingTr.appendChild(loadingTd);
            tbody.appendChild(loadingTr);
        }
        var qs = '?limit=200' + (q ? '&q=' + encodeURIComponent(q) : '');
        api('GET', '/api/v1/admin/second-brain/docs' + qs).then(function (res) {
            if (!res.ok) {
                showToast(res.payload.message || 'Failed to load documents.', 'error');
                return;
            }
            state.docs = (res.payload.data && res.payload.data.items) || [];
            state.docsLoaded = true;
            setText('sbDocsCountLabel', state.docs.length + ' docs');
            renderDocsTable(state.docs);
        });
    }

    function renderDocsTable(items) {
        var tbody = byId('sbDocsBody');
        if (!tbody) { return; }
        clear(tbody);
        if (!items.length) {
            var emptyTr = el('tr');
            var emptyTd = el('td', 'sb-empty', 'No matching documents found.');
            emptyTd.colSpan = 6;
            emptyTr.appendChild(emptyTd);
            tbody.appendChild(emptyTr);
            return;
        }
        items.forEach(function (item) {
            var tr = el('tr');
            tr.appendChild(el('td', 'sb-mono', '#' + item.id));

            var titleTd = el('td');
            titleTd.appendChild(el('strong', '', item.title || ''));
            if (item.snippet) {
                titleTd.appendChild(el('div', 'sb-snippet', item.snippet));
            }
            tr.appendChild(titleTd);

            var tagsTd = el('td');
            tagsTd.appendChild(renderTags(item.tags || []));
            tr.appendChild(tagsTd);

            var vecTd = el('td');
            vecTd.appendChild(el('span', 'sb-badge ' + (item.has_embedding ? 'sb-badge-vec' : 'sb-badge-fts'), item.has_embedding ? 'VEC' : 'FTS'));
            tr.appendChild(vecTd);

            tr.appendChild(el('td', 'sb-mono', formatBytes(item.body_length)));

            var actTd = el('td');
            var actWrap = el('div', 'sb-row-actions');
            var viewBtn = el('button', 'btn btn-secondary btn-sm', cfg.canManage ? 'Edit' : 'View');
            viewBtn.type = 'button';
            viewBtn.addEventListener('click', function () {
                openDocModal(item.id);
            });
            actWrap.appendChild(viewBtn);

            if (cfg.canManage) {
                var delBtn = el('button', 'btn btn-secondary btn-sm', 'Delete');
                delBtn.type = 'button';
                delBtn.addEventListener('click', function () {
                    deleteDoc(item.id, item.title);
                });
                actWrap.appendChild(delBtn);
            }
            actTd.appendChild(actWrap);
            tr.appendChild(actTd);

            tbody.appendChild(tr);
        });
    }

    function openDocModal(docId) {
        var modal = byId('sbDocModal');
        var titleInput = byId('sbDocTitle');
        var bodyInput = byId('sbDocBody');
        var tagsInput = byId('sbDocTags');
        var overwriteChk = byId('sbDocOverwrite');
        var heading = byId('sbDocModalHeading');
        var meta = byId('sbDocMeta');
        var saveBtn = byId('sbDocSaveBtn');
        if (!modal) { return; }

        if (docId === null) {
            heading.textContent = 'New Second Brain Document';
            meta.textContent = 'Inserts into SQLite docs + FTS5 + vector index.';
            titleInput.value = '';
            titleInput.readOnly = false;
            bodyInput.value = '';
            bodyInput.readOnly = false;
            tagsInput.value = '';
            tagsInput.readOnly = false;
            overwriteChk.checked = false;
            if (saveBtn) { saveBtn.classList.toggle('sb-hidden', !cfg.canManage); }
            modal.classList.add('is-open');
            titleInput.focus();
            return;
        }

        heading.textContent = 'Loading Document #' + docId + '...';
        meta.textContent = '';
        modal.classList.add('is-open');

        api('GET', '/api/v1/admin/second-brain/docs/' + docId).then(function (res) {
            if (!res.ok) {
                showToast(res.payload.message || 'Failed to load document.', 'error');
                modal.classList.remove('is-open');
                return;
            }
            var d = res.payload.data || {};
            heading.textContent = (cfg.canManage ? 'Edit' : 'View') + ' Document #' + d.id;
            meta.textContent = 'Updated: ' + (d.updated_at || '—') + ' | Size: ' + formatBytes(d.body_length) + ' | Vector: ' + (d.has_embedding ? 'Indexed' : 'FTS5 only');
            titleInput.value = d.title || '';
            titleInput.readOnly = !cfg.canManage;
            bodyInput.value = d.body || '';
            bodyInput.readOnly = !cfg.canManage;
            tagsInput.value = (d.tags || []).join(', ');
            tagsInput.readOnly = !cfg.canManage;
            overwriteChk.checked = true;
            if (saveBtn) { saveBtn.classList.toggle('sb-hidden', !cfg.canManage); }
        });
    }

    function saveDocForm(evt) {
        evt.preventDefault();
        if (!cfg.canManage) { return; }
        var title = (byId('sbDocTitle').value || '').trim();
        var body = byId('sbDocBody').value || '';
        var tags = (byId('sbDocTags').value || '').split(',').map(function (t) { return t.trim(); }).filter(Boolean);
        var overwrite = byId('sbDocOverwrite').checked;
        if (!title || !body.trim()) {
            showToast('Title and body are required.', 'error');
            return;
        }
        api('POST', '/api/v1/admin/second-brain/docs', {
            title: title,
            body: body,
            tags: tags,
            overwrite: overwrite
        }).then(function (res) {
            if (!res.ok) {
                showToast(res.payload.message || 'Failed to save document.', 'error');
                return;
            }
            byId('sbDocModal').classList.remove('is-open');
            showToast('Document saved and indexed.', 'success');
            loadDocs();
            refreshOverview();
        });
    }

    function deleteDoc(docId, title) {
        if (!cfg.canManage) { return; }
        if (!window.confirm('Delete document #' + docId + ' ("' + title + '") from Second Brain? This cannot be undone.')) {
            return;
        }
        api('DELETE', '/api/v1/admin/second-brain/docs/' + docId).then(function (res) {
            if (!res.ok) {
                showToast(res.payload.message || 'Failed to delete document.', 'error');
                return;
            }
            showToast('Document #' + docId + ' deleted.', 'success');
            loadDocs();
            refreshOverview();
        });
    }

    function loadState() {
        if (!cfg.configured) { return; }
        var prefix = (byId('sbStateFilter') && byId('sbStateFilter').value || '').trim();
        var tbody = byId('sbStateBody');
        if (tbody) {
            clear(tbody);
            var loadingTr = el('tr');
            var loadingTd = el('td', 'sb-empty', 'Loading KV state...');
            loadingTd.colSpan = 5;
            loadingTr.appendChild(loadingTd);
            tbody.appendChild(loadingTr);
        }
        var qs = '?limit=500' + (prefix ? '&prefix=' + encodeURIComponent(prefix) : '');
        api('GET', '/api/v1/admin/second-brain/state' + qs).then(function (res) {
            if (!res.ok) {
                showToast(res.payload.message || 'Failed to load state entries.', 'error');
                return;
            }
            state.kv = (res.payload.data && res.payload.data.items) || [];
            state.kvLoaded = true;
            setText('sbStateCountLabel', state.kv.length + ' keys');
            renderStateTable(state.kv);
        });
    }

    function renderStateTable(items) {
        var tbody = byId('sbStateBody');
        if (!tbody) { return; }
        clear(tbody);
        if (!items.length) {
            var emptyTr = el('tr');
            var emptyTd = el('td', 'sb-empty', 'No matching KV state keys found.');
            emptyTd.colSpan = 5;
            emptyTr.appendChild(emptyTd);
            tbody.appendChild(emptyTr);
            return;
        }
        items.forEach(function (item) {
            var tr = el('tr');
            tr.appendChild(el('td', 'sb-mono', item.key || ''));

            var valPreview = (item.value || '').replace(/\s+/g, ' ').trim();
            if (valPreview.length > 140) { valPreview = valPreview.slice(0, 137) + '...'; }
            var valTd = el('td');
            valTd.appendChild(el('div', 'sb-snippet', valPreview));
            tr.appendChild(valTd);

            var tagsTd = el('td');
            tagsTd.appendChild(renderTags(item.tags || []));
            tr.appendChild(tagsTd);

            tr.appendChild(el('td', 'sb-mono', formatBytes(item.value_length)));

            var actTd = el('td');
            var actWrap = el('div', 'sb-row-actions');
            var editBtn = el('button', 'btn btn-secondary btn-sm', cfg.canManage ? 'Edit' : 'View');
            editBtn.type = 'button';
            editBtn.addEventListener('click', function () {
                openStateModal(item);
            });
            actWrap.appendChild(editBtn);

            if (cfg.canManage) {
                var delBtn = el('button', 'btn btn-secondary btn-sm', 'Delete');
                delBtn.type = 'button';
                delBtn.addEventListener('click', function () {
                    deleteStateKey(item.key);
                });
                actWrap.appendChild(delBtn);
            }
            actTd.appendChild(actWrap);
            tr.appendChild(actTd);

            tbody.appendChild(tr);
        });
    }

    function openStateModal(item) {
        var modal = byId('sbStateModal');
        var keyInput = byId('sbStateKey');
        var valInput = byId('sbStateValue');
        var tagsInput = byId('sbStateTags');
        var heading = byId('sbStateModalHeading');
        var meta = byId('sbStateMeta');
        var saveBtn = byId('sbStateSaveBtn');
        if (!modal) { return; }

        if (!item) {
            heading.textContent = 'New KV State Key';
            meta.textContent = 'Upserts exact key-value state in SQLite kv_state.';
            keyInput.value = '';
            keyInput.readOnly = false;
            valInput.value = '';
            valInput.readOnly = false;
            tagsInput.value = '';
            tagsInput.readOnly = false;
            if (saveBtn) { saveBtn.classList.toggle('sb-hidden', !cfg.canManage); }
            modal.classList.add('is-open');
            keyInput.focus();
            return;
        }

        heading.textContent = (cfg.canManage ? 'Edit' : 'View') + ' State Key';
        meta.textContent = 'Updated: ' + (item.updated_at || '—') + ' | Size: ' + formatBytes(item.value_length);
        keyInput.value = item.key || '';
        keyInput.readOnly = true;
        valInput.value = item.value || '';
        valInput.readOnly = !cfg.canManage;
        tagsInput.value = (item.tags || []).join(', ');
        tagsInput.readOnly = !cfg.canManage;
        if (saveBtn) { saveBtn.classList.toggle('sb-hidden', !cfg.canManage); }
        modal.classList.add('is-open');
    }

    function saveStateForm(evt) {
        evt.preventDefault();
        if (!cfg.canManage) { return; }
        var key = (byId('sbStateKey').value || '').trim();
        var value = byId('sbStateValue').value || '';
        var tags = (byId('sbStateTags').value || '').split(',').map(function (t) { return t.trim(); }).filter(Boolean);
        if (!key) {
            showToast('State key is required.', 'error');
            return;
        }
        api('POST', '/api/v1/admin/second-brain/state', {
            key: key,
            value: value,
            tags: tags
        }).then(function (res) {
            if (!res.ok) {
                showToast(res.payload.message || 'Failed to save state key.', 'error');
                return;
            }
            byId('sbStateModal').classList.remove('is-open');
            showToast('State key saved.', 'success');
            loadState();
            refreshOverview();
        });
    }

    function deleteStateKey(key) {
        if (!cfg.canManage) { return; }
        if (!window.confirm('Delete KV state key "' + key + '" from Second Brain? This cannot be undone.')) {
            return;
        }
        api('DELETE', '/api/v1/admin/second-brain/state?key=' + encodeURIComponent(key)).then(function (res) {
            if (!res.ok) {
                showToast(res.payload.message || 'Failed to delete state key.', 'error');
                return;
            }
            showToast('State key deleted.', 'success');
            loadState();
            refreshOverview();
        });
    }

    function runSearch(evt) {
        evt.preventDefault();
        var q = (byId('sbSearchQuery').value || '').trim();
        var limit = Number(byId('sbSearchLimit').value || 8);
        var out = byId('sbSearchResults');
        var meta = byId('sbSearchMeta');
        if (!q) {
            showToast('Enter a search query.', 'error');
            return;
        }
        clear(out);
        clear(meta);
        out.appendChild(el('div', 'sb-empty', 'Searching Second Brain...'));

        api('POST', '/api/v1/admin/second-brain/search', { query: q, limit: limit }).then(function (res) {
            clear(out);
            clear(meta);
            if (!res.ok) {
                out.appendChild(el('div', 'sb-empty', res.payload.message || 'Search failed.'));
                return;
            }
            var data = res.payload.data || {};
            var mode = (data.mode || 'fts5').toUpperCase();
            meta.appendChild(el('span', 'sb-badge ' + (mode === 'HYBRID' ? 'sb-badge-hybrid' : 'sb-badge-fts'), mode));
            meta.appendChild(el('span', 'small text-muted', ' ' + (data.count || 0) + ' results • server ' + (data.latency_ms || 0) + ' ms • roundtrip ' + (data.roundtrip_ms || 0) + ' ms'));

            var results = data.results || [];
            if (!results.length) {
                out.appendChild(el('div', 'sb-empty', 'No matching documents found.'));
                return;
            }
            results.forEach(function (item) {
                var card = el('div', 'sb-search-card');
                var head = el('div', 'sb-search-card-head');
                head.appendChild(el('strong', '', '#' + item.id + ' — ' + (item.title || '')));
                var inspectBtn = el('button', 'btn btn-secondary btn-sm', 'Inspect Full Doc');
                inspectBtn.type = 'button';
                inspectBtn.addEventListener('click', function () {
                    openDocModal(item.id);
                });
                head.appendChild(inspectBtn);
                card.appendChild(head);
                card.appendChild(el('div', 'sb-snippet', item.snippet || ''));
                var foot = el('div', 'sb-tag-list');
                foot.style.marginTop = '0.5rem';
                (item.tags || []).forEach(function (t) {
                    foot.appendChild(el('span', 'sb-tag', t));
                });
                card.appendChild(foot);
                out.appendChild(card);
            });
        });
    }

    function switchTab(tabName) {
        state.activeTab = tabName;
        doc.querySelectorAll('.sb-tab').forEach(function (btn) {
            btn.classList.toggle('is-active', btn.getAttribute('data-sb-tab') === tabName);
        });
        doc.querySelectorAll('.sb-panel').forEach(function (panel) {
            panel.classList.toggle('is-active', panel.id === 'sbPanel-' + tabName);
        });
        if (tabName === 'docs' && !state.docsLoaded) { loadDocs(); }
        if (tabName === 'state' && !state.kvLoaded) { loadState(); }
    }

    doc.querySelectorAll('.sb-tab').forEach(function (btn) {
        btn.addEventListener('click', function () {
            switchTab(btn.getAttribute('data-sb-tab'));
        });
    });

    var initSbTab = new URLSearchParams(window.location.search).get('tab');
    if (initSbTab && doc.querySelector('.sb-tab[data-sb-tab="' + initSbTab.replace(/[^a-z0-9_-]/gi, '') + '"]')) {
        switchTab(initSbTab);
    }

    var refreshBtn = byId('sbRefreshBtn');
    if (refreshBtn) {
        refreshBtn.addEventListener('click', function () {
            refreshOverview();
            if (state.activeTab === 'docs') { loadDocs(); }
            if (state.activeTab === 'state') { loadState(); }
        });
    }

    var autoToggle = byId('sbAutoRefresh');
    if (autoToggle) {
        autoToggle.addEventListener('change', function () {
            if (state.autoTimer) {
                clearInterval(state.autoTimer);
                state.autoTimer = null;
            }
            if (autoToggle.checked && cfg.configured) {
                state.autoTimer = setInterval(refreshOverview, 30000);
            }
        });
    }

    var docFilterBtn = byId('sbDocSearchBtn');
    if (docFilterBtn) { docFilterBtn.addEventListener('click', loadDocs); }
    var docFilterInput = byId('sbDocFilter');
    if (docFilterInput) {
        docFilterInput.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') { e.preventDefault(); loadDocs(); }
        });
    }
    var newDocBtn = byId('sbNewDocBtn');
    if (newDocBtn) { newDocBtn.addEventListener('click', function () { openDocModal(null); }); }
    var docForm = byId('sbDocForm');
    if (docForm) { docForm.addEventListener('submit', saveDocForm); }

    var stateFilterBtn = byId('sbStateSearchBtn');
    if (stateFilterBtn) { stateFilterBtn.addEventListener('click', loadState); }
    var stateFilterInput = byId('sbStateFilter');
    if (stateFilterInput) {
        stateFilterInput.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') { e.preventDefault(); loadState(); }
        });
    }
    var newStateBtn = byId('sbNewStateBtn');
    if (newStateBtn) { newStateBtn.addEventListener('click', function () { openStateModal(null); }); }
    var stateForm = byId('sbStateForm');
    if (stateForm) { stateForm.addEventListener('submit', saveStateForm); }

    var searchForm = byId('sbSearchForm');
    if (searchForm) { searchForm.addEventListener('submit', runSearch); }

    doc.querySelectorAll('[data-sb-close]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var target = byId(btn.getAttribute('data-sb-close'));
            if (target) { target.classList.remove('is-open'); }
        });
    });

    doc.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            doc.querySelectorAll('.sb-modal-backdrop.is-open').forEach(function (m) {
                m.classList.remove('is-open');
            });
        }
    });
})();
