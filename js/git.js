/*!
 * Dreambox Nexus — Git Workspace Controller (zero-dependency, strict CSP-safe)
 *
 * Security invariants:
 * - Strict DOM APIs only (document.createElement + textContent; no unsafe HTML sinks or dynamic code execution).
 * - All mutating API calls include X-CSRF-Token and respect data-app-base.
 */
(function () {
    'use strict';

    var doc = document;
    var root = doc.getElementById('gitWorkspaceRoot');
    if (!root) {
        return;
    }

    var appBase = (root.getAttribute('data-app-base') || '').replace(/\/+$/, '');
    var csrfToken = root.getAttribute('data-csrf') || '';

    var state = {
        connections: [],
        repositories: [],
        activeTab: 'repos',
        activeSubTab: 'code',
        selectedRepo: null,
        refs: { default_branch: 'main', branches: [], tags: [] },
        selectedRef: '',
        treePath: '',
        treeEntries: [],
        selectedBlobPath: '',
        currentBlobText: '',
        commits: [],
        selectedCommitSha: '',
        discover: {
            connectionId: '',
            q: '',
            page: 1,
            perPage: 20,
            hasMore: false,
            items: []
        }
    };

    /* ── DOM Helpers (100% safe, no HTML parsing) ──────────────────────────── */
    function el(tag, cls, text) {
        var node = doc.createElement(tag);
        if (cls) {
            node.className = cls;
        }
        if (text !== undefined && text !== null) {
            node.textContent = String(text);
        }
        return node;
    }

    function clearNode(node) {
        if (!node) {
            return;
        }
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function formatBytes(bytes) {
        if (bytes === null || bytes === undefined || isNaN(Number(bytes))) {
            return '';
        }
        var n = Number(bytes);
        if (n < 1024) {
            return n + ' B';
        }
        if (n < 1024 * 1024) {
            return (n / 1024).toFixed(1) + ' KB';
        }
        return (n / (1024 * 1024)).toFixed(2) + ' MB';
    }

    function shortDate(iso) {
        if (!iso || typeof iso !== 'string') {
            return '';
        }
        return iso.replace('T', ' ').replace(/Z$/, '').slice(0, 16);
    }

    function shortSha(sha) {
        if (!sha || typeof sha !== 'string') {
            return '';
        }
        return sha.slice(0, 8);
    }

    function statusPillClass(status) {
        var s = String(status || '').toLowerCase();
        if (s === 'synced' || s === 'connected') {
            return 'nx-git-pill nx-git-pill-ok';
        }
        if (s === 'syncing' || s === 'pending' || s === 'unverified') {
            return 'nx-git-pill nx-git-pill-warn';
        }
        if (s === 'error') {
            return 'nx-git-pill nx-git-pill-err';
        }
        return 'nx-git-pill';
    }

    function makeStatusPill(label, statusKey) {
        var pill = el('span', statusPillClass(statusKey || label));
        pill.appendChild(el('span', 'nx-git-pill-dot'));
        pill.appendChild(doc.createTextNode(String(label || 'unknown')));
        return pill;
    }

    /* ── Feedback: Toast, Banner & Confirm ─────────────────────────────────── */
    var toastTimer = 0;
    var toastNode = doc.getElementById('gitToast');
    var bannerNode = doc.getElementById('gitGlobalBanner');

    function showToast(message, tone) {
        if (!toastNode) {
            return;
        }
        toastNode.className = 'nx-git-toast' + (tone === 'error' ? ' is-error' : (tone === 'success' ? ' is-success' : ''));
        toastNode.textContent = String(message || '');
        toastNode.hidden = false;
        window.clearTimeout(toastTimer);
        toastTimer = window.setTimeout(function () {
            toastNode.hidden = true;
        }, 3600);
    }

    function showBanner(message, tone) {
        if (!bannerNode) {
            return;
        }
        if (!message) {
            bannerNode.hidden = true;
            bannerNode.textContent = '';
            return;
        }
        bannerNode.className = 'nx-git-banner' + (tone === 'error' ? ' is-error' : (tone === 'success' ? ' is-success' : ''));
        bannerNode.textContent = String(message);
        bannerNode.hidden = false;
    }

    function confirmAction(opts) {
        if (window.NexusCommand && typeof window.NexusCommand.confirm === 'function') {
            return window.NexusCommand.confirm(opts);
        }
        return Promise.resolve(window.confirm((opts && opts.message) || 'Are you sure?'));
    }

    /* ── API Fetch Helper ──────────────────────────────────────────────────── */
    function apiRequest(path, options) {
        var opts = options || {};
        var method = (opts.method || 'GET').toUpperCase();
        var headers = {
            'Accept': 'application/json'
        };
        if (method !== 'GET' && method !== 'HEAD') {
            headers['X-CSRF-Token'] = csrfToken;
            if (opts.body !== undefined) {
                headers['Content-Type'] = 'application/json';
            }
        }
        var fetchOpts = {
            method: method,
            credentials: 'same-origin',
            headers: headers
        };
        if (opts.body !== undefined) {
            fetchOpts.body = JSON.stringify(opts.body);
        }

        return window.fetch(appBase + path, fetchOpts).then(function (res) {
            return res.json().catch(function () {
                return { message: 'Unexpected non-JSON response (HTTP ' + res.status + ')' };
            }).then(function (json) {
                if (!res.ok) {
                    var errMsg = (json && json.message) ? String(json.message) : ('Request failed with HTTP ' + res.status);
                    var err = new Error(errMsg);
                    err.status = res.status;
                    err.payload = json;
                    throw err;
                }
                return json;
            });
        });
    }

    /* ── Tabs & Modals ─────────────────────────────────────────────────────── */
    var tabButtons = {
        repos: doc.getElementById('gitTabBtnRepos'),
        connections: doc.getElementById('gitTabBtnConns'),
        inspector: doc.getElementById('gitTabBtnInspector')
    };
    var tabPanels = {
        repos: doc.getElementById('gitPanelRepos'),
        connections: doc.getElementById('gitPanelConns'),
        inspector: doc.getElementById('gitPanelInspector')
    };
    var repoFiltersWrap = doc.getElementById('gitRepoFilters');

    function switchTab(tabName) {
        state.activeTab = tabName;
        Object.keys(tabButtons).forEach(function (k) {
            var btn = tabButtons[k];
            var panel = tabPanels[k];
            var active = k === tabName;
            if (btn) {
                btn.classList.toggle('is-active', active);
                btn.setAttribute('aria-selected', active ? 'true' : 'false');
            }
            if (panel) {
                panel.classList.toggle('is-active', active);
            }
        });
        if (repoFiltersWrap) {
            repoFiltersWrap.hidden = tabName !== 'repos';
        }
    }

    var subTabButtons = {
        code: doc.getElementById('gitSubTabCode'),
        commits: doc.getElementById('gitSubTabCommits')
    };
    var subTabPanels = {
        code: doc.getElementById('gitSubPanelCode'),
        commits: doc.getElementById('gitSubPanelCommits')
    };

    function switchSubTab(name) {
        state.activeSubTab = name;
        Object.keys(subTabButtons).forEach(function (k) {
            var active = k === name;
            if (subTabButtons[k]) {
                subTabButtons[k].classList.toggle('is-active', active);
                subTabButtons[k].setAttribute('aria-selected', active ? 'true' : 'false');
            }
            if (subTabPanels[k]) {
                subTabPanels[k].classList.toggle('is-active', active);
            }
        });
        if (name === 'commits' && state.selectedRepo && state.commits.length === 0) {
            loadCommits();
        }
    }

    function openModal(id) {
        var modal = doc.getElementById(id);
        if (!modal) {
            return;
        }
        modal.hidden = false;
        var firstInput = modal.querySelector('input:not([type="hidden"]), select, textarea');
        if (firstInput) {
            window.setTimeout(function () { firstInput.focus(); }, 20);
        }
    }

    function closeModal(id) {
        var modal = doc.getElementById(id);
        if (modal) {
            modal.hidden = true;
        }
    }

    function closeAllModals() {
        ['gitConnModal', 'gitRepoModal', 'gitDiscoverModal'].forEach(closeModal);
    }

    /* ── Summary Stats ─────────────────────────────────────────────────────── */
    function updateStats() {
        var repos = state.repositories;
        var conns = state.connections;
        var syncedCount = repos.filter(function (r) { return r.sync_status === 'synced'; }).length;
        var verifiedCount = conns.filter(function (c) { return c.status === 'connected'; }).length;

        var elRepos = doc.getElementById('gitStatRepos');
        var elSynced = doc.getElementById('gitStatSynced');
        var elConns = doc.getElementById('gitStatConns');
        var elVerified = doc.getElementById('gitStatVerified');
        var tabRepos = doc.getElementById('gitTabCountRepos');
        var tabConns = doc.getElementById('gitTabCountConns');

        if (elRepos) { elRepos.textContent = String(repos.length); }
        if (elSynced) { elSynced.textContent = String(syncedCount); }
        if (elConns) { elConns.textContent = String(conns.length); }
        if (elVerified) { elVerified.textContent = String(verifiedCount); }
        if (tabRepos) { tabRepos.textContent = String(repos.length); }
        if (tabConns) { tabConns.textContent = String(conns.length); }
    }

    /* ── Populate Connection Dropdowns ─────────────────────────────────────── */
    function populateConnectionSelects() {
        var repoConnSel = doc.getElementById('gitRepoConn');
        if (repoConnSel) {
            var prev = repoConnSel.value;
            clearNode(repoConnSel);
            var noneOpt = el('option', '', 'None (Public / Anonymous)');
            noneOpt.value = '';
            repoConnSel.appendChild(noneOpt);
            state.connections.forEach(function (c) {
                var opt = el('option', '', c.label + ' (' + c.provider + ' · ' + c.status + ')');
                opt.value = c.id;
                repoConnSel.appendChild(opt);
            });
            repoConnSel.value = prev;
        }

        var discSel = doc.getElementById('gitDiscoverConnSelect');
        if (discSel) {
            var prevDisc = discSel.value;
            clearNode(discSel);
            var ghConns = state.connections.filter(function (c) { return c.provider === 'github'; });
            if (ghConns.length === 0) {
                var emptyOpt = el('option', '', 'No GitHub connections configured');
                emptyOpt.value = '';
                discSel.appendChild(emptyOpt);
            } else {
                ghConns.forEach(function (c) {
                    var opt = el('option', '', c.label + (c.status === 'connected' ? ' [verified]' : ' [' + c.status + ']'));
                    opt.value = c.id;
                    discSel.appendChild(opt);
                });
                if (prevDisc && ghConns.some(function (c) { return c.id === prevDisc; })) {
                    discSel.value = prevDisc;
                }
            }
        }
    }

    /* ── Render Connections ────────────────────────────────────────────────── */
    function renderConnections() {
        var loading = doc.getElementById('gitConnsLoading');
        var empty = doc.getElementById('gitConnsEmpty');
        var list = doc.getElementById('gitConnList');
        if (loading) { loading.hidden = true; }
        clearNode(list);

        if (state.connections.length === 0) {
            if (empty) { empty.hidden = false; }
            if (list) { list.hidden = true; }
            return;
        }
        if (empty) { empty.hidden = true; }
        if (list) { list.hidden = false; }

        state.connections.forEach(function (conn) {
            var card = el('article', 'nx-git-card');

            var head = el('div', 'nx-git-card-head');
            var badges = el('div', 'nx-git-card-badges');
            badges.appendChild(el('span', 'nx-git-pill nx-git-pill-pri', conn.provider || 'generic'));
            badges.appendChild(el('span', 'nx-git-pill', conn.visibility || 'private'));
            head.appendChild(badges);
            head.appendChild(makeStatusPill(conn.status || 'unverified', conn.status));
            card.appendChild(head);

            card.appendChild(el('h3', 'nx-git-card-title', conn.label));
            card.appendChild(el('div', 'nx-git-card-url', conn.base_url || 'Default host'));

            var metaGrid = el('div', 'nx-git-meta-grid');
            function addMeta(lbl, val) {
                var item = el('div', 'nx-git-meta-item');
                item.appendChild(el('span', 'nx-git-meta-lbl', lbl));
                item.appendChild(el('span', 'nx-git-meta-val', val));
                metaGrid.appendChild(item);
            }
            addMeta('Auth', (conn.auth_type || 'none').toUpperCase() + (conn.username ? ' (' + conn.username + ')' : ''));
            addMeta('Credential', conn.has_secret ? (conn.secret_hint || 'Encrypted') : 'None stored');
            addMeta('Scopes', conn.scopes || '—');
            addMeta('Last Verified', conn.last_verified_at ? shortDate(conn.last_verified_at) : 'Never');
            card.appendChild(metaGrid);

            if (conn.last_error) {
                card.appendChild(el('div', 'nx-git-card-err', 'Error: ' + conn.last_error));
            }

            var foot = el('div', 'nx-git-card-foot');
            var leftActions = el('div', 'nx-git-card-actions');

            var verifyBtn = el('button', 'btn btn-primary btn-sm', 'Verify');
            verifyBtn.type = 'button';
            verifyBtn.addEventListener('click', function () {
                verifyConnection(conn.id, verifyBtn);
            });
            leftActions.appendChild(verifyBtn);

            if (conn.provider === 'github') {
                var discoverBtn = el('button', 'btn btn-secondary btn-sm', 'Discover Repos');
                discoverBtn.type = 'button';
                discoverBtn.addEventListener('click', function () {
                    openDiscoverModal(conn.id);
                });
                leftActions.appendChild(discoverBtn);
            }

            var rightActions = el('div', 'nx-git-card-actions');
            var editBtn = el('button', 'btn btn-secondary btn-sm', 'Edit');
            editBtn.type = 'button';
            editBtn.addEventListener('click', function () {
                openEditConnectionModal(conn);
            });
            rightActions.appendChild(editBtn);

            var delBtn = el('button', 'btn btn-outline-danger btn-sm', 'Delete');
            delBtn.type = 'button';
            delBtn.addEventListener('click', function () {
                deleteConnection(conn);
            });
            rightActions.appendChild(delBtn);

            foot.appendChild(leftActions);
            foot.appendChild(rightActions);
            card.appendChild(foot);
            list.appendChild(card);
        });
    }

    /* ── Render Repositories ───────────────────────────────────────────────── */
    function renderRepositories() {
        var loading = doc.getElementById('gitReposLoading');
        var empty = doc.getElementById('gitReposEmpty');
        var grid = doc.getElementById('gitRepoGrid');
        if (loading) { loading.hidden = true; }
        clearNode(grid);

        var q = (doc.getElementById('gitRepoSearch') ? doc.getElementById('gitRepoSearch').value : '').trim().toLowerCase();
        var provFilter = doc.getElementById('gitProviderFilter') ? doc.getElementById('gitProviderFilter').value : '';
        var syncFilter = doc.getElementById('gitSyncFilter') ? doc.getElementById('gitSyncFilter').value : '';

        var filtered = state.repositories.filter(function (r) {
            if (provFilter && r.provider !== provFilter) {
                return false;
            }
            if (syncFilter && r.sync_status !== syncFilter) {
                return false;
            }
            if (q) {
                var hay = [r.name, r.remote_full_name, r.remote_url, r.description, r.default_branch, r.provider]
                    .filter(Boolean).join(' ').toLowerCase();
                if (hay.indexOf(q) === -1) {
                    return false;
                }
            }
            return true;
        });

        if (state.repositories.length === 0) {
            if (empty) { empty.hidden = false; }
            if (grid) { grid.hidden = true; }
            return;
        }
        if (empty) { empty.hidden = true; }
        if (grid) { grid.hidden = false; }

        if (filtered.length === 0) {
            var noMatch = el('div', 'nx-git-empty');
            noMatch.appendChild(el('h3', '', 'No Matching Repositories'));
            noMatch.appendChild(el('p', '', 'Adjust your search query or provider/sync filters.'));
            grid.appendChild(noMatch);
            return;
        }

        filtered.forEach(function (repo) {
            var card = el('article', 'nx-git-card');

            var head = el('div', 'nx-git-card-head');
            var badges = el('div', 'nx-git-card-badges');
            badges.appendChild(el('span', 'nx-git-pill nx-git-pill-pri', repo.provider || 'generic'));
            badges.appendChild(el('span', 'nx-git-pill', repo.visibility || 'private'));
            if (repo.is_private_remote) {
                badges.appendChild(el('span', 'nx-git-pill', 'Private Remote'));
            }
            head.appendChild(badges);
            head.appendChild(makeStatusPill(repo.sync_status || 'pending', repo.sync_status));
            card.appendChild(head);

            card.appendChild(el('h3', 'nx-git-card-title', repo.remote_full_name || repo.name));
            card.appendChild(el('div', 'nx-git-card-url', repo.remote_url));
            if (repo.description) {
                card.appendChild(el('p', 'nx-git-card-desc', repo.description));
            }

            var commitBox = el('div', 'nx-git-commit-box');
            var commitRow = el('div', 'nx-git-commit-row');
            commitRow.appendChild(el('span', 'nx-git-sha', repo.head_commit_sha ? shortSha(repo.head_commit_sha) : 'unmirrored'));
            commitRow.appendChild(el('span', 'small text-muted', 'branch: ' + (repo.default_branch || 'main')));
            commitBox.appendChild(commitRow);
            if (repo.head_commit_message) {
                commitBox.appendChild(el('div', 'nx-git-commit-msg', repo.head_commit_message));
            } else {
                commitBox.appendChild(el('div', 'small text-muted', repo.last_synced_at ? ('Synced ' + shortDate(repo.last_synced_at)) : 'Click Sync Now to clone bare mirror.'));
            }
            card.appendChild(commitBox);

            if (repo.last_error) {
                card.appendChild(el('div', 'nx-git-card-err', 'Sync error: ' + repo.last_error));
            }

            var foot = el('div', 'nx-git-card-foot');
            var leftActions = el('div', 'nx-git-card-actions');

            var syncBtn = el('button', 'btn btn-secondary btn-sm', 'Sync Now');
            syncBtn.type = 'button';
            syncBtn.addEventListener('click', function () {
                syncRepository(repo.id, syncBtn);
            });
            leftActions.appendChild(syncBtn);

            if (repo.sync_status === 'synced') {
                var inspectBtn = el('button', 'btn btn-primary btn-sm', 'Inspect');
                inspectBtn.type = 'button';
                inspectBtn.addEventListener('click', function () {
                    openInspector(repo);
                });
                leftActions.appendChild(inspectBtn);
            }

            var delBtn = el('button', 'btn btn-outline-danger btn-sm', 'Delete');
            delBtn.type = 'button';
            delBtn.addEventListener('click', function () {
                deleteRepository(repo);
            });

            foot.appendChild(leftActions);
            foot.appendChild(delBtn);
            card.appendChild(foot);
            grid.appendChild(card);
        });
    }

    /* ── Load Workspace Data ───────────────────────────────────────────────── */
    function loadWorkspace() {
        showBanner('');
        return Promise.all([
            apiRequest('/api/v1/git/connections'),
            apiRequest('/api/v1/git/repositories')
        ]).then(function (results) {
            var connRes = results[0];
            var repoRes = results[1];
            state.connections = (connRes && connRes.data && Array.isArray(connRes.data.connections)) ? connRes.data.connections : [];
            state.repositories = (repoRes && repoRes.data && Array.isArray(repoRes.data.repositories)) ? repoRes.data.repositories : [];
            updateStats();
            populateConnectionSelects();
            renderConnections();
            renderRepositories();

            if (state.selectedRepo) {
                var updated = state.repositories.filter(function (r) { return r.id === state.selectedRepo.id; })[0];
                if (updated) {
                    state.selectedRepo = updated;
                    updateInspectorHeader();
                }
            }
        }).catch(function (err) {
            var loadingR = doc.getElementById('gitReposLoading');
            var loadingC = doc.getElementById('gitConnsLoading');
            if (loadingR) { loadingR.hidden = true; }
            if (loadingC) { loadingC.hidden = true; }
            showBanner('Failed to load Git workspace: ' + err.message, 'error');
        });
    }

    /* ── Connection Actions ────────────────────────────────────────────────── */
    function openAddConnectionModal() {
        var form = doc.getElementById('gitConnForm');
        if (form) { form.reset(); }
        doc.getElementById('gitConnId').value = '';
        doc.getElementById('gitConnModalTitle').textContent = 'Add Git Connection';
        doc.getElementById('gitConnSubmitBtn').textContent = 'Save Connection';
        doc.getElementById('gitConnSecretHint').textContent = 'Stored with AES-256-GCM. Raw credentials are never returned to the browser.';
        doc.getElementById('gitConnClearSecretRow').hidden = true;
        doc.getElementById('gitConnClearSecret').checked = false;
        updateConnectionFormFields();
        openModal('gitConnModal');
    }

    function openEditConnectionModal(conn) {
        doc.getElementById('gitConnId').value = conn.id || '';
        doc.getElementById('gitConnLabel').value = conn.label || '';
        doc.getElementById('gitConnProvider').value = conn.provider || 'generic';
        doc.getElementById('gitConnBaseUrl').value = conn.base_url || '';
        doc.getElementById('gitConnAuthType').value = conn.auth_type || 'pat';
        doc.getElementById('gitConnVisibility').value = conn.visibility || 'private';
        doc.getElementById('gitConnUsername').value = conn.username || '';
        doc.getElementById('gitConnScopes').value = conn.scopes || '';
        doc.getElementById('gitConnSecret').value = '';
        doc.getElementById('gitConnClearSecret').checked = false;
        doc.getElementById('gitConnClearSecretRow').hidden = !conn.has_secret;
        doc.getElementById('gitConnModalTitle').textContent = 'Edit Git Connection';
        doc.getElementById('gitConnSubmitBtn').textContent = 'Update Connection';
        doc.getElementById('gitConnSecretHint').textContent = conn.has_secret
            ? ('Current secret: ' + (conn.secret_hint || 'Encrypted') + '. Leave blank to keep existing secret.')
            : 'No secret stored yet. Enter a token/password to encrypt and store.';
        updateConnectionFormFields();
        openModal('gitConnModal');
    }

    function updateConnectionFormFields() {
        var authType = doc.getElementById('gitConnAuthType').value;
        var provider = doc.getElementById('gitConnProvider').value;
        var secretWrap = doc.getElementById('gitConnSecretWrap');
        var baseUrlInput = doc.getElementById('gitConnBaseUrl');
        if (secretWrap) {
            secretWrap.hidden = authType === 'none';
        }
        if (baseUrlInput) {
            if (provider === 'github') {
                baseUrlInput.placeholder = 'https://api.github.com (optional for github.com)';
            } else if (provider === 'gitlab') {
                baseUrlInput.placeholder = 'https://gitlab.com';
            } else if (provider === 'gitea') {
                baseUrlInput.placeholder = 'https://gitea.example.com';
            } else if (provider === 'bitbucket') {
                baseUrlInput.placeholder = 'https://bitbucket.org';
            } else {
                baseUrlInput.placeholder = 'https://git.example.com';
            }
        }
    }

    function handleConnectionSubmit(e) {
        e.preventDefault();
        var id = doc.getElementById('gitConnId').value.trim();
        var submitBtn = doc.getElementById('gitConnSubmitBtn');
        var payload = {
            label: doc.getElementById('gitConnLabel').value.trim(),
            provider: doc.getElementById('gitConnProvider').value,
            auth_type: doc.getElementById('gitConnAuthType').value,
            visibility: doc.getElementById('gitConnVisibility').value,
            username: doc.getElementById('gitConnUsername').value.trim() || null,
            scopes: doc.getElementById('gitConnScopes').value.trim() || null
        };
        var baseUrl = doc.getElementById('gitConnBaseUrl').value.trim();
        if (baseUrl !== '') {
            payload.base_url = baseUrl;
        }
        var secretVal = doc.getElementById('gitConnSecret').value;
        if (payload.auth_type !== 'none' && secretVal !== '') {
            payload.secret = secretVal;
        }
        if (id && doc.getElementById('gitConnClearSecret').checked) {
            payload.clear_secret = true;
        }

        submitBtn.disabled = true;
        var req = id
            ? apiRequest('/api/v1/git/connections/' + encodeURIComponent(id), { method: 'PUT', body: payload })
            : apiRequest('/api/v1/git/connections', { method: 'POST', body: payload });

        req.then(function () {
            closeModal('gitConnModal');
            showToast(id ? 'Connection updated.' : 'Connection created.', 'success');
            switchTab('connections');
            return loadWorkspace();
        }).catch(function (err) {
            showToast(err.message, 'error');
        }).finally(function () {
            submitBtn.disabled = false;
        });
    }

    function verifyConnection(id, btn) {
        var origText = btn.textContent;
        btn.disabled = true;
        btn.textContent = 'Verifying…';
        apiRequest('/api/v1/git/connections/' + encodeURIComponent(id) + '/verify', { method: 'POST', body: {} })
            .then(function (res) {
                var data = res && res.data ? res.data : {};
                if (data.verified) {
                    showToast('Verified' + (data.identity ? ' as ' + data.identity : '') + '.', 'success');
                } else {
                    showToast('Verification failed: ' + (res.message || 'Check credentials.'), 'error');
                }
                return loadWorkspace();
            })
            .catch(function (err) {
                showToast('Verify failed: ' + err.message, 'error');
            })
            .finally(function () {
                btn.disabled = false;
                btn.textContent = origText;
            });
    }

    function deleteConnection(conn) {
        confirmAction({
            title: 'Delete Git connection',
            message: 'Remove "' + conn.label + '" and scrub its encrypted secret? Linked repositories will remain but lose stored credentials.',
            confirmLabel: 'Delete connection',
            tone: 'danger'
        }).then(function (ok) {
            if (!ok) {
                return;
            }
            return apiRequest('/api/v1/git/connections/' + encodeURIComponent(conn.id), { method: 'DELETE' })
                .then(function () {
                    showToast('Connection deleted.', 'success');
                    return loadWorkspace();
                })
                .catch(function (err) {
                    showToast('Delete failed: ' + err.message, 'error');
                });
        });
    }

    /* ── Repository Actions ────────────────────────────────────────────────── */
    function detectProviderFromUrl(url) {
        var u = String(url || '').toLowerCase();
        if (u.indexOf('github.com') !== -1) { return 'github'; }
        if (u.indexOf('gitlab.com') !== -1) { return 'gitlab'; }
        if (u.indexOf('bitbucket.org') !== -1) { return 'bitbucket'; }
        if (u.indexOf('gitea') !== -1) { return 'gitea'; }
        return 'generic';
    }

    function openAddRepoModal() {
        var form = doc.getElementById('gitRepoForm');
        if (form) { form.reset(); }
        doc.getElementById('gitRepoBranch').value = 'main';
        doc.getElementById('gitRepoAutoSync').checked = true;
        openModal('gitRepoModal');
    }

    function handleRepoSubmit(e) {
        e.preventDefault();
        var submitBtn = doc.getElementById('gitRepoSubmitBtn');
        var remoteUrl = doc.getElementById('gitRepoUrl').value.trim();
        var connId = doc.getElementById('gitRepoConn').value.trim();
        var name = doc.getElementById('gitRepoName').value.trim();
        var branch = doc.getElementById('gitRepoBranch').value.trim() || 'main';
        var desc = doc.getElementById('gitRepoDesc').value.trim();

        var payload = {
            remote_url: remoteUrl,
            connection_id: connId !== '' ? connId : null,
            provider: doc.getElementById('gitRepoProvider').value,
            default_branch: branch,
            description: desc !== '' ? desc : null,
            visibility: doc.getElementById('gitRepoVisibility').value,
            is_private_remote: doc.getElementById('gitRepoPrivateRemote').checked,
            auto_sync: doc.getElementById('gitRepoAutoSync').checked
        };
        if (name !== '') {
            payload.name = name;
        }

        submitBtn.disabled = true;
        submitBtn.textContent = payload.auto_sync ? 'Connecting & Syncing…' : 'Connecting…';

        apiRequest('/api/v1/git/repositories', { method: 'POST', body: payload })
            .then(function (res) {
                closeModal('gitRepoModal');
                showToast((res && res.message) || 'Repository connected.', 'success');
                switchTab('repos');
                return loadWorkspace();
            })
            .catch(function (err) {
                showToast('Add repository failed: ' + err.message, 'error');
            })
            .finally(function () {
                submitBtn.disabled = false;
                submitBtn.textContent = 'Connect Repository';
            });
    }

    function syncRepository(repoId, btn) {
        var origText = btn ? btn.textContent : '';
        if (btn) {
            btn.disabled = true;
            btn.textContent = 'Syncing…';
        }
        return apiRequest('/api/v1/git/repositories/' + encodeURIComponent(repoId) + '/sync', { method: 'POST', body: {} })
            .then(function (res) {
                showToast('Repository mirror synced.', 'success');
                var syncedRepo = res && res.data ? res.data.repository : null;
                return loadWorkspace().then(function () {
                    if (syncedRepo && state.selectedRepo && state.selectedRepo.id === syncedRepo.id) {
                        state.selectedRepo = syncedRepo;
                        updateInspectorHeader();
                        return loadRefsAndInitialTree();
                    }
                });
            })
            .catch(function (err) {
                showToast('Sync failed: ' + err.message, 'error');
                return loadWorkspace();
            })
            .finally(function () {
                if (btn) {
                    btn.disabled = false;
                    btn.textContent = origText;
                }
            });
    }

    function deleteRepository(repo) {
        confirmAction({
            title: 'Delete Git repository',
            message: 'Remove "' + (repo.remote_full_name || repo.name) + '" and purge its local bare mirror from Nexus? The remote repository is never modified.',
            confirmLabel: 'Delete repository',
            tone: 'danger'
        }).then(function (ok) {
            if (!ok) {
                return;
            }
            return apiRequest('/api/v1/git/repositories/' + encodeURIComponent(repo.id), { method: 'DELETE' })
                .then(function () {
                    showToast('Repository deleted.', 'success');
                    if (state.selectedRepo && state.selectedRepo.id === repo.id) {
                        state.selectedRepo = null;
                        if (tabButtons.inspector) { tabButtons.inspector.hidden = true; }
                        switchTab('repos');
                    }
                    return loadWorkspace();
                })
                .catch(function (err) {
                    showToast('Delete failed: ' + err.message, 'error');
                });
        });
    }

    /* ── GitHub Remote Repo Discovery ──────────────────────────────────────── */
    function openDiscoverModal(preferredConnId) {
        populateConnectionSelects();
        var sel = doc.getElementById('gitDiscoverConnSelect');
        if (preferredConnId && sel) {
            sel.value = preferredConnId;
        }
        state.discover.page = 1;
        state.discover.q = doc.getElementById('gitDiscoverSearchInput').value.trim();
        openModal('gitDiscoverModal');
        if (sel && sel.value) {
            runDiscoverSearch(1);
        } else {
            var status = doc.getElementById('gitDiscoverStatus');
            clearNode(doc.getElementById('gitDiscoverList'));
            status.textContent = 'Add a GitHub connection first to discover and import remote repositories.';
            status.hidden = false;
        }
    }

    function runDiscoverSearch(page) {
        var sel = doc.getElementById('gitDiscoverConnSelect');
        var connId = sel ? sel.value : '';
        var status = doc.getElementById('gitDiscoverStatus');
        var list = doc.getElementById('gitDiscoverList');
        var pageInfo = doc.getElementById('gitDiscoverPageInfo');
        var prevBtn = doc.getElementById('gitDiscoverPrevBtn');
        var nextBtn = doc.getElementById('gitDiscoverNextBtn');

        if (!connId) {
            clearNode(list);
            status.textContent = 'Select a GitHub connection first.';
            status.hidden = false;
            return;
        }

        state.discover.connectionId = connId;
        state.discover.q = doc.getElementById('gitDiscoverSearchInput').value.trim();
        state.discover.page = Math.max(1, page || 1);

        clearNode(list);
        status.textContent = 'Querying GitHub API…';
        status.hidden = false;
        prevBtn.disabled = true;
        nextBtn.disabled = true;

        var qs = '?page=' + encodeURIComponent(String(state.discover.page))
            + '&per_page=' + encodeURIComponent(String(state.discover.perPage));
        if (state.discover.q !== '') {
            qs += '&q=' + encodeURIComponent(state.discover.q);
        }

        apiRequest('/api/v1/git/connections/' + encodeURIComponent(connId) + '/remote-repos' + qs)
            .then(function (res) {
                var data = (res && res.data) ? res.data : {};
                var items = Array.isArray(data.repositories) ? data.repositories : [];
                state.discover.items = items;
                state.discover.hasMore = !!data.has_more;

                if (pageInfo) {
                    pageInfo.textContent = 'Page ' + state.discover.page + ' (' + items.length + ' shown)';
                }
                prevBtn.disabled = state.discover.page <= 1;
                nextBtn.disabled = !state.discover.hasMore;

                if (items.length === 0) {
                    status.textContent = 'No remote repositories matched your query.';
                    status.hidden = false;
                    return;
                }
                status.hidden = true;
                renderDiscoverItems(items, connId);
            })
            .catch(function (err) {
                status.textContent = 'Discovery error: ' + err.message;
                status.hidden = false;
            });
    }

    function renderDiscoverItems(items, connId) {
        var list = doc.getElementById('gitDiscoverList');
        clearNode(list);
        var existingUrls = {};
        state.repositories.forEach(function (r) {
            existingUrls[String(r.remote_url || '').toLowerCase()] = true;
        });

        items.forEach(function (item) {
            var row = el('div', 'nx-git-discover-item');
            var info = el('div', 'nx-git-discover-info');

            var titleRow = el('div', 'nx-git-card-badges');
            titleRow.appendChild(el('span', 'nx-git-discover-name', item.remote_full_name || item.name));
            titleRow.appendChild(el('span', 'nx-git-pill', item.is_private ? 'Private' : 'Public'));
            titleRow.appendChild(el('span', 'nx-git-pill', item.default_branch || 'main'));
            info.appendChild(titleRow);

            if (item.description) {
                info.appendChild(el('div', 'nx-git-discover-desc', item.description));
            }
            row.appendChild(info);

            var actions = el('div', 'nx-git-card-actions');
            var alreadyImported = !!existingUrls[String(item.clone_url || '').toLowerCase()];
            var importBtn = el('button', alreadyImported ? 'btn btn-secondary btn-sm' : 'btn btn-primary btn-sm', alreadyImported ? 'Imported' : 'Import & Sync');
            importBtn.type = 'button';
            importBtn.disabled = alreadyImported;
            importBtn.addEventListener('click', function () {
                importRemoteRepo(item, connId, importBtn);
            });
            actions.appendChild(importBtn);
            row.appendChild(actions);
            list.appendChild(row);
        });
    }

    function importRemoteRepo(item, connId, btn) {
        btn.disabled = true;
        btn.textContent = 'Importing…';
        var vis = doc.getElementById('gitDiscoverVisSelect') ? doc.getElementById('gitDiscoverVisSelect').value : 'private';
        var payload = {
            connection_id: connId,
            name: item.name,
            remote_url: item.clone_url,
            provider: item.provider || 'github',
            remote_full_name: item.remote_full_name || null,
            default_branch: item.default_branch || 'main',
            description: item.description || null,
            visibility: vis,
            is_private_remote: !!item.is_private,
            auto_sync: true
        };

        apiRequest('/api/v1/git/repositories', { method: 'POST', body: payload })
            .then(function () {
                btn.textContent = 'Imported';
                btn.className = 'btn btn-secondary btn-sm';
                showToast('Imported ' + (item.remote_full_name || item.name) + '.', 'success');
                return loadWorkspace();
            })
            .catch(function (err) {
                btn.disabled = false;
                btn.textContent = 'Import & Sync';
                showToast('Import failed: ' + err.message, 'error');
            });
    }

    /* ── Repository Inspector ──────────────────────────────────────────────── */
    function updateInspectorHeader() {
        var repo = state.selectedRepo;
        if (!repo) {
            return;
        }
        doc.getElementById('gitInspectorTabName').textContent = repo.name || 'Repo';
        doc.getElementById('gitInspectorRepoName').textContent = repo.remote_full_name || repo.name;
        doc.getElementById('gitInspectorProvider').textContent = repo.provider || 'generic';
        var st = doc.getElementById('gitInspectorStatus');
        st.className = statusPillClass(repo.sync_status);
        st.textContent = repo.sync_status || 'synced';
        doc.getElementById('gitInspectorRemoteUrl').textContent = repo.remote_url || '';
    }

    function openInspector(repo) {
        state.selectedRepo = repo;
        state.selectedRef = repo.default_branch || 'main';
        state.treePath = '';
        state.selectedBlobPath = '';
        state.currentBlobText = '';
        state.commits = [];
        state.selectedCommitSha = '';

        if (tabButtons.inspector) {
            tabButtons.inspector.hidden = false;
        }
        updateInspectorHeader();
        switchTab('inspector');
        switchSubTab('code');
        resetBlobViewer();
        resetDiffViewer();
        loadRefsAndInitialTree();
    }

    function loadRefsAndInitialTree() {
        if (!state.selectedRepo) {
            return Promise.resolve();
        }
        var refSelect = doc.getElementById('gitRefSelect');
        clearNode(refSelect);
        refSelect.appendChild(el('option', '', 'Loading refs…'));

        return apiRequest('/api/v1/git/repositories/' + encodeURIComponent(state.selectedRepo.id) + '/refs')
            .then(function (res) {
                var data = (res && res.data) ? res.data : {};
                state.refs = {
                    default_branch: data.default_branch || state.selectedRepo.default_branch || 'main',
                    branches: Array.isArray(data.branches) ? data.branches : [],
                    tags: Array.isArray(data.tags) ? data.tags : []
                };
                renderRefSelect();
                state.treePath = '';
                state.commits = [];
                return loadTree('');
            })
            .catch(function (err) {
                showToast('Failed to load refs: ' + err.message, 'error');
            });
    }

    function renderRefSelect() {
        var refSelect = doc.getElementById('gitRefSelect');
        clearNode(refSelect);

        var allNames = [];
        if (state.refs.branches.length > 0) {
            var grpB = doc.createElement('optgroup');
            grpB.label = 'Branches';
            state.refs.branches.forEach(function (b) {
                var opt = el('option', '', b.name + (b.is_default ? ' (default)' : ''));
                opt.value = b.name;
                grpB.appendChild(opt);
                allNames.push(b.name);
            });
            refSelect.appendChild(grpB);
        }
        if (state.refs.tags.length > 0) {
            var grpT = doc.createElement('optgroup');
            grpT.label = 'Tags';
            state.refs.tags.forEach(function (t) {
                var opt = el('option', '', t.name);
                opt.value = t.name;
                grpT.appendChild(opt);
                allNames.push(t.name);
            });
            refSelect.appendChild(grpT);
        }

        if (allNames.length === 0) {
            var fallback = el('option', '', state.refs.default_branch || 'HEAD');
            fallback.value = state.refs.default_branch || 'HEAD';
            refSelect.appendChild(fallback);
            state.selectedRef = fallback.value;
        } else if (allNames.indexOf(state.selectedRef) !== -1) {
            refSelect.value = state.selectedRef;
        } else if (allNames.indexOf(state.refs.default_branch) !== -1) {
            state.selectedRef = state.refs.default_branch;
            refSelect.value = state.selectedRef;
        } else {
            state.selectedRef = allNames[0];
            refSelect.value = state.selectedRef;
        }
    }

    /* ── Tree & Breadcrumbs ────────────────────────────────────────────────── */
    function renderBreadcrumbs() {
        var nav = doc.getElementById('gitTreeBreadcrumbs');
        clearNode(nav);

        var rootBtn = el('button', 'nx-git-crumb-btn', state.selectedRepo ? state.selectedRepo.name : 'root');
        rootBtn.type = 'button';
        rootBtn.addEventListener('click', function () {
            loadTree('');
        });
        nav.appendChild(rootBtn);

        if (!state.treePath) {
            return;
        }
        var parts = state.treePath.split('/').filter(Boolean);
        var accum = '';
        parts.forEach(function (part) {
            accum = accum ? (accum + '/' + part) : part;
            var targetPath = accum;
            nav.appendChild(el('span', 'nx-git-crumb-sep', '/'));
            var btn = el('button', 'nx-git-crumb-btn', part);
            btn.type = 'button';
            btn.addEventListener('click', function () {
                loadTree(targetPath);
            });
            nav.appendChild(btn);
        });
    }

    function loadTree(path) {
        if (!state.selectedRepo) {
            return Promise.resolve();
        }
        state.treePath = path || '';
        renderBreadcrumbs();

        var treeList = doc.getElementById('gitTreeList');
        clearNode(treeList);
        treeList.appendChild(el('li', 'nx-git-blob-notice', 'Loading directory…'));

        var qs = '?ref=' + encodeURIComponent(state.selectedRef || '')
            + '&path=' + encodeURIComponent(state.treePath);

        return apiRequest('/api/v1/git/repositories/' + encodeURIComponent(state.selectedRepo.id) + '/tree' + qs)
            .then(function (res) {
                var data = (res && res.data) ? res.data : {};
                state.treeEntries = Array.isArray(data.entries) ? data.entries : [];
                renderTree();
            })
            .catch(function (err) {
                clearNode(treeList);
                treeList.appendChild(el('li', 'nx-git-blob-notice', 'Error loading tree: ' + err.message));
            });
    }

    function renderTree() {
        var treeList = doc.getElementById('gitTreeList');
        clearNode(treeList);

        if (state.treePath) {
            var parentParts = state.treePath.split('/').filter(Boolean);
            parentParts.pop();
            var parentPath = parentParts.join('/');
            var upLi = doc.createElement('li');
            var upBtn = el('button', 'nx-git-tree-item');
            upBtn.type = 'button';
            var upLeft = el('span', 'nx-git-tree-left');
            upLeft.appendChild(el('span', '', '↩'));
            upLeft.appendChild(el('span', 'nx-git-tree-name', '..'));
            upBtn.appendChild(upLeft);
            upBtn.addEventListener('click', function () {
                loadTree(parentPath);
            });
            upLi.appendChild(upBtn);
            treeList.appendChild(upLi);
        }

        if (state.treeEntries.length === 0) {
            treeList.appendChild(el('li', 'nx-git-blob-notice', 'Directory is empty.'));
            return;
        }

        // Sort folders first, then files alphabetically
        var sorted = state.treeEntries.slice().sort(function (a, b) {
            if (a.type === 'tree' && b.type !== 'tree') { return -1; }
            if (a.type !== 'tree' && b.type === 'tree') { return 1; }
            return String(a.name || '').localeCompare(String(b.name || ''));
        });

        sorted.forEach(function (entry) {
            var li = doc.createElement('li');
            var btn = el('button', 'nx-git-tree-item' + (state.selectedBlobPath === entry.path ? ' is-selected' : ''));
            btn.type = 'button';

            var left = el('span', 'nx-git-tree-left');
            var glyph = entry.type === 'tree' ? '▸' : (entry.type === 'commit' ? '◆' : '·');
            left.appendChild(el('span', '', glyph));
            left.appendChild(el('span', 'nx-git-tree-name', entry.name + (entry.type === 'tree' ? '/' : '')));
            btn.appendChild(left);

            if (entry.type === 'blob' && entry.size !== null && entry.size !== undefined) {
                btn.appendChild(el('span', 'nx-git-tree-size', formatBytes(entry.size)));
            } else if (entry.type === 'tree') {
                btn.appendChild(el('span', 'nx-git-tree-size', 'dir'));
            }

            btn.addEventListener('click', function () {
                if (entry.type === 'tree') {
                    loadTree(entry.path);
                } else if (entry.type === 'blob') {
                    loadBlob(entry.path);
                }
            });

            li.appendChild(btn);
            treeList.appendChild(li);
        });
    }

    /* ── File / Blob Viewer ────────────────────────────────────────────────── */
    function resetBlobViewer() {
        doc.getElementById('gitBlobTitle').textContent = 'Select a file to inspect';
        doc.getElementById('gitBlobMeta').hidden = true;
        doc.getElementById('gitBlobCopyBtn').hidden = true;
        doc.getElementById('gitBlobPlaceholder').hidden = false;
        doc.getElementById('gitBlobNotice').hidden = true;
        doc.getElementById('gitBlobViewer').hidden = true;
        clearNode(doc.getElementById('gitBlobLines'));
    }

    function loadBlob(filePath) {
        if (!state.selectedRepo) {
            return;
        }
        state.selectedBlobPath = filePath;
        renderTree();

        var title = doc.getElementById('gitBlobTitle');
        var meta = doc.getElementById('gitBlobMeta');
        var copyBtn = doc.getElementById('gitBlobCopyBtn');
        var placeholder = doc.getElementById('gitBlobPlaceholder');
        var notice = doc.getElementById('gitBlobNotice');
        var viewer = doc.getElementById('gitBlobViewer');
        var tbody = doc.getElementById('gitBlobLines');

        title.textContent = filePath;
        meta.hidden = true;
        copyBtn.hidden = true;
        placeholder.hidden = true;
        viewer.hidden = true;
        notice.textContent = 'Loading file…';
        notice.hidden = false;
        clearNode(tbody);

        var qs = '?ref=' + encodeURIComponent(state.selectedRef || '')
            + '&path=' + encodeURIComponent(filePath);

        apiRequest('/api/v1/git/repositories/' + encodeURIComponent(state.selectedRepo.id) + '/blob' + qs)
            .then(function (res) {
                var blob = (res && res.data && res.data.blob) ? res.data.blob : null;
                if (!blob) {
                    notice.textContent = 'File data unavailable.';
                    return;
                }
                meta.textContent = formatBytes(blob.size) + (blob.sha ? (' · ' + shortSha(blob.sha)) : '');
                meta.hidden = false;

                if (blob.is_binary) {
                    state.currentBlobText = '';
                    notice.textContent = 'Binary file (' + formatBytes(blob.size) + ') cannot be rendered inline.';
                    notice.hidden = false;
                    return;
                }

                var content = typeof blob.content === 'string' ? blob.content : '';
                state.currentBlobText = content;
                copyBtn.hidden = false;

                if (blob.truncated) {
                    notice.textContent = 'Large file truncated for browser safety.';
                    notice.hidden = false;
                } else {
                    notice.hidden = true;
                }

                var lines = content.split(/\r\n|\n|\r/);
                var frag = doc.createDocumentFragment();
                for (var i = 0; i < lines.length; i++) {
                    var tr = doc.createElement('tr');
                    tr.appendChild(el('td', 'nx-git-line-num', String(i + 1)));
                    tr.appendChild(el('td', 'nx-git-line-code', lines[i]));
                    frag.appendChild(tr);
                }
                tbody.appendChild(frag);
                viewer.hidden = false;
            })
            .catch(function (err) {
                notice.textContent = 'Failed to load file: ' + err.message;
                notice.hidden = false;
            });
    }

    /* ── Commits & Diff Viewer ─────────────────────────────────────────────── */
    function resetDiffViewer() {
        doc.getElementById('gitDiffShaBadge').hidden = true;
        doc.getElementById('gitDiffPlaceholder').hidden = false;
        doc.getElementById('gitDiffContainer').hidden = true;
        clearNode(doc.getElementById('gitDiffFiles'));
        clearNode(doc.getElementById('gitDiffLines'));
    }

    function loadCommits() {
        if (!state.selectedRepo) {
            return Promise.resolve();
        }
        var list = doc.getElementById('gitCommitList');
        var countPill = doc.getElementById('gitCommitCountPill');
        clearNode(list);
        list.appendChild(el('li', 'nx-git-blob-notice', 'Loading commits…'));

        var qs = '?ref=' + encodeURIComponent(state.selectedRef || '') + '&limit=30';
        return apiRequest('/api/v1/git/repositories/' + encodeURIComponent(state.selectedRepo.id) + '/commits' + qs)
            .then(function (res) {
                var data = (res && res.data) ? res.data : {};
                state.commits = Array.isArray(data.commits) ? data.commits : [];
                if (countPill) {
                    countPill.textContent = state.commits.length + (state.commits.length === 1 ? ' commit' : ' commits');
                }
                renderCommitList();
            })
            .catch(function (err) {
                clearNode(list);
                list.appendChild(el('li', 'nx-git-blob-notice', 'Error loading commits: ' + err.message));
            });
    }

    function renderCommitList() {
        var list = doc.getElementById('gitCommitList');
        clearNode(list);

        if (state.commits.length === 0) {
            list.appendChild(el('li', 'nx-git-blob-notice', 'No commits found for this ref.'));
            return;
        }

        state.commits.forEach(function (c) {
            var li = doc.createElement('li');
            var btn = el('button', 'nx-git-commit-item' + (state.selectedCommitSha === c.sha ? ' is-selected' : ''));
            btn.type = 'button';

            btn.appendChild(el('span', 'nx-git-commit-subject', c.subject || '(no subject)'));
            var meta = el('span', 'nx-git-commit-meta');
            meta.appendChild(el('span', 'nx-git-sha', c.short_sha || shortSha(c.sha)));
            meta.appendChild(el('span', '', c.author_name || 'Unknown'));
            if (c.authored_at) {
                meta.appendChild(el('span', '', '· ' + shortDate(c.authored_at)));
            }
            btn.appendChild(meta);

            btn.addEventListener('click', function () {
                loadCommitDiff(c.sha);
            });
            li.appendChild(btn);
            list.appendChild(li);
        });
    }

    function loadCommitDiff(sha) {
        if (!state.selectedRepo) {
            return;
        }
        state.selectedCommitSha = sha;
        renderCommitList();

        var placeholder = doc.getElementById('gitDiffPlaceholder');
        var container = doc.getElementById('gitDiffContainer');
        var shaBadge = doc.getElementById('gitDiffShaBadge');

        placeholder.textContent = 'Loading commit diff…';
        placeholder.hidden = false;
        container.hidden = true;
        shaBadge.textContent = shortSha(sha);
        shaBadge.hidden = false;

        apiRequest('/api/v1/git/repositories/' + encodeURIComponent(state.selectedRepo.id) + '/commits/' + encodeURIComponent(sha) + '/diff')
            .then(function (res) {
                var data = (res && res.data) ? res.data : {};
                var commit = data.commit || {};
                var stats = data.stats || { files_changed: 0, insertions: 0, deletions: 0 };
                var files = Array.isArray(data.files) ? data.files : [];
                var diffText = typeof data.diff === 'string' ? data.diff : '';

                doc.getElementById('gitDiffSubject').textContent = commit.subject || sha;
                doc.getElementById('gitDiffAuthorMeta').textContent =
                    (commit.author_name || 'Unknown')
                    + (commit.author_email ? ' <' + commit.author_email + '>' : '')
                    + (commit.authored_at ? ' · ' + shortDate(commit.authored_at) : '')
                    + ' · ' + (commit.sha || sha);

                var bodyEl = doc.getElementById('gitDiffBody');
                if (commit.body && String(commit.body).trim() !== '') {
                    bodyEl.textContent = commit.body;
                    bodyEl.hidden = false;
                } else {
                    bodyEl.textContent = '';
                    bodyEl.hidden = true;
                }

                var statsEl = doc.getElementById('gitDiffStats');
                clearNode(statsEl);
                statsEl.appendChild(el('span', '', String(stats.files_changed || 0) + ' files changed'));
                statsEl.appendChild(el('span', 'nx-git-stat-add', '+' + String(stats.insertions || 0)));
                statsEl.appendChild(el('span', 'nx-git-stat-del', '-' + String(stats.deletions || 0)));
                if (data.truncated) {
                    statsEl.appendChild(el('span', 'nx-git-pill nx-git-pill-warn', 'Diff Truncated'));
                }

                var filesEl = doc.getElementById('gitDiffFiles');
                clearNode(filesEl);
                files.forEach(function (f) {
                    var chip = el('span', 'nx-git-diff-file-chip');
                    chip.appendChild(el('strong', '', String(f.status || 'M')));
                    chip.appendChild(doc.createTextNode(' ' + (f.path || '')));
                    filesEl.appendChild(chip);
                });

                var linesEl = doc.getElementById('gitDiffLines');
                clearNode(linesEl);
                if (diffText === '') {
                    linesEl.appendChild(el('div', 'nx-git-diff-line', '(Empty diff)'));
                } else {
                    var rawLines = diffText.split(/\r\n|\n|\r/);
                    var frag = doc.createDocumentFragment();
                    for (var i = 0; i < rawLines.length; i++) {
                        var line = rawLines[i];
                        var cls = 'nx-git-diff-line';
                        if (line.indexOf('diff --git ') === 0 || line.indexOf('--- ') === 0 || line.indexOf('+++ ') === 0) {
                            cls += ' is-head';
                        } else if (line.indexOf('@@') === 0) {
                            cls += ' is-hunk';
                        } else if (line.charAt(0) === '+') {
                            cls += ' is-add';
                        } else if (line.charAt(0) === '-') {
                            cls += ' is-del';
                        }
                        frag.appendChild(el('div', cls, line));
                    }
                    linesEl.appendChild(frag);
                }

                placeholder.hidden = true;
                container.hidden = false;
            })
            .catch(function (err) {
                placeholder.textContent = 'Failed to load diff: ' + err.message;
                placeholder.hidden = false;
            });
    }

    /* ── Event Bindings ────────────────────────────────────────────────────── */
    doc.querySelectorAll('[data-git-tab]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            switchTab(btn.getAttribute('data-git-tab'));
        });
    });

    doc.querySelectorAll('[data-git-subtab]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            switchSubTab(btn.getAttribute('data-git-subtab'));
        });
    });

    doc.querySelectorAll('[data-git-close-modal]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            closeModal(btn.getAttribute('data-git-close-modal'));
        });
    });

    ['gitConnModal', 'gitRepoModal', 'gitDiscoverModal'].forEach(function (id) {
        var modal = doc.getElementById(id);
        if (modal) {
            modal.addEventListener('mousedown', function (e) {
                if (e.target === modal) {
                    closeModal(id);
                }
            });
        }
    });

    doc.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            closeAllModals();
        }
    });

    var openConnBtn = doc.getElementById('gitOpenConnModalBtn');
    if (openConnBtn) { openConnBtn.addEventListener('click', openAddConnectionModal); }
    doc.querySelectorAll('[data-git-open-conn]').forEach(function (b) {
        b.addEventListener('click', openAddConnectionModal);
    });

    var openRepoBtn = doc.getElementById('gitOpenRepoModalBtn');
    if (openRepoBtn) { openRepoBtn.addEventListener('click', openAddRepoModal); }
    doc.querySelectorAll('[data-git-open-repo]').forEach(function (b) {
        b.addEventListener('click', openAddRepoModal);
    });

    var openDiscoverBtn = doc.getElementById('gitOpenDiscoverModalBtn');
    if (openDiscoverBtn) {
        openDiscoverBtn.addEventListener('click', function () { openDiscoverModal(''); });
    }
    doc.querySelectorAll('[data-git-open-discover]').forEach(function (b) {
        b.addEventListener('click', function () { openDiscoverModal(''); });
    });

    var refreshBtn = doc.getElementById('gitRefreshBtn');
    if (refreshBtn) { refreshBtn.addEventListener('click', loadWorkspace); }

    var repoSearch = doc.getElementById('gitRepoSearch');
    if (repoSearch) { repoSearch.addEventListener('input', renderRepositories); }
    var provFilter = doc.getElementById('gitProviderFilter');
    if (provFilter) { provFilter.addEventListener('change', renderRepositories); }
    var syncFilter = doc.getElementById('gitSyncFilter');
    if (syncFilter) { syncFilter.addEventListener('change', renderRepositories); }

    var connForm = doc.getElementById('gitConnForm');
    if (connForm) { connForm.addEventListener('submit', handleConnectionSubmit); }
    var connAuthType = doc.getElementById('gitConnAuthType');
    if (connAuthType) { connAuthType.addEventListener('change', updateConnectionFormFields); }
    var connProvider = doc.getElementById('gitConnProvider');
    if (connProvider) { connProvider.addEventListener('change', updateConnectionFormFields); }

    var repoForm = doc.getElementById('gitRepoForm');
    if (repoForm) { repoForm.addEventListener('submit', handleRepoSubmit); }
    var repoUrlInput = doc.getElementById('gitRepoUrl');
    if (repoUrlInput) {
        repoUrlInput.addEventListener('input', function () {
            var detected = detectProviderFromUrl(repoUrlInput.value);
            var provSel = doc.getElementById('gitRepoProvider');
            if (provSel && detected !== 'generic') {
                provSel.value = detected;
            }
        });
    }

    var discoverSearchBtn = doc.getElementById('gitDiscoverSearchBtn');
    if (discoverSearchBtn) {
        discoverSearchBtn.addEventListener('click', function () { runDiscoverSearch(1); });
    }
    var discoverSearchInput = doc.getElementById('gitDiscoverSearchInput');
    if (discoverSearchInput) {
        discoverSearchInput.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') {
                e.preventDefault();
                runDiscoverSearch(1);
            }
        });
    }
    var discoverConnSel = doc.getElementById('gitDiscoverConnSelect');
    if (discoverConnSel) {
        discoverConnSel.addEventListener('change', function () { runDiscoverSearch(1); });
    }
    var discoverPrevBtn = doc.getElementById('gitDiscoverPrevBtn');
    if (discoverPrevBtn) {
        discoverPrevBtn.addEventListener('click', function () {
            runDiscoverSearch(Math.max(1, state.discover.page - 1));
        });
    }
    var discoverNextBtn = doc.getElementById('gitDiscoverNextBtn');
    if (discoverNextBtn) {
        discoverNextBtn.addEventListener('click', function () {
            runDiscoverSearch(state.discover.page + 1);
        });
    }

    var inspBackBtn = doc.getElementById('gitInspectorBackBtn');
    if (inspBackBtn) {
        inspBackBtn.addEventListener('click', function () { switchTab('repos'); });
    }
    var inspSyncBtn = doc.getElementById('gitInspectorSyncBtn');
    if (inspSyncBtn) {
        inspSyncBtn.addEventListener('click', function () {
            if (state.selectedRepo) {
                syncRepository(state.selectedRepo.id, inspSyncBtn);
            }
        });
    }
    var refSelectEl = doc.getElementById('gitRefSelect');
    if (refSelectEl) {
        refSelectEl.addEventListener('change', function () {
            state.selectedRef = refSelectEl.value;
            state.treePath = '';
            state.selectedBlobPath = '';
            state.commits = [];
            state.selectedCommitSha = '';
            resetBlobViewer();
            resetDiffViewer();
            if (state.activeSubTab === 'commits') {
                loadCommits();
            } else {
                loadTree('');
            }
        });
    }

    var copyBtn = doc.getElementById('gitBlobCopyBtn');
    if (copyBtn) {
        copyBtn.addEventListener('click', function () {
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(state.currentBlobText || '').then(function () {
                    showToast('File contents copied to clipboard.', 'success');
                }, function () {
                    showToast('Clipboard write unavailable.', 'error');
                });
            } else {
                showToast('Clipboard requires a secure (HTTPS/localhost) context.', 'error');
            }
        });
    }

    /* ── Boot ──────────────────────────────────────────────────────────────── */
    loadWorkspace();
})();
