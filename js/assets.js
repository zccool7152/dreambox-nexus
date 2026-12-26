/*!
 * Dreambox Nexus — Asset Manager Console Controller (CSP-Safe, Zero Dependencies)
 *
 * Security invariants:
 * - Zero innerHTML, eval, or inline style attributes; every DOM element is created via
 *   createElement / textContent / setAttribute.
 * - All state-changing requests carry X-CSRF-Token and credentials: 'same-origin'.
 */
(function () {
    'use strict';

    var root = document.getElementById('assetManagerRoot');
    if (!root) { return; }

    var doc = document;
    var appBase = root.getAttribute('data-app-base') || '';
    var csrfToken = root.getAttribute('data-csrf') || '';
    var isAdmin = root.getAttribute('data-is-admin') === '1';
    var RING_CIRC = 119.38;

    var state = {
        telemetry: null,
        vaults: [],
        connections: [],
        assets: [],
        logs: [],
        activeVaultId: '',
        activeTab: 'catalog',
        viewMode: 'grid',
        inspectedAssetId: null,
        inspectedData: null,
        drawerTab: 'overview',
        lastCreatedShareUrl: null,
        browseConnId: null,
        editingConnId: null
    };

    // ── DOM Helpers ──────────────────────────────────────────────────────────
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

    function fmtBytes(bytes) {
        var b = Number(bytes || 0);
        if (b >= 1099511627776) { return (b / 1099511627776).toFixed(2) + ' TB'; }
        if (b >= 1073741824) { return (b / 1073741824).toFixed(2) + ' GB'; }
        if (b >= 1048576) { return (b / 1048576).toFixed(2) + ' MB'; }
        if (b >= 1024) { return (b / 1024).toFixed(1) + ' KB'; }
        return b + ' B';
    }

    function setRing(id, pct) {
        var c = doc.getElementById(id);
        if (!c) { return; }
        var clamped = Math.max(0, Math.min(100, Number(pct || 0)));
        var offset = RING_CIRC - (RING_CIRC * clamped / 100);
        c.setAttribute('stroke-dashoffset', offset.toFixed(2));
    }

    function showBanner(msg, type) {
        var b = doc.getElementById('astBanner');
        if (!b) { return; }
        b.textContent = msg;
        b.className = 'nx-ast-banner' + (type ? ' is-' + type : '');
        b.hidden = false;
        clearTimeout(b._timer);
        b._timer = setTimeout(function () { b.hidden = true; }, 6000);
    }

    function api(path, opts) {
        opts = opts || {};
        var headers = opts.headers ? Object.assign({}, opts.headers) : {};
        headers['Accept'] = 'application/json';
        if (opts.method && opts.method !== 'GET') {
            headers['X-CSRF-Token'] = csrfToken;
        }
        if (opts.json !== undefined) {
            headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(opts.json);
            delete opts.json;
        }
        opts.headers = headers;
        opts.credentials = 'same-origin';

        return fetch(appBase + path, opts).then(function (resp) {
            return resp.json().catch(function () { return {}; }).then(function (payload) {
                if (!resp.ok) {
                    if (resp.status === 413) {
                        throw new Error('File too large for web server (HTTP 413). Increase Nginx client_max_body_size and PHP upload_max_filesize/post_max_size to 32M.');
                    }
                    throw new Error(payload.message || ('Request failed (HTTP ' + resp.status + ')'));
                }
                return payload;
            });
        });
    }

    // ── Load Telemetry, Vaults & Assets ──────────────────────────────────────
    function loadAll() {
        return Promise.all([loadTelemetry(), loadAssets(), loadConnections()]).catch(function (err) {
            showBanner(err.message || 'Failed to load Asset Manager data.', 'err');
        });
    }

    function loadConnections() {
        return api('/api/v1/assets/connections').then(function (res) {
            state.connections = (res.data && res.data.connections) ? res.data.connections : [];
            var cnt = doc.getElementById('astTabCountExt');
            if (cnt) { cnt.textContent = String(state.connections.length); }
            populateConnectionSelects();
            renderExternalPanel();
        });
    }

    function loadTelemetry() {
        return api('/api/v1/assets/telemetry').then(function (res) {
            var t = res.data || {};
            state.telemetry = t;
            state.vaults = t.vaults || [];
            renderTelemetry(t);
            renderVaultRail();
            populateVaultSelect();
        });
    }

    function loadAssets() {
        var qs = [];
        if (state.activeVaultId) { qs.push('vault_id=' + encodeURIComponent(state.activeVaultId)); }
        var src = (doc.getElementById('astFilterSource') || {}).value || '';
        var mime = (doc.getElementById('astFilterMime') || {}).value || '';
        var enc = (doc.getElementById('astFilterEnc') || {}).value || '';
        var q = (doc.getElementById('astSearch') || {}).value || '';
        if (src) { qs.push('source_type=' + encodeURIComponent(src)); }
        if (mime) { qs.push('mime_group=' + encodeURIComponent(mime)); }
        if (enc !== '') { qs.push('encrypted=' + encodeURIComponent(enc)); }
        if (q.trim() !== '') { qs.push('q=' + encodeURIComponent(q.trim())); }

        var url = '/api/v1/assets' + (qs.length ? ('?' + qs.join('&')) : '');
        return api(url).then(function (res) {
            state.assets = (res.data && res.data.assets) ? res.data.assets : [];
            var cnt = doc.getElementById('astTabCountCatalog');
            if (cnt) { cnt.textContent = String(state.assets.length); }
            renderCatalog();
        });
    }

    function loadGlobalLogs() {
        var evt = (doc.getElementById('astLogEventFilter') || {}).value || '';
        var url = '/api/v1/assets/logs' + (evt ? ('?event_type=' + encodeURIComponent(evt)) : '');
        return api(url).then(function (res) {
            state.logs = (res.data && res.data.logs) ? res.data.logs : [];
            var cnt = doc.getElementById('astTabCountLogs');
            if (cnt) { cnt.textContent = String(state.logs.length); }
            renderGlobalLogs();
        });
    }

    function updateCapacityKpi() {
        var t = state.telemetry;
        if (!t) { return; }
        var p = t.partition || {};
        var cloud = t.cloud_storage || {};
        var lblNode = doc.getElementById('astKpiDiskLabel');
        var pctNode = doc.getElementById('astKpiDiskPct');
        var subNode = doc.getElementById('astKpiDiskSub');

        var activeVault = state.activeVaultId ? getVaultInfo(state.activeVaultId) : null;
        if (activeVault && activeVault.quota_is_cloud && activeVault.vault_available_capacity_bytes > 0) {
            var vPct = activeVault.quota_pct || 0;
            setRing('astRingDisk', vPct);
            if (lblNode) { lblNode.textContent = activeVault.name + ' (' + providerLabel(activeVault.mounted_provider) + ')'; }
            pctNode.textContent = fmtBytes(activeVault.cloud_free_bytes) + ' open';
            subNode.textContent = fmtBytes(activeVault.disk_bytes) + ' in folder · ' + fmtBytes(activeVault.cloud_other_used_bytes) + ' used elsewhere (of ' + fmtBytes(activeVault.cloud_total_bytes) + ')';
            return;
        }

        if (!state.activeVaultId && cloud.total_bytes > 0) {
            var combTotal = Number(p.total_bytes || 0) + Number(cloud.total_bytes || 0);
            var combUsed = Number(p.used_bytes || 0) + Number(cloud.used_bytes || 0);
            var combFree = Math.max(0, combTotal - combUsed);
            var combPct = combTotal > 0 ? Number(((combUsed / combTotal) * 100).toFixed(2)) : 0;
            setRing('astRingDisk', combPct);
            if (lblNode) { lblNode.textContent = 'Total Storage (Local + Cloud)'; }
            pctNode.textContent = combPct + '%';
            subNode.textContent = fmtBytes(combFree) + ' free of ' + fmtBytes(combTotal);
            return;
        }

        var diskPct = p.used_pct || 0;
        setRing('astRingDisk', diskPct);
        if (lblNode) { lblNode.textContent = 'Local Disk Partition'; }
        pctNode.textContent = diskPct + '%';
        subNode.textContent = fmtBytes(p.free_bytes) + ' free of ' + fmtBytes(p.total_bytes);
    }

    // ── Render Telemetry HUD ─────────────────────────────────────────────────
    function renderTelemetry(t) {
        var p = t.partition || {};
        var c = t.catalog || {};
        var s = t.shares || {};
        var ig = t.integrity || {};
        var bySource = t.by_source || {};
        var byMime = t.by_mime_group || {};
        var cloud = t.cloud_storage || {};

        updateCapacityKpi();

        setRing('astRingCatalog', c.total_assets > 0 ? Math.min(100, c.total_assets * 4) : 0);
        doc.getElementById('astKpiTotal').textContent = String(c.total_assets || 0);
        doc.getElementById('astKpiCatalogSub').textContent = fmtBytes(c.total_disk_bytes) + ' stored · ' + (c.total_downloads || 0) + ' downloads';

        var encPct = c.encrypted_pct || 0;
        setRing('astRingEnc', encPct);
        doc.getElementById('astKpiEncPct').textContent = encPct + '%';
        doc.getElementById('astKpiEncSub').textContent = (c.encrypted_count || 0) + ' of ' + (c.total_assets || 0) + ' encrypted';

        var totalShares = (s.active || 0) + (s.burned || 0) + (s.expired || 0) + (s.revoked || 0);
        setRing('astRingShares', totalShares > 0 ? ((s.active || 0) / totalShares) * 100 : 0);
        doc.getElementById('astKpiShares').textContent = String(s.active || 0) + ' active';
        doc.getElementById('astKpiSharesSub').textContent = (s.one_time_active || 0) + ' one-time · ' + (s.burned || 0) + ' burned';

        doc.getElementById('astChipPerms').textContent = 'Mode: ' + (p.root_permissions_octal || '0700');
        var verChip = doc.getElementById('astChipVerified');
        verChip.textContent = 'SHA-256 Verified: ' + (ig.verified || 0) + (ig.mismatch || ig.missing ? (' · Issues: ' + ((ig.mismatch || 0) + (ig.missing || 0))) : '');
        verChip.className = 'nx-ast-chip ' + ((ig.mismatch || ig.missing) ? 'nx-ast-chip--danger' : 'nx-ast-chip--enc');

        var pmCount = (bySource.pm_attachment && bySource.pm_attachment.count) ? bySource.pm_attachment.count : 0;
        doc.getElementById('astChipPm').textContent = 'Ticket Attachments: ' + pmCount;

        var orphans = c.orphaned_disk_files || 0;
        var orphChip = doc.getElementById('astChipOrphans');
        orphChip.textContent = 'Orphan Disk Files: ' + orphans;
        orphChip.className = 'nx-ast-chip' + (orphans > 0 ? ' nx-ast-chip--warn' : '');

        var mimeStrip = doc.getElementById('astMimeStrip');
        clear(mimeStrip);
        (cloud.providers || []).forEach(function (cp) {
            mimeStrip.appendChild(el('span', 'nx-ast-chip nx-ast-chip--pm', cp.name + ': ' + fmtBytes(cp.free_bytes) + ' free / ' + fmtBytes(cp.total_bytes)));
        });
        ['image', 'document', 'text', 'archive', 'other'].forEach(function (key) {
            var info = byMime[key];
            if (!info || !info.count) { return; }
            mimeStrip.appendChild(el('span', 'nx-ast-chip', key.toUpperCase() + ': ' + info.count + ' (' + fmtBytes(info.bytes) + ')'));
        });
    }

    // ── Render Vault Sidebar ─────────────────────────────────────────────────
    function renderVaultRail() {
        var list = doc.getElementById('astVaultList');
        clear(list);

        var totalCount = state.telemetry && state.telemetry.catalog ? state.telemetry.catalog.total_assets : state.assets.length;
        var totalBytes = state.telemetry && state.telemetry.catalog ? state.telemetry.catalog.total_disk_bytes : 0;

        var allBtn = el('button', 'nx-ast-vault-btn' + (state.activeVaultId === '' ? ' is-active' : ''));
        allBtn.type = 'button';
        var allTop = el('div', 'nx-ast-vault-top');
        allTop.appendChild(el('span', '', 'All Vaults'));
        allTop.appendChild(el('span', 'nx-ast-badge nx-ast-badge--muted', String(totalCount)));
        allBtn.appendChild(allTop);
        var allMeta = el('div', 'nx-ast-vault-meta');
        allMeta.appendChild(el('span', '', 'Unified catalog'));
        allMeta.appendChild(el('span', '', fmtBytes(totalBytes)));
        allBtn.appendChild(allMeta);
        allBtn.addEventListener('click', function () {
            selectVault('');
        });
        list.appendChild(allBtn);

        state.vaults.forEach(function (v) {
            var btn = el('button', 'nx-ast-vault-btn' + (state.activeVaultId === v.id ? ' is-active' : ''));
            btn.type = 'button';
            var top = el('div', 'nx-ast-vault-top');
            top.appendChild(el('span', '', v.name));
            if (v.mounted_provider) {
                top.appendChild(el('span', 'nx-ast-provider-pill nx-ast-provider-pill--' + v.mounted_provider, v.mounted_provider.replace('_blob', '')));
            } else if (v.default_encrypted) {
                top.appendChild(el('span', 'nx-ast-badge nx-ast-badge--ok', 'AES-256'));
            } else {
                top.appendChild(el('span', 'nx-ast-badge nx-ast-badge--muted', String(v.asset_count || 0)));
            }
            btn.appendChild(top);

            var meta = el('div', 'nx-ast-vault-meta');
            meta.appendChild(el('span', '', (v.asset_count || 0) + ' files · ' + fmtBytes(v.disk_bytes || 0)));
            meta.appendChild(el('span', '', v.quota_is_cloud
                ? (fmtBytes(v.cloud_free_bytes) + ' open')
                : ((v.quota_pct || 0) + '% quota')));
            btn.appendChild(meta);

            var svgBar = doc.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svgBar.setAttribute('viewBox', '0 0 100 4');
            svgBar.setAttribute('width', '100%');
            svgBar.setAttribute('height', '4');
            svgBar.setAttribute('aria-hidden', 'true');
            var track = doc.createElementNS('http://www.w3.org/2000/svg', 'rect');
            track.setAttribute('width', '100');
            track.setAttribute('height', '4');
            track.setAttribute('rx', '2');
            track.setAttribute('fill', '#e2e8f0');
            var fill = doc.createElementNS('http://www.w3.org/2000/svg', 'rect');
            fill.setAttribute('width', String(Math.min(100, Math.max(0, Number(v.quota_pct || 0)))));
            fill.setAttribute('height', '4');
            fill.setAttribute('rx', '2');
            fill.setAttribute('fill', v.default_encrypted ? '#10b981' : '#0284c7');
            svgBar.appendChild(track);
            svgBar.appendChild(fill);
            btn.appendChild(svgBar);

            btn.addEventListener('click', function () {
                selectVault(v.id);
            });
            list.appendChild(btn);
        });
    }

    function selectVault(vaultId) {
        state.activeVaultId = vaultId;
        if (state.activeTab !== 'catalog') {
            state.activeTab = 'catalog';
            doc.querySelectorAll('[data-ast-tab]').forEach(function (b) {
                var active = b.getAttribute('data-ast-tab') === 'catalog';
                b.classList.toggle('is-active', active);
                b.setAttribute('aria-selected', active ? 'true' : 'false');
            });
            doc.getElementById('astPanelCatalog').hidden = false;
            doc.getElementById('astPanelExternal').hidden = true;
            doc.getElementById('astPanelLogs').hidden = true;
        }
        renderVaultRail();
        updateCapacityKpi();
        loadAssets().catch(function (err) {
            showBanner(err.message || 'Failed to load vault assets.', 'err');
        });
    }

    function populateConnectionSelects() {
        var sel = doc.getElementById('astVltConn');
        if (sel) {
            var prev = sel.value;
            clear(sel);
            var localOpt = el('option', '', 'Local Private Disk (0700)');
            localOpt.value = '';
            sel.appendChild(localOpt);
            state.connections.forEach(function (c) {
                var opt = el('option', '', c.name + ' [' + c.provider.toUpperCase() + ']');
                opt.value = c.id;
                sel.appendChild(opt);
            });
            if (prev) { sel.value = prev; }
        }
    }

    function providerLabel(key) {
        var map = { s3: 'AWS S3 / Compatible', gdrive: 'Google Drive', azure_blob: 'Azure Blob', webdav: 'WebDAV / Nextcloud', sftp: 'SFTP' };
        return map[key] || key;
    }

    function renderExternalPanel() {
        var grid = doc.getElementById('astExtConnGrid');
        if (grid) {
            clear(grid);
            if (!state.connections.length) {
                grid.appendChild(el('div', 'nx-ast-empty', 'No external storage providers connected yet. Click "+ Add Provider" to connect AWS S3, Cloudflare R2, Google Drive, Azure Blob, WebDAV, or SFTP.'));
            } else {
                state.connections.forEach(function (c) {
                    var card = el('article', 'nx-ast-conn-card');
                    var head = el('div', 'nx-ast-conn-head');
                    var left = el('div');
                    left.appendChild(el('h4', 'nx-ast-conn-title', c.name));
                    var sub = el('div', 'nx-ast-list-sub');
                    sub.appendChild(el('span', 'nx-ast-provider-pill nx-ast-provider-pill--' + c.provider, providerLabel(c.provider)));
                    left.appendChild(sub);
                    head.appendChild(left);

                    var stCls = c.status === 'connected' ? 'nx-ast-badge--ok' : (c.status === 'error' ? 'nx-ast-badge--danger' : 'nx-ast-badge--muted');
                    head.appendChild(el('span', 'nx-ast-badge ' + stCls, (c.status || 'unverified').toUpperCase() + (c.last_latency_ms ? (' · ' + c.last_latency_ms + 'ms') : '')));
                    card.appendChild(head);

                    var meta = el('div', 'nx-ast-conn-meta nx-ast-mono');
                    if (c.bucket_or_root) { meta.appendChild(el('div', '', 'Target: ' + c.bucket_or_root + (c.base_prefix ? ('/' + c.base_prefix) : ''))); }
                    if (c.endpoint_url) { meta.appendChild(el('div', '', 'Endpoint: ' + c.endpoint_url)); }
                    if (c.region) { meta.appendChild(el('div', '', 'Region: ' + c.region)); }
                    meta.appendChild(el('div', '', 'Credentials: AES-256-GCM (' + (c.secret_hint || 'encrypted') + ')'));
                    if (c.config && c.config.quota_limit_bytes > 0) {
                        var qLim = Number(c.config.quota_limit_bytes);
                        var qUsed = Number(c.config.quota_used_bytes || 0);
                        var qFree = Math.max(0, qLim - qUsed);
                        meta.appendChild(el('div', 'nx-ast-badge nx-ast-badge--ok', 'Cloud Storage: ' + fmtBytes(qUsed) + ' used · ' + fmtBytes(qFree) + ' free of ' + fmtBytes(qLim)));
                    }
                    if (c.last_error) {
                        meta.appendChild(el('div', 'nx-ast-badge nx-ast-badge--danger', 'Last Error: ' + c.last_error));
                    }
                    card.appendChild(meta);

                    var actions = el('div', 'nx-ast-conn-actions');
                    var verBtn = el('button', 'btn btn-secondary btn-sm', 'Verify Connection');
                    verBtn.type = 'button';
                    verBtn.addEventListener('click', function () {
                        verBtn.disabled = true;
                        verBtn.textContent = 'Testing…';
                        api('/api/v1/assets/connections/' + encodeURIComponent(c.id) + '/verify', { method: 'POST' }).then(function (res) {
                            showBanner(res.message || 'Verification complete.', res.data && res.data.verification && res.data.verification.ok ? 'ok' : 'err');
                            loadAll();
                        }).catch(function (err) {
                            verBtn.disabled = false;
                            verBtn.textContent = 'Verify Connection';
                            showBanner(err.message, 'err');
                        });
                    });
                    actions.appendChild(verBtn);

                    var browseBtn = el('button', 'btn btn-primary btn-sm', 'Browse & Import');
                    browseBtn.type = 'button';
                    browseBtn.addEventListener('click', function () {
                        openRemoteBrowser(c);
                    });
                    actions.appendChild(browseBtn);

                    if (isAdmin) {
                        var editBtn = el('button', 'btn btn-secondary btn-sm', 'Edit');
                        editBtn.type = 'button';
                        editBtn.addEventListener('click', function () {
                            openEditConnectionModal(c);
                        });
                        actions.appendChild(editBtn);

                        var delBtn = el('button', 'btn btn-danger btn-sm', 'Remove');
                        delBtn.type = 'button';
                        delBtn.addEventListener('click', function () {
                            if (!window.confirm('Remove external storage connection "' + c.name + '" and scrub its encrypted credentials?')) { return; }
                            api('/api/v1/assets/connections/' + encodeURIComponent(c.id), { method: 'DELETE' }).then(function (res) {
                                showBanner(res.message || 'Connection removed.', 'ok');
                                loadAll();
                            }).catch(function (err) {
                                showBanner(err.message, 'err');
                            });
                        });
                        actions.appendChild(delBtn);
                    }
                    card.appendChild(actions);
                    grid.appendChild(card);
                });
            }
        }

        renderVaultMounts();
    }

    function renderVaultMounts() {
        var list = doc.getElementById('astVaultMountsList');
        if (!list) { return; }
        clear(list);
        state.vaults.forEach(function (v) {
            if (v.id === 'vlt_pm_attachments') { return; }
            var row = el('div', 'nx-ast-mount-row');
            var titleBox = el('div');
            titleBox.appendChild(el('div', 'nx-ast-list-title', v.name));
            titleBox.appendChild(el('div', 'nx-ast-list-sub', v.default_encrypted ? 'Zero-Knowledge AES-256-GCM default' : 'Optional encryption'));
            row.appendChild(titleBox);

            var sel = el('select', 'nx-ast-select');
            var loc = el('option', '', 'Local Private Disk (0700)');
            loc.value = '';
            sel.appendChild(loc);
            state.connections.forEach(function (c) {
                var o = el('option', '', c.name + ' [' + c.provider.toUpperCase() + ']');
                o.value = c.id;
                if (v.storage_connection_id === c.id) { o.selected = true; }
                sel.appendChild(o);
            });
            row.appendChild(sel);

            var prefIn = el('input', 'nx-ast-input');
            prefIn.type = 'text';
            prefIn.placeholder = 'Remote prefix (optional)';
            prefIn.value = v.remote_prefix || '';
            row.appendChild(prefIn);

            var saveBtn = el('button', 'btn btn-secondary btn-sm', 'Save Mount');
            saveBtn.type = 'button';
            saveBtn.addEventListener('click', function () {
                saveBtn.disabled = true;
                api('/api/v1/assets/vaults/' + encodeURIComponent(v.id) + '/mount', {
                    method: 'PATCH',
                    json: {
                        storage_connection_id: sel.value || null,
                        remote_prefix: prefIn.value.trim()
                    }
                }).then(function (res) {
                    saveBtn.disabled = false;
                    showBanner(res.message || 'Vault mount updated.', 'ok');
                    loadAll();
                }).catch(function (err) {
                    saveBtn.disabled = false;
                    showBanner(err.message, 'err');
                });
            });
            row.appendChild(saveBtn);
            list.appendChild(row);
        });
    }

    function openRemoteBrowser(conn) {
        state.browseConnId = conn.id;
        doc.getElementById('astBrowseModalTitle').textContent = 'Browse Remote: ' + conn.name + ' (' + providerLabel(conn.provider) + ')';
        var impSel = doc.getElementById('astImportVault');
        if (impSel) {
            clear(impSel);
            state.vaults.forEach(function (v) {
                if (v.id === 'vlt_pm_attachments') { return; }
                var o = el('option', '', v.name + (v.default_encrypted ? ' (Encrypted)' : ''));
                o.value = v.id;
                impSel.appendChild(o);
            });
        }
        doc.getElementById('astBrowsePrefix').value = '';
        doc.getElementById('astBrowseModal').hidden = false;
        fetchRemoteListing();
    }

    function fetchRemoteListing() {
        if (!state.browseConnId) { return; }
        var list = doc.getElementById('astBrowseList');
        clear(list);
        list.appendChild(el('div', 'nx-ast-empty', 'Querying remote storage provider…'));

        var pref = (doc.getElementById('astBrowsePrefix') || {}).value || '';
        api('/api/v1/assets/connections/' + encodeURIComponent(state.browseConnId) + '/browse?prefix=' + encodeURIComponent(pref.trim())).then(function (res) {
            var items = (res.data && res.data.items) ? res.data.items : [];
            clear(list);
            if (!items.length) {
                list.appendChild(el('div', 'nx-ast-empty', 'No objects found at this prefix/folder.'));
                return;
            }
            items.forEach(function (item) {
                var row = el('div', 'nx-ast-list-item');
                var info = el('div', 'nx-ast-list-info');
                info.appendChild(el('div', 'nx-ast-list-title', (item.is_dir ? '[DIR] ' : '') + item.name));
                info.appendChild(el('div', 'nx-ast-list-sub nx-ast-mono', item.remote_key + ' · ' + fmtBytes(item.size_bytes) + (item.modified_at ? (' · ' + item.modified_at) : '')));
                row.appendChild(info);

                if (item.is_dir) {
                    var openBtn = el('button', 'btn btn-secondary btn-sm', 'Open Folder');
                    openBtn.type = 'button';
                    openBtn.addEventListener('click', function () {
                        doc.getElementById('astBrowsePrefix').value = item.remote_key;
                        fetchRemoteListing();
                    });
                    row.appendChild(openBtn);
                } else {
                    var impBtn = el('button', 'btn btn-primary btn-sm', 'Import');
                    impBtn.type = 'button';
                    impBtn.addEventListener('click', function () {
                        impBtn.disabled = true;
                        impBtn.textContent = 'Importing…';
                        api('/api/v1/assets/connections/' + encodeURIComponent(state.browseConnId) + '/import', {
                            method: 'POST',
                            json: {
                                remote_key: item.remote_key,
                                filename: item.name,
                                vault_id: doc.getElementById('astImportVault').value,
                                mode: doc.getElementById('astImportMode').value
                            }
                        }).then(function (r) {
                            impBtn.textContent = 'Imported ✓';
                            showBanner(r.message || 'Imported into Asset Manager.', 'ok');
                            loadAll();
                        }).catch(function (err) {
                            impBtn.disabled = false;
                            impBtn.textContent = 'Import';
                            showBanner(err.message, 'err');
                        });
                    });
                    row.appendChild(impBtn);
                }
                list.appendChild(row);
            });
        }).catch(function (err) {
            clear(list);
            list.appendChild(el('div', 'nx-ast-empty', err.message || 'Failed to list remote storage.'));
        });
    }

    function populateVaultSelect() {
        var sel = doc.getElementById('astUpVault');
        if (!sel) { return; }
        var prev = sel.value;
        clear(sel);
        state.vaults.forEach(function (v) {
            if (v.id === 'vlt_pm_attachments') { return; }
            var opt = el('option', '', v.name + (v.default_encrypted ? ' (Encrypted Default)' : ''));
            opt.value = v.id;
            sel.appendChild(opt);
        });
        if (prev) { sel.value = prev; }
        syncDefaultEncryptCheckbox();
    }

    function syncDefaultEncryptCheckbox() {
        var sel = doc.getElementById('astUpVault');
        var chk = doc.getElementById('astUpEncrypt');
        if (!sel || !chk) { return; }
        var found = state.vaults.find(function (v) { return v.id === sel.value; });
        if (found) {
            chk.checked = !!found.default_encrypted;
        }
    }

    // ── Render Asset Catalog (Grid & Table) ──────────────────────────────────
    function vaultNameById(id) {
        var v = state.vaults.find(function (x) { return x.id === id; });
        return v ? v.name : id;
    }

    function renderCatalog() {
        var grid = doc.getElementById('astCatalogGrid');
        var tableWrap = doc.getElementById('astCatalogTableWrap');
        var tbody = doc.getElementById('astCatalogTableBody');

        grid.hidden = state.viewMode !== 'grid';
        tableWrap.hidden = state.viewMode !== 'table';

        clear(grid);
        clear(tbody);

        if (!state.assets.length) {
            if (state.viewMode === 'grid') {
                grid.appendChild(el('div', 'nx-ast-empty', 'No assets match the current filters. Drop a file above or click "+ Upload Asset".'));
            } else {
                var tr = el('tr');
                var td = el('td', 'nx-ast-empty', 'No assets match the current filters.');
                td.colSpan = 7;
                tr.appendChild(td);
                tbody.appendChild(tr);
            }
            return;
        }

        if (state.viewMode === 'grid') {
            state.assets.forEach(function (a) {
                var card = el('article', 'nx-ast-card');
                card.addEventListener('click', function () { openInspector(a.id); });

                var thumb = el('div', 'nx-ast-thumb');
                if (a.mime_group === 'image' && a.mime_type !== 'image/svg+xml') {
                    thumb.classList.add('is-loading');
                    var img = el('img');
                    img.src = appBase + '/api/v1/assets/' + encodeURIComponent(a.id) + '/download?inline=1';
                    img.alt = a.original_filename;
                    img.loading = 'lazy';
                    img.addEventListener('load', function () { thumb.classList.remove('is-loading'); });
                    img.addEventListener('error', function () {
                        thumb.classList.remove('is-loading');
                        if (img.parentNode) { img.parentNode.removeChild(img); }
                        var fallback = el('div', 'nx-ast-thumb-icon');
                        fallback.appendChild(el('span', '', (a.extension || 'IMG').toUpperCase()));
                        fallback.appendChild(el('span', '', 'Preview unavailable'));
                        thumb.insertBefore(fallback, thumb.firstChild);
                    });
                    thumb.appendChild(img);
                } else {
                    var ico = el('div', 'nx-ast-thumb-icon');
                    ico.appendChild(el('span', '', (a.extension || 'FILE').toUpperCase()));
                    ico.appendChild(el('span', '', a.mime_type));
                    thumb.appendChild(ico);
                }

                var badges = el('div', 'nx-ast-thumb-badges');
                if (a.is_encrypted) {
                    badges.appendChild(el('span', 'nx-ast-badge nx-ast-badge--enc', 'AES-256'));
                } else {
                    badges.appendChild(el('span', 'nx-ast-badge', (a.classification || 'internal').toUpperCase()));
                }
                if (a.source_type === 'pm_attachment') {
                    badges.appendChild(el('span', 'nx-ast-badge nx-ast-badge--pm', a.linked_task_key || 'TICKET'));
                }
                thumb.appendChild(badges);
                card.appendChild(thumb);

                var body = el('div', 'nx-ast-card-body');
                var name = el('div', 'nx-ast-card-name', a.original_filename);
                name.title = a.original_filename;
                body.appendChild(name);

                var meta = el('div', 'nx-ast-card-meta');
                meta.appendChild(el('span', '', fmtBytes(a.size_bytes)));
                meta.appendChild(el('span', '', vaultNameById(a.vault_id)));
                body.appendChild(meta);
                card.appendChild(body);

                var foot = el('div', 'nx-ast-card-foot');
                var igBadge = el('span', 'nx-ast-badge ' + (a.integrity_status === 'verified' ? 'nx-ast-badge--ok' : 'nx-ast-badge--danger'), a.integrity_status === 'verified' ? 'SHA-256 OK' : a.integrity_status);
                foot.appendChild(igBadge);

                var dlBtn = el('a', 'btn btn-secondary btn-sm', 'Download');
                dlBtn.href = appBase + '/api/v1/assets/' + encodeURIComponent(a.id) + '/download';
                dlBtn.addEventListener('click', function (ev) { ev.stopPropagation(); });
                foot.appendChild(dlBtn);

                card.appendChild(foot);
                grid.appendChild(card);
            });
        } else {
            state.assets.forEach(function (a) {
                var tr = el('tr');
                var tdName = el('td');
                var link = el('button', 'btn btn-secondary btn-sm', a.original_filename);
                link.type = 'button';
                link.addEventListener('click', function () { openInspector(a.id); });
                tdName.appendChild(link);
                tr.appendChild(tdName);

                var srcLabel = a.source_type === 'pm_attachment' ? ('Ticket ' + (a.linked_task_key || '')) : vaultNameById(a.vault_id);
                tr.appendChild(el('td', '', srcLabel));
                tr.appendChild(el('td', 'nx-ast-mono', fmtBytes(a.size_bytes) + ' (' + fmtBytes(a.disk_bytes) + ')'));

                var tdSec = el('td');
                tdSec.appendChild(el('span', 'nx-ast-badge ' + (a.is_encrypted ? 'nx-ast-badge--ok' : 'nx-ast-badge--muted'), a.is_encrypted ? 'AES-256-GCM' : a.visibility));
                tr.appendChild(tdSec);

                var tdIg = el('td');
                tdIg.appendChild(el('span', 'nx-ast-badge ' + (a.integrity_status === 'verified' ? 'nx-ast-badge--ok' : 'nx-ast-badge--danger'), a.integrity_status));
                tr.appendChild(tdIg);

                tr.appendChild(el('td', '', String(a.download_count || 0)));

                var tdAct = el('td');
                var inspBtn = el('button', 'btn btn-secondary btn-sm', 'Inspect');
                inspBtn.type = 'button';
                inspBtn.addEventListener('click', function () { openInspector(a.id); });
                tdAct.appendChild(inspBtn);
                tr.appendChild(tdAct);

                tbody.appendChild(tr);
            });
        }
    }

    // ── Render Global Deep Access Logs ───────────────────────────────────────
    function renderGlobalLogs() {
        var tbody = doc.getElementById('astGlobalLogsBody');
        clear(tbody);
        if (!state.logs.length) {
            var tr = el('tr');
            var td = el('td', 'nx-ast-empty', 'No audit events recorded yet.');
            td.colSpan = 7;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }
        state.logs.forEach(function (l) {
            var tr = el('tr');
            tr.appendChild(el('td', 'nx-ast-mono', l.created_at || ''));
            var tdEv = el('td');
            var cls = (l.event_type || '').indexOf('shred') >= 0 || (l.event_type || '').indexOf('denied') >= 0 || (l.event_type || '').indexOf('failed') >= 0
                ? 'nx-ast-badge--danger'
                : ((l.event_type || '').indexOf('burned') >= 0 ? 'nx-ast-badge--warn' : 'nx-ast-badge--ok');
            tdEv.appendChild(el('span', 'nx-ast-badge ' + cls, l.event_type || ''));
            tr.appendChild(tdEv);
            tr.appendChild(el('td', 'nx-ast-mono', (l.actor_id || 'anonymous') + ' (' + (l.actor_type || '') + ')'));
            tr.appendChild(el('td', 'nx-ast-mono', l.ip_address || '—'));
            tr.appendChild(el('td', 'nx-ast-mono', (l.status_code || 200) + ' · ' + fmtBytes(l.bytes_transferred || 0)));
            tr.appendChild(el('td', 'nx-ast-mono', (l.trace_id || '').slice(0, 12)));
            tr.appendChild(el('td', 'nx-ast-mono', JSON.stringify(l.details || {})));
            tbody.appendChild(tr);
        });
    }

    // ── Slide-Over Asset Inspector Drawer ────────────────────────────────────
    function openInspector(assetId) {
        state.inspectedAssetId = assetId;
        state.lastCreatedShareUrl = null;
        var backdrop = doc.getElementById('astDrawerBackdrop');
        backdrop.hidden = false;
        var body = doc.getElementById('astDrawerBody');
        clear(body);
        body.appendChild(el('div', 'nx-ast-empty', 'Loading asset telemetry, ACLs, shares & logs…'));

        api('/api/v1/assets/' + encodeURIComponent(assetId)).then(function (res) {
            state.inspectedData = res.data;
            renderDrawer();
        }).catch(function (err) {
            showBanner(err.message || 'Failed to inspect asset.', 'err');
            closeInspector();
        });
    }

    function closeInspector() {
        doc.getElementById('astDrawerBackdrop').hidden = true;
        state.inspectedAssetId = null;
        state.inspectedData = null;
    }

    function renderDrawer() {
        if (!state.inspectedData) { return; }
        var a = state.inspectedData.asset;
        var v = state.inspectedData.vault || {};
        var eff = a.effective_permissions || {};

        doc.getElementById('astDrawerTitle').textContent = a.original_filename;
        doc.getElementById('astDrawerSub').textContent = a.id + ' · ' + (v.name || a.vault_id) + ' · ' + a.mime_type + ' · ' + fmtBytes(a.size_bytes);

        doc.querySelectorAll('[data-drawer-tab]').forEach(function (btn) {
            btn.classList.toggle('is-active', btn.getAttribute('data-drawer-tab') === state.drawerTab);
        });

        var body = doc.getElementById('astDrawerBody');
        clear(body);

        if (state.drawerTab === 'overview') {
            renderDrawerOverview(body, a, state.inspectedData.disk || {}, eff);
        } else if (state.drawerTab === 'permissions') {
            renderDrawerPermissions(body, a, state.inspectedData.permissions || [], eff);
        } else if (state.drawerTab === 'shares') {
            renderDrawerShares(body, a, state.inspectedData.shares || [], eff);
        } else if (state.drawerTab === 'logs') {
            renderDrawerLogs(body, state.inspectedData.logs || []);
        }
    }

    function renderDrawerOverview(body, a, disk, eff) {
        if (a.mime_group === 'image' && a.mime_type !== 'image/svg+xml') {
            var preview = el('div', 'nx-ast-preview-box');
            var img = el('img');
            img.src = appBase + '/api/v1/assets/' + encodeURIComponent(a.id) + '/download?inline=1';
            img.alt = a.original_filename;
            img.addEventListener('error', function () {
                if (img.parentNode) { img.parentNode.removeChild(img); }
                var fallback = el('div', 'nx-ast-thumb-icon');
                fallback.appendChild(el('span', '', (a.extension || 'IMG').toUpperCase()));
                fallback.appendChild(el('span', '', 'Preview unavailable'));
                preview.appendChild(fallback);
            });
            preview.appendChild(img);
            body.appendChild(preview);
        }

        // Quick Actions Bar
        var actions = el('div', 'nx-ast-action-bar');
        if (eff.download) {
            var dl = el('a', 'btn btn-primary btn-sm', 'Download File');
            dl.href = appBase + '/api/v1/assets/' + encodeURIComponent(a.id) + '/download';
            actions.appendChild(dl);
        }
        var verifyBtn = el('button', 'btn btn-secondary btn-sm', 'Verify SHA-256');
        verifyBtn.type = 'button';
        verifyBtn.addEventListener('click', function () {
            verifyBtn.disabled = true;
            api('/api/v1/assets/' + encodeURIComponent(a.id) + '/verify', { method: 'POST' }).then(function (res) {
                showBanner(res.message || 'Integrity check complete.', res.data.integrity.status === 'verified' ? 'ok' : 'err');
                openInspector(a.id);
                loadTelemetry();
            }).catch(function (err) {
                verifyBtn.disabled = false;
                showBanner(err.message, 'err');
            });
        });
        actions.appendChild(verifyBtn);

        if (a.source_type === 'pm_attachment' && a.linked_project_id) {
            var ticketLink = el('a', 'btn btn-secondary btn-sm', 'Open Ticket ' + (a.linked_task_key || ''));
            ticketLink.href = appBase + '/projects/' + encodeURIComponent(a.linked_project_id) + '/board/';
            actions.appendChild(ticketLink);
        }

        if (eff.shred) {
            var shredBtn = el('button', 'btn btn-danger btn-sm', 'Cryptographic Shred');
            shredBtn.type = 'button';
            shredBtn.addEventListener('click', function () {
                if (!window.confirm('Permanently overwrite and shred "' + a.original_filename + '" on disk and revoke all share links? This cannot be undone.')) {
                    return;
                }
                api('/api/v1/assets/' + encodeURIComponent(a.id), { method: 'DELETE' }).then(function (res) {
                    showBanner(res.message || 'Asset shredded.', 'ok');
                    closeInspector();
                    loadAll();
                }).catch(function (err) {
                    showBanner(err.message, 'err');
                });
            });
            actions.appendChild(shredBtn);
        }
        body.appendChild(actions);

        // Disk & Integrity Info Section
        var diskSec = el('div', 'nx-ast-section');
        diskSec.appendChild(el('h3', 'nx-ast-section-title', 'Disk Telemetry & Integrity'));
        var kv = el('div', 'nx-ast-kv-grid');
        var pairs = [
            ['Storage Path', disk.rel_path || a.storage_rel_path || '—'],
            ['Disk Mode / Inode', (disk.permissions_octal || '—') + ' · ino ' + (disk.inode || '—')],
            ['Plain / Disk Size', fmtBytes(a.size_bytes) + ' / ' + fmtBytes(disk.disk_bytes || a.disk_bytes)],
            ['Encryption At Rest', a.is_encrypted ? ('AES-256-GCM (' + (a.encryption_algo || 'aead') + ')') : 'Standard (0600 Private Disk)'],
            ['Integrity Status', (a.integrity_status || 'unknown').toUpperCase() + (a.last_verified_at ? (' · ' + a.last_verified_at) : '')],
            ['Downloads / Last Access', String(a.download_count || 0) + ' · ' + (a.last_accessed_at || 'Never')],
            ['Owner', a.owner_id + ' (' + a.owner_type + ')'],
            ['Source', a.source_type === 'pm_attachment' ? ('PM Ticket ' + (a.linked_task_key || a.linked_task_id || '')) : 'Direct Upload']
        ];
        pairs.forEach(function (pair) {
            var item = el('div', 'nx-ast-kv');
            item.appendChild(el('span', 'nx-ast-kv-label', pair[0]));
            item.appendChild(el('span', 'nx-ast-kv-val nx-ast-mono', pair[1]));
            kv.appendChild(item);
        });
        diskSec.appendChild(kv);

        var hashBox = el('div', 'nx-ast-kv');
        hashBox.appendChild(el('span', 'nx-ast-kv-label', 'SHA-256 Digest'));
        hashBox.appendChild(el('span', 'nx-ast-kv-val nx-ast-mono', a.sha256_hash || '—'));
        diskSec.appendChild(hashBox);
        body.appendChild(diskSec);

        // Metadata & Encryption Controls (if manager)
        if (eff.manage) {
            var editSec = el('div', 'nx-ast-section');
            editSec.appendChild(el('h3', 'nx-ast-section-title', 'Metadata & Security Controls'));
            var form = el('form');

            var rName = el('div', 'nx-ast-form-row');
            rName.appendChild(el('label', 'nx-ast-label', 'Display Filename'));
            var inName = el('input', 'nx-ast-input');
            inName.type = 'text';
            inName.value = a.original_filename;
            rName.appendChild(inName);
            form.appendChild(rName);

            var grid = el('div', 'nx-ast-form-grid');
            var rVis = el('div', 'nx-ast-form-row');
            rVis.appendChild(el('label', 'nx-ast-label', 'Visibility'));
            var selVis = el('select', 'nx-ast-select');
            ['private', 'team', 'restricted'].forEach(function (vOpt) {
                var o = el('option', '', vOpt);
                o.value = vOpt;
                if (a.visibility === vOpt) { o.selected = true; }
                selVis.appendChild(o);
            });
            rVis.appendChild(selVis);
            grid.appendChild(rVis);

            var rCls = el('div', 'nx-ast-form-row');
            rCls.appendChild(el('label', 'nx-ast-label', 'Classification'));
            var selCls = el('select', 'nx-ast-select');
            ['public', 'internal', 'confidential', 'restricted'].forEach(function (cOpt) {
                var o = el('option', '', cOpt);
                o.value = cOpt;
                if (a.classification === cOpt) { o.selected = true; }
                selCls.appendChild(o);
            });
            rCls.appendChild(selCls);
            grid.appendChild(rCls);
            form.appendChild(grid);

            var rTags = el('div', 'nx-ast-form-row');
            rTags.appendChild(el('label', 'nx-ast-label', 'Tags (comma-separated)'));
            var inTags = el('input', 'nx-ast-input');
            inTags.type = 'text';
            inTags.value = (a.tags || []).join(', ');
            rTags.appendChild(inTags);
            form.appendChild(rTags);

            var rNotes = el('div', 'nx-ast-form-row');
            rNotes.appendChild(el('label', 'nx-ast-label', 'Notes'));
            var inNotes = el('textarea', 'nx-ast-textarea');
            inNotes.value = (a.metadata && a.metadata.notes) ? a.metadata.notes : '';
            rNotes.appendChild(inNotes);
            form.appendChild(rNotes);

            var encChk = el('input');
            encChk.type = 'checkbox';
            encChk.checked = !!a.is_encrypted;
            if (a.source_type === 'pm_attachment') {
                encChk.disabled = true;
            }
            var rEnc = el('div', 'nx-ast-form-row');
            var chkRow = el('div', 'nx-ast-check-row');
            var lbl = el('label');
            lbl.appendChild(encChk);
            lbl.appendChild(doc.createTextNode(a.source_type === 'pm_attachment'
                ? 'AES-256-GCM in-place encryption disabled on shared PM attachments'
                : 'Encrypt file bytes on disk with AES-256-GCM'));
            chkRow.appendChild(lbl);
            rEnc.appendChild(chkRow);
            form.appendChild(rEnc);

            var saveBtn = el('button', 'btn btn-primary btn-sm', 'Save Changes');
            saveBtn.type = 'submit';
            form.appendChild(saveBtn);

            form.addEventListener('submit', function (e) {
                e.preventDefault();
                saveBtn.disabled = true;
                var payload = {
                    original_filename: inName.value,
                    visibility: selVis.value,
                    classification: selCls.value,
                    tags: inTags.value.split(',').map(function (s) { return s.trim(); }).filter(Boolean),
                    notes: inNotes.value
                };
                if (a.source_type !== 'pm_attachment') {
                    payload.is_encrypted = encChk.checked;
                }
                api('/api/v1/assets/' + encodeURIComponent(a.id), { method: 'PATCH', json: payload }).then(function () {
                    showBanner('Asset settings updated.', 'ok');
                    openInspector(a.id);
                    loadAll();
                }).catch(function (err) {
                    saveBtn.disabled = false;
                    showBanner(err.message, 'err');
                });
            });

            editSec.appendChild(form);
            body.appendChild(editSec);
        }

        // Push / Mirror to External Storage Section
        if ((eff.manage || eff.download) && state.connections.length) {
            var mirSec = el('div', 'nx-ast-section');
            mirSec.appendChild(el('h3', 'nx-ast-section-title', 'Push / Mirror to External Storage'));
            if (a.mirror_remote_key) {
                mirSec.appendChild(el('div', 'nx-ast-list-sub nx-ast-mono', 'Last mirrored: ' + (a.last_mirrored_at || '') + ' → ' + a.mirror_remote_key));
            }
            var mForm = el('form');
            var mGrid = el('div', 'nx-ast-form-grid');

            var mCol1 = el('div', 'nx-ast-form-row');
            mCol1.appendChild(el('label', 'nx-ast-label', 'Target Provider Connection'));
            var mSel = el('select', 'nx-ast-select');
            state.connections.forEach(function (c) {
                var o = el('option', '', c.name + ' [' + c.provider.toUpperCase() + ']');
                o.value = c.id;
                mSel.appendChild(o);
            });
            mCol1.appendChild(mSel);
            mGrid.appendChild(mCol1);

            var mCol2 = el('div', 'nx-ast-form-row');
            mCol2.appendChild(el('label', 'nx-ast-label', 'Remote Prefix (optional)'));
            var mPref = el('input', 'nx-ast-input');
            mPref.type = 'text';
            mPref.placeholder = 'e.g. backups/2026';
            mCol2.appendChild(mPref);
            mGrid.appendChild(mCol2);
            mForm.appendChild(mGrid);

            var mChkRow = el('div', 'nx-ast-form-row');
            var mWrap = el('div', 'nx-ast-check-row');
            var mEncChk = el('input');
            mEncChk.type = 'checkbox';
            mEncChk.checked = true;
            var mLbl = el('label');
            mLbl.appendChild(mEncChk);
            mLbl.appendChild(doc.createTextNode('Zero-Knowledge AES-256-GCM encrypt before pushing to cloud'));
            mWrap.appendChild(mLbl);
            mChkRow.appendChild(mWrap);
            mForm.appendChild(mChkRow);

            var mBtn = el('button', 'btn btn-secondary btn-sm', 'Push Mirror Now');
            mBtn.type = 'submit';
            mForm.appendChild(mBtn);

            mForm.addEventListener('submit', function (ev) {
                ev.preventDefault();
                mBtn.disabled = true;
                mBtn.textContent = 'Pushing…';
                api('/api/v1/assets/' + encodeURIComponent(a.id) + '/mirror', {
                    method: 'POST',
                    json: {
                        connection_id: mSel.value,
                        remote_prefix: mPref.value.trim(),
                        encrypt_remote: mEncChk.checked
                    }
                }).then(function (res) {
                    showBanner(res.message || 'Asset mirrored to external storage.', 'ok');
                    openInspector(a.id);
                }).catch(function (err) {
                    mBtn.disabled = false;
                    mBtn.textContent = 'Push Mirror Now';
                    showBanner(err.message, 'err');
                });
            });

            mirSec.appendChild(mForm);
            body.appendChild(mirSec);
        }
    }

    function renderDrawerPermissions(body, a, perms, eff) {
        var effSec = el('div', 'nx-ast-section');
        effSec.appendChild(el('h3', 'nx-ast-section-title', 'Your Effective Permissions (' + (eff.reason || 'policy') + ')'));
        var pillRow = el('div', 'nx-ast-disk-meta');
        ['view', 'download', 'share', 'manage', 'shred'].forEach(function (cap) {
            pillRow.appendChild(el('span', 'nx-ast-badge ' + (eff[cap] ? 'nx-ast-badge--ok' : 'nx-ast-badge--muted'), cap.toUpperCase() + (eff[cap] ? ' ✓' : ' ✕')));
        });
        effSec.appendChild(pillRow);
        body.appendChild(effSec);

        if (!eff.manage) {
            body.appendChild(el('div', 'nx-ast-empty', 'You need Manage or Admin privileges to edit ACL rules on this asset.'));
            return;
        }

        // Grant ACL Form
        var grantSec = el('div', 'nx-ast-section');
        grantSec.appendChild(el('h3', 'nx-ast-section-title', 'Grant Granular Permission (ACL)'));
        var form = el('form');
        var grid = el('div', 'nx-ast-form-grid');

        var rType = el('div', 'nx-ast-form-row');
        rType.appendChild(el('label', 'nx-ast-label', 'Subject Type'));
        var selType = el('select', 'nx-ast-select');
        [['user', 'User ID'], ['role', 'Role Slug (e.g. developer, secops)'], ['group', 'Identity Group ID']].forEach(function (opt) {
            var o = el('option', '', opt[1]);
            o.value = opt[0];
            selType.appendChild(o);
        });
        rType.appendChild(selType);
        grid.appendChild(rType);

        var rSub = el('div', 'nx-ast-form-row');
        rSub.appendChild(el('label', 'nx-ast-label', 'Subject Identifier'));
        var inSub = el('input', 'nx-ast-input');
        inSub.type = 'text';
        inSub.required = true;
        inSub.placeholder = 'usr_... or developer';
        rSub.appendChild(inSub);
        grid.appendChild(rSub);
        form.appendChild(grid);

        var chkRow = el('div', 'nx-ast-check-row');
        var boxes = {};
        [['can_view', 'View', true], ['can_download', 'Download', true], ['can_share', 'Create Shares', false], ['can_manage', 'Manage ACLs', false], ['can_shred', 'Shred', false]].forEach(function (cfg) {
            var lbl = el('label');
            var c = el('input');
            c.type = 'checkbox';
            c.checked = cfg[2];
            boxes[cfg[0]] = c;
            lbl.appendChild(c);
            lbl.appendChild(doc.createTextNode(cfg[1]));
            chkRow.appendChild(lbl);
        });
        var rBoxes = el('div', 'nx-ast-form-row');
        rBoxes.appendChild(chkRow);
        form.appendChild(rBoxes);

        var addBtn = el('button', 'btn btn-primary btn-sm', 'Grant / Update ACL');
        addBtn.type = 'submit';
        form.appendChild(addBtn);

        form.addEventListener('submit', function (e) {
            e.preventDefault();
            api('/api/v1/assets/' + encodeURIComponent(a.id) + '/permissions', {
                method: 'POST',
                json: {
                    subject_type: selType.value,
                    subject_id: inSub.value.trim(),
                    can_view: boxes.can_view.checked,
                    can_download: boxes.can_download.checked,
                    can_share: boxes.can_share.checked,
                    can_manage: boxes.can_manage.checked,
                    can_shred: boxes.can_shred.checked
                }
            }).then(function () {
                showBanner('ACL permission granted.', 'ok');
                openInspector(a.id);
            }).catch(function (err) {
                showBanner(err.message, 'err');
            });
        });
        grantSec.appendChild(form);
        body.appendChild(grantSec);

        // Existing ACL List
        var listSec = el('div', 'nx-ast-section');
        listSec.appendChild(el('h3', 'nx-ast-section-title', 'Active ACL Entries (' + perms.length + ')'));
        if (!perms.length) {
            listSec.appendChild(el('div', 'nx-ast-list-sub', 'No custom ACL entries. Access follows owner + visibility (' + a.visibility + ').'));
        } else {
            var ul = el('div', 'nx-ast-list');
            perms.forEach(function (p) {
                var item = el('div', 'nx-ast-list-item');
                var info = el('div', 'nx-ast-list-info');
                info.appendChild(el('div', 'nx-ast-list-title nx-ast-mono', p.subject_type + ':' + p.subject_id));
                var caps = [];
                if (p.can_view) { caps.push('view'); }
                if (p.can_download) { caps.push('download'); }
                if (p.can_share) { caps.push('share'); }
                if (p.can_manage) { caps.push('manage'); }
                if (p.can_shred) { caps.push('shred'); }
                info.appendChild(el('div', 'nx-ast-list-sub', 'Abilities: ' + caps.join(', ') + ' · Granted by ' + p.granted_by));
                item.appendChild(info);

                var revBtn = el('button', 'btn btn-danger btn-sm', 'Revoke');
                revBtn.type = 'button';
                revBtn.addEventListener('click', function () {
                    api('/api/v1/assets/' + encodeURIComponent(a.id) + '/permissions/' + encodeURIComponent(p.id), { method: 'DELETE' }).then(function () {
                        showBanner('Permission revoked.', 'ok');
                        openInspector(a.id);
                    }).catch(function (err) {
                        showBanner(err.message, 'err');
                    });
                });
                item.appendChild(revBtn);
                ul.appendChild(item);
            });
            listSec.appendChild(ul);
        }
        body.appendChild(listSec);
    }

    function renderDrawerShares(body, a, shares, eff) {
        if (state.lastCreatedShareUrl) {
            var callout = el('div', 'nx-ast-share-callout');
            callout.appendChild(el('strong', '', 'New Share Link Ready (copy now — raw token is never stored in plaintext):'));
            var row = el('div', 'nx-ast-share-url-row');
            var urlIn = el('input', 'nx-ast-input');
            urlIn.type = 'text';
            urlIn.readOnly = true;
            urlIn.value = state.lastCreatedShareUrl;
            row.appendChild(urlIn);
            var copyBtn = el('button', 'btn btn-primary btn-sm', 'Copy URL');
            copyBtn.type = 'button';
            copyBtn.addEventListener('click', function () {
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(urlIn.value).then(function () {
                        showBanner('Share URL copied to clipboard.', 'ok');
                    });
                } else {
                    urlIn.select();
                    doc.execCommand('copy');
                    showBanner('Share URL copied.', 'ok');
                }
            });
            row.appendChild(copyBtn);
            callout.appendChild(row);
            body.appendChild(callout);
        }

        if (eff.share || eff.manage) {
            var sec = el('div', 'nx-ast-section');
            sec.appendChild(el('h3', 'nx-ast-section-title', 'Generate One-Time or Expiring Share Link'));
            var form = el('form');

            var rLabel = el('div', 'nx-ast-form-row');
            rLabel.appendChild(el('label', 'nx-ast-label', 'Recipient / Purpose Label'));
            var inLabel = el('input', 'nx-ast-input');
            inLabel.type = 'text';
            inLabel.placeholder = 'e.g. Auditor Review Copy';
            rLabel.appendChild(inLabel);
            form.appendChild(rLabel);

            var rBurn = el('div', 'nx-ast-form-row');
            var burnRow = el('div', 'nx-ast-check-row');
            var chkOneTime = el('input');
            chkOneTime.type = 'checkbox';
            chkOneTime.checked = true;
            var lblOne = el('label');
            lblOne.appendChild(chkOneTime);
            lblOne.appendChild(doc.createTextNode('One-Time Link (Burn permanently after first download)'));
            burnRow.appendChild(lblOne);
            rBurn.appendChild(burnRow);
            form.appendChild(rBurn);

            var g1 = el('div', 'nx-ast-form-grid');
            var rMax = el('div', 'nx-ast-form-row');
            rMax.appendChild(el('label', 'nx-ast-label', 'Max Downloads (when not one-time)'));
            var inMax = el('input', 'nx-ast-input');
            inMax.type = 'number';
            inMax.min = '1';
            inMax.max = '1000';
            inMax.value = '1';
            inMax.disabled = true;
            rMax.appendChild(inMax);
            g1.appendChild(rMax);

            var rTtl = el('div', 'nx-ast-form-row');
            rTtl.appendChild(el('label', 'nx-ast-label', 'Expires After'));
            var selTtl = el('select', 'nx-ast-select');
            [['15', '15 minutes'], ['60', '1 hour'], ['360', '6 hours'], ['1440', '24 hours'], ['10080', '7 days'], ['43200', '30 days']].forEach(function (opt) {
                var o = el('option', '', opt[1]);
                o.value = opt[0];
                if (opt[0] === '1440') { o.selected = true; }
                selTtl.appendChild(o);
            });
            rTtl.appendChild(selTtl);
            g1.appendChild(rTtl);
            form.appendChild(g1);

            chkOneTime.addEventListener('change', function () {
                inMax.disabled = chkOneTime.checked;
                if (chkOneTime.checked) { inMax.value = '1'; }
            });

            var g2 = el('div', 'nx-ast-form-grid');
            var rPass = el('div', 'nx-ast-form-row');
            rPass.appendChild(el('label', 'nx-ast-label', 'Optional Passphrase'));
            var inPass = el('input', 'nx-ast-input');
            inPass.type = 'password';
            inPass.autocomplete = 'new-password';
            inPass.placeholder = 'Leave blank for token-only';
            rPass.appendChild(inPass);
            g2.appendChild(rPass);

            var rIp = el('div', 'nx-ast-form-row');
            rIp.appendChild(el('label', 'nx-ast-label', 'Optional IP / CIDR Allowlist'));
            var inIp = el('input', 'nx-ast-input');
            inIp.type = 'text';
            inIp.placeholder = 'e.g. 127.0.0.1 or 10.0.0.0/24';
            rIp.appendChild(inIp);
            g2.appendChild(rIp);
            form.appendChild(g2);

            var rAuth = el('div', 'nx-ast-form-row');
            var authRow = el('div', 'nx-ast-check-row');
            var chkAuth = el('input');
            chkAuth.type = 'checkbox';
            var lblAuth = el('label');
            lblAuth.appendChild(chkAuth);
            lblAuth.appendChild(doc.createTextNode('Require active Dreambox Nexus login to redeem'));
            authRow.appendChild(lblAuth);
            rAuth.appendChild(authRow);
            form.appendChild(rAuth);

            var createBtn = el('button', 'btn btn-primary btn-sm', 'Generate Secure Share Link');
            createBtn.type = 'submit';
            form.appendChild(createBtn);

            form.addEventListener('submit', function (e) {
                e.preventDefault();
                createBtn.disabled = true;
                api('/api/v1/assets/' + encodeURIComponent(a.id) + '/shares', {
                    method: 'POST',
                    json: {
                        label: inLabel.value.trim(),
                        is_one_time: chkOneTime.checked,
                        max_downloads: parseInt(inMax.value || '1', 10),
                        ttl_minutes: parseInt(selTtl.value || '1440', 10),
                        passphrase: inPass.value,
                        allowed_ip_cidr: inIp.value.trim(),
                        require_auth: chkAuth.checked
                    }
                }).then(function (res) {
                    state.lastCreatedShareUrl = res.data.share.share_url;
                    showBanner('Share link created! Copy the URL above.', 'ok');
                    openInspector(a.id);
                    loadTelemetry();
                }).catch(function (err) {
                    createBtn.disabled = false;
                    showBanner(err.message, 'err');
                });
            });

            sec.appendChild(form);
            body.appendChild(sec);
        }

        // Share Links History
        var listSec = el('div', 'nx-ast-section');
        listSec.appendChild(el('h3', 'nx-ast-section-title', 'Share Link Ledger (' + shares.length + ')'));
        if (!shares.length) {
            listSec.appendChild(el('div', 'nx-ast-list-sub', 'No share links have been issued for this asset.'));
        } else {
            var ul = el('div', 'nx-ast-list');
            shares.forEach(function (s) {
                var item = el('div', 'nx-ast-list-item');
                var info = el('div', 'nx-ast-list-info');
                var head = el('div', 'nx-ast-list-title');
                head.appendChild(doc.createTextNode((s.label || ('Token ' + s.token_prefix + '…')) + ' '));
                var stCls = s.status === 'active' ? 'nx-ast-badge--ok' : (s.status === 'burned' ? 'nx-ast-badge--warn' : 'nx-ast-badge--danger');
                head.appendChild(el('span', 'nx-ast-badge ' + stCls, (s.status || '').toUpperCase()));
                if (s.is_one_time) {
                    head.appendChild(doc.createTextNode(' '));
                    head.appendChild(el('span', 'nx-ast-badge nx-ast-badge--muted', 'ONE-TIME'));
                }
                if (s.has_passphrase) {
                    head.appendChild(doc.createTextNode(' '));
                    head.appendChild(el('span', 'nx-ast-badge nx-ast-badge--muted', 'PASSPHRASE'));
                }
                info.appendChild(head);
                info.appendChild(el('div', 'nx-ast-list-sub', 'Downloads: ' + s.download_count + '/' + (s.max_downloads || '∞') + ' · Expires: ' + (s.expires_at || 'Never') + (s.last_accessed_ip ? (' · Last IP: ' + s.last_accessed_ip) : '')));
                item.appendChild(info);

                if (s.status === 'active' && (eff.share || eff.manage)) {
                    var revBtn = el('button', 'btn btn-danger btn-sm', 'Revoke');
                    revBtn.type = 'button';
                    revBtn.addEventListener('click', function () {
                        api('/api/v1/assets/' + encodeURIComponent(a.id) + '/shares/' + encodeURIComponent(s.id), { method: 'DELETE' }).then(function () {
                            showBanner('Share link revoked immediately.', 'ok');
                            openInspector(a.id);
                            loadTelemetry();
                        }).catch(function (err) {
                            showBanner(err.message, 'err');
                        });
                    });
                    item.appendChild(revBtn);
                }
                ul.appendChild(item);
            });
            listSec.appendChild(ul);
        }
        body.appendChild(listSec);
    }

    function renderDrawerLogs(body, logs) {
        var sec = el('div', 'nx-ast-section');
        sec.appendChild(el('h3', 'nx-ast-section-title', 'Per-Asset Deep Access Timeline (' + logs.length + ')'));
        if (!logs.length) {
            sec.appendChild(el('div', 'nx-ast-list-sub', 'No access logs recorded for this asset yet.'));
        } else {
            var ul = el('div', 'nx-ast-list');
            logs.forEach(function (l) {
                var item = el('div', 'nx-ast-list-item');
                var info = el('div', 'nx-ast-list-info');
                info.appendChild(el('div', 'nx-ast-list-title', (l.event_type || '') + ' · HTTP ' + (l.status_code || 200)));
                info.appendChild(el('div', 'nx-ast-list-sub nx-ast-mono', (l.created_at || '') + ' · ' + (l.actor_id || 'public') + ' · ' + (l.ip_address || '—') + ' · ' + fmtBytes(l.bytes_transferred || 0)));
                if (l.details && Object.keys(l.details).length) {
                    info.appendChild(el('div', 'nx-ast-list-sub nx-ast-mono', JSON.stringify(l.details)));
                }
                item.appendChild(info);
                ul.appendChild(item);
            });
            sec.appendChild(ul);
        }
        body.appendChild(sec);
    }

    // ── Live Multi-Stage Upload & Processing Progress Queue (XHR) ────────────
    var uploadQueueJobs = [];
    var uploadJobSeq = 0;

    function getVaultInfo(vaultId) {
        return state.vaults.find(function (v) { return v.id === vaultId; }) || null;
    }

    function renderUploadQueue() {
        var box = doc.getElementById('astUploadQueue');
        if (!box) { return; }
        clear(box);
        if (!uploadQueueJobs.length) {
            box.hidden = true;
            return;
        }
        box.hidden = false;

        var activeCount = uploadQueueJobs.filter(function (j) { return j.stage === 'uploading' || j.stage === 'processing' || j.stage === 'indexing'; }).length;
        var head = el('div', 'nx-ast-queue-head');
        head.appendChild(el('span', '', activeCount > 0
            ? ('Active Transfer & Processing Queue (' + activeCount + ' running)')
            : ('Recent Transfers (' + uploadQueueJobs.length + ')')));
        var clearBtn = el('button', 'btn btn-secondary btn-sm', 'Clear Completed');
        clearBtn.type = 'button';
        clearBtn.addEventListener('click', function () {
            uploadQueueJobs = uploadQueueJobs.filter(function (j) {
                return j.stage === 'uploading' || j.stage === 'processing' || j.stage === 'indexing';
            });
            renderUploadQueue();
        });
        head.appendChild(clearBtn);
        box.appendChild(head);

        uploadQueueJobs.forEach(function (job) {
            var cls = 'nx-ast-q-item';
            if (job.stage === 'processing' || job.stage === 'indexing') { cls += ' is-processing'; }
            else if (job.stage === 'done') { cls += ' is-done'; }
            else if (job.stage === 'error') { cls += ' is-error'; }

            var item = el('div', cls);
            var top = el('div', 'nx-ast-q-top');
            top.appendChild(el('span', 'nx-ast-q-name', job.filename + ' (' + fmtBytes(job.totalBytes) + ')'));

            var st = el('span', 'nx-ast-q-status');
            if (job.stage === 'uploading' || job.stage === 'processing' || job.stage === 'indexing') {
                st.appendChild(el('span', 'nx-ast-spinner'));
            }
            st.appendChild(doc.createTextNode(job.statusText));
            top.appendChild(st);
            item.appendChild(top);

            var barWrap = el('div', 'nx-ast-q-bar-wrap');
            var svg = doc.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('viewBox', '0 0 100 7');
            svg.setAttribute('preserveAspectRatio', 'none');
            svg.setAttribute('class', 'nx-ast-q-bar-svg');
            var rect = doc.createElementNS('http://www.w3.org/2000/svg', 'rect');
            rect.setAttribute('x', '0');
            rect.setAttribute('y', '0');
            rect.setAttribute('height', '7');
            rect.setAttribute('rx', '3.5');
            var fillPct = job.stage === 'done' ? 100 : (job.stage === 'error' ? 100 : Math.max(2, Math.min(100, job.pct || 0)));
            rect.setAttribute('width', String(fillPct));
            rect.setAttribute('fill', job.stage === 'done' ? '#10b981' : (job.stage === 'error' ? '#ef4444' : '#0284c7'));
            svg.appendChild(rect);
            barWrap.appendChild(svg);

            var indet = el('div', 'nx-ast-q-bar-indet');
            indet.hidden = !(job.stage === 'processing' || job.stage === 'indexing');
            barWrap.appendChild(indet);
            item.appendChild(barWrap);

            if (job.subText) {
                item.appendChild(el('div', 'nx-ast-q-sub', job.subText));
            }
            box.appendChild(item);
        });
    }

    function uploadSingleFile(file, opts) {
        opts = opts || {};
        var targetVaultId = opts.vaultId || (state.activeVaultId && state.activeVaultId !== 'vlt_pm_attachments' ? state.activeVaultId : 'vlt_general');
        var vInfo = getVaultInfo(targetVaultId);
        var destLabel = vInfo
            ? (vInfo.name + (vInfo.mounted_provider ? (' → ' + providerLabel(vInfo.mounted_provider)) : ''))
            : targetVaultId;
        var willEncrypt = opts.encrypt !== undefined && opts.encrypt !== null
            ? !!opts.encrypt
            : (vInfo ? !!vInfo.default_encrypted : false);

        var job = {
            id: ++uploadJobSeq,
            filename: file.name || 'upload.bin',
            totalBytes: file.size || 0,
            pct: 0,
            stage: 'uploading',
            statusText: 'Uploading · 0%',
            subText: 'Target: ' + destLabel + (willEncrypt ? ' (AES-256-GCM)' : '')
        };
        uploadQueueJobs.unshift(job);
        renderUploadQueue();

        return new Promise(function (resolve, reject) {
            var fd = new FormData();
            fd.append('file', file);
            fd.append('vault_id', targetVaultId);
            if (opts.encrypt !== undefined && opts.encrypt !== null) {
                fd.append('encrypt', opts.encrypt ? '1' : '0');
            }
            if (opts.visibility) { fd.append('visibility', opts.visibility); }
            if (opts.classification) { fd.append('classification', opts.classification); }
            if (opts.tags) { fd.append('tags', opts.tags); }
            if (opts.notes) { fd.append('notes', opts.notes); }

            var xhr = new XMLHttpRequest();
            xhr.open('POST', appBase + '/api/v1/assets', true);
            xhr.withCredentials = true;
            xhr.setRequestHeader('Accept', 'application/json');
            xhr.setRequestHeader('X-CSRF-Token', csrfToken);

            xhr.upload.onprogress = function (ev) {
                if (ev.lengthComputable && ev.total > 0) {
                    var pct = Math.min(99, Math.round((ev.loaded / ev.total) * 100));
                    job.pct = pct;
                    job.stage = 'uploading';
                    job.statusText = 'Uploading · ' + pct + '% (' + fmtBytes(ev.loaded) + ' / ' + fmtBytes(ev.total) + ')';
                    renderUploadQueue();
                }
            };

            xhr.upload.onload = function () {
                job.pct = 100;
                job.stage = 'processing';
                job.statusText = vInfo && vInfo.mounted_provider
                    ? ('Encrypting & syncing to ' + providerLabel(vInfo.mounted_provider) + '…')
                    : (willEncrypt ? 'Verifying SHA-256 & encrypting (AES-256-GCM)…' : 'Verifying MIME, SHA-256 & indexing…');
                renderUploadQueue();
            };

            xhr.onerror = function () {
                job.stage = 'error';
                job.statusText = 'Network error';
                job.subText = 'Connection interrupted while uploading to Nexus.';
                renderUploadQueue();
                reject(new Error('Network error during upload.'));
            };

            xhr.onload = function () {
                var payload = {};
                try { payload = JSON.parse(xhr.responseText || '{}'); } catch (e) {}

                if (xhr.status >= 200 && xhr.status < 300) {
                    job.stage = 'indexing';
                    job.statusText = 'Refreshing catalog…';
                    renderUploadQueue();
                    resolve({ payload: payload, job: job, targetVaultId: targetVaultId });
                } else {
                    var errMsg = xhr.status === 413
                        ? 'File too large for web server (HTTP 413). Increase Nginx client_max_body_size & PHP limits to 32M.'
                        : (payload.message || ('Upload failed (HTTP ' + xhr.status + ')'));
                    job.stage = 'error';
                    job.statusText = 'Failed (HTTP ' + xhr.status + ')';
                    job.subText = errMsg;
                    renderUploadQueue();
                    reject(new Error(errMsg));
                }
            };

            xhr.send(fd);
        });
    }

    function finalizeUploadJobs(results, targetVaultId) {
        // Ensure the user immediately sees the vault they uploaded into
        if (state.activeVaultId !== '' && targetVaultId && state.activeVaultId !== targetVaultId) {
            state.activeVaultId = targetVaultId;
        }
        if (state.activeTab !== 'catalog') {
            state.activeTab = 'catalog';
            doc.querySelectorAll('[data-ast-tab]').forEach(function (b) {
                var active = b.getAttribute('data-ast-tab') === 'catalog';
                b.classList.toggle('is-active', active);
                b.setAttribute('aria-selected', active ? 'true' : 'false');
            });
            doc.getElementById('astPanelCatalog').hidden = false;
            doc.getElementById('astPanelExternal').hidden = true;
            doc.getElementById('astPanelLogs').hidden = true;
        }

        return loadAll().then(function () {
            results.forEach(function (r) {
                if (r && r.job) {
                    r.job.stage = 'done';
                    r.job.statusText = '✓ Uploaded & Ready';
                    r.job.subText = 'Indexed in catalog' + (r.payload && r.payload.data && r.payload.data.asset && r.payload.data.asset.is_encrypted ? ' · AES-256-GCM verified' : '');
                }
            });
            renderUploadQueue();
            setTimeout(function () {
                var finishedIds = results.map(function (r) { return r && r.job ? r.job.id : -1; });
                uploadQueueJobs = uploadQueueJobs.filter(function (j) {
                    return !(j.stage === 'done' && finishedIds.indexOf(j.id) >= 0);
                });
                renderUploadQueue();
            }, 6000);
        });
    }

    function handleQuickFiles(fileList) {
        if (!fileList || !fileList.length) { return; }
        var targetVault = state.activeVaultId && state.activeVaultId !== 'vlt_pm_attachments' ? state.activeVaultId : 'vlt_general';
        var files = Array.prototype.slice.call(fileList);

        Promise.all(files.map(function (f) {
            return uploadSingleFile(f, { vaultId: targetVault });
        })).then(function (results) {
            return finalizeUploadJobs(results, targetVault).then(function () {
                showBanner('Uploaded ' + files.length + ' asset(s) successfully.', 'ok');
            });
        }).catch(function (err) {
            showBanner(err.message || 'Upload failed.', 'err');
            loadAll();
        });
    }

    // ── Event Bindings ───────────────────────────────────────────────────────
    doc.querySelectorAll('[data-ast-tab]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            state.activeTab = btn.getAttribute('data-ast-tab');
            doc.querySelectorAll('[data-ast-tab]').forEach(function (b) {
                var active = b.getAttribute('data-ast-tab') === state.activeTab;
                b.classList.toggle('is-active', active);
                b.setAttribute('aria-selected', active ? 'true' : 'false');
            });
            doc.getElementById('astPanelCatalog').hidden = state.activeTab !== 'catalog';
            doc.getElementById('astPanelExternal').hidden = state.activeTab !== 'external';
            doc.getElementById('astPanelLogs').hidden = state.activeTab !== 'logs';
            if (state.activeTab === 'logs') {
                loadGlobalLogs();
            } else if (state.activeTab === 'external') {
                loadConnections();
            }
        });
    });

    var initAstTab = new URLSearchParams(window.location.search).get('tab');
    if (initAstTab) {
        var astTargetBtn = doc.querySelector('[data-ast-tab="' + initAstTab.replace(/[^a-z0-9_-]/gi, '') + '"]');
        if (astTargetBtn) { astTargetBtn.click(); }
    }

    doc.querySelectorAll('[data-ast-view]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            state.viewMode = btn.getAttribute('data-ast-view');
            doc.querySelectorAll('[data-ast-view]').forEach(function (b) {
                b.classList.toggle('is-active', b.getAttribute('data-ast-view') === state.viewMode);
            });
            renderCatalog();
        });
    });

    doc.querySelectorAll('[data-drawer-tab]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            state.drawerTab = btn.getAttribute('data-drawer-tab');
            renderDrawer();
        });
    });

    ['astFilterSource', 'astFilterMime', 'astFilterEnc'].forEach(function (id) {
        var n = doc.getElementById(id);
        if (n) { n.addEventListener('change', loadAssets); }
    });

    var searchTimer = null;
    var searchInput = doc.getElementById('astSearch');
    if (searchInput) {
        searchInput.addEventListener('input', function () {
            clearTimeout(searchTimer);
            searchTimer = setTimeout(loadAssets, 200);
        });
    }

    var dropzone = doc.getElementById('astDropzone');
    var quickInput = doc.getElementById('astQuickFileInput');
    if (dropzone && quickInput) {
        dropzone.addEventListener('click', function () { quickInput.click(); });
        dropzone.addEventListener('dragover', function (e) { e.preventDefault(); dropzone.classList.add('is-dragover'); });
        dropzone.addEventListener('dragleave', function () { dropzone.classList.remove('is-dragover'); });
        dropzone.addEventListener('drop', function (e) {
            e.preventDefault();
            dropzone.classList.remove('is-dragover');
            if (e.dataTransfer && e.dataTransfer.files) {
                handleQuickFiles(e.dataTransfer.files);
            }
        });
        quickInput.addEventListener('change', function () {
            handleQuickFiles(quickInput.files);
            quickInput.value = '';
        });
    }

    // Modals & Drawer close handlers
    doc.querySelectorAll('[data-close-modal]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var target = doc.getElementById(btn.getAttribute('data-close-modal'));
            if (target) { target.hidden = true; }
        });
    });

    var openUpBtn = doc.getElementById('astOpenUploadModalBtn');
    if (openUpBtn) {
        openUpBtn.addEventListener('click', function () {
            var upSel = doc.getElementById('astUpVault');
            if (upSel && state.activeVaultId && state.activeVaultId !== 'vlt_pm_attachments') {
                upSel.value = state.activeVaultId;
            }
            doc.getElementById('astUploadModal').hidden = false;
            syncDefaultEncryptCheckbox();
        });
    }
    var upVaultSel = doc.getElementById('astUpVault');
    if (upVaultSel) { upVaultSel.addEventListener('change', syncDefaultEncryptCheckbox); }

    var upForm = doc.getElementById('astUploadForm');
    if (upForm) {
        upForm.addEventListener('submit', function (e) {
            e.preventDefault();
            var fileIn = doc.getElementById('astUpFile');
            if (!fileIn || !fileIn.files || !fileIn.files[0]) { return; }
            var chosenFile = fileIn.files[0];
            var targetVault = doc.getElementById('astUpVault').value;
            var upOpts = {
                vaultId: targetVault,
                encrypt: doc.getElementById('astUpEncrypt').checked,
                visibility: doc.getElementById('astUpVisibility').value,
                classification: doc.getElementById('astUpClassification').value,
                tags: doc.getElementById('astUpTags').value,
                notes: doc.getElementById('astUpNotes').value
            };

            // Close modal immediately and hand off to the live Transfer & Processing Queue
            upForm.reset();
            doc.getElementById('astUploadModal').hidden = true;
            if (state.activeTab !== 'catalog') {
                selectVault(state.activeVaultId);
            }

            uploadSingleFile(chosenFile, upOpts).then(function (result) {
                return finalizeUploadJobs([result], targetVault).then(function () {
                    showBanner('Asset uploaded, verified, and indexed.', 'ok');
                });
            }).catch(function (err) {
                showBanner(err.message || 'Upload failed.', 'err');
            });
        });
    }

    var openVltBtn = doc.getElementById('astOpenVaultModalBtn');
    if (openVltBtn) {
        openVltBtn.addEventListener('click', function () {
            doc.getElementById('astVaultModal').hidden = false;
        });
    }
    var vltForm = doc.getElementById('astVaultForm');
    if (vltForm) {
        vltForm.addEventListener('submit', function (e) {
            e.preventDefault();
            api('/api/v1/assets/vaults', {
                method: 'POST',
                json: {
                    name: doc.getElementById('astVltName').value.trim(),
                    visibility: doc.getElementById('astVltVisibility').value,
                    quota_bytes: parseInt(doc.getElementById('astVltQuotaMb').value || '1024', 10) * 1048576,
                    default_encrypted: doc.getElementById('astVltEncrypt').checked,
                    storage_connection_id: (doc.getElementById('astVltConn') || {}).value || null,
                    remote_prefix: ((doc.getElementById('astVltPrefix') || {}).value || '').trim(),
                    description: doc.getElementById('astVltDesc').value.trim()
                }
            }).then(function () {
                vltForm.reset();
                doc.getElementById('astVaultModal').hidden = true;
                showBanner('Storage vault created.', 'ok');
                loadAll();
            }).catch(function (err) {
                showBanner(err.message, 'err');
            });
        });
    }

    var syncPmBtn = doc.getElementById('astSyncPmBtn');
    if (syncPmBtn) {
        syncPmBtn.addEventListener('click', function () {
            syncPmBtn.disabled = true;
            api('/api/v1/assets/sync-pm', { method: 'POST' }).then(function (res) {
                syncPmBtn.disabled = false;
                var d = res.data || {};
                showBanner('PM sync complete: ' + (d.indexed || 0) + ' newly indexed, ' + (d.skipped || 0) + ' already cataloged.', 'ok');
                loadAll();
            }).catch(function (err) {
                syncPmBtn.disabled = false;
                showBanner(err.message, 'err');
            });
        });
    }

    var refreshBtn = doc.getElementById('astRefreshBtn');
    if (refreshBtn) { refreshBtn.addEventListener('click', loadAll); }

    var logFilter = doc.getElementById('astLogEventFilter');
    if (logFilter) { logFilter.addEventListener('change', loadGlobalLogs); }
    var reloadLogsBtn = doc.getElementById('astReloadLogsBtn');
    if (reloadLogsBtn) { reloadLogsBtn.addEventListener('click', loadGlobalLogs); }

    var drawerCloseBtn = doc.getElementById('astDrawerCloseBtn');
    if (drawerCloseBtn) { drawerCloseBtn.addEventListener('click', closeInspector); }
    var drawerBackdrop = doc.getElementById('astDrawerBackdrop');
    if (drawerBackdrop) {
        drawerBackdrop.addEventListener('click', function (e) {
            if (e.target === drawerBackdrop) { closeInspector(); }
        });
    }

    doc.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && state.inspectedAssetId) {
            closeInspector();
        }
    });

    // External Storage Connection Modal, Dynamic Fields & Side-by-Side Setup Guide
    var SETUP_GUIDES = {
        s3: {
            title: 'AWS S3 & S3-Compatible Setup Guide',
            subtitle: 'Works with Amazon S3, Cloudflare R2, Backblaze B2, MinIO, Wasabi, and DigitalOcean Spaces using native AWS SigV4 signing.',
            steps: [
                'Create or select a private bucket in your S3 provider console (Block Public Access ON).',
                'Create a dedicated IAM user or API token scoped only to that bucket (s3:ListBucket, s3:GetObject, s3:PutObject, s3:DeleteObject).',
                'Copy the Access Key ID and Secret Access Key into the form.',
                'For Amazon S3: leave Custom Endpoint URL blank and enter your bucket region (e.g. us-east-1).',
                'For Cloudflare R2 / Backblaze B2 / MinIO: enter the provider S3 Endpoint URL, set Region (e.g. auto for R2), and check "Force Path-Style URLs".',
                'Click "Save Encrypted Connection", then click "Verify Connection" on the card.'
            ],
            callout: 'All secrets are encrypted with AES-256-GCM before saving. Enable Zero-Knowledge encryption on your Vault so the cloud provider only stores encrypted ciphertext.',
            calloutType: 'ok',
            links: [
                { label: 'AWS S3 Console — Create Bucket', url: 'https://s3.console.aws.amazon.com/s3/buckets' },
                { label: 'AWS IAM — Create Scoped Access Keys', url: 'https://us-east-1.console.aws.amazon.com/iam/home#/users' },
                { label: 'Cloudflare R2 Dashboard & S3 Tokens', url: 'https://dash.cloudflare.com/?to=/:account/r2/overview' },
                { label: 'Backblaze B2 Buckets & App Keys', url: 'https://secure.backblaze.com/b2_buckets.htm' }
            ]
        },
        gdrive_service_account: {
            title: 'Google Drive — Service Account JSON Guide',
            subtitle: 'Best for Google Workspace Shared Drives & unattended server-to-server storage (never expires).',
            steps: [
                'Open Google Cloud Console and select (or create) a project.',
                'Enable the "Google Drive API" under APIs & Services → Library.',
                'Go to IAM & Admin → Service Accounts → Create Service Account (e.g. "dreambox-nexus-assets").',
                'Open the new Service Account → Keys tab → Add Key → Create new key → JSON. A .json file will download.',
                'Open that .json file and copy its entire contents into the "Google Service Account JSON" box.',
                'In Google Drive, create or open your target folder (or Shared Drive), click Share, and invite the Service Account\'s "client_email" as Editor / Content Manager.',
                'Copy the Folder ID from the Google Drive URL (the string after /folders/...) and paste it into "Root Folder ID".'
            ],
            callout: 'Important Google Quota Note: Personal @gmail.com Service Accounts have 0 GB personal upload quota. For personal Gmail Drive uploads, switch Authentication Method to "OAuth2 Client + Refresh Token" (or share a Google Workspace Shared Drive with the Service Account).',
            calloutType: 'warn',
            links: [
                { label: '1. Enable Google Drive API', url: 'https://console.cloud.google.com/apis/library/drive.googleapis.com' },
                { label: '2. Create Service Account & JSON Key', url: 'https://console.cloud.google.com/iam-admin/serviceaccounts' },
                { label: '3. Open Google Drive (Get Folder ID)', url: 'https://drive.google.com/drive/my-drive' }
            ]
        },
        gdrive_oauth_refresh: {
            title: 'Google Drive — OAuth2 Refresh Token Guide',
            subtitle: 'Recommended for personal @gmail.com Google Drive accounts so uploads use your own Drive storage quota.',
            steps: [
                'In Google Cloud Console, enable the "Google Drive API".',
                'Configure the OAuth Consent Screen (External → add your Gmail under Test Users).',
                'Go to APIs & Services → Credentials → Create Credentials → OAuth Client ID → Web Application.',
                'Add "https://developers.google.com/oauthplayground" as an Authorized Redirect URI, then copy your Client ID & Client Secret.',
                'Open Google OAuth 2.0 Playground, click the gear icon (⚙), check "Use your own OAuth credentials", and enter your Client ID & Secret.',
                'In Step 1 select "https://www.googleapis.com/auth/drive" (or drive.file), authorize with your Google account, and in Step 2 click "Exchange authorization code for tokens".',
                'Paste the Client ID, Client Secret, and Refresh Token into Nexus. Optionally paste a Folder ID from drive.google.com/drive/folders/<ID>.'
            ],
            callout: 'Refresh tokens automatically mint fresh short-lived access tokens inside Nexus whenever you upload, download, or browse Google Drive.',
            calloutType: 'ok',
            links: [
                { label: '1. Enable Google Drive API', url: 'https://console.cloud.google.com/apis/library/drive.googleapis.com' },
                { label: '2. Google Cloud OAuth Credentials', url: 'https://console.cloud.google.com/apis/credentials' },
                { label: '3. Google OAuth 2.0 Playground (Get Refresh Token)', url: 'https://developers.google.com/oauthplayground/' },
                { label: '4. Open Google Drive (Get Folder ID)', url: 'https://drive.google.com/drive/my-drive' }
            ]
        },
        gdrive_access_token: {
            title: 'Google Drive — Direct Access Token Guide',
            subtitle: 'Quick 60-minute testing mode using a temporary OAuth2 Bearer token.',
            steps: [
                'Open Google OAuth 2.0 Playground and authorize scope "https://www.googleapis.com/auth/drive".',
                'Exchange the authorization code and copy the short-lived Access Token.',
                'Paste it into "OAuth2 Bearer Access Token" and optionally set a Root Folder ID.'
            ],
            callout: 'Direct access tokens expire after ~1 hour. For permanent storage, switch to "OAuth2 Client + Refresh Token" or "Service Account JSON".',
            calloutType: 'warn',
            links: [
                { label: 'Google OAuth 2.0 Playground', url: 'https://developers.google.com/oauthplayground/' },
                { label: 'Open Google Drive', url: 'https://drive.google.com/drive/my-drive' }
            ]
        },
        azure_blob: {
            title: 'Azure Blob Storage Setup Guide',
            subtitle: 'Connect any Microsoft Azure Storage container via SAS Token (least-privilege) or Shared Account Key.',
            steps: [
                'In the Azure Portal, open your Storage Account and create a Private Blob Container (e.g. nexus-assets).',
                'Enter the Storage Account Name and Container Name in the form.',
                'Recommended (SAS Token): open the Container → Shared access tokens → grant Read, Add, Create, Write, Delete, List permissions → Generate SAS token, and paste it into the SAS Token box.',
                'Alternative (Shared Key): open Security + networking → Access keys and copy Key 1 into the Shared Account Key box.'
            ],
            callout: 'SAS Tokens allow you to restrict access to a single container and set an expiration date without exposing account-wide keys.',
            calloutType: 'ok',
            links: [
                { label: 'Azure Portal — Storage Accounts', url: 'https://portal.azure.com/#view/HubsExtension/BrowseResource/resourceType/Microsoft.Storage%2FStorageAccounts' },
                { label: 'Microsoft Docs — Create Container SAS Token', url: 'https://learn.microsoft.com/en-us/azure/storage/blobs/sas-service-create-portal' }
            ]
        },
        webdav: {
            title: 'WebDAV / Nextcloud Setup Guide',
            subtitle: 'Connect Nextcloud, OwnCloud, or any HTTPS WebDAV server using an App Password or Bearer token.',
            steps: [
                'In Nextcloud, open Files → Files settings (bottom-left) and copy your WebDAV URL (usually https://your-host/remote.php/dav/files/<username>).',
                'Go to Nextcloud Personal Settings → Security → Devices & sessions → Create new app password (never use your main login password).',
                'Enter the WebDAV Base URL, optional Root Folder (e.g. NexusAssets), your Username, and the App Password.',
                'If hosting Nextcloud on your local LAN/WSL, check "Allow private/LAN Nextcloud endpoint".'
            ],
            callout: 'Always generate a dedicated revocable App Password in Nextcloud rather than entering your primary account password.',
            calloutType: 'ok',
            links: [
                { label: 'Nextcloud Docs — Accessing Files via WebDAV', url: 'https://docs.nextcloud.com/server/latest/user_manual/en/files/access_webdav.html' }
            ]
        },
        sftp: {
            title: 'SFTP / Remote SSH Setup Guide',
            subtitle: 'Connect a remote Linux/SSH file server over SFTP.',
            steps: [
                'Create a dedicated chrooted or scoped SFTP user on your target Linux server with write permissions on your storage directory (e.g. /srv/nexus-assets).',
                'Enter Host & Port (e.g. files.example.com:22), the Remote Base Path, SSH Username, and Password.',
                'Click Save, then click Verify Connection to confirm SFTP directory listing works.'
            ],
            callout: 'Security note: Cloud metadata hosts (169.254.169.254) and path traversal segments (..) are strictly blocked by Nexus SSRF/path guards.',
            calloutType: 'warn',
            links: [
                { label: 'OpenSSH SFTP Server Reference', url: 'https://man.openbsd.org/sftp-server' }
            ]
        }
    };

    function getActiveHelpGuide() {
        var prov = (doc.getElementById('astConnProvider') || {}).value || 's3';
        if (prov === 'gdrive') {
            var gdMode = (doc.getElementById('astGdAuthMode') || {}).value || 'service_account';
            return SETUP_GUIDES['gdrive_' + gdMode] || SETUP_GUIDES.gdrive_service_account;
        }
        return SETUP_GUIDES[prov] || SETUP_GUIDES.s3;
    }

    function renderProviderHelpGuide() {
        var card = doc.getElementById('astConnHelpCard');
        var body = doc.getElementById('astConnHelpBody');
        var titleNode = doc.getElementById('astConnHelpTitle');
        if (!card || !body || !titleNode) { return; }

        var g = getActiveHelpGuide();
        titleNode.textContent = g.title;
        clear(body);

        body.appendChild(el('p', 'nx-ast-help-subtitle', g.subtitle));

        if (g.links && g.links.length) {
            var linksWrap = el('div', 'nx-ast-help-links');
            g.links.forEach(function (lnk) {
                var a = el('a', 'nx-ast-help-link');
                a.href = lnk.url;
                a.target = '_blank';
                a.rel = 'noopener noreferrer';
                a.appendChild(el('span', '', lnk.label));
                a.appendChild(el('span', '', '↗'));
                linksWrap.appendChild(a);
            });
            body.appendChild(linksWrap);
        }

        var ol = el('ol', 'nx-ast-help-steps');
        (g.steps || []).forEach(function (stepText) {
            ol.appendChild(el('li', '', stepText));
        });
        body.appendChild(ol);

        if (g.callout) {
            var calloutCls = 'nx-ast-help-callout' + (g.calloutType === 'ok' ? ' nx-ast-help-callout--ok' : '');
            body.appendChild(el('div', calloutCls, g.callout));
        }
    }

    function setHelpGuideOpen(open) {
        var card = doc.getElementById('astConnHelpCard');
        var btn = doc.getElementById('astConnHelpToggleBtn');
        if (!card) { return; }
        card.hidden = !open;
        if (btn) {
            btn.classList.toggle('is-active', !!open);
            btn.setAttribute('aria-expanded', open ? 'true' : 'false');
            btn.textContent = open ? 'Hide Guide' : '? Setup Guide';
        }
        if (open) {
            renderProviderHelpGuide();
        }
    }

    function syncProviderFields() {
        var prov = (doc.getElementById('astConnProvider') || {}).value || 's3';
        var sections = {
            s3: 'astConnFieldsS3',
            gdrive: 'astConnFieldsGdrive',
            azure_blob: 'astConnFieldsAzure',
            webdav: 'astConnFieldsWebdav',
            sftp: 'astConnFieldsSftp'
        };
        Object.keys(sections).forEach(function (k) {
            var node = doc.getElementById(sections[k]);
            if (node) { node.hidden = k !== prov; }
        });
        renderProviderHelpGuide();
    }

    function syncGdriveAuthFields() {
        var mode = (doc.getElementById('astGdAuthMode') || {}).value || 'service_account';
        var sa = doc.getElementById('astGdSaRow');
        var oa = doc.getElementById('astGdOauthRow');
        var tk = doc.getElementById('astGdTokenRow');
        if (sa) { sa.hidden = mode !== 'service_account'; }
        if (oa) { oa.hidden = mode !== 'oauth_refresh'; }
        if (tk) { tk.hidden = mode !== 'access_token'; }
        renderProviderHelpGuide();
    }

    var connProvSel = doc.getElementById('astConnProvider');
    if (connProvSel) { connProvSel.addEventListener('change', syncProviderFields); }
    var gdAuthSel = doc.getElementById('astGdAuthMode');
    if (gdAuthSel) { gdAuthSel.addEventListener('change', syncGdriveAuthFields); }

    var helpToggleBtn = doc.getElementById('astConnHelpToggleBtn');
    if (helpToggleBtn) {
        helpToggleBtn.addEventListener('click', function () {
            var card = doc.getElementById('astConnHelpCard');
            setHelpGuideOpen(card ? card.hidden : true);
        });
    }
    var helpCloseBtn = doc.getElementById('astConnHelpCloseBtn');
    if (helpCloseBtn) {
        helpCloseBtn.addEventListener('click', function () { setHelpGuideOpen(false); });
    }

    function resetConnPlaceholders() {
        var defaults = {
            astS3AccessKey: '',
            astS3SecretKey: '',
            astGdSaJson: '{"type":"service_account","client_email":"...","private_key":"-----BEGIN PRIVATE KEY-----\\n..."}',
            astGdClientId: '',
            astGdClientSecret: '',
            astGdRefreshToken: '',
            astGdAccessToken: '',
            astAzAccount: 'mystorageaccount',
            astAzKey: '',
            astAzSas: 'sv=2020-10-02&ss=b&...',
            astDavUser: '',
            astDavPass: '',
            astSftpUser: '',
            astSftpPass: ''
        };
        Object.keys(defaults).forEach(function (id) {
            var n = doc.getElementById(id);
            if (n) { n.placeholder = defaults[id]; }
        });
    }

    function setSecretPlaceholder(id, credStatus, key) {
        var n = doc.getElementById(id);
        if (!n) { return; }
        if (credStatus && credStatus[key]) {
            n.placeholder = '✓ Saved (' + credStatus[key] + ') — leave blank to keep';
        } else {
            n.placeholder = 'Not set yet — enter value';
        }
    }

    function openCreateConnectionModal() {
        state.editingConnId = null;
        var form = doc.getElementById('astConnForm');
        if (form) { form.reset(); }
        resetConnPlaceholders();
        var provSel = doc.getElementById('astConnProvider');
        if (provSel) { provSel.disabled = false; }
        var notice = doc.getElementById('astConnEditNotice');
        if (notice) { notice.hidden = true; }
        doc.getElementById('astConnModalTitle').textContent = 'Add External Storage Provider';
        doc.getElementById('astConnSubmitBtn').textContent = 'Save Encrypted Connection';
        doc.getElementById('astConnModal').hidden = false;
        syncProviderFields();
        syncGdriveAuthFields();
    }

    function openEditConnectionModal(c) {
        state.editingConnId = c.id;
        var form = doc.getElementById('astConnForm');
        if (form) { form.reset(); }
        resetConnPlaceholders();

        var pub = c.public_identifiers || {};
        var cs = c.credential_status || {};

        doc.getElementById('astConnName').value = c.name || '';
        var provSel = doc.getElementById('astConnProvider');
        if (provSel) {
            provSel.value = c.provider || 's3';
            provSel.disabled = true;
        }

        if (c.provider === 's3') {
            doc.getElementById('astS3Bucket').value = c.bucket_or_root || '';
            doc.getElementById('astS3Region').value = c.region || 'us-east-1';
            doc.getElementById('astS3Endpoint').value = c.endpoint_url || '';
            doc.getElementById('astS3Prefix').value = c.base_prefix || '';
            doc.getElementById('astS3PathStyle').checked = !!(c.config && c.config.path_style);
            doc.getElementById('astS3AllowPrivate').checked = !!c.allow_private_endpoint;
            doc.getElementById('astS3AccessKey').value = pub.access_key_id || '';
            setSecretPlaceholder('astS3SecretKey', cs, 'secret_access_key');
        } else if (c.provider === 'gdrive') {
            doc.getElementById('astGdFolder').value = c.bucket_or_root || '';
            var gdSel = doc.getElementById('astGdAuthMode');
            if (gdSel) {
                gdSel.value = (c.auth_mode === 'oauth_refresh' || c.auth_mode === 'access_token' || c.auth_mode === 'service_account')
                    ? c.auth_mode
                    : 'oauth_refresh';
            }
            doc.getElementById('astGdClientId').value = pub.client_id || '';
            setSecretPlaceholder('astGdClientSecret', cs, 'client_secret');
            setSecretPlaceholder('astGdRefreshToken', cs, 'refresh_token');
            setSecretPlaceholder('astGdAccessToken', cs, 'access_token');
            setSecretPlaceholder('astGdSaJson', cs, 'service_account_json');
        } else if (c.provider === 'azure_blob') {
            doc.getElementById('astAzContainer').value = c.bucket_or_root || '';
            doc.getElementById('astAzAccount').value = pub.account_name || '';
            setSecretPlaceholder('astAzKey', cs, 'account_key');
            setSecretPlaceholder('astAzSas', cs, 'sas_token');
        } else if (c.provider === 'webdav') {
            doc.getElementById('astDavUrl').value = c.endpoint_url || '';
            doc.getElementById('astDavRoot').value = c.bucket_or_root || '';
            doc.getElementById('astDavAllowPrivate').checked = !!c.allow_private_endpoint;
            doc.getElementById('astDavUser').value = pub.username || '';
            setSecretPlaceholder('astDavPass', cs, cs.password ? 'password' : 'bearer_token');
        } else if (c.provider === 'sftp') {
            doc.getElementById('astSftpHost').value = c.endpoint_url || '';
            doc.getElementById('astSftpRoot').value = c.bucket_or_root || '';
            doc.getElementById('astSftpUser').value = pub.username || '';
            setSecretPlaceholder('astSftpPass', cs, 'password');
        }

        var notice = doc.getElementById('astConnEditNotice');
        if (notice) {
            var savedKeys = Object.keys(cs);
            notice.textContent = 'Editing existing connection — saved fields: '
                + (savedKeys.length ? savedKeys.join(', ') : 'none yet')
                + '. Non-secret IDs are pre-filled; secrets stay AES-256-GCM encrypted (leave blank to keep, or enter a new value to replace/add).';
            notice.hidden = false;
        }
        doc.getElementById('astConnModalTitle').textContent = 'Edit External Storage Provider';
        doc.getElementById('astConnSubmitBtn').textContent = 'Save Changes';
        doc.getElementById('astConnModal').hidden = false;
        syncProviderFields();
        syncGdriveAuthFields();
    }

    ['astOpenConnModalBtn', 'astAddExtInlineBtn'].forEach(function (btnId) {
        var b = doc.getElementById(btnId);
        if (b) {
            b.addEventListener('click', openCreateConnectionModal);
        }
    });

    var connForm = doc.getElementById('astConnForm');
    if (connForm) {
        connForm.addEventListener('submit', function (e) {
            e.preventDefault();
            var prov = doc.getElementById('astConnProvider').value;
            var payload = {
                name: doc.getElementById('astConnName').value.trim(),
                provider: prov,
                credentials: {}
            };

            if (prov === 's3') {
                payload.bucket_or_root = doc.getElementById('astS3Bucket').value.trim();
                payload.region = doc.getElementById('astS3Region').value.trim() || 'us-east-1';
                payload.endpoint_url = doc.getElementById('astS3Endpoint').value.trim();
                payload.base_prefix = doc.getElementById('astS3Prefix').value.trim();
                payload.path_style = doc.getElementById('astS3PathStyle').checked;
                payload.allow_private_endpoint = doc.getElementById('astS3AllowPrivate').checked;
                payload.credentials = {
                    access_key_id: doc.getElementById('astS3AccessKey').value.trim(),
                    secret_access_key: doc.getElementById('astS3SecretKey').value
                };
            } else if (prov === 'gdrive') {
                payload.bucket_or_root = doc.getElementById('astGdFolder').value.trim();
                var gdMode = doc.getElementById('astGdAuthMode').value;
                payload.auth_mode = gdMode;
                if (gdMode === 'service_account') {
                    payload.credentials = { service_account_json: doc.getElementById('astGdSaJson').value.trim() };
                } else if (gdMode === 'oauth_refresh') {
                    payload.credentials = {
                        client_id: doc.getElementById('astGdClientId').value.trim(),
                        client_secret: doc.getElementById('astGdClientSecret').value.trim(),
                        refresh_token: doc.getElementById('astGdRefreshToken').value.trim()
                    };
                } else {
                    payload.credentials = { access_token: doc.getElementById('astGdAccessToken').value.trim() };
                }
            } else if (prov === 'azure_blob') {
                payload.bucket_or_root = doc.getElementById('astAzContainer').value.trim();
                payload.credentials = {
                    account_name: doc.getElementById('astAzAccount').value.trim(),
                    account_key: doc.getElementById('astAzKey').value.trim(),
                    sas_token: doc.getElementById('astAzSas').value.trim()
                };
            } else if (prov === 'webdav') {
                payload.endpoint_url = doc.getElementById('astDavUrl').value.trim();
                payload.bucket_or_root = doc.getElementById('astDavRoot').value.trim();
                payload.allow_private_endpoint = doc.getElementById('astDavAllowPrivate').checked;
                var davUser = doc.getElementById('astDavUser').value.trim();
                var davPass = doc.getElementById('astDavPass').value;
                payload.credentials = davUser ? { username: davUser, password: davPass } : { bearer_token: davPass };
            } else if (prov === 'sftp') {
                payload.endpoint_url = doc.getElementById('astSftpHost').value.trim();
                payload.bucket_or_root = doc.getElementById('astSftpRoot').value.trim();
                payload.allow_private_endpoint = true;
                payload.credentials = {
                    username: doc.getElementById('astSftpUser').value.trim(),
                    password: doc.getElementById('astSftpPass').value
                };
            }

            var btn = doc.getElementById('astConnSubmitBtn');
            btn.disabled = true;
            var isEditing = !!state.editingConnId;
            var endpoint = isEditing
                ? ('/api/v1/assets/connections/' + encodeURIComponent(state.editingConnId))
                : '/api/v1/assets/connections';
            var method = isEditing ? 'PUT' : 'POST';

            api(endpoint, { method: method, json: payload }).then(function (res) {
                btn.disabled = false;
                state.editingConnId = null;
                connForm.reset();
                doc.getElementById('astConnModal').hidden = true;
                showBanner(res.message || (isEditing ? 'External storage provider updated.' : 'External storage provider saved.'), 'ok');
                loadAll();
            }).catch(function (err) {
                btn.disabled = false;
                showBanner(err.message || 'Failed to save provider.', 'err');
            });
        });
    }

    var reloadExtBtn = doc.getElementById('astReloadExtBtn');
    if (reloadExtBtn) { reloadExtBtn.addEventListener('click', loadConnections); }
    var browseGoBtn = doc.getElementById('astBrowseGoBtn');
    if (browseGoBtn) { browseGoBtn.addEventListener('click', fetchRemoteListing); }

    // Initial boot
    loadAll();
    loadGlobalLogs();
})();
