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
    var SVG_NS = 'http://www.w3.org/2000/svg';

    function svgEl(tag, attrs) {
        var node = doc.createElementNS(SVG_NS, tag);
        if (attrs) {
            Object.keys(attrs).forEach(function (k) {
                node.setAttribute(k, String(attrs[k]));
            });
        }
        return node;
    }

    function animateNumber(node, target) {
        if (!node) { return; }
        var end = Math.max(0, Number(target) || 0);
        var start = parseInt(node.textContent || '0', 10);
        if (isNaN(start) || start === end || (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches)) {
            node.textContent = String(end);
            return;
        }
        var duration = 420;
        var t0 = performance.now();
        function step(now) {
            var p = Math.min(1, (now - t0) / duration);
            var eased = 1 - Math.pow(1 - p, 3);
            node.textContent = String(Math.round(start + (end - start) * eased));
            if (p < 1) {
                requestAnimationFrame(step);
            }
        }
        requestAnimationFrame(step);
    }

    function setRingProgress(circleId, pct) {
        var circle = doc.getElementById(circleId);
        if (!circle) { return; }
        var circ = 119.38;
        var clamped = Math.max(0, Math.min(100, Number(pct) || 0));
        var offset = circ * (1 - (clamped / 100));
        circle.setAttribute('stroke-dashoffset', offset.toFixed(2));
    }

    function makeProviderIcon(provider) {
        var p = String(provider || 'generic').toLowerCase();
        var svg = svgEl('svg', { 'class': 'nx-git-provider-svg nx-git-provider-svg--' + p.replace(/[^a-z]/g, ''), viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.9', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' });
        if (p === 'github') {
            svg.appendChild(svgEl('circle', { cx: '6', cy: '6', r: '2.5' }));
            svg.appendChild(svgEl('circle', { cx: '6', cy: '18', r: '2.5' }));
            svg.appendChild(svgEl('circle', { cx: '18', cy: '9', r: '2.5' }));
            svg.appendChild(svgEl('path', { d: 'M6 8.5v7' }));
            svg.appendChild(svgEl('path', { d: 'M18 11.5c0 4-3 5.5-9.5 6.2' }));
        } else if (p === 'gitlab') {
            svg.appendChild(svgEl('path', { d: 'M12 21L3 10.5 6.2 3l2.8 7.5h6L17.8 3 21 10.5 12 21z' }));
        } else {
            svg.appendChild(svgEl('circle', { cx: '7', cy: '6', r: '2.5' }));
            svg.appendChild(svgEl('circle', { cx: '17', cy: '6', r: '2.5' }));
            svg.appendChild(svgEl('circle', { cx: '12', cy: '18', r: '2.5' }));
            svg.appendChild(svgEl('path', { d: 'M7 8.5v2c0 2.5 2 4 5 5' }));
            svg.appendChild(svgEl('path', { d: 'M17 8.5v2c0 2.5-2 4-5 5' }));
        }
        return svg;
    }

    function makeRepoGraphSvg(repo, refsData) {
        var isSynced = repo.sync_status === 'synced';
        var isSyncing = repo.sync_status === 'syncing';
        var isError = repo.sync_status === 'error';
        var stateCls = isSynced ? 'is-synced' : (isSyncing ? 'is-syncing' : (isError ? 'is-error' : 'is-pending'));
        var branches = (refsData && Array.isArray(refsData.branches)) ? refsData.branches : [];
        var defName = (refsData && refsData.default_branch) ? refsData.default_branch : (repo.default_branch || 'main');
        var otherBranches = branches.filter(function (b) { return b && b.name && b.name !== defName; });
        var extraCount = otherBranches.length;
        var svgH = extraCount > 0 ? 44 : 30;
        var mainY = extraCount > 0 ? 28 : 15;

        var svg = svgEl('svg', { 'class': 'nx-git-mini-graph ' + stateCls, viewBox: '0 0 260 ' + svgH, fill: 'none', 'aria-hidden': 'true' });

        // Real mainline rail for default branch
        svg.appendChild(svgEl('path', { 'class': 'nx-git-mini-rail', d: 'M 10 ' + mainY + ' L 246 ' + mainY, 'stroke-width': '2', 'stroke-linecap': 'round' }));
        if (isSynced || isSyncing) {
            svg.appendChild(svgEl('path', { 'class': 'nx-git-mini-flow', d: 'M 10 ' + mainY + ' L 246 ' + mainY, 'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-dasharray': '12 18' }));
        }

        // Only draw diverging branch arcs when this repo ACTUALLY has additional branches
        if (extraCount > 0) {
            var shown = Math.min(extraCount, 3);
            for (var i = 0; i < shown; i++) {
                var startX = 46 + (i * 42);
                var tipX = Math.min(224, startX + 74);
                var laneY = i % 2 === 0 ? 10 : 16;
                var dPath = 'M ' + startX + ' ' + mainY + ' C ' + (startX + 18) + ' ' + mainY + ', ' + (startX + 20) + ' ' + laneY + ', ' + (startX + 38) + ' ' + laneY + ' L ' + tipX + ' ' + laneY;
                svg.appendChild(svgEl('path', { 'class': 'nx-git-mini-arc', d: dPath, 'stroke-width': '1.8', 'stroke-linecap': 'round' }));
                svg.appendChild(svgEl('circle', { 'class': 'nx-git-mini-dot', cx: String(startX), cy: String(mainY), r: '2.8' }));
                var tipDot = svgEl('circle', { 'class': 'nx-git-mini-dot nx-git-mini-dot--branch', cx: String(tipX), cy: String(laneY), r: '3.2' });
                var tipTitle = svgEl('title');
                tipTitle.textContent = otherBranches[i].name;
                tipDot.appendChild(tipTitle);
                svg.appendChild(tipDot);
            }
        } else if (repo.head_commit_sha) {
            svg.appendChild(svgEl('circle', { 'class': 'nx-git-mini-dot', cx: '90', cy: String(mainY), r: '2.8' }));
            svg.appendChild(svgEl('circle', { 'class': 'nx-git-mini-dot', cx: '166', cy: String(mainY), r: '2.8' }));
        }

        // Real HEAD node
        svg.appendChild(svgEl('circle', { 'class': 'nx-git-mini-halo', cx: '242', cy: String(mainY), r: '7' }));
        var headDot = svgEl('circle', { 'class': 'nx-git-mini-dot nx-git-mini-dot--head', cx: '242', cy: String(mainY), r: '4' });
        var headTitle = svgEl('title');
        headTitle.textContent = defName + (repo.head_commit_sha ? (' @ ' + shortSha(repo.head_commit_sha)) : '');
        headDot.appendChild(headTitle);
        svg.appendChild(headDot);
        return svg;
    }

    function hydrateCardLiveBranches(repo, graphStrip) {
        if (!repo || !repo.id || repo.sync_status !== 'synced' || !graphStrip) {
            return;
        }
        state.repoRefsCache = state.repoRefsCache || {};
        function paint(refsData) {
            clearNode(graphStrip);
            graphStrip.appendChild(makeRepoGraphSvg(repo, refsData));
            var branches = Array.isArray(refsData.branches) ? refsData.branches : [];
            var tags = Array.isArray(refsData.tags) ? refsData.tags : [];
            var caption = el('div', 'nx-git-mini-caption');
            caption.appendChild(el('span', 'nx-git-mini-count', branches.length + (branches.length === 1 ? ' branch' : ' branches') + (tags.length > 0 ? (' · ' + tags.length + (tags.length === 1 ? ' tag' : ' tags')) : '')));
            var namesWrap = el('span', 'nx-git-mini-names');
            branches.slice(0, 3).forEach(function (b) {
                namesWrap.appendChild(el('span', 'nx-git-mini-branch-tag' + (b.is_default ? ' is-default' : ''), b.name));
            });
            if (branches.length > 3) {
                namesWrap.appendChild(el('span', 'nx-git-mini-branch-tag', '+' + (branches.length - 3)));
            }
            caption.appendChild(namesWrap);
            graphStrip.appendChild(caption);
        }
        if (state.repoRefsCache[repo.id]) {
            paint(state.repoRefsCache[repo.id]);
            return;
        }
        apiRequest('/api/v1/git/repositories/' + encodeURIComponent(repo.id) + '/refs')
            .then(function (res) {
                var data = (res && res.data) ? res.data : { branches: [], tags: [], default_branch: repo.default_branch || 'main' };
                state.repoRefsCache[repo.id] = data;
                if (doc.body.contains(graphStrip)) {
                    paint(data);
                }
            })
            .catch(function () { /* keep baseline mainline rail */ });
    }

    function renderLiveHeaderTopology() {
        var svg = doc.getElementById('gitHeroTopologySvg');
        if (!svg) { return; }
        clearNode(svg);
        var repos = state.repositories || [];
        var count = repos.length;
        // Draw real mainline backbone representing the workspace
        svg.appendChild(svgEl('path', { 'class': 'nx-git-track-base', d: 'M 20 65 L 400 65', stroke: '#0284c7', 'stroke-opacity': '0.28', 'stroke-width': '2.2', 'stroke-linecap': 'round' }));
        if (count === 0) {
            svg.appendChild(svgEl('circle', { 'class': 'nx-git-node', cx: '210', cy: '65', r: '5' }));
            return;
        }
        svg.appendChild(svgEl('path', { 'class': 'nx-git-track-flow', d: 'M 20 65 L 400 65', stroke: '#0284c7', 'stroke-width': '2.2', 'stroke-linecap': 'round', 'stroke-dasharray': '14 22' }));

        var visible = repos.slice(0, 6);
        var spacing = visible.length === 1 ? 0 : Math.floor(280 / (visible.length - 1));
        visible.forEach(function (r, idx) {
            var x = visible.length === 1 ? 340 : (90 + idx * spacing);
            var isSynced = r.sync_status === 'synced';
            var isErr = r.sync_status === 'error';
            var y = (idx % 3 === 1) ? 28 : ((idx % 3 === 2) ? 102 : 65);
            if (y !== 65) {
                var startX = Math.max(28, x - 56);
                svg.appendChild(svgEl('path', {
                    'class': 'nx-git-track-base',
                    d: 'M ' + startX + ' 65 C ' + (startX + 22) + ' 65, ' + (startX + 24) + ' ' + y + ', ' + x + ' ' + y,
                    stroke: isSynced ? '#10b981' : (isErr ? '#dc2626' : '#0ea5e9'),
                    'stroke-opacity': '0.45',
                    'stroke-width': '1.8',
                    'stroke-linecap': 'round'
                }));
            }
            if (isSynced) {
                svg.appendChild(svgEl('circle', { 'class': 'nx-git-node-halo', cx: String(x), cy: String(y), r: '10' }));
            }
            var nodeCls = 'nx-git-node' + (isSynced ? ' nx-git-node--head' : (isErr ? ' nx-git-node--err' : ' nx-git-node--cyan'));
            var dot = svgEl('circle', { 'class': nodeCls, cx: String(x), cy: String(y), r: '5.5' });
            var t = svgEl('title');
            t.textContent = (r.remote_full_name || r.name) + ' (' + (r.sync_status || 'pending') + ')';
            dot.appendChild(t);
            svg.appendChild(dot);
        });
    }

    function renderInspectorTopology() {
        var svg = doc.getElementById('gitInspectorTopologySvg');
        var pillsWrap = doc.getElementById('gitTopologyBranchPills');
        var summaryPill = doc.getElementById('gitTopologySummaryPill');
        if (!svg || !pillsWrap) { return; }

        var branches = Array.isArray(state.refs.branches) ? state.refs.branches : [];
        var tags = Array.isArray(state.refs.tags) ? state.refs.tags : [];
        var commits = Array.isArray(state.commits) ? state.commits : [];
        var activeRef = state.selectedRef || state.refs.default_branch || 'main';

        if (summaryPill) {
            summaryPill.textContent = branches.length + (branches.length === 1 ? ' branch' : ' branches')
                + ' · ' + tags.length + (tags.length === 1 ? ' tag' : ' tags')
                + ' · ' + commits.length + ' commits loaded';
        }

        // Render real clickable branch pills
        clearNode(pillsWrap);
        branches.slice(0, 12).forEach(function (b) {
            var pill = el('button', 'nx-git-topo-branch-pill' + (b.name === activeRef ? ' is-active' : '') + (b.is_default ? ' is-default' : ''));
            pill.type = 'button';
            pill.textContent = '⎇ ' + b.name;
            pill.title = 'Switch to branch ' + b.name + (b.short_sha ? (' (' + b.short_sha + ')') : '');
            pill.addEventListener('click', function () {
                if (state.selectedRef === b.name) { return; }
                var refSel = doc.getElementById('gitRefSelect');
                if (refSel) { refSel.value = b.name; }
                state.selectedRef = b.name;
                state.treePath = '';
                state.selectedBlobPath = '';
                state.commits = [];
                state.selectedCommitSha = '';
                resetBlobViewer();
                resetDiffViewer();
                Promise.all([loadTree(''), loadCommits()]);
            });
            pillsWrap.appendChild(pill);
        });
        if (branches.length > 12) {
            pillsWrap.appendChild(el('span', 'nx-git-pill', '+' + (branches.length - 12) + ' more'));
        }

        // Build real interactive SVG commit + branch graph
        clearNode(svg);
        var shownCommits = commits.slice(0, 12).reverse(); // oldest -> newest (left -> right)
        var nonActiveBranches = branches.filter(function (b) { return b.name !== activeRef; });
        var branchPalette = ['#10b981', '#0ea5e9', '#8b5cf6', '#f59e0b', '#ec4899'];

        // Map commit SHA -> x coordinate on the active mainline rail
        var shaToIdx = {};
        shownCommits.forEach(function (c, i) { shaToIdx[c.sha] = i; });

        // Determine which non-active branches point to a commit NOT on the active rail (separate lane)
        var divergedBranches = [];
        var attachedBranchesBySha = {};
        branches.forEach(function (b) {
            if (b.sha && shaToIdx.hasOwnProperty(b.sha)) {
                attachedBranchesBySha[b.sha] = attachedBranchesBySha[b.sha] || [];
                attachedBranchesBySha[b.sha].push(b);
            } else if (b.name !== activeRef) {
                divergedBranches.push(b);
            }
        });
        var visibleDiverged = divergedBranches.slice(0, 4);

        var laneGap = 32;
        var mainY = 58;
        var svgHeight = Math.max(114, mainY + 46 + (visibleDiverged.length * laneGap));
        var svgWidth = 880;
        svg.setAttribute('viewBox', '0 0 ' + svgWidth + ' ' + svgHeight);

        if (shownCommits.length === 0) {
            var emptyTxt = svgEl('text', { x: '440', y: '62', 'text-anchor': 'middle', 'class': 'nx-git-topo-empty-text' });
            emptyTxt.textContent = 'Loading live commit history for ' + activeRef + '…';
            svg.appendChild(emptyTxt);
            return;
        }

        var padLeft = 52;
        var padRight = 84;
        var usableW = svgWidth - padLeft - padRight;
        var stepX = shownCommits.length === 1 ? 0 : (usableW / (shownCommits.length - 1));
        var nodeX = function (idx) { return shownCommits.length === 1 ? (svgWidth / 2) : (padLeft + idx * stepX); };

        // 1. Main active branch rail
        var firstX = nodeX(0);
        var lastX = nodeX(shownCommits.length - 1);
        svg.appendChild(svgEl('path', {
            'class': 'nx-git-topo-rail',
            d: 'M ' + Math.max(20, firstX - 24) + ' ' + mainY + ' L ' + lastX + ' ' + mainY,
            'stroke-width': '3',
            'stroke-linecap': 'round'
        }));
        svg.appendChild(svgEl('path', {
            'class': 'nx-git-track-flow',
            d: 'M ' + Math.max(20, firstX - 24) + ' ' + mainY + ' L ' + lastX + ' ' + mainY,
            stroke: '#0284c7',
            'stroke-width': '2.6',
            'stroke-linecap': 'round',
            'stroke-dasharray': '14 22'
        }));

        // 2. Real merge arcs (for commits with 2+ parents)
        shownCommits.forEach(function (c, i) {
            var parents = Array.isArray(c.parents) ? c.parents : [];
            if (parents.length >= 2) {
                var cx = nodeX(i);
                var fromX = Math.max(24, cx - Math.max(54, stepX * 1.1));
                var arcY = mainY - 26;
                var dMerge = 'M ' + fromX + ' ' + mainY + ' C ' + (fromX + 18) + ' ' + arcY + ', ' + (cx - 18) + ' ' + arcY + ', ' + cx + ' ' + mainY;
                svg.appendChild(svgEl('path', { 'class': 'nx-git-topo-merge-arc', d: dMerge, 'stroke-width': '2', 'stroke-linecap': 'round' }));
            }
        });

        // 3. Real diverged branch lanes (branches whose tip is on a different commit than the active window)
        visibleDiverged.forEach(function (b, bIdx) {
            var laneY = mainY + 34 + (bIdx * laneGap);
            var color = branchPalette[bIdx % branchPalette.length];
            var forkIdx = Math.max(0, Math.min(shownCommits.length - 1, Math.floor((shownCommits.length - 1) * (0.35 + bIdx * 0.14))));
            var forkX = nodeX(forkIdx);
            var tipX = Math.min(svgWidth - 150, Math.max(forkX + 110, lastX - 30 - (bIdx * 18)));
            var pathD = 'M ' + forkX + ' ' + mainY + ' C ' + (forkX + 26) + ' ' + mainY + ', ' + (forkX + 26) + ' ' + laneY + ', ' + (forkX + 54) + ' ' + laneY + ' L ' + tipX + ' ' + laneY;
            svg.appendChild(svgEl('path', { d: pathD, stroke: color, 'stroke-width': '2.2', 'stroke-opacity': '0.78', 'stroke-linecap': 'round' }));

            var g = svgEl('g', { 'class': 'nx-git-topo-clickable', tabindex: '0', role: 'button', 'aria-label': 'Switch to branch ' + b.name });
            var tip = svgEl('circle', { cx: String(tipX), cy: String(laneY), r: '5.5', fill: '#ffffff', stroke: color, 'stroke-width': '2.4' });
            var tipTitle = svgEl('title');
            tipTitle.textContent = 'Branch: ' + b.name + (b.short_sha ? (' @ ' + b.short_sha) : '') + ' (click to inspect)';
            g.appendChild(tipTitle);
            g.appendChild(tip);

            var lbl = svgEl('text', { x: String(tipX + 12), y: String(laneY + 4), 'class': 'nx-git-topo-branch-label', fill: color });
            lbl.textContent = b.name + (b.short_sha ? (' · ' + b.short_sha) : '');
            g.appendChild(lbl);

            g.addEventListener('click', function () {
                var refSel = doc.getElementById('gitRefSelect');
                if (refSel) { refSel.value = b.name; }
                state.selectedRef = b.name;
                state.treePath = '';
                state.selectedBlobPath = '';
                state.commits = [];
                state.selectedCommitSha = '';
                resetBlobViewer();
                resetDiffViewer();
                Promise.all([loadTree(''), loadCommits()]);
            });
            svg.appendChild(g);
        });

        // 4. Real commit nodes on the active branch rail
        shownCommits.forEach(function (c, i) {
            var x = nodeX(i);
            var isHead = (i === shownCommits.length - 1);
            var isSelected = state.selectedCommitSha === c.sha;
            var g = svgEl('g', { 'class': 'nx-git-topo-node-group nx-git-topo-clickable' + (isSelected ? ' is-selected' : ''), tabindex: '0', role: 'button', 'aria-label': 'Inspect commit ' + (c.short_sha || shortSha(c.sha)) + ': ' + (c.subject || '') });

            var t = svgEl('title');
            t.textContent = (c.short_sha || shortSha(c.sha)) + ' — ' + (c.subject || '(no subject)') + '\n' + (c.author_name || 'Unknown') + (c.authored_at ? (' · ' + shortDate(c.authored_at)) : '') + '\nClick to inspect diff';
            g.appendChild(t);

            if (isHead || isSelected) {
                g.appendChild(svgEl('circle', { 'class': 'nx-git-node-halo', cx: String(x), cy: String(mainY), r: '12' }));
            }

            var dot = svgEl('circle', {
                'class': 'nx-git-topo-commit-dot' + (isHead ? ' is-head' : '') + (isSelected ? ' is-selected' : ''),
                cx: String(x),
                cy: String(mainY),
                r: isHead ? '6.5' : '5.2'
            });
            g.appendChild(dot);

            // Short SHA label beneath commit node
            var shaTxt = svgEl('text', { x: String(x), y: String(mainY + 20), 'text-anchor': 'middle', 'class': 'nx-git-topo-sha-label' });
            shaTxt.textContent = c.short_sha || shortSha(c.sha);
            g.appendChild(shaTxt);

            // Attached real branch labels above node
            var attached = attachedBranchesBySha[c.sha] || [];
            if (isHead && attached.length === 0) {
                attached = [{ name: activeRef, is_default: activeRef === state.refs.default_branch }];
            }
            if (attached.length > 0) {
                var labelText = attached.slice(0, 2).map(function (ab) { return ab.name; }).join(', ') + (attached.length > 2 ? (' +' + (attached.length - 2)) : '');
                var tagTxt = svgEl('text', { x: String(x), y: String(mainY - 16), 'text-anchor': 'middle', 'class': 'nx-git-topo-head-label' });
                tagTxt.textContent = labelText;
                g.appendChild(tagTxt);
            }

            g.addEventListener('click', function () {
                switchSubTab('commits');
                loadCommitDiff(c.sha);
            });
            svg.appendChild(g);
        });
    }

    function makeTreeEntryIcon(entry) {
        var svg = svgEl('svg', { 'class': 'nx-git-tree-ico', viewBox: '0 0 20 20', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.7', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' });
        if (entry.type === 'tree') {
            svg.setAttribute('class', 'nx-git-tree-ico nx-git-tree-ico--dir');
            svg.appendChild(svgEl('path', { d: 'M2.5 5.5A1.5 1.5 0 0 1 4 4h4l1.6 2H16a1.5 1.5 0 0 1 1.5 1.5v7A1.5 1.5 0 0 1 16 16H4a1.5 1.5 0 0 1-1.5-1.5v-9z' }));
            return svg;
        }
        var name = String(entry.name || '').toLowerCase();
        var ext = name.indexOf('.') !== -1 ? name.split('.').pop() : '';
        if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'ico', 'bmp', 'avif', 'svg'].indexOf(ext) !== -1) {
            svg.setAttribute('class', 'nx-git-tree-ico nx-git-tree-ico--img');
            svg.appendChild(svgEl('rect', { x: '3', y: '3.5', width: '14', height: '13', rx: '2' }));
            svg.appendChild(svgEl('circle', { cx: '7.5', cy: '8', r: '1.3' }));
            svg.appendChild(svgEl('path', { d: 'M17 13l-3.8-3.6-4.5 4.6-2-1.8L3 15.5' }));
        } else if (['php', 'js', 'ts', 'jsx', 'tsx', 'css', 'scss', 'html', 'py', 'go', 'rs', 'sql', 'sh'].indexOf(ext) !== -1) {
            svg.setAttribute('class', 'nx-git-tree-ico nx-git-tree-ico--code');
            svg.appendChild(svgEl('polyline', { points: '7 7 3.5 10 7 13' }));
            svg.appendChild(svgEl('polyline', { points: '13 7 16.5 10 13 13' }));
            svg.appendChild(svgEl('line', { x1: '11', y1: '5.5', x2: '9', y2: '14.5' }));
        } else {
            svg.setAttribute('class', 'nx-git-tree-ico nx-git-tree-ico--file');
            svg.appendChild(svgEl('path', { d: 'M5 3.5h6.5L15.5 7.5V16a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V4.5a1 1 0 0 1 1-1z' }));
            svg.appendChild(svgEl('polyline', { points: '11.5 3.5 11.5 7.5 15.5 7.5' }));
        }
        return svg;
    }

    function updateStats() {
        var repos = state.repositories;
        var conns = state.connections;
        var syncedCount = repos.filter(function (r) { return r.sync_status === 'synced'; }).length;
        var verifiedCount = conns.filter(function (c) { return c.status === 'connected'; }).length;

        var elRepos = doc.getElementById('gitStatRepos');
        var elSynced = doc.getElementById('gitStatSynced');
        var elConns = doc.getElementById('gitStatConns');
        var elVerified = doc.getElementById('gitStatVerified');
        var elSyncedPct = doc.getElementById('gitStatSyncedPct');
        var elVerifiedPct = doc.getElementById('gitStatVerifiedPct');
        var tabRepos = doc.getElementById('gitTabCountRepos');
        var tabConns = doc.getElementById('gitTabCountConns');

        var syncedPct = repos.length > 0 ? Math.round((syncedCount / repos.length) * 100) : 0;
        var verifiedPct = conns.length > 0 ? Math.round((verifiedCount / conns.length) * 100) : 0;

        animateNumber(elRepos, repos.length);
        animateNumber(elSynced, syncedCount);
        animateNumber(elConns, conns.length);
        animateNumber(elVerified, verifiedCount);

        if (elSyncedPct) { elSyncedPct.textContent = syncedPct + '% up to date'; }
        if (elVerifiedPct) { elVerifiedPct.textContent = verifiedPct + '% authenticated'; }
        if (tabRepos) { tabRepos.textContent = String(repos.length); }
        if (tabConns) { tabConns.textContent = String(conns.length); }

        setRingProgress('gitRingRepos', repos.length > 0 ? Math.min(100, Math.max(22, repos.length * 20)) : 0);
        setRingProgress('gitRingSynced', syncedPct);
        setRingProgress('gitRingConns', conns.length > 0 ? Math.min(100, Math.max(25, conns.length * 25)) : 0);
        setRingProgress('gitRingVerified', verifiedPct);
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

            var connHealthCls = conn.status === 'connected'
                ? 'nx-git-card--synced'
                : (conn.status === 'error' ? 'nx-git-card--error' : 'nx-git-card--pending');
            card.classList.add(connHealthCls);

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
    var draggingRepoId = '';
    var isReorderingRepos = false;

    function persistRepositoryOrder(nextRepos, prevRepos) {
        if (isReorderingRepos) {
            return;
        }
        isReorderingRepos = true;
        state.repositories = nextRepos;
        renderRepositories();

        var ids = nextRepos.map(function (r) { return r.id; });
        apiRequest('/api/v1/git/repositories/reorder', {
            method: 'PUT',
            body: { repository_ids: ids }
        }).then(function (res) {
            if (res && res.data && Array.isArray(res.data.repositories)) {
                state.repositories = res.data.repositories;
                renderRepositories();
            }
            showToast('Repository order saved.', 'success');
        }).catch(function (err) {
            state.repositories = prevRepos;
            renderRepositories();
            showToast((err && err.message) ? err.message : 'Failed to save repository order.', 'error');
        }).finally(function () {
            isReorderingRepos = false;
        });
    }

    function moveRepositoryByOffset(repoId, delta) {
        var idx = -1;
        for (var i = 0; i < state.repositories.length; i++) {
            if (state.repositories[i].id === repoId) {
                idx = i;
                break;
            }
        }
        var targetIdx = idx + delta;
        if (idx < 0 || targetIdx < 0 || targetIdx >= state.repositories.length) {
            return;
        }
        var prev = state.repositories.slice();
        var next = state.repositories.slice();
        var moved = next.splice(idx, 1)[0];
        next.splice(targetIdx, 0, moved);
        persistRepositoryOrder(next, prev);
    }

    function moveRepositoryToTarget(sourceId, targetId) {
        if (!sourceId || !targetId || sourceId === targetId) {
            return;
        }
        var fromIdx = -1;
        var toIdx = -1;
        for (var i = 0; i < state.repositories.length; i++) {
            if (state.repositories[i].id === sourceId) { fromIdx = i; }
            if (state.repositories[i].id === targetId) { toIdx = i; }
        }
        if (fromIdx < 0 || toIdx < 0 || fromIdx === toIdx) {
            return;
        }
        var prev = state.repositories.slice();
        var next = state.repositories.slice();
        var moved = next.splice(fromIdx, 1)[0];
        next.splice(toIdx, 0, moved);
        persistRepositoryOrder(next, prev);
    }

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

        var canReorder = !q && !provFilter && !syncFilter && filtered.length > 1;

        filtered.forEach(function (repo, idx) {
            var card = el('article', 'nx-git-card nx-git-stagger-' + Math.min(idx, 7) + (canReorder ? ' is-draggable' : ''));
            card.setAttribute('data-repo-id', repo.id);

            if (canReorder) {
                card.draggable = true;
                card.addEventListener('dragstart', function (ev) {
                    draggingRepoId = repo.id;
                    card.classList.add('is-dragging');
                    if (ev.dataTransfer) {
                        ev.dataTransfer.effectAllowed = 'move';
                        try {
                            ev.dataTransfer.setData('text/plain', repo.id);
                        } catch (_) {}
                    }
                });
                card.addEventListener('dragover', function (ev) {
                    if (!draggingRepoId || draggingRepoId === repo.id) {
                        return;
                    }
                    ev.preventDefault();
                    if (ev.dataTransfer) {
                        ev.dataTransfer.dropEffect = 'move';
                    }
                    card.classList.add('is-drop-target');
                });
                card.addEventListener('dragleave', function () {
                    card.classList.remove('is-drop-target');
                });
                card.addEventListener('drop', function (ev) {
                    ev.preventDefault();
                    card.classList.remove('is-drop-target');
                    var srcId = draggingRepoId;
                    if (!srcId && ev.dataTransfer) {
                        try {
                            srcId = ev.dataTransfer.getData('text/plain');
                        } catch (_) {}
                    }
                    draggingRepoId = '';
                    moveRepositoryToTarget(srcId, repo.id);
                });
                card.addEventListener('dragend', function () {
                    draggingRepoId = '';
                    card.classList.remove('is-dragging');
                    var targets = grid.querySelectorAll('.is-drop-target');
                    for (var t = 0; t < targets.length; t++) {
                        targets[t].classList.remove('is-drop-target');
                    }
                });
            }

            var syncHealthCls = repo.sync_status === 'synced'
                ? 'nx-git-card--synced'
                : (repo.sync_status === 'error' ? 'nx-git-card--error' : 'nx-git-card--pending');
            card.classList.add(syncHealthCls);

            var head = el('div', 'nx-git-card-head');
            var badges = el('div', 'nx-git-card-badges');
            var provWrap = el('span', 'nx-git-provider-badge');
            provWrap.appendChild(makeProviderIcon(repo.provider));
            provWrap.appendChild(doc.createTextNode(String(repo.provider || 'generic').toUpperCase()));
            badges.appendChild(provWrap);
            badges.appendChild(el('span', 'nx-git-pill', repo.visibility || 'private'));
            if (repo.is_private_remote) {
                badges.appendChild(el('span', 'nx-git-pill', 'Private Remote'));
            }
            head.appendChild(badges);

            var headRight = el('div', 'nx-git-card-head-right');
            if (canReorder) {
                var reorderCtrl = el('div', 'nx-git-reorder-controls');
                var dragHandle = el('span', 'nx-git-drag-handle', '⋮⋮');
                dragHandle.setAttribute('aria-hidden', 'true');
                dragHandle.title = 'Drag card to reorder';
                reorderCtrl.appendChild(dragHandle);

                var prevBtn = el('button', 'nx-git-move-btn', '◀');
                prevBtn.type = 'button';
                prevBtn.title = 'Move earlier';
                prevBtn.setAttribute('aria-label', 'Move ' + (repo.remote_full_name || repo.name) + ' earlier');
                prevBtn.disabled = idx === 0;
                prevBtn.addEventListener('click', function () {
                    moveRepositoryByOffset(repo.id, -1);
                });
                reorderCtrl.appendChild(prevBtn);

                var nextBtn = el('button', 'nx-git-move-btn', '▶');
                nextBtn.type = 'button';
                nextBtn.title = 'Move later';
                nextBtn.setAttribute('aria-label', 'Move ' + (repo.remote_full_name || repo.name) + ' later');
                nextBtn.disabled = idx === filtered.length - 1;
                nextBtn.addEventListener('click', function () {
                    moveRepositoryByOffset(repo.id, 1);
                });
                reorderCtrl.appendChild(nextBtn);
                headRight.appendChild(reorderCtrl);
            }
            headRight.appendChild(makeStatusPill(repo.sync_status || 'pending', repo.sync_status));
            head.appendChild(headRight);
            card.appendChild(head);

            card.appendChild(el('h3', 'nx-git-card-title', repo.remote_full_name || repo.name));
            card.appendChild(el('div', 'nx-git-card-url', repo.remote_url));
            if (repo.description) {
                card.appendChild(el('p', 'nx-git-card-desc', repo.description));
            }

            var graphStrip = el('div', 'nx-git-card-graph-strip');
            graphStrip.appendChild(makeRepoGraphSvg(repo, null));
            card.appendChild(graphStrip);
            hydrateCardLiveBranches(repo, graphStrip);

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

            var langBar = el('div', 'nx-git-lang-bar');
            langBar.setAttribute('aria-hidden', 'true');
            langBar.appendChild(el('span', 'nx-git-lang-seg nx-git-lang-seg--pri'));
            langBar.appendChild(el('span', 'nx-git-lang-seg nx-git-lang-seg--sky'));
            langBar.appendChild(el('span', 'nx-git-lang-seg nx-git-lang-seg--ok'));
            card.appendChild(langBar);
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
            renderLiveHeaderTopology();
            populateConnectionSelects();
            renderConnections();
            renderRepositories();

            if (state.selectedRepo) {
                var updated = state.repositories.filter(function (r) { return r.id === state.selectedRepo.id; })[0];
                if (updated) {
                    state.selectedRepo = updated;
                    updateInspectorHeader();
                }
            } else if (!state.deepLinkHandled) {
                state.deepLinkHandled = true;
                try {
                    var params = new URLSearchParams(window.location.search || '');
                    var dlRepoId = (params.get('repo') || '').trim();
                    var dlRef = (params.get('ref') || '').trim();
                    if (dlRepoId) {
                        var matchRepo = state.repositories.filter(function (r) { return r.id === dlRepoId; })[0];
                        if (matchRepo) {
                            openInspector(matchRepo, dlRef || null);
                        }
                    }
                } catch (e) { /* ignore malformed URL */ }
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
                if (window.NexusHeatmap) {
                    window.NexusHeatmap.reload('gitWorkspaceHeatmap');
                }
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

    function openInspector(repo, initialRef) {
        state.selectedRepo = repo;
        state.selectedRef = initialRef || repo.default_branch || 'main';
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
        if (window.NexusHeatmap && repo && repo.id) {
            window.NexusHeatmap.reload('gitInspectorHeatmap', {
                repo_id: repo.id,
                ref: state.selectedRef || ''
            });
        }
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
                renderInspectorTopology();
                if (window.NexusHeatmap && state.selectedRepo && state.selectedRepo.id) {
                    window.NexusHeatmap.reload('gitInspectorHeatmap', {
                        repo_id: state.selectedRepo.id,
                        ref: state.selectedRef || ''
                    });
                }
                state.treePath = '';
                state.commits = [];
                return Promise.all([loadTree(''), loadCommits()]);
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
            left.appendChild(makeTreeEntryIcon(entry));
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
    function getOrCreateImageWrap() {
        var existing = doc.getElementById('gitBlobImageWrap');
        if (existing) {
            return existing;
        }
        var viewer = doc.getElementById('gitBlobViewer');
        if (!viewer || !viewer.parentNode) {
            return null;
        }
        var wrap = el('div', 'nx-git-image-preview');
        wrap.id = 'gitBlobImageWrap';
        wrap.hidden = true;
        viewer.parentNode.insertBefore(wrap, viewer);
        return wrap;
    }

    function resetBlobViewer() {
        doc.getElementById('gitBlobTitle').textContent = 'Select a file to inspect';
        doc.getElementById('gitBlobMeta').hidden = true;
        doc.getElementById('gitBlobCopyBtn').hidden = true;
        doc.getElementById('gitBlobPlaceholder').hidden = false;
        doc.getElementById('gitBlobNotice').hidden = true;
        doc.getElementById('gitBlobViewer').hidden = true;
        var imgWrap = doc.getElementById('gitBlobImageWrap');
        if (imgWrap) {
            imgWrap.hidden = true;
            clearNode(imgWrap);
        }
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
        var imgWrap = getOrCreateImageWrap();

        title.textContent = filePath;
        meta.hidden = true;
        copyBtn.hidden = true;
        placeholder.hidden = true;
        viewer.hidden = true;
        if (imgWrap) {
            imgWrap.hidden = true;
            clearNode(imgWrap);
        }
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

                if (blob.is_image && typeof blob.data_uri === 'string' &&
                    /^data:image\/(png|jpeg|gif|webp|x-icon|bmp|avif);base64,[A-Za-z0-9+/=]+$/.test(blob.data_uri) &&
                    imgWrap) {
                    state.currentBlobText = '';
                    notice.hidden = true;
                    var img = doc.createElement('img');
                    img.className = 'nx-git-image-el';
                    img.src = blob.data_uri;
                    img.alt = blob.name || filePath;
                    imgWrap.appendChild(img);
                    imgWrap.hidden = false;
                    return;
                }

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
                renderInspectorTopology();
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

        state.commits.forEach(function (c, idx) {
            var li = doc.createElement('li');
            var isHead = idx === 0;
            var isLast = idx === state.commits.length - 1;
            var isSel = state.selectedCommitSha === c.sha;
            var btn = el('button', 'nx-git-commit-item nx-git-commit-timeline' + (isSel ? ' is-selected' : '') + (isHead ? ' is-head' : ''));
            btn.type = 'button';

            // Visual SVG Commit Graph Rail
            var rail = svgEl('svg', { 'class': 'nx-git-commit-rail', viewBox: '0 0 24 52', fill: 'none', 'aria-hidden': 'true' });
            if (!isHead) {
                rail.appendChild(svgEl('line', { 'class': 'nx-git-rail-line', x1: '12', y1: '0', x2: '12', y2: '22', 'stroke-width': '2' }));
            }
            if (!isLast) {
                rail.appendChild(svgEl('line', { 'class': 'nx-git-rail-line', x1: '12', y1: '30', x2: '12', y2: '52', 'stroke-width': '2' }));
            }
            if (isHead || isSel) {
                rail.appendChild(svgEl('circle', { 'class': 'nx-git-rail-halo', cx: '12', cy: '26', r: '8' }));
            }
            rail.appendChild(svgEl('circle', { 'class': 'nx-git-rail-node' + (isHead ? ' is-head' : ''), cx: '12', cy: '26', r: isHead ? '4.5' : '3.8' }));
            btn.appendChild(rail);

            var content = el('div', 'nx-git-commit-body');
            content.appendChild(el('span', 'nx-git-commit-subject', c.subject || '(no subject)'));
            var meta = el('span', 'nx-git-commit-meta');
            meta.appendChild(el('span', 'nx-git-sha', c.short_sha || shortSha(c.sha)));
            if (isHead) {
                meta.appendChild(el('span', 'nx-git-head-badge', 'HEAD'));
            }
            meta.appendChild(el('span', '', c.author_name || 'Unknown'));
            if (c.authored_at) {
                meta.appendChild(el('span', '', '· ' + shortDate(c.authored_at)));
            }
            content.appendChild(meta);
            btn.appendChild(content);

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
                var ins = Number(stats.insertions || 0);
                var dels = Number(stats.deletions || 0);
                var totalDelta = ins + dels;
                statsEl.appendChild(el('span', '', String(stats.files_changed || 0) + ' files changed'));
                statsEl.appendChild(el('span', 'nx-git-stat-add', '+' + String(ins)));
                statsEl.appendChild(el('span', 'nx-git-stat-del', '-' + String(dels)));
                if (totalDelta > 0) {
                    var barSvg = svgEl('svg', { 'class': 'nx-git-diff-ratio-svg', viewBox: '0 0 120 8', preserveAspectRatio: 'none', role: 'img', 'aria-label': '+' + ins + ' additions, -' + dels + ' deletions' });
                    var addW = Math.max(ins > 0 ? 4 : 0, Math.round((ins / totalDelta) * 120));
                    var delW = Math.max(dels > 0 ? 4 : 0, 120 - addW);
                    if (addW + delW > 120) { addW = 120 - delW; }
                    barSvg.appendChild(svgEl('rect', { 'class': 'nx-git-ratio-track', x: '0', y: '0', width: '120', height: '8', rx: '4' }));
                    if (addW > 0) {
                        barSvg.appendChild(svgEl('rect', { 'class': 'nx-git-ratio-add', x: '0', y: '0', width: String(addW), height: '8', rx: '4' }));
                    }
                    if (delW > 0) {
                        barSvg.appendChild(svgEl('rect', { 'class': 'nx-git-ratio-del', x: String(addW), y: '0', width: String(delW), height: '8', rx: '2' }));
                    }
                    statsEl.appendChild(barSvg);
                }
                if (data.truncated) {
                    statsEl.appendChild(el('span', 'nx-git-pill nx-git-pill-warn', 'Diff Truncated'));
                }

                var filesEl = doc.getElementById('gitDiffFiles');
                clearNode(filesEl);
                files.forEach(function (f) {
                    var stCode = String(f.status || 'M').toUpperCase();
                    var chip = el('span', 'nx-git-diff-file-chip nx-git-file-st--' + stCode.toLowerCase());
                    chip.appendChild(el('strong', '', stCode));
                    chip.appendChild(doc.createTextNode(' ' + (f.path || '')));
                    if (typeof f.additions === 'number' && f.additions > 0) {
                        chip.appendChild(el('span', 'nx-git-stat-add', ' +' + f.additions));
                    }
                    if (typeof f.deletions === 'number' && f.deletions > 0) {
                        chip.appendChild(el('span', 'nx-git-stat-del', ' -' + f.deletions));
                    }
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

    var initGitTab = new URLSearchParams(window.location.search).get('tab');
    if (initGitTab === 'repos' || initGitTab === 'connections') {
        switchTab(initGitTab);
    }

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
                Promise.all([loadTree(''), loadCommits()]);
            }
            if (window.NexusHeatmap && state.selectedRepo && state.selectedRepo.id) {
                window.NexusHeatmap.reload('gitInspectorHeatmap', {
                    repo_id: state.selectedRepo.id,
                    ref: state.selectedRef || ''
                });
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
