/*!
 * Dreambox Nexus — Command Layer (zero-dependency, CSP-safe)
 *
 * - Global command palette (Ctrl/Cmd+K, "/") with fuzzy search, scopes and recents
 * - "g" + key navigation chords (e.g. g h → Home)
 * - "On this page" jump targets discovered from the live document
 * - Hardened confirm dialog for destructive forms ([data-nx-confirm])
 *
 * Security invariants:
 * - Never uses innerHTML / eval / inline handlers; all text is set via textContent.
 * - Command data is server-rendered and RBAC-filtered; client only reads it.
 * - Navigation is restricted to same-origin paths (no scheme / protocol-relative URLs).
 * - Recents persist command IDs only (no URLs, no PII) and are re-validated on read.
 */
(function () {
    'use strict';

    if (window.__nxCommandLayer) { return; }
    window.__nxCommandLayer = true;

    var doc = document;
    var SVG_NS = 'http://www.w3.org/2000/svg';
    var RECENT_KEY = 'nx-cmd-recent';
    var RECENT_MAX = 5;
    var isMac = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '');

    /* ── Static icon library (path data only, never sourced from payload) ───── */
    var ICONS = {
        home: ['M3 10.5 12 3l9 7.5', 'M5 9.5V21h14V9.5', 'M9.5 21v-6h5v6'],
        shield: ['M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'],
        grid: ['M3 3h7v7H3z', 'M14 3h7v7h-7z', 'M14 14h7v7h-7z', 'M3 14h7v7H3z'],
        code: ['M16 18l6-6-6-6', 'M8 6l-6 6 6 6'],
        book: ['M4 19.5A2.5 2.5 0 0 1 6.5 17H20', 'M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z'],
        pulse: ['M22 12h-4l-3 9L9 3l-3 9H2'],
        users: ['M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2', 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M23 21v-2a4 4 0 0 0-3-3.87', 'M16 3.13a4 4 0 0 1 0 7.75'],
        key: ['M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.78 7.78 5.5 5.5 0 0 1 7.78-7.78zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4'],
        layers: ['M12 2 2 7l10 5 10-5-10-5z', 'M2 17l10 5 10-5', 'M2 12l10 5 10-5'],
        inbox: ['M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z'],
        scroll: ['M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z', 'M14 2v6h6', 'M16 13H8', 'M16 17H8', 'M10 9H8'],
        server: ['M2 3h20v14H2z', 'M8 21h8', 'M12 17v4'],
        mail: ['M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z', 'M22 6l-10 7L2 6'],
        check: ['M22 11.08V12a10 10 0 1 1-5.93-9.14', 'M22 4 12 14.01l-3-3'],
        radar: ['M12 12m-10 0a10 10 0 1 0 20 0a10 10 0 1 0-20 0', 'M12 12m-6 0a6 6 0 1 0 12 0a6 6 0 1 0-12 0', 'M12 12l7-7'],
        user: ['M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2', 'M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z'],
        lock: ['M5 11h14v11H5z', 'M7 11V7a5 5 0 0 1 10 0v4'],
        login: ['M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4', 'M10 17l5-5-5-5', 'M15 12H3'],
        logout: ['M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4', 'M16 17l5-5-5-5', 'M21 12H9'],
        printer: ['M6 9V2h12v7', 'M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2', 'M6 14h12v8H6z'],
        calendar: ['M3 4h18v18H3z', 'M16 2v4', 'M8 2v4', 'M3 10h18'],
        arrowUp: ['M12 19V5', 'M5 12l7-7 7 7'],
        hash: ['M4 9h16', 'M4 15h16', 'M10 3 8 21', 'M16 3l-2 18'],
        clock: ['M12 12m-10 0a10 10 0 1 0 20 0a10 10 0 1 0-20 0', 'M12 6v6l4 2'],
        search: ['M11 11m-8 0a8 8 0 1 0 16 0a8 8 0 1 0-16 0', 'M21 21l-4.35-4.35'],
        bolt: ['M13 2 3 14h9l-1 8 10-12h-9l1-8z'],
        warn: ['M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z', 'M12 9v4', 'M12 17h.01'],
        moon: ['M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z'],
        eyeOff: ['M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94', 'M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19', 'M1 1l22 22'],
        sliders: ['M4 21v-7', 'M4 10V3', 'M12 21v-9', 'M12 8V3', 'M20 21v-5', 'M20 12V3', 'M1 14h6', 'M9 8h6', 'M17 16h6'],
        keyboard: ['M2 6h20v12H2z', 'M6 10h.01', 'M10 10h.01', 'M14 10h.01', 'M18 10h.01', 'M8 14h8'],
        git: ['M6 3v12', 'M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6z', 'M6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z', 'M18 9a9 9 0 0 1-9 9']
    };

    function icon(name, size) {
        var paths = ICONS[name] || ICONS.bolt;
        var svg = doc.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('width', String(size || 16));
        svg.setAttribute('height', String(size || 16));
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');
        svg.setAttribute('focusable', 'false');
        for (var i = 0; i < paths.length; i++) {
            var p = doc.createElementNS(SVG_NS, 'path');
            p.setAttribute('d', paths[i]);
            svg.appendChild(p);
        }
        return svg;
    }

    function el(tag, cls, text) {
        var node = doc.createElement(tag);
        if (cls) { node.className = cls; }
        if (text !== undefined && text !== null) { node.textContent = String(text); }
        return node;
    }

    function clampText(s, max) {
        s = String(s || '').replace(/\s+/g, ' ').trim();
        return s.length > max ? s.slice(0, max - 1) + '\u2026' : s;
    }

    /* ── Same-origin navigation guard ───────────────────────────────────────── */
    function safeHref(href) {
        if (typeof href !== 'string' || href === '') { return null; }
        if (/^\s*(javascript|data|vbscript|file):/i.test(href) || /^\s*\/\//.test(href)) { return null; }
        try {
            var u = new URL(href, window.location.origin);
            if (u.origin !== window.location.origin) { return null; }
            if (u.protocol !== 'https:' && u.protocol !== 'http:') { return null; }
            return u.pathname + u.search + u.hash;
        } catch (e) {
            return null;
        }
    }

    function isEditable(target) {
        if (!target || target === doc.body) { return false; }
        var tag = (target.tagName || '').toLowerCase();
        if (tag === 'input' || tag === 'textarea' || tag === 'select') { return true; }
        return !!target.isContentEditable;
    }

    /* ── Payload (server-rendered, RBAC-filtered JSON) ──────────────────────── */
    var payload = { commands: [], signedIn: false };
    var dataNode = doc.getElementById('nxCommandData');
    if (dataNode) {
        try {
            var parsed = JSON.parse(dataNode.textContent || '{}');
            if (parsed && Array.isArray(parsed.commands)) { payload = parsed; }
        } catch (e) { /* malformed payload: palette degrades to on-page sections */ }
    }

    var baseCommands = payload.commands.filter(function (c) {
        if (!c || typeof c.id !== 'string' || typeof c.label !== 'string') { return false; }
        if (c.href) {
            c.href = safeHref(c.href);
            return c.href !== null;
        }
        return typeof c.action === 'string';
    }).map(function (c) {
        return {
            id: c.id,
            group: clampText(c.group || 'Navigate', 40),
            label: clampText(c.label, 80),
            hint: clampText(c.hint || '', 120),
            href: c.href || null,
            action: c.action || null,
            icon: typeof c.icon === 'string' ? c.icon : 'bolt',
            keywords: clampText(c.keywords || '', 200).toLowerCase(),
            chord: typeof c.chord === 'string' && /^g [a-z]$/.test(c.chord) ? c.chord : '',
            kind: c.action ? 'action' : 'page',
            danger: !!c.danger
        };
    });

    var byId = {};
    baseCommands.forEach(function (c) { byId[c.id] = c; });

    // Register Git Workspace route for authenticated users if not already in server payload.
    // Note: "g g" is already bound to Identity Groups for admins, so we use "g v" (Version Control / Git) to avoid collisions.
    if (payload.signedIn && !byId.git) {
        var gitHref = safeHref((payload.base || '') + '/git/');
        if (gitHref) {
            var usedChords = {};
            baseCommands.forEach(function (c) { if (c.chord) { usedChords[c.chord] = true; } });
            var gitChord = !usedChords['g v'] ? 'g v' : (!usedChords['g t'] ? 'g t' : '');
            var gitCmd = {
                id: 'git',
                group: 'Platform & Tools',
                label: 'Git Workspace — Repositories & Mirrors',
                hint: 'Connect GitHub or any Git host, sync bare mirrors, browse code & diffs',
                href: gitHref,
                action: null,
                icon: 'git',
                keywords: 'git github gitlab gitea bitbucket repos repositories commits branches diff code',
                chord: gitChord,
                kind: 'page',
                danger: false
            };
            baseCommands.push(gitCmd);
            byId.git = gitCmd;
        }
    }

    /* ── "On this page" discovery ───────────────────────────────────────────── */
    function collectSections() {
        var out = [];
        var seen = {};
        var nodes = doc.querySelectorAll('main h2, main h3, .container h2, article h2, section[id] > h2, section[id] > header h2');
        for (var i = 0; i < nodes.length && out.length < 40; i++) {
            var h = nodes[i];
            if (h.closest('.nx-cmd, .nexus-topbar, [hidden], .modal, dialog')) { continue; }
            var text = clampText(h.textContent, 70);
            if (text === '' || seen[text]) { continue; }
            var rect = h.getBoundingClientRect();
            if (rect.width === 0 && rect.height === 0) { continue; }
            seen[text] = true;
            var host = h.closest('section[id], [id]');
            out.push({
                id: 'sec:' + i,
                group: 'On this page',
                label: text,
                hint: host && host.id ? '#' + clampText(host.id, 40) : 'Jump to section',
                node: h,
                icon: 'hash',
                keywords: '',
                chord: '',
                kind: 'section'
            });
        }
        return out;
    }

    /* ── Recents (command IDs only) ─────────────────────────────────────────── */
    function readRecents() {
        try {
            var raw = JSON.parse(window.localStorage.getItem(RECENT_KEY) || '[]');
            if (!Array.isArray(raw)) { return []; }
            return raw.filter(function (id) { return typeof id === 'string' && byId[id]; }).slice(0, RECENT_MAX);
        } catch (e) {
            return [];
        }
    }

    function pushRecent(id) {
        if (!byId[id]) { return; }
        try {
            var list = readRecents().filter(function (x) { return x !== id; });
            list.unshift(id);
            window.localStorage.setItem(RECENT_KEY, JSON.stringify(list.slice(0, RECENT_MAX)));
        } catch (e) { /* storage disabled: ignore */ }
    }

    /* ── Fuzzy scoring ──────────────────────────────────────────────────────── */
    function fuzzy(query, text) {
        var q = query.toLowerCase();
        var t = text.toLowerCase();
        if (q === '') { return { score: 0, idx: [] }; }
        var direct = t.indexOf(q);
        if (direct !== -1) {
            var idxs = [];
            for (var k = 0; k < q.length; k++) { idxs.push(direct + k); }
            var bonus = direct === 0 ? 40 : (/[\s\/\-_&(]/.test(t.charAt(direct - 1)) ? 28 : 18);
            return { score: 100 + bonus - t.length * 0.05, idx: idxs };
        }
        var ti = 0;
        var score = 0;
        var prev = -2;
        var idx = [];
        for (var i = 0; i < q.length; i++) {
            var ch = q.charAt(i);
            if (ch === ' ') { continue; }
            var f = t.indexOf(ch, ti);
            if (f === -1) { return null; }
            idx.push(f);
            score += (f === prev + 1) ? 6 : 1;
            if (f === 0 || /[\s\/\-_&(]/.test(t.charAt(f - 1))) { score += 5; }
            prev = f;
            ti = f + 1;
        }
        return { score: score - t.length * 0.05, idx: idx };
    }

    /* ── Palette DOM ────────────────────────────────────────────────────────── */
    var SCOPES = [
        { key: 'all', label: 'Everything', prefix: '' },
        { key: 'page', label: 'Pages', prefix: '' },
        { key: 'action', label: 'Actions', prefix: '>' },
        { key: 'section', label: 'On this page', prefix: '#' }
    ];

    var state = { open: false, scope: 'all', items: [], active: 0, lastFocus: null, sections: [] };

    var backdrop = el('div', 'nx-cmd-backdrop nx-no-print');
    backdrop.hidden = true;

    var dialog = el('div', 'nx-cmd');
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    dialog.setAttribute('aria-label', 'Command palette');

    var head = el('div', 'nx-cmd-head');
    var searchIco = el('span', 'nx-cmd-search-ico');
    searchIco.appendChild(icon('search', 18));
    var input = el('input', 'nx-cmd-input');
    input.type = 'text';
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-expanded', 'true');
    input.setAttribute('aria-controls', 'nxCmdList');
    input.setAttribute('aria-autocomplete', 'list');
    input.setAttribute('autocomplete', 'off');
    input.setAttribute('autocapitalize', 'off');
    input.setAttribute('spellcheck', 'false');
    input.setAttribute('maxlength', '80');
    input.placeholder = 'Search pages, actions, or sections\u2026';
    var escBtn = el('button', 'nx-cmd-esc-btn');
    escBtn.type = 'button';
    escBtn.setAttribute('aria-label', 'Close command palette');
    escBtn.title = 'Close (Esc)';
    var escHint = el('kbd', 'nx-kbd nx-cmd-esc', 'Esc');
    escBtn.appendChild(escHint);
    escBtn.addEventListener('click', function () {
        if (input.value !== '') { input.value = ''; state.active = 0; render(); input.focus(); }
        else { close(); }
    });
    head.appendChild(searchIco);
    head.appendChild(input);
    head.appendChild(escBtn);

    var scopeBar = el('div', 'nx-cmd-scopes');
    scopeBar.setAttribute('role', 'tablist');
    scopeBar.setAttribute('aria-label', 'Result scope');
    var scopeButtons = {};
    SCOPES.forEach(function (s) {
        var b = el('button', 'nx-cmd-scope', s.label);
        b.type = 'button';
        b.setAttribute('role', 'tab');
        b.setAttribute('data-scope', s.key);
        if (s.prefix) {
            var pk = el('span', 'nx-cmd-scope-prefix', s.prefix);
            pk.setAttribute('aria-hidden', 'true');
            b.appendChild(pk);
        }
        b.addEventListener('click', function () {
            setScope(s.key);
            input.focus();
        });
        scopeButtons[s.key] = b;
        scopeBar.appendChild(b);
    });

    var list = el('ul', 'nx-cmd-list');
    list.id = 'nxCmdList';
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-label', 'Results');

    var empty = el('div', 'nx-cmd-empty');
    empty.hidden = true;
    var emptyIco = el('span', 'nx-cmd-empty-ico');
    emptyIco.appendChild(icon('radar', 26));
    var emptyTitle = el('strong', '', 'No matches in your scope');
    var emptySub = el('span', '', 'Results are filtered by your role. Try fewer letters or another scope.');
    empty.appendChild(emptyIco);
    empty.appendChild(emptyTitle);
    empty.appendChild(emptySub);

    var foot = el('div', 'nx-cmd-foot');
    function footKey(keys, label) {
        var wrap = el('span', 'nx-cmd-foot-item');
        keys.forEach(function (k) { wrap.appendChild(el('kbd', 'nx-kbd', k)); });
        wrap.appendChild(el('span', '', label));
        return wrap;
    }
    foot.appendChild(footKey(['\u2191', '\u2193'], 'navigate'));
    foot.appendChild(footKey(['\u21B5'], 'open'));
    foot.appendChild(footKey([isMac ? '\u2318' : 'Ctrl', '\u21B5'], 'new tab'));
    foot.appendChild(footKey(['g', 'h'], 'chords'));
    var trust = el('span', 'nx-cmd-trust');
    trust.appendChild(icon('lock', 12));
    trust.appendChild(el('span', '', payload.signedIn ? 'RBAC-scoped results' : 'Public scope'));
    foot.appendChild(trust);

    dialog.appendChild(head);
    dialog.appendChild(scopeBar);
    dialog.appendChild(list);
    dialog.appendChild(empty);
    dialog.appendChild(foot);
    backdrop.appendChild(dialog);

    var live = el('div', 'nx-sr-only');
    live.setAttribute('aria-live', 'polite');
    live.setAttribute('role', 'status');

    function mount() {
        if (!backdrop.isConnected) { doc.body.appendChild(backdrop); }
        if (!live.isConnected) { doc.body.appendChild(live); }
    }

    /* ── Rendering ──────────────────────────────────────────────────────────── */
    function highlight(label, idx) {
        var frag = doc.createDocumentFragment();
        if (!idx || idx.length === 0) {
            frag.appendChild(doc.createTextNode(label));
            return frag;
        }
        var set = {};
        idx.forEach(function (i) { set[i] = true; });
        var buf = '';
        var inMark = false;
        for (var i = 0; i < label.length; i++) {
            var hit = !!set[i];
            if (hit !== inMark) {
                if (buf) { frag.appendChild(inMark ? el('mark', 'nx-cmd-mark', buf) : doc.createTextNode(buf)); }
                buf = '';
                inMark = hit;
            }
            buf += label.charAt(i);
        }
        if (buf) { frag.appendChild(inMark ? el('mark', 'nx-cmd-mark', buf) : doc.createTextNode(buf)); }
        return frag;
    }

    function parseQuery(raw) {
        var q = raw.replace(/^\s+/, '');
        var scope = state.scope;
        if (q.charAt(0) === '>') { scope = 'action'; q = q.slice(1); }
        else if (q.charAt(0) === '#') { scope = 'section'; q = q.slice(1); }
        return { q: q.trim(), scope: scope };
    }

    function compute() {
        var parsed = parseQuery(input.value);
        var pool = baseCommands.concat(state.sections);
        var scope = parsed.scope;
        var q = parsed.q;
        var results = [];

        pool.forEach(function (c) {
            if (scope !== 'all' && c.kind !== scope) { return; }
            if (q === '') {
                results.push({ cmd: c, score: 0, idx: [] });
                return;
            }
            var m = fuzzy(q, c.label);
            if (m) {
                results.push({ cmd: c, score: m.score + 20, idx: m.idx });
                return;
            }
            var hay = (c.keywords + ' ' + c.hint + ' ' + c.group).toLowerCase();
            var k = fuzzy(q, hay);
            if (k && k.score > 4) { results.push({ cmd: c, score: k.score * 0.5, idx: [] }); }
        });

        if (q === '') {
            // Default ordering: recents first (only in "all"), then server order grouped
            var recents = scope === 'all' ? readRecents() : [];
            var recentItems = recents.map(function (id) {
                return { cmd: byId[id], score: 0, idx: [], recent: true };
            });
            var rest = results.filter(function (r) { return recents.indexOf(r.cmd.id) === -1; });
            return recentItems.concat(rest);
        }

        results.sort(function (a, b) { return b.score - a.score; });
        return results.slice(0, 40);
    }

    function render() {
        state.items = compute();
        while (list.firstChild) { list.removeChild(list.firstChild); }

        var parsed = parseQuery(input.value);
        SCOPES.forEach(function (s) {
            var on = s.key === parsed.scope;
            scopeButtons[s.key].classList.toggle('is-active', on);
            scopeButtons[s.key].setAttribute('aria-selected', on ? 'true' : 'false');
        });

        if (state.items.length === 0) {
            empty.hidden = false;
            list.hidden = true;
            input.removeAttribute('aria-activedescendant');
            live.textContent = 'No results';
            return;
        }
        empty.hidden = true;
        list.hidden = false;

        var GROUP_ICONS = {
            'Recent': 'clock',
            'Best matches': 'search',
            'Gateway': 'home',
            'Project Management': 'layers',
            'Platform & Tools': 'git',
            'SecOps & Operations': 'shield',
            'Identity & Governance': 'users',
            'Identity': 'user',
            'Messaging': 'mail',
            'Atmosphere & Sentinel': 'sliders',
            'Actions': 'bolt',
            'On this page': 'hash'
        };

        var lastGroup = null;
        var grouped = parsed.q === '';
        state.items.forEach(function (r, i) {
            var c = r.cmd;
            var groupName = r.recent ? 'Recent' : (grouped ? c.group : 'Best matches');
            if (groupName !== lastGroup) {
                var g = el('li', 'nx-cmd-group');
                g.setAttribute('role', 'presentation');
                var gIco = el('span', 'nx-cmd-group-ico');
                gIco.appendChild(icon(GROUP_ICONS[groupName] || 'grid', 12));
                g.appendChild(gIco);
                g.appendChild(el('span', 'nx-cmd-group-label', groupName));
                g.appendChild(el('span', 'nx-cmd-group-line'));
                list.appendChild(g);
                lastGroup = groupName;
            }
            var li = el('li', 'nx-cmd-item' + (c.danger ? ' is-danger' : ''));
            li.id = 'nxCmdOpt' + i;
            li.setAttribute('role', 'option');
            li.setAttribute('data-index', String(i));
            var ico = el('span', 'nx-cmd-ico');
            ico.appendChild(icon(r.recent ? 'clock' : c.icon, 16));
            var text = el('span', 'nx-cmd-text');
            var label = el('span', 'nx-cmd-label');
            label.appendChild(highlight(c.label, r.idx));
            text.appendChild(label);
            if (c.hint) { text.appendChild(el('span', 'nx-cmd-hint', c.hint)); }
            var meta = el('span', 'nx-cmd-meta');
            if (c.chord) {
                c.chord.split(' ').forEach(function (k) { meta.appendChild(el('kbd', 'nx-kbd nx-kbd-keycap', k.toUpperCase())); });
            } else {
                meta.appendChild(el('span', 'nx-cmd-kind', c.kind === 'action' ? 'Action' : (c.kind === 'section' ? 'Jump' : 'Page')));
            }
            li.appendChild(ico);
            li.appendChild(text);
            li.appendChild(meta);
            li.addEventListener('mousemove', function () {
                if (state.active !== i) { setActive(i, false); }
            });
            li.addEventListener('click', function (e) {
                run(state.items[i].cmd, e.ctrlKey || e.metaKey);
            });
            list.appendChild(li);
        });

        setActive(Math.min(state.active, state.items.length - 1), true);
        live.textContent = state.items.length + (state.items.length === 1 ? ' result' : ' results');
    }

    function setActive(i, scroll) {
        if (state.items.length === 0) { return; }
        if (i < 0) { i = state.items.length - 1; }
        if (i >= state.items.length) { i = 0; }
        state.active = i;
        var opts = list.querySelectorAll('.nx-cmd-item');
        for (var k = 0; k < opts.length; k++) {
            var on = k === i;
            opts[k].classList.toggle('is-active', on);
            opts[k].setAttribute('aria-selected', on ? 'true' : 'false');
            if (on) {
                input.setAttribute('aria-activedescendant', opts[k].id);
                if (scroll) { opts[k].scrollIntoView({ block: 'nearest' }); }
            }
        }
    }

    function setScope(key) {
        state.scope = key;
        input.value = input.value.replace(/^\s*[>#]/, '');
        state.active = 0;
        render();
    }

    /* ── Open / close ───────────────────────────────────────────────────────── */
    function open(prefill) {
        if (window.NexusPmPalette && typeof window.NexusPmPalette.close === 'function') {
            window.NexusPmPalette.close();
        }
        mount();
        if (state.open) { input.focus(); return; }
        state.lastFocus = doc.activeElement;
        state.sections = collectSections();
        state.open = true;
        state.active = 0;
        state.scope = 'all';
        input.value = typeof prefill === 'string' ? prefill : '';
        backdrop.hidden = false;
        doc.documentElement.classList.add('nx-cmd-open');
        render();
        // Next frame for the entrance transition
        window.requestAnimationFrame(function () {
            backdrop.classList.add('is-visible');
            input.focus();
            input.select();
        });
        syncTriggers(true);
    }

    function close() {
        if (!state.open) { return; }
        state.open = false;
        backdrop.classList.remove('is-visible');
        backdrop.hidden = true;
        doc.documentElement.classList.remove('nx-cmd-open');
        syncTriggers(false);
        if (state.lastFocus && typeof state.lastFocus.focus === 'function' && state.lastFocus.isConnected) {
            state.lastFocus.focus();
        }
    }

    function syncTriggers(isOpen) {
        var triggers = doc.querySelectorAll('[data-nx-cmd-open]');
        for (var i = 0; i < triggers.length; i++) {
            triggers[i].setAttribute('aria-expanded', isOpen ? 'true' : 'false');
        }
    }

    /* ── Command execution ──────────────────────────────────────────────────── */
    var ACTIONS = {
        print: function () { window.print(); },
        top: function () { window.scrollTo({ top: 0, behavior: 'smooth' }); },
        briefing: function () {
            var modal = doc.getElementById('contact');
            if (modal) {
                modal.classList.add('open');
                doc.dispatchEvent(new CustomEvent('nexus:briefing-open'));
            } else {
                var href = safeHref((payload.base || '') + '/#contact');
                if (href) { window.location.assign(href); }
            }
        },
        logout: function () {
            // Re-use the server-rendered topbar form so the CSRF token never enters JS state
            var form = doc.getElementById('nxTopbarLogout');
            if (form) { HTMLFormElement.prototype.submit.call(form); }
        },
        copyLink: function () {
            var url = window.location.origin + window.location.pathname;
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(url).then(function () { toast('Link copied (query string stripped)'); }, function () { toast('Clipboard unavailable'); });
            } else {
                toast('Clipboard requires a secure (HTTPS) context');
            }
        },
        themeCycle: function () { if (window.NexusUX) { window.NexusUX.cycleTheme(); } },
        themeDark: function () { if (window.NexusUX) { window.NexusUX.setTheme('dark'); } },
        themeLight: function () { if (window.NexusUX) { window.NexusUX.setTheme('light'); } },
        themeContrast: function () { if (window.NexusUX) { window.NexusUX.setTheme('contrast'); } },
        themeGenerator: function () { if (window.NexusUX) { window.NexusUX.openThemeGenerator(); } },
        privacyVeil: function () { if (window.NexusUX) { window.NexusUX.togglePrivacyVeil(); } },
        sentinelDrawer: function () { if (window.NexusUX) { window.NexusUX.openDrawer('studio'); } },
        densityToggle: function () { if (window.NexusUX) { window.NexusUX.toggleDensity(); } },
        shortcuts: function () { if (window.NexusUX) { window.NexusUX.openShortcuts(); } }
    };

    function run(cmd, newTab) {
        if (!cmd) { return; }
        if (cmd.kind === 'section') {
            close();
            var node = cmd.node;
            if (node && node.isConnected) {
                node.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'start' });
                if (!node.hasAttribute('tabindex')) { node.setAttribute('tabindex', '-1'); }
                node.focus({ preventScroll: true });
                node.classList.add('nx-cmd-flash');
                window.setTimeout(function () { node.classList.remove('nx-cmd-flash'); }, 1600);
            }
            return;
        }
        pushRecent(cmd.id);
        if (cmd.href) {
            var href = safeHref(cmd.href);
            if (!href) { return; }
            if (newTab) {
                var w = window.open(href, '_blank', 'noopener,noreferrer');
                if (w) { w.opener = null; }
                close();
                return;
            }
            close();
            window.location.assign(href);
            return;
        }
        if (cmd.action && Object.prototype.hasOwnProperty.call(ACTIONS, cmd.action)) {
            close();
            if (cmd.danger) {
                confirmDialog({
                    title: cmd.label,
                    message: cmd.hint || 'Please confirm this action.',
                    confirmLabel: cmd.label,
                    tone: 'danger'
                }).then(function (ok) { if (ok) { ACTIONS[cmd.action](); } });
                return;
            }
            ACTIONS[cmd.action]();
        }
    }

    function prefersReducedMotion() {
        return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    }

    /* ── Palette keyboard handling ──────────────────────────────────────────── */
    input.addEventListener('input', function () {
        state.active = 0;
        render();
    });

    dialog.addEventListener('keydown', function (e) {
        switch (e.key) {
            case 'ArrowDown': e.preventDefault(); setActive(state.active + 1, true); break;
            case 'ArrowUp': e.preventDefault(); setActive(state.active - 1, true); break;
            case 'Home': if (e.ctrlKey) { e.preventDefault(); setActive(0, true); } break;
            case 'End': if (e.ctrlKey) { e.preventDefault(); setActive(state.items.length - 1, true); } break;
            case 'PageDown': e.preventDefault(); setActive(Math.min(state.active + 6, state.items.length - 1), true); break;
            case 'PageUp': e.preventDefault(); setActive(Math.max(state.active - 6, 0), true); break;
            case 'Enter':
                e.preventDefault();
                if (state.items[state.active]) { run(state.items[state.active].cmd, e.ctrlKey || e.metaKey); }
                break;
            case 'Escape':
                e.preventDefault();
                e.stopPropagation();
                if (input.value !== '') { input.value = ''; state.active = 0; render(); } else { close(); }
                break;
            case 'Backspace':
                if (input.value === '' && state.scope !== 'all') { setScope('all'); }
                break;
            case 'Tab':
                // Focus trap: cycle between input and scope tabs
                var focusables = [input].concat(Array.prototype.slice.call(scopeBar.querySelectorAll('button')));
                var idx = focusables.indexOf(doc.activeElement);
                e.preventDefault();
                var next = e.shiftKey ? idx - 1 : idx + 1;
                if (next < 0) { next = focusables.length - 1; }
                if (next >= focusables.length) { next = 0; }
                focusables[next].focus();
                break;
        }
    });

    backdrop.addEventListener('mousedown', function (e) {
        if (e.target === backdrop) { close(); }
    });

    /* ── Global hotkeys & chords ────────────────────────────────────────────── */
    var chordPending = false;
    var chordTimer = 0;
    var chordHud = null;

    function showChordHud() {
        if (!chordHud) {
            chordHud = el('div', 'nx-chord-hud nx-no-print');
            chordHud.setAttribute('aria-hidden', 'true');
            chordHud.appendChild(el('kbd', 'nx-kbd', 'g'));
            chordHud.appendChild(el('span', '', 'then\u2026'));
            var chords = baseCommands.filter(function (c) { return c.chord; }).slice(0, 8);
            chords.forEach(function (c) {
                var item = el('span', 'nx-chord-opt');
                item.appendChild(el('kbd', 'nx-kbd', c.chord.split(' ')[1]));
                item.appendChild(el('span', '', clampText(c.label, 22)));
                chordHud.appendChild(item);
            });
            doc.body.appendChild(chordHud);
        }
        chordHud.classList.add('is-visible');
    }

    function hideChordHud() {
        if (chordHud) { chordHud.classList.remove('is-visible'); }
    }

    function cancelChord() {
        chordPending = false;
        window.clearTimeout(chordTimer);
        hideChordHud();
    }

    doc.addEventListener('keydown', function (e) {
        var key = e.key;
        if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && (key === 'k' || key === 'K')) {
            e.preventDefault();
            if (state.open) { close(); } else { open(); }
            return;
        }
        if (state.open || confirmState.open) { return; }
        if (e.ctrlKey || e.metaKey || e.altKey || isEditable(e.target)) { return; }

        if (chordPending) {
            var match = baseCommands.filter(function (c) { return c.chord === 'g ' + key.toLowerCase(); })[0];
            cancelChord();
            if (match) {
                e.preventDefault();
                run(match, false);
            }
            return;
        }
        if (key === '/') {
            e.preventDefault();
            open();
            return;
        }
        if (key === 'g' && !e.shiftKey) {
            chordPending = true;
            chordTimer = window.setTimeout(cancelChord, 1400);
            showChordHud();
        }
    });

    function bindTriggers() {
        var triggers = doc.querySelectorAll('[data-nx-cmd-open]');
        for (var i = 0; i < triggers.length; i++) {
            if (triggers[i].__nxBound) { continue; }
            triggers[i].__nxBound = true;
            triggers[i].addEventListener('click', function (e) {
                e.preventDefault();
                open();
            });
        }
        var kbds = doc.querySelectorAll('[data-nx-cmd-kbd]');
        for (var k = 0; k < kbds.length; k++) {
            kbds[k].textContent = isMac ? '\u2318K' : 'Ctrl K';
        }
    }

    /* ── Toast ──────────────────────────────────────────────────────────────── */
    var toastNode = null;
    var toastTimer = 0;
    function toast(message) {
        if (!toastNode) {
            toastNode = el('div', 'nx-toast nx-no-print');
            toastNode.setAttribute('role', 'status');
            toastNode.setAttribute('aria-live', 'polite');
            doc.body.appendChild(toastNode);
        }
        toastNode.textContent = clampText(message, 120);
        toastNode.classList.add('is-visible');
        window.clearTimeout(toastTimer);
        toastTimer = window.setTimeout(function () { toastNode.classList.remove('is-visible'); }, 2600);
    }

    /* ── Hardened confirm dialog ────────────────────────────────────────────── */
    var confirmState = { open: false, resolve: null, lastFocus: null };
    var cBackdrop = el('div', 'nx-confirm-backdrop nx-no-print');
    cBackdrop.hidden = true;
    var cBox = el('div', 'nx-confirm');
    cBox.setAttribute('role', 'alertdialog');
    cBox.setAttribute('aria-modal', 'true');
    cBox.setAttribute('aria-labelledby', 'nxConfirmTitle');
    cBox.setAttribute('aria-describedby', 'nxConfirmMsg');
    var cIco = el('div', 'nx-confirm-ico');
    var cTitle = el('h2', 'nx-confirm-title');
    cTitle.id = 'nxConfirmTitle';
    var cMsg = el('p', 'nx-confirm-msg');
    cMsg.id = 'nxConfirmMsg';
    var cPhraseWrap = el('label', 'nx-confirm-phrase');
    var cPhraseLbl = el('span', 'nx-confirm-phrase-lbl');
    var cPhraseInput = el('input', 'nx-confirm-input');
    cPhraseInput.type = 'text';
    cPhraseInput.setAttribute('autocomplete', 'off');
    cPhraseInput.setAttribute('spellcheck', 'false');
    cPhraseInput.setAttribute('maxlength', '64');
    cPhraseWrap.appendChild(cPhraseLbl);
    cPhraseWrap.appendChild(cPhraseInput);
    var cActions = el('div', 'nx-confirm-actions');
    var cCancel = el('button', 'nx-confirm-btn nx-confirm-cancel', 'Cancel');
    cCancel.type = 'button';
    var cOk = el('button', 'nx-confirm-btn nx-confirm-ok', 'Confirm');
    cOk.type = 'button';
    cActions.appendChild(cCancel);
    cActions.appendChild(cOk);
    cBox.appendChild(cIco);
    cBox.appendChild(cTitle);
    cBox.appendChild(cMsg);
    cBox.appendChild(cPhraseWrap);
    cBox.appendChild(cActions);
    cBackdrop.appendChild(cBox);

    var requiredPhrase = '';

    function confirmDialog(opts) {
        if (!cBackdrop.isConnected) { doc.body.appendChild(cBackdrop); }
        return new Promise(function (resolve) {
            confirmState.open = true;
            confirmState.resolve = resolve;
            confirmState.lastFocus = doc.activeElement;
            var tone = opts.tone === 'danger' ? 'danger' : 'primary';
            cBox.setAttribute('data-tone', tone);
            while (cIco.firstChild) { cIco.removeChild(cIco.firstChild); }
            cIco.appendChild(icon(tone === 'danger' ? 'warn' : 'shield', 22));
            cTitle.textContent = clampText(opts.title || 'Confirm action', 80);
            cMsg.textContent = clampText(opts.message || 'Are you sure?', 280);
            cOk.textContent = clampText(opts.confirmLabel || 'Confirm', 40);
            requiredPhrase = clampText(opts.phrase || '', 64);
            if (requiredPhrase) {
                cPhraseWrap.hidden = false;
                cPhraseLbl.textContent = '';
                cPhraseLbl.appendChild(doc.createTextNode('Type '));
                cPhraseLbl.appendChild(el('code', '', requiredPhrase));
                cPhraseLbl.appendChild(doc.createTextNode(' to confirm'));
                cPhraseInput.value = '';
                cOk.disabled = true;
            } else {
                cPhraseWrap.hidden = true;
                cOk.disabled = false;
            }
            cBackdrop.hidden = false;
            doc.documentElement.classList.add('nx-cmd-open');
            window.requestAnimationFrame(function () {
                cBackdrop.classList.add('is-visible');
                (requiredPhrase ? cPhraseInput : cCancel).focus();
            });
        });
    }

    function settleConfirm(ok) {
        if (!confirmState.open) { return; }
        confirmState.open = false;
        cBackdrop.classList.remove('is-visible');
        cBackdrop.hidden = true;
        doc.documentElement.classList.remove('nx-cmd-open');
        var resolve = confirmState.resolve;
        confirmState.resolve = null;
        if (confirmState.lastFocus && confirmState.lastFocus.isConnected && typeof confirmState.lastFocus.focus === 'function') {
            confirmState.lastFocus.focus();
        }
        if (resolve) { resolve(ok); }
    }

    cPhraseInput.addEventListener('input', function () {
        cOk.disabled = cPhraseInput.value.trim() !== requiredPhrase;
    });
    cCancel.addEventListener('click', function () { settleConfirm(false); });
    cOk.addEventListener('click', function () { if (!cOk.disabled) { settleConfirm(true); } });
    cBackdrop.addEventListener('mousedown', function (e) { if (e.target === cBackdrop) { settleConfirm(false); } });
    cBox.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') { e.preventDefault(); settleConfirm(false); return; }
        if (e.key === 'Enter' && doc.activeElement === cPhraseInput) {
            e.preventDefault();
            if (!cOk.disabled) { settleConfirm(true); }
            return;
        }
        if (e.key === 'Tab') {
            var f = [cPhraseInput, cCancel, cOk].filter(function (n) { return !n.disabled && !(n === cPhraseInput && cPhraseWrap.hidden); });
            var i = f.indexOf(doc.activeElement);
            e.preventDefault();
            var n = e.shiftKey ? i - 1 : i + 1;
            if (n < 0) { n = f.length - 1; }
            if (n >= f.length) { n = 0; }
            f[n].focus();
        }
    });

    // Progressive enhancement: any form[data-nx-confirm] gets the hardened dialog.
    // Without JS the server-side CSRF + RBAC checks still guard the action.
    doc.addEventListener('submit', function (e) {
        var form = e.target;
        if (!(form instanceof HTMLFormElement) || !form.hasAttribute('data-nx-confirm')) { return; }
        if (form.__nxConfirmed) { form.__nxConfirmed = false; return; }
        e.preventDefault();
        confirmDialog({
            title: form.getAttribute('data-nx-confirm-title') || 'Confirm action',
            message: form.getAttribute('data-nx-confirm') || 'Are you sure?',
            confirmLabel: form.getAttribute('data-nx-confirm-label') || 'Confirm',
            phrase: form.getAttribute('data-nx-confirm-phrase') || '',
            tone: form.getAttribute('data-nx-confirm-tone') || 'danger'
        }).then(function (ok) {
            if (!ok) { return; }
            form.__nxConfirmed = true;
            HTMLFormElement.prototype.submit.call(form);
        });
    }, true);

    /* ── Boot ───────────────────────────────────────────────────────────────── */
    function boot() {
        mount();
        bindTriggers();
    }
    if (doc.readyState === 'loading') {
        doc.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }

    window.NexusCommand = Object.freeze({ open: open, close: close, confirm: confirmDialog, toast: toast });
})();
