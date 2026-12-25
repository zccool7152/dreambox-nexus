/**
 * Dreambox Nexus — 52-Week Contribution Activity Heatmap Client
 * Zero-dependency vanilla JS; strict DOM textContent rendering (never innerHTML).
 */
(function () {
    'use strict';

    var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    var SVG_NS = 'http://www.w3.org/2000/svg';
    var HEX_VIEWBOX = '0 0 12 14';
    var HEX_POINTS = '6,0.7 11.45,3.85 11.45,10.15 6,13.3 0.55,10.15 0.55,3.85';
    var COL_PITCH = 14; // matches --nx-hex-step-x in css/theme.css
    var instances = new Map();

    function createHexSvg() {
        var svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('class', 'nx-hm-hex-svg');
        svg.setAttribute('viewBox', HEX_VIEWBOX);
        svg.setAttribute('focusable', 'false');
        svg.setAttribute('aria-hidden', 'true');
        var poly = document.createElementNS(SVG_NS, 'polygon');
        poly.setAttribute('class', 'nx-hm-hex-poly');
        poly.setAttribute('points', HEX_POINTS);
        svg.appendChild(poly);
        return svg;
    }

    function parseJsonSafe(raw, fallback) {
        if (!raw) return fallback;
        try {
            var parsed = JSON.parse(raw);
            return (parsed && typeof parsed === 'object') ? parsed : fallback;
        } catch (_err) {
            return fallback;
        }
    }

    function formatUtcDate(iso) {
        var parts = String(iso || '').split('-');
        if (parts.length !== 3) return iso;
        var d = new Date(Date.UTC(Number(parts[0]), Number(parts[1]) - 1, Number(parts[2])));
        if (Number.isNaN(d.getTime())) return iso;
        return d.toLocaleDateString('en-US', {
            weekday: 'short',
            month: 'short',
            day: 'numeric',
            year: 'numeric',
            timeZone: 'UTC'
        });
    }

    function buildQueryString(params) {
        var pairs = [];
        Object.keys(params || {}).forEach(function (k) {
            var v = params[k];
            if (v !== undefined && v !== null && String(v).trim() !== '') {
                pairs.push(encodeURIComponent(k) + '=' + encodeURIComponent(String(v).trim()));
            }
        });
        return pairs.length > 0 ? ('?' + pairs.join('&')) : '';
    }

    function clearEl(node) {
        if (!node) return;
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function initHeatmap(root) {
        if (!root || instances.has(root.id)) return;

        var state = {
            root: root,
            appBase: root.getAttribute('data-app-base') || '',
            endpoint: root.getAttribute('data-endpoint') || '',
            scope: root.getAttribute('data-scope') || 'account',
            extraParams: parseJsonSafe(root.getAttribute('data-extra-params'), {}),
            source: 'all',
            requestSeq: 0
        };

        var totalEl = root.querySelector('[data-hm-total]');
        var statusEl = root.querySelector('[data-hm-status]');
        var monthsEl = root.querySelector('[data-hm-months]');
        var gridEl = root.querySelector('[data-hm-grid]');
        var learnBtn = root.querySelector('[data-hm-learn-btn]');
        var learnPanel = root.querySelector('[data-hm-learn-panel]');
        var tooltipEl = root.querySelector('[data-hm-tooltip]');
        var ttDateEl = root.querySelector('[data-hm-tt-date]');
        var ttCountEl = root.querySelector('[data-hm-tt-count]');
        var ttBreakdownEl = root.querySelector('[data-hm-tt-breakdown]');
        var filterBtns = root.querySelectorAll('[data-hm-source]');

        function setStatus(msg, isError) {
            if (!statusEl) return;
            if (!msg) {
                statusEl.hidden = true;
                statusEl.textContent = '';
                statusEl.classList.remove('is-error');
                return;
            }
            statusEl.textContent = msg;
            statusEl.classList.toggle('is-error', Boolean(isError));
            statusEl.hidden = false;
        }

        function hideTooltip() {
            if (tooltipEl) {
                tooltipEl.hidden = true;
            }
        }

        function showTooltip(cell, day, publicOnly) {
            if (!tooltipEl || !ttDateEl || !ttCountEl || !ttBreakdownEl) return;
            ttDateEl.textContent = formatUtcDate(day.date);
            var cnt = Number(day.count || 0);
            ttCountEl.textContent = cnt === 0
                ? 'No contributions'
                : (cnt.toLocaleString() + ' contribution' + (cnt === 1 ? '' : 's'));

            if (publicOnly) {
                ttBreakdownEl.textContent = 'Sanitized public activity';
            } else if (day.breakdown && typeof day.breakdown === 'object') {
                ttBreakdownEl.textContent =
                    'Git ' + Number(day.breakdown.git || 0) +
                    ' · PM ' + Number(day.breakdown.pm || 0) +
                    ' · Time/AI ' + Number(day.breakdown.time_ai || 0);
            } else {
                ttBreakdownEl.textContent = '';
            }

            tooltipEl.hidden = false;
            var rootRect = root.getBoundingClientRect();
            var rect = cell.getBoundingClientRect();
            var ttRect = tooltipEl.getBoundingClientRect();
            var left = (rect.left - rootRect.left) + (rect.width / 2) - (ttRect.width / 2);
            left = Math.max(8, Math.min(rootRect.width - ttRect.width - 8, left));
            var top = (rect.top - rootRect.top) - ttRect.height - 8;
            if (top < 8) {
                top = (rect.bottom - rootRect.top) + 8;
            }
            tooltipEl.style.left = left + 'px';
            tooltipEl.style.top = top + 'px';
        }

        function renderPayload(data) {
            if (!data || !Array.isArray(data.days)) {
                setStatus('No activity data returned.', true);
                return;
            }

            setStatus('', false);
            var summary = data.summary || {};
            var total = Number(summary.total || 0);
            var streak = Number(summary.current_streak || 0);
            if (totalEl) {
                var summaryText = total.toLocaleString() + ' contribution' + (total === 1 ? '' : 's') + ' in the last year';
                if (streak > 1) {
                    summaryText += ' · ' + streak + 'd streak';
                }
                totalEl.textContent = summaryText;
            }

            // Month headers aligned to Sunday-start week columns (COL_PITCH matches --nx-hex-step-x)
            clearEl(monthsEl);
            if (monthsEl) {
                var lastMonth = -1;
                var lastCol = -4;
                data.days.forEach(function (day, idx) {
                    var parts = String(day.date || '').split('-');
                    if (parts.length !== 3) return;
                    var dt = new Date(Date.UTC(Number(parts[0]), Number(parts[1]) - 1, Number(parts[2])));
                    var col = Math.floor(idx / 7);
                    var monthIdx = dt.getUTCMonth();
                    if (dt.getUTCDay() === 0 && monthIdx !== lastMonth && (col - lastCol) >= 3) {
                        var lbl = document.createElement('span');
                        lbl.className = 'nx-hm-month-lbl';
                        lbl.textContent = MONTHS[monthIdx] || '';
                        lbl.style.left = (col * COL_PITCH) + 'px';
                        monthsEl.appendChild(lbl);
                        lastMonth = monthIdx;
                        lastCol = col;
                    }
                });
            }

            // Honeycomb hexagon grid cells
            clearEl(gridEl);
            if (gridEl) {
                var frag = document.createDocumentFragment();
                var publicOnly = Boolean(data.public_only);
                data.days.forEach(function (day, idx) {
                    var row = idx % 7;
                    var cell = document.createElement('button');
                    cell.type = 'button';
                    cell.className = 'nx-hm-cell';
                    cell.setAttribute('data-row', String(row));
                    if ((row % 2) === 1) {
                        cell.setAttribute('data-stagger', '1');
                    }
                    cell.setAttribute('data-level', String(Math.max(0, Math.min(4, Number(day.level || 0)))));
                    cell.setAttribute('aria-label', Number(day.count || 0) + ' contributions on ' + formatUtcDate(day.date));
                    cell.appendChild(createHexSvg());
                    cell.addEventListener('mouseenter', function () { showTooltip(cell, day, publicOnly); });
                    cell.addEventListener('focus', function () { showTooltip(cell, day, publicOnly); });
                    cell.addEventListener('mouseleave', hideTooltip);
                    cell.addEventListener('blur', hideTooltip);
                    frag.appendChild(cell);
                });
                gridEl.appendChild(frag);
            }
        }

        function load(overrideParams) {
            if (overrideParams && typeof overrideParams === 'object') {
                state.extraParams = Object.assign({}, state.extraParams, overrideParams);
            }
            if (!state.endpoint) return Promise.resolve();

            var seq = ++state.requestSeq;
            var queryParams = Object.assign({}, state.extraParams);
            if (state.scope !== 'portfolio') {
                queryParams.source = state.source;
            }

            if (totalEl) {
                totalEl.textContent = 'Loading activity…';
            }
            setStatus('', false);

            var url = state.appBase + state.endpoint + buildQueryString(queryParams);
            return fetch(url, {
                method: 'GET',
                credentials: 'same-origin',
                headers: { 'Accept': 'application/json' }
            })
                .then(function (res) {
                    return res.json().catch(function () { return {}; }).then(function (json) {
                        if (!res.ok) {
                            throw new Error((json && json.message) ? json.message : ('Request failed (' + res.status + ')'));
                        }
                        return json;
                    });
                })
                .then(function (json) {
                    if (seq !== state.requestSeq) return;
                    renderPayload(json && json.data ? json.data : null);
                })
                .catch(function (err) {
                    if (seq !== state.requestSeq) return;
                    if (totalEl) {
                        totalEl.textContent = 'Activity unavailable';
                    }
                    setStatus(err && err.message ? err.message : 'Unable to load contribution activity.', true);
                });
        }

        filterBtns.forEach(function (btn) {
            btn.addEventListener('click', function () {
                var nextSource = btn.getAttribute('data-hm-source') || 'all';
                if (nextSource === state.source) return;
                state.source = nextSource;
                filterBtns.forEach(function (other) {
                    var active = other === btn;
                    other.classList.toggle('is-active', active);
                    other.setAttribute('aria-pressed', active ? 'true' : 'false');
                });
                load();
            });
        });

        if (learnBtn && learnPanel) {
            learnBtn.addEventListener('click', function () {
                var nextHidden = !learnPanel.hidden;
                learnPanel.hidden = nextHidden;
                learnBtn.setAttribute('aria-expanded', nextHidden ? 'false' : 'true');
            });
        }

        instances.set(root.id, { load: load, state: state });

        if (root.getAttribute('data-defer-load') !== 'true') {
            load();
        }
    }

    function boot() {
        document.querySelectorAll('[data-nx-heatmap]').forEach(initHeatmap);
    }

    window.NexusHeatmap = {
        reload: function (id, extraParams) {
            var inst = instances.get(id);
            if (!inst) {
                var el = document.getElementById(id);
                if (el) {
                    initHeatmap(el);
                    inst = instances.get(id);
                }
            }
            if (inst) {
                return inst.load(extraParams);
            }
            return Promise.resolve();
        }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
})();
