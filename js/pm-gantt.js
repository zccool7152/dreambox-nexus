/* Dreambox Nexus PM — Interactive Gantt Chart (Dependency Arrows, Critical Path, Baselines & Milestones) */
(function () {
    'use strict';

    var root = document.getElementById('pmRoadmapRoot');
    var container = document.getElementById('pmInteractiveGanttCanvas');
    if (!root || !container) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';
    var projectId = root.getAttribute('data-project-id') || '';
    var canManage = root.getAttribute('data-can-manage') === '1';

    var chkCritical = document.getElementById('pmGanttCriticalToggle');
    var chkBaseline = document.getElementById('pmGanttBaselineToggle');
    var chkArrows = document.getElementById('pmGanttArrowsToggle');
    var chkCascade = document.getElementById('pmGanttCascadeToggle');
    var btnBaseline = document.getElementById('pmGanttCaptureBaselineBtn');
    var metaEl = document.getElementById('pmGanttMeta');
    var statusEl = document.getElementById('pmGanttStatus');

    // Dynamically mount Cascade Dependencies toggle if not already in server markup
    if (!chkCascade && canManage) {
        var filterRow = root.querySelector('#pmInteractiveGanttSection .pm-toolbar-filters');
        if (filterRow) {
            var lbl = document.createElement('label');
            lbl.className = 'pm-inline-check';
            chkCascade = document.createElement('input');
            chkCascade.type = 'checkbox';
            chkCascade.id = 'pmGanttCascadeToggle';
            chkCascade.className = 'pm-check-box';
            chkCascade.checked = true;
            lbl.appendChild(chkCascade);
            lbl.appendChild(document.createTextNode(' Cascade Dependencies'));
            if (metaEl && metaEl.parentNode === filterRow) {
                filterRow.insertBefore(lbl, metaEl);
            } else {
                filterRow.appendChild(lbl);
            }
        }
    }

    var ganttData = null;
    var SVG_NS = 'http://www.w3.org/2000/svg';

    function formatUtcIso(ts) {
        var d = new Date(ts);
        var y = d.getUTCFullYear();
        var m = String(d.getUTCMonth() + 1).padStart(2, '0');
        var day = String(d.getUTCDate()).padStart(2, '0');
        return y + '-' + m + '-' + day;
    }

    function rescheduleTask(task, newStartIso, newDueIso) {
        var cascade = Boolean(chkCascade && chkCascade.checked);
        if (statusEl) statusEl.textContent = 'Rescheduling ' + task.task_key + '...';

        fetch(appBase + '/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/gantt/reschedule', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrf
            },
            body: JSON.stringify({
                task_id: task.id,
                start_date: newStartIso,
                due_date: newDueIso,
                cascade: cascade
            })
        }).then(function (r) {
            return r.json().then(function (j) {
                if (!r.ok) throw new Error((j && j.message) ? j.message : 'Reschedule failed');
                return j;
            });
        }).then(function (res) {
            var cascaded = (res && res.data && res.data.cascaded_count) ? res.data.cascaded_count : 0;
            if (statusEl) {
                statusEl.textContent = 'Rescheduled ' + task.task_key + ' to ' + newStartIso + ' → ' + newDueIso
                    + (cascaded > 0 ? ' (+' + String(cascaded) + ' cascaded)' : '');
            }
            loadGantt();
        }).catch(function (err) {
            if (statusEl) statusEl.textContent = 'Error: ' + err.message;
            renderGantt();
        });
    }

    function svgEl(tag, attrs, text) {
        var el = document.createElementNS(SVG_NS, tag);
        if (attrs) {
            Object.keys(attrs).forEach(function (k) {
                el.setAttribute(k, String(attrs[k]));
            });
        }
        if (text !== undefined && text !== null) {
            el.textContent = String(text);
        }
        return el;
    }

    function parseDayTs(iso) {
        var parts = String(iso || '').slice(0, 10).split('-');
        if (parts.length !== 3) return Date.now();
        return Date.UTC(parseInt(parts[0], 10), parseInt(parts[1], 10) - 1, parseInt(parts[2], 10));
    }

    function renderGantt() {
        container.textContent = '';
        if (!ganttData || !Array.isArray(ganttData.tasks) || !ganttData.tasks.length) {
            var empty = document.createElement('div');
            empty.className = 'pm-empty';
            empty.textContent = 'No work items in this workspace yet. Add tasks on the Board or Sheet view to render the interactive Gantt.';
            container.appendChild(empty);
            return;
        }

        var showCritical = !chkCritical || chkCritical.checked;
        var showBaseline = !chkBaseline || chkBaseline.checked;
        var showArrows = !chkArrows || chkArrows.checked;

        var tasks = ganttData.tasks;
        var edges = Array.isArray(ganttData.edges) ? ganttData.edges : [];
        var minTs = parseDayTs(ganttData.window_start);
        var maxTs = parseDayTs(ganttData.window_end);
        var spanMs = Math.max(7 * 86400000, maxTs - minTs + 86400000);

        var leftW = 240;
        var rightPad = 70;
        var chartW = 1040;
        var plotW = chartW - leftW - rightPad;
        var rowH = 34;
        var topPad = 34;
        var svgH = Math.max(160, topPad + tasks.length * rowH + 24);

        var svg = svgEl('svg', {
            'class': 'pm-gantt-svg pm-igantt-svg',
            'viewBox': '0 0 ' + chartW + ' ' + svgH,
            'role': 'img',
            'aria-label': 'Interactive Project Gantt Chart'
        });

        // Arrowhead marker definitions
        var defs = svgEl('defs');
        var mNorm = svgEl('marker', { id: 'pmArrNorm', markerWidth: 7, markerHeight: 7, refX: 6, refY: 3.5, orient: 'auto' });
        mNorm.appendChild(svgEl('polygon', { points: '0 0, 7 3.5, 0 7', fill: '#64748b' }));
        defs.appendChild(mNorm);

        var mCrit = svgEl('marker', { id: 'pmArrCrit', markerWidth: 7, markerHeight: 7, refX: 6, refY: 3.5, orient: 'auto' });
        mCrit.appendChild(svgEl('polygon', { points: '0 0, 7 3.5, 0 7', fill: '#ef4444' }));
        defs.appendChild(mCrit);
        svg.appendChild(defs);

        // Gridlines & date ticks
        svg.appendChild(svgEl('line', { 'class': 'pm-svg-axis', x1: leftW, y1: topPad, x2: chartW - rightPad, y2: topPad }));
        var ticks = 6;
        for (var tk = 0; tk <= ticks; tk++) {
            var frac = tk / ticks;
            var tx = leftW + frac * plotW;
            var d = new Date(minTs + frac * spanMs);
            var lbl = d.toISOString().slice(5, 10);
            svg.appendChild(svgEl('line', { 'class': 'pm-svg-grid', x1: tx.toFixed(1), y1: topPad, x2: tx.toFixed(1), y2: svgH - 12 }));
            svg.appendChild(svgEl('text', { 'class': 'pm-svg-label', x: tx.toFixed(1), y: 20, 'text-anchor': 'middle' }, lbl));
        }

        // Today vertical marker
        var todayTs = parseDayTs(new Date().toISOString().slice(0, 10));
        if (todayTs >= minTs && todayTs <= maxTs + 86400000) {
            var todayX = leftW + ((todayTs - minTs) / spanMs) * plotW;
            svg.appendChild(svgEl('line', { 'class': 'pm-gantt-today', x1: todayX.toFixed(1), y1: topPad, x2: todayX.toFixed(1), y2: svgH - 12 }));
        }

        var coords = {};
        tasks.forEach(function (t, idx) {
            var y = topPad + 8 + idx * rowH;
            var sTs = parseDayTs(t.start_date);
            var eTs = Math.max(sTs + 86400000, parseDayTs(t.due_date) + 86400000);
            var x = leftW + ((sTs - minTs) / spanMs) * plotW;
            var w = Math.max(14, ((eTs - sTs) / spanMs) * plotW);
            if (x + w > chartW - rightPad) {
                w = Math.max(14, (chartW - rightPad) - x);
            }
            coords[t.id] = { x: x, y: y, w: w, cy: y + 9 };

            // Row label
            var shortTitle = String(t.title || '');
            if (shortTitle.length > 26) shortTitle = shortTitle.slice(0, 25) + '…';
            var labelText = String(t.task_key || '') + ' ' + shortTitle;
            svg.appendChild(svgEl('text', {
                'class': 'pm-svg-row-label' + (showCritical && t.is_critical ? ' is-critical' : ''),
                x: 8,
                y: y + 13
            }, labelText));

            // Baseline bar underneath if present
            if (showBaseline && t.baseline_start && t.baseline_due) {
                var bsTs = parseDayTs(t.baseline_start);
                var beTs = Math.max(bsTs + 86400000, parseDayTs(t.baseline_due) + 86400000);
                var bx = leftW + ((bsTs - minTs) / spanMs) * plotW;
                var bw = Math.max(10, ((beTs - bsTs) / spanMs) * plotW);
                svg.appendChild(svgEl('rect', {
                    'class': 'pm-gantt-baseline',
                    x: bx.toFixed(1),
                    y: (y + 19).toFixed(1),
                    width: bw.toFixed(1),
                    height: 4,
                    rx: 2
                }));
            }

            // Milestone diamond or Task bar + % fill (wrapped in draggable group for direct manipulation)
            var barGroup = svgEl('g', {
                'class': 'pm-gantt-bar-group' + (canManage ? ' pm-gantt-draggable' : ''),
                'data-task-id': String(t.id)
            });

            if (t.is_milestone) {
                var cx = x + w / 2;
                var cy = y + 9;
                var pts = cx.toFixed(1) + ',' + (cy - 8).toFixed(1) + ' ' + (cx + 8).toFixed(1) + ',' + cy.toFixed(1) + ' ' + cx.toFixed(1) + ',' + (cy + 8).toFixed(1) + ' ' + (cx - 8).toFixed(1) + ',' + cy.toFixed(1);
                barGroup.appendChild(svgEl('polygon', {
                    'class': showCritical && t.is_critical ? 'pm-gantt-diamond is-critical' : 'pm-gantt-diamond',
                    points: pts
                }));
            } else {
                var barClass = 'pm-gantt-track' + (showCritical && t.is_critical ? ' is-critical' : '');
                barGroup.appendChild(svgEl('rect', { 'class': barClass, x: x.toFixed(1), y: y, width: w.toFixed(1), height: 18, rx: 4 }));
                var pct = Math.max(0, Math.min(100, parseInt(t.progress_pct, 10) || 0));
                if (pct > 0) {
                    var fillClass = (showCritical && t.is_critical) ? 'pm-gantt-bar--critical' : 'pm-gantt-bar--epic';
                    barGroup.appendChild(svgEl('rect', {
                        'class': fillClass,
                        x: x.toFixed(1),
                        y: y,
                        width: (w * pct / 100).toFixed(1),
                        height: 18,
                        rx: 4
                    }));
                }
            }

            if (canManage) {
                barGroup.appendChild(svgEl('title', {}, String(t.task_key || '') + ': ' + String(t.start_date || '') + ' → ' + String(t.due_date || '') + ' (drag horizontally to reschedule)'));
                (function (taskObj, groupEl, origStartMs, origDueMs) {
                    var dragState = null;

                    groupEl.addEventListener('pointerdown', function (ev) {
                        if (ev.button !== 0) return;
                        ev.preventDefault();
                        var rect = svg.getBoundingClientRect();
                        var scaleX = rect.width > 0 ? (rect.width / chartW) : 1;
                        var pxPerDay = (plotW / (spanMs / 86400000));
                        dragState = {
                            pointerId: ev.pointerId,
                            startClientX: ev.clientX,
                            scaleX: scaleX,
                            pxPerDay: pxPerDay,
                            deltaDays: 0
                        };
                        groupEl.classList.add('is-dragging');
                        if (typeof groupEl.setPointerCapture === 'function') {
                            try { groupEl.setPointerCapture(ev.pointerId); } catch (e) { /* noop */ }
                        }
                    });

                    groupEl.addEventListener('pointermove', function (ev) {
                        if (!dragState) return;
                        var deltaSvgX = (ev.clientX - dragState.startClientX) / dragState.scaleX;
                        var dDays = Math.round(deltaSvgX / dragState.pxPerDay);
                        dragState.deltaDays = dDays;
                        var snappedPx = dDays * dragState.pxPerDay;
                        groupEl.setAttribute('transform', 'translate(' + snappedPx.toFixed(1) + ', 0)');
                        if (statusEl) {
                            var pStart = formatUtcIso(origStartMs + (dDays * 86400000));
                            var pDue = formatUtcIso(origDueMs + (dDays * 86400000));
                            var sign = dDays > 0 ? '+' : '';
                            statusEl.textContent = String(taskObj.task_key) + ': ' + pStart + ' → ' + pDue + ' (' + sign + String(dDays) + 'd)';
                        }
                    });

                    function finishDrag(ev, commit) {
                        if (!dragState) return;
                        var finalDays = dragState.deltaDays;
                        var pid = dragState.pointerId;
                        dragState = null;
                        groupEl.classList.remove('is-dragging');
                        if (typeof groupEl.releasePointerCapture === 'function') {
                            try { groupEl.releasePointerCapture(pid); } catch (e) { /* noop */ }
                        }
                        if (commit && finalDays !== 0) {
                            var newStartIso = formatUtcIso(origStartMs + (finalDays * 86400000));
                            var newDueIso = formatUtcIso(origDueMs + (finalDays * 86400000));
                            rescheduleTask(taskObj, newStartIso, newDueIso);
                        } else {
                            groupEl.removeAttribute('transform');
                            if (statusEl) statusEl.textContent = '';
                        }
                    }

                    groupEl.addEventListener('pointerup', function (ev) { finishDrag(ev, true); });
                    groupEl.addEventListener('pointercancel', function (ev) { finishDrag(ev, false); });
                })(t, barGroup, sTs, parseDayTs(t.due_date));
            }

            svg.appendChild(barGroup);

            // Right-side % + slip badge
            var suffix = String(t.progress_pct || 0) + '%' + (showBaseline && t.slip_days > 0 ? ' (+' + String(t.slip_days) + 'd)' : '');
            svg.appendChild(svgEl('text', {
                'class': 'pm-svg-pct' + (showBaseline && t.slip_days > 0 ? ' is-slip' : ''),
                x: (x + w + 6).toFixed(1),
                y: y + 13
            }, suffix));
        });

        // Dependency arrows
        if (showArrows) {
            edges.forEach(function (e) {
                var a = coords[e.from];
                var b = coords[e.to];
                if (!a || !b) return;
                var x1 = a.x + a.w;
                var y1 = a.cy;
                var x2 = b.x;
                var y2 = b.cy;
                var midX = x1 + 10;
                var dPath = 'M ' + x1.toFixed(1) + ' ' + y1.toFixed(1) +
                    ' L ' + midX.toFixed(1) + ' ' + y1.toFixed(1) +
                    ' L ' + midX.toFixed(1) + ' ' + y2.toFixed(1) +
                    ' L ' + (x2 - 2).toFixed(1) + ' ' + y2.toFixed(1);
                var isCritEdge = showCritical && e.is_critical;
                svg.appendChild(svgEl('path', {
                    'class': isCritEdge ? 'pm-gantt-arrow is-critical' : 'pm-gantt-arrow',
                    d: dPath,
                    fill: 'none',
                    'marker-end': isCritEdge ? 'url(#pmArrCrit)' : 'url(#pmArrNorm)'
                }));
            });
        }

        container.appendChild(svg);

        if (metaEl) {
            metaEl.textContent = String(tasks.length) + ' tasks · ' +
                String(edges.length) + ' dependencies · Critical Path: ' +
                String(ganttData.critical_path_days || 0) + 'd (' +
                String((ganttData.critical_path_ids || []).length) + ' tasks)' +
                (ganttData.has_baseline ? ' · Baseline Active' : ' · No Baseline Yet');
        }
    }

    function loadGantt() {
        if (statusEl) statusEl.textContent = 'Loading Gantt...';
        fetch(appBase + '/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/gantt', {
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' }
        }).then(function (r) { return r.json(); }).then(function (res) {
            ganttData = res && res.data ? res.data.gantt : null;
            if (statusEl) statusEl.textContent = '';
            renderGantt();
        }).catch(function () {
            if (statusEl) statusEl.textContent = 'Failed to load Gantt data.';
        });
    }

    if (chkCritical) chkCritical.addEventListener('change', renderGantt);
    if (chkBaseline) chkBaseline.addEventListener('change', renderGantt);
    if (chkArrows) chkArrows.addEventListener('change', renderGantt);

    if (btnBaseline && canManage) {
        btnBaseline.addEventListener('click', function () {
            btnBaseline.disabled = true;
            if (statusEl) statusEl.textContent = 'Capturing baseline...';
            fetch(appBase + '/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/gantt/baseline', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Accept': 'application/json',
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrf
                },
                body: '{}'
            }).then(function (r) { return r.json(); }).then(function (res) {
                if (statusEl) statusEl.textContent = (res && res.message) ? res.message : 'Baseline captured.';
                loadGantt();
            }).catch(function () {
                if (statusEl) statusEl.textContent = 'Baseline capture failed.';
            }).then(function () {
                btnBaseline.disabled = false;
            });
        });
    }

    loadGantt();
})();
