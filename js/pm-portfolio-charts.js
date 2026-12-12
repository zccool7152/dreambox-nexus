/* Dreambox Nexus PM — Portfolio Intelligence Native SVG Analytics & No-Code Automations */
(function () {
    'use strict';

    var root = document.getElementById('pmPortfolioRoot');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';

    var ganttCanvas = document.getElementById('pmMasterGanttCanvas');
    var ganttMeta = document.getElementById('pmMasterGanttMeta');
    var unitEconGrid = document.getElementById('pmUnitEconGrid');
    var unitEconMeta = document.getElementById('pmUnitEconMeta');
    var velocityCanvas = document.getElementById('pmVelocityBurndownCanvas');
    var velocityMeta = document.getElementById('pmVelocityMeta');
    var statusCanvas = document.getElementById('pmStatusDistCanvas');

    var autoProjectSelect = document.getElementById('pmAutoProjectSelect');
    var autoRulesList = document.getElementById('pmAutoRulesList');
    var autoStatusEl = document.getElementById('pmAutoStatus');
    var autoCreateForm = document.getElementById('pmAutoCreateForm');

    var SVG_NS = 'http://www.w3.org/2000/svg';
    var STATUS_COLORS = {
        backlog: '#64748b',
        todo: '#38bdf8',
        in_progress: '#f59e0b',
        in_review: '#a855f7',
        blocked: '#ef4444',
        done: '#10b981'
    };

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

    function domEl(tag, className, text) {
        var el = document.createElement(tag);
        if (className) el.className = className;
        if (text !== undefined && text !== null) el.textContent = String(text);
        return el;
    }

    function parseDayTs(iso) {
        var parts = String(iso || '').slice(0, 10).split('-');
        if (parts.length !== 3) return Date.now();
        return Date.UTC(parseInt(parts[0], 10), parseInt(parts[1], 10) - 1, parseInt(parts[2], 10));
    }

    function fmtUsd(val) {
        var num = Number(val || 0);
        return '$' + num.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    }

    function renderEmpty(container, msg) {
        if (!container) return;
        container.textContent = '';
        container.appendChild(domEl('div', 'pm-empty', msg));
    }

    // ── 1. Master Cross-Project Portfolio Gantt (SVG) ────────────────────────

    function renderMasterGantt(gantt) {
        if (!ganttCanvas) return;
        ganttCanvas.textContent = '';

        var projects = gantt && Array.isArray(gantt.projects) ? gantt.projects : [];
        if (!projects.length) {
            renderEmpty(ganttCanvas, 'No active workspaces found for cross-project Gantt.');
            return;
        }

        var minTs = parseDayTs(gantt.window_start);
        var maxTs = parseDayTs(gantt.window_end);
        var todayTs = parseDayTs(gantt.today);
        var spanMs = Math.max(7 * 86400000, maxTs - minTs + 86400000);

        if (ganttMeta) {
            ganttMeta.textContent = projects.length + ' workspace(s) | ' + gantt.window_start + ' to ' + gantt.window_end + ' (' + gantt.total_days + 'd)';
        }

        var leftW = 210;
        var rightPad = 64;
        var chartW = 1040;
        var plotW = chartW - leftW - rightPad;
        var rowH = 42;
        var topPad = 36;
        var svgH = Math.max(150, topPad + projects.length * rowH + 24);

        var svg = svgEl('svg', {
            'class': 'pm-gantt-svg pm-portfolio-gantt-svg',
            'viewBox': '0 0 ' + chartW + ' ' + svgH,
            'role': 'img',
            'aria-label': 'Master Cross-Project Portfolio Gantt Chart'
        });

        function xForTs(ts) {
            var ratio = (ts - minTs) / spanMs;
            return leftW + Math.max(0, Math.min(1, ratio)) * plotW;
        }

        // Date grid ticks (6 intervals)
        var ticks = 6;
        for (var t = 0; t <= ticks; t++) {
            var tickTs = minTs + Math.round((spanMs * t) / ticks);
            var tx = xForTs(tickTs);
            svg.appendChild(svgEl('line', {
                x1: tx.toFixed(1),
                y1: topPad - 8,
                x2: tx.toFixed(1),
                y2: svgH - 12,
                stroke: 'var(--nx-border, rgba(148, 163, 184, 0.32))',
                'stroke-width': 1,
                'stroke-dasharray': '3 3',
                opacity: '0.5'
            }));
            var dt = new Date(tickTs);
            var lbl = dt.toISOString().slice(5, 10);
            svg.appendChild(svgEl('text', {
                x: tx.toFixed(1),
                y: 20,
                'text-anchor': 'middle',
                fill: 'var(--nx-muted, #475569)',
                'font-size': 11
            }, lbl));
        }

        // Today vertical marker
        if (todayTs >= minTs && todayTs <= maxTs) {
            var todayX = xForTs(todayTs);
            svg.appendChild(svgEl('line', {
                x1: todayX.toFixed(1),
                y1: topPad - 10,
                x2: todayX.toFixed(1),
                y2: svgH - 10,
                stroke: '#ef4444',
                'stroke-width': 1.5,
                'stroke-dasharray': '4 2'
            }));
        }

        projects.forEach(function (p, idx) {
            var y = topPad + idx * rowH;
            var midY = y + rowH / 2;

            // Row zebra separator
            svg.appendChild(svgEl('line', {
                x1: 0,
                y1: y + rowH,
                x2: chartW,
                y2: y + rowH,
                stroke: 'var(--nx-border, rgba(148, 163, 184, 0.32))',
                'stroke-width': 0.75,
                opacity: '0.35'
            }));

            // Project key + name label
            var labelText = (p.project_key ? '[' + p.project_key + '] ' : '') + String(p.name || '').slice(0, 22);
            svg.appendChild(svgEl('text', {
                x: 10,
                y: midY + 4,
                fill: 'var(--nx-text, #0f172a)',
                'font-size': 12,
                'font-weight': '600'
            }, labelText));

            var sx = xForTs(parseDayTs(p.start_date));
            var ex = xForTs(parseDayTs(p.end_date) + 86400000);
            var barW = Math.max(12, ex - sx);
            var barH = 18;
            var barY = midY - barH / 2;

            // Track bar
            var barTrack = svgEl('rect', {
                x: sx.toFixed(1),
                y: barY.toFixed(1),
                width: barW.toFixed(1),
                height: barH,
                rx: 4,
                fill: 'var(--nx-surface-alt, rgba(148, 163, 184, 0.16))',
                stroke: '#38bdf8',
                'stroke-width': 1.2
            });
            barTrack.appendChild(svgEl('title', null, p.project_key + ' (' + p.start_date + ' -> ' + p.end_date + ') ' + p.progress_pct + '% complete'));
            svg.appendChild(barTrack);

            // Progress fill
            var pct = Math.max(0, Math.min(100, Number(p.progress_pct || 0)));
            var fillW = (barW * pct) / 100;
            if (fillW > 0) {
                svg.appendChild(svgEl('rect', {
                    x: sx.toFixed(1),
                    y: barY.toFixed(1),
                    width: fillW.toFixed(1),
                    height: barH,
                    rx: 4,
                    fill: pct >= 100 ? '#10b981' : '#38bdf8',
                    opacity: '0.75'
                }));
            }

            // Phase 1-5 milestone diamonds
            var milestones = Array.isArray(p.milestones) ? p.milestones : [];
            milestones.forEach(function (m) {
                var mx = xForTs(parseDayTs(m.due_date));
                var r = 5.5;
                var pts = [
                    mx.toFixed(1) + ',' + (midY - r).toFixed(1),
                    (mx + r).toFixed(1) + ',' + midY.toFixed(1),
                    mx.toFixed(1) + ',' + (midY + r).toFixed(1),
                    (mx - r).toFixed(1) + ',' + midY.toFixed(1)
                ].join(' ');
                var diamond = svgEl('polygon', {
                    points: pts,
                    fill: m.status === 'achieved' ? '#10b981' : '#f59e0b',
                    stroke: '#0f172a',
                    'stroke-width': 1
                });
                var phaseTag = m.phase ? 'P' + m.phase + ': ' : '';
                diamond.appendChild(svgEl('title', null, phaseTag + m.title + ' (Due ' + m.due_date + ')'));
                svg.appendChild(diamond);
            });

            // Right % label
            svg.appendChild(svgEl('text', {
                x: (chartW - 10),
                y: midY + 4,
                'text-anchor': 'end',
                fill: 'var(--nx-muted, #475569)',
                'font-size': 11,
                'font-weight': '600'
            }, pct + '%'));
        });

        ganttCanvas.appendChild(svg);
    }

    // ── 2. SaaS Unit-Economics & Customer #1 Break-Even Badges ───────────────

    function renderUnitEconomics(ue) {
        if (!unitEconGrid) return;
        unitEconGrid.textContent = '';

        var projects = ue && Array.isArray(ue.projects) ? ue.projects : [];
        var totals = (ue && ue.totals) || {};

        if (unitEconMeta) {
            unitEconMeta.textContent =
                'Portfolio Burn: ' + (totals.portfolio_burn_pct || 0) + '% | ' +
                'Fixed Infra: ' + fmtUsd(totals.fixed_infra_monthly_usd || 0) + '/mo | ' +
                'Customer #1 Ready: ' + (totals.breakeven_ready_count || 0) + '/' + (totals.projects || 0);
        }

        if (!projects.length) {
            renderEmpty(unitEconGrid, 'No workspaces available for unit-economics breakdown.');
            return;
        }

        var badgeMap = {
            ready: { label: 'Customer #1 Ready', cls: 'pm-rag-pill pm-rag-pill--green' },
            watch: { label: 'Watch Burn (>=80%)', cls: 'pm-rag-pill pm-rag-pill--amber' },
            scale_needed: { label: 'Needs >1 Cust.', cls: 'pm-rag-pill pm-rag-pill--amber' },
            at_risk: { label: 'Over Budget', cls: 'pm-rag-pill pm-rag-pill--red' },
            unpriced: { label: 'Pricing Unset', cls: 'pm-rag-pill' }
        };

        projects.forEach(function (p) {
            var card = domEl('article', 'pm-stat-card pm-unit-econ-card');

            var head = domEl('div', 'pm-unit-econ-head');
            head.appendChild(domEl('span', 'pm-key-badge', p.project_key));
            var badgeInfo = badgeMap[p.breakeven_readiness] || badgeMap.unpriced;
            head.appendChild(domEl('span', badgeInfo.cls, badgeInfo.label));
            card.appendChild(head);

            card.appendChild(domEl('div', 'pm-unit-econ-title', p.name));

            var metrics = domEl('div', 'pm-unit-econ-metrics small text-muted');
            var spendLine = domEl('div', null,
                'Spend: ' + fmtUsd(p.actual_spend_usd) + ' / ' + fmtUsd(p.budget_usd) +
                ' (' + p.burn_pct + '% burn • Human ' + fmtUsd(p.human_cost_usd) + ' + AI ' + fmtUsd(p.ai_cost_usd) + ')'
            );
            metrics.appendChild(spendLine);

            var infraTxt = p.fixed_infra_monthly_usd !== null ? fmtUsd(p.fixed_infra_monthly_usd) + '/mo' : 'n/a';
            var priceTxt = p.price_monthly_usd !== null ? fmtUsd(p.price_monthly_usd) + '/mo' : 'n/a';
            var custTxt = p.customers_to_breakeven !== null ? p.customers_to_breakeven + ' cust.' : 'n/a';
            var econLine = domEl('div', null,
                'Infra: ' + infraTxt + ' • Price: ' + priceTxt + ' • Break-Even: ' + custTxt
            );
            metrics.appendChild(econLine);

            card.appendChild(metrics);
            unitEconGrid.appendChild(card);
        });
    }

    // ── 3. Native SVG Velocity & Burndown Chart ──────────────────────────────

    function renderVelocityBurndown(vm) {
        if (!velocityCanvas) return;
        velocityCanvas.textContent = '';

        var series = vm && Array.isArray(vm.burndown) ? vm.burndown : [];
        if (!series.length) {
            renderEmpty(velocityCanvas, 'No velocity or burndown data available yet.');
            return;
        }

        if (velocityMeta) {
            velocityMeta.textContent =
                'Avg Throughput: ' + (vm.avg_weekly_throughput || 0) + '/wk | ' +
                'Avg Cycle: ' + (vm.avg_cycle_days || 0) + 'd (Median ' + (vm.median_cycle_days || 0) + 'd)';
        }

        var w = 540;
        var h = 230;
        var padL = 40;
        var padR = 24;
        var padT = 26;
        var padB = 34;
        var plotW = w - padL - padR;
        var plotH = h - padT - padB;

        var maxVal = 1;
        series.forEach(function (pt) {
            maxVal = Math.max(maxVal, Number(pt.remaining_tasks || 0), Number(pt.completed_tasks || 0));
        });

        var svg = svgEl('svg', {
            'class': 'pm-svg-chart pm-velocity-svg',
            'viewBox': '0 0 ' + w + ' ' + h,
            'role': 'img',
            'aria-label': 'Weekly Velocity and Burndown Chart'
        });

        // Horizontal gridlines
        for (var g = 0; g <= 4; g++) {
            var gy = padT + (plotH * g) / 4;
            var gv = Math.round(maxVal * (1 - g / 4));
            svg.appendChild(svgEl('line', {
                x1: padL,
                y1: gy.toFixed(1),
                x2: w - padR,
                y2: gy.toFixed(1),
                stroke: 'var(--nx-border, rgba(148, 163, 184, 0.32))',
                'stroke-width': 0.8,
                opacity: '0.45'
            }));
            svg.appendChild(svgEl('text', {
                x: padL - 6,
                y: (gy + 4).toFixed(1),
                'text-anchor': 'end',
                fill: 'var(--nx-muted, #475569)',
                'font-size': 10
            }, gv));
        }

        var stepX = plotW / Math.max(1, series.length);
        var barW = Math.min(28, stepX * 0.45);
        var polyPts = [];

        series.forEach(function (pt, i) {
            var cx = padL + stepX * i + stepX / 2;

            // Throughput bar (completed tasks)
            var doneH = (Number(pt.completed_tasks || 0) / maxVal) * plotH;
            var bar = svgEl('rect', {
                x: (cx - barW / 2).toFixed(1),
                y: (padT + plotH - doneH).toFixed(1),
                width: barW.toFixed(1),
                height: Math.max(0, doneH).toFixed(1),
                rx: 3,
                fill: '#10b981',
                opacity: '0.7'
            });
            bar.appendChild(svgEl('title', null, pt.label + ': ' + pt.completed_tasks + ' completed, ' + pt.remaining_tasks + ' remaining'));
            svg.appendChild(bar);

            // Burndown line point
            var remY = padT + plotH - (Number(pt.remaining_tasks || 0) / maxVal) * plotH;
            polyPts.push(cx.toFixed(1) + ',' + remY.toFixed(1));

            // X-axis label
            svg.appendChild(svgEl('text', {
                x: cx.toFixed(1),
                y: h - 10,
                'text-anchor': 'middle',
                fill: 'var(--nx-muted, #475569)',
                'font-size': 10
            }, pt.label));
        });

        svg.appendChild(svgEl('polyline', {
            points: polyPts.join(' '),
            fill: 'none',
            stroke: '#38bdf8',
            'stroke-width': 2.2
        }));

        series.forEach(function (pt, i) {
            var cx = padL + stepX * i + stepX / 2;
            var remY = padT + plotH - (Number(pt.remaining_tasks || 0) / maxVal) * plotH;
            var dot = svgEl('circle', {
                cx: cx.toFixed(1),
                cy: remY.toFixed(1),
                r: 3.5,
                fill: '#38bdf8',
                stroke: '#0f172a',
                'stroke-width': 1
            });
            dot.appendChild(svgEl('title', null, pt.label + ': ' + pt.remaining_tasks + ' remaining'));
            svg.appendChild(dot);
        });

        // Legend
        svg.appendChild(svgEl('rect', { x: padL, y: 6, width: 10, height: 10, rx: 2, fill: '#10b981', opacity: '0.75' }));
        svg.appendChild(svgEl('text', { x: padL + 14, y: 15, fill: 'var(--nx-muted, #475569)', 'font-size': 10 }, 'Completed / wk'));
        svg.appendChild(svgEl('line', { x1: padL + 108, y1: 11, x2: padL + 124, y2: 11, stroke: '#38bdf8', 'stroke-width': 2.2 }));
        svg.appendChild(svgEl('text', { x: padL + 128, y: 15, fill: 'var(--nx-muted, #475569)', 'font-size': 10 }, 'Remaining (Burndown)'));

        velocityCanvas.appendChild(svg);
    }

    // ── 4. Native SVG Status Distribution Donut Chart ────────────────────────

    function renderStatusDistribution(vm) {
        if (!statusCanvas) return;
        statusCanvas.textContent = '';

        var dist = vm && Array.isArray(vm.status_distribution) ? vm.status_distribution : [];
        var total = Number((vm && vm.total_tasks) || 0);
        if (!dist.length) {
            renderEmpty(statusCanvas, 'No work items to chart yet.');
            return;
        }

        var w = 420;
        var h = 230;
        var cx = 105;
        var cy = 115;
        var r = 68;
        var circumference = 2 * Math.PI * r;

        var svg = svgEl('svg', {
            'class': 'pm-svg-chart pm-status-svg',
            'viewBox': '0 0 ' + w + ' ' + h,
            'role': 'img',
            'aria-label': 'Task Status Distribution Chart'
        });

        // Base ring
        svg.appendChild(svgEl('circle', {
            cx: cx,
            cy: cy,
            r: r,
            fill: 'none',
            stroke: 'var(--nx-border, rgba(148, 163, 184, 0.32))',
            'stroke-width': 20,
            opacity: '0.35'
        }));

        var offset = 0;
        dist.forEach(function (item) {
            var count = Number(item.count || 0);
            if (count <= 0 || total <= 0) return;
            var frac = count / total;
            var dash = frac * circumference;
            var color = STATUS_COLORS[item.slug] || '#64748b';

            var seg = svgEl('circle', {
                cx: cx,
                cy: cy,
                r: r,
                fill: 'none',
                stroke: color,
                'stroke-width': 20,
                'stroke-dasharray': dash.toFixed(2) + ' ' + (circumference - dash).toFixed(2),
                'stroke-dashoffset': (-offset).toFixed(2),
                transform: 'rotate(-90 ' + cx + ' ' + cy + ')'
            });
            seg.appendChild(svgEl('title', null, item.label + ': ' + count + ' (' + item.pct + '%)'));
            svg.appendChild(seg);
            offset += dash;
        });

        // Center total
        svg.appendChild(svgEl('text', {
            x: cx,
            y: cy + 2,
            'text-anchor': 'middle',
            fill: 'var(--nx-text, #0f172a)',
            'font-size': 22,
            'font-weight': '700'
        }, total));
        svg.appendChild(svgEl('text', {
            x: cx,
            y: cy + 18,
            'text-anchor': 'middle',
            fill: 'var(--nx-muted, #475569)',
            'font-size': 10
        }, 'TOTAL TASKS'));

        // Right-side legend
        var ly = 34;
        dist.forEach(function (item) {
            var color = STATUS_COLORS[item.slug] || '#64748b';
            svg.appendChild(svgEl('rect', {
                x: 215,
                y: ly - 9,
                width: 11,
                height: 11,
                rx: 2,
                fill: color
            }));
            svg.appendChild(svgEl('text', {
                x: 232,
                y: ly,
                fill: 'var(--nx-text, #0f172a)',
                'font-size': 12
            }, item.label));
            svg.appendChild(svgEl('text', {
                x: w - 12,
                y: ly,
                'text-anchor': 'end',
                fill: 'var(--nx-muted, #475569)',
                'font-size': 11
            }, item.count + ' (' + item.pct + '%)'));
            ly += 26;
        });

        statusCanvas.appendChild(svg);
    }

    // ── 5. No-Code Workflow Automations Panel ────────────────────────────────

    function setAutoStatus(msg) {
        if (autoStatusEl) {
            autoStatusEl.textContent = msg;
        }
    }

    function loadAutomations(projectId) {
        if (!autoRulesList || !projectId) return;
        setAutoStatus('Loading automation rules...');

        fetch(appBase + '/api/v1/pm/portfolio/projects/' + encodeURIComponent(projectId) + '/automations', {
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' }
        })
            .then(function (r) { return r.json(); })
            .then(function (json) {
                var data = json && json.data ? json.data : {};
                var rules = Array.isArray(data.rules) ? data.rules : [];
                var canManage = !!data.can_manage;
                renderAutomationRules(projectId, rules, canManage);
                setAutoStatus(rules.length + ' rule(s) loaded.');
            })
            .catch(function () {
                setAutoStatus('Unable to load automation rules.');
            });
    }

    function renderAutomationRules(projectId, rules, canManage) {
        if (!autoRulesList) return;
        autoRulesList.textContent = '';

        if (!rules.length) {
            renderEmpty(autoRulesList, 'No automation rules configured for this workspace.');
            return;
        }

        rules.forEach(function (rule) {
            var row = domEl('div', 'pm-auto-rule-row');

            var info = domEl('div', 'pm-auto-rule-info');
            var titleLine = domEl('div');
            titleLine.appendChild(domEl('strong', null, rule.name));
            if (rule.is_builtin) {
                titleLine.appendChild(domEl('span', 'pm-key-badge', ' BUILT-IN'));
            }
            info.appendChild(titleLine);

            var desc = rule.description || (rule.trigger_event + ' -> ' + (rule.action && rule.action.type ? rule.action.type : 'action'));
            info.appendChild(domEl('div', 'small text-muted', desc));
            row.appendChild(info);

            var controls = domEl('div', 'pm-auto-rule-controls');
            var toggleBtn = domEl('button', rule.is_enabled ? 'pm-btn pm-btn-primary pm-btn-sm' : 'pm-btn pm-btn-secondary pm-btn-sm', rule.is_enabled ? 'Enabled' : 'Disabled');
            toggleBtn.type = 'button';
            toggleBtn.disabled = !canManage;
            toggleBtn.addEventListener('click', function () {
                toggleRule(projectId, rule.id, !rule.is_enabled);
            });
            controls.appendChild(toggleBtn);

            if (!rule.is_builtin && canManage) {
                var delBtn = domEl('button', 'pm-btn pm-btn-ghost pm-btn-sm', 'Delete');
                delBtn.type = 'button';
                delBtn.addEventListener('click', function () {
                    deleteRule(projectId, rule.id);
                });
                controls.appendChild(delBtn);
            }

            row.appendChild(controls);
            autoRulesList.appendChild(row);
        });
    }

    function toggleRule(projectId, ruleId, nextState) {
        setAutoStatus('Updating rule...');
        fetch(appBase + '/api/v1/pm/portfolio/projects/' + encodeURIComponent(projectId) + '/automations/' + encodeURIComponent(ruleId) + '/toggle', {
            method: 'PATCH',
            credentials: 'same-origin',
            headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json',
                'X-CSRF-Token': csrf
            },
            body: JSON.stringify({ is_enabled: nextState })
        })
            .then(function (r) { return r.json(); })
            .then(function () {
                loadAutomations(projectId);
            })
            .catch(function () {
                setAutoStatus('Failed to update rule state.');
            });
    }

    function deleteRule(projectId, ruleId) {
        setAutoStatus('Deleting rule...');
        fetch(appBase + '/api/v1/pm/portfolio/projects/' + encodeURIComponent(projectId) + '/automations/' + encodeURIComponent(ruleId), {
            method: 'DELETE',
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'X-CSRF-Token': csrf
            }
        })
            .then(function (r) { return r.json(); })
            .then(function () {
                loadAutomations(projectId);
            })
            .catch(function () {
                setAutoStatus('Failed to delete custom rule.');
            });
    }

    if (autoProjectSelect) {
        autoProjectSelect.addEventListener('change', function () {
            if (autoProjectSelect.value) {
                loadAutomations(autoProjectSelect.value);
            }
        });
    }

    if (autoCreateForm) {
        autoCreateForm.addEventListener('submit', function (ev) {
            ev.preventDefault();
            var projectId = autoProjectSelect ? autoProjectSelect.value : '';
            if (!projectId) return;

            var nameInput = document.getElementById('pmAutoRuleName');
            var triggerInput = document.getElementById('pmAutoRuleTrigger');
            var condFieldInput = document.getElementById('pmAutoRuleCondField');
            var condValInput = document.getElementById('pmAutoRuleCondVal');
            var actionTypeInput = document.getElementById('pmAutoRuleActionType');
            var actionValInput = document.getElementById('pmAutoRuleActionVal');

            var payload = {
                name: nameInput ? nameInput.value.trim() : '',
                trigger_event: triggerInput ? triggerInput.value : 'task.updated',
                condition: {
                    field: condFieldInput ? condFieldInput.value.trim() : '',
                    equals: condValInput ? condValInput.value.trim() : ''
                },
                action: {
                    type: actionTypeInput ? actionTypeInput.value : 'add_label',
                    value: actionValInput ? actionValInput.value.trim() : ''
                }
            };

            if (!payload.name) {
                setAutoStatus('Please enter a rule name.');
                return;
            }

            setAutoStatus('Creating custom automation rule...');
            fetch(appBase + '/api/v1/pm/portfolio/projects/' + encodeURIComponent(projectId) + '/automations', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                    'X-CSRF-Token': csrf
                },
                body: JSON.stringify(payload)
            })
                .then(function (r) { return r.json(); })
                .then(function () {
                    if (nameInput) nameInput.value = '';
                    if (condValInput) condValInput.value = '';
                    if (actionValInput) actionValInput.value = '';
                    loadAutomations(projectId);
                })
                .catch(function () {
                    setAutoStatus('Failed to create custom rule.');
                });
        });
    }

    // ── Bootstrap Fetch ──────────────────────────────────────────────────────

    fetch(appBase + '/api/v1/pm/portfolio/analytics', {
        credentials: 'same-origin',
        headers: { 'Accept': 'application/json' }
    })
        .then(function (r) { return r.json(); })
        .then(function (json) {
            var data = json && json.data ? json.data : {};
            renderMasterGantt(data.master_gantt || null);
            renderUnitEconomics(data.unit_economics || null);
            renderVelocityBurndown(data.velocity_metrics || null);
            renderStatusDistribution(data.velocity_metrics || null);

            var projects = Array.isArray(data.projects) ? data.projects : [];
            if (autoProjectSelect && projects.length) {
                autoProjectSelect.textContent = '';
                projects.forEach(function (p) {
                    var opt = document.createElement('option');
                    opt.value = p.id;
                    opt.textContent = '[' + p.project_key + '] ' + p.name;
                    autoProjectSelect.appendChild(opt);
                });
                loadAutomations(projects[0].id);
            }
        })
        .catch(function () {
            renderEmpty(ganttCanvas, 'Unable to load portfolio analytics.');
            renderEmpty(velocityCanvas, 'Unable to load velocity metrics.');
            renderEmpty(statusCanvas, 'Unable to load status distribution.');
        });
})();
