/* Dreambox Nexus PM — Global Ctrl+K Command Palette, Ticket Templates & Saved Filter Views (Zero-Dependency, CSP-Safe) */
(function () {
    'use strict';

    var root = document.getElementById('pmBoardRoot')
        || document.getElementById('pmRoadmapRoot')
        || document.querySelector('[data-app-base]');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';
    var projectId = root.getAttribute('data-project-id') || '';
    var canManage = root.getAttribute('data-can-manage') === '1';

    // ── 1. Built-in Ticket Templates (window.NexusPmTemplates) ───────────────

    var TEMPLATES = [
        {
            id: 'bug_report',
            name: 'Bug Report',
            badge: 'BUG',
            item_type: 'bug',
            priority: 'high',
            story_points: 2,
            title_prefix: '[Bug] ',
            labels: ['bug', 'triage'],
            description: '## Summary\nDescribe the unexpected behavior.\n\n## Steps to Reproduce\n1. Navigate to ...\n2. Perform action ...\n3. Observe error ...\n\n## Expected vs Actual\n- Expected:\n- Actual:',
            acceptance_criteria: '- [ ] Root cause identified and documented\n- [ ] Regression test added covering the failure path\n- [ ] Fix verified with zero console or server errors'
        },
        {
            id: 'saas_mvp_feature',
            name: 'SaaS MVP Feature',
            badge: 'FEATURE',
            item_type: 'story',
            priority: 'medium',
            story_points: 5,
            title_prefix: '[Feature] ',
            labels: ['feature', 'mvp'],
            description: '## User Story\nAs a workspace operator, I want ... so that ...\n\n## Scope & UX Notes\n- Primary workflow:\n- Edge cases:\n- Telemetry / audit events:',
            acceptance_criteria: '- [ ] API contract documented and enforces RBAC + CSRF\n- [ ] UI uses zero-dependency CSP-safe DOM rendering\n- [ ] Automated test suite passes with 0 failures'
        },
        {
            id: 'compliance_audit',
            name: 'Compliance Audit Task',
            badge: 'COMPLIANCE',
            item_type: 'task',
            priority: 'critical',
            story_points: 3,
            title_prefix: '[Audit] ',
            labels: ['compliance', 'security', 'audit'],
            description: '## Regulatory Scope\nPCI-DSS v4.0 / HIPAA / NIST CSF 2.0 / EU GDPR control verification.\n\n## Control Objective\nSpecify the control ID, evidence artifact, and remediation SLA.',
            acceptance_criteria: '- [ ] Evidence collected and stored in private 0700 storage\n- [ ] PII / secret scan passes with zero findings\n- [ ] Audit log entry verified with trace_id and actor metadata\n- [ ] Sign-off recorded in Approvals queue'
        },
        {
            id: 'gtm_launch_gate',
            name: 'GTM Launch Gate',
            badge: 'GTM',
            item_type: 'epic',
            priority: 'high',
            story_points: 8,
            title_prefix: '[Launch Gate] ',
            labels: ['gtm', 'launch', 'milestone'],
            description: '## Release Readiness Objective\nCross-functional launch gate coordinating engineering, security, documentation, and go-to-market sign-off.\n\n## Rollout Plan\n- Target launch window:\n- Rollback procedure:\n- Key KPIs:',
            acceptance_criteria: '- [ ] Pre-release verification suite & compliance audit green\n- [ ] Runbook, changelog, and customer docs published\n- [ ] Monitoring alerts & incident escalation contacts verified\n- [ ] Executive & GTM stakeholder go/no-go approved'
        }
    ];

    function getTemplateById(id) {
        for (var i = 0; i < TEMPLATES.length; i++) {
            if (TEMPLATES[i].id === id) return TEMPLATES[i];
        }
        return null;
    }

    function applyTemplateToCreateModal(templateId) {
        var tpl = getTemplateById(templateId);
        if (!tpl) return false;

        var modal = document.getElementById('pmCreateTaskModal');
        if (!modal) {
            if (projectId) {
                window.location.href = appBase + '/projects/' + encodeURIComponent(projectId) + '/board?template=' + encodeURIComponent(tpl.id);
                return true;
            }
            return false;
        }

        if (window.NexusPmBoard && typeof window.NexusPmBoard.openCreateWithDate === 'function') {
            window.NexusPmBoard.openCreateWithDate('');
        } else {
            modal.hidden = false;
        }

        var titleEl = document.getElementById('pmNewTitle');
        var typeEl = document.getElementById('pmNewType');
        var prioEl = document.getElementById('pmNewPriority');
        var ptsEl = document.getElementById('pmNewPoints');
        var descEl = document.getElementById('pmNewDesc');
        var acEl = document.getElementById('pmNewAc');
        var labelsEl = document.getElementById('pmNewLabels');

        if (titleEl) {
            titleEl.value = tpl.title_prefix;
            titleEl.focus();
            try {
                titleEl.setSelectionRange(titleEl.value.length, titleEl.value.length);
            } catch (e) { /* noop */ }
        }
        if (typeEl) typeEl.value = tpl.item_type;
        if (prioEl) prioEl.value = tpl.priority;
        if (ptsEl) ptsEl.value = String(tpl.story_points);
        if (descEl) descEl.value = tpl.description;
        if (labelsEl) labelsEl.value = tpl.labels.join(', ');
        if (acEl) {
            acEl.value = tpl.acceptance_criteria;
            // Switch AC editor to text or sync checklist if mode button exists
            var textModeBtn = document.querySelector('[data-pm-ac-mode="text"][data-pm-ac-scope="new"]');
            var checkModeBtn = document.querySelector('[data-pm-ac-mode="checklist"][data-pm-ac-scope="new"]');
            if (textModeBtn && checkModeBtn) {
                textModeBtn.click();
                checkModeBtn.click();
            }
        }

        return true;
    }

    window.NexusPmTemplates = {
        list: function () {
            return TEMPLATES.map(function (t) {
                return {
                    id: t.id,
                    name: t.name,
                    badge: t.badge,
                    item_type: t.item_type,
                    priority: t.priority,
                    story_points: t.story_points,
                    labels: t.labels.slice()
                };
            });
        },
        get: getTemplateById,
        applyToCreateModal: applyTemplateToCreateModal
    };

    // Inject compact template selector into Create Task Modal if present
    (function mountTemplatePickerInCreateModal() {
        var form = document.getElementById('pmCreateTaskForm');
        if (!form || !canManage || document.getElementById('pmTemplatePickerRow')) return;

        var row = document.createElement('div');
        row.id = 'pmTemplatePickerRow';
        row.className = 'pm-field pm-template-bar';

        var lbl = document.createElement('label');
        lbl.textContent = 'Quick Template';
        row.appendChild(lbl);

        var pills = document.createElement('div');
        pills.className = 'pm-pts-pills pm-template-pills';
        TEMPLATES.forEach(function (tpl) {
            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'pm-pts-pill pm-template-pill';
            btn.textContent = tpl.name;
            btn.setAttribute('data-pm-template', tpl.id);
            btn.addEventListener('click', function () {
                applyTemplateToCreateModal(tpl.id);
            });
            pills.appendChild(btn);
        });
        row.appendChild(pills);

        form.insertBefore(row, form.firstChild);
    })();

    // Auto-apply ?template= query param on Board load
    (function checkUrlTemplateParam() {
        try {
            var params = new URLSearchParams(window.location.search || '');
            var tplId = params.get('template');
            if (tplId && canManage && document.getElementById('pmCreateTaskModal')) {
                setTimeout(function () {
                    applyTemplateToCreateModal(tplId);
                }, 120);
            }
        } catch (e) { /* noop */ }
    })();

    // ── 2. Global Ctrl+K / Cmd+K Command Palette ─────────────────────────────

    var paletteBackdrop = null;
    var paletteInput = null;
    var paletteList = null;
    var paletteStatus = null;
    var paletteItems = [];
    var activeIdx = 0;
    var searchTimer = null;
    var lastFocused = null;

    function buildPaletteDom() {
        if (paletteBackdrop) return;

        paletteBackdrop = document.createElement('div');
        paletteBackdrop.id = 'pmCommandPalette';
        paletteBackdrop.className = 'pm-modal-backdrop pm-palette-backdrop';
        paletteBackdrop.hidden = true;

        var dialog = document.createElement('div');
        dialog.className = 'pm-modal pm-palette-modal';
        dialog.setAttribute('role', 'dialog');
        dialog.setAttribute('aria-modal', 'true');
        dialog.setAttribute('aria-label', 'Command Palette');

        var header = document.createElement('div');
        header.className = 'pm-palette-head';

        paletteInput = document.createElement('input');
        paletteInput.type = 'search';
        paletteInput.id = 'pmPaletteSearchInput';
        paletteInput.className = 'pm-input pm-palette-input';
        paletteInput.placeholder = 'Search tasks, workspaces, views, or type a template...';
        paletteInput.setAttribute('autocomplete', 'off');
        paletteInput.setAttribute('aria-label', 'Command palette search');

        var escHint = document.createElement('kbd');
        escHint.className = 'pm-palette-kbd';
        escHint.textContent = 'ESC';

        header.appendChild(paletteInput);
        header.appendChild(escHint);

        paletteStatus = document.createElement('div');
        paletteStatus.className = 'pm-palette-status small text-muted';
        paletteStatus.setAttribute('aria-live', 'polite');

        paletteList = document.createElement('div');
        paletteList.className = 'pm-palette-list';
        paletteList.setAttribute('role', 'listbox');

        var footer = document.createElement('div');
        footer.className = 'pm-palette-foot small text-muted';
        footer.textContent = '↑↓ Navigate · Enter Select · Ctrl+Shift+K Toggle';

        dialog.appendChild(header);
        dialog.appendChild(paletteStatus);
        dialog.appendChild(paletteList);
        dialog.appendChild(footer);
        paletteBackdrop.appendChild(dialog);
        document.body.appendChild(paletteBackdrop);

        paletteBackdrop.addEventListener('click', function (e) {
            if (e.target === paletteBackdrop) closePalette();
        });

        paletteInput.addEventListener('input', function () {
            if (searchTimer) clearTimeout(searchTimer);
            searchTimer = setTimeout(function () {
                runPaletteSearch(paletteInput.value.trim());
            }, 140);
        });

        paletteInput.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') {
                e.preventDefault();
                closePalette();
            } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                if (paletteItems.length) {
                    activeIdx = (activeIdx + 1) % paletteItems.length;
                    highlightActiveItem();
                }
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                if (paletteItems.length) {
                    activeIdx = (activeIdx - 1 + paletteItems.length) % paletteItems.length;
                    highlightActiveItem();
                }
            } else if (e.key === 'Enter') {
                e.preventDefault();
                if (paletteItems[activeIdx] && typeof paletteItems[activeIdx].onSelect === 'function') {
                    var fn = paletteItems[activeIdx].onSelect;
                    closePalette();
                    fn();
                }
            }
        });
    }

    function highlightActiveItem() {
        if (!paletteList) return;
        var nodes = paletteList.querySelectorAll('.pm-palette-item');
        nodes.forEach(function (node, idx) {
            if (idx === activeIdx) {
                node.classList.add('is-active');
                node.setAttribute('aria-selected', 'true');
                if (typeof node.scrollIntoView === 'function') {
                    node.scrollIntoView({ block: 'nearest' });
                }
            } else {
                node.classList.remove('is-active');
                node.setAttribute('aria-selected', 'false');
            }
        });
    }

    function renderPaletteGroups(groups) {
        if (!paletteList) return;
        paletteList.textContent = '';
        paletteItems = [];
        activeIdx = 0;

        groups.forEach(function (grp) {
            if (!grp.items || !grp.items.length) return;
            var heading = document.createElement('div');
            heading.className = 'pm-palette-group';
            heading.textContent = grp.title;
            paletteList.appendChild(heading);

            grp.items.forEach(function (item) {
                var idx = paletteItems.length;
                paletteItems.push(item);

                var btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'pm-palette-item' + (idx === 0 ? ' is-active' : '');
                btn.setAttribute('role', 'option');
                btn.setAttribute('aria-selected', idx === 0 ? 'true' : 'false');

                var left = document.createElement('span');
                left.className = 'pm-palette-item-main';

                if (item.badge) {
                    var badge = document.createElement('span');
                    badge.className = 'pm-key-badge';
                    badge.textContent = item.badge;
                    left.appendChild(badge);
                }

                var label = document.createElement('span');
                label.className = 'pm-palette-item-label';
                label.textContent = item.label;
                left.appendChild(label);

                btn.appendChild(left);

                if (item.meta) {
                    var meta = document.createElement('span');
                    meta.className = 'pm-palette-item-meta';
                    meta.textContent = item.meta;
                    btn.appendChild(meta);
                }

                btn.addEventListener('mouseenter', function () {
                    activeIdx = idx;
                    highlightActiveItem();
                });

                btn.addEventListener('click', function () {
                    closePalette();
                    if (typeof item.onSelect === 'function') item.onSelect();
                });

                paletteList.appendChild(btn);
            });
        });

        if (!paletteItems.length) {
            var empty = document.createElement('div');
            empty.className = 'pm-palette-empty';
            empty.textContent = 'No matching work items, workspaces, or commands.';
            paletteList.appendChild(empty);
        }
    }

    function buildLocalCommands(q) {
        var lower = q.toLowerCase();
        var cmds = [];

        if (canManage) {
            TEMPLATES.forEach(function (tpl) {
                var label = 'New ' + tpl.name;
                if (!lower || (label + ' ' + tpl.badge + ' template').toLowerCase().indexOf(lower) !== -1) {
                    cmds.push({
                        badge: tpl.badge,
                        label: label,
                        meta: 'Ticket Template',
                        onSelect: function () {
                            applyTemplateToCreateModal(tpl.id);
                        }
                    });
                }
            });
        }

        // Quick view switches if on Board page
        var viewButtons = document.querySelectorAll('.pm-view-btn[data-pm-view]');
        if (viewButtons.length) {
            viewButtons.forEach(function (vb) {
                var mode = vb.getAttribute('data-pm-view') || '';
                var label = 'Switch to ' + vb.textContent.trim() + ' View';
                if (!lower || label.toLowerCase().indexOf(lower) !== -1) {
                    cmds.push({
                        badge: 'VIEW',
                        label: label,
                        meta: mode.toUpperCase(),
                        onSelect: function () {
                            vb.click();
                        }
                    });
                }
            });
        }

        return cmds;
    }

    function runPaletteSearch(q) {
        if (paletteStatus) paletteStatus.textContent = 'Searching...';
        var url = appBase + '/api/v1/pm/search?q=' + encodeURIComponent(q)
            + (projectId ? '&project_id=' + encodeURIComponent(projectId) : '');

        fetch(url, {
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' }
        }).then(function (r) {
            return r.json();
        }).then(function (res) {
            var data = (res && res.data) ? res.data : {};
            var taskItems = (Array.isArray(data.tasks) ? data.tasks : []).map(function (t) {
                return {
                    badge: String(t.task_key || ''),
                    label: String(t.title || ''),
                    meta: String(t.status_slug || '') + ' · ' + String(t.priority || '').toUpperCase(),
                    onSelect: function () {
                        if (projectId && String(t.project_id) === projectId && window.NexusPmBoard && typeof window.NexusPmBoard.openTask === 'function') {
                            window.NexusPmBoard.openTask(t.id);
                        } else if (t.url) {
                            window.location.href = t.url;
                        }
                    }
                };
            });

            var wsItems = (Array.isArray(data.workspaces) ? data.workspaces : []).map(function (w) {
                return {
                    badge: String(w.project_key || ''),
                    label: String(w.name || ''),
                    meta: 'Workspace',
                    onSelect: function () {
                        if (w.url) window.location.href = w.url;
                    }
                };
            });

            var linkItems = (Array.isArray(data.quick_links) ? data.quick_links : []).map(function (lnk) {
                return {
                    badge: 'GO',
                    label: String(lnk.label || ''),
                    meta: String(lnk.category || 'Navigation'),
                    onSelect: function () {
                        if (lnk.url) window.location.href = lnk.url;
                    }
                };
            });

            var cmdItems = buildLocalCommands(q);

            if (paletteStatus) {
                paletteStatus.textContent = String(taskItems.length) + ' task(s) · ' + String(wsItems.length) + ' workspace(s)';
            }

            renderPaletteGroups([
                { title: 'Work Items', items: taskItems },
                { title: 'Quick Actions & Templates', items: cmdItems },
                { title: 'Workspaces', items: wsItems },
                { title: 'Navigation', items: linkItems }
            ]);
        }).catch(function () {
            if (paletteStatus) paletteStatus.textContent = 'Offline search — showing local commands.';
            renderPaletteGroups([
                { title: 'Quick Actions & Templates', items: buildLocalCommands(q) }
            ]);
        });
    }

    function openPalette() {
        if (window.NexusCommand && typeof window.NexusCommand.close === 'function') {
            window.NexusCommand.close();
        }
        buildPaletteDom();
        lastFocused = document.activeElement;
        paletteBackdrop.hidden = false;
        paletteInput.value = '';
        paletteInput.focus();
        runPaletteSearch('');
    }

    function closePalette() {
        if (!paletteBackdrop) return;
        paletteBackdrop.hidden = true;
        if (lastFocused && typeof lastFocused.focus === 'function') {
            lastFocused.focus();
        }
    }

    function togglePalette() {
        if (paletteBackdrop && !paletteBackdrop.hidden) {
            closePalette();
        } else {
            openPalette();
        }
    }

    document.addEventListener('keydown', function (e) {
        if ((e.ctrlKey || e.metaKey) && e.shiftKey && !e.altKey && String(e.key || '').toLowerCase() === 'k') {
            e.preventDefault();
            togglePalette();
        }
    });

    window.NexusPmPalette = {
        open: openPalette,
        close: closePalette,
        toggle: togglePalette
    };

    // Add a subtle Ctrl+K trigger button in the PM toolbar if present
    (function mountPaletteTriggerButton() {
        var actions = document.querySelector('.pm-toolbar-actions');
        if (!actions || document.getElementById('pmOpenPaletteBtn')) return;
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.id = 'pmOpenPaletteBtn';
        btn.className = 'pm-btn pm-btn-ghost pm-btn-sm';
        btn.title = 'Open PM Quick Search (Ctrl+Shift+K)';
        btn.textContent = 'Quick Search';
        btn.addEventListener('click', openPalette);
        actions.insertBefore(btn, actions.firstChild);
    })();

    // ── 3. Saved Filter Views Bar (window.NexusPmSavedViews) ─────────────────

    var savedViews = [];
    var activeViewId = '';

    function getBoardFilterState() {
        var searchEl = document.getElementById('pmTaskSearch');
        var prioEl = document.getElementById('pmPriorityFilter');
        var typeEl = document.getElementById('pmTypeFilter');
        var assEl = document.getElementById('pmAssigneeFilter');
        var activeBtn = document.querySelector('.pm-view-btn.is-active');
        return {
            q: searchEl ? searchEl.value.trim() : '',
            priority: prioEl ? prioEl.value : '',
            type: typeEl ? typeEl.value : '',
            assignee: assEl ? assEl.value : '',
            view_mode: activeBtn ? (activeBtn.getAttribute('data-pm-view') || 'kanban') : 'kanban'
        };
    }

    function applySavedView(view) {
        if (!view || !view.filters) return;
        activeViewId = String(view.id || '');
        var f = view.filters;

        var searchEl = document.getElementById('pmTaskSearch');
        var prioEl = document.getElementById('pmPriorityFilter');
        var typeEl = document.getElementById('pmTypeFilter');
        var assEl = document.getElementById('pmAssigneeFilter');

        if (searchEl) searchEl.value = String(f.q || '');
        if (prioEl) prioEl.value = String(f.priority || '');
        if (typeEl) typeEl.value = String(f.type || '');
        if (assEl) assEl.value = String(f.assignee || '');

        if (f.view_mode) {
            var vBtn = document.querySelector('.pm-view-btn[data-pm-view="' + String(f.view_mode) + '"]');
            if (vBtn) vBtn.click();
        }

        if (searchEl) searchEl.dispatchEvent(new Event('input', { bubbles: true }));
        if (prioEl) prioEl.dispatchEvent(new Event('change', { bubbles: true }));

        window.dispatchEvent(new CustomEvent('nexus:pm:filters-changed', {
            detail: {
                q: String(f.q || '').toLowerCase(),
                priority: String(f.priority || '').toLowerCase(),
                type: String(f.type || '').toLowerCase(),
                assignee: String(f.assignee || '')
            }
        }));

        renderSavedViewsBar();
    }

    function ensureSavedViewsContainer() {
        var existing = document.getElementById('pmSavedViewsBar');
        if (existing) return existing;
        var boardRoot = document.getElementById('pmBoardRoot');
        if (!boardRoot || !projectId) return null;
        var toolbar = boardRoot.querySelector('.pm-toolbar');
        if (!toolbar || !toolbar.parentNode) return null;

        var bar = document.createElement('div');
        bar.id = 'pmSavedViewsBar';
        bar.className = 'pm-saved-views-bar';
        toolbar.parentNode.insertBefore(bar, toolbar.nextSibling);
        return bar;
    }

    function renderSavedViewsBar() {
        var bar = ensureSavedViewsContainer();
        if (!bar) return;
        bar.textContent = '';

        var label = document.createElement('span');
        label.className = 'pm-saved-views-label small text-muted';
        label.textContent = 'Saved Views:';
        bar.appendChild(label);

        var list = document.createElement('div');
        list.className = 'pm-saved-views-list';

        savedViews.forEach(function (v) {
            var chip = document.createElement('span');
            chip.className = 'pm-saved-view-chip' + (activeViewId === v.id ? ' is-active' : '');

            var applyBtn = document.createElement('button');
            applyBtn.type = 'button';
            applyBtn.className = 'pm-saved-view-btn';
            applyBtn.textContent = String(v.name || 'View') + (v.is_shared ? ' ★' : '');
            applyBtn.addEventListener('click', function () {
                applySavedView(v);
            });
            chip.appendChild(applyBtn);

            var delBtn = document.createElement('button');
            delBtn.type = 'button';
            delBtn.className = 'pm-saved-view-del';
            delBtn.title = 'Delete saved view';
            delBtn.setAttribute('aria-label', 'Delete ' + String(v.name || 'view'));
            delBtn.textContent = '×';
            delBtn.addEventListener('click', function (e) {
                e.stopPropagation();
                deleteSavedView(v.id);
            });
            chip.appendChild(delBtn);

            list.appendChild(chip);
        });

        bar.appendChild(list);

        var saveBtn = document.createElement('button');
        saveBtn.type = 'button';
        saveBtn.className = 'pm-btn pm-btn-ghost pm-btn-sm pm-saved-view-add';
        saveBtn.textContent = '+ Save View';
        saveBtn.addEventListener('click', promptSaveCurrentView);
        bar.appendChild(saveBtn);
    }

    function loadSavedViews() {
        if (!projectId || !document.getElementById('pmBoardRoot')) return;
        fetch(appBase + '/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/views', {
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' }
        }).then(function (r) {
            return r.json();
        }).then(function (res) {
            savedViews = (res && res.data && Array.isArray(res.data.views)) ? res.data.views : [];
            renderSavedViewsBar();
        }).catch(function () {
            renderSavedViewsBar();
        });
    }

    function promptSaveCurrentView() {
        var name = window.prompt('Name this saved filter view (e.g. "My Critical Bugs"):');
        if (!name || !name.trim()) return;
        var isShared = canManage ? window.confirm('Share this view with everyone in the project workspace?') : false;

        fetch(appBase + '/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/views', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrf
            },
            body: JSON.stringify({
                name: name.trim(),
                is_shared: isShared,
                filters: getBoardFilterState()
            })
        }).then(function (r) {
            return r.json();
        }).then(function (res) {
            if (res && res.data && res.data.view) {
                savedViews.push(res.data.view);
                activeViewId = res.data.view.id;
                renderSavedViewsBar();
            }
        }).catch(function () { /* noop */ });
    }

    function deleteSavedView(viewId) {
        if (!projectId || !viewId) return;
        fetch(appBase + '/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/views/' + encodeURIComponent(viewId), {
            method: 'DELETE',
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'X-CSRF-Token': csrf
            }
        }).then(function (r) {
            if (r.ok) {
                savedViews = savedViews.filter(function (v) { return v.id !== viewId; });
                if (activeViewId === viewId) activeViewId = '';
                renderSavedViewsBar();
            }
        }).catch(function () { /* noop */ });
    }

    window.NexusPmSavedViews = {
        reload: loadSavedViews,
        apply: applySavedView
    };

    if (document.getElementById('pmBoardRoot') && projectId) {
        loadSavedViews();
    }
})();
