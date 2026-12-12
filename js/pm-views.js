/* Dreambox Nexus PM — Multi-View Suite: Editable Sheet (Spreadsheet) & Calendar Views */
(function () {
    'use strict';

    var root = document.getElementById('pmBoardRoot');
    var stateEl = document.getElementById('pmBoardStateData');
    if (!root || !stateEl) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';
    var projectId = root.getAttribute('data-project-id') || '';
    var canManage = root.getAttribute('data-can-manage') === '1';

    var state = { tasks: [], statuses: [], assignees: { humans: [], agents: [], labels: {} } };
    try {
        state = JSON.parse(stateEl.textContent || '{}');
    } catch (e) {
        return;
    }

    var tasks = Array.isArray(state.tasks) ? state.tasks : [];
    var statuses = Array.isArray(state.statuses) ? state.statuses : [];
    var assignees = state.assignees || { humans: [], agents: [], labels: {} };

    var sheetBody = document.getElementById('pmSheetBody');
    var sheetFoot = document.getElementById('pmSheetFoot');
    var sheetStatus = document.getElementById('pmSheetSaveStatus');
    var calGrid = document.getElementById('pmCalGrid');
    var calMonthLabel = document.getElementById('pmCalMonthLabel');
    var calUnscheduled = document.getElementById('pmCalUnscheduled');
    var calPrevBtn = document.getElementById('pmCalPrevBtn');
    var calTodayBtn = document.getElementById('pmCalTodayBtn');
    var calNextBtn = document.getElementById('pmCalNextBtn');

    var activeFilters = { q: '', priority: '', type: '', assignee: '' };
    var sortField = 'task_key';
    var sortDir = 1;
    var calDate = new Date();
    calDate.setDate(1);
    var draggedCalTaskId = '';
    var selectedTaskIds = Object.create(null);
    var bulkBar = null;
    var bulkCountEl = null;
    var bulkStatusSel = null;
    var bulkPrioSel = null;
    var bulkAssSel = null;
    var bulkShiftIn = null;
    var bulkApplyBtn = null;
    var bulkMsgEl = null;
    var sheetSelectAllCb = null;

    function getSelectedIds() {
        return Object.keys(selectedTaskIds).filter(function (id) { return Boolean(selectedTaskIds[id]); });
    }

    function updateBulkBarUi() {
        var ids = getSelectedIds();
        if (!bulkBar) return;
        bulkBar.hidden = ids.length === 0;
        if (bulkCountEl) {
            bulkCountEl.textContent = String(ids.length) + ' selected';
        }
        if (sheetSelectAllCb) {
            var visible = getFilteredTasks();
            sheetSelectAllCb.checked = visible.length > 0 && visible.every(function (t) { return Boolean(selectedTaskIds[t.id]); });
        }
        document.querySelectorAll('.pm-card-select').forEach(function (cb) {
            var tid = cb.getAttribute('data-task-id') || '';
            cb.checked = Boolean(selectedTaskIds[tid]);
            var card = cb.closest('[data-pm-task-card]');
            if (card) card.classList.toggle('is-selected', cb.checked);
        });
    }

    function clearSelection() {
        selectedTaskIds = Object.create(null);
        document.querySelectorAll('.pm-sheet-row-select').forEach(function (cb) { cb.checked = false; });
        updateBulkBarUi();
    }

    function buildBulkActionBar() {
        if (!canManage || !projectId || bulkBar) return;

        bulkBar = document.createElement('div');
        bulkBar.id = 'pmBulkActionBar';
        bulkBar.className = 'pm-bulk-bar';
        bulkBar.setAttribute('role', 'region');
        bulkBar.setAttribute('aria-label', 'Bulk task actions');
        bulkBar.hidden = true;

        bulkCountEl = document.createElement('span');
        bulkCountEl.className = 'pm-bulk-count';
        bulkCountEl.textContent = '0 selected';
        bulkBar.appendChild(bulkCountEl);

        // Status dropdown
        bulkStatusSel = document.createElement('select');
        bulkStatusSel.className = 'pm-select pm-bulk-select';
        bulkStatusSel.setAttribute('aria-label', 'Bulk set status');
        var stDef = document.createElement('option');
        stDef.value = '';
        stDef.textContent = 'Status…';
        bulkStatusSel.appendChild(stDef);
        statuses.forEach(function (st) {
            var o = document.createElement('option');
            o.value = st.slug;
            o.textContent = st.name;
            bulkStatusSel.appendChild(o);
        });
        bulkBar.appendChild(bulkStatusSel);

        // Priority dropdown
        bulkPrioSel = document.createElement('select');
        bulkPrioSel.className = 'pm-select pm-bulk-select';
        bulkPrioSel.setAttribute('aria-label', 'Bulk set priority');
        var prDef = document.createElement('option');
        prDef.value = '';
        prDef.textContent = 'Priority…';
        bulkPrioSel.appendChild(prDef);
        ['critical', 'high', 'medium', 'low'].forEach(function (p) {
            var o = document.createElement('option');
            o.value = p;
            o.textContent = p.toUpperCase();
            bulkPrioSel.appendChild(o);
        });
        bulkBar.appendChild(bulkPrioSel);

        // Assignee dropdown
        bulkAssSel = document.createElement('select');
        bulkAssSel.className = 'pm-select pm-bulk-select';
        bulkAssSel.setAttribute('aria-label', 'Bulk set assignee');
        var assDef = document.createElement('option');
        assDef.value = '';
        assDef.textContent = 'Assignee…';
        bulkAssSel.appendChild(assDef);
        var assUn = document.createElement('option');
        assUn.value = '__unassign__';
        assUn.textContent = 'Unassigned';
        bulkAssSel.appendChild(assUn);
        if (Array.isArray(assignees.humans) && assignees.humans.length) {
            var gH = document.createElement('optgroup');
            gH.label = 'Team';
            assignees.humans.forEach(function (h) {
                var o = document.createElement('option');
                o.value = h.id;
                o.setAttribute('data-type', 'human');
                o.textContent = h.name;
                gH.appendChild(o);
            });
            bulkAssSel.appendChild(gH);
        }
        if (Array.isArray(assignees.agents) && assignees.agents.length) {
            var gA = document.createElement('optgroup');
            gA.label = 'AI Agents';
            assignees.agents.forEach(function (ag) {
                var o = document.createElement('option');
                o.value = ag.id;
                o.setAttribute('data-type', 'agent');
                o.textContent = ag.name + ' [AI]';
                gA.appendChild(o);
            });
            bulkAssSel.appendChild(gA);
        }
        bulkBar.appendChild(bulkAssSel);

        // Shift dates input (days)
        bulkShiftIn = document.createElement('input');
        bulkShiftIn.type = 'number';
        bulkShiftIn.className = 'pm-input pm-bulk-shift';
        bulkShiftIn.placeholder = 'Shift ±d';
        bulkShiftIn.min = '-365';
        bulkShiftIn.max = '365';
        bulkShiftIn.setAttribute('aria-label', 'Shift start and due dates by days');
        bulkBar.appendChild(bulkShiftIn);

        // Apply button
        bulkApplyBtn = document.createElement('button');
        bulkApplyBtn.type = 'button';
        bulkApplyBtn.className = 'pm-btn pm-btn-primary pm-btn-sm';
        bulkApplyBtn.textContent = 'Apply Bulk Update';
        bulkApplyBtn.addEventListener('click', submitBulkUpdate);
        bulkBar.appendChild(bulkApplyBtn);

        // Clear button
        var clearBtn = document.createElement('button');
        clearBtn.type = 'button';
        clearBtn.className = 'pm-btn pm-btn-ghost pm-btn-sm';
        clearBtn.textContent = 'Clear';
        clearBtn.addEventListener('click', clearSelection);
        bulkBar.appendChild(clearBtn);

        bulkMsgEl = document.createElement('span');
        bulkMsgEl.className = 'pm-bulk-msg small';
        bulkMsgEl.setAttribute('aria-live', 'polite');
        bulkBar.appendChild(bulkMsgEl);

        root.appendChild(bulkBar);
    }

    function submitBulkUpdate() {
        var ids = getSelectedIds();
        if (!ids.length || !projectId) return;

        var payload = { task_ids: ids };
        if (bulkStatusSel && bulkStatusSel.value) payload.status_slug = bulkStatusSel.value;
        if (bulkPrioSel && bulkPrioSel.value) payload.priority = bulkPrioSel.value;
        if (bulkAssSel && bulkAssSel.value) {
            if (bulkAssSel.value === '__unassign__') {
                payload.assignee_id = null;
                payload.assignee_type = 'human';
            } else {
                var opt = bulkAssSel.options[bulkAssSel.selectedIndex];
                payload.assignee_id = bulkAssSel.value;
                payload.assignee_type = (opt && opt.getAttribute('data-type')) || 'human';
            }
        }
        if (bulkShiftIn && bulkShiftIn.value.trim() !== '') {
            var shiftVal = parseInt(bulkShiftIn.value.trim(), 10);
            if (!isNaN(shiftVal) && shiftVal !== 0) {
                payload.shift_days = shiftVal;
            }
        }

        if (Object.keys(payload).length <= 1) {
            if (bulkMsgEl) bulkMsgEl.textContent = 'Choose a status, priority, assignee, or date shift.';
            return;
        }

        bulkApplyBtn.disabled = true;
        if (bulkMsgEl) bulkMsgEl.textContent = 'Applying...';

        fetch(appBase + '/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/tasks/bulk', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrf
            },
            body: JSON.stringify(payload)
        }).then(function (r) {
            return r.json().then(function (j) {
                if (!r.ok) throw new Error((j && j.message) ? j.message : 'Bulk update failed');
                return j;
            });
        }).then(function (res) {
            var updatedList = (res && res.data && Array.isArray(res.data.tasks)) ? res.data.tasks : [];
            updatedList.forEach(function (u) {
                for (var i = 0; i < tasks.length; i++) {
                    if (tasks[i].id === u.id) {
                        tasks[i] = u;
                        break;
                    }
                }
            });
            if (bulkStatusSel) bulkStatusSel.value = '';
            if (bulkPrioSel) bulkPrioSel.value = '';
            if (bulkAssSel) bulkAssSel.value = '';
            if (bulkShiftIn) bulkShiftIn.value = '';
            if (sheetStatus) sheetStatus.textContent = (res && res.message) ? res.message : 'Bulk updated.';
            if (bulkMsgEl) bulkMsgEl.textContent = '';

            var kanbanEl = document.getElementById('pmKanbanView');
            if (kanbanEl && !kanbanEl.hidden && updatedList.length) {
                window.location.reload();
                return;
            }
            clearSelection();
            renderSheet();
            renderCalendar();
        }).catch(function (err) {
            if (bulkMsgEl) bulkMsgEl.textContent = 'Error: ' + err.message;
        }).then(function () {
            bulkApplyBtn.disabled = false;
        });
    }

    function ensureSheetSelectHeader() {
        if (!canManage) return;
        var headRow = document.querySelector('#pmSheetView thead tr');
        if (!headRow || headRow.querySelector('.pm-sheet-select-th')) return;

        var th = document.createElement('th');
        th.className = 'pm-sheet-select-th';
        sheetSelectAllCb = document.createElement('input');
        sheetSelectAllCb.type = 'checkbox';
        sheetSelectAllCb.className = 'pm-check-box';
        sheetSelectAllCb.title = 'Select all visible tasks';
        sheetSelectAllCb.setAttribute('aria-label', 'Select all visible tasks');
        sheetSelectAllCb.addEventListener('change', function () {
            var visible = getFilteredTasks();
            visible.forEach(function (t) {
                if (sheetSelectAllCb.checked) {
                    selectedTaskIds[t.id] = true;
                } else {
                    delete selectedTaskIds[t.id];
                }
            });
            document.querySelectorAll('.pm-sheet-row-select').forEach(function (cb) {
                cb.checked = sheetSelectAllCb.checked;
            });
            updateBulkBarUi();
        });
        th.appendChild(sheetSelectAllCb);
        headRow.insertBefore(th, headRow.firstChild);
    }

    function mountBoardCardCheckboxes() {
        if (!canManage) return;
        document.querySelectorAll('[data-pm-task-card]').forEach(function (card) {
            var top = card.querySelector('.pm-task-top');
            if (!top || top.querySelector('.pm-card-select')) return;
            var tid = card.getAttribute('data-pm-task-card') || '';
            if (!tid) return;

            var cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.className = 'pm-check-box pm-card-select';
            cb.setAttribute('data-task-id', tid);
            cb.setAttribute('aria-label', 'Select work item');
            cb.addEventListener('click', function (e) {
                e.stopPropagation();
            });
            cb.addEventListener('change', function (e) {
                e.stopPropagation();
                if (cb.checked) {
                    selectedTaskIds[tid] = true;
                } else {
                    delete selectedTaskIds[tid];
                }
                updateBulkBarUi();
            });
            top.insertBefore(cb, top.firstChild);
        });
    }

    function apiPatchTask(task, patch) {
        if (sheetStatus) sheetStatus.textContent = 'Saving ' + task.task_key + '...';
        return fetch(appBase + '/api/v1/pm/tasks/' + encodeURIComponent(task.id), {
            method: 'PATCH',
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrf,
                'If-Match': '"v' + String(task.version || 1) + '"'
            },
            body: JSON.stringify(patch)
        }).then(function (r) {
            return r.json().then(function (j) {
                if (!r.ok) {
                    throw new Error((j && j.message) ? j.message : 'Save failed');
                }
                return j;
            });
        }).then(function (res) {
            var updated = res && res.data && res.data.task ? res.data.task : null;
            if (updated) {
                for (var i = 0; i < tasks.length; i++) {
                    if (tasks[i].id === updated.id) {
                        tasks[i] = updated;
                        break;
                    }
                }
            }
            if (sheetStatus) sheetStatus.textContent = 'Saved ' + task.task_key;
            renderSheetFoot();
            renderCalendar();
            return updated;
        }).catch(function (err) {
            if (sheetStatus) sheetStatus.textContent = 'Error: ' + err.message;
        });
    }

    function getFilteredTasks() {
        return tasks.filter(function (t) {
            var q = activeFilters.q;
            if (q) {
                var hay = (String(t.task_key || '') + ' ' + String(t.title || '') + ' ' + (Array.isArray(t.labels) ? t.labels.join(' ') : '')).toLowerCase();
                if (hay.indexOf(q) === -1) return false;
            }
            if (activeFilters.priority && String(t.priority || '').toLowerCase() !== activeFilters.priority) return false;
            if (activeFilters.type && String(t.item_type || '').toLowerCase() !== activeFilters.type) return false;
            if (activeFilters.assignee) {
                var aid = String(t.assignee_id || '');
                if (activeFilters.assignee === '__unassigned__' ? aid !== '' : aid !== activeFilters.assignee) return false;
            }
            return true;
        });
    }

    function sortTasks(list) {
        return list.slice().sort(function (a, b) {
            var va = a[sortField];
            var vb = b[sortField];
            if (sortField === 'task_key') {
                var na = parseInt(String(va || '').replace(/\D+/g, ''), 10) || 0;
                var nb = parseInt(String(vb || '').replace(/\D+/g, ''), 10) || 0;
                return (na - nb) * sortDir;
            }
            if (sortField === 'progress_pct' || sortField === 'estimated_hours' || sortField === 'story_points') {
                return ((parseFloat(va) || 0) - (parseFloat(vb) || 0)) * sortDir;
            }
            return String(va || '').localeCompare(String(vb || '')) * sortDir;
        });
    }

    function buildAssigneeSelect(task) {
        var sel = document.createElement('select');
        sel.className = 'pm-sheet-input';
        sel.disabled = !canManage;

        var optNone = document.createElement('option');
        optNone.value = '';
        optNone.textContent = 'Unassigned';
        sel.appendChild(optNone);

        if (Array.isArray(assignees.humans) && assignees.humans.length) {
            var gH = document.createElement('optgroup');
            gH.label = 'Team';
            assignees.humans.forEach(function (h) {
                var o = document.createElement('option');
                o.value = h.id;
                o.setAttribute('data-type', 'human');
                o.textContent = h.name;
                gH.appendChild(o);
            });
            sel.appendChild(gH);
        }

        if (Array.isArray(assignees.agents) && assignees.agents.length) {
            var gA = document.createElement('optgroup');
            gA.label = 'AI Agents';
            assignees.agents.forEach(function (ag) {
                var o = document.createElement('option');
                o.value = ag.id;
                o.setAttribute('data-type', 'agent');
                o.textContent = ag.name + ' [AI]';
                gA.appendChild(o);
            });
            sel.appendChild(gA);
        }

        sel.value = task.assignee_id || '';
        sel.addEventListener('change', function () {
            var chosen = sel.options[sel.selectedIndex];
            var aType = (chosen && chosen.getAttribute('data-type')) || 'human';
            apiPatchTask(task, {
                assignee_id: sel.value || null,
                assignee_type: sel.value ? aType : 'human'
            });
        });
        return sel;
    }

    function renderSheetFoot() {
        if (!sheetFoot) return;
        sheetFoot.textContent = '';
        var list = getFilteredTasks();
        var tr = document.createElement('tr');
        tr.className = 'pm-sheet-summary';

        var totalPts = 0;
        var totalHrs = 0;
        var sumPct = 0;
        var msCount = 0;
        list.forEach(function (t) {
            totalPts += (parseInt(t.story_points, 10) || 0);
            totalHrs += (parseFloat(t.estimated_hours) || 0);
            sumPct += (parseInt(t.progress_pct, 10) || 0);
            if (t.is_milestone) msCount++;
        });
        var avgPct = list.length ? Math.round(sumPct / list.length) : 0;

        var cells = (canManage ? [''] : []).concat([
            'TOTAL',
            String(list.length) + ' items',
            '', '', '', '', '',
            String(avgPct) + '% avg',
            totalHrs.toFixed(1) + 'h',
            String(totalPts) + 'pt',
            String(msCount) + ' ◆'
        ]);
        cells.forEach(function (txt) {
            var td = document.createElement('td');
            td.textContent = txt;
            tr.appendChild(td);
        });
        sheetFoot.appendChild(tr);
    }

    function renderSheet() {
        if (!sheetBody) return;
        ensureSheetSelectHeader();
        sheetBody.textContent = '';
        var list = sortTasks(getFilteredTasks());

        list.forEach(function (task) {
            var tr = document.createElement('tr');

            if (canManage) {
                var tdSel = document.createElement('td');
                var rowCb = document.createElement('input');
                rowCb.type = 'checkbox';
                rowCb.className = 'pm-check-box pm-sheet-row-select';
                rowCb.checked = Boolean(selectedTaskIds[task.id]);
                rowCb.setAttribute('aria-label', 'Select ' + String(task.task_key || 'task'));
                rowCb.addEventListener('change', function () {
                    if (rowCb.checked) {
                        selectedTaskIds[task.id] = true;
                    } else {
                        delete selectedTaskIds[task.id];
                    }
                    updateBulkBarUi();
                });
                tdSel.appendChild(rowCb);
                tr.appendChild(tdSel);
            }

            // Key (click opens centered ticket modal)
            var tdKey = document.createElement('td');
            var keyBtn = document.createElement('button');
            keyBtn.type = 'button';
            keyBtn.className = 'pm-key-badge pm-sheet-key-btn';
            keyBtn.textContent = String(task.task_key || '');
            keyBtn.addEventListener('click', function () {
                if (window.NexusPmBoard && typeof window.NexusPmBoard.openTask === 'function') {
                    window.NexusPmBoard.openTask(task.id);
                }
            });
            tdKey.appendChild(keyBtn);
            tr.appendChild(tdKey);

            // Title inline input
            var tdTitle = document.createElement('td');
            var titleIn = document.createElement('input');
            titleIn.type = 'text';
            titleIn.className = 'pm-sheet-input pm-sheet-title';
            titleIn.value = String(task.title || '');
            titleIn.disabled = !canManage;
            titleIn.addEventListener('change', function () {
                var val = titleIn.value.trim();
                if (val.length >= 2 && val !== task.title) {
                    apiPatchTask(task, { title: val });
                }
            });
            tdTitle.appendChild(titleIn);
            tr.appendChild(tdTitle);

            // Status select
            var tdStatus = document.createElement('td');
            var stSel = document.createElement('select');
            stSel.className = 'pm-sheet-input';
            stSel.disabled = !canManage;
            statuses.forEach(function (st) {
                var o = document.createElement('option');
                o.value = st.slug;
                o.textContent = st.name;
                stSel.appendChild(o);
            });
            stSel.value = task.status_slug || 'todo';
            stSel.addEventListener('change', function () {
                apiPatchTask(task, { status_slug: stSel.value });
            });
            tdStatus.appendChild(stSel);
            tr.appendChild(tdStatus);

            // Priority select
            var tdPrio = document.createElement('td');
            var prSel = document.createElement('select');
            prSel.className = 'pm-sheet-input';
            prSel.disabled = !canManage;
            ['critical', 'high', 'medium', 'low'].forEach(function (p) {
                var o = document.createElement('option');
                o.value = p;
                o.textContent = p.toUpperCase();
                prSel.appendChild(o);
            });
            prSel.value = String(task.priority || 'medium').toLowerCase();
            prSel.addEventListener('change', function () {
                apiPatchTask(task, { priority: prSel.value });
            });
            tdPrio.appendChild(prSel);
            tr.appendChild(tdPrio);

            // Assignee select
            var tdAss = document.createElement('td');
            tdAss.appendChild(buildAssigneeSelect(task));
            tr.appendChild(tdAss);

            // Start date
            var tdStart = document.createElement('td');
            var startIn = document.createElement('input');
            startIn.type = 'date';
            startIn.className = 'pm-sheet-input pm-sheet-date';
            startIn.value = task.start_date ? String(task.start_date).slice(0, 10) : '';
            startIn.disabled = !canManage;
            startIn.addEventListener('change', function () {
                apiPatchTask(task, { start_date: startIn.value || null });
            });
            tdStart.appendChild(startIn);
            tr.appendChild(tdStart);

            // Due date
            var tdDue = document.createElement('td');
            var dueIn = document.createElement('input');
            dueIn.type = 'date';
            dueIn.className = 'pm-sheet-input pm-sheet-date';
            dueIn.value = task.due_date ? String(task.due_date).slice(0, 10) : '';
            dueIn.disabled = !canManage;
            dueIn.addEventListener('change', function () {
                apiPatchTask(task, { due_date: dueIn.value || null });
            });
            tdDue.appendChild(dueIn);
            tr.appendChild(tdDue);

            // % Complete
            var tdPct = document.createElement('td');
            var pctIn = document.createElement('input');
            pctIn.type = 'number';
            pctIn.min = '0';
            pctIn.max = '100';
            pctIn.className = 'pm-sheet-input pm-sheet-num';
            pctIn.value = String(task.progress_pct !== undefined && task.progress_pct !== null ? task.progress_pct : 0);
            pctIn.disabled = !canManage;
            pctIn.addEventListener('change', function () {
                var n = Math.max(0, Math.min(100, parseInt(pctIn.value, 10) || 0));
                pctIn.value = String(n);
                apiPatchTask(task, { progress_pct: n });
            });
            tdPct.appendChild(pctIn);
            tr.appendChild(tdPct);

            // Est. Hours
            var tdHrs = document.createElement('td');
            var hrsIn = document.createElement('input');
            hrsIn.type = 'number';
            hrsIn.min = '0';
            hrsIn.step = '0.5';
            hrsIn.className = 'pm-sheet-input pm-sheet-num';
            hrsIn.value = (task.estimated_hours !== null && task.estimated_hours !== undefined) ? String(task.estimated_hours) : '';
            hrsIn.placeholder = '0';
            hrsIn.disabled = !canManage;
            hrsIn.addEventListener('change', function () {
                var v = hrsIn.value.trim();
                apiPatchTask(task, { estimated_hours: v !== '' ? parseFloat(v) : null });
            });
            tdHrs.appendChild(hrsIn);
            tr.appendChild(tdHrs);

            // Story Points
            var tdPts = document.createElement('td');
            var ptsIn = document.createElement('input');
            ptsIn.type = 'number';
            ptsIn.min = '0';
            ptsIn.max = '100';
            ptsIn.className = 'pm-sheet-input pm-sheet-num';
            ptsIn.value = (task.story_points !== null && task.story_points !== undefined) ? String(task.story_points) : '';
            ptsIn.placeholder = '—';
            ptsIn.disabled = !canManage;
            ptsIn.addEventListener('change', function () {
                var v = ptsIn.value.trim();
                apiPatchTask(task, { story_points: v !== '' ? parseInt(v, 10) : null });
            });
            tdPts.appendChild(ptsIn);
            tr.appendChild(tdPts);

            // Milestone checkbox
            var tdMs = document.createElement('td');
            var msCb = document.createElement('input');
            msCb.type = 'checkbox';
            msCb.className = 'pm-check-box';
            msCb.checked = Boolean(task.is_milestone);
            msCb.title = 'Mark as Milestone';
            msCb.disabled = !canManage;
            msCb.addEventListener('change', function () {
                apiPatchTask(task, { is_milestone: msCb.checked });
            });
            tdMs.appendChild(msCb);
            tr.appendChild(tdMs);

            sheetBody.appendChild(tr);
        });

        renderSheetFoot();
        updateBulkBarUi();
    }

    function formatIsoDate(d) {
        var y = d.getFullYear();
        var m = String(d.getMonth() + 1).padStart(2, '0');
        var day = String(d.getDate()).padStart(2, '0');
        return y + '-' + m + '-' + day;
    }

    function renderCalendar() {
        if (!calGrid || !calMonthLabel) return;
        calGrid.textContent = '';

        var year = calDate.getFullYear();
        var month = calDate.getMonth();
        var monthNames = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
        calMonthLabel.textContent = monthNames[month] + ' ' + String(year);

        var firstDay = new Date(year, month, 1);
        var startOffset = firstDay.getDay();
        var gridStart = new Date(year, month, 1 - startOffset);
        var todayIso = formatIsoDate(new Date());

        var list = getFilteredTasks();
        var byDate = {};
        var unscheduled = [];
        list.forEach(function (t) {
            var dKey = t.due_date ? String(t.due_date).slice(0, 10) : (t.start_date ? String(t.start_date).slice(0, 10) : '');
            if (!dKey) {
                unscheduled.push(t);
                return;
            }
            if (!byDate[dKey]) byDate[dKey] = [];
            byDate[dKey].push(t);
        });

        for (var i = 0; i < 42; i++) {
            var cellDate = new Date(gridStart.getFullYear(), gridStart.getMonth(), gridStart.getDate() + i);
            var iso = formatIsoDate(cellDate);
            var cell = document.createElement('div');
            cell.className = 'pm-cal-cell' + (cellDate.getMonth() !== month ? ' is-other-month' : '') + (iso === todayIso ? ' is-today' : '');
            cell.setAttribute('data-cal-date', iso);

            if (canManage) {
                (function (targetIso, cellEl) {
                    cellEl.addEventListener('dragover', function (e) {
                        e.preventDefault();
                        if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
                        cellEl.classList.add('is-drop-target');
                    });
                    cellEl.addEventListener('dragleave', function () {
                        cellEl.classList.remove('is-drop-target');
                    });
                    cellEl.addEventListener('drop', function (e) {
                        e.preventDefault();
                        cellEl.classList.remove('is-drop-target');
                        var droppedId = draggedCalTaskId || (e.dataTransfer ? e.dataTransfer.getData('text/plain') : '');
                        draggedCalTaskId = '';
                        if (!droppedId) return;
                        var found = null;
                        for (var k = 0; k < tasks.length; k++) {
                            if (String(tasks[k].id) === String(droppedId)) {
                                found = tasks[k];
                                break;
                            }
                        }
                        if (!found) return;
                        var curDue = found.due_date ? String(found.due_date).slice(0, 10) : '';
                        if (curDue === targetIso) return;
                        apiPatchTask(found, { due_date: targetIso });
                    });
                })(iso, cell);
            }

            var head = document.createElement('div');
            head.className = 'pm-cal-cell-head';
            var num = document.createElement('span');
            num.className = 'pm-cal-day-num';
            num.textContent = String(cellDate.getDate());
            head.appendChild(num);

            if (canManage) {
                var addBtn = document.createElement('button');
                addBtn.type = 'button';
                addBtn.className = 'pm-cal-add-btn';
                addBtn.title = 'Add task due ' + iso;
                addBtn.textContent = '+';
                (function (targetIso) {
                    addBtn.addEventListener('click', function () {
                        if (window.NexusPmBoard && typeof window.NexusPmBoard.openCreateWithDate === 'function') {
                            window.NexusPmBoard.openCreateWithDate(targetIso);
                        }
                    });
                })(iso);
                head.appendChild(addBtn);
            }
            cell.appendChild(head);

            var items = byDate[iso] || [];
            var stack = document.createElement('div');
            stack.className = 'pm-cal-items';
            items.forEach(function (t) {
                var pill = document.createElement('button');
                pill.type = 'button';
                pill.className = 'pm-cal-pill pm-cal-pill--' + String(t.priority || 'medium').toLowerCase();
                pill.textContent = (t.is_milestone ? '◆ ' : '') + String(t.task_key || '') + ' ' + String(t.title || '');
                pill.title = String(t.task_key || '') + ' — ' + String(t.title || '') + ' (' + String(t.progress_pct || 0) + '%)' + (canManage ? ' · Drag to reschedule' : '');
                if (canManage) {
                    pill.draggable = true;
                    pill.addEventListener('dragstart', function (e) {
                        draggedCalTaskId = String(t.id);
                        pill.classList.add('is-dragging');
                        if (e.dataTransfer) {
                            e.dataTransfer.effectAllowed = 'move';
                            e.dataTransfer.setData('text/plain', String(t.id));
                        }
                    });
                    pill.addEventListener('dragend', function () {
                        draggedCalTaskId = '';
                        pill.classList.remove('is-dragging');
                        document.querySelectorAll('.pm-cal-cell.is-drop-target').forEach(function (c) {
                            c.classList.remove('is-drop-target');
                        });
                    });
                }
                pill.addEventListener('click', function () {
                    if (window.NexusPmBoard && typeof window.NexusPmBoard.openTask === 'function') {
                        window.NexusPmBoard.openTask(t.id);
                    }
                });
                stack.appendChild(pill);
            });
            cell.appendChild(stack);
            calGrid.appendChild(cell);
        }

        if (calUnscheduled) {
            calUnscheduled.textContent = '';
            var uHead = document.createElement('div');
            uHead.className = 'pm-cal-unsched-head';
            uHead.textContent = 'Unscheduled Items (' + String(unscheduled.length) + ') — click to set a due date or switch to Sheet view';
            calUnscheduled.appendChild(uHead);

            var uList = document.createElement('div');
            uList.className = 'pm-cal-unsched-list';
            unscheduled.slice(0, 24).forEach(function (t) {
                var chip = document.createElement('button');
                chip.type = 'button';
                chip.className = 'pm-cal-pill pm-cal-pill--' + String(t.priority || 'medium').toLowerCase();
                chip.textContent = String(t.task_key || '') + ' ' + String(t.title || '');
                if (canManage) {
                    chip.draggable = true;
                    chip.title = 'Drag onto a calendar day to schedule';
                    chip.addEventListener('dragstart', function (e) {
                        draggedCalTaskId = String(t.id);
                        chip.classList.add('is-dragging');
                        if (e.dataTransfer) {
                            e.dataTransfer.effectAllowed = 'move';
                            e.dataTransfer.setData('text/plain', String(t.id));
                        }
                    });
                    chip.addEventListener('dragend', function () {
                        draggedCalTaskId = '';
                        chip.classList.remove('is-dragging');
                    });
                }
                chip.addEventListener('click', function () {
                    if (window.NexusPmBoard && typeof window.NexusPmBoard.openTask === 'function') {
                        window.NexusPmBoard.openTask(t.id);
                    }
                });
                uList.appendChild(chip);
            });
            calUnscheduled.appendChild(uList);
        }
    }

    document.querySelectorAll('[data-sheet-sort]').forEach(function (th) {
        th.addEventListener('click', function () {
            var field = th.getAttribute('data-sheet-sort');
            if (sortField === field) {
                sortDir = -sortDir;
            } else {
                sortField = field;
                sortDir = 1;
            }
            renderSheet();
        });
    });

    if (calPrevBtn) calPrevBtn.addEventListener('click', function () { calDate.setMonth(calDate.getMonth() - 1); renderCalendar(); });
    if (calNextBtn) calNextBtn.addEventListener('click', function () { calDate.setMonth(calDate.getMonth() + 1); renderCalendar(); });
    if (calTodayBtn) calTodayBtn.addEventListener('click', function () { calDate = new Date(); calDate.setDate(1); renderCalendar(); });

    window.addEventListener('nexus:pm:view-changed', function (e) {
        var mode = e && e.detail ? e.detail.mode : '';
        if (mode === 'sheet') renderSheet();
        if (mode === 'calendar') renderCalendar();
    });

    window.addEventListener('nexus:pm:filters-changed', function (e) {
        if (e && e.detail) {
            activeFilters = e.detail;
            var sv = document.getElementById('pmSheetView');
            var cv = document.getElementById('pmCalendarView');
            if (sv && !sv.hidden) renderSheet();
            if (cv && !cv.hidden) renderCalendar();
        }
    });

    buildBulkActionBar();
    mountBoardCardCheckboxes();
})();
