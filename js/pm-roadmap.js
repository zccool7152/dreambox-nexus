/* Nexus PM — Sprint 4: Backlog Drag-and-Drop, Sprint Lifecycle & Roadmap Controller */
(function () {
    'use strict';

    var backlogRoot = document.getElementById('pmBacklogRoot');
    var roadmapRoot = document.getElementById('pmRoadmapRoot');
    var root = backlogRoot || roadmapRoot;
    if (!root) {
        return;
    }

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';
    var projectId = root.getAttribute('data-project-id') || '';
    var banner = document.getElementById('pmSprintBanner') || document.getElementById('pmRoadmapBanner');

    function showBanner(msg, isError) {
        if (!banner) return;
        banner.textContent = msg;
        banner.className = 'pm-alert ' + (isError ? 'pm-alert-error' : 'pm-alert-success');
        banner.hidden = false;
    }

    function showBoxError(el, msg) {
        if (!el) {
            if (msg) showBanner(msg, true);
            return;
        }
        el.textContent = msg || '';
        el.hidden = !msg;
    }

    function setBusy(btn, busy, busyLabel) {
        if (!btn) return;
        if (busy) {
            btn.setAttribute('data-orig-label', btn.textContent || '');
            btn.textContent = busyLabel || 'Working...';
            btn.disabled = true;
        } else {
            var orig = btn.getAttribute('data-orig-label');
            if (orig !== null) btn.textContent = orig;
            btn.disabled = false;
        }
    }

    function apiFetch(path, method, body, extraHeaders) {
        var headers = {
            'Accept': 'application/json',
            'X-CSRF-Token': csrf
        };
        if (body !== undefined && body !== null) {
            headers['Content-Type'] = 'application/json';
        }
        if (extraHeaders) {
            Object.keys(extraHeaders).forEach(function (k) {
                headers[k] = extraHeaders[k];
            });
        }
        return fetch(appBase + path, {
            method: method,
            credentials: 'same-origin',
            headers: headers,
            body: body !== undefined && body !== null ? JSON.stringify(body) : undefined
        }).then(function (res) {
            return res.json().catch(function () { return {}; }).then(function (json) {
                if (!res.ok) {
                    throw new Error((json && json.message) || ('Request failed (' + res.status + ')'));
                }
                return json;
            });
        });
    }

    // Modal close buttons, backdrop clicks & Escape key
    function closeAllModals() {
        document.querySelectorAll('.pm-modal-backdrop').forEach(function (m) {
            m.hidden = true;
        });
    }

    document.querySelectorAll('[data-pm-close-modal]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var id = btn.getAttribute('data-pm-close-modal');
            var modal = document.getElementById(id);
            if (modal) modal.hidden = true;
        });
    });

    document.querySelectorAll('.pm-modal-backdrop').forEach(function (backdrop) {
        backdrop.addEventListener('click', function (e) {
            if (e.target === backdrop) backdrop.hidden = true;
        });
    });

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') closeAllModals();
    });

    // ── Backlog & Sprint Planning ────────────────────────────────────────────
    if (backlogRoot) {
        var openSprintBtn = document.getElementById('pmOpenCreateSprintBtn');
        var createSprintModal = document.getElementById('pmCreateSprintModal');
        var createSprintForm = document.getElementById('pmCreateSprintForm');
        var createSprintError = document.getElementById('pmCreateSprintError');
        var sprintNameInput = document.getElementById('pmSprintNameInput');

        if (openSprintBtn && createSprintModal) {
            openSprintBtn.addEventListener('click', function () {
                showBoxError(createSprintError, '');
                if (createSprintForm) createSprintForm.reset();
                createSprintModal.hidden = false;
                if (sprintNameInput) sprintNameInput.focus();
            });
        }

        if (createSprintForm) {
            createSprintForm.addEventListener('submit', function (e) {
                e.preventDefault();
                showBoxError(createSprintError, '');
                var submitBtn = createSprintForm.querySelector('button[type="submit"]');
                var fd = new FormData(createSprintForm);
                var name = String(fd.get('name') || '').trim();
                var startDate = String(fd.get('start_date') || '').trim() || null;
                var endDate = String(fd.get('end_date') || '').trim() || null;

                if (name.length < 2) {
                    showBoxError(createSprintError, 'Sprint name must be at least 2 characters.');
                    return;
                }
                if (startDate && endDate && endDate < startDate) {
                    showBoxError(createSprintError, 'End date must be on or after the start date.');
                    return;
                }

                setBusy(submitBtn, true, 'Creating...');
                apiFetch('/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/sprints', 'POST', {
                    name: name,
                    goal: String(fd.get('goal') || '').trim(),
                    start_date: startDate,
                    end_date: endDate
                }).then(function () {
                    window.location.reload();
                }).catch(function (err) {
                    showBoxError(createSprintError, err.message);
                    setBusy(submitBtn, false);
                });
            });
        }

        // Start Sprint buttons
        document.querySelectorAll('[data-pm-start-sprint]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var sid = btn.getAttribute('data-pm-start-sprint');
                if (!sid) return;
                setBusy(btn, true, 'Starting...');
                apiFetch('/api/v1/pm/sprints/' + encodeURIComponent(sid) + '/start', 'POST', {})
                    .then(function () { window.location.reload(); })
                    .catch(function (err) {
                        showBanner(err.message, true);
                        setBusy(btn, false);
                    });
            });
        });

        // Delete Planned Sprint buttons
        document.querySelectorAll('[data-pm-delete-sprint]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var sid = btn.getAttribute('data-pm-delete-sprint');
                var sname = btn.getAttribute('data-sprint-name') || 'this sprint';
                if (!sid || !window.confirm('Delete sprint "' + sname + '"? Any tasks in it will be returned to the Product Backlog.')) {
                    return;
                }
                setBusy(btn, true, 'Deleting...');
                apiFetch('/api/v1/pm/sprints/' + encodeURIComponent(sid), 'DELETE')
                    .then(function () { window.location.reload(); })
                    .catch(function (err) {
                        showBanner(err.message, true);
                        setBusy(btn, false);
                    });
            });
        });

        // Complete Sprint modal & submit
        var completeModal = document.getElementById('pmCompleteSprintModal');
        var completeForm = document.getElementById('pmCompleteSprintForm');
        var completeError = document.getElementById('pmCompleteSprintError');
        var completeSprintIdInput = document.getElementById('pmCompleteSprintId');
        var completeSummary = document.getElementById('pmCompleteSprintSummary');

        document.querySelectorAll('[data-pm-complete-sprint]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var sid = btn.getAttribute('data-pm-complete-sprint');
                var sname = btn.getAttribute('data-sprint-name') || 'this sprint';
                var incomplete = parseInt(btn.getAttribute('data-incomplete-count') || '0', 10) || 0;
                showBoxError(completeError, '');
                if (completeSprintIdInput) completeSprintIdInput.value = sid;
                if (completeSummary) {
                    completeSummary.textContent = incomplete > 0
                        ? ('Completing "' + sname + '". ' + incomplete + ' incomplete item(s) will roll over to your selected target:')
                        : ('Completing "' + sname + '". All items in this sprint are complete.');
                }
                if (completeModal) completeModal.hidden = false;
            });
        });

        if (completeForm) {
            completeForm.addEventListener('submit', function (e) {
                e.preventDefault();
                showBoxError(completeError, '');
                var submitBtn = completeForm.querySelector('button[type="submit"]');
                var fd = new FormData(completeForm);
                var sid = String(fd.get('sprint_id') || '');
                if (!sid) return;
                setBusy(submitBtn, true, 'Completing...');
                apiFetch('/api/v1/pm/sprints/' + encodeURIComponent(sid) + '/complete', 'POST', {
                    rollover_target: fd.get('rollover_target') || 'backlog'
                }).then(function () {
                    window.location.reload();
                }).catch(function (err) {
                    showBoxError(completeError, err.message);
                    setBusy(submitBtn, false);
                });
            });
        }

        // Drag-and-drop tasks between backlog & sprints
        var draggedTaskId = null;
        var draggedVersion = null;

        document.querySelectorAll('[data-pm-drag-task]').forEach(function (row) {
            row.addEventListener('dragstart', function (e) {
                draggedTaskId = row.getAttribute('data-pm-drag-task');
                draggedVersion = row.getAttribute('data-version');
                row.classList.add('is-dragging');
                if (e.dataTransfer) {
                    e.dataTransfer.effectAllowed = 'move';
                    e.dataTransfer.setData('text/plain', draggedTaskId || '');
                }
            });
            row.addEventListener('dragend', function () {
                row.classList.remove('is-dragging');
                draggedTaskId = null;
                draggedVersion = null;
            });
        });

        document.querySelectorAll('[data-pm-sprint-drop]').forEach(function (zone) {
            zone.addEventListener('dragover', function (e) {
                if (zone.getAttribute('data-pm-sprint-status') === 'completed') return;
                e.preventDefault();
                zone.classList.add('is-drop-over');
            });
            zone.addEventListener('dragleave', function (e) {
                if (e.relatedTarget && zone.contains(e.relatedTarget)) return;
                zone.classList.remove('is-drop-over');
            });
            zone.addEventListener('drop', function (e) {
                e.preventDefault();
                zone.classList.remove('is-drop-over');
                if (!draggedTaskId) return;
                if (zone.getAttribute('data-pm-sprint-status') === 'completed') {
                    showBanner('Cannot move items into a completed sprint.', true);
                    return;
                }
                var targetSprint = zone.getAttribute('data-pm-sprint-drop');
                var payload = { sprint_id: targetSprint === 'backlog' ? null : targetSprint };
                var headers = draggedVersion ? { 'If-Match': '"v' + draggedVersion + '"' } : {};
                apiFetch('/api/v1/pm/tasks/' + encodeURIComponent(draggedTaskId), 'PATCH', payload, headers)
                    .then(function () { window.location.reload(); })
                    .catch(function (err) { showBanner(err.message, true); });
            });
        });
    }

    // ── Milestones & Roadmap ─────────────────────────────────────────────────
    if (roadmapRoot) {
        var openMsBtn = document.getElementById('pmOpenCreateMilestoneBtn');
        var createMsModal = document.getElementById('pmCreateMilestoneModal');
        var createMsForm = document.getElementById('pmCreateMilestoneForm');
        var createMsError = document.getElementById('pmCreateMilestoneError');
        var msTitleInput = document.getElementById('pmMsTitleInput');

        if (openMsBtn && createMsModal) {
            openMsBtn.addEventListener('click', function () {
                showBoxError(createMsError, '');
                if (createMsForm) createMsForm.reset();
                createMsModal.hidden = false;
                if (msTitleInput) msTitleInput.focus();
            });
        }

        if (createMsForm) {
            createMsForm.addEventListener('submit', function (e) {
                e.preventDefault();
                showBoxError(createMsError, '');
                var submitBtn = createMsForm.querySelector('button[type="submit"]');
                var fd = new FormData(createMsForm);
                var title = String(fd.get('title') || '').trim();
                var startDate = String(fd.get('start_date') || '').trim() || null;
                var dueDate = String(fd.get('due_date') || '').trim() || null;

                if (title.length < 2) {
                    showBoxError(createMsError, 'Milestone title must be at least 2 characters.');
                    return;
                }
                if (startDate && dueDate && dueDate < startDate) {
                    showBoxError(createMsError, 'Due date must be on or after the start date.');
                    return;
                }

                setBusy(submitBtn, true, 'Creating...');
                apiFetch('/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/milestones', 'POST', {
                    title: title,
                    description: String(fd.get('description') || '').trim(),
                    start_date: startDate,
                    due_date: dueDate
                }).then(function () {
                    window.location.reload();
                }).catch(function (err) {
                    showBoxError(createMsError, err.message);
                    setBusy(submitBtn, false);
                });
            });
        }

        document.querySelectorAll('[data-pm-achieve-milestone]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var mid = btn.getAttribute('data-pm-achieve-milestone');
                var ver = btn.getAttribute('data-version');
                if (!mid) return;
                var headers = ver ? { 'If-Match': '"v' + ver + '"' } : {};
                setBusy(btn, true, 'Updating...');
                apiFetch('/api/v1/pm/milestones/' + encodeURIComponent(mid), 'PATCH', { status: 'achieved' }, headers)
                    .then(function () { window.location.reload(); })
                    .catch(function (err) {
                        showBanner(err.message, true);
                        setBusy(btn, false);
                    });
            });
        });

        document.querySelectorAll('[data-pm-delete-milestone]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var mid = btn.getAttribute('data-pm-delete-milestone');
                var mtitle = btn.getAttribute('data-milestone-title') || 'this milestone';
                if (!mid || !window.confirm('Delete milestone "' + mtitle + '"?')) return;
                setBusy(btn, true, 'Deleting...');
                apiFetch('/api/v1/pm/milestones/' + encodeURIComponent(mid), 'DELETE')
                    .then(function () { window.location.reload(); })
                    .catch(function (err) {
                        showBanner(err.message, true);
                        setBusy(btn, false);
                    });
            });
        });
    }
})();
