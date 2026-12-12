/**
 * Dreambox Nexus PM (Sprint 8): Executive Dashboard, Templates & Portability Client
 * Zero DOM HTML injection or dynamic evaluation; strict CSRF headers.
 */
(function () {
    'use strict';

    var root = document.getElementById('pmDashboardRoot');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';
    var currentFilterProjectId = root.getAttribute('data-filter-project-id') || '';
    var banner = document.getElementById('pmDashBanner');

    function showBanner(msg, isError) {
        if (!banner) return;
        banner.textContent = msg;
        banner.className = 'pm-alert ' + (isError ? 'pm-alert-error' : 'pm-alert-success');
        banner.hidden = false;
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

    function apiFetch(path, opts) {
        var o = Object.assign({ credentials: 'same-origin' }, opts || {});
        var headers = Object.assign({
            'Accept': 'application/json',
            'X-CSRF-Token': csrf
        }, o.headers || {});
        if (o.body && typeof o.body === 'object') {
            headers['Content-Type'] = 'application/json';
            o.body = JSON.stringify(o.body);
        }
        o.headers = headers;
        return fetch(appBase + path, o).then(function (res) {
            return res.json().catch(function () { return {}; }).then(function (json) {
                if (!res.ok) {
                    throw new Error((json && json.message) ? json.message : ('Request failed (' + res.status + ')'));
                }
                return json;
            });
        });
    }

    // ── Project Filter Dropdown ──────────────────────────────────────────────
    var projectFilter = document.getElementById('pmDashProjectFilter');
    if (projectFilter) {
        projectFilter.addEventListener('change', function () {
            var pid = projectFilter.value || '';
            var target = appBase + '/projects/dashboard' + (pid ? ('?project_id=' + encodeURIComponent(pid)) : '');
            window.location.href = target;
        });
    }

    // ── Instantiate Template ─────────────────────────────────────────────────
    var tplKeyInput = document.getElementById('pmTplKey');
    if (tplKeyInput) {
        tplKeyInput.addEventListener('input', function () {
            tplKeyInput.value = tplKeyInput.value.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 10);
        });
    }

    var tplForm = document.getElementById('pmTemplateForm');
    if (tplForm) {
        tplForm.addEventListener('submit', function (e) {
            e.preventDefault();
            var submitBtn = tplForm.querySelector('button[type="submit"]');
            var tplId = (document.getElementById('pmTplSelect') || {}).value || '';
            var key = ((document.getElementById('pmTplKey') || {}).value || '').trim().toUpperCase();
            var name = ((document.getElementById('pmTplName') || {}).value || '').trim();
            if (!tplId || !key || !name) {
                showBanner('Please select a template and enter both a project key and workspace name.', true);
                return;
            }
            if (!/^[A-Z][A-Z0-9]{1,9}$/.test(key)) {
                showBanner('Project key must be 2-10 uppercase alphanumeric characters starting with a letter.', true);
                return;
            }

            setBusy(submitBtn, true, 'Creating...');
            apiFetch('/api/v1/pm/templates/' + encodeURIComponent(tplId) + '/instantiate', {
                method: 'POST',
                body: { project_key: key, name: name }
            }).then(function (res) {
                var p = res && res.data ? res.data.project : null;
                if (p && p.id) {
                    window.location.href = appBase + '/projects/' + encodeURIComponent(p.id) + '/board';
                } else {
                    window.location.reload();
                }
            }).catch(function (err) {
                showBanner(err.message, true);
                setBusy(submitBtn, false);
            });
        });
    }

    // ── Export & Delete Saved View ───────────────────────────────────────────
    root.addEventListener('click', function (e) {
        var expBtn = e.target.closest('button[data-export-fmt]');
        if (expBtn) {
            var fmt = expBtn.getAttribute('data-export-fmt');
            var pid = (document.getElementById('pmPortProject') || {}).value || '';
            if (pid && fmt) {
                showBanner('Starting ' + fmt.toUpperCase() + ' export download...', false);
                window.location.href = appBase + '/api/v1/pm/projects/' + encodeURIComponent(pid) + '/export?format=' + encodeURIComponent(fmt);
            }
            return;
        }

        var delViewBtn = e.target.closest('button[data-del-view]');
        if (delViewBtn) {
            var vid = delViewBtn.getAttribute('data-del-view');
            var row = delViewBtn.closest('.pm-auto-item');
            var vname = row ? (row.getAttribute('data-view-name') || 'this saved view') : 'this saved view';
            if (!vid || !window.confirm('Delete saved view "' + vname + '"?')) return;
            setBusy(delViewBtn, true, 'Deleting...');
            apiFetch('/api/v1/pm/saved-views/' + encodeURIComponent(vid), { method: 'DELETE' })
                .then(function () {
                    var listEl = document.getElementById('pmSavedViewsList');
                    if (row && row.parentNode) row.parentNode.removeChild(row);
                    if (listEl && listEl.querySelectorAll('.pm-auto-item').length === 0) {
                        var empty = document.createElement('div');
                        empty.className = 'pm-empty';
                        empty.textContent = 'No saved views yet. Choose a workspace filter above and save your current view.';
                        listEl.appendChild(empty);
                    }
                    showBanner('Saved view deleted.', false);
                }).catch(function (err) {
                    showBanner(err.message, true);
                    setBusy(delViewBtn, false);
                });
        }
    });

    // ── Import JSON (File upload or paste + Sample loader) ───────────────────
    var importFileEl = document.getElementById('pmImportFile');
    var importJsonEl = document.getElementById('pmImportJson');
    var importSampleBtn = document.getElementById('pmImportSampleBtn');

    if (importFileEl && importJsonEl) {
        importFileEl.addEventListener('change', function () {
            var file = importFileEl.files && importFileEl.files[0];
            if (!file) return;
            var reader = new FileReader();
            reader.onload = function () {
                importJsonEl.value = String(reader.result || '');
                showBanner('Loaded "' + file.name + '". Review and click "Import JSON Tasks".', false);
            };
            reader.onerror = function () {
                showBanner('Could not read selected file.', true);
            };
            reader.readAsText(file);
        });
    }

    if (importSampleBtn && importJsonEl) {
        importSampleBtn.addEventListener('click', function () {
            importJsonEl.value = JSON.stringify({
                tasks: [
                    { title: 'Review API security checklist', priority: 'high', item_type: 'task', story_points: 3 },
                    { title: 'Verify webhook signature rotation', priority: 'medium', item_type: 'story', story_points: 5 }
                ]
            }, null, 2);
            importJsonEl.focus();
        });
    }

    var importBtn = document.getElementById('pmImportBtn');
    if (importBtn) {
        importBtn.addEventListener('click', function () {
            var pid = (document.getElementById('pmPortProject') || {}).value || '';
            var raw = (importJsonEl ? importJsonEl.value : '').trim();
            if (!pid || !raw) {
                showBanner('Select a project and paste or upload a valid JSON import payload.', true);
                return;
            }
            var parsed;
            try {
                parsed = JSON.parse(raw);
            } catch (ex) {
                showBanner('Invalid JSON syntax: ' + ex.message, true);
                return;
            }
            if (!parsed || typeof parsed !== 'object') {
                showBanner('Import payload must be a JSON object with a "tasks" array.', true);
                return;
            }
            if (Array.isArray(parsed)) {
                parsed = { tasks: parsed };
            }

            setBusy(importBtn, true, 'Importing...');
            apiFetch('/api/v1/pm/projects/' + encodeURIComponent(pid) + '/import', {
                method: 'POST',
                body: parsed
            }).then(function (res) {
                var count = res && res.data ? res.data.imported_count : 0;
                if (importJsonEl) importJsonEl.value = '';
                if (importFileEl) importFileEl.value = '';
                showBanner('Imported ' + count + ' work item(s) successfully.', false);
            }).catch(function (err) {
                showBanner(err.message, true);
            }).finally(function () {
                setBusy(importBtn, false);
            });
        });
    }

    // ── Save Current View ────────────────────────────────────────────────────
    var svForm = document.getElementById('pmSavedViewForm');
    if (svForm) {
        svForm.addEventListener('submit', function (e) {
            e.preventDefault();
            var submitBtn = svForm.querySelector('button[type="submit"]');
            var name = ((document.getElementById('pmViewName') || {}).value || '').trim();
            if (!name) return;

            var filters = {};
            if (currentFilterProjectId) {
                filters.project_id = currentFilterProjectId;
            }

            setBusy(submitBtn, true, 'Saving...');
            apiFetch('/api/v1/pm/saved-views', {
                method: 'POST',
                body: {
                    name: name,
                    project_id: currentFilterProjectId || null,
                    filters: filters
                }
            }).then(function () {
                window.location.reload();
            }).catch(function (err) {
                showBanner(err.message, true);
                setBusy(submitBtn, false);
            });
        });
    }
})();
