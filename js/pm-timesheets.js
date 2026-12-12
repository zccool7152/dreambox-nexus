/* Dreambox Nexus PM — Weekly Timesheet Grid Inline Editor (Set/Correct/Clear + Billable Toggle) */
(function () {
    'use strict';

    var root = document.getElementById('pmTimesheetRoot');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';
    var projectId = root.getAttribute('data-project-id') || '';
    var statusEl = document.getElementById('pmTimesheetStatus');
    var billableToggle = document.getElementById('pmTsBillableToggle');

    document.querySelectorAll('.pm-ts-input').forEach(function (input) {
        input.addEventListener('change', function () {
            var taskId = input.getAttribute('data-ts-task-id') || '';
            var dateIso = input.getAttribute('data-ts-date') || '';
            var existing = parseFloat(input.getAttribute('data-ts-existing') || '0') || 0;
            var rawVal = String(input.value || '').trim();
            var nextVal = rawVal === '' ? 0 : parseFloat(rawVal);

            if (isNaN(nextVal) || nextVal < 0 || nextVal > 24) {
                if (statusEl) statusEl.textContent = 'Enter hours between 0 and 24.';
                input.value = existing > 0 ? existing.toFixed(2) : '';
                return;
            }

            nextVal = Math.round(nextVal * 100) / 100;
            if (Math.abs(nextVal - existing) < 0.001) {
                return;
            }

            var isBillable = billableToggle ? Boolean(billableToggle.checked) : true;
            input.disabled = true;
            if (statusEl) {
                statusEl.textContent = nextVal === 0
                    ? ('Clearing hours on ' + dateIso + '...')
                    : ('Saving ' + nextVal.toFixed(2) + 'h on ' + dateIso + '...');
            }

            fetch(appBase + '/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/timesheets/log', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Accept': 'application/json',
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrf
                },
                body: JSON.stringify({
                    task_id: taskId,
                    mode: 'set',
                    hours: nextVal,
                    logged_date: dateIso,
                    billable: isBillable,
                    note: 'Weekly timesheet grid (' + dateIso + ')'
                })
            }).then(function (r) {
                return r.json().then(function (j) {
                    if (!r.ok) throw new Error((j && j.message) ? j.message : 'Failed to save hours');
                    return j;
                });
            }).then(function () {
                input.setAttribute('data-ts-existing', nextVal.toFixed(2));
                if (statusEl) {
                    statusEl.textContent = nextVal === 0
                        ? ('Cleared hours on ' + dateIso)
                        : ('Saved ' + nextVal.toFixed(2) + 'h on ' + dateIso);
                }
                window.location.reload();
            }).catch(function (err) {
                if (statusEl) statusEl.textContent = 'Error: ' + err.message;
                input.value = existing > 0 ? existing.toFixed(2) : '';
                input.disabled = false;
            });
        });
    });
})();
