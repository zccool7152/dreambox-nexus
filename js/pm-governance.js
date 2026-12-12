/**
 * Dreambox Nexus PM (Sprint 7): HITL Approvals & Time Ledger Client
 * Zero DOM injection or dynamic evaluation; strict CSRF headers.
 */
(function () {
    'use strict';

    var root = document.getElementById('pmGovRoot');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';
    var banner = document.getElementById('pmGovBanner');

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

    function apiPost(path, payload) {
        return fetch(appBase + path, {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrf
            },
            body: JSON.stringify(payload || {})
        }).then(function (res) {
            return res.json().catch(function () { return {}; }).then(function (json) {
                if (!res.ok) {
                    throw new Error((json && json.message) ? json.message : ('Request failed (' + res.status + ')'));
                }
                return json;
            });
        });
    }

    // Status filter tabs for HITL Approval Queue
    var filterBtns = root.querySelectorAll('button[data-apr-filter]');
    var filterEmpty = document.getElementById('pmApprovalFilterEmpty');
    if (filterBtns.length > 0) {
        filterBtns.forEach(function (fBtn) {
            fBtn.addEventListener('click', function () {
                var target = fBtn.getAttribute('data-apr-filter') || 'all';
                filterBtns.forEach(function (b) {
                    b.classList.toggle('is-active', b === fBtn);
                });
                var cards = root.querySelectorAll('.pm-approval-card');
                var visibleCount = 0;
                cards.forEach(function (card) {
                    var st = card.getAttribute('data-approval-status') || '';
                    var show = (target === 'all' || st === target);
                    card.hidden = !show;
                    if (show) visibleCount++;
                });
                if (filterEmpty) filterEmpty.hidden = visibleCount > 0;
            });
        });
    }

    var aprList = document.getElementById('pmApprovalList');
    if (aprList) {
        aprList.addEventListener('click', function (e) {
            var btn = e.target.closest('button[data-apr-action]');
            if (!btn) return;
            var action = btn.getAttribute('data-apr-action');
            var aprId = btn.getAttribute('data-apr-id');
            if (!aprId || (action !== 'approve' && action !== 'reject')) return;

            var card = btn.closest('.pm-approval-card');
            var reasonInput = card ? card.querySelector('.pm-approval-reason') : null;
            var reason = reasonInput ? reasonInput.value.trim() : '';

            if (action === 'reject' && !reason) {
                showBanner('Please enter a rejection reason before rejecting.', true);
                if (reasonInput) reasonInput.focus();
                return;
            }

            var siblingBtns = card ? card.querySelectorAll('button[data-apr-action]') : [];
            siblingBtns.forEach(function (b) { b.disabled = true; });
            setBusy(btn, true, action === 'approve' ? 'Approving...' : 'Rejecting...');

            apiPost('/api/v1/pm/approvals/' + encodeURIComponent(aprId) + '/' + action, { reason: reason })
                .then(function () {
                    window.location.reload();
                })
                .catch(function (err) {
                    showBanner(err.message, true);
                    setBusy(btn, false);
                    siblingBtns.forEach(function (b) { b.disabled = false; });
                });
        });
    }

    // Vetting Queue Approve / Decline actions
    var vetList = document.getElementById('pmVettingTriageList');
    if (vetList) {
        vetList.addEventListener('click', function (e) {
            var btn = e.target.closest('button[data-vet-action]');
            if (!btn) return;
            var decision = btn.getAttribute('data-vet-action');
            var taskId = btn.getAttribute('data-vet-id');
            if (!decision || !taskId) return;

            var note = '';
            if (decision === 'decline') {
                var r = window.prompt('Optional reason for declining this issue:', '');
                if (r === null) return;
                note = r.trim();
            }

            setBusy(btn, true, decision === 'approve' ? 'Approving...' : 'Declining...');
            apiPost('/api/v1/pm/tasks/' + encodeURIComponent(taskId) + '/vet', {
                decision: decision,
                note: note
            }).then(function () {
                window.location.reload();
            }).catch(function (err) {
                showBanner(err.message, true);
                setBusy(btn, false);
            });
        });
    }

    var timeForm = document.getElementById('pmTimeForm');
    if (timeForm) {
        timeForm.addEventListener('submit', function (e) {
            e.preventDefault();
            var submitBtn = timeForm.querySelector('button[type="submit"]');
            var taskEl = document.getElementById('pmTimeTask');
            var minEl = document.getElementById('pmTimeMinutes');
            var noteEl = document.getElementById('pmTimeNote');
            var taskId = taskEl ? taskEl.value : '';
            var minutes = parseInt(minEl ? minEl.value : '0', 10);

            if (!taskId) {
                showBanner('Please select a work item before logging time.', true);
                return;
            }
            if (!minutes || minutes < 1 || minutes > 14400) {
                showBanner('Minutes must be between 1 and 14,400.', true);
                if (minEl) minEl.focus();
                return;
            }

            setBusy(submitBtn, true, 'Logging...');
            apiPost('/api/v1/pm/tasks/' + encodeURIComponent(taskId) + '/time-entries', {
                minutes: minutes,
                note: noteEl ? noteEl.value.trim() : ''
            }).then(function () {
                window.location.reload();
            }).catch(function (err) {
                showBanner(err.message, true);
                setBusy(submitBtn, false);
            });
        });
    }
})();
