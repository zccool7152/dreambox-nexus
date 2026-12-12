/* Dreambox Nexus PM — Pillar 1: Live AI Agent Mission Control & 1-Click Agent Brief */
(function () {
    'use strict';

    var root = document.getElementById('pmMissionRoot');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrfToken = root.getAttribute('data-csrf') || '';
    var projectId = root.getAttribute('data-project-id') || '';
    var apiBase = appBase + '/api/v1/pm/projects/' + encodeURIComponent(projectId);

    var banner = document.getElementById('pmMissionBanner');
    var refreshBtn = document.getElementById('pmMissionRefreshBtn');
    var leasesTbody = document.getElementById('mcLeasesTbody');
    var approvalsList = document.getElementById('mcApprovalsList');
    var briefSelect = document.getElementById('mcBriefTaskSelect');
    var loadBriefBtn = document.getElementById('mcLoadBriefBtn');
    var copyBriefBtn = document.getElementById('mcCopyBriefBtn');
    var briefPreview = document.getElementById('mcBriefPreview');

    var statLeases = document.getElementById('mcStatLeases');
    var statAgents = document.getElementById('mcStatAgents');
    var statApprovals = document.getElementById('mcStatApprovals');
    var statBurn = document.getElementById('mcStatBurn');
    var statTokens = document.getElementById('mcStatTokens');
    var leaseHeadingCount = document.getElementById('mcLeaseHeadingCount');
    var approvalHeadingCount = document.getElementById('mcApprovalHeadingCount');

    var briefCache = Object.create(null);

    function showBanner(msg, type) {
        if (!banner) return;
        banner.textContent = msg;
        banner.className = 'pm-alert ' + (type === 'error' ? 'pm-alert-error' : 'pm-alert-success');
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

    function apiFetch(path, options) {
        var opts = Object.assign({ credentials: 'same-origin' }, options || {});
        var headers = Object.assign({ 'Accept': 'application/json' }, opts.headers || {});
        if (opts.method && opts.method !== 'GET') {
            headers['Content-Type'] = 'application/json';
            if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
        }
        opts.headers = headers;

        return fetch(apiBase + path, opts).then(function (res) {
            return res.json().catch(function () { return {}; }).then(function (json) {
                if (!res.ok) {
                    var msg = (json && json.message) ? json.message : ('Request failed (' + res.status + ')');
                    throw new Error(msg);
                }
                return json;
            });
        });
    }

    function copyText(text) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            return navigator.clipboard.writeText(text).catch(function () {
                return fallbackCopy(text);
            });
        }
        return fallbackCopy(text);
    }

    function fallbackCopy(text) {
        return new Promise(function (resolve, reject) {
            var ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.className = 'pm-sr-only';
            document.body.appendChild(ta);
            ta.select();
            try {
                var ok = document.execCommand('copy');
                document.body.removeChild(ta);
                if (ok) resolve();
                else reject(new Error('Clipboard copy failed. Please copy from the preview box.'));
            } catch (err) {
                document.body.removeChild(ta);
                reject(err);
            }
        });
    }

    function formatCountdown(seconds) {
        if (seconds <= 0) return 'Expired';
        var h = Math.floor(seconds / 3600);
        var m = Math.floor((seconds % 3600) / 60);
        var s = seconds % 60;
        var sPad = s < 10 ? ('0' + s) : String(s);
        if (h > 0) {
            var mPad = m < 10 ? ('0' + m) : String(m);
            return h + 'h ' + mPad + 'm ' + sPad + 's';
        }
        return m + 'm ' + sPad + 's';
    }

    function tickLeaseCountdowns() {
        var now = Math.floor(Date.now() / 1000);
        var nodes = root.querySelectorAll('[data-mc-countdown]');
        for (var i = 0; i < nodes.length; i++) {
            var el = nodes[i];
            var exp = parseInt(el.getAttribute('data-expires-at') || '0', 10);
            var rem = Math.max(0, exp - now);
            el.textContent = formatCountdown(rem);
            if (rem <= 0) {
                el.classList.remove('pm-badge--open');
                el.classList.add('pm-badge--missed');
            }
        }
    }

    function updateLeaseCount() {
        if (!leasesTbody) return;
        var rows = leasesTbody.querySelectorAll('[data-mc-lease-row]');
        var count = rows.length;
        if (statLeases) statLeases.textContent = String(count);
        if (leaseHeadingCount) leaseHeadingCount.textContent = String(count);
        if (count === 0 && !document.getElementById('mcLeasesEmptyRow')) {
            var tr = document.createElement('tr');
            tr.id = 'mcLeasesEmptyRow';
            var td = document.createElement('td');
            td.setAttribute('colspan', '6');
            td.className = 'small text-muted';
            td.textContent = 'No active AI agent leases in this workspace right now.';
            tr.appendChild(td);
            leasesTbody.appendChild(tr);
        }
    }

    function updateApprovalCount() {
        if (!approvalsList) return;
        var cards = approvalsList.querySelectorAll('[data-mc-approval-card]');
        var count = cards.length;
        if (statApprovals) statApprovals.textContent = String(count);
        if (approvalHeadingCount) approvalHeadingCount.textContent = String(count);
        if (count === 0 && !document.getElementById('mcApprovalsEmpty')) {
            var emptyDiv = document.createElement('div');
            emptyDiv.id = 'mcApprovalsEmpty';
            emptyDiv.className = 'pm-empty';
            emptyDiv.textContent = 'No pending HITL approvals in this workspace.';
            approvalsList.appendChild(emptyDiv);
        }
    }

    function handleRevokeLease(btn) {
        var taskId = btn.getAttribute('data-mc-revoke-lease') || '';
        var taskKey = btn.getAttribute('data-mc-task-key') || taskId;
        if (!taskId) return;

        setBusy(btn, true, 'Revoking...');
        apiFetch('/mission-control/leases/' + encodeURIComponent(taskId) + '/revoke', {
            method: 'POST',
            body: JSON.stringify({ reason: 'Revoked via Mission Control' })
        }).then(function () {
            var row = leasesTbody ? leasesTbody.querySelector('[data-mc-lease-row="' + taskId + '"]') : null;
            if (row && row.parentNode) row.parentNode.removeChild(row);
            updateLeaseCount();
            showBanner('Revoked active agent lease on ' + taskKey + '.', 'success');
        }).catch(function (err) {
            setBusy(btn, false);
            showBanner(err.message || 'Failed to revoke agent lease.', 'error');
        });
    }

    function handleDecideApproval(btn) {
        var approvalId = btn.getAttribute('data-mc-decide-approval') || '';
        var decision = btn.getAttribute('data-mc-decision') || '';
        if (!approvalId || (decision !== 'approve' && decision !== 'reject')) return;

        var reasonInput = root.querySelector('[data-mc-approval-reason="' + approvalId + '"]');
        var reason = reasonInput ? String(reasonInput.value || '').trim() : '';

        if (decision === 'reject' && !reason) {
            showBanner('A rejection reason is required before rejecting a HITL approval.', 'error');
            if (reasonInput) reasonInput.focus();
            return;
        }

        setBusy(btn, true, decision === 'approve' ? 'Approving...' : 'Rejecting...');
        apiFetch('/mission-control/approvals/' + encodeURIComponent(approvalId) + '/decide', {
            method: 'POST',
            body: JSON.stringify({ decision: decision, reason: reason })
        }).then(function () {
            var card = approvalsList ? approvalsList.querySelector('[data-mc-approval-card="' + approvalId + '"]') : null;
            if (card && card.parentNode) card.parentNode.removeChild(card);
            updateApprovalCount();
            showBanner('HITL approval ' + (decision === 'approve' ? 'approved' : 'rejected') + '.', 'success');
        }).catch(function (err) {
            setBusy(btn, false);
            showBanner(err.message || 'Failed to record HITL decision.', 'error');
        });
    }

    function fetchTaskBrief(taskId) {
        if (briefCache[taskId]) {
            return Promise.resolve(briefCache[taskId]);
        }
        return apiFetch('/tasks/' + encodeURIComponent(taskId) + '/agent-brief', {
            method: 'GET'
        }).then(function (json) {
            var data = (json && json.data) ? json.data : {};
            briefCache[taskId] = data;
            return data;
        });
    }

    function showAndCopyBrief(taskId, shouldCopy, triggerBtn) {
        if (!taskId) {
            showBanner('Select a work item first to generate an MCP agent brief.', 'error');
            return;
        }
        setBusy(triggerBtn, true, shouldCopy ? 'Copying...' : 'Loading...');
        fetchTaskBrief(taskId).then(function (data) {
            var markdown = String(data.prompt_markdown || '');
            if (briefPreview) {
                briefPreview.textContent = markdown;
                briefPreview.hidden = false;
            }
            if (shouldCopy) {
                return copyText(markdown).then(function () {
                    showBanner('Structured MCP agent brief copied to clipboard.', 'success');
                });
            }
            showBanner('Structured MCP agent brief loaded.', 'success');
        }).catch(function (err) {
            showBanner(err.message || 'Failed to generate agent brief.', 'error');
        }).finally(function () {
            setBusy(triggerBtn, false);
        });
    }

    function refreshTelemetry() {
        setBusy(refreshBtn, true, 'Refreshing...');
        apiFetch('/mission-control', { method: 'GET' }).then(function (json) {
            var data = (json && json.data) ? json.data : {};
            var leases = Array.isArray(data.active_leases) ? data.active_leases : [];
            var agents = Array.isArray(data.agents) ? data.agents : [];
            var approvals = Array.isArray(data.pending_approvals) ? data.pending_approvals : [];
            var totals = (data.burn && data.burn.totals) ? data.burn.totals : {};

            if (statLeases) statLeases.textContent = String(leases.length);
            if (leaseHeadingCount) leaseHeadingCount.textContent = String(leases.length);
            if (statAgents) statAgents.textContent = String(agents.length);
            if (statApprovals) statApprovals.textContent = String(approvals.length);
            if (approvalHeadingCount) approvalHeadingCount.textContent = String(approvals.length);
            if (statBurn) {
                var usd = Number(totals.total_cost_usd || 0);
                statBurn.textContent = '$' + usd.toFixed(4);
            }
            if (statTokens) {
                var toks = Number(totals.total_tokens || 0);
                var calls = Number(totals.agent_calls || 0);
                statTokens.textContent = toks.toLocaleString() + ' tokens (' + calls + ' calls)';
            }
            briefCache = Object.create(null);
            showBanner('Mission Control telemetry refreshed.', 'success');
        }).catch(function (err) {
            showBanner(err.message || 'Failed to refresh telemetry.', 'error');
        }).finally(function () {
            setBusy(refreshBtn, false);
        });
    }

    root.addEventListener('click', function (ev) {
        var target = ev.target;
        if (!target || typeof target.closest !== 'function') return;

        var revokeBtn = target.closest('[data-mc-revoke-lease]');
        if (revokeBtn) {
            handleRevokeLease(revokeBtn);
            return;
        }

        var decideBtn = target.closest('[data-mc-decide-approval]');
        if (decideBtn) {
            handleDecideApproval(decideBtn);
            return;
        }

        var rowBriefBtn = target.closest('[data-mc-copy-task-brief]');
        if (rowBriefBtn) {
            var tid = rowBriefBtn.getAttribute('data-mc-copy-task-brief') || '';
            showAndCopyBrief(tid, true, rowBriefBtn);
        }
    });

    if (loadBriefBtn) {
        loadBriefBtn.addEventListener('click', function () {
            var tid = briefSelect ? String(briefSelect.value || '') : '';
            showAndCopyBrief(tid, false, loadBriefBtn);
        });
    }

    if (copyBriefBtn) {
        copyBriefBtn.addEventListener('click', function () {
            var tid = briefSelect ? String(briefSelect.value || '') : '';
            showAndCopyBrief(tid, true, copyBriefBtn);
        });
    }

    if (refreshBtn) {
        refreshBtn.addEventListener('click', refreshTelemetry);
    }

    tickLeaseCountdowns();
    window.setInterval(tickLeaseCountdowns, 1000);
})();
