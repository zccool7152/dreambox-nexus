(function () {
    'use strict';

    var root = document.getElementById('pmIssuesRoot');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';
    var form = document.getElementById('pmIssueReportForm');
    var submitBtn = document.getElementById('pmIssueSubmitBtn');
    var refreshBtn = document.getElementById('pmIssuesRefreshBtn');
    var listEl = document.getElementById('pmIssuesList');
    var countEl = document.getElementById('pmIssuesCount');
    var banner = document.getElementById('pmIssuesBanner');

    var STAGE_ORDER = { vetting: 0, queued: 1, in_progress: 2, review: 3, resolved: 4 };
    var STAGE_LABELS = ['Vetting', 'Queued', 'In Progress', 'In Review', 'Resolved'];

    function showBanner(msg, tone) {
        if (!banner) return;
        banner.textContent = String(msg || '');
        banner.className = 'pm-alert ' + (tone === 'error' ? 'pm-alert-error' : 'pm-alert-success');
        banner.hidden = false;
    }

    function el(tag, cls, text) {
        var n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text !== undefined && text !== null) n.textContent = String(text);
        return n;
    }

    function buildIssueCard(iss) {
        var stage = String(iss.public_stage || 'vetting');
        var stepIdx = Object.prototype.hasOwnProperty.call(STAGE_ORDER, stage) ? STAGE_ORDER[stage] : 0;
        var card = el('article', 'pm-issue-tracker-card');

        var top = el('div', 'pm-issue-tracker-top');
        var left = el('div');
        var metaRow = el('div', 'nx-score-label-row');
        metaRow.appendChild(el('span', 'pm-key-badge', iss.task_key || ''));
        metaRow.appendChild(el('span', 'small text-muted', iss.project_name || 'Project'));
        left.appendChild(metaRow);
        left.appendChild(el('h3', 'pm-task-title mt-1 mb-0', iss.title || ''));
        top.appendChild(left);

        top.appendChild(el('span', 'pm-issue-stage-pill pm-issue-stage--' + stage.replace(/[^a-z_]/g, ''), iss.public_status || 'In Vetting'));
        card.appendChild(top);

        if (stage !== 'declined') {
            var steps = el('div', 'pm-issue-steps');
            steps.setAttribute('aria-label', 'Progress stages');
            for (var i = 0; i < STAGE_LABELS.length; i++) {
                var cls = 'pm-issue-step';
                if (i < stepIdx) cls += ' is-done';
                else if (i === stepIdx) cls += ' is-current';
                var step = el('div', cls);
                step.appendChild(el('span', 'pm-issue-step-bar'));
                step.appendChild(el('span', '', STAGE_LABELS[i]));
                steps.appendChild(step);
            }
            card.appendChild(steps);
        }

        var foot = el('div', 'pm-task-foot');
        foot.appendChild(el('span', '', 'Type: ' + String(iss.item_type || 'bug').toUpperCase() + ' \u2022 Urgency: ' + String(iss.priority || 'medium').toUpperCase()));
        foot.appendChild(el('span', '', 'Updated: ' + String(iss.updated_at || '')));
        card.appendChild(foot);
        return card;
    }

    function renderList(issues) {
        if (!listEl) return;
        while (listEl.firstChild) {
            listEl.removeChild(listEl.firstChild);
        }
        if (countEl) {
            countEl.textContent = String(issues.length) + ' tracked';
        }
        if (!issues.length) {
            listEl.appendChild(el('div', 'pm-column-empty', "You haven't reported any issues yet. Submit one on the left to track its status here."));
            return;
        }
        for (var i = 0; i < issues.length; i++) {
            listEl.appendChild(buildIssueCard(issues[i]));
        }
    }

    function apiCall(path, opts) {
        opts = opts || {};
        var headers = Object.assign({
            'Accept': 'application/json',
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrf
        }, opts.headers || {});
        return fetch(appBase + '/api/v1/pm' + path, Object.assign({}, opts, {
            credentials: 'same-origin',
            headers: headers
        })).then(function (r) {
            return r.json().catch(function () { return {}; }).then(function (body) {
                if (!r.ok) {
                    throw new Error((body && body.message) || ('Request failed (' + r.status + ')'));
                }
                return body;
            });
        });
    }

    if (form) {
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            var payload = {
                project_id: (document.getElementById('pmIssueProject') || {}).value || '',
                title: ((document.getElementById('pmIssueTitle') || {}).value || '').trim(),
                item_type: (document.getElementById('pmIssueType') || {}).value || 'bug',
                priority: (document.getElementById('pmIssuePriority') || {}).value || 'medium',
                description: ((document.getElementById('pmIssueDesc') || {}).value || '').trim()
            };
            if (submitBtn) submitBtn.disabled = true;
            apiCall('/issues', {
                method: 'POST',
                body: JSON.stringify(payload)
            }).then(function (res) {
                var fileInput = document.getElementById('pmIssueAttachment');
                var createdId = res && res.data && res.data.issue ? res.data.issue.id : '';
                if (fileInput && fileInput.files && fileInput.files.length > 0 && createdId) {
                    var fd = new FormData();
                    fd.append('file', fileInput.files[0]);
                    return fetch(appBase + '/api/v1/pm/tasks/' + encodeURIComponent(createdId) + '/attachments', {
                        method: 'POST',
                        credentials: 'same-origin',
                        headers: { 'Accept': 'application/json', 'X-CSRF-Token': csrf },
                        body: fd
                    }).then(function () { return res; }).catch(function () { return res; });
                }
                return res;
            }).then(function (res) {
                if (submitBtn) submitBtn.disabled = false;
                form.reset();
                showBanner((res && res.message) || 'Issue submitted to Vetting Queue.', 'success');
                return apiCall('/issues/mine', { method: 'GET' });
            }).then(function (listRes) {
                if (listRes && listRes.data && Array.isArray(listRes.data.issues)) {
                    renderList(listRes.data.issues);
                }
            }).catch(function (err) {
                if (submitBtn) submitBtn.disabled = false;
                showBanner(err.message || 'Unable to submit issue.', 'error');
            });
        });
    }

    if (refreshBtn) {
        refreshBtn.addEventListener('click', function () {
            refreshBtn.disabled = true;
            apiCall('/issues/mine', { method: 'GET' }).then(function (res) {
                refreshBtn.disabled = false;
                if (res && res.data && Array.isArray(res.data.issues)) {
                    renderList(res.data.issues);
                }
                showBanner('Status refreshed.', 'success');
            }).catch(function (err) {
                refreshBtn.disabled = false;
                showBanner(err.message || 'Refresh failed.', 'error');
            });
        });
    }
})();
