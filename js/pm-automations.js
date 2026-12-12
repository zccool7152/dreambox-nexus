/**
 * Dreambox Nexus PM (Sprint 6): Automations, Outbound Webhooks & MCP Config Client
 * Zero innerHTML, zero eval, strict CSRF headers.
 */
(function () {
    'use strict';

    var root = document.getElementById('pmAutomationsRoot');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';
    var projectId = root.getAttribute('data-project-id') || '';
    var canManage = root.getAttribute('data-can-manage') === '1';

    var banner = document.getElementById('pmAutoBanner');
    var secretReveal = document.getElementById('pmWebhookSecretReveal');
    var secretCode = document.getElementById('pmWebhookSecretCode');
    var copySecretBtn = document.getElementById('pmCopyWebhookSecretBtn');
    var dismissSecretBtn = document.getElementById('pmDismissWebhookSecretBtn');
    var copyMcpBtn = document.getElementById('pmCopyMcpConfigBtn');
    var mcpCode = document.getElementById('pmMcpConfigCode');
    var deliveriesPanel = document.getElementById('pmDeliveriesPanel');
    var deliveriesHeading = document.getElementById('pmDeliveriesHeading');
    var deliveriesList = document.getElementById('pmDeliveriesList');
    var closeDeliveriesBtn = document.getElementById('pmCloseDeliveriesBtn');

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
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            try {
                var ok = document.execCommand('copy');
                document.body.removeChild(ta);
                if (ok) resolve();
                else reject(new Error('Clipboard copy failed. Please copy manually.'));
            } catch (err) {
                document.body.removeChild(ta);
                reject(err);
            }
        });
    }

    function apiFetch(path, opts) {
        var o = Object.assign({ credentials: 'same-origin' }, opts || {});
        var headers = Object.assign({
            'Accept': 'application/json',
            'X-CSRF-Token': csrf
        }, o.headers || {});
        if (o.body && typeof o.body === 'object' && !(o.body instanceof FormData)) {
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

    function ensureEmptyState(listEl, emptyMsg) {
        if (!listEl) return;
        if (listEl.querySelectorAll('.pm-auto-item').length === 0) {
            var empty = document.createElement('div');
            empty.className = 'pm-empty';
            empty.textContent = emptyMsg;
            listEl.appendChild(empty);
        }
    }

    function appendWebhookCard(wh) {
        var whListEl = document.getElementById('pmWebhookList');
        if (!whListEl || !wh) return;
        var emptyEl = whListEl.querySelector('.pm-empty');
        if (emptyEl && emptyEl.parentNode) emptyEl.parentNode.removeChild(emptyEl);

        var item = document.createElement('div');
        item.className = 'pm-auto-item';
        item.setAttribute('data-webhook-id', String(wh.id || ''));
        item.setAttribute('data-webhook-name', String(wh.name || ''));

        var main = document.createElement('div');
        main.className = 'pm-auto-item-main';

        var nameEl = document.createElement('strong');
        nameEl.textContent = String(wh.name || '');

        var urlEl = document.createElement('code');
        urlEl.className = 'pm-auto-url';
        urlEl.textContent = String(wh.target_url || '');

        var metaEl = document.createElement('div');
        metaEl.className = 'pm-auto-meta';
        var evList = Array.isArray(wh.events) ? wh.events.join(', ') : '*';
        metaEl.textContent = 'Events: ' + evList;

        main.appendChild(nameEl);
        main.appendChild(urlEl);
        main.appendChild(metaEl);

        var actions = document.createElement('div');
        actions.className = 'pm-auto-item-actions';

        var logsBtn = document.createElement('button');
        logsBtn.type = 'button';
        logsBtn.className = 'pm-btn pm-btn-ghost pm-btn-sm';
        logsBtn.setAttribute('data-wh-action', 'deliveries');
        logsBtn.setAttribute('data-wh-id', String(wh.id || ''));
        logsBtn.textContent = 'Logs';
        actions.appendChild(logsBtn);

        if (canManage) {
            var pingBtn = document.createElement('button');
            pingBtn.type = 'button';
            pingBtn.className = 'pm-btn pm-btn-ghost pm-btn-sm';
            pingBtn.setAttribute('data-wh-action', 'ping');
            pingBtn.setAttribute('data-wh-id', String(wh.id || ''));
            pingBtn.textContent = 'Test Ping';
            actions.appendChild(pingBtn);

            var delBtn = document.createElement('button');
            delBtn.type = 'button';
            delBtn.className = 'pm-btn pm-btn-danger pm-btn-sm';
            delBtn.setAttribute('data-wh-action', 'delete');
            delBtn.setAttribute('data-wh-id', String(wh.id || ''));
            delBtn.textContent = 'Delete';
            actions.appendChild(delBtn);
        }

        item.appendChild(main);
        item.appendChild(actions);

        if (whListEl.firstChild) {
            whListEl.insertBefore(item, whListEl.firstChild);
        } else {
            whListEl.appendChild(item);
        }
    }

    if (copyMcpBtn && mcpCode) {
        copyMcpBtn.addEventListener('click', function () {
            copyText(mcpCode.textContent || '').then(function () {
                var orig = copyMcpBtn.textContent;
                copyMcpBtn.textContent = 'Copied!';
                showBanner('MCP JSON configuration copied to clipboard.', false);
                setTimeout(function () { copyMcpBtn.textContent = orig; }, 2000);
            }).catch(function (err) {
                showBanner(err.message || 'Unable to copy MCP JSON.', true);
            });
        });
    }

    if (copySecretBtn && secretCode) {
        copySecretBtn.addEventListener('click', function () {
            var val = (secretCode.textContent || '').trim();
            if (!val) return;
            copyText(val).then(function () {
                var orig = copySecretBtn.textContent;
                copySecretBtn.textContent = 'Copied!';
                showBanner('Webhook signing secret copied to clipboard.', false);
                setTimeout(function () { copySecretBtn.textContent = orig; }, 2000);
            }).catch(function (err) {
                showBanner(err.message || 'Unable to copy signing secret.', true);
            });
        });
    }

    if (dismissSecretBtn && secretReveal) {
        dismissSecretBtn.addEventListener('click', function () {
            if (secretCode) secretCode.textContent = '';
            secretReveal.hidden = true;
        });
    }

    if (closeDeliveriesBtn && deliveriesPanel) {
        closeDeliveriesBtn.addEventListener('click', function () {
            deliveriesPanel.hidden = true;
        });
    }

    // Dynamic placeholder hints for rule action value
    var actionTypeEl = document.getElementById('pmRuleActionType');
    var actionValueEl = document.getElementById('pmRuleActionValue');
    var actionPlaceholders = {
        add_label: 'e.g. triage, security',
        set_priority: 'low, medium, high, or critical',
        set_status: 'e.g. in_progress, review, blocked',
        assign_user: 'Target user ID',
        post_comment: 'Automated comment text to post'
    };
    function syncActionPlaceholder() {
        if (!actionTypeEl || !actionValueEl) return;
        actionValueEl.placeholder = actionPlaceholders[actionTypeEl.value] || 'Action value';
    }
    if (actionTypeEl) {
        actionTypeEl.addEventListener('change', syncActionPlaceholder);
        syncActionPlaceholder();
    }

    // ── Webhook Registration ─────────────────────────────────────────────────
    var whForm = document.getElementById('pmWebhookForm');
    if (whForm) {
        whForm.addEventListener('submit', function (e) {
            e.preventDefault();
            var submitBtn = whForm.querySelector('button[type="submit"]');
            var nameEl = document.getElementById('pmWhName');
            var urlEl = document.getElementById('pmWhUrl');
            var checked = [];
            var boxes = whForm.querySelectorAll('input[type="checkbox"]:checked');
            for (var i = 0; i < boxes.length; i++) {
                checked.push(boxes[i].value);
            }
            if (checked.length === 0) checked = ['*'];

            setBusy(submitBtn, true, 'Registering...');
            apiFetch('/api/v1/pm/webhooks', {
                method: 'POST',
                body: {
                    project_id: projectId,
                    name: nameEl ? nameEl.value.trim() : '',
                    target_url: urlEl ? urlEl.value.trim() : '',
                    events: checked
                }
            }).then(function (res) {
                var sec = res && res.data ? res.data.signing_secret : '';
                if (sec && secretReveal && secretCode) {
                    secretCode.textContent = sec;
                    secretReveal.hidden = false;
                }
                if (res && res.data && res.data.webhook) {
                    appendWebhookCard(res.data.webhook);
                }
                showBanner('Webhook registered. Copy your signing secret before leaving this page.', false);
                if (nameEl) nameEl.value = '';
                if (urlEl) urlEl.value = '';
            }).catch(function (err) {
                showBanner(err.message, true);
            }).finally(function () {
                setBusy(submitBtn, false);
            });
        });
    }

    // ── Webhook Actions (Ping / Deliveries / Delete) ─────────────────────────
    var whList = document.getElementById('pmWebhookList');
    if (whList) {
        whList.addEventListener('click', function (e) {
            var btn = e.target.closest('button[data-wh-action]');
            if (!btn) return;
            var action = btn.getAttribute('data-wh-action');
            var whId = btn.getAttribute('data-wh-id');
            if (!whId) return;
            var row = btn.closest('.pm-auto-item');
            var whName = row ? (row.getAttribute('data-webhook-name') || 'this webhook') : 'this webhook';

            if (action === 'ping') {
                setBusy(btn, true, 'Pinging...');
                apiFetch('/api/v1/pm/webhooks/' + encodeURIComponent(whId) + '/ping', {
                    method: 'POST',
                    body: {}
                }).then(function (res) {
                    var del = res && res.data ? res.data.delivery : {};
                    showBanner('Ping completed with status: ' + (del.status || 'unknown') + (del.http_status ? (' (HTTP ' + del.http_status + ')') : ''), del.status !== 'delivered');
                }).catch(function (err) {
                    showBanner(err.message, true);
                }).finally(function () {
                    setBusy(btn, false);
                });
            } else if (action === 'deliveries') {
                setBusy(btn, true, 'Loading...');
                apiFetch('/api/v1/pm/webhooks/' + encodeURIComponent(whId) + '/deliveries', { method: 'GET' })
                    .then(function (res) {
                        var rows = (res && res.data && Array.isArray(res.data.deliveries)) ? res.data.deliveries : [];
                        if (!deliveriesPanel || !deliveriesList) return;
                        if (deliveriesHeading) {
                            deliveriesHeading.textContent = 'Recent Delivery Logs — ' + whName;
                        }
                        while (deliveriesList.firstChild) {
                            deliveriesList.removeChild(deliveriesList.firstChild);
                        }
                        if (rows.length === 0) {
                            var empty = document.createElement('div');
                            empty.className = 'pm-empty';
                            empty.textContent = 'No delivery attempts recorded yet.';
                            deliveriesList.appendChild(empty);
                        } else {
                            rows.forEach(function (d) {
                                var item = document.createElement('div');
                                item.className = 'pm-auto-item';
                                var left = document.createElement('div');
                                left.className = 'pm-auto-item-main';
                                var title = document.createElement('strong');
                                title.textContent = (d.event_type || 'event') + ' — ' + (d.status || 'unknown');
                                var meta = document.createElement('div');
                                meta.className = 'pm-auto-meta';
                                meta.textContent = 'HTTP ' + (d.http_status != null ? d.http_status : 'N/A') + ' · ' + (d.duration_ms || 0) + 'ms · ' + (d.created_at || '');
                                left.appendChild(title);
                                left.appendChild(meta);
                                item.appendChild(left);
                                deliveriesList.appendChild(item);
                            });
                        }
                        deliveriesPanel.hidden = false;
                    }).catch(function (err) {
                        showBanner(err.message, true);
                    }).finally(function () {
                        setBusy(btn, false);
                    });
            } else if (action === 'delete') {
                if (!window.confirm('Delete outbound webhook "' + whName + '"?')) return;
                setBusy(btn, true, 'Deleting...');
                apiFetch('/api/v1/pm/webhooks/' + encodeURIComponent(whId), { method: 'DELETE' })
                    .then(function () {
                        if (row && row.parentNode) row.parentNode.removeChild(row);
                        ensureEmptyState(whList, 'No outbound webhooks registered for this project yet.');
                        showBanner('Webhook deleted.', false);
                    }).catch(function (err) {
                        showBanner(err.message, true);
                        setBusy(btn, false);
                    });
            }
        });
    }

    // ── Automation Rule Creation ─────────────────────────────────────────────
    var ruleForm = document.getElementById('pmRuleForm');
    if (ruleForm) {
        ruleForm.addEventListener('submit', function (e) {
            e.preventDefault();
            var submitBtn = ruleForm.querySelector('button[type="submit"]');
            var conditions = {};
            var cType = (document.getElementById('pmRuleCondType') || {}).value || '';
            var cPrio = (document.getElementById('pmRuleCondPrio') || {}).value || '';
            var cStat = ((document.getElementById('pmRuleCondStatus') || {}).value || '').trim();
            var cLbl = ((document.getElementById('pmRuleCondLabel') || {}).value || '').trim();
            if (cType) conditions.item_type = cType;
            if (cPrio) conditions.priority = cPrio;
            if (cStat) conditions.status_slug = cStat;
            if (cLbl) conditions.label = cLbl;

            var payload = {
                name: ((document.getElementById('pmRuleName') || {}).value || '').trim(),
                trigger_event: (document.getElementById('pmRuleTrigger') || {}).value || 'task.created',
                conditions: conditions,
                actions: [{
                    type: (document.getElementById('pmRuleActionType') || {}).value || 'add_label',
                    value: ((document.getElementById('pmRuleActionValue') || {}).value || '').trim()
                }]
            };

            setBusy(submitBtn, true, 'Creating...');
            apiFetch('/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/automations', {
                method: 'POST',
                body: payload
            }).then(function () {
                window.location.reload();
            }).catch(function (err) {
                showBanner(err.message, true);
                setBusy(submitBtn, false);
            });
        });
    }

    // ── Automation Rule Toggle & Delete ──────────────────────────────────────
    var ruleList = document.getElementById('pmRuleList');
    if (ruleList) {
        ruleList.addEventListener('click', function (e) {
            var btn = e.target.closest('button[data-rule-action]');
            if (!btn) return;
            var action = btn.getAttribute('data-rule-action');
            var ruleId = btn.getAttribute('data-rule-id');
            if (!ruleId) return;
            var row = btn.closest('.pm-auto-item');
            var ruleName = row ? (row.getAttribute('data-rule-name') || 'this rule') : 'this rule';

            if (action === 'toggle') {
                var isActive = btn.getAttribute('data-rule-active') === '1';
                setBusy(btn, true, isActive ? 'Pausing...' : 'Enabling...');
                apiFetch('/api/v1/pm/automations/' + encodeURIComponent(ruleId), {
                    method: 'PATCH',
                    body: { is_active: !isActive }
                }).then(function () {
                    window.location.reload();
                }).catch(function (err) {
                    showBanner(err.message, true);
                    setBusy(btn, false);
                });
            } else if (action === 'delete') {
                if (!window.confirm('Delete automation rule "' + ruleName + '"?')) return;
                setBusy(btn, true, 'Deleting...');
                apiFetch('/api/v1/pm/automations/' + encodeURIComponent(ruleId), { method: 'DELETE' })
                    .then(function () {
                        if (row && row.parentNode) row.parentNode.removeChild(row);
                        ensureEmptyState(ruleList, 'No workflow automation rules configured yet.');
                        showBanner('Automation rule deleted.', false);
                    }).catch(function (err) {
                        showBanner(err.message, true);
                        setBusy(btn, false);
                    });
            }
        });
    }
})();
