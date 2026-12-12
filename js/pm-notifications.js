/* Dreambox Nexus PM — Notification Bell, Popover & External Share Link Manager
 * 100% Vanilla JS | Zero innerHTML | Zero eval | Strict CSP Compatible
 */
(function () {
    'use strict';

    var root = document.getElementById('pmBoardRoot')
        || document.getElementById('pmRoadmapRoot')
        || document.getElementById('pmPortfolioRoot')
        || document.querySelector('[data-app-base][data-csrf]');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrf = root.getAttribute('data-csrf') || '';
    var projectId = root.getAttribute('data-project-id') || '';
    var canManage = root.getAttribute('data-can-manage') === '1';

    var mountTarget = document.getElementById('pmNotifMount')
        || root.querySelector('.pm-toolbar-actions')
        || root.querySelector('.admin-header');
    if (!mountTarget) return;

    // ── DOM Helper (strictly createElement + textContent, zero innerHTML) ────
    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function clearNode(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function apiRequest(path, method, payload) {
        var opts = {
            method: method || 'GET',
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' }
        };
        if (method && method !== 'GET') {
            opts.headers['Content-Type'] = 'application/json';
            opts.headers['X-CSRF-Token'] = csrf;
            if (payload !== undefined) {
                opts.body = JSON.stringify(payload);
            }
        }
        return fetch(appBase + path, opts).then(function (resp) {
            return resp.json().then(function (json) {
                if (!resp.ok) {
                    throw new Error((json && json.message) ? json.message : ('Request failed (' + resp.status + ')'));
                }
                return json;
            });
        });
    }

    // ── Notification Bell + Badge + Popover ──────────────────────────────────
    var bellWrap = el('div', 'pm-notif-wrap');
    bellWrap.id = 'pmNotifBellWrap';

    var bellBtn = el('button', 'pm-btn pm-btn-ghost pm-btn-sm');
    bellBtn.type = 'button';
    bellBtn.id = 'pmNotifBellBtn';
    bellBtn.setAttribute('aria-haspopup', 'dialog');
    bellBtn.setAttribute('aria-expanded', 'false');
    bellBtn.setAttribute('aria-label', 'Notifications');

    var bellIcon = el('span', 'pm-notif-icon', '🔔');
    bellIcon.setAttribute('aria-hidden', 'true');
    var bellLabel = el('span', '', 'Inbox');
    var badgeEl = el('span', 'pm-badge pm-badge--high', '0');
    badgeEl.id = 'pmNotifBadge';
    badgeEl.hidden = true;

    bellBtn.appendChild(bellIcon);
    bellBtn.appendChild(bellLabel);
    bellBtn.appendChild(badgeEl);
    bellWrap.appendChild(bellBtn);

    // Popover panel (uses modal/card styling from pm.css)
    var popover = el('div', 'pm-modal-backdrop');
    popover.id = 'pmNotifPopover';
    popover.hidden = true;

    var popDialog = el('div', 'pm-modal');
    popDialog.setAttribute('role', 'dialog');
    popDialog.setAttribute('aria-modal', 'true');
    popDialog.setAttribute('aria-labelledby', 'pmNotifPopoverTitle');

    var popHead = el('div', 'pm-modal-head');
    var popTitle = el('h2', 'h5 mb-0', 'Notifications');
    popTitle.id = 'pmNotifPopoverTitle';

    var popHeadActions = el('div', 'pm-card-actions');
    var markAllBtn = el('button', 'pm-btn pm-btn-ghost pm-btn-sm', 'Mark all read');
    markAllBtn.type = 'button';
    markAllBtn.id = 'pmNotifMarkAllBtn';
    var popCloseBtn = el('button', 'pm-btn pm-btn-ghost pm-btn-sm', '✕');
    popCloseBtn.type = 'button';
    popCloseBtn.setAttribute('aria-label', 'Close notifications');

    popHeadActions.appendChild(markAllBtn);
    popHeadActions.appendChild(popCloseBtn);
    popHead.appendChild(popTitle);
    popHead.appendChild(popHeadActions);

    var popStatus = el('div', 'pm-alert');
    popStatus.id = 'pmNotifStatus';
    popStatus.hidden = true;

    var popList = el('div', 'pm-form-grid');
    popList.id = 'pmNotifList';

    popDialog.appendChild(popHead);
    popDialog.appendChild(popStatus);
    popDialog.appendChild(popList);
    popover.appendChild(popDialog);
    document.body.appendChild(popover);

    function setBadge(count) {
        var n = parseInt(count, 10) || 0;
        badgeEl.textContent = n > 99 ? '99+' : String(n);
        badgeEl.hidden = n <= 0;
    }

    function renderNotifications(items) {
        clearNode(popList);
        if (!Array.isArray(items) || items.length === 0) {
            popList.appendChild(el('div', 'pm-empty', 'You are all caught up. No notifications.'));
            return;
        }
        items.forEach(function (n) {
            var card = el('article', 'pm-card');
            var top = el('div', 'pm-card-top');
            var evBadge = el('span', 'pm-badge', String(n.event_type || 'update').toUpperCase());
            var ts = el('span', 'small text-muted', String(n.created_at || ''));
            top.appendChild(evBadge);
            top.appendChild(ts);

            var titleEl = el('h3', 'pm-card-title', String(n.title || 'Notification'));
            card.appendChild(top);
            card.appendChild(titleEl);

            if (n.body) {
                card.appendChild(el('p', 'pm-card-desc', String(n.body)));
            }

            if (!n.is_read) {
                var actions = el('div', 'pm-card-actions');
                var readBtn = el('button', 'pm-btn pm-btn-ghost pm-btn-sm', 'Mark read');
                readBtn.type = 'button';
                readBtn.addEventListener('click', function () {
                    readBtn.disabled = true;
                    apiRequest('/api/v1/pm/notifications/read', 'POST', { notification_id: n.id })
                        .then(function () { return fetchNotifications(true); })
                        .catch(function (err) {
                            readBtn.disabled = false;
                            popStatus.textContent = err.message;
                            popStatus.className = 'pm-alert pm-alert-error';
                            popStatus.hidden = false;
                        });
                });
                actions.appendChild(readBtn);
                card.appendChild(actions);
            }
            popList.appendChild(card);
        });
    }

    function fetchNotifications(renderList) {
        return apiRequest('/api/v1/pm/notifications?unread=0&limit=30', 'GET')
            .then(function (res) {
                var data = (res && res.data) ? res.data : {};
                setBadge(data.unread_count || 0);
                if (renderList) {
                    popStatus.hidden = true;
                    renderNotifications(data.notifications || []);
                }
            })
            .catch(function (err) {
                if (renderList) {
                    popStatus.textContent = err.message;
                    popStatus.className = 'pm-alert pm-alert-error';
                    popStatus.hidden = false;
                }
            });
    }

    function openPopover() {
        popover.hidden = false;
        bellBtn.setAttribute('aria-expanded', 'true');
        fetchNotifications(true);
    }

    function closePopover() {
        popover.hidden = true;
        bellBtn.setAttribute('aria-expanded', 'false');
    }

    bellBtn.addEventListener('click', function () {
        if (popover.hidden) {
            openPopover();
        } else {
            closePopover();
        }
    });

    popCloseBtn.addEventListener('click', closePopover);
    popover.addEventListener('click', function (e) {
        if (e.target === popover) closePopover();
    });

    markAllBtn.addEventListener('click', function () {
        markAllBtn.disabled = true;
        apiRequest('/api/v1/pm/notifications/read', 'POST', {})
            .then(function () {
                markAllBtn.disabled = false;
                return fetchNotifications(true);
            })
            .catch(function (err) {
                markAllBtn.disabled = false;
                popStatus.textContent = err.message;
                popStatus.className = 'pm-alert pm-alert-error';
                popStatus.hidden = false;
            });
    });

    mountTarget.appendChild(bellWrap);

    // ── External Share Link Manager Modal (Project Managers Only) ────────────
    if (projectId && canManage) {
        var shareBtn = el('button', 'pm-btn pm-btn-secondary pm-btn-sm', 'Share Link');
        shareBtn.type = 'button';
        shareBtn.id = 'pmShareMgrBtn';
        mountTarget.appendChild(shareBtn);

        var shareBackdrop = el('div', 'pm-modal-backdrop');
        shareBackdrop.id = 'pmShareMgrModal';
        shareBackdrop.hidden = true;

        var shareModal = el('div', 'pm-modal');
        shareModal.setAttribute('role', 'dialog');
        shareModal.setAttribute('aria-modal', 'true');
        shareModal.setAttribute('aria-labelledby', 'pmShareMgrTitle');

        var shareHead = el('div', 'pm-modal-head');
        var shareTitle = el('h2', 'h5 mb-0', 'External Stakeholder Share Links');
        shareTitle.id = 'pmShareMgrTitle';
        var shareCloseBtn = el('button', 'pm-btn pm-btn-ghost pm-btn-sm', '✕');
        shareCloseBtn.type = 'button';
        shareCloseBtn.setAttribute('aria-label', 'Close share manager');
        shareHead.appendChild(shareTitle);
        shareHead.appendChild(shareCloseBtn);

        var shareAlert = el('div', 'pm-alert');
        shareAlert.id = 'pmShareMgrAlert';
        shareAlert.hidden = true;

        // One-time token reveal box
        var tokenBox = el('div', 'pm-card');
        tokenBox.id = 'pmShareTokenReveal';
        tokenBox.hidden = true;
        var tokenWarn = el('p', 'small mb-1', 'Copy this read-only share URL now. For security, the raw token is never stored and will not be shown again:');
        var tokenRow = el('div', 'pm-form-row');
        var tokenInput = el('input', 'pm-input');
        tokenInput.type = 'text';
        tokenInput.readOnly = true;
        tokenInput.id = 'pmShareTokenUrlInput';
        var copyBtn = el('button', 'pm-btn pm-btn-primary pm-btn-sm', 'Copy URL');
        copyBtn.type = 'button';
        copyBtn.addEventListener('click', function () {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(tokenInput.value).then(function () {
                    copyBtn.textContent = 'Copied';
                    window.setTimeout(function () { copyBtn.textContent = 'Copy URL'; }, 2000);
                });
            }
        });
        tokenRow.appendChild(tokenInput);
        tokenRow.appendChild(copyBtn);
        tokenBox.appendChild(tokenWarn);
        tokenBox.appendChild(tokenRow);

        // Create Share Form
        var form = el('form', 'pm-form-grid');
        form.id = 'pmCreateShareForm';

        var formRow = el('div', 'pm-form-row');

        var scopeField = el('div', 'pm-field');
        var scopeLbl = el('label', '', 'View Scope');
        scopeLbl.setAttribute('for', 'pmShareScopeSelect');
        var scopeSel = el('select', 'pm-select');
        scopeSel.id = 'pmShareScopeSelect';
        scopeSel.name = 'scope';
        var optRoadmap = el('option', '', 'External Roadmap');
        optRoadmap.value = 'roadmap';
        var optStatus = el('option', '', 'Executive Status Report');
        optStatus.value = 'status_report';
        scopeSel.appendChild(optRoadmap);
        scopeSel.appendChild(optStatus);
        scopeField.appendChild(scopeLbl);
        scopeField.appendChild(scopeSel);

        var daysField = el('div', 'pm-field');
        var daysLbl = el('label', '', 'Expires In (1–90 days)');
        daysLbl.setAttribute('for', 'pmShareDaysInput');
        var daysInput = el('input', 'pm-input');
        daysInput.type = 'number';
        daysInput.id = 'pmShareDaysInput';
        daysInput.name = 'expires_in_days';
        daysInput.min = '1';
        daysInput.max = '90';
        daysInput.value = '14';
        daysField.appendChild(daysLbl);
        daysField.appendChild(daysInput);

        formRow.appendChild(scopeField);
        formRow.appendChild(daysField);

        var labelField = el('div', 'pm-field');
        var labelLbl = el('label', '', 'Stakeholder Label (optional)');
        labelLbl.setAttribute('for', 'pmShareLabelInput');
        var labelInput = el('input', 'pm-input');
        labelInput.type = 'text';
        labelInput.id = 'pmShareLabelInput';
        labelInput.name = 'label';
        labelInput.maxLength = 120;
        labelInput.placeholder = 'e.g. Q4 Board Review';
        labelField.appendChild(labelLbl);
        labelField.appendChild(labelInput);

        var submitRow = el('div', 'pm-modal-foot');
        var createBtn = el('button', 'pm-btn pm-btn-primary', 'Generate Expiring Link');
        createBtn.type = 'submit';
        submitRow.appendChild(createBtn);

        form.appendChild(formRow);
        form.appendChild(labelField);
        form.appendChild(submitRow);

        var sharesHeading = el('h3', 'h6 mt-2 mb-1', 'Active Share Links');
        var sharesList = el('div', 'pm-form-grid');
        sharesList.id = 'pmShareLinksList';

        shareModal.appendChild(shareHead);
        shareModal.appendChild(shareAlert);
        shareModal.appendChild(tokenBox);
        shareModal.appendChild(form);
        shareModal.appendChild(sharesHeading);
        shareModal.appendChild(sharesList);
        shareBackdrop.appendChild(shareModal);
        document.body.appendChild(shareBackdrop);

        function showShareAlert(msg, isError) {
            shareAlert.textContent = msg;
            shareAlert.className = isError ? 'pm-alert pm-alert-error' : 'pm-alert';
            shareAlert.hidden = false;
        }

        function renderShares(list) {
            clearNode(sharesList);
            if (!Array.isArray(list) || list.length === 0) {
                sharesList.appendChild(el('div', 'pm-empty', 'No active external share links.'));
                return;
            }
            list.forEach(function (sh) {
                var card = el('article', 'pm-card');
                var top = el('div', 'pm-card-top');
                top.appendChild(el('span', 'pm-badge', String(sh.scope || 'roadmap').toUpperCase()));
                top.appendChild(el('span', 'small text-muted', 'Prefix: ' + String(sh.token_prefix || '') + '… · Views: ' + String(sh.access_count || 0)));

                var titleTxt = sh.label ? String(sh.label) : ('Share ' + String(sh.id || ''));
                card.appendChild(top);
                card.appendChild(el('h4', 'pm-card-title', titleTxt));
                card.appendChild(el('p', 'small text-muted mb-1', 'Expires: ' + String(sh.expires_at || '') + ' UTC'));

                var actions = el('div', 'pm-card-actions');
                var revBtn = el('button', 'pm-btn pm-btn-danger pm-btn-sm', 'Revoke');
                revBtn.type = 'button';
                revBtn.addEventListener('click', function () {
                    revBtn.disabled = true;
                    apiRequest('/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/shares/' + encodeURIComponent(sh.id), 'DELETE')
                        .then(function () {
                            showShareAlert('Share link revoked.', false);
                            return loadShares();
                        })
                        .catch(function (err) {
                            revBtn.disabled = false;
                            showShareAlert(err.message, true);
                        });
                });
                actions.appendChild(revBtn);
                card.appendChild(actions);
                sharesList.appendChild(card);
            });
        }

        function loadShares() {
            return apiRequest('/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/shares', 'GET')
                .then(function (res) {
                    var list = (res && res.data && Array.isArray(res.data.shares)) ? res.data.shares : [];
                    renderShares(list);
                })
                .catch(function (err) {
                    showShareAlert(err.message, true);
                });
        }

        shareBtn.addEventListener('click', function () {
            shareAlert.hidden = true;
            tokenBox.hidden = true;
            shareBackdrop.hidden = false;
            loadShares();
        });

        shareCloseBtn.addEventListener('click', function () {
            shareBackdrop.hidden = true;
        });

        shareBackdrop.addEventListener('click', function (e) {
            if (e.target === shareBackdrop) shareBackdrop.hidden = true;
        });

        form.addEventListener('submit', function (e) {
            e.preventDefault();
            createBtn.disabled = true;
            shareAlert.hidden = true;
            apiRequest('/api/v1/pm/projects/' + encodeURIComponent(projectId) + '/shares', 'POST', {
                scope: scopeSel.value,
                expires_in_days: parseInt(daysInput.value, 10) || 14,
                label: labelInput.value.trim()
            }).then(function (res) {
                createBtn.disabled = false;
                labelInput.value = '';
                var fullUrl = (res && res.data && res.data.share_url)
                    ? (window.location.origin + res.data.share_url)
                    : '';
                if (fullUrl) {
                    tokenInput.value = fullUrl;
                    tokenBox.hidden = false;
                }
                showShareAlert('Expiring share link generated.', false);
                return loadShares();
            }).catch(function (err) {
                createBtn.disabled = false;
                showShareAlert(err.message, true);
            });
        });
    }

    // Close open dialogs on Escape
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            if (!popover.hidden) closePopover();
            var sm = document.getElementById('pmShareMgrModal');
            if (sm && !sm.hidden) sm.hidden = true;
        }
    });

    // Initial load + visibility-aware polling (60s)
    fetchNotifications(false);
    window.setInterval(function () {
        if (document.visibilityState === 'visible') {
            fetchNotifications(false);
        }
    }, 60000);
})();
