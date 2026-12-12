/* Nexus PM — Sprint 5: Threaded Comments, Private Attachments, Activity Feed & Topbar Notification Bell */
(function () {
    'use strict';

    var boardRoot = document.getElementById('pmBoardRoot');
    var appBase = (boardRoot && boardRoot.getAttribute('data-app-base')) || (document.getElementById('nxNotifWrap') && document.getElementById('nxNotifWrap').getAttribute('data-app-base')) || '';
    var csrf = (boardRoot && boardRoot.getAttribute('data-csrf')) || (document.getElementById('nxNotifWrap') && document.getElementById('nxNotifWrap').getAttribute('data-csrf')) || '';
    var activeTaskId = null;

    function apiJson(path, method, body) {
        var headers = { 'Accept': 'application/json' };
        if (csrf) headers['X-CSRF-Token'] = csrf;
        if (body !== undefined && body !== null) {
            headers['Content-Type'] = 'application/json';
        }
        return fetch(appBase + '/api/v1/pm' + path, {
            method: method || 'GET',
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

    // ── Task Drawer Collaboration ────────────────────────────────────────────
    var commentList = document.getElementById('pmCommentList');
    var commentCount = document.getElementById('pmCommentCount');
    var commentForm = document.getElementById('pmCommentForm');
    var commentBody = document.getElementById('pmCommentBody');
    var replyParentInput = document.getElementById('pmReplyParentId');
    var replyBanner = document.getElementById('pmReplyBanner');
    var replyBannerText = document.getElementById('pmReplyBannerText');
    var cancelReplyBtn = document.getElementById('pmCancelReplyBtn');
    var attachmentList = document.getElementById('pmAttachmentList');
    var attachmentForm = document.getElementById('pmAttachmentForm');
    var attachmentFile = document.getElementById('pmAttachmentFile');
    var activityList = document.getElementById('pmActivityList');
    var drawerError = document.getElementById('pmDrawerError');

    function showDrawerError(msg) {
        if (!drawerError) return;
        drawerError.textContent = msg || '';
        drawerError.hidden = !msg;
    }

    function clearEl(el) {
        while (el && el.firstChild) {
            el.removeChild(el.firstChild);
        }
    }

    function renderComments(comments) {
        if (!commentList) return;
        clearEl(commentList);
        if (commentCount) commentCount.textContent = String((comments || []).length);

        if (!comments || !comments.length) {
            var empty = document.createElement('div');
            empty.className = 'small text-muted';
            empty.textContent = 'No comments yet. Mention teammates or AI agents with @handle.';
            commentList.appendChild(empty);
            return;
        }

        comments.forEach(function (c) {
            var item = document.createElement('article');
            item.className = 'pm-comment-item' + (c.parent_comment_id ? ' pm-comment-item--reply' : '');

            var head = document.createElement('div');
            head.className = 'pm-comment-head';

            var author = document.createElement('strong');
            author.textContent = c.author_id + (c.author_type === 'agent' ? ' [AI]' : '');
            head.appendChild(author);

            var ts = document.createElement('span');
            ts.className = 'small text-muted';
            ts.textContent = c.created_at || '';
            head.appendChild(ts);

            item.appendChild(head);

            var body = document.createElement('p');
            body.className = 'pm-comment-body';
            body.textContent = c.body_raw || '';
            item.appendChild(body);

            var actions = document.createElement('div');
            actions.className = 'pm-comment-actions';

            var replyBtn = document.createElement('button');
            replyBtn.type = 'button';
            replyBtn.className = 'pm-btn pm-btn-ghost pm-btn-sm';
            replyBtn.textContent = 'Reply';
            replyBtn.addEventListener('click', function () {
                if (replyParentInput) replyParentInput.value = c.id;
                if (replyBannerText) replyBannerText.textContent = 'Replying to ' + c.author_id;
                if (replyBanner) replyBanner.hidden = false;
                if (commentBody) commentBody.focus();
            });
            actions.appendChild(replyBtn);

            var editBtn = document.createElement('button');
            editBtn.type = 'button';
            editBtn.className = 'pm-btn pm-btn-ghost pm-btn-sm';
            editBtn.textContent = 'Edit';
            editBtn.addEventListener('click', function () {
                var nextBody = window.prompt('Edit comment:', c.body_raw || '');
                if (nextBody === null) return;
                nextBody = nextBody.trim();
                if (!nextBody) return;
                apiJson('/comments/' + encodeURIComponent(c.id), 'PATCH', { body: nextBody })
                    .then(function () { if (activeTaskId) loadTaskCollab(activeTaskId); })
                    .catch(function (err) { showDrawerError(err.message); });
            });
            actions.appendChild(editBtn);

            var delBtn = document.createElement('button');
            delBtn.type = 'button';
            delBtn.className = 'pm-btn pm-btn-ghost pm-btn-sm';
            delBtn.textContent = 'Delete';
            delBtn.addEventListener('click', function () {
                apiJson('/comments/' + encodeURIComponent(c.id), 'DELETE')
                    .then(function () { if (activeTaskId) loadTaskCollab(activeTaskId); })
                    .catch(function (err) { showDrawerError(err.message); });
            });
            actions.appendChild(delBtn);

            item.appendChild(actions);
            commentList.appendChild(item);
        });
    }

    var IMAGE_MIME_TYPES = {
        'image/png': true,
        'image/jpeg': true,
        'image/webp': true,
        'image/svg+xml': true
    };

    var lightboxEl = null;

    function closeAttachmentLightbox() {
        if (!lightboxEl) return;
        lightboxEl.hidden = true;
        document.body.classList.remove('pm-lightbox-open');
    }

    function ensureAttachmentLightbox() {
        if (lightboxEl) return lightboxEl;
        var backdrop = document.createElement('div');
        backdrop.className = 'pm-lightbox-backdrop';
        backdrop.setAttribute('role', 'dialog');
        backdrop.setAttribute('aria-modal', 'true');
        backdrop.setAttribute('aria-label', 'Attachment image preview');
        backdrop.hidden = true;

        var dialog = document.createElement('div');
        dialog.className = 'pm-lightbox-dialog';

        var head = document.createElement('div');
        head.className = 'pm-lightbox-head';

        var titleWrap = document.createElement('div');
        titleWrap.className = 'pm-lightbox-title-wrap';
        var title = document.createElement('strong');
        title.className = 'pm-lightbox-title';
        var subtitle = document.createElement('span');
        subtitle.className = 'small text-muted pm-lightbox-meta';
        titleWrap.appendChild(title);
        titleWrap.appendChild(subtitle);
        head.appendChild(titleWrap);

        var actions = document.createElement('div');
        actions.className = 'pm-lightbox-actions';
        var dlLink = document.createElement('a');
        dlLink.className = 'pm-btn pm-btn-secondary pm-btn-sm pm-lightbox-download';
        dlLink.textContent = 'Download';
        var closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'pm-btn pm-btn-ghost pm-btn-sm pm-lightbox-close';
        closeBtn.setAttribute('aria-label', 'Close preview');
        closeBtn.textContent = 'Close';
        closeBtn.addEventListener('click', closeAttachmentLightbox);
        actions.appendChild(dlLink);
        actions.appendChild(closeBtn);
        head.appendChild(actions);

        var stage = document.createElement('div');
        stage.className = 'pm-lightbox-stage';
        var img = document.createElement('img');
        img.className = 'pm-lightbox-img';
        img.alt = '';
        stage.appendChild(img);

        dialog.appendChild(head);
        dialog.appendChild(stage);
        backdrop.appendChild(dialog);

        backdrop.addEventListener('click', function (e) {
            if (e.target === backdrop) {
                closeAttachmentLightbox();
            }
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && lightboxEl && !lightboxEl.hidden) {
                closeAttachmentLightbox();
            }
        });

        document.body.appendChild(backdrop);
        lightboxEl = backdrop;
        return lightboxEl;
    }

    function openAttachmentLightbox(att, inlineUrl, downloadUrl) {
        var box = ensureAttachmentLightbox();
        var title = box.querySelector('.pm-lightbox-title');
        var meta = box.querySelector('.pm-lightbox-meta');
        var dl = box.querySelector('.pm-lightbox-download');
        var img = box.querySelector('.pm-lightbox-img');
        if (title) title.textContent = att.original_filename || 'Attachment';
        if (meta) {
            meta.textContent = (att.mime_type || '') + ' · ' + Math.max(1, Math.round((att.size_bytes || 0) / 1024)) + ' KB';
        }
        if (dl) {
            dl.href = downloadUrl;
            dl.setAttribute('download', att.original_filename || 'attachment');
        }
        if (img) {
            img.src = inlineUrl;
            img.alt = att.original_filename || 'Attachment preview';
        }
        box.hidden = false;
        document.body.classList.add('pm-lightbox-open');
    }

    function renderAttachments(attachments) {
        if (!attachmentList) return;
        clearEl(attachmentList);

        if (!attachments || !attachments.length) {
            var empty = document.createElement('div');
            empty.className = 'small text-muted';
            empty.textContent = 'No private attachments.';
            attachmentList.appendChild(empty);
            return;
        }

        var imageItems = [];
        var fileItems = [];
        attachments.forEach(function (a) {
            var mime = String(a.mime_type || '').toLowerCase();
            if (IMAGE_MIME_TYPES[mime]) {
                imageItems.push(a);
            } else {
                fileItems.push(a);
            }
        });

        if (imageItems.length) {
            var gallery = document.createElement('div');
            gallery.className = 'pm-attachment-gallery';

            imageItems.forEach(function (a) {
                var baseUrl = appBase + '/api/v1/pm/attachments/' + encodeURIComponent(a.id);
                var inlineUrl = baseUrl + '?inline=1';

                var card = document.createElement('div');
                card.className = 'pm-attachment-card';

                var thumbBtn = document.createElement('button');
                thumbBtn.type = 'button';
                thumbBtn.className = 'pm-attachment-thumb-btn';
                thumbBtn.setAttribute('aria-label', 'Preview ' + (a.original_filename || 'image'));

                var img = document.createElement('img');
                img.className = 'pm-attachment-thumb';
                img.src = inlineUrl;
                img.alt = a.original_filename || 'Attachment preview';
                img.loading = 'lazy';
                img.decoding = 'async';
                thumbBtn.appendChild(img);

                var zoomPill = document.createElement('span');
                zoomPill.className = 'pm-attachment-zoom-pill';
                zoomPill.textContent = 'Preview';
                thumbBtn.appendChild(zoomPill);

                thumbBtn.addEventListener('click', function () {
                    openAttachmentLightbox(a, inlineUrl, baseUrl);
                });
                card.appendChild(thumbBtn);

                var foot = document.createElement('div');
                foot.className = 'pm-attachment-card-foot';

                var info = document.createElement('div');
                info.className = 'pm-attachment-card-info';
                var link = document.createElement('a');
                link.href = baseUrl;
                link.textContent = a.original_filename;
                link.className = 'pm-attachment-link';
                link.title = a.original_filename;
                info.appendChild(link);

                var meta = document.createElement('div');
                meta.className = 'small text-muted';
                meta.textContent = (a.mime_type || '') + ' · ' + Math.max(1, Math.round((a.size_bytes || 0) / 1024)) + ' KB';
                info.appendChild(meta);
                foot.appendChild(info);

                var rm = document.createElement('button');
                rm.type = 'button';
                rm.className = 'pm-btn pm-btn-danger pm-btn-sm';
                rm.textContent = 'Shred';
                rm.addEventListener('click', function () {
                    apiJson('/attachments/' + encodeURIComponent(a.id), 'DELETE')
                        .then(function () { if (activeTaskId) loadTaskCollab(activeTaskId); })
                        .catch(function (err) { showDrawerError(err.message); });
                });
                foot.appendChild(rm);

                card.appendChild(foot);
                gallery.appendChild(card);
            });

            attachmentList.appendChild(gallery);
        }

        fileItems.forEach(function (a) {
            var row = document.createElement('div');
            row.className = 'pm-attachment-row';

            var info = document.createElement('div');
            var link = document.createElement('a');
            link.href = appBase + '/api/v1/pm/attachments/' + encodeURIComponent(a.id);
            link.textContent = a.original_filename;
            link.className = 'pm-attachment-link';
            info.appendChild(link);

            var meta = document.createElement('div');
            meta.className = 'small text-muted';
            meta.textContent = (a.mime_type || '') + ' · ' + Math.max(1, Math.round((a.size_bytes || 0) / 1024)) + ' KB';
            info.appendChild(meta);
            row.appendChild(info);

            var rm = document.createElement('button');
            rm.type = 'button';
            rm.className = 'pm-btn pm-btn-danger pm-btn-sm';
            rm.textContent = 'Shred';
            rm.addEventListener('click', function () {
                apiJson('/attachments/' + encodeURIComponent(a.id), 'DELETE')
                    .then(function () { if (activeTaskId) loadTaskCollab(activeTaskId); })
                    .catch(function (err) { showDrawerError(err.message); });
            });
            row.appendChild(rm);
            attachmentList.appendChild(row);
        });
    }

    var assigneeLabelMap = {};
    var assigneeDataEl = document.getElementById('pmAssigneeLabelsData');
    if (assigneeDataEl) {
        try {
            assigneeLabelMap = JSON.parse(assigneeDataEl.textContent || '{}') || {};
        } catch (e) {
            assigneeLabelMap = {};
        }
    }

    function resolveActorName(ev) {
        if (ev && ev.payload && ev.payload.actor_name) return String(ev.payload.actor_name);
        if (ev && ev.actor_id && assigneeLabelMap[String(ev.actor_id)]) return String(assigneeLabelMap[String(ev.actor_id)]);
        return (ev && ev.actor_id) ? String(ev.actor_id) : 'system';
    }

    function renderActivityInto(container, events) {
        if (!container) return;
        clearEl(container);

        if (!events || !events.length) {
            var empty = document.createElement('div');
            empty.className = 'small text-muted';
            empty.textContent = 'No activity recorded yet.';
            container.appendChild(empty);
            return;
        }

        events.forEach(function (ev) {
            var card = document.createElement('article');
            card.className = 'pm-activity-card';

            var meta = document.createElement('div');
            meta.className = 'pm-activity-meta';

            var isAgent = (ev.actor_type === 'agent') || (ev.payload && ev.payload.actor_type === 'agent');
            var badge = document.createElement('span');
            badge.className = 'pm-actor-badge ' + (isAgent ? 'pm-actor-badge--agent' : 'pm-actor-badge--human');
            badge.textContent = isAgent ? 'AI Agent' : 'Human';
            meta.appendChild(badge);

            var actor = document.createElement('strong');
            actor.className = 'pm-activity-actor';
            actor.textContent = resolveActorName(ev);
            meta.appendChild(actor);

            var evType = document.createElement('span');
            evType.className = 'pm-type-chip';
            evType.textContent = String(ev.event_type || 'event');
            meta.appendChild(evType);

            var ts = document.createElement('span');
            ts.className = 'small text-muted pm-activity-ts';
            ts.textContent = ev.created_at || '';
            meta.appendChild(ts);

            card.appendChild(meta);

            var msg = document.createElement('div');
            msg.className = 'pm-activity-summary';
            msg.textContent = ev.summary || ev.event_type || '';
            card.appendChild(msg);

            if (ev.payload && Array.isArray(ev.payload.changes) && ev.payload.changes.length) {
                var diffs = document.createElement('div');
                diffs.className = 'pm-diff-chips';
                ev.payload.changes.forEach(function (ch) {
                    var chip = document.createElement('span');
                    chip.className = 'pm-diff-chip';
                    chip.textContent = String(ch.label || ch.field || '');
                    diffs.appendChild(chip);
                });
                card.appendChild(diffs);
            }

            container.appendChild(card);
        });
    }

    function renderActivity(events) {
        renderActivityInto(activityList, events);
    }

    function loadTaskCollab(taskId) {
        activeTaskId = taskId;
        apiJson('/tasks/' + encodeURIComponent(taskId) + '/comments', 'GET')
            .then(function (r) { renderComments(r.data && r.data.comments); })
            .catch(function () {});
        apiJson('/tasks/' + encodeURIComponent(taskId) + '/attachments', 'GET')
            .then(function (r) { renderAttachments(r.data && r.data.attachments); })
            .catch(function () {});
        apiJson('/tasks/' + encodeURIComponent(taskId) + '/activity', 'GET')
            .then(function (r) { renderActivity(r.data && r.data.activity); })
            .catch(function () {});
        refreshTaskWatcher(taskId);
        syncTimerButtonForTask(taskId);
    }

    window.addEventListener('nexus:pm:task-opened', function (e) {
        if (e && e.detail && e.detail.taskId) {
            loadTaskCollab(e.detail.taskId);
        }
    });

    window.addEventListener('nexus:pm:task-updated', function (e) {
        if (e && e.detail && e.detail.taskId && activeTaskId === e.detail.taskId) {
            loadTaskCollab(activeTaskId);
        }
    });

    // ── Workspace-wide Activity Stream Modal ─────────────────────────────────
    var projectId = boardRoot ? (boardRoot.getAttribute('data-project-id') || '') : '';
    var openProjActBtn = document.getElementById('pmOpenProjectActivityBtn');
    var projActModal = document.getElementById('pmProjectActivityModal');
    var projActList = document.getElementById('pmProjectActivityList');
    var refreshProjActBtn = document.getElementById('pmRefreshProjectActivityBtn');
    var cachedProjEvents = [];
    var activeProjActFilter = 'all';

    function renderFilteredProjActivity() {
        var filtered = cachedProjEvents.filter(function (ev) {
            if (activeProjActFilter === 'all') return true;
            var isAgent = (ev.actor_type === 'agent') || (ev.payload && ev.payload.actor_type === 'agent');
            return activeProjActFilter === 'agent' ? isAgent : !isAgent;
        });
        renderActivityInto(projActList, filtered);
    }

    function loadProjectActivity() {
        if (!projectId || !projActList) return;
        apiJson('/projects/' + encodeURIComponent(projectId) + '/activity?limit=100', 'GET')
            .then(function (r) {
                cachedProjEvents = (r && r.data && Array.isArray(r.data.activity)) ? r.data.activity : [];
                renderFilteredProjActivity();
            })
            .catch(function (err) {
                clearEl(projActList);
                var eEl = document.createElement('div');
                eEl.className = 'pm-alert pm-alert-error';
                eEl.textContent = err.message || 'Failed to load workspace activity.';
                projActList.appendChild(eEl);
            });
    }

    if (openProjActBtn && projActModal) {
        openProjActBtn.addEventListener('click', function () {
            projActModal.hidden = false;
            loadProjectActivity();
        });
    }
    if (refreshProjActBtn) {
        refreshProjActBtn.addEventListener('click', loadProjectActivity);
    }
    document.querySelectorAll('[data-pm-close-activity-modal]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            if (projActModal) projActModal.hidden = true;
        });
    });
    if (projActModal) {
        projActModal.addEventListener('click', function (e) {
            if (e.target === projActModal) projActModal.hidden = true;
        });
    }
    document.querySelectorAll('[data-pm-act-filter]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            activeProjActFilter = btn.getAttribute('data-pm-act-filter') || 'all';
            document.querySelectorAll('[data-pm-act-filter]').forEach(function (b) {
                b.classList.toggle('is-active', b === btn);
            });
            renderFilteredProjActivity();
        });
    });

    if (cancelReplyBtn) {
        cancelReplyBtn.addEventListener('click', function () {
            if (replyParentInput) replyParentInput.value = '';
            if (replyBanner) replyBanner.hidden = true;
        });
    }

    if (commentForm) {
        commentForm.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!activeTaskId) return;
            showDrawerError('');
            var text = commentBody ? commentBody.value.trim() : '';
            if (!text) return;
            apiJson('/tasks/' + encodeURIComponent(activeTaskId) + '/comments', 'POST', {
                body: text,
                parent_comment_id: replyParentInput && replyParentInput.value ? replyParentInput.value : null
            }).then(function () {
                if (commentBody) commentBody.value = '';
                if (replyParentInput) replyParentInput.value = '';
                if (replyBanner) replyBanner.hidden = true;
                loadTaskCollab(activeTaskId);
            }).catch(function (err) {
                showDrawerError(err.message);
            });
        });
    }

    if (attachmentForm && attachmentFile) {
        attachmentForm.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!activeTaskId || !attachmentFile.files || !attachmentFile.files.length) return;
            showDrawerError('');
            var fd = new FormData();
            fd.append('file', attachmentFile.files[0]);
            var headers = { 'Accept': 'application/json' };
            if (csrf) headers['X-CSRF-Token'] = csrf;
            fetch(appBase + '/api/v1/pm/tasks/' + encodeURIComponent(activeTaskId) + '/attachments', {
                method: 'POST',
                credentials: 'same-origin',
                headers: headers,
                body: fd
            }).then(function (res) {
                return res.json().catch(function () { return {}; }).then(function (json) {
                    if (!res.ok) throw new Error((json && json.message) || 'Upload failed');
                    attachmentFile.value = '';
                    loadTaskCollab(activeTaskId);
                });
            }).catch(function (err) {
                showDrawerError(err.message);
            });
        });
    }

    // ── Topbar Notification Bell (Authenticated Users Only) ──────────────────
    var notifWrap = document.getElementById('nxNotifWrap');
    var notifBell = document.getElementById('nxNotifBell');
    var notifBadge = document.getElementById('nxNotifBadge');
    var notifPopover = document.getElementById('nxNotifPopover');
    var notifList = document.getElementById('nxNotifList');
    var notifMarkAll = document.getElementById('nxNotifMarkAll');

    function refreshNotifications() {
        if (!notifWrap) return;
        apiJson('/notifications?limit=20', 'GET').then(function (r) {
            var data = r.data || {};
            var unread = Number(data.unread_count || 0);
            if (notifBadge) {
                notifBadge.textContent = unread > 99 ? '99+' : String(unread);
                notifBadge.hidden = unread <= 0;
            }
            if (!notifList) return;
            clearEl(notifList);
            var items = data.notifications || [];
            if (!items.length) {
                var empty = document.createElement('div');
                empty.className = 'nx-notif-empty';
                empty.textContent = 'All caught up — no notifications.';
                notifList.appendChild(empty);
                return;
            }
            items.forEach(function (n) {
                var row = document.createElement('div');
                row.className = 'nx-notif-item' + (n.is_read ? '' : ' is-unread');

                var title = document.createElement('div');
                title.className = 'nx-notif-title';
                title.textContent = n.title || n.event_type;
                row.appendChild(title);

                if (n.body) {
                    var body = document.createElement('div');
                    body.className = 'nx-notif-body';
                    body.textContent = n.body;
                    row.appendChild(body);
                }

                if (!n.is_read) {
                    row.addEventListener('click', function () {
                        apiJson('/notifications/' + encodeURIComponent(n.id) + '/read', 'POST', {})
                            .then(refreshNotifications)
                            .catch(function () {});
                    });
                }
                notifList.appendChild(row);
            });
        }).catch(function () {});
    }

    if (notifBell && notifPopover) {
        notifBell.addEventListener('click', function (e) {
            e.stopPropagation();
            var next = !notifPopover.hidden;
            notifPopover.hidden = next;
            notifBell.setAttribute('aria-expanded', next ? 'false' : 'true');
            if (!next) refreshNotifications();
        });
        document.addEventListener('click', function (e) {
            if (notifWrap && !notifWrap.contains(e.target)) {
                notifPopover.hidden = true;
                notifBell.setAttribute('aria-expanded', 'false');
            }
        });
    }

    if (notifMarkAll) {
        notifMarkAll.addEventListener('click', function () {
            apiJson('/notifications/read-all', 'POST', {}).then(refreshNotifications).catch(function () {});
        });
    }

    if (notifWrap) {
        refreshNotifications();
    }

    // ── Task Watchers & Live Task Timer ──────────────────────────────────────
    var watchBtn = document.getElementById('pmTaskWatchBtn');
    var timerBtn = document.getElementById('pmTaskTimerBtn');
    var currentWatching = false;
    var timerTaskId = null;
    var timerStartedAt = 0;
    var timerInterval = null;

    function refreshTaskWatcher(taskId) {
        if (!watchBtn || !taskId) return;
        apiJson('/tasks/' + encodeURIComponent(taskId) + '/watchers', 'GET')
            .then(function (r) {
                var data = (r && r.data) ? r.data : {};
                currentWatching = Boolean(data.is_watching);
                var cnt = Array.isArray(data.watchers) ? data.watchers.length : 0;
                watchBtn.setAttribute('aria-pressed', currentWatching ? 'true' : 'false');
                watchBtn.textContent = (currentWatching ? 'Watching' : 'Watch') + (cnt > 0 ? ' (' + cnt + ')' : '');
                watchBtn.classList.toggle('pm-btn-primary', currentWatching);
                watchBtn.classList.toggle('pm-btn-ghost', !currentWatching);
            })
            .catch(function () {});
    }

    if (watchBtn) {
        watchBtn.addEventListener('click', function () {
            if (!activeTaskId) return;
            var req = currentWatching
                ? apiJson('/tasks/' + encodeURIComponent(activeTaskId) + '/watchers/' + encodeURIComponent(root.getAttribute('data-user-id') || 'self'), 'DELETE')
                : apiJson('/tasks/' + encodeURIComponent(activeTaskId) + '/watchers', 'POST', {});
            req.then(function () { refreshTaskWatcher(activeTaskId); })
                .catch(function (err) { showDrawerError(err.message); });
        });
    }

    function formatTimerDuration(ms) {
        var sec = Math.max(0, Math.floor(ms / 1000));
        var m = Math.floor(sec / 60);
        var s = sec % 60;
        return (m < 10 ? '0' : '') + m + ':' + (s < 10 ? '0' : '') + s;
    }

    function syncTimerButtonForTask(taskId) {
        if (!timerBtn) return;
        if (timerTaskId && timerTaskId === taskId && timerStartedAt > 0) {
            timerBtn.setAttribute('data-timer-running', '1');
            timerBtn.classList.add('pm-btn-danger');
            timerBtn.classList.remove('pm-btn-ghost');
            timerBtn.textContent = '■ Stop ' + formatTimerDuration(Date.now() - timerStartedAt);
        } else {
            timerBtn.setAttribute('data-timer-running', '0');
            timerBtn.classList.remove('pm-btn-danger');
            timerBtn.classList.add('pm-btn-ghost');
            timerBtn.textContent = '▶ Timer';
        }
    }

    if (timerBtn) {
        timerBtn.addEventListener('click', function () {
            if (!activeTaskId) return;
            if (timerTaskId === activeTaskId && timerStartedAt > 0) {
                var elapsedMs = Date.now() - timerStartedAt;
                var minutes = Math.max(1, Math.round(elapsedMs / 60000));
                if (timerInterval) {
                    clearInterval(timerInterval);
                    timerInterval = null;
                }
                var stoppedTaskId = activeTaskId;
                timerTaskId = null;
                timerStartedAt = 0;
                syncTimerButtonForTask(stoppedTaskId);

                apiJson('/tasks/' + encodeURIComponent(stoppedTaskId) + '/time-entries', 'POST', {
                    minutes: minutes,
                    billable: true,
                    note: 'Live task timer (' + formatTimerDuration(elapsedMs) + ')'
                }).then(function () {
                    timerBtn.textContent = '✓ Logged ' + minutes + 'm';
                    setTimeout(function () { syncTimerButtonForTask(activeTaskId); }, 1800);
                }).catch(function (err) {
                    showDrawerError(err.message);
                });
            } else {
                if (timerInterval) clearInterval(timerInterval);
                timerTaskId = activeTaskId;
                timerStartedAt = Date.now();
                syncTimerButtonForTask(activeTaskId);
                timerInterval = setInterval(function () {
                    if (activeTaskId === timerTaskId) {
                        syncTimerButtonForTask(activeTaskId);
                    }
                }, 1000);
            }
        });
    }
})();
