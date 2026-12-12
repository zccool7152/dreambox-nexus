/* Dreambox Nexus PM (Sprint 2) — Interactive Kanban Board, List View & Task Drawer (Zero-Dependency, CSP-Safe) */
(function () {
    'use strict';

    var root = document.getElementById('pmBoardRoot');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrfToken = root.getAttribute('data-csrf') || '';
    var projectId = root.getAttribute('data-project-id') || '';
    var canManage = root.getAttribute('data-can-manage') === '1';
    var apiBase = appBase + '/api/v1/pm';

    var banner = document.getElementById('pmBoardBanner');
    var kanbanView = document.getElementById('pmKanbanView');
    var listView = document.getElementById('pmListView');
    var listBody = document.getElementById('pmListBody');
    var searchInput = document.getElementById('pmTaskSearch');
    var priorityFilter = document.getElementById('pmPriorityFilter');
    var typeFilter = document.getElementById('pmTypeFilter');
    var assigneeFilter = document.getElementById('pmAssigneeFilter');
    var filterEmpty = document.getElementById('pmBoardFilterEmpty');
    var clearFiltersBtn = document.getElementById('pmBoardClearFiltersBtn');

    var assigneeLabelMap = {};
    var assigneeDataEl = document.getElementById('pmAssigneeLabelsData');
    if (assigneeDataEl) {
        try {
            assigneeLabelMap = JSON.parse(assigneeDataEl.textContent || '{}') || {};
        } catch (e) {
            assigneeLabelMap = {};
        }
    }

    function resolveAssigneeLabel(id) {
        if (!id) return 'Unassigned';
        return assigneeLabelMap[String(id)] || String(id);
    }

    var createModal = document.getElementById('pmCreateTaskModal');
    var openCreateBtn = document.getElementById('pmOpenCreateTaskBtn');
    var createForm = document.getElementById('pmCreateTaskForm');
    var createError = document.getElementById('pmCreateTaskError');
    var createSubmitBtn = document.getElementById('pmCreateTaskSubmitBtn');

    var drawer = document.getElementById('pmTaskDrawer');
    var drawerTitle = document.getElementById('pmDrawerTitle');
    var drawerError = document.getElementById('pmDrawerError');
    var editForm = document.getElementById('pmEditTaskForm');
    var editSubmitBtn = document.getElementById('pmEditTaskSubmitBtn');
    var deleteTaskBtn = document.getElementById('pmDeleteTaskBtn');
    var depList = document.getElementById('pmDepList');
    var depForm = document.getElementById('pmAddDepForm');
    var depTarget = document.getElementById('pmDepTarget');
    var depSubmitBtn = document.getElementById('pmAddDepSubmitBtn');

    var activeTask = null;
    var draggedCard = null;
    var suppressClickUntil = 0;
    var lastTriggerEl = null;
    var bannerTimer = null;

    // Build task ID -> "KEY — Title" lookup map from DOM for readable dependency labels
    var taskLabelMap = {};
    if (depTarget) {
        Array.prototype.forEach.call(depTarget.options, function (opt) {
            if (opt.value) {
                taskLabelMap[opt.value] = opt.textContent.trim();
            }
        });
    } else {
        document.querySelectorAll('[data-pm-task-card]').forEach(function (card) {
            var tid = card.getAttribute('data-pm-task-card') || '';
            var keyEl = card.querySelector('.pm-key-badge');
            var titleEl = card.querySelector('.pm-task-title');
            if (tid && keyEl && titleEl) {
                taskLabelMap[tid] = keyEl.textContent.trim() + ' — ' + titleEl.textContent.trim();
            }
        });
    }

    // Disable edit form inputs for read-only viewers
    if (!canManage && editForm) {
        Array.prototype.forEach.call(editForm.elements, function (el) {
            el.disabled = true;
        });
    }

    function showBanner(msg, type) {
        if (!banner) return;
        if (bannerTimer) {
            clearTimeout(bannerTimer);
            bannerTimer = null;
        }
        banner.textContent = msg;
        banner.className = 'pm-alert ' + (type === 'error' ? 'pm-alert-error' : 'pm-alert-success');
        banner.hidden = false;
        bannerTimer = setTimeout(function () {
            banner.hidden = true;
            bannerTimer = null;
        }, 4500);
    }

    function showBoxError(el, msg) {
        if (!el) return;
        el.textContent = msg || '';
        el.hidden = !msg;
    }

    function setBtnLoading(btn, loading, busyLabel) {
        if (!btn) return;
        if (loading) {
            if (!btn.getAttribute('data-orig-label')) {
                btn.setAttribute('data-orig-label', btn.textContent || '');
            }
            btn.disabled = true;
            btn.setAttribute('aria-busy', 'true');
            if (busyLabel) btn.textContent = busyLabel;
        } else {
            btn.disabled = false;
            btn.removeAttribute('aria-busy');
            var orig = btn.getAttribute('data-orig-label');
            if (orig !== null) btn.textContent = orig;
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
                    if (json && json.data && json.data.errors) {
                        var firstField = Object.keys(json.data.errors)[0];
                        if (firstField && json.data.errors[firstField][0]) {
                            msg = json.data.errors[firstField][0];
                        }
                    }
                    var err = new Error(msg);
                    err.status = res.status;
                    throw err;
                }
                return json;
            });
        });
    }

    // View mode switcher (Kanban vs List)
    document.querySelectorAll('[data-pm-view]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var mode = btn.getAttribute('data-pm-view');
            document.querySelectorAll('[data-pm-view]').forEach(function (b) {
                b.classList.toggle('is-active', b === btn);
            });
            var sheetView = document.getElementById('pmSheetView');
            var calView = document.getElementById('pmCalendarView');
            if (kanbanView) kanbanView.hidden = mode !== 'kanban';
            if (sheetView) sheetView.hidden = mode !== 'sheet';
            if (calView) calView.hidden = mode !== 'calendar';
            if (listView) listView.hidden = mode !== 'list';
            window.dispatchEvent(new CustomEvent('nexus:pm:view-changed', { detail: { mode: mode } }));
        });
    });

    // Filtering & Column Counts
    function refreshColumnCounts() {
        var totalCards = document.querySelectorAll('[data-pm-task-card]').length;
        var visibleCards = 0;

        document.querySelectorAll('[data-pm-column]').forEach(function (col) {
            var visible = col.querySelectorAll('[data-pm-task-card]:not([hidden])').length;
            var totalInCol = col.querySelectorAll('[data-pm-task-card]').length;
            var wipLimit = parseInt(col.getAttribute('data-wip-limit') || '0', 10) || 0;
            var overWip = wipLimit > 0 && totalInCol > wipLimit;
            visibleCards += visible;
            col.classList.toggle('is-wip-exceeded', overWip);
            var badge = col.querySelector('[data-pm-col-count]');
            if (badge) {
                badge.textContent = wipLimit > 0 ? (String(visible) + ' / ' + String(wipLimit)) : String(visible);
                badge.classList.toggle('is-wip-exceeded', overWip);
                badge.title = wipLimit > 0 ? (overWip ? 'WIP limit exceeded (' + totalInCol + ' / ' + wipLimit + ')' : 'WIP Limit: ' + wipLimit) : 'No WIP limit';
            }
            var emptyHint = col.querySelector('[data-pm-col-empty]');
            if (emptyHint) emptyHint.hidden = visible > 0;
        });

        var hasActiveFilter = Boolean(
            (searchInput && searchInput.value.trim()) ||
            (priorityFilter && priorityFilter.value) ||
            (typeFilter && typeFilter.value) ||
            (assigneeFilter && assigneeFilter.value)
        );
        if (filterEmpty) {
            filterEmpty.hidden = !(totalCards > 0 && visibleCards === 0 && hasActiveFilter);
        }
    }

    function applyFilters() {
        var q = (searchInput ? searchInput.value : '').trim().toLowerCase();
        var prio = priorityFilter ? priorityFilter.value : '';
        var type = typeFilter ? typeFilter.value : '';
        var assignee = assigneeFilter ? assigneeFilter.value : '';

        var check = function (el) {
            var mQ = !q || (el.getAttribute('data-search') || '').indexOf(q) !== -1;
            var mP = !prio || el.getAttribute('data-priority') === prio;
            var mT = !type || el.getAttribute('data-type') === type;
            var elAssignee = el.getAttribute('data-assignee') || '';
            var mA = !assignee || (assignee === '__unassigned__' ? elAssignee === '' : elAssignee === assignee);
            el.hidden = !(mQ && mP && mT && mA);
        };

        document.querySelectorAll('[data-pm-task-card]').forEach(check);
        document.querySelectorAll('[data-pm-task-row]').forEach(check);
        refreshColumnCounts();
        window.dispatchEvent(new CustomEvent('nexus:pm:filters-changed', {
            detail: { q: q, priority: prio, type: type, assignee: assignee }
        }));
    }

    if (searchInput) searchInput.addEventListener('input', applyFilters);
    if (priorityFilter) priorityFilter.addEventListener('change', applyFilters);
    if (typeFilter) typeFilter.addEventListener('change', applyFilters);
    if (assigneeFilter) assigneeFilter.addEventListener('change', applyFilters);
    if (clearFiltersBtn) {
        clearFiltersBtn.addEventListener('click', function () {
            if (searchInput) searchInput.value = '';
            if (priorityFilter) priorityFilter.value = '';
            if (typeFilter) typeFilter.value = '';
            if (assigneeFilter) assigneeFilter.value = '';
            applyFilters();
            if (searchInput) searchInput.focus();
        });
    }

    function syncListRowStatus(taskId, newSlug) {
        if (!listBody) return;
        listBody.querySelectorAll('[data-pm-task-row]').forEach(function (row) {
            if (row.getAttribute('data-pm-task-row') === String(taskId)) {
                var cell = row.querySelector('[data-pm-row-status]');
                if (cell) cell.textContent = newSlug;
            }
        });
    }

    function bindCardInteractions(card) {
        card.addEventListener('click', function () {
            if (Date.now() < suppressClickUntil) return;
            var tid = card.getAttribute('data-pm-task-card');
            if (tid) {
                lastTriggerEl = card;
                openTaskDrawer(tid);
            }
        });
        card.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                var tid = card.getAttribute('data-pm-task-card');
                if (tid) {
                    lastTriggerEl = card;
                    openTaskDrawer(tid);
                }
            }
        });

        if (canManage) {
            card.addEventListener('dragstart', function (e) {
                draggedCard = card;
                card.classList.add('is-dragging');
                if (e.dataTransfer) {
                    e.dataTransfer.effectAllowed = 'move';
                    e.dataTransfer.setData('text/plain', card.getAttribute('data-pm-task-card') || '');
                }
            });
            card.addEventListener('dragend', function () {
                card.classList.remove('is-dragging');
                draggedCard = null;
                suppressClickUntil = Date.now() + 250;
                document.querySelectorAll('[data-pm-column]').forEach(function (c) { c.classList.remove('is-drag-over'); });
            });
        }
    }

    function bindRowInteractions(row) {
        row.addEventListener('click', function () {
            var tid = row.getAttribute('data-pm-task-row');
            if (tid) {
                lastTriggerEl = row;
                openTaskDrawer(tid);
            }
        });
        row.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                var tid = row.getAttribute('data-pm-task-row');
                if (tid) {
                    lastTriggerEl = row;
                    openTaskDrawer(tid);
                }
            }
        });
    }

    document.querySelectorAll('[data-pm-task-card]').forEach(bindCardInteractions);
    document.querySelectorAll('[data-pm-task-row]').forEach(bindRowInteractions);

    // Drag & Drop reordering within and across Kanban columns with optimistic UI + rollback on 409/error
    if (canManage) {
        var dropIndicator = document.createElement('div');
        dropIndicator.className = 'pm-drop-indicator';
        dropIndicator.setAttribute('aria-hidden', 'true');

        function clearDropIndicator() {
            if (dropIndicator.parentNode) {
                dropIndicator.parentNode.removeChild(dropIndicator);
            }
        }

        function getDropAfterElement(zone, clientX, clientY) {
            var cards = Array.prototype.slice.call(zone.querySelectorAll('[data-pm-task-card]'));
            var colEl = zone.closest('[data-pm-column]');
            var isExpandedGrid = colEl && colEl.classList.contains('is-focused');
            if (isExpandedGrid) {
                for (var g = 0; g < cards.length; g++) {
                    var gc = cards[g];
                    if (gc === draggedCard || gc.hidden) continue;
                    var gbox = gc.getBoundingClientRect();
                    var inSameRow = clientY >= gbox.top - 8 && clientY <= gbox.bottom + 8;
                    if (clientY < gbox.top - 8 || (inSameRow && clientX < gbox.left + (gbox.width / 2))) {
                        return gc;
                    }
                }
                return null;
            }
            var closestOffset = Number.NEGATIVE_INFINITY;
            var closestEl = null;
            for (var i = 0; i < cards.length; i++) {
                var c = cards[i];
                if (c === draggedCard || c.hidden) continue;
                var box = c.getBoundingClientRect();
                var offset = clientY - box.top - (box.height / 2);
                if (offset < 0 && offset > closestOffset) {
                    closestOffset = offset;
                    closestEl = c;
                }
            }
            return closestEl;
        }

        function computeCardIndex(zone, cardEl) {
            var cards = Array.prototype.slice.call(zone.querySelectorAll('[data-pm-task-card]'));
            return cards.indexOf(cardEl);
        }

        document.addEventListener('dragend', function () {
            clearDropIndicator();
            document.querySelectorAll('[data-pm-column].is-drag-over').forEach(function (c) {
                c.classList.remove('is-drag-over');
            });
        });

        document.querySelectorAll('[data-pm-dropzone]').forEach(function (zone) {
            var col = zone.closest('[data-pm-column]');
            zone.addEventListener('dragover', function (e) {
                e.preventDefault();
                if (e.dataTransfer) {
                    e.dataTransfer.dropEffect = 'move';
                }
                if (col) col.classList.add('is-drag-over');
                if (!draggedCard) return;

                var afterEl = getDropAfterElement(zone, e.clientX, e.clientY);
                if (col && col.classList.contains('is-docked')) {
                    clearDropIndicator();
                } else if (afterEl) {
                    zone.insertBefore(dropIndicator, afterEl);
                } else {
                    zone.appendChild(dropIndicator);
                }
            });
            zone.addEventListener('dragleave', function (e) {
                if (col && (!e.relatedTarget || !zone.contains(e.relatedTarget))) {
                    col.classList.remove('is-drag-over');
                    if (dropIndicator.parentNode === zone) {
                        clearDropIndicator();
                    }
                }
            });
            zone.addEventListener('drop', function (e) {
                e.preventDefault();
                if (col) col.classList.remove('is-drag-over');
                if (!draggedCard) {
                    clearDropIndicator();
                    return;
                }

                var targetSlug = zone.getAttribute('data-pm-dropzone');
                var targetName = (col && col.getAttribute('data-pm-col-name')) || targetSlug;
                var prevSlug = draggedCard.getAttribute('data-status');
                if (!targetSlug) {
                    clearDropIndicator();
                    return;
                }

                var cardRef = draggedCard;
                var prevZone = cardRef.parentNode;
                var prevNextSibling = cardRef.nextElementSibling;
                if (prevNextSibling === dropIndicator) {
                    prevNextSibling = dropIndicator.nextElementSibling;
                }
                var prevIndex = prevZone ? computeCardIndex(prevZone, cardRef) : -1;

                var afterEl = (col && col.classList.contains('is-docked')) ? null : getDropAfterElement(zone, e.clientX, e.clientY);
                clearDropIndicator();

                // Optimistically place card at exact target slot
                if (afterEl && afterEl !== cardRef) {
                    zone.insertBefore(cardRef, afterEl);
                } else if (!afterEl) {
                    zone.appendChild(cardRef);
                }

                var targetIndex = computeCardIndex(zone, cardRef);
                var sameColumn = targetSlug === prevSlug;

                // No-op if dropped back into exact same slot
                if (sameColumn && targetIndex === prevIndex) {
                    return;
                }

                var taskId = cardRef.getAttribute('data-pm-task-card');
                var ver = cardRef.getAttribute('data-version') || '1';

                cardRef.setAttribute('data-status', targetSlug);
                if (!sameColumn) {
                    syncListRowStatus(taskId, targetSlug);
                    refreshColumnCounts();
                }

                apiFetch('/tasks/' + encodeURIComponent(taskId), {
                    method: 'PATCH',
                    headers: { 'If-Match': '"v' + ver + '"' },
                    body: JSON.stringify({ status_slug: targetSlug, position: targetIndex })
                }).then(function (res) {
                    if (res && res.data && res.data.task && res.data.task.version) {
                        cardRef.setAttribute('data-version', String(res.data.task.version));
                    }
                    window.dispatchEvent(new CustomEvent('nexus:pm:task-updated', { detail: { taskId: taskId } }));
                    showBanner(sameColumn ? 'Work item reordered.' : ('Work item moved to ' + targetName + '.'), 'success');
                }).catch(function (err) {
                    // Rollback UI to exact previous slot on conflict or failure
                    if (prevZone) {
                        if (prevNextSibling && prevNextSibling.parentNode === prevZone) {
                            prevZone.insertBefore(cardRef, prevNextSibling);
                        } else {
                            prevZone.appendChild(cardRef);
                        }
                    }
                    cardRef.setAttribute('data-status', prevSlug || '');
                    syncListRowStatus(taskId, prevSlug || '');
                    refreshColumnCounts();
                    showBanner(err.message, 'error');
                });
            });
        });
    }

    // Column Focus / Expand Mode: double-click column header (or click Expand button) to expand
    // that column into a multi-column card grid while docking sibling columns to the sides.
    (function initColumnFocusMode() {
        var boardEl = document.getElementById('pmKanbanView');
        if (!boardEl) return;
        var columns = Array.prototype.slice.call(boardEl.querySelectorAll('[data-pm-column]'));
        if (columns.length < 2) return;

        var focusedSlug = '';

        function applyFocus(slug) {
            focusedSlug = slug || '';
            var isFocused = focusedSlug !== '';
            boardEl.classList.toggle('is-col-focused', isFocused);

            columns.forEach(function (col) {
                var cSlug = col.getAttribute('data-pm-column') || '';
                var cName = col.getAttribute('data-pm-col-name') || cSlug;
                var active = isFocused && cSlug === focusedSlug;
                var docked = isFocused && cSlug !== focusedSlug;

                col.classList.toggle('is-focused', active);
                col.classList.toggle('is-docked', docked);

                var btn = col.querySelector('[data-pm-col-expand]');
                if (btn) {
                    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
                    btn.setAttribute('aria-label', active ? ('Restore all columns from ' + cName) : ('Expand ' + cName + ' column'));
                    btn.setAttribute('title', active ? 'Restore all columns (Esc or double-click)' : 'Expand column (or double-click header)');
                }
            });
        }

        function toggleFocus(slug) {
            applyFocus(focusedSlug === slug ? '' : slug);
        }

        columns.forEach(function (col) {
            var slug = col.getAttribute('data-pm-column') || '';
            var head = col.querySelector('.pm-column-head');
            var btn = col.querySelector('[data-pm-col-expand]');

            if (btn) {
                btn.addEventListener('click', function (e) {
                    e.stopPropagation();
                    toggleFocus(slug);
                });
            }

            if (head) {
                head.addEventListener('dblclick', function (e) {
                    if (e.target && e.target.closest('button, a, input, select')) return;
                    toggleFocus(slug);
                });
            }

            // Double-clicking empty column background also toggles focus
            col.addEventListener('dblclick', function (e) {
                if (e.target && e.target.closest('[data-pm-task-card], button, a, input, select, .pm-column-head')) return;
                toggleFocus(slug);
            });

            // Single-clicking a docked side column smoothly switches focus to it
            col.addEventListener('click', function (e) {
                if (!col.classList.contains('is-docked')) return;
                if (e.target && e.target.closest('button')) return;
                applyFocus(slug);
            });
        });

        document.addEventListener('keydown', function (e) {
            if (e.key !== 'Escape' || !focusedSlug) return;
            var openModal = document.querySelector('.pm-modal:not([hidden]), .pm-drawer:not([hidden]), .nx-cmd-backdrop.is-open');
            if (openModal) return;
            applyFocus('');
        });
    })();

    // Inline Vetting Queue Approve / Decline controls for Admins & Project Owners
    document.addEventListener('click', function (e) {
        var btn = e.target && e.target.closest ? e.target.closest('[data-pm-vet-action]') : null;
        if (!btn) return;
        e.preventDefault();
        e.stopPropagation();

        var decision = btn.getAttribute('data-pm-vet-action');
        var taskId = btn.getAttribute('data-task-id');
        var card = btn.closest('[data-pm-task-card]');
        if (!taskId || (decision !== 'approve' && decision !== 'decline')) return;

        btn.disabled = true;
        apiFetch('/tasks/' + encodeURIComponent(taskId) + '/vet', {
            method: 'POST',
            body: JSON.stringify({ decision: decision, target_status: 'todo' })
        }).then(function (res) {
            var updated = res && res.data && res.data.task ? res.data.task : null;
            if (decision === 'approve' && card) {
                var targetSlug = (updated && updated.status_slug) ? updated.status_slug : 'todo';
                var targetZone = document.querySelector('[data-pm-dropzone="' + targetSlug.replace(/"/g, '') + '"]');
                card.classList.remove('pm-task-card--vetting-locked');
                card.setAttribute('data-vetting-locked', '0');
                card.setAttribute('draggable', canManage ? 'true' : 'false');
                card.setAttribute('data-status', targetSlug);
                if (updated && updated.version) {
                    card.setAttribute('data-version', String(updated.version));
                }
                var vetBar = card.querySelector('[data-pm-vet-bar]');
                if (vetBar && vetBar.parentNode) vetBar.parentNode.removeChild(vetBar);
                if (targetZone) targetZone.appendChild(card);
                syncListRowStatus(taskId, targetSlug);
                refreshColumnCounts();
                showBanner('Ticket approved and moved to ' + targetSlug.replace(/_/g, ' ') + '.', 'success');
            } else if (decision === 'decline' && card) {
                if (card.parentNode) card.parentNode.removeChild(card);
                var row = document.querySelector('[data-pm-task-row="' + taskId.replace(/"/g, '') + '"]');
                if (row && row.parentNode) row.parentNode.removeChild(row);
                refreshColumnCounts();
                showBanner('Ticket declined and removed from Vetting Queue.', 'success');
            }
        }).catch(function (err) {
            btn.disabled = false;
            showBanner(err.message || 'Vetting action failed.', 'error');
        });
    });

    // Build DOM card + row for newly created work items (zero innerHTML)
    function buildTaskCard(t) {
        var tid = String(t.id || '');
        var prio = String(t.priority || 'medium').toLowerCase().replace(/[^a-z]/g, '') || 'medium';
        var type = String(t.item_type || 'task');
        var slug = String(t.status_slug || 'todo');
        var labels = Array.isArray(t.labels) ? t.labels : [];
        var searchBlob = (String(t.task_key || '') + ' ' + String(t.title || '') + ' ' + labels.join(' ')).toLowerCase();

        var article = document.createElement('article');
        article.className = 'pm-task-card pm-task-card--' + prio;
        article.setAttribute('tabindex', '0');
        article.setAttribute('draggable', canManage ? 'true' : 'false');
        article.setAttribute('data-pm-task-card', tid);
        article.setAttribute('data-version', String(t.version || 1));
        article.setAttribute('data-status', slug);
        article.setAttribute('data-priority', prio);
        article.setAttribute('data-type', type);
        article.setAttribute('data-assignee', t.assignee_id ? String(t.assignee_id) : '');
        article.setAttribute('data-search', searchBlob);

        var top = document.createElement('div');
        top.className = 'pm-task-top';
        var keyBadge = document.createElement('span');
        keyBadge.className = 'pm-key-badge';
        keyBadge.textContent = String(t.task_key || '');
        top.appendChild(keyBadge);

        var typeChip = document.createElement('span');
        typeChip.className = 'pm-type-chip';
        typeChip.textContent = type;
        top.appendChild(typeChip);
        article.appendChild(top);

        var h3 = document.createElement('h3');
        h3.className = 'pm-task-title';
        h3.textContent = String(t.title || '');
        article.appendChild(h3);

        var foot = document.createElement('div');
        foot.className = 'pm-task-foot';
        var leftMeta = document.createElement('span');
        leftMeta.textContent = prio.toUpperCase() + (t.story_points !== null && t.story_points !== undefined ? ' • ' + String(t.story_points) + 'pt' : '');
        foot.appendChild(leftMeta);

        var rightMeta = document.createElement('span');
        rightMeta.textContent = resolveAssigneeLabel(t.assignee_id);
        foot.appendChild(rightMeta);
        article.appendChild(foot);

        bindCardInteractions(article);
        return article;
    }

    function buildTaskRow(t) {
        var tid = String(t.id || '');
        var prio = String(t.priority || 'medium').toLowerCase();
        var type = String(t.item_type || 'task');
        var slug = String(t.status_slug || 'todo');
        var labels = Array.isArray(t.labels) ? t.labels : [];
        var searchBlob = (String(t.task_key || '') + ' ' + String(t.title || '') + ' ' + labels.join(' ')).toLowerCase();

        var tr = document.createElement('tr');
        tr.setAttribute('tabindex', '0');
        tr.setAttribute('data-pm-task-row', tid);
        tr.setAttribute('data-priority', prio);
        tr.setAttribute('data-type', type);
        tr.setAttribute('data-assignee', t.assignee_id ? String(t.assignee_id) : '');
        tr.setAttribute('data-search', searchBlob);

        var tdKey = document.createElement('td');
        var keyBadge = document.createElement('span');
        keyBadge.className = 'pm-key-badge';
        keyBadge.textContent = String(t.task_key || '');
        tdKey.appendChild(keyBadge);
        tr.appendChild(tdKey);

        var tdType = document.createElement('td');
        var typeChip = document.createElement('span');
        typeChip.className = 'pm-type-chip';
        typeChip.textContent = type;
        tdType.appendChild(typeChip);
        tr.appendChild(tdType);

        var tdTitle = document.createElement('td');
        tdTitle.textContent = String(t.title || '');
        tr.appendChild(tdTitle);

        var tdStatus = document.createElement('td');
        tdStatus.setAttribute('data-pm-row-status', '');
        tdStatus.textContent = slug;
        tr.appendChild(tdStatus);

        var tdPrio = document.createElement('td');
        tdPrio.textContent = prio.toUpperCase();
        tr.appendChild(tdPrio);

        var tdAssignee = document.createElement('td');
        tdAssignee.textContent = resolveAssigneeLabel(t.assignee_id);
        tr.appendChild(tdAssignee);

        var tdPts = document.createElement('td');
        tdPts.textContent = (t.story_points !== null && t.story_points !== undefined) ? String(t.story_points) : '—';
        tr.appendChild(tdPts);

        bindRowInteractions(tr);
        return tr;
    }

    // Modal & Drawer dismissal (buttons, backdrop click, Escape key)
    function closeCreateModal() {
        if (!createModal || createModal.hidden) return;
        createModal.hidden = true;
        if (lastTriggerEl && typeof lastTriggerEl.focus === 'function') {
            lastTriggerEl.focus();
            lastTriggerEl = null;
        }
    }

    function closeDrawer() {
        if (!drawer || drawer.hidden) return;
        drawer.hidden = true;
        if (lastTriggerEl && typeof lastTriggerEl.focus === 'function') {
            lastTriggerEl.focus();
            lastTriggerEl = null;
        }
    }

    // ── Dynamic Ticket Helpers: Assignee Type Sync, Story Point Pills, Labels, Preview & Checklists ──
    function syncAssigneeSelectType(selectEl, hiddenEl) {
        if (!selectEl || !hiddenEl) return;
        var opt = selectEl.options[selectEl.selectedIndex];
        hiddenEl.value = (opt && opt.getAttribute('data-assignee-type')) || 'human';
    }

    var newAssigneeSel = document.getElementById('pmNewAssignee');
    var newAssigneeType = document.getElementById('pmNewAssigneeType');
    var editAssigneeSel = document.getElementById('pmEditAssignee');
    var editAssigneeType = document.getElementById('pmEditAssigneeType');

    if (newAssigneeSel) {
        newAssigneeSel.addEventListener('change', function () { syncAssigneeSelectType(newAssigneeSel, newAssigneeType); });
    }
    if (editAssigneeSel) {
        editAssigneeSel.addEventListener('change', function () { syncAssigneeSelectType(editAssigneeSel, editAssigneeType); });
    }

    function setSelectValueWithFallback(selectEl, val, fallbackLabel, fallbackType) {
        if (!selectEl) return;
        var v = val ? String(val) : '';
        var exists = false;
        Array.prototype.forEach.call(selectEl.options, function (opt) {
            if (opt.value === v) exists = true;
        });
        if (v && !exists) {
            var dyn = document.createElement('option');
            dyn.value = v;
            dyn.textContent = fallbackLabel || v;
            if (fallbackType) dyn.setAttribute('data-assignee-type', fallbackType);
            selectEl.appendChild(dyn);
        }
        selectEl.value = v;
    }

    // Quick Story Point pills
    document.querySelectorAll('[data-pm-pts-target]').forEach(function (group) {
        var targetId = group.getAttribute('data-pm-pts-target');
        var input = targetId ? document.getElementById(targetId) : null;
        if (!input) return;
        group.querySelectorAll('[data-pm-pts]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                if (input.disabled) return;
                input.value = btn.getAttribute('data-pm-pts') || '';
                group.querySelectorAll('[data-pm-pts]').forEach(function (b) {
                    b.classList.toggle('is-active', b === btn);
                });
            });
        });
        input.addEventListener('input', function () {
            group.querySelectorAll('[data-pm-pts]').forEach(function (b) {
                b.classList.toggle('is-active', b.getAttribute('data-pm-pts') === input.value.trim());
            });
        });
    });

    // Label chips renderer for Edit Drawer
    var editLabelsInput = document.getElementById('pmEditLabels');
    var editLabelChips = document.getElementById('pmEditLabelChips');
    function renderEditLabelChips() {
        if (!editLabelChips || !editLabelsInput) return;
        editLabelChips.replaceChildren();
        var items = editLabelsInput.value.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
        items.forEach(function (lbl, idx) {
            var chip = document.createElement('span');
            chip.className = 'pm-label-chip';
            var txt = document.createElement('span');
            txt.textContent = lbl;
            chip.appendChild(txt);
            if (canManage) {
                var rm = document.createElement('button');
                rm.type = 'button';
                rm.className = 'pm-label-chip-rm';
                rm.setAttribute('aria-label', 'Remove label ' + lbl);
                rm.textContent = '×';
                rm.addEventListener('click', function () {
                    items.splice(idx, 1);
                    editLabelsInput.value = items.join(', ');
                    renderEditLabelChips();
                });
                chip.appendChild(rm);
            }
            editLabelChips.appendChild(chip);
        });
    }
    if (editLabelsInput) {
        editLabelsInput.addEventListener('input', renderEditLabelChips);
    }

    // Safe DOM Formatted Preview for Description (zero innerHTML)
    var editDescTextarea = document.getElementById('pmEditDesc');
    var editDescPreview = document.getElementById('pmEditDescPreview');

    function appendInlineFormattedText(parent, text) {
        var parts = String(text || '').split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
        parts.forEach(function (part) {
            if (!part) return;
            if (part.length >= 2 && part.charAt(0) === '`' && part.charAt(part.length - 1) === '`') {
                var code = document.createElement('code');
                code.className = 'pm-inline-code';
                code.textContent = part.slice(1, -1);
                parent.appendChild(code);
            } else if (part.length >= 4 && part.slice(0, 2) === '**' && part.slice(-2) === '**') {
                var strong = document.createElement('strong');
                strong.textContent = part.slice(2, -2);
                parent.appendChild(strong);
            } else {
                parent.appendChild(document.createTextNode(part));
            }
        });
    }

    function setDescMode(mode) {
        document.querySelectorAll('[data-pm-desc-mode]').forEach(function (b) {
            b.classList.toggle('is-active', b.getAttribute('data-pm-desc-mode') === mode);
        });
        if (mode === 'preview') {
            renderFormattedDescription(editDescTextarea ? editDescTextarea.value : '', editDescPreview);
            if (editDescTextarea) editDescTextarea.hidden = true;
            if (editDescPreview) editDescPreview.hidden = false;
        } else {
            if (editDescPreview) editDescPreview.hidden = true;
            if (editDescTextarea) editDescTextarea.hidden = false;
        }
    }

    function renderFormattedDescription(rawText, container) {
        if (!container) return;
        container.replaceChildren();
        var text = String(rawText || '').trim();
        if (!text) {
            var empty = document.createElement('p');
            empty.className = 'small text-muted';
            empty.textContent = 'No description provided.';
            container.appendChild(empty);
            return;
        }
        var lines = text.split(/\r?\n/);
        var currentUl = null;
        lines.forEach(function (line) {
            var trimmed = line.trim();
            if (!trimmed) {
                currentUl = null;
                return;
            }
            if (/^#{1,3}\s+/.test(trimmed)) {
                currentUl = null;
                var h = document.createElement('h4');
                h.className = 'pm-md-heading';
                appendInlineFormattedText(h, trimmed.replace(/^#{1,3}\s+/, ''));
                container.appendChild(h);
                return;
            }
            if (/^[-*]\s+/.test(trimmed)) {
                if (!currentUl) {
                    currentUl = document.createElement('ul');
                    currentUl.className = 'pm-md-list';
                    container.appendChild(currentUl);
                }
                var li = document.createElement('li');
                appendInlineFormattedText(li, trimmed.replace(/^[-*]\s+/, ''));
                currentUl.appendChild(li);
                return;
            }
            currentUl = null;
            var p = document.createElement('p');
            p.className = 'pm-md-para';
            appendInlineFormattedText(p, trimmed);
            container.appendChild(p);
        });
    }

    document.querySelectorAll('[data-pm-desc-mode]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            setDescMode(btn.getAttribute('data-pm-desc-mode') || 'preview');
        });
    });

    // Dynamic Acceptance Criteria: Bidirectional Text <-> Interactive Checkboxes
    function parseChecklistItems(rawText) {
        var lines = String(rawText || '').split(/\r?\n/);
        var items = [];
        lines.forEach(function (line) {
            var t = line.trim();
            if (!t) return;
            var m = t.match(/^[-*]\s*\[([xX ])\]\s*(.*)$/);
            if (m) {
                items.push({ checked: m[1].toLowerCase() === 'x', text: m[2].trim() });
            } else {
                items.push({ checked: false, text: t.replace(/^[-*]\s+/, '') });
            }
        });
        return items;
    }

    function serializeChecklistItems(items) {
        return items.map(function (it) {
            return '- [' + (it.checked ? 'x' : ' ') + '] ' + it.text;
        }).join('\n');
    }

    function renderChecklistForScope(scope) {
        var textarea = document.getElementById(scope === 'new' ? 'pmNewAc' : 'pmEditAc');
        var listEl = document.getElementById(scope === 'new' ? 'pmNewAcChecklist' : 'pmEditAcChecklist');
        var progressEl = scope === 'edit' ? document.getElementById('pmEditAcProgress') : null;
        if (!textarea || !listEl) return;

        var items = parseChecklistItems(textarea.value);
        listEl.replaceChildren();

        var doneCount = items.filter(function (i) { return i.checked; }).length;
        if (progressEl) {
            if (items.length > 0) {
                progressEl.textContent = doneCount + '/' + items.length + ' done';
                progressEl.hidden = false;
            } else {
                progressEl.hidden = true;
            }
        }

        if (!items.length) {
            var empty = document.createElement('div');
            empty.className = 'small text-muted';
            empty.textContent = 'No checklist items yet. Add one below or switch to Text mode.';
            listEl.appendChild(empty);
            return;
        }

        items.forEach(function (item, idx) {
            var row = document.createElement('div');
            row.className = 'pm-check-row' + (item.checked ? ' is-checked' : '');

            var cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.className = 'pm-check-box';
            cb.checked = item.checked;
            cb.disabled = (scope === 'edit' && !canManage);
            cb.addEventListener('change', function () {
                items[idx].checked = cb.checked;
                textarea.value = serializeChecklistItems(items);
                renderChecklistForScope(scope);
            });
            row.appendChild(cb);

            var label = document.createElement('span');
            label.className = 'pm-check-text' + (item.checked ? ' is-done' : '');
            appendInlineFormattedText(label, item.text);
            row.appendChild(label);

            if (scope === 'new' || canManage) {
                var rm = document.createElement('button');
                rm.type = 'button';
                rm.className = 'pm-check-rm';
                rm.setAttribute('aria-label', 'Remove item');
                rm.title = 'Remove item';
                rm.textContent = '×';
                rm.addEventListener('click', function () {
                    items.splice(idx, 1);
                    textarea.value = serializeChecklistItems(items);
                    renderChecklistForScope(scope);
                });
                row.appendChild(rm);
            }
            listEl.appendChild(row);
        });
    }

    function setAcMode(scope, mode) {
        var textarea = document.getElementById(scope === 'new' ? 'pmNewAc' : 'pmEditAc');
        var wrap = document.getElementById(scope === 'new' ? 'pmNewAcChecklistWrap' : 'pmEditAcChecklistWrap');
        document.querySelectorAll('[data-pm-ac-scope="' + scope + '"]').forEach(function (b) {
            b.classList.toggle('is-active', b.getAttribute('data-pm-ac-mode') === mode);
        });
        if (mode === 'checklist') {
            renderChecklistForScope(scope);
            if (textarea) textarea.hidden = true;
            if (wrap) wrap.hidden = false;
        } else {
            if (wrap) wrap.hidden = true;
            if (textarea) textarea.hidden = false;
        }
    }

    document.querySelectorAll('[data-pm-ac-mode]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var scope = btn.getAttribute('data-pm-ac-scope') || 'edit';
            var mode = btn.getAttribute('data-pm-ac-mode') || 'text';
            setAcMode(scope, mode);
        });
    });

    function bindChecklistAdd(scope) {
        var input = document.getElementById(scope === 'new' ? 'pmNewAcAddInput' : 'pmEditAcAddInput');
        var addBtn = document.getElementById(scope === 'new' ? 'pmNewAcAddBtn' : 'pmEditAcAddBtn');
        var textarea = document.getElementById(scope === 'new' ? 'pmNewAc' : 'pmEditAc');
        if (!input || !addBtn || !textarea) return;

        function addItem() {
            var val = input.value.trim();
            if (!val) return;
            var items = parseChecklistItems(textarea.value);
            items.push({ checked: false, text: val });
            textarea.value = serializeChecklistItems(items);
            input.value = '';
            renderChecklistForScope(scope);
            input.focus();
        }
        addBtn.addEventListener('click', addItem);
        input.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') {
                e.preventDefault();
                addItem();
            }
        });
    }
    bindChecklistAdd('new');
    bindChecklistAdd('edit');

    if (openCreateBtn && createModal) {
        openCreateBtn.addEventListener('click', function () {
            lastTriggerEl = openCreateBtn;
            showBoxError(createError, '');
            if (createForm) createForm.reset();
            syncAssigneeSelectType(newAssigneeSel, newAssigneeType);
            setAcMode('new', 'checklist');
            createModal.hidden = false;
            var titleInput = document.getElementById('pmNewTitle');
            if (titleInput) titleInput.focus();
        });
    }

    document.querySelectorAll('[data-pm-close-task-modal]').forEach(function (btn) {
        btn.addEventListener('click', closeCreateModal);
    });

    document.querySelectorAll('[data-pm-close-drawer]').forEach(function (btn) {
        btn.addEventListener('click', closeDrawer);
    });

    var drawerExpandBtn = document.getElementById('pmDrawerExpandBtn');
    var taskDialog = document.getElementById('pmTaskDialog');
    if (drawerExpandBtn && taskDialog) {
        drawerExpandBtn.addEventListener('click', function () {
            var expanded = taskDialog.classList.toggle('is-expanded');
            drawerExpandBtn.setAttribute('aria-pressed', expanded ? 'true' : 'false');
            drawerExpandBtn.textContent = expanded ? 'Compact' : 'Expand';
        });
    }

    if (createModal) {
        createModal.addEventListener('click', function (e) {
            if (e.target === createModal) closeCreateModal();
        });
    }

    if (drawer) {
        drawer.addEventListener('click', function (e) {
            if (e.target === drawer) closeDrawer();
        });
    }

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            if (createModal && !createModal.hidden) {
                e.preventDefault();
                closeCreateModal();
            } else if (drawer && !drawer.hidden) {
                e.preventDefault();
                closeDrawer();
            }
        }
    });

    // Create Work Item submission
    if (createForm) {
        createForm.addEventListener('submit', function (e) {
            e.preventDefault();
            showBoxError(createError, '');
            var fd = new FormData(createForm);
            var title = String(fd.get('title') || '').trim();
            if (title.length < 2) {
                showBoxError(createError, 'Title must be at least 2 characters.');
                return;
            }
            syncAssigneeSelectType(newAssigneeSel, newAssigneeType);
            var rawLabels = String(fd.get('labels') || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);
            var pts = String(fd.get('story_points') || '').trim();
            var assigneeVal = String(fd.get('assignee_id') || '').trim();
            var payload = {
                title: title,
                item_type: String(fd.get('item_type') || 'task'),
                priority: String(fd.get('priority') || 'medium'),
                status_slug: String(fd.get('status_slug') || 'todo'),
                assignee_id: assigneeVal !== '' ? assigneeVal : null,
                assignee_type: assigneeVal !== '' ? (newAssigneeType ? newAssigneeType.value : 'human') : 'human',
                due_date: String(fd.get('due_date') || '').trim() || null,
                sprint_id: String(fd.get('sprint_id') || '').trim() || null,
                parent_id: String(fd.get('parent_id') || '').trim() || null,
                description: String(fd.get('description') || '').trim(),
                acceptance_criteria: String(fd.get('acceptance_criteria') || '').trim(),
                story_points: pts !== '' ? parseInt(pts, 10) : null,
                labels: rawLabels
            };

            var idemKey = 'ui-create-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8);
            setBtnLoading(createSubmitBtn, true, 'Creating...');
            apiFetch('/projects/' + encodeURIComponent(projectId) + '/tasks', {
                method: 'POST',
                headers: { 'Idempotency-Key': idemKey },
                body: JSON.stringify(payload)
            }).then(function (res) {
                var created = res && res.data && res.data.task ? res.data.task : null;
                if (!created || !created.id) {
                    throw new Error('Work item creation did not return a task record.');
                }
                taskLabelMap[created.id] = created.task_key + ' — ' + created.title;

                var zone = document.querySelector('[data-pm-dropzone="' + created.status_slug.replace(/"/g, '') + '"]');
                if (zone) {
                    zone.appendChild(buildTaskCard(created));
                }
                if (listBody) {
                    listBody.appendChild(buildTaskRow(created));
                }
                if (depTarget) {
                    var opt = document.createElement('option');
                    opt.value = created.id;
                    opt.textContent = created.task_key + ' — ' + created.title;
                    depTarget.appendChild(opt);
                }
                applyFilters();
                closeCreateModal();
                showBanner('Work item ' + created.task_key + ' created.', 'success');
            }).catch(function (err) {
                showBoxError(createError, err.message);
            }).then(function () {
                setBtnLoading(createSubmitBtn, false);
            });
        });
    }

    // Task Detail Drawer
    function renderDependencies(deps) {
        if (!depList) return;
        depList.replaceChildren();
        var all = [];
        (deps.blocks || []).forEach(function (d) {
            var targetLabel = taskLabelMap[d.blocked_task_id] || d.blocked_task_id;
            all.push({ edge: d, label: 'Blocks → ' + targetLabel });
        });
        (deps.blocked_by || []).forEach(function (d) {
            var blockerLabel = taskLabelMap[d.blocker_task_id] || d.blocker_task_id;
            all.push({ edge: d, label: 'Blocked by ← ' + blockerLabel });
        });

        if (!all.length) {
            var empty = document.createElement('div');
            empty.className = 'small text-muted';
            empty.textContent = 'No dependency edges configured.';
            depList.appendChild(empty);
            return;
        }

        all.forEach(function (item) {
            var row = document.createElement('div');
            row.className = 'pm-dep-item';

            var span = document.createElement('span');
            span.textContent = item.label;
            row.appendChild(span);

            if (canManage) {
                var rm = document.createElement('button');
                rm.type = 'button';
                rm.className = 'pm-btn pm-btn-danger pm-btn-sm';
                rm.textContent = 'Remove';
                rm.addEventListener('click', function () {
                    if (!activeTask) return;
                    setBtnLoading(rm, true, 'Removing...');
                    apiFetch('/tasks/' + encodeURIComponent(activeTask.id) + '/dependencies/' + encodeURIComponent(item.edge.id), {
                        method: 'DELETE'
                    }).then(function () {
                        openTaskDrawer(activeTask.id);
                    }).catch(function (err) {
                        showBoxError(drawerError, err.message);
                        setBtnLoading(rm, false);
                    });
                });
                row.appendChild(rm);
            }
            depList.appendChild(row);
        });
    }

    function syncDepTargetOptions(currentTaskId) {
        if (!depTarget) return;
        Array.prototype.forEach.call(depTarget.options, function (opt) {
            if (!opt.value) return;
            var isSelf = opt.value === String(currentTaskId);
            opt.disabled = isSelf;
            opt.hidden = isSelf;
        });
        if (depTarget.value === String(currentTaskId)) {
            depTarget.value = '';
        }
    }

    function openTaskDrawer(taskId) {
        showBoxError(drawerError, '');
        apiFetch('/tasks/' + encodeURIComponent(taskId), { method: 'GET' })
            .then(function (res) {
                var t = res.data.task;
                activeTask = t;
                taskLabelMap[t.id] = t.task_key + ' — ' + t.title;
                if (drawerTitle) drawerTitle.textContent = 'v' + t.version;
                renderTicketGitPanel(t, res.data.linked_git_repo || null);
                if (editForm) {
                    editForm.elements['title'].value = t.title || '';
                    editForm.elements['status_slug'].value = t.status_slug || 'todo';
                    syncStatusStepper(t.status_slug || 'todo');
                    editForm.elements['priority'].value = t.priority || 'medium';
                    editForm.elements['item_type'].value = t.item_type || 'task';
                    editForm.elements['story_points'].value = (t.story_points !== null && t.story_points !== undefined) ? String(t.story_points) : '';
                    setSelectValueWithFallback(editAssigneeSel, t.assignee_id || '', resolveAssigneeLabel(t.assignee_id), t.assignee_type || 'human');
                    syncAssigneeSelectType(editAssigneeSel, editAssigneeType);
                    if (editForm.elements['start_date']) {
                        editForm.elements['start_date'].value = t.start_date ? String(t.start_date).slice(0, 10) : '';
                    }
                    if (editForm.elements['due_date']) {
                        editForm.elements['due_date'].value = t.due_date ? String(t.due_date).slice(0, 10) : '';
                    }
                    if (editForm.elements['progress_pct']) {
                        editForm.elements['progress_pct'].value = (t.progress_pct !== null && t.progress_pct !== undefined) ? String(t.progress_pct) : '0';
                    }
                    if (editForm.elements['estimated_hours']) {
                        editForm.elements['estimated_hours'].value = (t.estimated_hours !== null && t.estimated_hours !== undefined) ? String(t.estimated_hours) : '';
                    }
                    if (editForm.elements['is_milestone']) {
                        editForm.elements['is_milestone'].checked = Boolean(t.is_milestone);
                    }
                    if (editForm.elements['sprint_id']) {
                        editForm.elements['sprint_id'].value = t.sprint_id || '';
                    }
                    if (editForm.elements['parent_id']) {
                        var parentSel = editForm.elements['parent_id'];
                        Array.prototype.forEach.call(parentSel.options, function (opt) {
                            if (!opt.value) return;
                            opt.disabled = opt.value === String(t.id);
                            opt.hidden = opt.value === String(t.id);
                        });
                        parentSel.value = t.parent_id || '';
                    }
                    editForm.elements['description'].value = t.description || '';
                    editForm.elements['acceptance_criteria'].value = t.acceptance_criteria || '';
                    editForm.elements['labels'].value = (t.labels || []).join(', ');
                    renderEditLabelChips();

                    // Highlight active story-point pill
                    var ptsVal = editForm.elements['story_points'].value.trim();
                    document.querySelectorAll('[data-pm-pts-target="pmEditPoints"] [data-pm-pts]').forEach(function (b) {
                        b.classList.toggle('is-active', b.getAttribute('data-pm-pts') === ptsVal);
                    });

                    // Default Description to Formatted Preview and Acceptance Criteria to Checkboxes
                    setDescMode('preview');
                    setAcMode('edit', 'checklist');
                }
                syncDepTargetOptions(t.id);
                renderDependencies(res.data.dependencies || { blocks: [], blocked_by: [] });
                if (drawer) drawer.hidden = false;
                window.dispatchEvent(new CustomEvent('nexus:pm:task-opened', { detail: { taskId: t.id } }));
            })
            .catch(function (err) {
                showBanner(err.message, 'error');
            });
    }

    if (editForm && canManage) {
        editForm.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!activeTask) return;
            showBoxError(drawerError, '');
            var fd = new FormData(editForm);
            syncAssigneeSelectType(editAssigneeSel, editAssigneeType);
            var rawLabels = String(fd.get('labels') || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);
            var pts = String(fd.get('story_points') || '').trim();
            var editAssigneeVal = String(fd.get('assignee_id') || '').trim();
            var progVal = String(fd.get('progress_pct') || '').trim();
            var estVal = String(fd.get('estimated_hours') || '').trim();
            var payload = {
                title: String(fd.get('title') || '').trim(),
                status_slug: String(fd.get('status_slug') || 'todo'),
                priority: String(fd.get('priority') || 'medium'),
                item_type: String(fd.get('item_type') || 'task'),
                story_points: pts !== '' ? parseInt(pts, 10) : null,
                assignee_id: editAssigneeVal !== '' ? editAssigneeVal : null,
                assignee_type: editAssigneeVal !== '' ? (editAssigneeType ? editAssigneeType.value : 'human') : 'human',
                start_date: String(fd.get('start_date') || '').trim() || null,
                due_date: String(fd.get('due_date') || '').trim() || null,
                progress_pct: progVal !== '' ? parseInt(progVal, 10) : 0,
                estimated_hours: estVal !== '' ? parseFloat(estVal) : null,
                is_milestone: Boolean(editForm.elements['is_milestone'] && editForm.elements['is_milestone'].checked),
                sprint_id: String(fd.get('sprint_id') || '').trim() || null,
                parent_id: String(fd.get('parent_id') || '').trim() || null,
                description: String(fd.get('description') || '').trim(),
                acceptance_criteria: String(fd.get('acceptance_criteria') || '').trim(),
                labels: rawLabels
            };

            setBtnLoading(editSubmitBtn, true, 'Saving...');
            apiFetch('/tasks/' + encodeURIComponent(activeTask.id), {
                method: 'PATCH',
                headers: { 'If-Match': '"v' + String(activeTask.version || 1) + '"' },
                body: JSON.stringify(payload)
            }).then(function () {
                closeDrawer();
                window.location.reload();
            }).catch(function (err) {
                showBoxError(drawerError, err.message);
                setBtnLoading(editSubmitBtn, false);
            });
        });
    }

    if (deleteTaskBtn && canManage) {
        deleteTaskBtn.addEventListener('click', function () {
            if (!activeTask) return;
            if (!window.confirm('Soft-delete work item ' + activeTask.task_key + '?')) return;
            var delId = String(activeTask.id);
            var delKey = String(activeTask.task_key);
            setBtnLoading(deleteTaskBtn, true, 'Deleting...');
            apiFetch('/tasks/' + encodeURIComponent(delId), { method: 'DELETE' })
                .then(function () {
                    document.querySelectorAll('[data-pm-task-card]').forEach(function (c) {
                        if (c.getAttribute('data-pm-task-card') === delId) c.remove();
                    });
                    document.querySelectorAll('[data-pm-task-row]').forEach(function (r) {
                        if (r.getAttribute('data-pm-task-row') === delId) r.remove();
                    });
                    if (depTarget) {
                        Array.prototype.forEach.call(depTarget.options, function (opt) {
                            if (opt.value === delId) opt.remove();
                        });
                    }
                    activeTask = null;
                    closeDrawer();
                    refreshColumnCounts();
                    showBanner('Work item ' + delKey + ' deleted.', 'success');
                })
                .catch(function (err) {
                    showBoxError(drawerError, err.message);
                })
                .then(function () {
                    setBtnLoading(deleteTaskBtn, false);
                });
        });
    }

    if (depForm && canManage) {
        depForm.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!activeTask) return;
            showBoxError(drawerError, '');
            var fd = new FormData(depForm);
            var targetId = String(fd.get('target_task_id') || '');
            if (!targetId || targetId === String(activeTask.id)) {
                showBoxError(drawerError, 'Select a different work item as the dependency target.');
                return;
            }
            var payload = {
                direction: String(fd.get('direction') || 'blocks'),
                target_task_id: targetId
            };
            setBtnLoading(depSubmitBtn, true, 'Adding...');
            apiFetch('/tasks/' + encodeURIComponent(activeTask.id) + '/dependencies', {
                method: 'POST',
                body: JSON.stringify(payload)
            }).then(function () {
                depForm.reset();
                openTaskDrawer(activeTask.id);
            }).catch(function (err) {
                showBoxError(drawerError, err.message);
            }).then(function () {
                setBtnLoading(depSubmitBtn, false);
            });
        });
    }

    var ticketIdBadge = document.getElementById('pmTicketIdBadge');
    var copyTicketIdBtn = document.getElementById('pmCopyTicketIdBtn');
    var gitTicketIdEl = document.getElementById('pmGitTicketId');
    var gitRepoLabelEl = document.getElementById('pmGitRepoLabel');
    var gitActiveWrap = document.getElementById('pmGitActiveBranchWrap');
    var gitActiveNameEl = document.getElementById('pmGitActiveBranchName');
    var gitActiveBaseEl = document.getElementById('pmGitActiveBranchBase');
    var gitCopyCheckoutBtn = document.getElementById('pmCopyCheckoutBtn');
    var gitOpenWsLink = document.getElementById('pmOpenGitWorkspaceLink');
    var gitOpenRemoteLink = document.getElementById('pmOpenGitRemoteLink');
    var gitControlsEl = document.getElementById('pmGitBranchControls');
    var gitBranchInput = document.getElementById('pmGitBranchInput');
    var gitBaseInput = document.getElementById('pmGitBaseBranchInput');
    var gitGenBtn = document.getElementById('pmGenerateBranchBtn');
    var gitLinkOnlyBtn = document.getElementById('pmLinkBranchOnlyBtn');
    var gitUnlinkedHint = document.getElementById('pmGitBranchUnlinkedHint');
    var gitBranchMsg = document.getElementById('pmGitBranchMsg');
    var activeLinkedGitRepo = null;

    function setGitBranchMsg(text, isError) {
        if (!gitBranchMsg) return;
        gitBranchMsg.textContent = text || '';
        gitBranchMsg.className = 'small ' + (isError ? 'pm-git-msg-error' : 'pm-git-msg-ok');
        gitBranchMsg.hidden = !text;
    }

    function updateCardBranchBadge(taskId, branchName) {
        var card = document.querySelector('[data-pm-task-card="' + taskId.replace(/"/g, '\\"') + '"]');
        if (!card) return;
        var row = card.querySelector('[data-pm-card-branch]');
        if (!branchName) {
            if (row) row.remove();
            return;
        }
        if (!row) {
            row = document.createElement('div');
            row.className = 'pm-card-branch-row';
            row.setAttribute('data-pm-card-branch', '');
            var titleEl = card.querySelector('.pm-task-title');
            if (titleEl && titleEl.nextSibling) {
                card.insertBefore(row, titleEl.nextSibling);
            } else {
                card.appendChild(row);
            }
        }
        while (row.firstChild) row.removeChild(row.firstChild);
        var chip = document.createElement('span');
        chip.className = 'pm-branch-chip';
        chip.title = 'Git branch: ' + branchName;
        chip.textContent = '⎇ ' + branchName;
        row.appendChild(chip);
    }

    function renderTicketGitPanel(task, linkedRepo) {
        activeLinkedGitRepo = linkedRepo || null;
        var ticketKey = String((task && task.task_key) ? task.task_key : '');
        if (ticketIdBadge) ticketIdBadge.textContent = ticketKey || '—';
        if (gitTicketIdEl) gitTicketIdEl.textContent = ticketKey || '—';
        setGitBranchMsg('', false);

        var branchName = task && task.git_branch ? String(task.git_branch) : '';
        var branchInfo = (task && task.git_branch_info && typeof task.git_branch_info === 'object') ? task.git_branch_info : null;

        if (linkedRepo && linkedRepo.id) {
            if (gitRepoLabelEl) {
                gitRepoLabelEl.textContent = 'Repo: ' + (linkedRepo.name || linkedRepo.id) + ' (' + String(linkedRepo.provider || 'git').toUpperCase() + ' • default: ' + (linkedRepo.default_branch || 'main') + ')';
            }
            if (gitUnlinkedHint) gitUnlinkedHint.hidden = true;
            if (gitControlsEl) gitControlsEl.hidden = false;
            if (gitBranchInput) gitBranchInput.value = branchName || ticketKey;
            if (gitBaseInput) gitBaseInput.value = (branchInfo && branchInfo.base_branch) ? String(branchInfo.base_branch) : String(linkedRepo.default_branch || 'main');
        } else {
            if (gitRepoLabelEl) gitRepoLabelEl.textContent = 'No Git repository linked to this project.';
            if (gitUnlinkedHint) gitUnlinkedHint.hidden = false;
            if (gitControlsEl) gitControlsEl.hidden = true;
        }

        if (branchName && gitActiveWrap) {
            gitActiveWrap.hidden = false;
            if (gitActiveNameEl) gitActiveNameEl.textContent = '⎇ ' + branchName;
            if (gitActiveBaseEl) {
                gitActiveBaseEl.textContent = (branchInfo && branchInfo.base_branch) ? ('from ' + branchInfo.base_branch) : '';
            }
            var targetRepoId = (branchInfo && branchInfo.repo_id) ? String(branchInfo.repo_id) : (linkedRepo && linkedRepo.id ? String(linkedRepo.id) : '');
            if (gitOpenWsLink) {
                if (targetRepoId) {
                    gitOpenWsLink.href = appBase + '/git?repo=' + encodeURIComponent(targetRepoId) + '&ref=' + encodeURIComponent(branchName);
                    gitOpenWsLink.hidden = false;
                } else {
                    gitOpenWsLink.hidden = true;
                }
            }
            if (gitOpenRemoteLink) {
                var htmlUrl = (branchInfo && branchInfo.html_url) ? String(branchInfo.html_url) : '';
                if (htmlUrl && /^https?:\/\//i.test(htmlUrl)) {
                    gitOpenRemoteLink.href = htmlUrl;
                    gitOpenRemoteLink.hidden = false;
                } else {
                    gitOpenRemoteLink.hidden = true;
                }
            }
        } else if (gitActiveWrap) {
            gitActiveWrap.hidden = true;
        }
    }

    function submitTicketBranch(linkOnly) {
        if (!activeTask || !activeTask.id) return;
        var branchName = gitBranchInput ? gitBranchInput.value.trim() : (activeTask.task_key || '');
        var baseBranch = gitBaseInput ? gitBaseInput.value.trim() : '';
        if (!branchName) {
            setGitBranchMsg('Enter a branch name (or use the Ticket ID).', true);
            return;
        }
        setGitBranchMsg('', false);
        var btn = linkOnly ? gitLinkOnlyBtn : gitGenBtn;
        setBtnLoading(btn, true, linkOnly ? 'Linking...' : 'Generating...');
        apiFetch('/tasks/' + encodeURIComponent(activeTask.id) + '/branch', {
            method: 'POST',
            body: JSON.stringify({
                branch_name: branchName,
                base_branch: baseBranch || undefined,
                link_only: Boolean(linkOnly)
            })
        }).then(function (res) {
            var data = res && res.data ? res.data : {};
            if (data.task) {
                activeTask = data.task;
                if (drawerTitle) drawerTitle.textContent = 'v' + activeTask.version;
                renderTicketGitPanel(activeTask, activeLinkedGitRepo);
                updateCardBranchBadge(activeTask.id, activeTask.git_branch || branchName);
            }
            setGitBranchMsg((res && res.message) ? res.message : ('Branch ' + branchName + ' ready.'), false);
            showBanner((res && res.message) ? res.message : ('Branch ' + branchName + ' linked.'), 'success');
        }).catch(function (err) {
            setGitBranchMsg(err.message || 'Failed to generate branch.', true);
        }).then(function () {
            setBtnLoading(btn, false);
        });
    }

    if (copyTicketIdBtn) {
        copyTicketIdBtn.addEventListener('click', function () {
            var key = activeTask && activeTask.task_key ? String(activeTask.task_key) : '';
            if (!key) return;
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(key).then(function () {
                    showBanner('Copied Ticket ID: ' + key, 'success');
                });
            }
        });
    }

    if (gitCopyCheckoutBtn) {
        gitCopyCheckoutBtn.addEventListener('click', function () {
            var br = activeTask && activeTask.git_branch ? String(activeTask.git_branch) : '';
            if (!br) return;
            var info = (activeTask.git_branch_info && typeof activeTask.git_branch_info === 'object') ? activeTask.git_branch_info : {};
            var cmd = info.linked_only ? ('git checkout -b ' + br) : ('git fetch origin && git checkout ' + br);
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(cmd).then(function () {
                    showBanner('Copied: ' + cmd, 'success');
                });
            }
        });
    }

    if (gitGenBtn) {
        gitGenBtn.addEventListener('click', function () { submitTicketBranch(false); });
    }
    if (gitLinkOnlyBtn) {
        gitLinkOnlyBtn.addEventListener('click', function () { submitTicketBranch(true); });
    }

    var copyBriefBtn = document.getElementById('pmCopyAgentBriefBtn');
    if (copyBriefBtn) {
        copyBriefBtn.addEventListener('click', function () {
            if (!activeTask || !activeTask.id) return;
            setBtnLoading(copyBriefBtn, true, 'Building...');
            apiFetch('/projects/' + encodeURIComponent(projectId) + '/tasks/' + encodeURIComponent(activeTask.id) + '/agent-brief', {
                method: 'GET'
            }).then(function (res) {
                var promptText = (res && res.data && (res.data.prompt || res.data.markdown || res.data.brief)) ? String(res.data.prompt || res.data.markdown || res.data.brief) : '';
                if (!promptText) {
                    throw new Error('Agent brief response was empty.');
                }
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    return navigator.clipboard.writeText(promptText).then(function () {
                        showBanner('MCP Agent Brief copied to clipboard for ' + (activeTask.task_key || 'ticket') + '.', 'success');
                    });
                }
                showBanner('Agent Brief generated for ' + (activeTask.task_key || 'ticket') + '.', 'success');
            }).catch(function (err) {
                showBoxError(drawerError, err.message || 'Could not generate Agent Brief.');
            }).then(function () {
                setBtnLoading(copyBriefBtn, false);
            });
        });
    }

    // ── NEXUS-6: Board Card Density Switcher (Comfortable / Compact) ─────────
    var densityButtons = Array.prototype.slice.call(document.querySelectorAll('[data-pm-density]'));
    function applyBoardDensity(mode) {
        var nextMode = mode === 'compact' ? 'compact' : 'comfortable';
        var isCompact = nextMode === 'compact';
        if (kanbanView) {
            kanbanView.classList.toggle('is-compact', isCompact);
        }
        if (listView) {
            listView.classList.toggle('is-compact', isCompact);
        }
        densityButtons.forEach(function (btn) {
            var active = btn.getAttribute('data-pm-density') === nextMode;
            btn.classList.toggle('is-active', active);
            btn.setAttribute('aria-pressed', active ? 'true' : 'false');
        });
        try {
            window.localStorage.setItem('nexus_pm_board_density', nextMode);
        } catch (e) {}
    }
    if (densityButtons.length) {
        var savedDensity = 'comfortable';
        try {
            savedDensity = window.localStorage.getItem('nexus_pm_board_density') || 'comfortable';
        } catch (e) {}
        applyBoardDensity(savedDensity);
        densityButtons.forEach(function (btn) {
            btn.addEventListener('click', function () {
                applyBoardDensity(btn.getAttribute('data-pm-density') || 'comfortable');
            });
        });
    }

    // ── NEXUS-14: Interactive Task Drawer Status Stepper ─────────────────────
    var stepperBtns = Array.prototype.slice.call(document.querySelectorAll('[data-pm-step-status]'));
    function syncStatusStepper(activeSlug) {
        var slug = String(activeSlug || '');
        var reached = false;
        stepperBtns.forEach(function (btn) {
            var s = btn.getAttribute('data-pm-step-status') || '';
            var isCurrent = s === slug;
            btn.classList.toggle('is-active', isCurrent);
            btn.classList.toggle('is-completed', !reached && !isCurrent && slug !== '');
            btn.setAttribute('aria-pressed', isCurrent ? 'true' : 'false');
            if (isCurrent) reached = true;
        });
    }
    if (editForm && editForm.elements['status_slug']) {
        editForm.elements['status_slug'].addEventListener('change', function () {
            syncStatusStepper(editForm.elements['status_slug'].value);
        });
    }
    stepperBtns.forEach(function (btn) {
        btn.addEventListener('click', function () {
            var nextSlug = btn.getAttribute('data-pm-step-status') || '';
            if (!nextSlug || !activeTask) return;
            if (editForm && editForm.elements['status_slug']) {
                editForm.elements['status_slug'].value = nextSlug;
            }
            syncStatusStepper(nextSlug);
            apiFetch('/tasks/' + encodeURIComponent(activeTask.id), {
                method: 'PATCH',
                body: JSON.stringify({ status_slug: nextSlug, version: activeTask.version })
            }).then(function (res) {
                if (res && res.data && res.data.task) {
                    activeTask = res.data.task;
                    if (drawerTitle) drawerTitle.textContent = 'v' + activeTask.version;
                    var cardEl = document.querySelector('[data-pm-task-card="' + activeTask.id + '"]');
                    var targetZone = document.querySelector('[data-pm-dropzone="' + nextSlug + '"]');
                    if (cardEl && targetZone) {
                        cardEl.setAttribute('data-status', nextSlug);
                        cardEl.setAttribute('data-version', String(activeTask.version));
                        targetZone.appendChild(cardEl);
                        if (typeof updateColumnCounters === 'function') {
                            updateColumnCounters();
                        }
                    }
                    window.dispatchEvent(new CustomEvent('nexus:pm:task-updated', { detail: { taskId: activeTask.id } }));
                }
            }).catch(function (err) {
                showBoxError(drawerError, err.message || 'Failed to update status.');
            });
        });
    });

    window.NexusPmBoard = {
        openTask: openTaskDrawer,
        openCreateWithDate: function (isoDate) {
            if (!createModal) return;
            showBoxError(createError, '');
            if (createForm) createForm.reset();
            var dueEl = document.getElementById('pmNewDueDate');
            if (dueEl && isoDate) dueEl.value = isoDate;
            syncAssigneeSelectType(newAssigneeSel, newAssigneeType);
            setAcMode('new', 'checklist');
            createModal.hidden = false;
            var titleInput = document.getElementById('pmNewTitle');
            if (titleInput) titleInput.focus();
        }
    };
})();
