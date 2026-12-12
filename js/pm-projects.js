/* Dreambox Nexus PM — Projects Hub Interactive Controller (Zero-Dependency, CSP-Safe) */
(function () {
    'use strict';

    var root = document.getElementById('pmProjectsRoot');
    if (!root) return;

    var appBase = root.getAttribute('data-app-base') || '';
    var csrfToken = root.getAttribute('data-csrf') || '';
    var apiBase = appBase + '/api/v1/pm';

    var searchInput = document.getElementById('pmSearchInput');
    var statusFilter = document.getElementById('pmStatusFilter');
    var grid = document.getElementById('pmProjectGrid');
    var emptyState = document.getElementById('pmEmptyState');
    var filterEmpty = document.getElementById('pmFilterEmpty');
    var clearFiltersBtn = document.getElementById('pmClearFiltersBtn');
    var banner = document.getElementById('pmGlobalBanner');

    var createModal = document.getElementById('pmCreateModal');
    var openCreateBtn = document.getElementById('pmOpenCreateBtn');
    var createForm = document.getElementById('pmCreateForm');
    var createError = document.getElementById('pmCreateError');
    var createKeyInput = document.getElementById('pmCreateKey');
    var createSubmitBtn = document.getElementById('pmCreateSubmitBtn');

    var detailModal = document.getElementById('pmDetailModal');
    var detailForm = document.getElementById('pmDetailForm');
    var detailError = document.getElementById('pmDetailError');
    var detailTitle = document.getElementById('pmDetailTitle');
    var detailSubmitBtn = document.getElementById('pmDetailSubmitBtn');
    var memberList = document.getElementById('pmMemberList');
    var memberForm = document.getElementById('pmMemberForm');
    var memberSubmitBtn = document.getElementById('pmMemberSubmitBtn');
    var archiveBtn = document.getElementById('pmArchiveProjectBtn');

    var activeProject = null;
    var lastTriggerEl = null;
    var bannerTimer = null;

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
            if (csrfToken) {
                headers['X-CSRF-Token'] = csrfToken;
            }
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

    function syncEmptyStates() {
        var totalCards = grid ? grid.querySelectorAll('[data-project-card]').length : 0;
        var visibleCards = grid ? grid.querySelectorAll('[data-project-card]:not([hidden])').length : 0;
        if (emptyState) emptyState.hidden = totalCards > 0;
        if (grid) grid.hidden = totalCards === 0;
        if (filterEmpty) filterEmpty.hidden = !(totalCards > 0 && visibleCards === 0);
    }

    function filterCards() {
        if (!grid) return;
        var q = (searchInput ? searchInput.value : '').trim().toLowerCase();
        var st = statusFilter ? statusFilter.value : '';
        var cards = grid.querySelectorAll('[data-project-card]');
        cards.forEach(function (card) {
            var haystack = (card.getAttribute('data-search') || '').toLowerCase();
            var cardStatus = card.getAttribute('data-status') || '';
            var matchQ = !q || haystack.indexOf(q) !== -1;
            var matchS = !st || cardStatus === st;
            card.hidden = !(matchQ && matchS);
        });
        syncEmptyStates();
    }

    if (searchInput) searchInput.addEventListener('input', filterCards);
    if (statusFilter) statusFilter.addEventListener('change', filterCards);
    if (clearFiltersBtn) {
        clearFiltersBtn.addEventListener('click', function () {
            if (searchInput) searchInput.value = '';
            if (statusFilter) statusFilter.value = '';
            filterCards();
            if (searchInput) searchInput.focus();
        });
    }

    // Build a workspace card safely via DOM APIs (zero innerHTML)
    function buildProjectCard(proj, statuses, members) {
        var pId = String(proj.id || '');
        var pKey = String(proj.project_key || '');
        var pName = String(proj.name || '');
        var pDesc = String(proj.description || 'No description provided.');
        var pStatus = String(proj.status || 'active');
        var pVis = String(proj.visibility || 'private');
        var pVer = parseInt(String(proj.version || 1), 10) || 1;
        var pPolicy = proj.agent_policy || {};
        var memberCount = Array.isArray(members) ? members.length : (proj.member_count || 1);

        var article = document.createElement('article');
        article.className = 'pm-card';
        article.setAttribute('data-project-card', '');
        article.setAttribute('data-project-id', pId);
        article.setAttribute('data-status', pStatus);
        article.setAttribute('data-search', (pKey + ' ' + pName + ' ' + pDesc).toLowerCase());

        var head = document.createElement('div');
        head.className = 'pm-card-head';

        var leftBadges = document.createElement('div');
        var keyBadge = document.createElement('span');
        keyBadge.className = 'pm-key-badge';
        keyBadge.textContent = pKey;
        leftBadges.appendChild(keyBadge);
        leftBadges.appendChild(document.createTextNode(' '));

        var statusPill = document.createElement('span');
        statusPill.className = 'pm-pill pm-pill-' + pStatus.replace(/[^a-z0-9_-]/gi, '');
        statusPill.setAttribute('data-card-status-pill', '');
        statusPill.textContent = pStatus;
        leftBadges.appendChild(statusPill);
        head.appendChild(leftBadges);

        var aiPill = document.createElement('span');
        aiPill.className = 'pm-pill pm-pill-agent';
        aiPill.setAttribute('data-card-ai-pill', '');
        aiPill.title = 'AI agents are permitted to claim tasks in this workspace';
        aiPill.textContent = 'AI Ready';
        aiPill.hidden = !pPolicy.allow_agent_claims;
        head.appendChild(aiPill);
        article.appendChild(head);

        var body = document.createElement('div');
        var titleEl = document.createElement('h2');
        titleEl.className = 'pm-card-title';
        titleEl.setAttribute('data-card-title', '');
        titleEl.textContent = pName;
        body.appendChild(titleEl);

        var descEl = document.createElement('p');
        descEl.className = 'pm-card-desc';
        descEl.setAttribute('data-card-desc', '');
        descEl.textContent = pDesc;
        body.appendChild(descEl);
        article.appendChild(body);

        var svgNs = 'http://www.w3.org/2000/svg';
        var visual = document.createElement('div');
        visual.className = 'pm-card-visual';
        visual.setAttribute('aria-label', 'Workspace progress overview');

        var ringWrap = document.createElement('div');
        ringWrap.className = 'pm-card-ring-wrap';
        var ringSvg = document.createElementNS(svgNs, 'svg');
        ringSvg.setAttribute('class', 'pm-card-ring');
        ringSvg.setAttribute('viewBox', '0 0 68 68');
        var track = document.createElementNS(svgNs, 'circle');
        track.setAttribute('class', 'pm-ring-track');
        track.setAttribute('cx', '34');
        track.setAttribute('cy', '34');
        track.setAttribute('r', '26');
        track.setAttribute('fill', 'none');
        track.setAttribute('stroke-width', '6');
        ringSvg.appendChild(track);
        var pctTxt = document.createElementNS(svgNs, 'text');
        pctTxt.setAttribute('class', 'pm-ring-pct');
        pctTxt.setAttribute('x', '34');
        pctTxt.setAttribute('y', '37');
        pctTxt.setAttribute('text-anchor', 'middle');
        pctTxt.textContent = '0%';
        ringSvg.appendChild(pctTxt);
        ringWrap.appendChild(ringSvg);
        visual.appendChild(ringWrap);

        var vBody = document.createElement('div');
        vBody.className = 'pm-card-visual-body';
        var kpis = document.createElement('div');
        kpis.className = 'pm-card-kpis';
        [['0', 'Tickets'], ['0', 'Phases'], ['Active', 'Health']].forEach(function (pair) {
            var k = document.createElement('div');
            k.className = 'pm-card-kpi';
            var v = document.createElement('span');
            v.className = 'pm-card-kpi-val';
            v.textContent = pair[0];
            var l = document.createElement('span');
            l.className = 'pm-card-kpi-lbl';
            l.textContent = pair[1];
            k.appendChild(v);
            k.appendChild(l);
            kpis.appendChild(k);
        });
        vBody.appendChild(kpis);

        var segSvg = document.createElementNS(svgNs, 'svg');
        segSvg.setAttribute('class', 'pm-card-segbar');
        segSvg.setAttribute('viewBox', '0 0 240 10');
        segSvg.setAttribute('preserveAspectRatio', 'none');
        var segTrack = document.createElementNS(svgNs, 'rect');
        segTrack.setAttribute('class', 'pm-seg-track');
        segTrack.setAttribute('x', '0');
        segTrack.setAttribute('y', '0');
        segTrack.setAttribute('width', '240');
        segTrack.setAttribute('height', '10');
        segTrack.setAttribute('rx', '5');
        segSvg.appendChild(segTrack);
        vBody.appendChild(segSvg);

        var qLinks = document.createElement('div');
        qLinks.className = 'pm-card-quicklinks';
        [['Gantt', '/roadmap'], ['Workload', '/workload'], ['Mission Control', '/mission-control']].forEach(function (item) {
            var a = document.createElement('a');
            a.className = 'pm-quick-chip';
            a.href = appBase + '/projects/' + encodeURIComponent(pId) + item[1];
            a.textContent = item[0];
            qLinks.appendChild(a);
        });
        vBody.appendChild(qLinks);
        visual.appendChild(vBody);
        article.appendChild(visual);

        var meta = document.createElement('div');
        meta.className = 'pm-card-meta';

        var metaText = document.createElement('span');
        metaText.setAttribute('data-card-meta', '');
        metaText.textContent = memberCount + ' member' + (memberCount === 1 ? '' : 's') + ' • ' + pVis + ' • v' + pVer;
        meta.appendChild(metaText);

        var actions = document.createElement('div');
        actions.className = 'pm-card-actions';

        var boardLink = document.createElement('a');
        boardLink.href = appBase + '/projects/' + encodeURIComponent(pId) + '/board';
        boardLink.className = 'pm-btn pm-btn-primary';
        boardLink.textContent = 'Open Board';
        actions.appendChild(boardLink);

        var settingsBtn = document.createElement('button');
        settingsBtn.type = 'button';
        settingsBtn.className = 'pm-btn pm-btn-ghost';
        settingsBtn.setAttribute('data-pm-manage', pId);
        settingsBtn.textContent = 'Settings';
        settingsBtn.addEventListener('click', function () {
            lastTriggerEl = settingsBtn;
            loadProjectDetail(pId);
        });
        actions.appendChild(settingsBtn);

        meta.appendChild(actions);
        article.appendChild(meta);

        return article;
    }

    function updateExistingCard(proj, memberCount) {
        if (!grid || !proj || !proj.id) return;
        var card = null;
        grid.querySelectorAll('[data-project-card]').forEach(function (c) {
            if (c.getAttribute('data-project-id') === String(proj.id)) {
                card = c;
            }
        });
        if (!card) return;

        var pKey = String(proj.project_key || '');
        var pName = String(proj.name || '');
        var pDesc = String(proj.description || 'No description provided.');
        var pStatus = String(proj.status || 'active');
        var pVis = String(proj.visibility || 'private');
        var pVer = parseInt(String(proj.version || 1), 10) || 1;
        var pPolicy = proj.agent_policy || {};

        card.setAttribute('data-status', pStatus);
        card.setAttribute('data-search', (pKey + ' ' + pName + ' ' + pDesc).toLowerCase());

        var titleEl = card.querySelector('[data-card-title]');
        if (titleEl) titleEl.textContent = pName;

        var descEl = card.querySelector('[data-card-desc]');
        if (descEl) descEl.textContent = pDesc;

        var statusPill = card.querySelector('[data-card-status-pill]');
        if (statusPill) {
            statusPill.className = 'pm-pill pm-pill-' + pStatus.replace(/[^a-z0-9_-]/gi, '');
            statusPill.textContent = pStatus;
        }

        var aiPill = card.querySelector('[data-card-ai-pill]');
        if (aiPill) {
            aiPill.hidden = !pPolicy.allow_agent_claims;
        }

        var metaEl = card.querySelector('[data-card-meta]');
        if (metaEl && typeof memberCount === 'number') {
            metaEl.textContent = memberCount + ' member' + (memberCount === 1 ? '' : 's') + ' • ' + pVis + ' • v' + pVer;
        }

        filterCards();
    }

    // Modal open/close wiring (buttons, backdrop click, Escape key)
    function closeAllModals() {
        var wasOpen = (createModal && !createModal.hidden) || (detailModal && !detailModal.hidden);
        if (createModal) createModal.hidden = true;
        if (detailModal) detailModal.hidden = true;
        if (wasOpen && lastTriggerEl && typeof lastTriggerEl.focus === 'function') {
            lastTriggerEl.focus();
            lastTriggerEl = null;
        }
    }

    function openCreateModal(trigger) {
        if (!createModal) return;
        lastTriggerEl = trigger || openCreateBtn;
        showBoxError(createError, '');
        if (createForm) createForm.reset();
        createModal.hidden = false;
        if (createKeyInput) createKeyInput.focus();
    }

    if (openCreateBtn) {
        openCreateBtn.addEventListener('click', function () {
            openCreateModal(openCreateBtn);
        });
    }

    document.querySelectorAll('[data-pm-open-create]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            openCreateModal(btn);
        });
    });

    document.querySelectorAll('[data-pm-close-modal]').forEach(function (btn) {
        btn.addEventListener('click', closeAllModals);
    });

    [createModal, detailModal].forEach(function (backdrop) {
        if (!backdrop) return;
        backdrop.addEventListener('click', function (e) {
            if (e.target === backdrop) {
                closeAllModals();
            }
        });
    });

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            if ((createModal && !createModal.hidden) || (detailModal && !detailModal.hidden)) {
                e.preventDefault();
                closeAllModals();
            }
        }
    });

    if (createKeyInput) {
        createKeyInput.addEventListener('blur', function () {
            createKeyInput.value = createKeyInput.value.trim().toUpperCase();
        });
    }

    // Create Project submission (uses /projects/ trailing slash to avoid Nginx directory 301 POST->GET)
    if (createForm) {
        createForm.addEventListener('submit', function (e) {
            e.preventDefault();
            showBoxError(createError, '');

            var fd = new FormData(createForm);
            var projectKey = String(fd.get('project_key') || '').trim().toUpperCase();
            var name = String(fd.get('name') || '').trim();
            var leaseSec = parseInt(String(fd.get('default_lease_seconds') || '900'), 10);

            if (!/^[A-Z][A-Z0-9_-]{1,15}$/.test(projectKey)) {
                showBoxError(createError, 'Project key must be 2–16 characters, start with a letter, and use only letters, digits, underscores, or hyphens.');
                if (createKeyInput) createKeyInput.focus();
                return;
            }
            if (name.length < 2) {
                showBoxError(createError, 'Workspace name must be at least 2 characters.');
                return;
            }
            if (isNaN(leaseSec) || leaseSec < 60 || leaseSec > 86400) {
                showBoxError(createError, 'Default Agent Lease TTL must be between 60 and 86400 seconds.');
                return;
            }

            var payload = {
                project_key: projectKey,
                name: name,
                description: String(fd.get('description') || '').trim(),
                visibility: String(fd.get('visibility') || 'private'),
                git_repo_id: String(fd.get('git_repo_id') || '').trim() || null,
                agent_policy: {
                    allow_agent_claims: fd.get('allow_agent_claims') === 'on',
                    require_human_approval: fd.get('require_human_approval') === 'on',
                    default_lease_seconds: leaseSec
                }
            };

            setBtnLoading(createSubmitBtn, true, 'Creating...');
            apiFetch('/projects/', {
                method: 'POST',
                body: JSON.stringify(payload)
            }).then(function (res) {
                var created = res && res.data && res.data.project ? res.data.project : null;
                if (!created || !created.id) {
                    throw new Error('Workspace creation did not return a project record. Please refresh and try again.');
                }
                if (grid) {
                    var card = buildProjectCard(created, res.data.statuses || [], res.data.members || []);
                    grid.insertBefore(card, grid.firstChild);
                }
                if (searchInput) searchInput.value = '';
                if (statusFilter) statusFilter.value = '';
                filterCards();
                closeAllModals();
                showBanner('Workspace ' + created.project_key + ' — ' + created.name + ' created.', 'success');
            }).catch(function (err) {
                showBoxError(createError, err.message || 'Unable to create workspace.');
            }).then(function () {
                setBtnLoading(createSubmitBtn, false);
            });
        });
    }

    // Open Project Settings & Members Drawer
    var activeMemberCount = 0;

    function renderMembers(members) {
        if (!memberList) return;
        memberList.replaceChildren();
        activeMemberCount = Array.isArray(members) ? members.length : 0;

        if (!members || !members.length) {
            var empty = document.createElement('div');
            empty.className = 'small text-muted';
            empty.textContent = 'No members assigned.';
            memberList.appendChild(empty);
            return;
        }
        members.forEach(function (m) {
            var row = document.createElement('div');
            row.className = 'pm-member-item';

            var left = document.createElement('div');
            var strong = document.createElement('strong');
            strong.textContent = m.user_id;
            left.appendChild(strong);

            var badge = document.createElement('span');
            badge.className = 'pm-pill pm-member-badge ' + (m.member_type === 'agent' ? 'pm-pill-agent' : 'pm-pill-active');
            badge.textContent = m.member_type + ' • ' + m.role;
            left.appendChild(badge);
            row.appendChild(left);

            var rmBtn = document.createElement('button');
            rmBtn.type = 'button';
            rmBtn.className = 'pm-btn pm-btn-danger pm-btn-sm';
            rmBtn.textContent = 'Remove';
            rmBtn.addEventListener('click', function () {
                if (!activeProject) return;
                setBtnLoading(rmBtn, true, 'Removing...');
                showBoxError(detailError, '');
                apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/members/' + encodeURIComponent(m.user_id), {
                    method: 'DELETE'
                }).then(function () {
                    loadProjectDetail(activeProject.id);
                    showBanner('Removed ' + m.user_id + ' from workspace.', 'success');
                }).catch(function (err) {
                    showBoxError(detailError, err.message);
                    setBtnLoading(rmBtn, false);
                });
            });
            row.appendChild(rmBtn);
            memberList.appendChild(row);
        });
    }

    function loadProjectDetail(projectId) {
        showBoxError(detailError, '');
        apiFetch('/projects/' + encodeURIComponent(projectId), { method: 'GET' })
            .then(function (res) {
                var p = res.data.project;
                activeProject = p;
                if (detailTitle) detailTitle.textContent = p.project_key + ' — ' + p.name;
                if (detailForm) {
                    detailForm.elements['name'].value = p.name || '';
                    detailForm.elements['description'].value = p.description || '';
                    detailForm.elements['status'].value = p.status || 'active';
                    detailForm.elements['visibility'].value = p.visibility || 'private';
                    if (detailForm.elements['git_repo_id']) {
                        detailForm.elements['git_repo_id'].value = p.git_repo_id || '';
                    }
                    var ap = p.agent_policy || {};
                    detailForm.elements['allow_agent_claims'].checked = ap.allow_agent_claims !== false;
                    detailForm.elements['require_human_approval'].checked = Boolean(ap.require_human_approval);
                    detailForm.elements['default_lease_seconds'].value = ap.default_lease_seconds || 900;
                }
                renderMembers(res.data.members || []);
                renderStatuses(res.data.statuses || []);
                renderCustomFields((p.settings && p.settings.custom_fields) ? p.settings.custom_fields : []);
                renderRecurringRules((p.settings && p.settings.recurring_rules) ? p.settings.recurring_rules : []);
                ensureDirectoryLoaded();
                updateExistingCard(p, activeMemberCount);
                if (detailModal) {
                    detailModal.hidden = false;
                    if (detailForm && detailForm.elements['name']) {
                        detailForm.elements['name'].focus();
                    }
                }
            })
            .catch(function (err) {
                showBanner(err.message, 'error');
            });
    }

    document.querySelectorAll('[data-pm-manage]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var pid = btn.getAttribute('data-pm-manage');
            if (pid) {
                lastTriggerEl = btn;
                loadProjectDetail(pid);
            }
        });
    });

    // Save Project Settings (PATCH with If-Match)
    if (detailForm) {
        detailForm.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!activeProject) return;
            showBoxError(detailError, '');

            var fd = new FormData(detailForm);
            var leaseSec = parseInt(String(fd.get('default_lease_seconds') || '900'), 10);
            if (isNaN(leaseSec) || leaseSec < 60 || leaseSec > 86400) {
                showBoxError(detailError, 'Default Agent Lease TTL must be between 60 and 86400 seconds.');
                return;
            }

            var payload = {
                name: String(fd.get('name') || '').trim(),
                description: String(fd.get('description') || '').trim(),
                status: String(fd.get('status') || 'active'),
                visibility: String(fd.get('visibility') || 'private'),
                git_repo_id: String(fd.get('git_repo_id') || '').trim() || null,
                agent_policy: {
                    allow_agent_claims: fd.get('allow_agent_claims') === 'on',
                    require_human_approval: fd.get('require_human_approval') === 'on',
                    default_lease_seconds: leaseSec
                }
            };

            setBtnLoading(detailSubmitBtn, true, 'Saving...');
            apiFetch('/projects/' + encodeURIComponent(activeProject.id), {
                method: 'PATCH',
                headers: { 'If-Match': '"v' + String(activeProject.version || 1) + '"' },
                body: JSON.stringify(payload)
            }).then(function (res) {
                var updated = res && res.data && res.data.project ? res.data.project : null;
                if (updated) {
                    activeProject = updated;
                    updateExistingCard(updated, activeMemberCount);
                }
                closeAllModals();
                showBanner('Workspace settings saved.', 'success');
            }).catch(function (err) {
                showBoxError(detailError, err.message);
            }).then(function () {
                setBtnLoading(detailSubmitBtn, false);
            });
        });
    }

    // Add/Update Project Member
    if (memberForm) {
        memberForm.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!activeProject) return;
            showBoxError(detailError, '');
            var fd = new FormData(memberForm);
            var payload = {
                user_id: String(fd.get('user_id') || '').trim(),
                member_type: String(fd.get('member_type') || 'human'),
                role: String(fd.get('role') || 'member')
            };

            setBtnLoading(memberSubmitBtn, true, 'Saving...');
            apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/members', {
                method: 'POST',
                body: JSON.stringify(payload)
            }).then(function () {
                memberForm.reset();
                loadProjectDetail(activeProject.id);
                showBanner('Roster updated for ' + payload.user_id + '.', 'success');
            }).catch(function (err) {
                showBoxError(detailError, err.message);
            }).then(function () {
                setBtnLoading(memberSubmitBtn, false);
            });
        });
    }

    // Soft-delete / Archive Project
    if (archiveBtn) {
        archiveBtn.addEventListener('click', function () {
            if (!activeProject) return;
            if (!window.confirm('Archive and soft-delete project ' + activeProject.project_key + '? Audit history will be preserved.')) {
                return;
            }
            var archivedId = String(activeProject.id);
            var archivedKey = String(activeProject.project_key);
            setBtnLoading(archiveBtn, true, 'Archiving...');
            apiFetch('/projects/' + encodeURIComponent(archivedId), {
                method: 'DELETE'
            }).then(function () {
                if (grid) {
                    grid.querySelectorAll('[data-project-card]').forEach(function (c) {
                        if (c.getAttribute('data-project-id') === archivedId) {
                            c.remove();
                        }
                    });
                }
                activeProject = null;
                closeAllModals();
                syncEmptyStates();
                showBanner('Workspace ' + archivedKey + ' archived.', 'success');
            }).catch(function (err) {
                showBoxError(detailError, err.message);
            }).then(function () {
                setBtnLoading(archiveBtn, false);
            });
        });
    }

    // ── Searchable Principal Directory & Workflow Columns/WIP Editor ─────────
    var directoryListEl = document.getElementById('pmDirectoryList');
    var memberUserIdInput = document.getElementById('pmMemberUserId');
    var memberTypeSelect = document.getElementById('pmMemberType');
    var statusListEl = document.getElementById('pmStatusList');
    var addStatusForm = document.getElementById('pmAddStatusForm');
    var addStatusBtn = document.getElementById('pmAddStatusBtn');
    var directoryLoaded = false;
    var directoryTypeMap = {};

    function ensureDirectoryLoaded() {
        if (directoryLoaded || !directoryListEl) return;
        directoryLoaded = true;
        apiFetch('/directory', { method: 'GET' }).then(function (res) {
            var data = (res && res.data) ? res.data : {};
            directoryListEl.textContent = '';
            (data.humans || []).forEach(function (h) {
                var opt = document.createElement('option');
                opt.value = h.id;
                opt.label = h.name + (h.username ? ' (@' + h.username + ')' : '') + ' — Human';
                directoryListEl.appendChild(opt);
                directoryTypeMap[h.id] = 'human';
            });
            (data.agents || []).forEach(function (a) {
                var opt = document.createElement('option');
                opt.value = a.id;
                opt.label = a.name + ' [AI Agent]';
                directoryListEl.appendChild(opt);
                directoryTypeMap[a.id] = 'agent';
            });
        }).catch(function () {
            directoryLoaded = false;
        });
    }

    if (memberUserIdInput && memberTypeSelect) {
        memberUserIdInput.addEventListener('change', function () {
            var val = String(memberUserIdInput.value || '').trim();
            if (directoryTypeMap[val]) {
                memberTypeSelect.value = directoryTypeMap[val];
            } else if (val.indexOf('agt_') === 0) {
                memberTypeSelect.value = 'agent';
            }
        });
    }

    function renderStatuses(statuses) {
        if (!statusListEl) return;
        statusListEl.textContent = '';
        if (!statuses || !statuses.length) {
            var empty = document.createElement('p');
            empty.className = 'small text-muted mb-0';
            empty.textContent = 'No workflow statuses configured.';
            statusListEl.appendChild(empty);
            return;
        }
        statuses.forEach(function (st, idx) {
            var row = document.createElement('div');
            row.className = 'pm-member-item';

            var left = document.createElement('div');
            var strong = document.createElement('strong');
            strong.textContent = st.name + ' ';
            left.appendChild(strong);

            var slugBadge = document.createElement('span');
            slugBadge.className = 'pm-pill';
            slugBadge.textContent = st.slug + (st.wip_limit ? ' • WIP ' + st.wip_limit : ' • ∞');
            left.appendChild(slugBadge);
            row.appendChild(left);

            var controls = document.createElement('div');
            controls.className = 'pm-card-actions';

            var wipInput = document.createElement('input');
            wipInput.type = 'number';
            wipInput.min = '0';
            wipInput.max = '500';
            wipInput.className = 'pm-input pm-wip-inline';
            wipInput.placeholder = 'WIP';
            wipInput.title = 'WIP Limit (0 = unlimited)';
            wipInput.value = st.wip_limit ? String(st.wip_limit) : '';
            controls.appendChild(wipInput);

            var saveWipBtn = document.createElement('button');
            saveWipBtn.type = 'button';
            saveWipBtn.className = 'pm-btn pm-btn-ghost pm-btn-sm';
            saveWipBtn.textContent = 'Save WIP';
            saveWipBtn.addEventListener('click', function () {
                if (!activeProject) return;
                var val = wipInput.value === '' ? null : parseInt(wipInput.value, 10);
                setBtnLoading(saveWipBtn, true, '...');
                apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/statuses/' + encodeURIComponent(st.id), {
                    method: 'PATCH',
                    body: JSON.stringify({ wip_limit: val })
                }).then(function (r) {
                    renderStatuses((r && r.data && r.data.statuses) ? r.data.statuses : []);
                    showBanner('Updated WIP limit for ' + st.name + '.', 'success');
                }).catch(function (err) {
                    showBoxError(detailError, err.message);
                }).then(function () {
                    setBtnLoading(saveWipBtn, false);
                });
            });
            controls.appendChild(saveWipBtn);

            if (idx > 0) {
                var upBtn = document.createElement('button');
                upBtn.type = 'button';
                upBtn.className = 'pm-btn pm-btn-ghost pm-btn-sm';
                upBtn.textContent = '↑';
                upBtn.title = 'Move column left';
                upBtn.addEventListener('click', function () {
                    if (!activeProject) return;
                    var ids = statuses.map(function (s) { return s.id; });
                    var tmp = ids[idx - 1];
                    ids[idx - 1] = ids[idx];
                    ids[idx] = tmp;
                    apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/statuses/reorder', {
                        method: 'POST',
                        body: JSON.stringify({ order: ids })
                    }).then(function (r) {
                        renderStatuses((r && r.data && r.data.statuses) ? r.data.statuses : []);
                    }).catch(function (err) {
                        showBoxError(detailError, err.message);
                    });
                });
                controls.appendChild(upBtn);
            }

            if (statuses.length > 1) {
                var delBtn = document.createElement('button');
                delBtn.type = 'button';
                delBtn.className = 'pm-btn pm-btn-danger pm-btn-sm';
                delBtn.textContent = '×';
                delBtn.title = 'Delete column';
                delBtn.addEventListener('click', function () {
                    if (!activeProject) return;
                    if (!window.confirm('Delete workflow column "' + st.name + '"?')) return;
                    apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/statuses/' + encodeURIComponent(st.id), {
                        method: 'DELETE'
                    }).then(function (r) {
                        renderStatuses((r && r.data && r.data.statuses) ? r.data.statuses : []);
                        showBanner('Deleted column ' + st.name + '.', 'success');
                    }).catch(function (err) {
                        showBoxError(detailError, err.message);
                    });
                });
                controls.appendChild(delBtn);
            }

            row.appendChild(controls);
            statusListEl.appendChild(row);
        });
    }

    if (addStatusForm) {
        addStatusForm.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!activeProject) return;
            showBoxError(detailError, '');
            var fd = new FormData(addStatusForm);
            var wipRaw = String(fd.get('wip_limit') || '').trim();
            var payload = {
                name: String(fd.get('name') || '').trim(),
                category: String(fd.get('category') || 'in_progress'),
                color: String(fd.get('color') || '#38bdf8'),
                wip_limit: wipRaw === '' ? null : parseInt(wipRaw, 10)
            };
            setBtnLoading(addStatusBtn, true, 'Adding...');
            apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/statuses', {
                method: 'POST',
                body: JSON.stringify(payload)
            }).then(function (r) {
                addStatusForm.reset();
                renderStatuses((r && r.data && r.data.statuses) ? r.data.statuses : []);
                showBanner('Added workflow column "' + payload.name + '".', 'success');
            }).catch(function (err) {
                showBoxError(detailError, err.message);
            }).then(function () {
                setBtnLoading(addStatusBtn, false);
            });
        });
    }

    // ── Custom Fields & Recurring Task Schedules ─────────────────────────────
    var cfListEl = document.getElementById('pmCustomFieldList');
    var addCfForm = document.getElementById('pmAddCustomFieldForm');
    var addCfBtn = document.getElementById('pmAddCfBtn');
    var activeCustomFields = [];

    function renderCustomFields(fields) {
        activeCustomFields = Array.isArray(fields) ? fields.slice() : [];
        if (!cfListEl) return;
        cfListEl.textContent = '';
        if (!activeCustomFields.length) {
            var empty = document.createElement('p');
            empty.className = 'small text-muted mb-0';
            empty.textContent = 'No custom fields defined yet.';
            cfListEl.appendChild(empty);
            return;
        }
        activeCustomFields.forEach(function (f, idx) {
            var row = document.createElement('div');
            row.className = 'pm-member-item';
            var left = document.createElement('div');
            var strong = document.createElement('strong');
            strong.textContent = f.label + ' ';
            left.appendChild(strong);
            var badge = document.createElement('span');
            badge.className = 'pm-pill';
            badge.textContent = f.key + ' • ' + f.type;
            left.appendChild(badge);
            row.appendChild(left);

            var rmBtn = document.createElement('button');
            rmBtn.type = 'button';
            rmBtn.className = 'pm-btn pm-btn-danger pm-btn-sm';
            rmBtn.textContent = 'Remove';
            rmBtn.addEventListener('click', function () {
                if (!activeProject) return;
                var next = activeCustomFields.filter(function (_, i) { return i !== idx; });
                apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/custom-fields', {
                    method: 'POST',
                    body: JSON.stringify({ custom_fields: next })
                }).then(function (r) {
                    renderCustomFields((r && r.data && r.data.custom_fields) ? r.data.custom_fields : []);
                    showBanner('Removed custom field "' + f.label + '".', 'success');
                }).catch(function (err) {
                    showBoxError(detailError, err.message);
                });
            });
            row.appendChild(rmBtn);
            cfListEl.appendChild(row);
        });
    }

    if (addCfForm) {
        addCfForm.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!activeProject) return;
            showBoxError(detailError, '');
            var fd = new FormData(addCfForm);
            var next = activeCustomFields.concat([{
                label: String(fd.get('label') || '').trim(),
                type: String(fd.get('type') || 'text'),
                options: String(fd.get('options') || '').trim()
            }]);
            setBtnLoading(addCfBtn, true, 'Saving...');
            apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/custom-fields', {
                method: 'POST',
                body: JSON.stringify({ custom_fields: next })
            }).then(function (r) {
                addCfForm.reset();
                renderCustomFields((r && r.data && r.data.custom_fields) ? r.data.custom_fields : []);
                showBanner('Custom field added.', 'success');
            }).catch(function (err) {
                showBoxError(detailError, err.message);
            }).then(function () {
                setBtnLoading(addCfBtn, false);
            });
        });
    }

    var recListEl = document.getElementById('pmRecurringList');
    var addRecForm = document.getElementById('pmAddRecurringForm');
    var addRecBtn = document.getElementById('pmAddRecBtn');
    var runRecBtn = document.getElementById('pmRunRecurringBtn');

    function renderRecurringRules(rules) {
        if (!recListEl) return;
        recListEl.textContent = '';
        if (!rules || !rules.length) {
            var empty = document.createElement('p');
            empty.className = 'small text-muted mb-0';
            empty.textContent = 'No recurring schedules configured.';
            recListEl.appendChild(empty);
            return;
        }
        rules.forEach(function (rule) {
            var row = document.createElement('div');
            row.className = 'pm-member-item';
            var left = document.createElement('div');
            var strong = document.createElement('strong');
            strong.textContent = rule.title + ' ';
            left.appendChild(strong);
            var badge = document.createElement('span');
            badge.className = 'pm-pill';
            badge.textContent = rule.cadence + ' • next: ' + (rule.next_run_date || '—');
            left.appendChild(badge);
            row.appendChild(left);

            var rmBtn = document.createElement('button');
            rmBtn.type = 'button';
            rmBtn.className = 'pm-btn pm-btn-danger pm-btn-sm';
            rmBtn.textContent = 'Delete';
            rmBtn.addEventListener('click', function () {
                if (!activeProject) return;
                apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/recurring/' + encodeURIComponent(rule.id), {
                    method: 'DELETE'
                }).then(function (r) {
                    renderRecurringRules((r && r.data && r.data.recurring_rules) ? r.data.recurring_rules : []);
                    showBanner('Deleted recurring schedule.', 'success');
                }).catch(function (err) {
                    showBoxError(detailError, err.message);
                });
            });
            row.appendChild(rmBtn);
            recListEl.appendChild(row);
        });
    }

    if (addRecForm) {
        addRecForm.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!activeProject) return;
            showBoxError(detailError, '');
            var fd = new FormData(addRecForm);
            setBtnLoading(addRecBtn, true, 'Saving...');
            apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/recurring', {
                method: 'POST',
                body: JSON.stringify({
                    title: String(fd.get('title') || '').trim(),
                    cadence: String(fd.get('cadence') || 'weekly'),
                    next_run_date: String(fd.get('next_run_date') || ''),
                    priority: String(fd.get('priority') || 'medium')
                })
            }).then(function (r) {
                addRecForm.reset();
                renderRecurringRules((r && r.data && r.data.recurring_rules) ? r.data.recurring_rules : []);
                showBanner('Recurring task scheduled.', 'success');
            }).catch(function (err) {
                showBoxError(detailError, err.message);
            }).then(function () {
                setBtnLoading(addRecBtn, false);
            });
        });
    }

    if (runRecBtn) {
        runRecBtn.addEventListener('click', function () {
            if (!activeProject) return;
            setBtnLoading(runRecBtn, true, 'Running...');
            apiFetch('/projects/' + encodeURIComponent(activeProject.id) + '/recurring/run', {
                method: 'POST',
                body: JSON.stringify({})
            }).then(function (r) {
                var cnt = (r && r.data && typeof r.data.count === 'number') ? r.data.count : 0;
                loadProjectDetail(activeProject.id);
                showBanner('Spawned ' + cnt + ' due recurring task' + (cnt === 1 ? '' : 's') + '.', 'success');
            }).catch(function (err) {
                showBoxError(detailError, err.message);
            }).then(function () {
                setBtnLoading(runRecBtn, false);
            });
        });
    }
})();
