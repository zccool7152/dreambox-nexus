/* ═══════════════════════════════════════════════════════════════════════════
 * Dreambox Nexus — Unified Webmail Workspace JS (Strict CSP, Zero innerHTML)
 * Handles dual-domain onboarding preview, tabbed Settings Hub, Aliases,
 * Catch-All, Custom Folders, Custom Tags, Email Filters, and Archive actions.
 * ═══════════════════════════════════════════════════════════════════════════ */
(function () {
    'use strict';

    function clearEl(el) {
        if (!el) return;
        while (el.firstChild) el.removeChild(el.firstChild);
    }

    function setFeedback(el, ok, msg) {
        if (!el) return;
        el.textContent = msg;
        el.className = 'nx-settings-feedback ' + (ok ? 'is-ok' : 'is-err');
        el.hidden = false;
    }

    // 1. Live dual-domain preview on first-enter claim screen
    var claimInput = document.getElementById('claimLocalPart');
    if (claimInput) {
        var previewNodes = document.querySelectorAll('[data-claim-domain]');
        var updatePreview = function () {
            var handle = claimInput.value.toLowerCase().trim().replace(/[^a-z0-9._-]/g, '') || 'your.name';
            previewNodes.forEach(function (node) {
                var dom = node.getAttribute('data-claim-domain') || '';
                if (dom) node.textContent = handle + '@' + dom;
            });
        };
        claimInput.addEventListener('input', updatePreview);
        updatePreview();
    }

    var shell = document.querySelector('.nx-mail-shell');
    if (!shell) return;

    var appBase = shell.dataset.appBase || '';
    var csrf = shell.dataset.csrf || '';
    var activeFolder = shell.dataset.folder || 'inbox';
    var dataEl = document.getElementById('nxMailWorkspaceData');
    var wsData = { tags: [], folders: [], aliases: [], filters: [], domainSettings: {}, permissions: {} };
    if (dataEl && dataEl.textContent) {
        try {
            wsData = JSON.parse(dataEl.textContent);
        } catch (e) {}
    }

    var tagMap = {};
    function rebuildTagMap() {
        tagMap = {};
        (wsData.tags || []).forEach(function (t) {
            tagMap[t.id] = t;
        });
    }
    rebuildTagMap();

    async function postAction(payload) {
        var res = await fetch(appBase + '/mail/', {
            method: 'POST',
            headers: {
                'Accept': 'application/json',
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrf
            },
            body: JSON.stringify(Object.assign({ csrf_token: csrf }, payload))
        });
        var raw = await res.text();
        var json = {};
        try {
            json = raw ? JSON.parse(raw) : {};
        } catch (e) {
            throw new Error('HTTP ' + res.status + ' non-JSON response');
        }
        return { res: res, json: json };
    }

    // 2. Unified Settings Hub Modal & Tabs
    var settingsModal = document.getElementById('mailSettingsModal');
    var tabButtons = Array.prototype.slice.call(document.querySelectorAll('[data-settings-tab]'));
    var tabPanels = Array.prototype.slice.call(document.querySelectorAll('[data-settings-panel]'));

    function switchSettingsTab(tabKey) {
        tabButtons.forEach(function (btn) {
            var active = btn.getAttribute('data-settings-tab') === tabKey;
            btn.classList.toggle('is-active', active);
            btn.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        tabPanels.forEach(function (panel) {
            var active = panel.getAttribute('data-settings-panel') === tabKey;
            panel.classList.toggle('hidden', !active);
        });
    }

    function openSettings(tabKey) {
        if (!settingsModal) return;
        settingsModal.classList.add('show');
        settingsModal.setAttribute('aria-hidden', 'false');
        if (tabKey) switchSettingsTab(tabKey);
    }

    function closeSettings() {
        if (!settingsModal) return;
        settingsModal.classList.remove('show');
        settingsModal.setAttribute('aria-hidden', 'true');
    }

    tabButtons.forEach(function (btn) {
        btn.addEventListener('click', function () {
            switchSettingsTab(btn.getAttribute('data-settings-tab'));
        });
    });

    document.querySelectorAll('[data-open-mail-settings]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            openSettings(btn.getAttribute('data-open-mail-settings') || 'general');
        });
    });

    var closeSettingsBtn = document.getElementById('btnCloseMailSettings');
    if (closeSettingsBtn) closeSettingsBtn.addEventListener('click', closeSettings);

    if (settingsModal) {
        settingsModal.addEventListener('click', function (e) {
            if (e.target === settingsModal) closeSettings();
        });
    }

    // Legacy quick-open buttons redirect cleanly into the unified Settings Hub
    var quickTrust = document.getElementById('btnQuickManageTrust');
    if (quickTrust) {
        quickTrust.addEventListener('click', function (e) {
            e.preventDefault();
            openSettings('trusted');
        });
    }

    // 3. General Settings Form (Default From + Signature)
    var generalForm = document.getElementById('nxGeneralSettingsForm');
    var generalFb = document.getElementById('nxGeneralFeedback');
    if (generalForm) {
        generalForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            var defFrom = (document.getElementById('nxDefaultFromSelect') || {}).value || '';
            var sig = (document.getElementById('nxMailSignature') || {}).value || '';
            try {
                var out = await postAction({
                    _action: 'save_settings',
                    default_from_address: defFrom,
                    signature: sig
                });
                setFeedback(generalFb, out.res.ok, out.json.message || (out.res.ok ? 'Saved.' : 'Failed.'));
            } catch (err) {
                setFeedback(generalFb, false, err.message);
            }
        });
    }

    // 4. Aliases Management
    var aliasList = document.getElementById('nxAliasesList');
    var aliasForm = document.getElementById('nxAliasForm');
    var aliasFb = document.getElementById('nxAliasFeedback');

    function renderAliases(aliases) {
        wsData.aliases = Array.isArray(aliases) ? aliases : [];
        if (!aliasList) return;
        clearEl(aliasList);
        if (wsData.aliases.length === 0) {
            var empty = document.createElement('p');
            empty.className = 'small text-muted mb-0';
            empty.textContent = 'No aliases created yet.';
            aliasList.appendChild(empty);
            return;
        }
        wsData.aliases.forEach(function (a) {
            var row = document.createElement('div');
            row.className = 'nx-settings-list-row';
            var meta = document.createElement('div');
            meta.className = 'nx-settings-list-meta';
            var code = document.createElement('code');
            code.textContent = String(a.address || '');
            var badge = document.createElement('span');
            badge.className = 'nx-settings-badge ms-2' + (a.is_active ? '' : ' is-muted');
            badge.textContent = a.is_active ? 'Active' : 'Paused';
            meta.appendChild(code);
            meta.appendChild(document.createTextNode(' '));
            meta.appendChild(badge);

            var acts = document.createElement('div');
            acts.className = 'd-flex gap-1';
            var tog = document.createElement('button');
            tog.type = 'button';
            tog.className = 'btn btn-secondary btn-xs';
            tog.textContent = a.is_active ? 'Pause' : 'Enable';
            tog.addEventListener('click', async function () {
                var out = await postAction({ _action: 'toggle_alias', alias_id: a.id, is_active: !a.is_active });
                if (out.res.ok && out.json.data) renderAliases(out.json.data.aliases);
            });
            var del = document.createElement('button');
            del.type = 'button';
            del.className = 'btn btn-danger btn-xs';
            del.textContent = 'Delete';
            del.addEventListener('click', async function () {
                var out = await postAction({ _action: 'delete_alias', alias_id: a.id });
                if (out.res.ok && out.json.data) renderAliases(out.json.data.aliases);
            });
            acts.appendChild(tog);
            acts.appendChild(del);
            row.appendChild(meta);
            row.appendChild(acts);
            aliasList.appendChild(row);
        });
    }

    if (aliasForm) {
        aliasForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            var local = (document.getElementById('nxAliasLocal') || {}).value || '';
            var dom = (document.getElementById('nxAliasDomain') || {}).value || '';
            try {
                var out = await postAction({ _action: 'create_alias', local_part: local, domain: dom });
                setFeedback(aliasFb, out.res.ok, out.json.message || (out.res.ok ? 'Alias added.' : 'Failed.'));
                if (out.res.ok && out.json.data) {
                    var li = document.getElementById('nxAliasLocal');
                    if (li) li.value = '';
                    renderAliases(out.json.data.aliases);
                }
            } catch (err) {
                setFeedback(aliasFb, false, err.message);
            }
        });
    }
    if (aliasList) renderAliases(wsData.aliases);

    // 5. Catch-All Domain Form
    var catchForm = document.getElementById('nxCatchAllForm');
    var catchFb = document.getElementById('nxCatchAllFeedback');
    if (catchForm) {
        catchForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            var enabled = Boolean((document.getElementById('nxCatchAllEnabled') || {}).checked);
            var targetUid = (document.getElementById('nxCatchAllUser') || {}).value || '';
            var dom = (document.getElementById('nxCatchAllDomain') || {}).value || '';
            try {
                var out = await postAction({
                    _action: 'save_catchall',
                    domain: dom,
                    catchall_enabled: enabled,
                    catchall_user_id: targetUid
                });
                setFeedback(catchFb, out.res.ok, out.json.message || (out.res.ok ? 'Catch-all updated.' : 'Failed.'));
            } catch (err) {
                setFeedback(catchFb, false, err.message);
            }
        });
    }

    // 6. Custom Folders CRUD
    var foldersList = document.getElementById('nxSettingsFoldersList');
    var folderForm = document.getElementById('nxFolderForm');
    var folderFb = document.getElementById('nxFolderFeedback');

    function renderFoldersList(folders) {
        wsData.folders = Array.isArray(folders) ? folders : [];
        if (!foldersList) return;
        clearEl(foldersList);
        if (wsData.folders.length === 0) {
            var empty = document.createElement('p');
            empty.className = 'small text-muted mb-0';
            empty.textContent = 'No custom folders yet.';
            foldersList.appendChild(empty);
            return;
        }
        wsData.folders.forEach(function (f) {
            var row = document.createElement('div');
            row.className = 'nx-settings-list-row';
            var meta = document.createElement('div');
            meta.className = 'nx-settings-list-meta d-flex align-items-center gap-2';
            var dot = document.createElement('span');
            dot.className = 'nx-mail-color-dot';
            dot.style.backgroundColor = String(f.color || '#0369a1');
            var nm = document.createElement('strong');
            nm.textContent = String(f.name || '');
            meta.appendChild(dot);
            meta.appendChild(nm);

            var del = document.createElement('button');
            del.type = 'button';
            del.className = 'btn btn-danger btn-xs';
            del.textContent = 'Delete';
            del.addEventListener('click', async function () {
                var out = await postAction({ _action: 'delete_folder', folder_id: f.id });
                if (out.res.ok && out.json.data) {
                    renderFoldersList(out.json.data.folders);
                    setFeedback(folderFb, true, out.json.message || 'Folder deleted.');
                }
            });
            row.appendChild(meta);
            row.appendChild(del);
            foldersList.appendChild(row);
        });
    }

    if (folderForm) {
        folderForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            var name = (document.getElementById('nxFolderName') || {}).value || '';
            var color = (document.getElementById('nxFolderColor') || {}).value || '#0369a1';
            try {
                var out = await postAction({ _action: 'save_folder', name: name, color: color });
                setFeedback(folderFb, out.res.ok, out.json.message || (out.res.ok ? 'Folder created.' : 'Failed.'));
                if (out.res.ok && out.json.data) {
                    var nf = document.getElementById('nxFolderName');
                    if (nf) nf.value = '';
                    renderFoldersList(out.json.data.folders);
                }
            } catch (err) {
                setFeedback(folderFb, false, err.message);
            }
        });
    }
    if (foldersList) renderFoldersList(wsData.folders);

    // 7. Custom Tags CRUD
    var tagsList = document.getElementById('nxSettingsTagsList');
    var tagForm = document.getElementById('nxTagForm');
    var tagFb = document.getElementById('nxTagFeedback');

    function renderTagsList(tags) {
        wsData.tags = Array.isArray(tags) ? tags : [];
        rebuildTagMap();
        if (!tagsList) return;
        clearEl(tagsList);
        if (wsData.tags.length === 0) {
            var empty = document.createElement('p');
            empty.className = 'small text-muted mb-0';
            empty.textContent = 'No custom tags yet.';
            tagsList.appendChild(empty);
            return;
        }
        wsData.tags.forEach(function (t) {
            var row = document.createElement('div');
            row.className = 'nx-settings-list-row';
            var chip = document.createElement('span');
            chip.className = 'nx-mail-tag-chip';
            chip.style.backgroundColor = String(t.color || '#087068');
            chip.textContent = String(t.name || '');

            var del = document.createElement('button');
            del.type = 'button';
            del.className = 'btn btn-danger btn-xs';
            del.textContent = 'Delete';
            del.addEventListener('click', async function () {
                var out = await postAction({ _action: 'delete_tag', tag_id: t.id });
                if (out.res.ok && out.json.data) {
                    renderTagsList(out.json.data.tags);
                    setFeedback(tagFb, true, out.json.message || 'Tag deleted.');
                }
            });
            row.appendChild(chip);
            row.appendChild(del);
            tagsList.appendChild(row);
        });
    }

    if (tagForm) {
        tagForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            var name = (document.getElementById('nxTagName') || {}).value || '';
            var color = (document.getElementById('nxTagColor') || {}).value || '#087068';
            try {
                var out = await postAction({ _action: 'save_tag', name: name, color: color });
                setFeedback(tagFb, out.res.ok, out.json.message || (out.res.ok ? 'Tag created.' : 'Failed.'));
                if (out.res.ok && out.json.data) {
                    var nt = document.getElementById('nxTagName');
                    if (nt) nt.value = '';
                    renderTagsList(out.json.data.tags);
                }
            } catch (err) {
                setFeedback(tagFb, false, err.message);
            }
        });
    }
    if (tagsList) renderTagsList(wsData.tags);

    // 8. Email Filters CRUD + Run Now
    var filtersList = document.getElementById('nxFiltersList');
    var filterForm = document.getElementById('nxFilterForm');
    var filterFb = document.getElementById('nxFilterFeedback');
    var runFiltersBtn = document.getElementById('btnRunFiltersNow');

    function renderFiltersList(filters) {
        wsData.filters = Array.isArray(filters) ? filters : [];
        if (!filtersList) return;
        clearEl(filtersList);
        if (wsData.filters.length === 0) {
            var empty = document.createElement('p');
            empty.className = 'small text-muted mb-0';
            empty.textContent = 'No email filters configured yet.';
            filtersList.appendChild(empty);
            return;
        }
        wsData.filters.forEach(function (flt) {
            var row = document.createElement('div');
            row.className = 'nx-settings-list-row';
            var meta = document.createElement('div');
            meta.className = 'nx-settings-list-meta';
            var title = document.createElement('strong');
            title.textContent = String(flt.name || '');
            var badge = document.createElement('span');
            badge.className = 'nx-settings-badge' + (flt.is_active ? '' : ' is-muted');
            badge.textContent = flt.is_active ? 'Active' : 'Paused';
            var desc = document.createElement('div');
            desc.className = 'small text-muted';
            var cParts = (flt.conditions || []).map(function (c) {
                return c.field + ' ' + c.operator + ' "' + c.value + '"';
            });
            var aParts = (flt.actions || []).map(function (a) {
                return a.type + (a.value ? ' → ' + a.value : '');
            });
            desc.textContent = 'IF ' + cParts.join(' ' + (flt.match_mode === 'any' ? 'OR' : 'AND') + ' ') + '  THEN  ' + aParts.join(', ');
            meta.appendChild(title);
            meta.appendChild(document.createTextNode(' '));
            meta.appendChild(badge);
            meta.appendChild(desc);

            var acts = document.createElement('div');
            acts.className = 'd-flex gap-1';
            var tog = document.createElement('button');
            tog.type = 'button';
            tog.className = 'btn btn-secondary btn-xs';
            tog.textContent = flt.is_active ? 'Pause' : 'Enable';
            tog.addEventListener('click', async function () {
                var out = await postAction({ _action: 'toggle_filter', filter_id: flt.id, is_active: !flt.is_active });
                if (out.res.ok && out.json.data) renderFiltersList(out.json.data.filters);
            });
            var del = document.createElement('button');
            del.type = 'button';
            del.className = 'btn btn-danger btn-xs';
            del.textContent = 'Delete';
            del.addEventListener('click', async function () {
                var out = await postAction({ _action: 'delete_filter', filter_id: flt.id });
                if (out.res.ok && out.json.data) renderFiltersList(out.json.data.filters);
            });
            acts.appendChild(tog);
            acts.appendChild(del);
            row.appendChild(meta);
            row.appendChild(acts);
            filtersList.appendChild(row);
        });
    }

    if (filterForm) {
        filterForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            var name = (document.getElementById('nxFilterName') || {}).value || '';
            var field = (document.getElementById('nxFilterField') || {}).value || 'from';
            var op = (document.getElementById('nxFilterOp') || {}).value || 'contains';
            var val = (document.getElementById('nxFilterValue') || {}).value || '';
            var actionType = (document.getElementById('nxFilterActionType') || {}).value || 'archive';
            var actionVal = (document.getElementById('nxFilterActionValue') || {}).value || '';
            var folderSel = (document.getElementById('nxFilterMoveFolder') || {}).value || '';
            var tagSel = (document.getElementById('nxFilterAddTag') || {}).value || '';
            if (actionType === 'move_to_folder') actionVal = folderSel;
            if (actionType === 'add_tag') actionVal = tagSel;

            try {
                var out = await postAction({
                    _action: 'save_filter',
                    name: name,
                    match_mode: 'all',
                    conditions: [{ field: field, operator: op, value: val }],
                    actions: [{ type: actionType, value: actionVal }]
                });
                setFeedback(filterFb, out.res.ok, out.json.message || (out.res.ok ? 'Filter saved.' : 'Failed.'));
                if (out.res.ok && out.json.data) {
                    filterForm.reset();
                    renderFiltersList(out.json.data.filters);
                }
            } catch (err) {
                setFeedback(filterFb, false, err.message);
            }
        });
    }

    var filterActionTypeSel = document.getElementById('nxFilterActionType');
    var filterMoveWrap = document.getElementById('nxFilterMoveWrap');
    var filterTagWrap = document.getElementById('nxFilterTagWrap');
    function syncFilterActionInputs() {
        if (!filterActionTypeSel) return;
        var t = filterActionTypeSel.value;
        if (filterMoveWrap) filterMoveWrap.hidden = t !== 'move_to_folder';
        if (filterTagWrap) filterTagWrap.hidden = t !== 'add_tag';
    }
    if (filterActionTypeSel) {
        filterActionTypeSel.addEventListener('change', syncFilterActionInputs);
        syncFilterActionInputs();
    }

    if (runFiltersBtn) {
        runFiltersBtn.addEventListener('click', async function () {
            runFiltersBtn.disabled = true;
            try {
                var out = await postAction({ _action: 'run_filters' });
                setFeedback(filterFb, out.res.ok, out.json.message || 'Filters executed.');
            } catch (err) {
                setFeedback(filterFb, false, err.message);
            } finally {
                runFiltersBtn.disabled = false;
            }
        });
    }
    if (filtersList) renderFiltersList(wsData.filters);

    // 9. Active Message Organize Toolbar (Archive / Move Folder / Add & Remove Tags)
    function getSelectedMessageId() {
        var row = document.querySelector('.nx-mail-row.is-active');
        return row ? (row.getAttribute('data-msg-id') || '') : '';
    }

    var btnArchive = document.getElementById('btnArchiveMail');
    var isOrganizeBusy = false;
    if (btnArchive) {
        btnArchive.addEventListener('click', async function () {
            if (isOrganizeBusy) return;
            var msgId = getSelectedMessageId();
            if (!msgId) return;
            isOrganizeBusy = true;
            var origText = btnArchive.textContent;
            btnArchive.disabled = true;
            btnArchive.textContent = activeFolder === 'archive' ? 'Moving…' : 'Archiving…';
            try {
                var act = activeFolder === 'archive' ? 'unarchive' : 'archive';
                var out = await postAction({ _action: act, message_id: msgId });
                if (out.res.ok) {
                    window.location.href = appBase + '/mail/?folder=' + encodeURIComponent(activeFolder);
                    return;
                }
                isOrganizeBusy = false;
                btnArchive.disabled = false;
                btnArchive.textContent = origText;
            } catch (err) {
                isOrganizeBusy = false;
                btnArchive.disabled = false;
                btnArchive.textContent = origText;
            }
        });
    }

    var archiveSplit = document.getElementById('nxArchiveSplit');
    var archiveMenuBtn = document.getElementById('btnArchiveMenuToggle');
    var archiveMenu = document.getElementById('nxArchiveFolderMenu');

    // 10. Bulk Action Bar & Per-Row Checkboxes (NEXUS-66)
    var mailBulkbar = document.getElementById('nxMailBulkbar');
    var bulkSelectAll = document.getElementById('nxBulkSelectAll');
    var bulkSelectMenuBtn = document.getElementById('nxBulkSelectMenuBtn');
    var bulkSelectMenu = document.getElementById('nxBulkSelectMenu');
    var bulkSelectBanner = document.getElementById('nxBulkSelectBanner');
    var bulkActionsGroup = document.getElementById('nxBulkActionsGroup');
    var bulkCountLabel = document.getElementById('nxBulkCountLabel');
    var bulkBusyStatus = document.getElementById('nxBulkBusyStatus');
    var bulkBusyText = document.getElementById('nxBulkBusyText');
    var bulkMoveBtn = document.getElementById('btnBulkMoveToggle');
    var bulkMoveMenu = document.getElementById('nxBulkMoveMenu');
    var btnMailRefresh = document.getElementById('btnMailRefresh');
    var isBulkBusy = false;

    function describeBulkOp(op, count) {
        var n = count + ' ' + (count === 1 ? 'message' : 'messages');
        switch (op) {
            case 'archive': return 'Archiving ' + n + '…';
            case 'unarchive': return 'Moving ' + n + ' to Inbox…';
            case 'mark_read': return 'Marking ' + n + ' as read…';
            case 'mark_unread': return 'Marking ' + n + ' as unread…';
            case 'star': return 'Starring ' + n + '…';
            case 'unstar': return 'Unstarring ' + n + '…';
            case 'trash': return 'Moving ' + n + ' to Trash…';
            case 'delete_forever': return 'Deleting ' + n + '…';
            case 'move_folder': return 'Moving ' + n + '…';
            default: return 'Updating ' + n + '…';
        }
    }

    function setBulkBusyState(busy, label, isError) {
        isBulkBusy = Boolean(busy);
        var disabled = Boolean(busy);
        if (mailBulkbar) {
            mailBulkbar.classList.toggle('is-busy', disabled);
            mailBulkbar.querySelectorAll('button, input').forEach(function (el) {
                el.disabled = disabled;
            });
        }
        if (bulkSelectBanner) {
            bulkSelectBanner.querySelectorAll('button').forEach(function (el) {
                el.disabled = disabled;
            });
        }
        var rowsEl = document.getElementById('nxMailRows');
        if (rowsEl) {
            rowsEl.classList.toggle('is-busy', disabled);
            rowsEl.querySelectorAll('.nx-mail-row-check').forEach(function (el) {
                el.disabled = disabled;
            });
        }
        if (bulkBusyStatus && bulkBusyText) {
            if (label) {
                bulkBusyText.textContent = label;
                bulkBusyStatus.classList.toggle('is-error', Boolean(isError));
                bulkBusyStatus.hidden = false;
            } else {
                bulkBusyStatus.classList.remove('is-error');
                bulkBusyStatus.hidden = true;
            }
        }
    }

    function getAllMailRows() {
        return Array.prototype.slice.call(document.querySelectorAll('#nxMailRows .nx-mail-row'));
    }

    function getVisibleMailRows() {
        return getAllMailRows().filter(function (row) {
            return !row.classList.contains('nx-pg-hidden') && !row.hidden;
        });
    }

    function getSelectedBulkIds() {
        var ids = [];
        document.querySelectorAll('#nxMailRows .nx-mail-row-check:checked').forEach(function (chk) {
            var id = chk.getAttribute('data-bulk-id') || '';
            if (id) ids.push(id);
        });
        return ids;
    }

    function setAllMailRowsChecked(checked) {
        getAllMailRows().forEach(function (row) {
            var c = row.querySelector('.nx-mail-row-check');
            if (c) c.checked = checked;
        });
    }

    function renderBulkSelectBanner(allRows, visRows, ids, visChecked) {
        if (!bulkSelectBanner) return;
        var folderTitle = bulkSelectBanner.getAttribute('data-folder-title') || 'this folder';
        var hasOffPage = allRows.length > visRows.length;
        var allSelected = allRows.length > 0 && ids.length === allRows.length;
        var pageAllSelected = visRows.length > 0 && visChecked === visRows.length;

        if (!hasOffPage || (!allSelected && !pageAllSelected)) {
            bulkSelectBanner.hidden = true;
            clearEl(bulkSelectBanner);
            return;
        }

        clearEl(bulkSelectBanner);
        if (allSelected) {
            bulkSelectBanner.appendChild(document.createTextNode('All '));
            var bAll = document.createElement('strong');
            bAll.textContent = String(allRows.length);
            bulkSelectBanner.appendChild(bAll);
            bulkSelectBanner.appendChild(document.createTextNode(' messages in '));
            var bFld = document.createElement('strong');
            bFld.textContent = folderTitle;
            bulkSelectBanner.appendChild(bFld);
            bulkSelectBanner.appendChild(document.createTextNode(' are selected. '));
            var clearBtn = document.createElement('button');
            clearBtn.type = 'button';
            clearBtn.className = 'nx-bulk-banner-link';
            clearBtn.textContent = 'Clear selection';
            clearBtn.addEventListener('click', function () {
                setAllMailRowsChecked(false);
                syncBulkToolbar();
            });
            bulkSelectBanner.appendChild(clearBtn);
        } else {
            bulkSelectBanner.appendChild(document.createTextNode('All '));
            var bPage = document.createElement('strong');
            bPage.textContent = String(visRows.length);
            bulkSelectBanner.appendChild(bPage);
            bulkSelectBanner.appendChild(document.createTextNode(' messages on this page are selected. '));
            var selAllBtn = document.createElement('button');
            selAllBtn.type = 'button';
            selAllBtn.className = 'nx-bulk-banner-link';
            selAllBtn.textContent = 'Select all ' + allRows.length + ' messages in ' + folderTitle;
            selAllBtn.addEventListener('click', function () {
                setAllMailRowsChecked(true);
                syncBulkToolbar();
            });
            bulkSelectBanner.appendChild(selAllBtn);
        }
        bulkSelectBanner.hidden = false;
    }

    function syncBulkToolbar() {
        var ids = getSelectedBulkIds();
        var allRows = getAllMailRows();
        var visRows = getVisibleMailRows();
        var visChecked = visRows.filter(function (r) {
            var c = r.querySelector('.nx-mail-row-check');
            return c && c.checked;
        }).length;

        if (bulkActionsGroup) bulkActionsGroup.hidden = ids.length === 0;
        if (bulkCountLabel) bulkCountLabel.textContent = ids.length + ' selected';
        if (bulkSelectAll) {
            bulkSelectAll.checked = (allRows.length > 0 && ids.length === allRows.length) || (visRows.length > 0 && visChecked === visRows.length);
            bulkSelectAll.indeterminate = (visChecked > 0 && visChecked < visRows.length) || (ids.length > 0 && visChecked === 0);
        }
        allRows.forEach(function (row) {
            var c = row.querySelector('.nx-mail-row-check');
            row.classList.toggle('is-selected', Boolean(c && c.checked));
        });
        renderBulkSelectBanner(allRows, visRows, ids, visChecked);
    }

    document.querySelectorAll('#nxMailRows .nx-mail-row-check').forEach(function (chk) {
        chk.addEventListener('click', function (e) { e.stopPropagation(); });
        chk.addEventListener('change', function () { syncBulkToolbar(); });
    });

    var mailRowsContainer = document.getElementById('nxMailRows');
    if (mailRowsContainer && typeof MutationObserver !== 'undefined') {
        var pgSyncScheduled = false;
        var pgObserver = new MutationObserver(function () {
            if (pgSyncScheduled) return;
            pgSyncScheduled = true;
            window.requestAnimationFrame(function () {
                pgSyncScheduled = false;
                syncBulkToolbar();
            });
        });
        pgObserver.observe(mailRowsContainer, { attributes: true, attributeFilter: ['class', 'hidden'], subtree: true });
    }

    if (bulkSelectAll) {
        bulkSelectAll.addEventListener('change', function () {
            if (bulkSelectAll.checked) {
                getVisibleMailRows().forEach(function (row) {
                    var c = row.querySelector('.nx-mail-row-check');
                    if (c) c.checked = true;
                });
            } else {
                setAllMailRowsChecked(false);
            }
            syncBulkToolbar();
        });
    }

    if (bulkSelectMenuBtn && bulkSelectMenu) {
        bulkSelectMenuBtn.addEventListener('click', function (e) {
            e.stopPropagation();
            bulkSelectMenu.hidden = !bulkSelectMenu.hidden;
            bulkSelectMenuBtn.setAttribute('aria-expanded', bulkSelectMenu.hidden ? 'false' : 'true');
        });
        bulkSelectMenu.querySelectorAll('[data-select-preset]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var preset = btn.getAttribute('data-select-preset') || 'none';
                if (preset === 'all_folder') {
                    setAllMailRowsChecked(true);
                } else if (preset === 'none') {
                    setAllMailRowsChecked(false);
                } else {
                    setAllMailRowsChecked(false);
                    getVisibleMailRows().forEach(function (row) {
                        var c = row.querySelector('.nx-mail-row-check');
                        if (!c) return;
                        var isRead = row.getAttribute('data-is-read') === '1';
                        var isStar = row.getAttribute('data-is-starred') === '1';
                        c.checked = preset === 'all'
                            || (preset === 'read' && isRead)
                            || (preset === 'unread' && !isRead)
                            || (preset === 'starred' && isStar)
                            || (preset === 'unstarred' && !isStar);
                    });
                }
                bulkSelectMenu.hidden = true;
                bulkSelectMenuBtn.setAttribute('aria-expanded', 'false');
                syncBulkToolbar();
            });
        });
    }

    async function runBulkOp(op, extraFolder) {
        if (isBulkBusy) return;
        var ids = getSelectedBulkIds();
        if (ids.length === 0) return;
        setBulkBusyState(true, describeBulkOp(op, ids.length), false);
        var chunkSize = 500;
        try {
            for (var i = 0; i < ids.length; i += chunkSize) {
                if (ids.length > chunkSize) {
                    setBulkBusyState(true, describeBulkOp(op, ids.length) + ' (' + Math.min(i + chunkSize, ids.length) + '/' + ids.length + ')', false);
                }
                var payload = { _action: 'bulk_mutate', bulk_op: op, message_ids: ids.slice(i, i + chunkSize) };
                if (extraFolder) payload.folder = extraFolder;
                var out = await postAction(payload);
                if (!out.res.ok) {
                    var msg = (out.json && out.json.message) || 'Bulk action failed. Please try again.';
                    setBulkBusyState(false, msg, true);
                    return;
                }
            }
            window.location.reload();
        } catch (err) {
            setBulkBusyState(false, (err && err.message) || 'Network error during bulk action.', true);
        }
    }

    if (btnMailRefresh) {
        btnMailRefresh.addEventListener('click', function () {
            if (isBulkBusy) return;
            setBulkBusyState(true, 'Refreshing…', false);
            window.location.reload();
        });
    }
    var btnBulkArchive = document.getElementById('btnBulkArchive');
    if (btnBulkArchive) {
        btnBulkArchive.addEventListener('click', function () {
            runBulkOp(activeFolder === 'archive' ? 'unarchive' : 'archive');
        });
    }
    var btnBulkMarkRead = document.getElementById('btnBulkMarkRead');
    if (btnBulkMarkRead) btnBulkMarkRead.addEventListener('click', function () { runBulkOp('mark_read'); });
    var btnBulkMarkUnread = document.getElementById('btnBulkMarkUnread');
    if (btnBulkMarkUnread) btnBulkMarkUnread.addEventListener('click', function () { runBulkOp('mark_unread'); });
    var btnBulkStar = document.getElementById('btnBulkStar');
    if (btnBulkStar) btnBulkStar.addEventListener('click', function () { runBulkOp('star'); });
    var btnBulkTrash = document.getElementById('btnBulkTrash');
    if (btnBulkTrash) {
        btnBulkTrash.addEventListener('click', function () {
            runBulkOp(activeFolder === 'trash' ? 'delete_forever' : 'trash');
        });
    }
    if (bulkMoveBtn && bulkMoveMenu) {
        bulkMoveBtn.addEventListener('click', function (e) {
            e.stopPropagation();
            bulkMoveMenu.hidden = !bulkMoveMenu.hidden;
            bulkMoveBtn.setAttribute('aria-expanded', bulkMoveMenu.hidden ? 'false' : 'true');
        });
        bulkMoveMenu.querySelectorAll('[data-bulk-move]').forEach(function (item) {
            item.addEventListener('click', function () {
                var target = item.getAttribute('data-bulk-move') || '';
                bulkMoveMenu.hidden = true;
                bulkMoveBtn.setAttribute('aria-expanded', 'false');
                if (target) runBulkOp('move_folder', target);
            });
        });
    }

    // 11. Folder View & Dynamic Filter Modal (NEXUS-66)
    var fvModal = document.getElementById('nxFolderViewModal');
    var fvForm = document.getElementById('nxFolderViewForm');
    var fvTitle = document.getElementById('nxFvModalTitle');
    var fvId = document.getElementById('nxFvId');
    var fvName = document.getElementById('nxFvName');
    var fvColor = document.getElementById('nxFvColor');
    var fvShowTab = document.getElementById('nxFvShowAsTab');
    var fvIncArch = document.getElementById('nxFvIncludeArchived');
    var fvMatchMode = document.getElementById('nxFvMatchMode');
    var fvRulesList = document.getElementById('nxFvRulesList');
    var fvStatus = document.getElementById('nxFvStatus');
    var fvDeleteBtn = document.getElementById('btnFvDelete');

    function addFvRuleRow(rule) {
        if (!fvRulesList) return;
        var r = rule || { field: 'from', operator: 'contains', value: '' };
        var row = document.createElement('div');
        row.className = 'nx-fv-rule-row';

        var fieldSel = document.createElement('select');
        fieldSel.className = 'nx-mail-org-select nx-fv-field-sel';
        [['from', 'From'], ['to', 'To'], ['subject', 'Subject'], ['body', 'Body'], ['domain', 'Sender domain']].forEach(function (pair) {
            var opt = document.createElement('option');
            opt.value = pair[0];
            opt.textContent = pair[1];
            if (r.field === pair[0]) opt.selected = true;
            fieldSel.appendChild(opt);
        });

        var opSel = document.createElement('select');
        opSel.className = 'nx-mail-org-select nx-fv-op-sel';
        [['contains', 'contains'], ['not_contains', 'does not contain'], ['equals', 'equals'], ['starts_with', 'starts with'], ['ends_with', 'ends with']].forEach(function (pair) {
            var opt = document.createElement('option');
            opt.value = pair[0];
            opt.textContent = pair[1];
            if (r.operator === pair[0]) opt.selected = true;
            opSel.appendChild(opt);
        });

        var valInp = document.createElement('input');
        valInp.type = 'text';
        valInp.className = 'form-control form-control-sm nx-fv-val-inp';
        valInp.placeholder = 'e.g. newsletter, github.com';
        valInp.value = String(r.value || '');

        var delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn btn-secondary btn-xs';
        delBtn.textContent = '×';
        delBtn.setAttribute('aria-label', 'Remove rule');
        delBtn.addEventListener('click', function () { row.remove(); });

        row.appendChild(fieldSel);
        row.appendChild(opSel);
        row.appendChild(valInp);
        row.appendChild(delBtn);
        fvRulesList.appendChild(row);
    }

    function openFolderViewModal(folderObj) {
        if (!fvModal) return;
        if (fvStatus) fvStatus.textContent = '';
        if (fvRulesList) clearEl(fvRulesList);
        if (folderObj) {
            if (fvTitle) fvTitle.textContent = 'Edit Folder View & Filters';
            if (fvId) fvId.value = String(folderObj.id || '');
            if (fvName) fvName.value = String(folderObj.name || '');
            if (fvColor) fvColor.value = String(folderObj.color || '#0284c7');
            if (fvShowTab) fvShowTab.checked = folderObj.show_as_tab !== false;
            if (fvIncArch) fvIncArch.checked = Boolean(folderObj.include_archived);
            if (fvMatchMode) fvMatchMode.value = folderObj.match_mode === 'all' ? 'all' : 'any';
            if (fvDeleteBtn) fvDeleteBtn.hidden = false;
            var rules = Array.isArray(folderObj.filter_rules) ? folderObj.filter_rules : [];
            if (rules.length === 0) addFvRuleRow();
            else rules.forEach(addFvRuleRow);
        } else {
            if (fvTitle) fvTitle.textContent = 'New Folder View Tab';
            if (fvId) fvId.value = '';
            if (fvName) fvName.value = '';
            if (fvColor) fvColor.value = '#0284c7';
            if (fvShowTab) fvShowTab.checked = true;
            if (fvIncArch) fvIncArch.checked = false;
            if (fvMatchMode) fvMatchMode.value = 'any';
            if (fvDeleteBtn) fvDeleteBtn.hidden = true;
            addFvRuleRow();
        }
        fvModal.classList.add('show');
        fvModal.setAttribute('aria-hidden', 'false');
        if (fvName) fvName.focus();
    }

    function closeFolderViewModal() {
        if (fvModal) {
            fvModal.classList.remove('show');
            fvModal.setAttribute('aria-hidden', 'true');
        }
    }

    var btnNewFv = document.getElementById('btnNewFolderViewTab');
    if (btnNewFv) btnNewFv.addEventListener('click', function () { openFolderViewModal(null); });
    document.querySelectorAll('[data-edit-folder-view]').forEach(function (btn) {
        btn.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopPropagation();
            var id = btn.getAttribute('data-edit-folder-view') || '';
            var found = (wsData.folders || wsData.customFolders || []).find(function (f) { return String(f.id) === id; });
            openFolderViewModal(found || null);
        });
    });
    var btnCloseFv = document.getElementById('btnCloseFvModal');
    var btnCancelFv = document.getElementById('btnFvCancel');
    if (btnCloseFv) btnCloseFv.addEventListener('click', closeFolderViewModal);
    if (btnCancelFv) btnCancelFv.addEventListener('click', closeFolderViewModal);
    if (fvModal) {
        fvModal.addEventListener('click', function (e) {
            if (e.target === fvModal) closeFolderViewModal();
        });
    }
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && fvModal && fvModal.classList.contains('show')) {
            closeFolderViewModal();
        }
    });
    var btnAddRule = document.getElementById('btnFvAddRule');
    if (btnAddRule) btnAddRule.addEventListener('click', function () { addFvRuleRow(); });

    if (fvDeleteBtn) {
        fvDeleteBtn.addEventListener('click', async function () {
            var id = fvId ? fvId.value : '';
            if (!id) return;
            var out = await postAction({ _action: 'delete_folder', folder_id: id });
            if (out.res.ok) window.location.href = appBase + '/mail/?folder=inbox';
        });
    }

    if (fvForm) {
        fvForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            var rules = [];
            if (fvRulesList) {
                fvRulesList.querySelectorAll('.nx-fv-rule-row').forEach(function (row) {
                    var val = (row.querySelector('.nx-fv-val-inp') || {}).value || '';
                    if (!val.trim()) return;
                    rules.push({
                        field: (row.querySelector('.nx-fv-field-sel') || {}).value || 'from',
                        operator: (row.querySelector('.nx-fv-op-sel') || {}).value || 'contains',
                        value: val.trim(),
                    });
                });
            }
            var btnSaveFv = document.getElementById('btnFvSave');
            if (btnSaveFv) btnSaveFv.disabled = true;
            if (fvStatus) fvStatus.textContent = 'Saving...';
            try {
                var out = await postAction({
                    _action: 'save_folder',
                    id: fvId ? fvId.value : '',
                    name: fvName ? fvName.value.trim() : '',
                    color: fvColor ? fvColor.value : '#0284c7',
                    show_as_tab: fvShowTab ? fvShowTab.checked : true,
                    include_archived: fvIncArch ? fvIncArch.checked : false,
                    match_mode: fvMatchMode ? fvMatchMode.value : 'any',
                    filter_rules: rules,
                });
                if (out.res.ok && out.json && out.json.data && out.json.data.folder) {
                    window.location.href = appBase + '/mail/?folder=' + encodeURIComponent('folder:' + out.json.data.folder.id);
                    return;
                }
                if (fvStatus) {
                    fvStatus.textContent = (out.json && out.json.message) || 'Could not save folder view.';
                }
            } catch (err) {
                if (fvStatus) {
                    fvStatus.textContent = (err && err.message) || 'Network error saving folder view.';
                }
            } finally {
                if (btnSaveFv) btnSaveFv.disabled = false;
            }
        });
    }

    document.addEventListener('click', function (e) {
        if (bulkSelectMenu && !bulkSelectMenu.hidden && (!e.target.closest || !e.target.closest('#nxBulkSelectSplit'))) {
            bulkSelectMenu.hidden = true;
            if (bulkSelectMenuBtn) bulkSelectMenuBtn.setAttribute('aria-expanded', 'false');
        }
        if (bulkMoveMenu && !bulkMoveMenu.hidden && (!e.target.closest || !e.target.closest('#nxBulkArchiveSplit'))) {
            bulkMoveMenu.hidden = true;
            if (bulkMoveBtn) bulkMoveBtn.setAttribute('aria-expanded', 'false');
        }
    });

    function setArchiveMenuOpen(open) {
        if (!archiveMenu || !archiveMenuBtn) return;
        archiveMenu.hidden = !open;
        archiveMenuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
        if (archiveSplit) archiveSplit.classList.toggle('is-open', open);
    }

    if (archiveMenuBtn && archiveMenu) {
        archiveMenuBtn.addEventListener('click', function (e) {
            e.stopPropagation();
            setArchiveMenuOpen(archiveMenu.hidden);
        });

        archiveMenu.querySelectorAll('[data-move-folder]').forEach(function (item) {
            item.addEventListener('click', async function () {
                if (isOrganizeBusy) return;
                var msgId = getSelectedMessageId();
                var target = item.getAttribute('data-move-folder') || '';
                setArchiveMenuOpen(false);
                if (!msgId || !target) return;
                isOrganizeBusy = true;
                if (btnArchive) btnArchive.disabled = true;
                if (archiveMenuBtn) archiveMenuBtn.disabled = true;
                var origText = btnArchive ? btnArchive.textContent : '';
                if (btnArchive) btnArchive.textContent = 'Moving…';
                try {
                    var out = await postAction({ _action: 'move_folder', message_id: msgId, folder: target });
                    if (out.res.ok) {
                        window.location.href = appBase + '/mail/?folder=' + encodeURIComponent(target);
                        return;
                    }
                    isOrganizeBusy = false;
                    if (btnArchive) { btnArchive.disabled = false; btnArchive.textContent = origText; }
                    if (archiveMenuBtn) archiveMenuBtn.disabled = false;
                } catch (err) {
                    isOrganizeBusy = false;
                    if (btnArchive) { btnArchive.disabled = false; btnArchive.textContent = origText; }
                    if (archiveMenuBtn) archiveMenuBtn.disabled = false;
                }
            });
        });

        document.addEventListener('click', function (e) {
            if (archiveMenu.hidden) return;
            if (archiveSplit && archiveSplit.contains(e.target)) return;
            setArchiveMenuOpen(false);
        });

        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && !archiveMenu.hidden) {
                setArchiveMenuOpen(false);
            }
        });
    }

    var activeTagsWrap = document.getElementById('nxReaderActiveTags');
    function renderMessageTags(tagIds) {
        if (!activeTagsWrap) return;
        clearEl(activeTagsWrap);
        (Array.isArray(tagIds) ? tagIds : []).forEach(function (tid) {
            var t = tagMap[tid];
            if (!t) return;
            var chip = document.createElement('span');
            chip.className = 'nx-mail-tag-chip';
            chip.style.backgroundColor = String(t.color || '#087068');
            chip.appendChild(document.createTextNode(String(t.name || '')));
            var xBtn = document.createElement('button');
            xBtn.type = 'button';
            xBtn.textContent = '×';
            xBtn.setAttribute('aria-label', 'Remove tag ' + String(t.name || ''));
            xBtn.addEventListener('click', async function () {
                var msgId = getSelectedMessageId();
                if (!msgId) return;
                var out = await postAction({ _action: 'remove_tag', message_id: msgId, tag_id: tid });
                if (out.res.ok && out.json.data && out.json.data.message) {
                    renderMessageTags(out.json.data.message.tags || []);
                }
            });
            chip.appendChild(xBtn);
            activeTagsWrap.appendChild(chip);
        });
    }

    var addTagSel = document.getElementById('nxReaderAddTag');
    if (addTagSel) {
        addTagSel.addEventListener('change', async function () {
            var msgId = getSelectedMessageId();
            var tid = addTagSel.value;
            addTagSel.value = '';
            if (!msgId || !tid) return;
            var out = await postAction({ _action: 'add_tag', message_id: msgId, tag_id: tid });
            if (out.res.ok && out.json.data && out.json.data.message) {
                renderMessageTags(out.json.data.message.tags || []);
            }
        });
    }

    // Listen for active message selection changes from the main mail script
    document.addEventListener('click', function (e) {
        var row = e.target && e.target.closest ? e.target.closest('.nx-mail-row') : null;
        if (!row) return;
        var rawTags = row.getAttribute('data-tags') || '';
        renderMessageTags(rawTags ? rawTags.split(',').filter(Boolean) : []);
    });

    // Compose From selector: sync account_id vs from_address
    var composeFromSel = document.getElementById('composeFrom');
    var composeAccHidden = document.getElementById('composeAccountId');
    var composeFromAddrHidden = document.getElementById('composeFromAddress');
    if (composeFromSel && composeAccHidden && composeFromAddrHidden) {
        var syncComposeFrom = function () {
            var val = composeFromSel.value || '';
            if (val.indexOf('ext:') === 0) {
                composeAccHidden.value = val.slice(4);
                composeFromAddrHidden.value = '';
            } else if (val.indexOf('addr:') === 0) {
                composeAccHidden.value = '';
                composeFromAddrHidden.value = val.slice(5);
            } else {
                composeAccHidden.value = '';
                composeFromAddrHidden.value = '';
            }
        };
        composeFromSel.addEventListener('change', syncComposeFrom);
        syncComposeFrom();
    }

    // 10. External Accounts Auto-Refresh Schedule & Active Tab Polling
    var extSyncForm = document.getElementById('nxExtAutoSyncForm');
    var extSyncSelect = document.getElementById('nxExtSyncInterval');
    var extSyncFb = document.getElementById('nxExtSyncFeedback');
    var extSyncNowBtn = document.getElementById('btnSyncAllExternalNow');
    var autoSyncStatus = document.getElementById('nxAutoSyncStatus');
    var extSyncTimer = null;
    var isExtSyncing = false;
    var extSyncOverdue = false;

    function formatSyncInterval(sec) {
        if (sec === 30) return '30s';
        if (sec === 60) return '1 min';
        if (sec === 300) return '5 min';
        if (sec === 600) return '10 min';
        if (sec === 1800) return '30 min';
        if (sec === 3600) return '1 hr';
        if (sec === 86400) return '24 hr';
        return 'Off';
    }

    function anyModalOpen() {
        return ['composeModal', 'mailSettingsModal', 'accountsModal', 'trustedSendersModal', 'nxFolderViewModal'].some(function (id) {
            var el = document.getElementById(id);
            return el && el.classList.contains('show');
        });
    }

    function setAutoSyncStatus(text, newCount) {
        if (!autoSyncStatus) return;
        clearEl(autoSyncStatus);
        var label = document.createElement('span');
        label.textContent = text;
        autoSyncStatus.appendChild(label);
        if (newCount && newCount > 0) {
            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'nx-autosync-refresh-btn';
            btn.textContent = 'Refresh (' + newCount + ' new)';
            btn.addEventListener('click', function () {
                window.location.reload();
            });
            autoSyncStatus.appendChild(btn);
        }
        autoSyncStatus.hidden = false;
    }

    async function runExternalAutoSync(manual) {
        if (isExtSyncing) return;
        if (!manual && document.hidden) {
            extSyncOverdue = true;
            return;
        }
        extSyncOverdue = false;
        isExtSyncing = true;
        if (extSyncNowBtn && manual) extSyncNowBtn.disabled = true;

        var interval = Number(wsData.externalSyncInterval || 0);
        if (interval > 0 || manual) {
            setAutoSyncStatus('↻ Syncing external accounts…', 0);
        }

        try {
            var out = await postAction({ _action: 'sync_all_accounts' });
            var now = new Date();
            var hh = String(now.getHours()).padStart(2, '0');
            var mm = String(now.getMinutes()).padStart(2, '0');
            if (out.res.ok && out.json && out.json.data) {
                var synced = Number(out.json.data.synced_total || 0);
                if (manual) {
                    setFeedback(extSyncFb, true, out.json.message || 'Sync complete.');
                }
                if (synced > 0 && !anyModalOpen()) {
                    window.location.reload();
                    return;
                }
                var baseLabel = interval > 0 ? ('↻ Auto: ' + formatSyncInterval(interval) + ' · ' + hh + ':' + mm) : ('Synced ' + hh + ':' + mm);
                setAutoSyncStatus(baseLabel, synced);
            } else {
                if (manual) {
                    setFeedback(extSyncFb, false, (out.json && out.json.message) || 'Sync failed.');
                }
                if (interval > 0) {
                    setAutoSyncStatus('↻ Auto: ' + formatSyncInterval(interval) + ' · Sync error', 0);
                }
            }
        } catch (err) {
            if (manual) {
                setFeedback(extSyncFb, false, err.message);
            }
        } finally {
            isExtSyncing = false;
            if (extSyncNowBtn && manual) extSyncNowBtn.disabled = false;
        }
    }

    function startExternalAutoSyncTimer() {
        if (extSyncTimer) {
            window.clearInterval(extSyncTimer);
            extSyncTimer = null;
        }
        var interval = Number(wsData.externalSyncInterval || 0);
        var accountCount = Number(wsData.externalAccountCount || 0);
        if (interval <= 0 || accountCount <= 0) {
            if (autoSyncStatus) autoSyncStatus.hidden = true;
            return;
        }
        setAutoSyncStatus('↻ Auto-refresh: ' + formatSyncInterval(interval), 0);
        extSyncTimer = window.setInterval(function () {
            runExternalAutoSync(false);
        }, interval * 1000);
    }

    if (extSyncForm && extSyncSelect) {
        extSyncForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            var nextVal = Number(extSyncSelect.value || 0);
            try {
                var out = await postAction({
                    _action: 'save_settings',
                    external_sync_interval_seconds: nextVal
                });
                setFeedback(extSyncFb, out.res.ok, out.json.message || (out.res.ok ? 'Auto-refresh schedule saved.' : 'Failed.'));
                if (out.res.ok) {
                    wsData.externalSyncInterval = nextVal;
                    startExternalAutoSyncTimer();
                }
            } catch (err) {
                setFeedback(extSyncFb, false, err.message);
            }
        });
    }

    if (extSyncNowBtn) {
        extSyncNowBtn.addEventListener('click', function () {
            runExternalAutoSync(true);
        });
    }

    document.addEventListener('visibilitychange', function () {
        if (!document.hidden && extSyncOverdue && Number(wsData.externalSyncInterval || 0) > 0 && Number(wsData.externalAccountCount || 0) > 0) {
            runExternalAutoSync(false);
        }
    });

    startExternalAutoSyncTimer();

    // 11. Gmail-Style Attachment Preview Tray & Click-to-Enlarge Lightbox
    var attTray = document.getElementById('nxReaderAttachmentsTray');
    var attTrayTitle = document.getElementById('nxAttTrayTitle');
    var attGrid = document.getElementById('nxReaderAttachmentsGrid');
    var lbModal = document.getElementById('nxAttachmentLightbox');
    var lbTitle = document.getElementById('nxLightboxTitle');
    var lbMeta = document.getElementById('nxLightboxMeta');
    var lbImg = document.getElementById('nxLightboxImg');
    var lbStage = document.getElementById('nxLightboxStage');
    var lbDownload = document.getElementById('nxLightboxDownload');
    var lbPrev = document.getElementById('nxLightboxPrev');
    var lbNext = document.getElementById('nxLightboxNext');
    var lbZoomIn = document.getElementById('nxLightboxZoomIn');
    var lbZoomOut = document.getElementById('nxLightboxZoomOut');
    var lbZoomReset = document.getElementById('nxLightboxZoomReset');
    var lbClose = document.getElementById('nxLightboxClose');

    var SAFE_IMG_URI_RE = /^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+\/=]+$/;
    var lightboxImages = [];
    var lightboxIndex = 0;
    var lightboxZoom = 1;

    function isSafeImageDataUri(uri) {
        return typeof uri === 'string' && SAFE_IMG_URI_RE.test(uri);
    }

    function formatBytes(bytes) {
        var n = Number(bytes || 0);
        if (!Number.isFinite(n) || n <= 0) return '';
        if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
        if (n >= 1024) return Math.round(n / 1024) + ' KB';
        return n + ' B';
    }

    function getFileExt(name, mime) {
        var s = String(name || '');
        var dot = s.lastIndexOf('.');
        if (dot > 0 && dot < s.length - 1) {
            return s.slice(dot + 1, dot + 6).toUpperCase();
        }
        var m = String(mime || '').split('/')[1] || 'FILE';
        return m.replace('+xml', '').slice(0, 5).toUpperCase();
    }

    function applyLightboxZoom(z) {
        lightboxZoom = Math.max(0.5, Math.min(3, Math.round(z * 100) / 100));
        if (lbImg) {
            lbImg.style.transform = 'scale(' + lightboxZoom + ')';
        }
        if (lbZoomReset) {
            lbZoomReset.textContent = Math.round(lightboxZoom * 100) + '%';
        }
    }

    function showLightboxSlide(idx) {
        if (!lightboxImages.length) return;
        lightboxIndex = ((idx % lightboxImages.length) + lightboxImages.length) % lightboxImages.length;
        var item = lightboxImages[lightboxIndex];
        if (lbImg) {
            lbImg.src = item.uri;
            lbImg.alt = item.name;
        }
        if (lbTitle) lbTitle.textContent = item.name;
        if (lbMeta) {
            var parts = [];
            if (item.sizeLabel) parts.push(item.sizeLabel);
            if (lightboxImages.length > 1) parts.push((lightboxIndex + 1) + ' of ' + lightboxImages.length);
            lbMeta.textContent = parts.join(' · ');
        }
        if (lbDownload) {
            lbDownload.href = item.uri;
            lbDownload.setAttribute('download', item.name);
        }
        var showNav = lightboxImages.length > 1;
        if (lbPrev) lbPrev.hidden = !showNav;
        if (lbNext) lbNext.hidden = !showNav;
        applyLightboxZoom(1);
    }

    function openLightbox(idx) {
        if (!lbModal || !lightboxImages.length) return;
        showLightboxSlide(idx);
        lbModal.classList.add('show');
        lbModal.setAttribute('aria-hidden', 'false');
    }

    function closeLightbox() {
        if (!lbModal) return;
        lbModal.classList.remove('show');
        lbModal.setAttribute('aria-hidden', 'true');
        if (lbImg) lbImg.removeAttribute('src');
        applyLightboxZoom(1);
    }

    function renderAttachmentTray(attachments, scanStatus) {
        if (!attTray || !attGrid) return;
        clearEl(attGrid);
        lightboxImages = [];

        var list = Array.isArray(attachments) ? attachments : [];
        if (list.length === 0) {
            attTray.hidden = true;
            return;
        }

        var isInfected = String(scanStatus || 'clean').toLowerCase() === 'infected';
        if (attTrayTitle) {
            attTrayTitle.textContent = list.length === 1 ? '1 attachment' : (list.length + ' attachments');
        }

        list.forEach(function (rawAtt) {
            var att = (rawAtt && typeof rawAtt === 'object') ? rawAtt : { name: String(rawAtt || 'attachment') };
            var name = String(att.name || 'attachment');
            var sizeLabel = formatBytes(att.size);
            var mime = String(att.content_type || '');
            var preview = String(att.preview_data_uri || '');
            var ext = getFileExt(name, mime);

            if (!isInfected && isSafeImageDataUri(preview)) {
                var slideIndex = lightboxImages.length;
                lightboxImages.push({ name: name, uri: preview, sizeLabel: sizeLabel });

                var cardBtn = document.createElement('button');
                cardBtn.type = 'button';
                cardBtn.className = 'nx-att-card nx-att-card-image';
                cardBtn.setAttribute('aria-label', 'Preview attachment ' + name);

                var thumbWrap = document.createElement('div');
                thumbWrap.className = 'nx-att-thumb-wrap';
                var img = document.createElement('img');
                img.src = preview;
                img.alt = name;
                var overlay = document.createElement('span');
                overlay.className = 'nx-att-thumb-overlay';
                overlay.textContent = 'Click to enlarge';
                thumbWrap.appendChild(img);
                thumbWrap.appendChild(overlay);

                var footer = document.createElement('div');
                footer.className = 'nx-att-card-footer';
                var badge = document.createElement('span');
                badge.className = 'nx-att-ext-badge';
                badge.textContent = ext;
                var meta = document.createElement('div');
                meta.className = 'nx-att-file-meta';
                var nm = document.createElement('div');
                nm.className = 'nx-att-file-name';
                nm.textContent = name;
                var sz = document.createElement('div');
                sz.className = 'nx-att-file-size';
                sz.textContent = sizeLabel || 'Image';
                meta.appendChild(nm);
                meta.appendChild(sz);
                footer.appendChild(badge);
                footer.appendChild(meta);

                cardBtn.appendChild(thumbWrap);
                cardBtn.appendChild(footer);
                cardBtn.addEventListener('click', function () {
                    openLightbox(slideIndex);
                });
                attGrid.appendChild(cardBtn);
            } else {
                var fileCard = document.createElement('div');
                fileCard.className = 'nx-att-card nx-att-card-file' + (isInfected ? ' is-quarantined' : '');

                var iconBox = document.createElement('div');
                iconBox.className = 'nx-att-file-icon-box';
                var iconBadge = document.createElement('span');
                iconBadge.className = 'nx-att-ext-badge is-large';
                iconBadge.textContent = ext;
                iconBox.appendChild(iconBadge);

                var fFooter = document.createElement('div');
                fFooter.className = 'nx-att-card-footer';
                var fMeta = document.createElement('div');
                fMeta.className = 'nx-att-file-meta';
                var fName = document.createElement('div');
                fName.className = 'nx-att-file-name';
                fName.textContent = name;
                var fSub = document.createElement('div');
                fSub.className = 'nx-att-file-size';
                fSub.textContent = (sizeLabel ? sizeLabel + ' · ' : '') + (isInfected ? 'Quarantined' : 'Blocked');
                fMeta.appendChild(fName);
                fMeta.appendChild(fSub);
                fFooter.appendChild(fMeta);

                fileCard.appendChild(iconBox);
                fileCard.appendChild(fFooter);
                attGrid.appendChild(fileCard);
            }
        });

        attTray.hidden = false;
    }

    if (lbClose) lbClose.addEventListener('click', closeLightbox);
    if (lbPrev) lbPrev.addEventListener('click', function () { showLightboxSlide(lightboxIndex - 1); });
    if (lbNext) lbNext.addEventListener('click', function () { showLightboxSlide(lightboxIndex + 1); });
    if (lbZoomIn) lbZoomIn.addEventListener('click', function () { applyLightboxZoom(lightboxZoom + 0.25); });
    if (lbZoomOut) lbZoomOut.addEventListener('click', function () { applyLightboxZoom(lightboxZoom - 0.25); });
    if (lbZoomReset) lbZoomReset.addEventListener('click', function () { applyLightboxZoom(1); });
    if (lbStage) {
        lbStage.addEventListener('click', function (e) {
            if (e.target === lbStage || (e.target && e.target.classList && e.target.classList.contains('nx-att-lightbox-viewport'))) {
                closeLightbox();
            }
        });
    }

    document.addEventListener('keydown', function (e) {
        if (!lbModal || !lbModal.classList.contains('show')) return;
        if (e.key === 'Escape') {
            closeLightbox();
        } else if (e.key === 'ArrowLeft') {
            showLightboxSlide(lightboxIndex - 1);
        } else if (e.key === 'ArrowRight') {
            showLightboxSlide(lightboxIndex + 1);
        } else if (e.key === '+' || e.key === '=') {
            applyLightboxZoom(lightboxZoom + 0.25);
        } else if (e.key === '-') {
            applyLightboxZoom(lightboxZoom - 0.25);
        } else if (e.key === '0') {
            applyLightboxZoom(1);
        }
    });

    document.addEventListener('nx:mail-opened', function (e) {
        var detail = (e && e.detail) ? e.detail : {};
        var msg = detail.message || {};
        renderAttachmentTray(msg.attachments || [], detail.scanStatus || msg.scan_status || 'clean');
    });

    document.addEventListener('nx:mail-closed', function () {
        closeLightbox();
        renderAttachmentTray([], 'clean');
    });

    if (Array.isArray(wsData.initialAttachments) && wsData.initialAttachments.length > 0) {
        renderAttachmentTray(wsData.initialAttachments, wsData.initialScanStatus || 'clean');
    }
})();
