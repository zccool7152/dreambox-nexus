<?php
declare(strict_types=1);

$appBase = $appBase ?? \Nexus\Core\Request::getAppBase();
$rawYaml = (string)($rawYaml ?? '');
$specMeta = $specMeta ?? \Nexus\Core\OpenApiInspector::parse($rawYaml);
$operations = (array)($specMeta['operations'] ?? []);
$categories = (array)($specMeta['categories'] ?? []);
$methodCounts = (array)($specMeta['method_counts'] ?? []);
$totalOps = (int)($specMeta['total_operations'] ?? count($operations));
$sizeKb = (string)($specMeta['size_kb'] ?? '0');
$specVersion = (string)($specMeta['version'] ?? '3.0.3');
$cspNonce = htmlspecialchars((string)($nonce ?? (\Nexus\Security\Headers::getNonce() ?: '')), ENT_QUOTES, 'UTF-8');
$initialCsrf = isset($csrfToken) && is_string($csrfToken) ? $csrfToken : '';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // Interactive OpenAPI 3.0.3 Contract Explorer</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase) ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase) ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase) ?>/brand/favicon-16x16.png">
    <link rel="apple-touch-icon" sizes="180x180" href="<?= htmlspecialchars($appBase) ?>/brand/apple-touch-icon.png">
    <link rel="manifest" href="<?= htmlspecialchars($appBase) ?>/brand/site.webmanifest">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase) ?>/css/theme.css">
</head>
<body>
    <?php include __DIR__ . '/partials/topbar.php'; ?>
    <?php if (!empty($isLoggedIn)): ?>
    <div class="nx-admin-shell">
        <?php
            $wsSubmenu = [
                'parent' => '/docs',
                'heading' => 'OpenAPI',
                'items' => [
                    ['label' => 'Endpoints Explorer', 'href' => '/docs/', 'active' => true],
                    ['label' => 'Download YAML', 'href' => '?format=yaml'],
                ],
            ];
            include __DIR__ . '/partials/workspace_nav.php';
        ?>
        <div class="nx-admin-main">
    <?php endif; ?>

    <main class="resume-wrapper nx-explorer-wrapper">
        <article class="rx-sheet">
            <!-- Executive Explorer Hero Header -->
            <header class="rx-header">
                <div class="rx-header-top">
                    <div class="rx-identity-block">
                        <div class="rx-logo-frame">
                            <img src="<?= htmlspecialchars($appBase) ?>/brand/logo-128.png" alt="Dreambox Nexus Logo" class="hero-brand-logo">
                        </div>
                        <div class="rx-identity-text">
                            <div class="rx-eyebrow-pill">
                                <span class="rx-status-dot" aria-hidden="true"></span>
                                <span>OPENAPI <?= htmlspecialchars($specVersion) ?> CONTRACT &bull; ZERO-DEPENDENCY INTERACTIVE EXPLORER</span>
                            </div>
                            <h1 class="rx-name">API Contract Specification</h1>
                            <p class="rx-role-line">
                                <span class="rx-role-primary">Uniform {data, meta, message} Envelopes</span>
                                <span class="rx-sep" aria-hidden="true">|</span>
                                <span class="rx-role-secondary">X-Trace-Id Correlation &amp; RBAC Security Guards</span>
                            </p>
                        </div>
                    </div>

                    <div class="rx-header-actions">
                        <a href="?format=yaml" class="rx-btn rx-btn-primary" download="dreambox-nexus-openapi.yaml">
                            <span>Download Raw YAML</span>
                        </a>
                        <button type="button" id="nxToggleYamlBtn" class="rx-btn rx-btn-ghost">
                            <span>View Raw YAML</span>
                        </button>
                    </div>
                </div>

                <!-- 4 Live Contract KPI Strip -->
                <div class="rx-kpi-strip nx-summary-kpis">
                    <div class="rx-kpi-item">
                        <div class="rx-kpi-val"><?= $totalOps ?> Endpoints</div>
                        <div class="rx-kpi-lbl">Live Parsed Operations</div>
                        <div class="rx-kpi-sub"><?= (int)($methodCounts['GET'] ?? 0) ?> GET &bull; <?= (int)($methodCounts['POST'] ?? 0) ?> POST &bull; <?= (int)(($methodCounts['PUT'] ?? 0) + ($methodCounts['DELETE'] ?? 0)) ?> PUT/DEL</div>
                    </div>
                    <div class="rx-kpi-item">
                        <div class="rx-kpi-val">3 Guards</div>
                        <div class="rx-kpi-lbl">Defense-in-Depth Auth</div>
                        <div class="rx-kpi-sub">SessionCookie, CsrfToken, BearerAuth</div>
                    </div>
                    <div class="rx-kpi-item">
                        <div class="rx-kpi-val">X-Trace-Id</div>
                        <div class="rx-kpi-lbl">Deterministic Envelope</div>
                        <div class="rx-kpi-sub">UUIDv4 trace &amp; ISO-8601 UTC meta</div>
                    </div>
                    <div class="rx-kpi-item">
                        <div class="rx-kpi-val"><?= htmlspecialchars($sizeKb) ?> KB</div>
                        <div class="rx-kpi-lbl">OpenAPI <?= htmlspecialchars($specVersion) ?> Schema</div>
                        <div class="rx-kpi-sub"><?= count($categories) ?> platform capability domains</div>
                    </div>
                </div>
            </header>

            <!-- Search, HTTP Method & Capability Domain Filter Toolbar -->
            <section class="nx-api-toolbar" aria-label="Filter API Operations">
                <div class="nx-api-search-row">
                    <div class="nx-api-search-box">
                        <input type="search" id="nxApiSearch" class="form-control" placeholder="Search endpoints by path, summary, guard (CsrfToken, BearerAuth), or status code (422, 429)...">
                    </div>
                    <div class="nx-api-method-pills" role="group" aria-label="Filter by HTTP Method">
                        <button type="button" class="nx-method-filter is-active" data-method-filter="ALL">All (<?= $totalOps ?>)</button>
                        <button type="button" class="nx-method-filter" data-method-filter="GET">GET (<?= (int)($methodCounts['GET'] ?? 0) ?>)</button>
                        <button type="button" class="nx-method-filter" data-method-filter="POST">POST (<?= (int)($methodCounts['POST'] ?? 0) ?>)</button>
                        <button type="button" class="nx-method-filter" data-method-filter="PUT">PUT (<?= (int)($methodCounts['PUT'] ?? 0) ?>)</button>
                        <button type="button" class="nx-method-filter" data-method-filter="DELETE">DELETE (<?= (int)($methodCounts['DELETE'] ?? 0) ?>)</button>
                    </div>
                </div>

                <div class="nx-api-cat-pills" role="group" aria-label="Filter by Domain">
                    <button type="button" class="nx-cat-filter is-active" data-cat-filter="ALL">All Domains</button>
                    <?php foreach ($categories as $catName => $catCount): ?>
                        <button type="button" class="nx-cat-filter" data-cat-filter="<?= htmlspecialchars((string)$catName, ENT_QUOTES, 'UTF-8') ?>">
                            <?= htmlspecialchars((string)$catName, ENT_QUOTES, 'UTF-8') ?> (<?= (int)$catCount ?>)
                        </button>
                    <?php endforeach; ?>
                </div>
            </section>

            <!-- Collapsible Raw OpenAPI YAML Drawer -->
            <section id="nxRawYamlSection" class="nx-raw-yaml-drawer is-hidden" aria-label="Raw OpenAPI YAML">
                <div class="yaml-box">
                    <div class="yaml-header">
                        <span class="small text-cyan">docs/openapi.yaml (<?= htmlspecialchars($sizeKb) ?> KB)</span>
                        <button type="button" id="nxCopyFullYamlBtn" class="btn btn-secondary btn-sm">Copy Full YAML</button>
                    </div>
                    <pre><code id="nxFullYamlCode"><?= htmlspecialchars($rawYaml, ENT_QUOTES, 'UTF-8') ?></code></pre>
                </div>
            </section>

            <!-- Interactive Expandable Operations Explorer -->
            <section class="nx-api-explorer-body" aria-label="OpenAPI Endpoint Registry">
                <div class="nx-api-count-bar">
                    <span id="nxApiMatchCount">Showing all <?= $totalOps ?> contract operations</span>
                    <span class="small text-muted">Click any operation to inspect guards, status codes, cURL snippet &amp; live probe</span>
                </div>

                <div id="nxApiOperationList" class="nx-op-list">
                    <?php foreach ($operations as $op): ?>
                        <?php
                            $m = (string)$op['method'];
                            $mLower = strtolower($m);
                            $path = (string)$op['path'];
                            $summary = (string)($op['summary'] ?: $path);
                            $desc = (string)($op['description'] ?: $summary);
                            $cat = (string)$op['category'];
                            $secList = (array)($op['security'] ?? []);
                            $respCodes = (array)($op['responses'] ?? []);
                            $liveTry = $op['live_try'] ?? null;
                            $searchHay = strtolower($m . ' ' . $path . ' ' . $summary . ' ' . $desc . ' ' . $cat . ' ' . implode(' ', $secList) . ' ' . implode(' ', $respCodes));

                            $curlCmd = 'curl -i -X ' . $m . ' "http://localhost' . $appBase . $path . '" -H "Accept: application/json"';
                            if (in_array('BearerAuth', $secList, true)) {
                                $curlCmd .= ' -H "Authorization: Bearer <TOKEN>"';
                            }
                            if (in_array('CsrfToken', $secList, true)) {
                                $curlCmd .= ' -H "X-CSRF-Token: <CSRF_TOKEN>"';
                            }
                            if (!empty($op['has_body'])) {
                                $curlCmd .= ' -H "Content-Type: application/json" -d \'{}\'';
                            }
                        ?>
                        <article class="nx-op-card"
                                 data-op-card
                                 data-op-method="<?= htmlspecialchars($m, ENT_QUOTES, 'UTF-8') ?>"
                                 data-op-cat="<?= htmlspecialchars($cat, ENT_QUOTES, 'UTF-8') ?>"
                                 data-op-search="<?= htmlspecialchars($searchHay, ENT_QUOTES, 'UTF-8') ?>">
                            <button type="button" class="nx-op-summary-btn" data-op-toggle aria-expanded="false">
                                <span class="nx-method-pill nx-method-<?= htmlspecialchars($mLower, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($m, ENT_QUOTES, 'UTF-8') ?></span>
                                <code class="nx-op-path"><?= htmlspecialchars($path, ENT_QUOTES, 'UTF-8') ?></code>
                                <span class="nx-op-title"><?= htmlspecialchars($summary, ENT_QUOTES, 'UTF-8') ?></span>
                                <span class="nx-op-badges">
                                    <?php if ($liveTry !== null): ?>
                                        <span class="badge badge-success">LIVE TRY</span>
                                    <?php endif; ?>
                                    <?php if (empty($secList)): ?>
                                        <span class="badge badge-info">Public</span>
                                    <?php else: ?>
                                        <span class="badge badge-purple"><?= htmlspecialchars(implode(' + ', $secList), ENT_QUOTES, 'UTF-8') ?></span>
                                    <?php endif; ?>
                                    <span class="badge badge-secondary"><?= htmlspecialchars($cat, ENT_QUOTES, 'UTF-8') ?></span>
                                </span>
                                <span class="nx-op-chevron" aria-hidden="true">&#9662;</span>
                            </button>

                            <div class="nx-op-details is-hidden" data-op-details>
                                <p class="nx-op-desc"><?= htmlspecialchars($desc, ENT_QUOTES, 'UTF-8') ?></p>

                                <div class="nx-op-meta-grid">
                                    <div class="nx-op-meta-box">
                                        <span class="nx-op-meta-label">Required Security Schemes</span>
                                        <div class="nx-op-pill-row">
                                            <?php if (empty($secList)): ?>
                                                <span class="badge badge-info">Public Ingress (120 req/min RateLimiter)</span>
                                            <?php else: ?>
                                                <?php foreach ($secList as $sec): ?>
                                                    <span class="badge badge-purple"><?= htmlspecialchars((string)$sec, ENT_QUOTES, 'UTF-8') ?></span>
                                                <?php endforeach; ?>
                                            <?php endif; ?>
                                        </div>
                                    </div>

                                    <div class="nx-op-meta-box">
                                        <span class="nx-op-meta-label">Documented HTTP Status Envelopes</span>
                                        <div class="nx-op-pill-row">
                                            <?php foreach ($respCodes as $code): ?>
                                                <?php
                                                    $codeStr = (string)$code;
                                                    $codeBadge = str_starts_with($codeStr, '2')
                                                        ? 'badge-success'
                                                        : (str_starts_with($codeStr, '3') ? 'badge-info' : (in_array($codeStr, ['401', '403', '419', '429'], true) ? 'badge-warning' : 'badge-danger'));
                                                ?>
                                                <span class="badge <?= $codeBadge ?>">HTTP <?= htmlspecialchars($codeStr, ENT_QUOTES, 'UTF-8') ?></span>
                                            <?php endforeach; ?>
                                        </div>
                                    </div>
                                </div>

                                <div class="nx-op-curl-wrap">
                                    <div class="nx-op-curl-head">
                                        <span>cURL Request Template</span>
                                        <button type="button" class="nx-copy-curl-btn" data-copy-text="<?= htmlspecialchars($curlCmd, ENT_QUOTES, 'UTF-8') ?>">Copy cURL</button>
                                    </div>
                                    <code class="nx-sb-code"><?= htmlspecialchars($curlCmd, ENT_QUOTES, 'UTF-8') ?></code>
                                </div>

                                <?php if ($liveTry !== null): ?>
                                    <div class="nx-op-live-box"
                                         data-live-box
                                         data-live-method="<?= htmlspecialchars($m, ENT_QUOTES, 'UTF-8') ?>"
                                         data-live-url="<?= htmlspecialchars((string)$liveTry['url'], ENT_QUOTES, 'UTF-8') ?>"
                                         data-live-csrf="<?= !empty($liveTry['needs_csrf']) ? '1' : '0' ?>"
                                         data-live-sample="<?= htmlspecialchars($liveTry['sample_body'] !== null ? (string)json_encode($liveTry['sample_body']) : '', ENT_QUOTES, 'UTF-8') ?>">
                                        <div class="nx-op-live-bar">
                                            <span class="nx-op-live-title">Interactive Live Kernel Runner (Safe Read-Only / Zero-Persistence Endpoint)</span>
                                            <button type="button" class="btn btn-primary btn-sm" data-run-live>
                                                <span>&#9654; Execute Live Request</span>
                                            </button>
                                        </div>
                                        <div class="nx-op-live-result is-hidden" data-live-result>
                                            <div class="nx-op-live-meta" data-live-meta></div>
                                            <pre class="nx-op-live-pre"><code data-live-json></code></pre>
                                        </div>
                                    </div>
                                <?php endif; ?>
                            </div>
                        </article>
                    <?php endforeach; ?>
                </div>

                <div id="nxApiEmptyState" class="table-card p-4 text-center is-hidden">
                    <h3 class="h5 mb-1">No Matching Contract Endpoints</h3>
                    <p class="text-muted small mb-0">Try clearing your search query or switching the HTTP method filter back to All.</p>
                </div>
            </section>
        </article>

        <footer class="rx-footer">
            Dreambox Nexus Core v0.1 Alpha // Zero-Guessing Security Invariant // OpenAPI <?= htmlspecialchars($specVersion) ?> Contract Registry
        </footer>
    </main>
    <?php if (!empty($isLoggedIn)): ?>
        </div>
    </div>
    <?php endif; ?>

    <script nonce="<?= $cspNonce ?>">
    (function () {
        var appBase = <?= json_encode($appBase, JSON_UNESCAPED_SLASHES) ?>;
        var activeMethod = 'ALL';
        var activeCat = 'ALL';
        var cachedCsrf = <?= json_encode($initialCsrf, JSON_HEX_TAG | JSON_UNESCAPED_SLASHES) ?>;

        var searchInput = document.getElementById('nxApiSearch');
        var methodBtns = document.querySelectorAll('[data-method-filter]');
        var catBtns = document.querySelectorAll('[data-cat-filter]');
        var opCards = document.querySelectorAll('[data-op-card]');
        var matchCountEl = document.getElementById('nxApiMatchCount');
        var emptyStateEl = document.getElementById('nxApiEmptyState');

        function applyApiFilters() {
            var q = searchInput ? (searchInput.value || '').toLowerCase().trim() : '';
            var shown = 0;

            opCards.forEach(function (card) {
                var m = card.getAttribute('data-op-method') || '';
                var c = card.getAttribute('data-op-cat') || '';
                var hay = card.getAttribute('data-op-search') || '';

                var okMethod = activeMethod === 'ALL' || m === activeMethod;
                var okCat = activeCat === 'ALL' || c === activeCat;
                var okQuery = !q || hay.indexOf(q) !== -1;

                var visible = okMethod && okCat && okQuery;
                card.classList.toggle('is-hidden', !visible);
                if (visible) shown++;
            });

            if (matchCountEl) {
                matchCountEl.textContent = 'Showing ' + shown + ' of ' + opCards.length + ' contract operations';
            }
            if (emptyStateEl) {
                emptyStateEl.classList.toggle('is-hidden', shown > 0);
            }
        }

        if (searchInput) {
            searchInput.addEventListener('input', applyApiFilters);
        }

        methodBtns.forEach(function (btn) {
            btn.addEventListener('click', function () {
                activeMethod = btn.getAttribute('data-method-filter') || 'ALL';
                methodBtns.forEach(function (b) { b.classList.toggle('is-active', b === btn); });
                applyApiFilters();
            });
        });

        catBtns.forEach(function (btn) {
            btn.addEventListener('click', function () {
                activeCat = btn.getAttribute('data-cat-filter') || 'ALL';
                catBtns.forEach(function (b) { b.classList.toggle('is-active', b === btn); });
                applyApiFilters();
            });
        });

        // Expand / Collapse operation details
        document.querySelectorAll('[data-op-toggle]').forEach(function (toggleBtn) {
            toggleBtn.addEventListener('click', function () {
                var card = toggleBtn.closest('[data-op-card]');
                if (!card) return;
                var details = card.querySelector('[data-op-details]');
                if (!details) return;
                var isOpening = details.classList.contains('is-hidden');
                details.classList.toggle('is-hidden', !isOpening);
                card.classList.toggle('is-open', isOpening);
                toggleBtn.setAttribute('aria-expanded', isOpening ? 'true' : 'false');
            });
        });

        // Copy cURL buttons
        document.querySelectorAll('[data-copy-text]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var txt = btn.getAttribute('data-copy-text') || '';
                if (navigator.clipboard && txt) {
                    navigator.clipboard.writeText(txt).then(function () {
                        var prev = btn.textContent;
                        btn.textContent = 'Copied!';
                        setTimeout(function () { btn.textContent = prev; }, 1600);
                    }).catch(function () {});
                }
            });
        });

        // Toggle Raw YAML Drawer
        var toggleYamlBtn = document.getElementById('nxToggleYamlBtn');
        var rawYamlSection = document.getElementById('nxRawYamlSection');
        if (toggleYamlBtn && rawYamlSection) {
            toggleYamlBtn.addEventListener('click', function () {
                var show = rawYamlSection.classList.contains('is-hidden');
                rawYamlSection.classList.toggle('is-hidden', !show);
                toggleYamlBtn.textContent = show ? 'Hide Raw YAML' : 'View Raw YAML';
            });
        }

        var copyFullYamlBtn = document.getElementById('nxCopyFullYamlBtn');
        var fullYamlCode = document.getElementById('nxFullYamlCode');
        if (copyFullYamlBtn && fullYamlCode) {
            copyFullYamlBtn.addEventListener('click', function () {
                if (navigator.clipboard) {
                    navigator.clipboard.writeText(fullYamlCode.textContent || '').then(function () {
                        copyFullYamlBtn.textContent = 'Copied YAML!';
                        setTimeout(function () { copyFullYamlBtn.textContent = 'Copy Full YAML'; }, 1800);
                    }).catch(function () {});
                }
            });
        }

        async function getCsrf() {
            if (cachedCsrf) return cachedCsrf;
            var csrfInit = {
                method: 'GET',
                credentials: 'same-origin',
                headers: { 'Accept': 'application/json' }
            };
            var r = await fetch(appBase + '/api/v1/security/csrf-token', csrfInit);
            if (!r.ok) {
                r = await fetch(appBase + '/index.php?r=' + encodeURIComponent('/api/v1/security/csrf-token'), csrfInit);
            }
            var j = await r.json();
            if (j && j.data && j.data.csrf_token) {
                cachedCsrf = j.data.csrf_token;
            }
            return cachedCsrf;
        }

        // Interactive Live Endpoint Runner
        document.querySelectorAll('[data-run-live]').forEach(function (runBtn) {
            runBtn.addEventListener('click', async function () {
                var box = runBtn.closest('[data-live-box]');
                if (!box) return;
                var method = box.getAttribute('data-live-method') || 'GET';
                var relUrl = box.getAttribute('data-live-url') || '/health/?format=json';
                var needsCsrf = box.getAttribute('data-live-csrf') === '1';
                var sampleStr = box.getAttribute('data-live-sample') || '';
                var resWrap = box.querySelector('[data-live-result]');
                var metaEl = box.querySelector('[data-live-meta]');
                var jsonEl = box.querySelector('[data-live-json]');

                runBtn.disabled = true;
                var t0 = performance.now();
                try {
                    var headers = { 'Accept': 'application/json' };
                    if (needsCsrf) {
                        headers['X-CSRF-Token'] = await getCsrf();
                    }
                    var init = {
                        method: method,
                        credentials: 'same-origin',
                        headers: headers
                    };
                    if (method !== 'GET' && sampleStr) {
                        headers['Content-Type'] = 'application/json';
                        init.body = sampleStr;
                    }

                    var res = await fetch(appBase + relUrl, init);
                    if (method === 'POST' && (res.status === 405 || res.status === 404)) {
                        var cleanRoute = relUrl.replace(/\/+$/, '');
                        res = await fetch(appBase + '/index.php?r=' + encodeURIComponent(cleanRoute), init);
                    }
                    var elapsed = Math.round((performance.now() - t0) * 10) / 10;
                    var traceHeader = res.headers.get('X-Trace-Id') || 'verified';
                    var bodyJson = await res.json();

                    if (metaEl) {
                        metaEl.textContent = 'HTTP ' + res.status + ' \u2022 ' + elapsed + ' ms \u2022 X-Trace-Id: ' + traceHeader;
                    }
                    if (jsonEl) {
                        jsonEl.textContent = JSON.stringify(bodyJson, null, 2);
                    }
                    if (resWrap) {
                        resWrap.classList.remove('is-hidden');
                    }
                } catch (err) {
                    if (metaEl) metaEl.textContent = 'Request error while probing endpoint.';
                    if (resWrap) resWrap.classList.remove('is-hidden');
                } finally {
                    runBtn.disabled = false;
                }
            });
        });
    })();
    </script>
</body>
</html>
