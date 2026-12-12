<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dreambox Nexus // <?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?> Resource Workload</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/favicon.ico">
    <?php
        $pmRootDir = dirname(__DIR__, 3);
        $pmCssVer = is_file($pmRootDir . '/css/pm.css') ? (int)filemtime($pmRootDir . '/css/pm.css') : time();
    ?>
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/css/theme.css">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase, ENT_QUOTES, 'UTF-8') ?>/css/pm.css?v=<?= $pmCssVer ?>">
</head>
<body>
    <?php include dirname(__DIR__) . '/partials/topbar.php'; ?>
    <div class="nx-admin-shell">
        <?php include dirname(__DIR__) . '/partials/workspace_nav.php'; ?>
        <div class="nx-admin-main">
            <div class="container" id="pmWorkloadRoot">
                <header class="admin-header">
                    <div>
                        <a href="<?= htmlspecialchars($appBase . '/projects/', ENT_QUOTES, 'UTF-8') ?>" class="pm-breadcrumb">← Back to Project Workspaces</a>
                        <div>
                            <span class="pm-key-badge"><?= htmlspecialchars((string)$project['project_key'], ENT_QUOTES, 'UTF-8') ?></span>
                            <span class="brand-badge">NEXUS PM // WORKLOAD</span>
                        </div>
                        <h1 class="h4 mt-1 mb-0"><?= htmlspecialchars((string)$project['name'], ENT_QUOTES, 'UTF-8') ?> — Resource Workload &amp; Capacity</h1>
                        <span class="small text-muted">6-Week Team &amp; AI Agent Allocation Heatmap (40h/wk Human · 80h/wk AI Agent)</span>
                    </div>
                    <nav class="pm-subnav" aria-label="Project views">
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/board', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Board &amp; Sheet</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/backlog', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Sprints</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/roadmap', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Gantt &amp; Roadmap</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/workload', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link is-active">Workload</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/timesheets', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Timesheets</a>
                        <a href="<?= htmlspecialchars($appBase . '/projects/portfolio', ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link">Portfolio</a>
                    </nav>
                </header>

                <div class="pm-toolbar">
                    <div class="pm-toolbar-filters">
                        <div class="pm-mode-switch" role="group" aria-label="Workload scope">
                            <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/workload?scope=project', ENT_QUOTES, 'UTF-8') ?>" class="pm-mode-btn<?= $scope !== 'portfolio' ? ' is-active' : '' ?>">This Project</a>
                            <a href="<?= htmlspecialchars($appBase . '/projects/' . rawurlencode((string)$project['id']) . '/workload?scope=portfolio', ENT_QUOTES, 'UTF-8') ?>" class="pm-mode-btn<?= $scope === 'portfolio' ? ' is-active' : '' ?>">All Portfolio Projects</a>
                        </div>
                        <span class="pm-wl-legend">
                            <span class="pm-wl-dot pm-wl-dot--light"></span> Light
                            <span class="pm-wl-dot pm-wl-dot--optimal"></span> Optimal (65–100%)
                            <span class="pm-wl-dot pm-wl-dot--over"></span> Overloaded (&gt;100%)
                        </span>
                    </div>
                    <div class="pm-toolbar-actions">
                        <a href="<?= htmlspecialchars($appBase . '/api/v1/pm/portfolio/report?type=workload&format=csv', ENT_QUOTES, 'UTF-8') ?>" class="pm-btn pm-btn-secondary">Export Workload CSV</a>
                    </div>
                </div>

                <div class="pm-table-wrap">
                    <table class="pm-table pm-wl-table">
                        <thead>
                            <tr>
                                <th>Resource</th>
                                <th>Capacity</th>
                                <th>Open Tasks</th>
                                <th>Total Hrs</th>
                                <?php foreach (($workload['weeks'] ?? []) as $wk): ?>
                                    <th>Wk <?= htmlspecialchars((string)$wk['label'], ENT_QUOTES, 'UTF-8') ?></th>
                                <?php endforeach; ?>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach (($workload['resources'] ?? []) as $res): ?>
                                <tr>
                                    <td>
                                        <strong><?= htmlspecialchars((string)$res['name'], ENT_QUOTES, 'UTF-8') ?></strong>
                                        <span class="pm-actor-badge pm-actor-badge--<?= $res['type'] === 'agent' ? 'agent' : 'human' ?>"><?= htmlspecialchars(strtoupper((string)$res['type']), ENT_QUOTES, 'UTF-8') ?></span>
                                    </td>
                                    <td><?= number_format((float)$res['weekly_capacity'], 0) ?>h/wk</td>
                                    <td><?= (int)$res['open_tasks'] ?></td>
                                    <td><strong><?= number_format((float)$res['total_hours'], 1) ?>h</strong></td>
                                    <?php foreach (($res['weeks'] ?? []) as $cell): ?>
                                        <?php $st = (string)($cell['status'] ?? 'idle'); ?>
                                        <td>
                                            <div class="pm-wl-cell pm-wl-cell--<?= htmlspecialchars($st, ENT_QUOTES, 'UTF-8') ?>" title="<?= count((array)($cell['tasks'] ?? [])) ?> task(s)">
                                                <span class="pm-wl-hrs"><?= number_format((float)$cell['hours'], 1) ?>h</span>
                                                <span class="pm-wl-pct"><?= (int)$cell['pct'] ?>%</span>
                                            </div>
                                        </td>
                                    <?php endforeach; ?>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</body>
</html>
