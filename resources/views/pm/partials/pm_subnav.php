<?php
declare(strict_types=1);

/**
 * Shared Project Management Sub-Navigation Bar
 *
 * Expected vars: $appBase, $project (array with 'id'), $pmSubnavActive (string slug)
 */
$pmSubBase = htmlspecialchars((string)($appBase ?? \Nexus\Core\Request::getAppBase()), ENT_QUOTES, 'UTF-8');
$pmSubPid = rawurlencode((string)($project['id'] ?? ''));
$pmSubCur = (string)($pmSubnavActive ?? '');

$pmSubLinks = [
    ['board', '/projects/' . $pmSubPid . '/board', 'Board & Sheet'],
    ['backlog', '/projects/' . $pmSubPid . '/backlog', 'Sprints'],
    ['roadmap', '/projects/' . $pmSubPid . '/roadmap', 'Gantt & Roadmap'],
    ['workload', '/projects/' . $pmSubPid . '/workload', 'Workload'],
    ['timesheets', '/projects/' . $pmSubPid . '/timesheets', 'Timesheets'],
    ['portfolio', '/projects/portfolio', 'Portfolio'],
    ['reports', '/projects/reports?project_id=' . $pmSubPid, 'Reports'],
    ['mission-control', '/projects/' . $pmSubPid . '/mission-control', 'Mission Control'],
    ['automations', '/projects/' . $pmSubPid . '/automations', 'MCP'],
    ['approvals', '/projects/' . $pmSubPid . '/approvals', 'Approvals'],
];
?>
<nav class="pm-subnav" aria-label="Project views">
    <?php foreach ($pmSubLinks as [$slug, $href, $label]): ?>
        <a href="<?= $pmSubBase . htmlspecialchars($href, ENT_QUOTES, 'UTF-8') ?>" class="pm-subnav-link<?= $pmSubCur === $slug ? ' is-active' : '' ?>"><?= htmlspecialchars($label, ENT_QUOTES, 'UTF-8') ?></a>
    <?php endforeach; ?>
</nav>
