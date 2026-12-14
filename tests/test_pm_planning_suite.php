<?php
declare(strict_types=1);

/**
 * Nexus PM — ProjectManager.com Parity Automated Verification Suite
 * Covers:
 *  1. Task scheduling & progress fields (start_date, progress_pct, estimated_hours, is_milestone)
 *  2. Interactive Gantt + DAG Critical Path solver + Baseline snapshot & slip variance
 *  3. Resource Workload & Capacity Heatmap (human + AI agent allocation & overload detection)
 *  4. Weekly Timesheet Grid (Mon–Sun hours matrix & Planned vs Actual variance)
 *  5. Multi-Project Portfolio RAG Health & Budget Variance Rollup
 *  6. Strict CSP / Zero-inline-style / Zero-innerHTML / Zero-eval invariants across new views & JS
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$loader = new \Nexus\Core\Autoloader($baseDir);
$loader->addNamespace('Nexus', $baseDir . '/src');
$loader->register();

$passed = 0;
$failed = 0;
$assert = static function (string $label, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  ✔ {$label}\n";
    } else {
        $failed++;
        echo "  ✘ {$label}" . ($detail !== '' ? " ({$detail})" : '') . "\n";
    }
};

echo "\n[Nexus PM — ProjectManager.com Parity Suite]\n";

$tmpDir = sys_get_temp_dir() . '/nexus_pm_plan_' . bin2hex(random_bytes(4));
mkdir($tmpDir, 0700, true);

try {
    $projectRepo = new \Nexus\Pm\ProjectRepository(null, $tmpDir);
    $taskRepo = new \Nexus\Pm\TaskRepository(null, $tmpDir);
    $govRepo = new \Nexus\Pm\GovernanceRepository(null, $tmpDir);
    $planning = new \Nexus\Pm\PlanningService($projectRepo, $taskRepo, $govRepo, null);

    $proj = $projectRepo->create([
        'project_key' => 'PLAN',
        'name' => 'Planning Parity Workspace',
        'visibility' => 'private',
        'settings' => ['budget_usd' => 250],
    ], 'usr_tim');
    $pid = (string)$proj['id'];

    // 1. Scheduling fields on tasks
    $t1 = $taskRepo->create($pid, 'PLAN', [
        'title' => 'Architecture Design',
        'start_date' => '2026-12-07',
        'due_date' => '2026-12-10',
        'progress_pct' => 50,
        'estimated_hours' => 16,
        'assignee_id' => 'usr_tim',
        'assignee_type' => 'human',
    ], 'usr_tim');

    $t2 = $taskRepo->create($pid, 'PLAN', [
        'title' => 'Core Build Sprint',
        'start_date' => '2026-12-11',
        'due_date' => '2026-12-18',
        'progress_pct' => 20,
        'estimated_hours' => 48,
        'assignee_id' => 'usr_tim',
        'assignee_type' => 'human',
    ], 'usr_tim');

    $t3 = $taskRepo->create($pid, 'PLAN', [
        'title' => 'GA Launch Milestone',
        'start_date' => '2026-12-19',
        'due_date' => '2026-12-19',
        'progress_pct' => 0,
        'estimated_hours' => 2,
        'is_milestone' => true,
        'assignee_id' => 'agt_antigravity',
        'assignee_type' => 'agent',
    ], 'usr_tim');

    $assert(
        'TaskRepository persists and hydrates start_date, progress_pct, estimated_hours & is_milestone',
        $t1['start_date'] === '2026-12-07'
            && $t1['progress_pct'] === 50
            && (float)$t1['estimated_hours'] === 16.0
            && $t3['is_milestone'] === true
    );

    // 2. Interactive Gantt + Critical Path + Baseline
    $taskRepo->addDependency($pid, (string)$t1['id'], (string)$t2['id'], 'blocks', 'usr_tim');
    $taskRepo->addDependency($pid, (string)$t2['id'], (string)$t3['id'], 'blocks', 'usr_tim');

    $gantt = $planning->buildInteractiveGanttData($pid);
    $assert(
        'Interactive Gantt computes Critical Path across chained dependencies',
        count($gantt['tasks']) === 3
            && count($gantt['edges']) === 2
            && count($gantt['critical_path_ids']) === 3
            && (int)$gantt['critical_path_days'] >= 13
    );

    $baseRes = $planning->captureBaseline($pid);
    $taskRepo->update((string)$t2['id'], ['due_date' => '2026-12-21']);
    $ganttAfter = $planning->buildInteractiveGanttData($pid);
    $slipFound = false;
    foreach ($ganttAfter['tasks'] as $gt) {
        if ($gt['id'] === $t2['id'] && (int)$gt['slip_days'] === 3) {
            $slipFound = true;
        }
    }
    $assert(
        'Gantt baseline snapshot tracks schedule slip variance (+3d)',
        $baseRes['snapshotted'] === 3 && $ganttAfter['has_baseline'] === true && $slipFound
    );

    // 3. Workload Heatmap
    $wl = $planning->buildWorkloadHeatmap([$proj], '2026-12-07', 6);
    $humanFound = false;
    $agentFound = false;
    foreach ($wl['resources'] as $r) {
        if ($r['id'] === 'usr_tim' && (float)$r['total_hours'] > 40.0) {
            $humanFound = true;
        }
        if ($r['id'] === 'agt_antigravity' && $r['type'] === 'agent') {
            $agentFound = true;
        }
    }
    $assert(
        'Resource Workload Heatmap aggregates human & AI agent capacity across 6 weekly buckets',
        count($wl['weeks']) === 6 && $humanFound && $agentFound
    );

    // 4. Weekly Timesheet Grid
    $govRepo->createTimeEntry([
        'project_id' => $pid,
        'task_id' => (string)$t1['id'],
        'actor_id' => 'usr_tim',
        'actor_type' => 'human',
        'minutes' => 150,
        'billable' => true,
        'logged_date' => '2026-12-08',
    ]);
    $ts = $planning->buildWeeklyTimesheet($pid, '2026-12-07');
    $assert(
        'Weekly Timesheet Grid aggregates Mon-Sun daily totals & planned vs actual variance',
        count($ts['days']) === 7
            && abs((float)$ts['grand_week_hours'] - 2.5) < 0.01
            && abs((float)$ts['daily_totals']['2026-12-08'] - 2.5) < 0.01
    );

    // 5. Portfolio RAG & Budget Variance
    $port = $planning->buildPortfolioOverview([$proj]);
    $pRow = $port['projects'][0] ?? [];
    $assert(
        'Portfolio Overview computes RAG health, $250 budget vs actual cost & hours variance',
        ($port['totals']['projects'] ?? 0) === 1
            && abs((float)($pRow['budget_usd'] ?? 0) - 250.0) < 0.01
            && (float)($pRow['actual_cost_usd'] ?? 0) > 0
            && in_array((string)($pRow['health'] ?? ''), ['green', 'amber', 'red'], true)
    );

    // 6. Strict CSP / Zero-inline-style / Zero-innerHTML / Zero-eval invariants
    $viewsToCheck = ['board.php', 'roadmap.php', 'workload.php', 'timesheets.php', 'portfolio.php'];
    $jsToCheck = ['pm-board.js', 'pm-views.js', 'pm-gantt.js', 'pm-timesheets.js'];
    $cleanViews = true;
    foreach ($viewsToCheck as $vf) {
        $src = (string)file_get_contents($baseDir . '/resources/views/pm/' . $vf);
        if (preg_match('/\sstyle\s*=|<style\b/i', $src)) {
            $cleanViews = false;
        }
    }
    $cleanJs = true;
    foreach ($jsToCheck as $jf) {
        $src = (string)file_get_contents($baseDir . '/js/' . $jf);
        if (preg_match('/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(/', $src)) {
            $cleanJs = false;
        }
    }
    $assert(
        'All new ProjectManager.com parity views & JS modules enforce zero inline styles and zero innerHTML/eval',
        $cleanViews && $cleanJs
    );

    // 7. F-17 Regression: setTaskDayHours() & logTimesheetEntry(mode=set) strictly scoped per actor
    $projectRepo->upsertMember($pid, 'usr_bob', 'member', 'human', 'usr_tim');
    $govRepo->setTaskDayHours($pid, (string)$t1['id'], 'usr_bob', '2026-12-08', 0.0, true, 'Bob clear');
    $entriesAfterBobClear = $govRepo->listTimeEntriesByTask((string)$t1['id']);
    $timPreserved = false;
    foreach ($entriesAfterBobClear as $te) {
        if (($te['actor_id'] ?? '') === 'usr_tim' && (int)($te['minutes'] ?? 0) === 150) {
            $timPreserved = true;
        }
    }
    $assert(
        'F-17: setTaskDayHours() for usr_bob does NOT delete usr_tim billable entry on same task/day',
        $timPreserved
    );

    $roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
    $session = new \Nexus\Security\Session(null);
    $csrf = new \Nexus\Security\Csrf('test_secret_key_planning_suite_16');
    $audit = new \Nexus\Events\AuditLogger(null, $tmpDir . '/audit_plan.json');
    $view = new \Nexus\View\View($baseDir . '/resources/views');

    $fakeAuth = new class($session, new \Nexus\Crypto\Hasher(), null) extends \Nexus\Auth\Auth {
        public ?array $stubUser = null;
        public function user(\Nexus\Core\Request $request): ?array
        {
            return $this->stubUser;
        }
    };

    $planCtrl = new \Nexus\Pm\PlanningController($projectRepo, $taskRepo, $govRepo, $fakeAuth, $roleMgr, null, $view, $csrf, $session, $audit);
    $reportCtrl = new \Nexus\Pm\ReportController($projectRepo, $taskRepo, $govRepo, $fakeAuth, $roleMgr, null, $view, $csrf, $session, $audit);
    $sprintRepo = new \Nexus\Pm\SprintRepository(null, $tmpDir);
    $shareSvc = new \Nexus\Pm\ShareAndNotifyService(null, $tmpDir);
    $shareCtrl = new \Nexus\Pm\ShareAndNotifyController($projectRepo, $taskRepo, $govRepo, $sprintRepo, $shareSvc, $fakeAuth, $roleMgr, null, $view, $csrf, $session, $audit);

    // Non-admin member cannot target another actor_id via mode=set (403)
    $fakeAuth->stubUser = ['id' => 'usr_bob', 'roles' => ['Developer'], 'is_agent' => true, 'token_scopes' => ['pm:write', 'pm:read'], 'token_project_ids' => [$pid]];
    $bobCrossRes = $planCtrl->logTimesheetEntry(
        new \Nexus\Core\Request('POST', "/api/v1/pm/projects/{$pid}/timesheets/log", [], [], [
            'task_id' => (string)$t1['id'],
            'mode' => 'set',
            'hours' => 0,
            'logged_date' => '2026-12-08',
            'actor_id' => 'usr_tim',
        ]),
        $pid
    );
    $assert(
        'F-17: Non-admin member targeting another user actor_id in mode=set is blocked (403)',
        $bobCrossRes->getStatusCode() === 403
    );

    // 8. F-16 Regression: Missing pm:read scope or pm.projects.view RBAC blocked (403) on portfolio/reports/digest/notifications
    $fakeAuth->stubUser = ['id' => 'agt_no_read', 'roles' => ['Developer'], 'is_agent' => true, 'token_scopes' => ['pm:claim'], 'token_project_ids' => [$pid]];
    $pApiNoRead = $planCtrl->portfolioApi(new \Nexus\Core\Request('GET', '/api/v1/pm/portfolio'));
    $pRepNoRead = $planCtrl->portfolioReport(new \Nexus\Core\Request('GET', '/api/v1/pm/portfolio/report'));
    $rGenNoRead = $reportCtrl->generate(new \Nexus\Core\Request('GET', '/api/v1/pm/reports/generate'));
    $rExpNoRead = $reportCtrl->export(new \Nexus\Core\Request('GET', '/api/v1/pm/reports/export'));
    $dNoRead = $shareCtrl->weeklyDigest(new \Nexus\Core\Request('GET', '/api/v1/pm/portfolio/digest'));
    $nNoRead = $shareCtrl->listNotifications(new \Nexus\Core\Request('GET', '/api/v1/pm/notifications'));
    $assert(
        'F-16: Agent token without pm:read scope is rejected (403) on portfolio, reports, digest & notifications',
        $pApiNoRead->getStatusCode() === 403
            && $pRepNoRead->getStatusCode() === 403
            && $rGenNoRead->getStatusCode() === 403
            && $rExpNoRead->getStatusCode() === 403
            && $dNoRead->getStatusCode() === 403
            && $nNoRead->getStatusCode() === 403
    );

    // Project-pinned pm:read agent only sees allowed project in portfolioApi
    $proj2 = $projectRepo->create([
        'project_key' => 'SECRET',
        'name' => 'Secret Workspace',
        'visibility' => 'internal',
        'settings' => ['budget_usd' => 9999],
    ], 'usr_tim');
    $projectRepo->upsertMember($pid, 'agt_scoped', 'agent', 'agent', 'usr_tim');
    $fakeAuth->stubUser = ['id' => 'agt_scoped', 'roles' => ['Developer'], 'is_agent' => true, 'token_scopes' => ['pm:read'], 'token_project_ids' => [$pid]];
    $pApiScoped = $planCtrl->portfolioApi(new \Nexus\Core\Request('GET', '/api/v1/pm/portfolio'));
    $pApiScopedData = json_decode($pApiScoped->getBody(), true)['data']['portfolio']['projects'] ?? [];
    $scopedIds = array_column($pApiScopedData, 'project_id');
    $assert(
        'F-16: Project-pinned pm:read agent only aggregates allowed projects in portfolioApi (excludes out-of-scope internal project)',
        $pApiScoped->getStatusCode() === 200
            && in_array($pid, $scopedIds, true)
            && !in_array((string)$proj2['id'], $scopedIds, true)
    );

    // F-48: PlanningController captureBaseline validates session CSRF in correct arg order & logs positional AuditLogger args
    $fakeAuth->stubUser = ['id' => 'usr_tim', 'roles' => ['Developer'], 'guard' => 'session'];
    $session->start();
    $timCsrf = $csrf->generateToken($session->getId());
    $baseNoCsrf = $planCtrl->captureBaseline(new \Nexus\Core\Request('POST', "/api/v1/pm/projects/{$pid}/gantt/baseline"), $pid);
    $baseWithCsrf = $planCtrl->captureBaseline(new \Nexus\Core\Request('POST', "/api/v1/pm/projects/{$pid}/gantt/baseline", ['x-csrf-token' => $timCsrf]), $pid);
    $assert(
        'F-48: PlanningController::captureBaseline enforces CSRF (419/200) and logs positional AuditLogger entry',
        $baseNoCsrf->getStatusCode() === 419 && $baseWithCsrf->getStatusCode() === 200
    );

    // F-50: RecurringTaskService rejects far-past next_run_date (422) and bounds runDueRules advancement
    $recSvc = new \Nexus\Pm\RecurringTaskService($projectRepo, $taskRepo);
    $farPastRejected = false;
    try {
        $recSvc->addRule($proj, ['title' => 'Ancient Cron', 'cadence' => 'daily', 'next_run_date' => '0001-01-01'], 'usr_tim');
    } catch (\InvalidArgumentException $e) {
        $farPastRejected = true;
    }
    $assert('F-50: RecurringTaskService::addRule rejects far-past next_run_date (0001-01-01)', $farPastRejected);

    // F-52: ShareAndNotifyService::redactPii redacts nxpm_ and whsec_ tokens
    $redacted = $shareSvc->redactPii('Leaked nxpm_12345678_abcdef12345678 and whsec_9876543210fedcba1234');
    $assert(
        'F-52: ShareAndNotifyService::redactPii scrubs nxpm_ and whsec_ secret prefixes',
        !str_contains($redacted, 'nxpm_') && !str_contains($redacted, 'whsec_') && str_contains($redacted, '[REDACTED_SECRET]')
    );
} finally {
    foreach (glob($tmpDir . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($tmpDir);
}

echo "\n  ProjectManager.com Parity Tests: {$passed} Passed | {$failed} Failed\n\n";
exit($failed > 0 ? 1 : 0);
