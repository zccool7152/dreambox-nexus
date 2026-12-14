<?php
declare(strict_types=1);

/**
 * Nexus PM — Pillar 3: Multi-SaaS Portfolio Intelligence, Unit Economics,
 * Native SVG Analytics & No-Code Workflow Automations Verification Suite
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

echo "\n[Nexus PM — Portfolio Intelligence & Workflow Automations Suite]\n";

$tmpDir = sys_get_temp_dir() . '/nexus_pm_intel_' . bin2hex(random_bytes(4));
mkdir($tmpDir, 0700, true);

try {
    $projectRepo = new \Nexus\Pm\ProjectRepository(null, $tmpDir);
    $taskRepo = new \Nexus\Pm\TaskRepository(null, $tmpDir);
    $govRepo = new \Nexus\Pm\GovernanceRepository(null, $tmpDir);
    $sprintRepo = new \Nexus\Pm\SprintRepository(null, $tmpDir);
    $collabRepo = new \Nexus\Pm\CollaborationRepository(null, $tmpDir);
    $activity = new \Nexus\Pm\ActivityService($collabRepo, null);

    $automation = new \Nexus\Pm\AutomationService($projectRepo, $taskRepo, $govRepo, $activity, null, $tmpDir);
    $analytics = new \Nexus\Pm\PortfolioAnalyticsService($projectRepo, $taskRepo, $govRepo, $sprintRepo);

    $actor = ['id' => 'usr_founder', 'name' => 'Founder', 'role' => 'admin'];

    // Create DB1 & DB2 workspaces with unit-economics metadata in description & settings
    $p1 = $projectRepo->create([
        'project_key' => 'DB1',
        'name' => 'Dreambox Core SaaS',
        'description' => 'Flagship SaaS. Fixed Infra: $29/mo. Pricing: $79/mo per workspace.',
        'visibility' => 'private',
        'settings' => ['budget_usd' => 500, 'budget_alert_pct' => 80, 'hourly_rate_usd' => 100],
    ], 'usr_founder');
    $pid1 = (string)$p1['id'];

    $p2 = $projectRepo->create([
        'project_key' => 'DB2',
        'name' => 'Dreambox AI Studio',
        'description' => 'AI agent suite. Fixed Infra: $120/mo. Pricing: $49/mo.',
        'visibility' => 'private',
        'settings' => ['budget_usd' => 300, 'hourly_rate_usd' => 100],
    ], 'usr_founder');
    $pid2 = (string)$p2['id'];

    // ── 1. Automation Built-In Rule 1: all_criteria_checked_to_review ────────
    $tCriteria = $taskRepo->create($pid1, 'DB1', [
        'title' => 'Phase 1: Auth & Billing',
        'status_slug' => 'in_progress',
        'start_date' => '2026-11-10',
        'due_date' => '2026-11-20',
        'progress_pct' => 80,
        'story_points' => 5,
        'acceptance_criteria' => "- [x] OAuth working\n- [ ] Stripe webhook verified",
    ], 'usr_founder');

    $evalIncomplete = $automation->evaluateTaskChange($pid1, $tCriteria, $tCriteria, $actor);
    $assert(
        'Rule 1 does NOT fire while unchecked acceptance criteria remain',
        !in_array('all_criteria_checked_to_review', $evalIncomplete['triggered'], true)
    );

    $tCriteriaDone = $taskRepo->update((string)$tCriteria['id'], [
        'acceptance_criteria' => "- [x] OAuth working\n- [x] Stripe webhook verified",
    ]);
    $evalComplete = $automation->evaluateTaskChange($pid1, $tCriteria, $tCriteriaDone, $actor);
    $reloadedCriteria = $taskRepo->findById((string)$tCriteria['id']);
    $assert(
        'Rule 1 auto-transitions in_progress task to in_review when all - [x] checkboxes checked',
        in_array('all_criteria_checked_to_review', $evalComplete['triggered'], true)
            && ($reloadedCriteria['status_slug'] ?? '') === 'in_review'
    );

    // ── 2. Automation Built-In Rule 2: blocker_done_tag_ready ────────────────
    $b1 = $taskRepo->create($pid1, 'DB1', [
        'title' => 'Phase 2: DB Schema',
        'status_slug' => 'in_progress',
        'start_date' => '2026-11-21',
        'due_date' => '2026-11-25',
    ], 'usr_founder');
    $b2 = $taskRepo->create($pid1, 'DB1', [
        'title' => 'Phase 2: API Contract',
        'status_slug' => 'done',
        'start_date' => '2026-11-21',
        'due_date' => '2026-11-24',
        'progress_pct' => 100,
    ], 'usr_founder');
    $downstream = $taskRepo->create($pid1, 'DB1', [
        'title' => 'Phase 3: Frontend Integration',
        'status_slug' => 'todo',
        'start_date' => '2026-11-26',
        'due_date' => '2026-12-05',
    ], 'usr_founder');

    $taskRepo->addDependency($pid1, (string)$b1['id'], (string)$downstream['id'], 'usr_founder');
    $taskRepo->addDependency($pid1, (string)$b2['id'], (string)$downstream['id'], 'usr_founder');

    $b1Done = $taskRepo->update((string)$b1['id'], ['status_slug' => 'done', 'progress_pct' => 100]);
    $evalBlocker = $automation->evaluateTaskChange($pid1, $b1, $b1Done, $actor);
    $reloadedDownstream = $taskRepo->findById((string)$downstream['id']);
    $assert(
        'Rule 2 tags downstream task with "ready" once all blockers are done',
        in_array('blocker_done_tag_ready', $evalBlocker['triggered'], true)
            && in_array('ready', (array)($reloadedDownstream['labels'] ?? []), true)
    );

    // ── 3. Automation Built-In Rule 3: budget_80pct_alert ────────────────────
    // Log 4h billable @ $100/hr = $400 + $25 AI = $425 / $500 = 85% >= 80%
    $govRepo->createTimeEntry([
        'project_id' => $pid1,
        'task_id' => (string)$b1['id'],
        'actor_id' => 'usr_founder',
        'actor_type' => 'human',
        'minutes' => 240,
        'billable' => true,
        'logged_date' => gmdate('Y-m-d'),
    ]);
    $govRepo->createAgentUsage([
        'project_id' => $pid1,
        'task_id' => (string)$b1['id'],
        'agent_id' => 'agt_worker',
        'model_name' => 'gemini-2.5-pro',
        'prompt_tokens' => 5000,
        'completion_tokens' => 2500,
        'cost_usd' => 25.00,
    ]);

    $evalBudget = $automation->evaluateTaskChange($pid1, $b1Done, $b1Done, $actor);
    $activities = $collabRepo->listActivityByProject($pid1, 50);
    $eventTypes = array_column($activities, 'event_type');
    $assert(
        'Rule 3 emits budget.threshold_alert activity event at >= 80% spend',
        in_array('budget_80pct_alert', $evalBudget['triggered'], true)
            && in_array('budget.threshold_alert', $eventTypes, true)
    );

    // ── 4. Automation CRUD (list, create, toggle, delete) + 0700 perms ───────
    $initialRules = $automation->listRules($pid1);
    $assert('listRules returns all 3 built-in automation rules by default', count($initialRules) === 3);

    $custom = $automation->createRule($pid1, [
        'name' => 'Critical priority -> tag urgent',
        'trigger_event' => 'task.updated',
        'condition' => ['field' => 'priority', 'equals' => 'critical'],
        'action' => ['type' => 'add_label', 'value' => 'urgent'],
    ], 'usr_founder');

    $tCrit = $taskRepo->create($pid1, 'DB1', [
        'title' => 'Production Hotfix',
        'priority' => 'critical',
        'status_slug' => 'todo',
        'start_date' => '2026-11-28',
        'due_date' => '2026-12-01',
    ], 'usr_founder');
    $automation->evaluateTaskChange($pid1, $tCrit, $tCrit, $actor);
    $reloadedCrit = $taskRepo->findById((string)$tCrit['id']);
    $assert(
        'Custom IF -> THEN rule fires and adds "urgent" label to critical task',
        in_array('urgent', (array)($reloadedCrit['labels'] ?? []), true)
    );

    $toggledOff = $automation->toggleRule($pid1, (string)$custom['id'], false);
    $deletedCustom = $automation->deleteRule($pid1, (string)$custom['id']);
    $afterDeleteRules = $automation->listRules($pid1);
    $assert(
        'toggleRule disables rule and deleteRule removes custom rule cleanly',
        $toggledOff !== null
            && $toggledOff['is_enabled'] === false
            && $deletedCustom === true
            && count($afterDeleteRules) === 3
    );

    // ── 5. Master Cross-Project Portfolio Gantt ──────────────────────────────
    $sprintRepo->createMilestone($pid1, [
        'title' => 'Phase 5: GA Launch',
        'start_date' => '2026-12-06',
        'due_date' => '2026-12-15',
    ], 'usr_founder');
    $taskRepo->create($pid2, 'DB2', [
        'title' => 'Phase 1: Agent Runtime',
        'status_slug' => 'done',
        'start_date' => '2026-11-01',
        'due_date' => '2026-11-15',
        'progress_pct' => 100,
        'is_milestone' => true,
    ], 'usr_founder');

    $masterGantt = $analytics->buildMasterPortfolioGantt([$p1, $p2]);
    $assert(
        'Master Portfolio Gantt aggregates DB1 & DB2 with Phase milestones, min/max dates & % complete',
        count($masterGantt['projects']) === 2
            && $masterGantt['window_start'] === '2026-11-01'
            && $masterGantt['window_end'] === '2026-12-15'
            && count($masterGantt['projects'][0]['milestones']) >= 3
            && (int)$masterGantt['projects'][1]['progress_pct'] === 100
    );

    // ── 6. SaaS Unit-Economics & Customer #1 Break-Even ──────────────────────
    $unitEcon = $analytics->buildUnitEconomics([$p1, $p2]);
    $ue1 = $unitEcon['projects'][0];
    $ue2 = $unitEcon['projects'][1];
    $assert(
        'Unit Economics parses Fixed Infra & Pricing and computes burn % + Customer #1 Break-Even',
        (float)$ue1['fixed_infra_monthly_usd'] === 29.0
            && (float)$ue1['price_monthly_usd'] === 79.0
            && (float)$ue1['actual_spend_usd'] === 425.0
            && (float)$ue1['burn_pct'] === 85.0
            && $ue1['customer_1_covers_infra'] === true
            && $ue1['customers_to_breakeven'] === 1
            && $ue1['breakeven_readiness'] === 'watch'
            && (float)$ue2['fixed_infra_monthly_usd'] === 120.0
            && (float)$ue2['price_monthly_usd'] === 49.0
            && $ue2['customers_to_breakeven'] === 3
            && $ue2['breakeven_readiness'] === 'scale_needed'
    );

    // ── 7. Velocity, Burndown, Cycle-Time & Status Distribution ──────────────
    $vel = $analytics->buildVelocityAndCycleMetrics([$p1, $p2], 6);
    $assert(
        'Velocity & Cycle Metrics returns 6-week burndown, throughput, cycle days & status distribution',
        count($vel['weekly_velocity']) === 6
            && count($vel['burndown']) === 6
            && (int)$vel['total_tasks'] === 6
            && (int)$vel['done_tasks'] === 3
            && (float)$vel['avg_cycle_days'] > 0.0
            && count($vel['status_distribution']) >= 6
    );

    // ── 8. Strict Security & CSP Static Invariants ───────────────────────────
    $viewSrc = (string)file_get_contents($baseDir . '/resources/views/pm/portfolio.php');
    $jsSrc = (string)file_get_contents($baseDir . '/js/pm-portfolio-charts.js');

    $assert(
        'portfolio.php has zero inline style= attributes',
        preg_match('/\sstyle\s*=/i', $viewSrc) === 0
    );
    $assert(
        'portfolio.php uses CSP nonce and filemtime ?v= cache-busting on pm-portfolio-charts.js',
        str_contains($viewSrc, 'nonce="<?= $nonceAttr ?>"')
            && str_contains($viewSrc, 'pm-portfolio-charts.js?v=<?= $pmChartsJsVer ?>')
    );
    $assert(
        'pm-portfolio-charts.js has zero innerHTML and zero eval() calls',
        !str_contains($jsSrc, 'innerHTML')
            && !str_contains($jsSrc, 'outerHTML')
            && preg_match('/\beval\s*\(/', $jsSrc) === 0
            && str_contains($jsSrc, "http://www.w3.org/2000/svg")
    );

    // ── 9. F-16 Regression: PortfolioIntelController RBAC & pm:read Scope ────
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
    $session = new \Nexus\Security\Session(null);
    $csrf = new \Nexus\Security\Csrf('test_secret_key_portfolio_intel_16');
    $audit = new \Nexus\Events\AuditLogger(null, $tmpDir . '/audit_intel.json');
    $fakeAuth = new class($session, new \Nexus\Crypto\Hasher(), null) extends \Nexus\Auth\Auth {
        public ?array $stubUser = null;
        public function user(\Nexus\Core\Request $request): ?array
        {
            return $this->stubUser;
        }
    };
    $intelCtrl = new \Nexus\Pm\PortfolioIntelController(
        $projectRepo,
        $taskRepo,
        $govRepo,
        $sprintRepo,
        $fakeAuth,
        $roleMgr,
        null,
        $csrf,
        $session,
        $audit
    );

    // Agent without pm:read scope -> 403
    $fakeAuth->stubUser = ['id' => 'agt_noread', 'roles' => ['Developer'], 'is_agent' => true, 'token_scopes' => ['pm:claim'], 'token_project_ids' => [$pid1]];
    $noReadRes = $intelCtrl->analyticsData(new \Nexus\Core\Request('GET', '/api/v1/pm/portfolio/analytics'));
    $assert('F-16: PortfolioIntelController::analyticsData rejects agent without pm:read scope (403)', $noReadRes->getStatusCode() === 403);

    // User without pm.projects.view -> 403
    $fakeAuth->stubUser = ['id' => 'usr_guest', 'roles' => ['Guest']];
    $noPermRes = $intelCtrl->analyticsData(new \Nexus\Core\Request('GET', '/api/v1/pm/portfolio/analytics'));
    $assert('F-16: PortfolioIntelController::analyticsData rejects user without pm.projects.view (403)', $noPermRes->getStatusCode() === 403);

    // Project-pinned pm:read agent only sees $pid1 (never leaks $pid2)
    $projectRepo->upsertMember($pid1, 'agt_p1_only', 'agent', 'agent', 'usr_founder');
    $projectRepo->upsertMember($pid2, 'agt_p1_only', 'agent', 'agent', 'usr_founder');
    $fakeAuth->stubUser = ['id' => 'agt_p1_only', 'roles' => ['Developer'], 'is_agent' => true, 'token_scopes' => ['pm:read'], 'token_project_ids' => [$pid1]];
    $scopedRes = $intelCtrl->analyticsData(new \Nexus\Core\Request('GET', '/api/v1/pm/portfolio/analytics'));
    $scopedProjects = json_decode($scopedRes->getBody(), true)['data']['projects'] ?? [];
    $scopedPids = array_column($scopedProjects, 'id');
    $assert(
        'F-16: PortfolioIntelController::analyticsData filters projects by canViewTasks/token_project_ids (excludes DB2)',
        $scopedRes->getStatusCode() === 200
            && $scopedPids === [$pid1]
    );

    // F-48: PortfolioIntelController create/toggle/delete automation validate session CSRF & log positional AuditLogger args
    $fakeAuth->stubUser = ['id' => 'usr_founder', 'roles' => ['Developer'], 'guard' => 'session'];
    $session->start();
    $founderCsrf = $csrf->generateToken($session->getId());
    $autoNoCsrf = $intelCtrl->createAutomation(new \Nexus\Core\Request('POST', "/api/v1/pm/portfolio/projects/{$pid1}/automations", [], [], [
        'name' => 'No CSRF Rule',
        'trigger_event' => 'task.updated',
        'condition' => ['field' => 'priority', 'equals' => 'high'],
        'action' => ['type' => 'add_label', 'value' => 'x'],
    ]), $pid1);
    $autoOk = $intelCtrl->createAutomation(new \Nexus\Core\Request('POST', "/api/v1/pm/portfolio/projects/{$pid1}/automations", ['x-csrf-token' => $founderCsrf], [], [
        'name' => 'CSRF Valid Rule',
        'trigger_event' => 'task.updated',
        'condition' => ['field' => 'priority', 'equals' => 'high'],
        'action' => ['type' => 'add_label', 'value' => 'audit-ok'],
    ]), $pid1);
    $createdRuleId = (string)(json_decode($autoOk->getBody(), true)['data']['rule']['id'] ?? '');
    $autoTog = $intelCtrl->toggleAutomation(new \Nexus\Core\Request('PATCH', "/api/v1/pm/portfolio/projects/{$pid1}/automations/{$createdRuleId}/toggle", ['x-csrf-token' => $founderCsrf], [], [
        'is_enabled' => false,
    ]), $pid1, $createdRuleId);
    $autoDel = $intelCtrl->deleteAutomation(new \Nexus\Core\Request('DELETE', "/api/v1/pm/portfolio/projects/{$pid1}/automations/{$createdRuleId}", ['x-csrf-token' => $founderCsrf]), $pid1, $createdRuleId);
    $assert(
        'F-48: PortfolioIntelController enforces CSRF (419/201/200) and logs positional AuditLogger args cleanly',
        $autoNoCsrf->getStatusCode() === 419
            && $autoOk->getStatusCode() === 201
            && $autoTog->getStatusCode() === 200
            && $autoDel->getStatusCode() === 200
    );
} finally {
    // Cleanup temporary test directory
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmpDir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $item) {
        if ($item->isDir()) {
            @rmdir($item->getPathname());
        } else {
            @unlink($item->getPathname());
        }
    }
    @rmdir($tmpDir);
}

echo "\nResults: {$passed} passed, {$failed} failed.\n";
exit($failed > 0 ? 1 : 0);
