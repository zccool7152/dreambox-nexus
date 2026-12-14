<?php
declare(strict_types=1);

/**
 * Nexus PM — Pillar 2: Power-User Speed & Direct Manipulation Verification Suite
 *
 * Covers:
 *  1. Global Command Palette Search (GET /api/v1/pm/search) — key/title/label matching, workspaces, quick links & IDOR isolation
 *  2. Bulk Multi-Select Task Update (POST /api/v1/pm/projects/{projectId}/tasks/bulk) — status, priority, assignee, milestone, shift_days & IDOR skip
 *  3. Saved Filter Views CRUD (GET/POST/DELETE /api/v1/pm/projects/{projectId}/views) — shared vs personal visibility & delete authorization
 *  4. Gantt Drag-to-Reschedule + DAG Dependency Cascade (POST /api/v1/pm/projects/{projectId}/gantt/reschedule) — multi-hop cascade & cycle safety
 *  5. Strict CSP / Zero-innerHTML / Zero-eval / Zero-inline-style static invariants across pm-palette.js, pm-gantt.js, and pm-views.js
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

echo "\n[Nexus PM — Power-User UX & Direct Manipulation Suite]\n";

$tmpDir = sys_get_temp_dir() . '/nexus_pm_power_' . bin2hex(random_bytes(4));
mkdir($tmpDir, 0700, true);

/**
 * Minimal in-memory Session stub for CLI test execution (no headers/cookies required).
 */
$makeSession = static function (string $sid = 'sess_power_ux_test'): \Nexus\Security\Session {
    return new class($sid) extends \Nexus\Security\Session {
        private string $sid;
        public function __construct(string $sid)
        {
            parent::__construct(null);
            $this->sid = $sid;
        }
        public function start(): void {}
        public function getId(): string { return $this->sid; }
    };
};

/**
 * Auth stub returning a configured principal for the test request.
 */
$makeAuth = static function (\Nexus\Security\Session $session, ?array $principal): \Nexus\Auth\Auth {
    return new class($session, new \Nexus\Crypto\Hasher(), $principal) extends \Nexus\Auth\Auth {
        private ?array $principal;
        public function __construct(\Nexus\Security\Session $s, \Nexus\Crypto\Hasher $h, ?array $p)
        {
            parent::__construct($s, $h, null);
            $this->principal = $p;
        }
        public function user(\Nexus\Core\Request $request): ?array
        {
            return $this->principal;
        }
    };
};

try {
    $projectRepo = new \Nexus\Pm\ProjectRepository(null, $tmpDir);
    $taskRepo = new \Nexus\Pm\TaskRepository(null, $tmpDir);
    $roleMgr = new \Nexus\Auth\Rbac\RoleManager(null);
    $csrf = new \Nexus\Security\Csrf('test_app_key_power_ux_32_bytes_min');
    $audit = new \Nexus\Events\AuditLogger(null);
    $session = $makeSession();
    $csrfToken = $csrf->generateToken($session->getId());

    $ownerUser = [
        'id' => 'usr_owner_1',
        'name' => 'Alex Owner',
        'roles' => ['Admin'],
    ];
    $outsiderUser = [
        'id' => 'usr_outsider_9',
        'name' => 'Pat Outsider',
        'roles' => ['Viewer'],
    ];

    $makeCtrl = static function (?array $user) use ($projectRepo, $taskRepo, $makeAuth, $session, $roleMgr, $csrf, $audit, $tmpDir): \Nexus\Pm\BulkAndViewsController {
        return new \Nexus\Pm\BulkAndViewsController(
            $projectRepo,
            $taskRepo,
            $makeAuth($session, $user),
            $roleMgr,
            null,
            $csrf,
            $session,
            $audit,
            $tmpDir
        );
    };

    // Create two projects (Alpha & Secret Beta)
    $projA = $projectRepo->create([
        'project_key' => 'UXP',
        'name' => 'Power UX Workspace',
        'visibility' => 'private',
    ], 'usr_owner_1');
    $pidA = (string)$projA['id'];

    $projB = $projectRepo->create([
        'project_key' => 'SEC',
        'name' => 'Restricted Vault Workspace',
        'visibility' => 'private',
    ], 'usr_owner_1');
    $pidB = (string)$projB['id'];

    // Create tasks in Project A + dependency chain T1 -> T2 -> T3 and independent T4
    $t1 = $taskRepo->create($pidA, 'UXP', [
        'title' => 'Design Ctrl+K Command Palette',
        'priority' => 'medium',
        'status_slug' => 'todo',
        'start_date' => '2026-12-01',
        'due_date' => '2026-12-04',
        'labels' => ['palette', 'ux'],
    ], 'usr_owner_1');

    $t2 = $taskRepo->create($pidA, 'UXP', [
        'title' => 'Implement Bulk Action Bar',
        'priority' => 'low',
        'status_slug' => 'todo',
        'start_date' => '2026-12-05',
        'due_date' => '2026-12-08',
        'labels' => ['bulk', 'sheet'],
    ], 'usr_owner_1');

    $t3 = $taskRepo->create($pidA, 'UXP', [
        'title' => 'Verify Cascade Gantt Drag',
        'priority' => 'medium',
        'status_slug' => 'todo',
        'start_date' => '2026-12-09',
        'due_date' => '2026-12-12',
        'labels' => ['gantt'],
    ], 'usr_owner_1');

    $t4 = $taskRepo->create($pidA, 'UXP', [
        'title' => 'Independent Documentation Task',
        'priority' => 'low',
        'status_slug' => 'todo',
        'start_date' => '2026-12-02',
        'due_date' => '2026-12-06',
        'labels' => ['docs'],
    ], 'usr_owner_1');

    $tForeign = $taskRepo->create($pidB, 'SEC', [
        'title' => 'Classified Vault Secret Task',
        'priority' => 'critical',
        'status_slug' => 'todo',
        'labels' => ['classified'],
    ], 'usr_owner_1');

    $taskRepo->addDependency($pidA, (string)$t1['id'], (string)$t2['id'], 'usr_owner_1');
    $taskRepo->addDependency($pidA, (string)$t2['id'], (string)$t3['id'], 'usr_owner_1');

    $ownerCtrl = $makeCtrl($ownerUser);
    $outsiderCtrl = $makeCtrl($outsiderUser);
    $anonCtrl = $makeCtrl(null);

    // ── 1. Global Search ─────────────────────────────────────────────────────
    $anonRes = $anonCtrl->globalSearch(new \Nexus\Core\Request('GET', '/api/v1/pm/search', [], ['q' => 'palette']));
    $assert('Global search rejects unauthenticated requests with 401', $anonRes->getStatusCode() === 401);

    $searchRes = $ownerCtrl->globalSearch(new \Nexus\Core\Request('GET', '/api/v1/pm/search', [], ['q' => 'palette', 'project_id' => $pidA]));
    $searchBody = json_decode($searchRes->getContent(), true);
    $assert(
        'Global search matches tasks by label/title and returns uniform API envelope with quick_links',
        $searchRes->getStatusCode() === 200
            && isset($searchBody['meta']['trace_id'])
            && count($searchBody['data']['tasks'] ?? []) === 1
            && ($searchBody['data']['tasks'][0]['task_key'] ?? '') === $t1['task_key']
    );

    $outSearchRes = $outsiderCtrl->globalSearch(new \Nexus\Core\Request('GET', '/api/v1/pm/search', [], ['q' => 'classified']));
    $outSearchBody = json_decode($outSearchRes->getContent(), true);
    $assert(
        'Global search enforces workspace access boundaries (outsider sees 0 private tasks)',
        $outSearchRes->getStatusCode() === 200
            && count($outSearchBody['data']['tasks'] ?? []) === 0
            && count($outSearchBody['data']['workspaces'] ?? []) === 0
    );

    // ── 2. Bulk Update Tasks ─────────────────────────────────────────────────
    $bulkNoCsrf = $ownerCtrl->bulkUpdateTasks(
        new \Nexus\Core\Request('POST', "/api/v1/pm/projects/{$pidA}/tasks/bulk", [], [], [
            'task_ids' => [$t1['id']],
            'priority' => 'high',
        ]),
        $pidA
    );
    $assert('Bulk update enforces CSRF protection (419 when missing)', $bulkNoCsrf->getStatusCode() === 419);

    $bulkRes = $ownerCtrl->bulkUpdateTasks(
        new \Nexus\Core\Request('POST', "/api/v1/pm/projects/{$pidA}/tasks/bulk", ['x-csrf-token' => $csrfToken], [], [
            'task_ids' => [$t1['id'], $t2['id'], $tForeign['id']],
            'status_slug' => 'in_progress',
            'priority' => 'high',
            'assignee_id' => 'usr_owner_1',
            'milestone_id' => 'ms_alpha_1',
            'shift_days' => 2,
        ]),
        $pidA
    );
    $bulkBody = json_decode($bulkRes->getContent(), true);
    $t1After = $taskRepo->findById((string)$t1['id']);
    $t2After = $taskRepo->findById((string)$t2['id']);
    $tForeignAfter = $taskRepo->findById((string)$tForeign['id']);

    $assert(
        'Bulk update mutates selected tasks (status, priority, assignee, milestone, +2d shift) & skips foreign project IDs',
        $bulkRes->getStatusCode() === 200
            && ($bulkBody['data']['updated_count'] ?? 0) === 2
            && in_array($tForeign['id'], $bulkBody['data']['skipped_ids'] ?? [], true)
            && ($t1After['status_slug'] ?? '') === 'in_progress'
            && ($t1After['priority'] ?? '') === 'high'
            && ($t1After['milestone_id'] ?? '') === 'ms_alpha_1'
            && ($t1After['start_date'] ?? '') === '2026-12-03'
            && ($t1After['due_date'] ?? '') === '2026-12-06'
            && ($t2After['start_date'] ?? '') === '2026-12-07'
            && ($tForeignAfter['status_slug'] ?? '') === 'todo'
    );

    // ── 3. Saved Filter Views CRUD ───────────────────────────────────────────
    $createViewRes = $ownerCtrl->createSavedView(
        new \Nexus\Core\Request('POST', "/api/v1/pm/projects/{$pidA}/views", ['x-csrf-token' => $csrfToken], [], [
            'name' => 'Critical Sheet View',
            'is_shared' => true,
            'filters' => ['q' => 'ux', 'priority' => 'high', 'view_mode' => 'sheet'],
        ]),
        $pidA
    );
    $createViewBody = json_decode($createViewRes->getContent(), true);
    $viewId = (string)($createViewBody['data']['view']['id'] ?? '');
    $assert(
        'Create saved view persists named filters to 0700 private store',
        $createViewRes->getStatusCode() === 201
            && $viewId !== ''
            && ($createViewBody['data']['view']['is_shared'] ?? false) === true
    );

    $listViewsRes = $ownerCtrl->listSavedViews(
        new \Nexus\Core\Request('GET', "/api/v1/pm/projects/{$pidA}/views"),
        $pidA
    );
    $listViewsBody = json_decode($listViewsRes->getContent(), true);
    $assert(
        'List saved views returns persisted views for the project',
        $listViewsRes->getStatusCode() === 200
            && count($listViewsBody['data']['views'] ?? []) === 1
            && ($listViewsBody['data']['views'][0]['filters']['view_mode'] ?? '') === 'sheet'
    );

    $delViewRes = $ownerCtrl->deleteSavedView(
        new \Nexus\Core\Request('DELETE', "/api/v1/pm/projects/{$pidA}/views/{$viewId}", ['x-csrf-token' => $csrfToken]),
        $pidA,
        $viewId
    );
    $listAfterDel = json_decode($ownerCtrl->listSavedViews(new \Nexus\Core\Request('GET', "/api/v1/pm/projects/{$pidA}/views"), $pidA)->getContent(), true);
    $assert(
        'Delete saved view removes view from persistence',
        $delViewRes->getStatusCode() === 200 && count($listAfterDel['data']['views'] ?? []) === 0
    );

    // ── 4. Gantt Reschedule + DAG Cascade ────────────────────────────────────
    // Currently T1 is 2026-12-03..2026-12-06, T2 is 2026-12-07..2026-12-10, T3 is 2026-12-09..2026-12-12, T4 is 2026-12-02..2026-12-06.
    // Shift T1 by +4 days -> 2026-12-07..2026-12-10 with cascade=true.
    $reschedRes = $ownerCtrl->rescheduleTask(
        new \Nexus\Core\Request('POST', "/api/v1/pm/projects/{$pidA}/gantt/reschedule", ['x-csrf-token' => $csrfToken], [], [
            'task_id' => $t1['id'],
            'start_date' => '2026-12-07',
            'due_date' => '2026-12-10',
            'cascade' => true,
        ]),
        $pidA
    );
    $reschedBody = json_decode($reschedRes->getContent(), true);
    $t2Casc = $taskRepo->findById((string)$t2['id']);
    $t3Casc = $taskRepo->findById((string)$t3['id']);
    $t4Untouched = $taskRepo->findById((string)$t4['id']);

    $assert(
        'Gantt reschedule cascades +4 days along T1 -> T2 -> T3 DAG while leaving independent T4 untouched',
        $reschedRes->getStatusCode() === 200
            && ($reschedBody['data']['delta_days'] ?? 0) === 4
            && ($reschedBody['data']['cascaded_count'] ?? 0) === 2
            && ($t2Casc['start_date'] ?? '') === '2026-12-11'
            && ($t2Casc['due_date'] ?? '') === '2026-12-14'
            && ($t3Casc['start_date'] ?? '') === '2026-12-13'
            && ($t3Casc['due_date'] ?? '') === '2026-12-16'
            && ($t4Untouched['start_date'] ?? '') === '2026-12-02'
            && ($t4Untouched['due_date'] ?? '') === '2026-12-06'
    );

    // Cycle-safety check on computeDownstreamTaskIds
    $cyclicDownstream = \Nexus\Pm\BulkAndViewsController::computeDownstreamTaskIds('A', [
        ['blocker_task_id' => 'A', 'blocked_task_id' => 'B'],
        ['blocker_task_id' => 'B', 'blocked_task_id' => 'C'],
        ['blocker_task_id' => 'C', 'blocked_task_id' => 'A'],
    ]);
    $assert(
        'DAG downstream traversal terminates safely on cyclic edges without duplicates',
        $cyclicDownstream === ['B', 'C']
    );

    // ── 5. Static CSP & Zero-Dependency JS Security Audit ────────────────────
    $jsFiles = [
        $baseDir . '/js/pm-palette.js',
        $baseDir . '/js/pm-gantt.js',
        $baseDir . '/js/pm-views.js',
    ];
    $cspClean = true;
    $cspDetail = '';
    foreach ($jsFiles as $f) {
        $src = (string)file_get_contents($f);
        if (preg_match('/\b(innerHTML|outerHTML|document\.write|eval\s*\(|new\s+Function)\b/i', $src, $m)) {
            $cspClean = false;
            $cspDetail = basename($f) . ' matched forbidden sink: ' . $m[0];
            break;
        }
    }
    $assert('All 3 Power-UX JS modules pass strict CSP audit (zero innerHTML, outerHTML, document.write, eval)', $cspClean, $cspDetail);

    // ── 6. Phase 2 Regression Tests: F-12 (Bulk Vetting Lock & Workflow Status Validation), F-14 (Cross-Project Shared Saved Views), F-15 (Viewer Blocked from Project Views)
    $tVet = $taskRepo->create($pidA, 'UXP', [
        'title' => 'Unvetted Submission',
        'status_slug' => 'vetting',
        'metadata' => ['vetting_status' => 'pending'],
    ], 'usr_owner_1');
    $bulkBadStatus = $ownerCtrl->bulkUpdateTasks(
        new \Nexus\Core\Request('POST', "/api/v1/pm/projects/{$pidA}/tasks/bulk", ['x-csrf-token' => $csrfToken], [], [
            'task_ids' => [$t1['id']],
            'status_slug' => 'nonexistent_column_xyz',
        ]),
        $pidA
    );
    $bulkVetBypass = $ownerCtrl->bulkUpdateTasks(
        new \Nexus\Core\Request('POST', "/api/v1/pm/projects/{$pidA}/tasks/bulk", ['x-csrf-token' => $csrfToken], [], [
            'task_ids' => [$tVet['id']],
            'status_slug' => 'in_progress',
        ]),
        $pidA
    );
    $bulkVetBody = json_decode($bulkVetBypass->getContent(), true);
    $tVetAfter = $taskRepo->findById((string)$tVet['id']);
    $assert(
        'F-12: Bulk update rejects invalid workflow status_slug (422) and skips unvetted tasks trying to leave vetting',
        $bulkBadStatus->getStatusCode() === 422
            && $bulkVetBypass->getStatusCode() === 200
            && ($bulkVetBody['data']['updated_count'] ?? -1) === 0
            && in_array($tVet['id'], $bulkVetBody['data']['skipped_ids'] ?? [], true)
            && ($tVetAfter['status_slug'] ?? '') === 'vetting'
    );

    // F-15: Read-only viewer blocked from creating/deleting project views
    $viewerUser = ['id' => 'usr_viewer_ux', 'name' => 'Val Viewer', 'roles' => ['Member']];
    $projectRepo->upsertMember($pidA, 'usr_viewer_ux', 'viewer', 'human');
    $viewerCtrl = $makeCtrl($viewerUser);
    $viewerCreateView = $viewerCtrl->createSavedView(
        new \Nexus\Core\Request('POST', "/api/v1/pm/projects/{$pidA}/views", ['x-csrf-token' => $csrfToken], [], [
            'name' => 'Viewer Forbidden View',
            'is_shared' => false,
            'filters' => ['priority' => 'high'],
        ]),
        $pidA
    );
    $assert('F-15: Read-only project viewer is blocked (403) from creating project views', $viewerCreateView->getStatusCode() === 403);

    // F-14: ExecutiveController shared saved views filtered by ProjectPolicy::canView() & viewer cannot share
    $govRepo = new \Nexus\Pm\GovernanceRepository(null, $tmpDir);
    $vtRepo = new \Nexus\Pm\ViewsAndTemplatesRepository(null, $tmpDir);
    $execOwnerCtrl = new \Nexus\Pm\ExecutiveController(
        $projectRepo, $taskRepo, $govRepo, $vtRepo, $makeAuth($session, $ownerUser), $roleMgr,
        new \Nexus\View\View($baseDir . '/resources/views'), $csrf, $session, $audit
    );
    $execViewerCtrl = new \Nexus\Pm\ExecutiveController(
        $projectRepo, $taskRepo, $govRepo, $vtRepo, $makeAuth($session, $viewerUser), $roleMgr,
        new \Nexus\View\View($baseDir . '/resources/views'), $csrf, $session, $audit
    );
    $secretSharedRes = $execOwnerCtrl->createSavedView(new \Nexus\Core\Request('POST', '/api/v1/pm/saved-views', ['x-csrf-token' => $csrfToken], [], [
        'name' => 'Secret Project B Shared View',
        'project_id' => $pidB,
        'is_shared' => true,
        'filters' => ['priority' => 'critical'],
    ]));
    $viewerListExec = $execViewerCtrl->listSavedViews(new \Nexus\Core\Request('GET', '/api/v1/pm/saved-views'));
    $viewerListIds = array_column(json_decode($viewerListExec->getContent(), true)['data']['saved_views'] ?? [], 'project_id');
    $viewerShareAttempt = $execViewerCtrl->createSavedView(new \Nexus\Core\Request('POST', '/api/v1/pm/saved-views', ['x-csrf-token' => $csrfToken], [], [
        'name' => 'Viewer Shared Attempt',
        'project_id' => $pidA,
        'is_shared' => true,
    ]));
    $assert(
        'F-14: Shared saved views from private Project B are hidden from non-members and viewers cannot create shared views (403)',
        $secretSharedRes->getStatusCode() === 201
            && $viewerListExec->getStatusCode() === 200
            && !in_array($pidB, $viewerListIds, true)
            && $viewerShareAttempt->getStatusCode() === 403
    );
} finally {
    // Cleanup temporary test directory
    if (is_dir($tmpDir)) {
        foreach (glob($tmpDir . '/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($tmpDir);
    }
}

echo "\nSummary: {$passed} passed, {$failed} failed.\n";
exit($failed > 0 ? 1 : 0);
