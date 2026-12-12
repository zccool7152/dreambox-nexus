<?php
declare(strict_types=1);

/**
 * Nexus PM — Sprint 4 Automated Verification Suite
 * Tests: Sprint Lifecycle (planned -> active -> completed), Single-Active Guard,
 *        Incomplete Task Rollover (to Sprint & to Backlog), Burndown Snapshots & Ideal Curve,
 *        Velocity Math, Milestone & Epic Roadmap Rollups, Scheduler Allowlist, RBAC/IDOR,
 *        Audit Hash-Chain Integrity, OpenAPI Contract & Zero-Inline-Style CSP Conformance.
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Autoloader;
use Nexus\Core\Request;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\SprintController;
use Nexus\Pm\SprintRepository;
use Nexus\Pm\SprintService;
use Nexus\Pm\TaskRepository;
use Nexus\Schedule\Scheduler;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\View\View;

$autoloader = new Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

$passed = 0;
$failed = 0;

$assert = static function (string $label, bool $condition, string $detail = '') use (&$passed, &$failed): void {
    if ($condition) {
        echo "  \033[0;32m✔\033[0m {$label}\n";
        $passed++;
    } else {
        echo "  \033[0;31m✘\033[0m {$label}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
        $failed++;
    }
};

echo "\n\033[1;36m[Nexus PM — Sprint 4 Automated Verification]\033[0m\n";

$tmpDir = sys_get_temp_dir() . '/nexus_pm_s4_' . bin2hex(random_bytes(5));
@mkdir($tmpDir, 0700, true);

$db = new Database(['driver' => 'sqlite', 'database' => ':memory:']);
$projectRepo = new ProjectRepository($db, $tmpDir);
$taskRepo = new TaskRepository($db, $tmpDir);
$sprintRepo = new SprintRepository($db, $tmpDir);
$sprintSvc = new SprintService($sprintRepo, $taskRepo, $projectRepo);

$roleMgr = new RoleManager(null);
$session = new Session(null);
$hasher = new Hasher();
$auth = new Auth($session, $hasher, null);
$view = new View($baseDir . '/resources/views');
$csrf = new Csrf('test_app_key_sprint4_secret');
$auditLogFile = $tmpDir . '/audit_s4.json';
$audit = new AuditLogger(null, $auditLogFile);

$ctrl = new SprintController($projectRepo, $taskRepo, $sprintRepo, $auth, $roleMgr, $db, $view, $csrf, $session, $audit);

// Helper to mock authenticated session (also resets Auth in-memory user cache via fresh controller)
$setUser = static function (string $id, array $roles) use ($session, $csrf, $hasher, $projectRepo, $taskRepo, $sprintRepo, $roleMgr, $db, $view, $audit, &$ctrl): string {
    $session->start();
    $_SESSION['user_id'] = $id;
    $_SESSION['user_roles'] = $roles;
    $_SESSION['user_email'] = $id . '@example.test';
    $_SESSION['user_name'] = $id;
    $_SESSION['__last_activity'] = time();
    $_SESSION['__created_at'] = time();
    $freshAuth = new Auth($session, $hasher, null);
    $ctrl = new SprintController($projectRepo, $taskRepo, $sprintRepo, $freshAuth, $roleMgr, $db, $view, $csrf, $session, $audit);
    return $csrf->generateToken($session->getId());
};

// Seed Project + Tasks
$proj = $projectRepo->create(['project_key' => 'AGILE', 'name' => 'Agile Core', 'visibility' => 'private'], 'usr_lead');
$pid = (string)$proj['id'];

$devCsrf = $setUser('usr_lead', ['Developer']);

// 1. Create Sprint 1 & Sprint 2 + reject invalid dates
$resS1 = $ctrl->createSprint(new Request('POST', "/api/v1/pm/projects/{$pid}/sprints", ['x-csrf-token' => $devCsrf], [], [
    'name' => 'Sprint 1',
    'goal' => 'Ship core API',
    'start_date' => '2026-12-01',
    'end_date' => '2026-12-11',
]), $pid);
$bS1 = json_decode($resS1->getContent(), true);
$s1Id = (string)($bS1['data']['sprint']['id'] ?? '');

$resS2 = $ctrl->createSprint(new Request('POST', "/api/v1/pm/projects/{$pid}/sprints", ['x-csrf-token' => $devCsrf], [], [
    'name' => 'Sprint 2',
    'start_date' => '2026-12-12',
    'end_date' => '2026-12-22',
]), $pid);
$bS2 = json_decode($resS2->getContent(), true);
$s2Id = (string)($bS2['data']['sprint']['id'] ?? '');

$resBadDates = $ctrl->createSprint(new Request('POST', "/api/v1/pm/projects/{$pid}/sprints", ['x-csrf-token' => $devCsrf], [], [
    'name' => 'Bad Sprint',
    'start_date' => '2026-12-20',
    'end_date' => '2026-12-10',
]), $pid);
$assert(
    'Sprints created (201) with ETag and inverted date range rejected (422)',
    $resS1->getStatusCode() === 201 && $resS1->getHeader('ETag') === '"v1"' && $resS2->getStatusCode() === 201 && $resBadDates->getStatusCode() === 422
);

// 2. Create tasks: 3 in Sprint 1, 1 in Backlog, 1 Epic + 2 subtasks
$t1 = $taskRepo->create($pid, 'AGILE', ['title' => 'Done Task A', 'story_points' => 5, 'sprint_id' => $s1Id, 'status_slug' => 'todo'], 'usr_lead');
$t2 = $taskRepo->create($pid, 'AGILE', ['title' => 'Done Task B', 'story_points' => 3, 'sprint_id' => $s1Id, 'status_slug' => 'in_progress'], 'usr_lead');
$t3 = $taskRepo->create($pid, 'AGILE', ['title' => 'Incomplete Task C', 'story_points' => 8, 'sprint_id' => $s1Id, 'status_slug' => 'todo'], 'usr_lead');
$tBacklog = $taskRepo->create($pid, 'AGILE', ['title' => 'Unscheduled Backlog Item', 'story_points' => 2], 'usr_lead');

$resBacklog = $ctrl->backlog(new Request('GET', "/api/v1/pm/projects/{$pid}/backlog"), $pid);
$bBacklog = json_decode($resBacklog->getContent(), true);
$assert(
    'GET /backlog separates unscheduled backlog items from sprint buckets',
    $resBacklog->getStatusCode() === 200
    && (int)($bBacklog['data']['backlog_count'] ?? 0) === 1
    && count($bBacklog['data']['sprints'] ?? []) === 2
);

// 3. Start Sprint 1 -> transitions planned -> active, sets committed_points = 16, captures snapshot
$resStart1 = $ctrl->startSprint(new Request('POST', "/api/v1/pm/sprints/{$s1Id}/start", ['x-csrf-token' => $devCsrf]), $s1Id);
$bStart1 = json_decode($resStart1->getContent(), true);
$assert(
    'Starting Sprint 1 transitions to active and locks committed_points (16)',
    $resStart1->getStatusCode() === 200
    && ($bStart1['data']['sprint']['status'] ?? '') === 'active'
    && (int)($bStart1['data']['sprint']['committed_points'] ?? 0) === 16
);

// 4. Single-active-sprint guard: starting Sprint 2 while Sprint 1 is active returns 409
$resStart2Blocked = $ctrl->startSprint(new Request('POST', "/api/v1/pm/sprints/{$s2Id}/start", ['x-csrf-token' => $devCsrf]), $s2Id);
$assert('Starting a second active sprint in same project rejected with 409 Conflict', $resStart2Blocked->getStatusCode() === 409);

// 5. Complete tasks T1 & T2, capture multi-day snapshots, verify burndown & ideal curve
$sprintSvc->captureSnapshot($sprintRepo->findSprintById($s1Id), '2026-12-01');
$taskRepo->update($t1['id'], ['status_slug' => 'done']);
$sprintSvc->captureSnapshot($sprintRepo->findSprintById($s1Id), '2026-12-04');
$taskRepo->update($t2['id'], ['status_slug' => 'done']);
$sprintSvc->captureSnapshot($sprintRepo->findSprintById($s1Id), '2026-12-08');

$resBurn = $ctrl->burndown(new Request('GET', "/api/v1/pm/sprints/{$s1Id}/burndown"), $s1Id);
$bBurn = json_decode($resBurn->getContent(), true)['data'] ?? [];
$snaps = $bBurn['snapshots'] ?? [];
$ideal = $bBurn['ideal'] ?? [];
$assert(
    'GET /burndown computes multi-day snapshots (16 -> 11 -> 8 remaining) and linear ideal curve',
    $resBurn->getStatusCode() === 200
    && (int)($bBurn['current']['remaining_points'] ?? -1) === 8
    && (int)($bBurn['current']['completed_points'] ?? -1) === 8
    && count($snaps) >= 3
    && count($ideal) === 11
    && (float)($ideal[0]['ideal_remaining'] ?? -1) === 16.0
    && (float)($ideal[count($ideal) - 1]['ideal_remaining'] ?? -1) === 0.0
);

// 6. Complete Sprint 1 with rollover_target = Sprint 2
$resComp1 = $ctrl->completeSprint(new Request('POST', "/api/v1/pm/sprints/{$s1Id}/complete", ['x-csrf-token' => $devCsrf], [], [
    'rollover_target' => $s2Id,
]), $s1Id);
$bComp1 = json_decode($resComp1->getContent(), true)['data'] ?? [];
$t3After = $taskRepo->findById($t3['id']);
$t1After = $taskRepo->findById($t1['id']);
$assert(
    'Completing Sprint 1 records completed_points (8) and rolls incomplete Task C into Sprint 2',
    $resComp1->getStatusCode() === 200
    && ($bComp1['sprint']['status'] ?? '') === 'completed'
    && (int)($bComp1['sprint']['completed_points'] ?? 0) === 8
    && (int)($bComp1['rolled_over_count'] ?? 0) === 1
    && ($t3After['sprint_id'] ?? null) === $s2Id
    && ($t1After['sprint_id'] ?? null) === $s1Id
);

// 7. Start Sprint 2, finish nothing, complete with rollover_target = 'backlog', verify velocity average
$ctrl->startSprint(new Request('POST', "/api/v1/pm/sprints/{$s2Id}/start", ['x-csrf-token' => $devCsrf]), $s2Id);
$resComp2 = $ctrl->completeSprint(new Request('POST', "/api/v1/pm/sprints/{$s2Id}/complete", ['x-csrf-token' => $devCsrf], [], [
    'rollover_target' => 'backlog',
]), $s2Id);
$t3InBacklog = $taskRepo->findById($t3['id']);
$vel = $sprintSvc->computeProjectVelocity($pid);
$assert(
    'Completing Sprint 2 rolls incomplete Task C to backlog (sprint_id=null) and averages velocity (4.0 pts)',
    $resComp2->getStatusCode() === 200
    && is_array($t3InBacklog)
    && array_key_exists('sprint_id', $t3InBacklog)
    && $t3InBacklog['sprint_id'] === null
    && $vel['completed_sprints'] === 2
    && $vel['average_velocity'] === 4.0
);

// 8. Milestones CRUD & Roadmap Rollups (Milestones + Epics)
$resMs = $ctrl->createMilestone(new Request('POST', "/api/v1/pm/projects/{$pid}/milestones", ['x-csrf-token' => $devCsrf], [], [
    'title' => 'v1.0 Launch',
    'start_date' => '2026-12-01',
    'due_date' => '2026-12-31',
]), $pid);
$bMs = json_decode($resMs->getContent(), true);
$msId = (string)($bMs['data']['milestone']['id'] ?? '');

// Link T1 (done, 5pts) and T3 (todo, 8pts) to milestone => 50% tasks done
$taskRepo->update($t1['id'], ['milestone_id' => $msId]);
$taskRepo->update($t3['id'], ['milestone_id' => $msId]);

// Create Epic with 2 children (1 done, 1 todo => 50%)
$epic = $taskRepo->create($pid, 'AGILE', ['title' => 'Auth Overhaul Epic', 'item_type' => 'epic', 'due_date' => '2026-12-28'], 'usr_lead');
$taskRepo->create($pid, 'AGILE', ['title' => 'Subtask 1', 'item_type' => 'subtask', 'parent_id' => $epic['id'], 'status_slug' => 'done'], 'usr_lead');
$taskRepo->create($pid, 'AGILE', ['title' => 'Subtask 2', 'item_type' => 'subtask', 'parent_id' => $epic['id'], 'status_slug' => 'todo'], 'usr_lead');

$resRoad = $ctrl->roadmap(new Request('GET', "/api/v1/pm/projects/{$pid}/roadmap"), $pid);
$bRoad = json_decode($resRoad->getContent(), true)['data'] ?? [];
$msRoll = $bRoad['milestones'][0] ?? [];
$epRoll = $bRoad['epics'][0] ?? [];
$assert(
    'GET /roadmap computes accurate Milestone (50%, 1/2 tasks, 5/13 pts) and Epic (50%, 1/2 children) rollups',
    $resRoad->getStatusCode() === 200
    && (int)($msRoll['total_tasks'] ?? 0) === 2
    && (int)($msRoll['completed_tasks'] ?? 0) === 1
    && (int)($msRoll['progress_pct'] ?? -1) === 50
    && (int)($msRoll['completed_points'] ?? 0) === 5
    && (int)($msRoll['total_points'] ?? 0) === 13
    && (int)($epRoll['progress_pct'] ?? -1) === 50
);

// 9. Scheduler allowlist accepts pm:snapshot-sprints
$sched = new Scheduler(null, null, $tmpDir);
Scheduler::registerPmTasks($sched);
$schedEvents = $sched->getEvents();
$assert(
    'Scheduler::registerPmTasks registers allowlisted daily pm:snapshot-sprints job',
    count($schedEvents) === 1 && str_contains((string)$schedEvents[0]['handler'], 'pm:snapshot-sprints')
);

// 10. RBAC / IDOR: outsider Member blocked from project sprints & roadmap (403)
$setUser('usr_outsider', ['Member']);
$resOutSprints = $ctrl->listSprints(new Request('GET', "/api/v1/pm/projects/{$pid}/sprints"), $pid);
$resOutRoad = $ctrl->roadmap(new Request('GET', "/api/v1/pm/projects/{$pid}/roadmap"), $pid);
$assert('Outsider Member blocked from private project sprints & roadmap (403)', $resOutSprints->getStatusCode() === 403 && $resOutRoad->getStatusCode() === 403);

// 11. AuditLogger hash chain remains intact
$chain = $audit->verifyChain();
$assert('AuditLogger cryptographic hash chain remains intact after Sprint 4 mutations', ($chain['intact'] ?? false) === true && ($chain['total_verified'] ?? 0) >= 5);

// 12. OpenAPI 3.0.3 defines Sprint 4 paths & schemas
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'OpenAPI 3.0.3 defines Sprint 4 sprints, start, complete, burndown, backlog, milestones & roadmap',
    str_contains($openapi, 'PmSprint:')
    && str_contains($openapi, 'PmMilestone:')
    && str_contains($openapi, '/api/v1/pm/projects/{projectId}/sprints:')
    && str_contains($openapi, '/api/v1/pm/sprints/{id}/start:')
    && str_contains($openapi, '/api/v1/pm/sprints/{id}/complete:')
    && str_contains($openapi, '/api/v1/pm/sprints/{id}/burndown:')
    && str_contains($openapi, '/api/v1/pm/projects/{projectId}/backlog:')
    && str_contains($openapi, '/api/v1/pm/projects/{projectId}/milestones:')
    && str_contains($openapi, '/api/v1/pm/projects/{projectId}/roadmap:')
);

// 13. Zero inline styles in backlog.php & roadmap.php (100% CSP conformance)
$backlogView = (string)file_get_contents($baseDir . '/resources/views/pm/backlog.php');
$roadmapView = (string)file_get_contents($baseDir . '/resources/views/pm/roadmap.php');
$assert(
    'backlog.php and roadmap.php enforce zero inline style attributes (100% CSP conformance)',
    !preg_match('/\sstyle\s*=/i', $backlogView)
    && !preg_match('/\sstyle\s*=/i', $roadmapView)
    && str_contains($backlogView, 'pm-burndown-svg')
    && str_contains($roadmapView, 'pm-gantt-svg')
);

// Cleanup
foreach (glob($tmpDir . '/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($tmpDir);

echo "\n  \033[1;37mSprint 4 PM Tests:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
