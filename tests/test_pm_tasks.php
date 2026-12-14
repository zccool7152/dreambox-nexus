<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Dreambox Nexus PM (Sprint 2): Work Items, Hierarchy, Dependencies (DFS), Idempotency & Bulk Update Tests
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Pm\DependencyGraphService;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskController;
use Nexus\Pm\TaskRepository;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\View\View;

$passed = 0;
$failed = 0;
$assert = static function (string $label, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  \033[0;32m✔\033[0m {$label}\n";
    } else {
        $failed++;
        echo "  \033[0;31m✘\033[0m {$label}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
};

echo "\n\033[1;36m[Nexus PM — Sprint 2 Automated Verification]\033[0m\n";

$db = new Database(['driver' => 'sqlite', 'database' => ':memory:']);
$tmpDir = sys_get_temp_dir() . '/nexus_pm_s2_' . bin2hex(random_bytes(6));
$tmpAudit = sys_get_temp_dir() . '/nexus_pm_s2_audit_' . bin2hex(random_bytes(6)) . '.json';

$projectRepo = new ProjectRepository($db, $tmpDir);
$taskRepo = new TaskRepository($db, $tmpDir);
$depGraph = new DependencyGraphService($taskRepo);
$roleMgr = new RoleManager(null);
$audit = new AuditLogger(null, $tmpAudit);

$fakeAuth = new class(new Session($db), new Hasher(), $db) extends Auth {
    public ?array $stubUser = null;
    public function user(Request $request): ?array
    {
        return $this->stubUser;
    }
};

$controller = new TaskController(
    $projectRepo,
    $taskRepo,
    $fakeAuth,
    $roleMgr,
    $db,
    new View($baseDir . '/resources/views'),
    new Csrf('test_secret_key_at_least_16_bytes'),
    new Session($db),
    $audit
);

$proj = $projectRepo->create(['project_key' => 'NEXUS', 'name' => 'Nexus PM Sprint 2', 'visibility' => 'private'], 'usr_dev_1');
$projectRepo->upsertMember($proj['id'], 'usr_viewer_1', 'viewer', 'human', 'usr_dev_1');
$projectRepo->upsertMember($proj['id'], 'agt_worker_1', 'agent', 'agent', 'usr_dev_1');

// 1. Authenticated Bearer Developer creates Epic -> Story -> Task with sequential keys
$fakeAuth->stubUser = ['id' => 'usr_dev_1', 'roles' => ['Developer'], 'guard' => 'bearer'];

$r1 = $controller->store(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/tasks', [
    'idempotency-key' => 'idem-epic-001',
], [], [
    'title' => 'AI Agent Platform Epic',
    'item_type' => 'epic',
    'priority' => 'high',
    'labels' => ['platform', 'ai-ready'],
]), $proj['id']);
$b1 = json_decode($r1->getBody(), true);
$epicId = (string)($b1['data']['task']['id'] ?? '');
$assert('POST creates Epic with key NEXUS-1, 201 status & ETag "v1"', $r1->getStatusCode() === 201 && ($b1['data']['task']['task_key'] ?? '') === 'NEXUS-1' && ($r1->getHeaders()['ETag'] ?? '') === '"v1"');

// 2. Idempotency-Key replay returns exact cached response without creating duplicate
$r1Replay = $controller->store(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/tasks', [
    'idempotency-key' => 'idem-epic-001',
], [], [
    'title' => 'AI Agent Platform Epic',
    'item_type' => 'epic',
    'priority' => 'high',
    'labels' => ['platform', 'ai-ready'],
]), $proj['id']);
$b1Replay = json_decode($r1Replay->getBody(), true);
$assert(
    'Idempotency-Key exact replay returns cached 201 with X-Idempotency-Replayed header and same task ID',
    $r1Replay->getStatusCode() === 201
    && ($r1Replay->getHeaders()['X-Idempotency-Replayed'] ?? '') === 'true'
    && ($b1Replay['data']['task']['id'] ?? '') === $epicId
);

// 3. Reusing Idempotency-Key with different payload returns 422
$r1Mismatch = $controller->store(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/tasks', [
    'idempotency-key' => 'idem-epic-001',
], [], [
    'title' => 'Different Payload Title',
    'item_type' => 'task',
]), $proj['id']);
$assert('Reusing Idempotency-Key with mismatched payload returns 422', $r1Mismatch->getStatusCode() === 422);

// 4. Create child tasks B (NEXUS-2) and C (NEXUS-3)
$r2 = $controller->store(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/tasks', [], [], [
    'title' => 'Design Schema Migration',
    'item_type' => 'task',
    'parent_id' => $epicId,
    'priority' => 'critical',
    'story_points' => 5,
    'labels' => ['database'],
]), $proj['id']);
$taskB = json_decode($r2->getBody(), true)['data']['task'];

$r3 = $controller->store(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/tasks', [], [], [
    'title' => 'Implement Task API',
    'item_type' => 'task',
    'parent_id' => $epicId,
    'priority' => 'high',
    'story_points' => 8,
    'labels' => ['backend', 'ai-ready'],
]), $proj['id']);
$taskC = json_decode($r3->getBody(), true)['data']['task'];

$assert('Sequential keys increment cleanly (NEXUS-2, NEXUS-3) with parent hierarchy', $taskB['task_key'] === 'NEXUS-2' && $taskC['task_key'] === 'NEXUS-3' && $taskB['parent_id'] === $epicId);

// 5. GET task shows subtasks
$showEpic = json_decode($controller->show(new Request('GET', '/api/v1/pm/tasks/' . $epicId), $epicId)->getBody(), true);
$assert('GET /api/v1/pm/tasks/{id} returns child subtasks', count($showEpic['data']['subtasks'] ?? []) === 2);

// 6. Filtering & Pagination
$filteredRes = $controller->index(new Request('GET', '/api/v1/pm/projects/' . $proj['id'] . '/tasks', [], [
    'label' => 'ai-ready',
    'limit' => '1',
    'offset' => '0',
]), $proj['id']);
$filteredBody = json_decode($filteredRes->getBody(), true);
$assert('Label filter + limit/offset pagination returns accurate slice & total', $filteredBody['data']['total'] === 2 && count($filteredBody['data']['tasks']) === 1);

// 7. Optimistic Concurrency (If-Match)
$staleRes = $controller->update(new Request('PATCH', '/api/v1/pm/tasks/' . $taskB['id'], ['if-match' => '"v99"'], [], [
    'status_slug' => 'in_progress',
]), $taskB['id']);
$assert('PATCH with stale If-Match returns 409 Conflict', $staleRes->getStatusCode() === 409);

$okPatch = $controller->update(new Request('PATCH', '/api/v1/pm/tasks/' . $taskB['id'], ['if-match' => '"v1"'], [], [
    'status_slug' => 'in_progress',
]), $taskB['id']);
$assert('PATCH with valid If-Match transitions status and bumps ETag to "v2"', $okPatch->getStatusCode() === 200 && ($okPatch->getHeaders()['ETag'] ?? '') === '"v2"');

// 8. DFS Dependency Cycle Detection (A -> B, B -> C, reject C -> A and self-loop A -> A)
$d1 = $controller->addDependency(new Request('POST', '/api/v1/pm/tasks/' . $epicId . '/dependencies', [], [], [
    'direction' => 'blocks',
    'target_task_id' => $taskB['id'],
]), $epicId);
$d2 = $controller->addDependency(new Request('POST', '/api/v1/pm/tasks/' . $taskB['id'] . '/dependencies', [], [], [
    'direction' => 'blocks',
    'target_task_id' => $taskC['id'],
]), $taskB['id']);
$assert('Valid DAG edges (NEXUS-1 -> NEXUS-2 -> NEXUS-3) succeed (201)', $d1->getStatusCode() === 201 && $d2->getStatusCode() === 201);

$dCycle = $controller->addDependency(new Request('POST', '/api/v1/pm/tasks/' . $taskC['id'] . '/dependencies', [], [], [
    'direction' => 'blocks',
    'target_task_id' => $epicId,
]), $taskC['id']);
$assert('Transitive circular dependency (NEXUS-3 -> NEXUS-1) rejected with 422', $dCycle->getStatusCode() === 422);

$dSelf = $controller->addDependency(new Request('POST', '/api/v1/pm/tasks/' . $epicId . '/dependencies', [], [], [
    'direction' => 'blocks',
    'target_task_id' => $epicId,
]), $epicId);
$assert('Self-loop dependency rejected with 422', $dSelf->getStatusCode() === 422);

$dDup = $controller->addDependency(new Request('POST', '/api/v1/pm/tasks/' . $epicId . '/dependencies', [], [], [
    'direction' => 'blocks',
    'target_task_id' => $taskB['id'],
]), $epicId);
$assert('Duplicate dependency edge rejected with 409', $dDup->getStatusCode() === 409);

// Blocking status check
$listAll = $taskRepo->listByProject($proj['id'])['tasks'];
$blockMap = $depGraph->computeProjectBlockMap($proj['id'], $listAll);
$assert('DependencyGraphService flags NEXUS-3 as blocked by open NEXUS-2', $blockMap[$taskC['id']]['is_blocked'] === true && in_array('NEXUS-2', $blockMap[$taskC['id']]['open_blockers'], true));

// 9. Bulk Update
$bulkRes = $controller->bulkUpdate(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/tasks/bulk', [], [], [
    'task_ids' => [$taskB['id'], $taskC['id']],
    'changes' => ['status_slug' => 'done', 'priority' => 'low'],
]), $proj['id']);
$bulkBody = json_decode($bulkRes->getBody(), true);
$assert('Bulk update transitions multiple tasks and returns counts', $bulkRes->getStatusCode() === 200 && ($bulkBody['data']['updated_count'] ?? 0) === 2);

// After NEXUS-2 is done, NEXUS-3 is no longer blocked
$listAfterBulk = $taskRepo->listByProject($proj['id'])['tasks'];
$blockMapAfter = $depGraph->computeProjectBlockMap($proj['id'], $listAfterBulk);
$assert('NEXUS-3 becomes unblocked once blocker NEXUS-2 reaches done', $blockMapAfter[$taskC['id']]['is_blocked'] === false);

// 10. RBAC / IDOR Enforcement
$fakeAuth->stubUser = ['id' => 'usr_outsider_9', 'roles' => ['Member'], 'guard' => 'bearer'];
$outsiderRes = $controller->index(new Request('GET', '/api/v1/pm/projects/' . $proj['id'] . '/tasks'), $proj['id']);
$assert('Outsider Member blocked from listing private project tasks (403)', $outsiderRes->getStatusCode() === 403);

$fakeAuth->stubUser = ['id' => 'usr_viewer_1', 'roles' => ['Member'], 'guard' => 'bearer'];
$viewerList = $controller->index(new Request('GET', '/api/v1/pm/projects/' . $proj['id'] . '/tasks'), $proj['id']);
$viewerCreate = $controller->store(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/tasks', [], [], ['title' => 'Denied']), $proj['id']);
$assert('Project viewer can read tasks (200) but cannot create/mutate (403)', $viewerList->getStatusCode() === 200 && $viewerCreate->getStatusCode() === 403);

// 11. Soft Delete
$fakeAuth->stubUser = ['id' => 'usr_dev_1', 'roles' => ['Developer'], 'guard' => 'bearer'];
$delRes = $controller->destroy(new Request('DELETE', '/api/v1/pm/tasks/' . $taskC['id']), $taskC['id']);
$afterDel = $controller->show(new Request('GET', '/api/v1/pm/tasks/' . $taskC['id']), $taskC['id']);
$assert('DELETE soft-deletes task and subsequent GET returns 404', $delRes->getStatusCode() === 200 && $afterDel->getStatusCode() === 404);

// 12. Audit Chain, OpenAPI Contract & Zero-Inline-Style View Conformance
$chain = $audit->verifyChain();
$assert('AuditLogger cryptographic hash chain remains intact after task mutations', !empty($chain['intact']) && (int)($chain['total_verified'] ?? 0) >= 6);

$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert('OpenAPI 3.0.3 defines Sprint 2 task, bulk & dependency endpoints', str_contains($openapi, '/api/v1/pm/projects/{projectId}/tasks:') && str_contains($openapi, '/api/v1/pm/tasks/{id}/dependencies:') && str_contains($openapi, 'PmTask:'));

$boardView = (string)file_get_contents($baseDir . '/resources/views/pm/board.php');
$assert('board.php view enforces zero inline style attributes (100% CSP conformance)', !preg_match('/\sstyle\s*=/i', $boardView));

// 13. F-32 Regression: Reject client-supplied git_branch_info, invalid git_branch ref, and cross-project sprint_id
$fakeAuth->stubUser = ['id' => 'usr_dev_1', 'roles' => ['Developer'], 'guard' => 'bearer'];
$otherProj = $projectRepo->create(['project_key' => 'OTH2', 'name' => 'Other Project', 'visibility' => 'private'], 'usr_dev_1');
$sprintRepo = new \Nexus\Pm\SprintRepository($db, $tmpDir);
$otherSprint = $sprintRepo->createSprint($otherProj['id'], ['name' => 'Foreign Sprint', 'start_date' => '2026-12-01', 'end_date' => '2026-12-15'], 'usr_dev_1');

$badBranchInfo = $controller->store(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/tasks', [], [], [
    'title' => 'Spoofed Branch Info',
    'git_branch_info' => ['sha' => 'deadbeef'],
]), $proj['id']);
$badBranchRef = $controller->store(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/tasks', [], [], [
    'title' => 'Bad Branch Ref',
    'git_branch' => '--upload-pack=evil',
]), $proj['id']);
$crossSprint = $controller->store(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/tasks', [], [], [
    'title' => 'Cross Project Sprint',
    'sprint_id' => $otherSprint['id'],
]), $proj['id']);
$assert(
    'F-32: TaskController rejects client git_branch_info (422), invalid git_branch ref (422), and cross-project sprint_id (422)',
    $badBranchInfo->getStatusCode() === 422
    && $badBranchRef->getStatusCode() === 422
    && $crossSprint->getStatusCode() === 422
);

@unlink($tmpAudit);
@unlink($tmpAudit . '.lock');
@unlink($tmpDir . '/projects_store.json');
@unlink($tmpDir . '/tasks_store.json');
@rmdir($tmpDir);

echo "\n  Sprint 2 PM Tests: \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n";
exit($failed > 0 ? 1 : 0);
