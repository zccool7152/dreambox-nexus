<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Dreambox Nexus PM: Authenticated Issue Intake, Locked Vetting Queue & Redacted Status Tracker Tests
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
use Nexus\Pm\AgentRepository;
use Nexus\Pm\ApprovalService;
use Nexus\Pm\GovernanceRepository;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskController;
use Nexus\Pm\TaskLeaseService;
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

echo "\n\033[1;36m[Nexus PM — Issue Intake & Locked Vetting Queue Verification]\033[0m\n";

$db = new Database(['driver' => 'sqlite', 'database' => ':memory:']);
$tmpDir = sys_get_temp_dir() . '/nexus_pm_vet_' . bin2hex(random_bytes(6));
$tmpAudit = sys_get_temp_dir() . '/nexus_pm_vet_audit_' . bin2hex(random_bytes(6)) . '.json';

$projectRepo = new ProjectRepository($db, $tmpDir);
$taskRepo = new TaskRepository($db, $tmpDir);
$agentRepo = new AgentRepository($db, $tmpDir);
$leaseService = new TaskLeaseService($agentRepo, $taskRepo, $db, $tmpDir);
$roleMgr = new RoleManager(null);
$audit = new AuditLogger(null, $tmpAudit);

$fakeAuth = new class(new Session($db), new Hasher(), $db) extends Auth {
    public ?array $stubUser = null;
    public function user(Request $request): ?array
    {
        return $this->stubUser;
    }
};

$csrf = new Csrf(str_repeat('v', 32));
$session = new Session($db);
$controller = new TaskController(
    $projectRepo,
    $taskRepo,
    $fakeAuth,
    $roleMgr,
    $db,
    new View($baseDir . '/resources/views'),
    $csrf,
    $session,
    $audit
);

$adminUser = ['id' => 'usr_admin_1', 'name' => 'Admin Owner', 'email' => 'admin@example.test', 'roles' => ['Admin'], 'guard' => 'bearer'];
$outsiderReporter = ['id' => 'usr_reporter_1', 'name' => 'Regular Reporter', 'email' => 'reporter@example.test', 'roles' => ['Member'], 'guard' => 'bearer'];

$project = $projectRepo->create([
    'project_key' => 'VET',
    'name' => 'Vetting Intake Project',
    'visibility' => 'private',
], $adminUser['id']);

$makeReq = static function (string $method, string $path, array $body = []): Request {
    return new Request(
        $method,
        $path,
        ['accept' => 'application/json'],
        [],
        $body
    );
};

// 1. Unauthenticated user blocked from reporting issues
$fakeAuth->stubUser = null;
$unauthRes = $controller->reportIssue($makeReq('POST', '/api/v1/pm/issues', [
    'project_id' => $project['id'],
    'title' => 'Guest attempt',
]));
$assert('Unauthenticated guest cannot submit an issue (401)', $unauthRes->getStatusCode() === 401);

// 2. Authenticated non-admin/non-member submits issue -> locked in vetting queue
$fakeAuth->stubUser = $outsiderReporter;
$reportRes = $controller->reportIssue($makeReq('POST', '/api/v1/pm/issues', [
    'project_id' => $project['id'],
    'title' => 'Login spinner freezes on Safari',
    'description' => 'Internal sensitive details that should not leak back via status tracker',
    'item_type' => 'bug',
    'priority' => 'high',
]));
$reportData = json_decode($reportRes->getBody(), true)['data']['issue'] ?? [];
$issueId = (string)($reportData['id'] ?? '');
$assert(
    'Authenticated non-admin can report an issue into locked Vetting Queue (201)',
    $reportRes->getStatusCode() === 201
        && $issueId !== ''
        && ($reportData['public_stage'] ?? '') === 'vetting'
        && ($reportData['public_status'] ?? '') === 'In Vetting'
);

// 3. Reporter tracks own status via /issues/mine with zero internal field leakage
$mineRes = $controller->myIssues($makeReq('GET', '/api/v1/pm/issues/mine'));
$mineItems = json_decode($mineRes->getBody(), true)['data']['issues'] ?? [];
$first = $mineItems[0] ?? [];
$assert(
    'GET /issues/mine returns general status ONLY without internal ticket details',
    $mineRes->getStatusCode() === 200
        && count($mineItems) === 1
        && ($first['public_status'] ?? '') === 'In Vetting'
        && !array_key_exists('description', $first)
        && !array_key_exists('assignee_id', $first)
        && !array_key_exists('story_points', $first)
        && !array_key_exists('metadata', $first)
        && !array_key_exists('labels', $first)
);

// 4. Non-admin reporter cannot inspect internal task details via GET /tasks/{id}
$showRes = $controller->show($makeReq('GET', '/api/v1/pm/tasks/' . $issueId), $issueId);
$assert('Non-admin reporter cannot view internal ticket details via GET /tasks/{id} (403)', $showRes->getStatusCode() === 403);

// 5. Moving a locked vetting ticket forward via PATCH is blocked (409) even for Admin
$fakeAuth->stubUser = $adminUser;
$storedTask = $taskRepo->findById($issueId);
$assert('Stored task sits in status_slug=vetting with metadata.vetting_status=pending', ($storedTask['status_slug'] ?? '') === 'vetting' && ($storedTask['metadata']['vetting_status'] ?? '') === 'pending');

$moveRes = $controller->update($makeReq('PATCH', '/api/v1/pm/tasks/' . $issueId, [
    'status_slug' => 'in_progress',
    'version' => (int)$storedTask['version'],
]), $issueId);
$assert('Direct PATCH moving locked vetting ticket forward is blocked (409)', $moveRes->getStatusCode() === 409);

// 6. AI Agent cannot claim or see locked vetting ticket in ready queue
$claimBlocked = false;
try {
    $leaseService->claim($project, $storedTask, 'agt_test_1', 'agent');
} catch (\RuntimeException $e) {
    $claimBlocked = $e->getCode() === 409;
}
$readyQueue = $leaseService->getReadyTasks($project['id']);
$assert('AI agent claim is blocked (409) and ready queue excludes locked vetting tickets', $claimBlocked && count($readyQueue) === 0);

// 7. Non-admin cannot vet/approve their own ticket (403)
$fakeAuth->stubUser = $outsiderReporter;
$nonAdminVet = $controller->vetTask($makeReq('POST', '/api/v1/pm/tasks/' . $issueId . '/vet', [
    'decision' => 'approve',
]), $issueId);
$assert('Non-admin cannot approve vetted tickets (403)', $nonAdminVet->getStatusCode() === 403);

// 8. Admin approves ticket -> unlocks into todo & reporter sees "Approved & Queued"
$fakeAuth->stubUser = $adminUser;
$approveRes = $controller->vetTask($makeReq('POST', '/api/v1/pm/tasks/' . $issueId . '/vet', [
    'decision' => 'approve',
    'target_status' => 'todo',
]), $issueId);
$approvedTask = json_decode($approveRes->getBody(), true)['data']['task'] ?? [];
$fakeAuth->stubUser = $outsiderReporter;
$mineAfterApprove = json_decode($controller->myIssues($makeReq('GET', '/api/v1/pm/issues/mine'))->getBody(), true)['data']['issues'] ?? [];
$assert(
    'Admin approval unlocks ticket into todo and updates reporter status to Approved & Queued',
    $approveRes->getStatusCode() === 200
        && ($approvedTask['status_slug'] ?? '') === 'todo'
        && ($mineAfterApprove[0]['public_status'] ?? '') === 'Approved & Queued'
);

// 9. Admin declines a second reported issue -> reporter sees "Declined"
$report2 = $controller->reportIssue($makeReq('POST', '/api/v1/pm/issues', [
    'project_id' => $project['id'],
    'title' => 'Duplicate request to decline',
]));
$issue2Id = (string)(json_decode($report2->getBody(), true)['data']['issue']['id'] ?? '');
$fakeAuth->stubUser = $adminUser;
$declineRes = $controller->vetTask($makeReq('POST', '/api/v1/pm/tasks/' . $issue2Id . '/vet', [
    'decision' => 'decline',
]), $issue2Id);
$fakeAuth->stubUser = $outsiderReporter;
$mineAfterDecline = json_decode($controller->myIssues($makeReq('GET', '/api/v1/pm/issues/mine'))->getBody(), true)['data']['issues'] ?? [];
$declinedMatch = array_values(array_filter($mineAfterDecline, static fn(array $r): bool => ($r['id'] ?? '') === $issue2Id));
$assert(
    'Admin decline removes ticket from vetting and updates reporter status to Declined',
    $declineRes->getStatusCode() === 200
        && ($declinedMatch[0]['public_status'] ?? '') === 'Declined'
);

// 9b. Admin submitting an issue via Issue Intake also enters the locked Vetting Queue by default (NEXUS-28)
$fakeAuth->stubUser = $adminUser;
$adminReport = $controller->reportIssue($makeReq('POST', '/api/v1/pm/issues', [
    'project_id' => $project['id'],
    'title' => 'Admin-submitted intake issue',
    'item_type' => 'bug',
    'priority' => 'medium',
]));
$adminReportData = json_decode($adminReport->getBody(), true)['data']['issue'] ?? [];
$adminIssueId = (string)($adminReportData['id'] ?? '');
$adminStored = $taskRepo->findById($adminIssueId);
$assert(
    'Admin issue intake submission lands in locked Vetting Queue by default (NEXUS-28)',
    $adminReport->getStatusCode() === 201
        && ($adminReportData['public_stage'] ?? '') === 'vetting'
        && ($adminStored['status_slug'] ?? '') === 'vetting'
        && ($adminStored['metadata']['vetting_status'] ?? '') === 'pending'
);

// 10. F-12 Security Regression Tests: Centralized Vetting Lock in TaskRepository, Bulk Update & ApprovalService
$repoBypassCode = 0;
try {
    $taskRepo->update($adminIssueId, ['status_slug' => 'todo']);
} catch (\RuntimeException $e) {
    $repoBypassCode = $e->getCode();
}
$metaBypassCode = 0;
try {
    $taskRepo->update($adminIssueId, ['metadata' => ['vetting_status' => 'approved']]);
} catch (\RuntimeException $e) {
    $metaBypassCode = $e->getCode();
}
$assert(
    'F-12: TaskRepository::update() centrally blocks unvetted status & metadata.vetting_status bypasses (409)',
    $repoBypassCode === 409 && $metaBypassCode === 409
);

$fakeAuth->stubUser = $adminUser;
$bulkRes = $controller->bulkUpdate($makeReq('POST', '/api/v1/pm/projects/' . $project['id'] . '/tasks/bulk', [
    'task_ids' => [$adminIssueId],
    'changes' => ['status_slug' => 'todo'],
]), $project['id']);
$bulkBody = json_decode($bulkRes->getBody(), true)['data'] ?? [];
$stillVettingAfterBulk = $taskRepo->findById($adminIssueId);
$assert(
    'F-12: bulkUpdate cannot move locked vetting ticket out of vetting queue',
    $bulkRes->getStatusCode() === 200
        && (int)($bulkBody['updated_count'] ?? -1) === 0
        && (int)($bulkBody['failed_count'] ?? 0) === 1
        && ($stillVettingAfterBulk['status_slug'] ?? '') === 'vetting'
);

$govRepo = new GovernanceRepository($db, $tmpDir);
$approvalService = new ApprovalService($govRepo, $taskRepo, $projectRepo);
$projectRepo->upsertMember($project['id'], 'usr_plain_member', 'member', 'human', $adminUser['id']);
$vetApproval = $approvalService->requestApproval(
    $project,
    $stillVettingAfterBulk,
    ['id' => 'agt_requester_1', 'is_agent' => true],
    'status_transition',
    'Try moving vetting ticket to todo',
    ['status_slug' => 'todo']
);
$memberApproveCode = 0;
try {
    $approvalService->approve((string)$vetApproval['id'], ['id' => 'usr_plain_member', 'roles' => ['Developer']]);
} catch (\RuntimeException $e) {
    $memberApproveCode = $e->getCode();
}
$stillVettingAfterApr = $taskRepo->findById($adminIssueId);
$assert(
    'F-12: ApprovalService::approve() blocks non-owner/non-admin member from approving vetting transition (403)',
    $memberApproveCode === 403 && ($stillVettingAfterApr['status_slug'] ?? '') === 'vetting'
);

// 11. View & JS CSP / XSS invariants
$issuesView = (string)file_get_contents($baseDir . '/resources/views/pm/issues.php');
$issuesJs = (string)file_get_contents($baseDir . '/js/pm-issues.js');
$assert(
    'issues.php and pm-issues.js enforce zero inline styles and zero innerHTML',
    !str_contains($issuesView, 'style="') && !str_contains($issuesView, '<style') && !str_contains($issuesJs, 'innerHTML')
);

@unlink($tmpAudit);
@unlink($tmpAudit . '.lock');

echo "\n  Vetting Queue PM Tests: {$passed} Passed | {$failed} Failed\n";
exit($failed > 0 ? 1 : 0);
