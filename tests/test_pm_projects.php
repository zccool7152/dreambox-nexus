<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Dreambox Nexus PM (Sprint 1): Project Workspaces, RBAC/IDOR, Optimistic Concurrency & Audit Tests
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
use Nexus\Pm\ProjectController;
use Nexus\Pm\ProjectPolicy;
use Nexus\Pm\ProjectRepository;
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

echo "\n\033[1;36m[Nexus PM — Sprint 1 Automated Verification]\033[0m\n";

// 1. Isolated SQLite in-memory DB + temp audit ledger
$db = new Database(['driver' => 'sqlite', 'database' => ':memory:']);
$tmpAuditFile = sys_get_temp_dir() . '/nexus_pm_audit_' . bin2hex(random_bytes(6)) . '.json';
$tmpStoreDir = sys_get_temp_dir() . '/nexus_pm_store_' . bin2hex(random_bytes(6));
$audit = new AuditLogger(null, $tmpAuditFile);
$repo = new ProjectRepository($db, $tmpStoreDir);
$roleMgr = new RoleManager(null);
$policy = new ProjectPolicy($roleMgr);

// 2. Repository CRUD + Default Workflow Statuses + Owner Assignment
$proj = $repo->create([
    'project_key' => 'nexus',
    'name' => 'Dreambox Nexus PM',
    'description' => 'AI-Agent-Native Project Management Workspace',
    'visibility' => 'private',
    'agent_policy' => [
        'allow_agent_claims' => true,
        'require_human_approval' => true,
        'default_lease_seconds' => 1200,
    ],
], 'usr_dev_1');

$assert('Project created with normalized uppercase key and v1', $proj['project_key'] === 'NEXUS' && $proj['version'] === 1);
$assert('Agent policy persisted accurately', $proj['agent_policy']['require_human_approval'] === true && $proj['agent_policy']['default_lease_seconds'] === 1200);

$statuses = $repo->getWorkflowStatuses($proj['id']);
$assert('Default 6 workflow statuses auto-initialized', count($statuses) === 6 && $statuses[0]['slug'] === 'backlog' && $statuses[5]['slug'] === 'done');

$members = $repo->getMembers($proj['id']);
$assert('Creator automatically assigned as project owner', count($members) === 1 && $members[0]['user_id'] === 'usr_dev_1' && $members[0]['role'] === 'owner');

// 3. Duplicate key conflict (409)
$dupCode = 0;
try {
    $repo->create(['project_key' => 'NEXUS', 'name' => 'Duplicate'], 'usr_dev_1');
} catch (\RuntimeException $e) {
    $dupCode = $e->getCode();
}
$assert('Duplicate project_key rejected with 409 Conflict', $dupCode === 409);

// 4. Optimistic Concurrency Control (version / If-Match)
$updated = $repo->update($proj['id'], ['name' => 'Nexus PM Core', 'status' => 'paused'], 1);
$assert('Project update with matching version bumps to v2', $updated['version'] === 2 && $updated['name'] === 'Nexus PM Core' && $updated['status'] === 'paused');

$staleCode = 0;
try {
    $repo->update($proj['id'], ['name' => 'Stale Write'], 1);
} catch (\RuntimeException $e) {
    $staleCode = $e->getCode();
}
$assert('Stale optimistic version rejected with 409 Conflict', $staleCode === 409);

// 5. Member Management (Human + AI Agent) & Sole Owner Guard
$agentMember = $repo->upsertMember($proj['id'], 'agt_planner_01', 'agent', 'agent', 'usr_dev_1');
$assert('AI agent added to project roster with member_type=agent', $agentMember['member_type'] === 'agent' && $agentMember['role'] === 'agent');

$soleOwnerBlocked = false;
try {
    $repo->removeMember($proj['id'], 'usr_dev_1');
} catch (\InvalidArgumentException $e) {
    $soleOwnerBlocked = $e->getCode() === 422;
}
$assert('Sole project owner cannot be removed (422)', $soleOwnerBlocked);

$removedAgent = $repo->removeMember($proj['id'], 'agt_planner_01');
$assert('Non-owner agent member removed cleanly', $removedAgent === true && count($repo->getMembers($proj['id'])) === 1);

// 6. RBAC & IDOR Policy Isolation
$devUser = ['id' => 'usr_dev_1', 'roles' => ['Developer']];
$outsiderMember = ['id' => 'usr_member_99', 'roles' => ['Member']];
$superAdmin = ['id' => 'usr_super_0', 'roles' => ['SuperAdmin']];

$assert('Owner Developer can view and update private project', $policy->canView($devUser, $updated, $members[0]) && $policy->canUpdate($devUser, $updated, $members[0]));
$assert('Outsider Member denied access to private project (IDOR defense)', !$policy->canView($outsiderMember, $updated, null) && !$policy->canUpdate($outsiderMember, $updated, null));
$assert('SuperAdmin can view, update, and delete any project', $policy->canView($superAdmin, $updated, null) && $policy->canDelete($superAdmin, $updated, null));

$internalProj = $repo->create(['project_key' => 'OPEN', 'name' => 'Internal Workspace', 'visibility' => 'internal'], 'usr_dev_1');
$assert('Outsider Member can view internal visibility project', $policy->canView($outsiderMember, $internalProj, null));
$assert('Outsider Member cannot create project without pm.projects.create', !$policy->canCreate($outsiderMember));

// 7. Controller HTTP Envelope + BearerAuth + If-Match + Audit Logging
$fakeAuth = new class(new Session($db), new Hasher(), $db) extends Auth {
    public ?array $stubUser = null;
    public function user(Request $request): ?array
    {
        return $this->stubUser;
    }
};
$controller = new ProjectController(
    $repo,
    $fakeAuth,
    $roleMgr,
    $db,
    new View($baseDir . '/resources/views'),
    new Csrf('test_secret_key_at_least_16_bytes'),
    new Session($db),
    $audit
);

// Unauthenticated -> 401
$fakeAuth->stubUser = null;
$unauthReq = new Request('GET', '/api/v1/pm/projects');
$unauthRes = $controller->index($unauthReq);
$assert('Unauthenticated API call returns 401 envelope', $unauthRes->getStatusCode() === 401);

// Authenticated Bearer Developer -> POST 201 + Uniform Envelope + X-Trace-Id + ETag
$fakeAuth->stubUser = ['id' => 'usr_dev_1', 'roles' => ['Developer'], 'guard' => 'bearer'];
$createReq = new Request('POST', '/api/v1/pm/projects', [], [], [
    'project_key' => 'API1',
    'name' => 'Agent Orchestration',
    'visibility' => 'private',
]);
$createRes = $controller->store($createReq);
$createBody = json_decode($createRes->getBody(), true);
$assert(
    'POST /api/v1/pm/projects returns 201 with standard Nexus envelope & ETag',
    $createRes->getStatusCode() === 201
    && isset($createBody['data']['project']['id'], $createBody['meta']['trace_id'], $createBody['meta']['timestamp'], $createBody['message'])
    && ($createRes->getHeaders()['ETag'] ?? '') === '"v1"'
);

$apiProjId = (string)$createBody['data']['project']['id'];

// Stale If-Match via Controller PATCH -> 409
$stalePatchReq = new Request('PATCH', '/api/v1/pm/projects/' . $apiProjId, ['if-match' => '"v99"'], [], ['name' => 'Updated']);
$stalePatchRes = $controller->update($stalePatchReq, $apiProjId);
$assert('PATCH with stale If-Match header returns 409 Conflict', $stalePatchRes->getStatusCode() === 409);

// Valid If-Match via Controller PATCH -> 200 & ETag v2
$okPatchReq = new Request('PATCH', '/api/v1/pm/projects/' . $apiProjId, ['if-match' => '"v1"'], [], ['name' => 'Agent Orchestration v2']);
$okPatchRes = $controller->update($okPatchReq, $apiProjId);
$assert('PATCH with valid If-Match returns 200 and ETag "v2"', $okPatchRes->getStatusCode() === 200 && ($okPatchRes->getHeaders()['ETag'] ?? '') === '"v2"');

// Soft Delete via SuperAdmin -> 200, then GET -> 404
$fakeAuth->stubUser = ['id' => 'usr_super_0', 'roles' => ['SuperAdmin'], 'guard' => 'bearer'];
$delRes = $controller->destroy(new Request('DELETE', '/api/v1/pm/projects/' . $apiProjId), $apiProjId);
$afterDelRes = $controller->show(new Request('GET', '/api/v1/pm/projects/' . $apiProjId), $apiProjId);
$assert('DELETE soft-deletes project and subsequent GET returns 404', $delRes->getStatusCode() === 200 && $afterDelRes->getStatusCode() === 404);

// Audit hash chain verification
$verify = $audit->verifyChain();
$assert('AuditLogger cryptographic hash chain remains valid after PM mutations', !empty($verify['intact']) && (int)($verify['total_verified'] ?? 0) >= 3);

// OpenAPI contract verification
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'OpenAPI 3.0.3 defines PM project endpoints and schemas',
    str_contains($openapi, '/api/v1/pm/projects:')
    && str_contains($openapi, '/api/v1/pm/projects/{id}:')
    && str_contains($openapi, '/api/v1/pm/projects/{id}/members:')
    && str_contains($openapi, '/api/v1/pm/projects/{id}/statuses:')
    && str_contains($openapi, 'PmProject:')
);

// Regression: Sole project owner cannot be demoted via upsertMember (422)
$demoteCode = 0;
try {
    $repo->upsertMember($proj['id'], 'usr_dev_1', 'member', 'human', 'usr_dev_1');
} catch (\InvalidArgumentException $e) {
    $demoteCode = $e->getCode();
}
$assert('Sole project owner cannot be demoted via upsertMember (422)', $demoteCode === 422);

// Regression (F-13): Project admin cannot assign owner role or modify/remove an existing owner (403)
$repo->upsertMember($proj['id'], 'usr_proj_admin', 'admin', 'human', 'usr_dev_1');
$fakeAuth->stubUser = ['id' => 'usr_proj_admin', 'roles' => ['Developer'], 'guard' => 'bearer'];

$adminSelfPromote = $controller->upsertMember(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/members', [], [], [
    'user_id' => 'usr_proj_admin',
    'role' => 'owner',
    'member_type' => 'human',
]), $proj['id']);
$adminDemoteOwner = $controller->upsertMember(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/members', [], [], [
    'user_id' => 'usr_dev_1',
    'role' => 'member',
    'member_type' => 'human',
]), $proj['id']);
$adminRemoveOwner = $controller->removeMember(new Request('DELETE', '/api/v1/pm/projects/' . $proj['id'] . '/members/usr_dev_1'), $proj['id'], 'usr_dev_1');
$adminAddMember = $controller->upsertMember(new Request('POST', '/api/v1/pm/projects/' . $proj['id'] . '/members', [], [], [
    'user_id' => 'usr_regular_2',
    'role' => 'member',
    'member_type' => 'human',
]), $proj['id']);
$assert(
    'F-13: Project admin blocked from assigning owner (403), demoting owner (403), or removing owner (403), while still able to add member (200)',
    $adminSelfPromote->getStatusCode() === 403
    && $adminDemoteOwner->getStatusCode() === 403
    && $adminRemoveOwner->getStatusCode() === 403
    && $adminAddMember->getStatusCode() === 200
);

// Regression (F-16): Directory endpoint enforces pm.projects.view & agent pm:read scope
$fakeAuth->stubUser = ['id' => 'agt_no_read', 'roles' => ['Member'], 'guard' => 'bearer', 'is_agent' => true, 'token_scopes' => ['pm:claim']];
$dirNoScope = $controller->directory(new Request('GET', '/api/v1/pm/directory'));
$fakeAuth->stubUser = ['id' => 'usr_no_perm', 'roles' => ['Guest'], 'guard' => 'bearer'];
$dirNoPerm = $controller->directory(new Request('GET', '/api/v1/pm/directory'));
$fakeAuth->stubUser = ['id' => 'usr_dev_1', 'roles' => ['Developer'], 'guard' => 'bearer'];
$dirAllowed = $controller->directory(new Request('GET', '/api/v1/pm/directory'));
$assert(
    'F-16: GET /api/v1/pm/directory blocks agent without pm:read (403) and user without pm.projects.view (403), allows Developer (200)',
    $dirNoScope->getStatusCode() === 403
    && $dirNoPerm->getStatusCode() === 403
    && $dirAllowed->getStatusCode() === 200
);

// Regression (F-32): settings.git_repo_id cannot bypass Git repo ownership validation on store/update
$fakeAuth->stubUser = ['id' => 'usr_dev_1', 'roles' => ['Developer'], 'guard' => 'bearer'];
$massAssignStore = $controller->store(new Request('POST', '/api/v1/pm/projects', [], [], [
    'project_key' => 'GITMASS',
    'name' => 'Mass Assign Guard Project',
    'settings' => ['git_repo_id' => 'repo_foreign_secret', 'theme' => 'dark'],
]));
$massAssignProj = json_decode($massAssignStore->getBody(), true)['data']['project'] ?? [];
$assert(
    'F-32: settings.git_repo_id is stripped on project create so it cannot bypass git_repo_id ownership checks',
    $massAssignStore->getStatusCode() === 201
    && ($massAssignProj['git_repo_id'] ?? null) === null
    && !isset($massAssignProj['settings']['git_repo_id'])
);

// Regression: Create Workspace UI uses trailing slash POST /projects/, CSRF header, project.id check & CSP/XSS safety
$projectsView = (string)file_get_contents($baseDir . '/resources/views/pm/projects.php');
$projectsJs = (string)file_get_contents($baseDir . '/js/pm-projects.js');
$assert(
    'Create Workspace UI wires #pmCreateForm, POST /projects/ (no Nginx 301 POST->GET), X-CSRF-Token & CSP/XSS invariants',
    str_contains($projectsView, 'id="pmProjectsRoot"')
    && str_contains($projectsView, 'data-app-base=')
    && str_contains($projectsView, 'data-csrf=')
    && str_contains($projectsView, 'id="pmCreateForm"')
    && str_contains($projectsView, 'id="pmCreateSubmitBtn"')
    && str_contains($projectsView, 'id="pmCreateError"')
    && !str_contains($projectsView, '<style')
    && !preg_match('/\sstyle\s*=/i', $projectsView)
    && str_contains($projectsJs, "apiFetch('/projects/'")
    && str_contains($projectsJs, "'X-CSRF-Token'")
    && str_contains($projectsJs, 'res.data.project')
    && !preg_match('/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(/', $projectsJs)
);

@unlink($tmpAuditFile);
@unlink($tmpAuditFile . '.lock');
@unlink($tmpStoreDir . '/projects_store.json');
@rmdir($tmpStoreDir);

echo "\n  Sprint 1 PM Tests: \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n";
exit($failed > 0 ? 1 : 0);
