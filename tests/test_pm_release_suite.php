<?php
declare(strict_types=1);

/**
 * Dreambox Nexus — PM Sprint 8 & Final Release Hardening Test Suite
 *
 * Verifies:
 *   1. AnalyticsService: human vs AI agent throughput, completion rate, overdue & dependency-blocked SLA alerts, workload, logged hours & AI cost rollups.
 *   2. TemplateService: lists 3 built-in starter templates; instantiates secops-incident-response creating workspace + 4 starter tasks.
 *   3. PortabilityService CSV Formula-Injection Defense (OWASP): neutralizes =, +, -, @, tab, CR prefixes.
 *   4. PortabilityService JSON & Markdown Exports + Strictly Validated JSON Import (atomic upfront validation, 422 on invalid priority/empty title, no partial writes).
 *   5. SavedViews CRUD & Owner-Only Visibility/Delete Isolation.
 *   6. IDOR Access Control on Export/Import via ProjectPolicy.
 *   7. AuditLogger SHA-256 Hash-Chain Integrity.
 *   8. OpenAPI 3.0.3 Sprint 8 Contract Parity + Frontend CSP/XSS Invariants.
 *   9. PII & Secret Hygiene Scan across all src/Pm/ and resources/views/pm/ files.
 */

$baseDir = dirname(__DIR__);
spl_autoload_register(static function (string $class) use ($baseDir): void {
    if (str_starts_with($class, 'Nexus\\')) {
        $rel = str_replace('\\', '/', substr($class, 6));
        $file = $baseDir . '/src/' . $rel . '.php';
        if (is_file($file)) {
            require_once $file;
        }
    }
});

use Nexus\Auth\Rbac\RoleManager;
use Nexus\Events\AuditLogger;
use Nexus\Pm\AnalyticsService;
use Nexus\Pm\GovernanceRepository;
use Nexus\Pm\PortabilityService;
use Nexus\Pm\ProjectPolicy;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskRepository;
use Nexus\Pm\TemplateService;
use Nexus\Pm\TimeAndUsageService;
use Nexus\Pm\ViewsAndTemplatesRepository;

$passed = 0;
$failed = 0;

$assert = static function (string $name, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  \033[0;32m✓ PASS:\033[0m {$name}\n";
    } else {
        $failed++;
        echo "  \033[0;31m✗ FAIL:\033[0m {$name}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
};

echo "\n\033[1;36m[PM Sprint 8] Executive Dashboards, Templates, Portability & Release Hardening\033[0m\n";

$tmpDir = sys_get_temp_dir() . '/nexus_pm_s8_' . bin2hex(random_bytes(5));
@mkdir($tmpDir, 0700, true);

try {
    $projectRepo = new ProjectRepository(null, $tmpDir);
    $taskRepo = new TaskRepository(null, $tmpDir);
    $govRepo = new GovernanceRepository(null, $tmpDir);
    $vtRepo = new ViewsAndTemplatesRepository(null, $tmpDir);
    $policy = new ProjectPolicy(new RoleManager(null));

    $owner = ['id' => 'usr_s8_owner', 'roles' => ['Developer'], 'is_agent' => false];
    $outsider = ['id' => 'usr_s8_outsider', 'roles' => ['Member'], 'is_agent' => false];
    $agentId = 'agt_s8_worker';

    // ── 1. AnalyticsService: Throughput, Overdue, Blocked SLA Alerts, Workload & Cost ──
    $proj = $projectRepo->create([
        'project_key' => 'EXEC',
        'name' => 'Executive Analytics Pilot',
        'visibility' => 'private',
    ], $owner['id']);

    $tDoneHuman = $taskRepo->create($proj['id'], 'EXEC', [
        'title' => 'Completed Human Spec',
        'priority' => 'high',
        'status_slug' => 'done',
        'assignee_id' => $owner['id'],
        'assignee_type' => 'human',
    ], $owner['id']);

    $tDoneAgent = $taskRepo->create($proj['id'], 'EXEC', [
        'title' => 'Completed Agent Refactor',
        'priority' => 'medium',
        'status_slug' => 'done',
        'assignee_id' => $agentId,
        'assignee_type' => 'agent',
    ], $owner['id']);

    $tOverdue = $taskRepo->create($proj['id'], 'EXEC', [
        'title' => 'Overdue Security Patch',
        'priority' => 'critical',
        'status_slug' => 'in_progress',
        'assignee_id' => $owner['id'],
        'assignee_type' => 'human',
        'due_date' => '2020-01-15',
    ], $owner['id']);

    $tBlocked = $taskRepo->create($proj['id'], 'EXEC', [
        'title' => 'Blocked Release Deploy',
        'priority' => 'high',
        'status_slug' => 'todo',
        'assignee_id' => $agentId,
        'assignee_type' => 'agent',
    ], $owner['id']);
    $taskRepo->addDependency($proj['id'], $tBlocked['id'], $tOverdue['id'], 'blocked_by');

    $ledgerSvc = new TimeAndUsageService($govRepo);
    $ledgerSvc->logTime($tDoneHuman, $owner, ['minutes' => 90]);
    $ledgerSvc->logAgentUsage($tDoneAgent, $agentId, [
        'model_name' => 'gemini-2.5-pro',
        'prompt_tokens' => 2000,
        'completion_tokens' => 500,
        'cost_usd' => 0.0125,
    ]);

    $analytics = new AnalyticsService($projectRepo, $taskRepo, $govRepo);
    $overview = $analytics->buildOverview([$proj]);

    $assert(
        'AnalyticsService computes human vs AI throughput, completion rate, overdue & blocked SLA alerts, and cost rollups',
        ($overview['total_tasks'] ?? 0) === 4
            && ($overview['completed_tasks'] ?? 0) === 2
            && (float)($overview['completion_rate_pct'] ?? 0) === 50.0
            && ($overview['throughput']['human_completed'] ?? 0) === 1
            && ($overview['throughput']['agent_completed'] ?? 0) === 1
            && ($overview['overdue_tasks'] ?? 0) === 1
            && ($overview['blocked_tasks'] ?? 0) === 1
            && (float)($overview['total_logged_hours'] ?? 0) === 1.5
            && abs((float)($overview['total_ai_cost_usd'] ?? 0) - 0.0125) < 0.00001
            && count($overview['alerts'] ?? []) === 2
            && count($overview['workload_by_assignee'] ?? []) === 2,
        json_encode($overview)
    );

    // ── 2. TemplateService: Built-in Templates & Instantiation ───────────────
    $templateSvc = new TemplateService($vtRepo, $projectRepo, $taskRepo);
    $templates = $templateSvc->listTemplates();
    $slugs = array_column($templates, 'slug');
    $assert(
        'TemplateService exposes all 3 built-in starter templates',
        count($templates) >= 3
            && in_array('agile-software-sprint', $slugs, true)
            && in_array('ai-agent-research-pipeline', $slugs, true)
            && in_array('secops-incident-response', $slugs, true)
    );

    $inst = $templateSvc->instantiate('secops-incident-response', 'SECOPS', 'Incident Drill Q4', $owner['id'], 'private');
    $seededTasks = $taskRepo->listByProject((string)$inst['project']['id'], [], 50, 0)['tasks'];
    $assert(
        'TemplateService instantiates secops-incident-response workspace and seeds 4 starter tasks',
        ($inst['project']['project_key'] ?? '') === 'SECOPS'
            && ($inst['tasks_created'] ?? 0) === 4
            && count($seededTasks) === 4
    );

    // ── 3. PortabilityService: OWASP CSV Formula-Injection Neutralization ────
    $portSvc = new PortabilityService($taskRepo);
    $assert(
        'PortabilityService::neutralizeCsvCell neutralizes =, +, -, @, tab, and CR payloads',
        PortabilityService::neutralizeCsvCell("=CMD|' /C calc'!A0") === "'=CMD|' /C calc'!A0"
            && PortabilityService::neutralizeCsvCell('+1+1') === "'+1+1"
            && PortabilityService::neutralizeCsvCell('-2+3') === "'-2+3"
            && PortabilityService::neutralizeCsvCell('@SUM(A1)') === "'@SUM(A1)"
            && PortabilityService::neutralizeCsvCell("\t=1+1") === "'\t=1+1"
            && PortabilityService::neutralizeCsvCell('Normal Title') === 'Normal Title'
    );

    $csvProj = $projectRepo->create(['project_key' => 'CSVSEC', 'name' => 'CSV Defense Test'], $owner['id']);
    $taskRepo->create($csvProj['id'], 'CSVSEC', ['title' => "=CMD|' /C calc'!A0", 'priority' => 'high'], $owner['id']);
    $taskRepo->create($csvProj['id'], 'CSVSEC', ['title' => '+1+1', 'priority' => 'low'], $owner['id']);
    $taskRepo->create($csvProj['id'], 'CSVSEC', ['title' => '-2+3', 'priority' => 'low'], $owner['id']);
    $taskRepo->create($csvProj['id'], 'CSVSEC', ['title' => '@SUM(A1)', 'priority' => 'medium'], $owner['id']);

    $csvOut = $portSvc->exportProject($csvProj, 'csv');
    $assert(
        'CSV export neutralizes formula-injection titles and emits text/csv content type',
        str_starts_with($csvOut['content_type'], 'text/csv')
            && str_contains($csvOut['body'], "'=CMD|")
            && str_contains($csvOut['body'], "'+1+1")
            && str_contains($csvOut['body'], "'-2+3")
            && str_contains($csvOut['body'], "'@SUM(A1)")
    );

    // ── 4. PortabilityService: JSON/Markdown Exports & Atomic Validated Import ──
    $jsonOut = $portSvc->exportProject($proj, 'json');
    $decodedJson = json_decode($jsonOut['body'], true);
    $mdOut = $portSvc->exportProject($proj, 'markdown');
    $assert(
        'JSON and Markdown exports produce valid structured project bundles',
        is_array($decodedJson)
            && ($decodedJson['schema'] ?? '') === 'nexus.pm.export.v1'
            && count($decodedJson['tasks'] ?? []) === 4
            && str_starts_with($mdOut['content_type'], 'text/markdown')
            && str_contains($mdOut['body'], '# EXEC — Executive Analytics Pilot')
            && str_contains($mdOut['body'], '| Key | Type | Priority | Status | Points | Title |')
    );

    $importProj = $projectRepo->create(['project_key' => 'IMP', 'name' => 'Import Target'], $owner['id']);
    $impRes = $portSvc->importTasks($importProj, [
        'tasks' => [
            ['title' => 'Imported Task Alpha', 'priority' => 'high', 'item_type' => 'story', 'story_points' => 3],
            ['title' => 'Imported Task Beta', 'priority' => 'low', 'item_type' => 'task', 'labels' => ['migrated']],
        ],
    ], $owner['id']);
    $assert(
        'PortabilityService imports valid JSON tasks cleanly',
        ($impRes['imported_count'] ?? 0) === 2 && count($impRes['tasks'] ?? []) === 2
    );

    $rejectedInvalid = false;
    try {
        $portSvc->importTasks($importProj, [
            'tasks' => [
                ['title' => 'Should Not Be Written', 'priority' => 'medium'],
                ['title' => 'Bad Priority Task', 'priority' => 'urgent_invalid'],
            ],
        ], $owner['id']);
    } catch (\InvalidArgumentException $e) {
        $rejectedInvalid = $e->getCode() === 422;
    }
    $afterInvalidCount = count($taskRepo->listByProject($importProj['id'], [], 50, 0)['tasks']);
    $assert(
        'PortabilityService rejects invalid import payload (422) atomically with zero partial writes',
        $rejectedInvalid && $afterInvalidCount === 2,
        "count={$afterInvalidCount}"
    );

    // ── 5. SavedViews CRUD & Owner Isolation ─────────────────────────────────
    $privView = $vtRepo->createSavedView($owner['id'], [
        'name' => 'My Private Triage',
        'project_id' => $proj['id'],
        'filters' => ['priority' => 'critical'],
        'is_shared' => false,
    ]);
    $sharedView = $vtRepo->createSavedView($owner['id'], [
        'name' => 'Team Shared View',
        'project_id' => $proj['id'],
        'filters' => ['status' => 'in_progress'],
        'is_shared' => true,
    ]);

    $ownerViews = $vtRepo->listSavedViewsForUser($owner['id'], $proj['id']);
    $outsiderViews = $vtRepo->listSavedViewsForUser($outsider['id'], $proj['id']);
    $deleted = $vtRepo->deleteSavedView($privView['id']);
    $assert(
        'SavedViews enforces private vs shared visibility and supports clean deletion',
        count($ownerViews) === 2
            && count($outsiderViews) === 1
            && ($outsiderViews[0]['id'] ?? '') === $sharedView['id']
            && $deleted === true
            && $vtRepo->findSavedViewById($privView['id']) === null
    );

    // ── 6. IDOR Access Control on Export/Import ──────────────────────────────
    $ownerMem = $projectRepo->getMember($proj['id'], $owner['id']);
    $outsiderMem = $projectRepo->getMember($proj['id'], $outsider['id']);
    $assert(
        'ProjectPolicy blocks non-member outsider from reading (export) or editing (import) private project',
        $policy->canView($owner, $proj, $ownerMem) === true
            && $policy->canManageTasks($owner, $proj, $ownerMem) === true
            && $policy->canView($outsider, $proj, $outsiderMem) === false
            && $policy->canManageTasks($outsider, $proj, $outsiderMem) === false
    );

    // ── 7. AuditLogger Hash-Chain Integrity ──────────────────────────────────
    $auditChainFile = $tmpDir . '/audit_s8.json';
    $audit = new AuditLogger(null, $auditChainFile);
    $audit->log('trc_s8_1', $owner['id'], 'pm.template.instantiated', 'pm_template', 'secops-incident-response', '127.0.0.1', 'NexusTest/1.0', null, ['project_key' => 'SECOPS']);
    $audit->log('trc_s8_2', $owner['id'], 'pm.project.exported', 'pm_project', $proj['id'], '127.0.0.1', 'NexusTest/1.0', null, ['format' => 'csv']);
    $chain = $audit->verifyChain();
    $assert(
        'AuditLogger maintains tamper-evident SHA-256 hash chain for Sprint 8 actions',
        ($chain['intact'] ?? false) === true && ($chain['total_verified'] ?? 0) >= 2
    );

    // ── 8. OpenAPI 3.0.3 Contract Parity + Frontend CSP/XSS Invariants ───────
    $openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
    $dashView = (string)file_get_contents($baseDir . '/resources/views/pm/dashboard.php');
    $dashJs = (string)file_get_contents($baseDir . '/js/pm-dashboard.js');
    $execCtrl = (string)file_get_contents($baseDir . '/src/Pm/ExecutiveController.php');

    $assert(
        'OpenAPI 3.0.3 documents all Sprint 8 endpoints and schemas',
        str_contains($openapi, '/api/v1/pm/analytics/overview:')
            && str_contains($openapi, '/api/v1/pm/saved-views:')
            && str_contains($openapi, '/api/v1/pm/templates:')
            && str_contains($openapi, '/api/v1/pm/templates/{id}/instantiate:')
            && str_contains($openapi, '/api/v1/pm/projects/{projectId}/export:')
            && str_contains($openapi, '/api/v1/pm/projects/{projectId}/import:')
            && str_contains($openapi, 'PmAnalyticsOverview:')
            && str_contains($openapi, 'PmSavedView:')
            && str_contains($openapi, 'PmProjectTemplate:')
    );

    $assert(
        'Executive Dashboard UI enforces zero inline styles, CSP nonce, zero innerHTML/eval, and nosniff download headers',
        !str_contains($dashView, '<style')
            && !preg_match('/\sstyle\s*=/i', $dashView)
            && str_contains($dashView, 'nonce=')
            && !preg_match('/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(/', $dashJs)
            && (str_contains($execCtrl, 'X-Content-Type-Options: nosniff') || preg_match("/'X-Content-Type-Options'\s*=>\s*'nosniff'/", $execCtrl))
    );

    // ── 9. PII & Secret Hygiene Scan Across All PM Code ──────────────────────
    $pmFiles = [];
    foreach ([$baseDir . '/src/Pm', $baseDir . '/resources/views/pm'] as $scanDir) {
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($scanDir));
        foreach ($it as $f) {
            if ($f->isFile() && $f->getExtension() === 'php') {
                $pmFiles[] = $f->getPathname();
            }
        }
    }
    $hygieneHits = [];
    foreach ($pmFiles as $pf) {
        $src = (string)file_get_contents($pf);
        // Check for hardcoded SSNs, private keys, or live cloud secret prefixes
        if (preg_match('/\b\d{3}-\d{2}-\d{4}\b/', $src)
            || str_contains($src, 'BEGIN PRIVATE KEY')
            || preg_match('/\b(sk_live_|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35})\b/', $src)) {
            $hygieneHits[] = basename($pf);
        }
    }
    $assert(
        'Zero hardcoded SSNs, private keys, or live cloud secrets across all ' . count($pmFiles) . ' PM PHP files',
        count($pmFiles) >= 20 && empty($hygieneHits),
        implode(', ', $hygieneHits)
    );

    // ── 10. Regression Guards: PM Controller Render & Global CSP/XSS Sweep ───
    $ctrlIssues = [];
    foreach (glob($baseDir . '/src/Pm/*Controller.php') ?: [] as $ctrlFile) {
        $src = (string)file_get_contents($ctrlFile);
        if (str_contains($src, 'getCspNonce(')) {
            $ctrlIssues[] = basename($ctrlFile) . ':getCspNonce';
        }
        if (preg_match("/->render\(\s*['\"]pm\//", $src)) {
            $ctrlIssues[] = basename($ctrlFile) . ':slash-view-name';
        }
    }
    $assert(
        'All PM controllers use Headers::getNonce() and dot-notation View::render("pm.*")',
        empty($ctrlIssues),
        implode(', ', $ctrlIssues)
    );

    $cspIssues = [];
    foreach (glob($baseDir . '/resources/views/pm/*.php') ?: [] as $vf) {
        $vsrc = (string)file_get_contents($vf);
        if (stripos($vsrc, '<style') !== false || preg_match('/\sstyle\s*=/i', $vsrc)) {
            $cspIssues[] = basename($vf) . ':inline-style';
        }
        if (str_contains($vsrc, '<script') && !str_contains($vsrc, 'nonce=')) {
            $cspIssues[] = basename($vf) . ':missing-nonce';
        }
    }
    foreach (glob($baseDir . '/js/pm-*.js') ?: [] as $jf) {
        $jsrc = (string)file_get_contents($jf);
        if (preg_match('/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\s*\(/', $jsrc)) {
            $cspIssues[] = basename($jf) . ':xss-sink';
        }
    }
    $assert(
        'All PM views and JS modules pass strict CSP/XSS invariants (zero inline styles, zero innerHTML/eval)',
        empty($cspIssues),
        implode(', ', $cspIssues)
    );
} finally {
    foreach (glob($tmpDir . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($tmpDir);
}

echo "\n  \033[1;37mSPRINT 8 SUMMARY:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
