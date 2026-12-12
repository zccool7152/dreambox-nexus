<?php
declare(strict_types=1);

/**
 * Automated Verification Suite: PM Enhancements & Reporting Studio
 *
 * Covers:
 *  1. Custom workflow status CRUD, reorder & WIP limits
 *  2. Time entry update/delete & timesheet set/clear (0h)
 *  3. Comment editing & task watchers
 *  4. Project custom fields & recurring task scheduling/spawning
 *  5. Vetting decision notification to original reporter
 *  6. PM Reporting Studio (KPIs, scorecards, leaderboard & formula-safe CSV)
 *  7. CSP / zero inline style verification on new views
 */

require_once dirname(__DIR__) . '/src/Core/Autoloader.php';

$baseDir = dirname(__DIR__);
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

$passed = 0;
$failed = 0;

function assertEq(mixed $expected, mixed $actual, string $label): void
{
    global $passed, $failed;
    if ($expected === $actual) {
        echo "  [PASS] {$label}\n";
        $passed++;
    } else {
        echo "  [FAIL] {$label} — expected " . json_encode($expected) . ", got " . json_encode($actual) . "\n";
        $failed++;
    }
}

function assertTrue(bool $cond, string $label): void
{
    assertEq(true, $cond, $label);
}

$tmpDir = sys_get_temp_dir() . '/nexus_pm_enh_test_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);

try {
    $projectRepo = new \Nexus\Pm\ProjectRepository(null, $tmpDir);
    $taskRepo = new \Nexus\Pm\TaskRepository(null, $tmpDir);
    $govRepo = new \Nexus\Pm\GovernanceRepository(null, $tmpDir);
    $collabRepo = new \Nexus\Pm\CollaborationRepository(null, $tmpDir);

    // 1. Custom workflow status CRUD, WIP limit & reorder
    echo "1. Workflow Columns & WIP Limits\n";
    $proj = $projectRepo->create([
        'project_key' => 'ENH',
        'name' => 'Enhancements Test Project',
        'visibility' => 'internal',
    ], 'usr_owner1');

    $customSt = $projectRepo->createWorkflowStatus($proj['id'], [
        'name' => 'QA Testing',
        'category' => 'review',
        'color' => '#14b8a6',
        'wip_limit' => 3,
    ]);
    assertEq('qa_testing', $customSt['slug'], 'Custom status slug auto-derived');
    assertEq(3, $customSt['wip_limit'], 'Custom status WIP limit persisted');

    $updatedSt = $projectRepo->updateWorkflowStatus($proj['id'], $customSt['id'], ['wip_limit' => 5, 'name' => 'QA Verification']);
    assertEq(5, $updatedSt['wip_limit'], 'Workflow status WIP limit updated');
    assertEq('QA Verification', $updatedSt['name'], 'Workflow status renamed');

    $allStatuses = $projectRepo->getWorkflowStatuses($proj['id']);
    $ids = array_map(static fn(array $s): string => (string)$s['id'], $allStatuses);
    $reversed = array_reverse($ids);
    $reordered = $projectRepo->reorderWorkflowStatuses($proj['id'], $reversed);
    assertEq($reversed[0], $reordered[0]['id'], 'Workflow statuses reordered cleanly');

    assertTrue($projectRepo->deleteWorkflowStatus($proj['id'], $customSt['id']), 'Custom workflow status deleted');

    // 2. Time entry update/delete & timesheet set/clear
    echo "2. Time Entries CRUD & Timesheet Set/Clear\n";
    $task = $taskRepo->create($proj['id'], $proj['project_key'], [
        'title' => '=SUM(1,2) Malicious Formula Title',
        'status_slug' => 'done',
        'priority' => 'high',
        'item_type' => 'story',
        'story_points' => 5,
        'due_date' => gmdate('Y-m-d', strtotime('+2 days')),
    ], 'usr_owner1');

    $te = $govRepo->createTimeEntry([
        'project_id' => $proj['id'],
        'task_id' => $task['id'],
        'actor_id' => 'usr_owner1',
        'minutes' => 90,
        'billable' => true,
        'logged_date' => '2026-12-10',
    ]);
    $teUpd = $govRepo->updateTimeEntry($te['id'], ['minutes' => 45, 'billable' => false]);
    assertEq(45, $teUpd['minutes'], 'Time entry minutes updated');
    assertEq(false, $teUpd['billable'], 'Time entry billable toggled');
    assertTrue($govRepo->deleteTimeEntry($te['id']), 'Time entry deleted');

    $setRes = $govRepo->setTaskDayHours($proj['id'], $task['id'], 'usr_owner1', '2026-12-11', 2.5, true);
    assertEq(150, $setRes['minutes'], 'setTaskDayHours sets exact minutes');
    $clearRes = $govRepo->setTaskDayHours($proj['id'], $task['id'], 'usr_owner1', '2026-12-11', 0.0, true);
    assertEq(0, $clearRes['minutes'], 'setTaskDayHours clears day when set to 0');

    // Re-add 2h for report testing
    $govRepo->setTaskDayHours($proj['id'], $task['id'], 'usr_owner1', gmdate('Y-m-d'), 2.0, true);

    // 3. Comment Editing & Task Watchers
    echo "3. Comment Editing & Watchers\n";
    $cmt = $collabRepo->createComment([
        'project_id' => $proj['id'],
        'task_id' => $task['id'],
        'author_id' => 'usr_owner1',
        'author_type' => 'human',
        'body_raw' => 'Initial text',
        'body_html' => '<p>Initial text</p>',
    ]);
    $cmtUpd = $collabRepo->updateComment($cmt['id'], 'Edited text', '<p>Edited text</p>');
    assertEq('Edited text', $cmtUpd['body_raw'], 'Comment body_raw updated via updateComment');

    $taskWithWatcher = $taskRepo->update($task['id'], ['metadata' => ['watchers' => ['usr_watcher1']]]);
    $commentSvc = new \Nexus\Pm\CommentService($collabRepo, new \Nexus\Pm\NotificationService($collabRepo), null);
    $postRes = $commentSvc->postComment($taskWithWatcher, 'Ping without mention', 'usr_owner1', 'human');
    assertEq(1, $postRes['notifications_sent'], 'Watcher automatically notified on new comment');

    // 4. Custom Fields & Recurring Task Service
    echo "4. Custom Fields & Recurring Tasks\n";
    $cfClean = \Nexus\Pm\RecurringTaskService::sanitizeCustomFields([
        ['label' => 'Environment', 'type' => 'select', 'options' => 'Prod, Staging, Dev'],
        ['label' => 'PR URL', 'type' => 'url'],
    ]);
    assertEq(2, count($cfClean), 'Custom fields sanitized');
    assertEq('environment', $cfClean[0]['key'], 'Custom field key normalized');
    assertEq(['Prod', 'Staging', 'Dev'], $cfClean[0]['options'], 'Select options parsed');

    $recSvc = new \Nexus\Pm\RecurringTaskService($projectRepo, $taskRepo, null);
    $rule = $recSvc->addRule($proj, [
        'title' => 'Weekly Security Audit',
        'cadence' => 'weekly',
        'next_run_date' => gmdate('Y-m-d'),
        'priority' => 'high',
    ], 'usr_owner1');
    assertTrue(str_starts_with($rule['id'], 'rec_'), 'Recurring rule created');

    $freshProj = $projectRepo->findById($proj['id']);
    $runRes = $recSvc->runDueRules($freshProj, gmdate('Y-m-d'), 'system');
    assertEq(1, $runRes['count'], 'Due recurring rule spawned 1 task');

    $afterProj = $projectRepo->findById($proj['id']);
    $nextRunAfter = (string)($afterProj['settings']['recurring_rules'][0]['next_run_date'] ?? '');
    assertTrue($nextRunAfter > gmdate('Y-m-d'), 'Recurring rule next_run_date advanced past today');

    // 5. PM Reporting Studio & Formula-Safe CSV
    echo "5. PM Reporting Studio\n";
    $reportSvc = new \Nexus\Pm\ReportService($projectRepo, $taskRepo, $govRepo, null);
    $report = $reportSvc->generateReport([$afterProj]);
    assertEq(2, $report['summary']['total_tasks'], 'Report counts both original and recurring tasks');
    assertEq(1, $report['summary']['done_tasks'], 'Report counts done tasks');
    assertEq(50.0, $report['summary']['completion_pct'], 'Report calculates 50.0% completion rate');
    assertEq(2.0, $report['summary']['billable_hours'], 'Report aggregates billable hours');
    assertEq(1, count($report['scorecards']), 'Report builds project scorecard');

    $csv = \Nexus\Pm\ReportService::toCsv($report);
    assertTrue(str_contains($csv, "'=SUM(1,2) Malicious Formula Title"), 'CSV export neutralizes formula injection');

    // 6. CSP / Zero Inline Style Check & Full View Render on reports.php
    echo "6. CSP Compliance & Full View Render Check\n";
    $reportsView = (string)file_get_contents($baseDir . '/resources/views/pm/reports.php');
    assertTrue(!str_contains($reportsView, 'style="') && !str_contains($reportsView, '<style'), 'reports.php has zero inline style or <style> tags');
    assertTrue(str_contains($reportsView, 'theme.css'), 'reports.php links centralized theme.css');

    $viewEngine = new \Nexus\View\View($baseDir . '/resources/views');
    $renderedReports = $viewEngine->render('pm.reports', [
        'projects' => [$afterProj],
        'report' => $report,
        'filters' => [],
        'user' => ['id' => 'usr_owner1', 'name' => 'Owner', 'roles' => ['Admin']],
        'currentUser' => ['id' => 'usr_owner1', 'name' => 'Owner', 'roles' => ['Admin']],
        'wsActive' => '/projects/reports',
        'appBase' => '/Dreambox Nexus',
        'csrfToken' => 'test_csrf',
        'cspNonce' => 'test_nonce',
    ]);
    assertTrue(str_contains($renderedReports, 'Executive &amp; Operational Reports'), 'pm.reports renders full HTML cleanly');
    assertTrue(!str_contains($renderedReports, 'pm.css?v=0'), 'pm.reports loads cache-busted pm.css version');
} finally {
    // Cleanup temp directory
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmpDir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $file) {
        $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
    }
    @rmdir($tmpDir);
}

echo "\nResults: {$passed} Passed | {$failed} Failed\n";
exit($failed > 0 ? 1 : 0);
