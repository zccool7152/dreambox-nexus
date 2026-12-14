<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Nexus PM — Sprint 5 Automated Verification Suite
 * Tests: XSS Sanitization in Comments, Threaded Replies, @mention Parsing & Agent Slug Resolution,
 *        Notification Dispatch & Read State, Malicious File/SVG Rejection, Private 0700/0600 Storage,
 *        Unauthorized Attachment Download (403 IDOR), Gated Download (nosniff), File Shredding,
 *        Activity Feeds, Nginx Storage Block, Audit Chain, OpenAPI Parity & CSP/XSS Frontend Invariants.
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
use Nexus\Pm\AgentRepository;
use Nexus\Pm\CollaborationController;
use Nexus\Pm\CollaborationRepository;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskRepository;
use Nexus\Security\Csrf;
use Nexus\Security\Session;

$autoloader = new Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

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

echo "\n\033[1;36m[Nexus PM — Sprint 5 Automated Verification]\033[0m\n";

$tmpDir = sys_get_temp_dir() . '/nexus_pm_s5_' . bin2hex(random_bytes(5));
$attDir = $tmpDir . '/attachments';
@mkdir($tmpDir, 0700, true);

$db = new Database(['driver' => 'sqlite', 'database' => ':memory:']);
$projectRepo = new ProjectRepository($db, $tmpDir);
$taskRepo = new TaskRepository($db, $tmpDir);
$collabRepo = new CollaborationRepository($db, $tmpDir);
$agentRepo = new AgentRepository($db, $tmpDir);
$roleMgr = new RoleManager(null);
$session = new Session(null);
$hasher = new Hasher();
$csrf = new Csrf('test_app_key_sprint5_secret');
$audit = new AuditLogger(null, $tmpDir . '/audit_s5.json');

$ctrl = null;
$setUser = static function (string $id, array $roles) use ($session, $csrf, $hasher, $projectRepo, $taskRepo, $collabRepo, $agentRepo, $roleMgr, $audit, $attDir, &$ctrl): string {
    $session->start();
    $_SESSION['user_id'] = $id;
    $_SESSION['user_roles'] = $roles;
    $_SESSION['user_email'] = $id . '@example.test';
    $_SESSION['user_name'] = $id;
    $_SESSION['__last_activity'] = time();
    $_SESSION['__created_at'] = time();
    $auth = new Auth($session, $hasher, null);
    $ctrl = new CollaborationController($projectRepo, $taskRepo, $collabRepo, $agentRepo, $auth, $roleMgr, $csrf, $session, $audit, $attDir);
    return $csrf->generateToken($session->getId());
};

// Seed project, task, and AI agent
$proj = $projectRepo->create(['project_key' => 'COLLAB', 'name' => 'Collab Workspace', 'visibility' => 'private'], 'usr_alice');
$pid = (string)$proj['id'];
$projectRepo->upsertMember($pid, 'usr_bob', 'member', 'human');
$task = $taskRepo->create($pid, 'COLLAB', ['title' => 'Review Security Spec'], 'usr_alice');
$tid = (string)$task['id'];
$agent = $agentRepo->createAgent(['name' => 'Code Reviewer Bot', 'slug' => 'code-bot'], 'usr_alice');

$aliceCsrf = $setUser('usr_alice', ['Developer']);

// 1. XSS sanitization in comment Markdown + @mention extraction (ignores email)
$xssBody = "Hello @usr_bob and @code-bot (ignore mail@example.test)!\n**Bold** `code` [Safe](https://example.com) [Bad](javascript:alert(1)) <script>alert(1)</script><img src=x onerror=alert(2)>";
$resCmt = $ctrl->postComment(new Request('POST', "/api/v1/pm/tasks/{$tid}/comments", ['x-csrf-token' => $aliceCsrf], [], [
    'body' => $xssBody,
]), $tid);
$bCmt = json_decode($resCmt->getContent(), true)['data'] ?? [];
$cmt = $bCmt['comment'] ?? [];
$html = (string)($cmt['body_html'] ?? '');
$mentions = (array)($cmt['mentions'] ?? []);
$assert(
    'Comment neutralizes <script>, onerror, and javascript: URIs while preserving safe Markdown & @mentions',
    $resCmt->getStatusCode() === 201
    && !str_contains($html, '<script>')
    && !str_contains($html, '<img')
    && !str_contains($html, 'href="javascript:')
    && str_contains($html, '<strong>Bold</strong>')
    && str_contains($html, '<code>code</code>')
    && str_contains($html, 'href="https://example.com"')
    && in_array('usr_bob', $mentions, true)
    && in_array('code-bot', $mentions, true)
    && !in_array('example.test', $mentions, true)
    && (int)($bCmt['notifications_sent'] ?? 0) === 2
);

// 2. Threaded reply works
$resReply = $ctrl->postComment(new Request('POST', "/api/v1/pm/tasks/{$tid}/comments", ['x-csrf-token' => $aliceCsrf], [], [
    'body' => 'Threaded follow-up note.',
    'parent_comment_id' => (string)$cmt['id'],
]), $tid);
$bReply = json_decode($resReply->getContent(), true)['data']['comment'] ?? [];
$assert('Threaded comment reply persists parent_comment_id', $resReply->getStatusCode() === 201 && ($bReply['parent_comment_id'] ?? '') === $cmt['id']);

// 3. Notifications delivered to both @usr_bob and resolved AI agent ID + mark read works
$bobCsrf = $setUser('usr_bob', ['Developer']);
$resNotif = $ctrl->listNotifications(new Request('GET', '/api/v1/pm/notifications'));
$bNotif = json_decode($resNotif->getContent(), true)['data'] ?? [];
$agentNotifs = $collabRepo->listNotificationsByRecipient((string)$agent['id']);
$firstNotifId = (string)($bNotif['notifications'][0]['id'] ?? '');
$resRead = $ctrl->markNotificationRead(new Request('POST', "/api/v1/pm/notifications/{$firstNotifId}/read", ['x-csrf-token' => $bobCsrf]), $firstNotifId);
$resNotifAfter = $ctrl->listNotifications(new Request('GET', '/api/v1/pm/notifications'));
$unreadAfter = (int)(json_decode($resNotifAfter->getContent(), true)['data']['unread_count'] ?? -1);
$assert(
    '@mention dispatches notifications to human & resolved AI agent slug, and mark-read clears unread count',
    $resNotif->getStatusCode() === 200
    && (int)($bNotif['unread_count'] ?? 0) === 1
    && count($agentNotifs) === 1
    && $resRead->getStatusCode() === 200
    && $unreadAfter === 0
);

// 4. Malicious file uploads rejected (PHP extension, disguised PHP/script in .txt, XXE SVG)
$aliceCsrf = $setUser('usr_alice', ['Developer']);
$resPhp = $ctrl->uploadAttachment(new Request('POST', "/api/v1/pm/tasks/{$tid}/attachments", ['x-csrf-token' => $aliceCsrf], [], [
    'filename' => 'shell.php',
    'content_base64' => base64_encode('<?php system($_GET["c"]);'),
]), $tid);
$resDisguised = $ctrl->uploadAttachment(new Request('POST', "/api/v1/pm/tasks/{$tid}/attachments", ['x-csrf-token' => $aliceCsrf], [], [
    'filename' => 'notes.txt',
    'content_base64' => base64_encode('Hello <script>alert(1)</script>'),
]), $tid);
$resXxeSvg = $ctrl->uploadAttachment(new Request('POST', "/api/v1/pm/tasks/{$tid}/attachments", ['x-csrf-token' => $aliceCsrf], [], [
    'filename' => 'bad.svg',
    'content_base64' => base64_encode('<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg">&xxe;</svg>'),
]), $tid);
$assert(
    'Malicious uploads (.php, script-in-txt, XXE DOCTYPE SVG) rejected with 422',
    $resPhp->getStatusCode() === 422 && $resDisguised->getStatusCode() === 422 && $resXxeSvg->getStatusCode() === 422
);

// 5. SVG with inline <script> & onload is sanitized cleanly before saving
$dirtySvg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" onload="alert(1)"><script>alert(1)</script><rect x="0" y="0" width="10" height="10"/></svg>';
$resSvg = $ctrl->uploadAttachment(new Request('POST', "/api/v1/pm/tasks/{$tid}/attachments", ['x-csrf-token' => $aliceCsrf], [], [
    'filename' => 'diagram.svg',
    'content_base64' => base64_encode($dirtySvg),
]), $tid);
$bSvg = json_decode($resSvg->getContent(), true)['data']['attachment'] ?? [];
$svgAttId = (string)($bSvg['id'] ?? '');
$resSvgDl = $ctrl->downloadAttachment(new Request('GET', "/api/v1/pm/attachments/{$svgAttId}"), $svgAttId);
$svgDlBody = $resSvgDl->getContent();
$assert(
    'SVG upload strips <script> and onload while preserving safe shapes and hiding stored_filename',
    $resSvg->getStatusCode() === 201
    && !isset($bSvg['stored_filename'])
    && $resSvgDl->getStatusCode() === 200
    && !str_contains($svgDlBody, '<script')
    && !str_contains($svgDlBody, 'onload')
    && str_contains($svgDlBody, '<rect')
);

// 6. Valid text attachment stored privately with 0700/0600 perms & gated download headers
$sampleTxt = "Nexus PM Architecture Notes v1\nZero-Trust Attachment Test.";
$resTxt = $ctrl->uploadAttachment(new Request('POST', "/api/v1/pm/tasks/{$tid}/attachments", ['x-csrf-token' => $aliceCsrf], [], [
    'filename' => 'spec.txt',
    'content_base64' => base64_encode($sampleTxt),
]), $tid);
$txtAttId = (string)(json_decode($resTxt->getContent(), true)['data']['attachment']['id'] ?? '');
$resDl = $ctrl->downloadAttachment(new Request('GET', "/api/v1/pm/attachments/{$txtAttId}"), $txtAttId);
$dirPerms = is_dir($attDir) ? (fileperms($attDir) & 0777) : 0;
$assert(
    'Private attachment stored in 0700 dir and streamed with nosniff + Content-Disposition attachment',
    $resTxt->getStatusCode() === 201
    && $dirPerms === 0700
    && $resDl->getStatusCode() === 200
    && $resDl->getContent() === $sampleTxt
    && $resDl->getHeader('X-Content-Type-Options') === 'nosniff'
    && str_contains((string)$resDl->getHeader('Content-Disposition'), 'attachment;')
);

// 7. IDOR Defense: outsider Member blocked from downloading private attachment (403)
$setUser('usr_outsider', ['Member']);
$resOutDl = $ctrl->downloadAttachment(new Request('GET', "/api/v1/pm/attachments/{$txtAttId}"), $txtAttId);
$resOutCmt = $ctrl->listComments(new Request('GET', "/api/v1/pm/tasks/{$tid}/comments"), $tid);
$assert('Outsider Member blocked from downloading private attachment and reading comments (403 IDOR)', $resOutDl->getStatusCode() === 403 && $resOutCmt->getStatusCode() === 403);

// 8. Delete shreds file on disk and subsequent download returns 404
$aliceCsrf = $setUser('usr_alice', ['Developer']);
$storedRow = $collabRepo->findAttachmentById($txtAttId);
$diskPath = $attDir . DIRECTORY_SEPARATOR . (string)($storedRow['stored_filename'] ?? '');
$resDel = $ctrl->deleteAttachment(new Request('DELETE', "/api/v1/pm/attachments/{$txtAttId}", ['x-csrf-token' => $aliceCsrf]), $txtAttId);
$resDlAfter = $ctrl->downloadAttachment(new Request('GET', "/api/v1/pm/attachments/{$txtAttId}"), $txtAttId);
$assert('DELETE /attachments/{id} shreds private file on disk and returns 404 thereafter', $resDel->getStatusCode() === 200 && !is_file($diskPath) && $resDlAfter->getStatusCode() === 404);

// 9. Task & Project Activity feeds record collaboration events
$resTaskAct = $ctrl->taskActivity(new Request('GET', "/api/v1/pm/tasks/{$tid}/activity"), $tid);
$resProjAct = $ctrl->projectActivity(new Request('GET', "/api/v1/pm/projects/{$pid}/activity"), $pid);
$taskEvents = json_decode($resTaskAct->getContent(), true)['data']['activity'] ?? [];
$projEvents = json_decode($resProjAct->getContent(), true)['data']['activity'] ?? [];
$assert('Task and Project activity feeds record comments and attachment uploads', count($taskEvents) >= 3 && count($projEvents) >= 3);

// 10. Local Env: Nginx config blocks storage/ on both HTTP & HTTPS
$nginxConf = (string)file_get_contents($baseDir . '/deploy/nginx-dreambox-nexus.conf');
$assert('deploy/nginx-dreambox-nexus.conf blocks direct web access to storage/', substr_count($nginxConf, 'storage|tests') >= 2 && str_contains($nginxConf, 'deny all;'));

// 11. AuditLogger cryptographic hash chain intact
$chain = $audit->verifyChain();
$assert('AuditLogger cryptographic hash chain remains intact after Sprint 5 mutations', ($chain['intact'] ?? false) === true && ($chain['total_verified'] ?? 0) >= 4);

// 12. OpenAPI 3.0.3 defines Sprint 5 paths & schemas
$openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
$assert(
    'OpenAPI 3.0.3 defines Sprint 5 comments, attachments, activity & notifications contracts',
    str_contains($openapi, 'PmComment:')
    && str_contains($openapi, 'PmAttachment:')
    && str_contains($openapi, 'PmNotification:')
    && str_contains($openapi, 'PmActivityEvent:')
    && str_contains($openapi, '/api/v1/pm/tasks/{id}/comments:')
    && str_contains($openapi, '/api/v1/pm/tasks/{id}/attachments:')
    && str_contains($openapi, '/api/v1/pm/attachments/{id}:')
    && str_contains($openapi, '/api/v1/pm/notifications:')
);

// 13. Frontend CSP & XSS invariants on task_drawer.php and pm-collab.js
$drawerView = (string)file_get_contents($baseDir . '/resources/views/pm/partials/task_drawer.php');
$collabJs = (string)file_get_contents($baseDir . '/js/pm-collab.js');
$assert(
    'task_drawer.php has zero inline styles and pm-collab.js has zero innerHTML/eval XSS vectors',
    !preg_match('/\sstyle\s*=/i', $drawerView)
    && !preg_match('/\.innerHTML\s*=|document\.write|\beval\s*\(/', $collabJs)
);

// 14. ActivityService records human & AI agent task mutations with field-level diffs
$actSvc = new \Nexus\Pm\ActivityService($collabRepo, null);
$diff = \Nexus\Pm\ActivityService::diffTaskChanges(
    ['status_slug' => 'todo', 'priority' => 'medium', 'assignee_id' => null, 'acceptance_criteria' => "- [ ] Step A\n- [ ] Step B"],
    ['status_slug' => 'in_progress', 'priority' => 'high', 'assignee_id' => 'agt_demo', 'acceptance_criteria' => "- [x] Step A\n- [ ] Step B"]
);
$recHuman = $actSvc->record($pid, $tid, ['id' => 'usr_dev', 'name' => 'Tim'], 'task.created', 'Created task');
$recAgent = $actSvc->record($pid, $tid, ['id' => 'agt_demo', 'is_agent' => true, 'name' => 'Antigravity'], 'task.updated', $diff['summary'], ['changes' => $diff['changes']]);
$assert(
    'ActivityService records human & AI agent events and computes checklist/field diffs',
    $recHuman !== null
        && ($recHuman['actor_type'] ?? '') === 'human'
        && $recAgent !== null
        && ($recAgent['actor_type'] ?? '') === 'agent'
        && str_contains($diff['summary'], 'status: todo -> in_progress')
        && str_contains($diff['summary'], 'checklist updated (1/2 done)')
);

// 15. Dynamic Ticket UI, Known Assignees Dropdown & Workspace Activity Modal invariants
$boardViewSrc = (string)file_get_contents($baseDir . '/resources/views/pm/board.php');
$boardJsSrc = (string)file_get_contents($baseDir . '/js/pm-board.js');
$collabJsSrc = (string)file_get_contents($baseDir . '/js/pm-collab.js');
$assert(
    'Board UI includes Known Assignees dropdown, Text/Checkboxes/Preview toggles, Workspace Activity modal & zero innerHTML/inline styles',
    str_contains($boardViewSrc, 'id="pmEditAssignee"')
        && str_contains($boardViewSrc, 'id="pmAssigneeFilter"')
        && str_contains($boardViewSrc, 'id="pmEditAcChecklist"')
        && str_contains($boardViewSrc, 'id="pmEditDescPreview"')
        && str_contains($boardViewSrc, 'id="pmProjectActivityModal"')
        && !str_contains($boardViewSrc, '<style')
        && !preg_match('/\sstyle\s*=/i', $boardViewSrc)
        && !preg_match('/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(/', $boardJsSrc)
        && !preg_match('/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(/', $collabJsSrc)
);

// 16. Phase 2 Regression Test: F-15 (Viewer can self-watch/unwatch, but cannot add/remove other watchers)
$projectRepo->upsertMember($pid, 'usr_viewer_w', 'viewer', 'human');
$viewerCsrf = $setUser('usr_viewer_w', ['Member']);
$resSelfWatch = $ctrl->addWatcher(new Request('POST', "/api/v1/pm/tasks/{$tid}/watchers", ['x-csrf-token' => $viewerCsrf], [], []), $tid);
$resOtherWatch = $ctrl->addWatcher(new Request('POST', "/api/v1/pm/tasks/{$tid}/watchers", ['x-csrf-token' => $viewerCsrf], [], ['user_id' => 'usr_bob']), $tid);
$resOtherUnwatch = $ctrl->removeWatcher(new Request('DELETE', "/api/v1/pm/tasks/{$tid}/watchers/usr_bob", ['x-csrf-token' => $viewerCsrf]), $tid, 'usr_bob');
$resSelfUnwatch = $ctrl->removeWatcher(new Request('DELETE', "/api/v1/pm/tasks/{$tid}/watchers/self", ['x-csrf-token' => $viewerCsrf]), $tid, 'self');
$assert(
    'F-15: Read-only viewer may self-watch/unwatch (200) but is blocked (403) from adding/removing other users as watchers',
    $resSelfWatch->getStatusCode() === 200
        && $resOtherWatch->getStatusCode() === 403
        && $resOtherUnwatch->getStatusCode() === 403
        && $resSelfUnwatch->getStatusCode() === 200
);

// 17. Phase 4 Regression Test: F-49 (Markdown @mention inside URL href + updateComment non-static call)
$aliceCsrfF49 = $setUser('usr_alice', ['Developer']);
$commentSvcF49 = new \Nexus\Pm\CommentService($collabRepo, new \Nexus\Pm\NotificationService($collabRepo), $agentRepo);
$renderedLink = $commentSvcF49->renderSafeMarkdown('Check [Profile](https://example.com/@alice) and ping @bob');
$postCmtF49 = $ctrl->postComment(new Request('POST', "/api/v1/pm/tasks/{$tid}/comments", ['x-csrf-token' => $aliceCsrfF49], [], [
    'body' => 'Initial body before edit',
]), $tid);
$cmtIdF49 = (string)(json_decode($postCmtF49->getBody(), true)['data']['comment']['id'] ?? '');
$editCmtF49 = $ctrl->updateComment(new Request('PATCH', "/api/v1/pm/comments/{$cmtIdF49}", ['x-csrf-token' => $aliceCsrfF49], [], [
    'body' => 'Updated [Docs](https://example.com/@docs) @bob',
]), $cmtIdF49);
$editBodyHtml = (string)(json_decode($editCmtF49->getBody(), true)['data']['comment']['body_html'] ?? '');
$assert(
    'F-49: renderSafeMarkdown preserves @ inside href attributes and updateComment invokes renderSafeMarkdown cleanly (200)',
    str_contains($renderedLink, 'href="https://example.com/@alice"')
        && str_contains($renderedLink, '<span class="pm-mention">@bob</span>')
        && $editCmtF49->getStatusCode() === 200
        && str_contains($editBodyHtml, 'href="https://example.com/@docs"')
);

// Cleanup
foreach (glob($attDir . '/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($attDir);
foreach (glob($tmpDir . '/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($tmpDir);

echo "\n  \033[1;37mSprint 5 PM Tests:\033[0m \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n\n";
exit($failed > 0 ? 1 : 0);
