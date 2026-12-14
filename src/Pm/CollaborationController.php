<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use RuntimeException;

/**
 * Nexus PM Sprint 5 Controller: Comments, Private Attachments, Activity Feeds & Notifications
 */
class CollaborationController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private CollaborationRepository $collabRepo;
    private NotificationService $notifService;
    private CommentService $commentService;
    private AttachmentService $attachmentService;
    private Auth $auth;
    private ProjectPolicy $policy;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        CollaborationRepository $collabRepo,
        ?AgentRepository $agentRepo,
        Auth $auth,
        RoleManager $roleManager,
        Csrf $csrf,
        Session $session,
        AuditLogger $audit,
        ?string $attachmentsDir = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->collabRepo = $collabRepo;
        $this->notifService = new NotificationService($collabRepo);
        $this->commentService = new CommentService($collabRepo, $this->notifService, $agentRepo);
        $this->attachmentService = new AttachmentService($collabRepo, $this->notifService, $attachmentsDir);
        $this->auth = $auth;
        $this->policy = new ProjectPolicy($roleManager);
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    // ── Comments ─────────────────────────────────────────────────────────────

    /**
     * GET /api/v1/pm/tasks/{id}/comments
     */
    public function listComments(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project.', [], 403, [], $request->getTraceId());
        }

        $comments = $this->collabRepo->listCommentsByTask($taskId);
        return Response::json(['comments' => $comments], 'Comments retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/tasks/{id}/comments
     */
    public function postComment(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project access required to comment.', [], 403, [], $request->getTraceId());
        }
        // For agent tokens, require pm:write or pm:handoff
        if (!empty($user['is_agent']) && !$this->policy->canManageTasks($user, $project, $membership) && !$this->policy->canPostHandoff($user, $project, $membership)) {
            return Response::error('Forbidden: Agent token lacks pm:write or pm:handoff scope.', [], 403, [], $request->getTraceId());
        }

        $payload = $request->getBody();
        $body = (string)($payload['body'] ?? '');
        $parentId = isset($payload['parent_comment_id']) ? (string)$payload['parent_comment_id'] : null;

        try {
            $result = $this->commentService->postComment(
                $task,
                $body,
                (string)$user['id'],
                $this->resolveActorType($user),
                $parentId
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['body' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_COMMENT_CREATE', 'pm_comments', (string)$result['comment']['id'], null, [
            'task_id' => $taskId,
            'mentions' => $result['comment']['mentions'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        return Response::json($result, 'Comment posted.', 201, [], $request->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/comments/{id}
     */
    public function deleteComment(Request $request, string $commentId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $comment = $this->collabRepo->findCommentById($commentId);
        if ($comment === null) {
            return Response::error('Comment not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$comment['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Active project membership and write scope required to delete comments.', [], 403, [], $request->getTraceId());
        }
        $isAuthor = (string)$comment['author_id'] === (string)$user['id'];
        if (!$isAuthor && !$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Only the comment author or a project admin can delete this comment.', [], 403, [], $request->getTraceId());
        }

        $this->collabRepo->deleteComment($commentId);
        $this->logAudit($request, $user, 'PM_COMMENT_DELETE', 'pm_comments', $commentId, ['task_id' => $comment['task_id']], ['deleted' => true]);

        return Response::json(['id' => $commentId, 'deleted' => true], 'Comment deleted.', 200, [], $request->getTraceId());
    }

    /**
     * PATCH /api/v1/pm/comments/{id} — Edit an existing comment (author or project admin).
     */
    public function updateComment(Request $request, string $commentId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $comment = $this->collabRepo->findCommentById($commentId);
        if ($comment === null) {
            return Response::error('Comment not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$comment['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Active project membership and write scope required to edit comments.', [], 403, [], $request->getTraceId());
        }
        $isAuthor = (string)$comment['author_id'] === (string)$user['id'];
        if (!$isAuthor && !$this->policy->canManageMembers($user, $project, $membership)) {
            return Response::error('Forbidden: Only the comment author or a project admin can edit this comment.', [], 403, [], $request->getTraceId());
        }

        $bodyText = trim((string)($request->getBody()['body'] ?? ''));
        if ($bodyText === '' || strlen($bodyText) > 20000) {
            return Response::error('Validation failed.', ['body' => ['Comment body must be 1-20000 characters.']], 422, [], $request->getTraceId());
        }

        $renderedHtml = $this->commentService->renderSafeMarkdown($bodyText);
        $updated = $this->collabRepo->updateComment($commentId, $bodyText, $renderedHtml);
        $this->logAudit($request, $user, 'PM_COMMENT_UPDATE', 'pm_comments', $commentId, ['task_id' => $comment['task_id']], ['edited' => true]);

        return Response::json(['comment' => $updated], 'Comment updated.', 200, [], $request->getTraceId());
    }

    // ── Task Watchers ────────────────────────────────────────────────────────

    /**
     * GET /api/v1/pm/tasks/{id}/watchers
     */
    public function listWatchers(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }

        $watchers = array_values(array_unique(array_filter(array_map('strval', (array)($task['metadata']['watchers'] ?? [])))));
        return Response::json([
            'task_id' => $taskId,
            'watchers' => $watchers,
            'is_watching' => in_array((string)$user['id'], $watchers, true),
        ], 'Task watchers retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/tasks/{id}/watchers — Watch a task (defaults to current user).
     */
    public function addWatcher(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        $targetUserId = trim((string)($request->getBody()['user_id'] ?? (string)$user['id']));
        if ($targetUserId === '') {
            $targetUserId = (string)$user['id'];
        }
        $isSelf = $targetUserId === (string)$user['id'];
        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$isSelf || !empty($user['is_agent'])) {
            if (!$this->policy->canManageTasks($user, $project, $membership)) {
                return Response::error('Forbidden: Project manage permission required to add other watchers.', [], 403, [], $request->getTraceId());
            }
        } elseif (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }
        $meta = is_array($task['metadata'] ?? null) ? $task['metadata'] : [];
        $watchers = array_values(array_unique(array_filter(array_map('strval', (array)($meta['watchers'] ?? [])))));
        if (!in_array($targetUserId, $watchers, true)) {
            $watchers[] = $targetUserId;
            $meta['watchers'] = $watchers;
            $this->taskRepo->update($taskId, ['metadata' => $meta]);
        }

        return Response::json([
            'task_id' => $taskId,
            'watchers' => $watchers,
            'is_watching' => in_array((string)$user['id'], $watchers, true),
        ], 'Watcher added.', 200, [], $request->getTraceId());
    }

    /**
     * DELETE /api/v1/pm/tasks/{id}/watchers/{userId} — Stop watching a task.
     */
    public function removeWatcher(Request $request, string $taskId, string $watcherId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }
        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }
        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }
        if ($watcherId === 'self' || $watcherId === '') {
            $watcherId = (string)$user['id'];
        }
        $isSelf = $watcherId === (string)$user['id'];
        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$isSelf || !empty($user['is_agent'])) {
            if (!$this->policy->canManageTasks($user, $project, $membership)) {
                return Response::error('Forbidden: Project manage permission required to remove other watchers.', [], 403, [], $request->getTraceId());
            }
        } elseif (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden.', [], 403, [], $request->getTraceId());
        }
        $meta = is_array($task['metadata'] ?? null) ? $task['metadata'] : [];
        $watchers = array_values(array_filter(
            array_map('strval', (array)($meta['watchers'] ?? [])),
            static fn(string $w): bool => $w !== $watcherId
        ));
        $meta['watchers'] = $watchers;
        $this->taskRepo->update($taskId, ['metadata' => $meta]);

        return Response::json([
            'task_id' => $taskId,
            'watchers' => $watchers,
            'is_watching' => in_array((string)$user['id'], $watchers, true),
        ], 'Watcher removed.', 200, [], $request->getTraceId());
    }

    // ── Attachments ──────────────────────────────────────────────────────────

    /**
     * GET /api/v1/pm/tasks/{id}/attachments
     */
    public function listAttachments(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project.', [], 403, [], $request->getTraceId());
        }

        $items = $this->collabRepo->listAttachmentsByTask($taskId);
        // Strip internal stored_filename from public API response
        $safe = array_map(static function (array $a): array {
            unset($a['stored_filename']);
            return $a;
        }, $items);

        return Response::json(['attachments' => $safe], 'Attachments retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/tasks/{id}/attachments
     */
    public function uploadAttachment(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        $isVettingReporter = ((string)($task['reporter_id'] ?? '') === (string)$user['id'])
            && (((string)($task['status_slug'] ?? '') === 'vetting') || (($task['metadata']['vetting_status'] ?? '') === 'pending'));
        if (!$isVettingReporter && !$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $filename = '';
        $rawBytes = '';

        // 1. Standard multipart upload ($_FILES['file'])
        if (isset($_FILES['file']) && is_array($_FILES['file']) && !empty($_FILES['file']['tmp_name'])) {
            $f = $_FILES['file'];
            if (($f['error'] ?? UPLOAD_ERR_OK) !== UPLOAD_ERR_OK) {
                return Response::error('File upload failed.', ['file' => ['Upload error code ' . (int)$f['error']]], 422, [], $request->getTraceId());
            }
            if (!is_uploaded_file((string)$f['tmp_name'])) {
                return Response::error('Invalid uploaded file source.', ['file' => ['Not an HTTP uploaded file.']], 422, [], $request->getTraceId());
            }
            $filename = (string)($f['name'] ?? 'upload.bin');
            $rawBytes = (string)file_get_contents((string)$f['tmp_name']);
        } else {
            // 2. JSON base64 upload (for AI agents & REST clients)
            $payload = $request->getBody();
            $filename = trim((string)($payload['filename'] ?? ''));
            $b64 = (string)($payload['content_base64'] ?? '');
            if ($filename === '' || $b64 === '') {
                return Response::error('Validation failed.', ['file' => ['Provide multipart file or filename + content_base64.']], 422, [], $request->getTraceId());
            }
            $decoded = base64_decode($b64, true);
            if ($decoded === false) {
                return Response::error('Validation failed.', ['content_base64' => ['Invalid base64 encoding.']], 422, [], $request->getTraceId());
            }
            $rawBytes = $decoded;
        }

        try {
            $record = $this->attachmentService->storeFromBytes(
                $task,
                $filename,
                $rawBytes,
                (string)$user['id'],
                $this->resolveActorType($user)
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['file' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 500, [], $request->getTraceId());
        }

        $this->logAudit($request, $user, 'PM_ATTACHMENT_UPLOAD', 'pm_attachments', (string)$record['id'], null, [
            'task_id' => $taskId,
            'mime_type' => $record['mime_type'],
            'size_bytes' => $record['size_bytes'],
            'sha256_hash' => $record['sha256_hash'],
            'actor_type' => $this->resolveActorType($user),
        ]);

        $publicRecord = $record;
        unset($publicRecord['stored_filename']);

        return Response::json(['attachment' => $publicRecord], 'Attachment uploaded privately.', 201, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/attachments/{id} — RBAC-gated private attachment download.
     */
    public function downloadAttachment(Request $request, string $attachmentId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $att = $this->collabRepo->findAttachmentById($attachmentId);
        if ($att === null) {
            return Response::error('Attachment not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$att['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to download attachments from this project.', [], 403, [], $request->getTraceId());
        }

        try {
            $file = $this->attachmentService->readBytes($att);
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [400, 404], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }

        $safeDownloadName = preg_replace('/[^a-zA-Z0-9._-]/', '_', $file['original_filename']) ?: 'attachment.bin';
        $inlineRequested = (string)($request->getQueryParams()['inline'] ?? '') === '1';
        $inlineSafeImageMimes = ['image/jpeg', 'image/png', 'image/webp', 'image/svg+xml'];
        $isInlineImage = $inlineRequested && in_array($file['mime_type'], $inlineSafeImageMimes, true);
        $disposition = $isInlineImage ? 'inline' : 'attachment';

        $headers = [
            'Content-Type' => $file['mime_type'],
            'Content-Disposition' => $disposition . '; filename="' . $safeDownloadName . '"',
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'private, no-store',
            'X-Trace-Id' => $request->getTraceId(),
        ];
        if ($isInlineImage && $file['mime_type'] === 'image/svg+xml') {
            $headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
        }

        return new Response($file['bytes'], 200, $headers);
    }

    /**
     * DELETE /api/v1/pm/attachments/{id}
     */
    public function deleteAttachment(Request $request, string $attachmentId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $att = $this->collabRepo->findAttachmentById($attachmentId);
        if ($att === null) {
            return Response::error('Attachment not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$att['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        $isVettingReporter = ((string)($task['reporter_id'] ?? '') === (string)$user['id'])
            && (((string)($task['status_slug'] ?? '') === 'vetting') || (($task['metadata']['vetting_status'] ?? '') === 'pending'));
        if (!$isVettingReporter && !$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project membership and pm.tasks.manage permission required.', [], 403, [], $request->getTraceId());
        }

        $this->attachmentService->deleteAttachment($att);
        $this->logAudit($request, $user, 'PM_ATTACHMENT_DELETE', 'pm_attachments', $attachmentId, ['original_filename' => $att['original_filename']], ['deleted' => true]);

        return Response::json(['id' => $attachmentId, 'deleted' => true], 'Attachment shredded and deleted.', 200, [], $request->getTraceId());
    }

    // ── Activity Feeds ───────────────────────────────────────────────────────

    /**
     * GET /api/v1/pm/tasks/{id}/activity
     */
    public function taskActivity(Request $request, string $taskId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $task = $this->taskRepo->findById($taskId);
        if ($task === null) {
            return Response::error('Work item not found.', [], 404, [], $request->getTraceId());
        }

        $project = $this->projectRepo->findById((string)$task['project_id']);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember((string)$project['id'], (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project.', [], 403, [], $request->getTraceId());
        }

        $events = $this->collabRepo->listActivityByTask($taskId, $request->getInt('limit', 50));
        return Response::json(['activity' => $events], 'Task activity retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/pm/projects/{projectId}/activity
     */
    public function projectActivity(Request $request, string $projectId): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $request->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project.', [], 403, [], $request->getTraceId());
        }

        $events = $this->collabRepo->listActivityByProject($projectId, $request->getInt('limit', 50));
        return Response::json(['activity' => $events], 'Project activity retrieved.', 200, [], $request->getTraceId());
    }

    // ── Notifications ────────────────────────────────────────────────────────

    /**
     * GET /api/v1/pm/notifications
     */
    public function listNotifications(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $unreadOnly = $request->getString('unread', '0') === '1';
        $data = $this->notifService->listForRecipient((string)$user['id'], $unreadOnly, $request->getInt('limit', 50));
        return Response::json($data, 'Notifications retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/notifications/{id}/read
     */
    public function markNotificationRead(Request $request, string $id): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $updated = $this->notifService->markRead($id, (string)$user['id']);
        return Response::json(['id' => $id, 'read' => $updated], 'Notification marked read.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/pm/notifications/read-all
     */
    public function markAllNotificationsRead(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($request, $user)) !== null) {
            return $csrfErr;
        }

        $count = $this->notifService->markAllRead((string)$user['id']);
        return Response::json(['marked_read' => $count], 'All notifications marked read.', 200, [], $request->getTraceId());
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /**
     * @param Response|null $errorResponse
     * @return array<string, mixed>|null
     */
    private function requireAuth(Request $request, ?Response &$errorResponse = null): ?array
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            $errorResponse = Response::error('Unauthorized: Authentication required.', [], 401, [], $request->getTraceId());
            return null;
        }
        $errorResponse = null;
        return $user;
    }

    /**
     * @param array<string, mixed> $user
     */
    private function verifySessionCsrf(Request $request, array $user): ?Response
    {
        if (($user['guard'] ?? '') === 'bearer') {
            return null;
        }
        $this->session->start();
        if (!$this->csrf->verifyRequest($request, $this->session->getId(), false)) {
            return Response::error('CSRF token validation failed.', ['csrf' => ['Invalid or missing CSRF token.']], 419, [], $request->getTraceId());
        }
        return null;
    }

    /**
     * @param array<string, mixed> $user
     */
    private function resolveActorType(array $user): string
    {
        return !empty($user['is_agent']) ? 'agent' : 'human';
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed>|null $old
     * @param array<string, mixed>|null $new
     */
    private function logAudit(
        Request $request,
        array $user,
        string $action,
        string $table,
        string $recordId,
        ?array $old,
        ?array $new
    ): void {
        try {
            $this->audit->log(
                $request->getTraceId(),
                (string)($user['id'] ?? 'SYSTEM'),
                $action,
                $table,
                $recordId,
                $request->getClientIp(),
                $request->getHeader('user-agent', ''),
                $old,
                $new
            );
        } catch (\Throwable) {
        }
    }
}
