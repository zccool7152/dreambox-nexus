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
use Nexus\Security\Headers;
use Nexus\Security\Session;
use Nexus\View\View;

/**
 * Pillar 4 Controller:
 *  - Stakeholder Read-Only Share Links (list, create, revoke, public read-only view)
 *  - In-App Notifications API (list, mark single/all read)
 *  - Weekly Portfolio Health Digest API
 */
class ShareAndNotifyController
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private GovernanceRepository $govRepo;
    private SprintRepository $sprintRepo;
    private ShareAndNotifyService $shareService;
    private PlanningService $planning;
    private Auth $auth;
    private ProjectPolicy $policy;
    private View $view;
    private Csrf $csrf;
    private Session $session;
    private AuditLogger $audit;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        GovernanceRepository $govRepo,
        SprintRepository $sprintRepo,
        ShareAndNotifyService $shareService,
        Auth $auth,
        RoleManager $roleManager,
        ?Database $db,
        View $view,
        Csrf $csrf,
        Session $session,
        AuditLogger $audit
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->govRepo = $govRepo;
        $this->sprintRepo = $sprintRepo;
        $this->shareService = $shareService;
        $this->planning = new PlanningService($projectRepo, $taskRepo, $govRepo, $db);
        $this->auth = $auth;
        $this->policy = new ProjectPolicy($roleManager);
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->audit = $audit;
    }

    // ── Stakeholder Share Links (Authenticated Management) ───────────────────

    /**
     * GET /api/v1/pm/projects/{projectId}/shares
     */
    public function listShares(Request $req, string $projectId): Response
    {
        $user = $this->requireAuth($req, $err);
        if ($user === null) {
            return $err;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canViewTasks($user, $project, $membership)) {
            return Response::error('Forbidden: You do not have access to this project workspace.', [], 403, [], $req->getTraceId());
        }

        $includeRevoked = $req->getString('include_revoked', '0') === '1';
        $shares = $this->shareService->listShareLinks($projectId, $includeRevoked);

        return Response::json(
            ['shares' => $shares],
            'Share links retrieved.',
            200,
            [],
            $req->getTraceId()
        );
    }

    /**
     * POST /api/v1/pm/projects/{projectId}/shares
     */
    public function createShare(Request $req, string $projectId): Response
    {
        $user = $this->requireAuth($req, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($req, $user)) !== null) {
            return $csrfErr;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project manager access required to create share links.', [], 403, [], $req->getTraceId());
        }

        $body = $req->getBody();
        $scope = (string)($body['scope'] ?? 'roadmap');
        $expiresInDays = isset($body['expires_in_days']) && is_numeric($body['expires_in_days'])
            ? (int)$body['expires_in_days']
            : 14;
        $label = isset($body['label']) ? (string)$body['label'] : null;

        try {
            $created = $this->shareService->createShareLink(
                $projectId,
                (string)$user['id'],
                $scope,
                $expiresInDays,
                $label
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['share' => [$e->getMessage()]], 422, [], $req->getTraceId());
        }

        $appBase = Request::getAppBase();
        $shareUrl = $appBase . '/projects/shared/' . rawurlencode((string)$created['token']);

        // Never log the raw share token in audit records
        $this->logAudit($req, $user, 'PM_SHARE_LINK_CREATE', 'pm_share_links', (string)$created['share']['id'], null, [
            'project_id' => $projectId,
            'scope' => $created['share']['scope'],
            'expires_at' => $created['share']['expires_at'],
        ]);

        return Response::json(
            [
                'share' => $created['share'],
                'token' => $created['token'],
                'share_url' => $shareUrl,
            ],
            'Share link created. Copy the URL now; the token will not be displayed again.',
            201,
            [],
            $req->getTraceId()
        );
    }

    /**
     * DELETE /api/v1/pm/projects/{projectId}/shares/{shareId}
     */
    public function revokeShare(Request $req, string $projectId, string $shareId): Response
    {
        $user = $this->requireAuth($req, $err);
        if ($user === null) {
            return $err;
        }
        if (($csrfErr = $this->verifySessionCsrf($req, $user)) !== null) {
            return $csrfErr;
        }

        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return Response::error('Project workspace not found.', [], 404, [], $req->getTraceId());
        }

        $membership = $this->projectRepo->getMember($projectId, (string)$user['id']);
        if (!$this->policy->canManageTasks($user, $project, $membership)) {
            return Response::error('Forbidden: Project manager access required to revoke share links.', [], 403, [], $req->getTraceId());
        }

        $revoked = $this->shareService->revokeShareLink($projectId, $shareId);
        if (!$revoked) {
            return Response::error('Share link not found or already revoked.', [], 404, [], $req->getTraceId());
        }

        $this->logAudit($req, $user, 'PM_SHARE_LINK_REVOKE', 'pm_share_links', $shareId, ['project_id' => $projectId], ['revoked' => true]);

        return Response::json(
            ['id' => $shareId, 'revoked' => true],
            'Share link revoked.',
            200,
            [],
            $req->getTraceId()
        );
    }

    // ── Public Read-Only Stakeholder View (No Login Required) ────────────────

    /**
     * GET /projects/shared/{token}
     * Validates SHA-256 token + expiry + not revoked, renders strictly sanitized read-only view.
     */
    public function publicSharedView(Request $req, string $token): Response
    {
        $appBase = Request::getAppBase();
        $nonce = (string)(Headers::getNonce() ?: base64_encode(random_bytes(16)));
        $securityHeaders = [
            'X-Robots-Tag' => 'noindex, nofollow',
            'Referrer-Policy' => 'no-referrer',
            'Cache-Control' => 'no-store, no-cache, must-revalidate, private',
            'Pragma' => 'no-cache',
            'X-Frame-Options' => 'DENY',
            'X-Content-Type-Options' => 'nosniff',
            'Content-Security-Policy' => "default-src 'self'; script-src 'self' 'nonce-{$nonce}'; style-src 'self'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; form-action 'none'; object-src 'none'; base-uri 'self';",
        ];

        $share = $this->shareService->validateShareToken($token, true);
        if ($share === null) {
            $html = $this->view->render('pm.shared_roadmap', [
                'valid' => false,
                'payload' => null,
                'share' => null,
                'appBase' => $appBase,
                'cspNonce' => $nonce,
            ]);
            return Response::html($html, 404, $securityHeaders);
        }

        $projectId = (string)$share['project_id'];
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            $html = $this->view->render('pm.shared_roadmap', [
                'valid' => false,
                'payload' => null,
                'share' => null,
                'appBase' => $appBase,
                'cspNonce' => $nonce,
            ]);
            return Response::html($html, 404, $securityHeaders);
        }

        $taskList = $this->taskRepo->listByProject($projectId, [], 500, 0);
        $tasks = $taskList['tasks'] ?? [];
        $milestones = $this->sprintRepo->listMilestonesByProject($projectId);
        $gantt = $this->planning->buildInteractiveGanttData($projectId);
        $criticalIds = is_array($gantt['critical_path_ids'] ?? null) ? $gantt['critical_path_ids'] : [];

        $payload = $this->shareService->buildSanitizedSharedPayload(
            $project,
            $tasks,
            $milestones,
            (string)$share['scope'],
            $criticalIds
        );

        $html = $this->view->render('pm.shared_roadmap', [
            'valid' => true,
            'payload' => $payload,
            'share' => [
                'scope' => $share['scope'],
                'label' => $share['label'],
                'expires_at' => $share['expires_at'],
            ],
            'appBase' => $appBase,
            'cspNonce' => $nonce,
        ]);

        return Response::html($html, 200, $securityHeaders);
    }

    // ── In-App Notifications API ─────────────────────────────────────────────

    /**
     * GET /api/v1/pm/notifications
     */
    public function listNotifications(Request $req): Response
    {
        $user = $this->requireAuth($req, $err);
        if ($user === null) {
            return $err;
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to view notifications.', [], 403, [], $req->getTraceId());
        }

        $unreadFlag = strtolower(trim($req->getString('unread', '0')));
        $unreadOnly = ($unreadFlag === '1' || $unreadFlag === 'true');
        $limit = max(1, min(200, $req->getInt('limit', 50)));

        $data = $this->shareService->listForUser((string)$user['id'], $unreadOnly, $limit);
        return Response::json($data, 'Notifications retrieved.', 200, [], $req->getTraceId());
    }

    /**
     * POST /api/v1/pm/notifications/read
     * Body: { "notification_id": "ntf_..." } (or empty/null to mark all unread as read)
     */
    public function markNotificationsRead(Request $req): Response
    {
        $user = $this->requireAuth($req, $err);
        if ($user === null) {
            return $err;
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to manage notifications.', [], 403, [], $req->getTraceId());
        }
        if (($csrfErr = $this->verifySessionCsrf($req, $user)) !== null) {
            return $csrfErr;
        }

        $body = $req->getBody();
        $rawId = $body['notification_id'] ?? $body['id'] ?? null;
        $notificationId = (is_string($rawId) && trim($rawId) !== '') ? trim($rawId) : null;

        $count = $this->shareService->markRead((string)$user['id'], $notificationId);

        return Response::json(
            [
                'marked_read' => $count,
                'notification_id' => $notificationId,
            ],
            $notificationId !== null ? 'Notification marked as read.' : 'All notifications marked as read.',
            200,
            [],
            $req->getTraceId()
        );
    }

    // ── Weekly Portfolio Health Digest API ───────────────────────────────────

    /**
     * GET /api/v1/pm/portfolio/digest
     */
    public function weeklyDigest(Request $req): Response
    {
        $user = $this->requireAuth($req, $err);
        if ($user === null) {
            return $err;
        }
        if (!$this->policy->canList($user)) {
            return Response::error('Forbidden: You do not have permission to view portfolio digests.', [], 403, [], $req->getTraceId());
        }

        $isAdmin = $this->policy->isSystemAdmin($user);
        $candidates = $this->projectRepo->listAccessible($user, $isAdmin);
        $userId = (string)($user['id'] ?? '');
        $projects = array_values(array_filter($candidates, function (array $p) use ($user, $userId): bool {
            $pid = (string)($p['id'] ?? '');
            if ($pid === '') {
                return false;
            }
            $membership = $this->projectRepo->getMember($pid, $userId);
            return $this->policy->canViewTasks($user, $p, $membership);
        }));
        $overview = $this->planning->buildPortfolioOverview($projects);
        $digest = $this->shareService->buildWeeklyDigest($overview);

        return Response::json(
            ['digest' => $digest],
            'Weekly portfolio digest generated.',
            200,
            [],
            $req->getTraceId()
        );
    }

    // ── Auth, CSRF & Audit Helpers ───────────────────────────────────────────

    /**
     * @param Response|null $errorResponse
     * @return array<string, mixed>|null
     */
    private function requireAuth(Request $req, ?Response &$errorResponse = null): ?array
    {
        $user = $this->auth->user($req);
        if ($user === null) {
            $errorResponse = Response::error('Unauthorized: Authentication required.', [], 401, [], $req->getTraceId());
            return null;
        }
        $errorResponse = null;
        return $user;
    }

    /**
     * @param array<string, mixed> $user
     */
    private function verifySessionCsrf(Request $req, array $user): ?Response
    {
        if (($user['guard'] ?? '') === 'bearer' || !empty($user['is_agent'])) {
            return null;
        }
        $this->session->start();
        if (!$this->csrf->verifyRequest($req, $this->session->getId(), false)) {
            return Response::error('CSRF token validation failed.', ['csrf' => ['Invalid or missing CSRF token.']], 419, [], $req->getTraceId());
        }
        return null;
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed>|null $old
     * @param array<string, mixed>|null $new
     */
    private function logAudit(
        Request $req,
        array $user,
        string $action,
        string $table,
        string $recordId,
        ?array $old,
        ?array $new
    ): void {
        try {
            $this->audit->log(
                $req->getTraceId(),
                (string)($user['id'] ?? 'SYSTEM'),
                $action,
                $table,
                $recordId,
                $req->getClientIp(),
                $req->getHeader('user-agent', ''),
                $old,
                $new
            );
        } catch (\Throwable) {
        }
    }
}
