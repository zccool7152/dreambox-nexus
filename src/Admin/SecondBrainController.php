<?php
declare(strict_types=1);

namespace Nexus\Admin;

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Auth\UserRepository;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Security\Csrf;
use Nexus\Security\Headers;
use Nexus\Security\Session;
use Nexus\Security\Validator;
use Nexus\View\View;

/**
 * Dreambox Nexus Admin Controller: Second Brain Database Monitor & Manager
 *
 * Proxies telemetry, full document/KV-state browsing, hybrid search testing,
 * and audited CRUD operations against the remote second-brain-mcp Admin API.
 */
class SecondBrainController
{
    private Auth $auth;
    private UserRepository $userRepo;
    private RoleManager $roleMgr;
    private ?Database $db;
    private View $view;
    private Csrf $csrf;
    private ?Session $session;
    private SecondBrainClient $client;

    public function __construct(
        Auth $auth,
        UserRepository $userRepo,
        RoleManager $roleMgr,
        ?Database $db,
        View $view,
        Csrf $csrf,
        ?Session $session = null,
        ?SecondBrainClient $client = null
    ) {
        $this->auth = $auth;
        $this->userRepo = $userRepo;
        $this->roleMgr = $roleMgr;
        $this->db = $db;
        $this->view = $view;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->client = $client ?? new SecondBrainClient();
    }

    public function index(Request $request): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'second_brain.view', false);
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }
        $currentUser = $authCtx['user'];

        if ($this->session !== null) {
            $this->session->start();
        }

        $configured = $this->client->isConfigured();
        $canManage = $this->roleMgr->userHasPermission($currentUser, 'second_brain.manage');
        $overview = $this->buildOverviewPayload();

        $html = $this->view->render('admin.second_brain', [
            'appBase' => Request::getAppBase(),
            'currentUser' => $currentUser,
            'canManage' => $canManage,
            'configured' => $configured,
            'endpointHost' => $this->client->getBaseUrl(),
            'overview' => $overview,
            'csrfToken' => $this->csrf->generate($this->session?->getId()),
            'nonce' => Headers::getNonce(),
        ]);

        return Response::html($html);
    }

    public function overview(Request $request): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'second_brain.view', true);
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }

        return Response::json(
            $this->buildOverviewPayload(),
            'Second Brain overview telemetry retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    public function listDocs(Request $request): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'second_brain.view', true);
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }

        $limit = $this->clampInt($request->get('limit', 100), 1, 200, 100);
        $offset = $this->clampInt($request->get('offset', 0), 0, 100000, 0);
        $q = trim((string)$request->get('q', ''));
        $tag = trim((string)$request->get('tag', ''));

        $res = $this->client->listDocs($limit, $offset, $q, $tag);
        if (!$res['ok']) {
            return Response::error(
                $res['error'] ?? 'Failed to list Second Brain documents.',
                ['upstream' => [$res['error'] ?? 'Upstream error']],
                $this->normalizeUpstreamStatus($res['status']),
                [],
                $request->getTraceId()
            );
        }

        return Response::json(
            array_merge($res['data'] ?? [], ['latency_ms' => $res['latency_ms']]),
            'Second Brain documents retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    public function showDoc(Request $request, string $id): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'second_brain.view', true);
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }

        if (!ctype_digit($id) || (int)$id < 1) {
            return Response::error(
                'Invalid document ID.',
                ['id' => ['Document ID must be a positive integer.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $res = $this->client->getDoc((int)$id);
        if (!$res['ok']) {
            $status = $res['status'] === 404 ? 404 : $this->normalizeUpstreamStatus($res['status']);
            return Response::error(
                $res['status'] === 404 ? 'Document not found.' : ($res['error'] ?? 'Failed to fetch document.'),
                [],
                $status,
                [],
                $request->getTraceId()
            );
        }

        return Response::json(
            array_merge($res['data'] ?? [], ['latency_ms' => $res['latency_ms']]),
            'Second Brain document retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    public function saveDoc(Request $request): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'second_brain.manage', true);
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }
        $currentUser = $authCtx['user'];

        $csrfErr = $this->verifyCsrf($request, $currentUser);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $input = $this->readInput($request);
        $title = trim((string)($input['title'] ?? ''));
        $body = (string)($input['body'] ?? '');
        $tags = $this->normalizeTags($input['tags'] ?? []);
        $overwrite = filter_var($input['overwrite'] ?? false, FILTER_VALIDATE_BOOLEAN);

        $errors = [];
        $validator = Validator::make(['title' => $title, 'body' => trim($body)], [
            'title' => 'required|min:1|max:240',
            'body' => 'required|min:1',
        ]);
        if ($validator->fails()) {
            $errors = $validator->errors();
        }
        if ($errors !== []) {
            return Response::error('Validation failed.', $errors, 422, [], $request->getTraceId());
        }

        $res = $this->client->saveDoc($title, $body, $tags, $overwrite);
        if (!$res['ok']) {
            $status = $res['status'] === 409 ? 409 : $this->normalizeUpstreamStatus($res['status']);
            return Response::error(
                $res['status'] === 409 ? 'A document with that exact title already exists. Enable overwrite to replace.' : ($res['error'] ?? 'Failed to save document.'),
                [],
                $status,
                [],
                $request->getTraceId()
            );
        }

        $docData = $res['data'] ?? [];
        $docId = isset($docData['id']) ? (string)$docData['id'] : null;

        // Log metadata only — never write raw document body into audit logs
        $this->recordAudit(
            $request,
            (string)$currentUser['id'],
            'SECOND_BRAIN_DOC_SAVED',
            'second_brain_doc',
            $docId,
            [
                'status' => $docData['status'] ?? 'ok',
                'title' => $title,
                'tags' => $tags,
                'overwrite' => $overwrite,
                'body_bytes' => strlen($body),
            ]
        );

        $httpStatus = ($docData['status'] ?? '') === 'created' ? 201 : 200;
        return Response::json($docData, 'Second Brain document saved.', $httpStatus, [], $request->getTraceId());
    }

    public function deleteDoc(Request $request, string $id): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'second_brain.manage', true);
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }
        $currentUser = $authCtx['user'];

        $csrfErr = $this->verifyCsrf($request, $currentUser);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        if (!ctype_digit($id) || (int)$id < 1) {
            return Response::error(
                'Invalid document ID.',
                ['id' => ['Document ID must be a positive integer.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $res = $this->client->deleteDoc((int)$id);
        if (!$res['ok']) {
            $status = $res['status'] === 404 ? 404 : $this->normalizeUpstreamStatus($res['status']);
            return Response::error(
                $res['status'] === 404 ? 'Document not found.' : ($res['error'] ?? 'Failed to delete document.'),
                [],
                $status,
                [],
                $request->getTraceId()
            );
        }

        $docData = $res['data'] ?? [];
        $this->recordAudit(
            $request,
            (string)$currentUser['id'],
            'SECOND_BRAIN_DOC_DELETED',
            'second_brain_doc',
            $id,
            ['title' => (string)($docData['title'] ?? '')]
        );

        return Response::json($docData, 'Second Brain document deleted.', 200, [], $request->getTraceId());
    }

    public function listState(Request $request): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'second_brain.view', true);
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }

        $limit = $this->clampInt($request->get('limit', 200), 1, 500, 200);
        $offset = $this->clampInt($request->get('offset', 0), 0, 100000, 0);
        $prefix = trim((string)$request->get('prefix', ''));
        $tag = trim((string)$request->get('tag', ''));

        $res = $this->client->listState($limit, $offset, $prefix, $tag);
        if (!$res['ok']) {
            return Response::error(
                $res['error'] ?? 'Failed to list Second Brain state entries.',
                [],
                $this->normalizeUpstreamStatus($res['status']),
                [],
                $request->getTraceId()
            );
        }

        return Response::json(
            array_merge($res['data'] ?? [], ['latency_ms' => $res['latency_ms']]),
            'Second Brain state entries retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    public function saveState(Request $request): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'second_brain.manage', true);
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }
        $currentUser = $authCtx['user'];

        $csrfErr = $this->verifyCsrf($request, $currentUser);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $input = $this->readInput($request);
        $key = trim((string)($input['key'] ?? ''));
        $value = (string)($input['value'] ?? '');
        $tags = $this->normalizeTags($input['tags'] ?? []);

        $validator = Validator::make(['key' => $key], [
            'key' => 'required|min:1|max:200',
        ]);
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $request->getTraceId());
        }

        $res = $this->client->saveState($key, $value, $tags);
        if (!$res['ok']) {
            return Response::error(
                $res['error'] ?? 'Failed to save state entry.',
                [],
                $this->normalizeUpstreamStatus($res['status']),
                [],
                $request->getTraceId()
            );
        }

        // Log metadata only — never write raw KV value into audit logs
        $this->recordAudit(
            $request,
            (string)$currentUser['id'],
            'SECOND_BRAIN_STATE_SAVED',
            'second_brain_state',
            $key,
            [
                'key' => $key,
                'tags' => $tags,
                'value_bytes' => strlen($value),
            ]
        );

        return Response::json($res['data'] ?? [], 'Second Brain state saved.', 200, [], $request->getTraceId());
    }

    public function deleteState(Request $request): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'second_brain.manage', true);
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }
        $currentUser = $authCtx['user'];

        $csrfErr = $this->verifyCsrf($request, $currentUser);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $input = $this->readInput($request);
        $key = trim((string)($request->get('key', '') ?: ($input['key'] ?? '')));
        if ($key === '') {
            return Response::error(
                'Validation failed.',
                ['key' => ['State key is required.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $res = $this->client->deleteState($key);
        if (!$res['ok']) {
            $status = $res['status'] === 404 ? 404 : $this->normalizeUpstreamStatus($res['status']);
            return Response::error(
                $res['status'] === 404 ? 'State key not found.' : ($res['error'] ?? 'Failed to delete state key.'),
                [],
                $status,
                [],
                $request->getTraceId()
            );
        }

        $this->recordAudit(
            $request,
            (string)$currentUser['id'],
            'SECOND_BRAIN_STATE_DELETED',
            'second_brain_state',
            $key,
            ['key' => $key]
        );

        return Response::json($res['data'] ?? [], 'Second Brain state key deleted.', 200, [], $request->getTraceId());
    }

    public function search(Request $request): Response
    {
        $authCtx = $this->authorizeOrRespond($request, 'second_brain.view', true);
        if ($authCtx['error'] !== null) {
            return $authCtx['error'];
        }
        $currentUser = $authCtx['user'];

        $csrfErr = $this->verifyCsrf($request, $currentUser);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $input = $this->readInput($request);
        $query = trim((string)($input['query'] ?? ''));
        $limit = $this->clampInt($input['limit'] ?? 8, 1, 50, 8);

        if ($query === '') {
            return Response::error(
                'Validation failed.',
                ['query' => ['Search query is required.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        $res = $this->client->search($query, $limit);
        if (!$res['ok']) {
            return Response::error(
                $res['error'] ?? 'Second Brain search failed.',
                [],
                $this->normalizeUpstreamStatus($res['status']),
                [],
                $request->getTraceId()
            );
        }

        return Response::json(
            array_merge($res['data'] ?? [], ['roundtrip_ms' => $res['latency_ms']]),
            'Second Brain search completed.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function buildOverviewPayload(): array
    {
        $configured = $this->client->isConfigured();
        $health = null;
        $stats = null;
        $error = null;

        if ($configured) {
            $health = $this->client->health();
            $stats = $this->client->stats();
            if (!$stats['ok']) {
                $error = $stats['error'];
            }
        }

        return [
            'configured' => $configured,
            'endpoint' => $this->client->getBaseUrl(),
            'health' => $health,
            'stats' => ($stats !== null && $stats['ok']) ? $stats['data'] : null,
            'stats_latency_ms' => $stats !== null ? $stats['latency_ms'] : null,
            'error' => $error,
            'recent_audit' => $this->fetchRecentBrainAudit(15),
        ];
    }

    /**
     * @return array{user: ?array, error: ?Response}
     */
    private function authorizeOrRespond(Request $request, string $permission, bool $forceJson): array
    {
        $appBase = Request::getAppBase();
        $asJson = $forceJson || $request->wantsJson();
        $user = $this->auth->user($request);

        if ($user === null) {
            return [
                'user' => null,
                'error' => $asJson
                    ? Response::error('Authentication required.', 401, 'UNAUTHORIZED', [], $request->getTraceId())
                    : Response::redirect($appBase . '/auth/login/'),
            ];
        }

        $fresh = $this->userRepo->findById((string)$user['id']);
        if ($fresh === null || ($fresh['status'] ?? '') !== 'active') {
            $this->auth->logout();
            return [
                'user' => null,
                'error' => $asJson
                    ? Response::error('Authentication required.', 401, 'UNAUTHORIZED', [], $request->getTraceId())
                    : Response::redirect($appBase . '/auth/login/'),
            ];
        }

        $verified = array_merge(UserRepository::toPublicArray($fresh), ['guard' => $user['guard'] ?? 'session']);
        if (!empty($verified['must_change_password'])) {
            return [
                'user' => null,
                'error' => $asJson
                    ? Response::error('First-time authentication: password rotation required.', 403, 'PASSWORD_CHANGE_REQUIRED', [], $request->getTraceId())
                    : Response::redirect($appBase . '/auth/password/change/'),
            ];
        }

        if (!$this->roleMgr->userHasPermission($verified, $permission)) {
            return [
                'user' => null,
                'error' => $asJson
                    ? Response::error('Forbidden: ' . $permission . ' permission required.', 403, 'FORBIDDEN', [], $request->getTraceId())
                    : Response::html(
                        '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1><p>Insufficient permissions (' . htmlspecialchars($permission, ENT_QUOTES, 'UTF-8') . ' required).</p></body></html>',
                        403
                    ),
            ];
        }

        return ['user' => $verified, 'error' => null];
    }

    private function verifyCsrf(Request $request, array $actor): ?Response
    {
        if ($this->session !== null) {
            $this->session->start();
        }
        $sessionId = $this->session ? $this->session->getId() : '';
        $allowBearer = ($actor['guard'] ?? '') === 'bearer';
        if (!$this->csrf->verifyRequest($request, $sessionId, $allowBearer)) {
            return Response::error('CSRF token validation failed.', 419, 'CSRF_INVALID', [], $request->getTraceId());
        }
        return null;
    }

    /**
     * @return array<string, mixed>
     */
    private function readInput(Request $request): array
    {
        $body = $request->getBody();
        if (is_array($body) && $body !== []) {
            return $body;
        }
        $raw = $request->getRawBody();
        if ($raw !== '') {
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }
        return [];
    }

    /**
     * @return list<string>
     */
    private function normalizeTags(mixed $raw): array
    {
        $parts = is_array($raw) ? $raw : (is_string($raw) ? explode(',', $raw) : []);
        $seen = [];
        $tags = [];
        foreach ($parts as $part) {
            $t = trim((string)$part);
            if ($t === '' || strlen($t) > 64) {
                continue;
            }
            $k = strtolower($t);
            if (!isset($seen[$k])) {
                $seen[$k] = true;
                $tags[] = $t;
            }
        }
        return $tags;
    }

    private function clampInt(mixed $value, int $min, int $max, int $default): int
    {
        if (!is_numeric($value)) {
            return $default;
        }
        return max($min, min($max, (int)$value));
    }

    private function normalizeUpstreamStatus(int $status): int
    {
        if ($status === 503) {
            return 503;
        }
        if ($status >= 400 && $status < 500) {
            return $status;
        }
        return 502;
    }

    /**
     * @param array<string, mixed> $after
     */
    private function recordAudit(
        Request $request,
        string $userId,
        string $action,
        string $resource,
        ?string $resourceId,
        array $after
    ): void {
        if ($this->db === null) {
            return;
        }
        $auditLogger = new AuditLogger($this->db);
        $auditLogger->log(
            $request->getTraceId(),
            $userId,
            $action,
            $resource,
            $resourceId,
            $request->getClientIp(),
            $request->getUserAgent(),
            null,
            $after
        );
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function fetchRecentBrainAudit(int $limit = 15): array
    {
        if ($this->db === null) {
            return [];
        }
        $auditLogger = new AuditLogger($this->db);
        $logs = $auditLogger->getRecentLogs(60);
        $filtered = array_values(array_filter(
            $logs,
            static fn(array $l): bool => str_starts_with((string)($l['action'] ?? ''), 'SECOND_BRAIN_')
        ));
        return array_slice($filtered, 0, $limit);
    }
}
