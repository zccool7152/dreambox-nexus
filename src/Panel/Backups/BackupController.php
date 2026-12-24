<?php
declare(strict_types=1);

namespace Nexus\Panel\Backups;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Panel\ContextManager;
use Nexus\Panel\PanelJwtService;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Scheduled Incremental Backup & Guided Restore Controller
 */
class BackupController
{
    private Auth $auth;
    private BackupEngine $engine;
    private ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        BackupEngine $engine,
        ContextManager $contextMgr,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->engine = $engine;
        $this->contextMgr = $contextMgr;
        $this->jwtService = $jwtService;
        $this->csrf = $csrf;
        $this->session = $session;
    }

    public function index(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }
        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }
        return Response::json($this->engine->getOverview($active), 'Backups overview retrieved.', 200, [], $request->getTraceId());
    }

    public function create(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantId = strtolower(trim((string)($body['tenant_id'] ?? ($active['tenant_id'] ?? ''))));
        try {
            if ($tenantId === 'system') {
                $this->contextMgr->assertAdminOnly($active, (string)$user['id'], $request->getTraceId());
            } else {
                $this->contextMgr->assertTenantAccess($active, $tenantId, (string)$user['id'], $request->getTraceId());
            }
            $body['tenant_id'] = $tenantId;
            $doc = $this->engine->createBackup($body, (string)$user['id'], $request->getTraceId());
            return Response::json(['backup' => $doc], 'Encrypted backup created.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 422 ? 422 : 403, [], $request->getTraceId());
        }
    }

    public function verify(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->engine->findBackupById($id);
        if ($existing === null) {
            return Response::error('Backup not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $tid = (string)$existing['tenant_id'];
            if ($tid === 'system') {
                $this->contextMgr->assertAdminOnly($active, (string)$user['id'], $request->getTraceId());
            } else {
                $this->contextMgr->assertTenantAccess($active, $tid, (string)$user['id'], $request->getTraceId());
            }
            $res = $this->engine->verifyBackup($id, (string)$user['id'], $request->getTraceId());
            return Response::json($res, $res['valid'] ? 'Backup integrity verified.' : 'Backup integrity verification failed.', $res['valid'] ? 200 : 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function restore(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->engine->findBackupById($id);
        if ($existing === null) {
            return Response::error('Backup not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $tid = (string)$existing['tenant_id'];
            if ($tid === 'system') {
                $this->contextMgr->assertAdminOnly($active, (string)$user['id'], $request->getTraceId());
            } else {
                $this->contextMgr->assertTenantAccess($active, $tid, (string)$user['id'], $request->getTraceId());
            }
            $components = (array)($request->getBody()['components'] ?? BackupEngine::VALID_COMPONENTS);
            $res = $this->engine->restoreBackup($id, $components, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Granular restore completed cleanly.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = (int)$e->getCode();
            return Response::error($e->getMessage(), [], $code === 422 ? 422 : ($code === 404 ? 404 : 403), [], $request->getTraceId());
        }
    }

    public function saveTarget(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantId = strtolower(trim((string)($body['tenant_id'] ?? ($active['tenant_id'] ?? 'global'))));
        try {
            if ($tenantId === 'global') {
                $this->contextMgr->assertAdminOnly($active, (string)$user['id'], $request->getTraceId());
            } else {
                $this->contextMgr->assertTenantAccess($active, $tenantId, (string)$user['id'], $request->getTraceId());
            }
            $body['tenant_id'] = $tenantId;
            $doc = $this->engine->saveTarget($body, (string)$user['id'], $request->getTraceId());
            return Response::json(['target' => $doc], 'Backup storage target saved.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function saveSchedule(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantId = strtolower(trim((string)($body['tenant_id'] ?? ($active['tenant_id'] ?? ''))));
        try {
            if ($tenantId === 'system') {
                $this->contextMgr->assertAdminOnly($active, (string)$user['id'], $request->getTraceId());
            } else {
                $this->contextMgr->assertTenantAccess($active, $tenantId, (string)$user['id'], $request->getTraceId());
            }
            $body['tenant_id'] = $tenantId;
            $doc = $this->engine->saveSchedule($body, (string)$user['id'], $request->getTraceId());
            return Response::json(['schedule' => $doc], 'Backup schedule saved.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    /** @return array{0: ?array<string, mixed>, 1: ?array<string, mixed>, 2: ?Response} */
    private function authorizeMutation(Request $request): array
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return [null, null, Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId())];
        }
        if (($user['guard'] ?? 'session') === 'session' && $this->csrf !== null) {
            $token = (string)($request->getHeader('X-CSRF-Token') ?? '');
            $sessionId = $this->session?->getId() ?? '';
            if ($token === '' || !$this->csrf->validateToken($token, $sessionId !== '' ? $sessionId : null)) {
                return [null, null, Response::error('CSRF token missing or invalid.', [], 419, [], $request->getTraceId())];
            }
        }
        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return [null, null, Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId())];
        }
        return [$user, $active, null];
    }

    /** @return array<string, mixed>|null */
    private function authenticate(Request $request): ?array
    {
        $bearer = $request->getBearerToken();
        if ($bearer !== null && $this->jwtService !== null) {
            $claims = $this->jwtService->verify($bearer);
            if ($claims !== null) {
                return ['id' => (string)$claims['sub'], 'roles' => array_values((array)($claims['roles'] ?? ['Member'])), 'guard' => 'jwt', 'jwt_claims' => $claims];
            }
        }
        return $this->auth->user($request);
    }
}
