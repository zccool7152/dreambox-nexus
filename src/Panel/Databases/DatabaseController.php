<?php
declare(strict_types=1);

namespace Nexus\Panel\Databases;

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
 * DBPanel Tenant Database Management Controller
 */
class DatabaseController
{
    private Auth $auth;
    private DatabaseManager $mgr;
    private ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        DatabaseManager $mgr,
        ContextManager $contextMgr,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->mgr = $mgr;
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
        $onlyTenant = (($active['context_role'] ?? '') === 'user') ? (string)($active['tenant_id'] ?? '') : null;
        return Response::json([
            'databases' => $this->mgr->listAll($onlyTenant),
            'engines' => DatabaseManager::detectEngines(),
        ], 'Databases retrieved.', 200, [], $request->getTraceId());
    }

    public function store(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $body['tenant_slug'] = $tenantSlug;
            $res = $this->mgr->provisionDatabase($body, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Database provisioned.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function updateAllowlist(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->mgr->findById($id);
        if ($existing === null) {
            return Response::error('Database not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $updated = $this->mgr->updateAllowlist($id, $request->getBody()['allowlist'] ?? ['localhost'], (string)$user['id'], $request->getTraceId());
            return Response::json(['database' => $updated], 'Remote IP allowlist updated.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 404 ? 404 : 403, [], $request->getTraceId());
        }
    }

    public function rotatePassword(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->mgr->findById($id);
        if ($existing === null) {
            return Response::error('Database not found.', [], 404, [], $request->getTraceId());
        }
        $body = $request->getBody();
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $res = $this->mgr->rotatePassword($id, isset($body['password']) ? (string)$body['password'] : null, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Database password rotated.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 404 ? 404 : 403, [], $request->getTraceId());
        }
    }

    public function dump(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->mgr->findById($id);
        if ($existing === null) {
            return Response::error('Database not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $res = $this->mgr->dumpDatabase($id, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Logical 0600 dump created.', 200, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 404 ? 404 : 403, [], $request->getTraceId());
        }
    }

    public function restore(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->mgr->findById($id);
        if ($existing === null) {
            return Response::error('Database not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $res = $this->mgr->restoreDump($id, (string)($request->getBody()['filename'] ?? ''), (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Logical dump restored.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 404 ? 404 : 403, [], $request->getTraceId());
        }
    }

    public function destroy(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->mgr->findById($id);
        if ($existing === null) {
            return Response::error('Database not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $this->mgr->dropDatabase($id, (string)$user['id'], $request->getTraceId());
            return Response::json(['deleted' => true, 'id' => $id], 'Database dropped.', 200, [], $request->getTraceId());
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
