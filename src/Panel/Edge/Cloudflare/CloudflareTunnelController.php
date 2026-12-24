<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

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
 * DBPanel Tier 1 Cloudflare Tunnel Controller
 */
class CloudflareTunnelController
{
    private Auth $auth;
    private CloudflareTunnelService $service;
    private CloudflareTunnelRepository $repo;
    private ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;
    /** @var callable|null */
    private $httpTransport;
    /** @var callable|null */
    private $sleepFn;
    /** @var callable|null */
    private $probeFn;

    public function __construct(
        Auth $auth,
        CloudflareTunnelService $service,
        CloudflareTunnelRepository $repo,
        ContextManager $contextMgr,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null,
        ?callable $httpTransport = null,
        ?callable $sleepFn = null,
        ?callable $probeFn = null
    ) {
        $this->auth = $auth;
        $this->service = $service;
        $this->repo = $repo;
        $this->contextMgr = $contextMgr;
        $this->jwtService = $jwtService;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->httpTransport = $httpTransport;
        $this->sleepFn = $sleepFn;
        $this->probeFn = $probeFn;
    }

    /**
     * GET /api/v1/edge/cloudflare/tunnels
     */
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
        return Response::json(['tunnels' => $this->repo->listAll($onlyTenant)], 'Cloudflare tunnels retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/edge/cloudflare/tunnels/preflight
     */
    public function preflight(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }
        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }
        $probe = CloudflareTunnelService::probeConnectivity($this->probeFn);
        return Response::json($probe, 'Outbound port 7844 preflight completed.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/edge/cloudflare/tunnels
     */
    public function store(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }
        if (($csrfErr = $this->verifyMutationCsrf($request, $user)) !== null) {
            return $csrfErr;
        }
        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $tenantId = trim((string)($body['tenant_id'] ?? ($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantId, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        try {
            $res = $this->service->createTunnel(
                trim((string)($body['token_secret_id'] ?? '')),
                trim((string)($body['account_id'] ?? '')),
                $tenantId,
                trim((string)($body['name'] ?? '')),
                (string)($user['id'] ?? 'unknown'),
                $request->getTraceId(),
                $this->httpTransport,
                $this->sleepFn
            );
            return Response::json($res, 'Cloudflare tunnel provisioned.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['tunnel' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (CloudflareApiException $e) {
            return Response::error($e->getMessage(), ['cloudflare' => [$e->toPublicArray()]], 502, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [404, 422, 502], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/edge/cloudflare/tunnels/{id}
     */
    public function show(Request $request, string $id): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }
        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $existing = $this->repo->findById($id);
        if ($existing === null) {
            return Response::error('Tunnel not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)($existing['tenant_id'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
            $res = $this->service->inspectTunnel($id, (string)($user['id'] ?? 'unknown'), $request->getTraceId(), $this->httpTransport, $this->sleepFn);
            return Response::json($res, 'Cloudflare tunnel status retrieved.', 200, [], $request->getTraceId());
        } catch (CloudflareApiException $e) {
            return Response::error($e->getMessage(), ['cloudflare' => [$e->toPublicArray()]], 502, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [403, 404, 422], true) ? $e->getCode() : 403;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }
    }

    /**
     * PUT /api/v1/edge/cloudflare/tunnels/{id}/routes
     */
    public function updateRoutes(Request $request, string $id): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }
        if (($csrfErr = $this->verifyMutationCsrf($request, $user)) !== null) {
            return $csrfErr;
        }
        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $existing = $this->repo->findById($id);
        if ($existing === null) {
            return Response::error('Tunnel not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)($existing['tenant_id'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $routes = is_array($body['routes'] ?? null) ? $body['routes'] : [];
        try {
            $res = $this->service->updateRoutes($id, $routes, (string)($user['id'] ?? 'unknown'), $request->getTraceId(), $this->httpTransport, $this->sleepFn);
            return Response::json($res, 'Cloudflare tunnel ingress routes updated.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['routes' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (CloudflareApiException $e) {
            return Response::error($e->getMessage(), ['cloudflare' => [$e->toPublicArray()]], 502, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [404, 422], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }
    }

    /**
     * DELETE /api/v1/edge/cloudflare/tunnels/{id}
     */
    public function destroy(Request $request, string $id): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }
        if (($csrfErr = $this->verifyMutationCsrf($request, $user)) !== null) {
            return $csrfErr;
        }
        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $existing = $this->repo->findById($id);
        if ($existing === null) {
            return Response::error('Tunnel not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)($existing['tenant_id'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
            $res = $this->service->deleteTunnel($id, (string)($user['id'] ?? 'unknown'), $request->getTraceId(), $this->httpTransport, $this->sleepFn);
            return Response::json($res, 'Cloudflare tunnel deleted.', 200, [], $request->getTraceId());
        } catch (CloudflareApiException $e) {
            return Response::error($e->getMessage(), ['cloudflare' => [$e->toPublicArray()]], 502, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [403, 404, 422], true) ? $e->getCode() : 403;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    private function authenticate(Request $request): ?array
    {
        $bearer = $request->getBearerToken();
        if ($bearer !== null && $this->jwtService !== null) {
            $claims = $this->jwtService->verify($bearer);
            if ($claims !== null) {
                return [
                    'id' => (string)$claims['sub'],
                    'roles' => array_values((array)($claims['roles'] ?? ['Member'])),
                    'guard' => 'jwt',
                    'jwt_claims' => $claims,
                ];
            }
        }
        return $this->auth->user($request);
    }

    /**
     * @param array<string, mixed> $user
     */
    private function verifyMutationCsrf(Request $request, array $user): ?Response
    {
        $guard = (string)($user['guard'] ?? 'session');
        if ($guard !== 'session' || $this->csrf === null) {
            return null;
        }
        $token = (string)($request->getHeader('X-CSRF-Token') ?? '');
        $sessionId = $this->session?->getId() ?? '';
        if ($token === '' || !$this->csrf->validateToken($token, $sessionId !== '' ? $sessionId : null)) {
            return Response::error('CSRF token missing or invalid.', [], 419, [], $request->getTraceId());
        }
        return null;
    }
}
