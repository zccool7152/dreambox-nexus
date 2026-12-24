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
 * DBPanel Tier 1 Horizontal Auto-Scaling & Cloudflare LB Pool Controller
 */
class PoolScalerController
{
    private Auth $auth;
    private PoolScaler $scaler;
    private ScalingPolicyRepository $repo;
    private ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;
    /** @var callable|null */
    private $httpTransport;
    /** @var callable|null */
    private $sleepFn;

    public function __construct(
        Auth $auth,
        PoolScaler $scaler,
        ScalingPolicyRepository $repo,
        ContextManager $contextMgr,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null,
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
    ) {
        $this->auth = $auth;
        $this->scaler = $scaler;
        $this->repo = $repo;
        $this->contextMgr = $contextMgr;
        $this->jwtService = $jwtService;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->httpTransport = $httpTransport;
        $this->sleepFn = $sleepFn;
    }

    /**
     * GET /api/v1/edge/cloudflare/pools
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
        return Response::json(['policies' => $this->repo->listAll($onlyTenant)], 'Scaling policies retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/edge/cloudflare/pools/policies
     */
    public function savePolicy(Request $request): Response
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
        $body['tenant_id'] = $tenantId;
        try {
            $policy = $this->scaler->savePolicy($body, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
            return Response::json(['policy' => $policy], 'Scaling policy saved.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['policy' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [404, 422], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/edge/cloudflare/pools/scale
     */
    public function scale(Request $request): Response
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
        $policyId = trim((string)($body['policy_id'] ?? ''));
        $existing = $this->repo->findById($policyId);
        if ($existing === null) {
            return Response::error('Scaling policy not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)($existing['tenant_id'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        try {
            $res = $this->scaler->scalePool($body, (string)($user['id'] ?? 'unknown'), $request->getTraceId(), $this->httpTransport, $this->sleepFn);
            $msg = !empty($res['scaled']) ? 'Cloudflare LB pool scaled.' : 'Scaling skipped (' . (string)($res['reason'] ?? 'no_change') . ').';
            return Response::json($res, $msg, 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['scale' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (CloudflareApiException $e) {
            return Response::error($e->getMessage(), ['cloudflare' => [$e->toPublicArray()]], 502, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [404, 422], true) ? $e->getCode() : 500;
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
