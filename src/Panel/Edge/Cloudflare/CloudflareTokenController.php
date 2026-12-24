<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\ContextManager;
use Nexus\Panel\PanelJwtService;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Tier 0/1 Cloudflare Scoped Bearer Token Controller
 *
 * Exposes metadata-only lifecycle endpoints for encrypted Cloudflare API tokens
 * and live verification without ever returning plaintext token material.
 */
class CloudflareTokenController
{
    private Auth $auth;
    private CloudflareTokenVault $tokenVault;
    private ContextManager $contextMgr;
    private ?AuditLedger $audit;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;
    /** @var callable|null */
    private $httpTransport;
    /** @var callable|null */
    private $sleepFn;

    public function __construct(
        Auth $auth,
        CloudflareTokenVault $tokenVault,
        ContextManager $contextMgr,
        ?AuditLedger $audit = null,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null,
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
    ) {
        $this->auth = $auth;
        $this->tokenVault = $tokenVault;
        $this->contextMgr = $contextMgr;
        $this->audit = $audit;
        $this->jwtService = $jwtService;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->httpTransport = $httpTransport;
        $this->sleepFn = $sleepFn;
    }

    /**
     * GET /api/v1/edge/cloudflare/tokens — List metadata-only scoped tokens.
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
        return Response::json(
            [
                'tokens' => $this->tokenVault->listTokens($onlyTenant),
                'allowed_scopes' => CloudflareTokenVault::ALLOWED_SCOPES,
            ],
            'Cloudflare scoped tokens retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/edge/cloudflare/tokens — Store encrypted scoped Bearer token.
     */
    public function store(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }
        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $tenantId = trim((string)($body['tenant_id'] ?? ($active['tenant_id'] ?? 'global')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantId, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body['tenant_id'] = $tenantId;
        try {
            $tokenMeta = $this->tokenVault->storeToken($body, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
            return Response::json(['token' => $tokenMeta], 'Cloudflare scoped Bearer token encrypted and stored.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['token' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 409, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/edge/cloudflare/tokens/{id}/verify — Verify token live via in-memory decryption.
     */
    public function verify(Request $request, string $id): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }
        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $meta = $this->tokenVault->findToken($id);
        if ($meta === null) {
            return Response::error('Cloudflare token not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)($meta['tenant_id'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $accountId = isset($body['account_id']) ? trim((string)$body['account_id']) : null;
        $actor = (string)($user['id'] ?? 'unknown');

        try {
            $client = $this->tokenVault->getClientForToken($id, $actor, $request->getTraceId(), $this->httpTransport, $this->sleepFn);
            $cfRes = $client->verifyToken($accountId !== '' ? $accountId : null);
            $status = is_array($cfRes['result'] ?? null) ? (string)($cfRes['result']['status'] ?? 'active') : 'active';

            $this->audit?->record([
                'actor' => $actor,
                'action' => 'cloudflare.token.verify',
                'target' => "secret:{$id}",
                'diff' => ['cf_status' => $status, 'ray_id' => $cfRes['ray_id']],
                'syntax_check' => 'n/a',
                'exit_code' => 0,
                'trace_id' => $request->getTraceId(),
                'tier' => 1,
            ]);

            return Response::json(
                [
                    'token_id' => $id,
                    'status' => $status,
                    'ray_id' => $cfRes['ray_id'],
                    'http_status' => $cfRes['http_status'],
                    'verified' => $status === 'active',
                ],
                'Cloudflare token verified.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (CloudflareApiException $e) {
            $code = ($e->getHttpStatus() >= 400 && $e->getHttpStatus() < 500) ? 422 : 502;
            return Response::error($e->getMessage(), ['cloudflare' => [$e->toPublicArray()]], $code, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [404, 422], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/edge/cloudflare/tokens/{id}/rotate — Rotate encrypted token value.
     */
    public function rotate(Request $request, string $id): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }
        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $meta = $this->tokenVault->findToken($id);
        if ($meta === null) {
            return Response::error('Cloudflare token not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)($meta['tenant_id'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $newVal = (string)($body['value'] ?? ($body['token'] ?? ''));
        $newExp = isset($body['expires_at']) ? (string)$body['expires_at'] : null;

        try {
            $rotated = $this->tokenVault->rotateToken($id, $newVal, (string)($user['id'] ?? 'unknown'), $newExp, $request->getTraceId());
            return Response::json(['token' => $rotated], 'Cloudflare token rotated.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['token' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 404 ? 404 : 422, [], $request->getTraceId());
        }
    }

    /**
     * DELETE /api/v1/edge/cloudflare/tokens/{id} — Revoke and wipe ciphertext.
     */
    public function revoke(Request $request, string $id): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId());
        }
        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $meta = $this->tokenVault->findToken($id);
        if ($meta === null) {
            return Response::error('Cloudflare token not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)($meta['tenant_id'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $revoked = $this->tokenVault->revokeToken($id, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        return Response::json(['token' => $revoked], 'Cloudflare token revoked and ciphertext wiped.', 200, [], $request->getTraceId());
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
