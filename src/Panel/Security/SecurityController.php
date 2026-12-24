<?php
declare(strict_types=1);

namespace Nexus\Panel\Security;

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
 * DBPanel Security Center & Admin-Only Host Controls Controller
 *
 * Host-level tuning routes (`fail2ban`, `host/firewall`, `host/sysctl`, `host/packages`)
 * unconditionally invoke `ContextManager::assertAdminOnly()` rejecting BOTH `operator`
 * and `user`/tenant roles with HTTP 403 + immutable `admin.access.denied` audit entry.
 */
class SecurityController
{
    private Auth $auth;
    private SecurityCenterService $svc;
    private ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        SecurityCenterService $svc,
        ContextManager $contextMgr,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->svc = $svc;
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
        return Response::json($this->svc->getOverview($active), 'Security overview retrieved.', 200, [], $request->getTraceId());
    }

    public function saveDomainRules(Request $request, string $domain): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request, false);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $doc = $this->svc->saveDomainRules($domain, $tenantSlug, $body, (string)$user['id'], $request->getTraceId());
            return Response::json(['rule' => $doc], 'Domain security rules saved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function addSshKey(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request, false);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $body['tenant_slug'] = $tenantSlug;
            $doc = $this->svc->addSshKey($body, (string)$user['id'], $request->getTraceId());
            return Response::json(['ssh_key' => $doc], 'SSH authorized key added.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function revokeSshKey(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request, false);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->svc->findSshKeyById($id);
        if ($existing === null) {
            return Response::error('SSH key not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $this->svc->revokeSshKey($id, (string)$user['id'], $request->getTraceId());
            return Response::json(['revoked' => true, 'id' => $id], 'SSH key revoked.', 200, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 404 ? 404 : 403, [], $request->getTraceId());
        }
    }

    public function fail2ban(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request, true);
        if ($err !== null) {
            return $err;
        }
        try {
            $res = $this->svc->runFail2ban($request->getBody(), (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Fail2Ban action executed.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    public function hostFirewall(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request, true);
        if ($err !== null) {
            return $err;
        }
        try {
            $res = $this->svc->applyHostFirewall($request->getBody(), (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Host firewall action processed with rollback snapshot.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    public function hostSysctl(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request, true);
        if ($err !== null) {
            return $err;
        }
        try {
            $res = $this->svc->applyHostSysctl($request->getBody(), (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Host sysctl action processed with rollback snapshot.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    public function hostPackages(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request, true);
        if ($err !== null) {
            return $err;
        }
        try {
            $res = $this->svc->runHostPackages($request->getBody(), (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Host packages action processed with rollback snapshot.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /** @return array{0: ?array<string, mixed>, 1: ?array<string, mixed>, 2: ?Response} */
    private function authorizeMutation(Request $request, bool $adminOnly): array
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
        if ($adminOnly) {
            try {
                $this->contextMgr->assertAdminOnly($active, (string)$user['id'], $request->getTraceId());
            } catch (RuntimeException $e) {
                return [null, null, Response::error($e->getMessage(), [], 403, [], $request->getTraceId())];
            }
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
