<?php
declare(strict_types=1);

namespace Nexus\Panel\Mail;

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
 * DBPanel Tier 2 Mail Stack Controller
 */
class MailController
{
    private Auth $auth;
    private MailStackService $svc;
    private ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        MailStackService $svc,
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
        $onlyTenant = (($active['context_role'] ?? '') === 'user') ? (string)($active['tenant_id'] ?? '') : null;
        return Response::json([
            'mailboxes' => $this->svc->listMailboxes($onlyTenant),
            'domains' => $this->svc->listDomains($onlyTenant),
            'webmail' => $this->svc->getWebmailConfig(),
        ], 'Mail stack state retrieved.', 200, [], $request->getTraceId());
    }

    public function createMailbox(Request $request): Response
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
            $res = $this->svc->createMailbox($body, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Mailbox created and synced.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 404 ? 404 : 403, [], $request->getTraceId());
        }
    }

    public function updateMailbox(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->svc->findMailboxById($id);
        if ($existing === null) {
            return Response::error('Mailbox not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $res = $this->svc->updateMailbox($id, $request->getBody(), (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Mailbox updated and synced.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 404 ? 404 : 403, [], $request->getTraceId());
        }
    }

    public function deleteMailbox(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->svc->findMailboxById($id);
        if ($existing === null) {
            return Response::error('Mailbox not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $res = $this->svc->deleteMailbox($id, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Mailbox deleted and synced.', 200, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 404 ? 404 : 403, [], $request->getTraceId());
        }
    }

    public function saveDomainPolicy(Request $request, string $domain): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $res = $this->svc->saveDomainPolicy($domain, $tenantSlug, $body, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Mail domain policy saved and synced.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function generateDnsPlan(Request $request, string $domain): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $res = $this->svc->generateDnsPlan($domain, $tenantSlug, $body, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'SPF/DKIM/DMARC DNS dry-run plan generated.', 200, [], $request->getTraceId());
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
