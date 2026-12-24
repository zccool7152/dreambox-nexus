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
 * DBPanel Tier 1 Cloudflare DNS Reconciliation & DDNS Controller
 */
class CloudflareDnsController
{
    private Auth $auth;
    private CloudflareDnsService $service;
    private CloudflareDnsRepository $repo;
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
        CloudflareDnsService $service,
        CloudflareDnsRepository $repo,
        ContextManager $contextMgr,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null,
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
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
    }

    /**
     * GET /api/v1/edge/cloudflare/dns/records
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
        $zoneId = trim($request->getString('zone_id', ''));

        return Response::json(
            [
                'records' => $this->repo->listRecords($onlyTenant, $zoneId !== '' ? $zoneId : null),
                'jobs' => $this->repo->listSyncJobs($onlyTenant, 25),
            ],
            'Cloudflare DNS records and sync history retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/edge/cloudflare/dns/sync
     */
    public function sync(Request $request): Response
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

        $records = is_array($body['records'] ?? null) ? $body['records'] : [];
        $options = [
            'dry_run' => array_key_exists('dry_run', $body) ? (bool)$body['dry_run'] : true,
            'prune' => !empty($body['prune']),
            'confirm_destructive' => !empty($body['confirm_destructive']),
        ];
        if (isset($body['max_bulk_delete'])) {
            $options['max_bulk_delete'] = (int)$body['max_bulk_delete'];
        }

        try {
            $res = $this->service->syncZone(
                trim((string)($body['token_secret_id'] ?? '')),
                trim((string)($body['zone_id'] ?? '')),
                $tenantId,
                $records,
                $options,
                (string)($user['id'] ?? 'unknown'),
                $request->getTraceId(),
                $this->httpTransport,
                $this->sleepFn
            );
            $msg = $res['dry_run'] ? 'DNS dry-run diff computed.' : 'DNS zone reconciled idempotently.';
            return Response::json($res, $msg, 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['dns' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (CloudflareApiException $e) {
            return Response::error($e->getMessage(), ['cloudflare' => [$e->toPublicArray()]], 502, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array($e->getCode(), [404, 422], true) ? $e->getCode() : 500;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/edge/cloudflare/dns/ddns
     */
    public function ddns(Request $request): Response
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
            $res = $this->service->updateDdns(
                trim((string)($body['token_secret_id'] ?? '')),
                trim((string)($body['zone_id'] ?? '')),
                $tenantId,
                trim((string)($body['hostname'] ?? '')),
                trim((string)($body['ip'] ?? '')),
                !empty($body['proxied']),
                (string)($user['id'] ?? 'unknown'),
                $request->getTraceId(),
                $this->httpTransport,
                $this->sleepFn
            );
            return Response::json($res, 'Dynamic DNS record synchronized.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['ddns' => [$e->getMessage()]], 422, [], $request->getTraceId());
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
