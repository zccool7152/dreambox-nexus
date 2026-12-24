<?php
declare(strict_types=1);

namespace Nexus\Panel;

use Nexus\Auth\Auth;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Panel\Broker\BrokerClient;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Tier 0 Tenant Provisioning & Quota Controller
 *
 * Delegates all privileged OS operations exclusively to Tier 2 `panel-agent`
 * via BrokerClient (`provision_tenant`, `set_quota`).
 */
class TenantController
{
    private Auth $auth;
    private TenantRepository $repo;
    private ContextManager $contextMgr;
    private BrokerClient $broker;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        TenantRepository $repo,
        ContextManager $contextMgr,
        BrokerClient $broker,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->repo = $repo;
        $this->contextMgr = $contextMgr;
        $this->broker = $broker;
        $this->jwtService = $jwtService;
        $this->csrf = $csrf;
        $this->session = $session;
    }

    /**
     * GET /api/v1/panel/tenants — List tenants scoped to active context.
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
            ['tenants' => $this->repo->listAll($onlyTenant)],
            'Tenants retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/panel/tenants — Provision isolated tenant via Tier 2 broker (admin-only).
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
            return Response::error('Forbidden: admin context required.', [], 403, [], $request->getTraceId());
        }

        try {
            $this->contextMgr->assertAdminOnly($active, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $slug = trim((string)($body['slug'] ?? ''));
        $osUsername = trim((string)($body['os_username'] ?? ''));
        $quotaMb = (int)($body['quota_mb'] ?? 0);
        $inodeLimit = isset($body['inode_limit']) ? (int)$body['inode_limit'] : 100000;
        $dryRun = !empty($body['dry_run']);

        if ($slug === '' || $osUsername === '' || $quotaMb < 64) {
            return Response::error(
                'Validation failed: slug, os_username, and quota_mb (>= 64) are required.',
                ['tenant' => ['Invalid tenant provisioning payload.']],
                422,
                [],
                $request->getTraceId()
            );
        }

        try {
            $uid = isset($body['uid']) ? (int)$body['uid'] : $this->repo->allocateNextUid();
            $brokerResult = $this->broker->call(
                'provision_tenant',
                [
                    'slug' => $slug,
                    'os_username' => $osUsername,
                    'uid' => $uid,
                    'quota_mb' => $quotaMb,
                    'inode_limit' => $inodeLimit,
                    'dry_run' => $dryRun,
                ],
                (string)($user['id'] ?? 'unknown'),
                $request->getTraceId()
            );

            $tenant = $dryRun ? $brokerResult : $this->repo->create([
                'slug' => $slug,
                'os_username' => $osUsername,
                'uid' => $uid,
                'home_dir' => (string)($brokerResult['home_dir'] ?? ''),
                'quota_soft_mb' => $quotaMb,
                'quota_hard_mb' => $quotaMb,
                'inode_soft' => $inodeLimit,
                'inode_hard' => $inodeLimit,
                'created_by' => (string)($user['id'] ?? 'unknown'),
            ]);

            return Response::json(
                ['tenant' => $tenant, 'broker' => $brokerResult],
                $dryRun ? 'Tenant provisioning dry-run completed.' : 'Tenant provisioned via panel-agent.',
                $dryRun ? 200 : 201,
                [],
                $request->getTraceId()
            );
        } catch (RuntimeException $e) {
            $code = $e->getCode();
            if ($code === -32602) {
                return Response::error($e->getMessage(), ['broker' => [$e->getMessage()]], 422, [], $request->getTraceId());
            }
            if ($code === 409) {
                return Response::error($e->getMessage(), [], 409, [], $request->getTraceId());
            }
            return Response::error($e->getMessage(), [], 500, [], $request->getTraceId());
        }
    }

    /**
     * PATCH /api/v1/panel/tenants/{id}/quota — Update tenant disk/inode quota via Tier 2 broker (admin-only).
     */
    public function updateQuota(Request $request, string $id): Response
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
            return Response::error('Forbidden: admin context required.', [], 403, [], $request->getTraceId());
        }

        try {
            $this->contextMgr->assertAdminOnly($active, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $tenant = $this->repo->findById($id);
        if ($tenant === null) {
            return Response::error('Tenant not found.', [], 404, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $softMb = (int)($body['soft_mb'] ?? 0);
        $hardMb = (int)($body['hard_mb'] ?? $softMb);
        $softInodes = isset($body['soft_inodes']) ? (int)$body['soft_inodes'] : (int)($tenant['inode_soft'] ?? 100000);
        $hardInodes = isset($body['hard_inodes']) ? (int)$body['hard_inodes'] : $softInodes;
        $dryRun = !empty($body['dry_run']);

        if ($softMb < 64 || $hardMb < $softMb) {
            return Response::error('Validation failed: soft_mb >= 64 and hard_mb >= soft_mb required.', [], 422, [], $request->getTraceId());
        }

        try {
            $brokerResult = $this->broker->call(
                'set_quota',
                [
                    'os_username' => (string)$tenant['os_username'],
                    'uid' => (int)$tenant['uid'],
                    'soft_mb' => $softMb,
                    'hard_mb' => $hardMb,
                    'soft_inodes' => $softInodes,
                    'hard_inodes' => $hardInodes,
                    'dry_run' => $dryRun,
                ],
                (string)($user['id'] ?? 'unknown'),
                $request->getTraceId()
            );

            $updated = $dryRun ? $tenant : $this->repo->updateQuota($id, [
                'soft_mb' => $softMb,
                'hard_mb' => $hardMb,
                'soft_inodes' => $softInodes,
                'hard_inodes' => $hardInodes,
            ]);

            return Response::json(
                ['tenant' => $updated, 'broker' => $brokerResult],
                $dryRun ? 'Quota update dry-run completed.' : 'Tenant quota updated via panel-agent.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (RuntimeException $e) {
            $status = $e->getCode() === -32602 ? 422 : 500;
            return Response::error($e->getMessage(), [], $status, [], $request->getTraceId());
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
