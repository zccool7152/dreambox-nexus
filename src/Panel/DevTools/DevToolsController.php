<?php
declare(strict_types=1);

namespace Nexus\Panel\DevTools;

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
 * DBPanel Tier 1 DevTools Controller (Git Deploys, Staging Cloning & Cron Manager)
 */
class DevToolsController
{
    private Auth $auth;
    private GitDeployService $gitSvc;
    private StagingService $stagingSvc;
    private CronService $cronSvc;
    private ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        GitDeployService $gitSvc,
        StagingService $stagingSvc,
        CronService $cronSvc,
        ContextManager $contextMgr,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->gitSvc = $gitSvc;
        $this->stagingSvc = $stagingSvc;
        $this->cronSvc = $cronSvc;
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
            'git_pipelines' => $this->gitSvc->listAll($onlyTenant),
            'staging_envs' => $this->stagingSvc->listAll($onlyTenant),
            'cron_jobs' => $this->cronSvc->listAll($onlyTenant),
        ], 'DevTools state retrieved.', 200, [], $request->getTraceId());
    }

    public function saveGit(Request $request): Response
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
            $pipeline = $this->gitSvc->savePipeline($body, (string)$user['id'], $request->getTraceId());
            return Response::json(['pipeline' => $pipeline], 'Git deploy pipeline saved.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function deployGit(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->gitSvc->findById($id);
        if ($existing === null) {
            return Response::error('Git deploy pipeline not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $res = $this->gitSvc->triggerDeploy($id, $request->getBody(), (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Git release deployed.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 404 ? 404 : 403, [], $request->getTraceId());
        }
    }

    public function rollbackGit(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->gitSvc->findById($id);
        if ($existing === null) {
            return Response::error('Git deploy pipeline not found.', [], 404, [], $request->getTraceId());
        }
        $body = $request->getBody();
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $res = $this->gitSvc->rollback($id, isset($body['release_id']) ? (string)$body['release_id'] : null, (string)$user['id'], $request->getTraceId(), !empty($body['apply_fs']));
            return Response::json($res, 'Release rolled back atomically.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], in_array($e->getCode(), [404, 422], true) ? $e->getCode() : 403, [], $request->getTraceId());
        }
    }

    public function webhook(Request $request, string $id): Response
    {
        $sig = (string)($request->getHeader('X-Hub-Signature-256') ?? $request->getHeader('X-DBPanel-Signature') ?? '');
        $rawBody = (string)json_encode($request->getBody(), JSON_UNESCAPED_SLASHES);
        if (!$this->gitSvc->verifyWebhookSignature($id, $rawBody, $sig)) {
            return Response::error('Unauthorized: invalid or missing HMAC-SHA256 webhook signature.', [], 401, [], $request->getTraceId());
        }
        try {
            $body = $request->getBody();
            $opts = ['trigger' => 'webhook', 'branch' => isset($body['branch']) ? (string)$body['branch'] : ''];
            $res = $this->gitSvc->triggerDeploy($id, $opts, 'git-webhook', $request->getTraceId());
            return Response::json($res, 'Verified webhook deploy executed.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 404, [], $request->getTraceId());
        }
    }

    public function createStaging(Request $request): Response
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
            $staging = $this->stagingSvc->createStaging($body, (string)$user['id'], $request->getTraceId());
            return Response::json(['staging' => $staging], 'Staging environment provisioned.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 403 ? 403 : 500, [], $request->getTraceId());
        }
    }

    public function promoteStaging(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->stagingSvc->findById($id);
        if ($existing === null) {
            return Response::error('Staging environment not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $staging = $this->stagingSvc->promoteToProduction($id, (string)$user['id'], $request->getTraceId());
            return Response::json(['staging' => $staging], 'Staging promoted to production.', 200, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function saveCron(Request $request): Response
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
            $job = $this->cronSvc->saveJob($body, (string)$user['id'], $request->getTraceId());
            return Response::json(['job' => $job], 'Cron job and systemd --user timer saved.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function deleteCron(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->cronSvc->findById($id);
        if ($existing === null) {
            return Response::error('Cron job not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $this->cronSvc->deleteById($id, (string)$user['id'], $request->getTraceId());
            return Response::json(['deleted' => true, 'id' => $id], 'Cron job deleted.', 200, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    /**
     * @return array{0: ?array<string, mixed>, 1: ?array<string, mixed>, 2: ?Response}
     */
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
