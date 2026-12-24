<?php
declare(strict_types=1);

namespace Nexus\Panel;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Panel\Broker\BrokerClient;
use Nexus\Panel\WebServer\VhostTemplateEngine;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Tier 0 Declarative Vhost Controller
 *
 * Previews rendered Nginx configs safely in Tier 0 and applies changes exclusively
 * via Tier 2 `panel-agent` (`reload_vhost` with staging + nginx -t + rollback).
 */
class VhostController
{
    private Auth $auth;
    private VhostRepository $repo;
    private ContextManager $contextMgr;
    private BrokerClient $broker;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        VhostRepository $repo,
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
     * GET /api/v1/panel/vhosts — List managed vhosts scoped to active context.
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
            ['vhosts' => $this->repo->listAll($onlyTenant)],
            'Vhosts retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/panel/vhosts/preview — Render declarative config & compute diff without mutating Nginx.
     */
    public function preview(Request $request): Response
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
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));

        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body['tenant_slug'] = $tenantSlug;

        try {
            $rendered = VhostTemplateEngine::render($body);
            $existing = $this->repo->findByDomain($rendered['domain']);
            $diff = VhostTemplateEngine::previewDiff($existing['rendered_config'] ?? null, $rendered['config']);

            return Response::json(
                [
                    'domain' => $rendered['domain'],
                    'filename' => $rendered['filename'],
                    'diff_hash' => $rendered['diff_hash'],
                    'diff' => $diff,
                    'config' => $rendered['config'],
                ],
                'Declarative vhost preview generated.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['vhost' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/vhosts — Validate spec & invoke Tier 2 `reload_vhost`.
     */
    public function apply(Request $request): Response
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
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        $dryRun = !empty($body['dry_run']);

        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body['tenant_slug'] = $tenantSlug;

        try {
            $rendered = VhostTemplateEngine::render($body);
            $rpcParams = $rendered['spec'];
            $rpcParams['dry_run'] = $dryRun;
            foreach ($rpcParams as $k => $v) {
                if ($v === null) {
                    unset($rpcParams[$k]);
                }
            }

            $brokerRes = $this->broker->call(
                'reload_vhost',
                $rpcParams,
                (string)($user['id'] ?? 'unknown'),
                $request->getTraceId()
            );

            if (($brokerRes['syntax_check'] ?? 'fail') !== 'pass' || !empty($brokerRes['rolled_back'])) {
                return Response::error(
                    'Nginx syntax check or reload failed; previous production state preserved.',
                    ['broker' => [$brokerRes['error'] ?? 'Rolled back.']],
                    422,
                    [],
                    $request->getTraceId()
                );
            }

            $vhost = $dryRun ? null : $this->repo->upsertVhost(
                $rendered['spec'],
                $rendered['config'],
                $rendered['diff_hash'],
                (string)($user['id'] ?? 'unknown')
            );

            return Response::json(
                ['vhost' => $vhost, 'broker' => $brokerRes],
                $dryRun ? 'Vhost reload dry-run passed.' : 'Vhost validated, swapped, and reloaded.',
                $dryRun ? 200 : 201,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['vhost' => [$e->getMessage()]], 422, [], $request->getTraceId());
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
