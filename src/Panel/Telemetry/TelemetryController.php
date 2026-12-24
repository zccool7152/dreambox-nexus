<?php
declare(strict_types=1);

namespace Nexus\Panel\Telemetry;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Panel\ContextManager;
use Nexus\Panel\PanelJwtService;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Tier 0 Telemetry & Scoped Log Viewer Controller (Read-Only)
 */
class TelemetryController
{
    private Auth $auth;
    private MetricsReader $metrics;
    private ScopedLogViewer $logs;
    private ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        MetricsReader $metrics,
        ScopedLogViewer $logs,
        ContextManager $contextMgr,
        ?PanelJwtService $jwtService = null,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->metrics = $metrics;
        $this->logs = $logs;
        $this->contextMgr = $contextMgr;
        $this->jwtService = $jwtService;
        $this->session = $session;
    }

    public function metrics(Request $request): Response
    {
        [$user, $active, $err] = $this->authorize($request);
        if ($err !== null) {
            return $err;
        }
        $reqTenant = trim($request->getString('tenant_slug', ''));
        try {
            if ($reqTenant !== '') {
                $this->contextMgr->assertTenantAccess($active, $reqTenant, (string)$user['id'], $request->getTraceId());
            }
            $snap = $this->metrics->buildSnapshot($active, $reqTenant !== '' ? $reqTenant : null);
            return Response::json($snap, 'Telemetry snapshot retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function logs(Request $request): Response
    {
        [$user, $active, $err] = $this->authorize($request);
        if ($err !== null) {
            return $err;
        }
        $source = trim($request->getString('source', 'nginx_access'));
        $tenantSlug = trim($request->getString('tenant_slug', ''));
        $filename = trim($request->getString('file', ''));
        $lines = (int)$request->getString('lines', '100');
        $search = $request->getString('q', '');
        try {
            $data = $this->logs->tailLog(
                $active,
                $source,
                $tenantSlug !== '' ? $tenantSlug : null,
                $filename !== '' ? $filename : null,
                $lines > 0 ? $lines : 100,
                $search
            );
            return Response::json($data, 'Scoped log lines retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    public function sources(Request $request): Response
    {
        [$user, $active, $err] = $this->authorize($request);
        if ($err !== null) {
            return $err;
        }
        $tenantSlug = trim($request->getString('tenant_slug', ''));
        try {
            if ($tenantSlug !== '') {
                $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            }
            return Response::json(
                ['sources' => $this->logs->listAllowedSources($active, $tenantSlug !== '' ? $tenantSlug : null)],
                'Allowlisted log sources retrieved.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    /** @return array{0: ?array<string, mixed>, 1: ?array<string, mixed>, 2: ?Response} */
    private function authorize(Request $request): array
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return [null, null, Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId())];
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
