<?php
declare(strict_types=1);

namespace Nexus\Panel\Runtime;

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
 * DBPanel Tier 1 User-Space Applications & Multi-PHP Controller
 */
class AppRuntimeController
{
    private Auth $auth;
    private AppRuntimeRepository $repo;
    private ContextManager $contextMgr;
    private ?AuditLedger $audit;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;
    /** @var callable|null */
    private $execFn;

    public function __construct(
        Auth $auth,
        AppRuntimeRepository $repo,
        ContextManager $contextMgr,
        ?AuditLedger $audit = null,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null,
        ?callable $execFn = null
    ) {
        $this->auth = $auth;
        $this->repo = $repo;
        $this->contextMgr = $contextMgr;
        $this->audit = $audit;
        $this->jwtService = $jwtService;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->execFn = $execFn;
    }

    /**
     * GET /api/v1/panel/apps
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
                'apps' => $this->repo->listAll($onlyTenant),
                'capabilities' => UserSpaceRuntime::detectCapabilities(),
                'allowed_php_versions' => PhpIniPolicy::ALLOWED_PHP_VERSIONS,
                'allowed_php_ini_directives' => array_keys(PhpIniPolicy::ALLOWLISTED_DIRECTIVES),
            ],
            'Tier 1 user-space applications retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/panel/apps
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
        $tenantSlug = strtolower(trim((string)($body['tenant_slug'] ?? ($body['tenant_id'] ?? ($active['tenant_id'] ?? '')))));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
        $body['tenant_slug'] = $tenantSlug;

        try {
            $compiled = UserSpaceRuntime::renderSystemdUserUnit($body);
            $spec = $compiled['spec'];
            $existing = $this->repo->findBySlug($tenantSlug, (string)$spec['slug']);
            $actor = (string)($user['id'] ?? 'unknown');

            $saved = $this->repo->upsertApp([
                'id' => $existing['id'] ?? ('app_' . bin2hex(random_bytes(8))),
                'slug' => (string)$spec['slug'],
                'tenant_slug' => $tenantSlug,
                'runtime' => (string)$spec['runtime'],
                'unit_name' => $compiled['unit_name'],
                'unit_content' => $compiled['unit_content'],
                'diff_hash' => $compiled['diff_hash'],
                'spec' => $spec,
                'php_version' => $spec['php_version'],
                'php_ini' => $spec['php_ini'],
                'status' => $existing['status'] ?? 'configured',
                'updated_by' => $actor,
            ]);

            $this->audit?->record([
                'actor' => $actor,
                'action' => 'runtime.app.upsert',
                'target' => "app:{$tenantSlug}:{$spec['slug']}",
                'diff_hash' => $compiled['diff_hash'],
                'diff' => [
                    'runtime' => $spec['runtime'],
                    'memory_max_mb' => $spec['memory_max_mb'],
                    'cpu_quota_pct' => $spec['cpu_quota_pct'],
                    'tasks_max' => $spec['tasks_max'],
                    'port' => $spec['port'],
                ],
                'syntax_check' => 'pass',
                'exit_code' => 0,
                'trace_id' => $request->getTraceId(),
                'tier' => 1,
            ]);

            return Response::json(['app' => $saved], 'Tier 1 application unit compiled and saved.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['app' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }
    }

    /**
     * PATCH /api/v1/panel/apps/{id}/php-ini
     */
    public function updatePhpIni(Request $request, string $id): Response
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
            return Response::error('Application not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)($existing['tenant_slug'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        if (($existing['runtime'] ?? '') !== 'php') {
            return Response::error('Multi-PHP INI settings apply only to PHP runtime apps.', [], 422, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $phpVersion = trim((string)($body['php_version'] ?? ($existing['php_version'] ?? '8.4')));
        $directives = is_array($body['directives'] ?? null) ? $body['directives'] : [];

        try {
            $renderedIni = PhpIniPolicy::renderUserIni($phpVersion, $directives);
            $spec = is_array($existing['spec'] ?? null) ? $existing['spec'] : [];
            $spec['php_version'] = $renderedIni['php_version'];
            $spec['php_ini'] = $renderedIni['directives'];
            $compiled = UserSpaceRuntime::renderSystemdUserUnit($spec);

            $actor = (string)($user['id'] ?? 'unknown');
            $existing['php_version'] = $renderedIni['php_version'];
            $existing['php_ini'] = $renderedIni['directives'];
            $existing['unit_content'] = $compiled['unit_content'];
            $existing['diff_hash'] = $compiled['diff_hash'];
            $existing['spec'] = $compiled['spec'];
            $existing['updated_by'] = $actor;
            $updated = $this->repo->upsertApp($existing);

            $this->audit?->record([
                'actor' => $actor,
                'action' => 'runtime.php_ini.update',
                'target' => "app:{$existing['tenant_slug']}:{$existing['slug']}",
                'diff_hash' => $renderedIni['diff_hash'],
                'diff' => ['php_version' => $renderedIni['php_version'], 'directives' => $renderedIni['directives']],
                'syntax_check' => 'pass',
                'exit_code' => 0,
                'trace_id' => $request->getTraceId(),
                'tier' => 1,
            ]);

            return Response::json(['app' => $updated, 'user_ini' => $renderedIni['content']], 'PHP version and allowlisted INI directives updated.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['php_ini' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/apps/{id}/action
     */
    public function lifecycleAction(Request $request, string $id): Response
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
            return Response::error('Application not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)($existing['tenant_slug'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $action = strtolower(trim((string)($body['action'] ?? '')));
        $dryRun = !empty($body['dry_run']);
        $lines = isset($body['lines']) ? (int)$body['lines'] : 50;

        try {
            $res = UserSpaceRuntime::executeLifecycleAction($existing, $action, $lines, $dryRun, $this->execFn);
            $actor = (string)($user['id'] ?? 'unknown');

            if (!$dryRun && in_array($action, ['start', 'stop', 'restart'], true) && $res['exit_code'] === 0) {
                $existing['status'] = $action === 'stop' ? 'stopped' : 'running';
                $existing['updated_by'] = $actor;
                $this->repo->upsertApp($existing);
            }

            $this->audit?->record([
                'actor' => $actor,
                'action' => "runtime.app.{$action}",
                'target' => "app:{$existing['tenant_slug']}:{$existing['slug']}",
                'diff' => ['action' => $action, 'dry_run' => $dryRun],
                'syntax_check' => 'n/a',
                'exit_code' => $res['exit_code'],
                'trace_id' => $request->getTraceId(),
                'tier' => 1,
            ]);

            return Response::json($res, "Lifecycle action '{$action}' executed.", 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['action' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }
    }

    /**
     * DELETE /api/v1/panel/apps/{id}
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
            return Response::error('Application not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)($existing['tenant_slug'] ?? ''), (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $this->repo->deleteById($id);
        $this->audit?->record([
            'actor' => (string)($user['id'] ?? 'unknown'),
            'action' => 'runtime.app.delete',
            'target' => "app:{$existing['tenant_slug']}:{$existing['slug']}",
            'diff' => ['id' => $id],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $request->getTraceId(),
            'tier' => 1,
        ]);

        return Response::json(['deleted' => true, 'id' => $id], 'Application removed.', 200, [], $request->getTraceId());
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
