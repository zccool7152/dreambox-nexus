<?php
declare(strict_types=1);

namespace Nexus\Panel\Migration;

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
 * DBPanel Admin-Only Migration Importer Controller (cPanel / DirectAdmin / Plesk)
 */
class MigrationController
{
    private Auth $auth;
    private MigrationEngine $engine;
    private ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        MigrationEngine $engine,
        ContextManager $contextMgr,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->engine = $engine;
        $this->contextMgr = $contextMgr;
        $this->jwtService = $jwtService;
        $this->csrf = $csrf;
        $this->session = $session;
    }

    public function index(Request $request): Response
    {
        [$user, $err] = $this->authorizeAdmin($request, false);
        if ($err !== null) {
            return $err;
        }
        return Response::json(['jobs' => $this->engine->listJobs()], 'Migration jobs retrieved.', 200, [], $request->getTraceId());
    }

    public function analyze(Request $request): Response
    {
        [$user, $err] = $this->authorizeAdmin($request, true);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        try {
            $job = $this->engine->analyzeBase64Archive(
                (string)($body['archive_b64'] ?? ''),
                (string)($body['filename'] ?? 'migration.tar.gz'),
                isset($body['source_panel']) ? (string)$body['source_panel'] : 'auto',
                (string)$user['id'],
                $request->getTraceId()
            );
            return Response::json(['job' => $job], 'Dry-run compatibility report generated.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 422 ? 422 : 403, [], $request->getTraceId());
        }
    }

    public function execute(Request $request, string $id): Response
    {
        [$user, $err] = $this->authorizeAdmin($request, true);
        if ($err !== null) {
            return $err;
        }
        try {
            $job = $this->engine->executeImport($id, $request->getBody(), (string)$user['id'], $request->getTraceId());
            return Response::json(['job' => $job], 'Staged migration completed cleanly.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = (int)$e->getCode();
            return Response::error($e->getMessage(), [], $code === 404 ? 404 : ($code === 422 ? 422 : 403), [], $request->getTraceId());
        }
    }

    /** @return array{0: ?array<string, mixed>, 1: ?Response} */
    private function authorizeAdmin(Request $request, bool $checkCsrf): array
    {
        $bearer = $request->getBearerToken();
        $user = null;
        if ($bearer !== null && $this->jwtService !== null) {
            $claims = $this->jwtService->verify($bearer);
            if ($claims !== null) {
                $user = ['id' => (string)$claims['sub'], 'roles' => array_values((array)($claims['roles'] ?? ['Member'])), 'guard' => 'jwt', 'jwt_claims' => $claims];
            }
        }
        if ($user === null) {
            $user = $this->auth->user($request);
        }
        if ($user === null) {
            return [null, Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId())];
        }
        if ($checkCsrf && ($user['guard'] ?? 'session') === 'session' && $this->csrf !== null) {
            $token = (string)($request->getHeader('X-CSRF-Token') ?? '');
            $sessionId = $this->session?->getId() ?? '';
            if ($token === '' || !$this->csrf->validateToken($token, $sessionId !== '' ? $sessionId : null)) {
                return [null, Response::error('CSRF token missing or invalid.', [], 419, [], $request->getTraceId())];
            }
        }
        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return [null, Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId())];
        }
        try {
            $this->contextMgr->assertAdminOnly($active, (string)$user['id'], $request->getTraceId());
        } catch (RuntimeException $e) {
            return [null, Response::error($e->getMessage(), [], 403, [], $request->getTraceId())];
        }
        return [$user, null];
    }
}
