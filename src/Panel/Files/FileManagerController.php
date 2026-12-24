<?php
declare(strict_types=1);

namespace Nexus\Panel\Files;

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
 * DBPanel Scoped File Manager, Trash, Disk Usage & Chrooted SFTP Controller
 */
class FileManagerController
{
    private Auth $auth;
    private ScopedFileManager $fm;
    private SftpAccountService $sftp;
    private ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        ScopedFileManager $fm,
        SftpAccountService $sftp,
        ContextManager $contextMgr,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->fm = $fm;
        $this->sftp = $sftp;
        $this->contextMgr = $contextMgr;
        $this->jwtService = $jwtService;
        $this->csrf = $csrf;
        $this->session = $session;
    }

    public function listFiles(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeRead($request);
        if ($err !== null) {
            return $err;
        }
        $tenantSlug = trim($request->getString('tenant_slug', (string)($active['tenant_id'] ?? '')));
        $path = $request->getString('path', '');
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            return Response::json($this->fm->listDirectory($tenantSlug, $path), 'Directory listing retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function readFile(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeRead($request);
        if ($err !== null) {
            return $err;
        }
        $tenantSlug = trim($request->getString('tenant_slug', (string)($active['tenant_id'] ?? '')));
        $path = $request->getString('path', '');
        $asBase64 = strtolower($request->getString('encoding', 'utf-8')) === 'base64';
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            return Response::json($this->fm->readFile($tenantSlug, $path, $asBase64), 'File content retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function writeFile(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        $path = (string)($body['path'] ?? '');
        $content = (string)($body['content'] ?? '');
        $isBase64 = strtolower((string)($body['encoding'] ?? 'utf-8')) === 'base64';
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $res = $this->fm->writeFile($tenantSlug, $path, $content, $isBase64, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'File saved inside tenant jail.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function renamePath(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $res = $this->fm->renamePath(
                $tenantSlug,
                (string)($body['from'] ?? ''),
                (string)($body['to'] ?? ''),
                (string)$user['id'],
                $request->getTraceId()
            );
            return Response::json($res, 'Path renamed.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function chmodPath(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $res = $this->fm->chmodPath(
                $tenantSlug,
                (string)($body['path'] ?? ''),
                (string)($body['mode'] ?? ''),
                (string)$user['id'],
                $request->getTraceId()
            );
            return Response::json($res, 'Permissions updated.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function listTrash(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeRead($request);
        if ($err !== null) {
            return $err;
        }
        $tenantSlug = trim($request->getString('tenant_slug', (string)($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            return Response::json(['tenant_slug' => $tenantSlug, 'items' => $this->fm->listTrash($tenantSlug)], 'Trash items retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function moveToTrash(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $res = $this->fm->moveToTrash($tenantSlug, (string)($body['path'] ?? ''), (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Moved to Trash.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function restoreTrash(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $res = $this->fm->restoreFromTrash($tenantSlug, (string)($body['trash_id'] ?? ''), (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Restored from Trash.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function emptyTrash(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = trim((string)($body['tenant_slug'] ?? ($active['tenant_id'] ?? '')));
        $trashId = isset($body['trash_id']) && $body['trash_id'] !== '' ? (string)$body['trash_id'] : null;
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            $res = $this->fm->emptyTrash($tenantSlug, $trashId, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'Trash purged.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function diskUsage(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeRead($request);
        if ($err !== null) {
            return $err;
        }
        $tenantSlug = trim($request->getString('tenant_slug', (string)($active['tenant_id'] ?? '')));
        $path = $request->getString('path', '');
        $depth = (int)$request->getString('depth', '2');
        try {
            $this->contextMgr->assertTenantAccess($active, $tenantSlug, (string)$user['id'], $request->getTraceId());
            return Response::json($this->fm->analyzeDiskUsage($tenantSlug, $path, $depth > 0 ? $depth : 2), 'Disk usage calculated.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function listSftp(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeRead($request);
        if ($err !== null) {
            return $err;
        }
        $onlyTenant = (($active['context_role'] ?? '') === 'user') ? (string)($active['tenant_id'] ?? '') : null;
        return Response::json(['accounts' => $this->sftp->listAll($onlyTenant)], 'SFTP accounts retrieved.', 200, [], $request->getTraceId());
    }

    public function createSftp(Request $request): Response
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
            $res = $this->sftp->createAccount($body, (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'SFTP account created.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function updateSftpStatus(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->sftp->findById($id);
        if ($existing === null) {
            return Response::error('SFTP account not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $updated = $this->sftp->setStatus($id, (string)($request->getBody()['status'] ?? ''), (string)$user['id'], $request->getTraceId());
            return Response::json(['account' => $updated], 'SFTP account status updated.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function rotateSftp(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->sftp->findById($id);
        if ($existing === null) {
            return Response::error('SFTP account not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $res = $this->sftp->rotateCredentials($id, $request->getBody(), (string)$user['id'], $request->getTraceId());
            return Response::json($res, 'SFTP credentials rotated.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    public function deleteSftp(Request $request, string $id): Response
    {
        [$user, $active, $err] = $this->authorizeMutation($request);
        if ($err !== null) {
            return $err;
        }
        $existing = $this->sftp->findById($id);
        if ($existing === null) {
            return Response::error('SFTP account not found.', [], 404, [], $request->getTraceId());
        }
        try {
            $this->contextMgr->assertTenantAccess($active, (string)$existing['tenant_slug'], (string)$user['id'], $request->getTraceId());
            $this->sftp->deleteAccount($id, (string)$user['id'], $request->getTraceId());
            return Response::json(['deleted' => true, 'id' => $id], 'SFTP account deleted.', 200, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return $this->mapRuntimeError($e, $request->getTraceId());
        }
    }

    private function mapRuntimeError(RuntimeException $e, string $traceId): Response
    {
        $code = (int)$e->getCode();
        $status = match ($code) {
            404 => 404,
            422 => 422,
            500 => 500,
            default => 403,
        };
        return Response::error($e->getMessage(), [], $status, [], $traceId);
    }

    /** @return array{0: ?array<string, mixed>, 1: ?array<string, mixed>, 2: ?Response} */
    private function authorizeRead(Request $request): array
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
