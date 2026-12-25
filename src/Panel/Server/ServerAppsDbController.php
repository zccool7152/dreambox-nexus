<?php
declare(strict_types=1);

namespace Nexus\Panel\Server;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Panel\Broker\BrokerClient;
use Nexus\Panel\ContextManager;
use Nexus\Panel\Databases\DatabaseManager;
use Nexus\Panel\PanelJwtService;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Tier 0 Phase 3 Controller: Visual PHP Tuning, Systemd Apps & MongoDB/Engine Provisioning
 *
 * Strictly admin-only. All privileged operations execute via Tier 2 root `panel-agent`.
 * Passwords generated for MongoDB databases are returned ONCE over TLS and never logged.
 */
class ServerAppsDbController
{
    private Auth $auth;
    private ContextManager $contextMgr;
    private BrokerClient $broker;
    private ?PanelJwtService $jwtService;
    private ?Csrf $csrf;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        ContextManager $contextMgr,
        BrokerClient $broker,
        ?PanelJwtService $jwtService = null,
        ?Csrf $csrf = null,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->contextMgr = $contextMgr;
        $this->broker = $broker;
        $this->jwtService = $jwtService;
        $this->csrf = $csrf;
        $this->session = $session;
    }

    /**
     * POST /api/v1/panel/php/tuning
     */
    public function tunePhp(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $params = [
            'memory_limit' => trim((string)($body['memory_limit'] ?? '256M')),
            'upload_max_filesize' => trim((string)($body['upload_max_filesize'] ?? '32M')),
            'post_max_size' => trim((string)($body['post_max_size'] ?? '32M')),
            'max_execution_time' => (int)($body['max_execution_time'] ?? 60),
            'max_input_vars' => (int)($body['max_input_vars'] ?? 2000),
            'display_errors' => trim((string)($body['display_errors'] ?? 'Off')),
            'dry_run' => !empty($body['dry_run']),
        ];

        try {
            $res = $this->broker->call(
                'php_pool_tune',
                $params,
                (string)$user['id'],
                $request->getTraceId(),
                20,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            $status = (($res['syntax_check'] ?? 'pass') === 'fail') ? 422 : 200;
            return Response::json($res, (string)($res['message'] ?? 'PHP settings updated.'), $status, [], $request->getTraceId());
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/apps/deploy-service
     */
    public function deploySystemdApp(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $params = [
            'slug' => strtolower(trim((string)($body['slug'] ?? ''))),
            'tenant_slug' => strtolower(trim((string)($body['tenant_slug'] ?? ''))),
            'runtime' => strtolower(trim((string)($body['runtime'] ?? 'custom'))),
            'working_dir' => trim((string)($body['working_dir'] ?? '')),
            'exec_start' => trim((string)($body['exec_start'] ?? '')),
            'port' => (int)($body['port'] ?? 8080),
            'memory_max_mb' => (int)($body['memory_max_mb'] ?? 256),
            'cpu_quota_pct' => (int)($body['cpu_quota_pct'] ?? 100),
            'run_user' => trim((string)($body['run_user'] ?? 'www-data')),
            'dry_run' => !empty($body['dry_run']),
        ];

        try {
            $res = $this->broker->call(
                'app_deploy_systemd',
                $params,
                (string)$user['id'],
                $request->getTraceId(),
                25,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            return Response::json($res, (string)($res['message'] ?? 'App service deployed.'), 201, [], $request->getTraceId());
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * DELETE /api/v1/panel/apps/deploy-service/{slug}
     */
    public function removeSystemdApp(Request $request, string $slug): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request);
        if ($err !== null) {
            return $err;
        }
        try {
            $res = $this->broker->call(
                'app_remove_systemd',
                ['slug' => strtolower(trim($slug))],
                (string)$user['id'],
                $request->getTraceId(),
                20,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            return Response::json($res, (string)($res['message'] ?? 'App service removed.'), 200, [], $request->getTraceId());
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/databases/mongo/provision
     */
    public function provisionMongoDatabase(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tenantSlug = strtolower(trim((string)($body['tenant_slug'] ?? '')));
        $rawName = strtolower(trim((string)($body['name'] ?? '')));
        $rawUser = strtolower(trim((string)($body['username'] ?? $rawName)));
        $dryRun = !empty($body['dry_run']);

        try {
            $dbName = DatabaseManager::normalizePrefixedIdentifier($tenantSlug, $rawName, 'database');
            $username = DatabaseManager::normalizePrefixedIdentifier($tenantSlug, $rawUser, 'username');
            $password = rtrim(strtr(base64_encode(random_bytes(18)), '+/', 'Aa'), '=');

            $res = $this->broker->call(
                'db_mongo_provision',
                [
                    'db_name' => $dbName,
                    'username' => $username,
                    'password' => $password,
                    'dry_run' => $dryRun,
                ],
                (string)$user['id'],
                $request->getTraceId(),
                20,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );

            $uri = "mongodb://{$username}:{$password}@127.0.0.1:27017/{$dbName}?authSource={$dbName}";
            return Response::json([
                'database' => $dbName,
                'username' => $username,
                'engine' => 'mongodb',
                'dry_run' => $dryRun,
                'one_time_credentials' => $dryRun ? null : [
                    'password' => $password,
                    'uri' => $uri,
                    'php_snippet' => "\$client = new MongoDB\\Driver\\Manager('{$uri}');",
                    'node_snippet' => "import { MongoClient } from 'mongodb';\nconst client = new MongoClient('{$uri}');",
                    'python_snippet' => "from pymongo import MongoClient\nclient = MongoClient('{$uri}')",
                ],
                'broker' => $res,
            ], (string)($res['message'] ?? 'MongoDB database provisioned.'), $dryRun ? 200 : 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/databases/mongo/dump
     */
    public function dumpMongoDatabase(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        try {
            $res = $this->broker->call(
                'db_mongo_dump',
                [
                    'db_name' => strtolower(trim((string)($body['db_name'] ?? ''))),
                    'tenant_slug' => strtolower(trim((string)($body['tenant_slug'] ?? ''))),
                    'dry_run' => !empty($body['dry_run']),
                ],
                (string)$user['id'],
                $request->getTraceId(),
                60,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            return Response::json($res, (string)($res['message'] ?? 'Backup created.'), 200, [], $request->getTraceId());
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/databases/engines/install
     */
    public function installDbEngine(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        try {
            $res = $this->broker->call(
                'db_engine_install',
                [
                    'engine' => strtolower(trim((string)($body['engine'] ?? ''))),
                    'dry_run' => !empty($body['dry_run']),
                ],
                (string)$user['id'],
                $request->getTraceId(),
                180,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            return Response::json($res, (string)($res['message'] ?? 'Database engine installed.'), 200, [], $request->getTraceId());
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * @return array{0: array<string, mixed>|null, 1: array<string, mixed>|null, 2: Response|null}
     */
    private function authorizeAdmin(Request $request): array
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
            return [null, null, Response::error('Forbidden: admin context required.', [], 403, [], $request->getTraceId())];
        }
        try {
            $this->contextMgr->assertAdminOnly($active, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return [null, null, Response::error($e->getMessage(), [], 403, [], $request->getTraceId())];
        }
        return [$user, $active, null];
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
}
