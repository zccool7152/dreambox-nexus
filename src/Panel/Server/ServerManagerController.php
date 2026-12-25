<?php
declare(strict_types=1);

namespace Nexus\Panel\Server;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Panel\Broker\BrokerClient;
use Nexus\Panel\ContextManager;
use Nexus\Panel\PanelJwtService;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Tier 0 WHM Server Manager Controller (Strictly Admin-Only)
 *
 * Delegates all privileged host inspection and mutations exclusively to the
 * Tier 2 root `panel-agent` daemon via allowlisted JSON-RPC 2.0 actions.
 */
class ServerManagerController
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
     * GET /api/v1/panel/server/overview
     */
    public function overview(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request, false);
        if ($err !== null) {
            return $err;
        }
        $actor = (string)($user['id'] ?? 'admin');
        $traceId = $request->getTraceId();
        $meta = ['context_role' => (string)($active['context_role'] ?? 'admin')];

        try {
            $hostInfo = $this->broker->call('host_info', [], $actor, $traceId, 10, $meta);
            $services = $this->broker->call('service_list', [], $actor, $traceId, 15, $meta);
            $firewall = $this->broker->call('host_firewall_list', [], $actor, $traceId, 10, $meta);
            $cron = $this->broker->call('host_cron_list', [], $actor, $traceId, 10, $meta);

            return Response::json([
                'host' => $hostInfo,
                'services' => $services['services'] ?? [],
                'firewall' => $firewall,
                'cron_jobs' => $cron['jobs'] ?? [],
            ], 'WHM server overview retrieved.', 200, [], $traceId);
        } catch (\Throwable $e) {
            return Response::error('Unable to reach root broker daemon: ' . $e->getMessage(), [], 503, [], $traceId);
        }
    }

    /**
     * POST /api/v1/panel/server/services/{unit}/control
     */
    public function controlService(Request $request, string $unit): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request, true);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $action = strtolower(trim((string)($body['action'] ?? '')));
        $dryRun = !empty($body['dry_run']);

        try {
            $res = $this->broker->call(
                'service_control',
                ['unit' => $unit, 'action' => $action, 'dry_run' => $dryRun],
                (string)$user['id'],
                $request->getTraceId(),
                25,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            $status = (($res['syntax_check'] ?? 'pass') === 'fail') ? 422 : 200;
            $msg = (string)($res['message'] ?? "Service {$action} completed.");
            return Response::json($res, $msg, $status, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/panel/server/services/{unit}/logs?lines=60
     */
    public function serviceLogs(Request $request, string $unit): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request, false);
        if ($err !== null) {
            return $err;
        }
        $lines = max(10, min(200, (int)$request->get('lines', 60)));

        try {
            $res = $this->broker->call(
                'service_logs',
                ['unit' => $unit, 'lines' => $lines],
                (string)$user['id'],
                $request->getTraceId(),
                15,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            return Response::json($res, 'Service logs retrieved.', 200, [], $request->getTraceId());
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/server/timezone
     */
    public function setTimezone(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request, true);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $tz = trim((string)($body['timezone'] ?? ''));
        $dryRun = !empty($body['dry_run']);

        try {
            $res = $this->broker->call(
                'host_set_timezone',
                ['timezone' => $tz, 'dry_run' => $dryRun],
                (string)$user['id'],
                $request->getTraceId(),
                15,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            return Response::json($res, (string)($res['message'] ?? 'Timezone updated.'), 200, [], $request->getTraceId());
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/server/firewall
     */
    public function firewallRule(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request, true);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $params = [
            'action' => strtolower(trim((string)($body['action'] ?? ''))),
            'dry_run' => !empty($body['dry_run']),
        ];
        if (!empty($body['port'])) {
            $params['port'] = (int)$body['port'];
        }
        if (!empty($body['proto'])) {
            $params['proto'] = strtolower(trim((string)$body['proto']));
        }
        if (!empty($body['from_ip'])) {
            $params['from_ip'] = trim((string)$body['from_ip']);
        }
        if (!empty($body['rule_num'])) {
            $params['rule_num'] = (int)$body['rule_num'];
        }
        if (!empty($body['comment'])) {
            $params['comment'] = trim((string)$body['comment']);
        }

        try {
            $res = $this->broker->call(
                'host_firewall_rule',
                $params,
                (string)$user['id'],
                $request->getTraceId(),
                15,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            return Response::json($res, (string)($res['message'] ?? 'Firewall updated.'), 200, [], $request->getTraceId());
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/server/cron
     */
    public function saveCron(Request $request): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request, true);
        if ($err !== null) {
            return $err;
        }
        $body = $request->getBody();
        $params = [
            'slug' => strtolower(trim((string)($body['slug'] ?? ''))),
            'schedule' => trim((string)($body['schedule'] ?? '')),
            'user' => trim((string)($body['user'] ?? 'www-data')),
            'command' => trim((string)($body['command'] ?? '')),
            'description' => trim((string)($body['description'] ?? '')),
            'dry_run' => !empty($body['dry_run']),
        ];

        try {
            $res = $this->broker->call(
                'host_cron_save',
                $params,
                (string)$user['id'],
                $request->getTraceId(),
                15,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            return Response::json($res, (string)($res['message'] ?? 'Cron job saved.'), 200, [], $request->getTraceId());
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * DELETE /api/v1/panel/server/cron/{slug}
     */
    public function deleteCron(Request $request, string $slug): Response
    {
        [$user, $active, $err] = $this->authorizeAdmin($request, true);
        if ($err !== null) {
            return $err;
        }
        try {
            $res = $this->broker->call(
                'host_cron_delete',
                ['slug' => strtolower(trim($slug))],
                (string)$user['id'],
                $request->getTraceId(),
                15,
                ['context_role' => (string)($active['context_role'] ?? 'admin')]
            );
            return Response::json($res, (string)($res['message'] ?? 'Cron job deleted.'), 200, [], $request->getTraceId());
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), [], 422, [], $request->getTraceId());
        }
    }

    /**
     * @return array{0: array<string, mixed>|null, 1: array<string, mixed>|null, 2: Response|null}
     */
    private function authorizeAdmin(Request $request, bool $verifyCsrf): array
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return [null, null, Response::error('Unauthorized: authentication required.', [], 401, [], $request->getTraceId())];
        }
        if ($verifyCsrf && ($user['guard'] ?? 'session') === 'session' && $this->csrf !== null) {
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
