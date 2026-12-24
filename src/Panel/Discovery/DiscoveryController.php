<?php
declare(strict_types=1);

namespace Nexus\Panel\Discovery;

use Nexus\Auth\Auth;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Panel\ContextManager;
use Nexus\Panel\PanelJwtService;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Admin-Only Live Host Inventory Discovery API Controller
 *
 * Exposes read-only live server domain, Nginx vhost, Let's Encrypt certificate,
 * and active database inventory strictly to authenticated `admin` contexts.
 */
class DiscoveryController
{
    private Auth $auth;
    private HostInventoryService $inventorySvc;
    private ContextManager $contextMgr;
    private PanelJwtService $jwtService;
    private ?Session $session;

    public function __construct(
        Auth $auth,
        HostInventoryService $inventorySvc,
        ContextManager $contextMgr,
        PanelJwtService $jwtService,
        ?Session $session = null
    ) {
        $this->auth = $auth;
        $this->inventorySvc = $inventorySvc;
        $this->contextMgr = $contextMgr;
        $this->jwtService = $jwtService;
        $this->session = $session;
    }

    /**
     * GET /api/v1/panel/discovery — Return live host domains, TLS certs, and databases (admin-only).
     */
    public function index(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return Response::error('Authentication required.', [], 401, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if (
            $active === null
            || strtolower((string)($active['context_role'] ?? '')) !== 'admin'
            || empty($active['can_access_admin_broker'])
        ) {
            return Response::error(
                'Forbidden: admin context required for live host inventory discovery.',
                [],
                403,
                [],
                $request->getTraceId()
            );
        }

        try {
            $inventory = $this->inventorySvc->buildInventory(
                $active,
                (string)($user['id'] ?? 'admin'),
                $request->getTraceId()
            );
            return Response::json($inventory, 'Live host inventory discovered.', 200, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    private function authenticate(Request $request): ?array
    {
        $bearer = $request->getBearerToken();
        if ($bearer !== null) {
            $claims = $this->jwtService->verify($bearer);
            if ($claims !== null) {
                return [
                    'id' => (string)($claims['sub'] ?? ''),
                    'roles' => array_values((array)($claims['roles'] ?? ['Member'])),
                    'guard' => 'jwt',
                    'jwt_claims' => $claims,
                ];
            }
        }

        return $this->auth->user($request);
    }
}
