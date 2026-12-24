<?php
declare(strict_types=1);

namespace Nexus\Panel;

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;

/**
 * DBPanel Tier 0 Control Plane Controller
 *
 * Exposes authenticated, RBAC-gated health and privilege-tier metadata using
 * the uniform Nexus JSON response envelope and X-Trace-Id correlation header.
 */
class PanelController
{
    private Auth $auth;
    private RoleManager $roleMgr;
    private PanelDatabase $panelDb;
    private PanelEnvironmentChecker $checker;
    /** @var array<string, mixed> */
    private array $panelConfig;

    /**
     * @param array<string, mixed> $panelConfig
     */
    public function __construct(
        Auth $auth,
        RoleManager $roleMgr,
        PanelDatabase $panelDb,
        PanelEnvironmentChecker $checker,
        array $panelConfig = []
    ) {
        $this->auth = $auth;
        $this->roleMgr = $roleMgr;
        $this->panelDb = $panelDb;
        $this->checker = $checker;
        $this->panelConfig = $panelConfig;
    }

    /**
     * GET /api/v1/panel/health — Authenticated DBPanel Tier 0 health & readiness check.
     */
    public function health(Request $request): Response
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            return Response::error(
                'Unauthorized: authentication required.',
                [],
                401,
                [],
                $request->getTraceId()
            );
        }

        if (!$this->roleMgr->userHasPermission($user, 'panel.view')) {
            return Response::error(
                'Forbidden: panel.view permission required.',
                [],
                403,
                [],
                $request->getTraceId()
            );
        }

        $report = $this->checker->runChecks(true, false);
        $status = $report['ok'] ? 200 : 503;
        $message = $report['ok']
            ? 'DBPanel Tier 0 health checks passed.'
            : 'DBPanel Tier 0 health checks reported issues.';

        return Response::json(
            [
                'module' => 'DBPanel',
                'version' => (string)($this->panelConfig['version'] ?? '0.1.0-alpha'),
                'enabled' => (bool)($this->panelConfig['enabled'] ?? true),
                'app_base' => Request::getAppBase(),
                'database' => $this->panelDb->getRedactedConfig(),
                'privilege_tiers' => is_array($this->panelConfig['privilege_tiers'] ?? null)
                    ? $this->panelConfig['privilege_tiers']
                    : [],
                'environment' => $report,
            ],
            $message,
            $status,
            [],
            $request->getTraceId()
        );
    }
}
