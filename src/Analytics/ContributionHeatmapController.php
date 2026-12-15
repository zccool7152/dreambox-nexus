<?php
declare(strict_types=1);

namespace Nexus\Analytics;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Security\Validator;
use RuntimeException;

/**
 * REST API Controller for Combined Nexus Contribution Activity Heatmaps
 */
class ContributionHeatmapController
{
    private ContributionHeatmapService $service;
    private Auth $auth;
    private RoleManager $roleMgr;

    public function __construct(
        ContributionHeatmapService $service,
        Auth $auth,
        RoleManager $roleMgr
    ) {
        $this->service = $service;
        $this->auth = $auth;
        $this->roleMgr = $roleMgr;
    }

    /**
     * GET /api/v1/portfolio/activity/heatmap (Public sanitized aggregate)
     */
    public function portfolioHeatmap(Request $request): Response
    {
        $payload = $this->service->buildPortfolioHeatmap();
        return Response::json($payload, 'Contribution heatmap retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * GET /api/v1/git/activity/heatmap
     */
    public function gitHeatmap(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $source = trim($request->getString('source', 'all'));
        if ($err = $this->validateSource($source, $request->getTraceId())) {
            return $err;
        }

        $repoId = trim($request->getString('repo_id', ''));
        $ref = trim($request->getString('ref', ''));

        try {
            $payload = $this->service->buildGitHeatmap(
                $user,
                $this->isSystemAdmin($user),
                $repoId !== '' ? $repoId : null,
                $ref !== '' ? $ref : null,
                $source !== '' ? $source : 'all'
            );
            return Response::json($payload, 'Contribution heatmap retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['source' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array((int)$e->getCode(), [403, 404], true) ? (int)$e->getCode() : 400;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/pm/analytics/heatmap
     */
    public function pmHeatmap(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $source = trim($request->getString('source', 'all'));
        if ($err = $this->validateSource($source, $request->getTraceId())) {
            return $err;
        }

        $projectId = trim($request->getString('project_id', ''));

        try {
            $payload = $this->service->buildPmHeatmap(
                $user,
                $this->isSystemAdmin($user),
                $projectId !== '' ? $projectId : null,
                $source !== '' ? $source : 'all'
            );
            return Response::json($payload, 'Contribution heatmap retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['source' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            $code = in_array((int)$e->getCode(), [403, 404], true) ? (int)$e->getCode() : 400;
            return Response::error($e->getMessage(), [], $code, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/account/activity/heatmap
     */
    public function accountHeatmap(Request $request): Response
    {
        $user = $this->requireAuth($request, $err);
        if ($user === null) {
            return $err;
        }

        $source = trim($request->getString('source', 'all'));
        if ($err = $this->validateSource($source, $request->getTraceId())) {
            return $err;
        }

        try {
            $payload = $this->service->buildAccountHeatmap(
                $user,
                $this->isSystemAdmin($user),
                $source !== '' ? $source : 'all'
            );
            return Response::json($payload, 'Contribution heatmap retrieved.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['source' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }
    }

    private function validateSource(string $source, string $traceId): ?Response
    {
        $candidate = $source === '' ? 'all' : strtolower($source);
        $validator = Validator::make(
            ['source' => $candidate],
            ['source' => 'string|in:' . implode(',', ContributionHeatmapService::VALID_SOURCES)]
        );
        if ($validator->fails()) {
            return Response::error('Validation failed.', $validator->errors(), 422, [], $traceId);
        }
        return null;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function requireAuth(Request $request, ?Response &$err): ?array
    {
        $user = $this->auth->user($request);
        if ($user === null) {
            $err = Response::error('Authentication required.', [], 401, [], $request->getTraceId());
            return null;
        }
        $err = null;
        return $user;
    }

    /**
     * @param array<string, mixed> $user
     */
    private function isSystemAdmin(array $user): bool
    {
        $roles = (array)($user['roles'] ?? []);
        if (in_array('SuperAdmin', $roles, true) || in_array('Admin', $roles, true)) {
            return true;
        }
        return $this->roleMgr->userHasPermission($user, 'system.admin');
    }
}
