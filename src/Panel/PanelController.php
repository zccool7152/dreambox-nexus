<?php
declare(strict_types=1);

namespace Nexus\Panel;

use InvalidArgumentException;
use Nexus\Auth\Auth;
use Nexus\Auth\Mfa;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Tier 0 Control Plane Controller
 *
 * Supports dual authentication (hardened Session+CSRF or stateless Bearer/HS256 JWT),
 * RFC 6238 TOTP 2FA verification for JWT minting, unified admin/operator/user
 * context switching, immutable AuditLedger querying, and metadata-only SecretsVault APIs.
 */
class PanelController
{
    private Auth $auth;
    private RoleManager $roleMgr;
    private PanelDatabase $panelDb;
    private PanelEnvironmentChecker $checker;
    /** @var array<string, mixed> */
    private array $panelConfig;
    private ?Csrf $csrf;
    private ?Session $session;
    private ?ContextManager $contextMgr;
    private ?PanelJwtService $jwtService;
    private ?AuditLedger $audit;
    private ?SecretsVault $vault;
    private ?Mfa $mfa;

    /**
     * @param array<string, mixed> $panelConfig
     */
    public function __construct(
        Auth $auth,
        RoleManager $roleMgr,
        PanelDatabase $panelDb,
        PanelEnvironmentChecker $checker,
        array $panelConfig = [],
        ?Csrf $csrf = null,
        ?Session $session = null,
        ?ContextManager $contextMgr = null,
        ?PanelJwtService $jwtService = null,
        ?AuditLedger $audit = null,
        ?SecretsVault $vault = null,
        ?Mfa $mfa = null
    ) {
        $this->auth = $auth;
        $this->roleMgr = $roleMgr;
        $this->panelDb = $panelDb;
        $this->checker = $checker;
        $this->panelConfig = $panelConfig;
        $this->csrf = $csrf;
        $this->session = $session;
        $this->contextMgr = $contextMgr;
        $this->jwtService = $jwtService;
        $this->audit = $audit;
        $this->vault = $vault;
        $this->mfa = $mfa ?? new Mfa();
    }

    /**
     * GET /api/v1/panel/health — Authenticated DBPanel Tier 0 health & readiness check.
     */
    public function health(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $hasPerm = $this->roleMgr->userHasPermission($user, 'panel.view');
        $hasCtx = $this->contextMgr !== null && $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null) !== null;
        if (!$hasPerm && !$hasCtx) {
            return Response::error('Forbidden: panel.view permission required.', [], 403, [], $request->getTraceId());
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

    /**
     * POST /api/v1/panel/auth/jwt — Issue a scoped HS256 Bearer JWT (with TOTP 2FA gate when enabled).
     */
    public function issueJwt(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        if ($this->jwtService === null || $this->contextMgr === null) {
            return Response::error('DBPanel JWT service is not configured.', [], 500, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $mfaVerified = false;
        $mfaRequired = !empty($user['totp_enabled']) || !empty($user['mfa_enabled']);
        if ($mfaRequired) {
            $totpSecret = (string)($user['totp_secret'] ?? '');
            $totpCode = trim((string)($body['totp_code'] ?? ''));
            if ($totpSecret === '' || $totpCode === '' || $this->mfa->verifyCodeWithTimeStep($totpSecret, $totpCode, 1, 0) === null) {
                $this->audit?->record([
                    'actor' => (string)($user['id'] ?? 'unknown'),
                    'action' => 'auth.jwt.mfa_denied',
                    'target' => 'jwt:issue',
                    'diff' => ['mfa_required' => true],
                    'syntax_check' => 'n/a',
                    'exit_code' => 403,
                    'trace_id' => $request->getTraceId(),
                    'tier' => 0,
                ]);
                return Response::error('Forbidden: valid 6-digit TOTP verification code required.', [], 403, [], $request->getTraceId());
            }
            $mfaVerified = true;
        }

        try {
            $reqRole = trim((string)($body['context_role'] ?? ''));
            $reqTenant = trim((string)($body['tenant_id'] ?? ''));
            if ($reqRole !== '' && $reqTenant !== '') {
                $context = $this->contextMgr->switchContext($user, $reqRole, $reqTenant, null, $request->getTraceId());
            } else {
                $context = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
                if ($context === null) {
                    return Response::error('Forbidden: no authorized DBPanel context available.', [], 403, [], $request->getTraceId());
                }
            }

            $ttl = isset($body['ttl_seconds']) ? (int)$body['ttl_seconds'] : 900;
            $issued = $this->jwtService->issue($user, $context, $ttl, $mfaVerified);

            $this->audit?->record([
                'actor' => (string)($user['id'] ?? 'unknown'),
                'action' => 'auth.jwt.issue',
                'target' => "context:{$context['context_role']}:{$context['tenant_id']}",
                'diff' => ['expires_in' => $issued['expires_in'], 'mfa_verified' => $mfaVerified],
                'syntax_check' => 'n/a',
                'exit_code' => 0,
                'trace_id' => $request->getTraceId(),
                'tier' => 0,
            ]);

            return Response::json(
                [
                    'token' => $issued['token'],
                    'token_type' => $issued['token_type'],
                    'expires_in' => $issued['expires_in'],
                    'expires_at' => $issued['expires_at'],
                    'context' => $context,
                ],
                'Scoped DBPanel JWT issued.',
                200,
                [],
                $request->getTraceId()
            );
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['context' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 403 ? 403 : 500, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/panel/contexts — List available & active unified contexts.
     */
    public function listContexts(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        if ($this->contextMgr === null) {
            return Response::error('DBPanel context manager is not configured.', [], 500, [], $request->getTraceId());
        }

        $available = $this->contextMgr->listAvailableContexts($user);
        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);

        return Response::json(
            [
                'active_context' => $active,
                'available_contexts' => $available,
            ],
            'DBPanel contexts retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * POST /api/v1/panel/contexts/switch — Switch active unified context (admin/operator/user).
     */
    public function switchContext(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        if ($this->contextMgr === null) {
            return Response::error('DBPanel context manager is not configured.', [], 500, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $role = trim((string)($body['context_role'] ?? ''));
        $tenantId = trim((string)($body['tenant_id'] ?? ''));

        if ($role === '' || $tenantId === '') {
            return Response::error(
                'Validation failed.',
                [
                    'context_role' => $role === '' ? ['context_role is required.'] : [],
                    'tenant_id' => $tenantId === '' ? ['tenant_id is required.'] : [],
                ],
                422,
                [],
                $request->getTraceId()
            );
        }

        try {
            $active = $this->contextMgr->switchContext($user, $role, $tenantId, $this->session, $request->getTraceId());
            return Response::json(['active_context' => $active], 'DBPanel context switched.', 200, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['context_role' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], $e->getCode() === 403 ? 403 : 500, [], $request->getTraceId());
        }
    }

    /**
     * POST /api/v1/panel/contexts/grant — Grant a context role to a user (admin-only).
     */
    public function grantContext(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        if ($this->contextMgr === null) {
            return Response::error('DBPanel context manager is not configured.', [], 500, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: admin context required.', [], 403, [], $request->getTraceId());
        }

        try {
            $this->contextMgr->assertAdminOnly($active, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $targetUserId = trim((string)($body['user_id'] ?? ''));
        $tenantId = trim((string)($body['tenant_id'] ?? ''));
        $role = trim((string)($body['context_role'] ?? ''));

        if ($targetUserId === '' || $tenantId === '' || $role === '') {
            return Response::error('Validation failed: user_id, tenant_id, and context_role are required.', [], 422, [], $request->getTraceId());
        }

        try {
            $grant = $this->contextMgr->grantContext($targetUserId, $tenantId, $role, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
            return Response::json(['context' => $grant], 'DBPanel context granted.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['context' => [$e->getMessage()]], 422, [], $request->getTraceId());
        }
    }

    /**
     * GET /api/v1/panel/audit — List immutable AuditLedger entries and hash-chain status.
     */
    public function listAudit(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        if ($this->audit === null || $this->contextMgr === null) {
            return Response::error('DBPanel audit ledger is not configured.', [], 500, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $filters = [
            'actor' => $request->getString('actor', ''),
            'action' => $request->getString('action', ''),
            'target' => $request->getString('target', ''),
            'syntax_check' => $request->getString('syntax_check', ''),
        ];
        if (($active['context_role'] ?? '') === 'user') {
            $filters['actor'] = (string)($user['id'] ?? '');
        }

        $limit = max(1, min(500, (int)$request->get('limit', 100)));
        $entries = $this->audit->listEntries($filters, $limit);
        $chain = $this->audit->verifyChain();

        return Response::json(
            ['entries' => $entries, 'chain' => $chain],
            'DBPanel audit ledger retrieved.',
            200,
            [],
            $request->getTraceId()
        );
    }

    /**
     * GET /api/v1/panel/secrets — List metadata-only encrypted secret summaries.
     */
    public function listSecrets(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        if ($this->vault === null || $this->contextMgr === null) {
            return Response::error('DBPanel secrets vault is not configured.', [], 500, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $tenantId = $request->getString('tenant_id', (string)($active['tenant_id'] ?? 'global'));
        $provider = $request->getString('provider', '');

        try {
            $this->contextMgr->assertTenantAccess($active, $tenantId, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $secrets = $this->vault->listSecrets($tenantId, $provider !== '' ? $provider : null);
        return Response::json(['secrets' => $secrets], 'Secret metadata retrieved.', 200, [], $request->getTraceId());
    }

    /**
     * POST /api/v1/panel/secrets — Store a scoped secret encrypted at rest (rejects Global API Keys).
     */
    public function storeSecret(Request $request): Response
    {
        $user = $this->authenticate($request);
        if ($user === null) {
            return $this->unauthorized($request);
        }

        $csrfErr = $this->verifyMutationCsrf($request, $user);
        if ($csrfErr !== null) {
            return $csrfErr;
        }

        if ($this->vault === null || $this->contextMgr === null) {
            return Response::error('DBPanel secrets vault is not configured.', [], 500, [], $request->getTraceId());
        }

        $active = $this->contextMgr->resolveActiveContext($user, $this->session, $user['jwt_claims'] ?? null);
        if ($active === null) {
            return Response::error('Forbidden: authorized DBPanel context required.', [], 403, [], $request->getTraceId());
        }

        $body = $request->getBody();
        $tenantId = trim((string)($body['tenant_id'] ?? ($active['tenant_id'] ?? 'global')));

        try {
            $this->contextMgr->assertTenantAccess($active, $tenantId, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 403, [], $request->getTraceId());
        }

        $body['tenant_id'] = $tenantId;
        try {
            $secret = $this->vault->storeSecret($body, (string)($user['id'] ?? 'unknown'), $request->getTraceId());
            return Response::json(['secret' => $secret], 'Scoped secret encrypted and stored.', 201, [], $request->getTraceId());
        } catch (InvalidArgumentException $e) {
            return Response::error($e->getMessage(), ['secret' => [$e->getMessage()]], 422, [], $request->getTraceId());
        } catch (RuntimeException $e) {
            return Response::error($e->getMessage(), [], 409, [], $request->getTraceId());
        }
    }

    /**
     * Authenticate via DBPanel HS256 JWT first, falling back to Nexus Auth (Bearer token or SessionCookie).
     *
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
     * Enforce X-CSRF-Token on state-changing requests authenticated via SessionCookie.
     *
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

    private function unauthorized(Request $request): Response
    {
        return Response::error(
            'Unauthorized: authentication required.',
            [],
            401,
            [],
            $request->getTraceId()
        );
    }
}
