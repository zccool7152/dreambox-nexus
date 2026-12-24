<?php
declare(strict_types=1);

namespace Nexus\Panel;

use InvalidArgumentException;
use Nexus\Security\Session;
use RuntimeException;

/**
 * DBPanel Unified RBAC Context Switcher (admin / operator / user)
 *
 * Eliminates rigid WHM -> Reseller -> cPanel silos while strictly enforcing
 * tenant isolation, admin-only Tier 2 boundaries, and immutable AuditLedger logs
 * on every context grant, switch, and denied escalation attempt.
 */
class ContextManager
{
    public const COLLECTION = 'panel_role_contexts';
    public const VALID_CONTEXT_ROLES = ['admin', 'operator', 'user'];
    public const SESSION_KEY = 'dbpanel_active_context';

    private ?PanelDatabase $panelDb;
    private ?AuditLedger $audit;
    private string $fallbackFile;

    public function __construct(
        ?PanelDatabase $panelDb = null,
        ?AuditLedger $audit = null,
        ?string $fallbackFile = null
    ) {
        $this->panelDb = $panelDb;
        $this->audit = $audit;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 2) . '/storage/app/private/panel/role_contexts.json');
    }

    /**
     * Grant an explicit context role to a user for a tenant (or 'global').
     *
     * @return array<string, mixed>
     */
    public function grantContext(
        string $targetUserId,
        string $tenantId,
        string $contextRole,
        string $actor,
        string $traceId = ''
    ): array {
        $targetUserId = trim($targetUserId);
        $tenantId = trim($tenantId);
        $contextRole = strtolower(trim($contextRole));

        if ($targetUserId === '' || !preg_match('/^[a-zA-Z0-9._-]{1,64}$/', $targetUserId)) {
            throw new InvalidArgumentException('Invalid user_id.');
        }
        if (!in_array($contextRole, self::VALID_CONTEXT_ROLES, true)) {
            throw new InvalidArgumentException("Invalid context_role '{$contextRole}'. Expected: admin, operator, user.");
        }
        if ($tenantId === '' || !preg_match('/^[a-zA-Z0-9._-]{1,64}$/', $tenantId)) {
            throw new InvalidArgumentException('Invalid tenant_id.');
        }
        if ($contextRole === 'admin' && $tenantId !== 'global') {
            throw new InvalidArgumentException("Admin context must use tenant_id 'global'.");
        }

        $record = [
            'id' => 'pctx_' . bin2hex(random_bytes(8)),
            'user_id' => $targetUserId,
            'tenant_id' => $tenantId,
            'context_role' => $contextRole,
            'tier_max' => self::tierMaxForRole($contextRole),
            'can_access_admin_broker' => $contextRole === 'admin' && $tenantId === 'global',
            'granted_by' => $actor,
            'granted_at' => gmdate('c'),
        ];

        $this->upsertRecord($record);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'context.grant',
            'target' => "context:{$contextRole}:{$tenantId}:{$targetUserId}",
            'diff' => $record,
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $record;
    }

    /**
     * List all available unified contexts for an authenticated user.
     *
     * @param array<string, mixed> $user
     * @return list<array<string, mixed>>
     */
    public function listAvailableContexts(array $user): array
    {
        $userId = (string)($user['id'] ?? '');
        if ($userId === '') {
            return [];
        }

        $roles = array_map('strval', (array)($user['roles'] ?? []));
        $contexts = [];
        $seen = [];

        $add = static function (array $ctx) use (&$contexts, &$seen): void {
            $key = $ctx['context_role'] . ':' . $ctx['tenant_id'];
            if (!isset($seen[$key])) {
                $seen[$key] = true;
                $contexts[] = $ctx;
            }
        };

        if (in_array('SuperAdmin', $roles, true)) {
            $add([
                'id' => 'pctx_implicit_admin_global',
                'user_id' => $userId,
                'tenant_id' => 'global',
                'context_role' => 'admin',
                'tier_max' => 2,
                'can_access_admin_broker' => true,
                'granted_at' => null,
            ]);
            $add([
                'id' => 'pctx_implicit_operator_global',
                'user_id' => $userId,
                'tenant_id' => 'global',
                'context_role' => 'operator',
                'tier_max' => 1,
                'can_access_admin_broker' => false,
                'granted_at' => null,
            ]);
        } elseif (in_array('SecurityOfficer', $roles, true) || in_array('Developer', $roles, true)) {
            $add([
                'id' => 'pctx_implicit_operator_global',
                'user_id' => $userId,
                'tenant_id' => 'global',
                'context_role' => 'operator',
                'tier_max' => 1,
                'can_access_admin_broker' => false,
                'granted_at' => null,
            ]);
        }

        foreach ($this->findByUser($userId) as $grant) {
            $role = (string)($grant['context_role'] ?? 'user');
            $tid = (string)($grant['tenant_id'] ?? '');
            $add([
                'id' => (string)($grant['id'] ?? ''),
                'user_id' => $userId,
                'tenant_id' => $tid,
                'context_role' => $role,
                'tier_max' => (int)($grant['tier_max'] ?? self::tierMaxForRole($role)),
                'can_access_admin_broker' => !empty($grant['can_access_admin_broker']),
                'granted_at' => $grant['granted_at'] ?? null,
            ]);
        }

        return $contexts;
    }

    /**
     * Resolve the currently active context, cross-checked against current authorizations.
     *
     * @param array<string, mixed> $user
     * @param array<string, mixed>|null $jwtClaims
     * @return array<string, mixed>|null
     */
    public function resolveActiveContext(array $user, ?Session $session = null, ?array $jwtClaims = null): ?array
    {
        $available = $this->listAvailableContexts($user);
        if (empty($available)) {
            return null;
        }

        if ($jwtClaims !== null) {
            $wantRole = (string)($jwtClaims['ctx_role'] ?? '');
            $wantTenant = (string)($jwtClaims['tenant_id'] ?? '');
            foreach ($available as $ctx) {
                if ($ctx['context_role'] === $wantRole && $ctx['tenant_id'] === $wantTenant) {
                    return $ctx;
                }
            }
            return null;
        }

        if ($session !== null) {
            $stored = $session->get(self::SESSION_KEY);
            if (is_array($stored)) {
                $wantRole = (string)($stored['context_role'] ?? '');
                $wantTenant = (string)($stored['tenant_id'] ?? '');
                foreach ($available as $ctx) {
                    if ($ctx['context_role'] === $wantRole && $ctx['tenant_id'] === $wantTenant) {
                        return $ctx;
                    }
                }
            }
        }

        return $available[0];
    }

    /**
     * Switch the active context role/tenant; logs denied escalations and throws 403.
     *
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    public function switchContext(
        array $user,
        string $contextRole,
        string $tenantId,
        ?Session $session = null,
        string $traceId = ''
    ): array {
        $contextRole = strtolower(trim($contextRole));
        $tenantId = trim($tenantId);
        $actor = (string)($user['id'] ?? 'unknown');

        if (!in_array($contextRole, self::VALID_CONTEXT_ROLES, true) || $tenantId === '') {
            throw new InvalidArgumentException('Valid context_role (admin|operator|user) and tenant_id are required.');
        }

        foreach ($this->listAvailableContexts($user) as $ctx) {
            if ($ctx['context_role'] === $contextRole && $ctx['tenant_id'] === $tenantId) {
                $session?->set(self::SESSION_KEY, [
                    'context_role' => $contextRole,
                    'tenant_id' => $tenantId,
                ]);

                $this->audit?->record([
                    'actor' => $actor,
                    'action' => 'context.switch',
                    'target' => "context:{$contextRole}:{$tenantId}",
                    'diff' => ['context_role' => $contextRole, 'tenant_id' => $tenantId],
                    'syntax_check' => 'n/a',
                    'exit_code' => 0,
                    'trace_id' => $traceId,
                    'tier' => 0,
                ]);

                return $ctx;
            }
        }

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'context.switch.denied',
            'target' => "context:{$contextRole}:{$tenantId}",
            'diff' => ['requested_role' => $contextRole, 'requested_tenant' => $tenantId],
            'syntax_check' => 'n/a',
            'exit_code' => 403,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        throw new RuntimeException('Forbidden: requested context is not authorized for this account.', 403);
    }

    /**
     * Enforce strict tenant isolation for the active context.
     *
     * @param array<string, mixed> $activeContext
     */
    public function assertTenantAccess(array $activeContext, string $targetTenantId, string $actor, string $traceId = ''): void
    {
        $role = (string)($activeContext['context_role'] ?? '');
        $activeTenant = (string)($activeContext['tenant_id'] ?? '');

        $allowed = ($role === 'admin' && $activeTenant === 'global')
            || ($role === 'operator' && ($activeTenant === 'global' || $activeTenant === $targetTenantId))
            || ($role === 'user' && $activeTenant === $targetTenantId);

        if (!$allowed) {
            $this->audit?->record([
                'actor' => $actor,
                'action' => 'tenant.access.denied',
                'target' => "tenant:{$targetTenantId}",
                'diff' => ['active_role' => $role, 'active_tenant' => $activeTenant, 'target_tenant' => $targetTenantId],
                'syntax_check' => 'n/a',
                'exit_code' => 403,
                'trace_id' => $traceId,
                'tier' => 0,
            ]);
            throw new RuntimeException('Forbidden: cross-tenant access denied.', 403);
        }
    }

    /**
     * Enforce strictly admin-only access for Tier 2 host operations and context grants.
     *
     * @param array<string, mixed> $activeContext
     */
    public function assertAdminOnly(array $activeContext, string $actor, string $traceId = ''): void
    {
        $allowed = ($activeContext['context_role'] ?? '') === 'admin'
            && !empty($activeContext['can_access_admin_broker']);

        if (!$allowed) {
            $this->audit?->record([
                'actor' => $actor,
                'action' => 'admin.access.denied',
                'target' => 'tier2:admin_only',
                'diff' => ['active_role' => $activeContext['context_role'] ?? null],
                'syntax_check' => 'n/a',
                'exit_code' => 403,
                'trace_id' => $traceId,
                'tier' => 0,
            ]);
            throw new RuntimeException('Forbidden: admin context required for Tier 2 host operations.', 403);
        }
    }

    private static function tierMaxForRole(string $role): int
    {
        return match ($role) {
            'admin' => 2,
            'operator' => 1,
            default => 0,
        };
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /**
     * @param array<string, mixed> $record
     */
    private function upsertRecord(array $record): void
    {
        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoUpdate(
                self::COLLECTION,
                [
                    'user_id' => $record['user_id'],
                    'tenant_id' => $record['tenant_id'],
                    'context_role' => $record['context_role'],
                ],
                ['$set' => $record],
                ['upsert' => true]
            );
            return;
        }

        $all = $this->readFallbackAll();
        $replaced = false;
        foreach ($all as &$row) {
            if (
                ($row['user_id'] ?? '') === $record['user_id']
                && ($row['tenant_id'] ?? '') === $record['tenant_id']
                && ($row['context_role'] ?? '') === $record['context_role']
            ) {
                $row = $record;
                $replaced = true;
                break;
            }
        }
        unset($row);
        if (!$replaced) {
            $all[] = $record;
        }
        $this->writeFallbackAll($all);
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function findByUser(string $userId): array
    {
        if ($this->useMongo()) {
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, ['user_id' => $userId]);
            return array_map(static function (array $d): array {
                unset($d['_id']);
                return $d;
            }, $docs);
        }

        $out = [];
        foreach ($this->readFallbackAll() as $row) {
            if (($row['user_id'] ?? '') === $userId) {
                $out[] = $row;
            }
        }
        return $out;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function readFallbackAll(): array
    {
        if (!is_file($this->fallbackFile)) {
            return [];
        }
        $raw = @file_get_contents($this->fallbackFile);
        if ($raw === false || trim($raw) === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? array_values($decoded) : [];
    }

    /**
     * @param list<array<string, mixed>> $records
     */
    private function writeFallbackAll(array $records): void
    {
        $dir = dirname($this->fallbackFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        $encoded = json_encode($records, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        file_put_contents($this->fallbackFile, $encoded === false ? '[]' : $encoded, LOCK_EX);
        @chmod($this->fallbackFile, 0600);
    }
}
