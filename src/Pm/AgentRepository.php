<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Database\Database;
use RuntimeException;

/**
 * Dual-Storage AI Agent Profiles, Scoped API Tokens, Task Leases & Handoffs Repository
 * (MongoDB + SQL + Private 0700 File Fallback)
 */
class AgentRepository
{
    public const VALID_AGENT_STATUSES = ['active', 'suspended', 'revoked'];

    private ?Database $db;
    private string $storeDir;
    private bool $sqlTablesEnsured = false;

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
    }

    // ── Agent Profiles ───────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createAgent(array $input, string $createdBy): array
    {
        $name = trim((string)($input['name'] ?? ''));
        $slug = strtolower(trim((string)($input['slug'] ?? '')));
        if ($name === '' || !preg_match('/^[a-z0-9][a-z0-9_-]{1,63}$/', $slug)) {
            throw new InvalidArgumentException('Valid agent name and lowercase slug (2-64 chars) are required.', 422);
        }

        if ($this->findAgentBySlug($slug) !== null) {
            throw new RuntimeException("Agent slug '{$slug}' already exists.", 409);
        }

        $modelHint = isset($input['model_hint']) && trim((string)$input['model_hint']) !== '' ? trim((string)$input['model_hint']) : null;
        $caps = [];
        if (is_array($input['capabilities'] ?? null)) {
            foreach ($input['capabilities'] as $c) {
                if (is_scalar($c) && trim((string)$c) !== '') {
                    $caps[strtolower(trim((string)$c))] = true;
                }
            }
        }
        $capabilities = array_keys($caps);
        $now = gmdate('Y-m-d H:i:s');

        $record = [
            'id' => 'agt_' . bin2hex(random_bytes(10)),
            'name' => $name,
            'slug' => $slug,
            'model_hint' => $modelHint,
            'capabilities' => $capabilities,
            'status' => 'active',
            'created_by' => $createdBy,
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $capsJson = json_encode($capabilities, JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $record;
            $doc['capabilities_json'] = $capsJson;
            unset($doc['capabilities']);
            $this->db->mongoInsert('pm_agent_profiles', $doc);
            return $record;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_agent_profiles (id, name, slug, model_hint, capabilities_json, status, created_by, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$record['id'], $name, $slug, $modelHint, $capsJson, 'active', $createdBy, $now, $now]
            );
            return $record;
        }

        $store = $this->loadFileStore();
        $store['agents'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findAgentById(string $id): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_agent_profiles', ['id' => $id]);
            return $doc !== null ? $this->hydrateAgent($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_agent_profiles WHERE id = ?', [$id]);
            return $row !== null ? $this->hydrateAgent($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['agents'] as $a) {
            if (($a['id'] ?? '') === $id) {
                return $this->hydrateAgent($a);
            }
        }
        return null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findAgentBySlug(string $slug): ?array
    {
        $slug = strtolower(trim($slug));
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_agent_profiles', ['slug' => $slug]);
            return $doc !== null ? $this->hydrateAgent($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_agent_profiles WHERE slug = ?', [$slug]);
            return $row !== null ? $this->hydrateAgent($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['agents'] as $a) {
            if (strtolower((string)($a['slug'] ?? '')) === $slug) {
                return $this->hydrateAgent($a);
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listAgents(): array
    {
        if ($this->useMongo()) {
            return array_map([$this, 'hydrateAgent'], $this->db->mongoFind('pm_agent_profiles', [], ['sort' => ['created_at' => -1]]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return array_map([$this, 'hydrateAgent'], $this->db->fetchAll('SELECT * FROM pm_agent_profiles ORDER BY created_at DESC'));
        }
        $store = $this->loadFileStore();
        return array_map([$this, 'hydrateAgent'], $store['agents']);
    }

    // ── Scoped API Tokens ────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $tokenRecord
     * @return array<string, mixed>
     */
    public function createTokenRecord(array $tokenRecord): array
    {
        $scopesJson = json_encode((array)($tokenRecord['scopes'] ?? []), JSON_UNESCAPED_SLASHES);
        $projectsJson = json_encode((array)($tokenRecord['project_ids'] ?? []), JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $tokenRecord;
            $doc['scopes_json'] = $scopesJson;
            $doc['project_ids_json'] = $projectsJson;
            unset($doc['scopes'], $doc['project_ids']);
            $this->db->mongoInsert('pm_api_tokens', $doc);
            return $this->hydrateToken($tokenRecord);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_api_tokens (id, agent_id, name, token_prefix, token_hash, scopes_json, project_ids_json, expires_at, last_used_at, revoked_at, created_by, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $tokenRecord['id'], $tokenRecord['agent_id'], $tokenRecord['name'],
                    $tokenRecord['token_prefix'], $tokenRecord['token_hash'], $scopesJson,
                    $projectsJson, $tokenRecord['expires_at'], null, null,
                    $tokenRecord['created_by'], $tokenRecord['created_at'],
                ]
            );
            return $this->hydrateToken($tokenRecord);
        }

        $store = $this->loadFileStore();
        $store['tokens'][] = $tokenRecord;
        $this->saveFileStore($store);
        return $this->hydrateToken($tokenRecord);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findTokenByHash(string $tokenHash): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_api_tokens', ['token_hash' => $tokenHash]);
            return $doc !== null ? $this->hydrateToken($doc, true) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_api_tokens WHERE token_hash = ?', [$tokenHash]);
            return $row !== null ? $this->hydrateToken($row, true) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['tokens'] as $t) {
            if (hash_equals((string)($t['token_hash'] ?? ''), $tokenHash)) {
                return $this->hydrateToken($t, true);
            }
        }
        return null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findTokenById(string $id): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_api_tokens', ['id' => $id]);
            return $doc !== null ? $this->hydrateToken($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_api_tokens WHERE id = ?', [$id]);
            return $row !== null ? $this->hydrateToken($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['tokens'] as $t) {
            if (($t['id'] ?? '') === $id) {
                return $this->hydrateToken($t);
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listTokens(?string $agentId = null): array
    {
        if ($this->useMongo()) {
            $filter = $agentId !== null ? ['agent_id' => $agentId] : [];
            return array_map(fn(array $d) => $this->hydrateToken($d), $this->db->mongoFind('pm_api_tokens', $filter, ['sort' => ['created_at' => -1]]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_api_tokens';
            $params = [];
            if ($agentId !== null) {
                $sql .= ' WHERE agent_id = ?';
                $params[] = $agentId;
            }
            $sql .= ' ORDER BY created_at DESC';
            return array_map(fn(array $r) => $this->hydrateToken($r), $this->db->fetchAll($sql, $params));
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['tokens'] as $t) {
            if ($agentId === null || ($t['agent_id'] ?? '') === $agentId) {
                $out[] = $this->hydrateToken($t);
            }
        }
        return $out;
    }

    public function touchTokenLastUsed(string $id): void
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            $this->db->mongoUpdate('pm_api_tokens', ['id' => $id], ['$set' => ['last_used_at' => $now]]);
            return;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute('UPDATE pm_api_tokens SET last_used_at = ? WHERE id = ?', [$now, $id]);
            return;
        }
        $store = $this->loadFileStore();
        foreach ($store['tokens'] as &$t) {
            if (($t['id'] ?? '') === $id) {
                $t['last_used_at'] = $now;
                $this->saveFileStore($store);
                return;
            }
        }
        unset($t);
    }

    public function revokeToken(string $id): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_api_tokens', ['id' => $id, 'revoked_at' => null], ['$set' => ['revoked_at' => $now]]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('UPDATE pm_api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL', [$now, $id]) > 0;
        }
        $store = $this->loadFileStore();
        foreach ($store['tokens'] as &$t) {
            if (($t['id'] ?? '') === $id && ($t['revoked_at'] ?? null) === null) {
                $t['revoked_at'] = $now;
                $this->saveFileStore($store);
                return true;
            }
        }
        unset($t);
        return false;
    }

    // ── Task Leases ──────────────────────────────────────────────────────────

    /**
     * Sweep expired leases by marking them 'expired'.
     */
    public function expireStaleLeases(?int $now = null): int
    {
        $ts = $now ?? time();
        if ($this->useMongo()) {
            return $this->db->mongoUpdate(
                'pm_task_leases',
                ['status' => 'active', 'expires_at' => ['$lte' => $ts]],
                ['$set' => ['status' => 'expired']]
            );
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute(
                "UPDATE pm_task_leases SET status = 'expired' WHERE status = 'active' AND expires_at <= ?",
                [$ts]
            );
        }
        $store = $this->loadFileStore();
        $changed = 0;
        foreach ($store['leases'] as &$l) {
            if (($l['status'] ?? '') === 'active' && (int)($l['expires_at'] ?? 0) <= $ts) {
                $l['status'] = 'expired';
                $changed++;
            }
        }
        unset($l);
        if ($changed > 0) {
            $this->saveFileStore($store);
        }
        return $changed;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getActiveLeaseForTask(string $taskId): ?array
    {
        $this->expireStaleLeases();
        $now = time();

        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_task_leases', [
                'task_id' => $taskId,
                'status' => 'active',
                'expires_at' => ['$gt' => $now],
            ]);
            return $doc !== null ? $this->hydrateLease($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch(
                "SELECT * FROM pm_task_leases WHERE task_id = ? AND status = 'active' AND expires_at > ? ORDER BY claimed_at DESC LIMIT 1",
                [$taskId, $now]
            );
            return $row !== null ? $this->hydrateLease($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['leases'] as $l) {
            if (($l['task_id'] ?? '') === $taskId && ($l['status'] ?? '') === 'active' && (int)($l['expires_at'] ?? 0) > $now) {
                return $this->hydrateLease($l);
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listActiveLeases(?string $projectId = null): array
    {
        $this->expireStaleLeases();
        $now = time();

        if ($this->useMongo()) {
            $filter = ['status' => 'active', 'expires_at' => ['$gt' => $now]];
            if ($projectId !== null) {
                $filter['project_id'] = $projectId;
            }
            return array_map([$this, 'hydrateLease'], $this->db->mongoFind('pm_task_leases', $filter, ['sort' => ['claimed_at' => -1]]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = "SELECT * FROM pm_task_leases WHERE status = 'active' AND expires_at > ?";
            $params = [$now];
            if ($projectId !== null) {
                $sql .= ' AND project_id = ?';
                $params[] = $projectId;
            }
            $sql .= ' ORDER BY claimed_at DESC';
            return array_map([$this, 'hydrateLease'], $this->db->fetchAll($sql, $params));
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['leases'] as $l) {
            if (($l['status'] ?? '') === 'active' && (int)($l['expires_at'] ?? 0) > $now) {
                if ($projectId === null || ($l['project_id'] ?? '') === $projectId) {
                    $out[] = $this->hydrateLease($l);
                }
            }
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $lease
     * @return array<string, mixed>
     */
    public function createLease(array $lease): array
    {
        $taskId = (string)($lease['task_id'] ?? '');
        $now = time();

        if ($this->useMongo()) {
            $existing = $this->db->mongoFindOne('pm_task_leases', [
                'task_id' => $taskId,
                'status' => 'active',
                'expires_at' => ['$gt' => $now],
            ]);
            if ($existing !== null) {
                throw new RuntimeException('Task already has an active lease.', 409);
            }
            $this->db->mongoInsert('pm_task_leases', $lease);
            return $this->hydrateLease($lease);
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->transaction(function (Database $db) use ($lease, $taskId, $now): void {
                $existing = $db->fetch(
                    "SELECT id FROM pm_task_leases WHERE task_id = ? AND status = 'active' AND expires_at > ? LIMIT 1",
                    [$taskId, $now]
                );
                if ($existing !== null) {
                    throw new RuntimeException('Task already has an active lease.', 409);
                }
                $db->execute(
                    'INSERT INTO pm_task_leases (id, task_id, project_id, holder_id, holder_type, lease_token, status, claimed_at, heartbeat_at, expires_at, released_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    [
                        $lease['id'], $lease['task_id'], $lease['project_id'], $lease['holder_id'],
                        $lease['holder_type'], $lease['lease_token'], $lease['status'],
                        $lease['claimed_at'], $lease['heartbeat_at'], $lease['expires_at'], null,
                    ]
                );
            });
            return $this->hydrateLease($lease);
        }
        $store = $this->loadFileStore();
        foreach ($store['leases'] as $l) {
            if (($l['task_id'] ?? '') === $taskId && ($l['status'] ?? '') === 'active' && (int)($l['expires_at'] ?? 0) > $now) {
                throw new RuntimeException('Task already has an active lease.', 409);
            }
        }
        $store['leases'][] = $lease;
        $this->saveFileStore($store);
        return $this->hydrateLease($lease);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function updateLeaseExpiry(string $leaseId, int $newExpiresAt): ?array
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            $this->db->mongoUpdate('pm_task_leases', ['id' => $leaseId], ['$set' => ['heartbeat_at' => $now, 'expires_at' => $newExpiresAt]]);
            $doc = $this->db->mongoFindOne('pm_task_leases', ['id' => $leaseId]);
            return $doc !== null ? $this->hydrateLease($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute('UPDATE pm_task_leases SET heartbeat_at = ?, expires_at = ? WHERE id = ?', [$now, $newExpiresAt, $leaseId]);
            $row = $this->db->fetch('SELECT * FROM pm_task_leases WHERE id = ?', [$leaseId]);
            return $row !== null ? $this->hydrateLease($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['leases'] as &$l) {
            if (($l['id'] ?? '') === $leaseId) {
                $l['heartbeat_at'] = $now;
                $l['expires_at'] = $newExpiresAt;
                $this->saveFileStore($store);
                return $this->hydrateLease($l);
            }
        }
        unset($l);
        return null;
    }

    public function releaseLease(string $leaseId): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_task_leases', ['id' => $leaseId, 'status' => 'active'], ['$set' => ['status' => 'released', 'released_at' => $now]]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute("UPDATE pm_task_leases SET status = 'released', released_at = ? WHERE id = ? AND status = 'active'", [$now, $leaseId]) > 0;
        }
        $store = $this->loadFileStore();
        foreach ($store['leases'] as &$l) {
            if (($l['id'] ?? '') === $leaseId && ($l['status'] ?? '') === 'active') {
                $l['status'] = 'released';
                $l['released_at'] = $now;
                $this->saveFileStore($store);
                return true;
            }
        }
        unset($l);
        return false;
    }

    // ── Structured Task Handoffs ─────────────────────────────────────────────

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createHandoff(string $taskId, string $projectId, string $authorId, string $authorType, array $input, ?string $traceId = null): array
    {
        $summary = trim((string)($input['summary'] ?? ''));
        if ($summary === '') {
            throw new InvalidArgumentException('Handoff summary is required.', 422);
        }

        $nextSteps = isset($input['next_steps']) && trim((string)$input['next_steps']) !== '' ? trim((string)$input['next_steps']) : null;
        $statusHint = isset($input['status_hint']) && trim((string)$input['status_hint']) !== '' ? strtolower(trim((string)$input['status_hint'])) : null;
        $artifacts = is_array($input['artifacts'] ?? null) ? array_values($input['artifacts']) : [];
        $now = gmdate('Y-m-d H:i:s');

        $record = [
            'id' => 'hnd_' . bin2hex(random_bytes(10)),
            'task_id' => $taskId,
            'project_id' => $projectId,
            'author_id' => $authorId,
            'author_type' => in_array($authorType, ['agent', 'human'], true) ? $authorType : 'human',
            'summary' => $summary,
            'next_steps' => $nextSteps,
            'artifacts' => $artifacts,
            'status_hint' => $statusHint,
            'trace_id' => $traceId,
            'created_at' => $now,
        ];

        $artifactsJson = json_encode($artifacts, JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $record;
            $doc['artifacts_json'] = $artifactsJson;
            unset($doc['artifacts']);
            $this->db->mongoInsert('pm_task_handoffs', $doc);
            return $record;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_task_handoffs (id, task_id, project_id, author_id, author_type, summary, next_steps, artifacts_json, status_hint, trace_id, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$record['id'], $taskId, $projectId, $authorId, $record['author_type'], $summary, $nextSteps, $artifactsJson, $statusHint, $traceId, $now]
            );
            return $record;
        }

        $store = $this->loadFileStore();
        $store['handoffs'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listHandoffsForTask(string $taskId): array
    {
        if ($this->useMongo()) {
            return array_map([$this, 'hydrateHandoff'], $this->db->mongoFind('pm_task_handoffs', ['task_id' => $taskId], ['sort' => ['created_at' => 1]]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return array_map([$this, 'hydrateHandoff'], $this->db->fetchAll(
                'SELECT * FROM pm_task_handoffs WHERE task_id = ? ORDER BY created_at ASC',
                [$taskId]
            ));
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['handoffs'] as $h) {
            if (($h['task_id'] ?? '') === $taskId) {
                $out[] = $this->hydrateHandoff($h);
            }
        }
        return $out;
    }

    // ── Hydration & Storage Helpers ──────────────────────────────────────────

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateAgent(array $raw): array
    {
        $caps = [];
        if (isset($raw['capabilities']) && is_array($raw['capabilities'])) {
            $caps = $raw['capabilities'];
        } elseif (!empty($raw['capabilities_json'])) {
            $d = json_decode((string)$raw['capabilities_json'], true);
            if (is_array($d)) {
                $caps = $d;
            }
        }
        return [
            'id' => (string)($raw['id'] ?? ''),
            'name' => (string)($raw['name'] ?? ''),
            'slug' => (string)($raw['slug'] ?? ''),
            'model_hint' => isset($raw['model_hint']) && $raw['model_hint'] !== '' ? (string)$raw['model_hint'] : null,
            'capabilities' => $caps,
            'status' => (string)($raw['status'] ?? 'active'),
            'created_by' => (string)($raw['created_by'] ?? ''),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateToken(array $raw, bool $includeHash = false): array
    {
        $scopes = [];
        if (isset($raw['scopes']) && is_array($raw['scopes'])) {
            $scopes = $raw['scopes'];
        } elseif (!empty($raw['scopes_json'])) {
            $d = json_decode((string)$raw['scopes_json'], true);
            if (is_array($d)) {
                $scopes = $d;
            }
        }

        $projectIds = [];
        if (isset($raw['project_ids']) && is_array($raw['project_ids'])) {
            $projectIds = $raw['project_ids'];
        } elseif (!empty($raw['project_ids_json'])) {
            $d = json_decode((string)$raw['project_ids_json'], true);
            if (is_array($d)) {
                $projectIds = $d;
            }
        }

        $out = [
            'id' => (string)($raw['id'] ?? ''),
            'agent_id' => (string)($raw['agent_id'] ?? ''),
            'name' => (string)($raw['name'] ?? ''),
            'token_prefix' => (string)($raw['token_prefix'] ?? ''),
            'scopes' => $scopes,
            'project_ids' => $projectIds,
            'expires_at' => isset($raw['expires_at']) && $raw['expires_at'] !== null ? (int)$raw['expires_at'] : null,
            'last_used_at' => $raw['last_used_at'] ?? null,
            'revoked_at' => $raw['revoked_at'] ?? null,
            'created_by' => (string)($raw['created_by'] ?? ''),
            'created_at' => (string)($raw['created_at'] ?? ''),
        ];

        if ($includeHash) {
            $out['token_hash'] = (string)($raw['token_hash'] ?? '');
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateLease(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'task_id' => (string)($raw['task_id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'holder_id' => (string)($raw['holder_id'] ?? ''),
            'holder_type' => (string)($raw['holder_type'] ?? 'agent'),
            'lease_token' => (string)($raw['lease_token'] ?? ''),
            'status' => (string)($raw['status'] ?? 'active'),
            'claimed_at' => (string)($raw['claimed_at'] ?? ''),
            'heartbeat_at' => (string)($raw['heartbeat_at'] ?? ''),
            'expires_at' => (int)($raw['expires_at'] ?? 0),
            'released_at' => $raw['released_at'] ?? null,
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateHandoff(array $raw): array
    {
        $artifacts = [];
        if (isset($raw['artifacts']) && is_array($raw['artifacts'])) {
            $artifacts = $raw['artifacts'];
        } elseif (!empty($raw['artifacts_json'])) {
            $d = json_decode((string)$raw['artifacts_json'], true);
            if (is_array($d)) {
                $artifacts = $d;
            }
        }
        return [
            'id' => (string)($raw['id'] ?? ''),
            'task_id' => (string)($raw['task_id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'author_id' => (string)($raw['author_id'] ?? ''),
            'author_type' => (string)($raw['author_type'] ?? 'agent'),
            'summary' => (string)($raw['summary'] ?? ''),
            'next_steps' => isset($raw['next_steps']) && $raw['next_steps'] !== '' ? (string)$raw['next_steps'] : null,
            'artifacts' => $artifacts,
            'status_hint' => isset($raw['status_hint']) && $raw['status_hint'] !== '' ? (string)$raw['status_hint'] : null,
            'trace_id' => isset($raw['trace_id']) && $raw['trace_id'] !== '' ? (string)$raw['trace_id'] : null,
            'created_at' => (string)($raw['created_at'] ?? ''),
        ];
    }

    private function useMongo(): bool
    {
        return $this->db !== null && !$this->db->isSql() && $this->db->isAlive();
    }

    private function useSql(): bool
    {
        return $this->db !== null && $this->db->isSql() && $this->db->isAlive();
    }

    private function ensureSqlTables(): void
    {
        if ($this->sqlTablesEnsured || !$this->useSql()) {
            return;
        }
        if ($this->db->getDriver() === 'sqlite') {
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_agent_profiles (id VARCHAR(64) PRIMARY KEY, name VARCHAR(120) NOT NULL, slug VARCHAR(64) NOT NULL UNIQUE, model_hint VARCHAR(80) NULL, capabilities_json TEXT NULL, status VARCHAR(24) NOT NULL DEFAULT \'active\', created_by VARCHAR(64) NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_api_tokens (id VARCHAR(64) PRIMARY KEY, agent_id VARCHAR(64) NOT NULL, name VARCHAR(120) NOT NULL, token_prefix VARCHAR(24) NOT NULL, token_hash VARCHAR(64) NOT NULL UNIQUE, scopes_json TEXT NOT NULL, project_ids_json TEXT NULL, expires_at INTEGER NULL, last_used_at TEXT NULL, revoked_at TEXT NULL, created_by VARCHAR(64) NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_task_leases (id VARCHAR(64) PRIMARY KEY, task_id VARCHAR(64) NOT NULL, project_id VARCHAR(64) NOT NULL, holder_id VARCHAR(64) NOT NULL, holder_type VARCHAR(16) NOT NULL DEFAULT \'agent\', lease_token VARCHAR(64) NOT NULL, status VARCHAR(24) NOT NULL DEFAULT \'active\', claimed_at TEXT DEFAULT CURRENT_TIMESTAMP, heartbeat_at TEXT DEFAULT CURRENT_TIMESTAMP, expires_at INTEGER NOT NULL, released_at TEXT NULL)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_task_handoffs (id VARCHAR(64) PRIMARY KEY, task_id VARCHAR(64) NOT NULL, project_id VARCHAR(64) NOT NULL, author_id VARCHAR(64) NOT NULL, author_type VARCHAR(16) NOT NULL DEFAULT \'agent\', summary TEXT NOT NULL, next_steps TEXT NULL, artifacts_json TEXT NULL, status_hint VARCHAR(48) NULL, trace_id VARCHAR(64) NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)');
        } else {
            $migrationFile = dirname(__DIR__, 2) . '/database/migrations/023_create_pm_agent_tables.sql';
            if (is_file($migrationFile)) {
                $sql = (string)file_get_contents($migrationFile);
                foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) {
                    if ($stmt !== '' && !str_starts_with($stmt, '--')) {
                        $this->db->execute($stmt);
                    }
                }
            }
        }
        $this->sqlTablesEnsured = true;
    }

    /**
     * @return array{agents: array<int, array<string, mixed>>, tokens: array<int, array<string, mixed>>, leases: array<int, array<string, mixed>>, handoffs: array<int, array<string, mixed>>}
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . '/agents_store.json';
        if (!is_file($file)) {
            return ['agents' => [], 'tokens' => [], 'leases' => [], 'handoffs' => []];
        }
        $decoded = json_decode((string)file_get_contents($file), true);
        if (!is_array($decoded)) {
            return ['agents' => [], 'tokens' => [], 'leases' => [], 'handoffs' => []];
        }
        return [
            'agents' => is_array($decoded['agents'] ?? null) ? $decoded['agents'] : [],
            'tokens' => is_array($decoded['tokens'] ?? null) ? $decoded['tokens'] : [],
            'leases' => is_array($decoded['leases'] ?? null) ? $decoded['leases'] : [],
            'handoffs' => is_array($decoded['handoffs'] ?? null) ? $decoded['handoffs'] : [],
        ];
    }

    /**
     * @param array<string, mixed> $store
     */
    private function saveFileStore(array $store): void
    {
        if (!is_dir($this->storeDir)) {
            @mkdir($this->storeDir, 0700, true);
        }
        @chmod($this->storeDir, 0700);
        $file = $this->storeDir . '/agents_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }
}
