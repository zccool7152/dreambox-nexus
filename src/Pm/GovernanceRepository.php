<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Database\Database;

/**
 * Dual-Storage Governance Repository (HITL Approvals, Time Entries & AI Agent Usage Logs)
 * Supports MongoDB + SQL + 0700 Private File Fallback.
 */
class GovernanceRepository
{
    private ?Database $db;
    private string $storeDir;
    private bool $sqlTablesEnsured = false;

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
    }

    // ── HITL Approvals ───────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createApproval(array $input): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $proposal = is_array($input['proposal'] ?? null) ? $input['proposal'] : [];
        $before = is_array($input['before_state'] ?? null) ? $input['before_state'] : null;

        $record = [
            'id' => 'apr_' . bin2hex(random_bytes(10)),
            'project_id' => (string)$input['project_id'],
            'task_id' => (string)$input['task_id'],
            'requester_id' => (string)$input['requester_id'],
            'requester_type' => (string)($input['requester_type'] ?? 'agent'),
            'action_type' => trim((string)($input['action_type'] ?? 'status_transition')),
            'summary' => trim((string)($input['summary'] ?? 'Approval requested')),
            'proposal' => $proposal,
            'before_state' => $before,
            'status' => 'pending',
            'reviewer_id' => null,
            'decision_reason' => null,
            'decided_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $propJson = json_encode($proposal, JSON_UNESCAPED_SLASHES);
        $beforeJson = $before !== null ? json_encode($before, JSON_UNESCAPED_SLASHES) : null;

        if ($this->useMongo()) {
            $doc = $record;
            $doc['proposal_json'] = $propJson;
            $doc['before_json'] = $beforeJson;
            unset($doc['proposal'], $doc['before_state']);
            $this->db->mongoInsert('pm_approvals', $doc);
            return $record;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_approvals (id, project_id, task_id, requester_id, requester_type, action_type, summary, proposal_json, before_json, status, reviewer_id, decision_reason, decided_at, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $record['project_id'], $record['task_id'], $record['requester_id'],
                    $record['requester_type'], $record['action_type'], $record['summary'], $propJson,
                    $beforeJson, 'pending', null, null, null, $now, $now,
                ]
            );
            return $record;
        }
        $store = $this->loadFileStore();
        $store['approvals'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findApprovalById(string $id): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_approvals', ['id' => $id]);
            return $doc !== null ? $this->hydrateApproval($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_approvals WHERE id = ?', [$id]);
            return $row !== null ? $this->hydrateApproval($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['approvals'] as $a) {
            if (($a['id'] ?? '') === $id) {
                return $this->hydrateApproval($a);
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listApprovalsByProject(string $projectId, ?string $status = null, int $limit = 50): array
    {
        $limit = max(1, min(100, $limit));
        if ($this->useMongo()) {
            $filter = ['project_id' => $projectId];
            if ($status !== null && $status !== '') {
                $filter['status'] = $status;
            }
            return array_map([$this, 'hydrateApproval'], $this->db->mongoFind('pm_approvals', $filter, ['sort' => ['created_at' => -1], 'limit' => $limit]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_approvals WHERE project_id = ?';
            $params = [$projectId];
            if ($status !== null && $status !== '') {
                $sql .= ' AND status = ?';
                $params[] = $status;
            }
            $sql .= ' ORDER BY created_at DESC LIMIT ' . $limit;
            return array_map([$this, 'hydrateApproval'], $this->db->fetchAll($sql, $params));
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach (array_reverse($store['approvals']) as $a) {
            if (($a['project_id'] ?? '') !== $projectId) {
                continue;
            }
            if ($status !== null && $status !== '' && ($a['status'] ?? '') !== $status) {
                continue;
            }
            $out[] = $this->hydrateApproval($a);
        }
        return array_slice($out, 0, $limit);
    }

    public function countPendingApprovals(?string $projectId = null): int
    {
        if ($this->useMongo()) {
            $filter = ['status' => 'pending'];
            if ($projectId !== null) {
                $filter['project_id'] = $projectId;
            }
            return $this->db->mongoCount('pm_approvals', $filter);
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            if ($projectId !== null) {
                return (int)($this->db->fetch('SELECT COUNT(*) AS c FROM pm_approvals WHERE project_id = ? AND status = ?', [$projectId, 'pending'])['c'] ?? 0);
            }
            return (int)($this->db->fetch('SELECT COUNT(*) AS c FROM pm_approvals WHERE status = ?', ['pending'])['c'] ?? 0);
        }
        $store = $this->loadFileStore();
        $c = 0;
        foreach ($store['approvals'] as $a) {
            if (($a['status'] ?? '') === 'pending' && ($projectId === null || ($a['project_id'] ?? '') === $projectId)) {
                $c++;
            }
        }
        return $c;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function decideApproval(string $id, string $status, string $reviewerId, ?string $reason = null): ?array
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            $modified = $this->db->mongoUpdate('pm_approvals', ['id' => $id, 'status' => 'pending'], [
                '$set' => [
                    'status' => $status,
                    'reviewer_id' => $reviewerId,
                    'decision_reason' => $reason,
                    'decided_at' => $now,
                    'updated_at' => $now,
                ],
            ]);
            if ($modified === 0) {
                return null;
            }
            return $this->findApprovalById($id);
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $affected = $this->db->execute(
                'UPDATE pm_approvals SET status = ?, reviewer_id = ?, decision_reason = ?, decided_at = ?, updated_at = ? WHERE id = ? AND status = ?',
                [$status, $reviewerId, $reason, $now, $now, $id, 'pending']
            );
            if ($affected === 0) {
                return null;
            }
            return $this->findApprovalById($id);
        }
        $store = $this->loadFileStore();
        foreach ($store['approvals'] as &$a) {
            if (($a['id'] ?? '') === $id && ($a['status'] ?? '') === 'pending') {
                $a['status'] = $status;
                $a['reviewer_id'] = $reviewerId;
                $a['decision_reason'] = $reason;
                $a['decided_at'] = $now;
                $a['updated_at'] = $now;
                $this->saveFileStore($store);
                return $this->hydrateApproval($a);
            }
        }
        return null;
    }

    // ── Time Entries ─────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createTimeEntry(array $input): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $record = [
            'id' => 'tim_' . bin2hex(random_bytes(10)),
            'project_id' => (string)$input['project_id'],
            'task_id' => (string)$input['task_id'],
            'actor_id' => (string)$input['actor_id'],
            'actor_type' => (string)($input['actor_type'] ?? 'human'),
            'minutes' => max(1, (int)$input['minutes']),
            'billable' => !isset($input['billable']) || (bool)$input['billable'],
            'note' => isset($input['note']) && trim((string)$input['note']) !== '' ? trim((string)$input['note']) : null,
            'logged_date' => trim((string)($input['logged_date'] ?? gmdate('Y-m-d'))),
            'created_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_time_entries', $record);
            return $record;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_time_entries (id, project_id, task_id, actor_id, actor_type, minutes, billable, note, logged_date, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $record['project_id'], $record['task_id'], $record['actor_id'],
                    $record['actor_type'], $record['minutes'], $record['billable'] ? 1 : 0,
                    $record['note'], $record['logged_date'], $now,
                ]
            );
            return $record;
        }
        $store = $this->loadFileStore();
        $store['time_entries'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listTimeEntriesByTask(string $taskId): array
    {
        if ($this->useMongo()) {
            return array_map([$this, 'hydrateTimeEntry'], $this->db->mongoFind('pm_time_entries', ['task_id' => $taskId], ['sort' => ['created_at' => -1]]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return array_map([$this, 'hydrateTimeEntry'], $this->db->fetchAll('SELECT * FROM pm_time_entries WHERE task_id = ? ORDER BY created_at DESC', [$taskId]));
        }
        $store = $this->loadFileStore();
        $items = array_values(array_map([$this, 'hydrateTimeEntry'], array_filter($store['time_entries'], static fn(array $e): bool => ($e['task_id'] ?? '') === $taskId)));
        usort($items, static fn(array $a, array $b): int => strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? '')));
        return $items;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listTimeEntriesByProject(string $projectId): array
    {
        if ($this->useMongo()) {
            return array_map([$this, 'hydrateTimeEntry'], $this->db->mongoFind('pm_time_entries', ['project_id' => $projectId], ['sort' => ['created_at' => -1]]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return array_map([$this, 'hydrateTimeEntry'], $this->db->fetchAll('SELECT * FROM pm_time_entries WHERE project_id = ? ORDER BY created_at DESC', [$projectId]));
        }
        $store = $this->loadFileStore();
        $items = array_values(array_map([$this, 'hydrateTimeEntry'], array_filter($store['time_entries'], static fn(array $e): bool => ($e['project_id'] ?? '') === $projectId)));
        usort($items, static fn(array $a, array $b): int => strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? '')));
        return $items;
    }

    /**
     * Find a single time entry by ID.
     *
     * @return array<string, mixed>|null
     */
    public function findTimeEntryById(string $id): ?array
    {
        $id = trim($id);
        if ($id === '') {
            return null;
        }
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_time_entries', ['id' => $id]);
            return $doc !== null ? $this->hydrateTimeEntry($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_time_entries WHERE id = ?', [$id]);
            return $row !== null ? $this->hydrateTimeEntry($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['time_entries'] as $e) {
            if (($e['id'] ?? '') === $id) {
                return $this->hydrateTimeEntry($e);
            }
        }
        return null;
    }

    /**
     * Update an existing time entry (minutes, billable, note, logged_date).
     *
     * @param array<string, mixed> $changes
     * @return array<string, mixed>|null
     */
    public function updateTimeEntry(string $id, array $changes): ?array
    {
        $existing = $this->findTimeEntryById($id);
        if ($existing === null) {
            return null;
        }

        $minutes = array_key_exists('minutes', $changes) ? max(1, (int)$changes['minutes']) : (int)$existing['minutes'];
        $billable = array_key_exists('billable', $changes) ? (bool)$changes['billable'] : (bool)$existing['billable'];
        $note = array_key_exists('note', $changes)
            ? (trim((string)$changes['note']) !== '' ? trim((string)$changes['note']) : null)
            : $existing['note'];
        $loggedDate = array_key_exists('logged_date', $changes) && preg_match('/^\d{4}-\d{2}-\d{2}$/', (string)$changes['logged_date'])
            ? (string)$changes['logged_date']
            : (string)$existing['logged_date'];

        $updated = array_merge($existing, [
            'minutes' => $minutes,
            'billable' => $billable,
            'note' => $note,
            'logged_date' => $loggedDate,
        ]);

        if ($this->useMongo()) {
            $this->db->mongoUpdate('pm_time_entries', ['id' => $id], ['$set' => [
                'minutes' => $minutes,
                'billable' => $billable,
                'note' => $note,
                'logged_date' => $loggedDate,
            ]]);
            return $updated;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'UPDATE pm_time_entries SET minutes = ?, billable = ?, note = ?, logged_date = ? WHERE id = ?',
                [$minutes, $billable ? 1 : 0, $note, $loggedDate, $id]
            );
            return $updated;
        }

        $store = $this->loadFileStore();
        foreach ($store['time_entries'] as &$e) {
            if (($e['id'] ?? '') === $id) {
                $e['minutes'] = $minutes;
                $e['billable'] = $billable;
                $e['note'] = $note;
                $e['logged_date'] = $loggedDate;
                $this->saveFileStore($store);
                return $this->hydrateTimeEntry($e);
            }
        }
        unset($e);
        return $updated;
    }

    /**
     * Permanently delete a time entry.
     */
    public function deleteTimeEntry(string $id): bool
    {
        if ($this->useMongo()) {
            return $this->db->mongoDelete('pm_time_entries', ['id' => $id]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('DELETE FROM pm_time_entries WHERE id = ?', [$id]) > 0;
        }
        $store = $this->loadFileStore();
        $before = count($store['time_entries']);
        $store['time_entries'] = array_values(array_filter(
            $store['time_entries'],
            static fn(array $e): bool => ($e['id'] ?? '') !== $id
        ));
        if (count($store['time_entries']) < $before) {
            $this->saveFileStore($store);
            return true;
        }
        return false;
    }

    /**
     * Replace time entries for a (task_id, actor_id, logged_date) with an exact target hour count (0 clears the day).
     * Strictly scoped to $actorId unless $allActors is explicitly enabled by an authorized caller.
     *
     * @return array<string, mixed>
     */
    public function setTaskDayHours(
        string $projectId,
        string $taskId,
        string $actorId,
        string $loggedDate,
        float $targetHours,
        bool $billable = true,
        ?string $note = null,
        bool $allActors = false
    ): array {
        $existing = $this->listTimeEntriesByTask($taskId);
        foreach ($existing as $entry) {
            $eDate = substr((string)($entry['logged_date'] ?? ''), 0, 10);
            if ($eDate !== $loggedDate) {
                continue;
            }
            if (($entry['project_id'] ?? '') !== $projectId) {
                continue;
            }
            if (!$allActors && (string)($entry['actor_id'] ?? '') !== $actorId) {
                continue;
            }
            $this->deleteTimeEntry((string)$entry['id']);
        }

        $minutes = (int)round(max(0.0, min(24.0, $targetHours)) * 60);
        if ($minutes <= 0) {
            return [
                'cleared' => true,
                'task_id' => $taskId,
                'actor_id' => $actorId,
                'logged_date' => $loggedDate,
                'minutes' => 0,
                'hours' => 0.0,
            ];
        }

        $created = $this->createTimeEntry([
            'project_id' => $projectId,
            'task_id' => $taskId,
            'actor_id' => $actorId,
            'actor_type' => str_starts_with($actorId, 'agt_') ? 'agent' : 'human',
            'minutes' => $minutes,
            'billable' => $billable,
            'note' => $note ?? ('Weekly timesheet (' . $loggedDate . ')'),
            'logged_date' => $loggedDate,
        ]);
        $created['hours'] = round($minutes / 60, 2);
        return $created;
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createAgentUsage(array $input): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $prompt = max(0, (int)($input['prompt_tokens'] ?? 0));
        $completion = max(0, (int)($input['completion_tokens'] ?? 0));
        $total = isset($input['total_tokens']) && (int)$input['total_tokens'] > 0
            ? (int)$input['total_tokens']
            : ($prompt + $completion);
        $cost = round(max(0.0, (float)($input['cost_usd'] ?? 0.0)), 6);

        $record = [
            'id' => 'usg_' . bin2hex(random_bytes(10)),
            'project_id' => (string)$input['project_id'],
            'task_id' => (string)$input['task_id'],
            'agent_id' => (string)$input['agent_id'],
            'model_name' => trim((string)($input['model_name'] ?? 'unknown')),
            'prompt_tokens' => $prompt,
            'completion_tokens' => $completion,
            'total_tokens' => $total,
            'cost_usd' => $cost,
            'duration_ms' => max(0, (int)($input['duration_ms'] ?? 0)),
            'trace_id' => isset($input['trace_id']) && $input['trace_id'] !== '' ? (string)$input['trace_id'] : null,
            'created_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_agent_usage_logs', $record);
            return $record;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_agent_usage_logs (id, project_id, task_id, agent_id, model_name, prompt_tokens, completion_tokens, total_tokens, cost_usd, duration_ms, trace_id, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $record['project_id'], $record['task_id'], $record['agent_id'],
                    $record['model_name'], $prompt, $completion, $total, $cost,
                    $record['duration_ms'], $record['trace_id'], $now,
                ]
            );
            return $record;
        }
        $store = $this->loadFileStore();
        $store['usage_logs'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listAgentUsageByTask(string $taskId): array
    {
        if ($this->useMongo()) {
            return array_map([$this, 'hydrateUsage'], $this->db->mongoFind('pm_agent_usage_logs', ['task_id' => $taskId], ['sort' => ['created_at' => -1]]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return array_map([$this, 'hydrateUsage'], $this->db->fetchAll('SELECT * FROM pm_agent_usage_logs WHERE task_id = ? ORDER BY created_at DESC', [$taskId]));
        }
        $store = $this->loadFileStore();
        $items = array_values(array_map([$this, 'hydrateUsage'], array_filter($store['usage_logs'], static fn(array $u): bool => ($u['task_id'] ?? '') === $taskId)));
        usort($items, static fn(array $a, array $b): int => strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? '')));
        return $items;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listAgentUsageByProject(string $projectId): array
    {
        if ($this->useMongo()) {
            return array_map([$this, 'hydrateUsage'], $this->db->mongoFind('pm_agent_usage_logs', ['project_id' => $projectId], ['sort' => ['created_at' => -1]]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return array_map([$this, 'hydrateUsage'], $this->db->fetchAll('SELECT * FROM pm_agent_usage_logs WHERE project_id = ? ORDER BY created_at DESC', [$projectId]));
        }
        $store = $this->loadFileStore();
        $items = array_values(array_map([$this, 'hydrateUsage'], array_filter($store['usage_logs'], static fn(array $u): bool => ($u['project_id'] ?? '') === $projectId)));
        usort($items, static fn(array $a, array $b): int => strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? '')));
        return $items;
    }

    // ── Hydration & Storage ──────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateApproval(array $raw): array
    {
        $proposal = isset($raw['proposal']) && is_array($raw['proposal'])
            ? $raw['proposal']
            : (json_decode((string)($raw['proposal_json'] ?? '{}'), true) ?: []);
        $before = isset($raw['before_state']) && is_array($raw['before_state'])
            ? $raw['before_state']
            : (isset($raw['before_json']) && $raw['before_json'] !== null ? (json_decode((string)$raw['before_json'], true) ?: null) : null);

        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'task_id' => (string)($raw['task_id'] ?? ''),
            'requester_id' => (string)($raw['requester_id'] ?? ''),
            'requester_type' => (string)($raw['requester_type'] ?? 'agent'),
            'action_type' => (string)($raw['action_type'] ?? ''),
            'summary' => (string)($raw['summary'] ?? ''),
            'proposal' => $proposal,
            'before_state' => $before,
            'status' => (string)($raw['status'] ?? 'pending'),
            'reviewer_id' => $raw['reviewer_id'] ?? null,
            'decision_reason' => $raw['decision_reason'] ?? null,
            'decided_at' => $raw['decided_at'] ?? null,
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateTimeEntry(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'task_id' => (string)($raw['task_id'] ?? ''),
            'actor_id' => (string)($raw['actor_id'] ?? ''),
            'actor_type' => (string)($raw['actor_type'] ?? 'human'),
            'minutes' => (int)($raw['minutes'] ?? 0),
            'billable' => (bool)($raw['billable'] ?? true),
            'note' => $raw['note'] ?? null,
            'logged_date' => (string)($raw['logged_date'] ?? ''),
            'created_at' => (string)($raw['created_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateUsage(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'task_id' => (string)($raw['task_id'] ?? ''),
            'agent_id' => (string)($raw['agent_id'] ?? ''),
            'model_name' => (string)($raw['model_name'] ?? ''),
            'prompt_tokens' => (int)($raw['prompt_tokens'] ?? 0),
            'completion_tokens' => (int)($raw['completion_tokens'] ?? 0),
            'total_tokens' => (int)($raw['total_tokens'] ?? 0),
            'cost_usd' => round((float)($raw['cost_usd'] ?? 0.0), 6),
            'duration_ms' => (int)($raw['duration_ms'] ?? 0),
            'trace_id' => $raw['trace_id'] ?? null,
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
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_approvals (id VARCHAR(64) PRIMARY KEY, project_id VARCHAR(64) NOT NULL, task_id VARCHAR(64) NOT NULL, requester_id VARCHAR(64) NOT NULL, requester_type VARCHAR(16) NOT NULL DEFAULT \'agent\', action_type VARCHAR(64) NOT NULL, summary VARCHAR(255) NOT NULL, proposal_json TEXT NOT NULL, before_json TEXT NULL, status VARCHAR(24) NOT NULL DEFAULT \'pending\', reviewer_id VARCHAR(64) NULL, decision_reason TEXT NULL, decided_at TEXT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_time_entries (id VARCHAR(64) PRIMARY KEY, project_id VARCHAR(64) NOT NULL, task_id VARCHAR(64) NOT NULL, actor_id VARCHAR(64) NOT NULL, actor_type VARCHAR(16) NOT NULL DEFAULT \'human\', minutes INTEGER NOT NULL, billable INTEGER NOT NULL DEFAULT 1, note TEXT NULL, logged_date VARCHAR(16) NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_agent_usage_logs (id VARCHAR(64) PRIMARY KEY, project_id VARCHAR(64) NOT NULL, task_id VARCHAR(64) NOT NULL, agent_id VARCHAR(64) NOT NULL, model_name VARCHAR(120) NOT NULL, prompt_tokens INTEGER NOT NULL DEFAULT 0, completion_tokens INTEGER NOT NULL DEFAULT 0, total_tokens INTEGER NOT NULL DEFAULT 0, cost_usd REAL NOT NULL DEFAULT 0, duration_ms INTEGER NOT NULL DEFAULT 0, trace_id VARCHAR(64) NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)');
        } else {
            $migrationFile = dirname(__DIR__, 2) . '/database/migrations/027_create_pm_governance_tables.sql';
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
     * @return array{approvals: array<int, array<string, mixed>>, time_entries: array<int, array<string, mixed>>, usage_logs: array<int, array<string, mixed>>}
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . '/governance_store.json';
        if (!is_file($file)) {
            return ['approvals' => [], 'time_entries' => [], 'usage_logs' => []];
        }
        $dec = json_decode((string)file_get_contents($file), true);
        if (!is_array($dec)) {
            return ['approvals' => [], 'time_entries' => [], 'usage_logs' => []];
        }
        return [
            'approvals' => is_array($dec['approvals'] ?? null) ? $dec['approvals'] : [],
            'time_entries' => is_array($dec['time_entries'] ?? null) ? $dec['time_entries'] : [],
            'usage_logs' => is_array($dec['usage_logs'] ?? null) ? $dec['usage_logs'] : [],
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
        $file = $this->storeDir . '/governance_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }
}
