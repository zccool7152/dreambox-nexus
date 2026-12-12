<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Database\Database;
use RuntimeException;

/**
 * Dual-Storage Sprints, Milestones & Burndown Snapshots Repository (MongoDB + SQL + 0700 File Fallback)
 */
class SprintRepository
{
    public const VALID_SPRINT_STATUSES = ['planned', 'active', 'completed'];
    public const VALID_MILESTONE_STATUSES = ['open', 'achieved', 'missed', 'cancelled'];

    private ?Database $db;
    private string $storeDir;
    private bool $sqlTablesEnsured = false;

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
    }

    // ── Sprints ──────────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createSprint(string $projectId, array $input, string $createdBy): array
    {
        $name = trim((string)($input['name'] ?? ''));
        if ($name === '' || strlen($name) > 120) {
            throw new InvalidArgumentException('Sprint name is required (max 120 chars).', 422);
        }

        $goal = isset($input['goal']) && trim((string)$input['goal']) !== '' ? trim((string)$input['goal']) : null;
        $startDate = $this->normalizeDate($input['start_date'] ?? null);
        $endDate = $this->normalizeDate($input['end_date'] ?? null);

        if ($startDate !== null && $endDate !== null && strcmp($endDate, $startDate) < 0) {
            throw new InvalidArgumentException('Sprint end_date cannot be earlier than start_date.', 422);
        }

        $now = gmdate('Y-m-d H:i:s');
        $sprint = [
            'id' => 'spr_' . bin2hex(random_bytes(10)),
            'project_id' => $projectId,
            'name' => $name,
            'goal' => $goal,
            'status' => 'planned',
            'start_date' => $startDate,
            'end_date' => $endDate,
            'started_at' => null,
            'completed_at' => null,
            'committed_points' => 0,
            'completed_points' => 0,
            'version' => 1,
            'created_by' => $createdBy,
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_sprints', $sprint);
            return $sprint;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_sprints (id, project_id, name, goal, status, start_date, end_date, started_at, completed_at, committed_points, completed_points, version, created_by, created_at, updated_at, deleted_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $sprint['id'], $sprint['project_id'], $sprint['name'], $sprint['goal'],
                    $sprint['status'], $sprint['start_date'], $sprint['end_date'], null, null,
                    0, 0, 1, $sprint['created_by'], $now, $now, null,
                ]
            );
            return $sprint;
        }

        $store = $this->loadFileStore();
        $store['sprints'][] = $sprint;
        $this->saveFileStore($store);
        return $sprint;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findSprintById(string $id, bool $includeDeleted = false): ?array
    {
        $id = trim($id);
        if ($id === '') {
            return null;
        }

        if ($this->useMongo()) {
            $filter = ['id' => $id];
            if (!$includeDeleted) {
                $filter['deleted_at'] = null;
            }
            $doc = $this->db->mongoFindOne('pm_sprints', $filter);
            return $doc !== null ? $this->hydrateSprint($doc) : null;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_sprints WHERE id = ?';
            if (!$includeDeleted) {
                $sql .= ' AND deleted_at IS NULL';
            }
            $row = $this->db->fetch($sql, [$id]);
            return $row !== null ? $this->hydrateSprint($row) : null;
        }

        $store = $this->loadFileStore();
        foreach ($store['sprints'] as $s) {
            if (($s['id'] ?? '') === $id && ($includeDeleted || ($s['deleted_at'] ?? null) === null)) {
                return $this->hydrateSprint($s);
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listSprintsByProject(string $projectId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind(
                'pm_sprints',
                ['project_id' => $projectId, 'deleted_at' => null],
                ['sort' => ['created_at' => 1]]
            );
            return array_map([$this, 'hydrateSprint'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll(
                'SELECT * FROM pm_sprints WHERE project_id = ? AND deleted_at IS NULL ORDER BY created_at ASC',
                [$projectId]
            );
            return array_map([$this, 'hydrateSprint'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['sprints'] as $s) {
            if (($s['project_id'] ?? '') === $projectId && ($s['deleted_at'] ?? null) === null) {
                $out[] = $this->hydrateSprint($s);
            }
        }
        usort($out, static fn(array $a, array $b): int => strcmp((string)$a['created_at'], (string)$b['created_at']));
        return $out;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listAllActiveSprints(): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_sprints', ['status' => 'active', 'deleted_at' => null]);
            return array_map([$this, 'hydrateSprint'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll('SELECT * FROM pm_sprints WHERE status = ? AND deleted_at IS NULL', ['active']);
            return array_map([$this, 'hydrateSprint'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['sprints'] as $s) {
            if (($s['status'] ?? '') === 'active' && ($s['deleted_at'] ?? null) === null) {
                $out[] = $this->hydrateSprint($s);
            }
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $changes
     * @return array<string, mixed>
     */
    public function updateSprint(string $id, array $changes, ?int $expectedVersion = null): array
    {
        $existing = $this->findSprintById($id);
        if ($existing === null) {
            throw new RuntimeException('Sprint not found.', 404);
        }

        $currentVersion = (int)($existing['version'] ?? 1);
        if ($expectedVersion !== null && $expectedVersion !== $currentVersion) {
            throw new RuntimeException(
                "Optimistic concurrency conflict: expected version {$expectedVersion}, current version is {$currentVersion}.",
                409
            );
        }

        $name = array_key_exists('name', $changes) ? trim((string)$changes['name']) : (string)$existing['name'];
        if ($name === '' || strlen($name) > 120) {
            throw new InvalidArgumentException('Sprint name cannot be empty.', 422);
        }

        $goal = array_key_exists('goal', $changes)
            ? (trim((string)$changes['goal']) !== '' ? trim((string)$changes['goal']) : null)
            : $existing['goal'];
        $status = array_key_exists('status', $changes) ? strtolower(trim((string)$changes['status'])) : (string)$existing['status'];
        if (!in_array($status, self::VALID_SPRINT_STATUSES, true)) {
            throw new InvalidArgumentException('Invalid sprint status.', 422);
        }

        $startDate = array_key_exists('start_date', $changes) ? $this->normalizeDate($changes['start_date']) : $existing['start_date'];
        $endDate = array_key_exists('end_date', $changes) ? $this->normalizeDate($changes['end_date']) : $existing['end_date'];
        if ($startDate !== null && $endDate !== null && strcmp($endDate, $startDate) < 0) {
            throw new InvalidArgumentException('Sprint end_date cannot be earlier than start_date.', 422);
        }

        $startedAt = array_key_exists('started_at', $changes) ? $changes['started_at'] : $existing['started_at'];
        $completedAt = array_key_exists('completed_at', $changes) ? $changes['completed_at'] : $existing['completed_at'];
        $committedPoints = array_key_exists('committed_points', $changes) ? (int)$changes['committed_points'] : (int)$existing['committed_points'];
        $completedPoints = array_key_exists('completed_points', $changes) ? (int)$changes['completed_points'] : (int)$existing['completed_points'];

        $nextVersion = $currentVersion + 1;
        $now = gmdate('Y-m-d H:i:s');

        $updated = array_merge($existing, [
            'name' => $name,
            'goal' => $goal,
            'status' => $status,
            'start_date' => $startDate,
            'end_date' => $endDate,
            'started_at' => $startedAt,
            'completed_at' => $completedAt,
            'committed_points' => $committedPoints,
            'completed_points' => $completedPoints,
            'version' => $nextVersion,
            'updated_at' => $now,
        ]);

        if ($this->useMongo()) {
            $modified = $this->db->mongoUpdate(
                'pm_sprints',
                ['id' => $id, 'version' => $currentVersion, 'deleted_at' => null],
                ['$set' => [
                    'name' => $name,
                    'goal' => $goal,
                    'status' => $status,
                    'start_date' => $startDate,
                    'end_date' => $endDate,
                    'started_at' => $startedAt,
                    'completed_at' => $completedAt,
                    'committed_points' => $committedPoints,
                    'completed_points' => $completedPoints,
                    'version' => $nextVersion,
                    'updated_at' => $now,
                ]]
            );
            if ($modified === 0) {
                throw new RuntimeException('Optimistic concurrency conflict while updating sprint.', 409);
            }
            return $updated;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $affected = $this->db->execute(
                'UPDATE pm_sprints
                 SET name = ?, goal = ?, status = ?, start_date = ?, end_date = ?, started_at = ?, completed_at = ?,
                     committed_points = ?, completed_points = ?, version = ?, updated_at = ?
                 WHERE id = ? AND version = ? AND deleted_at IS NULL',
                [
                    $name, $goal, $status, $startDate, $endDate, $startedAt, $completedAt,
                    $committedPoints, $completedPoints, $nextVersion, $now,
                    $id, $currentVersion,
                ]
            );
            if ($affected === 0) {
                throw new RuntimeException('Optimistic concurrency conflict while updating sprint.', 409);
            }
            return $updated;
        }

        $store = $this->loadFileStore();
        foreach ($store['sprints'] as &$s) {
            if (($s['id'] ?? '') === $id && ($s['deleted_at'] ?? null) === null) {
                if ((int)($s['version'] ?? 1) !== $currentVersion) {
                    throw new RuntimeException('Optimistic concurrency conflict while updating sprint.', 409);
                }
                $s = $updated;
                $this->saveFileStore($store);
                return $updated;
            }
        }
        throw new RuntimeException('Sprint not found.', 404);
    }

    public function deleteSprint(string $id): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_sprints', ['id' => $id, 'deleted_at' => null], ['$set' => ['deleted_at' => $now, 'updated_at' => $now]]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('UPDATE pm_sprints SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL', [$now, $now, $id]) > 0;
        }
        $store = $this->loadFileStore();
        foreach ($store['sprints'] as &$s) {
            if (($s['id'] ?? '') === $id && ($s['deleted_at'] ?? null) === null) {
                $s['deleted_at'] = $now;
                $s['updated_at'] = $now;
                $this->saveFileStore($store);
                return true;
            }
        }
        return false;
    }

    // ── Milestones ───────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createMilestone(string $projectId, array $input, string $createdBy): array
    {
        $title = trim((string)($input['title'] ?? ''));
        if ($title === '' || strlen($title) > 160) {
            throw new InvalidArgumentException('Milestone title is required (max 160 chars).', 422);
        }

        $description = isset($input['description']) && trim((string)$input['description']) !== '' ? trim((string)$input['description']) : null;
        $status = strtolower(trim((string)($input['status'] ?? 'open')));
        if (!in_array($status, self::VALID_MILESTONE_STATUSES, true)) {
            throw new InvalidArgumentException('Invalid milestone status.', 422);
        }

        $startDate = $this->normalizeDate($input['start_date'] ?? null);
        $dueDate = $this->normalizeDate($input['due_date'] ?? null);
        if ($startDate !== null && $dueDate !== null && strcmp($dueDate, $startDate) < 0) {
            throw new InvalidArgumentException('Milestone due_date cannot be earlier than start_date.', 422);
        }

        $color = $this->normalizeColor((string)($input['color'] ?? '#0369a1'));
        $now = gmdate('Y-m-d H:i:s');

        $milestone = [
            'id' => 'mls_' . bin2hex(random_bytes(10)),
            'project_id' => $projectId,
            'title' => $title,
            'description' => $description,
            'status' => $status,
            'start_date' => $startDate,
            'due_date' => $dueDate,
            'color' => $color,
            'version' => 1,
            'created_by' => $createdBy,
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_milestones', $milestone);
            return $milestone;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_milestones (id, project_id, title, description, status, start_date, due_date, color, version, created_by, created_at, updated_at, deleted_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $milestone['id'], $milestone['project_id'], $milestone['title'], $milestone['description'],
                    $milestone['status'], $milestone['start_date'], $milestone['due_date'], $milestone['color'],
                    1, $milestone['created_by'], $now, $now, null,
                ]
            );
            return $milestone;
        }

        $store = $this->loadFileStore();
        $store['milestones'][] = $milestone;
        $this->saveFileStore($store);
        return $milestone;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findMilestoneById(string $id): ?array
    {
        $id = trim($id);
        if ($id === '') {
            return null;
        }

        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_milestones', ['id' => $id, 'deleted_at' => null]);
            return $doc !== null ? $this->hydrateMilestone($doc) : null;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_milestones WHERE id = ? AND deleted_at IS NULL', [$id]);
            return $row !== null ? $this->hydrateMilestone($row) : null;
        }

        $store = $this->loadFileStore();
        foreach ($store['milestones'] as $m) {
            if (($m['id'] ?? '') === $id && ($m['deleted_at'] ?? null) === null) {
                return $this->hydrateMilestone($m);
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listMilestonesByProject(string $projectId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_milestones', ['project_id' => $projectId, 'deleted_at' => null], ['sort' => ['due_date' => 1, 'created_at' => 1]]);
            return array_map([$this, 'hydrateMilestone'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll('SELECT * FROM pm_milestones WHERE project_id = ? AND deleted_at IS NULL ORDER BY due_date ASC, created_at ASC', [$projectId]);
            return array_map([$this, 'hydrateMilestone'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['milestones'] as $m) {
            if (($m['project_id'] ?? '') === $projectId && ($m['deleted_at'] ?? null) === null) {
                $out[] = $this->hydrateMilestone($m);
            }
        }
        usort($out, static fn(array $a, array $b): int => strcmp((string)($a['due_date'] ?? '9999-12-31'), (string)($b['due_date'] ?? '9999-12-31')));
        return $out;
    }

    /**
     * @param array<string, mixed> $changes
     * @return array<string, mixed>
     */
    public function updateMilestone(string $id, array $changes, ?int $expectedVersion = null): array
    {
        $existing = $this->findMilestoneById($id);
        if ($existing === null) {
            throw new RuntimeException('Milestone not found.', 404);
        }

        $currentVersion = (int)($existing['version'] ?? 1);
        if ($expectedVersion !== null && $expectedVersion !== $currentVersion) {
            throw new RuntimeException(
                "Optimistic concurrency conflict: expected version {$expectedVersion}, current version is {$currentVersion}.",
                409
            );
        }

        $title = array_key_exists('title', $changes) ? trim((string)$changes['title']) : (string)$existing['title'];
        if ($title === '' || strlen($title) > 160) {
            throw new InvalidArgumentException('Milestone title cannot be empty.', 422);
        }

        $description = array_key_exists('description', $changes)
            ? (trim((string)$changes['description']) !== '' ? trim((string)$changes['description']) : null)
            : $existing['description'];
        $status = array_key_exists('status', $changes) ? strtolower(trim((string)$changes['status'])) : (string)$existing['status'];
        if (!in_array($status, self::VALID_MILESTONE_STATUSES, true)) {
            throw new InvalidArgumentException('Invalid milestone status.', 422);
        }

        $startDate = array_key_exists('start_date', $changes) ? $this->normalizeDate($changes['start_date']) : $existing['start_date'];
        $dueDate = array_key_exists('due_date', $changes) ? $this->normalizeDate($changes['due_date']) : $existing['due_date'];
        if ($startDate !== null && $dueDate !== null && strcmp($dueDate, $startDate) < 0) {
            throw new InvalidArgumentException('Milestone due_date cannot be earlier than start_date.', 422);
        }
        $color = array_key_exists('color', $changes) ? $this->normalizeColor((string)$changes['color']) : (string)$existing['color'];

        $nextVersion = $currentVersion + 1;
        $now = gmdate('Y-m-d H:i:s');

        $updated = array_merge($existing, [
            'title' => $title,
            'description' => $description,
            'status' => $status,
            'start_date' => $startDate,
            'due_date' => $dueDate,
            'color' => $color,
            'version' => $nextVersion,
            'updated_at' => $now,
        ]);

        if ($this->useMongo()) {
            $modified = $this->db->mongoUpdate(
                'pm_milestones',
                ['id' => $id, 'version' => $currentVersion, 'deleted_at' => null],
                ['$set' => [
                    'title' => $title,
                    'description' => $description,
                    'status' => $status,
                    'start_date' => $startDate,
                    'due_date' => $dueDate,
                    'color' => $color,
                    'version' => $nextVersion,
                    'updated_at' => $now,
                ]]
            );
            if ($modified === 0) {
                throw new RuntimeException('Optimistic concurrency conflict while updating milestone.', 409);
            }
            return $updated;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $affected = $this->db->execute(
                'UPDATE pm_milestones SET title = ?, description = ?, status = ?, start_date = ?, due_date = ?, color = ?, version = ?, updated_at = ?
                 WHERE id = ? AND version = ? AND deleted_at IS NULL',
                [$title, $description, $status, $startDate, $dueDate, $color, $nextVersion, $now, $id, $currentVersion]
            );
            if ($affected === 0) {
                throw new RuntimeException('Optimistic concurrency conflict while updating milestone.', 409);
            }
            return $updated;
        }

        $store = $this->loadFileStore();
        foreach ($store['milestones'] as &$m) {
            if (($m['id'] ?? '') === $id && ($m['deleted_at'] ?? null) === null) {
                if ((int)($m['version'] ?? 1) !== $currentVersion) {
                    throw new RuntimeException('Optimistic concurrency conflict while updating milestone.', 409);
                }
                $m = $updated;
                $this->saveFileStore($store);
                return $updated;
            }
        }
        throw new RuntimeException('Milestone not found.', 404);
    }

    public function deleteMilestone(string $id): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_milestones', ['id' => $id, 'deleted_at' => null], ['$set' => ['deleted_at' => $now, 'updated_at' => $now]]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('UPDATE pm_milestones SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL', [$now, $now, $id]) > 0;
        }
        $store = $this->loadFileStore();
        foreach ($store['milestones'] as &$m) {
            if (($m['id'] ?? '') === $id && ($m['deleted_at'] ?? null) === null) {
                $m['deleted_at'] = $now;
                $m['updated_at'] = $now;
                $this->saveFileStore($store);
                return true;
            }
        }
        return false;
    }

    // ── Burndown Snapshots ───────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $snapshot
     * @return array<string, mixed>
     */
    public function upsertSnapshot(array $snapshot): array
    {
        $sprintId = (string)$snapshot['sprint_id'];
        $snapshotDate = (string)$snapshot['snapshot_date'];
        $now = gmdate('Y-m-d H:i:s');

        $record = [
            'id' => (string)($snapshot['id'] ?? ('snp_' . bin2hex(random_bytes(8)))),
            'project_id' => (string)$snapshot['project_id'],
            'sprint_id' => $sprintId,
            'snapshot_date' => $snapshotDate,
            'total_points' => (int)($snapshot['total_points'] ?? 0),
            'completed_points' => (int)($snapshot['completed_points'] ?? 0),
            'remaining_points' => (int)($snapshot['remaining_points'] ?? 0),
            'total_tasks' => (int)($snapshot['total_tasks'] ?? 0),
            'completed_tasks' => (int)($snapshot['completed_tasks'] ?? 0),
            'remaining_tasks' => (int)($snapshot['remaining_tasks'] ?? 0),
            'created_at' => $now,
        ];

        if ($this->useMongo()) {
            $existing = $this->db->mongoFindOne('pm_sprint_snapshots', ['sprint_id' => $sprintId, 'snapshot_date' => $snapshotDate]);
            if ($existing !== null) {
                $record['id'] = (string)($existing['id'] ?? $record['id']);
                $this->db->mongoUpdate(
                    'pm_sprint_snapshots',
                    ['sprint_id' => $sprintId, 'snapshot_date' => $snapshotDate],
                    ['$set' => [
                        'total_points' => $record['total_points'],
                        'completed_points' => $record['completed_points'],
                        'remaining_points' => $record['remaining_points'],
                        'total_tasks' => $record['total_tasks'],
                        'completed_tasks' => $record['completed_tasks'],
                        'remaining_tasks' => $record['remaining_tasks'],
                    ]]
                );
            } else {
                $this->db->mongoInsert('pm_sprint_snapshots', $record);
            }
            return $record;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $existing = $this->db->fetch('SELECT id FROM pm_sprint_snapshots WHERE sprint_id = ? AND snapshot_date = ?', [$sprintId, $snapshotDate]);
            if ($existing !== null) {
                $record['id'] = (string)$existing['id'];
                $this->db->execute(
                    'UPDATE pm_sprint_snapshots SET total_points = ?, completed_points = ?, remaining_points = ?, total_tasks = ?, completed_tasks = ?, remaining_tasks = ?
                     WHERE sprint_id = ? AND snapshot_date = ?',
                    [
                        $record['total_points'], $record['completed_points'], $record['remaining_points'],
                        $record['total_tasks'], $record['completed_tasks'], $record['remaining_tasks'],
                        $sprintId, $snapshotDate,
                    ]
                );
            } else {
                $this->db->execute(
                    'INSERT INTO pm_sprint_snapshots (id, project_id, sprint_id, snapshot_date, total_points, completed_points, remaining_points, total_tasks, completed_tasks, remaining_tasks, created_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    [
                        $record['id'], $record['project_id'], $sprintId, $snapshotDate,
                        $record['total_points'], $record['completed_points'], $record['remaining_points'],
                        $record['total_tasks'], $record['completed_tasks'], $record['remaining_tasks'],
                        $now,
                    ]
                );
            }
            return $record;
        }

        $store = $this->loadFileStore();
        $found = false;
        foreach ($store['snapshots'] as &$s) {
            if (($s['sprint_id'] ?? '') === $sprintId && ($s['snapshot_date'] ?? '') === $snapshotDate) {
                $record['id'] = (string)($s['id'] ?? $record['id']);
                $s = $record;
                $found = true;
                break;
            }
        }
        unset($s);
        if (!$found) {
            $store['snapshots'][] = $record;
        }
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listSnapshotsBySprint(string $sprintId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_sprint_snapshots', ['sprint_id' => $sprintId], ['sort' => ['snapshot_date' => 1]]);
            return array_map([$this, 'hydrateSnapshot'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll('SELECT * FROM pm_sprint_snapshots WHERE sprint_id = ? ORDER BY snapshot_date ASC', [$sprintId]);
            return array_map([$this, 'hydrateSnapshot'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['snapshots'] as $s) {
            if (($s['sprint_id'] ?? '') === $sprintId) {
                $out[] = $this->hydrateSnapshot($s);
            }
        }
        usort($out, static fn(array $a, array $b): int => strcmp((string)$a['snapshot_date'], (string)$b['snapshot_date']));
        return $out;
    }

    // ── Hydration & Helpers ──────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateSprint(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'name' => (string)($raw['name'] ?? ''),
            'goal' => isset($raw['goal']) && $raw['goal'] !== '' ? (string)$raw['goal'] : null,
            'status' => (string)($raw['status'] ?? 'planned'),
            'start_date' => isset($raw['start_date']) && $raw['start_date'] !== '' ? (string)$raw['start_date'] : null,
            'end_date' => isset($raw['end_date']) && $raw['end_date'] !== '' ? (string)$raw['end_date'] : null,
            'started_at' => $raw['started_at'] ?? null,
            'completed_at' => $raw['completed_at'] ?? null,
            'committed_points' => (int)($raw['committed_points'] ?? 0),
            'completed_points' => (int)($raw['completed_points'] ?? 0),
            'version' => (int)($raw['version'] ?? 1),
            'created_by' => (string)($raw['created_by'] ?? ''),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
            'deleted_at' => $raw['deleted_at'] ?? null,
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateMilestone(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'title' => (string)($raw['title'] ?? ''),
            'description' => isset($raw['description']) && $raw['description'] !== '' ? (string)$raw['description'] : null,
            'status' => (string)($raw['status'] ?? 'open'),
            'start_date' => isset($raw['start_date']) && $raw['start_date'] !== '' ? (string)$raw['start_date'] : null,
            'due_date' => isset($raw['due_date']) && $raw['due_date'] !== '' ? (string)$raw['due_date'] : null,
            'color' => (string)($raw['color'] ?? '#0369a1'),
            'version' => (int)($raw['version'] ?? 1),
            'created_by' => (string)($raw['created_by'] ?? ''),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
            'deleted_at' => $raw['deleted_at'] ?? null,
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateSnapshot(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'sprint_id' => (string)($raw['sprint_id'] ?? ''),
            'snapshot_date' => (string)($raw['snapshot_date'] ?? ''),
            'total_points' => (int)($raw['total_points'] ?? 0),
            'completed_points' => (int)($raw['completed_points'] ?? 0),
            'remaining_points' => (int)($raw['remaining_points'] ?? 0),
            'total_tasks' => (int)($raw['total_tasks'] ?? 0),
            'completed_tasks' => (int)($raw['completed_tasks'] ?? 0),
            'remaining_tasks' => (int)($raw['remaining_tasks'] ?? 0),
            'created_at' => (string)($raw['created_at'] ?? ''),
        ];
    }

    private function normalizeDate(mixed $val): ?string
    {
        if ($val === null) {
            return null;
        }
        $s = trim((string)$val);
        if ($s === '') {
            return null;
        }
        if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $s)) {
            throw new InvalidArgumentException("Invalid date format '{$s}'. Expected YYYY-MM-DD.", 422);
        }
        return $s;
    }

    private function normalizeColor(string $color): string
    {
        $c = trim($color);
        return preg_match('/^#[0-9a-fA-F]{6}$/', $c) ? strtolower($c) : '#0369a1';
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
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_sprints (
                    id VARCHAR(64) PRIMARY KEY,
                    project_id VARCHAR(64) NOT NULL,
                    name VARCHAR(120) NOT NULL,
                    goal TEXT NULL,
                    status VARCHAR(24) NOT NULL DEFAULT \'planned\',
                    start_date VARCHAR(32) NULL,
                    end_date VARCHAR(32) NULL,
                    started_at TEXT NULL,
                    completed_at TEXT NULL,
                    committed_points INTEGER NOT NULL DEFAULT 0,
                    completed_points INTEGER NOT NULL DEFAULT 0,
                    version INTEGER NOT NULL DEFAULT 1,
                    created_by VARCHAR(64) NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    deleted_at TEXT NULL DEFAULT NULL
                )'
            );
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_milestones (
                    id VARCHAR(64) PRIMARY KEY,
                    project_id VARCHAR(64) NOT NULL,
                    title VARCHAR(160) NOT NULL,
                    description TEXT NULL,
                    status VARCHAR(24) NOT NULL DEFAULT \'open\',
                    start_date VARCHAR(32) NULL,
                    due_date VARCHAR(32) NULL,
                    color VARCHAR(16) NOT NULL DEFAULT \'#0369a1\',
                    version INTEGER NOT NULL DEFAULT 1,
                    created_by VARCHAR(64) NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    deleted_at TEXT NULL DEFAULT NULL
                )'
            );
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_sprint_snapshots (
                    id VARCHAR(64) PRIMARY KEY,
                    project_id VARCHAR(64) NOT NULL,
                    sprint_id VARCHAR(64) NOT NULL,
                    snapshot_date VARCHAR(16) NOT NULL,
                    total_points INTEGER NOT NULL DEFAULT 0,
                    completed_points INTEGER NOT NULL DEFAULT 0,
                    remaining_points INTEGER NOT NULL DEFAULT 0,
                    total_tasks INTEGER NOT NULL DEFAULT 0,
                    completed_tasks INTEGER NOT NULL DEFAULT 0,
                    remaining_tasks INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(sprint_id, snapshot_date)
                )'
            );
        }

        $this->sqlTablesEnsured = true;
    }

    /**
     * @return array{sprints: array<int, array<string, mixed>>, milestones: array<int, array<string, mixed>>, snapshots: array<int, array<string, mixed>>}
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . '/sprints_store.json';
        if (!is_file($file)) {
            return ['sprints' => [], 'milestones' => [], 'snapshots' => []];
        }
        $decoded = json_decode((string)file_get_contents($file), true);
        if (!is_array($decoded)) {
            return ['sprints' => [], 'milestones' => [], 'snapshots' => []];
        }
        return [
            'sprints' => is_array($decoded['sprints'] ?? null) ? $decoded['sprints'] : [],
            'milestones' => is_array($decoded['milestones'] ?? null) ? $decoded['milestones'] : [],
            'snapshots' => is_array($decoded['snapshots'] ?? null) ? $decoded['snapshots'] : [],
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
        $file = $this->storeDir . '/sprints_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }
}
