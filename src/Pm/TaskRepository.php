<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Database\Database;
use RuntimeException;

/**
 * Dual-Storage Work Items, Dependencies & Idempotency Repository (MongoDB + SQL + Private File Fallback)
 */
class TaskRepository
{
    public const VALID_ITEM_TYPES = ['epic', 'story', 'task', 'bug', 'subtask'];
    public const VALID_PRIORITIES = ['critical', 'high', 'medium', 'low'];
    public const VALID_ASSIGNEE_TYPES = ['human', 'agent'];

    private ?Database $db;
    private string $storeDir;
    private bool $sqlTablesEnsured = false;

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
    }

    /**
     * Create a new work item with auto-incremented project task_key (e.g., NEXUS-1).
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function create(string $projectId, string $projectKey, array $input, string $reporterId): array
    {
        $title = trim((string)($input['title'] ?? ''));
        if ($title === '') {
            throw new InvalidArgumentException('Task title is required.', 422);
        }

        $itemType = strtolower(trim((string)($input['item_type'] ?? 'task')));
        if (!in_array($itemType, self::VALID_ITEM_TYPES, true)) {
            throw new InvalidArgumentException('Invalid item_type.', 422);
        }

        $priority = strtolower(trim((string)($input['priority'] ?? 'medium')));
        if (!in_array($priority, self::VALID_PRIORITIES, true)) {
            throw new InvalidArgumentException('Invalid priority.', 422);
        }

        $assigneeType = strtolower(trim((string)($input['assignee_type'] ?? 'human')));
        if (!in_array($assigneeType, self::VALID_ASSIGNEE_TYPES, true)) {
            $assigneeType = 'human';
        }

        $parentId = isset($input['parent_id']) && trim((string)$input['parent_id']) !== '' ? trim((string)$input['parent_id']) : null;
        if ($parentId !== null) {
            $parent = $this->findById($parentId);
            if ($parent === null || ($parent['project_id'] ?? '') !== $projectId) {
                throw new InvalidArgumentException('Parent work item not found in this project.', 422);
            }
        }

        $statusSlug = strtolower(trim((string)($input['status_slug'] ?? 'todo')));
        if ($statusSlug === '') {
            $statusSlug = 'todo';
        }

        $assigneeId = isset($input['assignee_id']) && trim((string)$input['assignee_id']) !== '' ? trim((string)$input['assignee_id']) : null;
        $sprintId = isset($input['sprint_id']) && trim((string)$input['sprint_id']) !== '' && trim((string)$input['sprint_id']) !== 'backlog' ? trim((string)$input['sprint_id']) : null;
        $milestoneId = isset($input['milestone_id']) && trim((string)$input['milestone_id']) !== '' ? trim((string)$input['milestone_id']) : null;
        $this->assertProjectScopedRefs($projectId, $sprintId, $milestoneId);
        $description = isset($input['description']) && trim((string)$input['description']) !== '' ? trim((string)$input['description']) : null;
        $acceptanceCriteria = isset($input['acceptance_criteria']) && trim((string)$input['acceptance_criteria']) !== '' ? trim((string)$input['acceptance_criteria']) : null;
        $storyPoints = isset($input['story_points']) && $input['story_points'] !== '' && $input['story_points'] !== null ? (int)$input['story_points'] : null;
        $dueDate = isset($input['due_date']) && trim((string)$input['due_date']) !== '' ? trim((string)$input['due_date']) : null;
        $labels = $this->normalizeLabels(is_array($input['labels'] ?? null) ? $input['labels'] : []);
        $metadata = $this->applySchedulingMetadata(is_array($input['metadata'] ?? null) ? $input['metadata'] : [], $input);
        if (array_key_exists('git_branch', $input)) {
            $gb = trim((string)($input['git_branch'] ?? ''));
            if ($gb !== '') {
                $metadata['git_branch'] = \Nexus\Git\GitUrlValidator::validateRef($gb);
            } else {
                unset($metadata['git_branch'], $metadata['git_branch_info']);
            }
        } elseif (isset($metadata['git_branch']) && trim((string)$metadata['git_branch']) !== '') {
            $metadata['git_branch'] = \Nexus\Git\GitUrlValidator::validateRef((string)$metadata['git_branch']);
        }
        $position = isset($input['position']) && is_numeric($input['position']) ? (int)$input['position'] : $this->nextPosition($projectId, $statusSlug);

        $seq = $this->nextTaskSequence($projectId);
        $taskKey = strtoupper(trim($projectKey)) . '-' . $seq;
        $now = gmdate('Y-m-d H:i:s');

        $task = [
            'id' => 'tsk_' . bin2hex(random_bytes(10)),
            'project_id' => $projectId,
            'task_key' => $taskKey,
            'git_branch' => isset($metadata['git_branch']) && trim((string)$metadata['git_branch']) !== '' ? trim((string)$metadata['git_branch']) : null,
            'git_branch_info' => isset($metadata['git_branch_info']) && is_array($metadata['git_branch_info']) ? $metadata['git_branch_info'] : null,
            'parent_id' => $parentId,
            'sprint_id' => $sprintId,
            'milestone_id' => $milestoneId,
            'item_type' => $itemType,
            'title' => $title,
            'description' => $description,
            'acceptance_criteria' => $acceptanceCriteria,
            'status_slug' => $statusSlug,
            'priority' => $priority,
            'assignee_id' => $assigneeId,
            'assignee_type' => $assigneeType,
            'reporter_id' => $reporterId,
            'story_points' => $storyPoints,
            'start_date' => $metadata['start_date'] ?? null,
            'due_date' => $dueDate,
            'progress_pct' => (int)($metadata['progress_pct'] ?? ($statusSlug === 'done' ? 100 : 0)),
            'estimated_hours' => isset($metadata['estimated_hours']) ? (float)$metadata['estimated_hours'] : null,
            'is_milestone' => !empty($metadata['is_milestone']),
            'baseline_start' => $metadata['baseline_start'] ?? null,
            'baseline_due' => $metadata['baseline_due'] ?? null,
            'labels' => $labels,
            'metadata' => $metadata,
            'git_branch' => isset($metadata['git_branch']) && trim((string)$metadata['git_branch']) !== '' ? trim((string)$metadata['git_branch']) : null,
            'git_branch_info' => isset($metadata['git_branch_info']) && is_array($metadata['git_branch_info']) ? $metadata['git_branch_info'] : null,
            'position' => $position,
            'version' => 1,
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        $this->insertTaskRecord($task);
        return $task;
    }

    /**
     * Find a single task by ID.
     *
     * @return array<string, mixed>|null
     */
    public function findById(string $id, bool $includeDeleted = false): ?array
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
            $doc = $this->db->mongoFindOne('pm_tasks', $filter);
            return $doc !== null ? $this->hydrateTask($doc) : null;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_tasks WHERE id = ?';
            if (!$includeDeleted) {
                $sql .= ' AND deleted_at IS NULL';
            }
            $row = $this->db->fetch($sql, [$id]);
            return $row !== null ? $this->hydrateTask($row) : null;
        }

        $store = $this->loadFileStore();
        foreach ($store['tasks'] as $t) {
            if (($t['id'] ?? '') === $id && ($includeDeleted || ($t['deleted_at'] ?? null) === null)) {
                return $this->hydrateTask($t);
            }
        }
        return null;
    }

    /**
     * List tasks in a project with multi-facet filtering and pagination.
     *
     * @param array<string, mixed> $filters
     * @return array{tasks: array<int, array<string, mixed>>, total: int, limit: int, offset: int}
     */
    public function listByProject(string $projectId, array $filters = [], int $limit = 100, int $offset = 0): array
    {
        $limit = max(1, min(500, $limit));
        $offset = max(0, $offset);

        $all = $this->fetchAllProjectTasks($projectId);

        $status = isset($filters['status']) && trim((string)$filters['status']) !== '' ? strtolower(trim((string)$filters['status'])) : null;
        $priority = isset($filters['priority']) && trim((string)$filters['priority']) !== '' ? strtolower(trim((string)$filters['priority'])) : null;
        $itemType = isset($filters['item_type']) && trim((string)$filters['item_type']) !== '' ? strtolower(trim((string)$filters['item_type'])) : null;
        $assigneeId = isset($filters['assignee_id']) && trim((string)$filters['assignee_id']) !== '' ? trim((string)$filters['assignee_id']) : null;
        $parentId = array_key_exists('parent_id', $filters) ? $filters['parent_id'] : '__UNSET__';
        $sprintId = array_key_exists('sprint_id', $filters) ? $filters['sprint_id'] : '__UNSET__';
        $milestoneId = array_key_exists('milestone_id', $filters) ? $filters['milestone_id'] : '__UNSET__';
        $label = isset($filters['label']) && trim((string)$filters['label']) !== '' ? strtolower(trim((string)$filters['label'])) : null;
        $q = isset($filters['q']) && trim((string)$filters['q']) !== '' ? strtolower(trim((string)$filters['q'])) : null;

        $filtered = [];
        foreach ($all as $t) {
            if ($status !== null && ($t['status_slug'] ?? '') !== $status) {
                continue;
            }
            if ($priority !== null && ($t['priority'] ?? '') !== $priority) {
                continue;
            }
            if ($itemType !== null && ($t['item_type'] ?? '') !== $itemType) {
                continue;
            }
            if ($assigneeId !== null && ($t['assignee_id'] ?? '') !== $assigneeId) {
                continue;
            }
            if ($parentId !== '__UNSET__') {
                if ($parentId === '' || $parentId === 'none' || $parentId === null) {
                    if (($t['parent_id'] ?? null) !== null) {
                        continue;
                    }
                } elseif (($t['parent_id'] ?? '') !== (string)$parentId) {
                    continue;
                }
            }
            if ($sprintId !== '__UNSET__') {
                if ($sprintId === '' || $sprintId === 'backlog' || $sprintId === 'none' || $sprintId === null) {
                    if (($t['sprint_id'] ?? null) !== null) {
                        continue;
                    }
                } elseif (($t['sprint_id'] ?? '') !== (string)$sprintId) {
                    continue;
                }
            }
            if ($milestoneId !== '__UNSET__') {
                if ($milestoneId === '' || $milestoneId === 'none' || $milestoneId === null) {
                    if (($t['milestone_id'] ?? null) !== null) {
                        continue;
                    }
                } elseif (($t['milestone_id'] ?? '') !== (string)$milestoneId) {
                    continue;
                }
            }
            if ($label !== null) {
                $lowerLabels = array_map('strtolower', (array)($t['labels'] ?? []));
                if (!in_array($label, $lowerLabels, true)) {
                    continue;
                }
            }
            if ($q !== null) {
                $haystack = strtolower((string)$t['task_key'] . ' ' . (string)$t['title'] . ' ' . (string)($t['description'] ?? ''));
                if (!str_contains($haystack, $q)) {
                    continue;
                }
            }
            $filtered[] = $t;
        }

        $total = count($filtered);
        $paged = array_slice($filtered, $offset, $limit);

        return [
            'tasks' => array_values($paged),
            'total' => $total,
            'limit' => $limit,
            'offset' => $offset,
        ];
    }

    /**
     * Find direct child subtasks of a parent task.
     *
     * @return array<int, array<string, mixed>>
     */
    public function findChildren(string $parentId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_tasks', ['parent_id' => $parentId, 'deleted_at' => null], ['sort' => ['position' => 1, 'created_at' => 1]]);
            return array_map([$this, 'hydrateTask'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll(
                'SELECT * FROM pm_tasks WHERE parent_id = ? AND deleted_at IS NULL ORDER BY position ASC, created_at ASC',
                [$parentId]
            );
            return array_map([$this, 'hydrateTask'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['tasks'] as $t) {
            if (($t['parent_id'] ?? null) === $parentId && ($t['deleted_at'] ?? null) === null) {
                $out[] = $this->hydrateTask($t);
            }
        }
        usort($out, static function (array $a, array $b): int {
            $cmp = ((int)($a['position'] ?? 0)) <=> ((int)($b['position'] ?? 0));
            return $cmp !== 0 ? $cmp : strcmp((string)($a['created_at'] ?? ''), (string)($b['created_at'] ?? ''));
        });
        return $out;
    }

    /**
     * Update a work item with optimistic concurrency version checking.
     *
     * @param array<string, mixed> $changes
     * @return array<string, mixed>
     */
    public function update(string $id, array $changes, ?int $expectedVersion = null, bool $allowVettingTransition = false): array
    {
        $existing = $this->findById($id);
        if ($existing === null) {
            throw new RuntimeException('Work item not found.', 404);
        }

        $currentVersion = (int)($existing['version'] ?? 1);
        if ($expectedVersion !== null && $expectedVersion !== $currentVersion) {
            throw new RuntimeException(
                "Optimistic concurrency conflict: expected version {$expectedVersion}, current version is {$currentVersion}.",
                409
            );
        }

        // Centralized Vetting Lock Guard: unvetted tickets cannot leave the Vetting Queue
        // or clear pending vetting_status unless explicitly authorized via $allowVettingTransition.
        $isCurrentlyVetting = (($existing['status_slug'] ?? '') === 'vetting')
            || (($existing['metadata']['vetting_status'] ?? '') === 'pending');
        $targetStatusForLock = array_key_exists('status_slug', $changes)
            ? strtolower(trim((string)$changes['status_slug']))
            : (string)$existing['status_slug'];
        $targetMetaForLock = array_key_exists('metadata', $changes) && is_array($changes['metadata'])
            ? $changes['metadata']
            : (array)($existing['metadata'] ?? []);
        $clearsPendingVetting = (($existing['metadata']['vetting_status'] ?? '') === 'pending')
            && (($targetMetaForLock['vetting_status'] ?? '') !== 'pending');
        if (!$allowVettingTransition && $isCurrentlyVetting && ($targetStatusForLock !== 'vetting' || $clearsPendingVetting)) {
            throw new RuntimeException(
                'Work item is locked in the Vetting Queue and must be approved by an Admin or Project Owner before moving forward.',
                409
            );
        }

        $title = array_key_exists('title', $changes) ? trim((string)$changes['title']) : (string)$existing['title'];
        if ($title === '') {
            throw new InvalidArgumentException('Task title cannot be empty.', 422);
        }

        $itemType = array_key_exists('item_type', $changes) ? strtolower(trim((string)$changes['item_type'])) : (string)$existing['item_type'];
        if (!in_array($itemType, self::VALID_ITEM_TYPES, true)) {
            throw new InvalidArgumentException('Invalid item_type.', 422);
        }

        $priority = array_key_exists('priority', $changes) ? strtolower(trim((string)$changes['priority'])) : (string)$existing['priority'];
        if (!in_array($priority, self::VALID_PRIORITIES, true)) {
            throw new InvalidArgumentException('Invalid priority.', 422);
        }

        $assigneeType = array_key_exists('assignee_type', $changes) ? strtolower(trim((string)$changes['assignee_type'])) : (string)$existing['assignee_type'];
        if (!in_array($assigneeType, self::VALID_ASSIGNEE_TYPES, true)) {
            throw new InvalidArgumentException('Invalid assignee_type.', 422);
        }

        $parentId = $existing['parent_id'];
        if (array_key_exists('parent_id', $changes)) {
            $rawParent = $changes['parent_id'];
            $parentId = ($rawParent !== null && trim((string)$rawParent) !== '') ? trim((string)$rawParent) : null;
            if ($parentId === $id) {
                throw new InvalidArgumentException('A work item cannot be its own parent.', 422);
            }
            if ($parentId !== null) {
                $parent = $this->findById($parentId);
                if ($parent === null || ($parent['project_id'] ?? '') !== $existing['project_id']) {
                    throw new InvalidArgumentException('Parent work item not found in this project.', 422);
                }
                // Walk ancestor chain to prevent multi-hop parent-child cycles
                $visited = [$id => true];
                $cursor = $parent;
                for ($depth = 0; $depth < 64 && $cursor !== null; $depth++) {
                    $ancId = $cursor['parent_id'] ?? null;
                    if ($ancId === null || $ancId === '') {
                        break;
                    }
                    if (isset($visited[$ancId])) {
                        throw new InvalidArgumentException('Circular parent-child hierarchy detected.', 422);
                    }
                    $visited[$ancId] = true;
                    $cursor = $this->findById((string)$ancId);
                }
            }
        }

        $description = array_key_exists('description', $changes)
            ? (trim((string)$changes['description']) !== '' ? trim((string)$changes['description']) : null)
            : $existing['description'];
        $acceptanceCriteria = array_key_exists('acceptance_criteria', $changes)
            ? (trim((string)$changes['acceptance_criteria']) !== '' ? trim((string)$changes['acceptance_criteria']) : null)
            : $existing['acceptance_criteria'];
        $statusSlug = array_key_exists('status_slug', $changes) ? strtolower(trim((string)$changes['status_slug'])) : (string)$existing['status_slug'];
        $sprintId = array_key_exists('sprint_id', $changes)
            ? ($changes['sprint_id'] !== null && trim((string)$changes['sprint_id']) !== '' && trim((string)$changes['sprint_id']) !== 'backlog' ? trim((string)$changes['sprint_id']) : null)
            : ($existing['sprint_id'] ?? null);
        $milestoneId = array_key_exists('milestone_id', $changes)
            ? ($changes['milestone_id'] !== null && trim((string)$changes['milestone_id']) !== '' ? trim((string)$changes['milestone_id']) : null)
            : ($existing['milestone_id'] ?? null);
        $this->assertProjectScopedRefs((string)$existing['project_id'], $sprintId, $milestoneId);
        $assigneeId = array_key_exists('assignee_id', $changes)
            ? ($changes['assignee_id'] !== null && trim((string)$changes['assignee_id']) !== '' ? trim((string)$changes['assignee_id']) : null)
            : $existing['assignee_id'];
        $storyPoints = array_key_exists('story_points', $changes)
            ? ($changes['story_points'] !== null && $changes['story_points'] !== '' ? (int)$changes['story_points'] : null)
            : $existing['story_points'];
        $dueDate = array_key_exists('due_date', $changes)
            ? ($changes['due_date'] !== null && trim((string)$changes['due_date']) !== '' ? trim((string)$changes['due_date']) : null)
            : $existing['due_date'];
        $labels = array_key_exists('labels', $changes) && is_array($changes['labels'])
            ? $this->normalizeLabels($changes['labels'])
            : (array)($existing['labels'] ?? []);
        $metadata = array_key_exists('metadata', $changes) && is_array($changes['metadata'])
            ? $changes['metadata']
            : (array)($existing['metadata'] ?? []);
        $metadata = $this->applySchedulingMetadata($metadata, $changes);
        if (array_key_exists('git_branch', $changes)) {
            $gb = trim((string)($changes['git_branch'] ?? ''));
            if ($gb !== '') {
                $metadata['git_branch'] = \Nexus\Git\GitUrlValidator::validateRef($gb);
            } else {
                unset($metadata['git_branch'], $metadata['git_branch_info']);
            }
        } elseif (isset($metadata['git_branch']) && trim((string)$metadata['git_branch']) !== '') {
            $metadata['git_branch'] = \Nexus\Git\GitUrlValidator::validateRef((string)$metadata['git_branch']);
        }
        if (array_key_exists('git_branch_info', $changes)) {
            if (is_array($changes['git_branch_info'])) {
                $metadata['git_branch_info'] = $changes['git_branch_info'];
            } else {
                unset($metadata['git_branch_info']);
            }
        }
        if ($statusSlug === 'done' && !array_key_exists('progress_pct', $changes) && !isset($metadata['progress_pct'])) {
            $metadata['progress_pct'] = 100;
        }
        $hasExplicitPosition = array_key_exists('position', $changes) && is_numeric($changes['position']);
        $position = $hasExplicitPosition
            ? max(0, (int)$changes['position'])
            : (int)$existing['position'];

        $nextVersion = $currentVersion + 1;
        $now = gmdate('Y-m-d H:i:s');

        $updated = array_merge($existing, [
            'parent_id' => $parentId,
            'sprint_id' => $sprintId,
            'milestone_id' => $milestoneId,
            'item_type' => $itemType,
            'title' => $title,
            'description' => $description,
            'acceptance_criteria' => $acceptanceCriteria,
            'status_slug' => $statusSlug,
            'priority' => $priority,
            'assignee_id' => $assigneeId,
            'assignee_type' => $assigneeType,
            'story_points' => $storyPoints,
            'start_date' => $metadata['start_date'] ?? null,
            'due_date' => $dueDate,
            'progress_pct' => (int)($metadata['progress_pct'] ?? ($statusSlug === 'done' ? 100 : 0)),
            'estimated_hours' => isset($metadata['estimated_hours']) ? (float)$metadata['estimated_hours'] : null,
            'is_milestone' => !empty($metadata['is_milestone']),
            'baseline_start' => $metadata['baseline_start'] ?? null,
            'baseline_due' => $metadata['baseline_due'] ?? null,
            'labels' => $labels,
            'metadata' => $metadata,
            'git_branch' => isset($metadata['git_branch']) && trim((string)$metadata['git_branch']) !== '' ? trim((string)$metadata['git_branch']) : null,
            'git_branch_info' => isset($metadata['git_branch_info']) && is_array($metadata['git_branch_info']) ? $metadata['git_branch_info'] : null,
            'position' => $position,
            'version' => $nextVersion,
            'updated_at' => $now,
        ]);

        $labelsJson = json_encode($labels, JSON_UNESCAPED_SLASHES);
        $metadataJson = json_encode($metadata, JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $modified = $this->db->mongoUpdate(
                'pm_tasks',
                ['id' => $id, 'version' => $currentVersion, 'deleted_at' => null],
                ['$set' => [
                    'parent_id' => $parentId,
                    'sprint_id' => $sprintId,
                    'milestone_id' => $milestoneId,
                    'item_type' => $itemType,
                    'title' => $title,
                    'description' => $description,
                    'acceptance_criteria' => $acceptanceCriteria,
                    'status_slug' => $statusSlug,
                    'priority' => $priority,
                    'assignee_id' => $assigneeId,
                    'assignee_type' => $assigneeType,
                    'story_points' => $storyPoints,
                    'due_date' => $dueDate,
                    'labels_json' => $labelsJson,
                    'metadata_json' => $metadataJson,
                    'position' => $position,
                    'version' => $nextVersion,
                    'updated_at' => $now,
                ]]
            );
            if ($modified === 0) {
                throw new RuntimeException('Optimistic concurrency conflict while updating work item.', 409);
            }
            if ($hasExplicitPosition) {
                $updated['position'] = $this->resequenceColumnPositions((string)$existing['project_id'], $statusSlug, $id, $position);
            }
            return $updated;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $affected = $this->db->execute(
                'UPDATE pm_tasks
                 SET parent_id = ?, sprint_id = ?, milestone_id = ?, item_type = ?, title = ?, description = ?, acceptance_criteria = ?,
                     status_slug = ?, priority = ?, assignee_id = ?, assignee_type = ?, story_points = ?,
                     due_date = ?, labels_json = ?, metadata_json = ?, position = ?, version = ?, updated_at = ?
                 WHERE id = ? AND version = ? AND deleted_at IS NULL',
                [
                    $parentId, $sprintId, $milestoneId, $itemType, $title, $description, $acceptanceCriteria,
                    $statusSlug, $priority, $assigneeId, $assigneeType, $storyPoints,
                    $dueDate, $labelsJson, $metadataJson, $position, $nextVersion, $now,
                    $id, $currentVersion,
                ]
            );
            if ($affected === 0) {
                throw new RuntimeException('Optimistic concurrency conflict while updating work item.', 409);
            }
            if ($hasExplicitPosition) {
                $updated['position'] = $this->resequenceColumnPositions((string)$existing['project_id'], $statusSlug, $id, $position);
            }
            return $updated;
        }

        $store = $this->loadFileStore();
        foreach ($store['tasks'] as &$t) {
            if (($t['id'] ?? '') === $id && ($t['deleted_at'] ?? null) === null) {
                if ((int)($t['version'] ?? 1) !== $currentVersion) {
                    throw new RuntimeException('Optimistic concurrency conflict while updating work item.', 409);
                }
                $t = $updated;
                $this->saveFileStore($store);
                if ($hasExplicitPosition) {
                    $updated['position'] = $this->resequenceColumnPositions((string)$existing['project_id'], $statusSlug, $id, $position);
                }
                return $updated;
            }
        }
        unset($t);

        throw new RuntimeException('Work item not found.', 404);
    }

    /**
     * Soft-delete a work item.
     */
    public function softDelete(string $id): bool
    {
        $existing = $this->findById($id);
        if ($existing === null) {
            return false;
        }

        $now = gmdate('Y-m-d H:i:s');
        $nextVersion = ((int)($existing['version'] ?? 1)) + 1;

        if ($this->useMongo()) {
            $this->db->mongoUpdate(
                'pm_tasks',
                ['id' => $id, 'deleted_at' => null],
                ['$set' => ['deleted_at' => $now, 'updated_at' => $now, 'version' => $nextVersion]]
            );
            return true;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute(
                'UPDATE pm_tasks SET deleted_at = ?, updated_at = ?, version = ? WHERE id = ? AND deleted_at IS NULL',
                [$now, $now, $nextVersion, $id]
            ) > 0;
        }

        $store = $this->loadFileStore();
        foreach ($store['tasks'] as &$t) {
            if (($t['id'] ?? '') === $id && ($t['deleted_at'] ?? null) === null) {
                $t['deleted_at'] = $now;
                $t['updated_at'] = $now;
                $t['version'] = $nextVersion;
                $this->saveFileStore($store);
                return true;
            }
        }
        unset($t);

        return false;
    }

    // ── Dependency Edges ─────────────────────────────────────────────────────

    /**
     * @return array<int, array<string, mixed>>
     */
    public function getDependenciesForProject(string $projectId): array
    {
        if ($this->useMongo()) {
            return array_map([$this, 'hydrateDependency'], $this->db->mongoFind('pm_task_dependencies', ['project_id' => $projectId]));
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            return array_map([$this, 'hydrateDependency'], $this->db->fetchAll(
                'SELECT * FROM pm_task_dependencies WHERE project_id = ? ORDER BY created_at ASC',
                [$projectId]
            ));
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['dependencies'] as $d) {
            if (($d['project_id'] ?? '') === $projectId) {
                $out[] = $this->hydrateDependency($d);
            }
        }
        return $out;
    }

    /**
     * @return array{blocks: array<int, array<string, mixed>>, blocked_by: array<int, array<string, mixed>>}
     */
    public function getTaskDependencies(string $projectId, string $taskId): array
    {
        $all = $this->getDependenciesForProject($projectId);
        $blocks = [];
        $blockedBy = [];
        foreach ($all as $edge) {
            if ($edge['blocker_task_id'] === $taskId) {
                $blocks[] = $edge;
            } elseif ($edge['blocked_task_id'] === $taskId) {
                $blockedBy[] = $edge;
            }
        }
        return ['blocks' => $blocks, 'blocked_by' => $blockedBy];
    }

    /**
     * @return array<string, mixed>
     */
    public function addDependency(string $projectId, string $blockerTaskId, string $blockedTaskId, string $createdBy): array
    {
        foreach ($this->getDependenciesForProject($projectId) as $edge) {
            if ($edge['blocker_task_id'] === $blockerTaskId && $edge['blocked_task_id'] === $blockedTaskId) {
                throw new RuntimeException('This dependency edge already exists.', 409);
            }
        }

        $now = gmdate('Y-m-d H:i:s');
        $record = [
            'id' => 'dep_' . bin2hex(random_bytes(10)),
            'project_id' => $projectId,
            'blocker_task_id' => $blockerTaskId,
            'blocked_task_id' => $blockedTaskId,
            'relation_type' => 'blocks',
            'created_by' => $createdBy,
            'created_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_task_dependencies', $record);
            return $record;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_task_dependencies (id, project_id, blocker_task_id, blocked_task_id, relation_type, created_by, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)',
                [$record['id'], $projectId, $blockerTaskId, $blockedTaskId, 'blocks', $createdBy, $now]
            );
            return $record;
        }

        $store = $this->loadFileStore();
        $store['dependencies'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    public function removeDependency(string $projectId, string $depId): bool
    {
        if ($this->useMongo()) {
            return $this->db->mongoDelete('pm_task_dependencies', ['id' => $depId, 'project_id' => $projectId]) > 0;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute(
                'DELETE FROM pm_task_dependencies WHERE id = ? AND project_id = ?',
                [$depId, $projectId]
            ) > 0;
        }

        $store = $this->loadFileStore();
        $before = count($store['dependencies']);
        $store['dependencies'] = array_values(array_filter(
            $store['dependencies'],
            static fn(array $d): bool => !(($d['id'] ?? '') === $depId && ($d['project_id'] ?? '') === $projectId)
        ));
        if (count($store['dependencies']) < $before) {
            $this->saveFileStore($store);
            return true;
        }
        return false;
    }

    // ── Idempotency Key Storage ──────────────────────────────────────────────

    /**
     * @return array<string, mixed>|null
     */
    public function getIdempotencyRecord(string $key, string $userId): ?array
    {
        $now = time();
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_idempotency_keys', [
                'idempotency_key' => $key,
                'user_id' => $userId,
                'expires_at' => ['$gt' => $now],
            ]);
            return $doc !== null ? (array)$doc : null;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->fetch(
                'SELECT * FROM pm_idempotency_keys WHERE idempotency_key = ? AND user_id = ? AND expires_at > ?',
                [$key, $userId, $now]
            );
        }

        $store = $this->loadFileStore();
        foreach ($store['idempotency'] as $row) {
            if (($row['idempotency_key'] ?? '') === $key && ($row['user_id'] ?? '') === $userId && (int)($row['expires_at'] ?? 0) > $now) {
                return $row;
            }
        }
        return null;
    }

    public function saveIdempotencyRecord(
        string $key,
        string $userId,
        string $method,
        string $path,
        string $requestHash,
        int $statusCode,
        string $responseBody,
        int $ttlSeconds = 86400
    ): void {
        $nowStr = gmdate('Y-m-d H:i:s');
        $expiresAt = time() + max(60, $ttlSeconds);

        $record = [
            'idempotency_key' => $key,
            'user_id' => $userId,
            'method' => strtoupper($method),
            'path' => $path,
            'request_hash' => $requestHash,
            'status_code' => $statusCode,
            'response_body' => $responseBody,
            'created_at' => $nowStr,
            'expires_at' => $expiresAt,
        ];

        if ($this->useMongo()) {
            $this->db->mongoUpdate(
                'pm_idempotency_keys',
                ['idempotency_key' => $key, 'user_id' => $userId],
                ['$set' => $record],
                ['upsert' => true]
            );
            return;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute('DELETE FROM pm_idempotency_keys WHERE idempotency_key = ? AND user_id = ?', [$key, $userId]);
            $this->db->execute(
                'INSERT INTO pm_idempotency_keys (idempotency_key, user_id, method, path, request_hash, status_code, response_body, created_at, expires_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$key, $userId, strtoupper($method), $path, $requestHash, $statusCode, $responseBody, $nowStr, $expiresAt]
            );
            return;
        }

        $store = $this->loadFileStore();
        $store['idempotency'] = array_values(array_filter(
            $store['idempotency'],
            static fn(array $r): bool => !(($r['idempotency_key'] ?? '') === $key && ($r['user_id'] ?? '') === $userId) && (int)($r['expires_at'] ?? 0) > time()
        ));
        $store['idempotency'][] = $record;
        $this->saveFileStore($store);
    }

    // ── Internal Storage Helpers ─────────────────────────────────────────────

    private function nextTaskSequence(string $projectId): int
    {
        if ($this->useMongo()) {
            $res = $this->db->mongoCommand([
                'findAndModify' => 'pm_task_counters',
                'query' => ['project_id' => $projectId],
                'update' => ['$inc' => ['last_number' => 1]],
                'new' => true,
                'upsert' => true,
            ]);
            if (isset($res[0]->value->last_number)) {
                return (int)$res[0]->value->last_number;
            }
            return 1;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $affected = $this->db->execute(
                'UPDATE pm_task_counters SET last_number = last_number + 1 WHERE project_id = ?',
                [$projectId]
            );
            if ($affected === 0) {
                try {
                    $this->db->execute('INSERT INTO pm_task_counters (project_id, last_number) VALUES (?, 1)', [$projectId]);
                    return 1;
                } catch (\Throwable) {
                    $this->db->execute(
                        'UPDATE pm_task_counters SET last_number = last_number + 1 WHERE project_id = ?',
                        [$projectId]
                    );
                }
            }
            $row = $this->db->fetch('SELECT last_number FROM pm_task_counters WHERE project_id = ?', [$projectId]);
            return $row !== null ? (int)$row['last_number'] : 1;
        }

        $store = $this->loadFileStore();
        $next = ((int)($store['counters'][$projectId] ?? 0)) + 1;
        $store['counters'][$projectId] = $next;
        $this->saveFileStore($store);
        return $next;
    }

    /**
     * List all tasks reported by a specific user across projects (newest first).
     *
     * @return array<int, array<string, mixed>>
     */
    public function listByReporter(string $reporterId, int $limit = 100): array
    {
        $limit = max(1, min(200, $limit));
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind(
                'pm_tasks',
                ['reporter_id' => $reporterId, 'deleted_at' => null],
                ['sort' => ['created_at' => -1], 'limit' => $limit]
            );
            return array_map([$this, 'hydrateTask'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll(
                'SELECT * FROM pm_tasks WHERE reporter_id = ? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT ' . $limit,
                [$reporterId]
            );
            return array_map([$this, 'hydrateTask'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['tasks'] as $t) {
            if (($t['reporter_id'] ?? '') === $reporterId && ($t['deleted_at'] ?? null) === null) {
                $out[] = $this->hydrateTask($t);
            }
        }
        usort($out, static fn(array $a, array $b): int => strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? '')));
        return array_slice($out, 0, $limit);
    }

    private function nextPosition(string $projectId, string $statusSlug): int
    {
        $tasks = $this->fetchAllProjectTasks($projectId);
        $max = -1;
        foreach ($tasks as $t) {
            if (($t['status_slug'] ?? '') === $statusSlug) {
                $max = max($max, (int)($t['position'] ?? 0));
            }
        }
        return $max + 1;
    }

    /**
     * Compact and persist sequential 0..N-1 positions within a status column,
     * placing $movedTaskId at exact clamped index $targetIndex without bumping sibling versions.
     */
    private function resequenceColumnPositions(string $projectId, string $statusSlug, string $movedTaskId, int $targetIndex): int
    {
        $tasks = $this->fetchAllProjectTasks($projectId);
        $siblings = [];
        foreach ($tasks as $t) {
            if (($t['status_slug'] ?? '') === $statusSlug && (string)($t['id'] ?? '') !== $movedTaskId) {
                $siblings[] = $t;
            }
        }

        $clamped = max(0, min($targetIndex, count($siblings)));
        $orderedIds = array_map(static fn(array $t): string => (string)$t['id'], $siblings);
        array_splice($orderedIds, $clamped, 0, [$movedTaskId]);

        $posById = [];
        foreach ($tasks as $t) {
            $posById[(string)$t['id']] = (int)($t['position'] ?? 0);
        }

        if ($this->useMongo()) {
            foreach ($orderedIds as $idx => $tid) {
                if (($posById[$tid] ?? -1) !== $idx) {
                    $this->db->mongoUpdate(
                        'pm_tasks',
                        ['id' => $tid, 'deleted_at' => null],
                        ['$set' => ['position' => $idx]]
                    );
                }
            }
            return $clamped;
        }

        if ($this->useSql()) {
            foreach ($orderedIds as $idx => $tid) {
                if (($posById[$tid] ?? -1) !== $idx) {
                    $this->db->execute(
                        'UPDATE pm_tasks SET position = ? WHERE id = ? AND deleted_at IS NULL',
                        [$idx, $tid]
                    );
                }
            }
            return $clamped;
        }

        $indexMap = array_flip($orderedIds);
        $store = $this->loadFileStore();
        $dirty = false;
        foreach ($store['tasks'] as &$t) {
            $tid = (string)($t['id'] ?? '');
            if (isset($indexMap[$tid]) && ($t['deleted_at'] ?? null) === null) {
                $newPos = (int)$indexMap[$tid];
                if ((int)($t['position'] ?? -1) !== $newPos) {
                    $t['position'] = $newPos;
                    $dirty = true;
                }
            }
        }
        unset($t);
        if ($dirty) {
            $this->saveFileStore($store);
        }
        return $clamped;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function fetchAllProjectTasks(string $projectId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind(
                'pm_tasks',
                ['project_id' => $projectId, 'deleted_at' => null],
                ['sort' => ['position' => 1, 'created_at' => 1]]
            );
            return array_map([$this, 'hydrateTask'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll(
                'SELECT * FROM pm_tasks WHERE project_id = ? AND deleted_at IS NULL ORDER BY position ASC, created_at ASC',
                [$projectId]
            );
            return array_map([$this, 'hydrateTask'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['tasks'] as $t) {
            if (($t['project_id'] ?? '') === $projectId && ($t['deleted_at'] ?? null) === null) {
                $out[] = $this->hydrateTask($t);
            }
        }
        usort($out, static function (array $a, array $b): int {
            $posCmp = (int)$a['position'] <=> (int)$b['position'];
            return $posCmp !== 0 ? $posCmp : strcmp((string)$a['created_at'], (string)$b['created_at']);
        });
        return $out;
    }

    /**
     * @param array<string, mixed> $task
     */
    private function insertTaskRecord(array $task): void
    {
        $labelsJson = json_encode($task['labels'], JSON_UNESCAPED_SLASHES);
        $metadataJson = json_encode($task['metadata'], JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $task;
            $doc['labels_json'] = $labelsJson;
            $doc['metadata_json'] = $metadataJson;
            unset($doc['labels'], $doc['metadata']);
            $this->db->mongoInsert('pm_tasks', $doc);
            return;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_tasks (id, project_id, task_key, parent_id, sprint_id, milestone_id, item_type, title, description, acceptance_criteria, status_slug, priority, assignee_id, assignee_type, reporter_id, story_points, due_date, labels_json, metadata_json, position, version, created_at, updated_at, deleted_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $task['id'], $task['project_id'], $task['task_key'], $task['parent_id'],
                    $task['sprint_id'] ?? null, $task['milestone_id'] ?? null,
                    $task['item_type'], $task['title'], $task['description'], $task['acceptance_criteria'],
                    $task['status_slug'], $task['priority'], $task['assignee_id'], $task['assignee_type'],
                    $task['reporter_id'], $task['story_points'], $task['due_date'], $labelsJson,
                    $metadataJson, $task['position'], $task['version'], $task['created_at'],
                    $task['updated_at'], null,
                ]
            );
            return;
        }

        $store = $this->loadFileStore();
        $store['tasks'][] = $task;
        $this->saveFileStore($store);
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateTask(array $raw): array
    {
        $labels = [];
        if (isset($raw['labels']) && is_array($raw['labels'])) {
            $labels = $this->normalizeLabels($raw['labels']);
        } elseif (!empty($raw['labels_json'])) {
            $decoded = json_decode((string)$raw['labels_json'], true);
            if (is_array($decoded)) {
                $labels = $this->normalizeLabels($decoded);
            }
        }

        $metadata = [];
        if (isset($raw['metadata']) && is_array($raw['metadata'])) {
            $metadata = $raw['metadata'];
        } elseif (!empty($raw['metadata_json'])) {
            $decoded = json_decode((string)$raw['metadata_json'], true);
            if (is_array($decoded)) {
                $metadata = $decoded;
            }
        }

        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'task_key' => (string)($raw['task_key'] ?? ''),
            'git_branch' => isset($metadata['git_branch']) && trim((string)$metadata['git_branch']) !== ''
                ? trim((string)$metadata['git_branch'])
                : (isset($raw['git_branch']) && trim((string)$raw['git_branch']) !== '' ? trim((string)$raw['git_branch']) : null),
            'git_branch_info' => isset($metadata['git_branch_info']) && is_array($metadata['git_branch_info']) ? $metadata['git_branch_info'] : null,
            'parent_id' => isset($raw['parent_id']) && $raw['parent_id'] !== '' ? (string)$raw['parent_id'] : null,
            'sprint_id' => isset($raw['sprint_id']) && $raw['sprint_id'] !== '' ? (string)$raw['sprint_id'] : null,
            'milestone_id' => isset($raw['milestone_id']) && $raw['milestone_id'] !== '' ? (string)$raw['milestone_id'] : null,
            'item_type' => (string)($raw['item_type'] ?? 'task'),
            'title' => (string)($raw['title'] ?? ''),
            'description' => isset($raw['description']) && $raw['description'] !== '' ? (string)$raw['description'] : null,
            'acceptance_criteria' => isset($raw['acceptance_criteria']) && $raw['acceptance_criteria'] !== '' ? (string)$raw['acceptance_criteria'] : null,
            'status_slug' => (string)($raw['status_slug'] ?? 'todo'),
            'priority' => (string)($raw['priority'] ?? 'medium'),
            'assignee_id' => isset($raw['assignee_id']) && $raw['assignee_id'] !== '' ? (string)$raw['assignee_id'] : null,
            'assignee_type' => (string)($raw['assignee_type'] ?? 'human'),
            'reporter_id' => (string)($raw['reporter_id'] ?? ''),
            'story_points' => isset($raw['story_points']) && $raw['story_points'] !== null ? (int)$raw['story_points'] : null,
            'start_date' => isset($metadata['start_date']) && $metadata['start_date'] !== '' ? (string)$metadata['start_date'] : null,
            'due_date' => isset($raw['due_date']) && $raw['due_date'] !== '' ? (string)$raw['due_date'] : null,
            'progress_pct' => isset($metadata['progress_pct']) ? max(0, min(100, (int)$metadata['progress_pct'])) : (((string)($raw['status_slug'] ?? '') === 'done') ? 100 : 0),
            'estimated_hours' => isset($metadata['estimated_hours']) && is_numeric($metadata['estimated_hours']) ? round((float)$metadata['estimated_hours'], 2) : null,
            'is_milestone' => !empty($metadata['is_milestone']),
            'baseline_start' => isset($metadata['baseline_start']) && $metadata['baseline_start'] !== '' ? (string)$metadata['baseline_start'] : null,
            'baseline_due' => isset($metadata['baseline_due']) && $metadata['baseline_due'] !== '' ? (string)$metadata['baseline_due'] : null,
            'labels' => $labels,
            'metadata' => $metadata,
            'position' => (int)($raw['position'] ?? 0),
            'version' => (int)($raw['version'] ?? 1),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
            'deleted_at' => $raw['deleted_at'] ?? null,
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateDependency(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'blocker_task_id' => (string)($raw['blocker_task_id'] ?? ''),
            'blocked_task_id' => (string)($raw['blocked_task_id'] ?? ''),
            'relation_type' => (string)($raw['relation_type'] ?? 'blocks'),
            'created_by' => (string)($raw['created_by'] ?? ''),
            'created_at' => (string)($raw['created_at'] ?? ''),
        ];
    }

    /**
     * Merge scheduling, progress, resource & baseline fields into task metadata.
     *
     * @param array<string, mixed> $metadata
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private function applySchedulingMetadata(array $metadata, array $input): array
    {
        foreach (['start_date', 'baseline_start', 'baseline_due'] as $dateField) {
            if (array_key_exists($dateField, $input)) {
                $val = $input[$dateField] !== null ? trim((string)$input[$dateField]) : '';
                if ($val === '') {
                    unset($metadata[$dateField]);
                } elseif (preg_match('/^\d{4}-\d{2}-\d{2}/', $val) === 1) {
                    $metadata[$dateField] = substr($val, 0, 10);
                }
            }
        }
        if (array_key_exists('progress_pct', $input)) {
            $raw = $input['progress_pct'];
            if ($raw === null || $raw === '') {
                unset($metadata['progress_pct']);
            } elseif (is_numeric($raw)) {
                $metadata['progress_pct'] = max(0, min(100, (int)round((float)$raw)));
            }
        }
        if (array_key_exists('estimated_hours', $input)) {
            $raw = $input['estimated_hours'];
            if ($raw === null || $raw === '') {
                unset($metadata['estimated_hours']);
            } elseif (is_numeric($raw)) {
                $metadata['estimated_hours'] = max(0.0, round((float)$raw, 2));
            }
        }
        if (array_key_exists('is_milestone', $input)) {
            $metadata['is_milestone'] = filter_var($input['is_milestone'], FILTER_VALIDATE_BOOLEAN);
        }
        return $metadata;
    }

    /**
     * Reject cross-project sprint_id or milestone_id references when the target record exists in another project.
     */
    private function assertProjectScopedRefs(string $projectId, ?string $sprintId, ?string $milestoneId): void
    {
        if ($sprintId === null && $milestoneId === null) {
            return;
        }
        $sprintRepo = new SprintRepository($this->db, $this->storeDir);
        if ($sprintId !== null) {
            $sprint = $sprintRepo->findSprintById($sprintId);
            if ($sprint !== null && (string)($sprint['project_id'] ?? '') !== $projectId) {
                throw new InvalidArgumentException('Sprint does not belong to this project.', 422);
            }
        }
        if ($milestoneId !== null) {
            $milestone = $sprintRepo->findMilestoneById($milestoneId);
            if ($milestone !== null && (string)($milestone['project_id'] ?? '') !== $projectId) {
                throw new InvalidArgumentException('Milestone does not belong to this project.', 422);
            }
        }
    }

    /**
     * @param array<int, mixed> $rawLabels
     * @return array<int, string>
     */
    private function normalizeLabels(array $rawLabels): array
    {
        $clean = [];
        foreach ($rawLabels as $lbl) {
            if (!is_scalar($lbl)) {
                continue;
            }
            $s = strtolower(trim((string)$lbl));
            if ($s !== '' && strlen($s) <= 32) {
                $clean[$s] = true;
            }
        }
        return array_keys($clean);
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
                'CREATE TABLE IF NOT EXISTS pm_task_counters (
                    project_id VARCHAR(64) PRIMARY KEY,
                    last_number INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                )'
            );
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_tasks (
                    id VARCHAR(64) PRIMARY KEY,
                    project_id VARCHAR(64) NOT NULL,
                    task_key VARCHAR(32) NOT NULL,
                    parent_id VARCHAR(64) NULL,
                    sprint_id VARCHAR(64) NULL,
                    milestone_id VARCHAR(64) NULL,
                    item_type VARCHAR(24) NOT NULL DEFAULT \'task\',
                    title VARCHAR(255) NOT NULL,
                    description TEXT NULL,
                    acceptance_criteria TEXT NULL,
                    status_slug VARCHAR(48) NOT NULL DEFAULT \'todo\',
                    priority VARCHAR(16) NOT NULL DEFAULT \'medium\',
                    assignee_id VARCHAR(64) NULL,
                    assignee_type VARCHAR(16) NOT NULL DEFAULT \'human\',
                    reporter_id VARCHAR(64) NOT NULL,
                    story_points INTEGER NULL,
                    due_date VARCHAR(32) NULL,
                    labels_json TEXT NULL,
                    metadata_json TEXT NULL,
                    position INTEGER NOT NULL DEFAULT 0,
                    version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    deleted_at TEXT NULL DEFAULT NULL,
                    UNIQUE(project_id, task_key)
                )'
            );
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_task_dependencies (
                    id VARCHAR(64) PRIMARY KEY,
                    project_id VARCHAR(64) NOT NULL,
                    blocker_task_id VARCHAR(64) NOT NULL,
                    blocked_task_id VARCHAR(64) NOT NULL,
                    relation_type VARCHAR(24) NOT NULL DEFAULT \'blocks\',
                    created_by VARCHAR(64) NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(blocker_task_id, blocked_task_id)
                )'
            );
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_idempotency_keys (
                    idempotency_key VARCHAR(128) PRIMARY KEY,
                    user_id VARCHAR(64) NOT NULL,
                    method VARCHAR(12) NOT NULL,
                    path VARCHAR(255) NOT NULL,
                    request_hash VARCHAR(64) NOT NULL,
                    status_code INTEGER NOT NULL,
                    response_body TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    expires_at INTEGER NOT NULL
                )'
            );
        } else {
            $migrationFile = dirname(__DIR__, 2) . '/database/migrations/022_create_pm_tasks_tables.sql';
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
     * @return array{tasks: array<int, array<string, mixed>>, dependencies: array<int, array<string, mixed>>, counters: array<string, int>, idempotency: array<int, array<string, mixed>>}
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . '/tasks_store.json';
        if (!is_file($file)) {
            return ['tasks' => [], 'dependencies' => [], 'counters' => [], 'idempotency' => []];
        }
        $decoded = json_decode((string)file_get_contents($file), true);
        if (!is_array($decoded)) {
            return ['tasks' => [], 'dependencies' => [], 'counters' => [], 'idempotency' => []];
        }
        return [
            'tasks' => is_array($decoded['tasks'] ?? null) ? $decoded['tasks'] : [],
            'dependencies' => is_array($decoded['dependencies'] ?? null) ? $decoded['dependencies'] : [],
            'counters' => is_array($decoded['counters'] ?? null) ? $decoded['counters'] : [],
            'idempotency' => is_array($decoded['idempotency'] ?? null) ? $decoded['idempotency'] : [],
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
        $file = $this->storeDir . '/tasks_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }
}
