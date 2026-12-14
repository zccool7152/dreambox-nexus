<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;

/**
 * Project Portability Service: JSON / Formula-Safe CSV / Markdown Export & Validated JSON Import
 */
class PortabilityService
{
    private const MAX_IMPORT_ITEMS = 200;

    private TaskRepository $taskRepo;

    public function __construct(TaskRepository $taskRepo)
    {
        $this->taskRepo = $taskRepo;
    }

    /**
     * Neutralize spreadsheet formula-injection vectors (OWASP CSV Injection Defense).
     * Prefixes any cell whose trimmed or raw start is =, +, -, @, tab, or CR with a single quote.
     */
    public static function neutralizeCsvCell(string $value): string
    {
        $trimmed = ltrim($value, " \t\r\n\x0B\0");
        if ($value !== '' && (
            preg_match('/^[\t\r\n=+\-@]/', $value) === 1
            || preg_match('/^[=+\-@]/', $trimmed) === 1
        )) {
            return "'" . $value;
        }
        return $value;
    }

    /**
     * @param array<string, mixed> $project
     * @return array{content_type: string, filename: string, body: string}
     */
    public function exportProject(array $project, string $format = 'json'): array
    {
        $format = strtolower(trim($format));
        if (!in_array($format, ['json', 'csv', 'markdown'], true)) {
            throw new InvalidArgumentException("Unsupported export format '{$format}'. Allowed: json, csv, markdown.", 422);
        }

        $projectId = (string)$project['id'];
        $key = preg_replace('/[^A-Z0-9_-]/i', '_', (string)$project['project_key']) ?: 'PROJECT';
        $tasks = $this->taskRepo->listByProject($projectId, [], 500, 0)['tasks'];

        if ($format === 'json') {
            $bundle = [
                'schema' => 'nexus.pm.export.v1',
                'exported_at' => gmdate('Y-m-d\TH:i:s\Z'),
                'project' => [
                    'id' => $project['id'],
                    'project_key' => $project['project_key'],
                    'name' => $project['name'],
                    'description' => $project['description'] ?? '',
                    'status' => $project['status'] ?? 'active',
                ],
                'tasks' => array_map(static fn(array $t): array => [
                    'task_key' => $t['task_key'],
                    'title' => $t['title'],
                    'description' => $t['description'] ?? '',
                    'item_type' => $t['item_type'] ?? 'task',
                    'status_slug' => $t['status_slug'] ?? 'todo',
                    'priority' => $t['priority'] ?? 'medium',
                    'story_points' => $t['story_points'] ?? null,
                    'labels' => $t['labels'] ?? [],
                    'due_date' => $t['due_date'] ?? null,
                ], $tasks),
            ];
            return [
                'content_type' => 'application/json; charset=utf-8',
                'filename' => strtolower($key) . '_export.json',
                'body' => (string)json_encode($bundle, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
            ];
        }

        if ($format === 'csv') {
            $fh = fopen('php://temp', 'r+');
            fputcsv($fh, ['task_key', 'title', 'item_type', 'status_slug', 'priority', 'story_points', 'labels', 'due_date']);
            foreach ($tasks as $t) {
                fputcsv($fh, [
                    self::neutralizeCsvCell((string)($t['task_key'] ?? '')),
                    self::neutralizeCsvCell((string)($t['title'] ?? '')),
                    self::neutralizeCsvCell((string)($t['item_type'] ?? 'task')),
                    self::neutralizeCsvCell((string)($t['status_slug'] ?? 'todo')),
                    self::neutralizeCsvCell((string)($t['priority'] ?? 'medium')),
                    $t['story_points'] !== null ? (string)$t['story_points'] : '',
                    self::neutralizeCsvCell(implode('|', (array)($t['labels'] ?? []))),
                    self::neutralizeCsvCell((string)($t['due_date'] ?? '')),
                ]);
            }
            rewind($fh);
            $csv = (string)stream_get_contents($fh);
            fclose($fh);

            return [
                'content_type' => 'text/csv; charset=utf-8',
                'filename' => strtolower($key) . '_export.csv',
                'body' => $csv,
            ];
        }

        // Markdown export
        $lines = [
            '# ' . (string)$project['project_key'] . ' — ' . (string)$project['name'],
            '',
            '_Exported from Dreambox Nexus PM at ' . gmdate('Y-m-d H:i:s') . ' UTC_',
            '',
            '| Key | Type | Priority | Status | Points | Title |',
            '| :--- | :--- | :--- | :--- | ---: | :--- |',
        ];
        foreach ($tasks as $t) {
            $safeTitle = str_replace(['|', "\r", "\n"], ['\|', '', ' '], (string)($t['title'] ?? ''));
            $lines[] = sprintf(
                '| %s | %s | %s | %s | %s | %s |',
                (string)($t['task_key'] ?? ''),
                (string)($t['item_type'] ?? 'task'),
                (string)($t['priority'] ?? 'medium'),
                (string)($t['status_slug'] ?? 'todo'),
                $t['story_points'] !== null ? (string)$t['story_points'] : '-',
                $safeTitle
            );
        }

        return [
            'content_type' => 'text/markdown; charset=utf-8',
            'filename' => strtolower($key) . '_export.md',
            'body' => implode("\n", $lines) . "\n",
        ];
    }

    /**
     * Strictly validate and import work items from a JSON payload.
     *
     * @param array<string, mixed> $project
     * @param array<string, mixed> $payload
     * @return array{imported_count: int, tasks: array<int, array<string, mixed>>}
     */
    public function importTasks(array $project, array $payload, string $actorId): array
    {
        $items = $payload['tasks'] ?? null;
        if (!is_array($items) || $items === []) {
            throw new InvalidArgumentException('Import payload must contain a non-empty "tasks" array.', 422);
        }
        if (count($items) > self::MAX_IMPORT_ITEMS) {
            throw new InvalidArgumentException('Import limit exceeded (maximum ' . self::MAX_IMPORT_ITEMS . ' tasks per request).', 422);
        }

        // Validate all items upfront before creating any
        $normalized = [];
        foreach ($items as $idx => $item) {
            if (!is_array($item)) {
                throw new InvalidArgumentException("Task at index {$idx} must be an object.", 422);
            }
            $title = trim((string)($item['title'] ?? ''));
            if ($title === '' || mb_strlen($title) > 200) {
                throw new InvalidArgumentException("Task at index {$idx} requires a title (1-200 chars).", 422);
            }
            $priority = strtolower(trim((string)($item['priority'] ?? 'medium')));
            if (!in_array($priority, TaskRepository::VALID_PRIORITIES, true)) {
                throw new InvalidArgumentException("Task at index {$idx} has invalid priority '{$priority}'.", 422);
            }
            $itemType = strtolower(trim((string)($item['item_type'] ?? 'task')));
            if (!in_array($itemType, TaskRepository::VALID_ITEM_TYPES, true)) {
                throw new InvalidArgumentException("Task at index {$idx} has invalid item_type '{$itemType}'.", 422);
            }
            $storyPoints = null;
            if (isset($item['story_points']) && $item['story_points'] !== '' && $item['story_points'] !== null) {
                if (!is_numeric($item['story_points']) || (int)$item['story_points'] < 0) {
                    throw new InvalidArgumentException("Task at index {$idx} has invalid story_points (must be a non-negative integer).", 422);
                }
                $storyPoints = (int)$item['story_points'];
            }
            $dueDate = null;
            if (isset($item['due_date']) && trim((string)$item['due_date']) !== '') {
                $dueDate = trim((string)$item['due_date']);
                if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $dueDate)) {
                    throw new InvalidArgumentException("Task at index {$idx} has invalid due_date (expected YYYY-MM-DD).", 422);
                }
            }
            $normalized[] = [
                'title' => $title,
                'description' => isset($item['description']) ? (string)$item['description'] : '',
                'priority' => $priority,
                'item_type' => $itemType,
                'status_slug' => isset($item['status_slug']) && trim((string)$item['status_slug']) !== '' ? strtolower(trim((string)$item['status_slug'])) : 'todo',
                'story_points' => $storyPoints,
                'labels' => is_array($item['labels'] ?? null) ? array_values(array_map('strval', $item['labels'])) : [],
                'due_date' => $dueDate,
            ];
        }

        $created = [];
        foreach ($normalized as $rec) {
            $created[] = $this->taskRepo->create((string)$project['id'], (string)$project['project_key'], $rec, $actorId);
        }

        return [
            'imported_count' => count($created),
            'tasks' => $created,
        ];
    }
}
