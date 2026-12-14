<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Database\Database;

/**
 * Recurring Task Scheduler & Custom Field Validator
 *
 * Manages per-project recurring task templates (daily, weekly, biweekly, monthly)
 * stored in project.settings['recurring_rules'] and spawns due tasks automatically
 * via CLI (`php bin/nexus pm:run-recurring`) or manual admin trigger.
 */
class RecurringTaskService
{
    public const VALID_CADENCES = ['daily', 'weekly', 'biweekly', 'monthly'];
    public const VALID_CUSTOM_FIELD_TYPES = ['text', 'number', 'select', 'date', 'url'];

    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private ?Database $db;

    public function __construct(ProjectRepository $projectRepo, TaskRepository $taskRepo, ?Database $db = null)
    {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->db = $db;
    }

    /**
     * Normalize & validate a project's custom field schema list.
     *
     * @param array<int, mixed> $fields
     * @return array<int, array<string, mixed>>
     */
    public static function sanitizeCustomFields(array $fields): array
    {
        $out = [];
        $seen = [];
        foreach ($fields as $raw) {
            if (!is_array($raw)) {
                continue;
            }
            $label = trim((string)($raw['label'] ?? ''));
            if ($label === '' || strlen($label) > 64) {
                throw new InvalidArgumentException('Custom field label must be 1-64 characters.', 422);
            }
            $key = trim((string)($raw['key'] ?? ''));
            if ($key === '') {
                $key = strtolower((string)preg_replace('/[^a-zA-Z0-9]+/', '_', $label));
                $key = trim($key, '_');
            } else {
                $key = strtolower($key);
            }
            if (!preg_match('/^[a-z][a-z0-9_]{1,40}$/', $key)) {
                throw new InvalidArgumentException("Invalid custom field key '{$key}'.", 422);
            }
            if (isset($seen[$key])) {
                continue;
            }
            $seen[$key] = true;

            $type = strtolower(trim((string)($raw['type'] ?? 'text')));
            if (!in_array($type, self::VALID_CUSTOM_FIELD_TYPES, true)) {
                $type = 'text';
            }

            $options = [];
            if ($type === 'select') {
                $rawOpts = $raw['options'] ?? [];
                if (is_string($rawOpts)) {
                    $rawOpts = explode(',', $rawOpts);
                }
                if (is_array($rawOpts)) {
                    foreach ($rawOpts as $o) {
                        $o = trim((string)$o);
                        if ($o !== '' && !in_array($o, $options, true)) {
                            $options[] = substr($o, 0, 64);
                        }
                    }
                }
            }

            $out[] = [
                'key' => $key,
                'label' => $label,
                'type' => $type,
                'options' => $options,
                'required' => !empty($raw['required']),
            ];
            if (count($out) >= 25) {
                break;
            }
        }
        return $out;
    }

    /**
     * Create a new recurring task rule on a project.
     *
     * @param array<string, mixed> $project
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function addRule(array $project, array $input, string $actorId): array
    {
        $title = trim((string)($input['title'] ?? ''));
        if (strlen($title) < 2 || strlen($title) > 180) {
            throw new InvalidArgumentException('Recurring task title must be 2-180 characters.', 422);
        }

        $cadence = strtolower(trim((string)($input['cadence'] ?? 'weekly')));
        if (!in_array($cadence, self::VALID_CADENCES, true)) {
            throw new InvalidArgumentException('Cadence must be one of: daily, weekly, biweekly, monthly.', 422);
        }

        $nextRun = trim((string)($input['next_run_date'] ?? gmdate('Y-m-d')));
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $nextRun) !== 1) {
            throw new InvalidArgumentException('next_run_date must be YYYY-MM-DD.', 422);
        }
        $parsedNext = \DateTimeImmutable::createFromFormat('!Y-m-d', $nextRun, new \DateTimeZone('UTC'));
        $year = (int)substr($nextRun, 0, 4);
        if ($parsedNext === false || $parsedNext->format('Y-m-d') !== $nextRun || $year < 2000 || $year > 2100) {
            throw new InvalidArgumentException('next_run_date must be a valid calendar date between 2000-01-01 and 2100-12-31.', 422);
        }

        $priority = strtolower(trim((string)($input['priority'] ?? 'medium')));
        if (!in_array($priority, TaskRepository::VALID_PRIORITIES, true)) {
            $priority = 'medium';
        }

        $itemType = strtolower(trim((string)($input['item_type'] ?? 'task')));
        if (!in_array($itemType, TaskRepository::VALID_ITEM_TYPES, true)) {
            $itemType = 'task';
        }

        $statusSlug = strtolower(trim((string)($input['status_slug'] ?? 'todo')));
        if ($statusSlug === '' || $statusSlug === 'vetting') {
            $statusSlug = 'todo';
        }

        $rule = [
            'id' => 'rec_' . bin2hex(random_bytes(8)),
            'title' => $title,
            'description' => trim((string)($input['description'] ?? '')),
            'item_type' => $itemType,
            'priority' => $priority,
            'status_slug' => $statusSlug,
            'assignee_id' => trim((string)($input['assignee_id'] ?? '')) ?: null,
            'labels' => is_array($input['labels'] ?? null) ? array_values(array_filter(array_map('strval', $input['labels']))) : ['recurring'],
            'cadence' => $cadence,
            'next_run_date' => $nextRun,
            'enabled' => !isset($input['enabled']) || (bool)$input['enabled'],
            'last_run_at' => null,
            'created_by' => $actorId,
            'created_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];

        $settings = is_array($project['settings'] ?? null) ? $project['settings'] : [];
        $rules = is_array($settings['recurring_rules'] ?? null) ? $settings['recurring_rules'] : [];
        $rules[] = $rule;
        $settings['recurring_rules'] = $rules;

        $this->projectRepo->update((string)$project['id'], ['settings' => $settings]);
        return $rule;
    }

    /**
     * Delete a recurring task rule from a project.
     *
     * @param array<string, mixed> $project
     */
    public function deleteRule(array $project, string $ruleId): bool
    {
        $settings = is_array($project['settings'] ?? null) ? $project['settings'] : [];
        $rules = is_array($settings['recurring_rules'] ?? null) ? $settings['recurring_rules'] : [];
        $before = count($rules);
        $rules = array_values(array_filter(
            $rules,
            static fn(array $r): bool => (string)($r['id'] ?? '') !== $ruleId
        ));
        if (count($rules) === $before) {
            return false;
        }
        $settings['recurring_rules'] = $rules;
        $this->projectRepo->update((string)$project['id'], ['settings' => $settings]);
        return true;
    }

    /**
     * Execute all due recurring rules for a project (or all active projects when $project is null).
     *
     * @param array<string, mixed>|null $project
     * @return array{spawned: array<int, array<string, mixed>>, count: int}
     */
    public function runDueRules(?array $project = null, ?string $asOfDate = null, string $actorId = 'system'): array
    {
        $today = $asOfDate ?? gmdate('Y-m-d');
        $projects = $project !== null
            ? [$project]
            : $this->projectRepo->listAccessible(['id' => 'system'], true, 'active');

        $spawned = [];
        $nowIso = gmdate('Y-m-d\TH:i:s\Z');

        foreach ($projects as $proj) {
            $settings = is_array($proj['settings'] ?? null) ? $proj['settings'] : [];
            $rules = is_array($settings['recurring_rules'] ?? null) ? $settings['recurring_rules'] : [];
            if ($rules === []) {
                continue;
            }

            $dirty = false;
            foreach ($rules as &$rule) {
                if (empty($rule['enabled'])) {
                    continue;
                }
                $nextDate = (string)($rule['next_run_date'] ?? '');
                if ($nextDate === '' || $nextDate > $today) {
                    continue;
                }

                $task = $this->taskRepo->create(
                    (string)$proj['id'],
                    (string)$proj['project_key'],
                    [
                        'title' => (string)$rule['title'] . ' (' . $today . ')',
                        'description' => (string)($rule['description'] ?? ''),
                        'item_type' => (string)($rule['item_type'] ?? 'task'),
                        'priority' => (string)($rule['priority'] ?? 'medium'),
                        'status_slug' => (string)($rule['status_slug'] ?? 'todo'),
                        'assignee_id' => $rule['assignee_id'] ?? null,
                        'assignee_type' => (!empty($rule['assignee_id']) && str_starts_with((string)$rule['assignee_id'], 'agt_')) ? 'agent' : 'human',
                        'labels' => (array)($rule['labels'] ?? ['recurring']),
                        'due_date' => self::advanceDate($today, (string)($rule['cadence'] ?? 'weekly')),
                        'metadata' => [
                            'recurring_rule_id' => (string)$rule['id'],
                            'cadence' => (string)($rule['cadence'] ?? 'weekly'),
                        ],
                    ],
                    $actorId
                );

                $spawned[] = $task;
                $rule['last_run_at'] = $nowIso;
                $cadence = (string)($rule['cadence'] ?? 'weekly');
                $baseDate = ($nextDate < $today) ? $today : $nextDate;
                $nextRunDate = self::advanceDate($baseDate, $cadence);
                $guard = 0;
                while ($nextRunDate <= $today && $guard < 16) {
                    $nextRunDate = self::advanceDate($nextRunDate, $cadence);
                    $guard++;
                }
                if ($nextRunDate <= $today) {
                    $nextRunDate = self::advanceDate($today, 'daily');
                }
                $rule['next_run_date'] = $nextRunDate;
                $dirty = true;
            }
            unset($rule);

            if ($dirty) {
                $settings['recurring_rules'] = $rules;
                $this->projectRepo->update((string)$proj['id'], ['settings' => $settings]);
            }
        }

        return [
            'spawned' => $spawned,
            'count' => count($spawned),
        ];
    }

    public static function advanceDate(string $isoDate, string $cadence): string
    {
        $ts = strtotime($isoDate . ' 00:00:00 UTC');
        if ($ts === false) {
            $ts = time();
        }
        return match ($cadence) {
            'daily' => gmdate('Y-m-d', strtotime('+1 day', $ts)),
            'biweekly' => gmdate('Y-m-d', strtotime('+14 days', $ts)),
            'monthly' => gmdate('Y-m-d', strtotime('+1 month', $ts)),
            default => gmdate('Y-m-d', strtotime('+7 days', $ts)),
        };
    }
}
