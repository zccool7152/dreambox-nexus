<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Database\Database;

/**
 * Zero-Dependency PM Workflow Automation Engine (IF -> THEN)
 *
 * Supports MongoDB + SQL + 0700 Private File Fallback (`pm_automations`).
 * Built-in rules:
 *  1. `all_criteria_checked_to_review` — all `- [x]` checkboxes checked -> move to `in_review`
 *  2. `blocker_done_tag_ready`         — blocker hits `done` and all blockers of downstream task are `done` -> add `ready` label
 *  3. `budget_80pct_alert`             — project spend >= `budget_alert_pct` (default 80%) of `budget_usd` -> record `budget.threshold_alert`
 * Plus CRUD for custom per-project IF -> THEN automation rules.
 */
class AutomationService
{
    public const BUILTIN_RULES = [
        'all_criteria_checked_to_review' => [
            'id' => 'builtin_all_criteria_checked_to_review',
            'rule_key' => 'all_criteria_checked_to_review',
            'name' => 'All Acceptance Criteria Checked -> In Review',
            'description' => 'When every checklist item (- [x]) in acceptance criteria is checked on a todo/in_progress task, automatically move it to in_review.',
            'trigger_event' => 'task.updated',
            'condition' => ['type' => 'all_criteria_checked'],
            'action' => ['type' => 'set_status', 'value' => 'in_review'],
            'is_builtin' => true,
            'is_enabled' => true,
        ],
        'blocker_done_tag_ready' => [
            'id' => 'builtin_blocker_done_tag_ready',
            'rule_key' => 'blocker_done_tag_ready',
            'name' => 'All Blockers Done -> Tag Downstream Ready',
            'description' => 'When a task moves to done, tag downstream dependent tasks with "ready" once all of their blockers are done.',
            'trigger_event' => 'task.status_changed',
            'condition' => ['type' => 'blocker_done'],
            'action' => ['type' => 'add_label', 'value' => 'ready'],
            'is_builtin' => true,
            'is_enabled' => true,
        ],
        'budget_80pct_alert' => [
            'id' => 'builtin_budget_80pct_alert',
            'rule_key' => 'budget_80pct_alert',
            'name' => 'Budget Threshold (>= 80%) Alert',
            'description' => 'Check project human + AI spend against settings.budget_usd and emit a budget.threshold_alert activity event at >= budget_alert_pct (default 80%).',
            'trigger_event' => 'task.updated',
            'condition' => ['type' => 'budget_threshold', 'threshold_pct' => 80],
            'action' => ['type' => 'record_activity', 'event_type' => 'budget.threshold_alert'],
            'is_builtin' => true,
            'is_enabled' => true,
        ],
    ];

    public const VALID_TRIGGERS = ['task.updated', 'task.status_changed', 'task.created'];
    public const VALID_ACTION_TYPES = ['set_status', 'add_label', 'record_activity'];

    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private GovernanceRepository $govRepo;
    private ActivityService $activity;
    private ?Database $db;
    private string $storeDir;
    private bool $sqlTablesEnsured = false;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        GovernanceRepository $govRepo,
        ?ActivityService $activity = null,
        ?Database $db = null,
        ?string $storeDir = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->govRepo = $govRepo;
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
        $this->activity = $activity ?? new ActivityService(new CollaborationRepository($db, $this->storeDir), $db);
    }

    /**
     * Evaluate built-in and custom project IF -> THEN automation rules after a task change.
     *
     * @param array<string, mixed> $before
     * @param array<string, mixed> $after
     * @param array<string, mixed> $actor
     * @return array<string, mixed>
     */
    public function evaluateTaskChange(string $projectId, array $before, array $after, array $actor): array
    {
        $rules = $this->listRules($projectId);
        $enabledByKey = [];
        $customRules = [];
        foreach ($rules as $r) {
            $rk = (string)($r['rule_key'] ?? '');
            if (!empty($r['is_builtin']) && $rk !== '') {
                $enabledByKey[$rk] = !empty($r['is_enabled']);
            } elseif (!empty($r['is_enabled'])) {
                $customRules[] = $r;
            }
        }

        $triggered = [];
        $actions = [];
        $currentTask = $after;
        $taskId = (string)($currentTask['id'] ?? '');
        $taskKey = (string)($currentTask['task_key'] ?? $taskId);

        // Built-in Rule 1: all_criteria_checked_to_review
        if (($enabledByKey['all_criteria_checked_to_review'] ?? true) && $taskId !== '') {
            $status = (string)($currentTask['status_slug'] ?? '');
            $ac = (string)($currentTask['acceptance_criteria'] ?? '');
            if (in_array($status, ['in_progress', 'todo'], true) && $this->areAllCriteriaChecked($ac)) {
                $updated = $this->taskRepo->update($taskId, ['status_slug' => 'in_review']);
                $currentTask = $updated;
                $this->activity->record(
                    $projectId,
                    $taskId,
                    $actor,
                    'automation.criteria_to_review',
                    sprintf('Automation moved %s to in_review (all acceptance criteria checked)', $taskKey),
                    [
                        'rule_key' => 'all_criteria_checked_to_review',
                        'from_status' => $status,
                        'to_status' => 'in_review',
                    ]
                );
                $triggered[] = 'all_criteria_checked_to_review';
                $actions[] = [
                    'rule' => 'all_criteria_checked_to_review',
                    'task_id' => $taskId,
                    'action' => 'set_status',
                    'value' => 'in_review',
                ];
            }
        }

        // Built-in Rule 2: blocker_done_tag_ready
        $beforeStatus = (string)($before['status_slug'] ?? '');
        $afterStatus = (string)($currentTask['status_slug'] ?? '');
        if (($enabledByKey['blocker_done_tag_ready'] ?? true) && $taskId !== '' && $afterStatus === 'done' && $beforeStatus !== 'done') {
            $readyTasks = $this->tagUnblockedDownstreamTasks($projectId, $taskId, $taskKey, $actor);
            if ($readyTasks !== []) {
                $triggered[] = 'blocker_done_tag_ready';
                foreach ($readyTasks as $rt) {
                    $actions[] = [
                        'rule' => 'blocker_done_tag_ready',
                        'task_id' => $rt['id'],
                        'task_key' => $rt['task_key'],
                        'action' => 'add_label',
                        'value' => 'ready',
                    ];
                }
            }
        }

        // Built-in Rule 3: budget_80pct_alert
        if ($enabledByKey['budget_80pct_alert'] ?? true) {
            $budgetAlert = $this->checkBudgetThreshold($projectId, $taskId !== '' ? $taskId : null, $actor);
            if ($budgetAlert !== null) {
                $triggered[] = 'budget_80pct_alert';
                $actions[] = $budgetAlert;
            }
        }

        // Custom per-project rules
        foreach ($customRules as $rule) {
            $res = $this->evaluateCustomRule($projectId, $rule, $before, $currentTask, $actor);
            if ($res !== null) {
                $triggered[] = (string)$rule['id'];
                $actions[] = $res['action'];
                if (isset($res['task']) && is_array($res['task'])) {
                    $currentTask = $res['task'];
                }
            }
        }

        return [
            'project_id' => $projectId,
            'task_id' => $taskId,
            'triggered' => array_values(array_unique($triggered)),
            'actions' => $actions,
            'task' => $currentTask,
        ];
    }

    /**
     * List all rules (built-in defaults merged with persisted overrides + custom rules) for a project.
     *
     * @return array<int, array<string, mixed>>
     */
    public function listRules(string $projectId): array
    {
        $stored = $this->fetchStoredRules($projectId);
        $builtinOverrides = [];
        $custom = [];

        foreach ($stored as $r) {
            $rk = (string)($r['rule_key'] ?? '');
            if ($rk !== '' && isset(self::BUILTIN_RULES[$rk])) {
                $builtinOverrides[$rk] = $r;
            } else {
                $custom[] = $r;
            }
        }

        $result = [];
        foreach (self::BUILTIN_RULES as $rk => $def) {
            if (isset($builtinOverrides[$rk])) {
                $ov = $builtinOverrides[$rk];
                $result[] = array_merge($def, [
                    'id' => (string)$ov['id'],
                    'project_id' => $projectId,
                    'is_enabled' => (bool)$ov['is_enabled'],
                    'updated_at' => (string)($ov['updated_at'] ?? ''),
                ]);
            } else {
                $result[] = array_merge($def, [
                    'project_id' => $projectId,
                    'created_at' => null,
                    'updated_at' => null,
                ]);
            }
        }

        foreach ($custom as $c) {
            $result[] = $c;
        }

        return $result;
    }

    /**
     * Create a custom project automation rule.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createRule(string $projectId, array $input, string $createdBy = 'system'): array
    {
        $name = trim((string)($input['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 140) {
            throw new InvalidArgumentException('Automation rule name is required (1-140 chars).', 422);
        }

        $trigger = strtolower(trim((string)($input['trigger_event'] ?? 'task.updated')));
        if (!in_array($trigger, self::VALID_TRIGGERS, true)) {
            throw new InvalidArgumentException('Invalid trigger_event. Allowed: ' . implode(', ', self::VALID_TRIGGERS), 422);
        }

        $condition = is_array($input['condition'] ?? null) ? $input['condition'] : [];
        $action = is_array($input['action'] ?? null) ? $input['action'] : [];
        $actionType = strtolower(trim((string)($action['type'] ?? $input['action_type'] ?? 'record_activity')));
        if (!in_array($actionType, self::VALID_ACTION_TYPES, true)) {
            throw new InvalidArgumentException('Invalid action type. Allowed: ' . implode(', ', self::VALID_ACTION_TYPES), 422);
        }
        if ($action === []) {
            $action = [
                'type' => $actionType,
                'value' => trim((string)($input['action_value'] ?? '')),
            ];
        } else {
            $action['type'] = $actionType;
        }

        $description = trim((string)($input['description'] ?? ''));
        $ruleKey = trim((string)($input['rule_key'] ?? ''));
        $isBuiltin = $ruleKey !== '' && isset(self::BUILTIN_RULES[$ruleKey]);
        $isEnabled = !isset($input['is_enabled']) || filter_var($input['is_enabled'], FILTER_VALIDATE_BOOLEAN);
        $now = gmdate('Y-m-d H:i:s');

        $record = [
            'id' => 'aut_' . bin2hex(random_bytes(10)),
            'project_id' => $projectId,
            'rule_key' => $ruleKey !== '' ? $ruleKey : null,
            'name' => $name,
            'description' => $description !== '' ? $description : null,
            'trigger_event' => $trigger,
            'condition' => $condition,
            'action' => $action,
            'is_builtin' => $isBuiltin,
            'is_enabled' => $isEnabled,
            'created_by' => $createdBy,
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        $this->insertRuleRecord($record);
        return $record;
    }

    /**
     * Toggle (or explicitly set) the enabled state of a built-in or custom automation rule.
     *
     * @return array<string, mixed>|null
     */
    public function toggleRule(string $projectId, string $ruleId, ?bool $enabled = null): ?array
    {
        $ruleId = trim($ruleId);
        if ($ruleId === '') {
            return null;
        }

        // Support toggling a built-in rule by its virtual id or rule_key
        $matchedBuiltinKey = null;
        foreach (self::BUILTIN_RULES as $rk => $def) {
            if ($ruleId === $def['id'] || $ruleId === $rk) {
                $matchedBuiltinKey = $rk;
                break;
            }
        }

        $stored = $this->fetchStoredRules($projectId);
        foreach ($stored as $r) {
            $isMatch = ((string)$r['id'] === $ruleId)
                || ($matchedBuiltinKey !== null && (string)($r['rule_key'] ?? '') === $matchedBuiltinKey);
            if ($isMatch) {
                $newState = $enabled ?? !((bool)$r['is_enabled']);
                return $this->updateRuleEnabled((string)$r['id'], $projectId, $newState);
            }
        }

        if ($matchedBuiltinKey !== null) {
            $def = self::BUILTIN_RULES[$matchedBuiltinKey];
            $newState = $enabled ?? false;
            return $this->createRule($projectId, [
                'rule_key' => $matchedBuiltinKey,
                'name' => $def['name'],
                'description' => $def['description'],
                'trigger_event' => $def['trigger_event'],
                'condition' => $def['condition'],
                'action' => $def['action'],
                'is_enabled' => $newState,
            ], 'system');
        }

        return null;
    }

    /**
     * Soft-delete a custom automation rule for a project.
     */
    public function deleteRule(string $projectId, string $ruleId): bool
    {
        $ruleId = trim($ruleId);
        if ($ruleId === '' || str_starts_with($ruleId, 'builtin_')) {
            return false;
        }

        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate(
                'pm_automations',
                ['id' => $ruleId, 'project_id' => $projectId, 'deleted_at' => null],
                ['$set' => ['deleted_at' => $now, 'is_enabled' => false, 'updated_at' => $now]]
            ) > 0;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute(
                'UPDATE pm_automations SET deleted_at = ?, is_enabled = 0, updated_at = ? WHERE id = ? AND project_id = ? AND deleted_at IS NULL',
                [$now, $now, $ruleId, $projectId]
            ) > 0;
        }

        $store = $this->loadFileStore();
        $changed = false;
        foreach ($store['automations'] as &$r) {
            if (($r['id'] ?? '') === $ruleId && ($r['project_id'] ?? '') === $projectId && ($r['deleted_at'] ?? null) === null) {
                $r['deleted_at'] = $now;
                $r['is_enabled'] = false;
                $r['updated_at'] = $now;
                $changed = true;
                break;
            }
        }
        unset($r);
        if ($changed) {
            $this->saveFileStore($store);
        }
        return $changed;
    }

    // ── Built-in & Custom Evaluators ─────────────────────────────────────────

    private function areAllCriteriaChecked(string $acceptanceCriteria): bool
    {
        if (trim($acceptanceCriteria) === '') {
            return false;
        }
        $checked = (int)preg_match_all('/^\s*-\s*\[[xX]\]/m', $acceptanceCriteria);
        $unchecked = (int)preg_match_all('/^\s*-\s*\[\s\]/m', $acceptanceCriteria);
        return $checked > 0 && $unchecked === 0;
    }

    /**
     * @param array<string, mixed> $actor
     * @return array<int, array{id: string, task_key: string}>
     */
    private function tagUnblockedDownstreamTasks(string $projectId, string $completedTaskId, string $completedTaskKey, array $actor): array
    {
        $edges = $this->taskRepo->getDependenciesForProject($projectId);
        if ($edges === []) {
            return [];
        }

        $downstreamIds = [];
        $blockersByTarget = [];
        foreach ($edges as $e) {
            $blocker = (string)($e['blocker_task_id'] ?? '');
            $blocked = (string)($e['blocked_task_id'] ?? '');
            if ($blocker === '' || $blocked === '') {
                continue;
            }
            $blockersByTarget[$blocked][] = $blocker;
            if ($blocker === $completedTaskId) {
                $downstreamIds[$blocked] = true;
            }
        }

        if ($downstreamIds === []) {
            return [];
        }

        $list = $this->taskRepo->listByProject($projectId, [], 500, 0);
        $byId = [];
        foreach ($list['tasks'] as $t) {
            $byId[(string)$t['id']] = $t;
        }

        $tagged = [];
        foreach (array_keys($downstreamIds) as $targetId) {
            if (!isset($byId[$targetId])) {
                continue;
            }
            $target = $byId[$targetId];
            if ((string)($target['status_slug'] ?? '') === 'done') {
                continue;
            }

            $allDone = true;
            foreach (($blockersByTarget[$targetId] ?? []) as $bid) {
                $bStatus = ($bid === $completedTaskId) ? 'done' : (string)($byId[$bid]['status_slug'] ?? '');
                if ($bStatus !== 'done') {
                    $allDone = false;
                    break;
                }
            }

            if (!$allDone) {
                continue;
            }

            $labels = array_values(array_map('strval', (array)($target['labels'] ?? [])));
            if (!in_array('ready', $labels, true)) {
                $labels[] = 'ready';
                $this->taskRepo->update($targetId, ['labels' => $labels]);
            }

            $targetKey = (string)($target['task_key'] ?? $targetId);
            $this->activity->record(
                $projectId,
                $targetId,
                $actor,
                'automation.blocker_ready',
                sprintf('Automation tagged %s as "ready" (blocker %s completed; all blockers done)', $targetKey, $completedTaskKey),
                [
                    'rule_key' => 'blocker_done_tag_ready',
                    'completed_blocker_id' => $completedTaskId,
                    'label_added' => 'ready',
                ]
            );

            $tagged[] = ['id' => $targetId, 'task_key' => $targetKey];
        }

        return $tagged;
    }

    /**
     * @param array<string, mixed> $actor
     * @return array<string, mixed>|null
     */
    private function checkBudgetThreshold(string $projectId, ?string $taskId, array $actor): ?array
    {
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return null;
        }

        $settings = is_array($project['settings'] ?? null) ? $project['settings'] : [];
        $budgetUsd = isset($settings['budget_usd']) && is_numeric($settings['budget_usd'])
            ? (float)$settings['budget_usd']
            : 0.0;
        if ($budgetUsd <= 0.0) {
            return null;
        }

        $thresholdPct = isset($settings['budget_alert_pct']) && is_numeric($settings['budget_alert_pct'])
            ? max(1.0, min(100.0, (float)$settings['budget_alert_pct']))
            : 80.0;
        $hourlyRate = isset($settings['hourly_rate_usd']) && is_numeric($settings['hourly_rate_usd'])
            ? (float)$settings['hourly_rate_usd']
            : 75.0;

        $humanCost = 0.0;
        foreach ($this->govRepo->listTimeEntriesByProject($projectId) as $te) {
            if (!empty($te['billable'])) {
                $humanCost += (((int)($te['minutes'] ?? 0)) / 60.0) * $hourlyRate;
            }
        }
        $aiCost = 0.0;
        foreach ($this->govRepo->listAgentUsageByProject($projectId) as $au) {
            $aiCost += (float)($au['cost_usd'] ?? 0.0);
        }

        $totalSpend = round($humanCost + $aiCost, 2);
        $burnPct = round(($totalSpend / $budgetUsd) * 100.0, 1);

        if ($burnPct < $thresholdPct) {
            return null;
        }

        $projKey = (string)($project['project_key'] ?? $projectId);
        $this->activity->record(
            $projectId,
            $taskId,
            $actor,
            'budget.threshold_alert',
            sprintf('Budget alert on %s: $%.2f / $%.2f (%.1f%% >= %.0f%% threshold)', $projKey, $totalSpend, $budgetUsd, $burnPct, $thresholdPct),
            [
                'rule_key' => 'budget_80pct_alert',
                'budget_usd' => $budgetUsd,
                'actual_spend_usd' => $totalSpend,
                'human_cost_usd' => round($humanCost, 2),
                'ai_cost_usd' => round($aiCost, 2),
                'burn_pct' => $burnPct,
                'threshold_pct' => $thresholdPct,
            ]
        );

        return [
            'rule' => 'budget_80pct_alert',
            'action' => 'record_activity',
            'event_type' => 'budget.threshold_alert',
            'burn_pct' => $burnPct,
            'actual_spend_usd' => $totalSpend,
            'budget_usd' => $budgetUsd,
        ];
    }

    /**
     * @param array<string, mixed> $rule
     * @param array<string, mixed> $before
     * @param array<string, mixed> $currentTask
     * @param array<string, mixed> $actor
     * @return array<string, mixed>|null
     */
    private function evaluateCustomRule(string $projectId, array $rule, array $before, array $currentTask, array $actor): ?array
    {
        $taskId = (string)($currentTask['id'] ?? '');
        if ($taskId === '') {
            return null;
        }

        $trigger = (string)($rule['trigger_event'] ?? 'task.updated');
        if ($trigger === 'task.status_changed' && (string)($before['status_slug'] ?? '') === (string)($currentTask['status_slug'] ?? '')) {
            return null;
        }

        $cond = is_array($rule['condition'] ?? null) ? $rule['condition'] : [];
        $field = trim((string)($cond['field'] ?? ''));
        $equals = isset($cond['equals']) ? (string)$cond['equals'] : null;
        if ($field !== '' && $equals !== null) {
            $actualVal = isset($currentTask[$field]) ? (string)$currentTask[$field] : '';
            if (strtolower($actualVal) !== strtolower($equals)) {
                return null;
            }
        }

        $action = is_array($rule['action'] ?? null) ? $rule['action'] : [];
        $actionType = (string)($action['type'] ?? 'record_activity');
        $actionVal = trim((string)($action['value'] ?? ''));
        $ruleName = (string)($rule['name'] ?? $rule['id']);
        $updatedTask = $currentTask;

        if ($actionType === 'add_label' && $actionVal !== '') {
            $labels = array_values(array_map('strval', (array)($currentTask['labels'] ?? [])));
            if (!in_array($actionVal, $labels, true)) {
                $labels[] = $actionVal;
                $updatedTask = $this->taskRepo->update($taskId, ['labels' => $labels]);
            }
        } elseif ($actionType === 'set_status' && $actionVal !== '') {
            if ((string)($currentTask['status_slug'] ?? '') !== $actionVal) {
                $updatedTask = $this->taskRepo->update($taskId, ['status_slug' => $actionVal]);
            }
        }

        $this->activity->record(
            $projectId,
            $taskId,
            $actor,
            'automation.custom_triggered',
            sprintf('Custom automation "%s" executed (%s: %s)', $ruleName, $actionType, $actionVal !== '' ? $actionVal : 'logged'),
            [
                'rule_id' => (string)$rule['id'],
                'action_type' => $actionType,
                'action_value' => $actionVal,
            ]
        );

        return [
            'task' => $updatedTask,
            'action' => [
                'rule' => (string)$rule['id'],
                'task_id' => $taskId,
                'action' => $actionType,
                'value' => $actionVal,
            ],
        ];
    }

    // ── Dual-Storage Persistence (MongoDB + SQL + 0700 File Fallback) ────────

    /**
     * @return array<int, array<string, mixed>>
     */
    private function fetchStoredRules(string $projectId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind(
                'pm_automations',
                ['project_id' => $projectId, 'deleted_at' => null],
                ['sort' => ['created_at' => 1]]
            );
            return array_map([$this, 'hydrateRule'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll(
                'SELECT * FROM pm_automations WHERE project_id = ? AND deleted_at IS NULL ORDER BY created_at ASC',
                [$projectId]
            );
            return array_map([$this, 'hydrateRule'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['automations'] as $r) {
            if (($r['project_id'] ?? '') === $projectId && ($r['deleted_at'] ?? null) === null) {
                $out[] = $this->hydrateRule($r);
            }
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $record
     */
    private function insertRuleRecord(array $record): void
    {
        $condJson = json_encode($record['condition'], JSON_UNESCAPED_SLASHES);
        $actJson = json_encode($record['action'], JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $record;
            $doc['condition_json'] = $condJson;
            $doc['action_json'] = $actJson;
            unset($doc['condition'], $doc['action']);
            $this->db->mongoInsert('pm_automations', $doc);
            return;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_automations (id, project_id, rule_key, name, description, trigger_event, condition_json, action_json, is_builtin, is_enabled, created_by, created_at, updated_at, deleted_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'],
                    $record['project_id'],
                    $record['rule_key'],
                    $record['name'],
                    $record['description'],
                    $record['trigger_event'],
                    $condJson,
                    $actJson,
                    $record['is_builtin'] ? 1 : 0,
                    $record['is_enabled'] ? 1 : 0,
                    $record['created_by'],
                    $record['created_at'],
                    $record['updated_at'],
                    null,
                ]
            );
            return;
        }

        $store = $this->loadFileStore();
        $store['automations'][] = $record;
        $this->saveFileStore($store);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function updateRuleEnabled(string $id, string $projectId, bool $isEnabled): ?array
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            $this->db->mongoUpdate(
                'pm_automations',
                ['id' => $id, 'project_id' => $projectId, 'deleted_at' => null],
                ['$set' => ['is_enabled' => $isEnabled, 'updated_at' => $now]]
            );
            $doc = $this->db->mongoFindOne('pm_automations', ['id' => $id, 'project_id' => $projectId, 'deleted_at' => null]);
            return $doc !== null ? $this->hydrateRule($doc) : null;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'UPDATE pm_automations SET is_enabled = ?, updated_at = ? WHERE id = ? AND project_id = ? AND deleted_at IS NULL',
                [$isEnabled ? 1 : 0, $now, $id, $projectId]
            );
            $row = $this->db->fetch('SELECT * FROM pm_automations WHERE id = ? AND project_id = ? AND deleted_at IS NULL', [$id, $projectId]);
            return $row !== null ? $this->hydrateRule($row) : null;
        }

        $store = $this->loadFileStore();
        $updated = null;
        foreach ($store['automations'] as &$r) {
            if (($r['id'] ?? '') === $id && ($r['project_id'] ?? '') === $projectId && ($r['deleted_at'] ?? null) === null) {
                $r['is_enabled'] = $isEnabled;
                $r['updated_at'] = $now;
                $updated = $this->hydrateRule($r);
                break;
            }
        }
        unset($r);
        if ($updated !== null) {
            $this->saveFileStore($store);
        }
        return $updated;
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateRule(array $raw): array
    {
        $cond = is_array($raw['condition'] ?? null)
            ? $raw['condition']
            : (json_decode((string)($raw['condition_json'] ?? '{}'), true) ?: []);
        $act = is_array($raw['action'] ?? null)
            ? $raw['action']
            : (json_decode((string)($raw['action_json'] ?? '{}'), true) ?: []);

        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'rule_key' => isset($raw['rule_key']) && $raw['rule_key'] !== '' ? (string)$raw['rule_key'] : null,
            'name' => (string)($raw['name'] ?? ''),
            'description' => isset($raw['description']) && $raw['description'] !== '' ? (string)$raw['description'] : null,
            'trigger_event' => (string)($raw['trigger_event'] ?? 'task.updated'),
            'condition' => is_array($cond) ? $cond : [],
            'action' => is_array($act) ? $act : [],
            'is_builtin' => (bool)($raw['is_builtin'] ?? false),
            'is_enabled' => (bool)($raw['is_enabled'] ?? true),
            'created_by' => (string)($raw['created_by'] ?? 'system'),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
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
        $this->db->execute(
            'CREATE TABLE IF NOT EXISTS pm_automations (
                id VARCHAR(64) PRIMARY KEY,
                project_id VARCHAR(64) NOT NULL,
                rule_key VARCHAR(80) NULL,
                name VARCHAR(160) NOT NULL,
                description TEXT NULL,
                trigger_event VARCHAR(64) NOT NULL,
                condition_json TEXT NOT NULL,
                action_json TEXT NOT NULL,
                is_builtin INTEGER NOT NULL DEFAULT 0,
                is_enabled INTEGER NOT NULL DEFAULT 1,
                created_by VARCHAR(64) NOT NULL DEFAULT \'system\',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                deleted_at TEXT NULL
            )'
        );
        $this->sqlTablesEnsured = true;
    }

    /**
     * @return array{automations: array<int, array<string, mixed>>}
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . '/pm_automations.json';
        if (!is_file($file)) {
            return ['automations' => []];
        }
        $dec = json_decode((string)file_get_contents($file), true);
        if (!is_array($dec)) {
            return ['automations' => []];
        }
        return [
            'automations' => is_array($dec['automations'] ?? null) ? $dec['automations'] : [],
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
        $file = $this->storeDir . '/pm_automations.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }
}
