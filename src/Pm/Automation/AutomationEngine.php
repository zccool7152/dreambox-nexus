<?php
declare(strict_types=1);

namespace Nexus\Pm\Automation;

use Nexus\Pm\AutomationRepository;
use Nexus\Pm\NotificationService;
use Nexus\Pm\TaskRepository;
use Throwable;

/**
 * Declarative If-This-Then-That Workflow Automation Engine with Strict Loop Prevention
 */
class AutomationEngine
{
    public const VALID_TRIGGERS = [
        'task.created',
        'task.updated',
        'task.status_changed',
        'task.claimed',
        'comment.created',
    ];

    public const VALID_ACTIONS = [
        'set_status',
        'set_priority',
        'assign',
        'add_label',
        'notify',
    ];

    private const MAX_CASCADE_DEPTH = 2;

    private AutomationRepository $autoRepo;
    private TaskRepository $taskRepo;
    private ?NotificationService $notifService;

    public function __construct(
        AutomationRepository $autoRepo,
        TaskRepository $taskRepo,
        ?NotificationService $notifService = null
    ) {
        $this->autoRepo = $autoRepo;
        $this->taskRepo = $taskRepo;
        $this->notifService = $notifService;
    }

    /**
     * Evaluate all active rules for a project event, with deterministic loop prevention.
     *
     * @param array<string, mixed> $task
     * @param array<string, mixed> $context
     * @param array<string, bool> $visited
     * @return array<int, array<string, mixed>> Recorded automation runs
     */
    public function evaluate(
        string $projectId,
        string $triggerEvent,
        array $task,
        array $context = [],
        int $depth = 0,
        array &$visited = []
    ): array {
        $rules = $this->autoRepo->listRulesByProject($projectId, $triggerEvent, true);
        if ($rules === []) {
            return [];
        }

        $runs = [];
        $currentTask = $task;
        $taskId = (string)($currentTask['id'] ?? '');

        foreach ($rules as $rule) {
            $ruleId = (string)$rule['id'];
            $visitKey = $ruleId . ':' . $taskId;

            if ($depth >= self::MAX_CASCADE_DEPTH || isset($visited[$visitKey])) {
                $runs[] = $this->autoRepo->recordRun([
                    'rule_id' => $ruleId,
                    'project_id' => $projectId,
                    'task_id' => $taskId !== '' ? $taskId : null,
                    'trigger_event' => $triggerEvent,
                    'status' => 'skipped_loop',
                    'actions_applied' => [],
                    'error_message' => 'Loop prevention guard halted recursive rule execution.',
                ]);
                continue;
            }

            if (!$this->matchesConditions((array)($rule['conditions'] ?? []), $currentTask)) {
                continue;
            }

            $visited[$visitKey] = true;
            $applied = [];
            $taskChanges = [];
            $statusChanged = false;

            try {
                foreach ((array)($rule['actions'] ?? []) as $act) {
                    if (!is_array($act)) {
                        continue;
                    }
                    $type = strtolower(trim((string)($act['type'] ?? '')));
                    $val = $act['value'] ?? null;

                    if ($type === 'set_status' && is_string($val) && trim($val) !== '') {
                        $nextSlug = strtolower(trim($val));
                        if (($currentTask['status_slug'] ?? '') !== $nextSlug) {
                            $taskChanges['status_slug'] = $nextSlug;
                            $statusChanged = true;
                            $applied[] = "set_status:{$nextSlug}";
                        }
                    } elseif ($type === 'set_priority' && is_string($val) && in_array(strtolower(trim($val)), TaskRepository::VALID_PRIORITIES, true)) {
                        $nextPrio = strtolower(trim($val));
                        $taskChanges['priority'] = $nextPrio;
                        $applied[] = "set_priority:{$nextPrio}";
                    } elseif ($type === 'assign' && is_string($val) && trim($val) !== '') {
                        $taskChanges['assignee_id'] = trim($val);
                        if (!empty($act['assignee_type']) && in_array((string)$act['assignee_type'], ['human', 'agent'], true)) {
                            $taskChanges['assignee_type'] = (string)$act['assignee_type'];
                        }
                        $applied[] = 'assign:' . trim($val);
                    } elseif ($type === 'add_label' && is_string($val) && trim($val) !== '') {
                        $lbl = strtolower(trim($val));
                        $existingLabels = (array)($taskChanges['labels'] ?? $currentTask['labels'] ?? []);
                        if (!in_array($lbl, $existingLabels, true)) {
                            $existingLabels[] = $lbl;
                            $taskChanges['labels'] = $existingLabels;
                            $applied[] = "add_label:{$lbl}";
                        }
                    } elseif ($type === 'notify' && is_string($val) && trim($val) !== '' && $this->notifService !== null) {
                        $recipient = trim($val);
                        $this->notifService->notify(
                            $recipient,
                            str_starts_with($recipient, 'agt_') ? 'agent' : 'human',
                            $projectId,
                            $taskId !== '' ? $taskId : null,
                            'automation',
                            'Automation: ' . (string)$rule['name'],
                            (string)($act['message'] ?? ('Rule triggered on ' . ($currentTask['task_key'] ?? $taskId))),
                            'system_automation',
                            'agent'
                        );
                        $applied[] = "notify:{$recipient}";
                    }
                }

                if ($taskChanges !== [] && $taskId !== '') {
                    $currentTask = $this->taskRepo->update($taskId, $taskChanges);
                }

                $runs[] = $this->autoRepo->recordRun([
                    'rule_id' => $ruleId,
                    'project_id' => $projectId,
                    'task_id' => $taskId !== '' ? $taskId : null,
                    'trigger_event' => $triggerEvent,
                    'status' => 'executed',
                    'actions_applied' => $applied,
                ]);

                if ($statusChanged) {
                    $cascaded = $this->evaluate($projectId, 'task.status_changed', $currentTask, $context, $depth + 1, $visited);
                    $runs = array_merge($runs, $cascaded);
                }
            } catch (Throwable $e) {
                $runs[] = $this->autoRepo->recordRun([
                    'rule_id' => $ruleId,
                    'project_id' => $projectId,
                    'task_id' => $taskId !== '' ? $taskId : null,
                    'trigger_event' => $triggerEvent,
                    'status' => 'failed',
                    'actions_applied' => $applied,
                    'error_message' => $e->getMessage(),
                ]);
            }
        }

        return $runs;
    }

    /**
     * @param array<string, mixed> $conditions
     * @param array<string, mixed> $task
     */
    private function matchesConditions(array $conditions, array $task): bool
    {
        if (isset($conditions['status_slug']) && trim((string)$conditions['status_slug']) !== '') {
            if (strtolower((string)($task['status_slug'] ?? '')) !== strtolower(trim((string)$conditions['status_slug']))) {
                return false;
            }
        }
        if (isset($conditions['priority']) && trim((string)$conditions['priority']) !== '') {
            if (strtolower((string)($task['priority'] ?? '')) !== strtolower(trim((string)$conditions['priority']))) {
                return false;
            }
        }
        if (isset($conditions['item_type']) && trim((string)$conditions['item_type']) !== '') {
            if (strtolower((string)($task['item_type'] ?? '')) !== strtolower(trim((string)$conditions['item_type']))) {
                return false;
            }
        }
        if (isset($conditions['label']) && trim((string)$conditions['label']) !== '') {
            $want = strtolower(trim((string)$conditions['label']));
            $have = array_map('strtolower', (array)($task['labels'] ?? []));
            if (!in_array($want, $have, true)) {
                return false;
            }
        }
        return true;
    }
}
