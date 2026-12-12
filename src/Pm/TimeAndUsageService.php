<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;

/**
 * Human Time Entry & AI Agent Token/Cost Ledger Service
 */
class TimeAndUsageService
{
    private GovernanceRepository $govRepo;

    public function __construct(GovernanceRepository $govRepo)
    {
        $this->govRepo = $govRepo;
    }

    /**
     * @param array<string, mixed> $task
     * @param array<string, mixed> $actor
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function logTime(array $task, array $actor, array $input): array
    {
        $minutes = (int)($input['minutes'] ?? 0);
        if ($minutes < 1 || $minutes > 14400) {
            throw new InvalidArgumentException('minutes must be between 1 and 14400.', 422);
        }

        $loggedDate = trim((string)($input['logged_date'] ?? gmdate('Y-m-d')));
        if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $loggedDate)) {
            throw new InvalidArgumentException('logged_date must be YYYY-MM-DD.', 422);
        }

        return $this->govRepo->createTimeEntry([
            'project_id' => (string)$task['project_id'],
            'task_id' => (string)$task['id'],
            'actor_id' => (string)$actor['id'],
            'actor_type' => !empty($actor['is_agent']) ? 'agent' : 'human',
            'minutes' => $minutes,
            'billable' => !isset($input['billable']) || (bool)$input['billable'],
            'note' => isset($input['note']) ? (string)$input['note'] : null,
            'logged_date' => $loggedDate,
        ]);
    }

    /**
     * @param array<string, mixed> $task
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function logAgentUsage(array $task, string $agentId, array $input, ?string $traceId = null): array
    {
        $model = trim((string)($input['model_name'] ?? ''));
        if ($model === '' || mb_strlen($model) > 120) {
            throw new InvalidArgumentException('model_name is required (1-120 chars).', 422);
        }
        $prompt = max(0, (int)($input['prompt_tokens'] ?? 0));
        $completion = max(0, (int)($input['completion_tokens'] ?? 0));
        $cost = (float)($input['cost_usd'] ?? 0.0);
        if ($cost < 0) {
            throw new InvalidArgumentException('cost_usd cannot be negative.', 422);
        }

        return $this->govRepo->createAgentUsage([
            'project_id' => (string)$task['project_id'],
            'task_id' => (string)$task['id'],
            'agent_id' => $agentId,
            'model_name' => $model,
            'prompt_tokens' => $prompt,
            'completion_tokens' => $completion,
            'total_tokens' => $prompt + $completion,
            'cost_usd' => $cost,
            'duration_ms' => max(0, (int)($input['duration_ms'] ?? 0)),
            'trace_id' => $traceId ?? (isset($input['trace_id']) ? (string)$input['trace_id'] : null),
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    public function getTaskSummary(string $taskId): array
    {
        $timeEntries = $this->govRepo->listTimeEntriesByTask($taskId);
        $usageLogs = $this->govRepo->listAgentUsageByTask($taskId);
        return [
            'time_entries' => $timeEntries,
            'usage_logs' => $usageLogs,
            'totals' => $this->aggregate($timeEntries, $usageLogs),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function getProjectLedger(string $projectId): array
    {
        $timeEntries = $this->govRepo->listTimeEntriesByProject($projectId);
        $usageLogs = $this->govRepo->listAgentUsageByProject($projectId);
        $byModel = [];
        foreach ($usageLogs as $u) {
            $m = (string)($u['model_name'] ?? 'unknown');
            if (!isset($byModel[$m])) {
                $byModel[$m] = ['calls' => 0, 'total_tokens' => 0, 'cost_usd' => 0.0];
            }
            $byModel[$m]['calls']++;
            $byModel[$m]['total_tokens'] += (int)$u['total_tokens'];
            $byModel[$m]['cost_usd'] = round($byModel[$m]['cost_usd'] + (float)$u['cost_usd'], 6);
        }

        return [
            'project_id' => $projectId,
            'totals' => $this->aggregate($timeEntries, $usageLogs),
            'by_model' => $byModel,
            'recent_time_entries' => array_slice($timeEntries, 0, 25),
            'recent_usage_logs' => array_slice($usageLogs, 0, 25),
        ];
    }

    /**
     * @param array<int, array<string, mixed>> $timeEntries
     * @param array<int, array<string, mixed>> $usageLogs
     * @return array<string, mixed>
     */
    private function aggregate(array $timeEntries, array $usageLogs): array
    {
        $totalMinutes = 0;
        $billableMinutes = 0;
        foreach ($timeEntries as $e) {
            $mins = (int)($e['minutes'] ?? 0);
            $totalMinutes += $mins;
            if (!empty($e['billable'])) {
                $billableMinutes += $mins;
            }
        }

        $totalTokens = 0;
        $promptTokens = 0;
        $completionTokens = 0;
        $totalCost = 0.0;
        foreach ($usageLogs as $u) {
            $promptTokens += (int)($u['prompt_tokens'] ?? 0);
            $completionTokens += (int)($u['completion_tokens'] ?? 0);
            $totalTokens += (int)($u['total_tokens'] ?? 0);
            $totalCost += (float)($u['cost_usd'] ?? 0.0);
        }

        return [
            'total_minutes' => $totalMinutes,
            'total_hours' => round($totalMinutes / 60, 2),
            'billable_minutes' => $billableMinutes,
            'time_entry_count' => count($timeEntries),
            'agent_calls' => count($usageLogs),
            'prompt_tokens' => $promptTokens,
            'completion_tokens' => $completionTokens,
            'total_tokens' => $totalTokens,
            'total_cost_usd' => round($totalCost, 6),
        ];
    }
}
