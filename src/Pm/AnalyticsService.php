<?php
declare(strict_types=1);

namespace Nexus\Pm;

/**
 * Executive PM Analytics Service
 *
 * Computes cross-project or single-project throughput (human vs AI agent),
 * status/priority distributions, assignee workload balance, and overdue/blocked SLA alerts.
 */
class AnalyticsService
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private DependencyGraphService $depGraph;
    private ?GovernanceRepository $govRepo;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        ?GovernanceRepository $govRepo = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->depGraph = new DependencyGraphService($taskRepo);
        $this->govRepo = $govRepo;
    }

    /**
     * @param array<int, array<string, mixed>> $accessibleProjects
     * @return array<string, mixed>
     */
    public function buildOverview(array $accessibleProjects, ?string $filterProjectId = null): array
    {
        $projects = $accessibleProjects;
        if ($filterProjectId !== null && $filterProjectId !== '') {
            $projects = array_values(array_filter(
                $accessibleProjects,
                static fn(array $p): bool => (string)($p['id'] ?? '') === $filterProjectId
            ));
        }

        $today = gmdate('Y-m-d');
        $totalTasks = 0;
        $completedTasks = 0;
        $overdueTasks = 0;
        $blockedTasks = 0;
        $humanCompleted = 0;
        $agentCompleted = 0;
        $humanActive = 0;
        $agentActive = 0;

        $byStatus = [];
        $byPriority = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
        $workload = [];
        $alerts = [];

        $totalMinutes = 0;
        $totalAiCost = 0.0;
        $pendingApprovals = 0;

        foreach ($projects as $proj) {
            $pid = (string)$proj['id'];
            $tasks = $this->taskRepo->listByProject($pid, [], 500, 0)['tasks'];
            $blockMap = $this->depGraph->computeProjectBlockMap($pid, $tasks);

            if ($this->govRepo !== null) {
                $pendingApprovals += $this->govRepo->countPendingApprovals($pid);
                foreach ($this->govRepo->listTimeEntriesByProject($pid) as $te) {
                    $totalMinutes += (int)($te['minutes'] ?? 0);
                }
                foreach ($this->govRepo->listAgentUsageByProject($pid) as $u) {
                    $totalAiCost += (float)($u['cost_usd'] ?? 0.0);
                }
            }

            $doneSlugs = ['done', 'completed', 'closed', 'cancelled'];
            foreach ((array)($proj['workflow_statuses'] ?? []) as $st) {
                if (is_array($st) && strtolower((string)($st['category'] ?? '')) === 'done' && !empty($st['slug'])) {
                    $doneSlugs[] = strtolower((string)$st['slug']);
                }
            }

            foreach ($tasks as $t) {
                $totalTasks++;
                $tid = (string)$t['id'];
                $slug = strtolower((string)($t['status_slug'] ?? 'todo'));
                $prio = strtolower((string)($t['priority'] ?? 'medium'));
                $isDone = in_array($slug, $doneSlugs, true);
                $assigneeId = trim((string)($t['assignee_id'] ?? ''));
                $assigneeType = strtolower((string)($t['assignee_type'] ?? 'human'));

                $byStatus[$slug] = ($byStatus[$slug] ?? 0) + 1;
                if (isset($byPriority[$prio])) {
                    $byPriority[$prio]++;
                }

                if ($isDone) {
                    $completedTasks++;
                    if ($assigneeType === 'agent' || str_starts_with($assigneeId, 'agt_')) {
                        $agentCompleted++;
                    } else {
                        $humanCompleted++;
                    }
                } else {
                    if ($assigneeType === 'agent' || str_starts_with($assigneeId, 'agt_')) {
                        $agentActive++;
                    } else {
                        $humanActive++;
                    }

                    $due = trim((string)($t['due_date'] ?? ''));
                    $isOverdue = $due !== '' && substr($due, 0, 10) < $today;
                    $isBlocked = !empty($blockMap[$tid]['is_blocked']);

                    if ($isOverdue) {
                        $overdueTasks++;
                        $alerts[] = [
                            'kind' => 'overdue',
                            'project_id' => $pid,
                            'project_key' => (string)$proj['project_key'],
                            'task_id' => $tid,
                            'task_key' => (string)$t['task_key'],
                            'title' => (string)$t['title'],
                            'due_date' => $due,
                            'priority' => $prio,
                        ];
                    }
                    if ($isBlocked) {
                        $blockedTasks++;
                        $alerts[] = [
                            'kind' => 'blocked',
                            'project_id' => $pid,
                            'project_key' => (string)$proj['project_key'],
                            'task_id' => $tid,
                            'task_key' => (string)$t['task_key'],
                            'title' => (string)$t['title'],
                            'open_blockers' => count((array)($blockMap[$tid]['open_blockers'] ?? [])),
                            'priority' => $prio,
                        ];
                    }
                }

                $wKey = $assigneeId !== '' ? $assigneeId : 'unassigned';
                if (!isset($workload[$wKey])) {
                    $workload[$wKey] = [
                        'assignee_id' => $wKey,
                        'assignee_type' => $wKey === 'unassigned' ? 'unassigned' : ($assigneeType === 'agent' || str_starts_with($wKey, 'agt_') ? 'agent' : 'human'),
                        'open' => 0,
                        'done' => 0,
                    ];
                }
                if ($isDone) {
                    $workload[$wKey]['done']++;
                } else {
                    $workload[$wKey]['open']++;
                }
            }
        }

        usort($workload, static fn(array $a, array $b): int => $b['open'] <=> $a['open']);

        return [
            'total_projects' => count($projects),
            'total_tasks' => $totalTasks,
            'completed_tasks' => $completedTasks,
            'completion_rate_pct' => $totalTasks > 0 ? round(($completedTasks / $totalTasks) * 100, 1) : 0.0,
            'overdue_tasks' => $overdueTasks,
            'blocked_tasks' => $blockedTasks,
            'pending_approvals' => $pendingApprovals,
            'total_logged_hours' => round($totalMinutes / 60, 2),
            'total_ai_cost_usd' => round($totalAiCost, 6),
            'throughput' => [
                'human_completed' => $humanCompleted,
                'agent_completed' => $agentCompleted,
                'human_active' => $humanActive,
                'agent_active' => $agentActive,
            ],
            'by_status' => $byStatus,
            'by_priority' => $byPriority,
            'workload_by_assignee' => array_values($workload),
            'alerts' => array_slice($alerts, 0, 25),
        ];
    }
}
