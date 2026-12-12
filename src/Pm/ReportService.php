<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Database\Database;

/**
 * Dreambox Nexus PM — Executive & Operational Reporting Engine
 *
 * Computes filterable cross-project and per-project reports:
 * KPIs, completion & on-time delivery rates, cycle time & vetting SLA,
 * status/priority/type breakdowns, project scorecards, assignee leaderboards,
 * billable/non-billable time & AI cost burn, plus formula-safe CSV exports.
 */
class ReportService
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private GovernanceRepository $govRepo;
    private ?Database $db;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        GovernanceRepository $govRepo,
        ?Database $db = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->govRepo = $govRepo;
        $this->db = $db;
    }

    /**
     * Build a complete report dataset across the given accessible projects.
     *
     * @param array<int, array<string, mixed>> $projects
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     */
    public function generateReport(array $projects, array $filters = []): array
    {
        $projectFilter = trim((string)($filters['project_id'] ?? ''));
        $dateFrom = trim((string)($filters['date_from'] ?? ''));
        $dateTo = trim((string)($filters['date_to'] ?? ''));
        $priorityFilter = strtolower(trim((string)($filters['priority'] ?? '')));
        $typeFilter = strtolower(trim((string)($filters['item_type'] ?? '')));

        $scopedProjects = $projectFilter !== ''
            ? array_values(array_filter($projects, static fn(array $p): bool => (string)$p['id'] === $projectFilter))
            : $projects;

        $today = gmdate('Y-m-d');
        $byStatus = [];
        $byPriority = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
        $byType = ['epic' => 0, 'story' => 0, 'task' => 0, 'bug' => 0, 'subtask' => 0];
        $scorecards = [];
        $assigneeStats = [];
        $rows = [];

        $totalTasks = 0;
        $doneTasks = 0;
        $overdueTasks = 0;
        $blockedTasks = 0;
        $vettingTasks = 0;
        $dueWithResult = 0;
        $onTimeDone = 0;
        $pointsTotal = 0;
        $pointsDone = 0;
        $cycleDaysSum = 0.0;
        $cycleDaysCount = 0;
        $vetHoursSum = 0.0;
        $vetHoursCount = 0;

        $billableMinutes = 0;
        $nonBillableMinutes = 0;
        $totalAiTokens = 0;
        $totalAiCostUsd = 0.0;

        foreach ($scopedProjects as $proj) {
            $pid = (string)$proj['id'];
            $pkey = (string)($proj['project_key'] ?? '');
            $pname = (string)($proj['name'] ?? '');

            $assignees = ActivityService::resolveProjectAssignees($this->projectRepo, $this->db, $pid);
            $labelMap = (array)($assignees['labels'] ?? []);

            $projTasks = $this->taskRepo->listByProject($pid, [], 500, 0)['tasks'];
            $timeEntries = $this->govRepo->listTimeEntriesByProject($pid);
            $agentUsage = $this->govRepo->listAgentUsageByProject($pid);

            $projHoursByTask = [];
            $projHoursByActor = [];
            $projMinutes = 0;
            foreach ($timeEntries as $te) {
                $d = substr((string)($te['logged_date'] ?? $te['created_at'] ?? ''), 0, 10);
                if ($dateFrom !== '' && $d !== '' && $d < $dateFrom) {
                    continue;
                }
                if ($dateTo !== '' && $d !== '' && $d > $dateTo) {
                    continue;
                }
                $mins = max(0, (int)($te['minutes'] ?? 0));
                $projMinutes += $mins;
                if (!empty($te['billable'])) {
                    $billableMinutes += $mins;
                } else {
                    $nonBillableMinutes += $mins;
                }
                $tid = (string)($te['task_id'] ?? '');
                $aid = (string)($te['actor_id'] ?? 'unassigned');
                $projHoursByTask[$tid] = ($projHoursByTask[$tid] ?? 0) + $mins;
                $projHoursByActor[$aid] = ($projHoursByActor[$aid] ?? 0) + $mins;
            }

            $projAiCost = 0.0;
            $projAiTokens = 0;
            foreach ($agentUsage as $au) {
                $d = substr((string)($au['created_at'] ?? ''), 0, 10);
                if ($dateFrom !== '' && $d !== '' && $d < $dateFrom) {
                    continue;
                }
                if ($dateTo !== '' && $d !== '' && $d > $dateTo) {
                    continue;
                }
                $projAiTokens += (int)($au['total_tokens'] ?? 0);
                $projAiCost += (float)($au['cost_usd'] ?? 0.0);
            }
            $totalAiTokens += $projAiTokens;
            $totalAiCostUsd += $projAiCost;

            $pTotal = 0;
            $pDone = 0;
            $pOverdue = 0;
            $pBlocked = 0;

            foreach ($projTasks as $t) {
                $createdDate = substr((string)($t['created_at'] ?? ''), 0, 10);
                if ($dateFrom !== '' && $createdDate !== '' && $createdDate < $dateFrom) {
                    continue;
                }
                if ($dateTo !== '' && $createdDate !== '' && $createdDate > $dateTo) {
                    continue;
                }
                $prio = strtolower((string)($t['priority'] ?? 'medium'));
                if ($priorityFilter !== '' && $prio !== $priorityFilter) {
                    continue;
                }
                $type = strtolower((string)($t['item_type'] ?? 'task'));
                if ($typeFilter !== '' && $type !== $typeFilter) {
                    continue;
                }

                $slug = strtolower((string)($t['status_slug'] ?? 'todo'));
                $isDone = in_array($slug, ['done', 'completed', 'closed'], true);
                $isBlocked = ($slug === 'blocked') || !empty($t['is_blocked']);
                $isVetting = ($slug === 'vetting') || (($t['metadata']['vetting_status'] ?? '') === 'pending');
                $dueDate = substr((string)($t['due_date'] ?? ''), 0, 10);
                $isOverdue = (!$isDone && $slug !== 'declined' && $dueDate !== '' && $dueDate < $today);

                $totalTasks++;
                $pTotal++;
                $byStatus[$slug] = ($byStatus[$slug] ?? 0) + 1;
                $byPriority[$prio] = ($byPriority[$prio] ?? 0) + 1;
                $byType[$type] = ($byType[$type] ?? 0) + 1;

                $pts = isset($t['story_points']) && $t['story_points'] !== null ? (int)$t['story_points'] : 0;
                $pointsTotal += $pts;

                if ($isDone) {
                    $doneTasks++;
                    $pDone++;
                    $pointsDone += $pts;
                    $cTs = strtotime((string)($t['created_at'] ?? ''));
                    $uTs = strtotime((string)($t['completed_at'] ?? $t['updated_at'] ?? ''));
                    if ($cTs !== false && $uTs !== false && $uTs >= $cTs) {
                        $cycleDaysSum += ($uTs - $cTs) / 86400;
                        $cycleDaysCount++;
                    }
                    if ($dueDate !== '') {
                        $dueWithResult++;
                        $doneDate = substr((string)($t['completed_at'] ?? $t['updated_at'] ?? $today), 0, 10);
                        if ($doneDate <= $dueDate) {
                            $onTimeDone++;
                        }
                    }
                } elseif ($dueDate !== '' && $dueDate < $today && $slug !== 'declined') {
                    $dueWithResult++;
                }

                if ($isOverdue) {
                    $overdueTasks++;
                    $pOverdue++;
                }
                if ($isBlocked) {
                    $blockedTasks++;
                    $pBlocked++;
                }
                if ($isVetting) {
                    $vettingTasks++;
                }

                // Vetting SLA turnaround
                if (!empty($t['metadata']['vetted_at']) && !empty($t['created_at'])) {
                    $cTs = strtotime((string)$t['created_at']);
                    $vTs = strtotime((string)$t['metadata']['vetted_at']);
                    if ($cTs !== false && $vTs !== false && $vTs >= $cTs) {
                        $vetHoursSum += ($vTs - $cTs) / 3600;
                        $vetHoursCount++;
                    }
                }

                $aid = trim((string)($t['assignee_id'] ?? '')) ?: 'unassigned';
                $aName = $aid === 'unassigned' ? 'Unassigned' : (string)($labelMap[$aid] ?? $aid);
                if (!isset($assigneeStats[$aid])) {
                    $assigneeStats[$aid] = [
                        'id' => $aid,
                        'name' => $aName,
                        'assigned' => 0,
                        'completed' => 0,
                        'overdue' => 0,
                        'story_points' => 0,
                        'logged_hours' => 0.0,
                    ];
                }
                $assigneeStats[$aid]['assigned']++;
                if ($isDone) {
                    $assigneeStats[$aid]['completed']++;
                }
                if ($isOverdue) {
                    $assigneeStats[$aid]['overdue']++;
                }
                $assigneeStats[$aid]['story_points'] += $pts;

                $taskHours = round(((int)($projHoursByTask[(string)$t['id']] ?? 0)) / 60, 2);
                $rows[] = [
                    'project_key' => $pkey,
                    'project_name' => $pname,
                    'task_key' => (string)($t['task_key'] ?? ''),
                    'title' => (string)($t['title'] ?? ''),
                    'status' => $slug,
                    'priority' => $prio,
                    'item_type' => $type,
                    'assignee' => $aName,
                    'story_points' => $pts,
                    'due_date' => $dueDate,
                    'overdue' => $isOverdue ? 'YES' : 'NO',
                    'logged_hours' => $taskHours,
                    'created_at' => (string)($t['created_at'] ?? ''),
                ];
            }

            foreach ($projHoursByActor as $aid => $mins) {
                if (!isset($assigneeStats[$aid])) {
                    $assigneeStats[$aid] = [
                        'id' => $aid,
                        'name' => (string)($labelMap[$aid] ?? $aid),
                        'assigned' => 0,
                        'completed' => 0,
                        'overdue' => 0,
                        'story_points' => 0,
                        'logged_hours' => 0.0,
                    ];
                }
                $assigneeStats[$aid]['logged_hours'] = round($assigneeStats[$aid]['logged_hours'] + ($mins / 60), 2);
            }

            $compPct = $pTotal > 0 ? round(($pDone / $pTotal) * 100, 1) : 0.0;
            $health = 'healthy';
            if ($pOverdue >= 3 || $pBlocked >= 3) {
                $health = 'at_risk';
            } elseif ($pOverdue > 0 || $pBlocked > 0) {
                $health = 'watch';
            }

            $scorecards[] = [
                'project_id' => $pid,
                'project_key' => $pkey,
                'project_name' => $pname,
                'total_tasks' => $pTotal,
                'done_tasks' => $pDone,
                'completion_pct' => $compPct,
                'overdue_tasks' => $pOverdue,
                'blocked_tasks' => $pBlocked,
                'logged_hours' => round($projMinutes / 60, 2),
                'ai_cost_usd' => round($projAiCost, 4),
                'health' => $health,
            ];
        }

        $leaderboard = array_values($assigneeStats);
        usort($leaderboard, static fn(array $a, array $b): int => $b['completed'] <=> $a['completed'] ?: $b['assigned'] <=> $a['assigned']);

        $completionRate = $totalTasks > 0 ? round(($doneTasks / $totalTasks) * 100, 1) : 0.0;
        $onTimeRate = $dueWithResult > 0 ? round(($onTimeDone / $dueWithResult) * 100, 1) : 100.0;
        $totalHours = round(($billableMinutes + $nonBillableMinutes) / 60, 2);

        return [
            'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'filters' => [
                'project_id' => $projectFilter,
                'date_from' => $dateFrom,
                'date_to' => $dateTo,
                'priority' => $priorityFilter,
                'item_type' => $typeFilter,
            ],
            'summary' => [
                'projects_count' => count($scopedProjects),
                'total_tasks' => $totalTasks,
                'done_tasks' => $doneTasks,
                'completion_pct' => $completionRate,
                'on_time_pct' => $onTimeRate,
                'overdue_tasks' => $overdueTasks,
                'blocked_tasks' => $blockedTasks,
                'vetting_tasks' => $vettingTasks,
                'points_total' => $pointsTotal,
                'points_done' => $pointsDone,
                'avg_cycle_days' => $cycleDaysCount > 0 ? round($cycleDaysSum / $cycleDaysCount, 1) : 0.0,
                'avg_vetting_hours' => $vetHoursCount > 0 ? round($vetHoursSum / $vetHoursCount, 1) : 0.0,
                'total_hours' => $totalHours,
                'billable_hours' => round($billableMinutes / 60, 2),
                'non_billable_hours' => round($nonBillableMinutes / 60, 2),
                'ai_tokens' => $totalAiTokens,
                'ai_cost_usd' => round($totalAiCostUsd, 4),
            ],
            'by_status' => $byStatus,
            'by_priority' => $byPriority,
            'by_type' => $byType,
            'scorecards' => $scorecards,
            'leaderboard' => array_slice($leaderboard, 0, 15),
            'rows' => $rows,
        ];
    }

    /**
     * Render report task rows as formula-injection-safe CSV.
     *
     * @param array<string, mixed> $report
     */
    public static function toCsv(array $report): string
    {
        $headers = ['Project Key', 'Project', 'Task Key', 'Title', 'Status', 'Priority', 'Type', 'Assignee', 'Points', 'Due Date', 'Overdue', 'Logged Hours', 'Created At'];
        $lines = [self::csvRow($headers)];
        foreach ((array)($report['rows'] ?? []) as $r) {
            $lines[] = self::csvRow([
                (string)($r['project_key'] ?? ''),
                (string)($r['project_name'] ?? ''),
                (string)($r['task_key'] ?? ''),
                (string)($r['title'] ?? ''),
                (string)($r['status'] ?? ''),
                (string)($r['priority'] ?? ''),
                (string)($r['item_type'] ?? ''),
                (string)($r['assignee'] ?? ''),
                (string)($r['story_points'] ?? '0'),
                (string)($r['due_date'] ?? ''),
                (string)($r['overdue'] ?? 'NO'),
                (string)($r['logged_hours'] ?? '0'),
                (string)($r['created_at'] ?? ''),
            ]);
        }
        return implode("\r\n", $lines) . "\r\n";
    }

    /**
     * @param array<int, string> $cells
     */
    private static function csvRow(array $cells): string
    {
        $escaped = [];
        foreach ($cells as $cell) {
            // Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)
            if ($cell !== '' && in_array($cell[0], ['=', '+', '-', '@', "\t", "\r"], true)) {
                $cell = "'" . $cell;
            }
            $escaped[] = '"' . str_replace('"', '""', $cell) . '"';
        }
        return implode(',', $escaped);
    }
}
