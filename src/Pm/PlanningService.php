<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Database\Database;

/**
 * ProjectManager.com Parity Engine
 *
 * Powers:
 *  - Interactive Gantt data (dependency arrows, Critical Path DAG solver, Baselines, Milestones)
 *  - Resource Workload & Capacity Heatmap (humans & AI agents across weekly buckets)
 *  - Weekly Timesheet Grid (Mon–Sun matrix, Planned vs Actual hours)
 *  - Multi-Project Portfolio RAG Health & Custom Variance Reports
 */
class PlanningService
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
     * Build interactive Gantt dataset with dependency arrows, Critical Path highlighting, and Baseline variance.
     *
     * @return array<string, mixed>
     */
    public function buildInteractiveGanttData(string $projectId): array
    {
        $list = $this->taskRepo->listByProject($projectId, [], 500, 0);
        $tasks = $list['tasks'];
        $edges = $this->taskRepo->getDependenciesForProject($projectId);

        $todayTs = strtotime(gmdate('Y-m-d')) ?: time();
        $minTs = $todayTs;
        $maxTs = $todayTs + (30 * 86400);

        $durationDays = [];
        $indexed = [];
        foreach ($tasks as $t) {
            $tid = (string)$t['id'];
            $startIso = !empty($t['start_date']) ? substr((string)$t['start_date'], 0, 10) : substr((string)($t['created_at'] ?? gmdate('Y-m-d')), 0, 10);
            $startTs = strtotime($startIso) ?: $todayTs;
            $dueIso = !empty($t['due_date']) ? substr((string)$t['due_date'], 0, 10) : gmdate('Y-m-d', $startTs + (5 * 86400));
            $dueTs = strtotime($dueIso) ?: ($startTs + (5 * 86400));
            if ($dueTs < $startTs) {
                $dueTs = $startTs;
                $dueIso = $startIso;
            }

            $days = max(1, (int)round(($dueTs - $startTs) / 86400) + 1);
            $durationDays[$tid] = $days;
            if ($startTs < $minTs) {
                $minTs = $startTs;
            }
            if ($dueTs > $maxTs) {
                $maxTs = $dueTs;
            }

            $baseDue = !empty($t['baseline_due']) ? substr((string)$t['baseline_due'], 0, 10) : null;
            $slipDays = 0;
            if ($baseDue !== null) {
                $baseTs = strtotime($baseDue);
                if ($baseTs !== false) {
                    $slipDays = (int)round(($dueTs - $baseTs) / 86400);
                }
            }

            $indexed[$tid] = [
                'id' => $tid,
                'task_key' => (string)$t['task_key'],
                'title' => (string)$t['title'],
                'status_slug' => (string)$t['status_slug'],
                'priority' => (string)($t['priority'] ?? 'medium'),
                'assignee_id' => $t['assignee_id'] ?? null,
                'start_date' => $startIso,
                'due_date' => $dueIso,
                'duration_days' => $days,
                'progress_pct' => (int)($t['progress_pct'] ?? 0),
                'estimated_hours' => $t['estimated_hours'] ?? null,
                'is_milestone' => !empty($t['is_milestone']),
                'baseline_start' => $t['baseline_start'] ?? null,
                'baseline_due' => $baseDue,
                'slip_days' => $slipDays,
                'is_critical' => false,
                'version' => (int)($t['version'] ?? 1),
            ];
        }

        // Compute Critical Path (longest dependency chain by total duration days)
        $adj = [];
        $inDegree = [];
        foreach (array_keys($indexed) as $tid) {
            $adj[$tid] = [];
            $inDegree[$tid] = 0;
        }
        $cleanEdges = [];
        foreach ($edges as $e) {
            $from = (string)($e['blocker_task_id'] ?? '');
            $to = (string)($e['blocked_task_id'] ?? '');
            if (isset($indexed[$from], $indexed[$to]) && $from !== $to) {
                $adj[$from][] = $to;
                $inDegree[$to]++;
                $cleanEdges[] = [
                    'id' => (string)($e['id'] ?? ''),
                    'from' => $from,
                    'to' => $to,
                    'type' => (string)($e['relation_type'] ?? 'FS'),
                    'is_critical' => false,
                ];
            }
        }

        $queue = [];
        $dist = [];
        $prev = [];
        foreach ($inDegree as $tid => $deg) {
            $dist[$tid] = $durationDays[$tid] ?? 1;
            $prev[$tid] = null;
            if ($deg === 0) {
                $queue[] = $tid;
            }
        }

        while ($queue !== []) {
            $u = array_shift($queue);
            foreach ($adj[$u] as $v) {
                $cand = $dist[$u] + ($durationDays[$v] ?? 1);
                if ($cand > $dist[$v]) {
                    $dist[$v] = $cand;
                    $prev[$v] = $u;
                }
                $inDegree[$v]--;
                if ($inDegree[$v] === 0) {
                    $queue[] = $v;
                }
            }
        }

        $criticalEnd = null;
        $maxDist = 0;
        foreach ($dist as $tid => $d) {
            if ($d > $maxDist) {
                $maxDist = $d;
                $criticalEnd = $tid;
            }
        }

        $criticalNodeSet = [];
        $criticalEdgePairs = [];
        $cur = $criticalEnd;
        while ($cur !== null && !isset($criticalNodeSet[$cur])) {
            $criticalNodeSet[$cur] = true;
            $indexed[$cur]['is_critical'] = true;
            $p = $prev[$cur] ?? null;
            if ($p !== null) {
                $criticalEdgePairs[$p . '->' . $cur] = true;
            }
            $cur = $p;
        }

        foreach ($cleanEdges as &$ce) {
            if (isset($criticalEdgePairs[$ce['from'] . '->' . $ce['to']])) {
                $ce['is_critical'] = true;
            }
        }
        unset($ce);

        $assignees = ActivityService::resolveProjectAssignees($this->projectRepo, $this->db, $projectId);
        $baselineCount = 0;
        foreach ($indexed as $item) {
            if ($item['baseline_due'] !== null) {
                $baselineCount++;
            }
        }

        return [
            'window_start' => gmdate('Y-m-d', $minTs),
            'window_end' => gmdate('Y-m-d', $maxTs),
            'total_days' => max(7, (int)round(($maxTs - $minTs) / 86400) + 1),
            'tasks' => array_values($indexed),
            'edges' => $cleanEdges,
            'critical_path_ids' => array_keys($criticalNodeSet),
            'critical_path_days' => $maxDist,
            'has_baseline' => $baselineCount > 0,
            'assignee_labels' => $assignees['labels'] ?? [],
        ];
    }

    /**
     * Snapshot every task's current start_date and due_date as its baseline schedule.
     *
     * @return array{snapshotted: int, captured_at: string}
     */
    public function captureBaseline(string $projectId): array
    {
        $list = $this->taskRepo->listByProject($projectId, [], 500, 0);
        $count = 0;
        foreach ($list['tasks'] as $t) {
            $startIso = !empty($t['start_date']) ? substr((string)$t['start_date'], 0, 10) : substr((string)($t['created_at'] ?? gmdate('Y-m-d')), 0, 10);
            $startTs = strtotime($startIso) ?: time();
            $dueIso = !empty($t['due_date']) ? substr((string)$t['due_date'], 0, 10) : gmdate('Y-m-d', $startTs + (5 * 86400));

            $this->taskRepo->update((string)$t['id'], [
                'start_date' => $startIso,
                'due_date' => $dueIso,
                'baseline_start' => $startIso,
                'baseline_due' => $dueIso,
            ]);
            $count++;
        }

        return [
            'snapshotted' => $count,
            'captured_at' => gmdate('Y-m-d H:i:s'),
        ];
    }

    /**
     * Build Resource Workload & Capacity Heatmap across 6 weekly buckets.
     *
     * @param array<int, array<string, mixed>> $projects
     * @return array<string, mixed>
     */
    public function buildWorkloadHeatmap(array $projects, ?string $startWeekIso = null, int $weeks = 6): array
    {
        $weeks = max(2, min(12, $weeks));
        $baseTs = $startWeekIso !== null ? (strtotime($startWeekIso) ?: time()) : time();
        $dow = (int)gmdate('N', $baseTs); // 1=Mon..7=Sun
        $mondayTs = strtotime(gmdate('Y-m-d', $baseTs - (($dow - 1) * 86400))) ?: $baseTs;

        $weekBuckets = [];
        for ($w = 0; $w < $weeks; $w++) {
            $ws = $mondayTs + ($w * 7 * 86400);
            $we = $ws + (6 * 86400);
            $weekBuckets[] = [
                'index' => $w,
                'start' => gmdate('Y-m-d', $ws),
                'end' => gmdate('Y-m-d', $we),
                'label' => gmdate('M j', $ws),
                'start_ts' => $ws,
                'end_ts' => $we,
            ];
        }

        $resources = [];
        $ensureResource = static function (string $id, string $name, string $type, float $capacity) use (&$resources, $weeks): void {
            if (!isset($resources[$id])) {
                $cells = [];
                for ($i = 0; $i < $weeks; $i++) {
                    $cells[$i] = ['hours' => 0.0, 'tasks' => [], 'pct' => 0, 'status' => 'under'];
                }
                $resources[$id] = [
                    'id' => $id,
                    'name' => $name,
                    'type' => $type,
                    'weekly_capacity' => $capacity,
                    'total_hours' => 0.0,
                    'open_tasks' => 0,
                    'overloaded_weeks' => 0,
                    'weeks' => $cells,
                ];
            }
        };

        $ensureResource('__unassigned__', 'Unassigned Pool', 'unassigned', 40.0);

        foreach ($projects as $proj) {
            $pid = (string)($proj['id'] ?? '');
            if ($pid === '') {
                continue;
            }
            $assignees = ActivityService::resolveProjectAssignees($this->projectRepo, $this->db, $pid);
            foreach (($assignees['humans'] ?? []) as $h) {
                $ensureResource((string)$h['id'], (string)$h['name'], 'human', 40.0);
            }
            foreach (($assignees['agents'] ?? []) as $ag) {
                $ensureResource((string)$ag['id'], (string)$ag['name'] . ' [AI]', 'agent', 80.0);
            }

            $list = $this->taskRepo->listByProject($pid, [], 500, 0);
            foreach ($list['tasks'] as $t) {
                if ((string)($t['status_slug'] ?? '') === 'done') {
                    continue;
                }
                $aid = trim((string)($t['assignee_id'] ?? ''));
                $rid = $aid !== '' ? $aid : '__unassigned__';
                if (!isset($resources[$rid])) {
                    $label = (string)($assignees['labels'][$rid] ?? $rid);
                    $type = ((string)($t['assignee_type'] ?? 'human') === 'agent') ? 'agent' : 'human';
                    $ensureResource($rid, $label, $type, $type === 'agent' ? 80.0 : 40.0);
                }

                $est = isset($t['estimated_hours']) && is_numeric($t['estimated_hours'])
                    ? (float)$t['estimated_hours']
                    : (isset($t['story_points']) && is_numeric($t['story_points']) ? max(2.0, (float)$t['story_points'] * 2.0) : 4.0);
                $remainingPct = max(0.0, (100.0 - (float)($t['progress_pct'] ?? 0)) / 100.0);
                $remHours = round($est * $remainingPct, 2);

                $startTs = !empty($t['start_date']) ? (strtotime((string)$t['start_date']) ?: $mondayTs) : $mondayTs;
                $dueTs = !empty($t['due_date']) ? (strtotime((string)$t['due_date']) ?: ($startTs + (5 * 86400))) : ($startTs + (5 * 86400));
                if ($dueTs < $startTs) {
                    $dueTs = $startTs;
                }

                $overlapping = [];
                foreach ($weekBuckets as $wb) {
                    if ($startTs <= $wb['end_ts'] && $dueTs >= $wb['start_ts']) {
                        $overlapping[] = $wb['index'];
                    }
                }
                if ($overlapping === []) {
                    $overlapping = [0]; // Unscheduled / active work lands in current week
                }

                $perWeek = round($remHours / count($overlapping), 2);
                $resources[$rid]['open_tasks']++;
                $resources[$rid]['total_hours'] = round($resources[$rid]['total_hours'] + $remHours, 2);

                foreach ($overlapping as $wi) {
                    $resources[$rid]['weeks'][$wi]['hours'] = round($resources[$rid]['weeks'][$wi]['hours'] + $perWeek, 2);
                    $resources[$rid]['weeks'][$wi]['tasks'][] = [
                        'id' => (string)$t['id'],
                        'task_key' => (string)$t['task_key'],
                        'title' => (string)$t['title'],
                        'project_id' => $pid,
                        'hours' => $perWeek,
                    ];
                }
            }
        }

        foreach ($resources as &$res) {
            $cap = max(1.0, (float)$res['weekly_capacity']);
            $over = 0;
            foreach ($res['weeks'] as &$cell) {
                $pct = (int)round(($cell['hours'] / $cap) * 100);
                $cell['pct'] = $pct;
                if ($pct > 100) {
                    $cell['status'] = 'over';
                    $over++;
                } elseif ($pct >= 65) {
                    $cell['status'] = 'optimal';
                } elseif ($pct > 0) {
                    $cell['status'] = 'light';
                } else {
                    $cell['status'] = 'idle';
                }
            }
            unset($cell);
            $res['overloaded_weeks'] = $over;
        }
        unset($res);

        $cleanWeeks = array_map(static fn(array $w): array => [
            'index' => $w['index'],
            'start' => $w['start'],
            'end' => $w['end'],
            'label' => $w['label'],
        ], $weekBuckets);

        return [
            'week_start' => gmdate('Y-m-d', $mondayTs),
            'weeks' => $cleanWeeks,
            'resources' => array_values($resources),
        ];
    }

    /**
     * Build Weekly Timesheet Grid (Mon–Sun) for a project.
     *
     * @return array<string, mixed>
     */
    public function buildWeeklyTimesheet(string $projectId, ?string $weekStartIso = null, ?string $filterUserId = null): array
    {
        $baseTs = $weekStartIso !== null ? (strtotime($weekStartIso) ?: time()) : time();
        $dow = (int)gmdate('N', $baseTs);
        $mondayTs = strtotime(gmdate('Y-m-d', $baseTs - (($dow - 1) * 86400))) ?: $baseTs;

        $days = [];
        for ($d = 0; $d < 7; $d++) {
            $ts = $mondayTs + ($d * 86400);
            $days[] = [
                'date' => gmdate('Y-m-d', $ts),
                'short' => gmdate('D', $ts),
                'label' => gmdate('M j', $ts),
            ];
        }
        $dayDates = array_column($days, 'date');

        $list = $this->taskRepo->listByProject($projectId, [], 500, 0);
        $entries = $this->govRepo->listTimeEntriesByProject($projectId);

        $byTaskDay = [];
        $totalActualByTask = [];
        $totalCostByTask = [];
        $hourlyRate = 75.0;
        foreach ($entries as $e) {
            if ($filterUserId !== null && $filterUserId !== '' && (string)($e['actor_id'] ?? '') !== $filterUserId) {
                continue;
            }
            $tid = (string)($e['task_id'] ?? '');
            $hrs = round(((int)($e['minutes'] ?? 0)) / 60, 2);
            $cost = !empty($e['billable']) ? round($hrs * $hourlyRate, 2) : 0.0;
            $totalActualByTask[$tid] = round(($totalActualByTask[$tid] ?? 0.0) + $hrs, 2);
            $totalCostByTask[$tid] = round(($totalCostByTask[$tid] ?? 0.0) + $cost, 2);

            $dIso = substr((string)($e['logged_date'] ?? $e['created_at'] ?? ''), 0, 10);
            if (in_array($dIso, $dayDates, true)) {
                $byTaskDay[$tid][$dIso] = round(($byTaskDay[$tid][$dIso] ?? 0.0) + $hrs, 2);
            }
        }

        $rows = [];
        $dailyTotals = array_fill_keys($dayDates, 0.0);
        $grandWeekHours = 0.0;
        $grandPlanned = 0.0;
        $grandActual = 0.0;

        foreach ($list['tasks'] as $t) {
            $tid = (string)$t['id'];
            $weekHours = 0.0;
            $dayMap = [];
            foreach ($dayDates as $dIso) {
                $h = (float)($byTaskDay[$tid][$dIso] ?? 0.0);
                $dayMap[$dIso] = $h;
                $weekHours = round($weekHours + $h, 2);
                $dailyTotals[$dIso] = round($dailyTotals[$dIso] + $h, 2);
            }
            $planned = isset($t['estimated_hours']) && is_numeric($t['estimated_hours']) ? (float)$t['estimated_hours'] : 0.0;
            $actualAll = (float)($totalActualByTask[$tid] ?? 0.0);

            $grandWeekHours = round($grandWeekHours + $weekHours, 2);
            $grandPlanned = round($grandPlanned + $planned, 2);
            $grandActual = round($grandActual + $actualAll, 2);

            $rows[] = [
                'task_id' => $tid,
                'task_key' => (string)$t['task_key'],
                'title' => (string)$t['title'],
                'status_slug' => (string)$t['status_slug'],
                'planned_hours' => $planned,
                'actual_total_hours' => $actualAll,
                'variance_hours' => round($planned - $actualAll, 2),
                'cost_usd' => (float)($totalCostByTask[$tid] ?? 0.0),
                'week_hours' => $weekHours,
                'days' => $dayMap,
            ];
        }

        return [
            'week_start' => $dayDates[0],
            'week_end' => $dayDates[6],
            'days' => $days,
            'rows' => $rows,
            'daily_totals' => $dailyTotals,
            'grand_week_hours' => $grandWeekHours,
            'grand_planned_hours' => $grandPlanned,
            'grand_actual_hours' => $grandActual,
        ];
    }

    /**
     * Build Multi-Project Portfolio Overview with RAG Health, Budget vs Actuals, and Variance KPIs.
     *
     * @param array<int, array<string, mixed>> $projects
     * @return array<string, mixed>
     */
    public function buildPortfolioOverview(array $projects): array
    {
        $todayIso = gmdate('Y-m-d');
        $rows = [];
        $totals = [
            'projects' => 0,
            'green' => 0,
            'amber' => 0,
            'red' => 0,
            'tasks_total' => 0,
            'tasks_done' => 0,
            'overdue_total' => 0,
            'budget_usd' => 0.0,
            'actual_cost_usd' => 0.0,
            'planned_hours' => 0.0,
            'actual_hours' => 0.0,
        ];

        foreach ($projects as $p) {
            $pid = (string)($p['id'] ?? '');
            if ($pid === '') {
                continue;
            }
            $list = $this->taskRepo->listByProject($pid, [], 500, 0);
            $tasks = $list['tasks'];
            $total = count($tasks);
            $done = 0;
            $overdue = 0;
            $blocked = 0;
            $plannedHrs = 0.0;
            $progressSum = 0;

            foreach ($tasks as $t) {
                $st = (string)($t['status_slug'] ?? '');
                if ($st === 'done') {
                    $done++;
                } elseif ($st === 'blocked') {
                    $blocked++;
                }
                if ($st !== 'done' && !empty($t['due_date']) && substr((string)$t['due_date'], 0, 10) < $todayIso) {
                    $overdue++;
                }
                $plannedHrs += isset($t['estimated_hours']) && is_numeric($t['estimated_hours']) ? (float)$t['estimated_hours'] : 0.0;
                $progressSum += (int)($t['progress_pct'] ?? ($st === 'done' ? 100 : 0));
            }

            $timeEntries = $this->govRepo->listTimeEntriesByProject($pid);
            $agentUsage = $this->govRepo->listAgentUsageByProject($pid);

            $actualHrs = 0.0;
            $humanCost = 0.0;
            $hourlyRate = isset($p['settings']['hourly_rate_usd']) && is_numeric($p['settings']['hourly_rate_usd'])
                ? (float)$p['settings']['hourly_rate_usd']
                : 75.0;
            foreach ($timeEntries as $te) {
                $hrs = ((int)($te['minutes'] ?? 0)) / 60;
                $actualHrs += $hrs;
                if (!empty($te['billable'])) {
                    $humanCost += $hrs * $hourlyRate;
                }
            }
            $aiCost = 0.0;
            foreach ($agentUsage as $au) {
                $aiCost += (float)($au['cost_usd'] ?? 0.0);
            }

            $actualCost = round($humanCost + $aiCost, 2);
            $settings = is_array($p['settings'] ?? null) ? $p['settings'] : [];
            $budgetUsd = isset($settings['budget_usd']) && is_numeric($settings['budget_usd']) ? (float)$settings['budget_usd'] : 0.0;
            $budgetVariance = round($budgetUsd - $actualCost, 2);
            $pctComplete = $total > 0 ? (int)round($progressSum / $total) : 0;

            // Health RAG logic (ProjectManager.com style)
            $health = 'green';
            if (($budgetUsd > 0 && $actualCost > $budgetUsd) || $overdue >= 5 || $blocked >= 3) {
                $health = 'red';
            } elseif (($budgetUsd > 0 && $actualCost >= $budgetUsd * 0.85) || $overdue > 0 || $blocked > 0) {
                $health = 'amber';
            }

            $totals['projects']++;
            $totals[$health]++;
            $totals['tasks_total'] += $total;
            $totals['tasks_done'] += $done;
            $totals['overdue_total'] += $overdue;
            $totals['budget_usd'] = round($totals['budget_usd'] + $budgetUsd, 2);
            $totals['actual_cost_usd'] = round($totals['actual_cost_usd'] + $actualCost, 2);
            $totals['planned_hours'] = round($totals['planned_hours'] + $plannedHrs, 2);
            $totals['actual_hours'] = round($totals['actual_hours'] + $actualHrs, 2);

            $rows[] = [
                'project_id' => $pid,
                'project_key' => (string)($p['project_key'] ?? ''),
                'name' => (string)($p['name'] ?? ''),
                'status' => (string)($p['status'] ?? 'active'),
                'health' => $health,
                'tasks_total' => $total,
                'tasks_done' => $done,
                'progress_pct' => $pctComplete,
                'overdue_count' => $overdue,
                'blocked_count' => $blocked,
                'budget_usd' => $budgetUsd,
                'actual_cost_usd' => $actualCost,
                'human_cost_usd' => round($humanCost, 2),
                'ai_cost_usd' => round($aiCost, 2),
                'budget_variance_usd' => $budgetVariance,
                'planned_hours' => round($plannedHrs, 2),
                'actual_hours' => round($actualHrs, 2),
                'hours_variance' => round($plannedHrs - $actualHrs, 2),
            ];
        }

        return [
            'generated_at' => gmdate('Y-m-d H:i:s'),
            'totals' => $totals,
            'projects' => $rows,
        ];
    }
}
