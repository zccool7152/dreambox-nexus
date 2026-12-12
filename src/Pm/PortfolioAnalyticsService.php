<?php
declare(strict_types=1);

namespace Nexus\Pm;

/**
 * Multi-SaaS Portfolio Intelligence & Unit Economics Analytics Service
 *
 * Powers:
 *  - Master Cross-Project Portfolio Gantt (DB1-DB10 workspaces with Phase 1-5 milestones, min/max dates & % complete)
 *  - SaaS Unit-Economics & Customer #1 Break-Even Calculator (budget, human + AI spend, fixed infra & pricing extraction, burn %)
 *  - Native SVG Velocity, Burndown, Cycle-Time & Status Distribution metrics
 */
class PortfolioAnalyticsService
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private GovernanceRepository $govRepo;
    private ?SprintRepository $sprintRepo;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        GovernanceRepository $govRepo,
        ?SprintRepository $sprintRepo = null
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->govRepo = $govRepo;
        $this->sprintRepo = $sprintRepo;
    }

    /**
     * Build cross-project Master Portfolio Gantt aggregating all workspaces (e.g. DB1-DB10)
     * with their Phase 1-5 milestones, min/max dates, and % complete.
     *
     * @param array<int, array<string, mixed>> $projects
     * @return array<string, mixed>
     */
    public function buildMasterPortfolioGantt(array $projects): array
    {
        $todayTs = strtotime(gmdate('Y-m-d')) ?: time();
        $globalMinTs = null;
        $globalMaxTs = null;
        $rows = [];

        foreach ($projects as $proj) {
            $pid = (string)($proj['id'] ?? '');
            if ($pid === '') {
                continue;
            }

            $list = $this->taskRepo->listByProject($pid, [], 500, 0);
            $tasks = $list['tasks'];
            $milestonesRaw = $this->sprintRepo !== null ? $this->sprintRepo->listMilestonesByProject($pid) : [];

            $projMinTs = null;
            $projMaxTs = null;
            $doneCount = 0;
            $progressSum = 0;
            $phaseMilestones = [];

            foreach ($milestonesRaw as $m) {
                $mStart = !empty($m['start_date']) ? substr((string)$m['start_date'], 0, 10) : substr((string)($m['created_at'] ?? gmdate('Y-m-d')), 0, 10);
                $mStartTs = strtotime($mStart) ?: $todayTs;
                $mDue = !empty($m['due_date']) ? substr((string)$m['due_date'], 0, 10) : gmdate('Y-m-d', $mStartTs + (14 * 86400));
                $mDueTs = strtotime($mDue) ?: ($mStartTs + (14 * 86400));
                if ($mDueTs < $mStartTs) {
                    $mDueTs = $mStartTs;
                    $mDue = $mStart;
                }

                $projMinTs = ($projMinTs === null || $mStartTs < $projMinTs) ? $mStartTs : $projMinTs;
                $projMaxTs = ($projMaxTs === null || $mDueTs > $projMaxTs) ? $mDueTs : $projMaxTs;

                $phaseNum = $this->extractPhaseNumber((string)($m['title'] ?? ''));
                $phaseMilestones[] = [
                    'id' => (string)$m['id'],
                    'title' => (string)$m['title'],
                    'phase' => $phaseNum,
                    'status' => (string)($m['status'] ?? 'open'),
                    'start_date' => $mStart,
                    'due_date' => $mDue,
                    'source' => 'milestone',
                ];
            }

            foreach ($tasks as $t) {
                $st = (string)($t['status_slug'] ?? '');
                if ($st === 'done') {
                    $doneCount++;
                }
                $progressSum += (int)($t['progress_pct'] ?? ($st === 'done' ? 100 : 0));

                $tStart = !empty($t['start_date']) ? substr((string)$t['start_date'], 0, 10) : substr((string)($t['created_at'] ?? gmdate('Y-m-d')), 0, 10);
                $tStartTs = strtotime($tStart) ?: $todayTs;
                $tDue = !empty($t['due_date']) ? substr((string)$t['due_date'], 0, 10) : gmdate('Y-m-d', $tStartTs + (5 * 86400));
                $tDueTs = strtotime($tDue) ?: ($tStartTs + (5 * 86400));
                if ($tDueTs < $tStartTs) {
                    $tDueTs = $tStartTs;
                    $tDue = $tStart;
                }

                $projMinTs = ($projMinTs === null || $tStartTs < $projMinTs) ? $tStartTs : $projMinTs;
                $projMaxTs = ($projMaxTs === null || $tDueTs > $projMaxTs) ? $tDueTs : $projMaxTs;

                $phaseNum = $this->extractPhaseNumber((string)($t['title'] ?? ''));
                if (!empty($t['is_milestone']) || $phaseNum !== null) {
                    $phaseMilestones[] = [
                        'id' => (string)$t['id'],
                        'title' => (string)$t['title'],
                        'phase' => $phaseNum,
                        'status' => $st === 'done' ? 'achieved' : 'open',
                        'start_date' => $tStart,
                        'due_date' => $tDue,
                        'source' => 'task',
                    ];
                }
            }

            if ($projMinTs === null) {
                $projMinTs = $todayTs;
            }
            if ($projMaxTs === null) {
                $projMaxTs = $projMinTs + (30 * 86400);
            }

            $globalMinTs = ($globalMinTs === null || $projMinTs < $globalMinTs) ? $projMinTs : $globalMinTs;
            $globalMaxTs = ($globalMaxTs === null || $projMaxTs > $globalMaxTs) ? $projMaxTs : $globalMaxTs;

            usort($phaseMilestones, static function (array $a, array $b): int {
                $pa = $a['phase'] ?? 99;
                $pb = $b['phase'] ?? 99;
                if ($pa !== $pb) {
                    return $pa <=> $pb;
                }
                return strcmp((string)$a['due_date'], (string)$b['due_date']);
            });

            $totalTasks = count($tasks);
            $pctComplete = $totalTasks > 0 ? (int)round($progressSum / $totalTasks) : 0;

            $rows[] = [
                'project_id' => $pid,
                'project_key' => (string)($proj['project_key'] ?? ''),
                'name' => (string)($proj['name'] ?? ''),
                'status' => (string)($proj['status'] ?? 'active'),
                'start_date' => gmdate('Y-m-d', $projMinTs),
                'end_date' => gmdate('Y-m-d', $projMaxTs),
                'duration_days' => max(1, (int)round(($projMaxTs - $projMinTs) / 86400) + 1),
                'tasks_total' => $totalTasks,
                'tasks_done' => $doneCount,
                'progress_pct' => $pctComplete,
                'milestones' => $phaseMilestones,
            ];
        }

        if ($globalMinTs === null) {
            $globalMinTs = $todayTs;
            $globalMaxTs = $todayTs + (30 * 86400);
        }

        return [
            'window_start' => gmdate('Y-m-d', $globalMinTs),
            'window_end' => gmdate('Y-m-d', $globalMaxTs),
            'total_days' => max(7, (int)round(($globalMaxTs - $globalMinTs) / 86400) + 1),
            'today' => gmdate('Y-m-d', $todayTs),
            'projects' => $rows,
        ];
    }

    /**
     * Build SaaS Unit-Economics & Customer #1 Break-Even analysis across all projects.
     *
     * @param array<int, array<string, mixed>> $projects
     * @return array<string, mixed>
     */
    public function buildUnitEconomics(array $projects): array
    {
        $rows = [];
        $totalBudget = 0.0;
        $totalHuman = 0.0;
        $totalAi = 0.0;
        $totalFixedInfra = 0.0;
        $readyCount = 0;
        $burnPctSum = 0.0;
        $budgetedCount = 0;

        foreach ($projects as $proj) {
            $pid = (string)($proj['id'] ?? '');
            if ($pid === '') {
                continue;
            }

            $settings = is_array($proj['settings'] ?? null) ? $proj['settings'] : [];
            $budgetUsd = isset($settings['budget_usd']) && is_numeric($settings['budget_usd'])
                ? round((float)$settings['budget_usd'], 2)
                : 0.0;
            $hourlyRate = isset($settings['hourly_rate_usd']) && is_numeric($settings['hourly_rate_usd'])
                ? (float)$settings['hourly_rate_usd']
                : 75.0;

            $humanCost = 0.0;
            foreach ($this->govRepo->listTimeEntriesByProject($pid) as $te) {
                if (!empty($te['billable'])) {
                    $humanCost += (((int)($te['minutes'] ?? 0)) / 60.0) * $hourlyRate;
                }
            }
            $aiCost = 0.0;
            foreach ($this->govRepo->listAgentUsageByProject($pid) as $au) {
                $aiCost += (float)($au['cost_usd'] ?? 0.0);
            }

            $humanCost = round($humanCost, 2);
            $aiCost = round($aiCost, 2);
            $actualSpend = round($humanCost + $aiCost, 2);
            $burnPct = $budgetUsd > 0.0 ? round(($actualSpend / $budgetUsd) * 100.0, 1) : 0.0;

            if ($budgetUsd > 0.0) {
                $burnPctSum += $burnPct;
                $budgetedCount++;
            }

            // Parse fixed infra and pricing from settings or description text
            $desc = (string)($proj['description'] ?? '');
            $parsed = $this->parseEconomicsFromDescription($desc);

            $fixedInfraMonthly = isset($settings['fixed_infra_monthly_usd']) && is_numeric($settings['fixed_infra_monthly_usd'])
                ? round((float)$settings['fixed_infra_monthly_usd'], 2)
                : $parsed['fixed_infra_monthly_usd'];

            $priceMonthly = isset($settings['price_monthly_usd']) && is_numeric($settings['price_monthly_usd'])
                ? round((float)$settings['price_monthly_usd'], 2)
                : $parsed['price_monthly_usd'];

            $customersToBreakeven = null;
            $customer1CoversInfra = false;
            $netMarginCustomer1 = null;
            $readiness = 'unpriced';

            if ($priceMonthly !== null && $priceMonthly > 0.0) {
                $infra = $fixedInfraMonthly ?? 0.0;
                $customersToBreakeven = $infra <= 0.0 ? 1 : (int)ceil($infra / $priceMonthly);
                $customer1CoversInfra = ($priceMonthly >= $infra);
                $netMarginCustomer1 = round($priceMonthly - $infra, 2);

                if ($burnPct >= 100.0) {
                    $readiness = 'at_risk';
                } elseif ($customer1CoversInfra && $burnPct < 80.0) {
                    $readiness = 'ready';
                    $readyCount++;
                } elseif ($customer1CoversInfra) {
                    $readiness = 'watch';
                } else {
                    $readiness = 'scale_needed';
                }
            } elseif ($burnPct >= 100.0) {
                $readiness = 'at_risk';
            } elseif ($burnPct >= 80.0) {
                $readiness = 'watch';
            }

            $totalBudget = round($totalBudget + $budgetUsd, 2);
            $totalHuman = round($totalHuman + $humanCost, 2);
            $totalAi = round($totalAi + $aiCost, 2);
            if ($fixedInfraMonthly !== null) {
                $totalFixedInfra = round($totalFixedInfra + $fixedInfraMonthly, 2);
            }

            $rows[] = [
                'project_id' => $pid,
                'project_key' => (string)($proj['project_key'] ?? ''),
                'name' => (string)($proj['name'] ?? ''),
                'budget_usd' => $budgetUsd,
                'human_cost_usd' => $humanCost,
                'ai_cost_usd' => $aiCost,
                'actual_spend_usd' => $actualSpend,
                'burn_pct' => $burnPct,
                'fixed_infra_monthly_usd' => $fixedInfraMonthly,
                'price_monthly_usd' => $priceMonthly,
                'customers_to_breakeven' => $customersToBreakeven,
                'customer_1_covers_infra' => $customer1CoversInfra,
                'net_margin_customer_1_usd' => $netMarginCustomer1,
                'breakeven_readiness' => $readiness,
            ];
        }

        $totalActual = round($totalHuman + $totalAi, 2);

        return [
            'totals' => [
                'projects' => count($rows),
                'budget_usd' => $totalBudget,
                'human_cost_usd' => $totalHuman,
                'ai_cost_usd' => $totalAi,
                'actual_spend_usd' => $totalActual,
                'portfolio_burn_pct' => $totalBudget > 0.0 ? round(($totalActual / $totalBudget) * 100.0, 1) : 0.0,
                'avg_burn_pct' => $budgetedCount > 0 ? round($burnPctSum / $budgetedCount, 1) : 0.0,
                'fixed_infra_monthly_usd' => $totalFixedInfra,
                'breakeven_ready_count' => $readyCount,
            ],
            'projects' => $rows,
        ];
    }

    /**
     * Build weekly throughput, burndown series, cycle time, and status distribution for native SVG charts.
     *
     * @param array<int, array<string, mixed>> $projects
     * @return array<string, mixed>
     */
    public function buildVelocityAndCycleMetrics(array $projects, int $weeks = 8): array
    {
        $weeks = max(4, min(16, $weeks));
        $nowTs = strtotime(gmdate('Y-m-d')) ?: time();
        $dow = (int)gmdate('N', $nowTs);
        $currentMondayTs = strtotime(gmdate('Y-m-d', $nowTs - (($dow - 1) * 86400))) ?: $nowTs;
        $firstMondayTs = $currentMondayTs - (($weeks - 1) * 7 * 86400);

        $buckets = [];
        for ($i = 0; $i < $weeks; $i++) {
            $ws = $firstMondayTs + ($i * 7 * 86400);
            $we = $ws + (6 * 86400);
            $buckets[$i] = [
                'index' => $i,
                'week_start' => gmdate('Y-m-d', $ws),
                'week_end' => gmdate('Y-m-d', $we),
                'label' => gmdate('M j', $ws),
                'start_ts' => $ws,
                'end_ts' => $we + 86399,
                'completed_tasks' => 0,
                'completed_points' => 0,
                'created_tasks' => 0,
            ];
        }

        $statusCounts = [
            'backlog' => 0,
            'todo' => 0,
            'in_progress' => 0,
            'in_review' => 0,
            'blocked' => 0,
            'done' => 0,
        ];
        $allTasks = [];
        $cycleDays = [];

        foreach ($projects as $proj) {
            $pid = (string)($proj['id'] ?? '');
            if ($pid === '') {
                continue;
            }
            $list = $this->taskRepo->listByProject($pid, [], 500, 0);
            foreach ($list['tasks'] as $t) {
                $allTasks[] = $t;
                $slug = strtolower(trim((string)($t['status_slug'] ?? 'todo')));
                if (!isset($statusCounts[$slug])) {
                    $statusCounts[$slug] = 0;
                }
                $statusCounts[$slug]++;

                $createdIso = substr((string)($t['created_at'] ?? gmdate('Y-m-d')), 0, 10);
                $createdTs = strtotime($createdIso) ?: $nowTs;
                $updatedIso = substr((string)($t['updated_at'] ?? $createdIso), 0, 10);
                $updatedTs = strtotime($updatedIso) ?: $createdTs;
                $points = isset($t['story_points']) && is_numeric($t['story_points']) ? max(0, (int)$t['story_points']) : 1;

                foreach ($buckets as &$b) {
                    if ($createdTs >= $b['start_ts'] && $createdTs <= $b['end_ts']) {
                        $b['created_tasks']++;
                    }
                    if ($slug === 'done' && $updatedTs >= $b['start_ts'] && $updatedTs <= $b['end_ts']) {
                        $b['completed_tasks']++;
                        $b['completed_points'] += $points;
                    }
                }
                unset($b);

                if ($slug === 'done') {
                    $startRefIso = !empty($t['start_date']) ? substr((string)$t['start_date'], 0, 10) : $createdIso;
                    $startRefTs = strtotime($startRefIso) ?: $createdTs;
                    $diffDays = max(0.5, round(($updatedTs - $startRefTs) / 86400, 1));
                    $cycleDays[] = $diffDays;
                }
            }
        }

        // Compute burndown series: remaining open tasks at end of each week
        $totalTasks = count($allTasks);
        $currentOpen = $totalTasks - ($statusCounts['done'] ?? 0);
        $cumCompletedFromEnd = 0;
        $burndown = [];
        for ($i = $weeks - 1; $i >= 0; $i--) {
            $remainingAtEnd = $currentOpen + $cumCompletedFromEnd;
            $burndown[$i] = [
                'label' => $buckets[$i]['label'],
                'week_start' => $buckets[$i]['week_start'],
                'remaining_tasks' => $remainingAtEnd,
                'completed_tasks' => $buckets[$i]['completed_tasks'],
                'completed_points' => $buckets[$i]['completed_points'],
            ];
            $cumCompletedFromEnd += $buckets[$i]['completed_tasks'];
        }
        ksort($burndown);

        $avgCycle = 0.0;
        $medianCycle = 0.0;
        if ($cycleDays !== []) {
            sort($cycleDays);
            $cnt = count($cycleDays);
            $avgCycle = round(array_sum($cycleDays) / $cnt, 1);
            $mid = intdiv($cnt, 2);
            $medianCycle = ($cnt % 2 === 1)
                ? (float)$cycleDays[$mid]
                : round(((float)$cycleDays[$mid - 1] + (float)$cycleDays[$mid]) / 2.0, 1);
        }

        $weeklyVelocity = array_map(static fn(array $b): array => [
            'week_start' => $b['week_start'],
            'week_end' => $b['week_end'],
            'label' => $b['label'],
            'completed_tasks' => $b['completed_tasks'],
            'completed_points' => $b['completed_points'],
            'created_tasks' => $b['created_tasks'],
        ], array_values($buckets));

        $statusDistribution = [];
        foreach ($statusCounts as $slug => $count) {
            $statusDistribution[] = [
                'slug' => $slug,
                'label' => ucwords(str_replace('_', ' ', $slug)),
                'count' => $count,
                'pct' => $totalTasks > 0 ? round(($count / $totalTasks) * 100.0, 1) : 0.0,
            ];
        }

        $totalDoneLastWeeks = array_sum(array_column($weeklyVelocity, 'completed_tasks'));

        return [
            'total_tasks' => $totalTasks,
            'open_tasks' => $currentOpen,
            'done_tasks' => $statusCounts['done'] ?? 0,
            'avg_weekly_throughput' => round($totalDoneLastWeeks / $weeks, 1),
            'avg_cycle_days' => $avgCycle,
            'median_cycle_days' => $medianCycle,
            'weekly_velocity' => $weeklyVelocity,
            'burndown' => array_values($burndown),
            'status_distribution' => $statusDistribution,
        ];
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private function extractPhaseNumber(string $title): ?int
    {
        if (preg_match('/\bphase\s*([1-5])\b/i', $title, $m) === 1) {
            return (int)$m[1];
        }
        if (preg_match('/\bP([1-5])\b/', $title, $m) === 1) {
            return (int)$m[1];
        }
        return null;
    }

    /**
     * Extract fixed monthly infra cost and monthly SaaS pricing from project description notes.
     *
     * @return array{fixed_infra_monthly_usd: ?float, price_monthly_usd: ?float}
     */
    private function parseEconomicsFromDescription(string $description): array
    {
        $infra = null;
        $price = null;

        if ($description !== '') {
            if (preg_match('/(?:fixed\s+infra|infra(?:structure)?|hosting|server|opex)\s*[:=\-]?\s*\$\s*([0-9]+(?:\.[0-9]+)?)/i', $description, $m) === 1) {
                $infra = round((float)$m[1], 2);
            }
            if (preg_match('/(?:pricing|price|plan|tier|arpu|subscription|mrr\/cust)\s*[:=\-]?\s*\$\s*([0-9]+(?:\.[0-9]+)?)/i', $description, $m) === 1) {
                $price = round((float)$m[1], 2);
            }
        }

        return [
            'fixed_infra_monthly_usd' => $infra,
            'price_monthly_usd' => $price,
        ];
    }
}
