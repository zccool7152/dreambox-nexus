<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use RuntimeException;

/**
 * Agile Sprint Lifecycle State Machine, Rollover Engine, Burndown & Roadmap Rollups
 */
class SprintService
{
    private SprintRepository $sprintRepo;
    private TaskRepository $taskRepo;
    private ProjectRepository $projectRepo;

    public function __construct(
        SprintRepository $sprintRepo,
        TaskRepository $taskRepo,
        ProjectRepository $projectRepo
    ) {
        $this->sprintRepo = $sprintRepo;
        $this->taskRepo = $taskRepo;
        $this->projectRepo = $projectRepo;
    }

    /**
     * Transition a planned sprint to active (enforcing at most one active sprint per project).
     *
     * @return array<string, mixed>
     */
    public function startSprint(string $sprintId, ?string $snapshotDate = null): array
    {
        $sprint = $this->sprintRepo->findSprintById($sprintId);
        if ($sprint === null) {
            throw new RuntimeException('Sprint not found.', 404);
        }
        if ($sprint['status'] !== 'planned') {
            throw new RuntimeException("Cannot start sprint in status '{$sprint['status']}'. Only planned sprints can be started.", 409);
        }

        $projectId = (string)$sprint['project_id'];
        foreach ($this->sprintRepo->listSprintsByProject($projectId) as $other) {
            if (($other['status'] ?? '') === 'active' && ($other['id'] ?? '') !== $sprintId) {
                throw new RuntimeException(
                    "Project already has an active sprint ('{$other['name']}'). Complete it before starting another.",
                    409
                );
            }
        }

        $metrics = $this->computeSprintTaskMetrics($projectId, $sprintId);
        $today = $snapshotDate ?? gmdate('Y-m-d');
        $startDate = $sprint['start_date'] ?? $today;
        $endDate = $sprint['end_date'] ?? gmdate('Y-m-d', strtotime($startDate . ' +14 days'));

        $updated = $this->sprintRepo->updateSprint($sprintId, [
            'status' => 'active',
            'start_date' => $startDate,
            'end_date' => $endDate,
            'started_at' => gmdate('Y-m-d H:i:s'),
            'committed_points' => $metrics['total_points'],
            'completed_points' => $metrics['completed_points'],
        ], (int)$sprint['version']);

        $this->captureSnapshot($updated, $today);

        return $updated;
    }

    /**
     * Complete an active sprint, record final velocity, and roll over incomplete tasks.
     *
     * @return array{sprint: array<string, mixed>, completed_tasks_count: int, rolled_over_count: int, rolled_over_task_ids: array<int, string>, rollover_target: string}
     */
    public function completeSprint(string $sprintId, string $rolloverTarget = 'backlog', ?string $snapshotDate = null): array
    {
        $sprint = $this->sprintRepo->findSprintById($sprintId);
        if ($sprint === null) {
            throw new RuntimeException('Sprint not found.', 404);
        }
        if ($sprint['status'] !== 'active') {
            throw new RuntimeException("Cannot complete sprint in status '{$sprint['status']}'. Only active sprints can be completed.", 409);
        }

        $projectId = (string)$sprint['project_id'];
        $rolloverTarget = trim($rolloverTarget) !== '' ? trim($rolloverTarget) : 'backlog';
        $targetSprintId = null;

        if ($rolloverTarget !== 'backlog') {
            if ($rolloverTarget === $sprintId) {
                throw new InvalidArgumentException('Cannot roll over tasks into the same sprint being completed.', 422);
            }
            $target = $this->sprintRepo->findSprintById($rolloverTarget);
            if ($target === null || ($target['project_id'] ?? '') !== $projectId) {
                throw new InvalidArgumentException('Rollover target sprint not found in this project.', 422);
            }
            if (($target['status'] ?? '') !== 'planned') {
                throw new InvalidArgumentException('Rollover target sprint must be in planned status.', 422);
            }
            $targetSprintId = $rolloverTarget;
        }

        // Capture final snapshot before rolling over incomplete tasks
        $today = $snapshotDate ?? gmdate('Y-m-d');
        $this->captureSnapshot($sprint, $today);

        $doneSlugs = $this->getDoneStatusSlugs($projectId);
        $sprintTasks = $this->taskRepo->listByProject($projectId, ['sprint_id' => $sprintId], 500, 0)['tasks'];

        $completedCount = 0;
        $completedPoints = 0;
        $rolledOverIds = [];

        foreach ($sprintTasks as $t) {
            $slug = strtolower((string)($t['status_slug'] ?? ''));
            $pts = (int)($t['story_points'] ?? 0);
            if (in_array($slug, $doneSlugs, true)) {
                $completedCount++;
                $completedPoints += $pts;
            } else {
                $this->taskRepo->update((string)$t['id'], [
                    'sprint_id' => $targetSprintId,
                ]);
                $rolledOverIds[] = (string)$t['id'];
            }
        }

        $completedSprint = $this->sprintRepo->updateSprint($sprintId, [
            'status' => 'completed',
            'completed_at' => gmdate('Y-m-d H:i:s'),
            'completed_points' => $completedPoints,
        ], (int)$sprint['version']);

        return [
            'sprint' => $completedSprint,
            'completed_tasks_count' => $completedCount,
            'rolled_over_count' => count($rolledOverIds),
            'rolled_over_task_ids' => $rolledOverIds,
            'rollover_target' => $targetSprintId ?? 'backlog',
        ];
    }

    /**
     * Delete a sprint and return its tasks to the backlog.
     */
    public function deleteSprintAndReturnTasks(string $sprintId): bool
    {
        $sprint = $this->sprintRepo->findSprintById($sprintId);
        if ($sprint === null) {
            return false;
        }

        $projectId = (string)$sprint['project_id'];
        $tasks = $this->taskRepo->listByProject($projectId, ['sprint_id' => $sprintId], 500, 0)['tasks'];
        foreach ($tasks as $t) {
            $this->taskRepo->update((string)$t['id'], ['sprint_id' => null]);
        }

        return $this->sprintRepo->deleteSprint($sprintId);
    }

    /**
     * Delete a milestone and unlink any tasks pointing to it.
     */
    public function deleteMilestoneAndUnlinkTasks(string $milestoneId): bool
    {
        $milestone = $this->sprintRepo->findMilestoneById($milestoneId);
        if ($milestone === null) {
            return false;
        }

        $projectId = (string)$milestone['project_id'];
        $tasks = $this->taskRepo->listByProject($projectId, ['milestone_id' => $milestoneId], 500, 0)['tasks'];
        foreach ($tasks as $t) {
            $this->taskRepo->update((string)$t['id'], ['milestone_id' => null]);
        }

        return $this->sprintRepo->deleteMilestone($milestoneId);
    }

    /**
     * Capture daily burndown snapshot for a single sprint.
     *
     * @param array<string, mixed> $sprint
     * @return array<string, mixed>
     */
    public function captureSnapshot(array $sprint, ?string $date = null): array
    {
        $projectId = (string)$sprint['project_id'];
        $sprintId = (string)$sprint['id'];
        $snapshotDate = $date ?? gmdate('Y-m-d');
        $metrics = $this->computeSprintTaskMetrics($projectId, $sprintId);

        return $this->sprintRepo->upsertSnapshot([
            'project_id' => $projectId,
            'sprint_id' => $sprintId,
            'snapshot_date' => $snapshotDate,
            'total_points' => $metrics['total_points'],
            'completed_points' => $metrics['completed_points'],
            'remaining_points' => $metrics['remaining_points'],
            'total_tasks' => $metrics['total_tasks'],
            'completed_tasks' => $metrics['completed_tasks'],
            'remaining_tasks' => $metrics['remaining_tasks'],
        ]);
    }

    /**
     * Capture daily snapshots for all active sprints across all projects (Scheduler hook).
     *
     * @return array{captured: int, date: string, sprint_ids: array<int, string>}
     */
    public function captureAllActiveSnapshots(?string $date = null): array
    {
        $snapshotDate = $date ?? gmdate('Y-m-d');
        $activeSprints = $this->sprintRepo->listAllActiveSprints();
        $ids = [];
        foreach ($activeSprints as $sp) {
            $this->captureSnapshot($sp, $snapshotDate);
            $ids[] = (string)$sp['id'];
        }
        return [
            'captured' => count($ids),
            'date' => $snapshotDate,
            'sprint_ids' => $ids,
        ];
    }

    /**
     * Compute full burndown series (ideal curve + actual snapshots) and project velocity.
     *
     * @param array<string, mixed> $sprint
     * @return array<string, mixed>
     */
    public function getBurndown(array $sprint): array
    {
        $projectId = (string)$sprint['project_id'];
        $sprintId = (string)$sprint['id'];
        $snapshots = $this->sprintRepo->listSnapshotsBySprint($sprintId);
        $current = $this->computeSprintTaskMetrics($projectId, $sprintId);

        $startDate = $sprint['start_date'] ?? gmdate('Y-m-d');
        $endDate = $sprint['end_date'] ?? gmdate('Y-m-d', strtotime($startDate . ' +14 days'));
        $basePoints = max((int)($sprint['committed_points'] ?? 0), $current['total_points']);

        $ideal = $this->buildIdealCurve($startDate, $endDate, $basePoints);
        $velocity = $this->computeProjectVelocity($projectId);

        return [
            'sprint' => $sprint,
            'current' => $current,
            'snapshots' => $snapshots,
            'ideal' => $ideal,
            'velocity' => $velocity,
        ];
    }

    /**
     * Compute project velocity across completed sprints.
     *
     * @return array{completed_sprints: int, average_velocity: float, history: array<int, array<string, mixed>>}
     */
    public function computeProjectVelocity(string $projectId): array
    {
        $sprints = $this->sprintRepo->listSprintsByProject($projectId);
        $history = [];
        $sum = 0;

        foreach ($sprints as $sp) {
            if (($sp['status'] ?? '') !== 'completed') {
                continue;
            }
            $completed = (int)($sp['completed_points'] ?? 0);
            $committed = (int)($sp['committed_points'] ?? 0);
            $sum += $completed;
            $history[] = [
                'sprint_id' => (string)$sp['id'],
                'name' => (string)$sp['name'],
                'committed_points' => $committed,
                'completed_points' => $completed,
                'completed_at' => $sp['completed_at'],
            ];
        }

        $count = count($history);
        return [
            'completed_sprints' => $count,
            'average_velocity' => $count > 0 ? round($sum / $count, 2) : 0.0,
            'history' => $history,
        ];
    }

    /**
     * Compile backlog + sprint buckets with task counts and story point totals.
     *
     * @return array<string, mixed>
     */
    public function getBacklogViewData(string $projectId): array
    {
        $allTasks = $this->taskRepo->listByProject($projectId, [], 500, 0)['tasks'];
        $sprints = $this->sprintRepo->listSprintsByProject($projectId);
        $doneSlugs = $this->getDoneStatusSlugs($projectId);

        $tasksBySprint = [];
        $backlogTasks = [];
        foreach ($allTasks as $t) {
            $sid = $t['sprint_id'] ?? null;
            if ($sid === null || $sid === '') {
                $backlogTasks[] = $t;
            } else {
                $tasksBySprint[$sid][] = $t;
            }
        }

        $enrichedSprints = [];
        $activeSprint = null;
        foreach ($sprints as $sp) {
            $sid = (string)$sp['id'];
            $spTasks = $tasksBySprint[$sid] ?? [];
            $totalPts = 0;
            $donePts = 0;
            $doneCnt = 0;
            foreach ($spTasks as $t) {
                $pts = (int)($t['story_points'] ?? 0);
                $totalPts += $pts;
                if (in_array(strtolower((string)($t['status_slug'] ?? '')), $doneSlugs, true)) {
                    $donePts += $pts;
                    $doneCnt++;
                }
            }
            $sp['tasks'] = $spTasks;
            $sp['task_count'] = count($spTasks);
            $sp['completed_task_count'] = $doneCnt;
            $sp['total_points'] = $totalPts;
            $sp['done_points'] = $donePts;
            $enrichedSprints[] = $sp;
            if (($sp['status'] ?? '') === 'active') {
                $activeSprint = $sp;
            }
        }

        return [
            'backlog' => $backlogTasks,
            'backlog_count' => count($backlogTasks),
            'sprints' => $enrichedSprints,
            'active_sprint' => $activeSprint,
            'burndown' => $activeSprint !== null ? $this->getBurndown($activeSprint) : null,
            'velocity' => $this->computeProjectVelocity($projectId),
        ];
    }

    /**
     * Compile Roadmap timeline data: Milestones + Epics + Sprints with progress rollups.
     *
     * @return array<string, mixed>
     */
    public function getRoadmapData(string $projectId): array
    {
        $allTasks = $this->taskRepo->listByProject($projectId, [], 500, 0)['tasks'];
        $milestones = $this->sprintRepo->listMilestonesByProject($projectId);
        $sprints = $this->sprintRepo->listSprintsByProject($projectId);
        $doneSlugs = $this->getDoneStatusSlugs($projectId);

        $tasksByMilestone = [];
        $childrenByParent = [];
        $epics = [];

        foreach ($allTasks as $t) {
            if (!empty($t['milestone_id'])) {
                $tasksByMilestone[(string)$t['milestone_id']][] = $t;
            }
            if (!empty($t['parent_id'])) {
                $childrenByParent[(string)$t['parent_id']][] = $t;
            }
            if (($t['item_type'] ?? '') === 'epic') {
                $epics[] = $t;
            }
        }

        $enrichedMilestones = [];
        foreach ($milestones as $m) {
            $mTasks = $tasksByMilestone[(string)$m['id']] ?? [];
            $totalTasks = count($mTasks);
            $completedTasks = 0;
            $totalPts = 0;
            $completedPts = 0;
            foreach ($mTasks as $t) {
                $pts = (int)($t['story_points'] ?? 0);
                $totalPts += $pts;
                if (in_array(strtolower((string)($t['status_slug'] ?? '')), $doneSlugs, true)) {
                    $completedTasks++;
                    $completedPts += $pts;
                }
            }
            $progress = $totalTasks > 0 ? (int)round(($completedTasks / $totalTasks) * 100) : (($m['status'] ?? '') === 'achieved' ? 100 : 0);

            $m['total_tasks'] = $totalTasks;
            $m['completed_tasks'] = $completedTasks;
            $m['total_points'] = $totalPts;
            $m['completed_points'] = $completedPts;
            $m['progress_pct'] = $progress;
            $enrichedMilestones[] = $m;
        }

        $enrichedEpics = [];
        foreach ($epics as $ep) {
            $children = $childrenByParent[(string)$ep['id']] ?? [];
            $totalChildren = count($children);
            $doneChildren = 0;
            foreach ($children as $ch) {
                if (in_array(strtolower((string)($ch['status_slug'] ?? '')), $doneSlugs, true)) {
                    $doneChildren++;
                }
            }
            $epDone = in_array(strtolower((string)($ep['status_slug'] ?? '')), $doneSlugs, true);
            $progress = $totalChildren > 0 ? (int)round(($doneChildren / $totalChildren) * 100) : ($epDone ? 100 : 0);

            $enrichedEpics[] = [
                'id' => (string)$ep['id'],
                'task_key' => (string)$ep['task_key'],
                'title' => (string)$ep['title'],
                'status_slug' => (string)$ep['status_slug'],
                'priority' => (string)$ep['priority'],
                'milestone_id' => $ep['milestone_id'] ?? null,
                'start_date' => substr((string)($ep['created_at'] ?? gmdate('Y-m-d')), 0, 10),
                'due_date' => $ep['due_date'] ?? null,
                'total_children' => $totalChildren,
                'completed_children' => $doneChildren,
                'progress_pct' => $progress,
            ];
        }

        return [
            'milestones' => $enrichedMilestones,
            'epics' => $enrichedEpics,
            'sprints' => $sprints,
        ];
    }

    /**
     * @return array{total_points: int, completed_points: int, remaining_points: int, total_tasks: int, completed_tasks: int, remaining_tasks: int}
     */
    public function computeSprintTaskMetrics(string $projectId, string $sprintId): array
    {
        $doneSlugs = $this->getDoneStatusSlugs($projectId);
        $tasks = $this->taskRepo->listByProject($projectId, ['sprint_id' => $sprintId], 500, 0)['tasks'];

        $totalPts = 0;
        $donePts = 0;
        $totalTasks = count($tasks);
        $doneTasks = 0;

        foreach ($tasks as $t) {
            $pts = (int)($t['story_points'] ?? 0);
            $totalPts += $pts;
            if (in_array(strtolower((string)($t['status_slug'] ?? '')), $doneSlugs, true)) {
                $donePts += $pts;
                $doneTasks++;
            }
        }

        return [
            'total_points' => $totalPts,
            'completed_points' => $donePts,
            'remaining_points' => max(0, $totalPts - $donePts),
            'total_tasks' => $totalTasks,
            'completed_tasks' => $doneTasks,
            'remaining_tasks' => max(0, $totalTasks - $doneTasks),
        ];
    }

    /**
     * @return array<int, string>
     */
    private function getDoneStatusSlugs(string $projectId): array
    {
        $slugs = ['done'];
        foreach ($this->projectRepo->getWorkflowStatuses($projectId) as $st) {
            if (strtolower((string)($st['category'] ?? '')) === 'done') {
                $slugs[] = strtolower((string)$st['slug']);
            }
        }
        return array_values(array_unique($slugs));
    }

    /**
     * @return array<int, array{date: string, ideal_remaining: float}>
     */
    private function buildIdealCurve(string $startDate, string $endDate, int $basePoints): array
    {
        $startTs = strtotime($startDate . ' 00:00:00 UTC');
        $endTs = strtotime($endDate . ' 00:00:00 UTC');
        if ($startTs === false || $endTs === false || $endTs <= $startTs) {
            return [['date' => $startDate, 'ideal_remaining' => (float)$basePoints]];
        }

        $days = max(1, min(60, (int)round(($endTs - $startTs) / 86400)));
        $curve = [];
        for ($i = 0; $i <= $days; $i++) {
            $dayDate = gmdate('Y-m-d', $startTs + ($i * 86400));
            $remaining = round($basePoints * (1 - ($i / $days)), 2);
            $curve[] = [
                'date' => $dayDate,
                'ideal_remaining' => max(0.0, $remaining),
            ];
        }
        return $curve;
    }
}
