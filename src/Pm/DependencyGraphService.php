<?php
declare(strict_types=1);

namespace Nexus\Pm;

/**
 * Directed Acyclic Graph (DAG) Dependency Service for Nexus PM Work Items
 *
 * Prevents circular blocking chains (A -> B -> C -> A) via iterative DFS
 * and computes live blocked/ready status for Kanban cards and AI agent queues.
 */
class DependencyGraphService
{
    private TaskRepository $taskRepo;

    public function __construct(TaskRepository $taskRepo)
    {
        $this->taskRepo = $taskRepo;
    }

    /**
     * Returns true if adding edge (blockerTaskId -> blockedTaskId) would create a cycle.
     */
    public function wouldCreateCycle(string $projectId, string $blockerTaskId, string $blockedTaskId): bool
    {
        if ($blockerTaskId === $blockedTaskId) {
            return true;
        }

        $edges = $this->taskRepo->getDependenciesForProject($projectId);
        $adj = [];
        foreach ($edges as $edge) {
            $u = (string)$edge['blocker_task_id'];
            $v = (string)$edge['blocked_task_id'];
            $adj[$u][] = $v;
        }

        // Check if blockerTaskId is already reachable starting from blockedTaskId
        $visited = [];
        $stack = [$blockedTaskId];

        while ($stack !== []) {
            $curr = array_pop($stack);
            if ($curr === $blockerTaskId) {
                return true;
            }
            if (isset($visited[$curr])) {
                continue;
            }
            $visited[$curr] = true;
            foreach ($adj[$curr] ?? [] as $neighbor) {
                if (!isset($visited[$neighbor])) {
                    $stack[] = $neighbor;
                }
            }
        }

        return false;
    }

    /**
     * Compute open blockers for every task in a project (a blocker is open if its status is not 'done').
     *
     * @param array<int, array<string, mixed>> $tasks
     * @return array<string, array{is_blocked: bool, open_blockers: array<int, string>}>
     */
    public function computeProjectBlockMap(string $projectId, array $tasks): array
    {
        $byId = [];
        foreach ($tasks as $t) {
            $byId[(string)$t['id']] = $t;
        }

        $edges = $this->taskRepo->getDependenciesForProject($projectId);
        $map = [];
        foreach ($tasks as $t) {
            $map[(string)$t['id']] = ['is_blocked' => false, 'open_blockers' => []];
        }

        foreach ($edges as $edge) {
            $blockerId = (string)$edge['blocker_task_id'];
            $blockedId = (string)$edge['blocked_task_id'];
            if (!isset($byId[$blockerId]) || !isset($map[$blockedId])) {
                continue;
            }
            $blocker = $byId[$blockerId];
            if (($blocker['status_slug'] ?? '') !== 'done') {
                $map[$blockedId]['is_blocked'] = true;
                $map[$blockedId]['open_blockers'][] = (string)$blocker['task_key'];
            }
        }

        return $map;
    }
}
