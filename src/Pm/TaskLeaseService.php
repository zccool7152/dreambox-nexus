<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Cache\Lock;
use Nexus\Database\Database;
use RuntimeException;

/**
 * Atomic Task Leasing & Ready-Queue Service for Autonomous AI Agents
 *
 * Uses per-task distributed mutex locking (Nexus\Cache\Lock) so parallel agents
 * never double-claim the same work item.
 */
class TaskLeaseService
{
    private const PRIORITY_WEIGHT = [
        'critical' => 0,
        'high' => 1,
        'medium' => 2,
        'low' => 3,
    ];

    private AgentRepository $agentRepo;
    private TaskRepository $taskRepo;
    private DependencyGraphService $depGraph;
    private ?Database $db;
    private string $lockDir;

    public function __construct(
        AgentRepository $agentRepo,
        TaskRepository $taskRepo,
        ?Database $db = null,
        ?string $lockDir = null
    ) {
        $this->agentRepo = $agentRepo;
        $this->taskRepo = $taskRepo;
        $this->depGraph = new DependencyGraphService($taskRepo);
        $this->db = $db;
        $this->lockDir = rtrim($lockDir ?? (dirname(__DIR__, 2) . '/storage/cache'), '/\\');
    }

    /**
     * Atomically acquire a lease on a task.
     *
     * @param array<string, mixed> $project
     * @param array<string, mixed> $task
     * @return array<string, mixed>
     */
    public function claim(array $project, array $task, string $holderId, string $holderType = 'agent', ?int $leaseSeconds = null): array
    {
        $taskId = (string)$task['id'];
        $projectId = (string)$project['id'];
        if (($task['status_slug'] ?? '') === 'vetting' || (($task['metadata']['vetting_status'] ?? '') === 'pending')) {
            throw new RuntimeException('Work item is locked in Vetting Queue and must be approved by an Admin or Project Owner before claiming.', 409);
        }
        $defaultTtl = (int)($project['agent_policy']['default_lease_seconds'] ?? 900);
        $ttl = $leaseSeconds !== null ? max(60, min(86400, $leaseSeconds)) : max(60, min(86400, $defaultTtl));

        $lockFile = $this->lockDir . '/pm_lease_' . hash('sha256', $taskId) . '.lock';
        $lock = new Lock($this->db, 'pm_task_claim_' . $taskId, 10, $lockFile);
        if (!$lock->acquire()) {
            throw new RuntimeException('Task claim lock is currently contended; retry shortly.', 409);
        }

        try {
            $existing = $this->agentRepo->getActiveLeaseForTask($taskId);
            if ($existing !== null) {
                if (($existing['holder_id'] ?? '') === $holderId) {
                    // Idempotent re-claim by the same holder extends the lease
                    $extended = $this->agentRepo->updateLeaseExpiry((string)$existing['id'], time() + $ttl);
                    return $extended ?? $existing;
                }
                throw new RuntimeException(
                    "Task is already actively leased by '{$existing['holder_id']}' until " . gmdate('Y-m-d H:i:s', (int)$existing['expires_at']) . 'Z.',
                    409
                );
            }

            $now = gmdate('Y-m-d H:i:s');
            $lease = [
                'id' => 'lse_' . bin2hex(random_bytes(10)),
                'task_id' => $taskId,
                'project_id' => $projectId,
                'holder_id' => $holderId,
                'holder_type' => in_array($holderType, ['agent', 'human'], true) ? $holderType : 'agent',
                'lease_token' => bin2hex(random_bytes(16)),
                'status' => 'active',
                'claimed_at' => $now,
                'heartbeat_at' => $now,
                'expires_at' => time() + $ttl,
                'released_at' => null,
            ];

            return $this->agentRepo->createLease($lease);
        } finally {
            $lock->release();
        }
    }

    /**
     * Extend an active lease held by the caller.
     *
     * @param array<string, mixed> $project
     * @return array<string, mixed>
     */
    public function heartbeat(array $project, string $taskId, string $holderId, ?int $leaseSeconds = null): array
    {
        $existing = $this->agentRepo->getActiveLeaseForTask($taskId);
        if ($existing === null) {
            throw new RuntimeException('No active lease found for this task.', 404);
        }
        if (($existing['holder_id'] ?? '') !== $holderId) {
            throw new RuntimeException('Forbidden: Only the active lease holder may send heartbeats.', 403);
        }

        $defaultTtl = (int)($project['agent_policy']['default_lease_seconds'] ?? 900);
        $ttl = $leaseSeconds !== null ? max(60, min(86400, $leaseSeconds)) : max(60, min(86400, $defaultTtl));

        $updated = $this->agentRepo->updateLeaseExpiry((string)$existing['id'], time() + $ttl);
        return $updated ?? $existing;
    }

    /**
     * Release an active lease (allowed by the holder or a system/project admin).
     *
     * @return array<string, mixed>
     */
    public function release(string $taskId, string $callerId, bool $forceAdmin = false): array
    {
        $existing = $this->agentRepo->getActiveLeaseForTask($taskId);
        if ($existing === null) {
            throw new RuntimeException('No active lease found for this task.', 404);
        }
        if (!$forceAdmin && ($existing['holder_id'] ?? '') !== $callerId) {
            throw new RuntimeException('Forbidden: Only the active lease holder or a project admin may release this lease.', 403);
        }

        $this->agentRepo->releaseLease((string)$existing['id']);
        $existing['status'] = 'released';
        $existing['released_at'] = gmdate('Y-m-d H:i:s');
        return $existing;
    }

    /**
     * Return unblocked, unclaimed, non-done work items ordered by priority & position.
     *
     * @return array<int, array<string, mixed>>
     */
    public function getReadyTasks(string $projectId, int $limit = 20): array
    {
        $limit = max(1, min(100, $limit));
        $all = $this->taskRepo->listByProject($projectId, [], 500, 0)['tasks'];
        $blockMap = $this->depGraph->computeProjectBlockMap($projectId, $all);

        $activeLeases = $this->agentRepo->listActiveLeases($projectId);
        $leasedTaskIds = [];
        foreach ($activeLeases as $l) {
            $leasedTaskIds[(string)$l['task_id']] = true;
        }

        $ready = [];
        foreach ($all as $task) {
            $tid = (string)$task['id'];
            $status = (string)($task['status_slug'] ?? '');
            if (in_array($status, ['done', 'blocked', 'vetting'], true) || (($task['metadata']['vetting_status'] ?? '') === 'pending')) {
                continue;
            }
            if (isset($leasedTaskIds[$tid])) {
                continue;
            }
            $blocking = $blockMap[$tid] ?? ['is_blocked' => false, 'open_blockers' => []];
            if ($blocking['is_blocked']) {
                continue;
            }
            $task['is_blocked'] = false;
            $task['open_blockers'] = [];
            $task['active_lease'] = null;
            $ready[] = $task;
        }

        usort($ready, static function (array $a, array $b): int {
            $pa = self::PRIORITY_WEIGHT[(string)($a['priority'] ?? 'medium')] ?? 2;
            $pb = self::PRIORITY_WEIGHT[(string)($b['priority'] ?? 'medium')] ?? 2;
            if ($pa !== $pb) {
                return $pa <=> $pb;
            }
            return ((int)($a['position'] ?? 0)) <=> ((int)($b['position'] ?? 0));
        });

        return array_slice($ready, 0, $limit);
    }
}
