<?php
declare(strict_types=1);

namespace Nexus\Pm;

/**
 * Token-Efficient Single-Call AI Agent Context Pack Builder
 *
 * Compiles all context an AI agent needs to execute a work item in one
 * deterministic JSON payload (project guardrails, task spec, acceptance criteria,
 * parent/subtasks, dependency status, active lease, and handoff trail).
 */
class TaskContextBuilder
{
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;
    private AgentRepository $agentRepo;
    private DependencyGraphService $depGraph;

    public function __construct(
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo,
        AgentRepository $agentRepo
    ) {
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->agentRepo = $agentRepo;
        $this->depGraph = new DependencyGraphService($taskRepo);
    }

    /**
     * @param array<string, mixed> $project
     * @param array<string, mixed> $task
     * @return array<string, mixed>
     */
    public function build(array $project, array $task): array
    {
        $projectId = (string)$project['id'];
        $taskId = (string)$task['id'];

        $parent = !empty($task['parent_id']) ? $this->taskRepo->findById((string)$task['parent_id']) : null;
        $subtasks = $this->taskRepo->findChildren($taskId);
        $deps = $this->taskRepo->getTaskDependencies($projectId, $taskId);
        $allTasks = $this->taskRepo->listByProject($projectId, [], 500, 0)['tasks'];
        $blockMap = $this->depGraph->computeProjectBlockMap($projectId, $allTasks);
        $blocking = $blockMap[$taskId] ?? ['is_blocked' => false, 'open_blockers' => []];
        $activeLease = $this->agentRepo->getActiveLeaseForTask($taskId);
        $handoffs = $this->agentRepo->listHandoffsForTask($taskId);
        $statuses = $this->projectRepo->getWorkflowStatuses($projectId);

        return [
            'schema_version' => 'nexus.pm.context.v1',
            'project' => [
                'id' => $project['id'],
                'project_key' => $project['project_key'],
                'name' => $project['name'],
                'status' => $project['status'],
                'agent_policy' => $project['agent_policy'],
                'workflow_slugs' => array_map(static fn(array $s): string => (string)$s['slug'], $statuses),
            ],
            'task' => $task,
            'parent' => $parent !== null ? [
                'id' => $parent['id'],
                'task_key' => $parent['task_key'],
                'item_type' => $parent['item_type'],
                'title' => $parent['title'],
                'status_slug' => $parent['status_slug'],
            ] : null,
            'subtasks' => array_map(static fn(array $s): array => [
                'id' => $s['id'],
                'task_key' => $s['task_key'],
                'title' => $s['title'],
                'status_slug' => $s['status_slug'],
                'priority' => $s['priority'],
                'assignee_id' => $s['assignee_id'],
            ], $subtasks),
            'dependencies' => $deps,
            'blocking' => $blocking,
            'active_lease' => $activeLease !== null ? [
                'id' => $activeLease['id'],
                'holder_id' => $activeLease['holder_id'],
                'holder_type' => $activeLease['holder_type'],
                'claimed_at' => $activeLease['claimed_at'],
                'heartbeat_at' => $activeLease['heartbeat_at'],
                'expires_at' => $activeLease['expires_at'],
            ] : null,
            'handoffs' => $handoffs,
        ];
    }
}
