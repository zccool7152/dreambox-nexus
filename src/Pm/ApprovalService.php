<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use RuntimeException;

/**
 * Human-in-the-Loop (HITL) Governance Approval Gate Service
 *
 * Enforces strict separation of duties:
 * - AI agents can submit approval proposals, but can NEVER approve or reject HITL gates.
 * - Requesters can NEVER self-approve their own proposals.
 * - Approved proposals optionally apply guarded task field updates atomically.
 */
class ApprovalService
{
    private GovernanceRepository $govRepo;
    private TaskRepository $taskRepo;
    private ProjectRepository $projectRepo;
    private ?NotificationService $notifService;

    public function __construct(
        GovernanceRepository $govRepo,
        TaskRepository $taskRepo,
        ProjectRepository $projectRepo,
        ?NotificationService $notifService = null
    ) {
        $this->govRepo = $govRepo;
        $this->taskRepo = $taskRepo;
        $this->projectRepo = $projectRepo;
        $this->notifService = $notifService;
    }

    /**
     * @param array<string, mixed> $project
     * @param array<string, mixed> $task
     * @param array<string, mixed> $requester
     * @param array<string, mixed> $proposal
     * @return array<string, mixed>
     */
    public function requestApproval(
        array $project,
        array $task,
        array $requester,
        string $actionType,
        string $summary,
        array $proposal
    ): array {
        $summary = trim($summary);
        $actionType = trim($actionType);
        if ($summary === '' || $actionType === '') {
            throw new InvalidArgumentException('action_type and summary are required.', 422);
        }

        if (isset($proposal['priority']) && $proposal['priority'] !== '' && $proposal['priority'] !== null) {
            $p = strtolower(trim((string)$proposal['priority']));
            if (!in_array($p, TaskRepository::VALID_PRIORITIES, true)) {
                throw new InvalidArgumentException("Invalid proposed priority '{$p}'.", 422);
            }
            $proposal['priority'] = $p;
        }
        if (isset($proposal['assignee_type']) && $proposal['assignee_type'] !== '' && $proposal['assignee_type'] !== null) {
            $at = strtolower(trim((string)$proposal['assignee_type']));
            if (!in_array($at, TaskRepository::VALID_ASSIGNEE_TYPES, true)) {
                throw new InvalidArgumentException("Invalid proposed assignee_type '{$at}'.", 422);
            }
            $proposal['assignee_type'] = $at;
        }
        if (isset($proposal['status_slug']) && $proposal['status_slug'] !== '' && $proposal['status_slug'] !== null) {
            $slug = strtolower(trim((string)$proposal['status_slug']));
            $validSlugs = array_map(static fn(array $s): string => (string)$s['slug'], $project['workflow_statuses'] ?? []);
            if ($validSlugs !== [] && !in_array($slug, $validSlugs, true)) {
                throw new InvalidArgumentException("Invalid proposed status_slug '{$slug}'.", 422);
            }
            $proposal['status_slug'] = $slug;
        }

        $beforeState = [
            'status_slug' => $task['status_slug'] ?? null,
            'priority' => $task['priority'] ?? null,
            'assignee_id' => $task['assignee_id'] ?? null,
            'title' => $task['title'] ?? null,
        ];

        $approval = $this->govRepo->createApproval([
            'project_id' => (string)$project['id'],
            'task_id' => (string)$task['id'],
            'requester_id' => (string)$requester['id'],
            'requester_type' => !empty($requester['is_agent']) ? 'agent' : 'human',
            'action_type' => $actionType,
            'summary' => $summary,
            'proposal' => $proposal,
            'before_state' => $beforeState,
        ]);

        // Notify project owner (human reviewer)
        if ($this->notifService !== null && !empty($project['owner_id']) && (string)$project['owner_id'] !== (string)$requester['id']) {
            $this->notifService->notify(
                (string)$project['owner_id'],
                'human',
                (string)$project['id'],
                (string)$task['id'],
                'approval_requested',
                'HITL Approval Needed: ' . ($task['task_key'] ?? $task['id']),
                $summary,
                (string)$requester['id'],
                !empty($requester['is_agent']) ? 'agent' : 'human'
            );
        }

        return $approval;
    }

    /**
     * Human-only approval with strict anti-self-approval & anti-agent-signoff enforcement.
     *
     * @param array<string, mixed> $reviewer
     * @return array{approval: array<string, mixed>, updated_task: array<string, mixed>|null}
     */
    public function approve(string $approvalId, array $reviewer, ?string $reason = null): array
    {
        $approval = $this->assertHumanCanDecide($approvalId, $reviewer);

        // Apply safe proposed fields to the task if present
        $proposal = (array)($approval['proposal'] ?? []);
        $allowedFields = ['status_slug', 'priority', 'assignee_id', 'assignee_type', 'title'];
        $changes = [];
        foreach ($allowedFields as $f) {
            if (array_key_exists($f, $proposal) && $proposal[$f] !== null && $proposal[$f] !== '') {
                $changes[$f] = $proposal[$f];
            }
        }

        $targetTask = null;
        if ($changes !== []) {
            $targetTask = $this->taskRepo->findById((string)$approval['task_id']);
            if ($targetTask === null) {
                throw new RuntimeException('Target work item no longer exists; cannot apply approval.', 404);
            }
        }

        $allowVettingTransition = false;
        if ($targetTask !== null) {
            $isCurrentlyVetting = (($targetTask['status_slug'] ?? '') === 'vetting')
                || (($targetTask['metadata']['vetting_status'] ?? '') === 'pending');
            $proposedStatus = array_key_exists('status_slug', $changes)
                ? strtolower(trim((string)$changes['status_slug']))
                : (string)$targetTask['status_slug'];

            if ($isCurrentlyVetting && $proposedStatus !== 'vetting') {
                if (!$this->isPrivilegedProjectReviewer((string)$approval['project_id'], $reviewer)) {
                    throw new RuntimeException(
                        'Forbidden: Only System Admins or Project Owners/Admins can approve transitions out of the Vetting Queue.',
                        403
                    );
                }
                $meta = (array)($targetTask['metadata'] ?? []);
                $meta['vetting_status'] = 'approved';
                $meta['vetted_by'] = (string)$reviewer['id'];
                $meta['vetted_at'] = gmdate('Y-m-d H:i:s');
                $changes['metadata'] = $meta;
                $allowVettingTransition = true;
            }
        }

        $decided = $this->govRepo->decideApproval($approvalId, 'approved', (string)$reviewer['id'], $reason);
        if ($decided === null) {
            throw new RuntimeException('Approval request is no longer pending.', 409);
        }

        $updatedTask = null;
        if ($changes !== []) {
            $updatedTask = $this->taskRepo->update((string)$approval['task_id'], $changes, null, $allowVettingTransition);
        }

        if ($this->notifService !== null) {
            $this->notifService->notify(
                (string)$approval['requester_id'],
                (string)$approval['requester_type'],
                (string)$approval['project_id'],
                (string)$approval['task_id'],
                'approval_decided',
                'Approval Granted',
                $reason ? ('Approved: ' . $reason) : ('Approved proposal: ' . $approval['summary']),
                (string)$reviewer['id'],
                'human'
            );
        }

        return ['approval' => $decided, 'updated_task' => $updatedTask];
    }

    /**
     * Human-only rejection with mandatory reason.
     *
     * @param array<string, mixed> $reviewer
     * @return array<string, mixed>
     */
    public function reject(string $approvalId, array $reviewer, string $reason): array
    {
        $reason = trim($reason);
        if ($reason === '') {
            throw new InvalidArgumentException('A rejection reason is required.', 422);
        }

        $approval = $this->assertHumanCanDecide($approvalId, $reviewer);
        $decided = $this->govRepo->decideApproval($approvalId, 'rejected', (string)$reviewer['id'], $reason);
        if ($decided === null) {
            throw new RuntimeException('Approval request is no longer pending.', 409);
        }

        if ($this->notifService !== null) {
            $this->notifService->notify(
                (string)$approval['requester_id'],
                (string)$approval['requester_type'],
                (string)$approval['project_id'],
                (string)$approval['task_id'],
                'approval_decided',
                'Approval Rejected',
                'Rejected: ' . $reason,
                (string)$reviewer['id'],
                'human'
            );
        }

        return $decided;
    }

    /**
     * @param array<string, mixed> $reviewer
     * @return array<string, mixed>
     */
    private function assertHumanCanDecide(string $approvalId, array $reviewer): array
    {
        if (!empty($reviewer['is_agent'])) {
            throw new RuntimeException('Forbidden: AI agents cannot approve or reject Human-in-the-Loop gates.', 403);
        }

        $approval = $this->govRepo->findApprovalById($approvalId);
        if ($approval === null) {
            throw new RuntimeException('Approval request not found.', 404);
        }
        if (($approval['status'] ?? '') !== 'pending') {
            throw new RuntimeException('Approval request has already been decided.', 409);
        }
        if ((string)$approval['requester_id'] === (string)($reviewer['id'] ?? '')) {
            throw new RuntimeException('Forbidden: Separation of duties prevents self-approval.', 403);
        }

        return $approval;
    }

    /**
     * Check whether a human reviewer holds System Admin or Project Owner/Admin authority.
     *
     * @param array<string, mixed> $reviewer
     */
    private function isPrivilegedProjectReviewer(string $projectId, array $reviewer): bool
    {
        if (!empty($reviewer['is_agent'])) {
            return false;
        }
        $roles = (array)($reviewer['roles'] ?? []);
        if (in_array('SuperAdmin', $roles, true) || in_array('Admin', $roles, true)) {
            return true;
        }
        $project = $this->projectRepo->findById($projectId);
        if ($project === null) {
            return false;
        }
        $reviewerId = (string)($reviewer['id'] ?? '');
        if ($reviewerId !== '' && (string)($project['owner_id'] ?? '') === $reviewerId) {
            return true;
        }
        $membership = $this->projectRepo->getMember($projectId, $reviewerId);
        return $membership !== null && in_array((string)($membership['role'] ?? ''), ['owner', 'admin'], true);
    }
}
