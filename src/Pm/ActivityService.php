<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Database\Database;

/**
 * Unified PM Activity Stream & Principal Resolver Service
 *
 * Records every human and AI agent action (REST UI, API, MCP, imports, leases, approvals)
 * into pm_activity_events with structured field-level diffs and friendly actor labels.
 */
class ActivityService
{
    private CollaborationRepository $collabRepo;
    private ?Database $db;

    public function __construct(?CollaborationRepository $collabRepo = null, ?Database $db = null)
    {
        $this->db = $db;
        $this->collabRepo = $collabRepo ?? new CollaborationRepository($db);
    }

    /**
     * Record an activity event safely without disrupting the caller on storage errors.
     *
     * @param array<string, mixed> $actor
     * @param array<string, mixed> $payload
     * @return array<string, mixed>|null
     */
    public function record(
        string $projectId,
        ?string $taskId,
        array $actor,
        string $eventType,
        string $summary,
        array $payload = []
    ): ?array {
        $actorId = (string)($actor['id'] ?? 'system');
        $isAgent = !empty($actor['is_agent']) || ($actor['role'] ?? '') === 'agent' || str_starts_with($actorId, 'agt_');
        $actorType = $isAgent ? 'agent' : 'human';
        $actorName = trim((string)($actor['name'] ?? $actor['display_name'] ?? $actor['username'] ?? $actor['agent_slug'] ?? ''));
        if ($actorName === '') {
            $actorName = $actorId;
        }

        $enrichedPayload = array_merge($payload, [
            'actor_name' => $actorName,
            'actor_type' => $actorType,
        ]);

        try {
            return $this->collabRepo->createActivity([
                'project_id' => $projectId,
                'task_id' => $taskId,
                'actor_id' => $actorId,
                'actor_type' => $actorType,
                'event_type' => $eventType,
                'summary' => $summary,
                'payload' => $enrichedPayload,
            ]);
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Compute structured field-level diffs between before and after task snapshots.
     *
     * @param array<string, mixed> $before
     * @param array<string, mixed> $after
     * @return array{changes: array<int, array{field: string, from: mixed, to: mixed, label: string}>, summary: string}
     */
    public static function diffTaskChanges(array $before, array $after): array
    {
        $changes = [];
        $scalarFields = [
            'status_slug' => 'status',
            'priority' => 'priority',
            'item_type' => 'type',
            'assignee_id' => 'assignee',
            'story_points' => 'points',
            'start_date' => 'start date',
            'due_date' => 'due date',
            'progress_pct' => '% complete',
            'estimated_hours' => 'est. hours',
            'sprint_id' => 'sprint',
            'parent_id' => 'parent',
            'title' => 'title',
        ];

        foreach ($scalarFields as $key => $label) {
            $old = $before[$key] ?? null;
            $new = $after[$key] ?? null;
            $oldNorm = ($old === '' || $old === null) ? null : (string)$old;
            $newNorm = ($new === '' || $new === null) ? null : (string)$new;
            if ($oldNorm !== $newNorm) {
                $fromText = $oldNorm ?? 'none';
                $toText = $newNorm ?? 'none';
                if ($key === 'title') {
                    $desc = 'renamed title';
                } else {
                    $desc = "{$label}: {$fromText} -> {$toText}";
                }
                $changes[] = [
                    'field' => $key,
                    'from' => $oldNorm,
                    'to' => $newNorm,
                    'label' => $desc,
                ];
            }
        }

        $oldLabels = array_values((array)($before['labels'] ?? []));
        $newLabels = array_values((array)($after['labels'] ?? []));
        sort($oldLabels);
        sort($newLabels);
        if ($oldLabels !== $newLabels) {
            $changes[] = [
                'field' => 'labels',
                'from' => $oldLabels,
                'to' => $newLabels,
                'label' => 'labels updated (' . ($newLabels === [] ? 'cleared' : implode(', ', $newLabels)) . ')',
            ];
        }

        if ((string)($before['description'] ?? '') !== (string)($after['description'] ?? '')) {
            $changes[] = [
                'field' => 'description',
                'from' => null,
                'to' => null,
                'label' => 'description updated',
            ];
        }

        $oldAc = (string)($before['acceptance_criteria'] ?? '');
        $newAc = (string)($after['acceptance_criteria'] ?? '');
        if ($oldAc !== $newAc) {
            $checked = preg_match_all('/^\s*-\s*\[[xX]\]/m', $newAc);
            $unchecked = preg_match_all('/^\s*-\s*\[\s\]/m', $newAc);
            $totalChecks = (int)$checked + (int)$unchecked;
            $acLabel = $totalChecks > 0
                ? "checklist updated ({$checked}/{$totalChecks} done)"
                : 'acceptance criteria updated';
            $changes[] = [
                'field' => 'acceptance_criteria',
                'from' => null,
                'to' => null,
                'label' => $acLabel,
            ];
        }

        $parts = array_map(static fn(array $c): string => $c['label'], $changes);
        $summary = $parts === [] ? 'Updated work item' : implode('; ', array_slice($parts, 0, 4));
        if (count($parts) > 4) {
            $summary .= ' (+' . (count($parts) - 4) . ' more)';
        }

        return [
            'changes' => $changes,
            'summary' => $summary,
        ];
    }

    /**
     * Resolve all known assignees (project human members + active AI agents) with human-readable labels.
     *
     * @return array{
     *   humans: array<int, array{id: string, name: string, role: string, type: string}>,
     *   agents: array<int, array{id: string, name: string, slug: string, type: string, is_member: bool}>,
     *   labels: array<string, string>
     * }
     */
    public static function resolveProjectAssignees(ProjectRepository $projectRepo, ?Database $db, string $projectId): array
    {
        $members = $projectRepo->getMembers($projectId);
        $userNames = [];

        if ($db !== null && $db->isAlive()) {
            try {
                if ($db->getDriver() === 'mongodb') {
                    foreach ($db->mongoFind('users', []) as $u) {
                        $uid = (string)($u['id'] ?? $u['_id'] ?? '');
                        $uname = trim((string)($u['name'] ?? $u['username'] ?? ''));
                        if ($uid !== '' && $uname !== '') {
                            $userNames[$uid] = $uname;
                        }
                    }
                } else {
                    foreach ($db->fetchAll('SELECT id, username, name FROM users LIMIT 200') as $u) {
                        $uid = (string)($u['id'] ?? '');
                        $uname = trim((string)($u['name'] ?? $u['username'] ?? ''));
                        if ($uid !== '' && $uname !== '') {
                            $userNames[$uid] = $uname;
                        }
                    }
                }
            } catch (\Throwable) {
                // Fallback to member IDs
            }
        }

        $humans = [];
        $agentMemberIds = [];
        $labels = [];

        foreach ($members as $m) {
            $uid = (string)($m['user_id'] ?? '');
            $mType = strtolower((string)($m['member_type'] ?? 'human'));
            if ($uid === '') {
                continue;
            }
            if ($mType === 'agent' || str_starts_with($uid, 'agt_')) {
                $agentMemberIds[$uid] = true;
                continue;
            }
            $displayName = $userNames[$uid] ?? $uid;
            $humans[$uid] = [
                'id' => $uid,
                'name' => $displayName,
                'role' => (string)($m['role'] ?? 'member'),
                'type' => 'human',
            ];
            $labels[$uid] = $displayName;
        }

        // Include any additional known users from the system not yet in members? Keep scoped to project members + owner.
        $agents = [];
        $agentRepo = new AgentRepository($db);
        foreach ($agentRepo->listAgents() as $ag) {
            if (($ag['status'] ?? 'active') !== 'active') {
                continue;
            }
            $aid = (string)($ag['id'] ?? '');
            if ($aid === '') {
                continue;
            }
            $aName = trim((string)($ag['name'] ?? $ag['slug'] ?? $aid));
            $aSlug = trim((string)($ag['slug'] ?? ''));
            $agents[] = [
                'id' => $aid,
                'name' => $aName,
                'slug' => $aSlug,
                'type' => 'agent',
                'is_member' => isset($agentMemberIds[$aid]),
            ];
            $labels[$aid] = $aName . ' [AI]';
        }

        return [
            'humans' => array_values($humans),
            'agents' => $agents,
            'labels' => $labels,
        ];
    }
}
