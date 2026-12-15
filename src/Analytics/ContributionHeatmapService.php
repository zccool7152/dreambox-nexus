<?php
declare(strict_types=1);

namespace Nexus\Analytics;

use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use Nexus\Cache\Cache;
use Nexus\Git\GitMirrorService;
use Nexus\Git\GitRepositoryStore;
use Nexus\Git\GitUrlValidator;
use Nexus\Pm\CollaborationRepository;
use Nexus\Pm\GovernanceRepository;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskRepository;
use RuntimeException;

/**
 * Combined Nexus Contribution Activity Heatmap Service
 *
 * Aggregates 52-53 week rolling daily contribution counts across:
 * - Git commits (synced bare mirrors via GitMirrorService)
 * - PM tasks & collaboration activity (TaskRepository & CollaborationRepository)
 * - Logged engineering time & AI agent runs (GovernanceRepository)
 *
 * Enforces strict RBAC scoping on authenticated surfaces and zero-PII/zero-private-metadata
 * aggregate sanitization on the public portfolio endpoint.
 */
class ContributionHeatmapService
{
    public const VALID_SOURCES = ['all', 'git', 'pm', 'time_ai'];
    public const CACHE_TTL_SECONDS = 120;

    private ?GitRepositoryStore $gitStore;
    private ?GitMirrorService $gitMirror;
    private ?ProjectRepository $projectRepo;
    private ?TaskRepository $taskRepo;
    private ?CollaborationRepository $collabRepo;
    private ?GovernanceRepository $govRepo;
    private ?Cache $cache;

    public function __construct(
        ?GitRepositoryStore $gitStore = null,
        ?GitMirrorService $gitMirror = null,
        ?ProjectRepository $projectRepo = null,
        ?TaskRepository $taskRepo = null,
        ?CollaborationRepository $collabRepo = null,
        ?GovernanceRepository $govRepo = null,
        ?Cache $cache = null
    ) {
        $this->gitStore = $gitStore;
        $this->gitMirror = $gitMirror;
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
        $this->collabRepo = $collabRepo;
        $this->govRepo = $govRepo;
        $this->cache = $cache;
    }

    /**
     * Public Portfolio (/): strictly sanitized public-safe aggregate counts only.
     *
     * @return array<string, mixed>
     */
    public function buildPortfolioHeatmap(?string $endDate = null): array
    {
        $resolvedEnd = $this->resolveEndDate($endDate);
        $cacheKey = 'nx_hm_portfolio_' . $resolvedEnd;
        if ($this->cache !== null) {
            $cached = $this->cache->get($cacheKey);
            if (is_array($cached)) {
                return $cached;
            }
        }

        $gitCounts = [];
        if ($this->gitStore !== null && $this->gitMirror !== null) {
            try {
                foreach ($this->gitStore->listWorkspaceRepositories() as $repo) {
                    $repoId = (string)($repo['id'] ?? '');
                    if ($repoId === '' || !$this->gitMirror->mirrorExists($repoId)) {
                        continue;
                    }
                    $this->mergeCounts($gitCounts, $this->gitMirror->getCommitActivityByDay($repoId, 375));
                }
            } catch (\Throwable) {
                // Gracefully degrade if git tables/mirrors are unavailable
            }
        }

        $pmCounts = [];
        if ($this->projectRepo !== null && $this->taskRepo !== null) {
            try {
                foreach ($this->projectRepo->listPublicProjects() as $proj) {
                    $pid = (string)($proj['id'] ?? '');
                    if ($pid === '') {
                        continue;
                    }
                    $this->accumulatePmProject($pmCounts, $pid, null);
                }
            } catch (\Throwable) {
                // Gracefully degrade if PM tables are unavailable
            }
        }

        $payload = $this->buildGridPayload(
            'portfolio',
            true,
            'all',
            $resolvedEnd,
            $gitCounts,
            $pmCounts,
            [],
            ['public_aggregate']
        );

        if ($this->cache !== null) {
            $this->cache->put($cacheKey, $payload, self::CACHE_TTL_SECONDS);
        }

        return $payload;
    }

    /**
     * Git Workspace (/git): workspace-wide or single-repo/ref contribution heatmap.
     *
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    public function buildGitHeatmap(
        array $user,
        bool $isAdmin,
        ?string $repoId = null,
        ?string $ref = null,
        string $source = 'all',
        ?string $endDate = null
    ): array {
        $source = $this->normalizeSource($source);
        $resolvedEnd = $this->resolveEndDate($endDate);
        $repoId = $repoId !== null ? trim($repoId) : '';
        $ref = $ref !== null ? trim($ref) : '';

        if ($ref !== '') {
            $ref = GitUrlValidator::validateRef($ref);
        }

        $userId = (string)($user['id'] ?? '');
        $cacheKey = 'nx_hm_git_' . sha1($userId . '|' . ($isAdmin ? '1' : '0') . '|' . $repoId . '|' . $ref . '|' . $source . '|' . $resolvedEnd);
        if ($this->cache !== null) {
            $cached = $this->cache->get($cacheKey);
            if (is_array($cached)) {
                return $cached;
            }
        }

        $repos = [];
        if ($this->gitStore !== null) {
            if ($repoId !== '') {
                if (!$this->gitStore->repositoryExists($repoId)) {
                    throw new RuntimeException('Git repository not found.', 404);
                }
                $repo = $this->gitStore->getRepository($repoId, $user, $isAdmin);
                if ($repo === null) {
                    throw new RuntimeException('Forbidden: You do not have access to this repository.', 403);
                }
                $repos = [$repo];
            } else {
                $repos = $this->gitStore->listRepositories($user, $isAdmin);
            }
        } elseif ($repoId !== '') {
            throw new RuntimeException('Git repository not found.', 404);
        }

        $gitCounts = [];
        if ($this->gitMirror !== null) {
            foreach ($repos as $repo) {
                $rid = (string)($repo['id'] ?? '');
                if ($rid === '' || !$this->gitMirror->mirrorExists($rid)) {
                    continue;
                }
                $targetRef = ($repoId !== '' && $ref !== '') ? $ref : null;
                $this->mergeCounts($gitCounts, $this->gitMirror->getCommitActivityByDay($rid, 375, $targetRef));
            }
        }

        $pmCounts = [];
        $timeAiCounts = [];
        if ($this->projectRepo !== null) {
            $accessibleProjects = $this->projectRepo->listAccessible($user, $isAdmin);
            foreach ($accessibleProjects as $proj) {
                if ($repoId !== '' && (string)($proj['git_repo_id'] ?? '') !== $repoId) {
                    continue;
                }
                $pid = (string)($proj['id'] ?? '');
                if ($pid === '') {
                    continue;
                }
                $this->accumulatePmProject($pmCounts, $pid, null);
                $this->accumulateTimeAndAiProject($timeAiCounts, $pid, null);
            }
        }

        $payload = $this->buildGridPayload(
            'git',
            false,
            $source,
            $resolvedEnd,
            $gitCounts,
            $pmCounts,
            $timeAiCounts,
            ['git_commits', 'pm_tasks_comments', 'time_and_ai']
        );

        if ($this->cache !== null) {
            $this->cache->put($cacheKey, $payload, self::CACHE_TTL_SECONDS);
        }

        return $payload;
    }

    /**
     * Project Hub (/projects/dashboard & /projects/reports): accessible workspace delivery activity.
     *
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    public function buildPmHeatmap(
        array $user,
        bool $isAdmin,
        ?string $projectId = null,
        string $source = 'all',
        ?string $endDate = null
    ): array {
        $source = $this->normalizeSource($source);
        $resolvedEnd = $this->resolveEndDate($endDate);
        $projectId = $projectId !== null ? trim($projectId) : '';
        $userId = (string)($user['id'] ?? '');

        $cacheKey = 'nx_hm_pm_' . sha1($userId . '|' . ($isAdmin ? '1' : '0') . '|' . $projectId . '|' . $source . '|' . $resolvedEnd);
        if ($this->cache !== null) {
            $cached = $this->cache->get($cacheKey);
            if (is_array($cached)) {
                return $cached;
            }
        }

        $accessibleProjects = $this->projectRepo !== null ? $this->projectRepo->listAccessible($user, $isAdmin) : [];
        $scopedProjects = $accessibleProjects;

        if ($projectId !== '') {
            if ($this->projectRepo === null || $this->projectRepo->findById($projectId) === null) {
                throw new RuntimeException('Project not found.', 404);
            }
            $matched = array_values(array_filter(
                $accessibleProjects,
                static fn(array $p): bool => (string)($p['id'] ?? '') === $projectId
            ));
            if ($matched === []) {
                throw new RuntimeException('Forbidden: No access to target project.', 403);
            }
            $scopedProjects = $matched;
        }

        $pmCounts = [];
        $timeAiCounts = [];
        $linkedRepoIds = [];

        foreach ($scopedProjects as $proj) {
            $pid = (string)($proj['id'] ?? '');
            if ($pid === '') {
                continue;
            }
            $this->accumulatePmProject($pmCounts, $pid, null);
            $this->accumulateTimeAndAiProject($timeAiCounts, $pid, null);
            $linkedRepo = trim((string)($proj['git_repo_id'] ?? ''));
            if ($linkedRepo !== '') {
                $linkedRepoIds[$linkedRepo] = true;
            }
        }

        $gitCounts = [];
        if ($this->gitStore !== null && $this->gitMirror !== null) {
            $accessibleRepos = $this->gitStore->listRepositories($user, $isAdmin);
            foreach ($accessibleRepos as $repo) {
                $rid = (string)($repo['id'] ?? '');
                if ($rid === '' || !$this->gitMirror->mirrorExists($rid)) {
                    continue;
                }
                if ($projectId !== '' && !isset($linkedRepoIds[$rid])) {
                    continue;
                }
                $this->mergeCounts($gitCounts, $this->gitMirror->getCommitActivityByDay($rid, 375));
            }
        }

        $payload = $this->buildGridPayload(
            'pm',
            false,
            $source,
            $resolvedEnd,
            $gitCounts,
            $pmCounts,
            $timeAiCounts,
            ['git_commits', 'pm_tasks_comments', 'time_and_ai']
        );

        if ($this->cache !== null) {
            $this->cache->put($cacheKey, $payload, self::CACHE_TTL_SECONDS);
        }

        return $payload;
    }

    /**
     * Account & Profile (/account): personal activity strictly scoped to the authenticated user.
     *
     * @param array<string, mixed> $user
     * @return array<string, mixed>
     */
    public function buildAccountHeatmap(
        array $user,
        bool $isAdmin,
        string $source = 'all',
        ?string $endDate = null
    ): array {
        $source = $this->normalizeSource($source);
        $resolvedEnd = $this->resolveEndDate($endDate);
        $userId = (string)($user['id'] ?? '');
        $userEmail = strtolower(trim((string)($user['email'] ?? '')));

        $cacheKey = 'nx_hm_acct_' . sha1($userId . '|' . $userEmail . '|' . ($isAdmin ? '1' : '0') . '|' . $source . '|' . $resolvedEnd);
        if ($this->cache !== null) {
            $cached = $this->cache->get($cacheKey);
            if (is_array($cached)) {
                return $cached;
            }
        }

        $gitCounts = [];
        if ($userEmail !== '' && $this->gitStore !== null && $this->gitMirror !== null) {
            foreach ($this->gitStore->listRepositories($user, $isAdmin) as $repo) {
                $rid = (string)($repo['id'] ?? '');
                if ($rid === '' || !$this->gitMirror->mirrorExists($rid)) {
                    continue;
                }
                $this->mergeCounts(
                    $gitCounts,
                    $this->gitMirror->getCommitActivityByDay($rid, 375, null, [$userEmail])
                );
            }
        }

        $pmCounts = [];
        $timeAiCounts = [];
        if ($userId !== '' && $this->projectRepo !== null) {
            foreach ($this->projectRepo->listAccessible($user, $isAdmin) as $proj) {
                $pid = (string)($proj['id'] ?? '');
                if ($pid === '') {
                    continue;
                }
                $this->accumulatePmProject($pmCounts, $pid, $userId);
                $this->accumulateTimeAndAiProject($timeAiCounts, $pid, $userId);
            }
        }

        $payload = $this->buildGridPayload(
            'account',
            false,
            $source,
            $resolvedEnd,
            $gitCounts,
            $pmCounts,
            $timeAiCounts,
            ['git_commits', 'pm_tasks_comments', 'time_and_ai']
        );

        if ($this->cache !== null) {
            $this->cache->put($cacheKey, $payload, self::CACHE_TTL_SECONDS);
        }

        return $payload;
    }

    /**
     * @param array<string, int> $pmCounts
     */
    private function accumulatePmProject(array &$pmCounts, string $projectId, ?string $actorFilter): void
    {
        if ($this->taskRepo !== null) {
            $tasks = $this->taskRepo->listByProject($projectId, [], 500, 0)['tasks'] ?? [];
            foreach ($tasks as $t) {
                $assigneeId = (string)($t['assignee_id'] ?? '');
                $reporterId = (string)($t['reporter_id'] ?? '');
                if ($actorFilter !== null && $assigneeId !== $actorFilter && $reporterId !== $actorFilter) {
                    continue;
                }
                $created = $this->extractDate((string)($t['created_at'] ?? ''));
                if ($created !== null) {
                    $pmCounts[$created] = ($pmCounts[$created] ?? 0) + 1;
                }
                $slug = strtolower((string)($t['status_slug'] ?? ''));
                if (in_array($slug, ['done', 'completed', 'closed'], true)) {
                    $completed = $this->extractDate((string)($t['completed_at'] ?? $t['updated_at'] ?? ''));
                    if ($completed !== null) {
                        $pmCounts[$completed] = ($pmCounts[$completed] ?? 0) + 1;
                    }
                }
            }
        }

        if ($this->collabRepo !== null) {
            $events = $this->collabRepo->listActivityByProject($projectId, 200);
            foreach ($events as $ev) {
                if ($actorFilter !== null && (string)($ev['actor_id'] ?? '') !== $actorFilter) {
                    continue;
                }
                $d = $this->extractDate((string)($ev['created_at'] ?? ''));
                if ($d !== null) {
                    $pmCounts[$d] = ($pmCounts[$d] ?? 0) + 1;
                }
            }
        }
    }

    /**
     * @param array<string, int> $timeAiCounts
     */
    private function accumulateTimeAndAiProject(array &$timeAiCounts, string $projectId, ?string $actorFilter): void
    {
        if ($this->govRepo === null) {
            return;
        }

        foreach ($this->govRepo->listTimeEntriesByProject($projectId) as $te) {
            if ($actorFilter !== null && (string)($te['actor_id'] ?? '') !== $actorFilter) {
                continue;
            }
            $d = $this->extractDate((string)($te['logged_date'] ?? $te['created_at'] ?? ''));
            if ($d !== null) {
                $timeAiCounts[$d] = ($timeAiCounts[$d] ?? 0) + 1;
            }
        }

        foreach ($this->govRepo->listAgentUsageByProject($projectId) as $au) {
            $auActor = (string)($au['actor_id'] ?? $au['user_id'] ?? '');
            if ($actorFilter !== null && $auActor !== $actorFilter) {
                continue;
            }
            $d = $this->extractDate((string)($au['created_at'] ?? ''));
            if ($d !== null) {
                $timeAiCounts[$d] = ($timeAiCounts[$d] ?? 0) + 1;
            }
        }
    }

    /**
     * @param array<string, int> $gitCounts
     * @param array<string, int> $pmCounts
     * @param array<string, int> $timeAiCounts
     * @param string[] $sourcesIncluded
     * @return array<string, mixed>
     */
    private function buildGridPayload(
        string $scope,
        bool $publicOnly,
        string $source,
        string $endDate,
        array $gitCounts,
        array $pmCounts,
        array $timeAiCounts,
        array $sourcesIncluded
    ): array {
        $tz = new DateTimeZone('UTC');
        $endDt = new DateTimeImmutable($endDate, $tz);
        $endDow = (int)$endDt->format('w'); // 0 (Sun) .. 6 (Sat)
        $startDt = $endDt->modify('-' . (52 * 7 + $endDow) . ' days');

        $rawDays = [];
        $maxCount = 0;
        $total = 0;
        $activeDays = 0;

        for ($cursor = $startDt; $cursor <= $endDt; $cursor = $cursor->modify('+1 day')) {
            $iso = $cursor->format('Y-m-d');
            $g = (int)($gitCounts[$iso] ?? 0);
            $p = (int)($pmCounts[$iso] ?? 0);
            $ta = (int)($timeAiCounts[$iso] ?? 0);

            $count = match ($source) {
                'git' => $g,
                'pm' => $p,
                'time_ai' => $ta,
                default => $g + $p + $ta,
            };

            if ($count > $maxCount) {
                $maxCount = $count;
            }
            if ($count > 0) {
                $activeDays++;
            }
            $total += $count;

            $rawDays[] = [
                'date' => $iso,
                'count' => $count,
                'git' => $g,
                'pm' => $p,
                'time_ai' => $ta,
            ];
        }

        $days = [];
        $longestStreak = 0;
        $runningStreak = 0;

        foreach ($rawDays as $entry) {
            $c = $entry['count'];
            if ($c > 0) {
                $runningStreak++;
                if ($runningStreak > $longestStreak) {
                    $longestStreak = $runningStreak;
                }
            } else {
                $runningStreak = 0;
            }

            $dayRecord = [
                'date' => $entry['date'],
                'count' => $c,
                'level' => $this->computeLevel($c, $maxCount),
            ];
            if (!$publicOnly) {
                $dayRecord['breakdown'] = [
                    'git' => $entry['git'],
                    'pm' => $entry['pm'],
                    'time_ai' => $entry['time_ai'],
                ];
            }
            $days[] = $dayRecord;
        }

        $currentStreak = 0;
        $n = count($rawDays);
        if ($n > 0) {
            $idx = $n - 1;
            if ($rawDays[$idx]['count'] === 0 && $n > 1 && $rawDays[$idx - 1]['count'] > 0) {
                $idx--;
            }
            while ($idx >= 0 && $rawDays[$idx]['count'] > 0) {
                $currentStreak++;
                $idx--;
            }
        }

        return [
            'scope' => $scope,
            'public_only' => $publicOnly,
            'source' => $source,
            'start_date' => $startDt->format('Y-m-d'),
            'end_date' => $endDt->format('Y-m-d'),
            'sources_included' => $sourcesIncluded,
            'summary' => [
                'total' => $total,
                'active_days' => $activeDays,
                'max_count' => $maxCount,
                'current_streak' => $currentStreak,
                'longest_streak' => $longestStreak,
            ],
            'days' => $days,
        ];
    }

    private function computeLevel(int $count, int $maxCount): int
    {
        if ($count <= 0 || $maxCount <= 0) {
            return 0;
        }
        $ratio = $count / $maxCount;
        if ($ratio <= 0.25) {
            return 1;
        }
        if ($ratio <= 0.50) {
            return 2;
        }
        if ($ratio <= 0.75) {
            return 3;
        }
        return 4;
    }

    /**
     * @param array<string, int> $target
     * @param array<string, int> $incoming
     */
    private function mergeCounts(array &$target, array $incoming): void
    {
        foreach ($incoming as $date => $count) {
            $target[$date] = ($target[$date] ?? 0) + (int)$count;
        }
    }

    private function extractDate(string $raw): ?string
    {
        $sub = substr(trim($raw), 0, 10);
        return preg_match('/^\d{4}-\d{2}-\d{2}$/', $sub) === 1 ? $sub : null;
    }

    private function resolveEndDate(?string $endDate): string
    {
        $candidate = $endDate !== null ? trim($endDate) : '';
        if ($candidate !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $candidate) === 1) {
            $dt = DateTimeImmutable::createFromFormat('Y-m-d', $candidate, new DateTimeZone('UTC'));
            if ($dt !== false && $dt->format('Y-m-d') === $candidate) {
                return $candidate;
            }
        }
        return gmdate('Y-m-d');
    }

    private function normalizeSource(string $source): string
    {
        $norm = strtolower(trim($source));
        if ($norm === '') {
            return 'all';
        }
        if (!in_array($norm, self::VALID_SOURCES, true)) {
            throw new InvalidArgumentException('Invalid source filter. Allowed: all, git, pm, time_ai.', 422);
        }
        return $norm;
    }
}
