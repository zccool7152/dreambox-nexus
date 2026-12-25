<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Dreambox Nexus: Contribution Activity Heatmap QA Suite (NEXUS-52)
 *
 * Covers:
 *  1. Calendar shape (Sunday-aligned 53 weeks, quartile levels 0..4, streaks)
 *  2. Real temp Git bare mirror commit counting via GitMirrorService::getCommitActivityByDay
 *  3. Combined source filtering (all, git, pm, time_ai) across Git + PM + Time/AI
 *  4. Public Portfolio privacy guard (excludes private repos/projects, omits breakdown & PII)
 *  5. ContributionHeatmapController HTTP contract (200 envelope, 401, 403, 404, 422)
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

use Nexus\Analytics\ContributionHeatmapController;
use Nexus\Analytics\ContributionHeatmapService;
use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Cache\Cache;
use Nexus\Core\Request;
use Nexus\Crypto\Crypto;
use Nexus\Crypto\Hasher;
use Nexus\Git\GitMirrorService;
use Nexus\Git\GitRepositoryStore;
use Nexus\Pm\CollaborationRepository;
use Nexus\Pm\GovernanceRepository;
use Nexus\Pm\ProjectRepository;
use Nexus\Pm\TaskRepository;
use Nexus\Security\Session;

$passed = 0;
$failed = 0;
$assert = static function (string $label, bool $cond, string $detail = '') use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  \033[0;32m✔\033[0m {$label}\n";
    } else {
        $failed++;
        echo "  \033[0;31m✘\033[0m {$label}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
};

$rmTree = static function (string $dir) use (&$rmTree): void {
    if (!is_dir($dir)) {
        return;
    }
    $items = scandir($dir);
    if (!is_array($items)) {
        return;
    }
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $p = $dir . '/' . $item;
        if (is_dir($p) && !is_link($p)) {
            $rmTree($p);
        } else {
            @unlink($p);
        }
    }
    @rmdir($dir);
};

$runCmd = static function (array $cmd, ?string $cwd = null, array $env = []): array {
    $spec = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $proc = proc_open($cmd, $spec, $pipes, $cwd, $env === [] ? null : $env);
    if (!is_resource($proc)) {
        return ['code' => 1, 'out' => '', 'err' => 'proc_open failed'];
    }
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) ?: '';
    $err = stream_get_contents($pipes[2]) ?: '';
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($proc);
    return ['code' => $code, 'out' => $out, 'err' => $err];
};

$tmpRoot = sys_get_temp_dir() . '/nexus_hm_test_' . bin2hex(random_bytes(5));
$pmDir = $tmpRoot . '/pm';
$gitDir = $tmpRoot . '/git';
$mirrorsDir = $tmpRoot . '/mirrors';
$cacheDir = $tmpRoot . '/cache';
$srcRepoDir = $tmpRoot . '/src_repo';
$privSrcRepoDir = $tmpRoot . '/priv_src_repo';
mkdir($pmDir, 0700, true);
mkdir($gitDir, 0700, true);
mkdir($mirrorsDir, 0700, true);
mkdir($cacheDir, 0700, true);
mkdir($srcRepoDir, 0700, true);
mkdir($privSrcRepoDir, 0700, true);

try {
    echo "1. Setting up isolated Git bare mirrors and PM repositories\n";

    // Create real local git repo with commits from 2 synthetic authors
    $today = gmdate('Y-m-d');
    $yesterday = gmdate('Y-m-d', strtotime('-1 day'));
    $twoDaysAgo = gmdate('Y-m-d', strtotime('-2 days'));

    $gitInit = $runCmd(['git', 'init', '-b', 'main'], $srcRepoDir);
    if ($gitInit['code'] !== 0) {
        $runCmd(['git', 'init'], $srcRepoDir);
        $runCmd(['git', 'checkout', '-b', 'main'], $srcRepoDir);
    }
    $runCmd(['git', 'config', 'user.name', 'Alice Test'], $srcRepoDir);
    $runCmd(['git', 'config', 'user.email', 'alice.hm@example.com'], $srcRepoDir);

    file_put_contents($srcRepoDir . '/README.md', "v1\n");
    $runCmd(['git', 'add', 'README.md'], $srcRepoDir);
    $runCmd(['git', 'commit', '-m', 'Initial commit'], $srcRepoDir, [
        'GIT_AUTHOR_DATE' => $twoDaysAgo . 'T12:00:00Z',
        'GIT_COMMITTER_DATE' => $twoDaysAgo . 'T12:00:00Z',
        'GIT_AUTHOR_NAME' => 'Alice Test',
        'GIT_AUTHOR_EMAIL' => 'alice.hm@example.com',
    ]);

    file_put_contents($srcRepoDir . '/app.php', "<?php\n");
    $runCmd(['git', 'add', 'app.php'], $srcRepoDir);
    $runCmd(['git', 'commit', '-m', 'Add app.php'], $srcRepoDir, [
        'GIT_AUTHOR_DATE' => $today . 'T10:00:00Z',
        'GIT_COMMITTER_DATE' => $today . 'T10:00:00Z',
        'GIT_AUTHOR_NAME' => 'Alice Test',
        'GIT_AUTHOR_EMAIL' => 'alice.hm@example.com',
    ]);

    file_put_contents($srcRepoDir . '/app.php', "<?php\n// updated\n");
    $runCmd(['git', 'add', 'app.php'], $srcRepoDir);
    $runCmd(['git', 'commit', '-m', 'Bob update'], $srcRepoDir, [
        'GIT_AUTHOR_DATE' => $today . 'T14:00:00Z',
        'GIT_COMMITTER_DATE' => $today . 'T14:00:00Z',
        'GIT_AUTHOR_NAME' => 'Bob Test',
        'GIT_AUTHOR_EMAIL' => 'bob.hm@example.com',
    ]);

    // Private repo with commits that must NEVER appear on public portfolio
    $runCmd(['git', 'init'], $privSrcRepoDir);
    $runCmd(['git', 'config', 'user.name', 'Secret Author'], $privSrcRepoDir);
    $runCmd(['git', 'config', 'user.email', 'secret.hm@example.com'], $privSrcRepoDir);
    file_put_contents($privSrcRepoDir . '/secret.txt', "private\n");
    $runCmd(['git', 'add', 'secret.txt'], $privSrcRepoDir);
    $runCmd(['git', 'commit', '-m', 'Private commit'], $privSrcRepoDir, [
        'GIT_AUTHOR_DATE' => $yesterday . 'T11:00:00Z',
        'GIT_COMMITTER_DATE' => $yesterday . 'T11:00:00Z',
    ]);

    $crypto = Crypto::fromMasterKey('test-master-key-for-heatmap-suite-32bytes', 'nexus-git-test');
    $gitStore = new GitRepositoryStore(null, $crypto, null, $gitDir);
    $gitMirror = new GitMirrorService($mirrorsDir, true, 30, null, [$tmpRoot]);

    $alice = ['id' => 'usr_alice_hm', 'email' => 'alice.hm@example.com', 'roles' => ['Developer']];
    $bob = ['id' => 'usr_bob_hm', 'email' => 'bob.hm@example.com', 'roles' => ['Developer']];

    $wsRepo = $gitStore->createRepository($alice, [
        'name' => 'Workspace Repo',
        'remote_url' => $srcRepoDir,
        'visibility' => 'workspace',
        'default_branch' => 'main',
    ], true, true, [], [$tmpRoot]);
    $gitMirror->syncMirror($wsRepo['id'], $srcRepoDir);

    $privRepo = $gitStore->createRepository($bob, [
        'name' => 'Private Secret Repo',
        'remote_url' => $privSrcRepoDir,
        'visibility' => 'private',
        'default_branch' => 'master',
    ], true, true, [], [$tmpRoot]);
    $gitMirror->syncMirror($privRepo['id'], $privSrcRepoDir);

    $assert('Workspace mirror exists', $gitMirror->mirrorExists($wsRepo['id']));
    $allCommitsByDay = $gitMirror->getCommitActivityByDay($wsRepo['id'], 371);
    $assert('All-author commit count today is 2', ($allCommitsByDay[$today] ?? 0) === 2);
    $aliceCommitsByDay = $gitMirror->getCommitActivityByDay($wsRepo['id'], 371, null, ['alice.hm@example.com']);
    $assert('Alice-filtered commit count today is 1', ($aliceCommitsByDay[$today] ?? 0) === 1);
    $assert('Alice-filtered commit count 2 days ago is 1', ($aliceCommitsByDay[$twoDaysAgo] ?? 0) === 1);

    echo "2. Setting up PM projects, tasks, comments, time entries & AI usage\n";
    $projectRepo = new ProjectRepository(null, $pmDir);
    $taskRepo = new TaskRepository(null, $pmDir);
    $collabRepo = new CollaborationRepository(null, $pmDir);
    $govRepo = new GovernanceRepository(null, $pmDir);
    $cache = new Cache(null, $cacheDir);

    $pubProj = $projectRepo->create([
        'project_key' => 'PUBHM',
        'name' => 'Public Heatmap Project',
        'visibility' => 'public',
        'git_repo_id' => $wsRepo['id'],
    ], $alice['id']);

    $privProj = $projectRepo->create([
        'project_key' => 'PRVHM',
        'name' => 'Private Secret Project',
        'visibility' => 'private',
        'git_repo_id' => $privRepo['id'],
    ], $bob['id']);

    $pubTask = $taskRepo->create($pubProj['id'], 'PUBHM', [
        'title' => 'Public Task One',
        'status_slug' => 'done',
        'assignee_id' => $alice['id'],
    ], $alice['id']);

    $privTask = $taskRepo->create($privProj['id'], 'PRVHM', [
        'title' => 'Private Secret Task',
        'status_slug' => 'todo',
        'assignee_id' => $bob['id'],
    ], $bob['id']);

    $collabRepo->createActivity([
        'project_id' => $pubProj['id'],
        'task_id' => $pubTask['id'],
        'actor_id' => $alice['id'],
        'actor_type' => 'human',
        'event_type' => 'comment.created',
        'summary' => 'Commented on public task',
    ]);

    $govRepo->createTimeEntry([
        'project_id' => $pubProj['id'],
        'task_id' => $pubTask['id'],
        'actor_id' => $alice['id'],
        'minutes' => 45,
        'billable' => true,
        'logged_date' => $today,
    ]);

    $govRepo->createAgentUsage([
        'project_id' => $pubProj['id'],
        'task_id' => $pubTask['id'],
        'agent_id' => $alice['id'],
        'actor_id' => $alice['id'],
        'model' => 'native-agent',
        'total_tokens' => 1200,
        'cost_usd' => 0.01,
    ]);

    $service = new ContributionHeatmapService(
        $gitStore,
        $gitMirror,
        $projectRepo,
        $taskRepo,
        $collabRepo,
        $govRepo,
        $cache
    );

    echo "3. Testing calendar shape, source filtering, and streaks\n";
    $gitAll = $service->buildGitHeatmap($alice, false, null, null, 'all', $today);
    $assert('Calendar days count is between 365 and 371', count($gitAll['days']) >= 365 && count($gitAll['days']) <= 371);
    $assert('Start date is Sunday (w=0)', (new DateTimeImmutable($gitAll['start_date'], new DateTimeZone('UTC')))->format('w') === '0');
    $assert('End date matches requested today', $gitAll['end_date'] === $today);

    $todayRec = null;
    foreach ($gitAll['days'] as $d) {
        if ($d['date'] === $today) {
            $todayRec = $d;
            break;
        }
    }
    $assert('Today record exists with breakdown', $todayRec !== null && isset($todayRec['breakdown']));
    $assert('Today Git count is 2', ($todayRec['breakdown']['git'] ?? -1) === 2);
    $assert('Today PM count >= 2 (task created + done + activity)', ($todayRec['breakdown']['pm'] ?? 0) >= 2);
    $assert('Today Time/AI count is 2', ($todayRec['breakdown']['time_ai'] ?? -1) === 2);
    $assert('Longest streak >= 1', ($gitAll['summary']['longest_streak'] ?? 0) >= 1);

    $gitOnly = $service->buildGitHeatmap($alice, false, null, null, 'git', $today);
    $assert('Source=git total matches 3 commits in workspace repo', ($gitOnly['summary']['total'] ?? -1) === 3);

    $timeAiOnly = $service->buildPmHeatmap($alice, false, $pubProj['id'], 'time_ai', $today);
    $assert('Source=time_ai total matches 2 entries', ($timeAiOnly['summary']['total'] ?? -1) === 2);

    $acctAll = $service->buildAccountHeatmap($alice, false, 'all', $today);
    $assert('Account scope is account', $acctAll['scope'] === 'account');
    $acctGit = $service->buildAccountHeatmap($alice, false, 'git', $today);
    $assert('Account git filter excludes Bob commit (total=2)', ($acctGit['summary']['total'] ?? -1) === 2);

    echo "4. Testing Public Portfolio Zero-Trust privacy boundary\n";
    $portfolio = $service->buildPortfolioHeatmap($today);
    $assert('Portfolio public_only flag is true', ($portfolio['public_only'] ?? false) === true);
    $assert('Portfolio sources_included is [public_aggregate]', ($portfolio['sources_included'] ?? []) === ['public_aggregate']);
    $hasBreakdown = false;
    $yesterdayCount = -1;
    foreach ($portfolio['days'] as $pd) {
        if (array_key_exists('breakdown', $pd)) {
            $hasBreakdown = true;
        }
        if ($pd['date'] === $yesterday) {
            $yesterdayCount = (int)$pd['count'];
        }
    }
    $assert('Portfolio days omit breakdown', $hasBreakdown === false);
    $assert('Portfolio excludes private repo commit on yesterday', $yesterdayCount === 0);
    $serializedPortfolio = json_encode($portfolio) ?: '';
    $assert('Portfolio JSON leaks zero private titles/emails/repo names',
        !str_contains($serializedPortfolio, 'Private Secret')
        && !str_contains($serializedPortfolio, 'alice.hm@example.com')
        && !str_contains($serializedPortfolio, 'secret.hm@example.com')
    );

    echo "5. Testing ContributionHeatmapController HTTP contracts\n";
    $session = new Session(null);
    $auth = new Auth($session, new Hasher(), null);
    $roleMgr = new RoleManager(null);
    $controller = new ContributionHeatmapController($service, $auth, $roleMgr);

    $pubReq = new Request('GET', '/api/v1/portfolio/activity/heatmap');
    $pubRes = $controller->portfolioHeatmap($pubReq);
    $pubBody = json_decode($pubRes->getBody(), true);
    $assert('Public portfolio endpoint returns 200', $pubRes->getStatusCode() === 200);
    $assert('Public portfolio envelope has meta.trace_id and data.days',
        isset($pubBody['meta']['trace_id'], $pubBody['meta']['timestamp'], $pubBody['data']['days'])
    );
    $assert('X-Trace-Id header is present', ($pubRes->getHeaders()['X-Trace-Id'] ?? '') !== '');

    $unauthGitRes = $controller->gitHeatmap(new Request('GET', '/api/v1/git/activity/heatmap'));
    $assert('Unauthenticated /api/v1/git/activity/heatmap returns 401', $unauthGitRes->getStatusCode() === 401);

    $unauthPmRes = $controller->pmHeatmap(new Request('GET', '/api/v1/pm/analytics/heatmap'));
    $assert('Unauthenticated /api/v1/pm/analytics/heatmap returns 401', $unauthPmRes->getStatusCode() === 401);

    $unauthAcctRes = $controller->accountHeatmap(new Request('GET', '/api/v1/account/activity/heatmap'));
    $assert('Unauthenticated /api/v1/account/activity/heatmap returns 401', $unauthAcctRes->getStatusCode() === 401);

    // Authenticated controller via anonymous Auth stub
    $authAlice = new class($session, new Hasher(), $alice) extends Auth {
        private array $u;
        public function __construct(Session $s, Hasher $h, array $u) { parent::__construct($s, $h, null); $this->u = $u; }
        public function user(?Request $request = null): ?array { return $this->u; }
    };
    $authController = new ContributionHeatmapController($service, $authAlice, $roleMgr);

    $badSrcRes = $authController->gitHeatmap(new Request('GET', '/api/v1/git/activity/heatmap', [], ['source' => 'invalid']));
    $assert('Invalid source query returns 422', $badSrcRes->getStatusCode() === 422);

    $missingRepoRes = $authController->gitHeatmap(new Request('GET', '/api/v1/git/activity/heatmap', [], ['repo_id' => 'repo_missing_999']));
    $assert('Missing repo_id returns 404', $missingRepoRes->getStatusCode() === 404);

    $forbRepoRes = $authController->gitHeatmap(new Request('GET', '/api/v1/git/activity/heatmap', [], ['repo_id' => $privRepo['id']]));
    $assert('Forbidden private repo_id returns 403', $forbRepoRes->getStatusCode() === 403);

    $forbProjRes = $authController->pmHeatmap(new Request('GET', '/api/v1/pm/analytics/heatmap', [], ['project_id' => $privProj['id']]));
    $assert('Forbidden private project_id returns 403', $forbProjRes->getStatusCode() === 403);

    $okAcctRes = $authController->accountHeatmap(new Request('GET', '/api/v1/account/activity/heatmap', [], ['source' => 'all']));
    $assert('Authenticated account heatmap returns 200', $okAcctRes->getStatusCode() === 200);

    echo "6. Testing honeycomb SVG hexagon markup, JS renderer, and ocean-blue/cyan CSS tokens\n";
    $partialSrc = file_get_contents($baseDir . '/resources/views/partials/contribution_heatmap.php') ?: '';
    $jsSrc = file_get_contents($baseDir . '/js/nexus-heatmap.js') ?: '';
    $cssSrc = file_get_contents($baseDir . '/css/theme.css') ?: '';

    $assert('Partial renders hexagonal SVG legend markup for levels 0..4',
        str_contains($partialSrc, 'nx-hm-hex-svg')
        && str_contains($partialSrc, 'nx-hm-hex-poly')
        && str_contains($partialSrc, '$hmLvl = 0; $hmLvl <= 4')
    );
    $assert('JS creates SVG hexagon polygons via createElementNS without innerHTML',
        str_contains($jsSrc, "document.createElementNS(SVG_NS, 'polygon')")
        && str_contains($jsSrc, "cell.setAttribute('data-stagger', '1')")
        && !preg_match('/\.innerHTML\s*=/', $jsSrc)
    );
    $assert('CSS defines ocean-blue/cyan heatmap tokens for light and dark themes plus stagger rule',
        str_contains($cssSrc, '--nx-hm-l3: #0369a1;')
        && str_contains($cssSrc, '--nx-hm-l4: #1d4ed8;')
        && str_contains($cssSrc, '--nx-hm-l3: #38bdf8;')
        && str_contains($cssSrc, '.nx-hm-cell[data-stagger="1"]')
    );

} finally {
    $rmTree($tmpRoot);
}

echo "\nSummary: {$passed} passed, {$failed} failed\n";
exit($failed > 0 ? 1 : 0);
