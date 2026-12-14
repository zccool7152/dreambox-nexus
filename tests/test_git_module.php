<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

/**
 * Dreambox Nexus: Git Front End Module Automated QA Suite
 *
 * Covers:
 *  1. Migration 029_create_git_tables.sql on isolated SQLite DB (with foreign keys ON)
 *  2. GitRepositoryStore: AES-256-GCM secret encryption, zero raw secret exposure,
 *     private vs workspace RBAC visibility isolation, ownership guards, soft-delete scrubbing
 *  3. ProviderRegistry, GitHubProvider, GenericGitProvider & GitUrlValidator:
 *     provider resolution, enterprise URL resolution, unsafe URL/flag injection rejection
 *  4. GitMirrorService: real temp local git repo in /tmp (2 commits, branch, tag, nested file),
 *     syncMirror(), listRefs(), getCommits(), getTree(), getBlob(), getCommitDiff(),
 *     and path traversal rejection (../../etc/passwd)
 *  5. GitController: uniform JSON envelope (data, meta.trace_id, meta.timestamp, message),
 *     X-Trace-Id header, unauthenticated 401 rejection, missing-CSRF 419 rejection
 *  6. Static security checks on js/git.js and resources/views/git/index.php
 */

$baseDir = dirname(__DIR__);
require_once $baseDir . '/src/Core/Autoloader.php';
$autoloader = new \Nexus\Core\Autoloader($baseDir);
$autoloader->addNamespace('Nexus', $baseDir . '/src');
$autoloader->register();

use Nexus\Auth\Auth;
use Nexus\Auth\Rbac\RoleManager;
use Nexus\Core\Request;
use Nexus\Crypto\Crypto;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Git\GitController;
use Nexus\Git\GitMirrorService;
use Nexus\Git\GitRepositoryStore;
use Nexus\Git\GitUrlValidator;
use Nexus\Git\Providers\GenericGitProvider;
use Nexus\Git\Providers\GitHubProvider;
use Nexus\Git\Providers\ProviderRegistry;
use Nexus\Security\Csrf;
use Nexus\Security\Session;
use Nexus\View\View;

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
    if ($items === false) {
        return;
    }
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $path = $dir . '/' . $item;
        if (is_dir($path) && !is_link($path)) {
            $rmTree($path);
        } else {
            @chmod($path, 0600);
            @unlink($path);
        }
    }
    @rmdir($dir);
};

$runLocalGit = static function (array $args, string $cwd): string {
    $cmd = array_merge(['git'], $args);
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $env = [
        'PATH' => (string)(getenv('PATH') ?: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'),
        'HOME' => sys_get_temp_dir(),
        'GIT_TERMINAL_PROMPT' => '0',
        'GIT_AUTHOR_NAME' => 'Nexus QA',
        'GIT_AUTHOR_EMAIL' => 'qa@nexus.local',
        'GIT_COMMITTER_NAME' => 'Nexus QA',
        'GIT_COMMITTER_EMAIL' => 'qa@nexus.local',
    ];
    $proc = proc_open($cmd, $descriptors, $pipes, $cwd, $env);
    if (!is_resource($proc)) {
        throw new \RuntimeException('Failed to execute git in test setup.');
    }
    fclose($pipes[0]);
    $out = (string)stream_get_contents($pipes[1]);
    $err = (string)stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($proc);
    if ($code !== 0) {
        throw new \RuntimeException('git ' . implode(' ', $args) . ' failed: ' . trim($err));
    }
    return trim($out);
};

$tmpAuditFile = sys_get_temp_dir() . '/nexus_git_audit_' . bin2hex(random_bytes(6)) . '.json';
$tmpOriginDir = sys_get_temp_dir() . '/nexus_git_origin_' . bin2hex(random_bytes(6));
$tmpMirrorsRoot = sys_get_temp_dir() . '/nexus_git_mirrors_' . bin2hex(random_bytes(6));
$tmpStoreDir = sys_get_temp_dir() . '/nexus_git_store_' . bin2hex(random_bytes(6));

echo "\n\033[1;36m[Dreambox Nexus Git Front End — Automated QA Suite]\033[0m\n";

try {
    // ── 1. Migration 029_create_git_tables.sql on isolated SQLite DB ──────────
    echo "\n\033[1;37m[1] Database Migration (029_create_git_tables.sql)\033[0m\n";
    $migrationPath = $baseDir . '/database/migrations/029_create_git_tables.sql';
    $migration031Path = $baseDir . '/database/migrations/031_add_git_repository_sort_order.sql';
    $assert('Migration files 029 and 031 exist', is_file($migrationPath) && is_file($migration031Path));

    $hasPdoSqlite = in_array('sqlite', \PDO::getAvailableDrivers(), true);
    $db = new Database(['driver' => 'sqlite', 'database' => ':memory:']);
    $migrationSql = (string)file_get_contents($migrationPath) . "\n" . (string)file_get_contents($migration031Path);
    $tables = [];

    if ($hasPdoSqlite) {
        $migrated = false;
        try {
            $db->getPdo()->exec($migrationSql);
            $migrated = true;
        } catch (\Throwable $e) {
            $assert('Migration 029 executes cleanly on SQLite (PDO)', false, $e->getMessage());
        }
        if ($migrated) {
            $assert('Migration 029 executes cleanly on SQLite (PDO)', true);
            $tables = array_column(
                $db->fetchAll("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('git_connections', 'git_repositories')"),
                'name'
            );
        }
    } else {
        // Fallback: verify migration directly on SQLite3 via python3 when pdo_sqlite is not installed
        $pyScript = 'import json, sqlite3, sys; '
            . 'sql = open(sys.argv[1], "r", encoding="utf-8").read(); '
            . 'conn = sqlite3.connect(":memory:"); '
            . 'conn.execute("PRAGMA foreign_keys = ON;"); '
            . 'conn.executescript(sql); '
            . 'rows = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type=\'table\' AND name IN (\'git_connections\', \'git_repositories\')").fetchall()]; '
            . 'print(json.dumps(rows))';
        $proc = proc_open(['python3', '-c', $pyScript, $migrationPath], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        $pyOut = '';
        $pyErr = '';
        $pyExit = 1;
        if (is_resource($proc)) {
            fclose($pipes[0]);
            $pyOut = trim((string)stream_get_contents($pipes[1]));
            $pyErr = trim((string)stream_get_contents($pipes[2]));
            fclose($pipes[1]);
            fclose($pipes[2]);
            $pyExit = proc_close($proc);
        }
        $assert('Migration 029 executes cleanly on SQLite3 (PRAGMA foreign_keys = ON)', $pyExit === 0, $pyErr);
        $decodedTables = json_decode($pyOut, true);
        if (is_array($decodedTables)) {
            $tables = $decodedTables;
        }
    }

    $assert(
        'Both git_connections and git_repositories tables exist',
        in_array('git_connections', $tables, true) && in_array('git_repositories', $tables, true)
    );

    // ── 2. GitRepositoryStore: Encryption, Masking & RBAC Visibility ──────────
    echo "\n\033[1;37m[2] GitRepositoryStore (AES-256-GCM & RBAC Isolation)\033[0m\n";
    $testMasterKey = 'base64:' . base64_encode(random_bytes(32));
    $crypto = Crypto::fromMasterKey($testMasterKey, 'nexus-git-credentials-v1');
    $audit = new AuditLogger(null, $tmpAuditFile);
    $store = new GitRepositoryStore($db, $crypto, $audit, $tmpStoreDir);

    $userA = ['id' => 'usr_alpha_01', 'roles' => ['Developer']];
    $userB = ['id' => 'usr_bravo_02', 'roles' => ['Developer']];
    $adminUser = ['id' => 'usr_admin_00', 'roles' => ['SuperAdmin']];

    $rawSecret = 'ghp_SuperSecretTokenValue9876543210';
    $privConn = $store->createConnection($userA, [
        'label' => 'Alpha Private GitHub',
        'provider' => 'github',
        'base_url' => 'https://github.com',
        'auth_type' => 'pat',
        'username' => 'alpha-dev',
        'secret' => $rawSecret,
        'visibility' => 'private',
    ]);

    $assert('Connection created with gcon_ prefix and has_secret=true', str_starts_with($privConn['id'], 'gcon_') && $privConn['has_secret'] === true);
    $assert('Create response NEVER exposes raw secret or encrypted_secret', !array_key_exists('encrypted_secret', $privConn) && !str_contains((string)json_encode($privConn), $rawSecret));
    $assert('Create response masks secret_hint properly', is_string($privConn['secret_hint']) && str_contains($privConn['secret_hint'], '…') && str_ends_with($privConn['secret_hint'], '3210'));

    // Verify ciphertext at rest in storage is actually encrypted (not plaintext)
    $rawRow = null;
    if ($hasPdoSqlite) {
        $rawRow = $db->fetch('SELECT encrypted_secret FROM git_connections WHERE id = ?', [$privConn['id']]);
    } else {
        $storeFile = $tmpStoreDir . '/git_store.json';
        $storePayload = is_file($storeFile) ? json_decode((string)file_get_contents($storeFile), true) : null;
        foreach ((array)($storePayload['connections'] ?? []) as $item) {
            if (is_array($item) && ($item['id'] ?? '') === $privConn['id']) {
                $rawRow = $item;
                break;
            }
        }
    }
    $assert(
        'Storage persists AES-256-GCM ciphertext at rest (never plaintext secret)',
        is_array($rawRow)
        && is_string($rawRow['encrypted_secret'] ?? null)
        && $rawRow['encrypted_secret'] !== ''
        && !str_contains($rawRow['encrypted_secret'], $rawSecret)
    );

    // Verify owner can decrypt internally, while non-owner cannot
    $assert('Owner can decrypt stored secret internally', $store->getDecryptedSecret($privConn['id'], $userA, false) === $rawSecret);
    $assert('Other user CANNOT decrypt private connection secret', $store->getDecryptedSecret($privConn['id'], $userB, false) === null);

    // Create a workspace-visible connection owned by userA
    $wsConn = $store->createConnection($userA, [
        'label' => 'Shared Team GitLab',
        'provider' => 'gitlab',
        'base_url' => 'https://gitlab.com',
        'auth_type' => 'pat',
        'username' => 'team-bot',
        'secret' => 'glpat_SharedWorkspaceToken1234',
        'visibility' => 'workspace',
    ]);

    // RBAC Visibility checks: private vs workspace
    $userAList = $store->listConnections($userA, false);
    $userBList = $store->listConnections($userB, false);
    $adminList = $store->listConnections($adminUser, true);

    $assert('Owner (User A) sees both private and workspace connections', count($userAList) === 2);
    $assert('Other user (User B) sees ONLY workspace connection (private isolated)', count($userBList) === 1 && $userBList[0]['id'] === $wsConn['id']);
    $assert('Admin sees all connections', count($adminList) === 2);
    $assert('User B getConnection() returns null for User A private connection', $store->getConnection($privConn['id'], $userB, false) === null);
    $assert('User B getConnection() returns workspace connection without raw secret', $store->getConnection($wsConn['id'], $userB, false) !== null && !str_contains((string)json_encode($userBList), 'glpat_SharedWorkspaceToken1234'));

    // Ownership modification guard: User B cannot update or delete User A's workspace connection
    $blockedModify = false;
    try {
        $store->updateConnection($wsConn['id'], $userB, ['label' => 'Hijacked'], false);
    } catch (\RuntimeException) {
        $blockedModify = true;
    }
    $assert('Non-owner User B blocked from modifying User A workspace connection', $blockedModify);

    // Soft-delete scrubs encrypted_secret from storage
    $assert('Owner User A can soft-delete private connection', $store->deleteConnection($privConn['id'], $userA, false) === true);
    $scrubbedRow = null;
    if ($hasPdoSqlite) {
        $scrubbedRow = $db->fetch('SELECT encrypted_secret, secret_hint, deleted_at FROM git_connections WHERE id = ?', [$privConn['id']]);
    } else {
        $storeFile = $tmpStoreDir . '/git_store.json';
        $storePayload = is_file($storeFile) ? json_decode((string)file_get_contents($storeFile), true) : null;
        foreach ((array)($storePayload['connections'] ?? []) as $item) {
            if (is_array($item) && ($item['id'] ?? '') === $privConn['id']) {
                $scrubbedRow = $item;
                break;
            }
        }
    }
    $assert(
        'Soft-delete scrubs encrypted_secret & secret_hint and sets deleted_at',
        is_array($scrubbedRow) && ($scrubbedRow['encrypted_secret'] ?? null) === null && ($scrubbedRow['secret_hint'] ?? null) === null && ($scrubbedRow['deleted_at'] ?? null) !== null
    );

    // ── 3. ProviderRegistry, GitHubProvider, GenericGitProvider & URL Safety ──
    echo "\n\033[1;37m[3] ProviderRegistry & Unsafe Git URL Defense\033[0m\n";
    $mirrorForGeneric = new GitMirrorService($tmpMirrorsRoot, true);
    $ghProvider = new GitHubProvider();
    $genericProvider = new GenericGitProvider($mirrorForGeneric);
    $registry = new ProviderRegistry($ghProvider, $genericProvider);

    $assert('ProviderRegistry resolves github -> GitHubProvider', $registry->resolve('github') instanceof GitHubProvider && $registry->resolve('github')->supportsDiscovery() === true);
    $assert('ProviderRegistry resolves generic -> GenericGitProvider', $registry->resolve('generic') instanceof GenericGitProvider && $registry->resolve('generic')->supportsDiscovery() === false);
    $assert('ProviderRegistry resolves gitlab/gitea/bitbucket fallback to GenericGitProvider', $registry->resolve('gitlab') instanceof GenericGitProvider && $registry->resolve('gitea') instanceof GenericGitProvider && $registry->resolve('bitbucket') instanceof GenericGitProvider);

    $unknownRejected = false;
    try {
        $registry->resolve('nonexistent_host');
    } catch (\InvalidArgumentException) {
        $unknownRejected = true;
    }
    $assert('ProviderRegistry rejects unknown provider name', $unknownRejected);

    $assert(
        'GitHubProvider resolves github.com and Enterprise Server API base URLs',
        $ghProvider->resolveApiBase('https://github.com') === 'https://api.github.com'
        && $ghProvider->resolveApiBase('https://git.corp.example') === 'https://git.corp.example/api/v3'
    );

    $unsafeUrls = [
        'ext::sh -c id' => 'ext:: remote helper',
        'fd::17/foo' => 'fd:: remote helper',
        '-u/tmp/evil' => '-u flag injection',
        '--upload-pack=touch /tmp/pwned' => '--upload-pack flag injection',
        'file:///etc/passwd' => 'file:// scheme',
        "https://github.com/org/repo\n--evil" => 'newline injection',
        "https://github.com/org/repo\0.git" => 'null-byte injection',
        'http://127.0.0.1/internal/repo.git' => 'loopback SSRF IP',
        'https://169.254.169.254/latest/meta-data' => 'cloud metadata SSRF IP',
        'ssh://10.0.0.5/org/repo.git' => 'RFC1918 private SSRF IP',
        'https://localhost/org/repo.git' => 'localhost domain SSRF',
        'git@-evil.example:org/repo.git' => 'leading-hyphen SCP host',
    ];
    foreach ($unsafeUrls as $badUrl => $desc) {
        $rejected = false;
        try {
            GitUrlValidator::validateCloneUrl($badUrl, false);
        } catch (\InvalidArgumentException) {
            $rejected = true;
        }
        $assert("GitUrlValidator rejects unsafe URL ({$desc})", $rejected);
    }

    // Confirm local path is rejected when allowLocalPaths=false or outside allowedLocalRoots
    $localDisabledRejected = false;
    try {
        GitUrlValidator::validateCloneUrl($baseDir, false);
    } catch (\InvalidArgumentException) {
        $localDisabledRejected = true;
    }
    $assert('GitUrlValidator rejects local path when allowLocalPaths is disabled', $localDisabledRejected);

    $localOutsideRootRejected = false;
    try {
        GitUrlValidator::validateCloneUrl($baseDir, true, [sys_get_temp_dir()]);
    } catch (\InvalidArgumentException) {
        $localOutsideRootRejected = true;
    }
    $assert('GitUrlValidator rejects local path outside configured allowedLocalRoots', $localOutsideRootRejected);

    // Also confirm GenericGitProvider::verifyConnection rejects unsafe or cross-origin test_url cleanly
    $badProbe = $genericProvider->verifyConnection(['test_url' => 'ext::sh -c id']);
    $assert('GenericGitProvider::verifyConnection rejects ext:: test_url', $badProbe['ok'] === false);
    $crossOriginProbe = $genericProvider->verifyConnection([
        'base_url' => 'https://gitlab.com',
        'test_url' => 'https://attacker.example/repo.git',
    ]);
    $assert('GenericGitProvider::verifyConnection rejects cross-origin test_url', $crossOriginProbe['ok'] === false);

    // ── 4. GitMirrorService: End-to-End Local Git Repo Mirror & Inspection ───
    echo "\n\033[1;37m[4] GitMirrorService (Live Temp Git Repo Sync & Inspection)\033[0m\n";
    mkdir($tmpOriginDir, 0700, true);
    $runLocalGit(['init', '-b', 'main'], $tmpOriginDir);
    $runLocalGit(['config', 'user.name', 'Nexus QA'], $tmpOriginDir);
    $runLocalGit(['config', 'user.email', 'qa@nexus.local'], $tmpOriginDir);

    // Commit 1: README + nested file
    file_put_contents($tmpOriginDir . '/README.md', "# Nexus QA Repo\nInitial line.\n");
    mkdir($tmpOriginDir . '/src/nested', 0700, true);
    file_put_contents($tmpOriginDir . '/src/nested/hello.txt', "Hello from nested file!\nLine 2.\n");
    $runLocalGit(['add', '.'], $tmpOriginDir);
    $runLocalGit(['commit', '-m', 'Initial commit with nested file'], $tmpOriginDir);
    $runLocalGit(['tag', '-a', 'v1.0.0', '-m', 'Release v1.0.0'], $tmpOriginDir);

    // Feature branch
    $runLocalGit(['checkout', '-b', 'feature/qa-branch'], $tmpOriginDir);
    file_put_contents($tmpOriginDir . '/branch.txt', "Branch artifact\n");
    $runLocalGit(['add', 'branch.txt'], $tmpOriginDir);
    $runLocalGit(['commit', '-m', 'Add feature branch file'], $tmpOriginDir);

    // Back to main + Commit 2
    $runLocalGit(['checkout', 'main'], $tmpOriginDir);
    file_put_contents($tmpOriginDir . '/README.md', "# Nexus QA Repo\nInitial line.\nSecond commit update.\n");
    $runLocalGit(['add', 'README.md'], $tmpOriginDir);
    $runLocalGit(['commit', '-m', 'Update README on main'], $tmpOriginDir);
    $headSha = $runLocalGit(['rev-parse', 'HEAD'], $tmpOriginDir);

    $mirrorService = new GitMirrorService($tmpMirrorsRoot, true);
    $repoId = 'grepo_qa_test_01';
    $syncMeta = $mirrorService->syncMirror($repoId, $tmpOriginDir);

    $assert(
        'syncMirror() clones bare mirror and detects default branch & HEAD commit',
        $mirrorService->mirrorExists($repoId)
        && $syncMeta['default_branch'] === 'main'
        && $syncMeta['head_commit_sha'] === $headSha
        && $syncMeta['head_commit_message'] === 'Update README on main'
    );

    // Verify 0700 permissions on mirrors root
    $rootPerms = fileperms($tmpMirrorsRoot) & 0777;
    $assert('Mirrors root directory has strict 0700 permissions', $rootPerms === 0700, sprintf('got %04o', $rootPerms));

    // listRefs()
    $refs = $mirrorService->listRefs($repoId);
    $branchNames = array_column($refs['branches'], 'name');
    $tagNames = array_column($refs['tags'], 'name');
    $assert(
        'listRefs() returns main, feature/qa-branch, and tag v1.0.0',
        $refs['default_branch'] === 'main'
        && in_array('main', $branchNames, true)
        && in_array('feature/qa-branch', $branchNames, true)
        && in_array('v1.0.0', $tagNames, true)
    );

    // getCommits()
    $commits = $mirrorService->getCommits($repoId, 'main', 10);
    $assert(
        'getCommits() returns 2 commits on main in reverse chronological order',
        count($commits) === 2
        && $commits[0]['sha'] === $headSha
        && $commits[0]['subject'] === 'Update README on main'
        && $commits[1]['subject'] === 'Initial commit with nested file'
    );

    // getTree() root & nested
    $rootTree = $mirrorService->getTree($repoId, 'main', '');
    $rootNames = array_column($rootTree['entries'], 'name');
    $assert('getTree() lists root entries (src dir + README.md)', in_array('src', $rootNames, true) && in_array('README.md', $rootNames, true));

    $nestedTree = $mirrorService->getTree($repoId, 'main', 'src/nested');
    $nestedNames = array_column($nestedTree['entries'], 'name');
    $assert('getTree() lists nested directory entries (hello.txt)', in_array('hello.txt', $nestedNames, true));

    // getBlob()
    $blob = $mirrorService->getBlob($repoId, 'main', 'src/nested/hello.txt');
    $assert(
        'getBlob() reads nested file content accurately',
        $blob['path'] === 'src/nested/hello.txt'
        && $blob['is_binary'] === false
        && str_contains((string)$blob['content'], 'Hello from nested file!')
    );

    // getCommitDiff()
    $diff = $mirrorService->getCommitDiff($repoId, $headSha);
    $assert(
        'getCommitDiff() returns commit metadata, stats, files, and unified diff',
        $diff['commit']['sha'] === $headSha
        && $diff['stats']['files_changed'] === 1
        && $diff['stats']['insertions'] >= 1
        && str_contains((string)$diff['diff'], '+Second commit update.')
    );

    // Path traversal rejection
    $treeTraversalBlocked = false;
    try {
        $mirrorService->getTree($repoId, 'main', '../../etc/passwd');
    } catch (\InvalidArgumentException) {
        $treeTraversalBlocked = true;
    }
    $assert('getTree() rejects path traversal (../../etc/passwd)', $treeTraversalBlocked);

    $blobTraversalBlocked = false;
    try {
        $mirrorService->getBlob($repoId, 'main', '../../etc/passwd');
    } catch (\InvalidArgumentException) {
        $blobTraversalBlocked = true;
    }
    $assert('getBlob() rejects path traversal (../../etc/passwd)', $blobTraversalBlocked);

    // Re-sync (fetch) + deleteMirror()
    $resyncMeta = $mirrorService->syncMirror($repoId, $tmpOriginDir);
    $assert('syncMirror() re-fetches existing bare mirror cleanly', $resyncMeta['head_commit_sha'] === $headSha);
    $assert('deleteMirror() removes mirror cleanly', $mirrorService->deleteMirror($repoId) === true && !$mirrorService->mirrorExists($repoId));

    // ── 5. GitController: Uniform Envelope, Auth & CSRF Enforcement ──────────
    echo "\n\033[1;37m[5] GitController (Envelope, Auth & CSRF Enforcement)\033[0m\n";
    $session = new Session($db);
    $csrf = new Csrf('test_git_csrf_secret_key_32_bytes!!');
    $roleMgr = new RoleManager(null);
    $fakeAuth = new class($session, new Hasher(), $db) extends Auth {
        public ?array $stubUser = null;
        public function user(Request $request): ?array
        {
            return $this->stubUser;
        }
    };

    $controller = new GitController(
        $store,
        $mirrorService,
        $registry,
        $fakeAuth,
        $roleMgr,
        new View($baseDir . '/resources/views'),
        $csrf,
        $session,
        $audit
    );

    // Unauthenticated API call -> 401 with standard envelope & X-Trace-Id
    $fakeAuth->stubUser = null;
    $unauthRes = $controller->listConnections(new Request('GET', '/api/v1/git/connections'));
    $unauthBody = json_decode($unauthRes->getBody(), true);
    $assert(
        'Unauthenticated GET /api/v1/git/connections returns 401 with uniform envelope & X-Trace-Id',
        $unauthRes->getStatusCode() === 401
        && isset($unauthBody['meta']['trace_id'], $unauthBody['meta']['timestamp'], $unauthBody['message'])
        && array_key_exists('data', $unauthBody)
        && $unauthRes->getHeader('X-Trace-Id', '') !== ''
    );

    // Session-cookie user WITHOUT CSRF token -> 419 on POST
    $fakeAuth->stubUser = ['id' => 'usr_alpha_01', 'roles' => ['Developer'], 'guard' => 'session'];
    $noCsrfReq = new Request('POST', '/api/v1/git/connections', [], [], [
        'label' => 'No CSRF Attempt',
        'provider' => 'github',
    ]);
    $noCsrfRes = $controller->createConnection($noCsrfReq);
    $noCsrfBody = json_decode($noCsrfRes->getBody(), true);
    $assert(
        'Session-authenticated POST without CSRF token returns 419 with uniform envelope',
        $noCsrfRes->getStatusCode() === 419
        && isset($noCsrfBody['meta']['trace_id'], $noCsrfBody['meta']['timestamp'], $noCsrfBody['message'])
    );

    // Non-owner User B blocked from verifying User A's workspace connection (F-03)
    $fakeAuth->stubUser = ['id' => 'usr_bravo_02', 'roles' => ['Developer'], 'guard' => 'bearer'];
    $unauthVerifyRes = $controller->verifyConnection(
        new Request('POST', '/api/v1/git/connections/' . $wsConn['id'] . '/verify', [], [], [
            'test_url' => 'https://attacker.example/steal.git',
        ]),
        $wsConn['id']
    );
    $assert('Non-owner User B gets 403 verifying User A workspace connection (F-03)', $unauthVerifyRes->getStatusCode() === 403);

    // Owner blocked from passing cross-origin test_url to verifyConnection (F-03)
    $fakeAuth->stubUser = ['id' => 'usr_alpha_01', 'roles' => ['Developer'], 'guard' => 'bearer'];
    $crossOriginVerifyRes = $controller->verifyConnection(
        new Request('POST', '/api/v1/git/connections/' . $wsConn['id'] . '/verify', [], [], [
            'test_url' => 'https://attacker.example/steal.git',
        ]),
        $wsConn['id']
    );
    $assert('Owner gets 422 when verifyConnection test_url mismatches connection base_url (F-03)', $crossOriginVerifyRes->getStatusCode() === 422);

    // Linking a workspace connection to mismatched host or mismatched provider is rejected (F-03)
    $fakeAuth->stubUser = ['id' => 'usr_bravo_02', 'roles' => ['Developer'], 'guard' => 'bearer'];
    $mismatchHostRepoRes = $controller->createRepository(new Request('POST', '/api/v1/git/repositories', [], [], [
        'connection_id' => $wsConn['id'],
        'remote_url' => 'https://github.com/org/repo.git',
        'provider' => 'gitlab',
    ]));
    $mismatchProvRepoRes = $controller->createRepository(new Request('POST', '/api/v1/git/repositories', [], [], [
        'connection_id' => $wsConn['id'],
        'remote_url' => 'https://gitlab.com/org/repo.git',
        'provider' => 'generic',
    ]));
    $assert(
        'createRepository rejects mismatched connection host or provider override (F-03)',
        $mismatchHostRepoRes->getStatusCode() === 422 && $mismatchProvRepoRes->getStatusCode() === 422
    );

    // Non-admin Developer blocked from mirroring local filesystem paths (F-04)
    $fakeAuth->stubUser = ['id' => 'usr_alpha_01', 'roles' => ['Developer'], 'guard' => 'bearer'];
    $nonAdminLocalRes = $controller->createRepository(new Request('POST', '/api/v1/git/repositories', [], [], [
        'remote_url' => $tmpOriginDir,
        'name' => 'non-admin-local-attempt',
        'provider' => 'generic',
        'visibility' => 'private',
    ]));
    $assert('Non-admin Developer blocked from creating local-path Git repository (F-04)', $nonAdminLocalRes->getStatusCode() === 422);

    // Bearer-authenticated SystemAdmin -> 201 on POST /api/v1/git/repositories (allowlisted local path) + sync + inspect
    $fakeAuth->stubUser = ['id' => 'usr_alpha_01', 'roles' => ['SuperAdmin'], 'guard' => 'bearer'];
    $createRepoReq = new Request('POST', '/api/v1/git/repositories', [], [], [
        'remote_url' => $tmpOriginDir,
        'name' => 'qa-controller-repo',
        'provider' => 'generic',
        'visibility' => 'private',
        'auto_sync' => true,
    ]);
    $createRepoRes = $controller->createRepository($createRepoReq);
    $createRepoBody = json_decode($createRepoRes->getBody(), true);
    $createdRepoId = (string)($createRepoBody['data']['repository']['id'] ?? '');
    $assert(
        'POST /api/v1/git/repositories (auto_sync=true) returns 201 with synced repo & uniform envelope',
        $createRepoRes->getStatusCode() === 201
        && $createdRepoId !== ''
        && ($createRepoBody['data']['repository']['sync_status'] ?? '') === 'synced'
        && isset($createRepoBody['meta']['trace_id'], $createRepoBody['meta']['timestamp'], $createRepoBody['message'])
        && $createRepoRes->getHeader('X-Trace-Id', '') !== ''
    );

    // Verify User B cannot access User A's private repository via controller (404)
    $fakeAuth->stubUser = ['id' => 'usr_bravo_02', 'roles' => ['Developer'], 'guard' => 'bearer'];
    $idorRes = $controller->listRefs(new Request('GET', '/api/v1/git/repositories/' . $createdRepoId . '/refs'), $createdRepoId);
    $assert('Private repository IDOR blocked via controller (User B gets 404)', $idorRes->getStatusCode() === 404);

    // Reorder repositories (401, 419, 422, and 200 persistence)
    $fakeAuth->stubUser = ['id' => 'usr_alpha_01', 'roles' => ['SuperAdmin'], 'guard' => 'bearer'];
    $secondRepoRes = $controller->createRepository(new Request('POST', '/api/v1/git/repositories', [], [], [
        'remote_url' => $tmpOriginDir,
        'name' => 'qa-controller-repo-two',
        'provider' => 'generic',
        'visibility' => 'private',
    ]));
    $secondRepoBody = json_decode($secondRepoRes->getBody(), true);
    $secondRepoId = (string)($secondRepoBody['data']['repository']['id'] ?? '');

    $fakeAuth->stubUser = null;
    $unauthReorder = $controller->reorderRepositories(new Request('PUT', '/api/v1/git/repositories/reorder', [], [], [
        'repository_ids' => [$secondRepoId, $createdRepoId],
    ]));
    $fakeAuth->stubUser = ['id' => 'usr_alpha_01', 'roles' => ['Developer'], 'guard' => 'session'];
    $noCsrfReorder = $controller->reorderRepositories(new Request('PUT', '/api/v1/git/repositories/reorder', [], [], [
        'repository_ids' => [$secondRepoId, $createdRepoId],
    ]));
    $fakeAuth->stubUser = ['id' => 'usr_alpha_01', 'roles' => ['Developer'], 'guard' => 'bearer'];
    $invalidReorder = $controller->reorderRepositories(new Request('PUT', '/api/v1/git/repositories/reorder', [], [], [
        'repository_ids' => [],
    ]));
    $reorderRes = $controller->reorderRepositories(new Request('PUT', '/api/v1/git/repositories/reorder', [], [], [
        'repository_ids' => [$secondRepoId, $createdRepoId],
    ]));
    $reorderBody = json_decode($reorderRes->getBody(), true);
    $relistedRes = $controller->listRepositories(new Request('GET', '/api/v1/git/repositories'));
    $relistedBody = json_decode($relistedRes->getBody(), true);
    $relistedIds = array_column($relistedBody['data']['repositories'] ?? [], 'id');
    $secondPos = array_search($secondRepoId, $relistedIds, true);
    $firstPos = array_search($createdRepoId, $relistedIds, true);

    $assert(
        'PUT /api/v1/git/repositories/reorder enforces 401/419/422 and persists new sort_order on reload',
        $unauthReorder->getStatusCode() === 401
        && $noCsrfReorder->getStatusCode() === 419
        && $invalidReorder->getStatusCode() === 422
        && $reorderRes->getStatusCode() === 200
        && isset($reorderBody['meta']['trace_id'], $reorderBody['meta']['timestamp'], $reorderBody['message'])
        && is_int($secondPos) && is_int($firstPos) && $secondPos < $firstPos
    );

    // Cleanup controller-created mirrors
    $fakeAuth->stubUser = ['id' => 'usr_alpha_01', 'roles' => ['Developer'], 'guard' => 'bearer'];
    $controller->deleteRepository(new Request('DELETE', '/api/v1/git/repositories/' . $secondRepoId), $secondRepoId);
    $delRepoRes = $controller->deleteRepository(new Request('DELETE', '/api/v1/git/repositories/' . $createdRepoId), $createdRepoId);
    $assert('DELETE /api/v1/git/repositories/{id} returns 200 and cleans up mirror', $delRepoRes->getStatusCode() === 200 && !$mirrorService->mirrorExists($createdRepoId));

    // Verify AuditLogger hash chain integrity
    $chain = $audit->verifyChain();
    $assert('AuditLogger cryptographic hash chain intact after Git operations', !empty($chain['intact']) && (int)($chain['total_verified'] ?? 0) >= 3);

    // ── 6. Static Security & Contract Checks (Frontend + OpenAPI + Bridge) ───
    echo "\n\033[1;37m[6] Static Security, CSP & OpenAPI Contract Checks\033[0m\n";
    $gitJsPath = $baseDir . '/js/git.js';
    $gitViewPath = $baseDir . '/resources/views/git/index.php';
    $gitCssPath = $baseDir . '/css/git.css';
    $gitBridgePath = $baseDir . '/git/index.php';

    $assert('Frontend assets & route bridge exist (git.js, git.css, git/index.php, views/git/index.php)', is_file($gitJsPath) && is_file($gitViewPath) && is_file($gitCssPath) && is_file($gitBridgePath));

    $gitJs = (string)file_get_contents($gitJsPath);
    $gitView = (string)file_get_contents($gitViewPath);

    $dangerousJsPattern = '/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|\beval\s*\(|\bnew\s+Function\s*\(/';
    $assert('js/git.js has zero innerHTML/outerHTML/insertAdjacentHTML/eval/new Function usage', preg_match($dangerousJsPattern, $gitJs) === 0);
    $assert('js/git.js sends X-CSRF-Token header on mutations', str_contains($gitJs, 'X-CSRF-Token'));
    $assert(
        'resources/views/git/index.php has zero innerHTML/eval, zero inline style=, and uses CSP nonce',
        preg_match($dangerousJsPattern, $gitView) === 0
        && !preg_match('/\sstyle\s*=/i', $gitView)
        && !str_contains($gitView, '<style')
        && str_contains($gitView, 'nonce="')
    );

    $openapi = (string)file_get_contents($baseDir . '/docs/openapi.yaml');
    $assert(
        'docs/openapi.yaml documents /api/v1/git/* endpoints',
        str_contains($openapi, '/api/v1/git/connections:')
        && str_contains($openapi, '/api/v1/git/repositories:')
        && str_contains($openapi, '/api/v1/git/repositories/{id}/sync:')
        && str_contains($openapi, '/api/v1/git/repositories/{id}/commits/{sha}/diff:')
        && str_contains($openapi, '/api/v1/pm/tasks/{id}/branch:')
    );

    // ── 7. PM <-> Git Workspace Integration & Ticket Branch Creation ─────────
    echo "\n\033[1;37m[7] PM <-> Git Linking & Ticket Branch Creation\033[0m\n";
    $tmpPmDir = sys_get_temp_dir() . '/nexus_pm_git_test_' . bin2hex(random_bytes(5));
    $tmpBareRemoteDir = sys_get_temp_dir() . '/nexus_git_bare_remote_' . bin2hex(random_bytes(5)) . '.git';
    try {
        $pmProjRepo = new \Nexus\Pm\ProjectRepository(null, $tmpPmDir);
        $pmTaskRepo = new \Nexus\Pm\TaskRepository(null, $tmpPmDir);

        $linkedProj = $pmProjRepo->create([
            'project_key' => 'GITPM',
            'name' => 'Git-Linked PM Workspace',
            'visibility' => 'private',
            'git_repo_id' => 'grepo_linked_001',
        ], 'usr_pm_owner');
        $assert('ProjectRepository::create() persists and hydrates git_repo_id', ($linkedProj['git_repo_id'] ?? null) === 'grepo_linked_001');

        $reloadedProj = $pmProjRepo->findById((string)$linkedProj['id']);
        $assert('ProjectRepository::findById() returns linked git_repo_id', ($reloadedProj['git_repo_id'] ?? null) === 'grepo_linked_001');

        $unlinkedProj = $pmProjRepo->update((string)$linkedProj['id'], ['git_repo_id' => null]);
        $assert('ProjectRepository::update() can unlink git_repo_id', ($unlinkedProj['git_repo_id'] ?? null) === null);

        $pmTask = $pmTaskRepo->create((string)$linkedProj['id'], 'GITPM', [
            'title' => 'Build OAuth callback handler',
            'item_type' => 'story',
            'priority' => 'high',
        ], 'usr_pm_owner');
        $ticketId = (string)$pmTask['task_key'];
        $assert('TaskRepository::create() generates Ticket ID (GITPM-1) usable as branch name', $ticketId === 'GITPM-1');

        // Create a bare remote repo from $tmpOriginDir so we can test pushing a new ticket branch
        $runLocalGit(['clone', '--bare', $tmpOriginDir, $tmpBareRemoteDir], sys_get_temp_dir());
        $branchRes = $mirrorService->createRemoteBranch('grepo_pm_branch_01', $tmpBareRemoteDir, $ticketId, 'main');
        $assert(
            'GitMirrorService::createRemoteBranch() creates and pushes ticket branch (GITPM-1) to remote',
            $branchRes['created'] === true
            && $branchRes['already_exists'] === false
            && $branchRes['branch'] === 'GITPM-1'
            && $branchRes['sha'] === $headSha
        );

        // Verify remote actually has refs/heads/GITPM-1
        $remoteCheck = $runLocalGit(['show-ref', '--verify', 'refs/heads/' . $ticketId], $tmpBareRemoteDir);
        $assert('Remote bare repository contains pushed branch refs/heads/GITPM-1', str_contains($remoteCheck, $headSha));

        // Idempotent second call
        $branchRes2 = $mirrorService->createRemoteBranch('grepo_pm_branch_01', $tmpBareRemoteDir, $ticketId, 'main');
        $assert(
            'GitMirrorService::createRemoteBranch() handles existing branch idempotently',
            $branchRes2['created'] === false && $branchRes2['already_exists'] === true && $branchRes2['branch'] === 'GITPM-1'
        );

        // Persist branch metadata on the ticket
        $updatedTask = $pmTaskRepo->update((string)$pmTask['id'], [
            'git_branch' => $ticketId,
            'git_branch_info' => [
                'branch' => $ticketId,
                'base_branch' => 'main',
                'sha' => $headSha,
                'repo_id' => 'grepo_pm_branch_01',
            ],
        ]);
        $reloadedTask = $pmTaskRepo->findById((string)$pmTask['id']);
        $assert(
            'TaskRepository persists and hydrates git_branch & git_branch_info',
            ($updatedTask['git_branch'] ?? null) === 'GITPM-1'
            && ($reloadedTask['git_branch'] ?? null) === 'GITPM-1'
            && ($reloadedTask['git_branch_info']['sha'] ?? null) === $headSha
        );

        // Static security check on pm-board.js & pm-projects.js
        $pmBoardJs = (string)file_get_contents($baseDir . '/js/pm-board.js');
        $pmProjJs = (string)file_get_contents($baseDir . '/js/pm-projects.js');
        $assert(
            'pm-board.js and pm-projects.js maintain zero innerHTML/eval/new Function',
            preg_match($dangerousJsPattern, $pmBoardJs) === 0 && preg_match($dangerousJsPattern, $pmProjJs) === 0
        );
    } finally {
        $rmTree($tmpPmDir);
        $rmTree($tmpBareRemoteDir);
    }

    // ── 9. F-24 Regression: Leading-Dash Remote Default Branch Argument Injection Defense ──
    echo "\n\033[1;37m[9] F-24 Regression (Leading-Dash Remote Default Branch Defense)\033[0m\n";
    $tmpEvilOriginDir = sys_get_temp_dir() . '/nexus_git_f24_origin_' . bin2hex(random_bytes(6));
    $evilOutputProbe = sys_get_temp_dir() . '/nexus_git_f24_probe_' . bin2hex(random_bytes(6)) . '.txt';
    $evilBranchName = '--output=' . $evilOutputProbe;
    try {
        mkdir($tmpEvilOriginDir, 0700, true);
        $runLocalGit(['init', '-b', 'main'], $tmpEvilOriginDir);
        $runLocalGit(['config', 'user.name', 'Nexus QA'], $tmpEvilOriginDir);
        $runLocalGit(['config', 'user.email', 'qa@nexus.local'], $tmpEvilOriginDir);
        file_put_contents($tmpEvilOriginDir . '/README.md', "F-24 regression test\n");
        $runLocalGit(['add', 'README.md'], $tmpEvilOriginDir);
        $runLocalGit(['commit', '-m', 'F-24 initial commit'], $tmpEvilOriginDir);
        $evilHeadSha = $runLocalGit(['rev-parse', 'HEAD'], $tmpEvilOriginDir);

        // Create a leading-dash branch name as the sole branch and point HEAD to it
        $runLocalGit(['update-ref', 'refs/heads/' . $evilBranchName, $evilHeadSha], $tmpEvilOriginDir);
        $runLocalGit(['symbolic-ref', 'HEAD', 'refs/heads/' . $evilBranchName], $tmpEvilOriginDir);
        $runLocalGit(['update-ref', '-d', 'refs/heads/main'], $tmpEvilOriginDir);

        $evilSync = $mirrorService->syncMirror('grepo_f24_evil_01', $tmpEvilOriginDir);
        $assert(
            'syncMirror() rejects leading-dash remote default branch and never executes --output flag',
            $evilSync['default_branch'] === null
            && $evilSync['head_commit_sha'] === $evilHeadSha
            && !file_exists($evilOutputProbe)
        );

        $evilCommits = $mirrorService->getCommits('grepo_f24_evil_01', null, 5);
        $assert(
            'getCommits() safely falls back to HEAD without creating --output target file',
            count($evilCommits) === 1
            && $evilCommits[0]['sha'] === $evilHeadSha
            && !file_exists($evilOutputProbe)
        );

        $explicitDashRejected = false;
        try {
            $mirrorService->getCommits('grepo_f24_evil_01', $evilBranchName, 5);
        } catch (\InvalidArgumentException) {
            $explicitDashRejected = true;
        }
        $assert('getCommits() rejects explicit leading-dash ref argument', $explicitDashRejected && !file_exists($evilOutputProbe));
    } finally {
        $rmTree($tmpEvilOriginDir);
        @unlink($evilOutputProbe);
    }
} finally {
    $rmTree($tmpOriginDir);
    $rmTree($tmpMirrorsRoot);
    $rmTree($tmpStoreDir);
    @unlink($tmpAuditFile);
    @unlink($tmpAuditFile . '.lock');
}

echo "\n  Git Module QA Tests: \033[0;32m{$passed} Passed\033[0m | \033[0;31m{$failed} Failed\033[0m\n";
exit($failed > 0 ? 1 : 0);
