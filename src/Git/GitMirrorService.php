<?php
declare(strict_types=1);

namespace Nexus\Git;

use InvalidArgumentException;
use Nexus\Core\Env;
use RuntimeException;

/**
 * Hardened Bare Git Mirror & Repository Inspection Service
 *
 * Manages bare mirrors under storage/app/private/git_mirrors/{id}.git (0700 perms).
 * All git CLI commands execute via proc_open with strict argv arrays (never shell
 * interpolation), GIT_TERMINAL_PROMPT=0, strict protocol allowlists, and ephemeral
 * 0600 credential files cleaned up in finally blocks so secrets never appear in
 * process argv, environment variables, or .git/config.
 */
class GitMirrorService
{
    private string $mirrorsRoot;
    private bool $allowLocalPaths;
    /** @var string[] */
    private array $allowedLocalRoots;
    private int $commandTimeoutSeconds;
    private string $gitBin;

    /**
     * @param string[]|null $allowedLocalRoots
     */
    public function __construct(
        ?string $mirrorsRoot = null,
        ?bool $allowLocalPaths = null,
        int $commandTimeoutSeconds = 60,
        ?string $gitBin = null,
        ?array $allowedLocalRoots = null
    ) {
        if ($mirrorsRoot === null) {
            $envRoot = trim((string)Env::get('GIT_MIRROR_ROOT', ''));
            if ($envRoot !== '') {
                $root = str_starts_with($envRoot, '/')
                    ? $envRoot
                    : (dirname(__DIR__, 2) . '/' . ltrim($envRoot, '/'));
            } else {
                $root = dirname(__DIR__, 2) . '/storage/app/private/git_mirrors';
            }
        } else {
            $root = $mirrorsRoot;
        }
        $this->mirrorsRoot = rtrim(str_replace('\\', '/', $root), '/');

        if ($allowedLocalRoots !== null) {
            $this->allowedLocalRoots = $allowedLocalRoots;
        } else {
            $envRoots = trim((string)Env::get('GIT_LOCAL_REPO_ROOTS', ''));
            $this->allowedLocalRoots = $envRoots !== ''
                ? array_values(array_filter(array_map('trim', explode(',', $envRoots))))
                : [];
        }

        // Local-path mirroring is disabled by default unless explicitly enabled with allowlisted roots
        $this->allowLocalPaths = $allowLocalPaths ?? ($this->allowedLocalRoots !== []);
        if ($this->allowLocalPaths && $this->allowedLocalRoots === [] && PHP_SAPI === 'cli') {
            $tmpReal = realpath(sys_get_temp_dir());
            if ($tmpReal !== false) {
                $this->allowedLocalRoots = [$tmpReal];
            }
        }

        $this->commandTimeoutSeconds = max(5, $commandTimeoutSeconds);
        $configuredBin = trim((string)($gitBin ?? Env::get('GIT_BIN', 'git')));
        $this->gitBin = ($configuredBin !== '' && preg_match('/^[a-zA-Z0-9._\/-]+$/', $configuredBin) === 1)
            ? $configuredBin
            : 'git';
    }

    public function allowsLocalPaths(): bool
    {
        return $this->allowLocalPaths && $this->allowedLocalRoots !== [];
    }

    /**
     * @return string[]
     */
    public function getAllowedLocalRoots(): array
    {
        return $this->allowedLocalRoots;
    }

    public function canExecuteCli(): bool
    {
        return function_exists('proc_open');
    }

    public function getMirrorsRoot(): string
    {
        return $this->mirrorsRoot;
    }

    /**
     * Ensure the mirrors root directory exists with strict 0700 permissions.
     */
    public function ensureMirrorsRoot(): string
    {
        if (is_link($this->mirrorsRoot)) {
            throw new RuntimeException('Insecure symlink detected for Git mirrors root directory.');
        }
        if (!is_dir($this->mirrorsRoot)) {
            if (!@mkdir($this->mirrorsRoot, 0700, true) && !is_dir($this->mirrorsRoot)) {
                throw new RuntimeException('Unable to create Git mirrors root directory.');
            }
        }
        @chmod($this->mirrorsRoot, 0700);
        return $this->mirrorsRoot;
    }

    /**
     * Resolve and verify the bare mirror path for a repository ID.
     */
    public function getMirrorPath(string $repoId): string
    {
        $safeId = GitUrlValidator::validateMirrorId($repoId);
        $path = $this->mirrorsRoot . '/' . $safeId . '.git';

        if (is_link($path)) {
            throw new RuntimeException('Insecure symlink detected at mirror path.');
        }

        $rootReal = realpath($this->mirrorsRoot);
        if ($rootReal !== false && is_dir($path)) {
            $pathReal = realpath($path);
            if ($pathReal === false || !str_starts_with(str_replace('\\', '/', $pathReal), str_replace('\\', '/', $rootReal) . '/')) {
                throw new RuntimeException('Mirror path escaped configured mirrors root.');
            }
        }

        return $path;
    }

    public function mirrorExists(string $repoId): bool
    {
        $path = $this->getMirrorPath($repoId);
        return is_dir($path) && is_file($path . '/HEAD');
    }

    /**
     * Probe a remote Git URL safely via `git ls-remote`.
     *
     * @return array{ok: bool, message: string, refs_count: int}
     */
    public function probeRemote(string $cloneUrl, ?string $username = null, ?string $secret = null): array
    {
        $safeUrl = GitUrlValidator::validateCloneUrl($cloneUrl, $this->allowsLocalPaths(), $this->allowedLocalRoots);

        if (!$this->canExecuteCli()) {
            return $this->probeRemoteViaSmartHttp($safeUrl, $username, $secret);
        }

        return $this->withAskpass($username, $secret, function (array $extraEnv) use ($safeUrl): array {
            $res = $this->runGit(['ls-remote', '--heads', '--tags', '--', $safeUrl], null, $extraEnv);
            if ($res['exit_code'] !== 0) {
                return [
                    'ok' => false,
                    'message' => 'Remote Git probe failed: ' . $this->sanitizeGitError($res['stderr']),
                    'refs_count' => 0,
                ];
            }

            $lines = array_filter(explode("\n", trim($res['stdout'])), static fn(string $l): bool => trim($l) !== '');
            return [
                'ok' => true,
                'message' => 'Remote Git repository reachable.',
                'refs_count' => count($lines),
            ];
        });
    }

    /**
     * Clone (if new) or fetch/prune (if existing) a bare mirror for a repository.
     *
     * @return array{
     *   mirror_path: string,
     *   default_branch: ?string,
     *   head_commit_sha: ?string,
     *   head_commit_message: ?string,
     *   head_commit_at: ?string,
     *   disk_size_bytes: int
     * }
     */
    public function syncMirror(string $repoId, string $cloneUrl, ?string $username = null, ?string $secret = null): array
    {
        $safeId = GitUrlValidator::validateMirrorId($repoId);
        $safeUrl = GitUrlValidator::validateCloneUrl($cloneUrl, $this->allowsLocalPaths(), $this->allowedLocalRoots);
        $this->ensureMirrorsRoot();
        $mirrorPath = $this->getMirrorPath($safeId);

        $this->withAskpass($username, $secret, function (array $extraEnv) use ($mirrorPath, $safeUrl): void {
            if (!is_dir($mirrorPath) || !is_file($mirrorPath . '/HEAD')) {
                if (is_dir($mirrorPath)) {
                    $this->removeDirectorySafe($mirrorPath);
                }
                $res = $this->runGit(
                    ['clone', '--mirror', '--no-hardlinks', '--', $safeUrl, $mirrorPath],
                    null,
                    $extraEnv
                );
                if ($res['exit_code'] !== 0) {
                    if (is_dir($mirrorPath)) {
                        $this->removeDirectorySafe($mirrorPath);
                    }
                    throw new RuntimeException('Git mirror clone failed: ' . $this->sanitizeGitError($res['stderr']));
                }
                @chmod($mirrorPath, 0700);
            } else {
                // Keep remote URL updated (never embedding credentials in .git/config)
                $this->runGit(['-C', $mirrorPath, 'remote', 'set-url', 'origin', '--', $safeUrl], null, $extraEnv);
                $res = $this->runGit(['-C', $mirrorPath, 'fetch', '--prune', '--tags', 'origin'], null, $extraEnv);
                if ($res['exit_code'] !== 0) {
                    throw new RuntimeException('Git mirror fetch failed: ' . $this->sanitizeGitError($res['stderr']));
                }
            }
        });

        $defaultBranch = $this->detectDefaultBranch($mirrorPath);
        $headInfo = $this->readHeadCommit($mirrorPath, $defaultBranch);

        return [
            'mirror_path' => $mirrorPath,
            'default_branch' => $defaultBranch,
            'head_commit_sha' => $headInfo['sha'],
            'head_commit_message' => $headInfo['subject'],
            'head_commit_at' => $headInfo['authored_at'],
            'disk_size_bytes' => $this->calculateDirSize($mirrorPath),
        ];
    }

    /**
     * Create a new branch in a bare mirror and push it to the remote origin.
     *
     * @return array{created: bool, already_exists: bool, branch: string, base_branch: string, sha: string, html_url: ?string}
     */
    public function createRemoteBranch(
        string $repoId,
        string $cloneUrl,
        string $branchName,
        ?string $baseBranch = null,
        ?string $username = null,
        ?string $secret = null
    ): array {
        $safeId = GitUrlValidator::validateMirrorId($repoId);
        $safeUrl = GitUrlValidator::validateCloneUrl($cloneUrl, $this->allowsLocalPaths(), $this->allowedLocalRoots);
        $safeBranch = GitUrlValidator::validateRef($branchName);
        $mirrorPath = $this->getMirrorPath($safeId);

        if (!is_dir($mirrorPath) || !is_file($mirrorPath . '/HEAD')) {
            $this->syncMirror($safeId, $safeUrl, $username, $secret);
        }

        $base = trim((string)($baseBranch ?? ''));
        if ($base === '') {
            $base = $this->detectDefaultBranch($mirrorPath) ?? 'main';
        }
        $safeBase = GitUrlValidator::validateRef($base);

        // Check if branch already exists in the mirror
        $checkRes = $this->runGit(['-C', $mirrorPath, 'show-ref', '--verify', '--', 'refs/heads/' . $safeBranch]);
        if ($checkRes['exit_code'] === 0 && trim($checkRes['stdout']) !== '') {
            $parts = preg_split('/\s+/', trim($checkRes['stdout']));
            $existingSha = is_array($parts) && !empty($parts[0]) ? (string)$parts[0] : '';
            return [
                'created' => false,
                'already_exists' => true,
                'branch' => $safeBranch,
                'base_branch' => $safeBase,
                'sha' => $existingSha,
                'html_url' => null,
            ];
        }

        // Resolve base commit SHA
        $baseRes = $this->runGit(['-C', $mirrorPath, 'rev-parse', '--verify', '--', 'refs/heads/' . $safeBase]);
        if ($baseRes['exit_code'] !== 0) {
            $baseRes = $this->runGit(['-C', $mirrorPath, 'rev-parse', '--verify', 'HEAD']);
        }
        if ($baseRes['exit_code'] !== 0 || trim($baseRes['stdout']) === '') {
            throw new RuntimeException("Unable to resolve base branch '{$safeBase}' in local mirror.");
        }
        $baseSha = trim($baseRes['stdout']);

        // Create local ref in mirror
        $branchRes = $this->runGit(['-C', $mirrorPath, 'branch', '--', $safeBranch, $baseSha]);
        if ($branchRes['exit_code'] !== 0) {
            throw new RuntimeException('Failed to create branch in local mirror: ' . $this->sanitizeGitError($branchRes['stderr']));
        }

        // Push the new branch to remote origin (disable remote.origin.mirror for single-refspec push)
        $this->withAskpass($username, $secret, function (array $extraEnv) use ($mirrorPath, $safeUrl, $safeBranch): void {
            $this->runGit(['-C', $mirrorPath, 'remote', 'set-url', 'origin', '--', $safeUrl], null, $extraEnv);
            $pushRes = $this->runGit(
                ['-C', $mirrorPath, '-c', 'remote.origin.mirror=false', 'push', '--', $safeUrl, 'refs/heads/' . $safeBranch . ':refs/heads/' . $safeBranch],
                null,
                $extraEnv
            );
            if ($pushRes['exit_code'] !== 0) {
                // Roll back local branch ref if remote push failed
                $this->runGit(['-C', $mirrorPath, 'branch', '-D', '--', $safeBranch]);
                throw new RuntimeException('Git push failed while creating remote branch: ' . $this->sanitizeGitError($pushRes['stderr']));
            }
        });

        return [
            'created' => true,
            'already_exists' => false,
            'branch' => $safeBranch,
            'base_branch' => $safeBase,
            'sha' => $baseSha,
            'html_url' => null,
        ];
    }

    /**
     * Permanently delete a bare mirror directory.
     */
    public function deleteMirror(string $repoId): bool
    {
        $mirrorPath = $this->getMirrorPath($repoId);
        if (!is_dir($mirrorPath)) {
            return false;
        }
        $this->removeDirectorySafe($mirrorPath);
        return true;
    }

    /**
     * List branches and tags in a mirrored repository.
     *
     * @return array{default_branch: ?string, branches: array<int, array<string, mixed>>, tags: array<int, array<string, mixed>>}
     */
    public function listRefs(string $repoId): array
    {
        $mirrorPath = $this->requireExistingMirror($repoId);
        $defaultBranch = $this->detectDefaultBranch($mirrorPath);

        $branchRes = $this->runGit([
            '-C', $mirrorPath,
            'for-each-ref',
            '--sort=-committerdate',
            '--format=%(refname:short)%00%(objectname)%00%(objectname:short)%00%(committerdate:iso-strict)%00%(subject)',
            'refs/heads',
        ]);

        $branches = [];
        if ($branchRes['exit_code'] === 0 && trim($branchRes['stdout']) !== '') {
            foreach (explode("\n", trim($branchRes['stdout'])) as $line) {
                if ($line === '') {
                    continue;
                }
                $parts = explode("\0", $line, 5);
                $name = $parts[0] ?? '';
                if ($name === '') {
                    continue;
                }
                $branches[] = [
                    'name' => $name,
                    'sha' => $parts[1] ?? '',
                    'short_sha' => $parts[2] ?? '',
                    'committed_at' => $parts[3] ?? null,
                    'subject' => $parts[4] ?? '',
                    'is_default' => $defaultBranch !== null && $name === $defaultBranch,
                ];
            }
        }

        $tagRes = $this->runGit([
            '-C', $mirrorPath,
            'for-each-ref',
            '--sort=-creatordate',
            '--format=%(refname:short)%00%(objectname)%00%(objectname:short)%00%(creatordate:iso-strict)%00%(subject)',
            'refs/tags',
        ]);

        $tags = [];
        if ($tagRes['exit_code'] === 0 && trim($tagRes['stdout']) !== '') {
            foreach (explode("\n", trim($tagRes['stdout'])) as $line) {
                if ($line === '') {
                    continue;
                }
                $parts = explode("\0", $line, 5);
                $name = $parts[0] ?? '';
                if ($name === '') {
                    continue;
                }
                $tags[] = [
                    'name' => $name,
                    'sha' => $parts[1] ?? '',
                    'short_sha' => $parts[2] ?? '',
                    'created_at' => $parts[3] ?? null,
                    'subject' => $parts[4] ?? '',
                ];
            }
        }

        return [
            'default_branch' => $defaultBranch,
            'branches' => $branches,
            'tags' => $tags,
        ];
    }

    /**
     * List commits for a given ref (and optional path).
     *
     * @return array<int, array<string, mixed>>
     */
    public function getCommits(
        string $repoId,
        ?string $ref = null,
        int $limit = 30,
        int $offset = 0,
        ?string $path = null
    ): array {
        $mirrorPath = $this->requireExistingMirror($repoId);
        $targetRef = $this->resolveRef($mirrorPath, $ref);
        $qualifiedRef = $this->qualifyRevision($mirrorPath, $targetRef);
        $limit = max(1, min(100, $limit));
        $offset = max(0, $offset);

        $args = [
            '-C', $mirrorPath,
            'log',
            '--max-count=' . $limit,
            '--skip=' . $offset,
            '--format=%H%x1f%h%x1f%an%x1f%ae%x1f%aI%x1f%s%x1f%P%x1f%b%x1e',
            $qualifiedRef,
            '--',
        ];

        if ($path !== null && trim($path) !== '') {
            $safePath = GitUrlValidator::validateRepoPath($path, false);
            $args[] = $safePath;
        }

        $res = $this->runGit($args);
        if ($res['exit_code'] !== 0) {
            throw new RuntimeException('Failed to read commit log: ' . $this->sanitizeGitError($res['stderr']));
        }

        $commits = [];
        $records = explode("\x1e", $res['stdout']);
        foreach ($records as $record) {
            $trimmed = ltrim($record, "\r\n");
            if ($trimmed === '') {
                continue;
            }
            $fields = explode("\x1f", $trimmed, 8);
            if (count($fields) < 6) {
                continue;
            }
            $rawParents = trim((string)($fields[6] ?? ''));
            $parents = $rawParents !== '' ? array_values(array_filter(explode(' ', $rawParents))) : [];
            $commits[] = [
                'sha' => $fields[0],
                'short_sha' => $fields[1],
                'author_name' => $fields[2],
                'author_email' => $fields[3],
                'authored_at' => $fields[4],
                'subject' => $fields[5],
                'parents' => $parents,
                'body' => trim($fields[7] ?? ''),
            ];
        }

        return $commits;
    }

    /**
     * Aggregate commit counts by UTC/short date (YYYY-MM-DD) for a mirrored repository.
     *
     * @param string[]|null $authorEmails Optional lowercase/mixed-case email allowlist for personal attribution.
     * @return array<string, int> Map of YYYY-MM-DD => commit count
     */
    public function getCommitActivityByDay(
        string $repoId,
        int $days = 371,
        ?string $ref = null,
        ?array $authorEmails = null
    ): array {
        if (!$this->mirrorExists($repoId)) {
            return [];
        }

        try {
            $mirrorPath = $this->requireExistingMirror($repoId);
            $targetRef = $this->resolveRef($mirrorPath, $ref);
            $qualifiedRef = $this->qualifyRevision($mirrorPath, $targetRef);
        } catch (RuntimeException) {
            return [];
        }

        $days = max(1, min(730, $days));
        $sinceDate = gmdate('Y-m-d', strtotime('-' . $days . ' days'));

        $res = $this->runGit([
            '-C', $mirrorPath,
            'log',
            '--since=' . $sinceDate,
            '--format=%ad%x1f%ae',
            '--date=short',
            $qualifiedRef,
            '--',
        ]);
        if ($res['exit_code'] !== 0 || trim($res['stdout']) === '') {
            return [];
        }

        $emailFilter = null;
        if ($authorEmails !== null && $authorEmails !== []) {
            $emailFilter = [];
            foreach ($authorEmails as $em) {
                $norm = strtolower(trim((string)$em));
                if ($norm !== '') {
                    $emailFilter[$norm] = true;
                }
            }
            if ($emailFilter === []) {
                return [];
            }
        }

        $counts = [];
        $lines = preg_split('/\r\n|\r|\n/', $res['stdout']) ?: [];
        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }
            $parts = explode("\x1f", $trimmed, 2);
            $date = trim((string)($parts[0] ?? ''));
            if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $date) !== 1) {
                continue;
            }
            if ($emailFilter !== null) {
                $authorEmail = strtolower(trim((string)($parts[1] ?? '')));
                if (!isset($emailFilter[$authorEmail])) {
                    continue;
                }
            }
            $counts[$date] = ($counts[$date] ?? 0) + 1;
        }

        return $counts;
    }

    /**
     * List directory entries (trees & blobs) at a ref and relative path.
     *
     * @return array{ref: string, path: string, entries: array<int, array<string, mixed>>}
     */
    public function getTree(string $repoId, ?string $ref = null, string $path = ''): array
    {
        $mirrorPath = $this->requireExistingMirror($repoId);
        $targetRef = $this->resolveRef($mirrorPath, $ref);
        $safePath = GitUrlValidator::validateRepoPath($path, true);

        $spec = $safePath === '' ? $targetRef : ($targetRef . ':' . $safePath);
        $res = $this->runGit(['-C', $mirrorPath, 'ls-tree', '-l', '--', $spec]);

        if ($res['exit_code'] !== 0) {
            throw new RuntimeException('Failed to read repository tree: ' . $this->sanitizeGitError($res['stderr']));
        }

        $entries = [];
        foreach (explode("\n", trim($res['stdout'])) as $line) {
            if ($line === '') {
                continue;
            }
            // Format: "<mode> <type> <sha> <size>\t<name>"
            $tabPos = strpos($line, "\t");
            if ($tabPos === false) {
                continue;
            }
            $metaPart = substr($line, 0, $tabPos);
            $name = substr($line, $tabPos + 1);
            $cols = preg_split('/\s+/', trim($metaPart));
            if (!is_array($cols) || count($cols) < 4) {
                continue;
            }
            [$mode, $type, $sha, $sizeStr] = $cols;
            $entryPath = $safePath === '' ? $name : ($safePath . '/' . $name);

            $entries[] = [
                'mode' => $mode,
                'type' => $type,
                'sha' => $sha,
                'size' => $sizeStr === '-' ? null : (int)$sizeStr,
                'name' => $name,
                'path' => $entryPath,
            ];
        }

        // Sort directories (tree) first, then blobs alphabetically
        usort($entries, static function (array $a, array $b): int {
            $aDir = ($a['type'] === 'tree') ? 0 : 1;
            $bDir = ($b['type'] === 'tree') ? 0 : 1;
            if ($aDir !== $bDir) {
                return $aDir <=> $bDir;
            }
            return strcasecmp((string)$a['name'], (string)$b['name']);
        });

        return [
            'ref' => $targetRef,
            'path' => $safePath,
            'entries' => $entries,
        ];
    }

    /**
     * Read file contents (blob) at a ref and relative path.
     *
     * @return array{ref: string, path: string, size: int, is_binary: bool, truncated: bool, content: ?string}
     */
    public function getBlob(string $repoId, ?string $ref, string $path, int $maxBytes = 524288): array
    {
        $mirrorPath = $this->requireExistingMirror($repoId);
        $targetRef = $this->resolveRef($mirrorPath, $ref);
        $safePath = GitUrlValidator::validateRepoPath($path, false);

        $spec = $targetRef . ':' . $safePath;

        $typeRes = $this->runGit(['-C', $mirrorPath, 'cat-file', '-t', '--', $spec]);
        if ($typeRes['exit_code'] !== 0) {
            throw new RuntimeException('File not found in repository: ' . $this->sanitizeGitError($typeRes['stderr']));
        }
        if (trim($typeRes['stdout']) !== 'blob') {
            throw new InvalidArgumentException('Requested path is not a file blob.');
        }

        $shaRes = $this->runGit(['-C', $mirrorPath, 'rev-parse', '--', $spec]);
        $blobSha = $shaRes['exit_code'] === 0 ? trim($shaRes['stdout']) : '';

        $sizeRes = $this->runGit(['-C', $mirrorPath, 'cat-file', '-s', '--', $spec]);
        $size = $sizeRes['exit_code'] === 0 ? (int)trim($sizeRes['stdout']) : 0;

        $ext = strtolower(pathinfo($safePath, PATHINFO_EXTENSION));
        $imageMime = match ($ext) {
            'png' => 'image/png',
            'jpg', 'jpeg' => 'image/jpeg',
            'gif' => 'image/gif',
            'webp' => 'image/webp',
            'ico' => 'image/x-icon',
            'bmp' => 'image/bmp',
            'avif' => 'image/avif',
            default => null,
        };
        $readLimit = ($imageMime !== null) ? 5242880 : $maxBytes;

        $contentRes = $this->runGit(['-C', $mirrorPath, 'cat-file', '-p', '--', $spec], null, [], $readLimit + 1);
        if ($contentRes['exit_code'] !== 0 && !$contentRes['truncated']) {
            throw new RuntimeException('Failed to read blob content: ' . $this->sanitizeGitError($contentRes['stderr']));
        }

        $raw = $contentRes['stdout'];
        if ($imageMime !== null && !$contentRes['truncated'] && strlen($raw) <= $readLimit) {
            return [
                'ref' => $targetRef,
                'path' => $safePath,
                'name' => basename($safePath),
                'sha' => $blobSha,
                'size' => $size,
                'is_binary' => true,
                'is_image' => true,
                'mime_type' => $imageMime,
                'data_uri' => 'data:' . $imageMime . ';base64,' . base64_encode($raw),
                'truncated' => false,
                'content' => null,
            ];
        }

        $truncated = $contentRes['truncated'] || strlen($raw) > $maxBytes || $size > $maxBytes;
        if (strlen($raw) > $maxBytes) {
            $raw = substr($raw, 0, $maxBytes);
        }

        $sample = substr($raw, 0, 8192);
        $isBinary = str_contains($sample, "\0");

        return [
            'ref' => $targetRef,
            'path' => $safePath,
            'name' => basename($safePath),
            'sha' => $blobSha,
            'size' => $size,
            'is_binary' => $isBinary,
            'is_image' => false,
            'mime_type' => null,
            'data_uri' => null,
            'truncated' => $truncated,
            'content' => $isBinary ? null : $raw,
        ];
    }

    /**
     * Get commit metadata, changed files stats, and unified diff patch.
     *
     * @return array<string, mixed>
     */
    public function getCommitDiff(string $repoId, string $sha, int $maxBytes = 524288): array
    {
        $mirrorPath = $this->requireExistingMirror($repoId);
        $safeSha = GitUrlValidator::validateSha($sha);

        $metaRes = $this->runGit([
            '-C', $mirrorPath,
            'show',
            '--no-patch',
            '--format=%H%x1f%h%x1f%an%x1f%ae%x1f%aI%x1f%s%x1f%b',
            $safeSha,
        ]);

        if ($metaRes['exit_code'] !== 0) {
            throw new RuntimeException('Commit not found: ' . $this->sanitizeGitError($metaRes['stderr']));
        }

        $fields = explode("\x1f", $metaRes['stdout'], 7);
        $statusMap = [];
        $oldPathMap = [];
        $nameStatusRes = $this->runGit([
            '-C', $mirrorPath,
            'show',
            '--name-status',
            '--format=',
            $safeSha,
        ]);
        if ($nameStatusRes['exit_code'] === 0 && trim($nameStatusRes['stdout']) !== '') {
            foreach (explode("\n", trim($nameStatusRes['stdout'])) as $line) {
                if ($line === '') {
                    continue;
                }
                $parts = explode("\t", $line);
                if (count($parts) >= 2) {
                    $code = strtoupper($parts[0][0] ?? 'M');
                    if (($code === 'R' || $code === 'C') && count($parts) >= 3) {
                        $statusMap[$parts[2]] = $code;
                        $oldPathMap[$parts[2]] = $parts[1];
                    } else {
                        $statusMap[$parts[1]] = $code;
                    }
                }
            }
        }

        $numstatRes = $this->runGit([
            '-C', $mirrorPath,
            'show',
            '--numstat',
            '--format=',
            $safeSha,
        ]);

        $files = [];
        $totalInsertions = 0;
        $totalDeletions = 0;
        if ($numstatRes['exit_code'] === 0 && trim($numstatRes['stdout']) !== '') {
            foreach (explode("\n", trim($numstatRes['stdout'])) as $line) {
                if ($line === '') {
                    continue;
                }
                $parts = explode("\t", $line, 3);
                if (count($parts) === 3) {
                    $add = $parts[0] === '-' ? 0 : (int)$parts[0];
                    $del = $parts[1] === '-' ? 0 : (int)$parts[1];
                    $totalInsertions += $add;
                    $totalDeletions += $del;
                    $filePath = $parts[2];
                    $files[] = [
                        'path' => $filePath,
                        'old_path' => $oldPathMap[$filePath] ?? null,
                        'status' => $statusMap[$filePath] ?? 'M',
                        'additions' => $add,
                        'deletions' => $del,
                        'is_binary' => $parts[0] === '-' && $parts[1] === '-',
                    ];
                }
            }
        }

        $patchRes = $this->runGit(
            ['-C', $mirrorPath, 'show', '--patch', '--format=', $safeSha],
            null,
            [],
            $maxBytes + 1
        );

        $patch = $patchRes['stdout'];
        $truncated = $patchRes['truncated'] || strlen($patch) > $maxBytes;
        if (strlen($patch) > $maxBytes) {
            $patch = substr($patch, 0, $maxBytes);
        }

        $commit = [
            'sha' => $fields[0] ?? $safeSha,
            'short_sha' => $fields[1] ?? substr($safeSha, 0, 7),
            'author_name' => $fields[2] ?? '',
            'author_email' => $fields[3] ?? '',
            'authored_at' => $fields[4] ?? null,
            'subject' => $fields[5] ?? '',
            'body' => trim($fields[6] ?? ''),
        ];

        return [
            'commit' => $commit,
            'stats' => [
                'files_changed' => count($files),
                'insertions' => $totalInsertions,
                'deletions' => $totalDeletions,
            ],
            'files' => $files,
            'diff' => $patch,
            'truncated' => $truncated,
        ];
    }

    private function requireExistingMirror(string $repoId): string
    {
        $mirrorPath = $this->getMirrorPath($repoId);
        if (!is_dir($mirrorPath) || !is_file($mirrorPath . '/HEAD')) {
            throw new RuntimeException('Repository mirror has not been synced yet.');
        }
        return $mirrorPath;
    }

    private function detectDefaultBranch(string $mirrorPath): ?string
    {
        $res = $this->runGit(['-C', $mirrorPath, 'symbolic-ref', '--short', 'HEAD']);
        if ($res['exit_code'] === 0 && trim($res['stdout']) !== '') {
            $candidate = trim($res['stdout']);
            try {
                return GitUrlValidator::validateRef($candidate);
            } catch (InvalidArgumentException) {
                // Reject unsafe/flag-like remote default branch names (e.g. leading '-')
            }
        }

        // Fallback: pick first safe branch in refs/heads
        $branches = $this->runGit(['-C', $mirrorPath, 'for-each-ref', '--format=%(refname:short)', 'refs/heads']);
        if ($branches['exit_code'] === 0 && trim($branches['stdout']) !== '') {
            foreach (preg_split('/\r\n|\n|\r/', trim($branches['stdout'])) ?: [] as $line) {
                $candidate = trim($line);
                if ($candidate === '') {
                    continue;
                }
                try {
                    return GitUrlValidator::validateRef($candidate);
                } catch (InvalidArgumentException) {
                    continue;
                }
            }
        }

        return null;
    }

    private function resolveRef(string $mirrorPath, ?string $ref): string
    {
        if ($ref !== null && trim($ref) !== '') {
            return GitUrlValidator::validateRef($ref);
        }

        $default = $this->detectDefaultBranch($mirrorPath);
        if ($default !== null) {
            try {
                return GitUrlValidator::validateRef($default);
            } catch (InvalidArgumentException) {
                return 'HEAD';
            }
        }

        return 'HEAD';
    }

    /**
     * Validate a revision and qualify local branch names as refs/heads/<branch>
     * so untrusted ref names can never be misinterpreted as git CLI options.
     */
    private function qualifyRevision(string $mirrorPath, string $ref): string
    {
        $safeRef = GitUrlValidator::validateRef($ref);
        if ($safeRef !== 'HEAD' && !str_starts_with($safeRef, 'refs/')) {
            $check = $this->runGit(['-C', $mirrorPath, 'show-ref', '--verify', '--quiet', '--', 'refs/heads/' . $safeRef]);
            if ($check['exit_code'] === 0) {
                return 'refs/heads/' . $safeRef;
            }
        }

        return $safeRef;
    }

    /**
     * @return array{sha: ?string, subject: ?string, authored_at: ?string}
     */
    private function readHeadCommit(string $mirrorPath, ?string $ref): array
    {
        $target = 'HEAD';
        if ($ref !== null && trim($ref) !== '') {
            try {
                $target = $this->qualifyRevision($mirrorPath, $ref);
            } catch (InvalidArgumentException) {
                $target = 'HEAD';
            }
        }

        $res = $this->runGit([
            '-C', $mirrorPath,
            'log',
            '-1',
            '--format=%H%x1f%s%x1f%aI',
            $target,
            '--',
        ]);

        if ($res['exit_code'] !== 0 || trim($res['stdout']) === '') {
            return ['sha' => null, 'subject' => null, 'authored_at' => null];
        }

        $parts = explode("\x1f", trim($res['stdout']), 3);
        return [
            'sha' => $parts[0] ?? null,
            'subject' => $parts[1] ?? null,
            'authored_at' => $parts[2] ?? null,
        ];
    }

    /**
     * Execute a callback with an ephemeral GIT_ASKPASS helper + 0600 credential file.
     * Credentials NEVER appear in process argv, environment variables, or .git/config,
     * and both files are wiped and unlinked in finally.
     *
     * @template T
     * @param callable(array<string, string>): T $callback
     * @return T
     */
    private function withAskpass(?string $username, ?string $secret, callable $callback): mixed
    {
        $secretStr = (string)($secret ?? '');
        if ($secretStr === '') {
            return $callback([]);
        }

        $userStr = trim((string)($username ?? ''));
        if ($userStr === '') {
            $userStr = 'x-access-token';
        }

        $uid = function_exists('posix_geteuid') ? (string)posix_geteuid() : '0';
        $tmpDir = rtrim(sys_get_temp_dir(), '/\\') . '/nexus_git_askpass_' . $uid;
        if (is_link($tmpDir)) {
            throw new RuntimeException('Insecure symlink detected in Git askpass temp directory.');
        }
        if (!is_dir($tmpDir)) {
            @mkdir($tmpDir, 0700, true);
        }
        @chmod($tmpDir, 0700);

        $token = bin2hex(random_bytes(16));
        $credFile = $tmpDir . '/cred_' . $token . '.dat';
        $scriptFile = $tmpDir . '/askpass_' . $token . '.sh';

        // Store username on line 1 and secret on line 2 in a strictly 0600 file
        $cleanUser = str_replace(["\r", "\n", "\0"], '', $userStr);
        $cleanSecret = str_replace(["\r", "\n", "\0"], '', $secretStr);
        $credPayload = $cleanUser . "\n" . $cleanSecret . "\n";

        if (@file_put_contents($credFile, $credPayload, LOCK_EX) === false) {
            throw new RuntimeException('Failed to create temporary Git credential file.');
        }
        @chmod($credFile, 0600);

        $script = "#!/bin/sh\n"
            . "case \"\$1\" in\n"
            . "  *[Uu]sername*) head -n 1 \"\$NEXUS_GIT_CRED_FILE\" ;;\n"
            . "  *) tail -n 1 \"\$NEXUS_GIT_CRED_FILE\" ;;\n"
            . "esac\n";

        if (@file_put_contents($scriptFile, $script, LOCK_EX) === false) {
            $this->shredFile($credFile);
            throw new RuntimeException('Failed to create temporary Git askpass helper.');
        }
        @chmod($scriptFile, 0700);

        try {
            return $callback([
                'GIT_ASKPASS' => $scriptFile,
                'NEXUS_GIT_CRED_FILE' => $credFile,
            ]);
        } finally {
            $this->shredFile($credFile);
            $this->shredFile($scriptFile);
        }
    }

    private function shredFile(string $file): void
    {
        if (is_file($file) && !is_link($file)) {
            $size = @filesize($file);
            if (is_int($size) && $size > 0) {
                @file_put_contents($file, str_repeat("\0", $size));
            }
            @unlink($file);
        }
    }

    /**
     * Execute git via proc_open with a strict argv array (NEVER shell interpolation).
     *
     * @param string[] $args
     * @param array<string, string> $extraEnv
     * @return array{exit_code: int, stdout: string, stderr: string, truncated: bool}
     */
    private function runGit(array $args, ?string $cwd = null, array $extraEnv = [], ?int $maxStdoutBytes = null): array
    {
        if (!$this->canExecuteCli()) {
            throw new RuntimeException(
                'Local git CLI mirroring is disabled in the hardened PHP-FPM web runtime (proc_open disabled). '
                . 'GitHub repositories sync automatically via HTTPS REST API; for generic Git mirrors run `php bin/nexus git:sync` in CLI.'
            );
        }

        $cmd = array_merge([$this->gitBin], $args);
        $allowedProtocols = $this->allowLocalPaths ? 'https:http:ssh:file' : 'https:http:ssh';

        $env = [
            'PATH' => (string)(getenv('PATH') ?: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'),
            'HOME' => (string)(getenv('HOME') ?: sys_get_temp_dir()),
            'GIT_TERMINAL_PROMPT' => '0',
            'GIT_ALLOW_PROTOCOL' => $allowedProtocols,
            'GIT_CONFIG_NOSYSTEM' => '1',
            'LC_ALL' => 'C',
        ];
        foreach ($extraEnv as $k => $v) {
            $env[$k] = $v;
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        $proc = @\proc_open($cmd, $descriptors, $pipes, $cwd, $env);
        if (!is_resource($proc)) {
            throw new RuntimeException('Failed to spawn git process.');
        }

        fclose($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);

        $stdout = '';
        $stderr = '';
        $truncated = false;
        $deadline = microtime(true) + $this->commandTimeoutSeconds;

        while (true) {
            $read = [];
            if (!feof($pipes[1])) {
                $read[] = $pipes[1];
            }
            if (!feof($pipes[2])) {
                $read[] = $pipes[2];
            }

            if ($read === []) {
                break;
            }

            $remaining = $deadline - microtime(true);
            if ($remaining <= 0) {
                @proc_terminate($proc, 9);
                fclose($pipes[1]);
                fclose($pipes[2]);
                @proc_close($proc);
                throw new RuntimeException('Git operation timed out.');
            }

            $write = null;
            $except = null;
            $sec = (int)floor(min(0.25, $remaining));
            $usec = (int)((min(0.25, $remaining) - $sec) * 1_000_000);
            @stream_select($read, $write, $except, $sec, $usec);

            foreach ($read as $stream) {
                $chunk = fread($stream, 16384);
                if ($chunk === false || $chunk === '') {
                    continue;
                }
                if ($stream === $pipes[1]) {
                    if ($maxStdoutBytes !== null && strlen($stdout) + strlen($chunk) > $maxStdoutBytes) {
                        $stdout .= substr($chunk, 0, max(0, $maxStdoutBytes - strlen($stdout)));
                        $truncated = true;
                        @proc_terminate($proc);
                        break 2;
                    }
                    $stdout .= $chunk;
                } else {
                    if (strlen($stderr) < 65536) {
                        $stderr .= $chunk;
                    }
                }
            }
        }

        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($proc);

        return [
            'exit_code' => $exitCode,
            'stdout' => $stdout,
            'stderr' => $stderr,
            'truncated' => $truncated,
        ];
    }

    private function sanitizeGitError(string $stderr): string
    {
        $clean = trim($stderr);
        if ($clean === '') {
            return 'Unknown Git error.';
        }
        // Redact any embedded credentials in URLs (e.g. https://user:token@host)
        $clean = (string)preg_replace('/(https?:\/\/)([^:@\s\/]+):([^@\s\/]+)@/i', '$1[REDACTED]:[REDACTED]@', $clean);
        return substr($clean, 0, 500);
    }

    private function removeDirectorySafe(string $dir): void
    {
        if (!is_dir($dir) || is_link($dir)) {
            return;
        }

        $items = @scandir($dir);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $child = $dir . '/' . $item;
                if (is_link($child) || is_file($child)) {
                    @chmod($child, 0600);
                    @unlink($child);
                } elseif (is_dir($child)) {
                    @chmod($child, 0700);
                    $this->removeDirectorySafe($child);
                }
            }
        }
        @rmdir($dir);
    }

    private function calculateDirSize(string $dir): int
    {
        if (!is_dir($dir) || is_link($dir)) {
            return 0;
        }
        $total = 0;
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)
        );
        foreach ($iterator as $file) {
            if ($file->isFile() && !$file->isLink()) {
                $total += $file->getSize();
            }
        }
        return $total;
    }

    /**
     * Pure-HTTPS Git Smart HTTP probe fallback when PHP-FPM disables proc_open.
     *
     * @return array{ok: bool, message: string, refs_count: int}
     */
    private function probeRemoteViaSmartHttp(string $safeUrl, ?string $username, ?string $secret): array
    {
        if (!preg_match('/^https?:\/\//i', $safeUrl)) {
            return [
                'ok' => false,
                'message' => 'SSH/local git probing requires CLI execution (proc_open is disabled in PHP-FPM).',
                'refs_count' => 0,
            ];
        }

        $infoUrl = rtrim($safeUrl, '/') . '/info/refs?service=git-upload-pack';
        $headers = ['User-Agent' => 'git/2.40.0 (Dreambox-Nexus-Git)'];
        if ($secret !== null && $secret !== '') {
            $user = ($username !== null && $username !== '') ? $username : 'git';
            $headers['Authorization'] = 'Basic ' . base64_encode($user . ':' . $secret);
        }

        try {
            $http = new \Nexus\Core\HttpClient(15, 5);
            $res = $http->get($infoUrl, $headers);
            $status = (int)($res['status'] ?? 0);
            $body = (string)($res['body'] ?? '');

            if ($status === 200) {
                $refsCount = preg_match_all('/refs\/(?:heads|tags)\/[^\s\0]+/', $body);
                return [
                    'ok' => true,
                    'message' => 'Remote Git repository reachable via Smart HTTP.',
                    'refs_count' => is_int($refsCount) ? $refsCount : 0,
                ];
            }

            if ($status === 401 || $status === 403) {
                return [
                    'ok' => false,
                    'message' => "Authentication failed against remote Git server (HTTP {$status}).",
                    'refs_count' => 0,
                ];
            }

            return [
                'ok' => false,
                'message' => "Remote Git server returned HTTP {$status}.",
                'refs_count' => 0,
            ];
        } catch (\Throwable $e) {
            return [
                'ok' => false,
                'message' => 'Smart HTTP probe failed: ' . $e->getMessage(),
                'refs_count' => 0,
            ];
        }
    }
}
