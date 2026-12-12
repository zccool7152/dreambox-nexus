<?php
declare(strict_types=1);

namespace Nexus\Git\Providers;

use InvalidArgumentException;
use Nexus\Core\HttpClient;
use Nexus\Git\GitProviderInterface;
use Nexus\Git\GitUrlValidator;
use RuntimeException;

/**
 * GitHub REST API v3 Provider Adapter
 *
 * Supports github.com and self-hosted GitHub Enterprise Server (via custom base_url)
 * using Nexus's SSRF-hardened HttpClient.
 */
class GitHubProvider implements GitProviderInterface
{
    private HttpClient $http;

    public function __construct(?HttpClient $http = null)
    {
        $this->http = $http ?? new HttpClient(15, 5);
    }

    public function getName(): string
    {
        return 'github';
    }

    public function supportsDiscovery(): bool
    {
        return true;
    }

    /**
     * Resolve the GitHub REST API v3 base URL from a connection's base_url.
     */
    public function resolveApiBase(?string $baseUrl): string
    {
        $raw = trim((string)$baseUrl);
        if ($raw === '') {
            return 'https://api.github.com';
        }

        $validated = GitUrlValidator::validateApiBaseUrl($raw);
        $parsed = parse_url($validated);
        $host = strtolower((string)($parsed['host'] ?? ''));

        if ($host === 'github.com' || $host === 'www.github.com' || $host === 'api.github.com') {
            return 'https://api.github.com';
        }

        // GitHub Enterprise Server: append /api/v3 if not already present
        if (preg_match('/\/api\/v3$/i', $validated) === 1) {
            return $validated;
        }

        return $validated . '/api/v3';
    }

    public function verifyConnection(array $connection, ?string $secret = null): array
    {
        $token = trim((string)$secret);
        if ($token === '') {
            return [
                'ok' => false,
                'account' => null,
                'message' => 'A GitHub Personal Access Token (PAT) is required to verify this connection.',
                'meta' => [],
            ];
        }

        $apiBase = $this->resolveApiBase($connection['base_url'] ?? null);
        $response = $this->http->get($apiBase . '/user', $this->buildHeaders($token));
        $status = (int)($response['status'] ?? 0);
        $decoded = json_decode((string)($response['body'] ?? ''), true);

        if ($status === 200 && is_array($decoded) && !empty($decoded['login'])) {
            return [
                'ok' => true,
                'account' => (string)$decoded['login'],
                'message' => 'GitHub connection verified successfully.',
                'meta' => [
                    'id' => $decoded['id'] ?? null,
                    'login' => (string)$decoded['login'],
                    'name' => isset($decoded['name']) ? (string)$decoded['name'] : null,
                    'api_base' => $apiBase,
                ],
            ];
        }

        $apiMsg = is_array($decoded) && !empty($decoded['message'])
            ? (string)$decoded['message']
            : "GitHub API returned HTTP {$status}.";

        return [
            'ok' => false,
            'account' => null,
            'message' => 'GitHub verification failed: ' . $apiMsg,
            'meta' => ['status' => $status],
        ];
    }

    public function listRemoteRepos(array $connection, ?string $secret = null, array $options = []): array
    {
        $token = trim((string)$secret);
        if ($token === '') {
            throw new InvalidArgumentException('A GitHub Personal Access Token is required to discover repositories.');
        }

        $apiBase = $this->resolveApiBase($connection['base_url'] ?? null);
        $page = max(1, (int)($options['page'] ?? 1));
        $perPage = max(1, min(100, (int)($options['per_page'] ?? 30)));
        $query = strtolower(trim((string)($options['q'] ?? '')));
        $visibility = strtolower(trim((string)($options['visibility'] ?? 'all')));
        if (!in_array($visibility, ['all', 'public', 'private'], true)) {
            $visibility = 'all';
        }

        $params = [
            'sort' => 'updated',
            'direction' => 'desc',
            'per_page' => $perPage,
            'page' => $page,
            'affiliation' => 'owner,collaborator,organization_member',
        ];
        if ($visibility !== 'all') {
            $params['visibility'] = $visibility;
        }

        $url = $apiBase . '/user/repos?' . http_build_query($params);
        $response = $this->http->get($url, $this->buildHeaders($token));
        $status = (int)($response['status'] ?? 0);
        $decoded = json_decode((string)($response['body'] ?? ''), true);

        if ($status !== 200 || !is_array($decoded)) {
            $apiMsg = is_array($decoded) && !empty($decoded['message'])
                ? (string)$decoded['message']
                : "HTTP {$status}";
            throw new RuntimeException('Failed to fetch GitHub repositories: ' . $apiMsg);
        }

        $repos = [];
        foreach ($decoded as $item) {
            if (!is_array($item) || empty($item['clone_url'])) {
                continue;
            }
            $fullName = (string)($item['full_name'] ?? $item['name'] ?? '');
            $description = isset($item['description']) ? (string)$item['description'] : '';

            if ($query !== '') {
                $haystack = strtolower($fullName . ' ' . $description);
                if (!str_contains($haystack, $query)) {
                    continue;
                }
            }

            $repos[] = [
                'external_id' => isset($item['id']) ? (string)$item['id'] : null,
                'name' => (string)($item['name'] ?? basename($fullName)),
                'full_name' => $fullName,
                'clone_url' => (string)$item['clone_url'],
                'html_url' => isset($item['html_url']) ? (string)$item['html_url'] : null,
                'default_branch' => (string)($item['default_branch'] ?? 'main'),
                'is_private' => (bool)($item['private'] ?? false),
                'description' => $description,
                'language' => isset($item['language']) ? (string)$item['language'] : null,
                'updated_at' => isset($item['updated_at']) ? (string)$item['updated_at'] : null,
            ];
        }

        return $repos;
    }

    /**
     * Resolve `owner/repo` from a repository record's remote_full_name or remote_url.
     *
     * @param array<string, mixed> $repo
     */
    public function resolveRepoFullName(array $repo): string
    {
        $fullName = trim((string)($repo['remote_full_name'] ?? ''));
        if ($fullName !== '' && preg_match('/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/', $fullName) === 1) {
            return $fullName;
        }

        $remoteUrl = trim((string)($repo['remote_url'] ?? ''));
        if (preg_match('/github\.com[:\/]([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+?)(?:\.git)?\/?$/i', $remoteUrl, $m) === 1) {
            return $m[1];
        }

        $parsed = parse_url($remoteUrl);
        $path = trim((string)($parsed['path'] ?? ''), '/');
        $path = preg_replace('/\.git$/i', '', $path) ?? $path;
        if (preg_match('/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/', $path) === 1) {
            return $path;
        }

        throw new InvalidArgumentException('Unable to resolve GitHub owner/repo from repository metadata.');
    }

    /**
     * Sync repository metadata & HEAD commit via GitHub REST API v3 (no proc_open required).
     *
     * @param array<string, mixed> $repo
     * @param array<string, mixed>|null $connection
     * @return array<string, mixed>
     */
    public function syncRepository(array $repo, ?array $connection = null, ?string $secret = null): array
    {
        $fullName = $this->resolveRepoFullName($repo);
        $apiBase = $this->resolveApiBase($connection['base_url'] ?? null);
        $headers = $this->buildHeaders($secret);

        $repoRes = $this->http->get($apiBase . '/repos/' . $fullName, $headers);
        $repoStatus = (int)($repoRes['status'] ?? 0);
        $repoData = json_decode((string)($repoRes['body'] ?? ''), true);

        if ($repoStatus !== 200 || !is_array($repoData)) {
            $msg = is_array($repoData) && !empty($repoData['message'])
                ? (string)$repoData['message']
                : "HTTP {$repoStatus}";
            throw new RuntimeException('GitHub API sync failed: ' . $msg);
        }

        $defaultBranch = (string)($repoData['default_branch'] ?? $repo['default_branch'] ?? 'main');
        $headSha = null;
        $headMsg = null;
        $headAt = null;

        $commitRes = $this->http->get(
            $apiBase . '/repos/' . $fullName . '/commits/' . rawurlencode($defaultBranch),
            $headers
        );
        if ((int)($commitRes['status'] ?? 0) === 200) {
            $commitData = json_decode((string)($commitRes['body'] ?? ''), true);
            if (is_array($commitData)) {
                $headSha = isset($commitData['sha']) ? (string)$commitData['sha'] : null;
                $rawMsg = (string)($commitData['commit']['message'] ?? '');
                $firstLine = strtok($rawMsg, "\r\n");
                $headMsg = $firstLine !== false ? mb_substr(trim($firstLine), 0, 500) : null;
                $headAt = isset($commitData['commit']['committer']['date'])
                    ? (string)$commitData['commit']['committer']['date']
                    : (isset($commitData['commit']['author']['date']) ? (string)$commitData['commit']['author']['date'] : null);
            }
        }

        return [
            'default_branch' => $defaultBranch,
            'head_commit_sha' => $headSha,
            'head_commit_message' => $headMsg,
            'head_commit_at' => $headAt,
            'mirror_path' => 'api://github/' . $fullName,
        ];
    }

    /**
     * List branches and tags via GitHub REST API v3.
     *
     * @param array<string, mixed> $repo
     * @param array<string, mixed>|null $connection
     * @return array{default_branch: string, branches: array<int, array<string, mixed>>, tags: array<int, array<string, mixed>>}
     */
    public function listRefs(array $repo, ?array $connection = null, ?string $secret = null): array
    {
        $fullName = $this->resolveRepoFullName($repo);
        $apiBase = $this->resolveApiBase($connection['base_url'] ?? null);
        $headers = $this->buildHeaders($secret);
        $defaultBranch = (string)($repo['default_branch'] ?? 'main');

        $branchesRes = $this->http->get($apiBase . '/repos/' . $fullName . '/branches?per_page=100', $headers);
        $branchesStatus = (int)($branchesRes['status'] ?? 0);
        $branchesData = json_decode((string)($branchesRes['body'] ?? ''), true);
        if ($branchesStatus !== 200 || !is_array($branchesData)) {
            $msg = is_array($branchesData) && !empty($branchesData['message']) ? (string)$branchesData['message'] : "HTTP {$branchesStatus}";
            throw new RuntimeException('Failed to fetch GitHub branches: ' . $msg);
        }

        $branches = [];
        foreach ($branchesData as $b) {
            if (!is_array($b) || empty($b['name'])) {
                continue;
            }
            $name = (string)$b['name'];
            $branches[] = [
                'name' => $name,
                'sha' => (string)($b['commit']['sha'] ?? ''),
                'is_default' => $name === $defaultBranch,
                'committer_date' => null,
            ];
        }

        $tags = [];
        $tagsRes = $this->http->get($apiBase . '/repos/' . $fullName . '/tags?per_page=100', $headers);
        if ((int)($tagsRes['status'] ?? 0) === 200) {
            $tagsData = json_decode((string)($tagsRes['body'] ?? ''), true);
            if (is_array($tagsData)) {
                foreach ($tagsData as $t) {
                    if (!is_array($t) || empty($t['name'])) {
                        continue;
                    }
                    $tags[] = [
                        'name' => (string)$t['name'],
                        'sha' => (string)($t['commit']['sha'] ?? ''),
                        'committer_date' => null,
                    ];
                }
            }
        }

        return [
            'default_branch' => $defaultBranch,
            'branches' => $branches,
            'tags' => $tags,
        ];
    }

    /**
     * List commits via GitHub REST API v3.
     *
     * @param array<string, mixed> $repo
     * @param array<string, mixed>|null $connection
     * @return array<int, array<string, mixed>>
     */
    public function getCommits(
        array $repo,
        ?array $connection = null,
        ?string $secret = null,
        ?string $ref = null,
        int $limit = 30,
        int $offset = 0,
        ?string $path = null
    ): array {
        $fullName = $this->resolveRepoFullName($repo);
        $apiBase = $this->resolveApiBase($connection['base_url'] ?? null);
        $headers = $this->buildHeaders($secret);

        $perPage = max(1, min(100, $limit));
        $page = (int)floor(max(0, $offset) / $perPage) + 1;
        $params = ['per_page' => $perPage, 'page' => $page];
        if ($ref !== null && trim($ref) !== '') {
            $params['sha'] = GitUrlValidator::validateRef($ref);
        } elseif (!empty($repo['default_branch'])) {
            $params['sha'] = (string)$repo['default_branch'];
        }
        if ($path !== null && trim($path) !== '') {
            $params['path'] = GitUrlValidator::validateRepoPath($path, false);
        }

        $res = $this->http->get($apiBase . '/repos/' . $fullName . '/commits?' . http_build_query($params), $headers);
        $status = (int)($res['status'] ?? 0);
        $data = json_decode((string)($res['body'] ?? ''), true);
        if ($status !== 200 || !is_array($data)) {
            $msg = is_array($data) && !empty($data['message']) ? (string)$data['message'] : "HTTP {$status}";
            throw new RuntimeException('Failed to fetch GitHub commits: ' . $msg);
        }

        $commits = [];
        foreach ($data as $c) {
            if (!is_array($c) || empty($c['sha'])) {
                continue;
            }
            $sha = (string)$c['sha'];
            $fullMsg = (string)($c['commit']['message'] ?? '');
            $lines = preg_split('/\r\n|\r|\n/', $fullMsg, 2);
            $subject = trim((string)($lines[0] ?? ''));
            $body = isset($lines[1]) ? trim((string)$lines[1]) : '';
            $parents = [];
            foreach ((array)($c['parents'] ?? []) as $p) {
                if (is_array($p) && !empty($p['sha'])) {
                    $parents[] = (string)$p['sha'];
                }
            }
            $commits[] = [
                'sha' => $sha,
                'short_sha' => substr($sha, 0, 8),
                'author_name' => (string)($c['commit']['author']['name'] ?? $c['author']['login'] ?? 'Unknown'),
                'author_email' => (string)($c['commit']['author']['email'] ?? ''),
                'date' => (string)($c['commit']['author']['date'] ?? $c['commit']['committer']['date'] ?? ''),
                'subject' => $subject,
                'body' => $body,
                'parents' => $parents,
            ];
        }

        return $commits;
    }

    /**
     * List directory entries via GitHub Contents API.
     *
     * @param array<string, mixed> $repo
     * @param array<string, mixed>|null $connection
     * @return array{ref: string, path: string, entries: array<int, array<string, mixed>>}
     */
    public function getTree(
        array $repo,
        ?array $connection = null,
        ?string $secret = null,
        ?string $ref = null,
        string $path = ''
    ): array {
        $fullName = $this->resolveRepoFullName($repo);
        $apiBase = $this->resolveApiBase($connection['base_url'] ?? null);
        $headers = $this->buildHeaders($secret);
        $safeRef = ($ref !== null && trim($ref) !== '')
            ? GitUrlValidator::validateRef($ref)
            : (string)($repo['default_branch'] ?? 'main');
        $safePath = $path !== '' ? GitUrlValidator::validateRepoPath($path, true) : '';

        $encodedPath = $safePath !== ''
            ? '/' . implode('/', array_map('rawurlencode', explode('/', $safePath)))
            : '';
        $url = $apiBase . '/repos/' . $fullName . '/contents' . $encodedPath . '?ref=' . rawurlencode($safeRef);

        $res = $this->http->get($url, $headers);
        $status = (int)($res['status'] ?? 0);
        $data = json_decode((string)($res['body'] ?? ''), true);
        if ($status !== 200 || !is_array($data)) {
            $msg = is_array($data) && !empty($data['message']) ? (string)$data['message'] : "HTTP {$status}";
            throw new RuntimeException('Failed to fetch GitHub directory tree: ' . $msg);
        }

        // If a single file object was returned instead of a directory array
        if (isset($data['type']) && is_string($data['type'])) {
            $data = [$data];
        }

        $entries = [];
        foreach ($data as $item) {
            if (!is_array($item) || empty($item['name'])) {
                continue;
            }
            $type = ($item['type'] ?? '') === 'dir' ? 'tree' : 'blob';
            $entries[] = [
                'type' => $type,
                'name' => (string)$item['name'],
                'path' => (string)($item['path'] ?? $item['name']),
                'sha' => (string)($item['sha'] ?? ''),
                'size' => $type === 'blob' ? (int)($item['size'] ?? 0) : null,
                'mode' => $type === 'tree' ? '040000' : '100644',
            ];
        }

        usort($entries, static function (array $a, array $b): int {
            if ($a['type'] !== $b['type']) {
                return $a['type'] === 'tree' ? -1 : 1;
            }
            return strcasecmp((string)$a['name'], (string)$b['name']);
        });

        return [
            'ref' => $safeRef,
            'path' => $safePath,
            'entries' => $entries,
        ];
    }

    /**
     * Fetch a file blob via GitHub Contents API.
     *
     * @param array<string, mixed> $repo
     * @param array<string, mixed>|null $connection
     * @return array<string, mixed>
     */
    public function getBlob(
        array $repo,
        ?array $connection = null,
        ?string $secret = null,
        ?string $ref = null,
        string $path = ''
    ): array {
        $fullName = $this->resolveRepoFullName($repo);
        $apiBase = $this->resolveApiBase($connection['base_url'] ?? null);
        $headers = $this->buildHeaders($secret);
        $safeRef = ($ref !== null && trim($ref) !== '')
            ? GitUrlValidator::validateRef($ref)
            : (string)($repo['default_branch'] ?? 'main');
        $safePath = GitUrlValidator::validateRepoPath($path, false);
        if ($safePath === '') {
            throw new InvalidArgumentException('File path is required.');
        }

        $encodedPath = implode('/', array_map('rawurlencode', explode('/', $safePath)));
        $url = $apiBase . '/repos/' . $fullName . '/contents/' . $encodedPath . '?ref=' . rawurlencode($safeRef);

        $res = $this->http->get($url, $headers);
        $status = (int)($res['status'] ?? 0);
        $data = json_decode((string)($res['body'] ?? ''), true);
        if ($status !== 200 || !is_array($data) || ($data['type'] ?? '') !== 'file') {
            $msg = is_array($data) && !empty($data['message']) ? (string)$data['message'] : "HTTP {$status}";
            throw new RuntimeException('Failed to fetch GitHub file blob: ' . $msg);
        }

        $size = (int)($data['size'] ?? 0);
        $rawContent = '';
        $truncated = false;
        if (($data['encoding'] ?? '') === 'base64' && isset($data['content'])) {
            $decoded = base64_decode(str_replace(["\r", "\n"], '', (string)$data['content']), true);
            $rawContent = $decoded !== false ? $decoded : '';
        }

        $imageMime = self::detectSafeRasterImageMime($safePath);
        $maxImageBytes = 5242880; // 5 MB inline preview cap

        if ($imageMime !== null && $rawContent !== '' && strlen($rawContent) <= $maxImageBytes) {
            return [
                'ref' => $safeRef,
                'path' => $safePath,
                'name' => (string)($data['name'] ?? basename($safePath)),
                'sha' => (string)($data['sha'] ?? ''),
                'size' => $size,
                'is_binary' => true,
                'is_image' => true,
                'mime_type' => $imageMime,
                'data_uri' => 'data:' . $imageMime . ';base64,' . base64_encode($rawContent),
                'truncated' => false,
                'content' => null,
            ];
        }

        $maxBytes = 524288;
        if (strlen($rawContent) > $maxBytes) {
            $rawContent = substr($rawContent, 0, $maxBytes);
            $truncated = true;
        }
        if ($size > $maxBytes && $rawContent === '') {
            $truncated = true;
        }

        $isBinary = str_contains($rawContent, "\0");

        return [
            'ref' => $safeRef,
            'path' => $safePath,
            'name' => (string)($data['name'] ?? basename($safePath)),
            'sha' => (string)($data['sha'] ?? ''),
            'size' => $size,
            'is_binary' => $isBinary,
            'is_image' => false,
            'mime_type' => null,
            'data_uri' => null,
            'truncated' => $truncated,
            'content' => $isBinary ? null : $rawContent,
        ];
    }

    private static function detectSafeRasterImageMime(string $path): ?string
    {
        $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        return match ($ext) {
            'png' => 'image/png',
            'jpg', 'jpeg' => 'image/jpeg',
            'gif' => 'image/gif',
            'webp' => 'image/webp',
            'ico' => 'image/x-icon',
            'bmp' => 'image/bmp',
            'avif' => 'image/avif',
            default => null,
        };
    }

    /**
     * Fetch commit details and unified diff via GitHub Commits API.
     *
     * @param array<string, mixed> $repo
     * @param array<string, mixed>|null $connection
     * @return array<string, mixed>
     */
    public function getCommitDiff(
        array $repo,
        ?array $connection = null,
        ?string $secret = null,
        string $sha = ''
    ): array {
        $fullName = $this->resolveRepoFullName($repo);
        $apiBase = $this->resolveApiBase($connection['base_url'] ?? null);
        $headers = $this->buildHeaders($secret);
        $safeSha = GitUrlValidator::validateSha($sha);

        $res = $this->http->get($apiBase . '/repos/' . $fullName . '/commits/' . rawurlencode($safeSha), $headers);
        $status = (int)($res['status'] ?? 0);
        $data = json_decode((string)($res['body'] ?? ''), true);
        if ($status !== 200 || !is_array($data) || empty($data['sha'])) {
            $msg = is_array($data) && !empty($data['message']) ? (string)$data['message'] : "HTTP {$status}";
            throw new RuntimeException('Failed to fetch GitHub commit diff: ' . $msg);
        }

        $fullMsg = (string)($data['commit']['message'] ?? '');
        $lines = preg_split('/\r\n|\r|\n/', $fullMsg, 2);
        $parents = [];
        foreach ((array)($data['parents'] ?? []) as $p) {
            if (is_array($p) && !empty($p['sha'])) {
                $parents[] = (string)$p['sha'];
            }
        }

        $commit = [
            'sha' => (string)$data['sha'],
            'short_sha' => substr((string)$data['sha'], 0, 8),
            'author_name' => (string)($data['commit']['author']['name'] ?? $data['author']['login'] ?? 'Unknown'),
            'author_email' => (string)($data['commit']['author']['email'] ?? ''),
            'date' => (string)($data['commit']['author']['date'] ?? $data['commit']['committer']['date'] ?? ''),
            'subject' => trim((string)($lines[0] ?? '')),
            'body' => isset($lines[1]) ? trim((string)$lines[1]) : '',
            'parents' => $parents,
        ];

        $files = [];
        $diffChunks = [];
        $totalAdd = 0;
        $totalDel = 0;
        $statusMap = [
            'added' => 'A',
            'removed' => 'D',
            'modified' => 'M',
            'renamed' => 'R',
            'copied' => 'C',
        ];

        foreach ((array)($data['files'] ?? []) as $f) {
            if (!is_array($f) || empty($f['filename'])) {
                continue;
            }
            $adds = (int)($f['additions'] ?? 0);
            $dels = (int)($f['deletions'] ?? 0);
            $totalAdd += $adds;
            $totalDel += $dels;
            $st = $statusMap[strtolower((string)($f['status'] ?? 'modified'))] ?? 'M';
            $fname = (string)$f['filename'];
            $prev = isset($f['previous_filename']) ? (string)$f['previous_filename'] : null;

            $files[] = [
                'path' => $fname,
                'old_path' => $prev,
                'status' => $st,
                'additions' => $adds,
                'deletions' => $dels,
            ];

            if (!empty($f['patch'])) {
                $diffChunks[] = "diff --git a/" . ($prev ?? $fname) . " b/{$fname}\n--- a/" . ($prev ?? $fname) . "\n+++ b/{$fname}\n" . (string)$f['patch'];
            }
        }

        $diffText = implode("\n\n", $diffChunks);
        $maxDiff = 524288;
        $truncated = false;
        if (strlen($diffText) > $maxDiff) {
            $diffText = substr($diffText, 0, $maxDiff);
            $truncated = true;
        }

        return [
            'commit' => $commit,
            'stats' => [
                'files_changed' => count($files),
                'insertions' => (int)($data['stats']['additions'] ?? $totalAdd),
                'deletions' => (int)($data['stats']['deletions'] ?? $totalDel),
            ],
            'files' => $files,
            'diff' => $diffText,
            'truncated' => $truncated,
        ];
    }

    /**
     * Create a new branch in a GitHub repository via REST API v3 (works without proc_open).
     *
     * @param array<string, mixed> $repo
     * @param array<string, mixed>|null $connection
     * @return array{created: bool, already_exists: bool, branch: string, base_branch: string, sha: string, html_url: ?string}
     */
    public function createBranch(
        array $repo,
        string $branchName,
        ?string $baseBranch = null,
        ?array $connection = null,
        ?string $secret = null
    ): array {
        $safeBranch = GitUrlValidator::validateRef($branchName);
        $token = trim((string)$secret);
        if ($token === '') {
            throw new InvalidArgumentException('A GitHub Personal Access Token with repository write permissions is required to create a branch.');
        }

        $fullName = $this->resolveRepoFullName($repo);
        $apiBase = $this->resolveApiBase($connection['base_url'] ?? null);
        $headers = $this->buildHeaders($token);

        $base = trim((string)($baseBranch ?? ''));
        if ($base === '') {
            $base = trim((string)($repo['default_branch'] ?? 'main'));
        }
        $safeBase = GitUrlValidator::validateRef($base);

        // 1. Resolve base branch HEAD SHA
        $encodedBase = implode('/', array_map('rawurlencode', explode('/', $safeBase)));
        $refUrl = $apiBase . '/repos/' . $fullName . '/git/ref/heads/' . $encodedBase;
        $refResp = $this->http->get($refUrl, $headers);
        $refStatus = (int)($refResp['status'] ?? 0);
        $refData = json_decode((string)($refResp['body'] ?? ''), true);

        if ($refStatus !== 200 || !is_array($refData) || empty($refData['object']['sha'])) {
            $apiMsg = is_array($refData) && !empty($refData['message'])
                ? (string)$refData['message']
                : "HTTP {$refStatus}";
            throw new RuntimeException("Unable to resolve base branch '{$safeBase}' on GitHub: {$apiMsg}");
        }
        $baseSha = (string)$refData['object']['sha'];

        // Derive web HTML URL for the branch
        $webHost = 'https://github.com';
        if (!empty($repo['remote_url']) && preg_match('#^(https?://[^/]+)/#i', (string)$repo['remote_url'], $hm) === 1) {
            $webHost = rtrim($hm[1], '/');
        }
        $encodedBranch = implode('/', array_map('rawurlencode', explode('/', $safeBranch)));
        $branchHtmlUrl = $webHost . '/' . $fullName . '/tree/' . $encodedBranch;

        // 2. Create refs/heads/{branchName}
        $createUrl = $apiBase . '/repos/' . $fullName . '/git/refs';
        $createResp = $this->http->post($createUrl, [
            'ref' => 'refs/heads/' . $safeBranch,
            'sha' => $baseSha,
        ], $headers);
        $createStatus = (int)($createResp['status'] ?? 0);
        $createData = json_decode((string)($createResp['body'] ?? ''), true);

        if ($createStatus === 201 && is_array($createData)) {
            $createdSha = (string)($createData['object']['sha'] ?? $baseSha);
            return [
                'created' => true,
                'already_exists' => false,
                'branch' => $safeBranch,
                'base_branch' => $safeBase,
                'sha' => $createdSha,
                'html_url' => $branchHtmlUrl,
            ];
        }

        // Handle idempotent case where branch already exists on GitHub
        $createMsg = is_array($createData) && !empty($createData['message']) ? (string)$createData['message'] : '';
        if ($createStatus === 422 && stripos($createMsg, 'Reference already exists') !== false) {
            $existingResp = $this->http->get($apiBase . '/repos/' . $fullName . '/git/ref/heads/' . $encodedBranch, $headers);
            $existingData = json_decode((string)($existingResp['body'] ?? ''), true);
            $existingSha = is_array($existingData) && !empty($existingData['object']['sha'])
                ? (string)$existingData['object']['sha']
                : $baseSha;
            return [
                'created' => false,
                'already_exists' => true,
                'branch' => $safeBranch,
                'base_branch' => $safeBase,
                'sha' => $existingSha,
                'html_url' => $branchHtmlUrl,
            ];
        }

        $errDetail = $createMsg !== '' ? $createMsg : "HTTP {$createStatus}";
        throw new RuntimeException('GitHub branch creation failed: ' . $errDetail);
    }

    /**
     * @return array<string, string>
     */
    private function buildHeaders(?string $token): array
    {
        $headers = [
            'Accept' => 'application/vnd.github+json',
            'X-GitHub-Api-Version' => '2022-11-28',
            'User-Agent' => 'Dreambox-Nexus-Git/1.0',
        ];
        $cleanToken = trim((string)$token);
        if ($cleanToken !== '') {
            $headers['Authorization'] = 'Bearer ' . $cleanToken;
        }
        return $headers;
    }
}
