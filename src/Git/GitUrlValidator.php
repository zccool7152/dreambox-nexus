<?php
declare(strict_types=1);

namespace Nexus\Git;

use InvalidArgumentException;
use Nexus\Core\Env;
use Nexus\Core\HttpClient;

/**
 * Hardened Git URL, Ref, and Repository Path Validator
 *
 * Defends against Git CLI flag injection (-u, --upload-pack), unsafe transport
 * schemes (ext::, fd::, git://), SSRF (private/loopback/metadata IPs),
 * null-byte smuggling, and path traversal.
 */
final class GitUrlValidator
{
    /**
     * Validate a Git clone/remote URL.
     *
     * Allowed schemes:
     *  - https://...
     *  - http://...
     *  - ssh://...
     *  - SCP-like SSH: user@host:owner/repo(.git)
     *  - Explicit local bare/git repository path ONLY when $allowLocalPaths is true
     *    AND the target resides strictly inside an explicitly allowlisted root directory.
     *
     * @param string[] $allowedLocalRoots
     * @throws InvalidArgumentException
     */
    public static function validateCloneUrl(string $url, bool $allowLocalPaths = false, array $allowedLocalRoots = []): string
    {
        $trimmed = trim($url);
        if ($trimmed === '') {
            throw new InvalidArgumentException('Git repository URL is required.');
        }

        if (strlen($trimmed) > 2048) {
            throw new InvalidArgumentException('Git repository URL exceeds maximum length (2048 characters).');
        }

        // Reject null bytes, control chars, or whitespace (prevents argument/header smuggling)
        if (preg_match('/[\x00-\x1F\x7F\s]/', $trimmed) === 1) {
            throw new InvalidArgumentException('Git repository URL contains forbidden whitespace or control characters.');
        }

        // Reject CLI flag injection (e.g., -u, --upload-pack=...)
        if (str_starts_with($trimmed, '-')) {
            throw new InvalidArgumentException('Git repository URL must not start with a hyphen.');
        }

        // Explicitly reject dangerous Git remote helper schemes (ext::, fd::, etc.)
        if (preg_match('/^[a-zA-Z0-9+.-]+::/', $trimmed) === 1 || str_contains(strtolower($trimmed), 'ext::')) {
            throw new InvalidArgumentException('Unsafe Git remote helper protocol is forbidden.');
        }

        // 1. Standard URL schemes: https://, http://, ssh://
        if (preg_match('/^(https?|ssh):\/\//i', $trimmed) === 1) {
            $parsed = parse_url($trimmed);
            if ($parsed === false || empty($parsed['host']) || empty($parsed['scheme'])) {
                throw new InvalidArgumentException('Malformed Git repository URL.');
            }
            $scheme = strtolower((string)$parsed['scheme']);
            if (!in_array($scheme, ['https', 'http', 'ssh'], true)) {
                throw new InvalidArgumentException("Unsupported Git URL scheme '{$scheme}'.");
            }
            $host = (string)$parsed['host'];
            if (str_starts_with($host, '-')) {
                throw new InvalidArgumentException('Git repository host must not start with a hyphen.');
            }
            self::assertSsrfSafeHost($host);
            return $trimmed;
        }

        // 2. SCP-like SSH syntax: git@github.com:owner/repo.git
        if (preg_match('/^([a-zA-Z0-9._-]+)@([a-zA-Z0-9.-]+):([a-zA-Z0-9._\/~-]+)$/', $trimmed, $m) === 1) {
            $scpHost = (string)$m[2];
            if (str_starts_with($scpHost, '-')) {
                throw new InvalidArgumentException('Git repository host must not start with a hyphen.');
            }
            if (str_contains($trimmed, '..')) {
                throw new InvalidArgumentException('Git SSH URL must not contain path traversal segments.');
            }
            self::assertSsrfSafeHost($scpHost);
            return $trimmed;
        }

        // 3. Reject file:// and any other explicit scheme
        if (str_contains($trimmed, '://')) {
            throw new InvalidArgumentException('Unsupported Git URL protocol scheme. Allowed: https, http, ssh, or git@host:path.');
        }

        // 4. Explicit local git repository path (ONLY when explicitly enabled AND confined to allowlisted roots)
        if ($allowLocalPaths && str_starts_with($trimmed, '/')) {
            if (str_contains($trimmed, '..')) {
                throw new InvalidArgumentException('Local Git repository path must not contain traversal segments.');
            }
            if (is_link($trimmed)) {
                throw new InvalidArgumentException('Local Git repository path must not be a symlink.');
            }

            $roots = self::resolveAllowedLocalRoots($allowedLocalRoots);
            if ($roots === []) {
                throw new InvalidArgumentException('Local Git repository mirroring is disabled (no allowed local roots configured).');
            }

            $real = realpath($trimmed);
            if ($real === false || !is_dir($real)) {
                throw new InvalidArgumentException('Local Git repository directory does not exist.');
            }

            $normReal = str_replace('\\', '/', $real);
            $withinAllowedRoot = false;
            foreach ($roots as $rootReal) {
                $normRoot = rtrim(str_replace('\\', '/', $rootReal), '/');
                if ($normReal === $normRoot || str_starts_with($normReal, $normRoot . '/')) {
                    $withinAllowedRoot = true;
                    break;
                }
            }
            if (!$withinAllowedRoot) {
                throw new InvalidArgumentException('Local Git repository path is outside the allowed repository roots.');
            }

            $isGitDir = is_dir($real . '/.git')
                || (is_file($real . '/HEAD') && is_dir($real . '/objects'));
            if (!$isGitDir) {
                throw new InvalidArgumentException('Local path is not a valid Git repository.');
            }
            return $real;
        }

        throw new InvalidArgumentException('Invalid Git repository URL. Use https://, http://, ssh://, or git@host:owner/repo.git.');
    }

    /**
     * Resolve DNS and reject private, loopback, link-local, or cloud metadata hosts (SSRF defense).
     *
     * @throws InvalidArgumentException
     */
    public static function assertSsrfSafeHost(string $host): void
    {
        $bareHost = strtolower(trim(trim($host), '[]'));
        if ($bareHost === '' || str_starts_with($bareHost, '-')) {
            throw new InvalidArgumentException('Invalid Git repository host.');
        }

        $blockedNames = [
            'localhost',
            'ip6-localhost',
            'ip6-loopback',
            'metadata.google.internal',
            'metadata.goog',
            'metadata',
        ];
        if (
            in_array($bareHost, $blockedNames, true)
            || str_ends_with($bareHost, '.localhost')
            || str_ends_with($bareHost, '.local')
            || str_ends_with($bareHost, '.internal')
        ) {
            throw new InvalidArgumentException("SSRF Protection Alert: Git host '{$bareHost}' targets a restricted internal domain.");
        }

        $httpClient = new HttpClient();
        if (filter_var($bareHost, FILTER_VALIDATE_IP) !== false) {
            if ($httpClient->isPrivateOrReservedIp($bareHost)) {
                throw new InvalidArgumentException("SSRF Protection Alert: Git host '{$bareHost}' targets a private or reserved IP range.");
            }
            return;
        }

        $ips = [];
        $records = @dns_get_record($bareHost, DNS_A | DNS_AAAA);
        if (is_array($records)) {
            foreach ($records as $rec) {
                if (!empty($rec['ip']) && is_string($rec['ip'])) {
                    $ips[] = $rec['ip'];
                }
                if (!empty($rec['ipv6']) && is_string($rec['ipv6'])) {
                    $ips[] = $rec['ipv6'];
                }
            }
        }
        $ipv4s = @gethostbynamel($bareHost);
        if (is_array($ipv4s)) {
            foreach ($ipv4s as $ip) {
                $ips[] = $ip;
            }
        }

        $uniqueIps = array_values(array_unique($ips));
        if ($uniqueIps === []) {
            if (!self::isTestEnv()) {
                throw new InvalidArgumentException("SSRF Protection Alert: Unable to resolve DNS for Git host '{$bareHost}'.");
            }
            return;
        }

        foreach ($uniqueIps as $ip) {
            if ($httpClient->isPrivateOrReservedIp($ip)) {
                throw new InvalidArgumentException("SSRF Protection Alert: Git host '{$bareHost}' resolves to a private or reserved IP range.");
            }
        }
    }

    /**
     * Assert that a target Git URL (test_url or remote_url) matches a connection's validated base_url origin/host
     * so decrypted credentials are never transmitted to an unrelated server.
     *
     * @throws InvalidArgumentException
     */
    public static function assertMatchesConnectionOrigin(string $targetUrl, string $connectionBaseUrl): void
    {
        $base = trim($connectionBaseUrl);
        if ($base === '') {
            throw new InvalidArgumentException('Git connection has no configured base_url to pin credentials against.');
        }

        $baseParsed = parse_url($base);
        if (!is_array($baseParsed) || empty($baseParsed['scheme']) || empty($baseParsed['host'])) {
            throw new InvalidArgumentException('Git connection base_url is invalid.');
        }

        $baseScheme = strtolower((string)$baseParsed['scheme']);
        $baseHost = strtolower(trim((string)$baseParsed['host'], '[]'));
        $basePort = isset($baseParsed['port']) ? (int)$baseParsed['port'] : ($baseScheme === 'https' ? 443 : 80);

        $trimmed = trim($targetUrl);

        // Standard HTTP(S)/SSH URL
        if (preg_match('/^(https?|ssh):\/\//i', $trimmed) === 1) {
            $parsed = parse_url($trimmed);
            if (!is_array($parsed) || empty($parsed['scheme']) || empty($parsed['host'])) {
                throw new InvalidArgumentException('Malformed target Git URL.');
            }
            $scheme = strtolower((string)$parsed['scheme']);
            $host = strtolower(trim((string)$parsed['host'], '[]'));

            if ($host !== $baseHost) {
                throw new InvalidArgumentException("Target Git URL host '{$host}' does not match connection host '{$baseHost}'.");
            }

            if (in_array($scheme, ['http', 'https'], true)) {
                $port = isset($parsed['port']) ? (int)$parsed['port'] : ($scheme === 'https' ? 443 : 80);
                if ($scheme !== $baseScheme || $port !== $basePort) {
                    throw new InvalidArgumentException('Target Git URL scheme/port must match the connection base_url origin.');
                }
            }
            return;
        }

        // SCP-like SSH syntax: user@host:owner/repo.git
        if (preg_match('/^[a-zA-Z0-9._-]+@([a-zA-Z0-9.-]+):[a-zA-Z0-9._\/~-]+$/', $trimmed, $m) === 1) {
            $scpHost = strtolower((string)$m[1]);
            if ($scpHost !== $baseHost) {
                throw new InvalidArgumentException("Target Git SSH host '{$scpHost}' does not match connection host '{$baseHost}'.");
            }
            return;
        }

        throw new InvalidArgumentException('Target Git URL cannot be bound to a remote Git connection.');
    }

    /**
     * @param string[] $explicitRoots
     * @return string[]
     */
    private static function resolveAllowedLocalRoots(array $explicitRoots): array
    {
        $rawRoots = $explicitRoots;
        if ($rawRoots === []) {
            $envRoots = trim((string)Env::get('GIT_LOCAL_REPO_ROOTS', ''));
            if ($envRoots !== '') {
                $rawRoots = array_map('trim', explode(',', $envRoots));
            }
        }

        $resolved = [];
        foreach ($rawRoots as $root) {
            if (!is_string($root) || trim($root) === '') {
                continue;
            }
            $real = realpath(trim($root));
            if ($real !== false && is_dir($real)) {
                $resolved[] = $real;
            }
        }
        return array_values(array_unique($resolved));
    }

    public static function isTestEnv(): bool
    {
        $env = strtolower(trim((string)Env::get('APP_ENV', 'production')));
        return in_array($env, ['testing', 'test'], true);
    }

    /**
     * Validate an HTTPS/HTTP base URL for a provider API (e.g., GitHub Enterprise).
     */
    public static function validateApiBaseUrl(string $url): string
    {
        $trimmed = rtrim(trim($url), '/');
        if ($trimmed === '') {
            return '';
        }

        if (preg_match('/[\x00-\x1F\x7F\s]/', $trimmed) === 1) {
            throw new InvalidArgumentException('Provider base URL contains invalid characters.');
        }

        $parsed = parse_url($trimmed);
        if ($parsed === false || empty($parsed['scheme']) || empty($parsed['host'])) {
            throw new InvalidArgumentException('Invalid provider base URL.');
        }

        $scheme = strtolower((string)$parsed['scheme']);
        if (!in_array($scheme, ['https', 'http'], true)) {
            throw new InvalidArgumentException('Provider base URL must use https:// or http://.');
        }

        return $trimmed;
    }

    /**
     * Validate a Git ref (branch name, tag name, or commit SHA).
     */
    public static function validateRef(string $ref): string
    {
        $trimmed = trim($ref);
        if ($trimmed === '') {
            throw new InvalidArgumentException('Git ref must not be empty.');
        }
        if (strlen($trimmed) > 256) {
            throw new InvalidArgumentException('Git ref exceeds maximum length.');
        }
        if (
            str_starts_with($trimmed, '-')
            || str_contains($trimmed, '..')
            || str_contains($trimmed, '@{')
            || str_contains($trimmed, '\\')
            || preg_match('/[\x00-\x1F\x7F\s~^:?*\[]/', $trimmed) === 1
        ) {
            throw new InvalidArgumentException('Invalid Git ref name.');
        }

        return $trimmed;
    }

    /**
     * Validate a commit SHA (7 to 40 hex characters).
     */
    public static function validateSha(string $sha): string
    {
        $trimmed = trim($sha);
        if (preg_match('/^[0-9a-fA-F]{7,40}$/', $trimmed) !== 1) {
            throw new InvalidArgumentException('Invalid Git commit SHA.');
        }
        return strtolower($trimmed);
    }

    /**
     * Validate and normalize a repository-internal relative path (for tree/blob browsing).
     * Rejects absolute paths, null bytes, backslashes, and any '..' traversal segment.
     */
    public static function validateRepoPath(string $path, bool $allowEmpty = true): string
    {
        if (str_contains($path, "\0") || str_contains($path, '\\') || preg_match('/[\x00-\x1F\x7F]/', $path) === 1) {
            throw new InvalidArgumentException('Repository path contains forbidden characters.');
        }

        $trimmed = trim($path);
        if ($trimmed === '' || $trimmed === '.') {
            if ($allowEmpty) {
                return '';
            }
            throw new InvalidArgumentException('Repository file path is required.');
        }

        if (str_starts_with($trimmed, '/') || str_starts_with($trimmed, '-')) {
            throw new InvalidArgumentException('Repository path must be relative and must not start with / or -.');
        }

        $segments = explode('/', trim($trimmed, '/'));
        $cleanSegments = [];
        foreach ($segments as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                throw new InvalidArgumentException('Path traversal detected in repository path.');
            }
            $cleanSegments[] = $seg;
        }

        $normalized = implode('/', $cleanSegments);
        if ($normalized === '' && !$allowEmpty) {
            throw new InvalidArgumentException('Repository file path is required.');
        }

        return $normalized;
    }

    /**
     * Validate a repository mirror ID so it can never escape storage/app/private/git_mirrors.
     */
    public static function validateMirrorId(string $id): string
    {
        if (preg_match('/^[a-zA-Z0-9_-]{4,64}$/', $id) !== 1) {
            throw new InvalidArgumentException('Invalid repository mirror identifier.');
        }
        return $id;
    }

    public static function isLocalEnv(): bool
    {
        $env = strtolower(trim((string)Env::get('APP_ENV', 'production')));
        return in_array($env, ['local', 'development', 'dev', 'testing', 'test'], true);
    }
}
