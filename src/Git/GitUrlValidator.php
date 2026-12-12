<?php
declare(strict_types=1);

namespace Nexus\Git;

use InvalidArgumentException;
use Nexus\Core\Env;

/**
 * Hardened Git URL, Ref, and Repository Path Validator
 *
 * Defends against Git CLI flag injection (-u, --upload-pack), unsafe transport
 * schemes (ext::, fd::, git://), null-byte smuggling, and path traversal.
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
     *    (or APP_ENV is testing/local/dev) and the target is a verified git repo directory.
     *
     * @throws InvalidArgumentException
     */
    public static function validateCloneUrl(string $url, bool $allowLocalPaths = false): string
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
            return $trimmed;
        }

        // 2. SCP-like SSH syntax: git@github.com:owner/repo.git
        if (preg_match('/^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+:[a-zA-Z0-9._\/~-]+$/', $trimmed) === 1) {
            if (str_contains($trimmed, '..')) {
                throw new InvalidArgumentException('Git SSH URL must not contain path traversal segments.');
            }
            return $trimmed;
        }

        // 3. Reject file:// and any other explicit scheme
        if (str_contains($trimmed, '://')) {
            throw new InvalidArgumentException('Unsupported Git URL protocol scheme. Allowed: https, http, ssh, or git@host:path.');
        }

        // 4. Explicit local git repository path (ONLY when allowed in test/dev)
        $localAllowed = $allowLocalPaths || self::isLocalEnv();
        if ($localAllowed && str_starts_with($trimmed, '/')) {
            if (str_contains($trimmed, '..')) {
                throw new InvalidArgumentException('Local Git repository path must not contain traversal segments.');
            }
            $real = realpath($trimmed);
            if ($real === false || !is_dir($real)) {
                throw new InvalidArgumentException('Local Git repository directory does not exist.');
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
