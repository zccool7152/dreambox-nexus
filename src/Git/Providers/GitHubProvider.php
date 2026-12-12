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
     * @return array<string, string>
     */
    private function buildHeaders(string $token): array
    {
        return [
            'Accept' => 'application/vnd.github+json',
            'Authorization' => 'Bearer ' . $token,
            'X-GitHub-Api-Version' => '2022-11-28',
            'User-Agent' => 'Dreambox-Nexus-Git/1.0',
        ];
    }
}
