<?php
declare(strict_types=1);

namespace Nexus\Git\Providers;

use InvalidArgumentException;
use Nexus\Git\GitMirrorService;
use Nexus\Git\GitProviderInterface;
use Nexus\Git\GitUrlValidator;

/**
 * Generic Git Provider Adapter
 *
 * Works with ANY Git server (GitLab, Gitea, Bitbucket, self-hosted SSH/HTTPS Git)
 * using safe `git ls-remote` execution via proc_open with strict argv arrays.
 */
class GenericGitProvider implements GitProviderInterface
{
    private GitMirrorService $mirrorService;

    public function __construct(?GitMirrorService $mirrorService = null)
    {
        $this->mirrorService = $mirrorService ?? new GitMirrorService();
    }

    public function getName(): string
    {
        return 'generic';
    }

    public function supportsDiscovery(): bool
    {
        return false;
    }

    public function verifyConnection(array $connection, ?string $secret = null): array
    {
        $testUrl = trim((string)($connection['test_url'] ?? $connection['clone_url'] ?? ''));
        $baseUrl = trim((string)($connection['base_url'] ?? ''));
        $username = isset($connection['username']) ? (string)$connection['username'] : null;

        // If a specific repository URL is supplied, run a live `git ls-remote` check
        if ($testUrl !== '') {
            try {
                if ($baseUrl !== '') {
                    GitUrlValidator::assertMatchesConnectionOrigin($testUrl, $baseUrl);
                }
                $safeUrl = GitUrlValidator::validateCloneUrl(
                    $testUrl,
                    $this->mirrorService->allowsLocalPaths(),
                    $this->mirrorService->getAllowedLocalRoots()
                );
            } catch (InvalidArgumentException $e) {
                return [
                    'ok' => false,
                    'account' => null,
                    'message' => $e->getMessage(),
                    'meta' => [],
                ];
            }

            $probe = $this->mirrorService->probeRemote($safeUrl, $username, $secret);
            return [
                'ok' => $probe['ok'],
                'account' => $username !== '' ? $username : null,
                'message' => $probe['message'],
                'meta' => [
                    'refs_count' => $probe['refs_count'] ?? 0,
                ],
            ];
        }

        // Otherwise validate the host base_url format if provided
        if ($baseUrl !== '') {
            try {
                $safeBase = GitUrlValidator::validateApiBaseUrl($baseUrl);
            } catch (InvalidArgumentException $e) {
                return [
                    'ok' => false,
                    'account' => null,
                    'message' => $e->getMessage(),
                    'meta' => [],
                ];
            }

            return [
                'ok' => true,
                'account' => $username !== '' ? $username : null,
                'message' => 'Generic Git host URL validated.',
                'meta' => ['base_url' => $safeBase],
            ];
        }

        return [
            'ok' => true,
            'account' => $username !== '' ? $username : null,
            'message' => 'Generic Git credentials stored (verify by syncing a repository).',
            'meta' => [],
        ];
    }

    public function listRemoteRepos(array $connection, ?string $secret = null, array $options = []): array
    {
        // Generic Git protocol (git ls-remote) does not expose a repository discovery endpoint
        return [];
    }
}
