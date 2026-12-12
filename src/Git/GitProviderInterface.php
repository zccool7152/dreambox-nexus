<?php
declare(strict_types=1);

namespace Nexus\Git;

/**
 * Contract for Git Hosting Provider Adapters (GitHub, Generic Git, GitLab, Gitea, Bitbucket, etc.)
 */
interface GitProviderInterface
{
    /**
     * Canonical provider identifier (e.g., 'github', 'generic').
     */
    public function getName(): string;

    /**
     * Whether this provider supports listing remote repositories via API.
     */
    public function supportsDiscovery(): bool;

    /**
     * Verify that the connection credentials and endpoint are reachable/valid.
     *
     * @param array<string, mixed> $connection Connection record (without decrypted secret)
     * @param string|null $secret Decrypted PAT or password (never logged or returned)
     * @return array{ok: bool, account: ?string, message: string, meta: array<string, mixed>}
     */
    public function verifyConnection(array $connection, ?string $secret = null): array;

    /**
     * List remote repositories accessible via this connection.
     *
     * @param array<string, mixed> $connection Connection record
     * @param string|null $secret Decrypted PAT or password
     * @param array<string, mixed> $options Optional filters (q, page, per_page, visibility)
     * @return array<int, array<string, mixed>>
     */
    public function listRemoteRepos(array $connection, ?string $secret = null, array $options = []): array;
}
