<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use RuntimeException;

/**
 * Scoped AI Agent Bearer Token Minting & Verification Service
 *
 * Tokens use the recognizable prefix `nxpm_` and are stored strictly as
 * domain-separated SHA-256 hashes (raw plaintext is shown once at creation).
 */
class AgentTokenService
{
    public const TOKEN_PREFIX = 'nxpm_';
    public const VALID_SCOPES = ['pm:read', 'pm:write', 'pm:claim', 'pm:handoff', 'pm:admin'];

    private AgentRepository $repo;

    public function __construct(AgentRepository $repo)
    {
        $this->repo = $repo;
    }

    public static function hashToken(string $rawToken): string
    {
        return hash('sha256', 'nexus-pm-token-v1|' . $rawToken);
    }

    /**
     * Scoped `nxpm_` AI agent bearer tokens are strictly confined to PM routes (`/api/v1/pm/*` and `/projects/*`).
     */
    public static function isAllowedPath(string $path): bool
    {
        $normalized = '/' . ltrim(strtolower(trim($path)), '/');
        return $normalized === '/api/v1/pm'
            || str_starts_with($normalized, '/api/v1/pm/')
            || $normalized === '/projects'
            || str_starts_with($normalized, '/projects/');
    }

    /**
     * Mint a new scoped Bearer token for an active AI agent profile.
     *
     * @param array<int, string> $scopes
     * @param array<int, string> $projectIds
     * @return array{token: array<string, mixed>, plaintext_token: string}
     */
    public function mintToken(
        string $agentId,
        string $name,
        array $scopes,
        array $projectIds,
        ?int $expiresInDays,
        string $createdBy
    ): array {
        $agent = $this->repo->findAgentById($agentId);
        if ($agent === null) {
            throw new RuntimeException('AI agent profile not found.', 404);
        }
        if (($agent['status'] ?? '') !== 'active') {
            throw new InvalidArgumentException('Cannot mint token for a suspended or revoked agent.', 422);
        }

        $name = trim($name);
        if ($name === '') {
            throw new InvalidArgumentException('Token name is required.', 422);
        }

        $cleanScopes = [];
        foreach ($scopes as $s) {
            $s = strtolower(trim((string)$s));
            if (in_array($s, self::VALID_SCOPES, true)) {
                $cleanScopes[$s] = true;
            }
        }
        $cleanScopes = array_keys($cleanScopes);
        if ($cleanScopes === []) {
            throw new InvalidArgumentException('At least one valid scope (pm:read, pm:write, pm:claim, pm:handoff, pm:admin) is required.', 422);
        }

        $cleanProjects = array_values(array_unique(array_filter(array_map(static fn($p) => trim((string)$p), $projectIds))));
        $expiresAt = null;
        if ($expiresInDays !== null && $expiresInDays > 0) {
            $expiresAt = time() + (min(365, $expiresInDays) * 86400);
        }

        $prefixPart = bin2hex(random_bytes(4));
        $secretPart = bin2hex(random_bytes(24));
        $plaintext = self::TOKEN_PREFIX . $prefixPart . '_' . $secretPart;
        $tokenPrefix = self::TOKEN_PREFIX . $prefixPart;
        $tokenHash = self::hashToken($plaintext);

        $record = [
            'id' => 'tok_' . bin2hex(random_bytes(10)),
            'agent_id' => $agentId,
            'name' => $name,
            'token_prefix' => $tokenPrefix,
            'token_hash' => $tokenHash,
            'scopes' => $cleanScopes,
            'project_ids' => $cleanProjects,
            'expires_at' => $expiresAt,
            'last_used_at' => null,
            'revoked_at' => null,
            'created_by' => $createdBy,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ];

        $saved = $this->repo->createTokenRecord($record);

        return [
            'token' => $saved,
            'plaintext_token' => $plaintext,
        ];
    }

    /**
     * Authenticate a raw `nxpm_...` Bearer token and return a standardized agent principal.
     *
     * @return array<string, mixed>|null
     */
    public function authenticate(string $rawToken): ?array
    {
        if (!str_starts_with($rawToken, self::TOKEN_PREFIX)) {
            return null;
        }

        $hash = self::hashToken($rawToken);
        $token = $this->repo->findTokenByHash($hash);
        if ($token === null) {
            return null;
        }

        if (($token['revoked_at'] ?? null) !== null) {
            return null;
        }

        $expiresAt = $token['expires_at'] ?? null;
        if ($expiresAt !== null && (int)$expiresAt <= time()) {
            return null;
        }

        $agent = $this->repo->findAgentById((string)$token['agent_id']);
        if ($agent === null || ($agent['status'] ?? '') !== 'active') {
            return null;
        }

        $this->repo->touchTokenLastUsed((string)$token['id']);

        return [
            'id' => (string)$agent['id'],
            'name' => (string)$agent['name'],
            'email' => (string)$agent['slug'] . '@agents.nexus.local',
            'username' => (string)$agent['slug'],
            'roles' => ['Member'],
            'groups' => ['AI-Agents'],
            'guard' => 'bearer',
            'is_agent' => true,
            'actor_type' => 'agent',
            'agent_slug' => (string)$agent['slug'],
            'model_hint' => $agent['model_hint'],
            'token_id' => (string)$token['id'],
            'token_scopes' => (array)($token['scopes'] ?? []),
            'token_project_ids' => (array)($token['project_ids'] ?? []),
        ];
    }
}
