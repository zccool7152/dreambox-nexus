<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

use InvalidArgumentException;
use Nexus\Panel\SecretsVault;
use RuntimeException;

/**
 * Encrypted Scoped Bearer Token Vault for Cloudflare v4 API
 *
 * Wraps `SecretsVault` (`provider = 'cloudflare'`) with strict permission-group
 * allowlisting, IP condition CIDR validation, expiration tracking, and
 * in-memory-only decryption for outbound `CloudflareClient` requests.
 */
class CloudflareTokenVault
{
    public const PROVIDER = 'cloudflare';

    /** @var list<string> */
    public const ALLOWED_SCOPES = [
        'zone:read',
        'zone:dns:read',
        'zone:dns:edit',
        'account:tunnel:read',
        'account:tunnel:edit',
        'account:cloudflare_one:edit',
        'account:lb:read',
        'account:lb:edit',
    ];

    /** @var list<string> */
    private const BLOCKED_AUTH_TYPES = [
        'global_api_key',
        'global',
        'x_auth_key',
        'x-auth-key',
        'x_auth_email',
        'x-auth-email',
    ];

    private SecretsVault $vault;

    public function __construct(SecretsVault $vault)
    {
        $this->vault = $vault;
    }

    /**
     * Validate and store an encrypted scoped Cloudflare Bearer token.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed> Public metadata only (zero plaintext or ciphertext).
     */
    public function storeToken(array $input, string $actor, string $traceId = ''): array
    {
        $authType = strtolower(trim((string)($input['auth_type'] ?? ($input['kind'] ?? 'scoped_bearer_token'))));
        if (in_array($authType, self::BLOCKED_AUTH_TYPES, true)) {
            throw new InvalidArgumentException('Cloudflare Global API Keys are strictly prohibited; use scoped Bearer API tokens only.');
        }
        if (isset($input['x_auth_key']) || isset($input['x_auth_email'])) {
            throw new InvalidArgumentException('X-Auth-Key / X-Auth-Email fields are strictly prohibited.');
        }

        $scopes = $this->parseAndValidateScopes($input['scopes'] ?? ($input['scope'] ?? ''));
        $ipConditions = $this->validateIpConditions($input['ip_conditions'] ?? []);

        $expiresAt = null;
        if (isset($input['expires_at']) && trim((string)$input['expires_at']) !== '') {
            $rawExp = trim((string)$input['expires_at']);
            $ts = strtotime($rawExp);
            if ($ts === false) {
                throw new InvalidArgumentException("Invalid expires_at timestamp '{$rawExp}'.");
            }
            if ($ts <= time()) {
                throw new InvalidArgumentException('Cloudflare token expires_at must be in the future.');
            }
            $expiresAt = gmdate('c', $ts);
        }

        $value = trim((string)($input['value'] ?? ($input['token'] ?? '')));
        if ($value === '') {
            throw new InvalidArgumentException('Cloudflare Bearer token value cannot be empty.');
        }

        $public = $this->vault->storeSecret([
            'tenant_id' => trim((string)($input['tenant_id'] ?? 'global')),
            'provider' => self::PROVIDER,
            'name' => trim((string)($input['name'] ?? '')),
            'scope' => implode(',', $scopes),
            'kind' => 'scoped_bearer_token',
            'value' => $value,
            'expires_at' => $expiresAt,
            'ip_conditions' => $ipConditions,
        ], $actor, $traceId);

        return $this->enrich($public);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listTokens(?string $tenantId = null, bool $includeRevoked = false): array
    {
        $items = $this->vault->listSecrets($tenantId, self::PROVIDER, $includeRevoked);
        return array_map(fn (array $item): array => $this->enrich($item), $items);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findToken(string $id): ?array
    {
        $pub = $this->vault->findPublicById($id);
        if ($pub === null || ($pub['provider'] ?? '') !== self::PROVIDER) {
            return null;
        }
        return $this->enrich($pub);
    }

    /**
     * @return array<string, mixed>
     */
    public function rotateToken(
        string $id,
        string $newValue,
        string $actor,
        ?string $newExpiresAt = null,
        string $traceId = ''
    ): array {
        $existing = $this->findToken($id);
        if ($existing === null) {
            throw new RuntimeException("Cloudflare token '{$id}' not found.", 404);
        }

        if ($newExpiresAt !== null && trim($newExpiresAt) !== '') {
            $ts = strtotime(trim($newExpiresAt));
            if ($ts === false || $ts <= time()) {
                throw new InvalidArgumentException('New expires_at must be a valid future timestamp.');
            }
            $newExpiresAt = gmdate('c', $ts);
        }

        $rotated = $this->vault->rotateSecret($id, trim($newValue), $actor, $newExpiresAt, $traceId);
        return $this->enrich($rotated);
    }

    /**
     * @return array<string, mixed>
     */
    public function revokeToken(string $id, string $actor, string $traceId = ''): array
    {
        $existing = $this->findToken($id);
        if ($existing === null) {
            throw new RuntimeException("Cloudflare token '{$id}' not found.", 404);
        }
        $revoked = $this->vault->revokeSecret($id, $actor, $traceId);
        return $this->enrich($revoked);
    }

    /**
     * Decrypt a scoped Cloudflare token strictly in memory and return a configured CloudflareClient.
     */
    public function getClientForToken(
        string $id,
        string $actor,
        string $traceId = '',
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
    ): CloudflareClient {
        $meta = $this->findToken($id);
        if ($meta === null) {
            throw new RuntimeException("Cloudflare token '{$id}' not found.", 404);
        }
        if (!empty($meta['is_revoked'])) {
            throw new RuntimeException("Cloudflare token '{$id}' has been revoked.", 422);
        }
        if (!empty($meta['is_expired'])) {
            throw new RuntimeException("Cloudflare token '{$id}' is expired.", 422);
        }

        $plaintext = $this->vault->decryptSecret($id, $actor, $traceId, true);
        return new CloudflareClient($plaintext, 15, 5, 3, 250, $httpTransport, $sleepFn);
    }

    /**
     * @return list<string>
     */
    private function parseAndValidateScopes(mixed $raw): array
    {
        $parts = [];
        if (is_array($raw)) {
            $parts = array_map('strval', $raw);
        } elseif (is_string($raw)) {
            $parts = preg_split('/[\s,]+/', trim($raw)) ?: [];
        }

        $scopes = [];
        foreach ($parts as $p) {
            $s = strtolower(trim($p));
            if ($s === '') {
                continue;
            }
            if (in_array($s, self::BLOCKED_AUTH_TYPES, true) || $s === '*') {
                throw new InvalidArgumentException("Scope '{$s}' is strictly prohibited; specify least-privilege scopes.");
            }
            if (!in_array($s, self::ALLOWED_SCOPES, true)) {
                throw new InvalidArgumentException("Unsupported Cloudflare token scope '{$s}'.");
            }
            if (!in_array($s, $scopes, true)) {
                $scopes[] = $s;
            }
        }

        if ($scopes === []) {
            throw new InvalidArgumentException('At least one valid least-privilege Cloudflare token scope is required.');
        }

        return $scopes;
    }

    /**
     * @return list<string>
     */
    private function validateIpConditions(mixed $raw): array
    {
        if ($raw === null || $raw === '' || $raw === []) {
            return [];
        }
        $list = is_array($raw) ? $raw : (preg_split('/[\s,]+/', trim((string)$raw)) ?: []);
        $out = [];
        foreach ($list as $entry) {
            $ip = trim((string)$entry);
            if ($ip === '') {
                continue;
            }
            if (str_contains($ip, '/')) {
                [$addr, $mask] = explode('/', $ip, 2);
                $isV4 = filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
                $isV6 = filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
                $maxMask = $isV4 ? 32 : ($isV6 ? 128 : -1);
                if ($maxMask < 0 || !ctype_digit($mask) || (int)$mask < 0 || (int)$mask > $maxMask) {
                    throw new InvalidArgumentException("Invalid IP condition CIDR '{$ip}'.");
                }
            } elseif (filter_var($ip, FILTER_VALIDATE_IP) === false) {
                throw new InvalidArgumentException("Invalid IP condition address '{$ip}'.");
            }
            if (!in_array($ip, $out, true)) {
                $out[] = $ip;
            }
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $public
     * @return array<string, mixed>
     */
    private function enrich(array $public): array
    {
        $scopeStr = (string)($public['scope'] ?? '');
        $public['scopes'] = array_values(array_filter(array_map('trim', explode(',', $scopeStr))));

        $exp = (string)($public['expires_at'] ?? '');
        $ts = $exp !== '' ? strtotime($exp) : false;
        if ($ts === false) {
            $public['is_expired'] = false;
            $public['days_until_expiry'] = null;
        } else {
            $diffDays = (int)floor(($ts - time()) / 86400);
            $public['is_expired'] = $ts <= time();
            $public['days_until_expiry'] = $diffDays;
        }
        return $public;
    }
}
