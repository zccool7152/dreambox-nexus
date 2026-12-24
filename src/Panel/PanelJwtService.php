<?php
declare(strict_types=1);

namespace Nexus\Panel;

use InvalidArgumentException;
use Nexus\Core\Env;
use Nexus\Crypto\Crypto;

/**
 * DBPanel Zero-Dependency RFC 7519 HS256 JWT Service
 *
 * Uses a domain-separated HKDF-SHA256 subkey (`dbpanel-jwt-hs256-v1`).
 * Strictly rejects `alg: none`, non-HS256 algorithms, tampered signatures,
 * and expired/future tokens.
 */
class PanelJwtService
{
    public const ISSUER = 'dbpanel';
    public const MIN_TTL = 60;
    public const MAX_TTL = 3600;

    private string $signingKey;

    public function __construct(?string $masterKey = null)
    {
        $resolved = $masterKey ?? '';
        if ($resolved === '' && class_exists(Env::class)) {
            $resolved = (string)Env::get('DBPANEL_JWT_KEY', '');
            if ($resolved === '') {
                $resolved = (string)Env::get('APP_KEY', '');
            }
        }
        if ($resolved === '') {
            throw new InvalidArgumentException('PanelJwtService requires DBPANEL_JWT_KEY or APP_KEY.');
        }

        $this->signingKey = Crypto::deriveSubkey($resolved, 'dbpanel-jwt-hs256-v1', 32);
    }

    /**
     * Issue a signed HS256 JWT scoped to an authorized DBPanel context.
     *
     * @param array<string, mixed> $user
     * @param array<string, mixed> $context
     * @return array{token: string, token_type: string, expires_in: int, expires_at: string, claims: array<string, mixed>}
     */
    public function issue(array $user, array $context, int $ttlSeconds = 900, bool $mfaVerified = false, ?int $now = null): array
    {
        $sub = trim((string)($user['id'] ?? ''));
        if ($sub === '') {
            throw new InvalidArgumentException('Cannot issue JWT without user id.');
        }

        $ttl = max(self::MIN_TTL, min(self::MAX_TTL, $ttlSeconds));
        $issuedAt = $now ?? time();
        $exp = $issuedAt + $ttl;

        $header = ['alg' => 'HS256', 'typ' => 'JWT'];
        $claims = [
            'iss' => self::ISSUER,
            'sub' => $sub,
            'roles' => array_values((array)($user['roles'] ?? ['Member'])),
            'jti' => 'pjwt_' . bin2hex(random_bytes(8)),
            'iat' => $issuedAt,
            'nbf' => $issuedAt,
            'exp' => $exp,
            'ctx_role' => (string)($context['context_role'] ?? 'user'),
            'tenant_id' => (string)($context['tenant_id'] ?? ''),
            'tier_max' => (int)($context['tier_max'] ?? 0),
            'mfa_verified' => $mfaVerified,
        ];

        $headerB64 = self::base64UrlEncode((string)json_encode($header, JSON_UNESCAPED_SLASHES));
        $claimsB64 = self::base64UrlEncode((string)json_encode($claims, JSON_UNESCAPED_SLASHES));
        $signingInput = "{$headerB64}.{$claimsB64}";
        $sig = hash_hmac('sha256', $signingInput, $this->signingKey, true);
        $sigB64 = self::base64UrlEncode($sig);

        return [
            'token' => "{$signingInput}.{$sigB64}",
            'token_type' => 'Bearer',
            'expires_in' => $ttl,
            'expires_at' => gmdate('c', $exp),
            'claims' => $claims,
        ];
    }

    /**
     * Verify an HS256 JWT and return its decoded claims array, or null if invalid.
     *
     * @return array<string, mixed>|null
     */
    public function verify(string $jwt, ?int $now = null): ?array
    {
        $parts = explode('.', trim($jwt));
        if (count($parts) !== 3) {
            return null;
        }

        [$headerB64, $claimsB64, $sigB64] = $parts;
        if ($headerB64 === '' || $claimsB64 === '' || $sigB64 === '') {
            return null;
        }

        $headerJson = self::base64UrlDecode($headerB64);
        $claimsJson = self::base64UrlDecode($claimsB64);
        $sig = self::base64UrlDecode($sigB64);
        if ($headerJson === null || $claimsJson === null || $sig === null) {
            return null;
        }

        $header = json_decode($headerJson, true);
        if (!is_array($header) || ($header['alg'] ?? '') !== 'HS256') {
            return null;
        }

        $expectedSig = hash_hmac('sha256', "{$headerB64}.{$claimsB64}", $this->signingKey, true);
        if (!hash_equals($expectedSig, $sig)) {
            return null;
        }

        $claims = json_decode($claimsJson, true);
        if (!is_array($claims)) {
            return null;
        }

        if (($claims['iss'] ?? '') !== self::ISSUER) {
            return null;
        }
        if (trim((string)($claims['sub'] ?? '')) === '') {
            return null;
        }

        $current = $now ?? time();
        $nbf = (int)($claims['nbf'] ?? 0);
        $exp = (int)($claims['exp'] ?? 0);
        if ($nbf > $current + 5 || $exp <= $current) {
            return null;
        }

        return $claims;
    }

    public static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $data): ?string
    {
        $remainder = strlen($data) % 4;
        if ($remainder !== 0) {
            $data .= str_repeat('=', 4 - $remainder);
        }
        $decoded = base64_decode(strtr($data, '-_', '+/'), true);
        return $decoded === false ? null : $decoded;
    }
}
