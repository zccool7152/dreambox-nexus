<?php
declare(strict_types=1);

namespace Nexus\Assets;

use InvalidArgumentException;
use RuntimeException;

/**
 * One-Time (Burn-After-Download) & Expiring Share Link Engine
 *
 * - Generates 256-bit CSPRNG share tokens; stores only SHA-256 hash + short prefix
 * - Supports one-time burn-after-first-download, custom max_downloads, TTL expiration,
 *   optional passphrase (Argon2id/bcrypt), optional Nexus auth requirement, and IP/CIDR allowlist
 * - Uses exclusive file locking around redemption so concurrent requests cannot double-redeem
 *   a one-time share link
 */
class AssetShareService
{
    public const MIN_PASSPHRASE_LENGTH = 8;
    public const MAX_PASSPHRASE_FAILURES = 5;
    public const PASSPHRASE_LOCKOUT_SECONDS = 900;

    private AssetRepository $repo;
    private string $lockFile;
    private string $throttleFile;

    public function __construct(AssetRepository $repo, ?string $lockDir = null)
    {
        $this->repo = $repo;
        $dir = rtrim($lockDir ?? (dirname(__DIR__, 2) . '/storage/app/private/assets'), '/\\');
        $this->lockFile = $dir . DIRECTORY_SEPARATOR . '.share_redeem.lock';
        $this->throttleFile = $dir . DIRECTORY_SEPARATOR . '.share_passphrase_throttle.json';
    }

    /**
     * Create a new share link. Returns the share record PLUS `raw_token` (shown once).
     *
     * @param array<string, mixed> $asset
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    public function createShareLink(array $asset, string $actorId, array $options = []): array
    {
        $isOneTime = array_key_exists('is_one_time', $options) ? (bool)$options['is_one_time'] : true;
        $maxDownloads = $isOneTime ? 1 : max(0, min(1000, (int)($options['max_downloads'] ?? 1)));

        $ttlMinutes = isset($options['ttl_minutes']) ? (int)$options['ttl_minutes'] : 1440; // 24h default
        if ($ttlMinutes < 1 || $ttlMinutes > 43200) { // max 30 days
            throw new InvalidArgumentException('ttl_minutes must be between 1 minute and 43200 minutes (30 days).', 422);
        }
        $expiresAt = gmdate('Y-m-d H:i:s', time() + ($ttlMinutes * 60));

        $passphraseHash = null;
        $passphrase = isset($options['passphrase']) ? trim((string)$options['passphrase']) : '';
        if ($passphrase !== '') {
            if (strlen($passphrase) < self::MIN_PASSPHRASE_LENGTH) {
                throw new InvalidArgumentException('Share passphrase must be at least ' . self::MIN_PASSPHRASE_LENGTH . ' characters.', 422);
            }
            $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;
            $passphraseHash = password_hash($passphrase, $algo);
        }

        $allowedIp = isset($options['allowed_ip_cidr']) ? trim((string)$options['allowed_ip_cidr']) : '';
        if ($allowedIp !== '' && !$this->isValidIpOrCidr($allowedIp)) {
            throw new InvalidArgumentException('allowed_ip_cidr must be a valid IPv4/IPv6 address or IPv4 CIDR block.', 422);
        }

        $label = isset($options['label']) ? substr(trim((string)$options['label']), 0, 160) : null;
        $requireAuth = !empty($options['require_auth']);

        $rawToken = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $rawToken);
        $tokenPrefix = substr($rawToken, 0, 10);

        $record = $this->repo->createShareLink([
            'asset_id' => (string)$asset['id'],
            'token_hash' => $tokenHash,
            'token_prefix' => $tokenPrefix,
            'label' => $label !== '' ? $label : null,
            'created_by' => $actorId,
            'is_one_time' => $isOneTime ? 1 : 0,
            'max_downloads' => $maxDownloads,
            'require_auth' => $requireAuth ? 1 : 0,
            'passphrase_hash' => $passphraseHash,
            'allowed_ip_cidr' => $allowedIp !== '' ? $allowedIp : null,
            'expires_at' => $expiresAt,
        ]);

        $sanitized = $this->sanitizeForResponse($record);
        $sanitized['raw_token'] = $rawToken;
        return $sanitized;
    }

    /**
     * Inspect a share token safely without burning or incrementing downloads.
     * Withholds sensitive asset metadata when auth, IP allowlist, or passphrase gates are unmet.
     *
     * @param array<string, mixed>|null $authenticatedUser
     * @return array<string, mixed>
     */
    public function inspectToken(string $rawToken, ?string $clientIp = null, ?array $authenticatedUser = null): array
    {
        $cleanToken = trim($rawToken);
        if ($cleanToken === '' || !preg_match('/^[a-f0-9]{32,128}$/i', $cleanToken)) {
            return ['valid' => false, 'status' => 'not_found', 'reason' => 'Invalid share link token.'];
        }

        $link = $this->repo->findShareLinkByTokenHash(hash('sha256', $cleanToken));
        if ($link === null) {
            return ['valid' => false, 'status' => 'not_found', 'reason' => 'Share link does not exist.'];
        }

        $link = $this->refreshExpirationState($link);
        $asset = $this->repo->findAssetById((string)$link['asset_id']);
        if ($asset === null) {
            return ['valid' => false, 'status' => 'shredded', 'reason' => 'The shared asset has been shredded or removed.'];
        }

        $status = (string)$link['status'];
        $remaining = $link['max_downloads'] > 0
            ? max(0, (int)$link['max_downloads'] - (int)$link['download_count'])
            : null;

        $authMissing = !empty($link['require_auth']) && $authenticatedUser === null;
        $ipUnauthorized = !empty($link['allowed_ip_cidr']) && ($clientIp === null || !$this->ipMatchesRule($clientIp, (string)$link['allowed_ip_cidr']));
        $requiresPass = !empty($link['passphrase_hash']);
        $withholdMetadata = $authMissing || $ipUnauthorized || $requiresPass;

        $assetPayload = $withholdMetadata
            ? [
                'id' => null,
                'filename' => 'Protected File',
                'mime_type' => 'protected',
                'size_bytes' => 0,
                'sha256_hash' => '',
                'is_encrypted' => (bool)$asset['is_encrypted'],
                'classification' => 'protected',
            ]
            : [
                'id' => $asset['id'],
                'filename' => $asset['original_filename'],
                'mime_type' => $asset['mime_type'],
                'size_bytes' => $asset['size_bytes'],
                'sha256_hash' => $asset['sha256_hash'],
                'is_encrypted' => (bool)$asset['is_encrypted'],
                'classification' => $asset['classification'],
            ];

        return [
            'valid' => $status === 'active',
            'status' => $status,
            'share_id' => $link['id'],
            'label' => $withholdMetadata ? null : $link['label'],
            'is_one_time' => (bool)$link['is_one_time'],
            'max_downloads' => (int)$link['max_downloads'],
            'download_count' => (int)$link['download_count'],
            'remaining_downloads' => $remaining,
            'requires_passphrase' => $requiresPass,
            'require_auth' => (bool)$link['require_auth'],
            'has_ip_restriction' => !empty($link['allowed_ip_cidr']),
            'metadata_withheld' => $withholdMetadata,
            'expires_at' => $link['expires_at'],
            'burned_at' => $link['burned_at'],
            'revoked_at' => $link['revoked_at'],
            'asset' => $assetPayload,
        ];
    }

    /**
     * Atomically validate and redeem a share token.
     * Burns one-time links (or links reaching max_downloads) BEFORE returning the asset.
     *
     * @param array<string, mixed>|null $authenticatedUser
     * @return array{ok: bool, http_status: int, reason?: string, burned?: bool, share?: array<string, mixed>, asset?: array<string, mixed>}
     */
    public function redeemToken(
        string $rawToken,
        ?string $passphrase,
        string $clientIp,
        ?array $authenticatedUser = null
    ): array {
        $cleanToken = trim($rawToken);
        if ($cleanToken === '' || !preg_match('/^[a-f0-9]{32,128}$/i', $cleanToken)) {
            return ['ok' => false, 'http_status' => 404, 'reason' => 'Invalid share link token.'];
        }

        return $this->withExclusiveLock(function () use ($cleanToken, $passphrase, $clientIp, $authenticatedUser): array {
            $link = $this->repo->findShareLinkByTokenHash(hash('sha256', $cleanToken));
            if ($link === null) {
                return ['ok' => false, 'http_status' => 404, 'reason' => 'Share link not found.'];
            }

            $link = $this->refreshExpirationState($link);
            if ($link['status'] !== 'active') {
                $msg = match ($link['status']) {
                    'burned' => 'This one-time share link has already been used and permanently burned.',
                    'expired' => 'This share link has expired.',
                    'revoked' => 'This share link has been revoked by its owner.',
                    default => 'This share link is no longer active.',
                };
                return ['ok' => false, 'http_status' => 410, 'reason' => $msg, 'share' => $this->sanitizeForResponse($link)];
            }

            $asset = $this->repo->findAssetById((string)$link['asset_id']);
            if ($asset === null) {
                return ['ok' => false, 'http_status' => 410, 'reason' => 'The shared asset has been shredded or removed.', 'share' => $this->sanitizeForResponse($link)];
            }

            if (!empty($link['require_auth']) && $authenticatedUser === null) {
                return ['ok' => false, 'http_status' => 401, 'reason' => 'Authentication to Dreambox Nexus is required to redeem this share link.', 'share' => $this->sanitizeForResponse($link), 'asset' => $asset];
            }

            if (!empty($link['allowed_ip_cidr']) && !$this->ipMatchesRule($clientIp, (string)$link['allowed_ip_cidr'])) {
                return ['ok' => false, 'http_status' => 403, 'reason' => 'Your IP address is not authorized for this share link.', 'share' => $this->sanitizeForResponse($link), 'asset' => $asset];
            }

            if (!empty($link['passphrase_hash'])) {
                $shareId = (string)$link['id'];
                if ($this->isPassphraseLocked($shareId)) {
                    return ['ok' => false, 'http_status' => 429, 'reason' => 'Too many failed passphrase attempts. This share link is temporarily locked.', 'share' => $this->sanitizeForResponse($link), 'asset' => $asset];
                }
                if ($passphrase === null || $passphrase === '' || !password_verify($passphrase, (string)$link['passphrase_hash'])) {
                    $this->recordPassphraseFailure($shareId);
                    return ['ok' => false, 'http_status' => 403, 'reason' => 'Invalid or missing share passphrase.', 'share' => $this->sanitizeForResponse($link), 'asset' => $asset];
                }
                $this->clearPassphraseFailures($shareId);
            }

            // Atomically increment download_count and burn if one-time or max_downloads reached
            $now = AssetRepository::nowUtc();
            $newCount = (int)$link['download_count'] + 1;
            $shouldBurn = !empty($link['is_one_time']) || ((int)$link['max_downloads'] > 0 && $newCount >= (int)$link['max_downloads']);

            $updates = [
                'download_count' => $newCount,
                'last_accessed_at' => $now,
                'last_accessed_ip' => $clientIp,
            ];
            if ($shouldBurn) {
                $updates['status'] = 'burned';
                $updates['burned_at'] = $now;
            }

            $updatedLink = $this->repo->updateShareLink((string)$link['id'], $updates) ?? array_merge($link, $updates);

            return [
                'ok' => true,
                'http_status' => 200,
                'burned' => $shouldBurn,
                'share' => $this->sanitizeForResponse($updatedLink),
                'asset' => $asset,
            ];
        });
    }

    /**
     * Instantly revoke a share link.
     *
     * @return array<string, mixed>|null
     */
    public function revokeShareLink(string $shareId, string $assetId, string $actorId): ?array
    {
        $link = $this->repo->findShareLinkById($shareId);
        if ($link === null || (string)$link['asset_id'] !== $assetId) {
            return null;
        }
        $now = AssetRepository::nowUtc();
        $updated = $this->repo->updateShareLink($shareId, [
            'status' => 'revoked',
            'revoked_at' => $now,
            'revoked_by' => $actorId,
        ]);
        return $updated !== null ? $this->sanitizeForResponse($updated) : null;
    }

    /**
     * @param array<string, mixed> $link
     * @return array<string, mixed>
     */
    public function sanitizeForResponse(array $link): array
    {
        $link = $this->refreshExpirationState($link);
        unset($link['token_hash'], $link['passphrase_hash']);
        return $link;
    }

    /**
     * @param array<string, mixed> $link
     * @return array<string, mixed>
     */
    private function refreshExpirationState(array $link): array
    {
        if (($link['status'] ?? '') === 'active' && !empty($link['expires_at'])) {
            $expTs = strtotime((string)$link['expires_at']);
            if ($expTs !== false && $expTs <= time()) {
                $this->repo->updateShareLink((string)$link['id'], ['status' => 'expired']);
                $link['status'] = 'expired';
            }
        }
        return $link;
    }

    private function isValidIpOrCidr(string $rule): bool
    {
        if (filter_var($rule, FILTER_VALIDATE_IP) !== false) {
            return true;
        }
        if (str_contains($rule, '/')) {
            [$ip, $prefix] = explode('/', $rule, 2);
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && ctype_digit($prefix)) {
                $p = (int)$prefix;
                return $p >= 0 && $p <= 32;
            }
        }
        return false;
    }

    private function ipMatchesRule(string $ip, string $rule): bool
    {
        if (!str_contains($rule, '/')) {
            return $ip === $rule;
        }
        [$subnet, $prefix] = explode('/', $rule, 2);
        $ipLong = ip2long($ip);
        $subLong = ip2long($subnet);
        if ($ipLong === false || $subLong === false) {
            return false;
        }
        $bits = (int)$prefix;
        $mask = $bits === 0 ? 0 : (~0 << (32 - $bits));
        return ($ipLong & $mask) === ($subLong & $mask);
    }

    /**
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    private function withExclusiveLock(callable $callback): mixed
    {
        $dir = dirname($this->lockFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $fh = @fopen($this->lockFile, 'c+');
        if ($fh === false) {
            return $callback();
        }
        try {
            @flock($fh, LOCK_EX);
            return $callback();
        } finally {
            @flock($fh, LOCK_UN);
            @fclose($fh);
        }
    }

    /**
     * @return array<string, array{attempts: int, locked_until: int}>
     */
    private function loadThrottleState(): array
    {
        if (!is_file($this->throttleFile) || is_link($this->throttleFile)) {
            return [];
        }
        $raw = @file_get_contents($this->throttleFile);
        $decoded = is_string($raw) ? json_decode($raw, true) : null;
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<string, array{attempts: int, locked_until: int}> $state
     */
    private function saveThrottleState(array $state): void
    {
        $dir = dirname($this->throttleFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        if (is_link($this->throttleFile)) {
            return;
        }
        @file_put_contents($this->throttleFile, json_encode($state, JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($this->throttleFile, 0600);
    }

    private function isPassphraseLocked(string $shareId): bool
    {
        $state = $this->loadThrottleState();
        $entry = $state[$shareId] ?? null;
        if (!is_array($entry)) {
            return false;
        }
        return (int)($entry['locked_until'] ?? 0) > time();
    }

    private function recordPassphraseFailure(string $shareId): void
    {
        $now = time();
        $state = $this->loadThrottleState();
        $entry = $state[$shareId] ?? ['attempts' => 0, 'locked_until' => 0];
        if ((int)($entry['locked_until'] ?? 0) > 0 && (int)$entry['locked_until'] <= $now) {
            $entry = ['attempts' => 0, 'locked_until' => 0];
        }
        $attempts = (int)($entry['attempts'] ?? 0) + 1;
        $lockedUntil = $attempts >= self::MAX_PASSPHRASE_FAILURES ? ($now + self::PASSPHRASE_LOCKOUT_SECONDS) : 0;
        $state[$shareId] = ['attempts' => $attempts, 'locked_until' => $lockedUntil];
        $this->saveThrottleState($state);
    }

    private function clearPassphraseFailures(string $shareId): void
    {
        $state = $this->loadThrottleState();
        if (isset($state[$shareId])) {
            unset($state[$shareId]);
            $this->saveThrottleState($state);
        }
    }
}
