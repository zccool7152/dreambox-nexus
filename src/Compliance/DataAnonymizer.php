<?php
declare(strict_types=1);

namespace Nexus\Compliance;

use Nexus\Core\Env;
use Nexus\Crypto\Crypto;
use RuntimeException;

/**
 * Cryptographic Pseudonymization & Data Anonymization Engine
 */
class DataAnonymizer
{
    private string $key;

    public function __construct(?string $salt = null)
    {
        if ($salt !== null) {
            if (strlen($salt) < 16) {
                throw new RuntimeException('DataAnonymizer explicit salt must be at least 16 bytes.');
            }
            $this->key = $salt;
            return;
        }

        $appKey = trim((string)Env::get('APP_KEY', ''));
        if ($appKey === '' && PHP_SAPI === 'cli' && !Env::isLoaded()) {
            $envFile = dirname(__DIR__, 2) . '/.env';
            if (is_file($envFile)) {
                Env::load($envFile);
                $appKey = trim((string)Env::get('APP_KEY', ''));
            }
        }

        $decoded = $appKey;
        if (str_starts_with($appKey, 'base64:')) {
            $raw = base64_decode(substr($appKey, 7), true);
            $decoded = $raw === false ? '' : $raw;
        }
        if ($appKey === '' || $appKey === 'default_secret' || strlen($decoded) < 32) {
            throw new RuntimeException('APP_KEY must be configured with at least 32 bytes (256 bits) for DataAnonymizer.');
        }

        $this->key = Crypto::deriveSubkey($appKey, 'nexus-gdpr-anon-v1', 32);
    }

    public function anonymizeString(string $value): string
    {
        return 'ANON-' . substr(hash_hmac('sha256', $value, $this->key), 0, 16);
    }

    public function anonymizeEmail(string $email): string
    {
        $hash = substr(hash_hmac('sha256', $email, $this->key), 0, 12);
        return "anon_{$hash}@anonymous.local";
    }

    public function anonymizeIp(string $ip): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $parts = explode('.', $ip);
            return "{$parts[0]}.{$parts[1]}.0.0";
        }
        return '::ffff:0.0.0.0';
    }
}

