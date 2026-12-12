<?php
declare(strict_types=1);

namespace Nexus\Compliance;

use Nexus\Core\Env;
use Nexus\Crypto\Crypto;

/**
 * Cryptographic Pseudonymization & Data Anonymization Engine
 */
class DataAnonymizer
{
    private string $key;

    public function __construct(?string $salt = null)
    {
        if ($salt !== null && $salt !== '') {
            $this->key = $salt;
            return;
        }
        $appKey = trim((string)Env::get('APP_KEY', ''));
        if ($appKey !== '') {
            try {
                $this->key = Crypto::deriveSubkey($appKey, 'nexus-gdpr-anon-v1', 32);
                return;
            } catch (\Throwable) {}
        }
        $this->key = hash('sha256', __FILE__ . '|gdpr-anon', true);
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

