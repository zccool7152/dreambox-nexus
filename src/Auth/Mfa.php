<?php
declare(strict_types=1);

namespace Nexus\Auth;

use InvalidArgumentException;

/**
 * Pure-PHP RFC 6238 TOTP Multi-Factor Authentication Engine
 */
class Mfa
{
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public function generateSecret(int $length = 16): string
    {
        $secret = '';
        $bytes = random_bytes($length);
        for ($i = 0; $i < $length; $i++) {
            $secret .= self::BASE32_ALPHABET[ord($bytes[$i]) % 32];
        }
        return $secret;
    }

    public function getOtp(string $secret, ?int $timestamp = null): string
    {
        $timeSlice = floor(($timestamp ?? time()) / 30);
        $binaryTime = pack('N*', 0) . pack('N*', $timeSlice);

        $binaryKey = $this->base32Decode($secret);
        $hash = hash_hmac('sha1', $binaryTime, $binaryKey, true);

        $offset = ord($hash[19]) & 0xf;
        $otp = (
            ((ord($hash[$offset]) & 0x7f) << 24) |
            ((ord($hash[$offset + 1]) & 0xff) << 16) |
            ((ord($hash[$offset + 2]) & 0xff) << 8) |
            (ord($hash[$offset + 3]) & 0xff)
        ) % 1000000;

        return str_pad((string)$otp, 6, '0', STR_PAD_LEFT);
    }

    public function verifyCode(string $secret, string $code, int $discrepancy = 1): bool
    {
        return $this->verifyCodeWithTimeStep($secret, $code, $discrepancy, 0) !== null;
    }

    /**
     * Verify a TOTP code and return the accepted 30-second time step only if strictly newer
     * than $lastUsedTimeStep (RFC 6238 §5.2 replay protection).
     */
    public function verifyCodeWithTimeStep(string $secret, string $code, int $discrepancy = 1, int $lastUsedTimeStep = 0): ?int
    {
        $normalized = trim($code);
        if (!preg_match('/^\d{6}$/', $normalized)) {
            return null;
        }

        $currentTime = time();
        for ($i = -$discrepancy; $i <= $discrepancy; $i++) {
            $checkTime = $currentTime + ($i * 30);
            $timeStep = (int)floor($checkTime / 30);
            if ($lastUsedTimeStep > 0 && $timeStep <= $lastUsedTimeStep) {
                continue;
            }
            $calculatedOtp = $this->getOtp($secret, $checkTime);
            if (hash_equals($calculatedOtp, $normalized)) {
                return $timeStep;
            }
        }
        return null;
    }

    public function generateRecoveryCodes(int $count = 8): array
    {
        $codes = [];
        for ($i = 0; $i < $count; $i++) {
            $codes[] = bin2hex(random_bytes(4)) . '-' . bin2hex(random_bytes(4));
        }
        return $codes;
    }

    public function getProvisioningUri(string $account, string $secret, string $issuer = 'Dreambox Nexus'): string
    {
        $label = rawurlencode($issuer) . ':' . rawurlencode($account);
        $encodedIssuer = rawurlencode($issuer);
        return "otpauth://totp/{$label}?secret={$secret}&issuer={$encodedIssuer}&algorithm=SHA1&digits=6&period=30";
    }

    private function base32Decode(string $b32): string
    {
        $b32 = strtoupper(trim($b32));
        $buffer = 0;
        $bitsLeft = 0;
        $binary = '';

        for ($i = 0; $i < strlen($b32); $i++) {
            $val = strpos(self::BASE32_ALPHABET, $b32[$i]);
            if ($val === false) {
                continue;
            }

            $buffer = ($buffer << 5) | $val;
            $bitsLeft += 5;

            if ($bitsLeft >= 8) {
                $bitsLeft -= 8;
                $binary .= chr(($buffer >> $bitsLeft) & 0xff);
            }
        }

        return $binary;
    }
}

