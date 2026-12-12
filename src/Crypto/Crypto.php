<?php
declare(strict_types=1);

namespace Nexus\Crypto;

use RuntimeException;
use InvalidArgumentException;

/**
 * Authenticated Encryption with Associated Data (AEAD) Engine
 *
 * Enforces AES-256-GCM with cryptographic authentication tags
 * to eliminate bit-flipping and padding-oracle attacks.
 */
class Crypto
{
    private const CIPHER = 'aes-256-gcm';
    private const IV_LENGTH = 12; // 96-bit IV recommended for GCM
    private const TAG_LENGTH = 16; // 128-bit authentication tag

    private string $key;

    public function __construct(string $key)
    {
        // Decode base64 key if prefixed
        if (str_starts_with($key, 'base64:')) {
            $decoded = base64_decode(substr($key, 7), true);
            $key = $decoded === false ? '' : $decoded;
        }

        if (strlen($key) < 32) {
            throw new InvalidArgumentException("Encryption key must be at least 32 bytes (256 bits).");
        }

        $this->key = strlen($key) === 32
            ? $key
            : hash_hkdf('sha256', $key, 32, 'nexus-crypto-default-v1');
    }

    /**
     * Derive a domain-separated subkey from a master secret using HKDF-SHA256.
     */
    public static function deriveSubkey(string $masterKey, string $context, int $length = 32): string
    {
        $rawMaster = $masterKey;
        if (str_starts_with($masterKey, 'base64:')) {
            $decoded = base64_decode(substr($masterKey, 7), true);
            if ($decoded === false) {
                throw new InvalidArgumentException("Invalid base64 master key material.");
            }
            $rawMaster = $decoded;
        }

        if (strlen($rawMaster) < 16) {
            throw new InvalidArgumentException("Master key material must be at least 16 bytes.");
        }

        return hash_hkdf('sha256', $rawMaster, $length, $context);
    }

    /**
     * Convenience constructor returning a domain-separated Crypto instance via HKDF.
     */
    public static function fromMasterKey(string $masterKey, string $context): self
    {
        return new self('base64:' . base64_encode(self::deriveSubkey($masterKey, $context, 32)));
    }

    public function encrypt(string $plaintext, string $associatedData = ''): string
    {
        $iv = random_bytes(self::IV_LENGTH);
        $tag = '';

        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $associatedData,
            self::TAG_LENGTH
        );

        if ($ciphertext === false) {
            throw new RuntimeException("AEAD encryption operation failed.");
        }

        // Pack: IV (12 bytes) + Tag (16 bytes) + Ciphertext
        return base64_encode($iv . $tag . $ciphertext);
    }

    public function decrypt(string $payload, string $associatedData = ''): string
    {
        $raw = base64_decode($payload, true);
        if ($raw === false || strlen($raw) < (self::IV_LENGTH + self::TAG_LENGTH)) {
            throw new InvalidArgumentException("Malformed ciphertext payload.");
        }

        $iv = substr($raw, 0, self::IV_LENGTH);
        $tag = substr($raw, self::IV_LENGTH, self::TAG_LENGTH);
        $ciphertext = substr($raw, self::IV_LENGTH + self::TAG_LENGTH);

        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $associatedData
        );

        if ($plaintext === false) {
            throw new RuntimeException("AEAD decryption failed: Authentication tag verification rejected (tampered ciphertext).");
        }

        return $plaintext;
    }
}

