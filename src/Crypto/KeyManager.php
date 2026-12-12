<?php
declare(strict_types=1);

namespace Nexus\Crypto;

use RuntimeException;

/**
 * Enterprise Key Management & Envelope Encryption Engine
 */
class KeyManager
{
    private Crypto $masterCrypto;

    public function __construct(string $masterKey)
    {
        $this->masterCrypto = new Crypto($masterKey);
    }

    /**
     * Generate a new cryptographically random Data Encryption Key (DEK) bound to context AAD.
     */
    public function generateDataKey(string $context = 'nexus:dek:v1'): array
    {
        $rawDek = random_bytes(32);
        $encryptedDek = 'v1:' . $this->masterCrypto->encrypt($rawDek, $context);

        return [
            'plaintext_key' => $rawDek,
            'encrypted_key' => $encryptedDek,
        ];
    }

    /**
     * Decrypt a Data Encryption Key (DEK) using the Master Key and expected context AAD.
     */
    public function decryptDataKey(string $encryptedDek, string $context = 'nexus:dek:v1'): string
    {
        if (str_starts_with($encryptedDek, 'v1:')) {
            return $this->masterCrypto->decrypt(substr($encryptedDek, 3), $context);
        }

        return $this->masterCrypto->decrypt($encryptedDek);
    }

    /**
     * Rotate an existing DEK under a new Master Key
     */
    public function reEncryptDataKey(string $encryptedDek, KeyManager $newKeyManager, string $context = 'nexus:dek:v1'): string
    {
        $rawKey = $this->decryptDataKey($encryptedDek, $context);
        return 'v1:' . $newKeyManager->masterCrypto->encrypt($rawKey, $context);
    }
}

