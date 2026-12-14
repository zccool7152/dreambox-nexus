<?php
declare(strict_types=1);

namespace Nexus\Assets;

use InvalidArgumentException;
use Nexus\Assets\Providers\ExternalStorageRegistry;
use Nexus\Core\Env;
use Nexus\Core\Request;
use Nexus\Crypto\Crypto;
use Nexus\Storage\FileUploader;
use RuntimeException;

/**
 * Hardened Private Asset Storage & Encryption Engine
 *
 * - Confines all I/O inside storage/app/private/ (blocks traversal & symlinks)
 * - Binary magic-byte MIME sniffing (never trusts client Content-Type)
 * - Strict SVG sanitization + executable/script payload rejection
 * - Optional AES-256-GCM AEAD encryption at rest via HKDF-derived subkey
 * - End-to-end SHA-256 integrity verification & cryptographic shred (random overwrite + unlink)
 */
class AssetStorageService
{
    public const MAX_BYTES = 26214400; // 25 MB

    public const ALLOWED_MIMES = [
        'image/jpeg' => 'jpg',
        'image/png' => 'png',
        'image/webp' => 'webp',
        'image/gif' => 'gif',
        'image/svg+xml' => 'svg',
        'application/pdf' => 'pdf',
        'text/plain' => 'txt',
        'text/markdown' => 'md',
        'text/csv' => 'csv',
        'application/json' => 'json',
        'application/zip' => 'zip',
        'application/gzip' => 'gz',
    ];

    public const BLOCKED_EXTENSIONS = [
        'php', 'phtml', 'phar', 'exe', 'dll', 'bat', 'cmd', 'sh', 'bash',
        'js', 'mjs', 'cjs', 'html', 'htm', 'xhtml', 'jsp', 'asp', 'aspx', 'cgi', 'pl', 'py',
    ];

    private string $privateRoot;
    private ?Crypto $crypto;
    private ?AssetRepository $repo;
    private ?ExternalStorageRegistry $extRegistry;

    public function __construct(
        ?string $privateRoot = null,
        ?Crypto $crypto = null,
        ?AssetRepository $repo = null,
        ?ExternalStorageRegistry $extRegistry = null
    ) {
        $this->privateRoot = rtrim($privateRoot ?? (dirname(__DIR__, 2) . '/storage/app/private'), '/\\');
        $this->crypto = $crypto;
        $this->repo = $repo;
        $this->extRegistry = $extRegistry;
    }

    public function getPrivateRoot(): string
    {
        return $this->privateRoot;
    }

    public function getCrypto(): Crypto
    {
        if ($this->crypto !== null) {
            return $this->crypto;
        }
        $appKey = (string)Env::get('APP_KEY', '');
        if (strlen($appKey) < 16) {
            throw new RuntimeException('APP_KEY must be configured (at least 16 bytes) for AES-256-GCM asset encryption.');
        }
        $this->crypto = Crypto::fromMasterKey($appKey, 'nexus-asset-vault-v1');
        return $this->crypto;
    }

    /**
     * Validate raw asset bytes using the same size, extension, magic-byte MIME,
     * active-script, and SVG sanitization rules enforced on uploads.
     *
     * When $rejectModifiedSvg is true (used for reference-only remote mounts where bytes
     * are not rewritten on the remote provider), any SVG requiring sanitization changes is rejected.
     *
     * @return array{
     *     original_filename: string,
     *     mime_type: string,
     *     extension: string,
     *     plain_bytes: string,
     *     size_bytes: int,
     *     sha256_hash: string,
     *     metadata: array<string, mixed>
     * }
     */
    public function validateBytes(
        string $originalFilename,
        string $rawBytes,
        bool $rejectModifiedSvg = false
    ): array {
        $size = strlen($rawBytes);
        if ($size <= 0 || $size > self::MAX_BYTES) {
            throw new InvalidArgumentException('Asset size must be between 1 byte and 25 MB.', 422);
        }

        // Sanitize display filename
        $cleanName = basename(str_replace(['\\', "\0", "\r", "\n"], ['/', '', '', ''], trim($originalFilename)));
        if ($cleanName === '' || $cleanName === '.' || $cleanName === '..') {
            $cleanName = 'asset.bin';
        }
        $cleanName = substr($cleanName, 0, 200);

        $extLower = strtolower((string)pathinfo($cleanName, PATHINFO_EXTENSION));
        if (in_array($extLower, self::BLOCKED_EXTENSIONS, true)) {
            throw new InvalidArgumentException("Disallowed file extension '.{$extLower}'. Upload rejected.", 422);
        }

        // 1. Binary magic-byte MIME sniffing
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $detectedMime = $finfo !== false ? (string)finfo_buffer($finfo, $rawBytes) : 'application/octet-stream';
        if ($finfo !== false) {
            finfo_close($finfo);
        }

        // Handle clean SVG / JSON / Markdown / CSV reported as text/plain or text/xml
        if (($detectedMime === 'text/xml' || $detectedMime === 'application/xml' || $detectedMime === 'text/plain') && $extLower === 'svg' && stripos($rawBytes, '<svg') !== false) {
            $detectedMime = 'image/svg+xml';
        }
        if ($detectedMime === 'text/plain' && $extLower === 'json') {
            json_decode($rawBytes);
            if (json_last_error() === JSON_ERROR_NONE) {
                $detectedMime = 'application/json';
            }
        }
        if ($detectedMime === 'text/plain' && $extLower === 'md') {
            $detectedMime = 'text/markdown';
        }
        if ($detectedMime === 'text/plain' && $extLower === 'csv') {
            $detectedMime = 'text/csv';
        }

        if (!isset(self::ALLOWED_MIMES[$detectedMime])) {
            throw new InvalidArgumentException("Illegal or unsupported MIME type detected: '{$detectedMime}'. Upload rejected.", 422);
        }

        // 2. Reject embedded PHP/HTML/script payloads in text-based formats
        if (in_array($detectedMime, ['text/plain', 'text/markdown', 'text/csv', 'application/json'], true)) {
            if (preg_match('/<\?php|<\?=|<script\b|<!doctype\s+html|<html\b/i', $rawBytes)) {
                throw new InvalidArgumentException('Active script or HTML markup detected in text asset. Upload rejected.', 422);
            }
        }

        // 3. Strictly sanitize SVG payloads
        $plainBytes = $rawBytes;
        if ($detectedMime === 'image/svg+xml') {
            $plainBytes = FileUploader::sanitizeSvg($rawBytes);
            if (stripos($plainBytes, '<svg') === false) {
                throw new InvalidArgumentException('Sanitized SVG payload is empty or invalid.', 422);
            }
            if ($rejectModifiedSvg) {
                $origDom = new \DOMDocument();
                $prevErrors = libxml_use_internal_errors(true);
                try {
                    $loaded = $origDom->loadXML($rawBytes, LIBXML_NONET);
                    $origRoot = $loaded ? $origDom->documentElement : null;
                    $origCanonical = $origRoot !== null ? (string)$origDom->saveXML($origRoot) : '';
                } finally {
                    libxml_clear_errors();
                    libxml_use_internal_errors($prevErrors);
                }
                if ($origCanonical === '' || $origCanonical !== $plainBytes) {
                    throw new InvalidArgumentException('Remote SVG contains disallowed elements or attributes and cannot be mounted directly; use copy mode to sanitize on import.', 422);
                }
            }
        }

        // Extract optional image dimensions for metadata
        $meta = [];
        if (in_array($detectedMime, ['image/jpeg', 'image/png', 'image/webp', 'image/gif'], true)) {
            $imgInfo = @getimagesizefromstring($plainBytes);
            if (is_array($imgInfo) && isset($imgInfo[0], $imgInfo[1])) {
                $meta['width'] = (int)$imgInfo[0];
                $meta['height'] = (int)$imgInfo[1];
            }
        }

        return [
            'original_filename' => $cleanName,
            'mime_type' => $detectedMime,
            'extension' => self::ALLOWED_MIMES[$detectedMime],
            'plain_bytes' => $plainBytes,
            'size_bytes' => strlen($plainBytes),
            'sha256_hash' => hash('sha256', $plainBytes),
            'metadata' => $meta,
        ];
    }

    /**
     * Validate, optionally encrypt, and persist raw file bytes into a vault directory.
     *
     * @param array<string, mixed> $vault
     * @return array<string, mixed>
     */
    public function storeBytes(
        array $vault,
        string $assetId,
        string $originalFilename,
        string $rawBytes,
        bool $encrypt
    ): array {
        $validated = $this->validateBytes($originalFilename, $rawBytes, false);
        $cleanName = $validated['original_filename'];
        $detectedMime = $validated['mime_type'];
        $extension = $validated['extension'];
        $plainBytes = $validated['plain_bytes'];
        $plainSize = $validated['size_bytes'];
        $plainHash = $validated['sha256_hash'];
        $meta = $validated['metadata'];

        // 4. Optional AES-256-GCM AEAD encryption at rest
        $bytesToWrite = $plainBytes;
        $algo = null;
        if ($encrypt) {
            $aad = $this->buildAad($assetId, (string)$vault['id']);
            $bytesToWrite = "NXENC1\n" . $this->getCrypto()->encrypt($plainBytes, $aad);
            $algo = 'aes-256-gcm';
        }

        $vaultSlug = preg_replace('/[^a-z0-9_-]/', '-', strtolower((string)($vault['slug'] ?? 'general'))) ?: 'general';
        $storedFilename = Request::generateUuidV4() . '.' . $extension . ($encrypt ? '.enc' : '');
        $relPath = 'assets/vaults/' . $vaultSlug . '/' . $storedFilename;

        // 5. Hybrid Vault Mounting: if the vault is mounted to an external storage connection,
        // stream bytes (already Zero-Knowledge AES-256-GCM encrypted if $encrypt=true) straight to the provider.
        $connId = !empty($vault['storage_connection_id']) ? (string)$vault['storage_connection_id'] : null;
        if ($connId !== null && $this->repo !== null && $this->extRegistry !== null) {
            $conn = $this->repo->findConnectionWithSecrets($connId);
            if ($conn === null) {
                throw new RuntimeException("Mounted external storage connection '{$connId}' not found.", 500);
            }
            $creds = $this->extRegistry->decryptCredentials($connId, $conn['encrypted_credentials'] ?? null);
            $adapter = $this->extRegistry->get((string)$conn['provider']);

            $prefixParts = array_filter([
                trim((string)($conn['base_prefix'] ?? ''), '/'),
                trim((string)($vault['remote_prefix'] ?? ''), '/'),
                $vaultSlug,
            ]);
            $remoteKey = implode('/', $prefixParts) . '/' . $storedFilename;
            $uploadMime = $encrypt ? 'application/octet-stream' : $detectedMime;
            $putRes = $adapter->putObject($conn, $creds, $remoteKey, $bytesToWrite, $uploadMime);

            return [
                'original_filename' => $cleanName,
                'stored_filename' => $storedFilename,
                'storage_driver' => 'external_' . (string)$conn['provider'],
                'storage_rel_path' => 'external://' . $connId . '/' . $putRes['remote_key'],
                'storage_connection_id' => $connId,
                'remote_key' => (string)$putRes['remote_key'],
                'mime_type' => $detectedMime,
                'extension' => $extension,
                'size_bytes' => $plainSize,
                'disk_bytes' => strlen($bytesToWrite),
                'sha256_hash' => $plainHash,
                'is_encrypted' => $encrypt,
                'encryption_algo' => $algo,
                'metadata' => array_merge($meta, [
                    'external_provider' => (string)$conn['provider'],
                    'external_connection_name' => (string)$conn['name'],
                    'remote_etag' => $putRes['etag'] ?? null,
                ]),
            ];
        }

        $absPath = $this->resolveSafePath($relPath, true);
        $dir = dirname($absPath);
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException('Failed to initialize private vault storage directory.', 500);
        }

        $written = @file_put_contents($absPath, $bytesToWrite, LOCK_EX);
        if ($written === false) {
            throw new RuntimeException('Failed to persist asset to isolated private storage.', 500);
        }
        @chmod($absPath, 0600);

        return [
            'original_filename' => $cleanName,
            'stored_filename' => $storedFilename,
            'storage_driver' => 'local_private',
            'storage_rel_path' => $relPath,
            'storage_connection_id' => null,
            'remote_key' => null,
            'mime_type' => $detectedMime,
            'extension' => $extension,
            'size_bytes' => $plainSize,
            'disk_bytes' => strlen($bytesToWrite),
            'sha256_hash' => $plainHash,
            'is_encrypted' => $encrypt,
            'encryption_algo' => $algo,
            'metadata' => $meta,
        ];
    }

    /**
     * Push or mirror an existing asset to an external storage provider.
     * Enforces Client-Side Zero-Knowledge AES-256-GCM before upload when $encryptRemote is true.
     *
     * @param array<string, mixed> $asset
     * @param array<string, mixed> $connectionWithSecrets
     * @return array{remote_key: string, size_bytes: int, encrypted: bool, provider: string}
     */
    public function mirrorAssetToConnection(
        array $asset,
        array $connectionWithSecrets,
        string $remotePrefix = '',
        bool $encryptRemote = true
    ): array {
        if ($this->extRegistry === null) {
            throw new RuntimeException('External storage registry is not initialized.', 500);
        }
        $plainBytes = $this->readPlaintextBytes($asset);
        $payload = $plainBytes;
        $uploadMime = (string)($asset['mime_type'] ?? 'application/octet-stream');
        $suffix = '';

        if ($encryptRemote) {
            $aad = $this->buildAad((string)$asset['id'], (string)$asset['vault_id']);
            $payload = "NXENC1\n" . $this->getCrypto()->encrypt($plainBytes, $aad);
            $uploadMime = 'application/octet-stream';
            $suffix = '.enc';
        }

        $connId = (string)$connectionWithSecrets['id'];
        $creds = $this->extRegistry->decryptCredentials($connId, $connectionWithSecrets['encrypted_credentials'] ?? null);
        $adapter = $this->extRegistry->get((string)$connectionWithSecrets['provider']);

        $prefixParts = array_filter([
            trim((string)($connectionWithSecrets['base_prefix'] ?? ''), '/'),
            trim($remotePrefix, '/'),
            'mirrors',
        ]);
        $cleanName = preg_replace('/[^a-zA-Z0-9._-]/', '_', (string)($asset['original_filename'] ?? 'asset.bin')) ?: 'asset.bin';
        $remoteKey = implode('/', $prefixParts) . '/' . (string)$asset['id'] . '_' . $cleanName . $suffix;

        $putRes = $adapter->putObject($connectionWithSecrets, $creds, $remoteKey, $payload, $uploadMime);
        return [
            'remote_key' => (string)$putRes['remote_key'],
            'size_bytes' => strlen($payload),
            'encrypted' => $encryptRemote,
            'provider' => (string)$connectionWithSecrets['provider'],
        ];
    }

    public function isExternalAsset(array $asset): bool
    {
        return !empty($asset['storage_connection_id'])
            && !empty($asset['remote_key'])
            && str_starts_with((string)($asset['storage_driver'] ?? ''), 'external_');
    }

    public function isMountedExternalAsset(array $asset): bool
    {
        if (!$this->isExternalAsset($asset)) {
            return false;
        }
        $meta = is_array($asset['metadata'] ?? null) ? $asset['metadata'] : [];
        return (($asset['source_type'] ?? '') === 'external_import')
            || (($meta['import_mode'] ?? '') === 'mount');
    }

    /**
     * Read plaintext bytes of an asset (transparently decrypting AES-256-GCM if encrypted).
     *
     * @param array<string, mixed> $asset
     */
    public function readPlaintextBytes(array $asset): string
    {
        if ($this->isExternalAsset($asset)) {
            if ($this->repo === null || $this->extRegistry === null) {
                throw new RuntimeException('External storage engine unavailable for this asset.', 500);
            }
            $connId = (string)$asset['storage_connection_id'];
            $conn = $this->repo->findConnectionWithSecrets($connId);
            if ($conn === null) {
                throw new RuntimeException("External storage connection '{$connId}' has been deleted or is unavailable.", 404);
            }
            $creds = $this->extRegistry->decryptCredentials($connId, $conn['encrypted_credentials'] ?? null);
            $adapter = $this->extRegistry->get((string)$conn['provider']);
            $raw = $adapter->getObject($conn, $creds, (string)$asset['remote_key']);
        } else {
            $absPath = $this->resolveAssetPath($asset);
            if (!is_file($absPath) || !is_readable($absPath)) {
                throw new RuntimeException('Asset file is missing or unreadable on disk.', 404);
            }
            $raw = @file_get_contents($absPath);
            if ($raw === false) {
                throw new RuntimeException('Failed to read asset bytes from disk.', 500);
            }
        }

        if (!empty($asset['is_encrypted'])) {
            $payload = str_starts_with($raw, "NXENC1\n") ? substr($raw, 7) : $raw;
            $aad = $this->buildAad((string)$asset['id'], (string)$asset['vault_id']);
            return $this->getCrypto()->decrypt($payload, $aad);
        }

        return $raw;
    }

    /**
     * Toggle AES-256-GCM encryption on an existing asset without changing its ID or SHA-256 hash.
     *
     * @param array<string, mixed> $asset
     * @return array{is_encrypted: bool, encryption_algo: ?string, disk_bytes: int}
     */
    public function rekeyEncryption(array $asset, bool $targetEncrypted): array
    {
        $currentlyEncrypted = !empty($asset['is_encrypted']);
        if ($currentlyEncrypted === $targetEncrypted) {
            return [
                'is_encrypted' => $currentlyEncrypted,
                'encryption_algo' => $asset['encryption_algo'] ?? null,
                'disk_bytes' => (int)($asset['disk_bytes'] ?? $asset['size_bytes'] ?? 0),
            ];
        }

        // PM attachments shared with PM subsystem cannot be encrypted in-place if PM reads raw bytes directly
        if (($asset['source_type'] ?? '') === 'pm_attachment') {
            throw new InvalidArgumentException('PM ticket attachments remain readable by Project Hub; duplicate into Confidential Vault to encrypt at rest.', 422);
        }
        if ($this->isExternalAsset($asset)) {
            throw new InvalidArgumentException('In-place rekey is only available on local assets; re-upload into an encrypted external vault to change external encryption.', 422);
        }

        $plainBytes = $this->readPlaintextBytes($asset);
        $absPath = $this->resolveAssetPath($asset);

        if ($targetEncrypted) {
            $aad = $this->buildAad((string)$asset['id'], (string)$asset['vault_id']);
            $toWrite = "NXENC1\n" . $this->getCrypto()->encrypt($plainBytes, $aad);
            $algo = 'aes-256-gcm';
        } else {
            $toWrite = $plainBytes;
            $algo = null;
        }

        if (@file_put_contents($absPath, $toWrite, LOCK_EX) === false) {
            throw new RuntimeException('Failed to rewrite asset during encryption state change.', 500);
        }
        @chmod($absPath, 0600);

        return [
            'is_encrypted' => $targetEncrypted,
            'encryption_algo' => $algo,
            'disk_bytes' => strlen($toWrite),
        ];
    }

    /**
     * Verify SHA-256 integrity on disk (and AES-256-GCM auth tag if encrypted) + return disk metadata.
     *
     * @param array<string, mixed> $asset
     * @return array<string, mixed>
     */
    public function verifyIntegrity(array $asset): array
    {
        if ($this->isExternalAsset($asset)) {
            $diskInfo = $this->inspectDiskMetadata($asset);
            try {
                $plain = $this->readPlaintextBytes($asset);
                $actualHash = hash('sha256', $plain);
                $matches = hash_equals((string)$asset['sha256_hash'], $actualHash);
                return [
                    'status' => $matches ? 'verified' : 'mismatch',
                    'expected_sha256' => (string)$asset['sha256_hash'],
                    'actual_sha256' => $actualHash,
                    'disk' => $diskInfo,
                ];
            } catch (\Throwable $e) {
                return [
                    'status' => $e->getCode() === 404 ? 'missing' : 'mismatch',
                    'expected_sha256' => (string)$asset['sha256_hash'],
                    'actual_sha256' => null,
                    'error' => $e->getMessage(),
                    'disk' => $diskInfo,
                ];
            }
        }

        $absPath = $this->resolveAssetPath($asset);
        if (!is_file($absPath)) {
            return [
                'status' => 'missing',
                'expected_sha256' => (string)$asset['sha256_hash'],
                'actual_sha256' => null,
                'disk' => ['exists' => false, 'rel_path' => (string)$asset['storage_rel_path']],
            ];
        }

        $diskInfo = $this->inspectDiskMetadata($asset);
        try {
            $plain = $this->readPlaintextBytes($asset);
            $actualHash = hash('sha256', $plain);
            $matches = hash_equals((string)$asset['sha256_hash'], $actualHash);
            return [
                'status' => $matches ? 'verified' : 'mismatch',
                'expected_sha256' => (string)$asset['sha256_hash'],
                'actual_sha256' => $actualHash,
                'disk' => $diskInfo,
            ];
        } catch (\Throwable $e) {
            return [
                'status' => 'mismatch',
                'expected_sha256' => (string)$asset['sha256_hash'],
                'actual_sha256' => null,
                'error' => $e->getMessage(),
                'disk' => $diskInfo,
            ];
        }
    }

    /**
     * Inspect live filesystem metadata for an asset (inode, octal perms, mtime, disk size, relative path).
     *
     * @param array<string, mixed> $asset
     * @return array<string, mixed>
     */
    public function inspectDiskMetadata(array $asset): array
    {
        if ($this->isExternalAsset($asset)) {
            return [
                'exists' => true,
                'is_external' => true,
                'rel_path' => (string)($asset['remote_key'] ?? $asset['storage_rel_path']),
                'driver' => (string)($asset['storage_driver'] ?? 'external'),
                'storage_connection_id' => $asset['storage_connection_id'] ?? null,
                'disk_bytes' => (int)($asset['disk_bytes'] ?? $asset['size_bytes'] ?? 0),
                'inode' => null,
                'permissions_octal' => 'cloud',
                'modified_at' => $asset['updated_at'] ?? $asset['created_at'] ?? null,
                'readable' => true,
                'writable' => true,
            ];
        }

        $absPath = $this->resolveAssetPath($asset);
        if (!is_file($absPath)) {
            return [
                'exists' => false,
                'rel_path' => (string)$asset['storage_rel_path'],
                'driver' => (string)($asset['storage_driver'] ?? 'local_private'),
            ];
        }

        $stat = @stat($absPath);
        $perms = @fileperms($absPath);
        return [
            'exists' => true,
            'rel_path' => (string)$asset['storage_rel_path'],
            'driver' => (string)($asset['storage_driver'] ?? 'local_private'),
            'disk_bytes' => is_array($stat) ? (int)$stat['size'] : (int)@filesize($absPath),
            'inode' => is_array($stat) ? (int)$stat['ino'] : null,
            'permissions_octal' => $perms !== false ? sprintf('%04o', $perms & 0777) : null,
            'modified_at' => is_array($stat) ? gmdate('Y-m-d H:i:s', (int)$stat['mtime']) : null,
            'readable' => is_readable($absPath),
            'writable' => is_writable($absPath),
        ];
    }

    /**
     * Cryptographically shred an asset on disk (random overwrite + unlink).
     *
     * External remote objects are only deleted when $allowRemoteDelete is explicitly true
     * AND the asset is not a reference-only mounted external import.
     *
     * @param array<string, mixed> $asset
     */
    public function shredFile(array $asset, bool $allowRemoteDelete = false): bool
    {
        if ($this->isExternalAsset($asset)) {
            if (!$allowRemoteDelete || $this->isMountedExternalAsset($asset)) {
                return false;
            }
            if ($this->repo !== null && $this->extRegistry !== null) {
                $connId = (string)$asset['storage_connection_id'];
                $conn = $this->repo->findConnectionWithSecrets($connId);
                if ($conn !== null) {
                    $creds = $this->extRegistry->decryptCredentials($connId, $conn['encrypted_credentials'] ?? null);
                    $adapter = $this->extRegistry->get((string)$conn['provider']);
                    return $adapter->deleteObject($conn, $creds, (string)$asset['remote_key']);
                }
            }
            return false;
        }

        $absPath = $this->resolveAssetPath($asset);
        if (!is_file($absPath)) {
            return false;
        }
        $size = (int)@filesize($absPath);
        if ($size > 0 && is_writable($absPath)) {
            $fh = @fopen($absPath, 'r+b');
            if ($fh !== false) {
                $remaining = min($size, self::MAX_BYTES);
                while ($remaining > 0) {
                    $chunk = min($remaining, 65536);
                    @fwrite($fh, random_bytes($chunk));
                    $remaining -= $chunk;
                }
                @fflush($fh);
                @fclose($fh);
            }
        }
        return @unlink($absPath);
    }

    /**
     * @param array<string, mixed> $asset
     */
    public function resolveAssetPath(array $asset): string
    {
        $rel = (string)($asset['storage_rel_path'] ?? '');
        if ($rel === '') {
            throw new InvalidArgumentException('Asset has no storage_rel_path.', 500);
        }
        return $this->resolveSafePath($rel, false);
    }

    private function resolveSafePath(string $relPath, bool $allowMissingParent): string
    {
        if (str_contains($relPath, "\0") || trim($relPath) === '') {
            throw new InvalidArgumentException('Invalid asset storage path.');
        }

        $normalized = str_replace('\\', '/', $relPath);
        $segments = explode('/', ltrim($normalized, '/'));
        $clean = [];
        foreach ($segments as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                throw new InvalidArgumentException('Directory traversal rejected in asset storage path.');
            }
            $clean[] = $seg;
        }
        if (empty($clean)) {
            throw new InvalidArgumentException('Empty asset storage path.');
        }

        if (!is_dir($this->privateRoot)) {
            @mkdir($this->privateRoot, 0700, true);
        }
        $baseReal = realpath($this->privateRoot);
        if ($baseReal === false) {
            throw new RuntimeException('Private storage root could not be resolved.');
        }

        $cursor = $baseReal;
        foreach ($clean as $seg) {
            $cursor .= DIRECTORY_SEPARATOR . $seg;
            if (is_link($cursor)) {
                throw new InvalidArgumentException('Symlink traversal rejected in asset storage path.');
            }
        }

        $fullPath = $baseReal . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $clean);
        $parent = dirname($fullPath);
        if (is_dir($parent)) {
            $parentReal = realpath($parent);
            if ($parentReal === false || ($parentReal !== $baseReal && !str_starts_with($parentReal, $baseReal . DIRECTORY_SEPARATOR))) {
                throw new InvalidArgumentException('Asset storage path escapes private root boundary.');
            }
        } elseif (!$allowMissingParent) {
            return $fullPath;
        }

        return $fullPath;
    }

    private function buildAad(string $assetId, string $vaultId): string
    {
        return 'nexus-asset|' . $assetId . '|' . $vaultId;
    }
}
