<?php
declare(strict_types=1);

namespace Nexus\Assets\Providers;

use InvalidArgumentException;
use Nexus\Core\Env;
use Nexus\Crypto\Crypto;
use RuntimeException;

/**
 * External Storage Provider Registry & Encrypted Credentials Vault
 *
 * Centralizes all 5 native zero-dependency adapters (S3/S3-Compatible, Google Drive,
 * Azure Blob, WebDAV/Nextcloud, SFTP), enforces SSRF safety on endpoint URLs, and
 * encrypts/decrypts provider credentials with AES-256-GCM AEAD via HKDF subkey.
 */
class ExternalStorageRegistry
{
    public const VALID_PROVIDERS = ['s3', 'gdrive', 'azure_blob', 'webdav', 'sftp'];

    /** @var array<string, ExternalStorageAdapterInterface> */
    private array $adapters = [];
    private ?Crypto $crypto;

    public function __construct(?Crypto $crypto = null)
    {
        $this->crypto = $crypto;
        $this->register(new S3StorageAdapter());
        $this->register(new GoogleDriveStorageAdapter());
        $this->register(new AzureBlobStorageAdapter());
        $this->register(new WebDavStorageAdapter());
        $this->register(new SftpStorageAdapter());
    }

    public function register(ExternalStorageAdapterInterface $adapter): void
    {
        $this->adapters[$adapter->getProviderKey()] = $adapter;
    }

    public function get(string $providerKey): ExternalStorageAdapterInterface
    {
        $key = strtolower(trim($providerKey));
        if (!isset($this->adapters[$key])) {
            throw new InvalidArgumentException("Unsupported external storage provider '{$providerKey}'.", 422);
        }
        return $this->adapters[$key];
    }

    /**
     * Metadata catalog of supported external storage providers for the UI.
     *
     * @return array<int, array<string, mixed>>
     */
    public static function catalog(): array
    {
        return [
            [
                'key' => 's3',
                'name' => 'AWS S3 & S3-Compatible',
                'subtitle' => 'Amazon S3, Cloudflare R2, Backblaze B2, MinIO, Wasabi, DigitalOcean Spaces (Native SigV4)',
                'supports_endpoint' => true,
                'supports_region' => true,
            ],
            [
                'key' => 'gdrive',
                'name' => 'Google Drive',
                'subtitle' => 'Google Drive v3 via Service Account JSON (RS256 JWT) or OAuth2 Refresh / Access Token',
                'supports_endpoint' => false,
                'supports_region' => false,
            ],
            [
                'key' => 'azure_blob',
                'name' => 'Azure Blob Storage',
                'subtitle' => 'Microsoft Azure Blob containers via SAS Token or SharedKey HMAC-SHA256',
                'supports_endpoint' => true,
                'supports_region' => false,
            ],
            [
                'key' => 'webdav',
                'name' => 'WebDAV / Nextcloud',
                'subtitle' => 'Nextcloud, OwnCloud, or standard HTTPS WebDAV servers (Basic or Bearer Auth)',
                'supports_endpoint' => true,
                'supports_region' => false,
            ],
            [
                'key' => 'sftp',
                'name' => 'SFTP / Remote SSH',
                'subtitle' => 'Remote Linux/SSH storage servers over SFTP',
                'supports_endpoint' => true,
                'supports_region' => false,
            ],
        ];
    }

    /**
     * Validate an endpoint URL against SSRF metadata endpoints & disallowed schemes.
     */
    public static function assertSafeEndpoint(string $provider, string $endpointUrl, bool $allowPrivate = false): void
    {
        $url = trim($endpointUrl);
        if ($url === '') {
            return;
        }

        if ($provider === 'sftp') {
            SftpStorageAdapter::parseHostAndPort($url);
            return;
        }

        $parsed = parse_url($url);
        if (!is_array($parsed) || empty($parsed['scheme']) || empty($parsed['host'])) {
            throw new InvalidArgumentException('Endpoint URL must include scheme and host (e.g. https://...).', 422);
        }

        $scheme = strtolower((string)$parsed['scheme']);
        if (!in_array($scheme, ['https', 'http'], true)) {
            throw new InvalidArgumentException('Endpoint URL scheme must be https or http.', 422);
        }
        if ($scheme === 'http' && !$allowPrivate) {
            throw new InvalidArgumentException('Plain HTTP endpoints are only permitted when allow_private_endpoint is enabled (e.g. local MinIO). Use HTTPS.', 422);
        }

        $host = strtolower((string)$parsed['host']);
        $blockedHosts = ['169.254.169.254', 'metadata.google.internal', 'metadata.goog', '169.254.170.2'];
        if (in_array($host, $blockedHosts, true)) {
            throw new InvalidArgumentException('SSRF defense: cloud metadata endpoints are strictly forbidden.', 422);
        }

        if (!$allowPrivate && filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $isPublic = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
            if (!$isPublic) {
                throw new InvalidArgumentException('SSRF defense: private/loopback IP endpoints require allow_private_endpoint=true.', 422);
            }
        }
    }

    /**
     * Encrypt a provider credentials array into an AES-256-GCM ciphertext string.
     *
     * @param array<string, mixed> $credentials
     */
    public function encryptCredentials(string $connectionId, array $credentials): string
    {
        $json = json_encode($credentials, JSON_UNESCAPED_SLASHES);
        if ($json === false) {
            throw new RuntimeException('Failed to serialize credentials.');
        }
        return $this->getCrypto()->encrypt($json, 'nexus-ext-storage|' . $connectionId);
    }

    /**
     * Decrypt a provider credentials payload.
     *
     * @return array<string, mixed>
     */
    public function decryptCredentials(string $connectionId, ?string $ciphertext): array
    {
        if ($ciphertext === null || $ciphertext === '') {
            return [];
        }
        $json = $this->getCrypto()->decrypt($ciphertext, 'nexus-ext-storage|' . $connectionId);
        $decoded = json_decode($json, true);
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * Compute a non-sensitive masked secret hint for UI display (never leaks real keys).
     *
     * @param array<string, mixed> $credentials
     */
    public static function buildSecretHint(string $provider, array $credentials): string
    {
        $val = '';
        if ($provider === 's3') {
            $val = (string)($credentials['access_key_id'] ?? '');
        } elseif ($provider === 'gdrive') {
            if (!empty($credentials['service_account_json'])) {
                $sa = is_array($credentials['service_account_json'])
                    ? $credentials['service_account_json']
                    : json_decode((string)$credentials['service_account_json'], true);
                return is_array($sa) && !empty($sa['client_email']) ? ('SA: ' . (string)$sa['client_email']) : 'Service Account JSON';
            }
            $val = (string)($credentials['client_id'] ?? $credentials['access_token'] ?? '');
        } elseif ($provider === 'azure_blob') {
            $val = (string)($credentials['account_name'] ?? $credentials['sas_token'] ?? '');
        } else {
            $val = (string)($credentials['username'] ?? $credentials['bearer_token'] ?? '');
        }

        if ($val === '') {
            return 'configured';
        }
        $len = strlen($val);
        if ($len >= 10) {
            return substr($val, 0, 4) . '…' . substr($val, -4);
        }
        return substr($val, 0, 2) . '••••';
    }

    private function getCrypto(): Crypto
    {
        if ($this->crypto !== null) {
            return $this->crypto;
        }
        $appKey = (string)Env::get('APP_KEY', '');
        if (strlen($appKey) < 16) {
            throw new RuntimeException('APP_KEY must be configured (at least 16 bytes) to encrypt storage credentials.');
        }
        $this->crypto = Crypto::fromMasterKey($appKey, 'nexus-asset-storage-creds-v1');
        return $this->crypto;
    }
}
