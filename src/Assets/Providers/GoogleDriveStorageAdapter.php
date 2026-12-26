<?php
declare(strict_types=1);

namespace Nexus\Assets\Providers;

use InvalidArgumentException;
use Nexus\Core\HttpClient;
use RuntimeException;

/**
 * Native Zero-Dependency Google Drive v3 Storage Adapter
 *
 * Supports:
 * 1. Service Account JSON (native RS256 JWT assertion via openssl_sign → OAuth2 access token)
 * 2. OAuth2 Refresh Token (client_id + client_secret + refresh_token → access token)
 * 3. Direct OAuth2 Bearer Access Token
 *
 * Uses Google Drive API v3 (/drive/v3/files, /upload/drive/v3/files?uploadType=multipart, /drive/v3/about).
 */
class GoogleDriveStorageAdapter implements ExternalStorageAdapterInterface
{
    private const DRIVE_API = 'https://www.googleapis.com/drive/v3';
    private const UPLOAD_API = 'https://www.googleapis.com/upload/drive/v3';
    private const TOKEN_URI = 'https://oauth2.googleapis.com/token';
    private const SCOPE = 'https://www.googleapis.com/auth/drive';

    public function getProviderKey(): string
    {
        return 'gdrive';
    }

    public function verify(array $connection, array $credentials): array
    {
        $start = microtime(true);
        try {
            $token = $this->resolveAccessToken($credentials);
            $client = new HttpClient(15, 6, false);
            $res = $client->get(
                self::DRIVE_API . '/about?fields=user(displayName,emailAddress),storageQuota(limit,usage)',
                ['Authorization' => 'Bearer ' . $token]
            );
            if ($res['status'] < 200 || $res['status'] >= 300) {
                throw new RuntimeException('Google Drive /about returned HTTP ' . $res['status'] . ': ' . substr((string)$res['body'], 0, 180));
            }
            $data = json_decode((string)$res['body'], true) ?: [];
            $userLabel = (string)($data['user']['displayName'] ?? $data['user']['emailAddress'] ?? 'Google Drive');
            $quota = is_array($data['storageQuota'] ?? null) ? $data['storageQuota'] : [];
            return [
                'ok' => true,
                'latency_ms' => (int)round((microtime(true) - $start) * 1000),
                'message' => 'Connected to Google Drive as ' . $userLabel . '.',
                'quota' => [
                    'limit_bytes' => isset($quota['limit']) ? (int)$quota['limit'] : null,
                    'used_bytes' => isset($quota['usage']) ? (int)$quota['usage'] : null,
                ],
            ];
        } catch (\Throwable $e) {
            return [
                'ok' => false,
                'latency_ms' => (int)round((microtime(true) - $start) * 1000),
                'message' => $e->getMessage(),
            ];
        }
    }

    public function putObject(
        array $connection,
        array $credentials,
        string $remoteKey,
        string $bytes,
        string $contentType = 'application/octet-stream'
    ): array {
        $token = $this->resolveAccessToken($credentials);
        $folderId = trim((string)($connection['bucket_or_root'] ?? ''));

        $metadata = ['name' => basename($remoteKey) ?: 'nexus-asset.bin'];
        if ($folderId !== '' && strtolower($folderId) !== 'root') {
            $folderId = self::assertValidDriveId($folderId, 'folder');
            $metadata['parents'] = [$folderId];
        }

        $boundary = 'nexus_gd_' . bin2hex(random_bytes(8));
        $multipart = "--{$boundary}\r\n"
            . "Content-Type: application/json; charset=UTF-8\r\n\r\n"
            . json_encode($metadata, JSON_UNESCAPED_SLASHES) . "\r\n"
            . "--{$boundary}\r\n"
            . "Content-Type: {$contentType}\r\n\r\n"
            . $bytes . "\r\n"
            . "--{$boundary}--\r\n";

        $client = new HttpClient(45, 8, false);
        $res = $client->request(
            'POST',
            self::UPLOAD_API . '/files?uploadType=multipart&fields=id,name,size,md5Checksum',
            [
                'Authorization' => 'Bearer ' . $token,
                'Content-Type' => "multipart/related; boundary={$boundary}",
            ],
            $multipart
        );

        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('Google Drive upload failed (HTTP ' . $res['status'] . '): ' . substr((string)$res['body'], 0, 200), 502);
        }

        $created = json_decode((string)$res['body'], true) ?: [];
        $fileId = (string)($created['id'] ?? '');
        if ($fileId === '') {
            throw new RuntimeException('Google Drive upload returned no file ID.', 502);
        }

        return [
            'remote_key' => $fileId,
            'etag' => $created['md5Checksum'] ?? null,
            'size_bytes' => strlen($bytes),
        ];
    }

    public function getObject(array $connection, array $credentials, string $remoteKey): string
    {
        $token = $this->resolveAccessToken($credentials);
        $fileId = trim($remoteKey);
        if ($fileId === '' || !preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $fileId)) {
            throw new InvalidArgumentException('Invalid Google Drive file ID.', 422);
        }

        $client = new HttpClient(45, 8, false);
        $res = $client->get(
            self::DRIVE_API . '/files/' . rawurlencode($fileId) . '?alt=media',
            ['Authorization' => 'Bearer ' . $token]
        );
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('Google Drive download failed (HTTP ' . $res['status'] . ').', $res['status'] === 404 ? 404 : 502);
        }
        return (string)$res['body'];
    }

    public function deleteObject(array $connection, array $credentials, string $remoteKey): bool
    {
        $token = $this->resolveAccessToken($credentials);
        $fileId = trim($remoteKey);
        if ($fileId === '' || !preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $fileId)) {
            return false;
        }
        $client = new HttpClient(20, 6, false);
        $res = $client->delete(
            self::DRIVE_API . '/files/' . rawurlencode($fileId),
            ['Authorization' => 'Bearer ' . $token]
        );
        return $res['status'] >= 200 && $res['status'] < 300;
    }

    public function listObjects(array $connection, array $credentials, string $prefix = '', int $limit = 100): array
    {
        $token = $this->resolveAccessToken($credentials);
        $folderId = trim($prefix !== '' ? $prefix : (string)($connection['bucket_or_root'] ?? ''));

        $qParts = ['trashed = false'];
        if ($folderId !== '' && strtolower($folderId) !== 'root') {
            $folderId = self::assertValidDriveId($folderId, 'folder');
            $safeFolder = self::escapeDriveQueryLiteral($folderId);
            $qParts[] = "'{$safeFolder}' in parents";
        }
        $q = implode(' and ', $qParts);

        $url = self::DRIVE_API . '/files?' . http_build_query([
            'q' => $q,
            'pageSize' => max(1, min(200, $limit)),
            'fields' => 'files(id,name,mimeType,size,modifiedTime)',
            'orderBy' => 'modifiedTime desc',
        ]);

        $client = new HttpClient(20, 6, false);
        $res = $client->get($url, ['Authorization' => 'Bearer ' . $token]);
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('Google Drive list failed (HTTP ' . $res['status'] . '): ' . substr((string)$res['body'], 0, 180), 502);
        }

        $decoded = json_decode((string)$res['body'], true) ?: [];
        $files = is_array($decoded['files'] ?? null) ? $decoded['files'] : [];
        $items = [];
        foreach ($files as $f) {
            $mime = (string)($f['mimeType'] ?? 'application/octet-stream');
            $items[] = [
                'remote_key' => (string)($f['id'] ?? ''),
                'name' => (string)($f['name'] ?? 'untitled'),
                'size_bytes' => (int)($f['size'] ?? 0),
                'mime_type' => $mime,
                'is_dir' => $mime === 'application/vnd.google-apps.folder',
                'modified_at' => isset($f['modifiedTime']) ? (string)$f['modifiedTime'] : null,
            ];
        }
        return $items;
    }

    /**
     * Build a signed RS256 JWT assertion for a Google Service Account JSON.
     * Exposed as static for deterministic QA testing.
     *
     * @param array<string, mixed> $serviceAccount
     */
    public static function buildServiceAccountJwt(array $serviceAccount, ?int $now = null): string
    {
        $clientEmail = trim((string)($serviceAccount['client_email'] ?? ''));
        $privateKey = (string)($serviceAccount['private_key'] ?? '');
        $tokenUri = trim((string)($serviceAccount['token_uri'] ?? self::TOKEN_URI)) ?: self::TOKEN_URI;

        if ($clientEmail === '' || $privateKey === '') {
            throw new InvalidArgumentException('Google Service Account JSON requires client_email and private_key.', 422);
        }

        $iat = $now ?? time();
        $header = self::b64Url(json_encode(['alg' => 'RS256', 'typ' => 'JWT']));
        $claims = self::b64Url(json_encode([
            'iss' => $clientEmail,
            'scope' => self::SCOPE,
            'aud' => $tokenUri,
            'exp' => $iat + 3600,
            'iat' => $iat,
        ]));

        $signingInput = $header . '.' . $claims;
        $sig = '';
        $ok = @openssl_sign($signingInput, $sig, $privateKey, OPENSSL_ALGO_SHA256);
        if (!$ok) {
            throw new InvalidArgumentException('Failed to sign Google Service Account JWT (invalid RSA private_key).', 422);
        }

        return $signingInput . '.' . self::b64Url($sig);
    }

    /**
     * @param array<string, mixed> $credentials
     */
    private function resolveAccessToken(array $credentials): string
    {
        // 1. Service Account JSON
        if (!empty($credentials['service_account_json'])) {
            $sa = is_array($credentials['service_account_json'])
                ? $credentials['service_account_json']
                : json_decode((string)$credentials['service_account_json'], true);
            if (!is_array($sa)) {
                throw new InvalidArgumentException('Invalid Service Account JSON payload.', 422);
            }
            $jwt = self::buildServiceAccountJwt($sa);
            $client = new HttpClient(15, 5, false);
            $res = $client->post(
                (string)($sa['token_uri'] ?? self::TOKEN_URI),
                [
                    'grant_type' => 'urn:ietf:params:oauth:grant-type:jwt-bearer',
                    'assertion' => $jwt,
                ],
                ['Content-Type' => 'application/x-www-form-urlencoded']
            );
            $json = json_decode((string)$res['body'], true) ?: [];
            if ($res['status'] < 200 || $res['status'] >= 300 || empty($json['access_token'])) {
                throw new RuntimeException('Google OAuth2 Service Account token exchange failed: ' . (string)($json['error_description'] ?? $json['error'] ?? ('HTTP ' . $res['status'])), 503);
            }
            return (string)$json['access_token'];
        }

        // 2. OAuth2 Refresh Token flow
        if (!empty($credentials['refresh_token']) && !empty($credentials['client_id']) && !empty($credentials['client_secret'])) {
            $client = new HttpClient(15, 5, false);
            $res = $client->post(
                self::TOKEN_URI,
                [
                    'grant_type' => 'refresh_token',
                    'client_id' => (string)$credentials['client_id'],
                    'client_secret' => (string)$credentials['client_secret'],
                    'refresh_token' => (string)$credentials['refresh_token'],
                ],
                ['Content-Type' => 'application/x-www-form-urlencoded']
            );
            $json = json_decode((string)$res['body'], true) ?: [];
            if ($res['status'] < 200 || $res['status'] >= 300 || empty($json['access_token'])) {
                throw new RuntimeException('Google OAuth2 refresh token exchange failed: ' . (string)($json['error_description'] ?? $json['error'] ?? ('HTTP ' . $res['status'])), 503);
            }
            return (string)$json['access_token'];
        }

        // 3. Direct OAuth2 Access Token
        if (!empty($credentials['access_token'])) {
            return trim((string)$credentials['access_token']);
        }

        throw new InvalidArgumentException('Google Drive requires service_account_json, OAuth2 refresh_token + client_id/secret, or access_token.', 422);
    }

    /**
     * Validate a Google Drive file or folder ID against strict allowlist characters.
     */
    public static function assertValidDriveId(string $id, string $kind = 'file'): string
    {
        $trimmed = trim($id);
        if ($trimmed === '' || !preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $trimmed)) {
            throw new InvalidArgumentException("Invalid Google Drive {$kind} ID.", 422);
        }
        return $trimmed;
    }

    /**
     * Escape a string literal for Google Drive v3 `q` filter expressions (backslash before single-quote).
     */
    public static function escapeDriveQueryLiteral(string $value): string
    {
        return str_replace(['\\', "'"], ['\\\\', "\\'"], $value);
    }

    private static function b64Url(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }
}
