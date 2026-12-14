<?php
declare(strict_types=1);

namespace Nexus\Assets\Providers;

use InvalidArgumentException;
use Nexus\Core\HttpClient;
use RuntimeException;

/**
 * Native Zero-Dependency Azure Blob Storage Adapter
 *
 * Supports:
 * 1. Shared Access Signature (SAS Token)
 * 2. Account Name + SharedKey (HMAC-SHA256) signing (x-ms-version: 2020-10-02)
 */
class AzureBlobStorageAdapter implements ExternalStorageAdapterInterface
{
    private const API_VERSION = '2020-10-02';

    public function getProviderKey(): string
    {
        return 'azure_blob';
    }

    public function verify(array $connection, array $credentials): array
    {
        $start = microtime(true);
        try {
            $this->listObjects($connection, $credentials, '', 5);
            return [
                'ok' => true,
                'latency_ms' => (int)round((microtime(true) - $start) * 1000),
                'message' => 'Connected to Azure Blob container "' . (string)($connection['bucket_or_root'] ?? '') . '".',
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
        $key = ltrim(str_replace('\\', '/', $remoteKey), '/');
        $res = $this->azureRequest($connection, $credentials, 'PUT', $key, [], $bytes, [
            'Content-Type' => $contentType,
            'x-ms-blob-type' => 'BlockBlob',
        ]);
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('Azure Blob PUT failed (HTTP ' . $res['status'] . ').', 502);
        }
        return [
            'remote_key' => $key,
            'etag' => $res['headers']['etag'] ?? null,
            'size_bytes' => strlen($bytes),
        ];
    }

    public function getObject(array $connection, array $credentials, string $remoteKey): string
    {
        $key = ltrim(str_replace('\\', '/', $remoteKey), '/');
        $res = $this->azureRequest($connection, $credentials, 'GET', $key);
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('Azure Blob GET failed (HTTP ' . $res['status'] . ').', $res['status'] === 404 ? 404 : 502);
        }
        return (string)$res['body'];
    }

    public function deleteObject(array $connection, array $credentials, string $remoteKey): bool
    {
        $key = ltrim(str_replace('\\', '/', $remoteKey), '/');
        $res = $this->azureRequest($connection, $credentials, 'DELETE', $key);
        return $res['status'] >= 200 && $res['status'] < 300;
    }

    public function listObjects(array $connection, array $credentials, string $prefix = '', int $limit = 100): array
    {
        $query = ['restype' => 'container', 'comp' => 'list', 'maxresults' => (string)max(1, min(500, $limit))];
        $cleanPrefix = ltrim(str_replace('\\', '/', $prefix), '/');
        if ($cleanPrefix !== '') {
            $query['prefix'] = $cleanPrefix;
        }
        $res = $this->azureRequest($connection, $credentials, 'GET', '', $query);
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('Azure Blob list failed (HTTP ' . $res['status'] . ').', 502);
        }
        return self::parseListBlobsXml((string)$res['body']);
    }

    /**
     * Compute Azure SharedKey HMAC-SHA256 Authorization header.
     *
     * @param array<string, string> $query
     * @param array<string, string> $msHeaders
     */
    public static function buildSharedKeyAuthorization(
        string $method,
        string $accountName,
        string $accountKeyBase64,
        string $resourcePath,
        array $query,
        array $msHeaders,
        int $contentLength = 0,
        string $contentType = ''
    ): string {
        $rawKey = base64_decode($accountKeyBase64, true);
        if ($rawKey === false || $rawKey === '') {
            throw new InvalidArgumentException('Azure account_key must be valid base64.', 422);
        }

        $canonHeaders = [];
        foreach ($msHeaders as $k => $v) {
            $lk = strtolower($k);
            if (str_starts_with($lk, 'x-ms-')) {
                $canonHeaders[$lk] = trim($v);
            }
        }
        ksort($canonHeaders);
        $headerLines = '';
        foreach ($canonHeaders as $k => $v) {
            $headerLines .= "{$k}:{$v}\n";
        }

        $canonRes = '/' . $accountName . '/' . ltrim($resourcePath, '/');
        ksort($query);
        foreach ($query as $k => $v) {
            $canonRes .= "\n" . strtolower((string)$k) . ':' . $v;
        }

        $lenStr = $contentLength > 0 ? (string)$contentLength : '';
        $stringToSign = implode("\n", [
            strtoupper($method),
            '', // Content-Encoding
            '', // Content-Language
            $lenStr,
            '', // Content-MD5
            $contentType,
            '', // Date
            '', // If-Modified-Since
            '', // If-Match
            '', // If-None-Match
            '', // If-Unmodified-Since
            '', // Range
        ]) . "\n" . $headerLines . $canonRes;

        $sig = base64_encode(hash_hmac('sha256', $stringToSign, $rawKey, true));
        return "SharedKey {$accountName}:{$sig}";
    }

    /**
     * @return array<int, array{remote_key: string, name: string, size_bytes: int, mime_type: string, is_dir: bool, modified_at: ?string}>
     */
    public static function parseListBlobsXml(string $xmlBody): array
    {
        if (trim($xmlBody) === '') {
            return [];
        }
        $prev = libxml_use_internal_errors(true);
        $dom = new \DOMDocument();
        $ok = $dom->loadXML($xmlBody, LIBXML_NONET | LIBXML_NOCDATA);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        if (!$ok) {
            return [];
        }

        $items = [];
        foreach ($dom->getElementsByTagName('Blob') as $blob) {
            $nameNode = $blob->getElementsByTagName('Name')->item(0);
            if ($nameNode === null) {
                continue;
            }
            $key = trim((string)$nameNode->textContent);
            $lenNode = $blob->getElementsByTagName('Content-Length')->item(0);
            $typeNode = $blob->getElementsByTagName('Content-Type')->item(0);
            $modNode = $blob->getElementsByTagName('Last-Modified')->item(0);
            $items[] = [
                'remote_key' => $key,
                'name' => basename($key) ?: $key,
                'size_bytes' => $lenNode !== null ? (int)$lenNode->textContent : 0,
                'mime_type' => $typeNode !== null ? (string)$typeNode->textContent : 'application/octet-stream',
                'is_dir' => false,
                'modified_at' => $modNode !== null ? (string)$modNode->textContent : null,
            ];
        }
        return $items;
    }

    /**
     * @param array<string, mixed> $connection
     * @param array<string, mixed> $credentials
     * @param array<string, string> $query
     * @param array<string, string> $extraHeaders
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function azureRequest(
        array $connection,
        array $credentials,
        string $method,
        string $blobName,
        array $query = [],
        string $payload = '',
        array $extraHeaders = []
    ): array {
        $container = trim((string)($connection['bucket_or_root'] ?? ''));
        $accountName = trim((string)($credentials['account_name'] ?? ''));
        $endpoint = rtrim(trim((string)($connection['endpoint_url'] ?? '')), '/');

        if ($endpoint === '') {
            if ($accountName === '') {
                throw new InvalidArgumentException('Azure Blob requires account_name or endpoint_url.', 422);
            }
            $endpoint = "https://{$accountName}.blob.core.windows.net";
        }
        if ($container === '') {
            throw new InvalidArgumentException('Azure Blob container name is required.', 422);
        }

        $encodedBlob = $blobName !== '' ? '/' . implode('/', array_map('rawurlencode', explode('/', $blobName))) : '';
        $resourcePath = rawurlencode($container) . $encodedBlob;

        $headers = array_merge([
            'x-ms-date' => gmdate('D, d M Y H:i:s') . ' GMT',
            'x-ms-version' => self::API_VERSION,
        ], $extraHeaders);

        $sas = ltrim(trim((string)($credentials['sas_token'] ?? '')), '?');
        $qs = http_build_query($query);
        if ($sas !== '') {
            $fullQuery = $qs !== '' ? ($qs . '&' . $sas) : $sas;
        } else {
            $accountKey = trim((string)($credentials['account_key'] ?? ''));
            if ($accountName === '' || $accountKey === '') {
                throw new InvalidArgumentException('Azure Blob requires either sas_token or account_name + account_key.', 422);
            }
            $headers['Authorization'] = self::buildSharedKeyAuthorization(
                $method,
                $accountName,
                $accountKey,
                $container . ($blobName !== '' ? '/' . $blobName : ''),
                $query,
                $headers,
                strlen($payload),
                (string)($headers['Content-Type'] ?? '')
            );
            $fullQuery = $qs;
        }

        $url = "{$endpoint}/{$resourcePath}" . ($fullQuery !== '' ? ('?' . $fullQuery) : '');
        $client = new HttpClient(30, 8, !empty($connection['allow_private_endpoint']));
        return $client->request($method, $url, $headers, $payload);
    }
}
