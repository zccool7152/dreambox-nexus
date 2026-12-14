<?php
declare(strict_types=1);

namespace Nexus\Assets\Providers;

use InvalidArgumentException;
use Nexus\Core\HttpClient;
use RuntimeException;

/**
 * Native Zero-Dependency AWS S3 & S3-Compatible Storage Adapter
 *
 * Implements full AWS Signature Version 4 (AWS4-HMAC-SHA256) signing over
 * Nexus\Core\HttpClient with SSRF protection. Compatible with:
 * - Amazon S3
 * - Cloudflare R2
 * - Backblaze B2 (S3 API)
 * - MinIO (self-hosted, when allow_private_endpoint is enabled)
 * - Wasabi & DigitalOcean Spaces
 */
class S3StorageAdapter implements ExternalStorageAdapterInterface
{
    public function getProviderKey(): string
    {
        return 's3';
    }

    public function verify(array $connection, array $credentials): array
    {
        $start = microtime(true);
        try {
            $this->listObjects($connection, $credentials, '', 5);
            return [
                'ok' => true,
                'latency_ms' => (int)round((microtime(true) - $start) * 1000),
                'message' => 'Connected to S3 bucket "' . (string)($connection['bucket_or_root'] ?? '') . '" via AWS SigV4.',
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
        $res = $this->signedRequest($connection, $credentials, 'PUT', '/' . self::encodeKey($key), [], $bytes, [
            'Content-Type' => $contentType,
        ]);
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('S3 PUT failed (HTTP ' . $res['status'] . '): ' . self::extractXmlError($res['body']), 502);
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
        $res = $this->signedRequest($connection, $credentials, 'GET', '/' . self::encodeKey($key));
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('S3 GET failed (HTTP ' . $res['status'] . '): ' . self::extractXmlError($res['body']), $res['status'] === 404 ? 404 : 502);
        }
        return (string)$res['body'];
    }

    public function deleteObject(array $connection, array $credentials, string $remoteKey): bool
    {
        $key = ltrim(str_replace('\\', '/', $remoteKey), '/');
        $res = $this->signedRequest($connection, $credentials, 'DELETE', '/' . self::encodeKey($key));
        return $res['status'] >= 200 && $res['status'] < 300;
    }

    public function listObjects(array $connection, array $credentials, string $prefix = '', int $limit = 100): array
    {
        $query = [
            'list-type' => '2',
            'max-keys' => (string)max(1, min(1000, $limit)),
        ];
        $cleanPrefix = ltrim(str_replace('\\', '/', $prefix), '/');
        if ($cleanPrefix !== '') {
            $query['prefix'] = $cleanPrefix;
        }

        $res = $this->signedRequest($connection, $credentials, 'GET', '/', $query);
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('S3 ListObjectsV2 failed (HTTP ' . $res['status'] . '): ' . self::extractXmlError($res['body']), 502);
        }

        return self::parseListObjectsXml((string)$res['body']);
    }

    /**
     * Build AWS Signature Version 4 authorization header & signed headers.
     * Exposed as static for deterministic QA verification.
     *
     * @param array<string, string> $query
     * @param array<string, string> $extraHeaders
     * @return array{url: string, headers: array<string, string>, canonical_request: string, string_to_sign: string}
     */
    public static function buildSigV4Request(
        string $method,
        string $endpointUrl,
        string $bucket,
        string $region,
        string $accessKeyId,
        string $secretAccessKey,
        string $objectPath,
        array $query = [],
        string $payload = '',
        array $extraHeaders = [],
        ?string $amzDate = null,
        bool $pathStyle = false,
        ?string $sessionToken = null
    ): array {
        $method = strtoupper($method);
        $amzDate = $amzDate ?? gmdate('Ymd\THis\Z');
        $dateStamp = substr($amzDate, 0, 8);
        $payloadHash = hash('sha256', $payload);

        $parsed = parse_url($endpointUrl);
        if (!is_array($parsed) || empty($parsed['scheme']) || empty($parsed['host'])) {
            throw new InvalidArgumentException('Invalid S3 endpoint URL.');
        }

        $scheme = strtolower((string)$parsed['scheme']);
        $host = (string)$parsed['host'];
        $port = isset($parsed['port']) ? ':' . $parsed['port'] : '';

        $cleanObjPath = '/' . ltrim($objectPath, '/');
        if ($pathStyle) {
            $canonicalUri = '/' . rawurlencode($bucket) . ($cleanObjPath === '/' ? '' : $cleanObjPath);
            $requestHost = $host . $port;
        } else {
            $requestHost = $bucket . '.' . $host . $port;
            $canonicalUri = $cleanObjPath;
        }

        ksort($query);
        $qParts = [];
        foreach ($query as $k => $v) {
            $qParts[] = rawurlencode((string)$k) . '=' . rawurlencode((string)$v);
        }
        $canonicalQuery = implode('&', $qParts);

        $headersToSign = [
            'host' => $requestHost,
            'x-amz-content-sha256' => $payloadHash,
            'x-amz-date' => $amzDate,
        ];
        if ($sessionToken !== null && $sessionToken !== '') {
            $headersToSign['x-amz-security-token'] = $sessionToken;
        }
        foreach ($extraHeaders as $k => $v) {
            $headersToSign[strtolower($k)] = trim($v);
        }
        ksort($headersToSign);

        $canonicalHeaders = '';
        $signedHeaderNames = [];
        foreach ($headersToSign as $k => $v) {
            $canonicalHeaders .= $k . ':' . preg_replace('/\s+/', ' ', trim($v)) . "\n";
            $signedHeaderNames[] = $k;
        }
        $signedHeadersStr = implode(';', $signedHeaderNames);

        $canonicalRequest = implode("\n", [
            $method,
            $canonicalUri,
            $canonicalQuery,
            $canonicalHeaders,
            $signedHeadersStr,
            $payloadHash,
        ]);

        $scope = "{$dateStamp}/{$region}/s3/aws4_request";
        $stringToSign = implode("\n", [
            'AWS4-HMAC-SHA256',
            $amzDate,
            $scope,
            hash('sha256', $canonicalRequest),
        ]);

        $kDate = hash_hmac('sha256', $dateStamp, 'AWS4' . $secretAccessKey, true);
        $kRegion = hash_hmac('sha256', $region, $kDate, true);
        $kService = hash_hmac('sha256', 's3', $kRegion, true);
        $kSigning = hash_hmac('sha256', 'aws4_request', $kService, true);
        $signature = hash_hmac('sha256', $stringToSign, $kSigning);

        $authHeader = "AWS4-HMAC-SHA256 Credential={$accessKeyId}/{$scope}, SignedHeaders={$signedHeadersStr}, Signature={$signature}";

        $finalHeaders = [];
        foreach ($headersToSign as $k => $v) {
            if ($k === 'host') {
                continue;
            }
            $finalHeaders[$k] = $v;
        }
        $finalHeaders['Authorization'] = $authHeader;

        $url = "{$scheme}://{$requestHost}{$canonicalUri}" . ($canonicalQuery !== '' ? ('?' . $canonicalQuery) : '');

        return [
            'url' => $url,
            'headers' => $finalHeaders,
            'canonical_request' => $canonicalRequest,
            'string_to_sign' => $stringToSign,
        ];
    }

    /**
     * Parse S3 ListObjectsV2 XML safely (XXE-hardened via LIBXML_NONET).
     *
     * @return array<int, array{remote_key: string, name: string, size_bytes: int, mime_type: string, is_dir: bool, modified_at: ?string}>
     */
    public static function parseListObjectsXml(string $xmlBody): array
    {
        if (trim($xmlBody) === '') {
            return [];
        }
        $prev = libxml_use_internal_errors(true);
        $dom = new \DOMDocument();
        $loaded = $dom->loadXML($xmlBody, LIBXML_NONET | LIBXML_NOCDATA);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        if (!$loaded) {
            return [];
        }

        $items = [];
        foreach ($dom->getElementsByTagName('Contents') as $node) {
            $keyNode = $node->getElementsByTagName('Key')->item(0);
            if ($keyNode === null) {
                continue;
            }
            $key = trim((string)$keyNode->textContent);
            if ($key === '') {
                continue;
            }
            $sizeNode = $node->getElementsByTagName('Size')->item(0);
            $modNode = $node->getElementsByTagName('LastModified')->item(0);
            $isDir = str_ends_with($key, '/');
            $items[] = [
                'remote_key' => $key,
                'name' => basename(rtrim($key, '/')) ?: $key,
                'size_bytes' => $sizeNode !== null ? (int)$sizeNode->textContent : 0,
                'mime_type' => $isDir ? 'inode/directory' : 'application/octet-stream',
                'is_dir' => $isDir,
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
    private function signedRequest(
        array $connection,
        array $credentials,
        string $method,
        string $objectPath,
        array $query = [],
        string $payload = '',
        array $extraHeaders = []
    ): array {
        $bucket = trim((string)($connection['bucket_or_root'] ?? ''));
        $region = trim((string)($connection['region'] ?? 'us-east-1')) ?: 'us-east-1';
        $endpoint = trim((string)($connection['endpoint_url'] ?? ''));
        if ($endpoint === '') {
            $endpoint = "https://s3.{$region}.amazonaws.com";
        }
        $accessKey = trim((string)($credentials['access_key_id'] ?? ''));
        $secretKey = (string)($credentials['secret_access_key'] ?? '');
        $sessionToken = isset($credentials['session_token']) ? (string)$credentials['session_token'] : null;

        if ($bucket === '' || $accessKey === '' || $secretKey === '') {
            throw new InvalidArgumentException('S3 connection requires bucket, access_key_id, and secret_access_key.', 422);
        }

        // Default to path-style for custom endpoints (R2, MinIO, B2, Spaces) unless overridden
        $cfg = is_array($connection['config'] ?? null) ? $connection['config'] : [];
        $isAwsDefault = str_contains(strtolower($endpoint), 'amazonaws.com');
        $pathStyle = array_key_exists('path_style', $cfg) ? (bool)$cfg['path_style'] : !$isAwsDefault;

        $signed = self::buildSigV4Request(
            $method,
            $endpoint,
            $bucket,
            $region,
            $accessKey,
            $secretKey,
            $objectPath,
            $query,
            $payload,
            $extraHeaders,
            null,
            $pathStyle,
            $sessionToken
        );

        $client = new HttpClient(30, 8, !empty($connection['allow_private_endpoint']));
        return $client->request($method, $signed['url'], $signed['headers'], $payload);
    }

    private static function encodeKey(string $key): string
    {
        return implode('/', array_map('rawurlencode', explode('/', $key)));
    }

    private static function extractXmlError(string $body): string
    {
        if (preg_match('/<Message>([^<]+)<\/Message>/i', $body, $m)) {
            return trim($m[1]);
        }
        if (preg_match('/<Code>([^<]+)<\/Code>/i', $body, $m)) {
            return trim($m[1]);
        }
        return substr(trim($body), 0, 180) ?: 'Unknown S3 error';
    }
}
