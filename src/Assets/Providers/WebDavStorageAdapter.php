<?php
declare(strict_types=1);

namespace Nexus\Assets\Providers;

use InvalidArgumentException;
use Nexus\Core\HttpClient;
use RuntimeException;

/**
 * Native Zero-Dependency WebDAV / Nextcloud / OwnCloud Storage Adapter
 *
 * Uses HTTPS PROPFIND (Depth: 1), PUT, GET, and DELETE via Nexus\Core\HttpClient
 * with Basic or Bearer authentication and XXE-safe XML response parsing.
 */
class WebDavStorageAdapter implements ExternalStorageAdapterInterface
{
    public function getProviderKey(): string
    {
        return 'webdav';
    }

    public function verify(array $connection, array $credentials): array
    {
        $start = microtime(true);
        try {
            $this->listObjects($connection, $credentials, '', 5);
            return [
                'ok' => true,
                'latency_ms' => (int)round((microtime(true) - $start) * 1000),
                'message' => 'Connected to WebDAV endpoint successfully.',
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
        $key = self::sanitizeRelativePath($remoteKey);
        $url = $this->buildUrl($connection, $key);
        $headers = array_merge($this->authHeaders($credentials), ['Content-Type' => $contentType]);
        $client = new HttpClient(30, 8, !empty($connection['allow_private_endpoint']));
        $res = $client->put($url, $bytes, $headers);
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('WebDAV PUT failed (HTTP ' . $res['status'] . ').', 502);
        }
        return [
            'remote_key' => $key,
            'etag' => $res['headers']['etag'] ?? null,
            'size_bytes' => strlen($bytes),
        ];
    }

    public function getObject(array $connection, array $credentials, string $remoteKey): string
    {
        $key = self::sanitizeRelativePath($remoteKey);
        $url = $this->buildUrl($connection, $key);
        $client = new HttpClient(30, 8, !empty($connection['allow_private_endpoint']));
        $res = $client->get($url, $this->authHeaders($credentials));
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('WebDAV GET failed (HTTP ' . $res['status'] . ').', $res['status'] === 404 ? 404 : 502);
        }
        return (string)$res['body'];
    }

    public function deleteObject(array $connection, array $credentials, string $remoteKey): bool
    {
        $key = self::sanitizeRelativePath($remoteKey);
        $url = $this->buildUrl($connection, $key);
        $client = new HttpClient(20, 6, !empty($connection['allow_private_endpoint']));
        $res = $client->delete($url, $this->authHeaders($credentials));
        return $res['status'] >= 200 && $res['status'] < 300;
    }

    public function listObjects(array $connection, array $credentials, string $prefix = '', int $limit = 100): array
    {
        $cleanPrefix = $prefix !== '' ? self::sanitizeRelativePath($prefix) : '';
        $url = rtrim($this->buildUrl($connection, $cleanPrefix), '/') . '/';
        $headers = array_merge($this->authHeaders($credentials), [
            'Depth' => '1',
            'Content-Type' => 'application/xml; charset=utf-8',
        ]);
        $client = new HttpClient(20, 6, !empty($connection['allow_private_endpoint']));
        $res = $client->request('PROPFIND', $url, $headers, '');
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException('WebDAV PROPFIND failed (HTTP ' . $res['status'] . ').', 502);
        }

        $basePath = (string)(parse_url($this->buildUrl($connection, ''), PHP_URL_PATH) ?: '/');
        return array_slice(self::parsePropfindXml((string)$res['body'], $basePath), 0, max(1, $limit));
    }

    /**
     * Parse WebDAV multistatus PROPFIND XML safely (XXE-hardened).
     *
     * @return array<int, array{remote_key: string, name: string, size_bytes: int, mime_type: string, is_dir: bool, modified_at: ?string}>
     */
    public static function parsePropfindXml(string $xmlBody, string $basePath = '/'): array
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

        $xpath = new \DOMXPath($dom);
        $responses = $xpath->query('//*[local-name()="response"]');
        if ($responses === false) {
            return [];
        }

        $normBase = rtrim(rawurldecode($basePath), '/');
        $items = [];
        foreach ($responses as $respNode) {
            $hrefNode = $xpath->query('./*[local-name()="href"]', $respNode)->item(0);
            if ($hrefNode === null) {
                continue;
            }
            $hrefPath = rtrim(rawurldecode((string)(parse_url(trim($hrefNode->textContent), PHP_URL_PATH) ?: '')), '/');
            if ($hrefPath === '' || $hrefPath === $normBase) {
                continue;
            }
            $rel = ($normBase !== '' && str_starts_with($hrefPath, $normBase . '/'))
                ? substr($hrefPath, strlen($normBase) + 1)
                : ltrim($hrefPath, '/');
            if ($rel === '') {
                continue;
            }

            $isDir = $xpath->query('.//*[local-name()="collection"]', $respNode)->length > 0;
            $lenNode = $xpath->query('.//*[local-name()="getcontentlength"]', $respNode)->item(0);
            $typeNode = $xpath->query('.//*[local-name()="getcontenttype"]', $respNode)->item(0);
            $modNode = $xpath->query('.//*[local-name()="getlastmodified"]', $respNode)->item(0);

            $items[] = [
                'remote_key' => $rel,
                'name' => basename($rel) ?: $rel,
                'size_bytes' => $lenNode !== null ? (int)$lenNode->textContent : 0,
                'mime_type' => $isDir ? 'inode/directory' : ($typeNode !== null ? (string)$typeNode->textContent : 'application/octet-stream'),
                'is_dir' => $isDir,
                'modified_at' => $modNode !== null ? (string)$modNode->textContent : null,
            ];
        }
        return $items;
    }

    /**
     * @param array<string, mixed> $connection
     */
    private function buildUrl(array $connection, string $relativeKey): string
    {
        $endpoint = rtrim(trim((string)($connection['endpoint_url'] ?? '')), '/');
        if ($endpoint === '') {
            throw new InvalidArgumentException('WebDAV endpoint_url is required.', 422);
        }
        $root = trim((string)($connection['bucket_or_root'] ?? ''), '/');
        $parts = [];
        if ($root !== '') {
            $parts[] = implode('/', array_map('rawurlencode', explode('/', $root)));
        }
        if ($relativeKey !== '') {
            $parts[] = implode('/', array_map('rawurlencode', explode('/', $relativeKey)));
        }
        return $endpoint . (!empty($parts) ? '/' . implode('/', $parts) : '');
    }

    /**
     * @param array<string, mixed> $credentials
     * @return array<string, string>
     */
    private function authHeaders(array $credentials): array
    {
        if (!empty($credentials['bearer_token'])) {
            return ['Authorization' => 'Bearer ' . trim((string)$credentials['bearer_token'])];
        }
        $user = (string)($credentials['username'] ?? '');
        $pass = (string)($credentials['password'] ?? '');
        if ($user !== '' || $pass !== '') {
            return ['Authorization' => 'Basic ' . base64_encode($user . ':' . $pass)];
        }
        return [];
    }

    private static function sanitizeRelativePath(string $path): string
    {
        $norm = str_replace('\\', '/', trim($path));
        $segs = array_filter(explode('/', ltrim($norm, '/')), static fn(string $s): bool => $s !== '' && $s !== '.');
        foreach ($segs as $seg) {
            if ($seg === '..' || str_contains($seg, "\0")) {
                throw new InvalidArgumentException('Directory traversal rejected in WebDAV path.', 422);
            }
        }
        return implode('/', $segs);
    }
}
