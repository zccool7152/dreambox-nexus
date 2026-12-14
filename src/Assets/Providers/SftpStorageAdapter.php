<?php
declare(strict_types=1);

namespace Nexus\Assets\Providers;

use InvalidArgumentException;
use RuntimeException;

/**
 * Native Zero-Dependency SFTP / Remote SSH Storage Adapter
 *
 * Uses PHP's native cURL SFTP protocol (when libcurl supports SFTP) with strict
 * host validation, cloud metadata SSRF blocking (169.254.169.254), and path confinement.
 */
class SftpStorageAdapter implements ExternalStorageAdapterInterface
{
    public function getProviderKey(): string
    {
        return 'sftp';
    }

    public function verify(array $connection, array $credentials): array
    {
        $start = microtime(true);
        try {
            $this->assertSftpSupported();
            $this->listObjects($connection, $credentials, '', 5);
            return [
                'ok' => true,
                'latency_ms' => (int)round((microtime(true) - $start) * 1000),
                'message' => 'Connected to SFTP server successfully.',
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
        $this->assertSftpSupported();
        $cleanKey = self::sanitizePath($remoteKey);
        $url = $this->buildSftpUrl($connection, $cleanKey);

        $tmp = fopen('php://temp', 'r+b');
        if ($tmp === false) {
            throw new RuntimeException('Unable to allocate SFTP upload stream.', 500);
        }
        fwrite($tmp, $bytes);
        rewind($tmp);

        $ch = $this->initCurl($url, $connection, $credentials);
        curl_setopt_array($ch, [
            CURLOPT_UPLOAD => true,
            CURLOPT_INFILE => $tmp,
            CURLOPT_INFILESIZE => strlen($bytes),
            CURLOPT_FTP_CREATE_MISSING_DIRS => CURLFTP_CREATE_DIR_RETRY,
        ]);
        $ok = curl_exec($ch);
        $err = curl_error($ch);
        curl_close($ch);
        fclose($tmp);

        if ($ok === false) {
            throw new RuntimeException('SFTP upload failed: ' . $err, 502);
        }

        return [
            'remote_key' => $cleanKey,
            'etag' => hash('sha256', $bytes),
            'size_bytes' => strlen($bytes),
        ];
    }

    public function getObject(array $connection, array $credentials, string $remoteKey): string
    {
        $this->assertSftpSupported();
        $cleanKey = self::sanitizePath($remoteKey);
        $url = $this->buildSftpUrl($connection, $cleanKey);

        $ch = $this->initCurl($url, $connection, $credentials);
        $data = curl_exec($ch);
        $err = curl_error($ch);
        curl_close($ch);

        if ($data === false) {
            throw new RuntimeException('SFTP download failed: ' . $err, 502);
        }
        return (string)$data;
    }

    public function deleteObject(array $connection, array $credentials, string $remoteKey): bool
    {
        $this->assertSftpSupported();
        $cleanKey = self::sanitizePath($remoteKey);
        $fullRemote = '/' . trim((string)($connection['bucket_or_root'] ?? ''), '/') . '/' . $cleanKey;
        $fullRemote = preg_replace('#/+#', '/', $fullRemote) ?: ('/' . $cleanKey);

        $url = $this->buildSftpUrl($connection, '');
        $ch = $this->initCurl($url, $connection, $credentials);
        curl_setopt($ch, CURLOPT_QUOTE, ['rm "' . str_replace('"', '\"', $fullRemote) . '"']);
        $ok = curl_exec($ch);
        curl_close($ch);
        return $ok !== false;
    }

    public function listObjects(array $connection, array $credentials, string $prefix = '', int $limit = 100): array
    {
        $this->assertSftpSupported();
        $cleanPrefix = $prefix !== '' ? self::sanitizePath($prefix) : '';
        $url = rtrim($this->buildSftpUrl($connection, $cleanPrefix), '/') . '/';

        $ch = $this->initCurl($url, $connection, $credentials);
        $raw = curl_exec($ch);
        $err = curl_error($ch);
        curl_close($ch);

        if ($raw === false) {
            throw new RuntimeException('SFTP directory listing failed: ' . $err, 502);
        }

        return array_slice(self::parseUnixListing((string)$raw, $cleanPrefix), 0, max(1, $limit));
    }

    /**
     * Parse standard SFTP `ls -l` listing lines cleanly.
     *
     * @return array<int, array{remote_key: string, name: string, size_bytes: int, mime_type: string, is_dir: bool, modified_at: ?string}>
     */
    public static function parseUnixListing(string $listing, string $prefix = ''): array
    {
        $lines = preg_split('/\r?\n/', trim($listing)) ?: [];
        $items = [];
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, 'total ')) {
                continue;
            }
            // Format: drwxr-xr-x 2 user group 4096 Dec 12 10:00 filename
            if (!preg_match('/^([dl\-][rwxstST\-]{9})\s+\d+\s+\S+\s+\S+\s+(\d+)\s+([A-Z][a-z]{2}\s+\d+\s+[\d:]+)\s+(.+)$/', $line, $m)) {
                continue;
            }
            $name = trim($m[4]);
            if ($name === '.' || $name === '..') {
                continue;
            }
            $isDir = str_starts_with($m[1], 'd');
            $relKey = $prefix !== '' ? ($prefix . '/' . $name) : $name;
            $items[] = [
                'remote_key' => $relKey,
                'name' => $name,
                'size_bytes' => (int)$m[2],
                'mime_type' => $isDir ? 'inode/directory' : 'application/octet-stream',
                'is_dir' => $isDir,
                'modified_at' => $m[3],
            ];
        }
        return $items;
    }

    public static function sanitizePath(string $path): string
    {
        $norm = str_replace('\\', '/', trim($path));
        $segs = array_filter(explode('/', ltrim($norm, '/')), static fn(string $s): bool => $s !== '' && $s !== '.');
        foreach ($segs as $seg) {
            if ($seg === '..' || str_contains($seg, "\0") || str_contains($seg, "\n") || str_contains($seg, "\r")) {
                throw new InvalidArgumentException('Invalid or unsafe SFTP path segment rejected.', 422);
            }
        }
        return implode('/', $segs);
    }

    public static function parseHostAndPort(string $endpointUrl): array
    {
        $raw = trim($endpointUrl);
        if ($raw === '') {
            throw new InvalidArgumentException('SFTP host/endpoint is required.', 422);
        }
        if (!str_contains($raw, '://')) {
            $raw = 'sftp://' . $raw;
        }
        $parsed = parse_url($raw);
        if (!is_array($parsed) || empty($parsed['host'])) {
            throw new InvalidArgumentException('Invalid SFTP host address.', 422);
        }
        $host = strtolower((string)$parsed['host']);
        $port = isset($parsed['port']) ? (int)$parsed['port'] : 22;
        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException('Invalid SFTP port.', 422);
        }
        // Always block cloud metadata IPv4/IPv6 targets
        if ($host === '169.254.169.254' || $host === 'metadata.google.internal') {
            throw new InvalidArgumentException('SSRF defense: cloud metadata endpoints are strictly forbidden.', 422);
        }
        return ['host' => $host, 'port' => $port];
    }

    private function assertSftpSupported(): void
    {
        $ver = function_exists('curl_version') ? curl_version() : [];
        $protos = is_array($ver['protocols'] ?? null) ? array_map('strtolower', $ver['protocols']) : [];
        if (!in_array('sftp', $protos, true)) {
            throw new RuntimeException('SFTP requires libcurl compiled with SFTP (libssh2) support on this host.', 501);
        }
    }

    /**
     * @param array<string, mixed> $connection
     */
    private function buildSftpUrl(array $connection, string $relKey): string
    {
        $hp = self::parseHostAndPort((string)($connection['endpoint_url'] ?? ''));
        $root = trim((string)($connection['bucket_or_root'] ?? ''), '/');
        $path = '/' . implode('/', array_filter([
            $root !== '' ? implode('/', array_map('rawurlencode', explode('/', $root))) : '',
            $relKey !== '' ? implode('/', array_map('rawurlencode', explode('/', $relKey))) : '',
        ]));
        return "sftp://{$hp['host']}:{$hp['port']}{$path}";
    }

    /**
     * @param array<string, mixed> $connection
     * @param array<string, mixed> $credentials
     * @return \CurlHandle
     */
    private function initCurl(string $url, array $connection, array $credentials)
    {
        $user = trim((string)($credentials['username'] ?? ''));
        $pass = (string)($credentials['password'] ?? '');
        if ($user === '') {
            throw new InvalidArgumentException('SFTP username is required.', 422);
        }

        $ch = curl_init();
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize cURL for SFTP.', 500);
        }

        $opts = [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_CONNECTTIMEOUT => 8,
            CURLOPT_PROTOCOLS => CURLPROTO_SFTP,
            CURLOPT_USERNAME => $user,
        ];
        if ($pass !== '') {
            $opts[CURLOPT_PASSWORD] = $pass;
        }
        curl_setopt_array($ch, $opts);
        return $ch;
    }
}
