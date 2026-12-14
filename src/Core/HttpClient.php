<?php
declare(strict_types=1);

namespace Nexus\Core;

use RuntimeException;
use InvalidArgumentException;

/**
 * Hardened Outbound HTTP Client
 *
 * Implements strict SSRF defense (blocking private/reserved network ranges and cloud metadata IPs),
 * TLS 1.2/1.3 enforcement, and connection timeout controls.
 */
class HttpClient
{
    private int $timeout;
    private int $connectTimeout;
    private bool $allowPrivateIps;

    public function __construct(int $timeout = 10, int $connectTimeout = 3, bool $allowPrivateIps = false)
    {
        $this->timeout = $timeout;
        $this->connectTimeout = $connectTimeout;
        $this->allowPrivateIps = $allowPrivateIps;
    }

    public function get(string $url, array $headers = []): array
    {
        return $this->request('GET', $url, $headers);
    }

    public function post(string $url, array|string $data = [], array $headers = []): array
    {
        return $this->request('POST', $url, $headers, $data);
    }

    public function put(string $url, array|string $data = [], array $headers = []): array
    {
        return $this->request('PUT', $url, $headers, $data);
    }

    public function delete(string $url, array $headers = []): array
    {
        return $this->request('DELETE', $url, $headers);
    }

    public function request(string $method, string $url, array $headers = [], array|string $body = ''): array
    {
        $resolved = $this->assertSsrfSafeUrl($url);

        $ch = curl_init();
        if ($ch === false) {
            throw new RuntimeException("Failed to initialize cURL.");
        }

        $formattedHeaders = [];
        $hasContentType = false;
        foreach ($headers as $key => $val) {
            $h = is_int($key) ? (string)$val : "{$key}: {$val}";
            if (preg_match('/[\r\n\0]/', $h)) {
                throw new InvalidArgumentException("Header injection characters detected in HTTP header.");
            }
            $formattedHeaders[] = $h;
            if (stripos(trim($h), 'Content-Type:') === 0) {
                $hasContentType = true;
            }
        }

        $options = [
            CURLOPT_URL => $url,
            CURLOPT_CUSTOMREQUEST => strtoupper($method),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_CONNECTTIMEOUT => $this->connectTimeout,
            CURLOPT_FOLLOWLOCATION => false, // Prevents open redirect SSRF bypasses
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
        ];

        if ($resolved !== null && defined('CURLOPT_RESOLVE')) {
            $resolveIp = str_contains($resolved['ip'], ':') ? "[{$resolved['ip']}]" : $resolved['ip'];
            $options[CURLOPT_RESOLVE] = ["{$resolved['host']}:{$resolved['port']}:{$resolveIp}"];
        }

        if (in_array(strtoupper($method), ['POST', 'PUT', 'PATCH'], true)) {
            if (is_array($body)) {
                $isForm = false;
                foreach ($formattedHeaders as $h) {
                    if (stripos($h, 'application/x-www-form-urlencoded') !== false) {
                        $isForm = true;
                        break;
                    }
                }
                if ($isForm) {
                    $options[CURLOPT_POSTFIELDS] = http_build_query($body);
                    if (!$hasContentType) {
                        $formattedHeaders[] = 'Content-Type: application/x-www-form-urlencoded';
                    }
                } else {
                    $options[CURLOPT_POSTFIELDS] = json_encode($body);
                    if (!$hasContentType) {
                        $formattedHeaders[] = 'Content-Type: application/json';
                    }
                }
            } else {
                $options[CURLOPT_POSTFIELDS] = $body;
            }
        }

        $options[CURLOPT_HTTPHEADER] = $formattedHeaders;

        curl_setopt_array($ch, $options);

        $response = curl_exec($ch);
        $error = curl_error($ch);
        $errno = curl_errno($ch);
        $statusCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        unset($ch);

        if ($errno !== 0) {
            throw new RuntimeException("HTTP request failed: [{$errno}] {$error}");
        }

        return [
            'status' => $statusCode,
            'body' => (string)$response,
        ];
    }

    /**
     * Download binary content over HTTP(S) with SSRF verification on every redirect hop,
     * strict streaming byte limits, and optional removal of privacy-leaking headers.
     *
     * @return array{status: int, body: string, content_type: string, final_url: string}
     */
    public function fetchBinary(
        string $url,
        int $maxBytes = 5242880,
        int $maxRedirects = 3,
        bool $stripPrivacyHeaders = true
    ): array {
        $currentUrl = trim($url);
        if ($maxBytes < 1) {
            throw new InvalidArgumentException('maxBytes must be positive.');
        }

        for ($hop = 0; $hop <= $maxRedirects; $hop++) {
            $resolved = $this->assertSsrfSafeUrl($currentUrl);

            $ch = curl_init();
            if ($ch === false) {
                throw new RuntimeException('Failed to initialize cURL.');
            }

            $buffer = '';
            $overflowed = false;
            $location = '';
            $contentType = '';

            $options = [
                CURLOPT_URL => $currentUrl,
                CURLOPT_HTTPGET => true,
                CURLOPT_RETURNTRANSFER => false,
                CURLOPT_HEADER => false,
                CURLOPT_TIMEOUT => $this->timeout,
                CURLOPT_CONNECTTIMEOUT => $this->connectTimeout,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_ENCODING => '',
                CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
                CURLOPT_MAXFILESIZE => $maxBytes,
                CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$location, &$contentType): int {
                    $len = strlen($headerLine);
                    $trimmed = trim($headerLine);
                    if ($trimmed === '' || !str_contains($trimmed, ':')) {
                        return $len;
                    }
                    [$hName, $hVal] = explode(':', $trimmed, 2);
                    $lowerName = strtolower(trim($hName));
                    if ($lowerName === 'location') {
                        $location = trim($hVal);
                    } elseif ($lowerName === 'content-type') {
                        $contentType = trim($hVal);
                    }
                    return $len;
                },
                CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$buffer, &$overflowed, $maxBytes): int {
                    $chunkLen = strlen($chunk);
                    if (strlen($buffer) + $chunkLen > $maxBytes) {
                        $overflowed = true;
                        return 0;
                    }
                    $buffer .= $chunk;
                    return $chunkLen;
                },
            ];

            if ($resolved !== null && defined('CURLOPT_RESOLVE')) {
                $resolveIp = str_contains($resolved['ip'], ':') ? '[' . $resolved['ip'] . ']' : $resolved['ip'];
                $options[CURLOPT_RESOLVE] = ["{$resolved['host']}:{$resolved['port']}:{$resolveIp}"];
            }

            if ($stripPrivacyHeaders) {
                $options[CURLOPT_USERAGENT] = 'Mozilla/5.0 (compatible; NexusImageProxy/1.0)';
                $options[CURLOPT_REFERER] = '';
                $options[CURLOPT_COOKIE] = '';
                $options[CURLOPT_HTTPHEADER] = [
                    'Accept: image/avif,image/webp,image/apng,image/png,image/jpeg,image/gif,*/*;q=0.5',
                    'Referer:',
                    'Cookie:',
                ];
            }

            curl_setopt_array($ch, $options);
            curl_exec($ch);
            $error = curl_error($ch);
            $errno = curl_errno($ch);
            $statusCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            if ($contentType === '') {
                $contentType = (string)curl_getinfo($ch, CURLINFO_CONTENT_TYPE);
            }
            unset($ch);

            if ($overflowed) {
                throw new RuntimeException("Remote payload exceeded maximum byte limit ({$maxBytes} bytes).");
            }
            if ($errno !== 0) {
                throw new RuntimeException("Binary fetch failed: [{$errno}] {$error}");
            }

            if (in_array($statusCode, [301, 302, 303, 307, 308], true) && $location !== '') {
                if ($hop >= $maxRedirects) {
                    throw new RuntimeException("Exceeded maximum redirect hops ({$maxRedirects}).");
                }
                $currentUrl = $this->resolveRedirectUrl($currentUrl, $location);
                continue;
            }

            return [
                'status' => $statusCode,
                'body' => $buffer,
                'content_type' => $contentType,
                'final_url' => $currentUrl,
            ];
        }

        throw new RuntimeException('Redirect resolution exhausted.');
    }

    private function resolveRedirectUrl(string $baseUrl, string $location): string
    {
        if (preg_match('/^https?:\/\//i', $location)) {
            return $location;
        }
        $parts = parse_url($baseUrl);
        if ($parts === false || empty($parts['scheme']) || empty($parts['host'])) {
            return $location;
        }
        $origin = $parts['scheme'] . '://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
        if (str_starts_with($location, '//')) {
            return $parts['scheme'] . ':' . $location;
        }
        if (str_starts_with($location, '/')) {
            return $origin . $location;
        }
        $basePath = (string)($parts['path'] ?? '/');
        $dirPath = rtrim(dirname($basePath), '/');
        return $origin . ($dirPath === '' ? '' : $dirPath) . '/' . ltrim($location, '/');
    }

    /**
     * Validate outbound URL against SSRF and return pinned DNS resolution info (or null when private IPs allowed).
     *
     * @return array{host: string, port: int, ip: string}|null
     */
    public function assertSsrfSafeUrl(string $url): ?array
    {
        $parsed = parse_url($url);
        if ($parsed === false || !isset($parsed['host']) || !isset($parsed['scheme'])) {
            throw new InvalidArgumentException("Malformed URL provided: '{$url}'");
        }

        $scheme = strtolower($parsed['scheme']);
        if (!in_array($scheme, ['http', 'https'], true)) {
            throw new InvalidArgumentException("Unsupported protocol scheme: '{$scheme}'. Only http and https are allowed.");
        }

        $rawHost = trim((string)$parsed['host']);
        $host = trim($rawHost, '[]');
        $port = isset($parsed['port']) ? (int)$parsed['port'] : ($scheme === 'https' ? 443 : 80);

        if ($this->allowPrivateIps) {
            return null;
        }

        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $ips = [$host];
        } else {
            $ips = [];
            $records = @dns_get_record($host, DNS_A | DNS_AAAA);
            if (is_array($records)) {
                foreach ($records as $rec) {
                    if (!empty($rec['ip'])) {
                        $ips[] = (string)$rec['ip'];
                    }
                    if (!empty($rec['ipv6'])) {
                        $ips[] = (string)$rec['ipv6'];
                    }
                }
            }
            if ($ips === []) {
                $ipv4s = @gethostbynamel($host);
                if (is_array($ipv4s)) {
                    $ips = $ipv4s;
                }
            }
            if ($ips === []) {
                throw new RuntimeException("Unable to resolve DNS for host: '{$host}'");
            }
        }

        foreach ($ips as $ip) {
            if ($this->isPrivateOrReservedIp($ip)) {
                throw new InvalidArgumentException("SSRF Protection Alert: Destination IP '{$ip}' resolves to a private or reserved network range.");
            }
        }

        return ['host' => $host, 'port' => $port, 'ip' => $ips[0]];
    }

    public function isPrivateOrReservedIp(string $ip): bool
    {
        $cleanIp = trim($ip, '[]');
        $packed = @inet_pton($cleanIp);
        if ($packed === false) {
            return true;
        }

        // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d) to verify underlying IPv4 ranges too
        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            $v4 = inet_ntop(substr($packed, 12, 4));
            if ($v4 !== false && $this->isPrivateOrReservedIp($v4)) {
                return true;
            }
        }

        if (!filter_var($cleanIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return true;
        }

        // Block additional special-use CIDR ranges not caught by PHP's flags
        $blockedCidrs = strlen($packed) === 4
            ? [
                ['100.64.0.0', 10],   // CGNAT (RFC 6598)
                ['192.0.0.0', 24],    // IETF Protocol Assignments
                ['198.18.0.0', 15],   // Benchmarking
                ['0.0.0.0', 8],       // "This" network
                ['127.0.0.0', 8],
                ['169.254.0.0', 16],
            ]
            : [
                ['::', 128],
                ['::1', 128],
                ['100::', 64],        // Discard-only
                ['2002::', 16],       // 6to4
                ['64:ff9b::', 96],    // NAT64
                ['fc00::', 7],        // Unique local
                ['fe80::', 10],       // Link-local
                ['fec0::', 10],       // Deprecated site-local
            ];

        foreach ($blockedCidrs as [$subnet, $bits]) {
            if ($this->ipMatchesCidr($packed, $subnet, $bits)) {
                return true;
            }
        }

        return false;
    }

    private function ipMatchesCidr(string $packedIp, string $subnet, int $bits): bool
    {
        $packedNet = @inet_pton($subnet);
        if ($packedNet === false || strlen($packedIp) !== strlen($packedNet)) {
            return false;
        }
        $fullBytes = intdiv($bits, 8);
        $remBits = $bits % 8;
        if ($fullBytes > 0 && substr($packedIp, 0, $fullBytes) !== substr($packedNet, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xff << (8 - $remBits)) & 0xff;
            if ((ord($packedIp[$fullBytes]) & $mask) !== (ord($packedNet[$fullBytes]) & $mask)) {
                return false;
            }
        }
        return true;
    }
}

