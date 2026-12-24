<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

use InvalidArgumentException;

/**
 * Native PHP cURL Cloudflare v4 REST API Client (Zero Dependencies)
 *
 * Enforces:
 *  - Scoped Bearer API tokens ONLY (rejects X-Auth-Key / X-Auth-Email / Global API Keys)
 *  - Strict HTTPS + TLS >= 1.2 certificate & hostname verification
 *  - Configurable timeouts and exponential / Retry-After backoff for 429 & 5xx
 *  - Complete token scrubbing from __debugInfo(), error messages, and exceptions
 */
class CloudflareClient
{
    public const DEFAULT_BASE_URL = 'https://api.cloudflare.com/client/v4';
    /** @var list<string> */
    public const ALLOWED_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
    /** @var list<string> */
    public const FORBIDDEN_HEADERS = ['x-auth-key', 'x-auth-email', 'x-auth-user-service-key'];

    private string $token;
    private string $baseUrl;
    private int $timeoutSeconds;
    private int $connectTimeoutSeconds;
    private int $maxRetries;
    private int $baseBackoffMs;
    /** @var callable|null */
    private $httpTransport;
    /** @var callable */
    private $sleepFn;

    public function __construct(
        string $bearerToken,
        int $timeoutSeconds = 15,
        int $connectTimeoutSeconds = 5,
        int $maxRetries = 3,
        int $baseBackoffMs = 250,
        ?callable $httpTransport = null,
        ?callable $sleepFn = null,
        string $baseUrl = self::DEFAULT_BASE_URL
    ) {
        $token = trim($bearerToken);
        if ($token === '') {
            throw new InvalidArgumentException('Cloudflare scoped Bearer token cannot be empty.');
        }
        if (preg_match('/[\r\n\0]/', $token) === 1) {
            throw new InvalidArgumentException('Cloudflare Bearer token contains forbidden control characters.');
        }
        if (stripos($token, 'x-auth-key') !== false || stripos($token, 'global_api_key') !== false) {
            throw new InvalidArgumentException('Global API Keys are strictly prohibited; provide a scoped Bearer token.');
        }

        $baseUrl = rtrim(trim($baseUrl), '/');
        if (!str_starts_with($baseUrl, 'https://')) {
            throw new InvalidArgumentException('Cloudflare API base URL must strictly use HTTPS.');
        }

        $this->token = $token;
        $this->baseUrl = $baseUrl;
        $this->timeoutSeconds = max(1, min(120, $timeoutSeconds));
        $this->connectTimeoutSeconds = max(1, min(30, $connectTimeoutSeconds));
        $this->maxRetries = max(0, min(6, $maxRetries));
        $this->baseBackoffMs = max(10, min(5000, $baseBackoffMs));
        $this->httpTransport = $httpTransport;
        $this->sleepFn = $sleepFn ?? static function (int $ms): void {
            usleep($ms * 1000);
        };
    }

    /**
     * Prevent accidental raw token exposure in var_dump(), print_r(), or crash logs.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'token' => '[REDACTED]',
            'baseUrl' => $this->baseUrl,
            'timeoutSeconds' => $this->timeoutSeconds,
            'maxRetries' => $this->maxRetries,
        ];
    }

    /**
     * Execute an authenticated HTTPS request against Cloudflare v4 API.
     *
     * @param array<string, scalar> $query
     * @param array<string, mixed>|null $jsonBody
     * @param array<string, string> $extraHeaders
     * @return array{result: mixed, result_info: ?array<string, mixed>, messages: list<mixed>, ray_id: ?string, http_status: int}
     */
    public function request(
        string $method,
        string $path,
        array $query = [],
        ?array $jsonBody = null,
        array $extraHeaders = []
    ): array {
        $method = strtoupper(trim($method));
        if (!in_array($method, self::ALLOWED_METHODS, true)) {
            throw new InvalidArgumentException("Unsupported HTTP method '{$method}'.");
        }

        // Unconditionally reject Global API Key headers or Authorization overrides
        foreach ($extraHeaders as $hName => $hVal) {
            $lower = strtolower(trim((string)$hName));
            if (in_array($lower, self::FORBIDDEN_HEADERS, true)) {
                throw new InvalidArgumentException("Header '{$hName}' is strictly forbidden; Global API Keys are not permitted.");
            }
            if ($lower === 'authorization') {
                throw new InvalidArgumentException('Overriding the Authorization header is not permitted.');
            }
        }

        $cleanPath = '/' . ltrim(trim($path), '/');
        $url = $this->baseUrl . $cleanPath;
        if ($query !== []) {
            $url .= '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        }

        $headers = [
            'Authorization: Bearer ' . $this->token,
            'Accept: application/json',
            'Content-Type: application/json',
            'User-Agent: Dreambox-Nexus-DBPanel/0.3',
        ];
        foreach ($extraHeaders as $hName => $hVal) {
            $cleanVal = preg_replace('/[\r\n\0]/', '', (string)$hVal) ?? '';
            $headers[] = trim((string)$hName) . ': ' . $cleanVal;
        }

        $bodyStr = null;
        if ($jsonBody !== null) {
            $encoded = json_encode($jsonBody, JSON_UNESCAPED_SLASHES);
            if ($encoded === false) {
                throw new InvalidArgumentException('Failed to encode JSON request payload.');
            }
            $bodyStr = $encoded;
        }

        $lastException = null;
        for ($attempt = 0; $attempt <= $this->maxRetries; $attempt++) {
            $resp = $this->httpTransport !== null
                ? ($this->httpTransport)($method, $url, $headers, $bodyStr, $this->timeoutSeconds)
                : $this->sendCurl($method, $url, $headers, $bodyStr);

            $status = (int)($resp['status'] ?? 0);
            $rawBody = (string)($resp['body'] ?? '');
            $respHeaders = $this->normalizeHeaders((array)($resp['headers'] ?? []));
            $rayId = $respHeaders['cf-ray'] ?? null;
            $transportErr = trim((string)($resp['error'] ?? ''));

            // Transport / timeout error
            if ($status === 0 || $transportErr !== '') {
                $safeErr = $this->scrubSecrets($transportErr !== '' ? $transportErr : 'Network transport error');
                $lastException = new CloudflareApiException(
                    "Cloudflare API transport failure: {$safeErr}",
                    0,
                    [],
                    $rayId,
                    true
                );
                if ($attempt < $this->maxRetries) {
                    ($this->sleepFn)($this->computeBackoffMs($attempt, $respHeaders));
                    continue;
                }
                throw $lastException;
            }

            // Retryable HTTP status (429 rate limit, 502/503/504 transient upstream)
            if (in_array($status, [429, 502, 503, 504], true)) {
                $decoded = json_decode($rawBody, true);
                $cfErrors = is_array($decoded['errors'] ?? null) ? array_values($decoded['errors']) : [];
                $errMsg = $this->formatErrorMessage($status, $cfErrors, $rawBody);
                $lastException = new CloudflareApiException($errMsg, $status, $this->scrubErrors($cfErrors), $rayId, true);
                if ($attempt < $this->maxRetries) {
                    ($this->sleepFn)($this->computeBackoffMs($attempt, $respHeaders));
                    continue;
                }
                throw $lastException;
            }

            $decoded = json_decode($rawBody, true);
            if (!is_array($decoded)) {
                throw new CloudflareApiException(
                    "Cloudflare API returned non-JSON response (HTTP {$status}).",
                    $status,
                    [],
                    $rayId,
                    false
                );
            }

            $cfErrors = is_array($decoded['errors'] ?? null) ? array_values($decoded['errors']) : [];
            $success = (bool)($decoded['success'] ?? ($status >= 200 && $status < 300));
            if ($status >= 400 || !$success) {
                $errMsg = $this->formatErrorMessage($status, $cfErrors, $rawBody);
                throw new CloudflareApiException($errMsg, $status, $this->scrubErrors($cfErrors), $rayId, false);
            }

            return [
                'result' => $decoded['result'] ?? null,
                'result_info' => is_array($decoded['result_info'] ?? null) ? $decoded['result_info'] : null,
                'messages' => is_array($decoded['messages'] ?? null) ? array_values($decoded['messages']) : [],
                'ray_id' => $rayId,
                'http_status' => $status,
            ];
        }

        throw $lastException ?? new CloudflareApiException('Cloudflare API request failed unexpectedly.', 0, [], null, false);
    }

    // ── Typed Cloudflare v4 REST Convenience Methods ─────────────────────────

    /** @return array<string, mixed> */
    public function verifyToken(?string $accountId = null): array
    {
        $path = ($accountId !== null && trim($accountId) !== '')
            ? '/accounts/' . rawurlencode(trim($accountId)) . '/tokens/verify'
            : '/user/tokens/verify';
        return $this->request('GET', $path);
    }

    /** @return array<string, mixed> */
    public function listZones(?string $accountId = null, ?string $name = null): array
    {
        $query = [];
        if ($accountId !== null && trim($accountId) !== '') {
            $query['account.id'] = trim($accountId);
        }
        if ($name !== null && trim($name) !== '') {
            $query['name'] = strtolower(trim($name));
        }
        return $this->request('GET', '/zones', $query);
    }

    /**
     * @param array<string, scalar> $query
     * @return array<string, mixed>
     */
    public function listDnsRecords(string $zoneId, array $query = []): array
    {
        return $this->request('GET', '/zones/' . rawurlencode($zoneId) . '/dns_records', $query);
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public function createDnsRecord(string $zoneId, array $record): array
    {
        return $this->request('POST', '/zones/' . rawurlencode($zoneId) . '/dns_records', [], $record);
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public function updateDnsRecord(string $zoneId, string $recordId, array $record): array
    {
        return $this->request(
            'PUT',
            '/zones/' . rawurlencode($zoneId) . '/dns_records/' . rawurlencode($recordId),
            [],
            $record
        );
    }

    /** @return array<string, mixed> */
    public function deleteDnsRecord(string $zoneId, string $recordId): array
    {
        return $this->request(
            'DELETE',
            '/zones/' . rawurlencode($zoneId) . '/dns_records/' . rawurlencode($recordId)
        );
    }

    /** @return array<string, mixed> */
    public function listTunnels(string $accountId): array
    {
        return $this->request('GET', '/accounts/' . rawurlencode($accountId) . '/cfd_tunnel', ['is_deleted' => 'false']);
    }

    /** @return array<string, mixed> */
    public function createTunnel(string $accountId, string $name, string $configSrc = 'cloudflare'): array
    {
        return $this->request(
            'POST',
            '/accounts/' . rawurlencode($accountId) . '/cfd_tunnel',
            [],
            ['name' => $name, 'config_src' => $configSrc]
        );
    }

    /** @return array<string, mixed> */
    public function getTunnelToken(string $accountId, string $tunnelId): array
    {
        return $this->request(
            'GET',
            '/accounts/' . rawurlencode($accountId) . '/cfd_tunnel/' . rawurlencode($tunnelId) . '/token'
        );
    }

    /**
     * @param array<string, mixed> $config
     * @return array<string, mixed>
     */
    public function putTunnelConfiguration(string $accountId, string $tunnelId, array $config): array
    {
        return $this->request(
            'PUT',
            '/accounts/' . rawurlencode($accountId) . '/cfd_tunnel/' . rawurlencode($tunnelId) . '/configurations',
            [],
            ['config' => $config]
        );
    }

    /** @return array<string, mixed> */
    public function getTunnel(string $accountId, string $tunnelId): array
    {
        return $this->request(
            'GET',
            '/accounts/' . rawurlencode($accountId) . '/cfd_tunnel/' . rawurlencode($tunnelId)
        );
    }

    /** @return array<string, mixed> */
    public function getTunnelConnections(string $accountId, string $tunnelId): array
    {
        return $this->request(
            'GET',
            '/accounts/' . rawurlencode($accountId) . '/cfd_tunnel/' . rawurlencode($tunnelId) . '/connections'
        );
    }

    /** @return array<string, mixed> */
    public function deleteTunnel(string $accountId, string $tunnelId): array
    {
        return $this->request(
            'DELETE',
            '/accounts/' . rawurlencode($accountId) . '/cfd_tunnel/' . rawurlencode($tunnelId)
        );
    }

    /** @return array<string, mixed> */
    public function listLoadBalancerPools(string $accountId): array
    {
        return $this->request('GET', '/accounts/' . rawurlencode($accountId) . '/load_balancers/pools');
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function patchLoadBalancerPool(string $accountId, string $poolId, array $payload): array
    {
        return $this->request(
            'PATCH',
            '/accounts/' . rawurlencode($accountId) . '/load_balancers/pools/' . rawurlencode($poolId),
            [],
            $payload
        );
    }

    /** @return array<string, mixed> */
    public function getLoadBalancerPool(string $accountId, string $poolId): array
    {
        return $this->request(
            'GET',
            '/accounts/' . rawurlencode($accountId) . '/load_balancers/pools/' . rawurlencode($poolId)
        );
    }

    /** @return array<string, mixed> */
    public function getLoadBalancerPoolHealth(string $accountId, string $poolId): array
    {
        return $this->request(
            'GET',
            '/accounts/' . rawurlencode($accountId) . '/load_balancers/pools/' . rawurlencode($poolId) . '/health'
        );
    }

    // ── Internals ────────────────────────────────────────────────────────────

    /**
     * @param list<string> $headers
     * @return array{status: int, headers: array<string, string>, body: string, error: string}
     */
    private function sendCurl(string $method, string $url, array $headers, ?string $bodyStr): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'Failed to initialize cURL handle.'];
        }

        $respHeaders = [];
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => $this->connectTimeoutSeconds,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$respHeaders): int {
                $len = strlen($headerLine);
                $parts = explode(':', $headerLine, 2);
                if (count($parts) === 2) {
                    $respHeaders[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
                return $len;
            },
        ]);

        if ($bodyStr !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $bodyStr);
        }

        $body = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);
        curl_close($ch);

        return [
            'status' => $status,
            'headers' => $respHeaders,
            'body' => is_string($body) ? $body : '',
            'error' => $error,
        ];
    }

    /**
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    private function normalizeHeaders(array $headers): array
    {
        $out = [];
        foreach ($headers as $k => $v) {
            $out[strtolower(trim((string)$k))] = trim((string)$v);
        }
        return $out;
    }

    /**
     * @param array<string, string> $respHeaders
     */
    private function computeBackoffMs(int $attempt, array $respHeaders): int
    {
        if (isset($respHeaders['retry-after']) && is_numeric($respHeaders['retry-after'])) {
            $sec = max(1, min(10, (int)ceil((float)$respHeaders['retry-after'])));
            return $sec * 1000;
        }
        return min(10000, $this->baseBackoffMs * (2 ** $attempt));
    }

    /**
     * @param list<mixed> $cfErrors
     */
    private function formatErrorMessage(int $status, array $cfErrors, string $rawBody): string
    {
        $parts = [];
        foreach ($cfErrors as $err) {
            if (is_array($err)) {
                $code = isset($err['code']) ? "[{$err['code']}] " : '';
                $msg = trim((string)($err['message'] ?? 'Unknown Cloudflare error'));
                $parts[] = $code . $msg;
            }
        }
        $detail = $parts !== []
            ? implode('; ', $parts)
            : (trim($rawBody) !== '' ? substr(trim($rawBody), 0, 200) : "HTTP {$status}");
        return $this->scrubSecrets("Cloudflare API error (HTTP {$status}): {$detail}");
    }

    /**
     * @param list<mixed> $errors
     * @return list<array<string, mixed>>
     */
    private function scrubErrors(array $errors): array
    {
        $out = [];
        foreach ($errors as $err) {
            if (!is_array($err)) {
                continue;
            }
            $entry = [];
            if (isset($err['code'])) {
                $entry['code'] = $err['code'];
            }
            $entry['message'] = $this->scrubSecrets((string)($err['message'] ?? ''));
            $out[] = $entry;
        }
        return $out;
    }

    private function scrubSecrets(string $text): string
    {
        if ($this->token !== '') {
            $text = str_replace($this->token, '[REDACTED]', $text);
        }
        return (string)preg_replace('/Bearer\s+\S+/i', 'Bearer [REDACTED]', $text);
    }
}
