<?php
declare(strict_types=1);

namespace Nexus\Admin;

use Nexus\Core\Env;
use Nexus\Core\HttpClient;
use Throwable;

/**
 * SSRF-Safe Outbound Client for Remote second-brain-mcp Admin API.
 *
 * Uses Nexus\Core\HttpClient exclusively (TLS 1.2/1.3 + private-IP blocking).
 * Keeps the Bearer API key strictly server-side and never leaks it in errors.
 */
class SecondBrainClient
{
    private string $baseUrl;
    private string $apiKey;
    private HttpClient $http;

    public function __construct(?string $baseUrl = null, ?string $apiKey = null, ?HttpClient $http = null)
    {
        $rawBase = $baseUrl ?? (string)Env::get('SECOND_BRAIN_BASE_URL', '');
        $trimmedBase = rtrim(trim($rawBase), '/');
        if (str_ends_with($trimmedBase, '/mcp')) {
            $trimmedBase = substr($trimmedBase, 0, -4);
        }
        $this->baseUrl = $trimmedBase;
        $this->apiKey = trim($apiKey ?? (string)Env::get('SECOND_BRAIN_API_KEY', ''));
        $this->http = $http ?? new HttpClient(10, 4, false);
    }

    public function isConfigured(): bool
    {
        return $this->baseUrl !== '' && $this->apiKey !== '';
    }

    public function getBaseUrl(): string
    {
        if ($this->baseUrl === '') {
            return '';
        }
        $parts = parse_url($this->baseUrl);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            return '';
        }
        $port = isset($parts['port']) ? ':' . (int)$parts['port'] : '';
        return $parts['scheme'] . '://' . $parts['host'] . $port;
    }

    /**
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    public function health(): array
    {
        return $this->call('GET', '/healthz', null, false);
    }

    /**
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    public function stats(): array
    {
        return $this->call('GET', '/api/admin/stats');
    }

    /**
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    public function listDocs(int $limit = 100, int $offset = 0, string $q = '', string $tag = ''): array
    {
        $query = ['limit' => max(1, min($limit, 200)), 'offset' => max(0, $offset)];
        if (trim($q) !== '') {
            $query['q'] = trim($q);
        }
        if (trim($tag) !== '') {
            $query['tag'] = trim($tag);
        }
        return $this->call('GET', '/api/admin/docs?' . http_build_query($query));
    }

    /**
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    public function getDoc(int $id): array
    {
        return $this->call('GET', '/api/admin/docs/' . $id);
    }

    /**
     * @param list<string> $tags
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    public function saveDoc(string $title, string $body, array $tags = [], bool $overwrite = false): array
    {
        return $this->call('POST', '/api/admin/docs', [
            'title' => $title,
            'body' => $body,
            'tags' => array_values($tags),
            'overwrite' => $overwrite,
        ]);
    }

    /**
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    public function deleteDoc(int $id): array
    {
        return $this->call('DELETE', '/api/admin/docs/' . $id);
    }

    /**
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    public function listState(int $limit = 200, int $offset = 0, string $prefix = '', string $tag = ''): array
    {
        $query = ['limit' => max(1, min($limit, 500)), 'offset' => max(0, $offset)];
        if (trim($prefix) !== '') {
            $query['prefix'] = trim($prefix);
        }
        if (trim($tag) !== '') {
            $query['tag'] = trim($tag);
        }
        return $this->call('GET', '/api/admin/state?' . http_build_query($query));
    }

    /**
     * @param list<string> $tags
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    public function saveState(string $key, string $value, array $tags = []): array
    {
        return $this->call('PUT', '/api/admin/state', [
            'key' => $key,
            'value' => $value,
            'tags' => array_values($tags),
        ]);
    }

    /**
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    public function deleteState(string $key): array
    {
        return $this->call('DELETE', '/api/admin/state?' . http_build_query(['key' => $key]));
    }

    /**
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    public function search(string $query, int $limit = 8): array
    {
        return $this->call('POST', '/api/admin/search', [
            'query' => $query,
            'limit' => max(1, min($limit, 50)),
        ]);
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array{ok: bool, status: int, latency_ms: float, data: ?array, error: ?string}
     */
    private function call(string $method, string $path, ?array $body = null, bool $requireAuth = true): array
    {
        if ($this->baseUrl === '' || ($requireAuth && $this->apiKey === '')) {
            return [
                'ok' => false,
                'status' => 503,
                'latency_ms' => 0.0,
                'data' => null,
                'error' => 'Second Brain integration is not configured in environment.',
            ];
        }

        $url = $this->baseUrl . $path;
        $headers = ['Accept' => 'application/json'];
        if ($requireAuth) {
            $headers['Authorization'] = 'Bearer ' . $this->apiKey;
        }
        if ($body !== null) {
            $headers['Content-Type'] = 'application/json';
        }

        $start = microtime(true);
        try {
            $raw = $this->http->request(
                $method,
                $url,
                $headers,
                $body !== null ? json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) : ''
            );
            $latencyMs = round((microtime(true) - $start) * 1000.0, 2);
            $status = (int)($raw['status'] ?? 0);
            $decoded = json_decode((string)($raw['body'] ?? ''), true);
            $data = is_array($decoded) ? $decoded : null;

            if ($status >= 200 && $status < 300) {
                return [
                    'ok' => true,
                    'status' => $status,
                    'latency_ms' => $latencyMs,
                    'data' => $data,
                    'error' => null,
                ];
            }

            $errMsg = is_array($data) && isset($data['message']) && is_string($data['message'])
                ? $data['message']
                : (is_array($data) && isset($data['error']) && is_string($data['error'])
                    ? $data['error']
                    : 'Upstream Second Brain returned HTTP ' . $status . '.');

            return [
                'ok' => false,
                'status' => $status,
                'latency_ms' => $latencyMs,
                'data' => $data,
                'error' => $this->redactSecret($errMsg),
            ];
        } catch (Throwable $e) {
            $latencyMs = round((microtime(true) - $start) * 1000.0, 2);
            return [
                'ok' => false,
                'status' => 502,
                'latency_ms' => $latencyMs,
                'data' => null,
                'error' => 'Unable to reach Second Brain service: ' . $this->redactSecret($e->getMessage()),
            ];
        }
    }

    private function redactSecret(string $text): string
    {
        if ($this->apiKey !== '') {
            $text = str_replace($this->apiKey, '[REDACTED]', $text);
        }
        return $text;
    }
}
