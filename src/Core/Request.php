<?php
declare(strict_types=1);

namespace Nexus\Core;

/**
 * Immutable Sanitized HTTP Request Representation
 */
class Request
{
    private string $method;
    private string $uri;
    private string $path;
    private array $headers;
    private array $queryParams;
    private array $body;
    private string $rawBody;
    private string $clientIp;
    private string $traceId;

    public function __construct(
        string $method,
        string $uri,
        array $headers = [],
        array $queryParams = [],
        array $body = [],
        string $rawBody = '',
        ?string $clientIp = null,
        ?string $traceId = null,
        ?string $path = null
    ) {
        $this->method = strtoupper($method);
        $this->uri = $uri;
        $this->path = $path ?? self::normalizePath($uri);
        $this->headers = array_change_key_case($headers, CASE_LOWER);
        $this->queryParams = $queryParams;
        $this->body = $body;
        $this->rawBody = $rawBody;
        $this->clientIp = $clientIp ?? '127.0.0.1';
        $this->traceId = $traceId ?? self::generateUuidV4();
    }

    public static function normalizePath(string $uri, string $scriptName = ''): string
    {
        if (isset($_SERVER['NEXUS_INTERNAL_ROUTE']) && is_string($_SERVER['NEXUS_INTERNAL_ROUTE']) && $_SERVER['NEXUS_INTERNAL_ROUTE'] !== '') {
            $r = '/' . trim($_SERVER['NEXUS_INTERNAL_ROUTE'], '/');
            return $r === '' ? '/' : $r;
        }

        // Only accept explicit ?r= front-controller dispatch on root/index.php scripts, never on arbitrary bridges
        $cleanScriptName = str_replace('\\', '/', $scriptName);
        $isRootController = $cleanScriptName === ''
            || $cleanScriptName === '/index.php'
            || str_ends_with($cleanScriptName, '/public/index.php')
            || $cleanScriptName === rtrim(self::getAppBase(), '/') . '/index.php';

        $parsedQuery = [];
        $queryString = parse_url($uri, PHP_URL_QUERY);
        if ($queryString) {
            parse_str($queryString, $parsedQuery);
        }

        if (isset($_GET['r']) && is_string($_GET['r']) && $_GET['r'] !== '') {
            $fromQueryString = isset($parsedQuery['r']) && is_string($parsedQuery['r']) && $parsedQuery['r'] === $_GET['r'];
            if (!$fromQueryString || $isRootController) {
                $r = '/' . trim($_GET['r'], '/');
                return $r === '' ? '/' : $r;
            }
        }

        if ($isRootController && isset($parsedQuery['r']) && is_string($parsedQuery['r']) && $parsedQuery['r'] !== '') {
            $r = '/' . trim($parsedQuery['r'], '/');
            return $r === '' ? '/' : $r;
        }

        // 2. Decode raw path
        $rawPath = rawurldecode(parse_url($uri, PHP_URL_PATH) ?: '/');
        // 3. Strip SCRIPT_NAME if matching prefix
        if ($cleanScriptName !== '' && str_starts_with($rawPath, $cleanScriptName)) {
            $rawPath = substr($rawPath, strlen($cleanScriptName));
        } else {
            // 4. Strip script directory (or parent app base when Nginx try_files targets /public/index.php)
            $scriptDir = rtrim(str_replace('\\', '/', dirname($cleanScriptName)), '/');
            if ($scriptDir !== '' && $scriptDir !== '/' && $scriptDir !== '.' && ($rawPath === $scriptDir || str_starts_with($rawPath, $scriptDir . '/'))) {
                $rawPath = substr($rawPath, strlen($scriptDir));
            } elseif ($scriptDir !== '' && str_ends_with($scriptDir, '/public')) {
                $parentAppDir = rtrim(substr($scriptDir, 0, -strlen('/public')), '/');
                if ($parentAppDir !== '' && ($rawPath === $parentAppDir || str_starts_with($rawPath, $parentAppDir . '/'))) {
                    $rawPath = substr($rawPath, strlen($parentAppDir));
                }
            }
        }

        $trimmed = trim($rawPath, '/');
        $normalized = $trimmed === '' ? '/' : '/' . $trimmed;

        if ($normalized === '/index.php' || $normalized === '/index.html') {
            return '/';
        }

        return $normalized;
    }

    public static function getAppBase(): string
    {
        $baseDir = dirname(__DIR__, 2);
        $docRoot = $_SERVER['DOCUMENT_ROOT'] ?? '/var/www/html';
        $realDocRoot = realpath($docRoot) ?: $docRoot;
        $realBaseDir = realpath($baseDir) ?: $baseDir;

        if ($realBaseDir !== false && $realDocRoot !== false && str_starts_with($realBaseDir, $realDocRoot)) {
            $rel = substr($realBaseDir, strlen($realDocRoot));
            return rtrim(str_replace('\\', '/', $rel), '/');
        }

        return '';
    }

    public static function capture(?array $trustedProxies = null): static
    {
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        $uri = $_SERVER['REQUEST_URI'] ?? '/';
        $scriptName = $_SERVER['SCRIPT_NAME'] ?? '';
        $path = self::normalizePath($uri, $scriptName);
        $queryParams = $_GET;
        $rawBody = (string)file_get_contents('php://input');

        // Parse headers
        $headers = [];
        foreach ($_SERVER as $key => $value) {
            if (str_starts_with($key, 'HTTP_')) {
                $headerName = strtolower(str_replace('_', '-', substr($key, 5)));
                $headers[$headerName] = (string)$value;
            } elseif (in_array($key, ['CONTENT_TYPE', 'CONTENT_LENGTH', 'CONTENT_MD5'], true)) {
                $headerName = strtolower(str_replace('_', '-', $key));
                $headers[$headerName] = (string)$value;
            }
        }

        // Parse JSON body if application/json
        $contentType = $headers['content-type'] ?? '';
        $body = $_POST;
        if (str_contains(strtolower($contentType), 'application/json') && trim($rawBody) !== '') {
            try {
                $decoded = json_decode($rawBody, true, 512, JSON_THROW_ON_ERROR);
                if (is_array($decoded)) {
                    $body = $decoded;
                }
            } catch (\JsonException) {
                $body = [];
            }
        }

        // Secure Client IP Resolution via Trusted Proxies (right-to-left hop traversal with CIDR support)
        $remoteAddr = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
        $trustedList = array_values(array_filter(
            array_map('trim', $trustedProxies ?? ['127.0.0.1', '::1']),
            static fn(string $v): bool => $v !== ''
        ));
        $clientIp = $remoteAddr;

        if (self::ipMatchesTrustedProxy($remoteAddr, $trustedList)) {
            $resolvedFromForwarded = null;
            if (!empty($headers['x-forwarded-for'])) {
                $ips = array_values(array_filter(
                    array_map('trim', explode(',', $headers['x-forwarded-for'])),
                    static fn(string $v): bool => $v !== ''
                ));
                for ($i = count($ips) - 1; $i >= 0; $i--) {
                    $hop = $ips[$i];
                    if (!filter_var($hop, FILTER_VALIDATE_IP)) {
                        continue;
                    }
                    if (!self::ipMatchesTrustedProxy($hop, $trustedList)) {
                        $resolvedFromForwarded = $hop;
                        break;
                    }
                    $resolvedFromForwarded = $hop;
                }
            }
            if ($resolvedFromForwarded !== null) {
                $clientIp = $resolvedFromForwarded;
            } elseif (!empty($headers['x-real-ip']) && filter_var($headers['x-real-ip'], FILTER_VALIDATE_IP)) {
                $clientIp = $headers['x-real-ip'];
            }
        }

        // Trace ID header pass-through (validated) or generation
        $rawTrace = $headers['x-request-id'] ?? $headers['x-trace-id'] ?? null;
        $traceId = ($rawTrace !== null && preg_match('/^[a-zA-Z0-9\-_]{1,64}$/', (string)$rawTrace) === 1)
            ? (string)$rawTrace
            : self::generateUuidV4();

        return new static($method, $uri, $headers, $queryParams, $body, $rawBody, $clientIp, $traceId, $path);
    }

    /**
     * Check whether an IP address matches any exact IP or IPv4/IPv6 CIDR entry in a trusted proxy list.
     *
     * @param array<int, string> $trustedList
     */
    public static function ipMatchesTrustedProxy(string $ip, array $trustedList): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        foreach ($trustedList as $entry) {
            $entry = trim($entry);
            if ($entry === '') {
                continue;
            }
            if (!str_contains($entry, '/')) {
                if ($ip === $entry) {
                    return true;
                }
                continue;
            }
            if (self::ipInCidr($ip, $entry)) {
                return true;
            }
        }

        return false;
    }

    private static function ipInCidr(string $ip, string $cidr): bool
    {
        [$subnet, $prefixStr] = explode('/', $cidr, 2);
        if (!ctype_digit($prefixStr)) {
            return false;
        }

        $ipBin = @inet_pton($ip);
        $subnetBin = @inet_pton($subnet);
        if ($ipBin === false || $subnetBin === false || strlen($ipBin) !== strlen($subnetBin)) {
            return false;
        }

        $maxBits = strlen($ipBin) * 8;
        $prefix = (int)$prefixStr;
        if ($prefix < 0 || $prefix > $maxBits) {
            return false;
        }

        $fullBytes = intdiv($prefix, 8);
        $remBits = $prefix % 8;

        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subnetBin, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xff << (8 - $remBits)) & 0xff;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($subnetBin[$fullBytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }

    public static function generateUuidV4(): string
    {
        $data = random_bytes(16);
        $data[6] = chr((ord($data[6]) & 0x0f) | 0x40); // set version to 0100
        $data[8] = chr((ord($data[8]) & 0x3f) | 0x80); // set bits 6-7 to 10
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
    }

    public function getMethod(): string
    {
        return $this->method;
    }

    public function getUri(): string
    {
        return $this->uri;
    }

    public function getPath(): string
    {
        return $this->path;
    }

    public function getHeaders(): array
    {
        return $this->headers;
    }

    public function getHeader(string $name, ?string $default = null): ?string
    {
        $name = strtolower($name);
        return $this->headers[$name] ?? $default;
    }

    public function getQueryParams(): array
    {
        return $this->queryParams;
    }

    public function getBody(): array
    {
        return $this->body;
    }

    public function getRawBody(): string
    {
        return $this->rawBody;
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return $this->body[$key] ?? $this->queryParams[$key] ?? $default;
    }

    public function getInt(string $key, int $default = 0): int
    {
        $val = $this->get($key);
        return is_numeric($val) ? (int)$val : $default;
    }

    public function getString(string $key, string $default = ''): string
    {
        $val = $this->get($key);
        return is_string($val) ? trim($val) : (is_scalar($val) ? (string)$val : $default);
    }

    public function getArray(string $key, array $default = []): array
    {
        $val = $this->get($key);
        return is_array($val) ? $val : $default;
    }

    public function getBearerToken(): ?string
    {
        $auth = $this->getHeader('authorization');
        if ($auth !== null && str_starts_with($auth, 'Bearer ')) {
            return trim(substr($auth, 7));
        }
        return null;
    }

    public function getClientIp(): string
    {
        return $this->clientIp;
    }

    public function getTraceId(): string
    {
        return $this->traceId;
    }

    public function wantsJson(): bool
    {
        $accept = (string)$this->getHeader('accept', '');
        return str_contains($accept, '/json') || str_contains($accept, '+json') || $this->getString('format') === 'json';
    }

    public function getUserAgent(): string
    {
        return (string)$this->getHeader('user-agent', 'Unknown');
    }

    public function has(string $key): bool
    {
        return array_key_exists($key, $this->queryParams) || array_key_exists($key, $this->body);
    }
}

