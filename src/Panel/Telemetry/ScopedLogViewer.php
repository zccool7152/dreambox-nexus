<?php
declare(strict_types=1);

namespace Nexus\Panel\Telemetry;

use InvalidArgumentException;
use Nexus\Panel\Broker\TenantActionHandler;
use RuntimeException;

/**
 * DBPanel Tier 0 Scoped Read-Only Log Viewer
 *
 * Strictly allowlisted log tailing & search for Nginx access/error logs, tenant app
 * logs, and rootless container logs. Blocks traversal, arbitrary paths, escaping
 * symlinks, and cross-tenant reads. Redacts sensitive headers & tokens BEFORE search.
 */
class ScopedLogViewer
{
    /** @var list<string> */
    public const VALID_SOURCES = ['nginx_access', 'nginx_error', 'app', 'container'];
    public const LOG_FILENAME_PATTERN = '/^[a-zA-Z0-9._-]{1,64}\.log$/';
    public const TENANT_SLUG_PATTERN = '/^[a-z][a-z0-9_-]{2,31}$/';
    public const MAX_LINES = 500;
    public const MAX_TAIL_BYTES = 262144;

    private string $nginxLogDir;
    private string $tenantsBaseDir;

    public function __construct(
        string $nginxLogDir = '/var/log/nginx',
        string $tenantsBaseDir = TenantActionHandler::TENANTS_BASE_DIR
    ) {
        $this->nginxLogDir = rtrim($nginxLogDir, '/\\');
        $this->tenantsBaseDir = rtrim($tenantsBaseDir, '/\\');
    }

    /**
     * Strictly resolve an allowlisted log path for the active RBAC context.
     *
     * @param array<string, mixed> $activeContext
     * @return array{path: string, base_dir: string, log_name: string, tenant_slug: ?string}
     */
    public function resolveLogPath(
        array $activeContext,
        string $source,
        ?string $tenantSlug = null,
        ?string $filename = null
    ): array {
        $source = strtolower(trim($source));
        if (!in_array($source, self::VALID_SOURCES, true)) {
            throw new InvalidArgumentException("Invalid log source '{$source}'. Allowed: " . implode(', ', self::VALID_SOURCES) . '.');
        }

        // Pre-reject traversal/injection chars in caller-supplied parameters
        foreach ([$tenantSlug ?? '', $filename ?? ''] as $val) {
            $decoded = rawurldecode(rawurldecode($val));
            if (
                str_contains($val, "\0")
                || str_contains($val, '\\')
                || str_contains($decoded, '..')
                || str_starts_with($val, '/')
                || str_starts_with($decoded, '/')
            ) {
                throw new RuntimeException('Log path blocked by strict allowlist.', 403);
            }
        }

        $role = (string)($activeContext['context_role'] ?? 'user');
        $ctxTenant = strtolower(trim((string)($activeContext['tenant_id'] ?? '')));
        $reqTenant = strtolower(trim((string)($tenantSlug ?? '')));

        if ($role === 'user') {
            if ($reqTenant !== '' && $reqTenant !== $ctxTenant) {
                throw new RuntimeException('Cross-tenant log access forbidden.', 403);
            }
            $effectiveTenant = $ctxTenant;
        } else {
            $effectiveTenant = $reqTenant;
        }

        if ($effectiveTenant !== '' && preg_match(self::TENANT_SLUG_PATTERN, $effectiveTenant) !== 1) {
            throw new RuntimeException('Invalid tenant_slug for log access.', 403);
        }

        if ($source === 'nginx_access' || $source === 'nginx_error') {
            $suffix = $source === 'nginx_access' ? 'access.log' : 'error.log';
            if ($effectiveTenant !== '') {
                $logName = "{$effectiveTenant}.{$suffix}";
            } elseif ($role === 'user') {
                throw new RuntimeException('Tenant context required for Nginx log access.', 403);
            } else {
                $logName = $suffix;
            }
            $baseDir = $this->nginxLogDir;
            $fullPath = $baseDir . DIRECTORY_SEPARATOR . $logName;
            $this->assertSafePath($fullPath, $baseDir);
            return [
                'path' => $fullPath,
                'base_dir' => $baseDir,
                'log_name' => $logName,
                'tenant_slug' => $effectiveTenant !== '' ? $effectiveTenant : null,
            ];
        }

        // app or container logs strictly require tenant_slug + allowlisted *.log filename
        if ($effectiveTenant === '') {
            throw new InvalidArgumentException("tenant_slug is required for '{$source}' logs.");
        }
        $fname = trim((string)($filename ?? ''));
        if ($fname === '' || preg_match(self::LOG_FILENAME_PATTERN, $fname) !== 1) {
            throw new RuntimeException('Log filename blocked by strict allowlist (must match *.log).', 403);
        }

        $sub = $source === 'container' ? ('logs' . DIRECTORY_SEPARATOR . 'containers') : 'logs';
        $baseDir = $this->tenantsBaseDir . DIRECTORY_SEPARATOR . $effectiveTenant . DIRECTORY_SEPARATOR . $sub;
        $fullPath = $baseDir . DIRECTORY_SEPARATOR . $fname;
        $this->assertSafePath($fullPath, $baseDir);

        return [
            'path' => $fullPath,
            'base_dir' => $baseDir,
            'log_name' => $fname,
            'tenant_slug' => $effectiveTenant,
        ];
    }

    /**
     * Automatically redact sensitive headers, query secrets, JWTs & private key blocks.
     *
     * @return array{line: string, redacted: bool}
     */
    public static function redactLogLine(string $line): array
    {
        $orig = $line;

        $patterns = [
            // Authorization header (Bearer, Basic, Token, etc.)
            '/\b(Authorization)\s*:\s*[^\r\n"\']+/i' => '$1: [REDACTED]',
            // Cookie / Set-Cookie headers
            '/\b(Set-Cookie|Cookie)\s*:\s*[^\r\n"\']+/i' => '$1: [REDACTED]',
            // API/Auth/CSRF headers
            '/\b(X-API-Key|X-Auth-Key|X-Auth-Token|X-CSRF-Token)\s*:\s*[^\r\n"\']+/i' => '$1: [REDACTED]',
            // Query/body secrets
            '/\b(token|access_token|api_key|password|secret|jwt)=([^&\s"\']+)/i' => '$1=[REDACTED]',
            // Raw JWTs
            '/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/' => '[REDACTED_JWT]',
            // PEM private key markers
            '/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/' => '[REDACTED_PRIVATE_KEY]',
        ];

        foreach ($patterns as $regex => $replacement) {
            $res = preg_replace($regex, $replacement, $line);
            if (is_string($res)) {
                $line = $res;
            }
        }

        return [
            'line' => $line,
            'redacted' => ($line !== $orig),
        ];
    }

    /**
     * Tail an allowlisted log file with redaction applied BEFORE substring search.
     *
     * @param array<string, mixed> $activeContext
     * @return array<string, mixed>
     */
    public function tailLog(
        array $activeContext,
        string $source,
        ?string $tenantSlug = null,
        ?string $filename = null,
        int $lines = 100,
        string $search = ''
    ): array {
        $lines = max(1, min(self::MAX_LINES, $lines));
        $resolved = $this->resolveLogPath($activeContext, $source, $tenantSlug, $filename);
        $path = $resolved['path'];

        if (!is_file($path)) {
            return [
                'source' => $source,
                'log_name' => $resolved['log_name'],
                'tenant_slug' => $resolved['tenant_slug'],
                'exists' => false,
                'total_returned' => 0,
                'redacted_count' => 0,
                'lines' => [],
            ];
        }

        $fp = @fopen($path, 'rb');
        if ($fp === false) {
            throw new RuntimeException('Unable to open allowlisted log file.', 403);
        }
        $size = (int)(@filesize($path) ?: 0);
        if ($size > self::MAX_TAIL_BYTES) {
            fseek($fp, $size - self::MAX_TAIL_BYTES, SEEK_SET);
        }
        $chunk = (string)stream_get_contents($fp);
        fclose($fp);

        $rawLines = preg_split('/\r?\n/', $chunk) ?: [];
        if ($rawLines !== [] && end($rawLines) === '') {
            array_pop($rawLines);
        }

        $needle = trim($search);
        $redactedCount = 0;
        $filtered = [];
        foreach ($rawLines as $raw) {
            // Redact FIRST to prevent oracle searches against secret tokens.
            $red = self::redactLogLine($raw);
            if ($red['redacted']) {
                $redactedCount++;
            }
            if ($needle !== '' && stripos($red['line'], $needle) === false) {
                continue;
            }
            $filtered[] = $red['line'];
        }

        if (count($filtered) > $lines) {
            $filtered = array_slice($filtered, -$lines);
        }

        return [
            'source' => $source,
            'log_name' => $resolved['log_name'],
            'tenant_slug' => $resolved['tenant_slug'],
            'exists' => true,
            'total_returned' => count($filtered),
            'redacted_count' => $redactedCount,
            'lines' => array_values($filtered),
        ];
    }

    /**
     * List available allowlisted log files visible to the active context.
     *
     * @param array<string, mixed> $activeContext
     * @return list<array{source: string, tenant_slug: ?string, file: string}>
     */
    public function listAllowedSources(array $activeContext, ?string $tenantSlug = null): array
    {
        $role = (string)($activeContext['context_role'] ?? 'user');
        $ctxTenant = strtolower(trim((string)($activeContext['tenant_id'] ?? '')));
        $effectiveTenant = $role === 'user' ? $ctxTenant : strtolower(trim((string)($tenantSlug ?? '')));
        $out = [];

        if ($role !== 'user' && $effectiveTenant === '') {
            foreach (['access.log' => 'nginx_access', 'error.log' => 'nginx_error'] as $fn => $src) {
                if (is_file($this->nginxLogDir . DIRECTORY_SEPARATOR . $fn)) {
                    $out[] = ['source' => $src, 'tenant_slug' => null, 'file' => $fn];
                }
            }
            return $out;
        }

        if ($effectiveTenant !== '' && preg_match(self::TENANT_SLUG_PATTERN, $effectiveTenant) === 1) {
            foreach (["{$effectiveTenant}.access.log" => 'nginx_access', "{$effectiveTenant}.error.log" => 'nginx_error'] as $fn => $src) {
                if (is_file($this->nginxLogDir . DIRECTORY_SEPARATOR . $fn)) {
                    $out[] = ['source' => $src, 'tenant_slug' => $effectiveTenant, 'file' => $fn];
                }
            }
            foreach (['app' => 'logs', 'container' => 'logs/containers'] as $src => $sub) {
                $dir = $this->tenantsBaseDir . DIRECTORY_SEPARATOR . $effectiveTenant . DIRECTORY_SEPARATOR . $sub;
                if (!is_dir($dir) || is_link($dir)) {
                    continue;
                }
                foreach ((array)@scandir($dir) as $fn) {
                    if (preg_match(self::LOG_FILENAME_PATTERN, $fn) === 1 && !is_link($dir . DIRECTORY_SEPARATOR . $fn)) {
                        $out[] = ['source' => $src, 'tenant_slug' => $effectiveTenant, 'file' => $fn];
                    }
                }
            }
        }

        return $out;
    }

    private function assertSafePath(string $fullPath, string $baseDir): void
    {
        $baseReal = realpath($baseDir);
        if (is_link($fullPath)) {
            $linkReal = realpath($fullPath);
            if ($baseReal === false || $linkReal === false || !str_starts_with($linkReal, $baseReal . DIRECTORY_SEPARATOR)) {
                throw new RuntimeException('Escaping symlink in log path blocked.', 403);
            }
        } elseif (file_exists($fullPath)) {
            $real = realpath($fullPath);
            if ($baseReal === false || $real === false || !str_starts_with($real, $baseReal . DIRECTORY_SEPARATOR)) {
                throw new RuntimeException('Resolved log path escapes allowlisted directory.', 403);
            }
        }
    }
}
