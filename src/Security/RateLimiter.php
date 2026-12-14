<?php
declare(strict_types=1);

namespace Nexus\Security;

use Nexus\Core\MiddlewareInterface;
use Nexus\Core\Request;
use Nexus\Core\Response;
use Nexus\Database\Database;

/**
 * Concurrency-Safe Sliding Window Rate Limiter
 */
class RateLimiter implements MiddlewareInterface
{
    private ?Database $db;
    private int $maxAttempts;
    private int $decaySeconds;
    private string $storagePath;

    public function __construct(
        ?Database $db = null,
        int $maxAttempts = 60,
        int $decaySeconds = 60,
        ?string $storagePath = null
    ) {
        $this->db = $db;
        $this->maxAttempts = $maxAttempts;
        $this->decaySeconds = $decaySeconds;
        $this->storagePath = $storagePath ?? dirname(__DIR__, 2) . '/storage/cache';
    }

    public function resolveBucketScope(string $path): string
    {
        $normalized = '/' . ltrim(strtolower($path), '/');
        if (str_starts_with($normalized, '/api/v1/auth/') || $normalized === '/api/v1/auth') {
            return 'auth';
        }
        if (str_starts_with($normalized, '/api/') || $normalized === '/api') {
            return 'api';
        }
        if (
            str_starts_with($normalized, '/auth/')
            || $normalized === '/auth'
            || str_starts_with($normalized, '/login')
            || str_starts_with($normalized, '/logout')
        ) {
            return 'auth';
        }
        if (str_starts_with($normalized, '/admin/') || $normalized === '/admin') {
            return 'admin';
        }
        if (str_starts_with($normalized, '/nexus/') || $normalized === '/nexus') {
            return 'monitor';
        }
        return 'web';
    }

    public function handle(Request $request, callable $next): Response
    {
        $scope = $this->resolveBucketScope($request->getPath());
        $key = 'rate_' . hash('sha256', $request->getClientIp() . '|' . $scope);
        $now = time();

        if (random_int(1, 50) === 1) {
            $this->pruneExpired($now);
        }

        $rateData = $this->incrementAndGetHits($key, $now);
        $remaining = max(0, $this->maxAttempts - $rateData['hits']);
        $resetTime = $rateData['reset_at'];

        if ($rateData['hits'] > $this->maxAttempts) {
            $retryAfter = max(1, $resetTime - $now);
            return Response::error(
                'Too Many Requests. Rate limit exceeded.',
                ['rate_limit' => ["Please wait {$retryAfter} seconds before retrying."]],
                429,
                [
                    'Retry-After' => (string)$retryAfter,
                    'X-RateLimit-Limit' => (string)$this->maxAttempts,
                    'X-RateLimit-Remaining' => '0',
                    'X-RateLimit-Reset' => (string)$resetTime,
                ],
                $request->getTraceId()
            );
        }

        /** @var Response $response */
        $response = $next($request);

        $response->setHeader('X-RateLimit-Limit', (string)$this->maxAttempts);
        $response->setHeader('X-RateLimit-Remaining', (string)$remaining);
        $response->setHeader('X-RateLimit-Reset', (string)$resetTime);

        return $response;
    }

    private function incrementAndGetHits(string $key, int $now): array
    {
        if ($this->db !== null && $this->db->isAlive()) {
            return $this->dbIncrement($key, $now);
        }

        return $this->fileIncrement($key, $now);
    }

    private function dbIncrement(string $key, int $now): array
    {
        $resetAt = $now + $this->decaySeconds;

        if (!$this->db->isSql()) {
            try {
                // 1. Atomically increment an active (non-expired) window if one exists
                $res = $this->db->mongoCommand([
                    'findAndModify' => 'rate_limits',
                    'query' => [
                        'key_id' => $key,
                        'reset_at' => ['$gte' => $now],
                    ],
                    'update' => [
                        '$inc' => ['hits' => 1],
                    ],
                    'new' => true,
                ]);

                $doc = isset($res[0]->value) && $res[0]->value !== null ? (array)$res[0]->value : null;

                // 2. If no active window exists (missing or expired), atomically reset/upsert the window
                if ($doc === null) {
                    $res = $this->db->mongoCommand([
                        'findAndModify' => 'rate_limits',
                        'query' => ['key_id' => $key],
                        'update' => [
                            '$set' => [
                                'key_id' => $key,
                                'hits' => 1,
                                'reset_at' => $resetAt,
                            ],
                        ],
                        'upsert' => true,
                        'new' => true,
                    ]);
                    $doc = isset($res[0]->value) && $res[0]->value !== null ? (array)$res[0]->value : null;
                }

                return [
                    'hits' => (int)($doc['hits'] ?? 1),
                    'reset_at' => (int)($doc['reset_at'] ?? $resetAt),
                ];
            } catch (\Throwable) {
                return $this->fileIncrement($key, $now);
            }
        }

        $driver = strtolower($this->db->getDriver());
        if ($driver === 'sqlite') {
            $sql = "INSERT INTO rate_limits (key_id, hits, reset_at)
                    VALUES (?, 1, ?)
                    ON CONFLICT(key_id) DO UPDATE SET
                        hits = CASE WHEN rate_limits.reset_at < ? THEN 1 ELSE rate_limits.hits + 1 END,
                        reset_at = CASE WHEN rate_limits.reset_at < ? THEN excluded.reset_at ELSE rate_limits.reset_at END";
            $sqlParams = [$key, $resetAt, $now, $now];
        } else {
            $sql = "INSERT INTO rate_limits (key_id, hits, reset_at)
                    VALUES (?, 1, ?)
                    ON DUPLICATE KEY UPDATE
                        hits = IF(reset_at < {$now}, 1, hits + 1),
                        reset_at = IF(reset_at < {$now}, {$resetAt}, reset_at)";
            $sqlParams = [$key, $resetAt];
        }

        try {
            $this->db->execute($sql, $sqlParams);
            $row = $this->db->fetch("SELECT hits, reset_at FROM rate_limits WHERE key_id = ?", [$key]);

            if ($row) {
                return [
                    'hits' => (int)$row['hits'],
                    'reset_at' => (int)$row['reset_at'],
                ];
            }
        } catch (\Throwable) {
            // Fallback to file on DB error
        }

        return $this->fileIncrement($key, $now);
    }

    private function fileIncrement(string $key, int $now): array
    {
        if (!is_dir($this->storagePath)) {
            @mkdir($this->storagePath, 0750, true);
        }

        $safeKey = preg_replace('/[^a-zA-Z0-9_-]/', '_', $key) ?: 'rate_unknown';
        $filePath = $this->storagePath . '/' . $safeKey . '.rate';
        $resetAt = $now + $this->decaySeconds;

        // Fail closed on symlink or unreadable/unopenable rate-limit storage
        if (is_link($this->storagePath) || is_link($filePath)) {
            return ['hits' => $this->maxAttempts + 1, 'reset_at' => $resetAt];
        }

        $isNew = !file_exists($filePath);
        $fp = @fopen($filePath, 'c+');
        if ($fp === false) {
            return ['hits' => $this->maxAttempts + 1, 'reset_at' => $resetAt];
        }

        if ($isNew) {
            @chmod($filePath, 0600);
        }

        $hits = $this->maxAttempts + 1;
        if (@flock($fp, LOCK_EX)) {
            $hits = 1;
            $content = stream_get_contents($fp);
            if (!empty($content)) {
                $data = json_decode($content, true);
                if (is_array($data) && ($data['reset_at'] ?? 0) >= $now) {
                    $hits = ((int)($data['hits'] ?? 0)) + 1;
                    $resetAt = (int)$data['reset_at'];
                }
            }

            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, (string)json_encode(['hits' => $hits, 'reset_at' => $resetAt]));
            fflush($fp);
            @flock($fp, LOCK_UN);
        }
        fclose($fp);

        return ['hits' => $hits, 'reset_at' => $resetAt];
    }

    public function pruneExpired(?int $now = null): int
    {
        $now = $now ?? time();
        $pruned = 0;

        if ($this->db !== null && $this->db->isAlive()) {
            try {
                if (!$this->db->isSql()) {
                    $pruned += $this->db->mongoDelete('rate_limits', ['reset_at' => ['$lt' => $now]]);
                } else {
                    $pruned += $this->db->execute("DELETE FROM rate_limits WHERE reset_at < ?", [$now]);
                }
            } catch (\Throwable) {
                // Continue file pruning even if DB prune fails
            }
        }

        if (is_dir($this->storagePath)) {
            $rateFiles = array_merge(
                glob($this->storagePath . '/rate_*.rate') ?: [],
                glob($this->storagePath . '/rate:*.rate') ?: []
            );
            foreach ($rateFiles as $file) {
                if (is_link($file)) {
                    continue;
                }
                $raw = (string)@file_get_contents($file);
                $data = json_decode($raw, true);
                if (!is_array($data) || ((int)($data['reset_at'] ?? 0)) < $now) {
                    if (@unlink($file)) {
                        $pruned++;
                    }
                }
            }
        }

        return $pruned;
    }
}

