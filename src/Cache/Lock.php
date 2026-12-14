<?php
declare(strict_types=1);

namespace Nexus\Cache;

use Nexus\Database\Database;

/**
 * Atomic Distributed Mutex Lock
 */
class Lock
{
    private ?Database $db;
    private string $name;
    private int $seconds;
    private string $filePath;
    private string $owner;
    private $fp = null;

    public function __construct(?Database $db, string $name, int $seconds, string $filePath, ?string $owner = null)
    {
        $this->db = $db;
        $this->name = $name;
        $this->seconds = max(1, $seconds);
        $this->filePath = rtrim($filePath, '/\\');
        $this->owner = ($owner !== null && $owner !== '') ? $owner : bin2hex(random_bytes(16));
    }

    public function getOwner(): string
    {
        return $this->owner;
    }

    public function acquire(): bool
    {
        $lockKey = 'lock:' . $this->name;
        $now = time();
        $expiresAt = $now + $this->seconds;

        if ($this->db !== null && $this->db->isAlive()) {
            if ($this->db->getDriver() === 'mongodb') {
                try {
                    // Atomically claim expired mutex via findAndModify storing unique owner token
                    $res = $this->db->mongoCommand([
                        'findAndModify' => 'cache_store',
                        'query' => [
                            'cache_key' => $lockKey,
                            'expiration' => ['$lte' => $now],
                        ],
                        'update' => [
                            '$set' => [
                                'cache_key' => $lockKey,
                                'cache_value' => $this->owner,
                                'expiration' => $expiresAt,
                            ],
                        ],
                        'new' => true,
                    ]);
                    if (isset($res[0]->value) && $res[0]->value !== null) {
                        $doc = (array)$res[0]->value;
                        return hash_equals($this->owner, (string)($doc['cache_value'] ?? ''));
                    }
                    $existing = $this->db->mongoFindOne('cache_store', ['cache_key' => $lockKey]);
                    if ($existing !== null) {
                        return false;
                    }
                    $resInsert = $this->db->mongoCommand([
                        'findAndModify' => 'cache_store',
                        'query' => ['cache_key' => $lockKey],
                        'update' => [
                            '$setOnInsert' => [
                                'cache_key' => $lockKey,
                                'cache_value' => $this->owner,
                                'expiration' => $expiresAt,
                            ],
                        ],
                        'upsert' => true,
                        'new' => true,
                    ]);
                    $doc = isset($resInsert[0]->value) && $resInsert[0]->value !== null ? (array)$resInsert[0]->value : [];
                    return hash_equals($this->owner, (string)($doc['cache_value'] ?? ''));
                } catch (\Throwable) {
                    return false;
                }
            }

            try {
                $row = $this->db->fetch("SELECT expiration FROM cache_store WHERE cache_key = ?", [$lockKey]);
                if ($row && (int)$row['expiration'] > $now) {
                    return false; // Already locked
                }

                if ($this->db->getDriver() === 'sqlite') {
                    $sql = "INSERT INTO cache_store (cache_key, cache_value, expiration)
                            VALUES (?, ?, ?)
                            ON CONFLICT(cache_key) DO UPDATE SET
                                cache_value = CASE WHEN cache_store.expiration <= ? THEN excluded.cache_value ELSE cache_store.cache_value END,
                                expiration = CASE WHEN cache_store.expiration <= ? THEN excluded.expiration ELSE cache_store.expiration END";
                    $this->db->execute($sql, [$lockKey, $this->owner, $expiresAt, $now, $now]);
                } else {
                    // MySQL/MariaDB evaluates SET assignments left-to-right: update cache_value before expiration
                    $sql = "INSERT INTO cache_store (cache_key, cache_value, expiration)
                            VALUES (?, ?, ?)
                            ON DUPLICATE KEY UPDATE
                                cache_value = IF(expiration <= ?, ?, cache_value),
                                expiration = IF(expiration <= ?, ?, expiration)";
                    $this->db->execute($sql, [$lockKey, $this->owner, $expiresAt, $now, $this->owner, $now, $expiresAt]);
                }

                $check = $this->db->fetch("SELECT cache_value FROM cache_store WHERE cache_key = ?", [$lockKey]);
                return is_array($check) && hash_equals($this->owner, (string)($check['cache_value'] ?? ''));
            } catch (\Throwable) {
                // Fall through to filesystem flock fallback if cache_store table is unavailable
            }
        }

        $lockDir = str_ends_with($this->filePath, '.lock') ? dirname($this->filePath) : $this->filePath;
        if (!is_dir($lockDir)) {
            @mkdir($lockDir, 0700, true);
        }
        @chmod($lockDir, 0700);
        $file = $lockDir . '/' . hash('sha256', $lockKey) . '.lock';
        if (is_link($file)) {
            return false;
        }
        $fp = @fopen($file, 'c+');
        if ($fp !== false) {
            @chmod($file, 0600);
            if (flock($fp, LOCK_EX | LOCK_NB)) {
                $this->fp = $fp;
                return true;
            }
            fclose($fp);
        }

        return false;
    }

    public function release(): void
    {
        $lockKey = 'lock:' . $this->name;

        if ($this->db !== null && $this->db->isAlive() && $this->fp === null) {
            try {
                if ($this->db->getDriver() === 'mongodb') {
                    $this->db->mongoDelete('cache_store', [
                        'cache_key' => $lockKey,
                        'cache_value' => $this->owner,
                    ]);
                    return;
                }

                $this->db->execute(
                    "DELETE FROM cache_store WHERE cache_key = ? AND cache_value = ?",
                    [$lockKey, $this->owner]
                );
                return;
            } catch (\Throwable) {
                return;
            }
        }

        if ($this->fp !== null) {
            flock($this->fp, LOCK_UN);
            fclose($this->fp);
            $this->fp = null;
        }
    }
}

