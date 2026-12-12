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
    private $fp = null;

    public function __construct(?Database $db, string $name, int $seconds, string $filePath)
    {
        $this->db = $db;
        $this->name = $name;
        $this->seconds = $seconds;
        $this->filePath = $filePath;
    }

    public function acquire(): bool
    {
        $lockKey = 'lock:' . $this->name;
        $now = time();
        $expiresAt = $now + $this->seconds;

        if ($this->db !== null && $this->db->isAlive()) {
            if ($this->db->getDriver() === 'mongodb') {
                try {
                    // Atomically claim unlocked or expired mutex via findAndModify
                    $res = $this->db->mongoCommand([
                        'findAndModify' => 'cache_store',
                        'query' => [
                            'cache_key' => $lockKey,
                            'expiration' => ['$lte' => $now],
                        ],
                        'update' => [
                            '$set' => [
                                'cache_key' => $lockKey,
                                'cache_value' => 'locked',
                                'expiration' => $expiresAt,
                            ],
                        ],
                        'new' => true,
                    ]);
                    if (isset($res[0]->value) && $res[0]->value !== null) {
                        return true;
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
                                'cache_value' => 'locked',
                                'expiration' => $expiresAt,
                            ],
                        ],
                        'upsert' => true,
                        'new' => true,
                    ]);
                    $doc = isset($resInsert[0]->value) && $resInsert[0]->value !== null ? (array)$resInsert[0]->value : [];
                    return (int)($doc['expiration'] ?? 0) === $expiresAt;
                } catch (\Throwable) {
                    return false;
                }
            }

            $row = $this->db->fetch("SELECT expiration FROM cache_store WHERE cache_key = ?", [$lockKey]);
            if ($row && (int)$row['expiration'] > $now) {
                return false; // Already locked
            }

            if ($this->db->getDriver() === 'sqlite') {
                $sql = "INSERT INTO cache_store (cache_key, cache_value, expiration)
                        VALUES (?, 'locked', ?)
                        ON CONFLICT(cache_key) DO UPDATE SET
                            expiration = CASE WHEN cache_store.expiration <= ? THEN ? ELSE cache_store.expiration END";
                $this->db->execute($sql, [$lockKey, $expiresAt, $now, $expiresAt]);
            } else {
                $sql = "INSERT INTO cache_store (cache_key, cache_value, expiration)
                        VALUES (?, 'locked', ?)
                        ON DUPLICATE KEY UPDATE
                            expiration = IF(expiration <= ?, ?, expiration)";
                $this->db->execute($sql, [$lockKey, $expiresAt, $now, $expiresAt]);
            }

            $check = $this->db->fetch("SELECT expiration FROM cache_store WHERE cache_key = ?", [$lockKey]);
            return (int)($check['expiration'] ?? 0) === $expiresAt;
        }

        if (!is_dir($this->filePath)) {
            @mkdir($this->filePath, 0755, true);
        }
        $file = $this->filePath . '/' . hash('sha256', $lockKey) . '.lock';
        $this->fp = fopen($file, 'c+');
        if ($this->fp !== false) {
            return flock($this->fp, LOCK_EX | LOCK_NB);
        }

        return false;
    }

    public function release(): void
    {
        $lockKey = 'lock:' . $this->name;

        if ($this->db !== null && $this->db->isAlive()) {
            if ($this->db->getDriver() === 'mongodb') {
                $this->db->mongoDelete('cache_store', ['cache_key' => $lockKey]);
                return;
            }

            $this->db->execute("DELETE FROM cache_store WHERE cache_key = ?", [$lockKey]);
            return;
        }

        if ($this->fp !== null) {
            flock($this->fp, LOCK_UN);
            fclose($this->fp);
            $this->fp = null;
        }
    }
}

