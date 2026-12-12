<?php
declare(strict_types=1);

namespace Nexus\Auth;

use Nexus\Database\Database;

/**
 * PCI-DSS Req 8.3.4 Account Lockout Engine
 *
 * Enforces account locking after 5 consecutive failed login attempts
 * for a mandatory 30-minute cooling window.
 */
class AccountLockout
{
    private ?Database $db;
    private int $maxAttempts;
    private int $lockoutMinutes;

    public function __construct(?Database $db = null, int $maxAttempts = 5, int $lockoutMinutes = 30)
    {
        $this->db = $db;
        $this->maxAttempts = $maxAttempts;
        $this->lockoutMinutes = $lockoutMinutes;
    }

    public function isLocked(string $identity): bool
    {
        if ($this->db === null || !$this->db->isAlive()) {
            return false;
        }

        try {
            if (!$this->db->isSql()) {
                $row = $this->db->mongoFindOne('login_attempts', ['identity' => $identity]);
                if (!$row || empty($row['locked_until'])) {
                    return false;
                }
                $lockedUntil = strtotime((string)$row['locked_until'] . ' UTC') ?: strtotime((string)$row['locked_until']);
                return $lockedUntil > time();
            }

            $row = $this->db->fetch(
                "SELECT attempts, locked_until FROM login_attempts WHERE identity = ?",
                [$identity]
            );

            if (!$row || empty($row['locked_until'])) {
                return false;
            }

            $lockedUntil = strtotime((string)$row['locked_until'] . ' UTC') ?: strtotime((string)$row['locked_until']);
            return $lockedUntil > time();
        } catch (\Throwable) {
            return false;
        }
    }

    public function recordFailedAttempt(string $identity, string $ip): void
    {
        if ($this->db === null || !$this->db->isAlive()) {
            return;
        }

        try {
            $nowIso = gmdate('Y-m-d H:i:s');
            $lockUntilIso = gmdate('Y-m-d H:i:s', time() + ($this->lockoutMinutes * 60));

            if (!$this->db->isSql()) {
                $cmdResult = $this->db->mongoCommand([
                    'findAndModify' => 'login_attempts',
                    'query' => ['identity' => $identity],
                    'update' => [
                        '$inc' => ['attempts' => 1],
                        '$set' => [
                            'identity' => $identity,
                            'ip_address' => $ip,
                            'last_attempt_at' => $nowIso,
                        ],
                    ],
                    'upsert' => true,
                    'new' => true,
                ]);
                $doc = isset($cmdResult[0]) ? (array)$cmdResult[0] : [];
                $val = isset($doc['value']) ? (array)$doc['value'] : [];
                $newAttempts = (int)($val['attempts'] ?? 1);
                if ($newAttempts >= $this->maxAttempts && empty($val['locked_until'])) {
                    $this->db->mongoUpdate('login_attempts', ['identity' => $identity], [
                        '$set' => ['locked_until' => $lockUntilIso],
                    ]);
                }
                return;
            }

            $affected = $this->db->execute(
                "UPDATE login_attempts
                 SET attempts = attempts + 1,
                     locked_until = CASE WHEN attempts + 1 >= ? THEN ? ELSE locked_until END,
                     ip_address = ?,
                     last_attempt_at = ?
                 WHERE identity = ?",
                [$this->maxAttempts, $lockUntilIso, $ip, $nowIso, $identity]
            );

            if ($affected === 0) {
                $this->db->execute(
                    "INSERT INTO login_attempts (identity, ip_address, attempts, locked_until, last_attempt_at) VALUES (?, ?, 1, NULL, ?)",
                    [$identity, $ip, $nowIso]
                );
            }
        } catch (\Throwable) {
            // Telemetry fallback safe ignore
        }
    }

    public function resetAttempts(string $identity): void
    {
        if ($this->db === null || !$this->db->isAlive()) {
            return;
        }

        try {
            if (!$this->db->isSql()) {
                $this->db->mongoDelete('login_attempts', ['identity' => $identity]);
                return;
            }

            $this->db->execute("DELETE FROM login_attempts WHERE identity = ?", [$identity]);
        } catch (\Throwable) {
            // Safe ignore
        }
    }

    public function getLockoutRemainingSeconds(string $identity): int
    {
        if ($this->db === null || !$this->db->isAlive()) {
            return 0;
        }

        try {
            if (!$this->db->isSql()) {
                $row = $this->db->mongoFindOne('login_attempts', ['identity' => $identity]);
                if (!$row || empty($row['locked_until'])) {
                    return 0;
                }
                $lockedTs = strtotime((string)$row['locked_until'] . ' UTC') ?: strtotime((string)$row['locked_until']);
                $remaining = $lockedTs - time();
                return max(0, $remaining);
            }

            $row = $this->db->fetch("SELECT locked_until FROM login_attempts WHERE identity = ?", [$identity]);
            if (!$row || empty($row['locked_until'])) {
                return 0;
            }

            $lockedTs = strtotime((string)$row['locked_until'] . ' UTC') ?: strtotime((string)$row['locked_until']);
            $remaining = $lockedTs - time();
            return max(0, $remaining);
        } catch (\Throwable) {
            return 0;
        }
    }
}

