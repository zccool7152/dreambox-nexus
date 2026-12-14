<?php
declare(strict_types=1);

namespace Nexus\Auth;

use Nexus\Core\Env;
use Nexus\Database\Database;

/**
 * PCI-DSS Req 8.3.4 Account Lockout Engine
 *
 * Enforces account locking after consecutive failed login attempts
 * for a mandatory cooling window (default: 5 attempts / 30 minutes).
 */
class AccountLockout
{
    private ?Database $db;
    private int $maxAttempts;
    private int $lockoutMinutes;

    public function __construct(?Database $db = null, ?int $maxAttempts = null, ?int $lockoutMinutes = null)
    {
        $this->db = $db;
        $envAttempts = (int)Env::get('PCI_ACCOUNT_LOCKOUT_ATTEMPTS', 5);
        $envMinutes = (int)Env::get('PCI_ACCOUNT_LOCKOUT_MINUTES', 30);

        $this->maxAttempts = $maxAttempts !== null
            ? max(1, $maxAttempts)
            : max(1, min(10, $envAttempts > 0 ? $envAttempts : 5));
        $this->lockoutMinutes = $lockoutMinutes !== null
            ? max(1, $lockoutMinutes)
            : max(15, $envMinutes > 0 ? $envMinutes : 30);
    }

    public function getMaxAttempts(): int
    {
        return $this->maxAttempts;
    }

    public function getLockoutMinutes(): int
    {
        return $this->lockoutMinutes;
    }

    private function parseUtcTimestamp(mixed $value): int
    {
        if (!is_string($value) || trim($value) === '') {
            return 0;
        }
        $ts = strtotime($value . ' UTC');
        if ($ts === false) {
            $ts = strtotime($value);
        }
        return $ts === false ? 0 : $ts;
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
                return $this->parseUtcTimestamp($row['locked_until']) > time();
            }

            $row = $this->db->fetch(
                "SELECT attempts, locked_until FROM login_attempts WHERE identity = ?",
                [$identity]
            );

            if (!$row || empty($row['locked_until'])) {
                return false;
            }

            return $this->parseUtcTimestamp($row['locked_until']) > time();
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
            $now = time();
            $nowIso = gmdate('Y-m-d H:i:s', $now);
            $lockUntilIso = gmdate('Y-m-d H:i:s', $now + ($this->lockoutMinutes * 60));

            if (!$this->db->isSql()) {
                $existing = $this->db->mongoFindOne('login_attempts', ['identity' => $identity]);
                if ($existing && !empty($existing['locked_until']) && $this->parseUtcTimestamp($existing['locked_until']) <= $now) {
                    // Prior lockout window expired: reset counter and start a fresh strike window
                    $this->db->mongoUpdate('login_attempts', ['identity' => $identity], [
                        '$set' => [
                            'identity' => $identity,
                            'attempts' => 1,
                            'locked_until' => $this->maxAttempts <= 1 ? $lockUntilIso : null,
                            'ip_address' => $ip,
                            'last_attempt_at' => $nowIso,
                        ],
                    ]);
                    return;
                }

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
                $existingLockTs = $this->parseUtcTimestamp($val['locked_until'] ?? null);
                if ($newAttempts >= $this->maxAttempts && $existingLockTs <= $now) {
                    $this->db->mongoUpdate('login_attempts', ['identity' => $identity], [
                        '$set' => ['locked_until' => $lockUntilIso],
                    ]);
                }
                return;
            }

            $existing = $this->db->fetch(
                "SELECT attempts, locked_until FROM login_attempts WHERE identity = ?",
                [$identity]
            );

            if ($existing) {
                $lockedTs = $this->parseUtcTimestamp($existing['locked_until'] ?? null);
                if (!empty($existing['locked_until']) && $lockedTs <= $now) {
                    $newLock = $this->maxAttempts <= 1 ? $lockUntilIso : null;
                    $this->db->execute(
                        "UPDATE login_attempts
                         SET attempts = 1,
                             locked_until = ?,
                             ip_address = ?,
                             last_attempt_at = ?
                         WHERE identity = ?",
                        [$newLock, $ip, $nowIso, $identity]
                    );
                    return;
                }

                $this->db->execute(
                    "UPDATE login_attempts
                     SET attempts = attempts + 1,
                         locked_until = CASE
                             WHEN attempts + 1 >= ? AND (locked_until IS NULL OR locked_until <= ?) THEN ?
                             ELSE locked_until
                         END,
                         ip_address = ?,
                         last_attempt_at = ?
                     WHERE identity = ?",
                    [$this->maxAttempts, $nowIso, $lockUntilIso, $ip, $nowIso, $identity]
                );
                return;
            }

            $initialLock = $this->maxAttempts <= 1 ? $lockUntilIso : null;
            $this->db->execute(
                "INSERT INTO login_attempts (identity, ip_address, attempts, locked_until, last_attempt_at) VALUES (?, ?, 1, ?, ?)",
                [$identity, $ip, $initialLock, $nowIso]
            );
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

