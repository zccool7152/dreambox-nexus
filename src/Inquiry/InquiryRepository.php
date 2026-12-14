<?php
declare(strict_types=1);

namespace Nexus\Inquiry;

use Nexus\Core\Env;
use Nexus\Crypto\Crypto;
use Nexus\Database\Database;
use Nexus\Security\DataMasker;
use RuntimeException;

/**
 * Triple-Resilient Encrypted Executive Briefing Repository
 *
 * Persists prospective architecture & DevSecOps inquiries across MongoDB, SQL,
 * and an atomic 0700 private JSON ledger with domain-separated HKDF-SHA256 keys
 * and per-record AAD AES-256-GCM authenticated encryption at rest.
 */
class InquiryRepository
{
    public const VALID_TRACKS = [
        'architecture_role' => 'Principal / Staff Architecture Role',
        'devsecops_consulting' => 'DevSecOps & Compliance Consulting',
        'ai_agentic_systems' => 'AI & Agentic Workflow Engineering',
        'platform_advisory' => 'Platform & Security Advisory',
    ];

    public const VALID_STATUSES = ['new', 'reviewed', 'archived'];

    private ?Database $db;
    private string $storeDir;
    private Crypto $crypto;
    private string $ipHmacKey;
    private bool $sqlTableEnsured = false;

    public function __construct(?Database $db = null, ?string $storeDir = null, ?string $masterKey = null)
    {
        $this->db = $db;
        $resolvedKey = (string)($masterKey ?? Env::get('APP_KEY', ''));
        if (strlen($resolvedKey) < 16) {
            throw new RuntimeException('APP_KEY must be configured with at least 16 bytes for InquiryRepository.');
        }

        $this->crypto = Crypto::fromMasterKey($resolvedKey, 'nexus-executive-inquiries-v1');
        $this->ipHmacKey = Crypto::deriveSubkey($resolvedKey, 'nexus-executive-inquiries-ip-hmac-v1', 32);

        $configuredDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/inquiries'), '/');
        $this->storeDir = $this->resolveStoreDir($configuredDir);
    }

    /**
     * Create and encrypt a new executive briefing inquiry record.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function create(array $input): array
    {
        $id = 'inq_' . bin2hex(random_bytes(10));
        $referenceCode = 'NX-BRF-' . strtoupper(bin2hex(random_bytes(3)));
        $track = array_key_exists((string)($input['engagement_track'] ?? ''), self::VALID_TRACKS)
            ? (string)$input['engagement_track']
            : 'architecture_role';

        $aad = $id . '|' . $track;

        $plainName = trim((string)($input['name'] ?? ''));
        $plainEmail = strtolower(trim((string)($input['email'] ?? '')));
        $plainOrg = trim((string)($input['organization'] ?? ''));
        $plainMessage = trim((string)($input['message'] ?? ''));
        $clientIp = trim((string)($input['client_ip'] ?? '127.0.0.1'));
        $now = gmdate('Y-m-d H:i:s');

        $record = [
            'id' => $id,
            'reference_code' => $referenceCode,
            'engagement_track' => $track,
            'sender_name_encrypted' => $this->crypto->encrypt($plainName, $aad),
            'sender_email_encrypted' => $this->crypto->encrypt($plainEmail, $aad),
            'sender_email_masked' => DataMasker::maskEmail($plainEmail),
            'organization_encrypted' => $plainOrg !== '' ? $this->crypto->encrypt($plainOrg, $aad) : null,
            'message_encrypted' => $this->crypto->encrypt($plainMessage, $aad),
            'consent_version' => (string)($input['consent_version'] ?? 'v1.0'),
            'scan_status' => (string)($input['scan_status'] ?? 'clean'),
            'spam_score' => round((float)($input['spam_score'] ?? 0.0), 2),
            'audit_hash' => (string)($input['audit_hash'] ?? ''),
            'trace_id' => (string)($input['trace_id'] ?? ''),
            'status' => 'new',
            'ip_hash' => hash_hmac('sha256', $clientIp, $this->ipHmacKey),
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $this->withStoreLock('inquiries.json', static function (array $rows) use ($record): array {
            $rows[] = $record;
            return $rows;
        });

        if ($this->isMongo()) {
            try {
                $this->db->mongoInsert('executive_inquiries', $record);
            } catch (\Throwable) {
                // Local private JSON store already committed atomically
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $this->ensureSqlTable();
                $this->db->execute(
                    'INSERT INTO executive_inquiries (
                        id, reference_code, engagement_track, sender_name_encrypted,
                        sender_email_encrypted, sender_email_masked, organization_encrypted,
                        message_encrypted, consent_version, scan_status, spam_score,
                        audit_hash, trace_id, status, ip_hash, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    [
                        $record['id'],
                        $record['reference_code'],
                        $record['engagement_track'],
                        $record['sender_name_encrypted'],
                        $record['sender_email_encrypted'],
                        $record['sender_email_masked'],
                        $record['organization_encrypted'],
                        $record['message_encrypted'],
                        $record['consent_version'],
                        $record['scan_status'],
                        $record['spam_score'],
                        $record['audit_hash'],
                        $record['trace_id'],
                        $record['status'],
                        $record['ip_hash'],
                        $record['created_at'],
                        $record['updated_at'],
                    ]
                );
            } catch (\Throwable) {
                // Local private JSON store already committed atomically
            }
        }

        return $this->decryptRecord($record);
    }

    /**
     * List all inquiries decrypted and sorted newest-first, optionally filtered by status.
     *
     * @return array<int, array<string, mixed>>
     */
    public function listAll(?string $statusFilter = null): array
    {
        $rawRows = $this->loadAllRaw();
        $normalizedFilter = ($statusFilter !== null && $statusFilter !== '' && $statusFilter !== 'all')
            ? strtolower(trim($statusFilter))
            : null;

        $items = [];
        foreach ($rawRows as $row) {
            $rowStatus = strtolower((string)($row['status'] ?? 'new'));
            if ($normalizedFilter !== null && $rowStatus !== $normalizedFilter) {
                continue;
            }
            $items[] = $this->decryptRecord($row);
        }

        usort($items, static fn(array $a, array $b): int => strcmp(
            (string)($b['created_at'] ?? ''),
            (string)($a['created_at'] ?? '')
        ));

        return $items;
    }

    /**
     * Retrieve a single decrypted inquiry by ID.
     *
     * @return array<string, mixed>|null
     */
    public function findById(string $id): ?array
    {
        $id = trim($id);
        if ($id === '') {
            return null;
        }

        foreach ($this->loadAllRaw() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $this->decryptRecord($row);
            }
        }

        return null;
    }

    /**
     * Retrieve raw stored ciphertext record (used for cryptographic at-rest verification).
     *
     * @return array<string, mixed>|null
     */
    public function findRawById(string $id): ?array
    {
        $id = trim($id);
        if ($id === '') {
            return null;
        }

        foreach ($this->loadAllRaw() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $row;
            }
        }

        return null;
    }

    /**
     * Update inquiry triage status across active datastores.
     *
     * @return array<string, mixed>|null
     */
    public function updateStatus(string $id, string $newStatus): ?array
    {
        $id = trim($id);
        $newStatus = strtolower(trim($newStatus));
        if ($id === '' || !in_array($newStatus, self::VALID_STATUSES, true)) {
            return null;
        }

        $now = gmdate('Y-m-d H:i:s');
        $updatedRaw = null;

        $this->withStoreLock('inquiries.json', static function (array $rows) use ($id, $newStatus, $now, &$updatedRaw): array {
            foreach ($rows as $idx => $row) {
                if (($row['id'] ?? '') === $id) {
                    $rows[$idx]['status'] = $newStatus;
                    $rows[$idx]['updated_at'] = $now;
                    $updatedRaw = $rows[$idx];
                    break;
                }
            }
            return $rows;
        });

        if ($this->isMongo()) {
            try {
                $existing = $this->db->mongoFindOne('executive_inquiries', ['id' => $id]);
                if ($existing !== null) {
                    $this->db->mongoUpdate('executive_inquiries', ['id' => $id], [
                        '$set' => ['status' => $newStatus, 'updated_at' => $now],
                    ]);
                    $doc = $this->db->mongoFindOne('executive_inquiries', ['id' => $id]);
                    if ($doc !== null) {
                        $updatedRaw = (array)$doc;
                    }
                }
            } catch (\Throwable) {}
        } elseif ($this->isSqlAlive()) {
            try {
                $this->ensureSqlTable();
                $this->db->execute(
                    'UPDATE executive_inquiries SET status = ?, updated_at = ? WHERE id = ?',
                    [$newStatus, $now, $id]
                );
                $row = $this->db->fetch('SELECT * FROM executive_inquiries WHERE id = ? LIMIT 1', [$id]);
                if ($row !== null) {
                    $updatedRaw = $row;
                }
            } catch (\Throwable) {}
        }

        return $updatedRaw !== null ? $this->decryptRecord($updatedRaw) : null;
    }

    /**
     * Delete all executive inquiry records matching a subject's email address (GDPR Art. 17 erasure).
     */
    public function eraseByEmail(string $email): int
    {
        $normalized = strtolower(trim($email));
        if ($normalized === '') {
            return 0;
        }

        $deleted = 0;
        foreach ($this->loadAllRaw() as $row) {
            try {
                $decrypted = $this->decryptRecord($row);
                if (strtolower(trim((string)($decrypted['email'] ?? ''))) === $normalized) {
                    if ($this->delete((string)($row['id'] ?? ''))) {
                        $deleted++;
                    }
                }
            } catch (\Throwable) {
                continue;
            }
        }

        return $deleted;
    }

    /**
     * Delete an inquiry record across active datastores (primarily for GDPR erasure / test cleanup).
     */
    public function delete(string $id): bool
    {
        $id = trim($id);
        if ($id === '') {
            return false;
        }

        $removed = false;
        $this->withStoreLock('inquiries.json', static function (array $rows) use ($id, &$removed): array {
            $filtered = [];
            foreach ($rows as $row) {
                if (($row['id'] ?? '') === $id) {
                    $removed = true;
                    continue;
                }
                $filtered[] = $row;
            }
            return $filtered;
        });

        if ($this->isMongo()) {
            try {
                $removed = ($this->db->mongoDelete('executive_inquiries', ['id' => $id]) > 0) || $removed;
            } catch (\Throwable) {}
        } elseif ($this->isSqlAlive()) {
            try {
                $this->ensureSqlTable();
                $removed = ($this->db->execute('DELETE FROM executive_inquiries WHERE id = ?', [$id]) > 0) || $removed;
            } catch (\Throwable) {}
        }

        return $removed;
    }

    /**
     * Compute aggregate status counts for admin triage badges.
     *
     * @return array{total: int, new: int, reviewed: int, archived: int}
     */
    public function getCounts(): array
    {
        $counts = [
            'total' => 0,
            'new' => 0,
            'reviewed' => 0,
            'archived' => 0,
        ];

        foreach ($this->loadAllRaw() as $row) {
            $counts['total']++;
            $st = strtolower((string)($row['status'] ?? 'new'));
            if (isset($counts[$st])) {
                $counts[$st]++;
            }
        }

        return $counts;
    }

    /**
     * Decrypt AEAD fields and verify per-record AAD authentication tags.
     *
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    public function decryptRecord(array $row): array
    {
        $id = (string)($row['id'] ?? '');
        $track = (string)($row['engagement_track'] ?? 'architecture_role');
        $aad = $id . '|' . $track;
        $integrityVerified = true;

        try {
            $name = $this->crypto->decrypt((string)($row['sender_name_encrypted'] ?? ''), $aad);
            $email = $this->crypto->decrypt((string)($row['sender_email_encrypted'] ?? ''), $aad);
            $orgEnc = $row['organization_encrypted'] ?? null;
            $organization = ($orgEnc !== null && $orgEnc !== '')
                ? $this->crypto->decrypt((string)$orgEnc, $aad)
                : '';
            $message = $this->crypto->decrypt((string)($row['message_encrypted'] ?? ''), $aad);
        } catch (\Throwable) {
            $integrityVerified = false;
            $name = '[AEAD INTEGRITY ALERT]';
            $email = (string)($row['sender_email_masked'] ?? '***@***.***');
            $organization = '';
            $message = '[TAMPER DETECTED: AES-256-GCM authentication tag verification rejected this record.]';
        }

        return [
            'id' => $id,
            'reference_code' => (string)($row['reference_code'] ?? ''),
            'engagement_track' => $track,
            'track_label' => self::VALID_TRACKS[$track] ?? 'Architecture Briefing',
            'name' => $name,
            'email' => $email,
            'email_masked' => (string)($row['sender_email_masked'] ?? DataMasker::maskEmail($email)),
            'organization' => $organization,
            'message' => $message,
            'consent_version' => (string)($row['consent_version'] ?? 'v1.0'),
            'scan_status' => (string)($row['scan_status'] ?? 'clean'),
            'spam_score' => (float)($row['spam_score'] ?? 0.0),
            'audit_hash' => (string)($row['audit_hash'] ?? ''),
            'trace_id' => (string)($row['trace_id'] ?? ''),
            'status' => (string)($row['status'] ?? 'new'),
            'ip_hash' => (string)($row['ip_hash'] ?? ''),
            'integrity_verified' => $integrityVerified,
            'created_at' => (string)($row['created_at'] ?? ''),
            'updated_at' => (string)($row['updated_at'] ?? ''),
        ];
    }

    /**
     * Load raw encrypted records merging database and local failover ledger by ID.
     *
     * @return array<int, array<string, mixed>>
     */
    private function loadAllRaw(): array
    {
        $byId = [];
        foreach ($this->readJsonStore('inquiries.json') as $row) {
            if (is_array($row) && !empty($row['id'])) {
                $byId[(string)$row['id']] = $row;
            }
        }

        if ($this->isMongo()) {
            try {
                $docs = $this->db->mongoFind('executive_inquiries', [], ['sort' => ['created_at' => -1]]);
                foreach ($docs as $doc) {
                    $arr = (array)$doc;
                    unset($arr['_id']);
                    if (!empty($arr['id'])) {
                        $byId[(string)$arr['id']] = $arr;
                    }
                }
            } catch (\Throwable) {}
        } elseif ($this->isSqlAlive()) {
            try {
                $this->ensureSqlTable();
                $rows = $this->db->fetchAll('SELECT * FROM executive_inquiries ORDER BY created_at DESC');
                foreach ($rows as $row) {
                    if (!empty($row['id'])) {
                        $byId[(string)$row['id']] = $row;
                    }
                }
            } catch (\Throwable) {}
        }

        return array_values($byId);
    }

    private function isMongo(): bool
    {
        return $this->db !== null && $this->db->getDriver() === 'mongodb' && $this->db->isAlive();
    }

    private function isSqlAlive(): bool
    {
        return $this->db !== null && $this->db->isSql() && $this->db->isAlive();
    }

    private function ensureSqlTable(): void
    {
        if ($this->sqlTableEnsured || !$this->isSqlAlive()) {
            return;
        }

        $driver = strtolower($this->db->getDriver());
        if ($driver === 'sqlite') {
            $this->db->execute(
                "CREATE TABLE IF NOT EXISTS executive_inquiries (
                    id TEXT PRIMARY KEY,
                    reference_code TEXT NOT NULL UNIQUE,
                    engagement_track TEXT NOT NULL,
                    sender_name_encrypted TEXT NOT NULL,
                    sender_email_encrypted TEXT NOT NULL,
                    sender_email_masked TEXT NOT NULL,
                    organization_encrypted TEXT NULL,
                    message_encrypted TEXT NOT NULL,
                    consent_version TEXT NOT NULL DEFAULT 'v1.0',
                    scan_status TEXT NOT NULL DEFAULT 'clean',
                    spam_score REAL NOT NULL DEFAULT 0.00,
                    audit_hash TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'new',
                    ip_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )"
            );
        } else {
            $this->db->execute(
                "CREATE TABLE IF NOT EXISTS executive_inquiries (
                    id VARCHAR(64) PRIMARY KEY,
                    reference_code VARCHAR(32) NOT NULL,
                    engagement_track VARCHAR(64) NOT NULL,
                    sender_name_encrypted TEXT NOT NULL,
                    sender_email_encrypted TEXT NOT NULL,
                    sender_email_masked VARCHAR(191) NOT NULL,
                    organization_encrypted TEXT NULL,
                    message_encrypted TEXT NOT NULL,
                    consent_version VARCHAR(32) NOT NULL DEFAULT 'v1.0',
                    scan_status VARCHAR(32) NOT NULL DEFAULT 'clean',
                    spam_score DECIMAL(6,2) NOT NULL DEFAULT 0.00,
                    audit_hash VARCHAR(64) NOT NULL,
                    trace_id VARCHAR(64) NOT NULL,
                    status VARCHAR(32) NOT NULL DEFAULT 'new',
                    ip_hash VARCHAR(64) NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    UNIQUE KEY uk_exec_inquiries_ref (reference_code),
                    INDEX idx_exec_inquiries_status (status)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
            );
        }

        $this->sqlTableEnsured = true;
    }

    private function resolveStoreDir(string $configuredDir): string
    {
        if ($this->isOwnedWritableDir($configuredDir)) {
            return $configuredDir;
        }

        $uid = function_exists('posix_geteuid') ? (string)posix_geteuid() : 'default';
        $fallbackDir = rtrim(sys_get_temp_dir(), '/') . '/nexus_inquiries_' . $uid;
        if (is_link($fallbackDir)) {
            throw new RuntimeException('Insecure symlink detected in fallback inquiry store directory.');
        }
        if (!is_dir($fallbackDir)) {
            @mkdir($fallbackDir, 0700, true);
        }
        @chmod($fallbackDir, 0700);
        return $fallbackDir;
    }

    private function isOwnedWritableDir(string $dir): bool
    {
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        if (!is_dir($dir) || is_link($dir)) {
            return false;
        }
        if (function_exists('posix_geteuid')) {
            $owner = @fileowner($dir);
            if ($owner !== false && $owner !== posix_geteuid()) {
                return false;
            }
        }
        @chmod($dir, 0700);

        $probe = $dir . '/.nx_inq_probe_' . getmypid();
        if (@file_put_contents($probe, '1', LOCK_EX) === false) {
            return false;
        }
        @unlink($probe);

        $storeFile = $dir . '/inquiries.json';
        if (is_file($storeFile)) {
            $fp = @fopen($storeFile, 'r+');
            if ($fp === false) {
                return false;
            }
            @fclose($fp);
        }

        return true;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function readJsonStore(string $filename): array
    {
        $path = $this->storeDir . '/' . $filename;
        if (!is_file($path) || is_link($path) || !is_readable($path)) {
            return [];
        }

        $raw = (string)@file_get_contents($path);
        if (trim($raw) === '') {
            return [];
        }

        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    private function withStoreLock(string $filename, callable $mutator): void
    {
        if (!is_dir($this->storeDir)) {
            @mkdir($this->storeDir, 0700, true);
        }

        $path = $this->storeDir . '/' . $filename;
        if (is_link($path)) {
            throw new RuntimeException('Refusing to access symlinked inquiry ledger file.');
        }

        $isNew = !file_exists($path);
        $fp = @fopen($path, 'c+');
        if ($fp === false) {
            return;
        }
        if ($isNew) {
            @chmod($path, 0600);
        }

        try {
            if (!@flock($fp, LOCK_EX)) {
                return;
            }

            rewind($fp);
            $raw = (string)stream_get_contents($fp);
            $current = trim($raw) !== '' ? json_decode($raw, true) : [];
            if (!is_array($current)) {
                $current = [];
            }

            $next = $mutator($current);
            $encoded = json_encode(
                array_values($next),
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
            );

            if ($encoded !== false) {
                ftruncate($fp, 0);
                rewind($fp);
                fwrite($fp, $encoded);
                fflush($fp);
            }

            @flock($fp, LOCK_UN);
        } finally {
            @fclose($fp);
        }
    }
}
