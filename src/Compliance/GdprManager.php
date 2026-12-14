<?php
declare(strict_types=1);

namespace Nexus\Compliance;

use Nexus\Database\Database;
use Nexus\Events\AuditLogger;
use Nexus\Storage\Storage;
use RuntimeException;

/**
 * GDPR Data Subject Rights (DSR) Orchestrator
 *
 * Implements Article 17 (Right to Erasure) & Article 20 (Data Portability).
 */
class GdprManager
{
    private Database $db;
    private Storage $storage;
    private DataAnonymizer $anonymizer;

    public function __construct(Database $db, Storage $storage, ?DataAnonymizer $anonymizer = null)
    {
        $this->db = $db;
        $this->storage = $storage;
        $this->anonymizer = $anonymizer ?? new DataAnonymizer();
    }

    public function exportData(string $userId): array
    {
        $isMongo = $this->db->getDriver() === 'mongodb';

        // 1. Gather all data across user-related collections/tables
        if ($isMongo) {
            $userConsents = $this->db->mongoFind('user_consents', ['user_id' => $userId]);
            $rawLogs = $this->db->mongoFind('audit_logs', ['user_id' => $userId]);
            $auditLogs = array_map(static fn(array $r): array => [
                'id' => $r['id'] ?? null,
                'action' => $r['action'] ?? '',
                'resource' => $r['resource'] ?? '',
                'ip_address' => $r['ip_address'] ?? '',
                'created_at' => $r['created_at'] ?? '',
            ], $rawLogs);
            $mfaRecord = $this->db->mongoFindOne('user_mfa', ['user_id' => $userId]);
            $pmComments = $this->db->mongoFind('pm_comments', ['author_id' => $userId]);
            $pmTasks = $this->db->mongoFind('pm_tasks', ['assignee_id' => $userId]);
            $pmTimeEntries = $this->db->mongoFind('pm_time_entries', ['actor_id' => $userId]);
            $pmNotifications = $this->db->mongoFind('pm_notifications', ['recipient_id' => $userId]);
        } else {
            $userConsents = $this->db->fetchAll("SELECT * FROM user_consents WHERE user_id = ?", [$userId]);
            $auditLogs = $this->db->fetchAll("SELECT id, action, resource, ip_address, created_at FROM audit_logs WHERE user_id = ?", [$userId]);
            $mfaRecord = $this->db->fetch("SELECT is_enabled, created_at FROM user_mfa WHERE user_id = ?", [$userId]);
            $pmComments = [];
            $pmTasks = [];
            $pmTimeEntries = [];
            $pmNotifications = [];
            try { $pmComments = $this->db->fetchAll("SELECT id, project_id, task_id, body_raw, created_at FROM pm_comments WHERE author_id = ?", [$userId]); } catch (\Throwable) {}
            try { $pmTasks = $this->db->fetchAll("SELECT id, project_id, task_key, title, status_slug, created_at FROM pm_tasks WHERE assignee_id = ? OR created_by = ?", [$userId, $userId]); } catch (\Throwable) {}
            try { $pmTimeEntries = $this->db->fetchAll("SELECT id, project_id, task_id, minutes, logged_date, note FROM pm_time_entries WHERE actor_id = ?", [$userId]); } catch (\Throwable) {}
            try { $pmNotifications = $this->db->fetchAll("SELECT id, project_id, event_type, title, created_at FROM pm_notifications WHERE recipient_id = ?", [$userId]); } catch (\Throwable) {}
        }

        $exportData = [
            'user_id' => $userId,
            'exported_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'mfa_status' => $mfaRecord ? ['is_enabled' => $mfaRecord['is_enabled'] ?? 0, 'created_at' => $mfaRecord['created_at'] ?? null] : ['is_enabled' => 0],
            'consents' => $userConsents,
            'audit_events' => $auditLogs,
            'pm_data' => [
                'comments' => $pmComments,
                'tasks' => $pmTasks,
                'time_entries' => $pmTimeEntries,
                'notifications' => $pmNotifications,
            ],
        ];

        // 2. Persist to non-predictable private storage path
        $safeId = preg_replace('/[^a-zA-Z0-9_-]/', '_', $userId);
        $token = bin2hex(random_bytes(8));
        $filename = "exports/gdpr_export_{$safeId}_{$token}.json";
        $this->storage->put($filename, json_encode($exportData, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), false);

        // 3. Record completed request
        if ($isMongo) {
            $this->db->mongoInsert('gdpr_requests', [
                'user_id' => $userId,
                'type' => 'export',
                'status' => 'completed',
                'export_path' => $filename,
                'requested_at' => gmdate('Y-m-d H:i:s'),
                'completed_at' => gmdate('Y-m-d H:i:s'),
            ]);
        } else {
            $this->db->execute(
                "INSERT INTO gdpr_requests (user_id, type, status, export_path, completed_at) VALUES (?, 'export', 'completed', ?, CURRENT_TIMESTAMP)",
                [$userId, $filename]
            );
        }

        return $exportData;
    }

    public function eraseData(string $userId, bool $anonymizeAudit = true, string $clientIp = '127.0.0.1', string $userAgent = 'Nexus-GDPR'): bool
    {
        $anonUserId = $this->anonymizer->anonymizeString($userId);
        $anonEmail = $this->anonymizer->anonymizeEmail($userId);
        $safeId = preg_replace('/[^a-zA-Z0-9_-]/', '_', $userId);

        // Capture subject email before overwriting users table so executive_inquiries can also be purged
        $originalEmail = '';
        try {
            if ($this->db->getDriver() === 'mongodb') {
                $existingUser = $this->db->mongoFindOne('users', ['id' => $userId]);
                $originalEmail = strtolower(trim((string)($existingUser['email'] ?? '')));
            } else {
                $existingUser = $this->db->fetch('SELECT email FROM users WHERE id = ?', [$userId]);
                $originalEmail = strtolower(trim((string)($existingUser['email'] ?? '')));
            }
        } catch (\Throwable) {}

        if ($this->db->getDriver() === 'mongodb') {
            $this->db->mongoDelete('sessions', ['user_id' => $userId]);
            $this->db->mongoDelete('user_mfa', ['user_id' => $userId]);
            $this->db->mongoDelete('mail_messages', ['owner_user_id' => $userId]);
            $this->db->mongoDelete('mailboxes', ['user_id' => $userId]);
            $this->db->mongoDelete('mail_accounts', ['user_id' => $userId]);
            $this->db->mongoDelete('mail_trusted_senders', ['user_id' => $userId]);
            $this->db->mongoUpdate(
                'users',
                ['id' => $userId],
                ['$set' => [
                    'name' => $anonUserId,
                    'email' => $anonEmail,
                    'username' => strtolower($anonUserId),
                    'password_hash' => null,
                    'password_history' => [],
                    'auth_provider' => 'erased',
                    'provider_id' => null,
                    'avatar_url' => '',
                    'mail_access' => 0,
                    'mailbox_address' => null,
                    'totp_secret' => null,
                    'recovery_codes' => [],
                    'is_2fa_enabled' => 0,
                    'status' => 'erased',
                    'session_version' => 999999,
                ]]
            );
            $this->db->mongoUpdate(
                'user_consents',
                ['user_id' => $userId],
                ['$set' => [
                    'status' => 'revoked',
                    'ip_address' => '0.0.0.0',
                    'user_agent' => '[REDACTED]',
                    'revoked_at' => gmdate('Y-m-d H:i:s'),
                ]],
                ['multi' => true]
            );
            // GDPR Art 17: Anonymize Nexus PM comments, tasks, time entries & purge personal notifications
            $this->db->mongoUpdate('pm_comments', ['author_id' => $userId], ['$set' => ['author_id' => $anonUserId, 'body_raw' => '[REDACTED BY GDPR ERASURE]', 'body_html' => '<p>[REDACTED BY GDPR ERASURE]</p>']], ['multi' => true]);
            $this->db->mongoUpdate('pm_tasks', ['assignee_id' => $userId], ['$set' => ['assignee_id' => null]], ['multi' => true]);
            $this->db->mongoUpdate('pm_tasks', ['created_by' => $userId], ['$set' => ['created_by' => $anonUserId]], ['multi' => true]);
            $this->db->mongoUpdate('pm_time_entries', ['actor_id' => $userId], ['$set' => ['actor_id' => $anonUserId, 'note' => '[REDACTED]']], ['multi' => true]);
            $this->db->mongoDelete('pm_notifications', ['recipient_id' => $userId]);
            $this->db->mongoInsert('gdpr_requests', [
                'user_id' => $anonUserId,
                'type' => 'erase',
                'status' => 'completed',
                'requested_at' => gmdate('Y-m-d H:i:s'),
                'completed_at' => gmdate('Y-m-d H:i:s'),
            ]);
        } else {
            $this->db->transaction(function (Database $db) use ($userId, $anonUserId, $anonEmail): bool {
                $db->execute("DELETE FROM sessions WHERE user_id = ?", [$userId]);
                $db->execute("DELETE FROM user_mfa WHERE user_id = ?", [$userId]);
                try {
                    $db->execute("DELETE FROM mail_messages WHERE owner_user_id = ?", [$userId]);
                    $db->execute("DELETE FROM mailboxes WHERE user_id = ?", [$userId]);
                    $db->execute("DELETE FROM mail_accounts WHERE user_id = ?", [$userId]);
                    $db->execute("DELETE FROM mail_trusted_senders WHERE user_id = ?", [$userId]);
                } catch (\Throwable) {}
                $db->execute(
                    "UPDATE users SET name = ?, email = ?, username = ?, password_hash = NULL, auth_provider = 'erased', provider_id = NULL, avatar_url = '', is_2fa_enabled = 0, status = 'erased' WHERE id = ?",
                    [$anonUserId, $anonEmail, strtolower($anonUserId), $userId]
                );
                try {
                    $db->execute("UPDATE users SET session_version = 999999 WHERE id = ?", [$userId]);
                } catch (\Throwable) {}
                $db->execute(
                    "UPDATE user_consents SET status = 'revoked', ip_address = '0.0.0.0', user_agent = '[REDACTED]', revoked_at = CURRENT_TIMESTAMP WHERE user_id = ?",
                    [$userId]
                );
                // GDPR Art 17: Anonymize Nexus PM records cleanly without failing if PM tables are absent
                try { $db->execute("UPDATE pm_comments SET author_id = ?, body_raw = '[REDACTED BY GDPR ERASURE]', body_html = '<p>[REDACTED BY GDPR ERASURE]</p>' WHERE author_id = ?", [$anonUserId, $userId]); } catch (\Throwable) {}
                try { $db->execute("UPDATE pm_tasks SET assignee_id = NULL WHERE assignee_id = ?", [$userId]); } catch (\Throwable) {}
                try { $db->execute("UPDATE pm_tasks SET created_by = ? WHERE created_by = ?", [$anonUserId, $userId]); } catch (\Throwable) {}
                try { $db->execute("UPDATE pm_time_entries SET actor_id = ?, note = '[REDACTED]' WHERE actor_id = ?", [$anonUserId, $userId]); } catch (\Throwable) {}
                try { $db->execute("DELETE FROM pm_notifications WHERE recipient_id = ?", [$userId]); } catch (\Throwable) {}
                $db->execute(
                    "INSERT INTO gdpr_requests (user_id, type, status, completed_at) VALUES (?, 'erase', 'completed', CURRENT_TIMESTAMP)",
                    [$anonUserId]
                );

                return true;
            });
        }

        // Remove mail permission overlay entry & encrypted executive inquiries belonging to subject
        try {
            (new \Nexus\Auth\UserRepository($this->db))->deleteMailOverlay($userId);
        } catch (\Throwable) {}

        if ($originalEmail !== '') {
            try {
                (new \Nexus\Inquiry\InquiryRepository($this->db))->eraseByEmail($originalEmail);
            } catch (\Throwable) {}
        }

        // Remove prior GDPR export bundles belonging to this subject
        try {
            $exportGlob = $this->storage->getPrivatePath() . '/exports/gdpr_export_' . $safeId . '_*.json';
            foreach (glob($exportGlob) ?: [] as $exportFile) {
                $this->storage->delete('exports/' . basename($exportFile), false);
            }
        } catch (\Throwable) {}

        // Preserve append-only audit hash chain by appending an immutable erasure event instead of mutating prior records
        if ($anonymizeAudit) {
            (new AuditLogger($this->db))->log(
                'gdpr-erase-' . bin2hex(random_bytes(4)),
                $anonUserId,
                'GDPR_ERASURE',
                'users',
                $anonUserId,
                $clientIp,
                $userAgent,
                null,
                ['pseudonymized_subject' => $anonUserId, 'erased_at' => gmdate('Y-m-d\TH:i:s\Z')]
            );
        }

        return true;
    }

    public function getPendingRequests(): array
    {
        if ($this->db->getDriver() === 'mongodb') {
            return $this->db->mongoFind('gdpr_requests', ['status' => 'pending'], ['sort' => ['requested_at' => 1]]);
        }

        return $this->db->fetchAll("SELECT * FROM gdpr_requests WHERE status = 'pending' ORDER BY requested_at ASC");
    }
}

