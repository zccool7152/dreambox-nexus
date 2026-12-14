<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Database\Database;

/**
 * Dual-Storage Collaboration Repository (MongoDB + SQL + 0700 Private File Fallback)
 * Manages: pm_comments, pm_attachments, pm_notifications, pm_activity_events
 */
class CollaborationRepository
{
    private ?Database $db;
    private string $storeDir;
    private bool $sqlTablesEnsured = false;

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
    }

    public function getDatabase(): ?Database
    {
        return $this->db;
    }

    // ── Comments ─────────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $comment
     * @return array<string, mixed>
     */
    public function createComment(array $comment): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $mentions = is_array($comment['mentions'] ?? null) ? array_values($comment['mentions']) : [];
        $record = [
            'id' => (string)($comment['id'] ?? ('cmt_' . bin2hex(random_bytes(10)))),
            'project_id' => (string)$comment['project_id'],
            'task_id' => (string)$comment['task_id'],
            'parent_comment_id' => isset($comment['parent_comment_id']) && trim((string)$comment['parent_comment_id']) !== '' ? trim((string)$comment['parent_comment_id']) : null,
            'author_id' => (string)$comment['author_id'],
            'author_type' => (string)($comment['author_type'] ?? 'human'),
            'body_raw' => (string)$comment['body_raw'],
            'body_html' => (string)$comment['body_html'],
            'mentions' => $mentions,
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        $mentionsJson = json_encode($mentions, JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $record;
            $doc['mentions_json'] = $mentionsJson;
            unset($doc['mentions']);
            $this->db->mongoInsert('pm_comments', $doc);
            return $record;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_comments (id, project_id, task_id, parent_comment_id, author_id, author_type, body_raw, body_html, mentions_json, created_at, updated_at, deleted_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $record['project_id'], $record['task_id'], $record['parent_comment_id'],
                    $record['author_id'], $record['author_type'], $record['body_raw'], $record['body_html'],
                    $mentionsJson, $now, $now, null,
                ]
            );
            return $record;
        }

        $store = $this->loadFileStore();
        $store['comments'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findCommentById(string $id): ?array
    {
        $id = trim($id);
        if ($id === '') {
            return null;
        }
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_comments', ['id' => $id, 'deleted_at' => null]);
            return $doc !== null ? $this->hydrateComment($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_comments WHERE id = ? AND deleted_at IS NULL', [$id]);
            return $row !== null ? $this->hydrateComment($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['comments'] as $c) {
            if (($c['id'] ?? '') === $id && ($c['deleted_at'] ?? null) === null) {
                return $this->hydrateComment($c);
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listCommentsByTask(string $taskId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_comments', ['task_id' => $taskId, 'deleted_at' => null], ['sort' => ['created_at' => 1]]);
            return array_map([$this, 'hydrateComment'], $docs);
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll('SELECT * FROM pm_comments WHERE task_id = ? AND deleted_at IS NULL ORDER BY created_at ASC', [$taskId]);
            return array_map([$this, 'hydrateComment'], $rows);
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['comments'] as $c) {
            if (($c['task_id'] ?? '') === $taskId && ($c['deleted_at'] ?? null) === null) {
                $out[] = $this->hydrateComment($c);
            }
        }
        usort($out, static fn(array $a, array $b): int => strcmp((string)$a['created_at'], (string)$b['created_at']));
        return $out;
    }

    public function deleteComment(string $id): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_comments', ['id' => $id, 'deleted_at' => null], ['$set' => ['deleted_at' => $now, 'updated_at' => $now]]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('UPDATE pm_comments SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL', [$now, $now, $id]) > 0;
        }
        $store = $this->loadFileStore();
        foreach ($store['comments'] as &$c) {
            if (($c['id'] ?? '') === $id && ($c['deleted_at'] ?? null) === null) {
                $c['deleted_at'] = $now;
                $c['updated_at'] = $now;
                $this->saveFileStore($store);
                return true;
            }
        }
        return false;
    }

    /**
     * Edit an existing comment body & rendered HTML.
     *
     * @return array<string, mixed>|null
     */
    public function updateComment(string $id, string $body, string $bodyHtml): ?array
    {
        $existing = $this->findCommentById($id);
        if ($existing === null) {
            return null;
        }
        $now = gmdate('Y-m-d H:i:s');
        $updated = array_merge($existing, [
            'body_raw' => $body,
            'body_html' => $bodyHtml,
            'updated_at' => $now,
        ]);

        if ($this->useMongo()) {
            $this->db->mongoUpdate('pm_comments', ['id' => $id, 'deleted_at' => null], ['$set' => [
                'body_raw' => $body,
                'body_html' => $bodyHtml,
                'updated_at' => $now,
            ]]);
            return $updated;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'UPDATE pm_comments SET body_raw = ?, body_html = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL',
                [$body, $bodyHtml, $now, $id]
            );
            return $updated;
        }

        $store = $this->loadFileStore();
        foreach ($store['comments'] as &$c) {
            if (($c['id'] ?? '') === $id && ($c['deleted_at'] ?? null) === null) {
                $c['body_raw'] = $body;
                $c['body_html'] = $bodyHtml;
                $c['updated_at'] = $now;
                $this->saveFileStore($store);
                return $this->hydrateComment($c);
            }
        }
        unset($c);
        return $updated;
    }

    // ── Attachments ──────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $att
     * @return array<string, mixed>
     */
    public function createAttachment(array $att): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $record = [
            'id' => (string)($att['id'] ?? ('att_' . bin2hex(random_bytes(10)))),
            'project_id' => (string)$att['project_id'],
            'task_id' => (string)$att['task_id'],
            'uploader_id' => (string)$att['uploader_id'],
            'uploader_type' => (string)($att['uploader_type'] ?? 'human'),
            'original_filename' => (string)$att['original_filename'],
            'stored_filename' => (string)$att['stored_filename'],
            'mime_type' => (string)$att['mime_type'],
            'size_bytes' => (int)$att['size_bytes'],
            'sha256_hash' => (string)$att['sha256_hash'],
            'created_at' => $now,
            'deleted_at' => null,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_attachments', $record);
            return $record;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_attachments (id, project_id, task_id, uploader_id, uploader_type, original_filename, stored_filename, mime_type, size_bytes, sha256_hash, created_at, deleted_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $record['project_id'], $record['task_id'], $record['uploader_id'],
                    $record['uploader_type'], $record['original_filename'], $record['stored_filename'],
                    $record['mime_type'], $record['size_bytes'], $record['sha256_hash'], $now, null,
                ]
            );
            return $record;
        }

        $store = $this->loadFileStore();
        $store['attachments'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findAttachmentById(string $id): ?array
    {
        $id = trim($id);
        if ($id === '') {
            return null;
        }
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_attachments', ['id' => $id, 'deleted_at' => null]);
            return $doc !== null ? $this->hydrateAttachment($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_attachments WHERE id = ? AND deleted_at IS NULL', [$id]);
            return $row !== null ? $this->hydrateAttachment($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['attachments'] as $a) {
            if (($a['id'] ?? '') === $id && ($a['deleted_at'] ?? null) === null) {
                return $this->hydrateAttachment($a);
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listAttachmentsByTask(string $taskId): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_attachments', ['task_id' => $taskId, 'deleted_at' => null], ['sort' => ['created_at' => -1]]);
            return array_map([$this, 'hydrateAttachment'], $docs);
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll('SELECT * FROM pm_attachments WHERE task_id = ? AND deleted_at IS NULL ORDER BY created_at DESC', [$taskId]);
            return array_map([$this, 'hydrateAttachment'], $rows);
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['attachments'] as $a) {
            if (($a['task_id'] ?? '') === $taskId && ($a['deleted_at'] ?? null) === null) {
                $out[] = $this->hydrateAttachment($a);
            }
        }
        usort($out, static fn(array $a, array $b): int => strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? '')));
        return $out;
    }

    public function deleteAttachment(string $id): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_attachments', ['id' => $id, 'deleted_at' => null], ['$set' => ['deleted_at' => $now]]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('UPDATE pm_attachments SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL', [$now, $id]) > 0;
        }
        $store = $this->loadFileStore();
        foreach ($store['attachments'] as &$a) {
            if (($a['id'] ?? '') === $id && ($a['deleted_at'] ?? null) === null) {
                $a['deleted_at'] = $now;
                $this->saveFileStore($store);
                return true;
            }
        }
        return false;
    }

    // ── Notifications ────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $notif
     * @return array<string, mixed>
     */
    public function createNotification(array $notif): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $record = [
            'id' => (string)($notif['id'] ?? ('ntf_' . bin2hex(random_bytes(10)))),
            'recipient_id' => (string)$notif['recipient_id'],
            'recipient_type' => (string)($notif['recipient_type'] ?? 'human'),
            'project_id' => (string)$notif['project_id'],
            'task_id' => isset($notif['task_id']) && $notif['task_id'] !== '' ? (string)$notif['task_id'] : null,
            'event_type' => (string)$notif['event_type'],
            'title' => (string)$notif['title'],
            'body' => isset($notif['body']) && $notif['body'] !== '' ? (string)$notif['body'] : null,
            'actor_id' => (string)$notif['actor_id'],
            'actor_type' => (string)($notif['actor_type'] ?? 'human'),
            'is_read' => false,
            'read_at' => null,
            'created_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_notifications', $record);
            return $record;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_notifications (id, recipient_id, recipient_type, project_id, task_id, event_type, title, body, actor_id, actor_type, is_read, read_at, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $record['recipient_id'], $record['recipient_type'], $record['project_id'],
                    $record['task_id'], $record['event_type'], $record['title'], $record['body'],
                    $record['actor_id'], $record['actor_type'], 0, null, $now,
                ]
            );
            return $record;
        }

        $store = $this->loadFileStore();
        $store['notifications'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listNotificationsByRecipient(string $recipientId, bool $unreadOnly = false, int $limit = 50): array
    {
        $limit = max(1, min(200, $limit));

        if ($this->useMongo()) {
            $filter = ['recipient_id' => $recipientId];
            if ($unreadOnly) {
                $filter['is_read'] = false;
            }
            $docs = $this->db->mongoFind('pm_notifications', $filter, ['sort' => ['created_at' => -1], 'limit' => $limit]);
            return array_map([$this, 'hydrateNotification'], $docs);
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_notifications WHERE recipient_id = ?';
            if ($unreadOnly) {
                $sql .= ' AND is_read = 0';
            }
            $sql .= ' ORDER BY created_at DESC LIMIT ' . $limit;
            $rows = $this->db->fetchAll($sql, [$recipientId]);
            return array_map([$this, 'hydrateNotification'], $rows);
        }

        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['notifications'] as $n) {
            if (($n['recipient_id'] ?? '') !== $recipientId) {
                continue;
            }
            if ($unreadOnly && !empty($n['is_read'])) {
                continue;
            }
            $out[] = $this->hydrateNotification($n);
        }
        usort($out, static fn(array $a, array $b): int => strcmp((string)$b['created_at'], (string)$a['created_at']));
        return array_slice($out, 0, $limit);
    }

    public function markNotificationRead(string $id, string $recipientId): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_notifications', ['id' => $id, 'recipient_id' => $recipientId], ['$set' => ['is_read' => true, 'read_at' => $now]]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('UPDATE pm_notifications SET is_read = 1, read_at = ? WHERE id = ? AND recipient_id = ?', [$now, $id, $recipientId]) > 0;
        }
        $store = $this->loadFileStore();
        foreach ($store['notifications'] as &$n) {
            if (($n['id'] ?? '') === $id && ($n['recipient_id'] ?? '') === $recipientId) {
                $n['is_read'] = true;
                $n['read_at'] = $now;
                $this->saveFileStore($store);
                return true;
            }
        }
        return false;
    }

    public function markAllNotificationsRead(string $recipientId): int
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_notifications', ['recipient_id' => $recipientId, 'is_read' => false], ['$set' => ['is_read' => true, 'read_at' => $now]]);
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('UPDATE pm_notifications SET is_read = 1, read_at = ? WHERE recipient_id = ? AND is_read = 0', [$now, $recipientId]);
        }
        $store = $this->loadFileStore();
        $count = 0;
        foreach ($store['notifications'] as &$n) {
            if (($n['recipient_id'] ?? '') === $recipientId && empty($n['is_read'])) {
                $n['is_read'] = true;
                $n['read_at'] = $now;
                $count++;
            }
        }
        if ($count > 0) {
            $this->saveFileStore($store);
        }
        return $count;
    }

    // ── Activity Events ──────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $event
     * @return array<string, mixed>
     */
    public function createActivity(array $event): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $payload = is_array($event['payload'] ?? null) ? $event['payload'] : [];
        $record = [
            'id' => (string)($event['id'] ?? ('act_' . bin2hex(random_bytes(10)))),
            'project_id' => (string)$event['project_id'],
            'task_id' => isset($event['task_id']) && $event['task_id'] !== '' ? (string)$event['task_id'] : null,
            'actor_id' => (string)$event['actor_id'],
            'actor_type' => (string)($event['actor_type'] ?? 'human'),
            'event_type' => (string)$event['event_type'],
            'summary' => (string)$event['summary'],
            'payload' => $payload,
            'created_at' => $now,
        ];

        $payloadJson = json_encode($payload, JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $record;
            $doc['payload_json'] = $payloadJson;
            unset($doc['payload']);
            $this->db->mongoInsert('pm_activity_events', $doc);
            return $record;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_activity_events (id, project_id, task_id, actor_id, actor_type, event_type, summary, payload_json, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $record['project_id'], $record['task_id'], $record['actor_id'],
                    $record['actor_type'], $record['event_type'], $record['summary'], $payloadJson, $now,
                ]
            );
            return $record;
        }

        $store = $this->loadFileStore();
        $store['activity'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listActivityByTask(string $taskId, int $limit = 50): array
    {
        $limit = max(1, min(200, $limit));
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_activity_events', ['task_id' => $taskId], ['sort' => ['created_at' => -1], 'limit' => $limit]);
            return array_map([$this, 'hydrateActivity'], $docs);
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll('SELECT * FROM pm_activity_events WHERE task_id = ? ORDER BY created_at DESC LIMIT ' . $limit, [$taskId]);
            return array_map([$this, 'hydrateActivity'], $rows);
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['activity'] as $ev) {
            if (($ev['task_id'] ?? null) === $taskId) {
                $out[] = $this->hydrateActivity($ev);
            }
        }
        usort($out, static fn(array $a, array $b): int => strcmp((string)$b['created_at'], (string)$a['created_at']));
        return array_slice($out, 0, $limit);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listActivityByProject(string $projectId, int $limit = 50): array
    {
        $limit = max(1, min(200, $limit));
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_activity_events', ['project_id' => $projectId], ['sort' => ['created_at' => -1], 'limit' => $limit]);
            return array_map([$this, 'hydrateActivity'], $docs);
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll('SELECT * FROM pm_activity_events WHERE project_id = ? ORDER BY created_at DESC LIMIT ' . $limit, [$projectId]);
            return array_map([$this, 'hydrateActivity'], $rows);
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['activity'] as $ev) {
            if (($ev['project_id'] ?? '') === $projectId) {
                $out[] = $this->hydrateActivity($ev);
            }
        }
        usort($out, static fn(array $a, array $b): int => strcmp((string)$b['created_at'], (string)$a['created_at']));
        return array_slice($out, 0, $limit);
    }

    // ── Hydration & Helpers ──────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateComment(array $raw): array
    {
        $mentions = [];
        if (isset($raw['mentions']) && is_array($raw['mentions'])) {
            $mentions = array_values($raw['mentions']);
        } elseif (!empty($raw['mentions_json'])) {
            $dec = json_decode((string)$raw['mentions_json'], true);
            if (is_array($dec)) {
                $mentions = array_values($dec);
            }
        }
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'task_id' => (string)($raw['task_id'] ?? ''),
            'parent_comment_id' => isset($raw['parent_comment_id']) && $raw['parent_comment_id'] !== '' ? (string)$raw['parent_comment_id'] : null,
            'author_id' => (string)($raw['author_id'] ?? ''),
            'author_type' => (string)($raw['author_type'] ?? 'human'),
            'body_raw' => (string)($raw['body_raw'] ?? ''),
            'body_html' => (string)($raw['body_html'] ?? ''),
            'mentions' => $mentions,
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
            'deleted_at' => $raw['deleted_at'] ?? null,
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateAttachment(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'task_id' => (string)($raw['task_id'] ?? ''),
            'uploader_id' => (string)($raw['uploader_id'] ?? ''),
            'uploader_type' => (string)($raw['uploader_type'] ?? 'human'),
            'original_filename' => (string)($raw['original_filename'] ?? ''),
            'stored_filename' => (string)($raw['stored_filename'] ?? ''),
            'mime_type' => (string)($raw['mime_type'] ?? ''),
            'size_bytes' => (int)($raw['size_bytes'] ?? 0),
            'sha256_hash' => (string)($raw['sha256_hash'] ?? ''),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'deleted_at' => $raw['deleted_at'] ?? null,
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateNotification(array $raw): array
    {
        return [
            'id' => (string)($raw['id'] ?? ''),
            'recipient_id' => (string)($raw['recipient_id'] ?? ''),
            'recipient_type' => (string)($raw['recipient_type'] ?? 'human'),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'task_id' => isset($raw['task_id']) && $raw['task_id'] !== '' ? (string)$raw['task_id'] : null,
            'event_type' => (string)($raw['event_type'] ?? ''),
            'title' => (string)($raw['title'] ?? ''),
            'body' => isset($raw['body']) && $raw['body'] !== '' ? (string)$raw['body'] : null,
            'actor_id' => (string)($raw['actor_id'] ?? ''),
            'actor_type' => (string)($raw['actor_type'] ?? 'human'),
            'is_read' => (bool)($raw['is_read'] ?? false),
            'read_at' => $raw['read_at'] ?? null,
            'created_at' => (string)($raw['created_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateActivity(array $raw): array
    {
        $payload = [];
        if (isset($raw['payload']) && is_array($raw['payload'])) {
            $payload = $raw['payload'];
        } elseif (!empty($raw['payload_json'])) {
            $dec = json_decode((string)$raw['payload_json'], true);
            if (is_array($dec)) {
                $payload = $dec;
            }
        }
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'task_id' => isset($raw['task_id']) && $raw['task_id'] !== '' ? (string)$raw['task_id'] : null,
            'actor_id' => (string)($raw['actor_id'] ?? ''),
            'actor_type' => (string)($raw['actor_type'] ?? 'human'),
            'event_type' => (string)($raw['event_type'] ?? ''),
            'summary' => (string)($raw['summary'] ?? ''),
            'payload' => $payload,
            'created_at' => (string)($raw['created_at'] ?? ''),
        ];
    }

    private function useMongo(): bool
    {
        return $this->db !== null && !$this->db->isSql() && $this->db->isAlive();
    }

    private function useSql(): bool
    {
        return $this->db !== null && $this->db->isSql() && $this->db->isAlive();
    }

    private function ensureSqlTables(): void
    {
        if ($this->sqlTablesEnsured || !$this->useSql()) {
            return;
        }
        if ($this->db->getDriver() === 'sqlite') {
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_comments (id VARCHAR(64) PRIMARY KEY, project_id VARCHAR(64) NOT NULL, task_id VARCHAR(64) NOT NULL, parent_comment_id VARCHAR(64) NULL, author_id VARCHAR(64) NOT NULL, author_type VARCHAR(16) NOT NULL DEFAULT \'human\', body_raw TEXT NOT NULL, body_html TEXT NOT NULL, mentions_json TEXT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP, deleted_at TEXT NULL)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_attachments (id VARCHAR(64) PRIMARY KEY, project_id VARCHAR(64) NOT NULL, task_id VARCHAR(64) NOT NULL, uploader_id VARCHAR(64) NOT NULL, uploader_type VARCHAR(16) NOT NULL DEFAULT \'human\', original_filename VARCHAR(255) NOT NULL, stored_filename VARCHAR(128) NOT NULL, mime_type VARCHAR(120) NOT NULL, size_bytes INTEGER NOT NULL DEFAULT 0, sha256_hash VARCHAR(64) NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, deleted_at TEXT NULL)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_notifications (id VARCHAR(64) PRIMARY KEY, recipient_id VARCHAR(64) NOT NULL, recipient_type VARCHAR(16) NOT NULL DEFAULT \'human\', project_id VARCHAR(64) NOT NULL, task_id VARCHAR(64) NULL, event_type VARCHAR(48) NOT NULL, title VARCHAR(200) NOT NULL, body TEXT NULL, actor_id VARCHAR(64) NOT NULL, actor_type VARCHAR(16) NOT NULL DEFAULT \'human\', is_read INTEGER NOT NULL DEFAULT 0, read_at TEXT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_activity_events (id VARCHAR(64) PRIMARY KEY, project_id VARCHAR(64) NOT NULL, task_id VARCHAR(64) NULL, actor_id VARCHAR(64) NOT NULL, actor_type VARCHAR(16) NOT NULL DEFAULT \'human\', event_type VARCHAR(48) NOT NULL, summary VARCHAR(255) NOT NULL, payload_json TEXT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)');
        } else {
            $migrationFile = dirname(__DIR__, 2) . '/database/migrations/025_create_pm_collaboration_tables.sql';
            if (is_file($migrationFile)) {
                $sql = (string)file_get_contents($migrationFile);
                foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) {
                    if ($stmt !== '' && !str_starts_with($stmt, '--')) {
                        $this->db->execute($stmt);
                    }
                }
            }
        }
        $this->sqlTablesEnsured = true;
    }

    /**
     * @return array{comments: array<int, array<string, mixed>>, attachments: array<int, array<string, mixed>>, notifications: array<int, array<string, mixed>>, activity: array<int, array<string, mixed>>}
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . '/collab_store.json';
        if (!is_file($file)) {
            return ['comments' => [], 'attachments' => [], 'notifications' => [], 'activity' => []];
        }
        $dec = json_decode((string)file_get_contents($file), true);
        if (!is_array($dec)) {
            return ['comments' => [], 'attachments' => [], 'notifications' => [], 'activity' => []];
        }
        return [
            'comments' => is_array($dec['comments'] ?? null) ? $dec['comments'] : [],
            'attachments' => is_array($dec['attachments'] ?? null) ? $dec['attachments'] : [],
            'notifications' => is_array($dec['notifications'] ?? null) ? $dec['notifications'] : [],
            'activity' => is_array($dec['activity'] ?? null) ? $dec['activity'] : [],
        ];
    }

    /**
     * @param array<string, mixed> $store
     */
    private function saveFileStore(array $store): void
    {
        if (!is_dir($this->storeDir)) {
            @mkdir($this->storeDir, 0700, true);
        }
        @chmod($this->storeDir, 0700);
        $file = $this->storeDir . '/collab_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }
}
