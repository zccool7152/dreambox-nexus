<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Core\HttpClient;
use Nexus\Database\Database;

/**
 * Pillar 4: Collaboration, Real-Time Notifications (@mentions),
 * External Stakeholder Share Links, SSRF-Safe Webhooks & Weekly Portfolio Digest.
 *
 * Dual-Storage: MongoDB + SQL + 0700 Private File Fallback.
 * Compliance: PCI-DSS v4.0 / HIPAA / GDPR / SSRF-Hardened.
 */
class ShareAndNotifyService
{
    public const VALID_SCOPES = ['roadmap', 'status_report'];
    public const MIN_EXPIRY_DAYS = 1;
    public const MAX_EXPIRY_DAYS = 90;

    private ?Database $db;
    private string $storeDir;
    private CollaborationRepository $collabRepo;
    private HttpClient $httpClient;
    /** @var callable|null */
    private $webhookTransport;
    private bool $sqlTablesEnsured = false;

    public function __construct(
        ?Database $db = null,
        ?string $storeDir = null,
        ?CollaborationRepository $collabRepo = null,
        ?HttpClient $httpClient = null,
        ?callable $webhookTransport = null
    ) {
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
        $this->collabRepo = $collabRepo ?? new CollaborationRepository($db, $this->storeDir);
        $this->httpClient = $httpClient ?? new HttpClient(8, 3, false);
        $this->webhookTransport = $webhookTransport;
    }

    // ── Read-Only Stakeholder Share Links (pm_share_links) ───────────────────

    /**
     * Create an expiring tokenized read-only share link.
     * Returns the raw token ONCE; stores only hash('sha256', $token) at rest.
     *
     * @return array{share: array<string, mixed>, token: string}
     */
    public function createShareLink(
        string $projectId,
        string $createdBy,
        string $scope = 'roadmap',
        int $expiresInDays = 14,
        ?string $label = null
    ): array {
        $projectId = trim($projectId);
        if ($projectId === '') {
            throw new InvalidArgumentException('Project ID is required.');
        }

        $scope = strtolower(trim($scope));
        if (!in_array($scope, self::VALID_SCOPES, true)) {
            throw new InvalidArgumentException('Invalid share scope. Allowed: roadmap, status_report.');
        }

        if ($expiresInDays < self::MIN_EXPIRY_DAYS || $expiresInDays > self::MAX_EXPIRY_DAYS) {
            throw new InvalidArgumentException(
                sprintf('expires_in_days must be between %d and %d.', self::MIN_EXPIRY_DAYS, self::MAX_EXPIRY_DAYS)
            );
        }

        $cleanLabel = $label !== null ? substr(trim($label), 0, 120) : null;
        if ($cleanLabel === '') {
            $cleanLabel = null;
        }

        $rawToken = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $rawToken);
        $tokenPrefix = substr($rawToken, 0, 8);

        $nowTs = time();
        $now = gmdate('Y-m-d H:i:s', $nowTs);
        $expiresAt = gmdate('Y-m-d H:i:s', $nowTs + ($expiresInDays * 86400));

        $record = [
            'id' => 'shr_' . bin2hex(random_bytes(10)),
            'project_id' => $projectId,
            'token_hash' => $tokenHash,
            'token_prefix' => $tokenPrefix,
            'scope' => $scope,
            'label' => $cleanLabel,
            'created_by' => trim($createdBy) !== '' ? trim($createdBy) : 'system',
            'expires_at' => $expiresAt,
            'revoked_at' => null,
            'last_accessed_at' => null,
            'access_count' => 0,
            'created_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_share_links', $record);
        } elseif ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_share_links (id, project_id, token_hash, token_prefix, scope, label, created_by, expires_at, revoked_at, last_accessed_at, access_count, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $record['project_id'], $record['token_hash'], $record['token_prefix'],
                    $record['scope'], $record['label'], $record['created_by'], $record['expires_at'],
                    null, null, 0, $now,
                ]
            );
        } else {
            $store = $this->loadShareStore();
            $store['share_links'][] = $record;
            $this->saveShareStore($store);
        }

        return [
            'share' => $this->toPublicShareRecord($record),
            'token' => $rawToken,
        ];
    }

    /**
     * List share links for a project (never returns token_hash).
     *
     * @return array<int, array<string, mixed>>
     */
    public function listShareLinks(string $projectId, bool $includeRevoked = false): array
    {
        $projectId = trim($projectId);
        if ($projectId === '') {
            return [];
        }

        $rows = [];
        if ($this->useMongo()) {
            $filter = ['project_id' => $projectId];
            if (!$includeRevoked) {
                $filter['revoked_at'] = null;
            }
            $rows = $this->db->mongoFind('pm_share_links', $filter, ['sort' => ['created_at' => -1]]);
        } elseif ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_share_links WHERE project_id = ?';
            if (!$includeRevoked) {
                $sql .= ' AND revoked_at IS NULL';
            }
            $sql .= ' ORDER BY created_at DESC';
            $rows = $this->db->fetchAll($sql, [$projectId]);
        } else {
            $store = $this->loadShareStore();
            foreach ($store['share_links'] as $r) {
                if (($r['project_id'] ?? '') !== $projectId) {
                    continue;
                }
                if (!$includeRevoked && ($r['revoked_at'] ?? null) !== null) {
                    continue;
                }
                $rows[] = $r;
            }
            usort($rows, static fn(array $a, array $b): int => strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? '')));
        }

        return array_map([$this, 'toPublicShareRecord'], $rows);
    }

    /**
     * Revoke an active share link for a project.
     */
    public function revokeShareLink(string $projectId, string $shareId): bool
    {
        $projectId = trim($projectId);
        $shareId = trim($shareId);
        if ($projectId === '' || $shareId === '') {
            return false;
        }

        $now = gmdate('Y-m-d H:i:s');

        if ($this->useMongo()) {
            return $this->db->mongoUpdate(
                'pm_share_links',
                ['id' => $shareId, 'project_id' => $projectId, 'revoked_at' => null],
                ['$set' => ['revoked_at' => $now]]
            ) > 0;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute(
                'UPDATE pm_share_links SET revoked_at = ? WHERE id = ? AND project_id = ? AND revoked_at IS NULL',
                [$now, $shareId, $projectId]
            ) > 0;
        }

        $store = $this->loadShareStore();
        foreach ($store['share_links'] as &$r) {
            if (($r['id'] ?? '') === $shareId && ($r['project_id'] ?? '') === $projectId && ($r['revoked_at'] ?? null) === null) {
                $r['revoked_at'] = $now;
                $this->saveShareStore($store);
                return true;
            }
        }
        unset($r);
        return false;
    }

    /**
     * Validate a raw share token using SHA-256 lookup + constant-time hash comparison,
     * checking revocation and expiration.
     *
     * @return array<string, mixed>|null
     */
    public function validateShareToken(string $rawToken, bool $recordAccess = true): ?array
    {
        $rawToken = trim($rawToken);
        if ($rawToken === '' || strlen($rawToken) < 32 || strlen($rawToken) > 128 || !ctype_xdigit($rawToken)) {
            return null;
        }

        $tokenHash = hash('sha256', $rawToken);
        $now = gmdate('Y-m-d H:i:s');
        $found = null;

        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_share_links', ['token_hash' => $tokenHash]);
            if ($doc !== null) {
                $found = $doc;
            }
        } elseif ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_share_links WHERE token_hash = ?', [$tokenHash]);
            if ($row !== null) {
                $found = $row;
            }
        } else {
            $store = $this->loadShareStore();
            foreach ($store['share_links'] as $r) {
                if (isset($r['token_hash']) && hash_equals((string)$r['token_hash'], $tokenHash)) {
                    $found = $r;
                    break;
                }
            }
        }

        if ($found === null || !hash_equals((string)($found['token_hash'] ?? ''), $tokenHash)) {
            return null;
        }

        if (($found['revoked_at'] ?? null) !== null && (string)$found['revoked_at'] !== '') {
            return null;
        }

        $expiresAt = (string)($found['expires_at'] ?? '');
        if ($expiresAt === '' || strcmp($expiresAt, $now) <= 0) {
            return null;
        }

        if ($recordAccess) {
            $newCount = ((int)($found['access_count'] ?? 0)) + 1;
            $found['access_count'] = $newCount;
            $found['last_accessed_at'] = $now;
            $this->recordShareAccess((string)$found['id'], $now, $newCount);
        }

        return $this->toPublicShareRecord($found);
    }

    /**
     * Build a strictly sanitized, stakeholder-safe read-only payload for shared views.
     * Never exposes internal comments, PII, emails, credentials, or private project settings.
     *
     * @param array<string, mixed> $project
     * @param array<int, array<string, mixed>> $tasks
     * @param array<int, array<string, mixed>> $milestones
     * @param array<int, string> $criticalPathIds
     * @return array<string, mixed>
     */
    public function buildSanitizedSharedPayload(
        array $project,
        array $tasks,
        array $milestones,
        string $scope = 'roadmap',
        array $criticalPathIds = []
    ): array {
        $todayIso = gmdate('Y-m-d');
        $criticalSet = array_fill_keys($criticalPathIds, true);

        $totalTasks = count($tasks);
        $doneTasks = 0;
        $inProgressTasks = 0;
        $blockedTasks = 0;
        $overdueTasks = 0;
        $progressSum = 0;

        $safeTasks = [];
        foreach ($tasks as $t) {
            $status = (string)($t['status_slug'] ?? 'backlog');
            $pct = max(0, min(100, (int)($t['progress_pct'] ?? ($status === 'done' ? 100 : 0))));
            $dueIso = !empty($t['due_date']) ? substr((string)$t['due_date'], 0, 10) : null;
            $startIso = !empty($t['start_date']) ? substr((string)$t['start_date'], 0, 10) : null;

            if ($status === 'done') {
                $doneTasks++;
            } elseif ($status === 'in_progress' || $status === 'in_review') {
                $inProgressTasks++;
            } elseif ($status === 'blocked') {
                $blockedTasks++;
            }
            if ($status !== 'done' && $dueIso !== null && strcmp($dueIso, $todayIso) < 0) {
                $overdueTasks++;
            }
            $progressSum += $pct;

            $tid = (string)($t['id'] ?? '');
            $safeTasks[] = [
                'task_key' => (string)($t['task_key'] ?? ''),
                'title' => $this->redactPii((string)($t['title'] ?? '')),
                'status_slug' => $status,
                'priority' => (string)($t['priority'] ?? 'medium'),
                'start_date' => $startIso,
                'due_date' => $dueIso,
                'progress_pct' => $pct,
                'is_milestone' => !empty($t['is_milestone']),
                'is_critical' => isset($criticalSet[$tid]),
            ];
        }

        $safeMilestones = [];
        foreach ($milestones as $m) {
            $safeMilestones[] = [
                'title' => $this->redactPii((string)($m['title'] ?? '')),
                'description' => $this->redactPii((string)($m['description'] ?? '')),
                'status' => (string)($m['status'] ?? 'open'),
                'start_date' => !empty($m['start_date']) ? substr((string)$m['start_date'], 0, 10) : null,
                'due_date' => !empty($m['due_date']) ? substr((string)$m['due_date'], 0, 10) : null,
                'progress_pct' => max(0, min(100, (int)($m['progress_pct'] ?? 0))),
            ];
        }

        $overallPct = $totalTasks > 0 ? (int)round($progressSum / $totalTasks) : 0;
        $health = 'green';
        if ($overdueTasks >= 5 || $blockedTasks >= 3) {
            $health = 'red';
        } elseif ($overdueTasks > 0 || $blockedTasks > 0) {
            $health = 'amber';
        }

        return [
            'scope' => in_array($scope, self::VALID_SCOPES, true) ? $scope : 'roadmap',
            'generated_at' => gmdate('Y-m-d H:i:s'),
            'project' => [
                'project_key' => (string)($project['project_key'] ?? ''),
                'name' => $this->redactPii((string)($project['name'] ?? '')),
                'status' => (string)($project['status'] ?? 'active'),
            ],
            'summary' => [
                'health' => $health,
                'tasks_total' => $totalTasks,
                'tasks_done' => $doneTasks,
                'tasks_in_progress' => $inProgressTasks,
                'tasks_blocked' => $blockedTasks,
                'tasks_overdue' => $overdueTasks,
                'progress_pct' => $overallPct,
                'milestones_total' => count($safeMilestones),
            ],
            'milestones' => $safeMilestones,
            'tasks' => $safeTasks,
        ];
    }

    // ── In-App Notifications & @mentions (pm_notifications) ──────────────────

    /**
     * Extract unique @mention handles from comment/message text while ignoring email addresses.
     *
     * @return array<int, string>
     */
    public function extractMentions(string $text): array
    {
        if (trim($text) === '') {
            return [];
        }
        $matches = [];
        preg_match_all('/(?<![A-Za-z0-9._%+-])@([A-Za-z0-9][A-Za-z0-9._-]{1,63})\b/', $text, $matches);
        if (empty($matches[1])) {
            return [];
        }

        $unique = [];
        foreach ($matches[1] as $handle) {
            $norm = strtolower(trim((string)$handle, '._-'));
            if ($norm !== '' && !in_array($norm, $unique, true)) {
                $unique[] = $norm;
            }
        }
        return $unique;
    }

    /**
     * Persist an in-app notification for a user in pm_notifications.
     *
     * @return array<string, mixed>
     */
    public function notifyUser(
        string $userId,
        string $projectId,
        ?string $taskId,
        string $type,
        string $title,
        string $body,
        string $actorId = 'system',
        string $actorType = 'system'
    ): array {
        $userId = trim($userId);
        if ($userId === '') {
            throw new InvalidArgumentException('Recipient userId is required.');
        }

        return $this->collabRepo->createNotification([
            'recipient_id' => $userId,
            'recipient_type' => 'human',
            'project_id' => trim($projectId),
            'task_id' => ($taskId !== null && trim($taskId) !== '') ? trim($taskId) : null,
            'event_type' => substr(trim($type) !== '' ? trim($type) : 'mention', 0, 48),
            'title' => substr(trim($title), 0, 200),
            'body' => substr(trim($body), 0, 1000),
            'actor_id' => trim($actorId) !== '' ? trim($actorId) : 'system',
            'actor_type' => in_array($actorType, ['human', 'agent', 'system'], true) ? $actorType : 'system',
        ]);
    }

    /**
     * List notifications for a user along with total unread count.
     *
     * @return array{notifications: array<int, array<string, mixed>>, unread_count: int}
     */
    public function listForUser(string $userId, bool $unreadOnly = false, int $limit = 50): array
    {
        $userId = trim($userId);
        if ($userId === '') {
            return ['notifications' => [], 'unread_count' => 0];
        }

        $items = $this->collabRepo->listNotificationsByRecipient($userId, $unreadOnly, $limit);
        $unreadItems = $this->collabRepo->listNotificationsByRecipient($userId, true, 200);

        return [
            'notifications' => $items,
            'unread_count' => count($unreadItems),
        ];
    }

    /**
     * Mark a single notification or all unread notifications for a user as read.
     */
    public function markRead(string $userId, ?string $notificationId = null): int
    {
        $userId = trim($userId);
        if ($userId === '') {
            return 0;
        }

        if ($notificationId !== null && trim($notificationId) !== '') {
            return $this->collabRepo->markNotificationRead(trim($notificationId), $userId) ? 1 : 0;
        }

        return $this->collabRepo->markAllNotificationsRead($userId);
    }

    // ── SSRF-Safe Outbound Webhook / Slack / Discord Dispatcher ──────────────

    /**
     * Strictly validate an outbound webhook URL against SSRF.
     * Enforces https:// and rejects loopback, private, link-local, CGNAT, and reserved IP ranges.
     *
     * @return array{url: string, host: string, port: int, ips: array<int, string>}
     */
    public function validateWebhookUrl(string $url, bool $resolveDns = true): array
    {
        $url = trim($url);
        if ($url === '' || strlen($url) > 2048 || preg_match('/[\r\n\0\s]/', $url)) {
            throw new InvalidArgumentException('Webhook URL is invalid or contains illegal characters.');
        }

        $parts = parse_url($url);
        if (!is_array($parts)) {
            throw new InvalidArgumentException('Malformed webhook URL.');
        }

        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        if ($scheme !== 'https') {
            throw new InvalidArgumentException('SSRF guard: Webhook URL must use https://.');
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new InvalidArgumentException('SSRF guard: Embedded credentials in webhook URL are forbidden.');
        }

        $host = strtolower(trim((string)($parts['host'] ?? ''), '[]'));
        if ($host === '') {
            throw new InvalidArgumentException('Webhook URL must specify a host.');
        }

        $blockedHosts = ['localhost', 'localhost.localdomain', 'metadata.google.internal', 'metadata'];
        if (
            in_array($host, $blockedHosts, true)
            || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.local')
            || str_ends_with($host, '.internal')
        ) {
            throw new InvalidArgumentException('SSRF guard: Local or internal hostnames are forbidden.');
        }

        $port = isset($parts['port']) ? (int)$parts['port'] : 443;
        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException('Invalid webhook URL port.');
        }

        $ips = [];
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $ips[] = $host;
        } elseif ($resolveDns) {
            $recordsA = @dns_get_record($host, DNS_A);
            if (is_array($recordsA)) {
                foreach ($recordsA as $rec) {
                    if (!empty($rec['ip'])) {
                        $ips[] = (string)$rec['ip'];
                    }
                }
            }
            $recordsAAAA = @dns_get_record($host, DNS_AAAA);
            if (is_array($recordsAAAA)) {
                foreach ($recordsAAAA as $rec) {
                    if (!empty($rec['ipv6'])) {
                        $ips[] = (string)$rec['ipv6'];
                    }
                }
            }
            if ($ips === []) {
                $fallback = @gethostbynamel($host);
                if (is_array($fallback)) {
                    $ips = $fallback;
                }
            }
            if ($ips === []) {
                throw new InvalidArgumentException('SSRF guard: Unable to resolve webhook host.');
            }
        }

        foreach ($ips as $ip) {
            if (!$this->isPublicIp($ip)) {
                throw new InvalidArgumentException('SSRF guard: Private, loopback, link-local, or reserved IP addresses are forbidden.');
            }
        }

        return [
            'url' => $url,
            'host' => $host,
            'port' => $port,
            'ips' => array_values(array_unique($ips)),
        ];
    }

    /**
     * Format a PII-free outbound payload for Slack, Discord, or generic JSON webhooks.
     *
     * @param array<string, mixed> $meta
     * @return array<string, mixed>
     */
    public function formatWebhookPayload(
        string $provider,
        string $eventType,
        string $title,
        string $summary,
        array $meta = []
    ): array {
        $provider = strtolower(trim($provider));
        $cleanTitle = $this->redactPii($title);
        $cleanSummary = $this->redactPii($summary);
        $safeMeta = $this->sanitizeMeta($meta);
        $timestamp = gmdate('Y-m-d\TH:i:s\Z');

        if ($provider === 'slack') {
            $fields = [];
            foreach ($safeMeta as $k => $v) {
                $fields[] = [
                    'type' => 'mrkdwn',
                    'text' => '*' . $k . ':* ' . (is_scalar($v) ? (string)$v : (string)json_encode($v)),
                ];
            }
            $blocks = [
                [
                    'type' => 'header',
                    'text' => ['type' => 'plain_text', 'text' => substr($cleanTitle, 0, 150)],
                ],
                [
                    'type' => 'section',
                    'text' => ['type' => 'mrkdwn', 'text' => substr($cleanSummary, 0, 2500)],
                ],
            ];
            if ($fields !== []) {
                $blocks[] = ['type' => 'section', 'fields' => array_slice($fields, 0, 10)];
            }
            return [
                'text' => $cleanTitle . ' — ' . $cleanSummary,
                'blocks' => $blocks,
            ];
        }

        if ($provider === 'discord') {
            $fields = [];
            foreach ($safeMeta as $k => $v) {
                $fields[] = [
                    'name' => substr((string)$k, 0, 64),
                    'value' => substr(is_scalar($v) ? (string)$v : (string)json_encode($v), 0, 256),
                    'inline' => true,
                ];
            }
            return [
                'content' => substr($cleanTitle, 0, 200),
                'embeds' => [[
                    'title' => substr($cleanTitle, 0, 256),
                    'description' => substr($cleanSummary, 0, 2048),
                    'timestamp' => $timestamp,
                    'fields' => array_slice($fields, 0, 10),
                ]],
            ];
        }

        return [
            'event' => trim($eventType) !== '' ? trim($eventType) : 'pm.notification',
            'title' => $cleanTitle,
            'summary' => $cleanSummary,
            'meta' => $safeMeta,
            'timestamp' => $timestamp,
        ];
    }

    /**
     * Validate URL against SSRF, scrub PII from payload, and dispatch outbound webhook.
     *
     * @param array<string, mixed> $meta
     * @return array<string, mixed>
     */
    public function dispatchWebhook(
        string $url,
        string $provider,
        string $eventType,
        string $title,
        string $summary,
        array $meta = [],
        bool $resolveDns = true
    ): array {
        $validated = $this->validateWebhookUrl($url, $resolveDns);
        $payload = $this->formatWebhookPayload($provider, $eventType, $title, $summary, $meta);
        $json = (string)json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $headers = [
            'Content-Type' => 'application/json; charset=UTF-8',
            'User-Agent' => 'Dreambox-Nexus-PM/1.0',
        ];

        if ($this->webhookTransport !== null) {
            $res = ($this->webhookTransport)($validated['url'], $headers, $json, $payload);
            $status = (int)($res['status'] ?? 200);
            return [
                'ok' => $status >= 200 && $status < 300,
                'status' => $status,
                'provider' => strtolower(trim($provider)),
                'payload' => $payload,
            ];
        }

        $res = $this->httpClient->post($validated['url'], $json, $headers);
        $status = (int)($res['status'] ?? 0);
        return [
            'ok' => $status >= 200 && $status < 300,
            'status' => $status,
            'provider' => strtolower(trim($provider)),
            'payload' => $payload,
        ];
    }

    /**
     * Scrub common PII and secret patterns from outbound strings.
     */
    public function redactPii(string $text): string
    {
        if ($text === '') {
            return '';
        }
        // Emails
        $text = (string)preg_replace('/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/', '[REDACTED_EMAIL]', $text);
        // US SSN
        $text = (string)preg_replace('/\b\d{3}-\d{2}-\d{4}\b/', '[REDACTED_SSN]', $text);
        // Phone numbers (US/intl 10+ digits with separators)
        $text = (string)preg_replace('/(?<!\d)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)/', '[REDACTED_PHONE]', $text);
        // Bearer / API keys / Nexus PM & webhook secrets
        $text = (string)preg_replace('/\b(?:Bearer\s+[A-Za-z0-9._-]{16,}|(?:sk|pk|tok|key|nxpm|whsec)_[A-Za-z0-9_-]{12,})\b/i', '[REDACTED_SECRET]', $text);
        return $text;
    }

    // ── Weekly Portfolio Health Digest Builder ───────────────────────────────

    /**
     * Build a concise executive Weekly Portfolio Health Digest (Markdown + JSON)
     * from PlanningService::buildPortfolioOverview() output.
     *
     * @param array<string, mixed> $portfolioOverview
     * @return array<string, mixed>
     */
    public function buildWeeklyDigest(array $portfolioOverview): array
    {
        $totals = is_array($portfolioOverview['totals'] ?? null) ? $portfolioOverview['totals'] : [];
        $projects = is_array($portfolioOverview['projects'] ?? null) ? $portfolioOverview['projects'] : [];
        $generatedAt = (string)($portfolioOverview['generated_at'] ?? gmdate('Y-m-d H:i:s'));

        $projCount = (int)($totals['projects'] ?? count($projects));
        $green = (int)($totals['green'] ?? 0);
        $amber = (int)($totals['amber'] ?? 0);
        $red = (int)($totals['red'] ?? 0);
        $tasksTotal = (int)($totals['tasks_total'] ?? 0);
        $tasksDone = (int)($totals['tasks_done'] ?? 0);
        $overdueTotal = (int)($totals['overdue_total'] ?? 0);
        $budgetUsd = round((float)($totals['budget_usd'] ?? 0.0), 2);
        $actualCostUsd = round((float)($totals['actual_cost_usd'] ?? 0.0), 2);
        $completionPct = $tasksTotal > 0 ? (int)round(($tasksDone / $tasksTotal) * 100) : 0;
        $budgetUtilPct = $budgetUsd > 0 ? (int)round(($actualCostUsd / $budgetUsd) * 100) : 0;

        $atRiskProjects = [];
        $overdueHighlights = [];
        $budgetAlerts = [];

        foreach ($projects as $p) {
            $key = (string)($p['project_key'] ?? '');
            $name = $this->redactPii((string)($p['name'] ?? ''));
            $health = strtolower((string)($p['health'] ?? 'green'));
            $overdue = (int)($p['overdue_count'] ?? 0);
            $blocked = (int)($p['blocked_count'] ?? 0);
            $pBudget = round((float)($p['budget_usd'] ?? 0.0), 2);
            $pActual = round((float)($p['actual_cost_usd'] ?? 0.0), 2);
            $pVariance = round($pBudget - $pActual, 2);

            if ($health === 'red' || $health === 'amber') {
                $atRiskProjects[] = [
                    'project_id' => (string)($p['project_id'] ?? ''),
                    'project_key' => $key,
                    'name' => $name,
                    'health' => $health,
                    'progress_pct' => (int)($p['progress_pct'] ?? 0),
                    'overdue_count' => $overdue,
                    'blocked_count' => $blocked,
                ];
            }

            if ($overdue > 0) {
                $overdueHighlights[] = [
                    'project_key' => $key,
                    'name' => $name,
                    'overdue_count' => $overdue,
                    'blocked_count' => $blocked,
                    'health' => $health,
                ];
            }

            if ($pBudget > 0 && $pActual >= $pBudget * 0.85) {
                $util = (int)round(($pActual / $pBudget) * 100);
                $budgetAlerts[] = [
                    'project_key' => $key,
                    'name' => $name,
                    'severity' => $pActual > $pBudget ? 'over_budget' : 'warning',
                    'budget_usd' => $pBudget,
                    'actual_cost_usd' => $pActual,
                    'variance_usd' => $pVariance,
                    'utilization_pct' => $util,
                ];
            }
        }

        // Also include explicit critical_overdue_items if supplied by caller
        if (is_array($portfolioOverview['critical_overdue_items'] ?? null)) {
            foreach ($portfolioOverview['critical_overdue_items'] as $ci) {
                $overdueHighlights[] = [
                    'task_key' => (string)($ci['task_key'] ?? ''),
                    'title' => $this->redactPii((string)($ci['title'] ?? '')),
                    'due_date' => (string)($ci['due_date'] ?? ''),
                    'is_critical' => true,
                ];
            }
        }

        $weekLabel = 'Week of ' . gmdate('Y-m-d', strtotime('monday this week') ?: time());

        $mdLines = [];
        $mdLines[] = '# Weekly Portfolio Health Digest (' . $weekLabel . ')';
        $mdLines[] = '';
        $mdLines[] = sprintf(
            '- **Portfolio RAG:** %d Green | %d Amber | %d Red (%d total projects)',
            $green,
            $amber,
            $red,
            $projCount
        );
        $mdLines[] = sprintf(
            '- **Delivery Progress:** %d/%d tasks completed (%d%%) | %d overdue',
            $tasksDone,
            $tasksTotal,
            $completionPct,
            $overdueTotal
        );
        $mdLines[] = sprintf(
            '- **Budget Burn:** $%s / $%s (%d%% utilized)',
            number_format($actualCostUsd, 2),
            number_format($budgetUsd, 2),
            $budgetUtilPct
        );

        if ($overdueHighlights !== []) {
            $mdLines[] = '';
            $mdLines[] = '## Overdue & Critical-Path Attention';
            foreach ($overdueHighlights as $ov) {
                if (isset($ov['task_key'])) {
                    $mdLines[] = sprintf('- **[CRITICAL] %s** %s (Due: %s)', $ov['task_key'], $ov['title'], $ov['due_date']);
                } else {
                    $mdLines[] = sprintf(
                        '- **[%s] %s (%s):** %d overdue, %d blocked',
                        strtoupper((string)$ov['health']),
                        $ov['name'],
                        $ov['project_key'],
                        (int)$ov['overdue_count'],
                        (int)$ov['blocked_count']
                    );
                }
            }
        }

        if ($budgetAlerts !== []) {
            $mdLines[] = '';
            $mdLines[] = '## Budget Alerts';
            foreach ($budgetAlerts as $ba) {
                $tag = $ba['severity'] === 'over_budget' ? 'OVER BUDGET' : 'WARNING';
                $mdLines[] = sprintf(
                    '- **[%s] %s (%s):** $%s spent vs $%s budget (%d%%)',
                    $tag,
                    $ba['name'],
                    $ba['project_key'],
                    number_format((float)$ba['actual_cost_usd'], 2),
                    number_format((float)$ba['budget_usd'], 2),
                    (int)$ba['utilization_pct']
                );
            }
        }

        if ($overdueHighlights === [] && $budgetAlerts === []) {
            $mdLines[] = '';
            $mdLines[] = '_All projects are currently on schedule and within budget thresholds._';
        }

        return [
            'generated_at' => $generatedAt,
            'week_label' => $weekLabel,
            'summary' => [
                'projects' => $projCount,
                'green' => $green,
                'amber' => $amber,
                'red' => $red,
                'tasks_total' => $tasksTotal,
                'tasks_done' => $tasksDone,
                'completion_pct' => $completionPct,
                'overdue_total' => $overdueTotal,
                'budget_usd' => $budgetUsd,
                'actual_cost_usd' => $actualCostUsd,
                'budget_utilization_pct' => $budgetUtilPct,
            ],
            'at_risk_projects' => $atRiskProjects,
            'overdue_items' => $overdueHighlights,
            'budget_alerts' => $budgetAlerts,
            'markdown' => implode("\n", $mdLines),
        ];
    }

    // ── Internal Storage & Security Helpers ──────────────────────────────────

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function toPublicShareRecord(array $raw): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $expiresAt = (string)($raw['expires_at'] ?? '');
        $revokedAt = isset($raw['revoked_at']) && $raw['revoked_at'] !== '' ? (string)$raw['revoked_at'] : null;
        $isExpired = $expiresAt !== '' && strcmp($expiresAt, $now) <= 0;
        $isActive = $revokedAt === null && !$isExpired;

        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'token_prefix' => (string)($raw['token_prefix'] ?? ''),
            'scope' => (string)($raw['scope'] ?? 'roadmap'),
            'label' => isset($raw['label']) && $raw['label'] !== '' ? (string)$raw['label'] : null,
            'created_by' => (string)($raw['created_by'] ?? ''),
            'expires_at' => $expiresAt,
            'revoked_at' => $revokedAt,
            'last_accessed_at' => isset($raw['last_accessed_at']) && $raw['last_accessed_at'] !== '' ? (string)$raw['last_accessed_at'] : null,
            'access_count' => (int)($raw['access_count'] ?? 0),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'is_expired' => $isExpired,
            'is_active' => $isActive,
        ];
    }

    private function recordShareAccess(string $shareId, string $now, int $newCount): void
    {
        if ($this->useMongo()) {
            $this->db->mongoUpdate('pm_share_links', ['id' => $shareId], ['$set' => ['last_accessed_at' => $now, 'access_count' => $newCount]]);
            return;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute('UPDATE pm_share_links SET last_accessed_at = ?, access_count = ? WHERE id = ?', [$now, $newCount, $shareId]);
            return;
        }
        $store = $this->loadShareStore();
        foreach ($store['share_links'] as &$r) {
            if (($r['id'] ?? '') === $shareId) {
                $r['last_accessed_at'] = $now;
                $r['access_count'] = $newCount;
                $this->saveShareStore($store);
                break;
            }
        }
        unset($r);
    }

    /**
     * Check whether an IPv4 or IPv6 address is globally routable (not private/loopback/link-local/reserved).
     */
    private function isPublicIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        // Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
        if (stripos($ip, '::ffff:') === 0) {
            $mappedV4 = substr($ip, 7);
            if (filter_var($mappedV4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                $ip = $mappedV4;
            }
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        // Extra explicit guard for CGNAT (100.64.0.0/10) and IPv4 link-local / loopback / zero
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $long = ip2long($ip);
            if ($long === false) {
                return false;
            }
            $uLong = (int)sprintf('%u', $long);
            // 100.64.0.0/10 (Carrier-Grade NAT)
            if ($uLong >= 0x64400000 && $uLong <= 0x647FFFFF) {
                return false;
            }
            // 169.254.0.0/16 (Link-Local / Cloud Metadata)
            if ($uLong >= 0xA9FE0000 && $uLong <= 0xA9FEFFFF) {
                return false;
            }
            // 127.0.0.0/8 (Loopback)
            if ($uLong >= 0x7F000000 && $uLong <= 0x7FFFFFFF) {
                return false;
            }
        }

        return true;
    }

    /**
     * Strip sensitive keys and scrub PII from metadata maps before outbound webhook dispatch.
     *
     * @param array<string, mixed> $meta
     * @return array<string, mixed>
     */
    private function sanitizeMeta(array $meta): array
    {
        $blockedKeys = ['email', 'phone', 'ssn', 'password', 'passwd', 'token', 'secret', 'api_key', 'authorization', 'cookie', 'credit_card'];
        $clean = [];
        foreach ($meta as $k => $v) {
            $lk = strtolower((string)$k);
            $isBlocked = false;
            foreach ($blockedKeys as $bk) {
                if (str_contains($lk, $bk)) {
                    $isBlocked = true;
                    break;
                }
            }
            if ($isBlocked) {
                continue;
            }
            if (is_string($v)) {
                $clean[$k] = $this->redactPii($v);
            } elseif (is_scalar($v) || $v === null) {
                $clean[$k] = $v;
            } elseif (is_array($v)) {
                $clean[$k] = $this->sanitizeMeta($v);
            }
        }
        return $clean;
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
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_share_links (
                    id VARCHAR(64) PRIMARY KEY,
                    project_id VARCHAR(64) NOT NULL,
                    token_hash VARCHAR(64) NOT NULL UNIQUE,
                    token_prefix VARCHAR(16) NOT NULL,
                    scope VARCHAR(32) NOT NULL DEFAULT \'roadmap\',
                    label VARCHAR(120) NULL,
                    created_by VARCHAR(64) NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked_at TEXT NULL,
                    last_accessed_at TEXT NULL,
                    access_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )'
            );
        } else {
            $this->db->execute(
                'CREATE TABLE IF NOT EXISTS pm_share_links (
                    id VARCHAR(64) PRIMARY KEY,
                    project_id VARCHAR(64) NOT NULL,
                    token_hash CHAR(64) NOT NULL UNIQUE,
                    token_prefix VARCHAR(16) NOT NULL,
                    scope VARCHAR(32) NOT NULL DEFAULT \'roadmap\',
                    label VARCHAR(120) NULL,
                    created_by VARCHAR(64) NOT NULL,
                    expires_at DATETIME NOT NULL,
                    revoked_at DATETIME NULL,
                    last_accessed_at DATETIME NULL,
                    access_count INT NOT NULL DEFAULT 0,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_pm_share_project (project_id),
                    INDEX idx_pm_share_expires (expires_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
            );
        }
        $this->sqlTablesEnsured = true;
    }

    /**
     * @return array{share_links: array<int, array<string, mixed>>}
     */
    private function loadShareStore(): array
    {
        $file = $this->storeDir . '/share_links_store.json';
        if (!is_file($file)) {
            return ['share_links' => []];
        }
        $dec = json_decode((string)file_get_contents($file), true);
        if (!is_array($dec)) {
            return ['share_links' => []];
        }
        return [
            'share_links' => is_array($dec['share_links'] ?? null) ? $dec['share_links'] : [],
        ];
    }

    /**
     * @param array{share_links: array<int, array<string, mixed>>} $store
     */
    private function saveShareStore(array $store): void
    {
        if (!is_dir($this->storeDir)) {
            @mkdir($this->storeDir, 0700, true);
        }
        @chmod($this->storeDir, 0700);
        $file = $this->storeDir . '/share_links_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }
}
