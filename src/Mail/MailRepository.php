<?php
declare(strict_types=1);

namespace Nexus\Mail;

use InvalidArgumentException;
use Nexus\Core\Env;
use Nexus\Crypto\Crypto;
use Nexus\Database\Database;
use Nexus\Security\DataMasker;
use RuntimeException;

/**
 * Hybrid Webmail Repository (MongoDB + SQL + Atomic JSON Store Fallback)
 *
 * Manages per-user mailbox claims (@MAIL_DOMAIN / nexus.local fallback) and
 * AES-256-GCM encrypted message storage across folders (inbox, starred, sent, drafts, trash).
 */
class MailRepository
{
    private ?Database $db;
    private string $storeDir;
    private static bool $mongoIndexesEnsured = false;

    public const VALID_FOLDERS = ['inbox', 'starred', 'sent', 'drafts', 'archive', 'trash'];

    public static function isCustomFolder(string $folder): bool
    {
        return (bool)preg_match('/^folder:fld_[a-f0-9]{12,24}$/', $folder);
    }

    public static function isValidFolder(string $folder): bool
    {
        return in_array($folder, self::VALID_FOLDERS, true) || self::isCustomFolder($folder);
    }

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $configuredDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/mail'), '/');
        $this->storeDir = $this->resolveStoreDir($configuredDir);
    }

    /**
     * Resolve a strictly 0700 writable mail store directory for the current process UID.
     */
    private function resolveStoreDir(string $configuredDir): string
    {
        if ($this->isOwnedWritableDir($configuredDir)) {
            return $configuredDir;
        }

        return $this->ensureFallbackStoreDir();
    }

    private function ensureFallbackStoreDir(): string
    {
        $uid = function_exists('posix_geteuid') ? (string)posix_geteuid() : 'default';
        $fallbackDir = rtrim(sys_get_temp_dir(), '/') . '/nexus_mail_' . $uid;
        if (is_link($fallbackDir)) {
            throw new RuntimeException('Insecure symlink detected in fallback mail store directory.');
        }
        if (!is_dir($fallbackDir)) {
            @mkdir($fallbackDir, 0700, true);
        }
        if (function_exists('posix_geteuid')) {
            $owner = @fileowner($fallbackDir);
            if ($owner !== false && $owner !== posix_geteuid()) {
                throw new RuntimeException('Fallback mail store directory is not owned by the current process user.');
            }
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

        $probe = $dir . '/.nx_write_probe_' . getmypid();
        $ok = @file_put_contents($probe, '1', LOCK_EX);
        if ($ok === false) {
            return false;
        }
        @unlink($probe);

        // If messages.json already exists in this dir, ensure the current UID can also write it
        $existingMessages = $dir . '/messages.json';
        if (is_file($existingMessages)) {
            $h = @fopen($existingMessages, 'r+');
            if ($h === false) {
                return false;
            }
            @fclose($h);
        }

        return true;
    }

    /**
     * Resolve internal comms domain (always retained for intra-Nexus email).
     */
    public static function getInternalDomain(): string
    {
        $raw = strtolower(trim((string)Env::get('MAIL_INTERNAL_DOMAIN', 'nexus.local'), " \t\n\r\0\x0B@"));
        if ($raw === '' || !preg_match('/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/', $raw)) {
            return 'nexus.local';
        }
        return $raw;
    }

    /**
     * Resolve public/external domain (e.g. example.com), returning null when only internal domain is configured.
     */
    public static function getPublicDomain(): ?string
    {
        $explicit = strtolower(trim((string)Env::get('MAIL_PUBLIC_DOMAIN', ''), " \t\n\r\0\x0B@"));
        $internal = self::getInternalDomain();
        if ($explicit !== '' && preg_match('/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/', $explicit) && $explicit !== $internal) {
            return $explicit;
        }
        $fallback = strtolower(trim((string)Env::get('MAIL_DOMAIN', ''), " \t\n\r\0\x0B@"));
        if ($fallback !== '' && preg_match('/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/', $fallback) && $fallback !== $internal) {
            return $fallback;
        }
        return null;
    }

    /**
     * Resolve configured primary email domain from MAIL_DOMAIN in .env, defaulting cleanly to nexus.local.
     */
    public static function getMailDomain(): string
    {
        $raw = strtolower(trim((string)Env::get('MAIL_DOMAIN', ''), " \t\n\r\0\x0B@"));
        if ($raw === '' || !preg_match('/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/', $raw)) {
            return self::getInternalDomain();
        }
        return $raw;
    }

    public static function normalizeLocalPart(string $input): string
    {
        $raw = strtolower(trim($input));
        if (str_contains($raw, '@')) {
            $raw = (string)strstr($raw, '@', true);
        }
        return trim($raw);
    }

    public static function isValidLocalPart(string $localPart): bool
    {
        return (bool)preg_match('/^[a-z0-9](?:[a-z0-9._-]{0,30}[a-z0-9])?$/', $localPart);
    }

    public function getMailboxForUser(string $userId): ?array
    {
        if ($this->isMongo()) {
            $doc = $this->db->mongoFindOne('mailboxes', ['user_id' => $userId]);
            return $doc ? $this->normalizeMailbox($doc) : null;
        }
        if ($this->isSqlAlive()) {
            try {
                $row = $this->db->fetch('SELECT * FROM mailboxes WHERE user_id = ? LIMIT 1', [$userId]);
                return $row ? $this->normalizeMailbox($row) : null;
            } catch (\Throwable) {}
        }

        foreach ($this->readJsonStore('mailboxes.json') as $mb) {
            if (($mb['user_id'] ?? '') === $userId) {
                return $this->normalizeMailbox($mb);
            }
        }

        return null;
    }

    public function getMailboxByAddress(string $address): ?array
    {
        $address = strtolower(trim($address));
        if ($address === '') {
            return null;
        }

        if ($this->isMongo()) {
            $doc = $this->db->mongoFindOne('mailboxes', ['address' => $address]);
            return $doc ? $this->normalizeMailbox($doc) : null;
        }
        if ($this->isSqlAlive()) {
            try {
                $row = $this->db->fetch('SELECT * FROM mailboxes WHERE address = ? LIMIT 1', [$address]);
                return $row ? $this->normalizeMailbox($row) : null;
            } catch (\Throwable) {}
        }

        foreach ($this->readJsonStore('mailboxes.json') as $mb) {
            if (strtolower((string)($mb['address'] ?? '')) === $address) {
                return $this->normalizeMailbox($mb);
            }
        }

        return null;
    }

    public function getMailboxByAnyAddress(string $address): ?array
    {
        $address = strtolower(trim($address));
        if ($address === '') {
            return null;
        }

        if ($this->isMongo()) {
            $doc = $this->db->mongoFindOne('mailboxes', [
                '$or' => [
                    ['address' => $address],
                    ['internal_address' => $address],
                    ['domain_address' => $address],
                ],
            ]);
            return $doc ? $this->normalizeMailbox($doc) : null;
        }
        if ($this->isSqlAlive()) {
            try {
                $row = $this->db->fetch(
                    'SELECT * FROM mailboxes WHERE address = ? OR internal_address = ? OR domain_address = ? LIMIT 1',
                    [$address, $address, $address]
                );
                return $row ? $this->normalizeMailbox($row) : null;
            } catch (\Throwable) {
                return $this->getMailboxByAddress($address);
            }
        }

        foreach ($this->readJsonStore('mailboxes.json') as $mb) {
            if (
                strtolower((string)($mb['address'] ?? '')) === $address
                || strtolower((string)($mb['internal_address'] ?? '')) === $address
                || strtolower((string)($mb['domain_address'] ?? '')) === $address
            ) {
                return $this->normalizeMailbox($mb);
            }
        }

        return null;
    }

    public function getAllMailboxes(): array
    {
        if ($this->isMongo()) {
            return array_map([$this, 'normalizeMailbox'], $this->db->mongoFind('mailboxes', [], ['sort' => ['created_at' => 1]]));
        }
        if ($this->isSqlAlive()) {
            try {
                return array_map([$this, 'normalizeMailbox'], $this->db->fetchAll('SELECT * FROM mailboxes ORDER BY created_at ASC'));
            } catch (\Throwable) {}
        }
        return array_map([$this, 'normalizeMailbox'], $this->readJsonStore('mailboxes.json'));
    }

    /**
     * Claim a unique mailbox address on first Webmail visit.
     * Provisions internal (@nexus.local) and public domain (@example.com) addresses per permissions.
     */
    public function claimMailbox(
        string $userId,
        string $localPart,
        ?string $domain = null,
        bool $grantInternal = true,
        bool $grantPublic = false
    ): array {
        $cleanLocal = self::normalizeLocalPart($localPart);
        if (!self::isValidLocalPart($cleanLocal)) {
            throw new InvalidArgumentException(
                'Email handle must be 2–32 characters using lowercase letters, numbers, dots, underscores, or hyphens.'
            );
        }

        $internalDomain = self::getInternalDomain();
        $publicDomain = self::getPublicDomain();

        $targetDomain = $domain !== null && trim($domain) !== ''
            ? strtolower(trim($domain, " \t\n\r\0\x0B@"))
            : (($grantPublic && $publicDomain !== null) ? $publicDomain : self::getMailDomain());

        $internalAddress = $grantInternal ? ($cleanLocal . '@' . $internalDomain) : null;
        $domainAddress = ($grantPublic && $publicDomain !== null) ? ($cleanLocal . '@' . $publicDomain) : null;
        $address = $cleanLocal . '@' . $targetDomain;

        $claimedRecord = null;
        $isNewClaim = false;

        $this->withStoreLock('mailboxes.json', function (array $mailboxes) use ($userId, $cleanLocal, $targetDomain, $address, $internalAddress, $domainAddress, $internalDomain, $publicDomain, &$claimedRecord, &$isNewClaim): array {
            foreach ($mailboxes as $mb) {
                $mbArr = self::toArrayRecursive($mb);
                if (($mbArr['user_id'] ?? '') === $userId) {
                    $claimedRecord = $mbArr;
                    return $mailboxes;
                }
                foreach (['address', 'internal_address', 'domain_address'] as $col) {
                    $existingAddr = strtolower((string)($mbArr[$col] ?? ''));
                    if ($existingAddr !== '' && in_array($existingAddr, array_filter([$address, $internalAddress, $domainAddress]), true)) {
                        throw new RuntimeException("The address '{$existingAddr}' is already claimed by another user.");
                    }
                }
            }

            $existingOwn = $this->getMailboxForUser($userId);
            if ($existingOwn !== null) {
                $claimedRecord = $existingOwn;
                return $mailboxes;
            }

            foreach (array_filter([$address, $internalAddress, $domainAddress]) as $checkAddr) {
                if ($this->getMailboxByAnyAddress($checkAddr) !== null) {
                    throw new RuntimeException("The address '{$checkAddr}' is already claimed by another user.");
                }
            }

            $record = [
                'id' => 'mb_' . bin2hex(random_bytes(8)),
                'user_id' => $userId,
                'address' => $address,
                'local_part' => $cleanLocal,
                'domain' => $targetDomain,
                'internal_address' => $internalAddress ?? ($targetDomain === $internalDomain ? $address : null),
                'domain_address' => $domainAddress ?? (($publicDomain !== null && $targetDomain === $publicDomain) ? $address : null),
                'default_from_address' => $domainAddress ?? $address,
                'signature' => '',
                'settings' => [],
                'created_at' => gmdate('Y-m-d H:i:s'),
            ];

            if ($this->isMongo()) {
                $this->ensureMongoMailboxIndexes();
                try {
                    $this->db->mongoInsert('mailboxes', $record);
                } catch (\Throwable $e) {
                    if (str_contains($e->getMessage(), 'E11000') || str_contains(strtolower($e->getMessage()), 'duplicate')) {
                        throw new RuntimeException("The address '{$address}' is already claimed by another user.", 0, $e);
                    }
                    throw $e;
                }
            } elseif ($this->isSqlAlive()) {
                try {
                    $this->db->execute(
                        'INSERT INTO mailboxes (id, user_id, address, local_part, domain, internal_address, domain_address, default_from_address, signature, settings_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                        [$record['id'], $record['user_id'], $record['address'], $record['local_part'], $record['domain'], $record['internal_address'], $record['domain_address'], $record['default_from_address'], $record['signature'], '{}', $record['created_at']]
                    );
                } catch (\Throwable) {
                    try {
                        $this->db->execute(
                            'INSERT INTO mailboxes (id, user_id, address, local_part, domain, created_at) VALUES (?, ?, ?, ?, ?, ?)',
                            [$record['id'], $record['user_id'], $record['address'], $record['local_part'], $record['domain'], $record['created_at']]
                        );
                    } catch (\Throwable) {}
                }
            }

            $mailboxes[] = $record;
            $claimedRecord = $record;
            $isNewClaim = true;
            return $mailboxes;
        });

        if ($isNewClaim && $claimedRecord !== null) {
            $this->seedInitialMessages($userId, $address, $targetDomain);
        }

        return $this->normalizeMailbox($claimedRecord ?? []);
    }

    /**
     * Auto-link missing internal (@nexus.local) or public domain (@example.com) address
     * for an already-claimed mailbox when the user holds the corresponding permission.
     */
    public function ensureDomainAddress(string $userId, bool $grantInternal, bool $grantPublic): ?array
    {
        $mb = $this->getMailboxForUser($userId);
        if ($mb === null) {
            return null;
        }

        $internalDomain = self::getInternalDomain();
        $publicDomain = self::getPublicDomain();
        $local = $mb['local_part'];
        $updates = [];

        if ($grantInternal && empty($mb['internal_address'])) {
            $candidate = $local . '@' . $internalDomain;
            $owner = $this->getMailboxByAnyAddress($candidate);
            if ($owner === null || $owner['user_id'] === $userId) {
                $updates['internal_address'] = $candidate;
            }
        }
        if ($grantPublic && $publicDomain !== null && empty($mb['domain_address'])) {
            $candidate = $local . '@' . $publicDomain;
            $owner = $this->getMailboxByAnyAddress($candidate);
            if ($owner === null || $owner['user_id'] === $userId) {
                $updates['domain_address'] = $candidate;
            }
        }

        if (empty($updates)) {
            return $mb;
        }

        return $this->updateMailboxSettings($userId, $updates) ?? array_merge($mb, $updates);
    }

    public function updateMailboxSettings(string $userId, array $fields): ?array
    {
        $allowed = ['internal_address', 'domain_address', 'default_from_address', 'signature', 'settings'];
        $clean = [];
        foreach ($allowed as $k) {
            if (array_key_exists($k, $fields)) {
                $clean[$k] = $k === 'settings'
                    ? (is_array($fields[$k]) ? $fields[$k] : [])
                    : ($fields[$k] === null ? null : trim((string)$fields[$k]));
            }
        }
        if (empty($clean)) {
            return $this->getMailboxForUser($userId);
        }

        $updated = null;
        $this->withStoreLock('mailboxes.json', function (array $mailboxes) use ($userId, $clean, &$updated): array {
            foreach ($mailboxes as $i => $mb) {
                if (($mb['user_id'] ?? '') === $userId) {
                    $mailboxes[$i] = array_merge($mb, $clean);
                    $updated = $this->normalizeMailbox($mailboxes[$i]);
                    break;
                }
            }
            return $mailboxes;
        });

        if ($this->isMongo()) {
            $this->db->mongoUpdate('mailboxes', ['user_id' => $userId], ['$set' => $clean]);
            if ($updated === null) {
                $updated = $this->getMailboxForUser($userId);
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $sets = [];
                $params = [];
                foreach ($clean as $k => $v) {
                    $col = $k === 'settings' ? 'settings_json' : $k;
                    $sets[] = "{$col} = ?";
                    $params[] = $k === 'settings' ? json_encode($v) : $v;
                }
                $params[] = $userId;
                $this->db->execute('UPDATE mailboxes SET ' . implode(', ', $sets) . ' WHERE user_id = ?', $params);
                if ($updated === null) {
                    $updated = $this->getMailboxForUser($userId);
                }
            } catch (\Throwable) {}
        }

        return $updated;
    }

    /**
     * List messages for a user folder (or custom folder / tag filter) with optional keyword search, newest first.
     */
    public function getMessages(string $userId, string $folder = 'inbox', string $search = '', string $tagId = ''): array
    {
        $folder = self::isValidFolder($folder) ? $folder : 'inbox';
        $all = $this->loadAllUserMessages($userId);
        $needle = strtolower(trim($search));
        $tagFilter = trim($tagId);

        $filtered = array_filter($all, function (array $msg) use ($folder, $needle, $tagFilter): bool {
            $msgFolder = (string)($msg['folder'] ?? 'inbox');
            $msgTags = is_array($msg['tags'] ?? null) ? $msg['tags'] : [];

            if ($tagFilter !== '') {
                if ($msgFolder === 'trash' || !in_array($tagFilter, $msgTags, true)) {
                    return false;
                }
            } elseif ($folder === 'starred') {
                if (empty($msg['is_starred']) || $msgFolder === 'trash') {
                    return false;
                }
            } elseif ($msgFolder !== $folder) {
                return false;
            }

            if ($needle !== '') {
                $haystack = strtolower(
                    ($msg['subject'] ?? '') . ' ' .
                    ($msg['from_name'] ?? '') . ' ' .
                    ($msg['from_address'] ?? '') . ' ' .
                    ($msg['to_address'] ?? '') . ' ' .
                    ($msg['body_text'] ?? '')
                );
                if (!str_contains($haystack, $needle)) {
                    return false;
                }
            }

            return true;
        });

        $list = array_values($filtered);
        usort($list, fn(array $a, array $b) => strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? '')));

        return $list;
    }

    public function getFolderCounts(string $userId): array
    {
        $counts = [
            'inbox_unread' => 0,
            'inbox' => 0,
            'starred' => 0,
            'sent' => 0,
            'drafts' => 0,
            'archive' => 0,
            'trash' => 0,
            'custom' => [],
            'tags' => [],
        ];

        foreach ($this->loadAllUserMessages($userId) as $msg) {
            $folder = (string)($msg['folder'] ?? 'inbox');
            if (self::isCustomFolder($folder)) {
                $counts['custom'][$folder] = ($counts['custom'][$folder] ?? 0) + 1;
            } elseif (isset($counts[$folder]) && is_int($counts[$folder])) {
                $counts[$folder]++;
            }
            if ($folder === 'inbox' && empty($msg['is_read'])) {
                $counts['inbox_unread']++;
            }
            if (!empty($msg['is_starred']) && $folder !== 'trash') {
                $counts['starred']++;
            }
            if ($folder !== 'trash') {
                foreach ((array)($msg['tags'] ?? []) as $tid) {
                    $tidStr = (string)$tid;
                    if ($tidStr !== '') {
                        $counts['tags'][$tidStr] = ($counts['tags'][$tidStr] ?? 0) + 1;
                    }
                }
            }
        }

        return $counts;
    }

    public function getAllUserMessages(string $userId): array
    {
        return $this->loadAllUserMessages($userId);
    }

    public function getMessage(string $userId, string $messageId): ?array
    {
        foreach ($this->loadAllUserMessages($userId) as $msg) {
            if (($msg['id'] ?? '') === $messageId) {
                return $msg;
            }
        }
        return null;
    }

    public function saveMessage(array $message, ?array $precomputedScan = null): array
    {
        if (
            is_array($precomputedScan)
            && isset($precomputedScan['status'], $precomputedScan['sanitized_html'], $precomputedScan['threats'], $precomputedScan['scanned_at'])
        ) {
            $scan = $precomputedScan;
        } else {
            $scanner = new MailScanner();
            $scan = $scanner->scan(
                (string)($message['subject'] ?? ''),
                (string)($message['body_text'] ?? ''),
                (string)($message['body_html'] ?? ''),
                (array)($message['attachments'] ?? [])
            );
        }

        $messageId = (string)($message['id'] ?? ('msg_' . bin2hex(random_bytes(8))));
        $ownerUserId = (string)($message['owner_user_id'] ?? '');
        $aad = $messageId . '|' . $ownerUserId;

        $plainSubject = (string)($message['subject'] ?? '(No Subject)');
        $plainBodyText = (string)($message['body_text'] ?? '');
        $plainBodyHtml = (string)$scan['sanitized_html'];

        $record = [
            'id' => $messageId,
            'owner_user_id' => $ownerUserId,
            'mailbox_address' => strtolower(trim((string)($message['mailbox_address'] ?? ''))),
            'folder' => (string)($message['folder'] ?? 'inbox'),
            'from_name' => (string)($message['from_name'] ?? ''),
            'from_address' => strtolower(trim((string)($message['from_address'] ?? ''))),
            'to_address' => strtolower(trim((string)($message['to_address'] ?? ''))),
            'subject' => $this->encryptField($plainSubject, $aad),
            'body_text' => $this->encryptField($plainBodyText, $aad),
            'body_html' => $this->encryptField($plainBodyHtml, $aad),
            'attachments' => array_map(function ($att) use ($aad) {
                if (is_array($att) && !empty($att['preview_data_uri'])) {
                    $att['preview_data_uri'] = $this->encryptField((string)$att['preview_data_uri'], $aad);
                }
                return $att;
            }, MailScanner::normalizeAttachments($message['attachments'] ?? [])),
            'is_read' => !empty($message['is_read']),
            'is_starred' => !empty($message['is_starred']),
            'tags' => array_values(array_unique(array_filter(array_map('strval', (array)($message['tags'] ?? []))))),
            'archived_at' => !empty($message['archived_at']) ? (string)$message['archived_at'] : null,
            'scan_status' => $scan['status'],
            'scan_threats' => $scan['threats'],
            'spam_score' => (float)($scan['spam_score'] ?? 0.0),
            'spam_action' => (string)($scan['spam_action'] ?? 'no action'),
            'account_id' => !empty($message['account_id']) ? (string)$message['account_id'] : null,
            'is_external' => !empty($message['is_external']),
            'ext_v' => (int)($message['ext_v'] ?? 0),
            'auth_results' => self::normalizeAuthResults(
                $message['auth_results'] ?? [],
                empty($message['is_external']),
                strtolower(trim((string)($message['from_address'] ?? '')))
            ),
            'scanned_at' => $scan['scanned_at'],
            'created_at' => (string)($message['created_at'] ?? gmdate('Y-m-d H:i:s')),
        ];

        $this->withStoreLock('messages.json', function (array $messages) use ($record): array {
            $replaced = false;
            foreach ($messages as $i => $existing) {
                if (
                    ($existing['id'] ?? '') === $record['id']
                    && ($existing['owner_user_id'] ?? '') === $record['owner_user_id']
                ) {
                    $messages[$i] = $record;
                    $replaced = true;
                    break;
                }
            }
            if (!$replaced) {
                $messages[] = $record;
            }
            return $messages;
        });

        if ($this->isMongo()) {
            $existing = $this->db->mongoFindOne('mail_messages', ['id' => $record['id'], 'owner_user_id' => $record['owner_user_id']]);
            if ($existing !== null) {
                $this->db->mongoUpdate('mail_messages', ['id' => $record['id'], 'owner_user_id' => $record['owner_user_id']], ['$set' => $record]);
            } else {
                $this->db->mongoInsert('mail_messages', $record);
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $this->db->execute(
                    'INSERT INTO mail_messages (id, owner_user_id, mailbox_address, folder, from_name, from_address, to_address, subject, body_text, body_html, attachments, is_read, is_starred, scan_status, scan_threats, scanned_at, created_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    [
                        $record['id'],
                        $record['owner_user_id'],
                        $record['mailbox_address'],
                        $record['folder'],
                        $record['from_name'],
                        $record['from_address'],
                        $record['to_address'],
                        $record['subject'],
                        $record['body_text'],
                        $record['body_html'],
                        json_encode($record['attachments']),
                        $record['is_read'] ? 1 : 0,
                        $record['is_starred'] ? 1 : 0,
                        $record['scan_status'],
                        json_encode($record['scan_threats']),
                        $record['scanned_at'],
                        $record['created_at'],
                    ]
                );
            } catch (\Throwable $e) {
                (new \Nexus\Core\Logger())->error('SQL mail_messages save failed: ' . $e->getMessage(), ['id' => $record['id']]);
            }
        }

        return $this->normalizeMessage($record);
    }

    public function updateMessage(string $userId, string $messageId, array $fields): ?array
    {
        $updated = null;
        $aad = $messageId . '|' . $userId;
        $persistedFields = [];
        foreach (['is_read', 'is_starred', 'folder', 'tags', 'archived_at', 'subject', 'to_address', 'body_text', 'body_html'] as $k) {
            if (array_key_exists($k, $fields)) {
                if (in_array($k, ['subject', 'body_text', 'body_html'], true)) {
                    $persistedFields[$k] = $this->encryptField((string)$fields[$k], $aad);
                } elseif ($k === 'tags') {
                    $persistedFields[$k] = array_values(array_unique(array_filter(array_map('strval', (array)$fields[$k]))));
                } else {
                    $persistedFields[$k] = $fields[$k];
                }
            }
        }

        $this->withStoreLock('messages.json', function (array $messages) use ($userId, $messageId, $persistedFields, &$updated): array {
            foreach ($messages as $i => $msg) {
                if (($msg['id'] ?? '') === $messageId && ($msg['owner_user_id'] ?? '') === $userId) {
                    foreach ($persistedFields as $k => $v) {
                        $messages[$i][$k] = $v;
                    }
                    $updated = $this->normalizeMessage($messages[$i]);
                    break;
                }
            }
            return $messages;
        });

        if ($this->isMongo() && !empty($persistedFields)) {
            $mod = $this->db->mongoUpdate('mail_messages', ['id' => $messageId, 'owner_user_id' => $userId], ['$set' => $persistedFields]);
            if ($updated === null && $mod >= 0) {
                $updated = $this->getMessage($userId, $messageId);
            }
        } elseif ($this->isSqlAlive() && !empty($persistedFields)) {
            try {
                $sets = [];
                $params = [];
                foreach ($persistedFields as $k => $v) {
                    $sets[] = "{$k} = ?";
                    $params[] = is_bool($v) ? ($v ? 1 : 0) : (is_array($v) ? json_encode($v) : $v);
                }
                if (!empty($sets)) {
                    $params[] = $messageId;
                    $params[] = $userId;
                    $this->db->execute('UPDATE mail_messages SET ' . implode(', ', $sets) . ' WHERE id = ? AND owner_user_id = ?', $params);
                    if ($updated === null) {
                        $updated = $this->getMessage($userId, $messageId);
                    }
                }
            } catch (\Throwable) {}
        }

        return $updated;
    }

    /**
     * Batch-update multiple messages belonging to a single user in one storage operation.
     *
     * @param list<string> $messageIds
     * @param array<string, mixed> $fields
     */
    public function bulkUpdateMessages(string $userId, array $messageIds, array $fields): int
    {
        $ids = array_values(array_unique(array_filter(array_map('strval', $messageIds), static fn(string $v): bool => $v !== '')));
        if ($ids === []) {
            return 0;
        }

        $persistedFields = [];
        foreach (['is_read', 'is_starred', 'folder', 'tags', 'archived_at'] as $k) {
            if (array_key_exists($k, $fields)) {
                if ($k === 'tags') {
                    $persistedFields[$k] = array_values(array_unique(array_filter(array_map('strval', (array)$fields[$k]))));
                } else {
                    $persistedFields[$k] = $fields[$k];
                }
            }
        }
        if ($persistedFields === []) {
            return 0;
        }

        $idLookup = array_fill_keys($ids, true);
        $jsonUpdated = 0;

        $this->withStoreLock('messages.json', function (array $messages) use ($userId, $idLookup, $persistedFields, &$jsonUpdated): array {
            foreach ($messages as $i => $msg) {
                $mid = (string)($msg['id'] ?? '');
                if (isset($idLookup[$mid]) && ($msg['owner_user_id'] ?? '') === $userId) {
                    foreach ($persistedFields as $k => $v) {
                        $messages[$i][$k] = $v;
                    }
                    $jsonUpdated++;
                }
            }
            return $messages;
        });

        $dbUpdated = 0;
        if ($this->isMongo()) {
            $dbUpdated = $this->db->mongoUpdate(
                'mail_messages',
                ['owner_user_id' => $userId, 'id' => ['$in' => $ids]],
                ['$set' => $persistedFields],
                ['multi' => true]
            );
        } elseif ($this->isSqlAlive()) {
            try {
                $sets = [];
                $params = [];
                foreach ($persistedFields as $k => $v) {
                    $sets[] = "{$k} = ?";
                    $params[] = is_bool($v) ? ($v ? 1 : 0) : (is_array($v) ? json_encode($v) : $v);
                }
                $placeholders = implode(', ', array_fill(0, count($ids), '?'));
                $params[] = $userId;
                foreach ($ids as $id) {
                    $params[] = $id;
                }
                $dbUpdated = (int)$this->db->execute(
                    'UPDATE mail_messages SET ' . implode(', ', $sets) . " WHERE owner_user_id = ? AND id IN ({$placeholders})",
                    $params
                );
            } catch (\Throwable) {}
        }

        return max($jsonUpdated, $dbUpdated);
    }

    public function deleteMessageForever(string $userId, string $messageId): bool
    {
        $deleted = false;

        $this->withStoreLock('messages.json', function (array $messages) use ($userId, $messageId, &$deleted): array {
            $next = [];
            foreach ($messages as $msg) {
                if (($msg['id'] ?? '') === $messageId && ($msg['owner_user_id'] ?? '') === $userId) {
                    $deleted = true;
                    continue;
                }
                $next[] = $msg;
            }
            return $next;
        });

        if ($this->isMongo()) {
            $mongoDeleted = $this->db->mongoDelete('mail_messages', ['id' => $messageId, 'owner_user_id' => $userId]);
            $deleted = $deleted || $mongoDeleted > 0;
        } elseif ($this->isSqlAlive()) {
            try {
                $sqlDeleted = $this->db->execute('DELETE FROM mail_messages WHERE id = ? AND owner_user_id = ?', [$messageId, $userId]);
                $deleted = $deleted || $sqlDeleted > 0;
            } catch (\Throwable) {}
        }

        return $deleted;
    }

    /**
     * Permanently delete multiple messages belonging to a single user in one storage operation.
     *
     * @param list<string> $messageIds
     */
    public function bulkDeleteMessagesForever(string $userId, array $messageIds): int
    {
        $ids = array_values(array_unique(array_filter(array_map('strval', $messageIds), static fn(string $v): bool => $v !== '')));
        if ($ids === []) {
            return 0;
        }

        $idLookup = array_fill_keys($ids, true);
        $jsonDeleted = 0;

        $this->withStoreLock('messages.json', function (array $messages) use ($userId, $idLookup, &$jsonDeleted): array {
            $next = [];
            foreach ($messages as $msg) {
                $mid = (string)($msg['id'] ?? '');
                if (isset($idLookup[$mid]) && ($msg['owner_user_id'] ?? '') === $userId) {
                    $jsonDeleted++;
                    continue;
                }
                $next[] = $msg;
            }
            return $next;
        });

        $dbDeleted = 0;
        if ($this->isMongo()) {
            $dbDeleted = $this->db->mongoDelete(
                'mail_messages',
                ['owner_user_id' => $userId, 'id' => ['$in' => $ids]]
            );
        } elseif ($this->isSqlAlive()) {
            try {
                $placeholders = implode(', ', array_fill(0, count($ids), '?'));
                $params = array_merge([$userId], $ids);
                $dbDeleted = (int)$this->db->execute(
                    "DELETE FROM mail_messages WHERE owner_user_id = ? AND id IN ({$placeholders})",
                    $params
                );
            } catch (\Throwable) {}
        }

        return max($jsonDeleted, $dbDeleted);
    }

    private function seedInitialMessages(string $userId, string $mailboxAddress, string $domain): void
    {
        $now = time();

        $seeds = [
            [
                'id' => 'msg_seed_' . bin2hex(random_bytes(6)),
                'owner_user_id' => $userId,
                'mailbox_address' => $mailboxAddress,
                'folder' => 'inbox',
                'from_name' => 'Dreambox Nexus Core',
                'from_address' => 'system@' . $domain,
                'to_address' => $mailboxAddress,
                'subject' => 'Welcome to Dreambox Nexus Webmail',
                'body_text' => "Your Nexus mailbox ({$mailboxAddress}) is active.\n\nAll incoming and outgoing mail is automatically scanned by the Nexus Antivirus Engine and rendered inside an ephemeral Reader Jail.",
                'body_html' => '<p>Welcome to <strong>Dreambox Nexus Webmail</strong>.</p>'
                    . '<p>Your dedicated mailbox address <code>' . htmlspecialchars($mailboxAddress, ENT_QUOTES, 'UTF-8') . '</code> has been provisioned on domain <strong>' . htmlspecialchars($domain, ENT_QUOTES, 'UTF-8') . '</strong>.</p>'
                    . '<ul><li>Every message is scanned by <strong>Nexus AV + Heuristic Engine</strong>.</li><li>Opening a message launches a temporary isolated <strong>Reader Jail</strong> that shreds itself immediately when you close the message.</li></ul>',
                'is_read' => false,
                'is_starred' => true,
                'created_at' => gmdate('Y-m-d H:i:s', $now - 60),
            ],
            [
                'id' => 'msg_seed_' . bin2hex(random_bytes(6)),
                'owner_user_id' => $userId,
                'mailbox_address' => $mailboxAddress,
                'folder' => 'inbox',
                'from_name' => 'Nexus SecOps Team',
                'from_address' => 'secops@' . $domain,
                'to_address' => $mailboxAddress,
                'subject' => 'Zero-Trust Ephemeral Reader Jail & AV Policy',
                'body_text' => 'Security Brief: Every email opened in Webmail runs inside an isolated iframe sandbox and a temporary jail container under storage/cache/jails/.',
                'body_html' => '<p><strong>SecOps Advisory:</strong> Zero-Trust containment is enabled on your mailbox.</p>'
                    . '<blockquote>When you open any message, scripts, external images, forms, and cookies are blocked inside a zero-privilege sandbox container that destroys itself upon closing.</blockquote>',
                'is_read' => true,
                'is_starred' => false,
                'created_at' => gmdate('Y-m-d H:i:s', $now - 180),
            ],
            [
                'id' => 'msg_seed_' . bin2hex(random_bytes(6)),
                'owner_user_id' => $userId,
                'mailbox_address' => $mailboxAddress,
                'folder' => 'inbox',
                'from_name' => 'External Threat Sandbox',
                'from_address' => 'threat-sim@external-sandbox.test',
                'to_address' => $mailboxAddress,
                'subject' => 'Invoice_Urgent_Macro.exe [AV Simulation]',
                'body_text' => 'Simulated malicious payload test containing an EICAR signature and blocked script tag. ' . MailScanner::EICAR_SIGNATURE,
                'body_html' => '<p><strong>Quarantine Simulation Notice:</strong> This test message demonstrates Nexus AV detection and Reader Jail neutralization.</p>'
                    . '<p>Detected test string (neutralized): <code>' . MailScanner::EICAR_SIGNATURE . '</code></p>'
                    . '<script>window.alert("XSS should never run");</script>',
                'attachments' => [
                    ['name' => 'Invoice_Urgent_Macro.exe', 'size' => 42080],
                ],
                'is_read' => false,
                'is_starred' => false,
                'created_at' => gmdate('Y-m-d H:i:s', $now - 300),
            ],
        ];

        foreach ($seeds as $seed) {
            $this->saveMessage($seed);
        }
    }

    private function loadAllUserMessages(string $userId): array
    {
        if ($this->isMongo()) {
            $docs = $this->db->mongoFind('mail_messages', ['owner_user_id' => $userId], ['sort' => ['created_at' => -1]]);
            return array_map([$this, 'normalizeMessage'], $docs);
        }
        if ($this->isSqlAlive()) {
            try {
                $rows = $this->db->fetchAll('SELECT * FROM mail_messages WHERE owner_user_id = ? ORDER BY created_at DESC', [$userId]);
                return array_map([$this, 'normalizeMessage'], $rows);
            } catch (\Throwable) {}
        }

        $out = [];
        foreach ($this->readJsonStore('messages.json') as $msg) {
            if (($msg['owner_user_id'] ?? '') === $userId) {
                $out[] = $this->normalizeMessage($msg);
            }
        }
        return $out;
    }

    private function normalizeMailbox(array|object $mb): array
    {
        $mb = self::toArrayRecursive($mb);
        $addr = strtolower((string)($mb['address'] ?? ''));
        $domain = strtolower((string)($mb['domain'] ?? self::getMailDomain()));
        $internalDomain = self::getInternalDomain();
        $publicDomain = self::getPublicDomain();
        $internalAddr = !empty($mb['internal_address'])
            ? strtolower((string)$mb['internal_address'])
            : ($domain === $internalDomain ? $addr : null);
        $domainAddr = !empty($mb['domain_address'])
            ? strtolower((string)$mb['domain_address'])
            : ($publicDomain !== null && $domain === $publicDomain ? $addr : null);
        $settings = $mb['settings'] ?? ($mb['settings_json'] ?? []);
        if (is_string($settings)) {
            $settings = json_decode($settings, true) ?: [];
        }
        return [
            'id' => (string)($mb['id'] ?? $mb['_id'] ?? ''),
            'user_id' => (string)($mb['user_id'] ?? ''),
            'address' => $addr,
            'local_part' => strtolower((string)($mb['local_part'] ?? '')),
            'domain' => $domain,
            'internal_address' => $internalAddr,
            'domain_address' => $domainAddr,
            'default_from_address' => !empty($mb['default_from_address']) ? strtolower((string)$mb['default_from_address']) : ($domainAddr ?? $addr),
            'signature' => (string)($mb['signature'] ?? ''),
            'settings' => is_array($settings) ? $settings : [],
            'created_at' => (string)($mb['created_at'] ?? ''),
        ];
    }

    private function normalizeMessage(array|object $m): array
    {
        $m = self::toArrayRecursive($m);
        $id = (string)($m['id'] ?? $m['_id'] ?? '');
        $ownerUserId = (string)($m['owner_user_id'] ?? '');
        $aad = $id . '|' . $ownerUserId;

        $attachments = $m['attachments'] ?? [];
        if (is_string($attachments)) {
            $attachments = json_decode($attachments, true) ?: [];
        }
        $attachments = array_map(function ($att) use ($aad) {
            if (is_array($att) && !empty($att['preview_data_uri'])) {
                $att['preview_data_uri'] = $this->decryptField((string)$att['preview_data_uri'], $aad);
            }
            return $att;
        }, MailScanner::normalizeAttachments($attachments));

        $threats = $m['scan_threats'] ?? [];
        if (is_string($threats)) {
            $threats = json_decode($threats, true) ?: [];
        }
        $threats = is_array($threats)
            ? array_values(array_map(static fn($t): string => is_scalar($t) ? (string)$t : json_encode($t), $threats))
            : [];

        return [
            'id' => $id,
            'owner_user_id' => $ownerUserId,
            'mailbox_address' => (string)($m['mailbox_address'] ?? ''),
            'folder' => (string)($m['folder'] ?? 'inbox'),
            'from_name' => (string)($m['from_name'] ?? ''),
            'from_address' => (string)($m['from_address'] ?? ''),
            'to_address' => (string)($m['to_address'] ?? ''),
            'subject' => $this->decryptField((string)($m['subject'] ?? '(No Subject)'), $aad),
            'body_text' => $this->decryptField((string)($m['body_text'] ?? ''), $aad),
            'body_html' => $this->decryptField((string)($m['body_html'] ?? ''), $aad),
            'attachments' => $attachments,
            'is_read' => !empty($m['is_read']),
            'is_starred' => !empty($m['is_starred']),
            'tags' => array_values(array_unique(array_filter(array_map('strval', is_string($m['tags'] ?? null) ? (json_decode($m['tags'], true) ?: []) : (array)($m['tags'] ?? []))))),
            'archived_at' => !empty($m['archived_at']) ? (string)$m['archived_at'] : null,
            'scan_status' => (string)($m['scan_status'] ?? 'clean'),
            'scan_threats' => $threats,
            'spam_score' => (float)($m['spam_score'] ?? 0.0),
            'spam_action' => (string)($m['spam_action'] ?? 'no action'),
            'account_id' => !empty($m['account_id']) ? (string)$m['account_id'] : null,
            'is_external' => !empty($m['is_external']),
            'ext_v' => (int)($m['ext_v'] ?? 0),
            'auth_results' => self::normalizeAuthResults(
                $m['auth_results'] ?? [],
                empty($m['is_external']),
                strtolower(trim((string)($m['from_address'] ?? '')))
            ),
            'scanned_at' => (string)($m['scanned_at'] ?? ''),
            'created_at' => (string)($m['created_at'] ?? ''),
        ];
    }

    /**
     * Normalize SPF/DKIM/DMARC authentication results on a message record.
     *
     * @return array{spf: string, dkim: string, dmarc: string, authserv_id: string, dkim_aligned: bool, spf_aligned: bool, sender_verified: bool, internal: bool}
     */
    public static function normalizeAuthResults(mixed $rawAuth, bool $isInternalMessage = false, string $fromAddress = ''): array
    {
        $arr = is_string($rawAuth) ? (json_decode($rawAuth, true) ?: []) : self::toArrayRecursive($rawAuth);
        if (!is_array($arr)) {
            $arr = [];
        }

        $spf = strtolower(trim((string)($arr['spf'] ?? 'none')));
        $dkim = strtolower(trim((string)($arr['dkim'] ?? 'none')));
        $dmarc = strtolower(trim((string)($arr['dmarc'] ?? 'none')));
        $authservId = strtolower(trim((string)($arr['authserv_id'] ?? '')));
        $dkimAligned = !empty($arr['dkim_aligned']);
        $spfAligned = !empty($arr['spf_aligned']);

        $localDomain = '@' . strtolower(self::getInternalDomain());
        $pubDomain = self::getPublicDomain();
        $fromLower = strtolower($fromAddress);
        $isNativeInternal = $isInternalMessage && $fromLower !== '' && (
            str_ends_with($fromLower, $localDomain)
            || ($pubDomain !== null && str_ends_with($fromLower, '@' . $pubDomain))
        );
        $cryptoVerified = ($dmarc === 'pass')
            || ($dmarc === 'none' && $spf === 'pass' && $dkim === 'pass' && $dkimAligned && $spfAligned);

        return [
            'spf' => $spf !== '' ? $spf : 'none',
            'dkim' => $dkim !== '' ? $dkim : 'none',
            'dmarc' => $dmarc !== '' ? $dmarc : 'none',
            'authserv_id' => $authservId,
            'dkim_aligned' => $dkimAligned,
            'spf_aligned' => $spfAligned,
            'sender_verified' => $isNativeInternal || $cryptoVerified,
            'internal' => $isNativeInternal,
        ];
    }

    /**
     * Enforce cryptographic sender authentication: only treat external senders as verified if they pass
     * DMARC (dmarc=pass), or when DMARC is absent/none and both SPF+DKIM pass with From-domain alignment,
     * or native internal @MAIL_DOMAIN delivery. Never verifies on dmarc=fail or unaligned SPF+DKIM.
     */
    public function isMessageSenderVerified(array $message): bool
    {
        $fromAddress = strtolower(trim((string)($message['from_address'] ?? '')));
        if (empty($message['is_external'])) {
            $fromLower = strtolower($fromAddress);
            $pubDomain = self::getPublicDomain();
            return $fromLower !== '' && (
                str_ends_with($fromLower, '@' . self::getInternalDomain())
                || ($pubDomain !== null && str_ends_with($fromLower, '@' . $pubDomain))
            );
        }

        $auth = self::normalizeAuthResults($message['auth_results'] ?? [], false, $fromAddress);
        return !empty($auth['sender_verified']);
    }

    private static function toArrayRecursive(mixed $value): mixed
    {
        if (is_object($value)) {
            $value = $value instanceof \Traversable
                ? iterator_to_array($value)
                : (array)$value;
        }
        if (!is_array($value)) {
            return $value;
        }
        foreach ($value as $k => $v) {
            $value[$k] = self::toArrayRecursive($v);
        }
        return $value;
    }

    private function getCrypto(): Crypto
    {
        $raw = (string)Env::get('APP_KEY', '');
        if (trim($raw) === '') {
            throw new RuntimeException('APP_KEY must be configured for Webmail encryption.');
        }
        return Crypto::fromMasterKey($raw, 'nexus-mail-v1');
    }

    private function getLegacyCrypto(): ?Crypto
    {
        $raw = (string)Env::get('APP_KEY', '');
        if (trim($raw) === '') {
            return null;
        }
        try {
            if (str_starts_with($raw, 'base64:')) {
                $decoded = base64_decode(substr($raw, 7), true);
                if ($decoded !== false && strlen($decoded) >= 32) {
                    return new Crypto($raw);
                }
            }
            $derived = strlen($raw) >= 32 ? $raw : hash('sha256', $raw, true);
            return new Crypto('base64:' . base64_encode($derived));
        } catch (\Throwable) {
            return null;
        }
    }

    private function encryptField(string $plaintext, string $aad): string
    {
        return 'enc:v1:' . $this->getCrypto()->encrypt($plaintext, $aad);
    }

    private function decryptField(string $value, string $aad): string
    {
        if (!str_starts_with($value, 'enc:v1:')) {
            return $value;
        }
        $payload = substr($value, 7);
        try {
            return $this->getCrypto()->decrypt($payload, $aad);
        } catch (\Throwable) {
            $legacy = $this->getLegacyCrypto();
            if ($legacy !== null) {
                try {
                    return $legacy->decrypt($payload, $aad);
                } catch (\Throwable) {}
            }
            (new \Nexus\Core\Logger())->warning('MailRepository AEAD decryption failed for message field.', ['aad' => $aad]);
            return '';
        }
    }

    private function ensureMongoMailboxIndexes(): void
    {
        if (self::$mongoIndexesEnsured || !$this->isMongo()) {
            return;
        }
        self::$mongoIndexesEnsured = true;
        try {
            $this->db->mongoCommand([
                'createIndexes' => 'mailboxes',
                'indexes' => [
                    ['key' => ['address' => 1], 'name' => 'uniq_mailbox_address', 'unique' => true],
                    ['key' => ['user_id' => 1], 'name' => 'uniq_mailbox_user_id', 'unique' => true],
                ],
            ]);
        } catch (\Throwable) {}
    }

    /**
     * Save or update an external mail account (SMTP / IMAP / POP3) for a user.
     * All credentials are encrypted at rest with AES-256-GCM authenticated data.
     *
     * @param string $userId
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function saveAccount(string $userId, array $data): array
    {
        $id = !empty($data['id']) ? (string)$data['id'] : 'acc_' . bin2hex(random_bytes(8));
        $name = trim((string)($data['name'] ?? 'External Account'));
        $email = strtolower(trim((string)($data['email_address'] ?? '')));
        $fromName = trim((string)($data['from_name'] ?? $name));

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new InvalidArgumentException("Invalid external email address: '{$email}'");
        }

        $smtpHost = trim((string)($data['smtp_host'] ?? ''));
        $smtpPort = (int)($data['smtp_port'] ?? 587);
        $smtpEnc = strtolower(trim((string)($data['smtp_encryption'] ?? 'tls')));
        $smtpUser = trim((string)($data['smtp_username'] ?? ''));
        $smtpPass = (string)($data['smtp_password'] ?? '');

        $incomingProto = strtolower(trim((string)($data['incoming_protocol'] ?? 'imap')));
        if (!in_array($incomingProto, ['imap', 'pop3'], true)) {
            $incomingProto = 'imap';
        }
        $incomingHost = trim((string)($data['incoming_host'] ?? ''));
        $incomingPort = (int)($data['incoming_port'] ?? ($incomingProto === 'imap' ? 993 : 995));
        $incomingEnc = strtolower(trim((string)($data['incoming_encryption'] ?? 'ssl')));
        $incomingUser = trim((string)($data['incoming_username'] ?? ''));
        $incomingPass = (string)($data['incoming_password'] ?? '');

        if ($smtpHost === '') {
            throw new InvalidArgumentException('SMTP host is required.');
        }
        if ($incomingHost === '') {
            throw new InvalidArgumentException('Incoming mail host is required.');
        }

        // Fetch existing account if editing to preserve passwords when not provided
        $existing = $this->getAccountById($userId, $id, true);

        $aadSmtp = $id . '|' . $userId . '|smtp';
        $aadIncoming = $id . '|' . $userId . '|incoming';

        $encSmtpPass = $smtpPass !== ''
            ? $this->encryptField($smtpPass, $aadSmtp)
            : ($existing['smtp_password_encrypted'] ?? $this->encryptField('', $aadSmtp));

        $encIncomingPass = $incomingPass !== ''
            ? $this->encryptField($incomingPass, $aadIncoming)
            : ($existing['incoming_password_encrypted'] ?? $this->encryptField('', $aadIncoming));

        $now = gmdate('Y-m-d H:i:s');
        $record = [
            'id' => $id,
            'user_id' => $userId,
            'name' => $name !== '' ? $name : 'External Mail',
            'email_address' => $email,
            'from_name' => $fromName !== '' ? $fromName : $name,
            'smtp_host' => $smtpHost,
            'smtp_port' => $smtpPort > 0 ? $smtpPort : 587,
            'smtp_encryption' => in_array($smtpEnc, ['none', 'ssl', 'tls'], true) ? $smtpEnc : 'tls',
            'smtp_username' => $smtpUser,
            'smtp_password_encrypted' => $encSmtpPass,
            'incoming_protocol' => $incomingProto,
            'incoming_host' => $incomingHost,
            'incoming_port' => $incomingPort > 0 ? $incomingPort : 993,
            'incoming_encryption' => in_array($incomingEnc, ['none', 'ssl', 'tls'], true) ? $incomingEnc : 'ssl',
            'incoming_username' => $incomingUser,
            'incoming_password_encrypted' => $encIncomingPass,
            'allow_self_signed' => !empty($data['allow_self_signed']) ? 1 : 0,
            'is_default' => !empty($data['is_default']) ? 1 : 0,
            'last_synced_at' => $existing['last_synced_at'] ?? null,
            'created_at' => $existing['created_at'] ?? $now,
            'updated_at' => $now,
        ];

        // Store in JSON ledger
        $this->withStoreLock('accounts.json', function (array $accounts) use ($userId, $record): array {
            $updated = false;
            foreach ($accounts as $i => $acc) {
                if (($acc['id'] ?? '') === $record['id'] && ($acc['user_id'] ?? '') === $userId) {
                    $accounts[$i] = $record;
                    $updated = true;
                    break;
                }
            }
            if (!$updated) {
                $accounts[] = $record;
            }
            return $accounts;
        });

        if ($this->isMongo()) {
            $found = $this->db->mongoFindOne('mail_accounts', ['id' => $id, 'user_id' => $userId]);
            if ($found !== null) {
                $this->db->mongoUpdate('mail_accounts', ['id' => $id, 'user_id' => $userId], ['$set' => $record]);
            } else {
                $this->db->mongoInsert('mail_accounts', $record);
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $exists = $this->db->fetch('SELECT id FROM mail_accounts WHERE id = ? AND user_id = ? LIMIT 1', [$id, $userId]);
                if ($exists) {
                    $this->db->execute(
                        'UPDATE mail_accounts SET name = ?, email_address = ?, from_name = ?, smtp_host = ?, smtp_port = ?, smtp_encryption = ?, smtp_username = ?, smtp_password_encrypted = ?, incoming_protocol = ?, incoming_host = ?, incoming_port = ?, incoming_encryption = ?, incoming_username = ?, incoming_password_encrypted = ?, allow_self_signed = ?, is_default = ?, updated_at = ? WHERE id = ? AND user_id = ?',
                        [
                            $record['name'], $record['email_address'], $record['from_name'],
                            $record['smtp_host'], $record['smtp_port'], $record['smtp_encryption'], $record['smtp_username'], $record['smtp_password_encrypted'],
                            $record['incoming_protocol'], $record['incoming_host'], $record['incoming_port'], $record['incoming_encryption'], $record['incoming_username'], $record['incoming_password_encrypted'],
                            $record['allow_self_signed'], $record['is_default'], $record['updated_at'], $id, $userId,
                        ]
                    );
                } else {
                    $this->db->execute(
                        'INSERT INTO mail_accounts (id, user_id, name, email_address, from_name, smtp_host, smtp_port, smtp_encryption, smtp_username, smtp_password_encrypted, incoming_protocol, incoming_host, incoming_port, incoming_encryption, incoming_username, incoming_password_encrypted, allow_self_signed, is_default, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                        [
                            $record['id'], $record['user_id'], $record['name'], $record['email_address'], $record['from_name'],
                            $record['smtp_host'], $record['smtp_port'], $record['smtp_encryption'], $record['smtp_username'], $record['smtp_password_encrypted'],
                            $record['incoming_protocol'], $record['incoming_host'], $record['incoming_port'], $record['incoming_encryption'], $record['incoming_username'], $record['incoming_password_encrypted'],
                            $record['allow_self_signed'], $record['is_default'], $record['created_at'], $record['updated_at'],
                        ]
                    );
                }
            } catch (\Throwable) {}
        }

        return $this->normalizeAccount($record, false);
    }

    /**
     * Retrieve all external mail accounts configured for a given user.
     * Passwords remain masked unless explicitly queried via getAccountById.
     *
     * @param string $userId
     * @return list<array<string, mixed>>
     */
    public function getAccounts(string $userId): array
    {
        $byId = [];
        if ($this->isMongo()) {
            $docs = $this->db->mongoFind('mail_accounts', ['user_id' => $userId]);
            foreach ($docs as $doc) {
                $norm = $this->normalizeAccount(self::toArrayRecursive($doc), false);
                if ($norm['id'] !== '') {
                    $byId[$norm['id']] = $norm;
                }
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $rows = $this->db->fetchAll('SELECT * FROM mail_accounts WHERE user_id = ? ORDER BY created_at ASC', [$userId]);
                foreach ($rows as $row) {
                    $norm = $this->normalizeAccount($row, false);
                    if ($norm['id'] !== '') {
                        $byId[$norm['id']] = $norm;
                    }
                }
            } catch (\Throwable) {}
        }

        if ($byId === []) {
            foreach ($this->readJsonStore('accounts.json') as $acc) {
                if (($acc['user_id'] ?? '') === $userId) {
                    $norm = $this->normalizeAccount($acc, false);
                    if ($norm['id'] !== '') {
                        $byId[$norm['id']] = $norm;
                    }
                }
            }
        }

        return array_values($byId);
    }

    /**
     * Retrieve a specific external mail account by ID for a user.
     *
     * @param string $userId
     * @param string $id
     * @param bool $includeDecryptedPasswords
     * @return array<string, mixed>|null
     */
    public function getAccountById(string $userId, string $id, bool $includeDecryptedPasswords = false): ?array
    {
        $raw = null;
        if ($this->isMongo()) {
            $doc = $this->db->mongoFindOne('mail_accounts', ['id' => $id, 'user_id' => $userId]);
            if ($doc !== null) {
                $raw = self::toArrayRecursive($doc);
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $row = $this->db->fetch('SELECT * FROM mail_accounts WHERE id = ? AND user_id = ? LIMIT 1', [$id, $userId]);
                if ($row) {
                    $raw = $row;
                }
            } catch (\Throwable) {}
        }

        if ($raw === null) {
            foreach ($this->readJsonStore('accounts.json') as $acc) {
                if (($acc['id'] ?? '') === $id && ($acc['user_id'] ?? '') === $userId) {
                    $raw = $acc;
                    break;
                }
            }
        }

        return $raw !== null ? $this->normalizeAccount($raw, $includeDecryptedPasswords) : null;
    }

    /**
     * Delete an external mail account for a user.
     */
    public function deleteAccount(string $userId, string $id): bool
    {
        $this->withStoreLock('accounts.json', function (array $accounts) use ($userId, $id): array {
            return array_values(array_filter($accounts, function (array $acc) use ($userId, $id): bool {
                return !(($acc['id'] ?? '') === $id && ($acc['user_id'] ?? '') === $userId);
            }));
        });

        if ($this->isMongo()) {
            $this->db->mongoDelete('mail_accounts', ['id' => $id, 'user_id' => $userId]);
        } elseif ($this->isSqlAlive()) {
            try {
                $this->db->execute('DELETE FROM mail_accounts WHERE id = ? AND user_id = ?', [$id, $userId]);
            } catch (\Throwable) {}
        }

        return true;
    }

    /**
     * Update last synchronization timestamp for an account.
     */
    public function updateAccountSyncTime(string $userId, string $id, ?string $syncTime = null): bool
    {
        $now = $syncTime ?? gmdate('Y-m-d H:i:s');
        $this->withStoreLock('accounts.json', function (array $accounts) use ($userId, $id, $now): array {
            foreach ($accounts as $i => $acc) {
                if (($acc['id'] ?? '') === $id && ($acc['user_id'] ?? '') === $userId) {
                    $accounts[$i]['last_synced_at'] = $now;
                    break;
                }
            }
            return $accounts;
        });

        if ($this->isMongo()) {
            $this->db->mongoUpdate('mail_accounts', ['id' => $id, 'user_id' => $userId], ['$set' => ['last_synced_at' => $now]]);
        } elseif ($this->isSqlAlive()) {
            try {
                $this->db->execute('UPDATE mail_accounts SET last_synced_at = ? WHERE id = ? AND user_id = ?', [$now, $id, $userId]);
            } catch (\Throwable) {}
        }

        return true;
    }

    /**
     * Normalize an account array, stripping raw ciphertexts and decrypting on demand.
     */
    private function normalizeAccount(array $record, bool $includeDecrypted = false): array
    {
        $id = (string)($record['id'] ?? '');
        $userId = (string)($record['user_id'] ?? '');
        $aadSmtp = $id . '|' . $userId . '|smtp';
        $aadIncoming = $id . '|' . $userId . '|incoming';

        $encSmtp = (string)($record['smtp_password_encrypted'] ?? '');
        $encIncoming = (string)($record['incoming_password_encrypted'] ?? '');

        $result = [
            'id' => $id,
            'user_id' => $userId,
            'name' => (string)($record['name'] ?? ''),
            'email_address' => (string)($record['email_address'] ?? ''),
            'from_name' => (string)($record['from_name'] ?? ($record['name'] ?? '')),
            'smtp_host' => (string)($record['smtp_host'] ?? ''),
            'smtp_port' => (int)($record['smtp_port'] ?? 587),
            'smtp_encryption' => (string)($record['smtp_encryption'] ?? 'tls'),
            'smtp_username' => (string)($record['smtp_username'] ?? ''),
            'smtp_password_configured' => $encSmtp !== '',
            'incoming_protocol' => (string)($record['incoming_protocol'] ?? 'imap'),
            'incoming_host' => (string)($record['incoming_host'] ?? ''),
            'incoming_port' => (int)($record['incoming_port'] ?? 993),
            'incoming_encryption' => (string)($record['incoming_encryption'] ?? 'ssl'),
            'incoming_username' => (string)($record['incoming_username'] ?? ''),
            'incoming_password_configured' => $encIncoming !== '',
            'allow_self_signed' => !empty($record['allow_self_signed']),
            'is_default' => !empty($record['is_default']),
            'last_synced_at' => $record['last_synced_at'] ?? null,
            'created_at' => (string)($record['created_at'] ?? ''),
            'updated_at' => (string)($record['updated_at'] ?? ''),
        ];

        if ($includeDecrypted) {
            $result['smtp_password_encrypted'] = $encSmtp;
            $result['incoming_password_encrypted'] = $encIncoming;
            $result['smtp_password'] = $encSmtp !== '' ? $this->decryptField($encSmtp, $aadSmtp) : '';
            $result['incoming_password'] = $encIncoming !== '' ? $this->decryptField($encIncoming, $aadIncoming) : '';
        }

        return $result;
    }

    /**
     * Normalize and strictly validate a trusted sender pattern (exact email or *@domain.tld wildcard).
     */
    public static function normalizeTrustedPattern(string $rawPattern): string
    {
        $p = strtolower(trim($rawPattern, " \t\n\r\0\x0B<>"));
        if ($p === '' || strlen($p) > 254 || str_contains($p, '..')) {
            return '';
        }

        if (filter_var($p, FILTER_VALIDATE_EMAIL)) {
            $domain = substr(strrchr($p, '@') ?: '', 1);
            if ($domain !== '' && !filter_var($domain, FILTER_VALIDATE_IP)) {
                return $p;
            }
            return '';
        }

        $domain = '';
        if (str_starts_with($p, '*@')) {
            $domain = substr($p, 2);
        } elseif (str_starts_with($p, '@')) {
            $domain = substr($p, 1);
        } elseif (!str_contains($p, '@') && !str_contains($p, '*')) {
            $domain = $p;
        }

        if (
            $domain === ''
            || !str_contains($domain, '.')
            || filter_var($domain, FILTER_VALIDATE_IP) !== false
            || !preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/', $domain)
        ) {
            return '';
        }

        return '*@' . $domain;
    }

    /**
     * List all trusted sender patterns configured for a given user.
     *
     * @return list<array{id: string, user_id: string, pattern: string, created_at: string}>
     */
    public function getTrustedSenders(string $userId): array
    {
        $byId = [];
        if ($this->isMongo()) {
            $docs = $this->db->mongoFind('mail_trusted_senders', ['user_id' => $userId], ['sort' => ['pattern' => 1]]);
            foreach ($docs as $doc) {
                $r = self::toArrayRecursive($doc);
                $id = (string)($r['id'] ?? '');
                $pat = (string)($r['pattern'] ?? '');
                if ($id !== '' && $pat !== '') {
                    $byId[$id] = [
                        'id' => $id,
                        'user_id' => $userId,
                        'pattern' => $pat,
                        'created_at' => (string)($r['created_at'] ?? ''),
                    ];
                }
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $rows = $this->db->fetchAll('SELECT * FROM mail_trusted_senders WHERE user_id = ? ORDER BY pattern ASC', [$userId]);
                foreach ($rows as $row) {
                    $id = (string)($row['id'] ?? '');
                    $pat = (string)($row['pattern'] ?? '');
                    if ($id !== '' && $pat !== '') {
                        $byId[$id] = [
                            'id' => $id,
                            'user_id' => $userId,
                            'pattern' => $pat,
                            'created_at' => (string)($row['created_at'] ?? ''),
                        ];
                    }
                }
            } catch (\Throwable) {}
        }

        if ($byId === []) {
            foreach ($this->readJsonStore('trusted_senders.json') as $row) {
                if (($row['user_id'] ?? '') === $userId) {
                    $id = (string)($row['id'] ?? '');
                    $pat = (string)($row['pattern'] ?? '');
                    if ($id !== '' && $pat !== '') {
                        $byId[$id] = [
                            'id' => $id,
                            'user_id' => $userId,
                            'pattern' => $pat,
                            'created_at' => (string)($row['created_at'] ?? ''),
                        ];
                    }
                }
            }
        }

        $items = array_values($byId);
        usort($items, static fn(array $a, array $b): int => strcmp($a['pattern'], $b['pattern']));
        return $items;
    }

    /**
     * Add an exact email or *@domain.tld wildcard rule to a user's trusted sender whitelist.
     *
     * @return array{id: string, user_id: string, pattern: string, created_at: string}
     */
    public function addTrustedSender(string $userId, string $rawPattern): array
    {
        $pattern = self::normalizeTrustedPattern($rawPattern);
        if ($pattern === '') {
            throw new InvalidArgumentException('Invalid trusted sender rule. Enter an email (orders@domain.com) or domain wildcard (*@domain.com).');
        }

        foreach ($this->getTrustedSenders($userId) as $existing) {
            if (strtolower($existing['pattern']) === $pattern) {
                return $existing;
            }
        }

        $record = [
            'id' => 'trs_' . bin2hex(random_bytes(8)),
            'user_id' => $userId,
            'pattern' => $pattern,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ];

        $this->withStoreLock('trusted_senders.json', function (array $entries) use ($userId, $pattern, $record): array {
            foreach ($entries as $e) {
                if (($e['user_id'] ?? '') === $userId && strtolower((string)($e['pattern'] ?? '')) === $pattern) {
                    return $entries;
                }
            }
            $entries[] = $record;
            return $entries;
        });

        if ($this->isMongo()) {
            $found = $this->db->mongoFindOne('mail_trusted_senders', ['user_id' => $userId, 'pattern' => $pattern]);
            if ($found === null) {
                $this->db->mongoInsert('mail_trusted_senders', $record);
            } else {
                $foundArr = self::toArrayRecursive($found);
                $record['id'] = (string)($foundArr['id'] ?? $record['id']);
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $exists = $this->db->fetch('SELECT * FROM mail_trusted_senders WHERE user_id = ? AND pattern = ? LIMIT 1', [$userId, $pattern]);
                if (!$exists) {
                    $this->db->execute(
                        'INSERT INTO mail_trusted_senders (id, user_id, pattern, created_at) VALUES (?, ?, ?, ?)',
                        [$record['id'], $userId, $pattern, $record['created_at']]
                    );
                } else {
                    $record['id'] = (string)$exists['id'];
                }
            } catch (\Throwable) {}
        }

        return $record;
    }

    /**
     * Remove a trusted sender rule owned by the user.
     */
    public function removeTrustedSender(string $userId, string $id): bool
    {
        $removed = false;
        $this->withStoreLock('trusted_senders.json', function (array $entries) use ($userId, $id, &$removed): array {
            return array_values(array_filter($entries, function (array $e) use ($userId, $id, &$removed): bool {
                if (($e['user_id'] ?? '') === $userId && ($e['id'] ?? '') === $id) {
                    $removed = true;
                    return false;
                }
                return true;
            }));
        });

        if ($this->isMongo()) {
            $deletedCount = $this->db->mongoDelete('mail_trusted_senders', ['id' => $id, 'user_id' => $userId]);
            if ($deletedCount > 0) {
                $removed = true;
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $affected = $this->db->execute('DELETE FROM mail_trusted_senders WHERE id = ? AND user_id = ?', [$id, $userId]);
                if ($affected > 0) {
                    $removed = true;
                }
            } catch (\Throwable) {}
        }

        return $removed;
    }

    /**
     * Return the matching whitelist pattern if $fromAddress matches an exact email or *@domain rule, or null.
     */
    public function isSenderTrusted(string $userId, string $fromAddress): ?string
    {
        $raw = strtolower(trim($fromAddress));
        if ($raw === '') {
            return null;
        }
        if (preg_match('/<([^>]+)>/', $raw, $m)) {
            $raw = trim($m[1]);
        }
        if (!filter_var($raw, FILTER_VALIDATE_EMAIL)) {
            return null;
        }

        $domain = substr(strrchr($raw, '@') ?: '', 1);
        $wildcardRule = null;
        foreach ($this->getTrustedSenders($userId) as $rule) {
            $pat = strtolower((string)($rule['pattern'] ?? ''));
            if ($pat === $raw) {
                return $pat;
            }
            if ($domain !== '' && $pat === '*@' . $domain) {
                $wildcardRule = $pat;
            }
        }

        return $wildcardRule;
    }

    /**
     * Aggregate inbound and outbound mail telemetry for the SecOps Queue & Workers monitor.
     *
     * @return array{counts: array<string, int>, items: list<array<string, mixed>>}
     */
    public function getMailQueueTelemetry(int $limit = 25): array
    {
        $byId = [];

        if ($this->isMongo()) {
            try {
                $docs = $this->db->mongoFind('mail_messages', [], ['sort' => ['created_at' => -1], 'limit' => max($limit * 3, 100)]);
                foreach ($docs as $doc) {
                    $norm = $this->normalizeMessage($doc);
                    if ($norm['id'] !== '') {
                        $byId[$norm['id']] = $norm;
                    }
                }
            } catch (\Throwable) {}
        } elseif ($this->isSqlAlive()) {
            try {
                $rows = $this->db->fetchAll('SELECT * FROM mail_messages ORDER BY created_at DESC LIMIT ?', [max($limit * 3, 100)]);
                foreach ($rows as $row) {
                    $norm = $this->normalizeMessage($row);
                    if ($norm['id'] !== '') {
                        $byId[$norm['id']] = $norm;
                    }
                }
            } catch (\Throwable) {}
        } else {
            foreach ($this->readJsonStore('messages.json') as $rawMsg) {
                $norm = $this->normalizeMessage($rawMsg);
                if ($norm['id'] !== '' && !isset($byId[$norm['id']])) {
                    $byId[$norm['id']] = $norm;
                }
            }
        }

        $messages = array_values($byId);
        usort($messages, static fn(array $a, array $b): int => strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? '')));

        $counts = [
            'total' => 0,
            'inbound' => 0,
            'outbound' => 0,
            'scanning' => 0,
            'delivered' => 0,
            'quarantined' => 0,
            'drafts' => 0,
        ];
        $items = [];

        foreach ($messages as $msg) {
            $folder = strtolower((string)($msg['folder'] ?? 'inbox'));
            $scanStatus = strtolower((string)($msg['scan_status'] ?? 'clean'));
            $fromAddr = strtolower((string)($msg['from_address'] ?? ''));
            $mailboxAddr = strtolower((string)($msg['mailbox_address'] ?? ''));

            if (in_array($folder, ['sent', 'drafts'], true)) {
                $direction = 'OUTBOUND';
            } elseif (in_array($folder, ['inbox', 'quarantine'], true)) {
                $direction = 'INBOUND';
            } else {
                $direction = ($fromAddr !== '' && $fromAddr === $mailboxAddr) ? 'OUTBOUND' : 'INBOUND';
            }

            if ($folder === 'drafts') {
                $queueStatus = 'DRAFT';
                $counts['drafts']++;
            } elseif (in_array($scanStatus, ['pending', 'scanning'], true)) {
                $queueStatus = 'SCANNING';
                $counts['scanning']++;
            } elseif ($folder === 'quarantine' || in_array($scanStatus, ['infected', 'suspicious', 'quarantined'], true)) {
                $queueStatus = 'QUARANTINED';
                $counts['quarantined']++;
            } elseif ($folder === 'trash') {
                $queueStatus = 'TRASHED';
            } else {
                $queueStatus = 'DELIVERED';
                $counts['delivered']++;
            }

            $counts['total']++;
            if ($direction === 'OUTBOUND') {
                $counts['outbound']++;
            } else {
                $counts['inbound']++;
            }

            if (count($items) < $limit) {
                $rawSubject = (string)($msg['subject'] ?? '(No Subject)');
                $rawFrom = (string)($msg['from_address'] ?? '');
                $rawTo = (string)($msg['to_address'] ?? '');

                // Exclude Inquiry Vault notification messages from SecOps queue telemetry
                // so inquiry references/metadata are never exposed outside /admin/inquiries.
                if (preg_match('/^\[NX-BRF-[A-Z0-9-]+\]/i', $rawSubject) === 1) {
                    continue;
                }

                $items[] = [
                    'id' => $msg['id'],
                    'direction' => $direction,
                    'from_address' => $rawFrom !== '' ? DataMasker::maskEmail($rawFrom) : '',
                    'to_address' => $rawTo !== '' ? DataMasker::maskEmail($rawTo) : '',
                    'subject' => $rawSubject,
                    'folder' => $folder,
                    'scan_status' => $scanStatus,
                    'spam_score' => (float)($msg['spam_score'] ?? 0.0),
                    'spam_action' => (string)($msg['spam_action'] ?? 'no action'),
                    'queue_status' => $queueStatus,
                    'scanned_at' => (string)($msg['scanned_at'] ?? ''),
                    'created_at' => (string)($msg['created_at'] ?? ''),
                ];
            }
        }

        return [
            'counts' => $counts,
            'items' => $items,
        ];
    }

    private function isMongo(): bool
    {
        return $this->db !== null && $this->db->getDriver() === 'mongodb' && $this->db->isAlive();
    }

    private function isSqlAlive(): bool
    {
        return $this->db !== null && $this->db->isSql() && $this->db->isAlive();
    }

    private function readJsonStore(string $filename): array
    {
        $path = $this->storeDir . '/' . $filename;
        if (!is_file($path) || !is_readable($path)) {
            return [];
        }
        $raw = @file_get_contents($path);
        if (!is_string($raw) || $raw === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    private function withStoreLock(string $filename, callable $mutator): void
    {
        if (!$this->isOwnedWritableDir($this->storeDir)) {
            $this->storeDir = $this->ensureFallbackStoreDir();
        }

        $path = $this->storeDir . '/' . $filename;
        $lockPath = $path . '.lock';
        $fp = @fopen($lockPath, 'c+');
        if ($fp === false) {
            $this->storeDir = $this->ensureFallbackStoreDir();
            $path = $this->storeDir . '/' . $filename;
            $lockPath = $path . '.lock';
            $fp = @fopen($lockPath, 'c+');
        }
        @chmod($lockPath, 0600);
        if ($fp !== false) {
            @flock($fp, LOCK_EX);
        }

        try {
            $current = $this->readJsonStore($filename);
            $next = $mutator($current);
            $encoded = json_encode($next, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            $written = @file_put_contents($path, $encoded, LOCK_EX);
            if ($written === false) {
                $this->storeDir = $this->ensureFallbackStoreDir();
                $path = $this->storeDir . '/' . $filename;
                file_put_contents($path, $encoded, LOCK_EX);
            }
            @chmod($path, 0600);
        } finally {
            if ($fp !== false) {
                @flock($fp, LOCK_UN);
                @fclose($fp);
            }
        }
    }
}

