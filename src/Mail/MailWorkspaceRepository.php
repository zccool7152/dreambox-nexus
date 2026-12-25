<?php
declare(strict_types=1);

namespace Nexus\Mail;

use InvalidArgumentException;
use Nexus\Database\Database;
use RuntimeException;

/**
 * Hybrid Webmail Workspace Repository (MongoDB + SQL + Atomic JSON Store Fallback)
 *
 * Persists dual-domain aliases, domain catch-all settings, custom folders,
 * custom tags, and automated email filter rules with deterministic evaluation.
 */
class MailWorkspaceRepository
{
    private ?Database $db;
    private string $storeDir;

    public const FILTER_FIELDS = ['from', 'to', 'subject', 'body', 'domain'];
    public const FILTER_OPERATORS = ['contains', 'not_contains', 'equals', 'starts_with', 'ends_with'];
    public const FILTER_ACTIONS = ['move_to_folder', 'archive', 'trash', 'add_tag', 'mark_read', 'star'];

    public const COLOR_PALETTE = [
        '#0369a1', '#087068', '#059669', '#1d4ed8', '#7c3aed',
        '#db2777', '#e85050', '#d97706', '#475569', '#0f172a',
    ];

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $configuredDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/mail'), '/');
        $this->storeDir = $this->resolveStoreDir($configuredDir);
    }

    private function resolveStoreDir(string $configuredDir): string
    {
        if ($this->isOwnedWritableDir($configuredDir)) {
            return $configuredDir;
        }
        $uid = function_exists('posix_geteuid') ? (string)posix_geteuid() : 'default';
        $fallbackDir = rtrim(sys_get_temp_dir(), '/') . '/nexus_mail_' . $uid;
        if (is_link($fallbackDir)) {
            throw new RuntimeException('Insecure symlink detected in fallback mail workspace store.');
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
        $probe = $dir . '/.nx_ws_probe_' . getmypid();
        $ok = @file_put_contents($probe, '1', LOCK_EX);
        if ($ok === false) {
            return false;
        }
        @unlink($probe);
        return true;
    }

    // ── Aliases ──────────────────────────────────────────────────────────────

    public function getAliasesForUser(string $userId): array
    {
        if ($this->isMongo()) {
            $docs = $this->db->mongoFind('mail_aliases', ['user_id' => $userId], ['sort' => ['created_at' => 1]]);
            return array_map([$this, 'normalizeAlias'], $docs);
        }
        if ($this->isSqlAlive()) {
            try {
                $rows = $this->db->fetchAll('SELECT * FROM mail_aliases WHERE user_id = ? ORDER BY created_at ASC', [$userId]);
                return array_map([$this, 'normalizeAlias'], $rows);
            } catch (\Throwable) {}
        }

        $out = [];
        foreach ($this->readJsonStore('aliases.json') as $row) {
            if (($row['user_id'] ?? '') === $userId) {
                $out[] = $this->normalizeAlias($row);
            }
        }
        return $out;
    }

    public function getAllAliases(): array
    {
        if ($this->isMongo()) {
            return array_map([$this, 'normalizeAlias'], $this->db->mongoFind('mail_aliases', [], ['sort' => ['created_at' => 1]]));
        }
        if ($this->isSqlAlive()) {
            try {
                return array_map([$this, 'normalizeAlias'], $this->db->fetchAll('SELECT * FROM mail_aliases ORDER BY created_at ASC'));
            } catch (\Throwable) {}
        }
        return array_map([$this, 'normalizeAlias'], $this->readJsonStore('aliases.json'));
    }

    public function findAliasByAddress(string $address, bool $activeOnly = true): ?array
    {
        $addr = strtolower(trim($address));
        if ($addr === '') {
            return null;
        }

        $filter = ['address' => $addr];
        if ($activeOnly) {
            $filter['is_active'] = true;
        }

        if ($this->isMongo()) {
            $doc = $this->db->mongoFindOne('mail_aliases', $filter);
            return $doc ? $this->normalizeAlias($doc) : null;
        }
        if ($this->isSqlAlive()) {
            try {
                $sql = $activeOnly
                    ? 'SELECT * FROM mail_aliases WHERE address = ? AND is_active = 1 LIMIT 1'
                    : 'SELECT * FROM mail_aliases WHERE address = ? LIMIT 1';
                $row = $this->db->fetch($sql, [$addr]);
                return $row ? $this->normalizeAlias($row) : null;
            } catch (\Throwable) {}
        }

        foreach ($this->readJsonStore('aliases.json') as $row) {
            if (strtolower((string)($row['address'] ?? '')) === $addr) {
                if ($activeOnly && empty($row['is_active'])) {
                    continue;
                }
                return $this->normalizeAlias($row);
            }
        }
        return null;
    }

    public function createAlias(string $userId, string $mailboxId, string $localPart, string $domain, ?MailRepository $mailRepo = null): array
    {
        $cleanLocal = MailRepository::normalizeLocalPart($localPart);
        if (!MailRepository::isValidLocalPart($cleanLocal)) {
            throw new InvalidArgumentException('Alias handle must be 2–32 characters using lowercase letters, numbers, dots, underscores, or hyphens.');
        }

        $cleanDomain = strtolower(trim($domain, " \t\n\r\0\x0B@"));
        if ($cleanDomain === '' || !preg_match('/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/', $cleanDomain)) {
            throw new InvalidArgumentException('Invalid alias domain.');
        }

        $address = $cleanLocal . '@' . $cleanDomain;

        if ($mailRepo !== null && $mailRepo->getMailboxByAnyAddress($address) !== null) {
            throw new RuntimeException("The address '{$address}' is already assigned to a primary mailbox.");
        }
        if ($this->findAliasByAddress($address, false) !== null) {
            throw new RuntimeException("The alias '{$address}' is already claimed.");
        }

        $record = [
            'id' => 'als_' . bin2hex(random_bytes(8)),
            'user_id' => $userId,
            'mailbox_id' => $mailboxId,
            'local_part' => $cleanLocal,
            'domain' => $cleanDomain,
            'address' => $address,
            'is_active' => true,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ];

        $this->withStoreLock('aliases.json', function (array $rows) use ($record): array {
            foreach ($rows as $existing) {
                if (strtolower((string)($existing['address'] ?? '')) === $record['address']) {
                    throw new RuntimeException("The alias '{$record['address']}' is already claimed.");
                }
            }
            $rows[] = $record;
            return $rows;
        });

        if ($this->isMongo()) {
            $this->db->mongoInsert('mail_aliases', $record);
        } elseif ($this->isSqlAlive()) {
            try {
                $this->db->execute(
                    'INSERT INTO mail_aliases (id, user_id, mailbox_id, local_part, domain, address, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                    [$record['id'], $record['user_id'], $record['mailbox_id'], $record['local_part'], $record['domain'], $record['address'], 1, $record['created_at']]
                );
            } catch (\Throwable) {}
        }

        return $this->normalizeAlias($record);
    }

    public function toggleAlias(string $userId, string $aliasId, bool $active): ?array
    {
        $updated = null;
        $this->withStoreLock('aliases.json', function (array $rows) use ($userId, $aliasId, $active, &$updated): array {
            foreach ($rows as $i => $row) {
                if (($row['id'] ?? '') === $aliasId && ($row['user_id'] ?? '') === $userId) {
                    $rows[$i]['is_active'] = $active;
                    $updated = $this->normalizeAlias($rows[$i]);
                    break;
                }
            }
            return $rows;
        });

        if ($this->isMongo()) {
            $this->db->mongoUpdate('mail_aliases', ['id' => $aliasId, 'user_id' => $userId], ['$set' => ['is_active' => $active]]);
            if ($updated === null) {
                $doc = $this->db->mongoFindOne('mail_aliases', ['id' => $aliasId, 'user_id' => $userId]);
                $updated = $doc ? $this->normalizeAlias($doc) : null;
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $this->db->execute('UPDATE mail_aliases SET is_active = ? WHERE id = ? AND user_id = ?', [$active ? 1 : 0, $aliasId, $userId]);
                if ($updated === null) {
                    $row = $this->db->fetch('SELECT * FROM mail_aliases WHERE id = ? AND user_id = ? LIMIT 1', [$aliasId, $userId]);
                    $updated = $row ? $this->normalizeAlias($row) : null;
                }
            } catch (\Throwable) {}
        }

        return $updated;
    }

    public function deleteAlias(string $userId, string $aliasId): bool
    {
        $deleted = false;
        $this->withStoreLock('aliases.json', function (array $rows) use ($userId, $aliasId, &$deleted): array {
            $next = [];
            foreach ($rows as $row) {
                if (($row['id'] ?? '') === $aliasId && ($row['user_id'] ?? '') === $userId) {
                    $deleted = true;
                    continue;
                }
                $next[] = $row;
            }
            return $next;
        });

        if ($this->isMongo()) {
            $deleted = $deleted || $this->db->mongoDelete('mail_aliases', ['id' => $aliasId, 'user_id' => $userId]) > 0;
        } elseif ($this->isSqlAlive()) {
            try {
                $deleted = $deleted || $this->db->execute('DELETE FROM mail_aliases WHERE id = ? AND user_id = ?', [$aliasId, $userId]) > 0;
            } catch (\Throwable) {}
        }

        return $deleted;
    }

    // ── Domain Catch-All Settings ────────────────────────────────────────────

    public function getDomainSettings(string $domain): array
    {
        $cleanDomain = strtolower(trim($domain, " \t\n\r\0\x0B@"));
        if ($this->isMongo()) {
            $doc = $this->db->mongoFindOne('mail_domain_settings', ['domain' => $cleanDomain]);
            if ($doc) {
                return $this->normalizeDomainSettings($doc);
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $row = $this->db->fetch('SELECT * FROM mail_domain_settings WHERE domain = ? LIMIT 1', [$cleanDomain]);
                if ($row) {
                    return $this->normalizeDomainSettings($row);
                }
            } catch (\Throwable) {}
        }

        foreach ($this->readJsonStore('domain_settings.json') as $row) {
            if (strtolower((string)($row['domain'] ?? '')) === $cleanDomain) {
                return $this->normalizeDomainSettings($row);
            }
        }

        return [
            'id' => '',
            'domain' => $cleanDomain,
            'catchall_enabled' => false,
            'catchall_user_id' => null,
            'catchall_address' => null,
            'updated_by' => null,
            'updated_at' => null,
        ];
    }

    public function saveDomainSettings(
        string $domain,
        bool $catchallEnabled,
        ?string $catchallUserId,
        ?string $catchallAddress,
        string $updatedBy
    ): array {
        $cleanDomain = strtolower(trim($domain, " \t\n\r\0\x0B@"));
        if ($cleanDomain === '' || !preg_match('/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/', $cleanDomain)) {
            throw new InvalidArgumentException('Invalid domain name.');
        }

        $record = [
            'id' => 'mds_' . substr(md5($cleanDomain), 0, 12),
            'domain' => $cleanDomain,
            'catchall_enabled' => $catchallEnabled,
            'catchall_user_id' => $catchallUserId !== null && trim($catchallUserId) !== '' ? trim($catchallUserId) : null,
            'catchall_address' => $catchallAddress !== null && trim($catchallAddress) !== '' ? strtolower(trim($catchallAddress)) : null,
            'updated_by' => $updatedBy,
            'updated_at' => gmdate('Y-m-d H:i:s'),
        ];

        $this->withStoreLock('domain_settings.json', function (array $rows) use ($record): array {
            $found = false;
            foreach ($rows as $i => $row) {
                if (strtolower((string)($row['domain'] ?? '')) === $record['domain']) {
                    $rows[$i] = $record;
                    $found = true;
                    break;
                }
            }
            if (!$found) {
                $rows[] = $record;
            }
            return $rows;
        });

        if ($this->isMongo()) {
            $existing = $this->db->mongoFindOne('mail_domain_settings', ['domain' => $cleanDomain]);
            if ($existing !== null) {
                $this->db->mongoUpdate('mail_domain_settings', ['domain' => $cleanDomain], ['$set' => $record]);
            } else {
                $this->db->mongoInsert('mail_domain_settings', $record);
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $existing = $this->db->fetch('SELECT id FROM mail_domain_settings WHERE domain = ? LIMIT 1', [$cleanDomain]);
                if ($existing) {
                    $this->db->execute(
                        'UPDATE mail_domain_settings SET catchall_enabled = ?, catchall_user_id = ?, catchall_address = ?, updated_by = ?, updated_at = ? WHERE domain = ?',
                        [$catchallEnabled ? 1 : 0, $record['catchall_user_id'], $record['catchall_address'], $updatedBy, $record['updated_at'], $cleanDomain]
                    );
                } else {
                    $this->db->execute(
                        'INSERT INTO mail_domain_settings (id, domain, catchall_enabled, catchall_user_id, catchall_address, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
                        [$record['id'], $cleanDomain, $catchallEnabled ? 1 : 0, $record['catchall_user_id'], $record['catchall_address'], $updatedBy, $record['updated_at']]
                    );
                }
            } catch (\Throwable) {}
        }

        return $this->normalizeDomainSettings($record);
    }

    // ── Custom Folders ───────────────────────────────────────────────────────

    public function getFolders(string $userId): array
    {
        if ($this->isMongo()) {
            $docs = $this->db->mongoFind('mail_folders', ['user_id' => $userId], ['sort' => ['sort_order' => 1, 'name' => 1]]);
            return array_map([$this, 'normalizeFolder'], $docs);
        }
        if ($this->isSqlAlive()) {
            try {
                $rows = $this->db->fetchAll('SELECT * FROM mail_folders WHERE user_id = ? ORDER BY sort_order ASC, name ASC', [$userId]);
                return array_map([$this, 'normalizeFolder'], $rows);
            } catch (\Throwable) {}
        }

        $out = [];
        foreach ($this->readJsonStore('folders.json') as $row) {
            if (($row['user_id'] ?? '') === $userId) {
                $out[] = $this->normalizeFolder($row);
            }
        }
        usort($out, fn(array $a, array $b) => ($a['sort_order'] <=> $b['sort_order']) ?: strcmp($a['name'], $b['name']));
        return $out;
    }

    public function getFolderById(string $userId, string $folderId): ?array
    {
        foreach ($this->getFolders($userId) as $f) {
            if ($f['id'] === $folderId) {
                return $f;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $options Optional: show_as_tab, include_archived, match_mode, filter_rules
     */
    public function createFolder(string $userId, string $name, string $color = '#0369a1', array $options = []): array
    {
        $cleanName = trim(preg_replace('/\s+/', ' ', $name) ?? '');
        if ($cleanName === '' || mb_strlen($cleanName) > 48) {
            throw new InvalidArgumentException('Folder name must be 1–48 characters.');
        }
        $slug = self::slugify($cleanName);
        if (in_array($slug, MailRepository::VALID_FOLDERS, true)) {
            throw new InvalidArgumentException("'{$cleanName}' is reserved for a system folder.");
        }
        $safeColor = self::sanitizeColor($color, '#0369a1');

        foreach ($this->getFolders($userId) as $existing) {
            if ($existing['slug'] === $slug) {
                throw new RuntimeException("Folder '{$cleanName}' already exists.");
            }
        }

        $record = [
            'id' => 'fld_' . bin2hex(random_bytes(6)),
            'user_id' => $userId,
            'name' => $cleanName,
            'slug' => $slug,
            'color' => $safeColor,
            'sort_order' => count($this->getFolders($userId)) + 1,
            'show_as_tab' => array_key_exists('show_as_tab', $options) ? (bool)$options['show_as_tab'] : true,
            'include_archived' => !empty($options['include_archived']),
            'match_mode' => (($options['match_mode'] ?? 'any') === 'all') ? 'all' : 'any',
            'filter_rules' => self::sanitizeFolderFilterRules($options['filter_rules'] ?? []),
            'created_at' => gmdate('Y-m-d H:i:s'),
        ];

        $this->withStoreLock('folders.json', function (array $rows) use ($record): array {
            $rows[] = $record;
            return $rows;
        });

        if ($this->isMongo()) {
            $this->db->mongoInsert('mail_folders', $record);
        } elseif ($this->isSqlAlive()) {
            try {
                $this->db->execute(
                    'INSERT INTO mail_folders (id, user_id, name, slug, color, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
                    [$record['id'], $record['user_id'], $record['name'], $record['slug'], $record['color'], $record['sort_order'], $record['created_at']]
                );
            } catch (\Throwable) {}
        }

        return $this->normalizeFolder($record);
    }

    /**
     * @param array<string, mixed> $options Optional: show_as_tab, include_archived, match_mode, filter_rules
     */
    public function renameFolder(string $userId, string $folderId, string $name, ?string $color = null, array $options = []): ?array
    {
        $cleanName = trim(preg_replace('/\s+/', ' ', $name) ?? '');
        if ($cleanName === '' || mb_strlen($cleanName) > 48) {
            throw new InvalidArgumentException('Folder name must be 1–48 characters.');
        }
        $slug = self::slugify($cleanName);
        if (in_array($slug, MailRepository::VALID_FOLDERS, true)) {
            throw new InvalidArgumentException("'{$cleanName}' is reserved for a system folder.");
        }
        $existing = $this->getFolderById($userId, $folderId);
        if ($existing === null) {
            return null;
        }
        $safeColor = $color !== null ? self::sanitizeColor($color, $existing['color']) : $existing['color'];
        $fields = ['name' => $cleanName, 'slug' => $slug, 'color' => $safeColor];
        if (array_key_exists('show_as_tab', $options)) {
            $fields['show_as_tab'] = (bool)$options['show_as_tab'];
        }
        if (array_key_exists('include_archived', $options)) {
            $fields['include_archived'] = (bool)$options['include_archived'];
        }
        if (array_key_exists('match_mode', $options)) {
            $fields['match_mode'] = (($options['match_mode'] ?? 'any') === 'all') ? 'all' : 'any';
        }
        if (array_key_exists('filter_rules', $options)) {
            $fields['filter_rules'] = self::sanitizeFolderFilterRules($options['filter_rules']);
        }

        $updated = null;
        $this->withStoreLock('folders.json', function (array $rows) use ($userId, $folderId, $fields, &$updated): array {
            foreach ($rows as $i => $row) {
                if (($row['id'] ?? '') === $folderId && ($row['user_id'] ?? '') === $userId) {
                    $rows[$i] = array_merge($row, $fields);
                    $updated = $this->normalizeFolder($rows[$i]);
                    break;
                }
            }
            return $rows;
        });

        if ($this->isMongo()) {
            $this->db->mongoUpdate('mail_folders', ['id' => $folderId, 'user_id' => $userId], ['$set' => $fields]);
        } elseif ($this->isSqlAlive()) {
            try {
                $this->db->execute('UPDATE mail_folders SET name = ?, slug = ?, color = ? WHERE id = ? AND user_id = ?', [$cleanName, $slug, $safeColor, $folderId, $userId]);
            } catch (\Throwable) {}
        }

        return $updated ?? array_merge($existing, $fields);
    }

    public function deleteFolder(string $userId, string $folderId): bool
    {
        $deleted = false;
        $this->withStoreLock('folders.json', function (array $rows) use ($userId, $folderId, &$deleted): array {
            $next = [];
            foreach ($rows as $row) {
                if (($row['id'] ?? '') === $folderId && ($row['user_id'] ?? '') === $userId) {
                    $deleted = true;
                    continue;
                }
                $next[] = $row;
            }
            return $next;
        });

        if ($this->isMongo()) {
            $deleted = $deleted || $this->db->mongoDelete('mail_folders', ['id' => $folderId, 'user_id' => $userId]) > 0;
        } elseif ($this->isSqlAlive()) {
            try {
                $deleted = $deleted || $this->db->execute('DELETE FROM mail_folders WHERE id = ? AND user_id = ?', [$folderId, $userId]) > 0;
            } catch (\Throwable) {}
        }

        return $deleted;
    }

    // ── Custom Tags ──────────────────────────────────────────────────────────

    public function getTags(string $userId): array
    {
        if ($this->isMongo()) {
            $docs = $this->db->mongoFind('mail_tags', ['user_id' => $userId], ['sort' => ['name' => 1]]);
            return array_map([$this, 'normalizeTag'], $docs);
        }
        if ($this->isSqlAlive()) {
            try {
                $rows = $this->db->fetchAll('SELECT * FROM mail_tags WHERE user_id = ? ORDER BY name ASC', [$userId]);
                return array_map([$this, 'normalizeTag'], $rows);
            } catch (\Throwable) {}
        }

        $out = [];
        foreach ($this->readJsonStore('tags.json') as $row) {
            if (($row['user_id'] ?? '') === $userId) {
                $out[] = $this->normalizeTag($row);
            }
        }
        usort($out, fn(array $a, array $b) => strcmp($a['name'], $b['name']));
        return $out;
    }

    public function getTagById(string $userId, string $tagId): ?array
    {
        foreach ($this->getTags($userId) as $t) {
            if ($t['id'] === $tagId) {
                return $t;
            }
        }
        return null;
    }

    public function createTag(string $userId, string $name, string $color = '#087068'): array
    {
        $cleanName = trim(preg_replace('/\s+/', ' ', $name) ?? '');
        if ($cleanName === '' || mb_strlen($cleanName) > 32) {
            throw new InvalidArgumentException('Tag name must be 1–32 characters.');
        }
        $safeColor = self::sanitizeColor($color, '#087068');
        foreach ($this->getTags($userId) as $existing) {
            if (strtolower($existing['name']) === strtolower($cleanName)) {
                throw new RuntimeException("Tag '{$cleanName}' already exists.");
            }
        }

        $record = [
            'id' => 'tag_' . bin2hex(random_bytes(6)),
            'user_id' => $userId,
            'name' => $cleanName,
            'color' => $safeColor,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ];

        $this->withStoreLock('tags.json', function (array $rows) use ($record): array {
            $rows[] = $record;
            return $rows;
        });

        if ($this->isMongo()) {
            $this->db->mongoInsert('mail_tags', $record);
        } elseif ($this->isSqlAlive()) {
            try {
                $this->db->execute(
                    'INSERT INTO mail_tags (id, user_id, name, color, created_at) VALUES (?, ?, ?, ?, ?)',
                    [$record['id'], $record['user_id'], $record['name'], $record['color'], $record['created_at']]
                );
            } catch (\Throwable) {}
        }

        return $this->normalizeTag($record);
    }

    public function updateTag(string $userId, string $tagId, string $name, string $color): ?array
    {
        $cleanName = trim(preg_replace('/\s+/', ' ', $name) ?? '');
        if ($cleanName === '' || mb_strlen($cleanName) > 32) {
            throw new InvalidArgumentException('Tag name must be 1–32 characters.');
        }
        $existing = $this->getTagById($userId, $tagId);
        if ($existing === null) {
            return null;
        }
        $safeColor = self::sanitizeColor($color, $existing['color']);
        $fields = ['name' => $cleanName, 'color' => $safeColor];

        $updated = null;
        $this->withStoreLock('tags.json', function (array $rows) use ($userId, $tagId, $fields, &$updated): array {
            foreach ($rows as $i => $row) {
                if (($row['id'] ?? '') === $tagId && ($row['user_id'] ?? '') === $userId) {
                    $rows[$i] = array_merge($row, $fields);
                    $updated = $this->normalizeTag($rows[$i]);
                    break;
                }
            }
            return $rows;
        });

        if ($this->isMongo()) {
            $this->db->mongoUpdate('mail_tags', ['id' => $tagId, 'user_id' => $userId], ['$set' => $fields]);
        } elseif ($this->isSqlAlive()) {
            try {
                $this->db->execute('UPDATE mail_tags SET name = ?, color = ? WHERE id = ? AND user_id = ?', [$cleanName, $safeColor, $tagId, $userId]);
            } catch (\Throwable) {}
        }

        return $updated ?? array_merge($existing, $fields);
    }

    public function deleteTag(string $userId, string $tagId): bool
    {
        $deleted = false;
        $this->withStoreLock('tags.json', function (array $rows) use ($userId, $tagId, &$deleted): array {
            $next = [];
            foreach ($rows as $row) {
                if (($row['id'] ?? '') === $tagId && ($row['user_id'] ?? '') === $userId) {
                    $deleted = true;
                    continue;
                }
                $next[] = $row;
            }
            return $next;
        });

        if ($this->isMongo()) {
            $deleted = $deleted || $this->db->mongoDelete('mail_tags', ['id' => $tagId, 'user_id' => $userId]) > 0;
        } elseif ($this->isSqlAlive()) {
            try {
                $deleted = $deleted || $this->db->execute('DELETE FROM mail_tags WHERE id = ? AND user_id = ?', [$tagId, $userId]) > 0;
            } catch (\Throwable) {}
        }

        return $deleted;
    }

    // ── Email Filters ────────────────────────────────────────────────────────

    public function getFilters(string $userId): array
    {
        if ($this->isMongo()) {
            $docs = $this->db->mongoFind('mail_filters', ['user_id' => $userId], ['sort' => ['priority' => 1, 'created_at' => 1]]);
            return array_map([$this, 'normalizeFilter'], $docs);
        }
        if ($this->isSqlAlive()) {
            try {
                $rows = $this->db->fetchAll('SELECT * FROM mail_filters WHERE user_id = ? ORDER BY priority ASC, created_at ASC', [$userId]);
                return array_map([$this, 'normalizeFilter'], $rows);
            } catch (\Throwable) {}
        }

        $out = [];
        foreach ($this->readJsonStore('filters.json') as $row) {
            if (($row['user_id'] ?? '') === $userId) {
                $out[] = $this->normalizeFilter($row);
            }
        }
        usort($out, fn(array $a, array $b) => ($a['priority'] <=> $b['priority']) ?: strcmp($a['created_at'], $b['created_at']));
        return $out;
    }

    public function saveFilter(string $userId, array $data): array
    {
        $id = trim((string)($data['id'] ?? ''));
        $isUpdate = $id !== '' && (bool)preg_match('/^flt_[a-f0-9]{8,24}$/', $id);
        if (!$isUpdate) {
            $id = 'flt_' . bin2hex(random_bytes(6));
        }

        $name = trim((string)($data['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 80) {
            throw new InvalidArgumentException('Filter name must be 1–80 characters.');
        }

        $priority = max(1, min(999, (int)($data['priority'] ?? 10)));
        $isActive = array_key_exists('is_active', $data) ? !empty($data['is_active']) : true;
        $matchMode = strtolower(trim((string)($data['match_mode'] ?? 'all'))) === 'any' ? 'any' : 'all';

        $rawConditions = is_array($data['conditions'] ?? null) ? $data['conditions'] : [];
        $conditions = [];
        foreach ($rawConditions as $cond) {
            if (!is_array($cond)) continue;
            $field = strtolower(trim((string)($cond['field'] ?? '')));
            $op = strtolower(trim((string)($cond['operator'] ?? 'contains')));
            $val = trim((string)($cond['value'] ?? ''));
            if (!in_array($field, self::FILTER_FIELDS, true) || !in_array($op, self::FILTER_OPERATORS, true) || $val === '') {
                continue;
            }
            $conditions[] = ['field' => $field, 'operator' => $op, 'value' => $val];
        }
        if (empty($conditions)) {
            throw new InvalidArgumentException('At least one valid filter condition (field, operator, value) is required.');
        }

        $rawActions = is_array($data['actions'] ?? null) ? $data['actions'] : [];
        $actions = [];
        foreach ($rawActions as $act) {
            if (!is_array($act)) continue;
            $type = strtolower(trim((string)($act['type'] ?? '')));
            $val = trim((string)($act['value'] ?? ''));
            if (!in_array($type, self::FILTER_ACTIONS, true)) {
                continue;
            }
            if (in_array($type, ['move_to_folder', 'add_tag'], true) && $val === '') {
                continue;
            }
            $actions[] = ['type' => $type, 'value' => $val];
        }
        if (empty($actions)) {
            throw new InvalidArgumentException('At least one valid filter action is required.');
        }

        $now = gmdate('Y-m-d H:i:s');
        $record = [
            'id' => $id,
            'user_id' => $userId,
            'name' => $name,
            'priority' => $priority,
            'is_active' => $isActive,
            'match_mode' => $matchMode,
            'conditions_json' => json_encode($conditions, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'actions_json' => json_encode($actions, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $this->withStoreLock('filters.json', function (array $rows) use ($record, $userId, $id): array {
            $found = false;
            foreach ($rows as $i => $row) {
                if (($row['id'] ?? '') === $id && ($row['user_id'] ?? '') === $userId) {
                    $record['created_at'] = (string)($row['created_at'] ?? $record['created_at']);
                    $rows[$i] = $record;
                    $found = true;
                    break;
                }
            }
            if (!$found) {
                $rows[] = $record;
            }
            return $rows;
        });

        if ($this->isMongo()) {
            $existing = $this->db->mongoFindOne('mail_filters', ['id' => $id, 'user_id' => $userId]);
            if ($existing !== null) {
                $this->db->mongoUpdate('mail_filters', ['id' => $id, 'user_id' => $userId], ['$set' => $record]);
            } else {
                $this->db->mongoInsert('mail_filters', $record);
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $existing = $this->db->fetch('SELECT id FROM mail_filters WHERE id = ? AND user_id = ? LIMIT 1', [$id, $userId]);
                if ($existing) {
                    $this->db->execute(
                        'UPDATE mail_filters SET name = ?, priority = ?, is_active = ?, match_mode = ?, conditions_json = ?, actions_json = ?, updated_at = ? WHERE id = ? AND user_id = ?',
                        [$record['name'], $record['priority'], $isActive ? 1 : 0, $record['match_mode'], $record['conditions_json'], $record['actions_json'], $record['updated_at'], $id, $userId]
                    );
                } else {
                    $this->db->execute(
                        'INSERT INTO mail_filters (id, user_id, name, priority, is_active, match_mode, conditions_json, actions_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                        [$record['id'], $record['user_id'], $record['name'], $record['priority'], $isActive ? 1 : 0, $record['match_mode'], $record['conditions_json'], $record['actions_json'], $record['created_at'], $record['updated_at']]
                    );
                }
            } catch (\Throwable) {}
        }

        return $this->normalizeFilter($record);
    }

    public function toggleFilter(string $userId, string $filterId, bool $active): ?array
    {
        $updated = null;
        $this->withStoreLock('filters.json', function (array $rows) use ($userId, $filterId, $active, &$updated): array {
            foreach ($rows as $i => $row) {
                if (($row['id'] ?? '') === $filterId && ($row['user_id'] ?? '') === $userId) {
                    $rows[$i]['is_active'] = $active;
                    $rows[$i]['updated_at'] = gmdate('Y-m-d H:i:s');
                    $updated = $this->normalizeFilter($rows[$i]);
                    break;
                }
            }
            return $rows;
        });

        if ($this->isMongo()) {
            $this->db->mongoUpdate('mail_filters', ['id' => $filterId, 'user_id' => $userId], ['$set' => ['is_active' => $active, 'updated_at' => gmdate('Y-m-d H:i:s')]]);
            if ($updated === null) {
                $doc = $this->db->mongoFindOne('mail_filters', ['id' => $filterId, 'user_id' => $userId]);
                $updated = $doc ? $this->normalizeFilter($doc) : null;
            }
        } elseif ($this->isSqlAlive()) {
            try {
                $this->db->execute('UPDATE mail_filters SET is_active = ?, updated_at = ? WHERE id = ? AND user_id = ?', [$active ? 1 : 0, gmdate('Y-m-d H:i:s'), $filterId, $userId]);
            } catch (\Throwable) {}
        }

        return $updated;
    }

    public function deleteFilter(string $userId, string $filterId): bool
    {
        $deleted = false;
        $this->withStoreLock('filters.json', function (array $rows) use ($userId, $filterId, &$deleted): array {
            $next = [];
            foreach ($rows as $row) {
                if (($row['id'] ?? '') === $filterId && ($row['user_id'] ?? '') === $userId) {
                    $deleted = true;
                    continue;
                }
                $next[] = $row;
            }
            return $next;
        });

        if ($this->isMongo()) {
            $deleted = $deleted || $this->db->mongoDelete('mail_filters', ['id' => $filterId, 'user_id' => $userId]) > 0;
        } elseif ($this->isSqlAlive()) {
            try {
                $deleted = $deleted || $this->db->execute('DELETE FROM mail_filters WHERE id = ? AND user_id = ?', [$filterId, $userId]) > 0;
            } catch (\Throwable) {}
        }

        return $deleted;
    }

    /**
     * Evaluate all active filters for a user against a normalized message array.
     *
     * @return array{folder: ?string, tags: list<string>, is_read: ?bool, is_starred: ?bool, archived_at: ?string, matched_filters: list<string>}
     */
    /**
     * Evaluate whether a message matches a list of filter conditions.
     *
     * @param array<string, mixed> $message
     * @param list<array<string, mixed>> $conditions
     */
    public static function messageMatchesConditions(array $message, array $conditions, string $matchMode = 'all'): bool
    {
        if (empty($conditions)) {
            return false;
        }
        $fromAddr = strtolower(trim((string)($message['from_address'] ?? '')));
        $atPos = strrpos($fromAddr, '@');
        $fromDomain = $atPos !== false ? substr($fromAddr, $atPos + 1) : '';
        $fieldMap = [
            'from' => strtolower(trim((string)($message['from_name'] ?? '') . ' ' . $fromAddr)),
            'to' => strtolower(trim((string)($message['to_address'] ?? ''))),
            'subject' => strtolower(trim((string)($message['subject'] ?? ''))),
            'body' => strtolower(trim((string)($message['body_text'] ?? ''))),
            'domain' => $fromDomain,
        ];

        $matchAll = ($matchMode !== 'any');
        $matched = $matchAll;
        foreach ($conditions as $cond) {
            $field = (string)($cond['field'] ?? '');
            $op = (string)($cond['operator'] ?? 'contains');
            $needle = strtolower(trim((string)($cond['value'] ?? '')));
            $hay = $fieldMap[$field] ?? '';

            $condOk = match ($op) {
                'contains' => $needle !== '' && str_contains($hay, $needle),
                'not_contains' => $needle !== '' && !str_contains($hay, $needle),
                'equals' => $hay === $needle,
                'starts_with' => $needle !== '' && str_starts_with($hay, $needle),
                'ends_with' => $needle !== '' && str_ends_with($hay, $needle),
                default => false,
            };

            if ($matchAll && !$condOk) {
                return false;
            }
            if (!$matchAll && $condOk) {
                return true;
            }
        }
        return $matched;
    }

    /**
     * Validate and normalize per-folder dynamic view filter rules.
     *
     * @return list<array{field: string, operator: string, value: string}>
     */
    public static function sanitizeFolderFilterRules(mixed $raw): array
    {
        if (is_string($raw)) {
            $decoded = json_decode($raw, true);
            $raw = is_array($decoded) ? $decoded : [];
        }
        if (!is_array($raw)) {
            return [];
        }
        $out = [];
        foreach ($raw as $item) {
            if (!is_array($item)) {
                continue;
            }
            $field = strtolower(trim((string)($item['field'] ?? '')));
            $op = strtolower(trim((string)($item['operator'] ?? 'contains')));
            $val = trim((string)($item['value'] ?? ''));
            if (!in_array($field, self::FILTER_FIELDS, true) || !in_array($op, self::FILTER_OPERATORS, true) || $val === '') {
                continue;
            }
            $out[] = [
                'field' => $field,
                'operator' => $op,
                'value' => mb_substr($val, 0, 160),
            ];
            if (count($out) >= 10) {
                break;
            }
        }
        return $out;
    }

    /**
     * Resolve all messages visible in a custom folder view tab:
     *   - messages explicitly filed in `folder:<id>`
     *   - messages matching the folder's own `filter_rules` (or active user filters moving to `folder:<id>`)
     *   - optionally including `archive` messages when `include_archived` is true (NEVER includes `trash`)
     *
     * @param array<string, mixed> $folderDef
     * @param list<array<string, mixed>> $allUserMessages
     * @return list<array<string, mixed>>
     */
    public function resolveFolderViewMessages(string $userId, array $folderDef, array $allUserMessages, string $search = ''): array
    {
        $folderId = (string)($folderDef['id'] ?? '');
        $folderKey = 'folder:' . $folderId;
        $includeArchived = !empty($folderDef['include_archived']);
        $matchMode = (($folderDef['match_mode'] ?? 'any') === 'all') ? 'all' : 'any';
        $directRules = self::sanitizeFolderFilterRules($folderDef['filter_rules'] ?? []);

        // Also include active mail filters targeting this folder
        $linkedFilters = [];
        foreach ($this->getFilters($userId) as $flt) {
            if (empty($flt['is_active'])) {
                continue;
            }
            foreach ((array)($flt['actions'] ?? []) as $act) {
                if (($act['type'] ?? '') === 'move_to_folder' && ($act['value'] ?? '') === $folderKey) {
                    $linkedFilters[] = [
                        'conditions' => (array)($flt['conditions'] ?? []),
                        'match_mode' => (string)($flt['match_mode'] ?? 'all'),
                    ];
                    break;
                }
            }
        }

        $needle = strtolower(trim($search));
        $matched = [];
        $seen = [];

        foreach ($allUserMessages as $msg) {
            $id = (string)($msg['id'] ?? '');
            if ($id === '' || isset($seen[$id])) {
                continue;
            }
            $msgFolder = (string)($msg['folder'] ?? 'inbox');
            if ($msgFolder === 'trash') {
                continue;
            }

            $inFolder = ($msgFolder === $folderKey);
            if (!$inFolder) {
                if ($msgFolder === 'archive' && !$includeArchived) {
                    continue;
                }
                $hit = false;
                if ($directRules !== [] && self::messageMatchesConditions($msg, $directRules, $matchMode)) {
                    $hit = true;
                }
                if (!$hit && $linkedFilters !== []) {
                    foreach ($linkedFilters as $lf) {
                        if (self::messageMatchesConditions($msg, $lf['conditions'], $lf['match_mode'])) {
                            $hit = true;
                            break;
                        }
                    }
                }
                if (!$hit) {
                    continue;
                }
            }

            if ($needle !== '') {
                $hay = strtolower(
                    ($msg['subject'] ?? '') . ' ' .
                    ($msg['from_name'] ?? '') . ' ' .
                    ($msg['from_address'] ?? '') . ' ' .
                    ($msg['to_address'] ?? '') . ' ' .
                    ($msg['body_text'] ?? '')
                );
                if (!str_contains($hay, $needle)) {
                    continue;
                }
            }

            $seen[$id] = true;
            $matched[] = $msg;
        }

        usort($matched, static fn (array $a, array $b): int => strcmp((string)($b['created_at'] ?? ''), (string)($a['created_at'] ?? '')));
        return $matched;
    }

    public function evaluateFilters(string $userId, array $message): array
    {
        $result = [
            'folder' => null,
            'tags' => [],
            'is_read' => null,
            'is_starred' => null,
            'archived_at' => null,
            'matched_filters' => [],
        ];

        foreach ($this->getFilters($userId) as $filter) {
            if (empty($filter['is_active'])) {
                continue;
            }
            $conditions = (array)($filter['conditions'] ?? []);
            if (empty($conditions)) {
                continue;
            }

            $matchMode = (($filter['match_mode'] ?? 'all') === 'any') ? 'any' : 'all';
            if (!self::messageMatchesConditions($message, $conditions, $matchMode)) {
                continue;
            }

            $result['matched_filters'][] = $filter['id'];

            foreach ((array)($filter['actions'] ?? []) as $act) {
                $type = (string)($act['type'] ?? '');
                $val = (string)($act['value'] ?? '');
                switch ($type) {
                    case 'move_to_folder':
                        if ($val !== '') {
                            $result['folder'] = $val;
                        }
                        break;
                    case 'archive':
                        $result['folder'] = 'archive';
                        $result['archived_at'] = gmdate('Y-m-d H:i:s');
                        break;
                    case 'trash':
                        $result['folder'] = 'trash';
                        break;
                    case 'add_tag':
                        if ($val !== '' && !in_array($val, $result['tags'], true)) {
                            $result['tags'][] = $val;
                        }
                        break;
                    case 'mark_read':
                        $result['is_read'] = true;
                        break;
                    case 'star':
                        $result['is_starred'] = true;
                        break;
                }
            }
        }

        return $result;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    public static function slugify(string $name): string
    {
        $s = strtolower(trim($name));
        $s = preg_replace('/[^a-z0-9]+/', '-', $s) ?? 'folder';
        return trim($s, '-') ?: 'folder';
    }

    public static function sanitizeColor(string $color, string $fallback): string
    {
        $c = strtolower(trim($color));
        return (bool)preg_match('/^#[0-9a-f]{6}$/', $c) ? $c : $fallback;
    }

    private function normalizeAlias(array|object $r): array
    {
        $r = self::toArrayRecursive($r);
        return [
            'id' => (string)($r['id'] ?? ''),
            'user_id' => (string)($r['user_id'] ?? ''),
            'mailbox_id' => (string)($r['mailbox_id'] ?? ''),
            'local_part' => strtolower((string)($r['local_part'] ?? '')),
            'domain' => strtolower((string)($r['domain'] ?? '')),
            'address' => strtolower((string)($r['address'] ?? '')),
            'is_active' => array_key_exists('is_active', $r) ? !empty($r['is_active']) : true,
            'created_at' => (string)($r['created_at'] ?? ''),
        ];
    }

    private function normalizeDomainSettings(array|object $r): array
    {
        $r = self::toArrayRecursive($r);
        return [
            'id' => (string)($r['id'] ?? ''),
            'domain' => strtolower((string)($r['domain'] ?? '')),
            'catchall_enabled' => !empty($r['catchall_enabled']),
            'catchall_user_id' => !empty($r['catchall_user_id']) ? (string)$r['catchall_user_id'] : null,
            'catchall_address' => !empty($r['catchall_address']) ? strtolower((string)$r['catchall_address']) : null,
            'updated_by' => !empty($r['updated_by']) ? (string)$r['updated_by'] : null,
            'updated_at' => !empty($r['updated_at']) ? (string)$r['updated_at'] : null,
        ];
    }

    private function normalizeFolder(array|object $r): array
    {
        $r = self::toArrayRecursive($r);
        return [
            'id' => (string)($r['id'] ?? ''),
            'user_id' => (string)($r['user_id'] ?? ''),
            'name' => (string)($r['name'] ?? ''),
            'slug' => (string)($r['slug'] ?? ''),
            'color' => self::sanitizeColor((string)($r['color'] ?? '#0369a1'), '#0369a1'),
            'sort_order' => (int)($r['sort_order'] ?? 0),
            'show_as_tab' => array_key_exists('show_as_tab', $r) ? (bool)$r['show_as_tab'] : true,
            'include_archived' => !empty($r['include_archived']),
            'match_mode' => (($r['match_mode'] ?? 'any') === 'all') ? 'all' : 'any',
            'filter_rules' => self::sanitizeFolderFilterRules($r['filter_rules'] ?? []),
            'created_at' => (string)($r['created_at'] ?? ''),
        ];
    }

    private function normalizeTag(array|object $r): array
    {
        $r = self::toArrayRecursive($r);
        return [
            'id' => (string)($r['id'] ?? ''),
            'user_id' => (string)($r['user_id'] ?? ''),
            'name' => (string)($r['name'] ?? ''),
            'color' => self::sanitizeColor((string)($r['color'] ?? '#087068'), '#087068'),
            'created_at' => (string)($r['created_at'] ?? ''),
        ];
    }

    private function normalizeFilter(array|object $r): array
    {
        $r = self::toArrayRecursive($r);
        $conditions = $r['conditions'] ?? ($r['conditions_json'] ?? []);
        if (is_string($conditions)) {
            $conditions = json_decode($conditions, true) ?: [];
        }
        $actions = $r['actions'] ?? ($r['actions_json'] ?? []);
        if (is_string($actions)) {
            $actions = json_decode($actions, true) ?: [];
        }
        return [
            'id' => (string)($r['id'] ?? ''),
            'user_id' => (string)($r['user_id'] ?? ''),
            'name' => (string)($r['name'] ?? ''),
            'priority' => (int)($r['priority'] ?? 10),
            'is_active' => array_key_exists('is_active', $r) ? !empty($r['is_active']) : true,
            'match_mode' => strtolower((string)($r['match_mode'] ?? 'all')) === 'any' ? 'any' : 'all',
            'conditions' => is_array($conditions) ? array_values($conditions) : [],
            'actions' => is_array($actions) ? array_values($actions) : [],
            'created_at' => (string)($r['created_at'] ?? ''),
            'updated_at' => (string)($r['updated_at'] ?? ''),
        ];
    }

    private static function toArrayRecursive(mixed $value): mixed
    {
        if (is_object($value)) {
            $value = $value instanceof \Traversable ? iterator_to_array($value) : (array)$value;
        }
        if (!is_array($value)) {
            return $value;
        }
        foreach ($value as $k => $v) {
            $value[$k] = self::toArrayRecursive($v);
        }
        return $value;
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
        if (!is_file($path)) {
            return [];
        }
        $raw = @file_get_contents($path);
        if (!is_string($raw) || trim($raw) === '') {
            return [];
        }
        $data = json_decode($raw, true);
        return is_array($data) ? $data : [];
    }

    private function withStoreLock(string $filename, callable $mutator): void
    {
        $path = $this->storeDir . '/' . $filename;
        $lockPath = $path . '.lock';
        $fp = @fopen($lockPath, 'c+');
        @chmod($lockPath, 0600);
        if ($fp !== false) {
            @flock($fp, LOCK_EX);
        }
        try {
            $current = $this->readJsonStore($filename);
            $next = $mutator($current);
            $encoded = json_encode($next, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            @file_put_contents($path, $encoded, LOCK_EX);
            @chmod($path, 0600);
        } finally {
            if ($fp !== false) {
                @flock($fp, LOCK_UN);
                @fclose($fp);
            }
        }
    }
}
