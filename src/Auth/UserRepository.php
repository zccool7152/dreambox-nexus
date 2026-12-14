<?php
declare(strict_types=1);

namespace Nexus\Auth;

use Nexus\Core\Env;
use Nexus\Crypto\Crypto;
use Nexus\Crypto\Hasher;
use Nexus\Database\Database;
use RuntimeException;

class UserRepository
{
    /** PCI-DSS v4.0 Req 8.3.6 minimum password length (alphabetic + numeric required) */
    public const MIN_PASSWORD_LENGTH = 12;

    /** PCI-DSS v4.0 Req 8.3.7 password reuse history depth */
    public const PASSWORD_HISTORY_LIMIT = 4;

    private ?Database $db;
    private Hasher $hasher;
    private ?Crypto $crypto;
    private static array $memoryStore = [];

    /**
     * Validate password against PCI-DSS v4.0 Req 8.3.6 (>= 12 chars, both alphabetic and numeric).
     */
    public static function validatePasswordPolicy(string $password): ?string
    {
        if (strlen($password) < self::MIN_PASSWORD_LENGTH) {
            return 'Password must be at least ' . self::MIN_PASSWORD_LENGTH . ' characters long (PCI-DSS v4.0 Req 8.3.6).';
        }
        if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/[0-9]/', $password)) {
            return 'Password must contain both alphabetic and numeric characters (PCI-DSS v4.0 Req 8.3.6).';
        }
        return null;
    }

    /**
     * Check whether a candidate plaintext password matches any hash in password history (PCI-DSS Req 8.3.7).
     *
     * @param array<int, string> $historyHashes
     */
    public static function isPasswordInHistory(string $candidatePassword, array $historyHashes, Hasher $hasher): bool
    {
        foreach (array_slice($historyHashes, 0, self::PASSWORD_HISTORY_LIMIT) as $oldHash) {
            if (is_string($oldHash) && $oldHash !== '' && $hasher->verify($candidatePassword, $oldHash)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Prepend the previous password hash and cap history to PASSWORD_HISTORY_LIMIT entries.
     *
     * @param array<int, string> $existingHistory
     * @return array<int, string>
     */
    public static function appendPasswordHistory(array $existingHistory, ?string $previousHash): array
    {
        $history = array_values(array_filter($existingHistory, static fn($h): bool => is_string($h) && $h !== ''));
        if ($previousHash !== null && $previousHash !== '') {
            array_unshift($history, $previousHash);
        }
        return array_slice($history, 0, self::PASSWORD_HISTORY_LIMIT);
    }

    public function __construct(?Database $db = null, ?Hasher $hasher = null, ?Crypto $crypto = null)
    {
        $this->db = $db;
        $this->hasher = $hasher ?? new Hasher();
        $this->crypto = $crypto;
    }

    public function isMongo(): bool
    {
        return $this->db !== null && $this->db->getDriver() === 'mongodb' && $this->db->isAlive();
    }

    public function findById(string $id): ?array
    {
        if ($this->isMongo()) {
            $user = $this->db->mongoFindOne('users', ['id' => $id]);
            if ($user === null && strlen($id) === 24 && ctype_xdigit($id)) {
                $oidClass = '\\MongoDB\\BSON\\ObjectId';
                $user = $this->db->mongoFindOne('users', ['_id' => new $oidClass($id)]);
            }
            return $user ? $this->normalizeUser($user) : null;
        }

        if ($this->db !== null && $this->db->isAlive()) {
            $user = $this->db->fetch("SELECT * FROM users WHERE id = ?", [$id]);
            if ($user) {
                $user['roles'] = $this->getUserRolesFromSql($id);
                $user['groups'] = $this->getUserGroupsFromSql($id);
                return $this->normalizeUser($user);
            }
        }

        if (isset(self::$memoryStore[$id])) {
            return $this->normalizeUser(self::$memoryStore[$id]);
        }

        return null;
    }

    public function findByEmail(string $email): ?array
    {
        $email = strtolower(trim($email));

        if ($this->isMongo()) {
            $user = $this->db->mongoFindOne('users', ['email' => $email]);
            return $user ? $this->normalizeUser($user) : null;
        }

        if ($this->db !== null && $this->db->isAlive()) {
            $user = $this->db->fetch("SELECT * FROM users WHERE email = ?", [$email]);
            if ($user) {
                $user['roles'] = $this->getUserRolesFromSql($user['id']);
                $user['groups'] = $this->getUserGroupsFromSql($user['id']);
                return $this->normalizeUser($user);
            }
        }

        foreach (self::$memoryStore as $mUser) {
            if (strtolower($mUser['email'] ?? '') === $email) {
                return $this->normalizeUser($mUser);
            }
        }

        return null;
    }

    public function findByUsername(string $username): ?array
    {
        $username = trim($username);

        if ($this->isMongo()) {
            $user = $this->db->mongoFindOne('users', ['username' => $username]);
            return $user ? $this->normalizeUser($user) : null;
        }

        if ($this->db !== null && $this->db->isAlive()) {
            $user = $this->db->fetch("SELECT * FROM users WHERE username = ?", [$username]);
            if ($user) {
                $user['roles'] = $this->getUserRolesFromSql($user['id']);
                $user['groups'] = $this->getUserGroupsFromSql($user['id']);
                return $this->normalizeUser($user);
            }
        }

        foreach (self::$memoryStore as $mUser) {
            if (($mUser['username'] ?? '') === $username) {
                return $this->normalizeUser($mUser);
            }
        }

        return null;
    }

    public function findByOAuth(string $provider, string $providerId): ?array
    {
        if ($this->isMongo()) {
            $user = $this->db->mongoFindOne('users', [
                'auth_provider' => $provider,
                'provider_id' => $providerId,
            ]);
            return $user ? $this->normalizeUser($user) : null;
        }

        if ($this->db !== null && $this->db->isAlive()) {
            $user = $this->db->fetch(
                "SELECT * FROM users WHERE auth_provider = ? AND provider_id = ?",
                [$provider, $providerId]
            );
            if ($user) {
                $user['roles'] = $this->getUserRolesFromSql($user['id']);
                $user['groups'] = $this->getUserGroupsFromSql($user['id']);
                return $this->normalizeUser($user);
            }
        }

        return null;
    }

    public function all(): array
    {
        if ($this->isMongo()) {
            $docs = $this->db->mongoFind('users', [], ['sort' => ['created_at' => -1]]);
            return array_map([$this, 'normalizeUser'], $docs);
        }

        if ($this->db !== null && $this->db->isAlive()) {
            $rows = $this->db->fetchAll("SELECT * FROM users ORDER BY created_at DESC");
            $users = [];
            foreach ($rows as $r) {
                $r['roles'] = $this->getUserRolesFromSql($r['id']);
                $r['groups'] = $this->getUserGroupsFromSql($r['id']);
                $users[] = $this->normalizeUser($r);
            }
            return $users;
        }

        $users = [];
        foreach (self::$memoryStore as $mId => $mUser) {
            $users[$mId] = $this->normalizeUser($mUser);
        }
        return array_values($users);
    }

    public function create(array $data): array
    {
        $id = $data['id'] ?? 'usr_' . bin2hex(random_bytes(8));
        $email = strtolower(trim($data['email']));
        $name = trim($data['name']);
        $username = trim($data['username'] ?? '');
        if ($username === '') {
            $username = strstr($email, '@', true) ?: $id;
        }
        $rawPref = $data['display_preference'] ?? 'name';
        $displayPreference = in_array($rawPref, ['name', 'username'], true) ? $rawPref : 'name';
        $provider = $data['auth_provider'] ?? 'email';
        $providerId = $data['provider_id'] ?? null;
        $status = $data['status'] ?? 'active';
        $roles = $data['roles'] ?? ['Member'];
        $groups = $data['groups'] ?? [];
        $is2fa = !empty($data['is_2fa_enabled']) ? 1 : 0;
        $mustChange = !empty($data['must_change_password']) ? 1 : 0;
        $defaultMail = in_array('SuperAdmin', $roles, true) || in_array('SecurityOfficer', $roles, true);
        $mailAccess = array_key_exists('mail_access', $data) ? (!empty($data['mail_access']) ? 1 : 0) : ($defaultMail ? 1 : 0);
        $mailboxAddress = isset($data['mailbox_address']) && trim((string)$data['mailbox_address']) !== ''
            ? strtolower(trim((string)$data['mailbox_address']))
            : null;

        $passwordHash = null;
        if (!empty($data['password'])) {
            $passwordHash = $this->hasher->hash($data['password']);
        } elseif (!empty($data['password_hash'])) {
            $passwordHash = $data['password_hash'];
        }

        $rawTotpSecret = isset($data['totp_secret']) && is_string($data['totp_secret']) && $data['totp_secret'] !== ''
            ? $this->encryptTotpSecret($data['totp_secret'], $id)
            : null;
        $rawRecoveryCodes = $this->hashRecoveryCodes((array)($data['recovery_codes'] ?? []));
        $lastUsedTimestep = (int)($data['last_used_timestep'] ?? 0);
        $sessionVersion = max(1, (int)($data['session_version'] ?? 1));

        if ($this->isMongo()) {
            $doc = [
                'id' => $id,
                'email' => $email,
                'name' => $name,
                'username' => $username,
                'display_preference' => $displayPreference,
                'password_hash' => $passwordHash,
                'password_history' => is_array($data['password_history'] ?? null) ? array_values($data['password_history']) : [],
                'auth_provider' => $provider,
                'provider_id' => $providerId,
                'avatar_url' => $data['avatar_url'] ?? '',
                'status' => $status,
                'mail_access' => $mailAccess,
                'mailbox_address' => $mailboxAddress,
                'is_2fa_enabled' => $is2fa,
                'must_change_password' => $mustChange,
                'totp_secret' => $rawTotpSecret,
                'recovery_codes' => $rawRecoveryCodes,
                'last_used_timestep' => $lastUsedTimestep,
                'session_version' => $sessionVersion,
                'roles' => $roles,
                'groups' => $groups,
                'created_at' => date('Y-m-d H:i:s'),
                'updated_at' => date('Y-m-d H:i:s'),
            ];
            $this->db->mongoInsert('users', $doc);
            $this->writeMailOverlay($id, ['mail_access' => (bool)$mailAccess, 'mailbox_address' => $mailboxAddress]);
            return $this->normalizeUser($doc);
        }

        if ($this->db !== null && $this->db->isAlive()) {
            $this->db->execute(
                "INSERT INTO users (id, email, name, username, display_preference, password_hash, auth_provider, provider_id, avatar_url, status, is_2fa_enabled, must_change_password)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [$id, $email, $name, $username, $displayPreference, $passwordHash, $provider, $providerId, $data['avatar_url'] ?? '', $status, $is2fa, $mustChange]
            );
            try {
                $this->db->execute("UPDATE users SET session_version = ? WHERE id = ?", [$sessionVersion, $id]);
            } catch (\Throwable) {}

            // Save MFA table record if secret exists
            if ($rawTotpSecret !== null) {
                $this->syncSqlMfa($id, $rawTotpSecret, $rawRecoveryCodes, $is2fa, $lastUsedTimestep);
            }

            // Sync roles
            foreach ($roles as $rName) {
                $roleRow = $this->db->fetch("SELECT id FROM roles WHERE name = ?", [$rName]);
                if ($roleRow) {
                    $this->db->execute("INSERT IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)", [$id, $roleRow['id']]);
                }
            }

            try {
                $this->db->execute("UPDATE users SET mail_access = ?, mailbox_address = ? WHERE id = ?", [$mailAccess, $mailboxAddress, $id]);
            } catch (\Throwable) {}
            $this->writeMailOverlay($id, ['mail_access' => (bool)$mailAccess, 'mailbox_address' => $mailboxAddress]);

            return $this->findById($id);
        }

        // Memory fallback
        $doc = [
            'id' => $id,
            'email' => $email,
            'name' => $name,
            'username' => $username,
            'display_preference' => $displayPreference,
            'password_hash' => $passwordHash,
            'auth_provider' => $provider,
            'provider_id' => $providerId,
            'avatar_url' => $data['avatar_url'] ?? '',
            'status' => $status,
            'mail_access' => $mailAccess,
            'mailbox_address' => $mailboxAddress,
            'is_2fa_enabled' => $is2fa,
            'must_change_password' => $mustChange,
            'totp_secret' => $rawTotpSecret,
            'recovery_codes' => $rawRecoveryCodes,
            'last_used_timestep' => $lastUsedTimestep,
            'session_version' => $sessionVersion,
            'roles' => $roles,
            'groups' => $groups,
            'created_at' => date('Y-m-d H:i:s'),
            'updated_at' => date('Y-m-d H:i:s'),
        ];
        self::$memoryStore[$id] = $doc;
        $this->writeMailOverlay($id, ['mail_access' => (bool)$mailAccess, 'mailbox_address' => $mailboxAddress]);
        return $this->normalizeUser($doc);
    }

    public function update(string $id, array $fields): bool
    {
        $fields['updated_at'] = date('Y-m-d H:i:s');

        if (array_key_exists('totp_secret', $fields)) {
            $fields['totp_secret'] = is_string($fields['totp_secret']) && $fields['totp_secret'] !== ''
                ? $this->encryptTotpSecret($fields['totp_secret'], $id)
                : null;
        }
        if (array_key_exists('recovery_codes', $fields) && is_array($fields['recovery_codes'])) {
            $fields['recovery_codes'] = $this->hashRecoveryCodes($fields['recovery_codes']);
        }

        $overlayPatch = [];
        if (array_key_exists('mail_access', $fields)) {
            $overlayPatch['mail_access'] = !empty($fields['mail_access']);
        }
        if (array_key_exists('mailbox_address', $fields)) {
            $overlayPatch['mailbox_address'] = $fields['mailbox_address'];
        }
        if (!empty($overlayPatch)) {
            $this->writeMailOverlay($id, $overlayPatch);
        }

        if ($this->isMongo()) {
            $updateSet = [];
            foreach ($fields as $k => $v) {
                $updateSet[$k] = $k === 'mail_access' ? (!empty($v) ? 1 : 0) : $v;
            }
            $mod = $this->db->mongoUpdate('users', ['id' => $id], ['$set' => $updateSet]);
            if ($mod === 0 && strlen($id) === 24 && ctype_xdigit($id)) {
                $oidClass = '\\MongoDB\\BSON\\ObjectId';
                $mod = $this->db->mongoUpdate('users', ['_id' => new $oidClass($id)], ['$set' => $updateSet]);
            }
            return true;
        }

        if ($this->db !== null && $this->db->isAlive()) {
            $allowed = ['name', 'status', 'is_2fa_enabled', 'password_hash', 'avatar_url', 'must_change_password', 'username', 'display_preference', 'session_version'];
            $sets = [];
            $params = [];
            foreach ($allowed as $f) {
                if (array_key_exists($f, $fields)) {
                    $sets[] = "{$f} = ?";
                    $params[] = $fields[$f];
                }
            }
            if (!empty($sets)) {
                $params[] = $id;
                try {
                    $this->db->execute("UPDATE users SET " . implode(', ', $sets) . " WHERE id = ?", $params);
                } catch (\Throwable) {
                    // Graceful retry without session_version if migration not yet run
                    $sets = [];
                    $params = [];
                    foreach (array_diff($allowed, ['session_version']) as $f) {
                        if (array_key_exists($f, $fields)) {
                            $sets[] = "{$f} = ?";
                            $params[] = $fields[$f];
                        }
                    }
                    if (!empty($sets)) {
                        $params[] = $id;
                        $this->db->execute("UPDATE users SET " . implode(', ', $sets) . " WHERE id = ?", $params);
                    }
                }
            }

            if (array_key_exists('totp_secret', $fields) || array_key_exists('recovery_codes', $fields) || array_key_exists('is_2fa_enabled', $fields) || array_key_exists('last_used_timestep', $fields)) {
                $this->syncSqlMfa(
                    $id,
                    array_key_exists('totp_secret', $fields) ? $fields['totp_secret'] : false,
                    array_key_exists('recovery_codes', $fields) ? $fields['recovery_codes'] : null,
                    array_key_exists('is_2fa_enabled', $fields) ? (!empty($fields['is_2fa_enabled']) ? 1 : 0) : null,
                    array_key_exists('last_used_timestep', $fields) ? (int)$fields['last_used_timestep'] : null
                );
            }

            if (!empty($overlayPatch)) {
                try {
                    $mSets = [];
                    $mParams = [];
                    if (array_key_exists('mail_access', $fields)) {
                        $mSets[] = 'mail_access = ?';
                        $mParams[] = !empty($fields['mail_access']) ? 1 : 0;
                    }
                    if (array_key_exists('mailbox_address', $fields)) {
                        $mSets[] = 'mailbox_address = ?';
                        $mParams[] = $fields['mailbox_address'];
                    }
                    if (!empty($mSets)) {
                        $mParams[] = $id;
                        $this->db->execute("UPDATE users SET " . implode(', ', $mSets) . " WHERE id = ?", $mParams);
                    }
                } catch (\Throwable) {}
            }

            if (isset($fields['roles']) && is_array($fields['roles'])) {
                $this->db->execute("DELETE FROM user_roles WHERE user_id = ?", [$id]);
                foreach ($fields['roles'] as $rName) {
                    $roleRow = $this->db->fetch("SELECT id FROM roles WHERE name = ?", [$rName]);
                    if ($roleRow) {
                        $this->db->execute("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", [$id, $roleRow['id']]);
                    }
                }
            }

            return true;
        }

        if (isset(self::$memoryStore[$id])) {
            foreach ($fields as $k => $v) {
                self::$memoryStore[$id][$k] = $v;
            }
            self::$memoryStore[$id]['updated_at'] = date('Y-m-d H:i:s');
        }

        return true;
    }

    public function delete(string $id): bool
    {
        $this->deleteMailOverlay($id);

        if ($this->isMongo()) {
            $deleted = $this->db->mongoDelete('users', ['id' => $id]);
            if ($deleted === 0 && strlen($id) === 24 && ctype_xdigit($id)) {
                $oidClass = '\\MongoDB\\BSON\\ObjectId';
                $deleted = $this->db->mongoDelete('users', ['_id' => new $oidClass($id)]);
            }
            if ($deleted === 0) {
                $deleted = $this->db->mongoDelete('users', ['_id' => $id]);
            }
            return $deleted > 0;
        }

        if ($this->db !== null && $this->db->isAlive()) {
            $this->db->execute("DELETE FROM user_roles WHERE user_id = ?", [$id]);
            $this->db->execute("DELETE FROM user_groups WHERE user_id = ?", [$id]);
            $this->db->execute("DELETE FROM user_mfa WHERE user_id = ?", [$id]);
            $this->db->execute("DELETE FROM users WHERE id = ?", [$id]);
            return true;
        }

        unset(self::$memoryStore[$id]);
        return true;
    }

    private function normalizeUser(array $u): array
    {
        $id = (string)($u['id'] ?? $u['_id'] ?? '');
        $roles = is_array($u['roles'] ?? null) ? $u['roles'] : ['Member'];
        $overlay = $this->getMailOverlayForUser($id);
        $defaultMailAccess = in_array('SuperAdmin', $roles, true) || in_array('SecurityOfficer', $roles, true);
        $mailAccess = array_key_exists('mail_access', $overlay)
            ? !empty($overlay['mail_access'])
            : (array_key_exists('mail_access', $u) ? !empty($u['mail_access']) : $defaultMailAccess);
        $mailboxAddress = array_key_exists('mailbox_address', $overlay)
            ? $overlay['mailbox_address']
            : ($u['mailbox_address'] ?? null);

        $rawTotp = $u['totp_secret'] ?? null;
        $rawRec = is_array($u['recovery_codes'] ?? null) ? $u['recovery_codes'] : (json_decode($u['recovery_codes'] ?? '[]', true) ?: []);
        $lastStep = (int)($u['last_used_timestep'] ?? 0);

        if ($this->db !== null && $this->db->isSql() && $this->db->isAlive() && $rawTotp === null && !empty($u['is_2fa_enabled'])) {
            try {
                $mfaRow = $this->db->fetch("SELECT totp_secret, recovery_codes, last_used_timestamp FROM user_mfa WHERE user_id = ?", [$id]);
                if ($mfaRow) {
                    $rawTotp = $mfaRow['totp_secret'] ?? null;
                    $rawRec = json_decode((string)($mfaRow['recovery_codes'] ?? '[]'), true) ?: [];
                    $lastStep = (int)($mfaRow['last_used_timestamp'] ?? 0);
                }
            } catch (\Throwable) {}
        }

        return [
            'id' => $id,
            'email' => (string)($u['email'] ?? ''),
            'name' => (string)($u['name'] ?? ''),
            'username' => (string)($u['username'] ?? ''),
            'display_preference' => in_array((string)($u['display_preference'] ?? 'name'), ['name', 'username'], true) ? (string)($u['display_preference'] ?? 'name') : 'name',
            'password_hash' => $u['password_hash'] ?? null,
            'password_history' => is_array($u['password_history'] ?? null)
                ? array_values($u['password_history'])
                : (is_string($u['password_history'] ?? null) ? (json_decode($u['password_history'], true) ?: []) : []),
            'auth_provider' => (string)($u['auth_provider'] ?? 'email'),
            'provider_id' => $u['provider_id'] ?? null,
            'avatar_url' => (string)($u['avatar_url'] ?? ''),
            'status' => (string)($u['status'] ?? 'active'),
            'mail_access' => $mailAccess,
            'mailbox_address' => is_string($mailboxAddress) && $mailboxAddress !== '' ? strtolower($mailboxAddress) : null,
            'is_2fa_enabled' => !empty($u['is_2fa_enabled']),
            'must_change_password' => !empty($u['must_change_password']),
            'session_version' => max(1, (int)($u['session_version'] ?? 1)),
            'totp_secret' => is_string($rawTotp) && $rawTotp !== '' ? $this->decryptTotpSecret($rawTotp, $id) : null,
            'recovery_codes' => $rawRec,
            'last_used_timestep' => $lastStep,
            'roles' => $roles,
            'groups' => is_array($u['groups'] ?? null) ? $u['groups'] : [],
            'created_at' => (string)($u['created_at'] ?? date('Y-m-d H:i:s')),
        ];
    }

    /**
     * Strip sensitive credential, MFA, and hash material before API serialization or audit logging.
     */
    public static function toPublicArray(array $user): array
    {
        unset(
            $user['password_hash'],
            $user['password_history'],
            $user['totp_secret'],
            $user['recovery_codes'],
            $user['last_used_timestep']
        );
        return $user;
    }

    public function incrementSessionVersion(string $id): int
    {
        $existing = $this->findById($id);
        $next = max(1, (int)($existing['session_version'] ?? 1)) + 1;
        $this->update($id, ['session_version' => $next]);
        return $next;
    }

    public function verifyRecoveryCode(string $userId, string $submittedCode, array $storedCodes): ?array
    {
        $trimmed = trim($submittedCode);
        if ($trimmed === '' || empty($storedCodes)) {
            return null;
        }
        $expectedHmac = 'hmac:' . hash_hmac('sha256', $trimmed, $this->getMfaHmacKey());

        $matchedIndex = null;
        foreach ($storedCodes as $idx => $entry) {
            if (!is_string($entry) || $entry === '') {
                continue;
            }
            if (str_starts_with($entry, 'hmac:')) {
                if (hash_equals($entry, $expectedHmac)) {
                    $matchedIndex = $idx;
                    break;
                }
            } elseif (hash_equals($entry, $trimmed)) {
                $matchedIndex = $idx;
                break;
            }
        }

        if ($matchedIndex === null) {
            return null;
        }

        unset($storedCodes[$matchedIndex]);
        return array_values($storedCodes);
    }

    private function mailOverlayPath(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/app/private/mail';
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $usePrimary = is_dir($dir) && !is_link($dir);
        if ($usePrimary && function_exists('posix_geteuid')) {
            $owner = @fileowner($dir);
            if ($owner !== false && $owner !== posix_geteuid()) {
                $usePrimary = false;
            }
        }
        if ($usePrimary) {
            $probe = $dir . '/.nx_overlay_probe_' . getmypid();
            if (@file_put_contents($probe, '1', LOCK_EX) !== false) {
                @unlink($probe);
                return $dir . '/user_mail_permissions.json';
            }
        }

        $uid = function_exists('posix_geteuid') ? (string)posix_geteuid() : 'default';
        $fallbackDir = rtrim(sys_get_temp_dir(), '/') . '/nexus_mail_' . $uid;
        if (is_link($fallbackDir)) {
            throw new RuntimeException('Insecure symlink detected in fallback mail overlay directory.');
        }
        if (!is_dir($fallbackDir)) {
            @mkdir($fallbackDir, 0700, true);
        }
        if (function_exists('posix_geteuid')) {
            $owner = @fileowner($fallbackDir);
            if ($owner !== false && $owner !== posix_geteuid()) {
                throw new RuntimeException('Fallback mail overlay directory is not owned by the current process user.');
            }
        }
        @chmod($fallbackDir, 0700);
        return $fallbackDir . '/user_mail_permissions.json';
    }

    private function readAllMailOverlays(): array
    {
        $path = $this->mailOverlayPath();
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

    private function getMailOverlayForUser(string $userId): array
    {
        if ($userId === '') {
            return [];
        }
        $all = $this->readAllMailOverlays();
        return isset($all[$userId]) && is_array($all[$userId]) ? $all[$userId] : [];
    }

    private function writeMailOverlay(string $userId, array $patch): void
    {
        if ($userId === '') {
            return;
        }
        $path = $this->mailOverlayPath();
        $dir = dirname($path);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        @chmod($dir, 0700);
        if (!is_writable($dir)) {
            return;
        }
        $fp = @fopen($path . '.lock', 'c+');
        @chmod($path . '.lock', 0600);
        if ($fp !== false) {
            @flock($fp, LOCK_EX);
        }
        try {
            $all = $this->readAllMailOverlays();
            $current = isset($all[$userId]) && is_array($all[$userId]) ? $all[$userId] : [];
            $all[$userId] = array_merge($current, $patch);
            @file_put_contents($path, json_encode($all, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
            @chmod($path, 0600);
        } finally {
            if ($fp !== false) {
                @flock($fp, LOCK_UN);
                @fclose($fp);
            }
        }
    }

    public function deleteMailOverlay(string $userId): void
    {
        $path = $this->mailOverlayPath();
        if (!is_file($path) || !is_writable($path)) {
            return;
        }
        $fp = @fopen($path . '.lock', 'c+');
        if ($fp !== false) {
            @flock($fp, LOCK_EX);
        }
        try {
            $all = $this->readAllMailOverlays();
            if (array_key_exists($userId, $all)) {
                unset($all[$userId]);
                @file_put_contents($path, json_encode($all, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
                @chmod($path, 0600);
            }
        } finally {
            if ($fp !== false) {
                @flock($fp, LOCK_UN);
                @fclose($fp);
            }
        }
    }

    private function getUserRolesFromSql(string $userId): array
    {
        if ($this->db === null || !$this->db->isAlive()) {
            return ['Member'];
        }
        $rows = $this->db->fetchAll(
            "SELECT r.name FROM roles r INNER JOIN user_roles ur ON r.id = ur.role_id WHERE ur.user_id = ?",
            [$userId]
        );
        return array_column($rows, 'name') ?: ['Member'];
    }

    private function getUserGroupsFromSql(string $userId): array
    {
        if ($this->db === null || !$this->db->isAlive()) {
            return [];
        }
        $rows = $this->db->fetchAll(
            "SELECT g.name FROM groups g INNER JOIN user_groups ug ON g.id = ug.group_id WHERE ug.user_id = ?",
            [$userId]
        );
        return array_column($rows, 'name');
    }

    private function resolveValidatedAppKey(): string
    {
        $appKey = trim((string)Env::get('APP_KEY', ''));
        if ($appKey === '' && PHP_SAPI === 'cli' && !Env::isLoaded()) {
            $envFile = dirname(__DIR__, 2) . '/.env';
            if (is_file($envFile)) {
                Env::load($envFile);
                $appKey = trim((string)Env::get('APP_KEY', ''));
            }
        }
        $decoded = $appKey;
        if (str_starts_with($appKey, 'base64:')) {
            $raw = base64_decode(substr($appKey, 7), true);
            $decoded = $raw === false ? '' : $raw;
        }
        if ($appKey === '' || $appKey === 'default_secret' || strlen($decoded) < 32) {
            throw new RuntimeException('APP_KEY must be configured with at least 32 bytes (256 bits) for MFA cryptographic operations.');
        }
        return $appKey;
    }

    private function resolveMfaCrypto(): Crypto
    {
        if ($this->crypto !== null) {
            return $this->crypto;
        }
        $appKey = $this->resolveValidatedAppKey();
        return Crypto::fromMasterKey($appKey, 'nexus-mfa-v1');
    }

    private function getMfaHmacKey(): string
    {
        $appKey = $this->resolveValidatedAppKey();
        return Crypto::deriveSubkey($appKey, 'nexus-mfa-recovery-v1', 32);
    }

    private function encryptTotpSecret(string $secret, string $userId): string
    {
        if (str_starts_with($secret, 'enc:v1:')) {
            return $secret;
        }
        $crypto = $this->resolveMfaCrypto();
        return 'enc:v1:' . $crypto->encrypt($secret, 'mfa:totp|' . $userId);
    }

    private function decryptTotpSecret(string $stored, string $userId): ?string
    {
        if (!str_starts_with($stored, 'enc:v1:')) {
            return $stored;
        }
        $crypto = $this->resolveMfaCrypto();
        try {
            return $crypto->decrypt(substr($stored, 7), 'mfa:totp|' . $userId);
        } catch (\Throwable) {
            return null;
        }
    }

    private function hashRecoveryCodes(array $codes): array
    {
        $key = $this->getMfaHmacKey();
        $out = [];
        foreach ($codes as $c) {
            if (!is_string($c) || $c === '') {
                continue;
            }
            $out[] = str_starts_with($c, 'hmac:') ? $c : ('hmac:' . hash_hmac('sha256', $c, $key));
        }
        return $out;
    }

    private function syncSqlMfa(
        string $userId,
        string|bool|null $totpSecret,
        ?array $recoveryCodes,
        ?int $isEnabled,
        ?int $lastUsedTimestep
    ): void {
        if ($this->db === null || !$this->db->isAlive() || !$this->db->isSql()) {
            return;
        }
        try {
            $existing = $this->db->fetch("SELECT totp_secret, recovery_codes, is_enabled, last_used_timestamp FROM user_mfa WHERE user_id = ?", [$userId]);
            if ($totpSecret === null) {
                $this->db->execute("DELETE FROM user_mfa WHERE user_id = ?", [$userId]);
                return;
            }
            $secVal = $totpSecret === false ? ($existing['totp_secret'] ?? '') : (string)$totpSecret;
            $recVal = $recoveryCodes !== null ? json_encode($recoveryCodes) : ($existing['recovery_codes'] ?? '[]');
            $enVal = $isEnabled !== null ? $isEnabled : (int)($existing['is_enabled'] ?? 1);
            $stepVal = $lastUsedTimestep !== null ? $lastUsedTimestep : (int)($existing['last_used_timestamp'] ?? 0);

            if ($existing) {
                $this->db->execute(
                    "UPDATE user_mfa SET totp_secret = ?, recovery_codes = ?, is_enabled = ?, last_used_timestamp = ? WHERE user_id = ?",
                    [$secVal, $recVal, $enVal, $stepVal, $userId]
                );
            } elseif ($secVal !== '') {
                $this->db->execute(
                    "INSERT INTO user_mfa (user_id, totp_secret, recovery_codes, is_enabled, last_used_timestamp) VALUES (?, ?, ?, ?, ?)",
                    [$userId, $secVal, $recVal, $enVal, $stepVal]
                );
            }
        } catch (\Throwable) {}
    }
}
