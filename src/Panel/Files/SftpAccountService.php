<?php
declare(strict_types=1);

namespace Nexus\Panel\Files;

use InvalidArgumentException;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\Broker\TenantActionHandler;
use Nexus\Panel\PanelDatabase;
use RuntimeException;

/**
 * DBPanel Chrooted SFTP Account & SSH Key Manager
 *
 * Manages tenant-scoped SFTP account specifications with:
 *  - Chroot strictly pinned to `<tenantsBaseDir>/<tenant_slug>`
 *  - Strict SSH public key validation (blocks newlines & authorized_keys option injection)
 *  - PCI-DSS >= 12-char password complexity; stores ONLY password_hash (never plaintext)
 *  - Hardened `sshd_config` Match User chroot block generator (`ForceCommand internal-sftp`)
 *  - MongoDB `panel_sftp_accounts` + `0700`/`0600` JSON fallback
 */
class SftpAccountService
{
    public const COLLECTION = 'panel_sftp_accounts';
    public const AUTH_MODES = ['ssh_key', 'password', 'both'];
    public const USERNAME_PATTERN = '/^[a-z][a-z0-9_-]{2,31}$/';
    public const SSH_KEY_PATTERN = '/^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa)\s+[A-Za-z0-9+\/=]{40,2048}(\s+[A-Za-z0-9._@+-]{1,64})?$/';

    private ?PanelDatabase $panelDb;
    private ?AuditLedger $audit;
    private string $fallbackFile;
    private string $tenantsBaseDir;

    public function __construct(
        ?PanelDatabase $panelDb = null,
        ?AuditLedger $audit = null,
        ?string $fallbackFile = null,
        string $tenantsBaseDir = TenantActionHandler::TENANTS_BASE_DIR
    ) {
        $this->panelDb = $panelDb;
        $this->audit = $audit;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 3) . '/storage/app/private/panel/sftp_accounts.json');
        $this->tenantsBaseDir = rtrim($tenantsBaseDir, '/\\');
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listAll(?string $onlyTenant = null): array
    {
        $rows = $this->loadRawAll();
        if ($onlyTenant !== null && $onlyTenant !== '') {
            $rows = array_values(array_filter(
                $rows,
                static fn (array $r): bool => ($r['tenant_slug'] ?? '') === $onlyTenant
            ));
        }
        return array_map(fn (array $r): array => $this->toPublic($r), $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $id): ?array
    {
        $raw = $this->findRawById($id);
        return $raw !== null ? $this->toPublic($raw) : null;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function createAccount(array $payload, string $actor, string $traceId = ''): array
    {
        $tenantSlug = strtolower(trim((string)($payload['tenant_slug'] ?? '')));
        if (preg_match(ScopedFileManager::TENANT_SLUG_PATTERN, $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }

        $rawUser = strtolower(trim((string)($payload['username'] ?? '')));
        $prefix = $tenantSlug . '_';
        if ($rawUser === '') {
            throw new InvalidArgumentException('SFTP username is required.');
        }
        $username = str_starts_with($rawUser, $prefix) ? $rawUser : ($prefix . $rawUser);
        if (preg_match(self::USERNAME_PATTERN, $username) !== 1) {
            throw new InvalidArgumentException("Invalid SFTP username '{$username}'. Must match ^[a-z][a-z0-9_-]{2,31}$.");
        }

        $authMode = strtolower(trim((string)($payload['auth_mode'] ?? 'ssh_key')));
        if (!in_array($authMode, self::AUTH_MODES, true)) {
            throw new InvalidArgumentException("Invalid auth_mode '{$authMode}'.");
        }

        $startDir = self::normalizeStartDir((string)($payload['start_dir'] ?? ''));
        $sshKeys = self::validateSshPublicKeys($payload['ssh_public_keys'] ?? []);
        if (in_array($authMode, ['ssh_key', 'both'], true) && $sshKeys === []) {
            throw new InvalidArgumentException('At least one valid SSH public key is required for this auth_mode.');
        }

        $generatedPassword = null;
        $passwordHash = null;
        if (in_array($authMode, ['password', 'both'], true)) {
            $provided = isset($payload['password']) ? (string)$payload['password'] : '';
            if ($provided !== '') {
                self::assertPasswordPolicy($provided);
                $plainPw = $provided;
            } else {
                $plainPw = self::generateStrongPassword();
                $generatedPassword = $plainPw;
            }
            $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
            $passwordHash = password_hash($plainPw, $algo);
        }

        foreach ($this->loadRawAll() as $existing) {
            if (($existing['username'] ?? '') === $username) {
                throw new InvalidArgumentException("SFTP username '{$username}' already exists.");
            }
        }

        $now = gmdate('c');
        $record = [
            'id' => 'sftp_' . bin2hex(random_bytes(8)),
            'tenant_slug' => $tenantSlug,
            'username' => $username,
            'auth_mode' => $authMode,
            'chroot_dir' => $this->tenantsBaseDir . '/' . $tenantSlug,
            'start_dir' => $startDir,
            'ssh_public_keys' => $sshKeys,
            'password_hash' => $passwordHash,
            'password_version' => $passwordHash !== null ? 1 : 0,
            'status' => 'active',
            'created_by' => $actor,
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $this->saveRecord($record, true);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'sftp.create',
            'target' => $tenantSlug . ':' . $username,
            'diff' => [
                'id' => $record['id'],
                'auth_mode' => $authMode,
                'key_count' => count($sshKeys),
                'chroot_dir' => $record['chroot_dir'],
            ],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        $out = ['account' => $this->toPublic($record)];
        if ($generatedPassword !== null) {
            $out['generated_password'] = $generatedPassword;
        }
        return $out;
    }

    /**
     * @return array<string, mixed>
     */
    public function setStatus(string $id, string $status, string $actor, string $traceId = ''): array
    {
        $status = strtolower(trim($status));
        if (!in_array($status, ['active', 'disabled'], true)) {
            throw new InvalidArgumentException("Invalid status '{$status}'. Use active or disabled.");
        }
        $record = $this->findRawById($id);
        if ($record === null) {
            throw new RuntimeException('SFTP account not found.', 404);
        }

        $record['status'] = $status;
        $record['updated_at'] = gmdate('c');
        $this->saveRecord($record, false);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'sftp.status',
            'target' => (string)$record['tenant_slug'] . ':' . (string)$record['username'],
            'diff' => ['id' => $id, 'status' => $status],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $this->toPublic($record);
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function rotateCredentials(string $id, array $payload, string $actor, string $traceId = ''): array
    {
        $record = $this->findRawById($id);
        if ($record === null) {
            throw new RuntimeException('SFTP account not found.', 404);
        }

        $generatedPassword = null;
        $changed = [];

        if (array_key_exists('ssh_public_keys', $payload)) {
            $keys = self::validateSshPublicKeys($payload['ssh_public_keys']);
            if ($keys === [] && ($record['auth_mode'] ?? '') === 'ssh_key') {
                throw new InvalidArgumentException('ssh_key account must retain at least one valid SSH public key.');
            }
            $record['ssh_public_keys'] = $keys;
            $changed[] = 'ssh_public_keys';
        }

        if (!empty($payload['rotate_password']) || array_key_exists('password', $payload)) {
            $provided = isset($payload['password']) ? (string)$payload['password'] : '';
            if ($provided !== '') {
                self::assertPasswordPolicy($provided);
                $plainPw = $provided;
            } else {
                $plainPw = self::generateStrongPassword();
                $generatedPassword = $plainPw;
            }
            $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
            $record['password_hash'] = password_hash($plainPw, $algo);
            $record['password_version'] = (int)($record['password_version'] ?? 0) + 1;
            $changed[] = 'password';
        }

        if ($changed === []) {
            throw new InvalidArgumentException('Specify ssh_public_keys or rotate_password/password to rotate.');
        }

        $record['updated_at'] = gmdate('c');
        $this->saveRecord($record, false);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'sftp.rotate',
            'target' => (string)$record['tenant_slug'] . ':' . (string)$record['username'],
            'diff' => ['id' => $id, 'rotated' => $changed, 'password_version' => (int)($record['password_version'] ?? 0)],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        $out = ['account' => $this->toPublic($record)];
        if ($generatedPassword !== null) {
            $out['generated_password'] = $generatedPassword;
        }
        return $out;
    }

    public function deleteAccount(string $id, string $actor, string $traceId = ''): void
    {
        $record = $this->findRawById($id);
        if ($record === null) {
            throw new RuntimeException('SFTP account not found.', 404);
        }

        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoDelete(self::COLLECTION, ['id' => $id]);
        } else {
            $all = array_values(array_filter(
                $this->readFallbackAll(),
                static fn (array $r): bool => ($r['id'] ?? '') !== $id
            ));
            $this->writeFallbackAll($all);
        }

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'sftp.delete',
            'target' => (string)$record['tenant_slug'] . ':' . (string)$record['username'],
            'diff' => ['id' => $id, 'deleted' => true],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);
    }

    /**
     * @param array<string, mixed> $account
     */
    public static function renderSshdSnippet(array $account): string
    {
        $username = (string)($account['username'] ?? '');
        $chroot = (string)($account['chroot_dir'] ?? '');
        $authMode = (string)($account['auth_mode'] ?? 'ssh_key');
        $pwAuth = in_array($authMode, ['password', 'both'], true) ? 'yes' : 'no';
        $pubAuth = in_array($authMode, ['ssh_key', 'both'], true) ? 'yes' : 'no';
        $startDir = trim((string)($account['start_dir'] ?? ''), '/');
        $forceCmd = $startDir !== '' ? "internal-sftp -d /{$startDir}" : 'internal-sftp';

        return implode("\n", [
            "Match User {$username}",
            "    ChrootDirectory {$chroot}",
            "    ForceCommand {$forceCmd}",
            '    AllowTcpForwarding no',
            '    X11Forwarding no',
            '    PermitTunnel no',
            "    PasswordAuthentication {$pwAuth}",
            "    PubkeyAuthentication {$pubAuth}",
        ]);
    }

    /**
     * @param mixed $rawKeys
     * @return list<array{key: string, type: string, fingerprint: string, comment: string}>
     */
    public static function validateSshPublicKeys(mixed $rawKeys): array
    {
        if ($rawKeys === null || $rawKeys === '' || $rawKeys === []) {
            return [];
        }
        $list = is_array($rawKeys) ? $rawKeys : [trim((string)$rawKeys)];
        $out = [];
        foreach ($list as $entry) {
            $k = trim((string)$entry);
            if ($k === '') {
                continue;
            }
            if (
                str_contains($k, "\n")
                || str_contains($k, "\r")
                || preg_match('/[\x00-\x1F\x7F]/', $k) === 1
                || preg_match('/\b(command|environment|permitopen|from)=/i', $k) === 1
            ) {
                throw new InvalidArgumentException('SSH public key contains forbidden control characters or authorized_keys directives.');
            }
            if (preg_match(self::SSH_KEY_PATTERN, $k, $m) !== 1) {
                throw new InvalidArgumentException('Invalid SSH public key format. Supported: ssh-ed25519, ecdsa-sha2-nistp*, ssh-rsa.');
            }
            $parts = preg_split('/\s+/', $k, 3) ?: [];
            $blob = base64_decode((string)($parts[1] ?? ''), true);
            $fp = 'SHA256:' . rtrim(strtr(base64_encode(hash('sha256', $blob !== false ? $blob : (string)($parts[1] ?? ''), true)), '+/', '+/'), '=');
            $out[] = [
                'key' => $k,
                'type' => $m[1],
                'fingerprint' => $fp,
                'comment' => (string)($parts[2] ?? ''),
            ];
        }
        return $out;
    }

    public static function normalizeStartDir(string $dir): string
    {
        $d = trim($dir);
        if ($d === '' || $d === '/') {
            return '';
        }
        if (
            str_contains($d, "\0")
            || str_contains($d, '\\')
            || preg_match('#(^|/)\.\.(/|$)#', rawurldecode($d)) === 1
            || preg_match('/^[a-zA-Z0-9._\/-]{1,120}$/', $d) !== 1
        ) {
            throw new InvalidArgumentException("Invalid start_dir '{$dir}'.");
        }
        return trim($d, '/');
    }

    public static function assertPasswordPolicy(string $pw): void
    {
        if (
            strlen($pw) < 12
            || preg_match('/[A-Z]/', $pw) !== 1
            || preg_match('/[a-z]/', $pw) !== 1
            || preg_match('/[0-9]/', $pw) !== 1
            || preg_match('/[^A-Za-z0-9]/', $pw) !== 1
        ) {
            throw new InvalidArgumentException('SFTP password must be at least 12 characters and include upper, lower, digit, and symbol.');
        }
    }

    private static function generateStrongPassword(int $len = 20): string
    {
        $sets = [
            'ABCDEFGHJKLMNPQRSTUVWXYZ',
            'abcdefghijkmnopqrstuvwxyz',
            '23456789',
            '!@#%^*_-+=',
        ];
        $all = implode('', $sets);
        $chars = [];
        foreach ($sets as $set) {
            $chars[] = $set[random_int(0, strlen($set) - 1)];
        }
        while (count($chars) < $len) {
            $chars[] = $all[random_int(0, strlen($all) - 1)];
        }
        for ($i = count($chars) - 1; $i > 0; $i--) {
            $j = random_int(0, $i);
            [$chars[$i], $chars[$j]] = [$chars[$j], $chars[$i]];
        }
        return implode('', $chars);
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    private function toPublic(array $record): array
    {
        unset($record['_id'], $record['password_hash']);
        $record['sshd_snippet'] = self::renderSshdSnippet($record);
        return $record;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function loadRawAll(): array
    {
        if ($this->useMongo()) {
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, [], ['sort' => ['created_at' => -1]]);
            return array_values($docs);
        }
        return $this->readFallbackAll();
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findRawById(string $id): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['id' => $id]);
            return $doc;
        }
        foreach ($this->readFallbackAll() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $row;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $record
     */
    private function saveRecord(array $record, bool $isInsert): void
    {
        if ($this->useMongo()) {
            $clean = $record;
            unset($clean['_id']);
            if ($isInsert) {
                $this->panelDb->getConnection()->mongoInsert(self::COLLECTION, $clean);
            } else {
                $this->panelDb->getConnection()->mongoUpdate(self::COLLECTION, ['id' => $clean['id']], ['$set' => $clean]);
            }
            return;
        }

        $all = $this->readFallbackAll();
        if ($isInsert) {
            $all[] = $record;
        } else {
            foreach ($all as &$row) {
                if (($row['id'] ?? '') === $record['id']) {
                    $row = $record;
                    break;
                }
            }
            unset($row);
        }
        $this->writeFallbackAll($all);
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function readFallbackAll(): array
    {
        if (!is_file($this->fallbackFile)) {
            return [];
        }
        $raw = @file_get_contents($this->fallbackFile);
        if ($raw === false || trim($raw) === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? array_values($decoded) : [];
    }

    /**
     * @param list<array<string, mixed>> $records
     */
    private function writeFallbackAll(array $records): void
    {
        $dir = dirname($this->fallbackFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        $encoded = json_encode($records, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        file_put_contents($this->fallbackFile, $encoded === false ? '[]' : $encoded, LOCK_EX);
        @chmod($this->fallbackFile, 0600);
    }
}
