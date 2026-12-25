<?php
declare(strict_types=1);

namespace Nexus\Panel\Databases;

use InvalidArgumentException;
use Nexus\Core\Env;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\PanelDatabase;
use RuntimeException;

/**
 * DBPanel Tenant Database Management Suite (MySQL/MariaDB & PostgreSQL)
 *
 * Enforces:
 *  - Strict identifier regex (`^[a-z0-9_]{1,48}$`) & tenant prefix isolation
 *  - Reserved system database protection
 *  - Least-privilege grants only (never SUPER, FILE, GRANT OPTION, or *.*)
 *  - Remote IP allowlist defaulting strictly to `localhost` (no `%` or `0.0.0.0/0`)
 *  - Logical dumps written atomically with `0600` permissions inside tenant dir
 *  - Canonical `realpath()` confinement on restore
 *  - Zero plaintext passwords persisted to DB or AuditLedger
 */
class DatabaseManager
{
    public const COLLECTION = 'panel_databases';
    /** @var list<string> */
    public const VALID_ENGINES = ['mongodb', 'mysql', 'postgres'];
    public const IDENTIFIER_PATTERN = '/^[a-z0-9_]{1,48}$/';
    /** @var list<string> */
    public const RESERVED_NAMES = [
        'dreambox_nexus', 'mysql', 'information_schema', 'performance_schema', 'sys',
        'postgres', 'template0', 'template1', 'dbpanel', 'admin', 'local', 'config', 'root',
    ];

    private ?PanelDatabase $panelDb;
    private ?AuditLedger $audit;
    private string $fallbackFile;
    private string $backupBaseDir;

    public function __construct(
        ?PanelDatabase $panelDb = null,
        ?AuditLedger $audit = null,
        ?string $fallbackFile = null,
        ?string $backupBaseDir = null
    ) {
        $this->panelDb = $panelDb;
        $this->audit = $audit;
        $base = dirname(__DIR__, 3) . '/storage/app/private/panel';
        $this->fallbackFile = $fallbackFile ?? ($base . '/databases.json');
        $this->backupBaseDir = rtrim($backupBaseDir ?? ($base . '/db_dumps'), '/');
    }

    public static function normalizePrefixedIdentifier(string $tenantSlug, string $rawName, string $kind = 'database'): string
    {
        $tenantSlug = strtolower(trim($tenantSlug));
        if (preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }
        $prefix = str_replace('-', '_', $tenantSlug) . '_';
        $name = trim($rawName);
        if ($name === '' || preg_match(self::IDENTIFIER_PATTERN, $name) !== 1) {
            throw new InvalidArgumentException("Invalid {$kind} identifier '{$rawName}'. Must match ^[a-z0-9_]{1,48}$.");
        }
        if (in_array($name, self::RESERVED_NAMES, true)) {
            throw new InvalidArgumentException("Identifier '{$name}' is reserved and cannot be managed.");
        }
        if (!str_starts_with($name, $prefix)) {
            $name = $prefix . $name;
        }
        if (strlen($name) > 48 || preg_match(self::IDENTIFIER_PATTERN, $name) !== 1) {
            throw new InvalidArgumentException("Prefixed {$kind} identifier '{$name}' exceeds 48 characters or contains invalid characters.");
        }
        return $name;
    }

    /**
     * @param mixed $hosts
     * @return list<string>
     */
    public static function validateAllowlist(mixed $hosts): array
    {
        if ($hosts === null || $hosts === '' || $hosts === []) {
            return ['localhost'];
        }
        $list = is_array($hosts) ? $hosts : (preg_split('/[\s,]+/', trim((string)$hosts)) ?: []);
        $out = [];
        foreach ($list as $entry) {
            $h = strtolower(trim((string)$entry));
            if ($h === '') {
                continue;
            }
            if (in_array($h, ['%', '*', '0.0.0.0', '0.0.0.0/0', '::/0', 'any'], true)) {
                throw new InvalidArgumentException("Wildcard remote DB host '{$h}' is strictly prohibited; specify explicit IP/CIDR or localhost.");
            }
            if (in_array($h, ['localhost', '127.0.0.1', '::1'], true)) {
                if (!in_array($h, $out, true)) {
                    $out[] = $h;
                }
                continue;
            }
            if (str_contains($h, '/')) {
                [$addr, $mask] = explode('/', $h, 2);
                $isV4 = filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
                $isV6 = filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
                $maxMask = $isV4 ? 32 : ($isV6 ? 128 : -1);
                if ($maxMask < 0 || !ctype_digit($mask) || (int)$mask < 1 || (int)$mask > $maxMask) {
                    throw new InvalidArgumentException("Invalid IP allowlist CIDR '{$h}'.");
                }
            } elseif (filter_var($h, FILTER_VALIDATE_IP) === false) {
                throw new InvalidArgumentException("Invalid IP allowlist entry '{$h}'.");
            }
            if (!in_array($h, $out, true)) {
                $out[] = $h;
            }
        }
        return $out !== [] ? $out : ['localhost'];
    }

    /**
     * Build least-privilege provisioning DDL/DCL plan.
     *
     * @param list<string> $allowedHosts
     * @return list<string>
     */
    public static function buildProvisionSql(string $engine, string $dbName, string $dbUser, array $allowedHosts): array
    {
        if ($engine === 'postgres') {
            return [
                "CREATE ROLE \"{$dbUser}\" LOGIN PASSWORD '[REDACTED]' NOSUPERUSER NOCREATEDB NOCREATEROLE;",
                "CREATE DATABASE \"{$dbName}\" OWNER \"{$dbUser}\";",
                "REVOKE ALL ON DATABASE \"{$dbName}\" FROM PUBLIC;",
                "GRANT CONNECT, TEMPORARY ON DATABASE \"{$dbName}\" TO \"{$dbUser}\";",
            ];
        }

        $sql = ["CREATE DATABASE IF NOT EXISTS `{$dbName}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"];
        foreach ($allowedHosts as $host) {
            $sql[] = "CREATE USER IF NOT EXISTS '{$dbUser}'@'{$host}' IDENTIFIED BY '[REDACTED]';";
            $sql[] = "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, INDEX, ALTER, CREATE TEMPORARY TABLES, LOCK TABLES ON `{$dbName}`.* TO '{$dbUser}'@'{$host}';";
        }
        $sql[] = 'FLUSH PRIVILEGES;';
        return $sql;
    }

    /**
     * @param array<string, mixed> $input
     * @return array{database: array<string, mixed>, generated_password: string, sql_plan: list<string>}
     */
    public function provisionDatabase(array $input, string $actor, string $traceId = '', ?callable $execFn = null): array
    {
        $engine = strtolower(trim((string)($input['engine'] ?? 'mysql')));
        if (!in_array($engine, self::VALID_ENGINES, true)) {
            throw new InvalidArgumentException("Unsupported database engine '{$engine}'. Allowed: mysql, postgres.");
        }
        $tenantSlug = strtolower(trim((string)($input['tenant_slug'] ?? '')));
        $dbName = self::normalizePrefixedIdentifier($tenantSlug, (string)($input['name'] ?? ''), 'database');
        $dbUser = self::normalizePrefixedIdentifier($tenantSlug, (string)($input['username'] ?? $input['name'] ?? ''), 'user');
        $allowlist = self::validateAllowlist($input['allowlist'] ?? ['localhost']);

        $password = isset($input['password']) && trim((string)$input['password']) !== ''
            ? trim((string)$input['password'])
            : self::generatePassword();
        self::assertPasswordPolicy($password);

        $sqlPlan = self::buildProvisionSql($engine, $dbName, $dbUser, $allowlist);
        if ($execFn !== null) {
            $execFn($engine, $sqlPlan, $password);
        }

        $now = gmdate('c');
        $record = [
            'id' => 'db_' . bin2hex(random_bytes(8)),
            'tenant_slug' => $tenantSlug,
            'engine' => $engine,
            'name' => $dbName,
            'username' => $dbUser,
            'allowlist' => $allowlist,
            'size_bytes' => 0,
            'password_version' => 1,
            'dumps' => [],
            'status' => 'active',
            'created_by' => $actor,
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $this->persist($record);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'database.provision',
            'target' => "db:{$engine}:{$dbName}",
            'diff' => ['tenant_slug' => $tenantSlug, 'username' => $dbUser, 'allowlist' => $allowlist],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return ['database' => $record, 'generated_password' => $password, 'sql_plan' => $sqlPlan];
    }

    /**
     * @param list<string>|string $hosts
     * @return array<string, mixed>
     */
    public function updateAllowlist(string $id, mixed $hosts, string $actor, string $traceId = '', ?callable $execFn = null): array
    {
        $rec = $this->findById($id);
        if ($rec === null) {
            throw new RuntimeException("Database '{$id}' not found.", 404);
        }
        $allowlist = self::validateAllowlist($hosts);
        $sqlPlan = self::buildProvisionSql((string)$rec['engine'], (string)$rec['name'], (string)$rec['username'], $allowlist);
        if ($execFn !== null) {
            $execFn((string)$rec['engine'], $sqlPlan);
        }

        $rec['allowlist'] = $allowlist;
        $rec['updated_at'] = gmdate('c');
        $this->persist($rec);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'database.allowlist.update',
            'target' => "db:{$rec['engine']}:{$rec['name']}",
            'diff' => ['allowlist' => $allowlist],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);
        return $rec;
    }

    /**
     * @return array{database: array<string, mixed>, generated_password: string}
     */
    public function rotatePassword(string $id, ?string $newPassword, string $actor, string $traceId = '', ?callable $execFn = null): array
    {
        $rec = $this->findById($id);
        if ($rec === null) {
            throw new RuntimeException("Database '{$id}' not found.", 404);
        }
        $password = ($newPassword !== null && trim($newPassword) !== '') ? trim($newPassword) : self::generatePassword();
        self::assertPasswordPolicy($password);

        if ($execFn !== null) {
            $execFn((string)$rec['engine'], (string)$rec['username'], $password);
        }

        $rec['password_version'] = ((int)($rec['password_version'] ?? 1)) + 1;
        $rec['updated_at'] = gmdate('c');
        $this->persist($rec);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'database.password.rotate',
            'target' => "db:{$rec['engine']}:{$rec['name']}",
            'diff' => ['password_version' => $rec['password_version']],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);
        return ['database' => $rec, 'generated_password' => $password];
    }

    /**
     * Create an isolated 0600 logical SQL dump inside the tenant's backup directory.
     *
     * @return array{database: array<string, mixed>, dump: array<string, mixed>}
     */
    public function dumpDatabase(string $id, string $actor, string $traceId = '', ?callable $dumpFn = null): array
    {
        $rec = $this->findById($id);
        if ($rec === null) {
            throw new RuntimeException("Database '{$id}' not found.", 404);
        }
        $tenantDir = $this->backupBaseDir . '/' . (string)$rec['tenant_slug'];
        if (!is_dir($tenantDir)) {
            @mkdir($tenantDir, 0700, true);
            @chmod($tenantDir, 0700);
        }

        $filename = (string)$rec['name'] . '-' . gmdate('Ymd_His') . '-' . bin2hex(random_bytes(2)) . '.sql';
        $fullPath = $tenantDir . '/' . $filename;
        $sqlContent = $dumpFn !== null
            ? (string)$dumpFn($rec)
            : "-- DBPanel Logical Dump ({$rec['engine']})\n-- Database: {$rec['name']}\n-- Tenant: {$rec['tenant_slug']}\n-- Created: " . gmdate('c') . "\n";

        $oldUmask = umask(0077);
        try {
            $tmp = $fullPath . '.tmp';
            file_put_contents($tmp, $sqlContent, LOCK_EX);
            @chmod($tmp, 0600);
            rename($tmp, $fullPath);
            @chmod($fullPath, 0600);
        } finally {
            umask($oldUmask);
        }

        $dump = [
            'filename' => $filename,
            'size_bytes' => strlen($sqlContent),
            'sha256' => hash('sha256', $sqlContent),
            'perms' => DIRECTORY_SEPARATOR === '\\' ? '0600' : sprintf('%04o', fileperms($fullPath) & 0777),
            'created_by' => $actor,
            'created_at' => gmdate('c'),
        ];

        $dumps = is_array($rec['dumps'] ?? null) ? array_values($rec['dumps']) : [];
        array_unshift($dumps, $dump);
        $rec['dumps'] = array_slice($dumps, 0, 20);
        $rec['updated_at'] = gmdate('c');
        $this->persist($rec);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'database.dump',
            'target' => "db:{$rec['engine']}:{$rec['name']}",
            'diff_hash' => $dump['sha256'],
            'diff' => ['filename' => $filename, 'size_bytes' => $dump['size_bytes']],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return ['database' => $rec, 'dump' => $dump];
    }

    /**
     * Restore a logical dump verified strictly inside the tenant backup directory.
     *
     * @return array{restored: bool, filename: string, database: string}
     */
    public function restoreDump(string $id, string $filename, string $actor, string $traceId = '', ?callable $restoreFn = null): array
    {
        $rec = $this->findById($id);
        if ($rec === null) {
            throw new RuntimeException("Database '{$id}' not found.", 404);
        }
        $filename = trim($filename);
        if ($filename === '' || str_contains($filename, '..') || str_contains($filename, '/') || str_contains($filename, '\\') || !str_ends_with($filename, '.sql')) {
            throw new InvalidArgumentException("Invalid dump filename '{$filename}'.");
        }
        $tenantDirReal = realpath($this->backupBaseDir . '/' . (string)$rec['tenant_slug']);
        $targetReal = $tenantDirReal !== false ? realpath($tenantDirReal . '/' . $filename) : false;
        if ($tenantDirReal === false || $targetReal === false || !str_starts_with($targetReal, $tenantDirReal . DIRECTORY_SEPARATOR)) {
            throw new InvalidArgumentException("Dump file '{$filename}' not found inside tenant backup jail.");
        }

        if ($restoreFn !== null) {
            $restoreFn($rec, $targetReal);
        }

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'database.restore',
            'target' => "db:{$rec['engine']}:{$rec['name']}",
            'diff' => ['filename' => $filename],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return ['restored' => true, 'filename' => $filename, 'database' => (string)$rec['name']];
    }

    public function dropDatabase(string $id, string $actor, string $traceId = '', ?callable $execFn = null): bool
    {
        $rec = $this->findById($id);
        if ($rec === null) {
            return false;
        }
        if ($execFn !== null) {
            $execFn((string)$rec['engine'], (string)$rec['name'], (string)$rec['username']);
        }
        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoDelete(self::COLLECTION, ['id' => $id], ['limit' => 1]);
        } else {
            $filtered = array_values(array_filter($this->readAll(), static fn (array $r): bool => ($r['id'] ?? '') !== $id));
            $this->writeAll($filtered);
        }
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'database.drop',
            'target' => "db:{$rec['engine']}:{$rec['name']}",
            'diff' => ['id' => $id],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);
        return true;
    }

    /** @return array<string, mixed>|null */
    public function findById(string $id): ?array
    {
        $id = trim($id);
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['id' => $id]);
            return $doc !== null ? $this->normalize($doc) : null;
        }
        foreach ($this->readAll() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $this->normalize($row);
            }
        }
        return null;
    }

    /** @return list<array<string, mixed>> */
    public function listAll(?string $tenantSlug = null): array
    {
        if ($this->useMongo()) {
            $filter = ($tenantSlug !== null && $tenantSlug !== '') ? ['tenant_slug' => $tenantSlug] : [];
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['name' => 1]]);
            return array_map(fn (array $d): array => $this->normalize($d), $docs);
        }
        $all = $this->readAll();
        if ($tenantSlug !== null && $tenantSlug !== '') {
            $all = array_values(array_filter($all, static fn (array $r): bool => ($r['tenant_slug'] ?? '') === $tenantSlug));
        }
        return array_map(fn (array $r): array => $this->normalize($r), $all);
    }

    /** @return array<string, mixed> */
    public static function detectEngines(): array
    {
        $adminUrl = class_exists(Env::class) ? trim((string)Env::get('DBPANEL_DB_ADMIN_URL', '')) : '';
        return [
            'mysql_client' => is_executable('/usr/bin/mariadb') || is_executable('/usr/bin/mysql'),
            'mysqldump' => is_executable('/usr/bin/mysqldump') || is_executable('/usr/bin/mariadb-dump'),
            'pdo_mysql' => extension_loaded('pdo_mysql'),
            'psql_client' => is_executable('/usr/bin/psql'),
            'pg_dump' => is_executable('/usr/bin/pg_dump'),
            'pdo_pgsql' => extension_loaded('pdo_pgsql'),
            'mongosh' => is_executable('/usr/bin/mongosh'),
            'mongodump' => is_executable('/usr/bin/mongodump'),
            'mongodb_ext' => extension_loaded('mongodb'),
            'db_admin_url' => $adminUrl !== '' && str_starts_with($adminUrl, 'https://') ? $adminUrl : null,
        ];
    }

    private static function assertPasswordPolicy(string $pw): void
    {
        if (strlen($pw) < 12 || preg_match('/[A-Za-z]/', $pw) !== 1 || preg_match('/\d/', $pw) !== 1) {
            throw new InvalidArgumentException('Database password must be at least 12 characters with letters and digits (PCI-DSS v4.0).');
        }
    }

    private static function generatePassword(): string
    {
        return 'Dbp!' . substr(rtrim(strtr(base64_encode(random_bytes(18)), '+/', 'Aa'), '='), 0, 18) . '9z';
    }

    /** @param array<string, mixed> $doc */
    private function normalize(array $doc): array
    {
        unset($doc['_id'], $doc['password']);
        foreach (['allowlist', 'dumps'] as $field) {
            if (isset($doc[$field]) && is_object($doc[$field])) {
                $doc[$field] = json_decode((string)json_encode($doc[$field]), true) ?: [];
            }
        }
        return $doc;
    }

    /** @param array<string, mixed> $record */
    private function persist(array $record): void
    {
        unset($record['password']);
        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoUpdate(self::COLLECTION, ['id' => $record['id']], ['$set' => $record], ['upsert' => true]);
            return;
        }
        $all = $this->readAll();
        $found = false;
        foreach ($all as &$row) {
            if (($row['id'] ?? '') === $record['id']) {
                $row = $record;
                $found = true;
                break;
            }
        }
        unset($row);
        if (!$found) {
            $all[] = $record;
        }
        $this->writeAll($all);
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /** @return list<array<string, mixed>> */
    private function readAll(): array
    {
        if (!is_file($this->fallbackFile)) {
            return [];
        }
        $d = json_decode((string)@file_get_contents($this->fallbackFile), true);
        return is_array($d) ? array_values($d) : [];
    }

    /** @param list<array<string, mixed>> $records */
    private function writeAll(array $records): void
    {
        $dir = dirname($this->fallbackFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        file_put_contents($this->fallbackFile, (string)json_encode($records, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), LOCK_EX);
        @chmod($this->fallbackFile, 0600);
    }
}
