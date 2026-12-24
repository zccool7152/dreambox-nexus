<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use DateTimeImmutable;
use DateTimeZone;
use PDO;
use SQLite3;
use Throwable;

/**
 * Tier 2 Read-Only Host Inventory Discovery Action (`discover_host_inventory`)
 *
 * Admin-only, zero-mutation, zero-shell broker action that inspects:
 *   1. Public TLS certificate metadata under `/etc/letsencrypt/live` and `/etc/ssl/dbpanel`
 *      (STRICTLY reads only `cert.pem` or `fullchain.pem`; NEVER reads `privkey.pem`).
 *   2. Active host SQLite databases (read-only table count & size) and optional local
 *      Unix-socket MariaDB/MySQL or PostgreSQL database names/sizes when running.
 */
class DiscoveryActionHandler
{
    /** @var list<string> */
    public const DEFAULT_CERT_DIRS = [
        '/etc/letsencrypt/live',
        '/etc/ssl/dbpanel',
    ];

    /** @var list<string> */
    public const DEFAULT_SQLITE_GLOBS = [
        '/opt/*/data/*.db',
        '/opt/*/data/*.sqlite',
        '/opt/*/data/*.sqlite3',
    ];

    /** @var list<string> */
    public const SYSTEM_DB_NAMES = [
        'dreambox_nexus',
        'dbpanel',
        'mysql',
        'information_schema',
        'performance_schema',
        'sys',
        'postgres',
        'template0',
        'template1',
        'admin',
        'local',
        'config',
    ];

    /** @var list<string> */
    private array $certDirs;

    /** @var list<string> */
    private array $sqliteScanGlobs;

    private SafeProcessRunner $runner;

    /**
     * @param list<string> $certDirs
     * @param list<string> $sqliteScanGlobs
     */
    public function __construct(
        array $certDirs = self::DEFAULT_CERT_DIRS,
        array $sqliteScanGlobs = self::DEFAULT_SQLITE_GLOBS,
        ?SafeProcessRunner $runner = null
    ) {
        $this->certDirs = $certDirs;
        $this->sqliteScanGlobs = $sqliteScanGlobs;
        $this->runner = $runner ?? new SafeProcessRunner();
    }

    public function registerOn(ActionRegistry $registry): void
    {
        $registry->register(
            'discover_host_inventory',
            [
                'include_certs' => ['type' => 'bool', 'required' => false],
                'include_databases' => ['type' => 'bool', 'required' => false],
                'include_fail2ban' => ['type' => 'bool', 'required' => false],
                'include_services' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->discover($params),
            true
        );
    }

    /**
     * Execute read-only discovery scan. Safe to call directly in fallback/test mode.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function discover(array $params = []): array
    {
        $includeCerts = array_key_exists('include_certs', $params) ? (bool)$params['include_certs'] : true;
        $includeDatabases = array_key_exists('include_databases', $params) ? (bool)$params['include_databases'] : true;
        $includeFail2Ban = array_key_exists('include_fail2ban', $params) ? (bool)$params['include_fail2ban'] : true;
        $includeServices = array_key_exists('include_services', $params) ? (bool)$params['include_services'] : true;

        $certificates = $includeCerts ? $this->scanCertificates() : [];
        $databases = $includeDatabases ? $this->scanDatabases() : [];
        $fail2ban = $includeFail2Ban ? $this->scanFail2Ban() : ['active' => false, 'jails' => []];
        $services = $includeServices ? $this->scanHostServices() : [];

        return [
            'target' => 'host:inventory',
            'certificates' => $certificates,
            'databases' => $databases,
            'fail2ban' => $fail2ban,
            'services' => $services,
            'syntax_check' => 'n/a',
            'exit_code' => 0,
        ];
    }

    /**
     * Parse public X.509 certificate metadata from cert directories.
     * Never reads private key files (`privkey.pem`).
     *
     * @return list<array<string, mixed>>
     */
    public function scanCertificates(): array
    {
        $results = [];
        $nowTs = time();
        $seen = [];

        foreach ($this->certDirs as $baseDir) {
            $baseDir = rtrim($baseDir, '/');
            if ($baseDir === '' || !is_dir($baseDir)) {
                continue;
            }
            $entries = @scandir($baseDir);
            if (!is_array($entries)) {
                continue;
            }
            sort($entries);
            foreach ($entries as $entry) {
                if ($entry === '.' || $entry === '..' || str_starts_with($entry, '.')) {
                    continue;
                }
                $subDir = $baseDir . '/' . $entry;
                if (!is_dir($subDir)) {
                    continue;
                }
                // Public cert ONLY — never read privkey.pem or any key file
                $certPath = '';
                foreach (['cert.pem', 'fullchain.pem'] as $candidate) {
                    $path = $subDir . '/' . $candidate;
                    if (is_file($path) && is_readable($path)) {
                        $certPath = $path;
                        break;
                    }
                }
                if ($certPath === '') {
                    continue;
                }

                $pem = @file_get_contents($certPath);
                if (!is_string($pem) || $pem === '' || !str_contains($pem, 'BEGIN CERTIFICATE')) {
                    continue;
                }
                // Strip anything that could resemble a non-certificate block before parsing
                if (preg_match('/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/s', $pem, $m) !== 1) {
                    continue;
                }
                $publicCertPem = $m[0];
                $parsed = @openssl_x509_parse($publicCertPem);
                if (!is_array($parsed)) {
                    continue;
                }

                $domain = strtolower($entry);
                if (isset($seen[$domain])) {
                    continue;
                }
                $seen[$domain] = true;

                $subjectCn = strtolower(trim((string)($parsed['subject']['CN'] ?? $domain)));
                $issuerOrg = trim((string)($parsed['issuer']['O'] ?? ''));
                $issuerCn = trim((string)($parsed['issuer']['CN'] ?? ''));
                if ($issuerOrg !== '' && $issuerCn !== '' && $issuerOrg !== $issuerCn) {
                    $issuer = "{$issuerOrg} ({$issuerCn})";
                } else {
                    $issuer = $issuerOrg !== '' ? $issuerOrg : ($issuerCn !== '' ? $issuerCn : 'Unknown');
                }

                $sanDomains = [];
                $sanRaw = (string)($parsed['extensions']['subjectAltName'] ?? '');
                if ($sanRaw !== '') {
                    foreach (explode(',', $sanRaw) as $part) {
                        $part = trim($part);
                        if (stripos($part, 'DNS:') === 0) {
                            $dns = strtolower(trim(substr($part, 4)));
                            if ($dns !== '' && !in_array($dns, $sanDomains, true)) {
                                $sanDomains[] = $dns;
                            }
                        }
                    }
                }
                if ($subjectCn !== '' && !in_array($subjectCn, $sanDomains, true)) {
                    array_unshift($sanDomains, $subjectCn);
                }

                $validFromTs = isset($parsed['validFrom_time_t']) ? (int)$parsed['validFrom_time_t'] : 0;
                $validToTs = isset($parsed['validTo_time_t']) ? (int)$parsed['validTo_time_t'] : 0;
                $daysRemaining = $validToTs > 0 ? (int)floor(($validToTs - $nowTs) / 86400) : null;

                $expiryStatus = 'unknown';
                if ($daysRemaining !== null) {
                    if ($daysRemaining < 0) {
                        $expiryStatus = 'expired';
                    } elseif ($daysRemaining < 30) {
                        $expiryStatus = 'expiring_soon';
                    } else {
                        $expiryStatus = 'valid';
                    }
                }

                $fp = @openssl_x509_fingerprint($publicCertPem, 'sha256');

                $results[] = [
                    'domain' => $domain,
                    'cert_path' => $certPath,
                    'subject_cn' => $subjectCn,
                    'issuer' => $issuer,
                    'san_domains' => $sanDomains,
                    'valid_from' => $validFromTs > 0
                        ? (new DateTimeImmutable('@' . $validFromTs))->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z')
                        : null,
                    'valid_to' => $validToTs > 0
                        ? (new DateTimeImmutable('@' . $validToTs))->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z')
                        : null,
                    'days_remaining' => $daysRemaining,
                    'expiry_status' => $expiryStatus,
                    'fingerprint_sha256' => is_string($fp) ? strtolower($fp) : '',
                ];
            }
        }

        return $results;
    }

    /**
     * Discover host SQLite databases and optional local MariaDB/PostgreSQL schemas.
     *
     * @return list<array<string, mixed>>
     */
    public function scanDatabases(): array
    {
        $dbs = [];
        $seen = [];

        // 1. SQLite database files via configured globs
        foreach ($this->sqliteScanGlobs as $pattern) {
            if (!is_string($pattern) || trim($pattern) === '') {
                continue;
            }
            $matches = @glob($pattern, GLOB_NOSORT);
            if (!is_array($matches)) {
                continue;
            }
            sort($matches);
            foreach ($matches as $filePath) {
                if (!is_file($filePath) || is_link($filePath)) {
                    continue;
                }
                $real = @realpath($filePath);
                if (!is_string($real) || $real === '') {
                    $real = $filePath;
                }
                $key = 'sqlite:' . $real;
                if (isset($seen[$key])) {
                    continue;
                }
                $seen[$key] = true;

                $sizeBytes = (int)(@filesize($real) ?: 0);
                $dbName = basename($real);
                $parentDir = dirname($real);
                $serviceDir = basename($parentDir) === 'data' ? basename(dirname($parentDir)) : basename($parentDir);
                $role = $serviceDir !== '' ? ucwords(str_replace(['-', '_'], ' ', $serviceDir)) . ' (SQLite)' : 'Host SQLite Database';

                $tablesCount = $this->countSqliteTables($real);

                $dbs[] = [
                    'name' => $dbName,
                    'engine' => 'sqlite',
                    'role' => $role,
                    'endpoint' => $real,
                    'size_bytes' => $sizeBytes,
                    'collections_or_tables' => $tablesCount,
                    'objects_count' => null,
                    'status' => 'active',
                    'protected' => true,
                    'source' => 'host_sqlite',
                ];
            }
        }

        // 2. Local MariaDB/MySQL Unix socket (only if running and PDO MySQL is loaded)
        $mysqlSock = '/run/mysqld/mysqld.sock';
        if (file_exists($mysqlSock) && extension_loaded('pdo_mysql')) {
            try {
                $pdo = new PDO(
                    "mysql:unix_socket={$mysqlSock};charset=utf8mb4",
                    'root',
                    '',
                    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 2]
                );
                $stmt = $pdo->query(
                    'SELECT table_schema AS db_name, '
                    . 'COUNT(*) AS tables_count, '
                    . 'COALESCE(SUM(data_length + index_length), 0) AS size_bytes '
                    . 'FROM information_schema.tables '
                    . 'GROUP BY table_schema ORDER BY table_schema'
                );
                if ($stmt !== false) {
                    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                        $name = (string)($row['db_name'] ?? '');
                        if ($name === '') {
                            continue;
                        }
                        $isSys = in_array(strtolower($name), self::SYSTEM_DB_NAMES, true);
                        $dbs[] = [
                            'name' => $name,
                            'engine' => 'mysql',
                            'role' => $isSys ? 'MySQL/MariaDB System' : 'MariaDB/MySQL Database',
                            'endpoint' => "unix:{$mysqlSock}",
                            'size_bytes' => (int)($row['size_bytes'] ?? 0),
                            'collections_or_tables' => (int)($row['tables_count'] ?? 0),
                            'objects_count' => null,
                            'status' => 'active',
                            'protected' => $isSys,
                            'source' => 'host_mysql',
                        ];
                    }
                }
            } catch (Throwable) {
                // Gracefully skip if auth or socket access is restricted
            }
        }

        // 3. Local PostgreSQL Unix socket (only if running and PDO PgSQL is loaded)
        if (is_dir('/run/postgresql') && extension_loaded('pdo_pgsql')) {
            try {
                $pdo = new PDO(
                    'pgsql:host=/run/postgresql;dbname=postgres',
                    'postgres',
                    '',
                    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 2]
                );
                $stmt = $pdo->query(
                    'SELECT datname AS db_name, pg_database_size(datname) AS size_bytes '
                    . 'FROM pg_database WHERE datistemplate = false ORDER BY datname'
                );
                if ($stmt !== false) {
                    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                        $name = (string)($row['db_name'] ?? '');
                        if ($name === '') {
                            continue;
                        }
                        $isSys = in_array(strtolower($name), self::SYSTEM_DB_NAMES, true);
                        $dbs[] = [
                            'name' => $name,
                            'engine' => 'postgres',
                            'role' => $isSys ? 'PostgreSQL System' : 'PostgreSQL Database',
                            'endpoint' => 'unix:/run/postgresql',
                            'size_bytes' => (int)($row['size_bytes'] ?? 0),
                            'collections_or_tables' => null,
                            'objects_count' => null,
                            'status' => 'active',
                            'protected' => $isSys,
                            'source' => 'host_postgres',
                        ];
                    }
                }
            } catch (Throwable) {
                // Gracefully skip if auth or socket access is restricted
            }
        }

        return $dbs;
    }

    /**
     * Query Fail2Ban jails read-only via allowlisted SafeProcessRunner (`/usr/bin/fail2ban-client`).
     *
     * @return array{active: bool, jails: list<array<string, mixed>>}
     */
    public function scanFail2Ban(): array
    {
        $bin = '/usr/bin/fail2ban-client';
        if (!$this->runner->isMocked() && !is_file($bin)) {
            return ['active' => false, 'jails' => []];
        }
        try {
            $res = $this->runner->run([$bin, 'status'], false);
            if (($res['exit_code'] ?? 1) !== 0) {
                return ['active' => false, 'jails' => []];
            }
            $stdout = (string)($res['stdout'] ?? '');
            if (preg_match('/Jail list:\s*(.+)/i', $stdout, $m) !== 1) {
                return ['active' => true, 'jails' => []];
            }
            $jailNames = array_values(array_filter(array_map('trim', explode(',', $m[1]))));
            $jails = [];
            foreach ($jailNames as $jail) {
                if (preg_match('/^[a-z0-9._-]{1,40}$/i', $jail) !== 1) {
                    continue;
                }
                $jr = $this->runner->run([$bin, 'status', $jail], false);
                if (($jr['exit_code'] ?? 1) !== 0) {
                    continue;
                }
                $jOut = (string)($jr['stdout'] ?? '');
                $jails[] = [
                    'name' => $jail,
                    'currently_failed' => preg_match('/Currently failed:\s*(\d+)/i', $jOut, $cm) === 1 ? (int)$cm[1] : 0,
                    'total_failed' => preg_match('/Total failed:\s*(\d+)/i', $jOut, $tm) === 1 ? (int)$tm[1] : 0,
                    'currently_banned' => preg_match('/Currently banned:\s*(\d+)/i', $jOut, $cb) === 1 ? (int)$cb[1] : 0,
                    'total_banned' => preg_match('/Total banned:\s*(\d+)/i', $jOut, $tb) === 1 ? (int)$tb[1] : 0,
                    'banned_ips' => preg_match('/Banned IP list:\s*(.*)/i', $jOut, $bi) === 1
                        ? array_values(array_filter(preg_split('/\s+/', trim($bi[1])) ?: []))
                        : [],
                ];
            }
            return ['active' => true, 'jails' => $jails];
        } catch (Throwable) {
            return ['active' => false, 'jails' => []];
        }
    }

    /**
     * Pure-PHP read-only detection of core host services and their privilege tiers (zero shell calls).
     *
     * @return list<array<string, mixed>>
     */
    public function scanHostServices(): array
    {
        $services = [];

        $nginxActive = file_exists('/run/nginx.pid') || file_exists('/var/run/nginx.pid');
        if ($nginxActive || is_dir('/etc/nginx/sites-enabled')) {
            $services[] = [
                'name' => 'nginx',
                'runtime' => 'Web Server / Reverse Proxy',
                'run_user' => 'www-data (workers)',
                'privilege_tier' => 'Tier 0 (Master binds 80/443)',
                'endpoint' => '80/443',
                'status' => $nginxActive ? 'active' : 'installed',
            ];
        }

        $phpSockets = @glob('/run/php/php*-fpm.sock', GLOB_NOSORT);
        if (is_array($phpSockets) && $phpSockets !== []) {
            sort($phpSockets);
            foreach ($phpSockets as $sock) {
                $bn = basename($sock, '.sock');
                $services[] = [
                    'name' => $bn,
                    'runtime' => 'PHP FastCGI Pool',
                    'run_user' => 'www-data',
                    'privilege_tier' => 'Tier 0 Unprivileged',
                    'endpoint' => $sock,
                    'status' => 'active',
                ];
            }
        }

        if (file_exists('/run/panel/agent.sock')) {
            $services[] = [
                'name' => 'panel-agent',
                'runtime' => 'DBPanel JSON-RPC Broker',
                'run_user' => 'root:panel-sys',
                'privilege_tier' => 'Tier 2 Isolated Broker',
                'endpoint' => '/run/panel/agent.sock (0660)',
                'status' => 'active',
            ];
        }

        if (is_file('/etc/mongod.conf')) {
            $mongoActive = file_exists('/var/run/mongodb/mongod.pid') || file_exists('/run/mongodb/mongod.pid');
            if (!$mongoActive) {
                $fp = @fsockopen('127.0.0.1', 27017, $errno, $errstr, 0.5);
                if (is_resource($fp)) {
                    $mongoActive = true;
                    fclose($fp);
                }
            }
            $services[] = [
                'name' => 'mongod',
                'runtime' => 'MongoDB Document Store',
                'run_user' => 'mongodb',
                'privilege_tier' => 'Unprivileged Daemon',
                'endpoint' => '127.0.0.1:27017',
                'status' => $mongoActive ? 'active' : 'stopped',
            ];
        }

        if (is_file('/etc/postfix/main.cf')) {
            $postfixActive = file_exists('/var/spool/postfix/pid/master.pid');
            $services[] = [
                'name' => 'postfix',
                'runtime' => 'SMTP Mail Transport Agent',
                'run_user' => 'postfix (workers)',
                'privilege_tier' => 'Tier 2 Managed Config',
                'endpoint' => '25/587',
                'status' => $postfixActive ? 'active' : 'installed',
            ];
        }

        if (file_exists('/run/fail2ban/fail2ban.sock') || is_file('/usr/bin/fail2ban-client')) {
            $services[] = [
                'name' => 'fail2ban',
                'runtime' => 'Intrusion Prevention Daemon',
                'run_user' => 'root',
                'privilege_tier' => 'Tier 2 Host Control',
                'endpoint' => '/run/fail2ban/fail2ban.sock',
                'status' => file_exists('/run/fail2ban/fail2ban.sock') ? 'active' : 'stopped',
            ];
        }

        if (is_file('/opt/second-brain-mcp/data/brain.db') || is_file('/etc/systemd/system/second-brain-mcp.service')) {
            $sbActive = false;
            $fp = @fsockopen('127.0.0.1', 8080, $errno, $errstr, 0.5);
            if (is_resource($fp)) {
                $sbActive = true;
                fclose($fp);
            }
            $services[] = [
                'name' => 'second-brain-mcp',
                'runtime' => 'Python FastMCP + SQLite',
                'run_user' => 'secondbrain',
                'privilege_tier' => 'Rootless User Service',
                'endpoint' => '127.0.0.1:8080',
                'status' => $sbActive ? 'active' : 'stopped',
            ];
        }

        return $services;
    }

    private function countSqliteTables(string $path): ?int
    {
        if (!class_exists(SQLite3::class) || !is_readable($path)) {
            return null;
        }
        try {
            $db = new SQLite3($path, SQLITE3_OPEN_READONLY);
            $count = $db->querySingle("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'");
            $db->close();
            return is_numeric($count) ? (int)$count : null;
        } catch (Throwable) {
            return null;
        }
    }
}
