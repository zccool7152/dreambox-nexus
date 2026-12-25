<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use InvalidArgumentException;
use Nexus\Core\Env;
use RuntimeException;

/**
 * Tier 2 Admin-Only Database Root Broker Actions (MongoDB + Engine Installer)
 *
 * Strictly protects system and control-plane databases (`dreambox_nexus`, `dbpanel`,
 * `admin`, `local`, `config`, `mysql`, `postgres`, etc.). Never logs or returns passwords.
 */
class DatabaseRootActionHandler
{
    public const IDENTIFIER_PATTERN = '/^[a-z0-9_]{3,48}$/';
    public const DEFAULT_DUMP_BASE = '/var/backups/dbpanel/mongo';

    /** @var list<string> */
    public const PROTECTED_DBS = [
        'dreambox_nexus', 'dbpanel', 'admin', 'local', 'config',
        'mysql', 'information_schema', 'performance_schema', 'sys',
        'postgres', 'template0', 'template1', 'root',
    ];

    private SafeProcessRunner $runner;
    private string $dumpBaseDir;

    public function __construct(?SafeProcessRunner $runner = null, string $dumpBaseDir = self::DEFAULT_DUMP_BASE)
    {
        $this->runner = $runner ?? new SafeProcessRunner();
        $this->dumpBaseDir = rtrim($dumpBaseDir, '/\\');
    }

    public function registerOn(ActionRegistry $registry): void
    {
        $registry->register(
            'db_mongo_provision',
            [
                'db_name' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 48, 'pattern' => self::IDENTIFIER_PATTERN],
                'username' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 48, 'pattern' => self::IDENTIFIER_PATTERN],
                'password' => ['type' => 'string', 'required' => true, 'min' => 12, 'max' => 128],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->provisionMongo($params),
            true
        );

        $registry->register(
            'db_mongo_drop',
            [
                'db_name' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 48, 'pattern' => self::IDENTIFIER_PATTERN],
                'username' => ['type' => 'string', 'required' => false, 'min' => 3, 'max' => 48, 'pattern' => self::IDENTIFIER_PATTERN],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->dropMongo($params),
            true
        );

        $registry->register(
            'db_mongo_dump',
            [
                'db_name' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 48, 'pattern' => self::IDENTIFIER_PATTERN],
                'tenant_slug' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 32, 'pattern' => '/^[a-z][a-z0-9_-]{2,31}$/'],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->dumpMongo($params),
            true
        );

        $registry->register(
            'db_engine_install',
            [
                'engine' => ['type' => 'string', 'required' => true, 'enum' => ['mariadb', 'postgresql']],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->installEngine($params),
            true
        );
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function provisionMongo(array $params): array
    {
        $dbName = strtolower(trim((string)($params['db_name'] ?? '')));
        $username = strtolower(trim((string)($params['username'] ?? '')));
        $password = (string)($params['password'] ?? '');
        $dryRun = !empty($params['dry_run']);

        $this->assertNotProtected($dbName, 'database');
        $this->assertNotProtected($username, 'username');
        if (strlen($password) < 12) {
            throw new InvalidArgumentException('Database password must be at least 12 characters.');
        }

        if (!$dryRun && !$this->runner->isMocked()) {
            if (!class_exists('MongoDB\\Driver\\Manager') || !class_exists('MongoDB\\Driver\\Command')) {
                throw new RuntimeException('PHP MongoDB driver extension is not loaded.');
            }
            $uri = trim((string)Env::get('MONGO_ROOT_URI', Env::get('MONGO_URI', 'mongodb://127.0.0.1:27017')));
            $mgrClass = 'MongoDB\\Driver\\Manager';
            $cmdClass = 'MongoDB\\Driver\\Command';
            $manager = new $mgrClass($uri);

            try {
                $cmd = new $cmdClass([
                    'createUser' => $username,
                    'pwd' => $password,
                    'roles' => [['role' => 'readWrite', 'db' => $dbName]],
                ]);
                $manager->executeCommand($dbName, $cmd);
            } catch (\Throwable $e) {
                if (stripos($e->getMessage(), 'already exists') !== false) {
                    $upd = new $cmdClass([
                        'updateUser' => $username,
                        'pwd' => $password,
                        'roles' => [['role' => 'readWrite', 'db' => $dbName]],
                    ]);
                    $manager->executeCommand($dbName, $upd);
                } else {
                    throw new RuntimeException('MongoDB user provisioning failed: ' . $e->getMessage());
                }
            }
        }

        return [
            'db_name' => $dbName,
            'username' => $username,
            'engine' => 'mongodb',
            'dry_run' => $dryRun,
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'target' => "mongo_db:{$dbName}",
            'message' => $dryRun
                ? "Dry-run validated MongoDB database '{$dbName}'."
                : "Provisioned least-privilege MongoDB database '{$dbName}' and user '{$username}'.",
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function dropMongo(array $params): array
    {
        $dbName = strtolower(trim((string)($params['db_name'] ?? '')));
        $username = strtolower(trim((string)($params['username'] ?? '')));
        $dryRun = !empty($params['dry_run']);

        $this->assertNotProtected($dbName, 'database');
        if ($username !== '') {
            $this->assertNotProtected($username, 'username');
        }

        if (!$dryRun && !$this->runner->isMocked()) {
            $uri = trim((string)Env::get('MONGO_ROOT_URI', Env::get('MONGO_URI', 'mongodb://127.0.0.1:27017')));
            $mgrClass = 'MongoDB\\Driver\\Manager';
            $cmdClass = 'MongoDB\\Driver\\Command';
            $manager = new $mgrClass($uri);
            if ($username !== '') {
                try {
                    $manager->executeCommand($dbName, new $cmdClass(['dropUser' => $username]));
                } catch (\Throwable) {}
            }
            $manager->executeCommand($dbName, new $cmdClass(['dropDatabase' => 1]));
        }

        return [
            'db_name' => $dbName,
            'dropped' => !$dryRun,
            'dry_run' => $dryRun,
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'target' => "mongo_db:{$dbName}",
            'message' => $dryRun
                ? "Dry-run validated dropping MongoDB database '{$dbName}'."
                : "Dropped MongoDB database '{$dbName}'.",
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function dumpMongo(array $params): array
    {
        $dbName = strtolower(trim((string)($params['db_name'] ?? '')));
        $tenantSlug = strtolower(trim((string)($params['tenant_slug'] ?? '')));
        $dryRun = !empty($params['dry_run']);

        $this->assertNotProtected($dbName, 'database');

        $dir = $this->dumpBaseDir . '/' . $tenantSlug;
        $filename = $dbName . '_' . gmdate('Ymd_His') . '.archive.gz';
        $fullPath = $dir . '/' . $filename;

        if (!$dryRun) {
            if (!is_dir($dir)) {
                @mkdir($dir, 0700, true);
                @chmod($dir, 0700);
            }
            $res = $this->runner->run([
                '/usr/bin/mongodump',
                '--db=' . $dbName,
                '--archive=' . $fullPath,
                '--gzip',
            ]);
            if ($res['exit_code'] !== 0) {
                throw new RuntimeException('mongodump failed: ' . ServiceActionHandler::scrubSecrets(trim($res['stderr'])));
            }
            if (is_file($fullPath)) {
                @chmod($fullPath, 0600);
            }
        }

        return [
            'db_name' => $dbName,
            'file' => $filename,
            'perms' => '0600',
            'dry_run' => $dryRun,
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'target' => "mongo_dump:{$dbName}",
            'message' => $dryRun
                ? "Dry-run validated backup of MongoDB database '{$dbName}'."
                : "Created compressed 0600 backup '{$filename}'.",
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function installEngine(array $params): array
    {
        $engine = strtolower(trim((string)($params['engine'] ?? '')));
        $dryRun = !empty($params['dry_run']);

        $map = [
            'mariadb' => ['pkg' => 'mariadb-server', 'service' => 'mariadb', 'label' => 'MariaDB / MySQL'],
            'postgresql' => ['pkg' => 'postgresql', 'service' => 'postgresql', 'label' => 'PostgreSQL'],
        ];
        if (!isset($map[$engine])) {
            throw new InvalidArgumentException("Unsupported database engine '{$engine}'. Allowed: mariadb, postgresql.");
        }

        $info = $map[$engine];
        $apt = $this->runner->run([
            '/usr/bin/apt-get',
            '-o',
            'Dpkg::Options::=--force-confold',
            'install',
            '-y',
            $info['pkg'],
        ], $dryRun);
        if ($apt['exit_code'] !== 0) {
            throw new RuntimeException("Failed to install {$info['label']}: " . ServiceActionHandler::scrubSecrets(trim($apt['stderr'])));
        }

        $svc = $this->runner->run(['/usr/bin/systemctl', 'enable', '--now', $info['service']], $dryRun);
        if ($svc['exit_code'] !== 0) {
            throw new RuntimeException("Failed to start {$info['label']}: " . trim($svc['stderr']));
        }

        return [
            'engine' => $engine,
            'package' => $info['pkg'],
            'service' => $info['service'],
            'dry_run' => $dryRun,
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'target' => "db_engine:{$engine}",
            'message' => $dryRun
                ? "Dry-run validated installing {$info['label']}."
                : "{$info['label']} installed and started.",
        ];
    }

    private function assertNotProtected(string $value, string $kind): void
    {
        if (in_array(strtolower($value), self::PROTECTED_DBS, true)) {
            throw new InvalidArgumentException("Protected system {$kind} '{$value}' cannot be modified or dropped.");
        }
    }
}
