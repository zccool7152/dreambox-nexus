<?php
declare(strict_types=1);

namespace Nexus\Panel;

/**
 * DBPanel Tier 0 Environment & Privilege-Boundary Checker
 *
 * Verifies PHP runtime version, required native extensions, zero third-party
 * Composer dependencies, 0700 private storage permissions, non-root execution,
 * dedicated `dbpanel` database connectivity, broker socket safety, and pre-commit hooks.
 */
class PanelEnvironmentChecker
{
    private string $basePath;
    private PanelDatabase $panelDb;
    /** @var array<string, mixed> */
    private array $panelConfig;

    /**
     * @param array<string, mixed>|null $panelConfig
     */
    public function __construct(string $basePath, ?PanelDatabase $panelDb = null, ?array $panelConfig = null)
    {
        $this->basePath = rtrim($basePath, '/\\');

        if ($panelConfig === null) {
            $configFile = $this->basePath . '/config/panel.php';
            $loaded = is_file($configFile) ? require $configFile : [];
            $panelConfig = is_array($loaded) ? $loaded : [];
        }
        $this->panelConfig = $panelConfig;

        $this->panelDb = $panelDb ?? new PanelDatabase(
            is_array($panelConfig['database'] ?? null) ? $panelConfig['database'] : null
        );
    }

    /**
     * @return array{ok: bool, checked_at: string, checks: list<array{id: string, name: string, passed: bool, severity: string, details: string}>}
     */
    public function runChecks(bool $checkDatabase = true, bool $ensureStorage = false): array
    {
        $checks = [
            $this->checkPhpVersion(),
            $this->checkPhpExtensions(),
            $this->checkZeroDependencies(),
            $this->checkStoragePermissions($ensureStorage),
            $this->checkTier0NonRoot(),
            $this->checkPanelDatabase($checkDatabase),
            $this->checkBrokerSocket(),
            $this->checkPreCommitHook(),
        ];

        $ok = true;
        foreach ($checks as $check) {
            if ($check['severity'] === 'required' && !$check['passed']) {
                $ok = false;
                break;
            }
        }

        return [
            'ok' => $ok,
            'checked_at' => gmdate('c'),
            'checks' => $checks,
        ];
    }

    /**
     * @return array{id: string, name: string, passed: bool, severity: string, details: string}
     */
    private function checkPhpVersion(): array
    {
        $passed = PHP_VERSION_ID >= 80200;
        return [
            'id' => 'php_version',
            'name' => 'PHP Runtime >= 8.2',
            'passed' => $passed,
            'severity' => 'required',
            'details' => $passed
                ? 'PHP ' . PHP_VERSION . ' meets DBPanel baseline.'
                : 'PHP ' . PHP_VERSION . ' is below required 8.2.0.',
        ];
    }

    /**
     * @return array{id: string, name: string, passed: bool, severity: string, details: string}
     */
    private function checkPhpExtensions(): array
    {
        $required = ['openssl', 'mbstring', 'curl', 'json', 'sodium'];
        if ($this->panelDb->getDriver() === 'mongodb') {
            $required[] = 'mongodb';
        }

        $missing = [];
        foreach ($required as $ext) {
            if (!extension_loaded($ext)) {
                $missing[] = $ext;
            }
        }

        $passed = empty($missing);
        return [
            'id' => 'php_extensions',
            'name' => 'Required Native PHP Extensions',
            'passed' => $passed,
            'severity' => 'required',
            'details' => $passed
                ? 'All required extensions loaded: ' . implode(', ', $required) . '.'
                : 'Missing required extensions: ' . implode(', ', $missing) . '.',
        ];
    }

    /**
     * @return array{id: string, name: string, passed: bool, severity: string, details: string}
     */
    private function checkZeroDependencies(): array
    {
        $vendorAutoload = $this->basePath . '/vendor/autoload.php';
        $passed = !file_exists($vendorAutoload);
        return [
            'id' => 'zero_dependencies',
            'name' => 'Zero-Dependency Mandate (No Composer vendor/)',
            'passed' => $passed,
            'severity' => 'required',
            'details' => $passed
                ? '100% native PHP PSR-4 Nexus\\ autoloader (no vendor/autoload.php).'
                : 'Detected vendor/autoload.php; DBPanel requires zero third-party Composer dependencies.',
        ];
    }

    /**
     * @return array{id: string, name: string, passed: bool, severity: string, details: string}
     */
    private function checkStoragePermissions(bool $ensureStorage): array
    {
        $storagePath = (string)($this->panelConfig['storage_path'] ?? ($this->basePath . '/storage/app/private/panel'));

        if (!is_dir($storagePath) && $ensureStorage) {
            @mkdir($storagePath, 0700, true);
            @chmod($storagePath, 0700);
        }

        if (!is_dir($storagePath)) {
            return [
                'id' => 'storage_permissions',
                'name' => 'Private Storage Directory Permissions (0700)',
                'passed' => false,
                'severity' => 'required',
                'details' => "Storage directory missing: {$storagePath}. Run with --ensure-storage to create with 0700.",
            ];
        }

        if (DIRECTORY_SEPARATOR === '\\') {
            return [
                'id' => 'storage_permissions',
                'name' => 'Private Storage Directory Permissions (0700)',
                'passed' => true,
                'severity' => 'required',
                'details' => "Storage directory exists on Windows filesystem: {$storagePath}.",
            ];
        }

        clearstatcache(true, $storagePath);
        $perms = fileperms($storagePath) & 0777;
        $octal = sprintf('%04o', $perms);
        $passed = ($perms & 0077) === 0;

        return [
            'id' => 'storage_permissions',
            'name' => 'Private Storage Directory Permissions (0700)',
            'passed' => $passed,
            'severity' => 'required',
            'details' => $passed
                ? "Private storage directory verified ({$octal}): {$storagePath}."
                : "Insecure storage permissions ({$octal}) on {$storagePath}; group/world access must be stripped (expected 0700).",
        ];
    }

    /**
     * @return array{id: string, name: string, passed: bool, severity: string, details: string}
     */
    private function checkTier0NonRoot(): array
    {
        if (!function_exists('posix_geteuid')) {
            return [
                'id' => 'tier0_non_root',
                'name' => 'Tier 0 Non-Root Execution Model',
                'passed' => true,
                'severity' => 'info',
                'details' => 'POSIX euid check unavailable on this platform.',
            ];
        }

        $euid = posix_geteuid();
        $pw = function_exists('posix_getpwuid') ? posix_getpwuid($euid) : false;
        $userName = is_array($pw) ? (string)($pw['name'] ?? 'uid:' . $euid) : 'uid:' . $euid;
        $passed = $euid !== 0;

        return [
            'id' => 'tier0_non_root',
            'name' => 'Tier 0 Non-Root Execution Model',
            'passed' => $passed,
            'severity' => 'required',
            'details' => $passed
                ? "Running unprivileged as '{$userName}' (euid={$euid})."
                : "Running as root (euid=0); DBPanel Tier 0 web plane must run non-root (e.g. www-data or panel-sys).",
        ];
    }

    /**
     * @return array{id: string, name: string, passed: bool, severity: string, details: string}
     */
    private function checkPanelDatabase(bool $checkDatabase): array
    {
        $dbName = $this->panelDb->getDatabaseName();
        $driver = $this->panelDb->getDriver();

        if (!$checkDatabase) {
            return [
                'id' => 'panel_database',
                'name' => 'DBPanel Database Connectivity',
                'passed' => true,
                'severity' => 'info',
                'details' => "Skipped live ping (--skip-db). Target: {$driver}://{$dbName}.",
            ];
        }

        $alive = $this->panelDb->isAlive();
        return [
            'id' => 'panel_database',
            'name' => 'DBPanel Database Connectivity',
            'passed' => $alive,
            'severity' => 'required',
            'details' => $alive
                ? "Connected to dedicated DBPanel database '{$dbName}' ({$driver})."
                : "Unable to ping DBPanel database '{$dbName}' ({$driver}). Check DBPANEL_MONGO_* settings.",
        ];
    }

    /**
     * @return array{id: string, name: string, passed: bool, severity: string, details: string}
     */
    private function checkBrokerSocket(): array
    {
        $socketPath = (string)($this->panelConfig['broker_socket'] ?? '/run/panel/agent.sock');

        if (!file_exists($socketPath)) {
            return [
                'id' => 'broker_socket',
                'name' => 'Tier 2 Broker Socket (/run/panel/agent.sock)',
                'passed' => true,
                'severity' => 'info',
                'details' => "Pending Sprint 2 (DBPANEL-11): {$socketPath} not yet provisioned.",
            ];
        }

        if (DIRECTORY_SEPARATOR === '\\') {
            return [
                'id' => 'broker_socket',
                'name' => 'Tier 2 Broker Socket (/run/panel/agent.sock)',
                'passed' => true,
                'severity' => 'info',
                'details' => "Socket path present on Windows host: {$socketPath}.",
            ];
        }

        clearstatcache(true, $socketPath);
        $perms = fileperms($socketPath) & 0777;
        $octal = sprintf('%04o', $perms);
        $passed = ($perms & 0007) === 0;
        if (!$passed) {
            return [
                'id' => 'broker_socket',
                'name' => 'Tier 2 Broker Socket (/run/panel/agent.sock)',
                'passed' => false,
                'severity' => 'required',
                'details' => "Insecure broker socket permissions ({$octal}) on {$socketPath}; world access is strictly forbidden (expected 0660).",
            ];
        }

        if (@filetype($socketPath) === 'socket') {
            try {
                $client = new \Nexus\Panel\Broker\BrokerClient($socketPath);
                $ping = $client->ping('panel-env-check');
                $actionCount = count((array)($ping['actions'] ?? []));
                return [
                    'id' => 'broker_socket',
                    'name' => 'Tier 2 Broker Socket (/run/panel/agent.sock)',
                    'passed' => true,
                    'severity' => 'required',
                    'details' => "Connected to live panel-agent v" . (string)($ping['version'] ?? '?') . " (pid=" . (string)($ping['pid'] ?? '?') . ", perms={$octal}, actions={$actionCount}).",
                ];
            } catch (\Throwable $e) {
                return [
                    'id' => 'broker_socket',
                    'name' => 'Tier 2 Broker Socket (/run/panel/agent.sock)',
                    'passed' => false,
                    'severity' => 'required',
                    'details' => "Broker socket exists ({$octal}) but ping failed: " . $e->getMessage(),
                ];
            }
        }

        return [
            'id' => 'broker_socket',
            'name' => 'Tier 2 Broker Socket (/run/panel/agent.sock)',
            'passed' => true,
            'severity' => 'required',
            'details' => "Broker socket permissions verified ({$octal}, no world access): {$socketPath}.",
        ];
    }

    /**
     * @return array{id: string, name: string, passed: bool, severity: string, details: string}
     */
    private function checkPreCommitHook(): array
    {
        $hookPath = $this->basePath . '/.githooks/pre-commit';
        $hasGit = is_dir($this->basePath . '/.git');

        if (is_file($hookPath)) {
            return [
                'id' => 'pre_commit_hook',
                'name' => 'Git PII/Secret Pre-Commit Guard',
                'passed' => true,
                'severity' => 'info',
                'details' => 'Found .githooks/pre-commit PII/secret guard.',
            ];
        }

        if (!$hasGit) {
            return [
                'id' => 'pre_commit_hook',
                'name' => 'Git PII/Secret Pre-Commit Guard',
                'passed' => true,
                'severity' => 'info',
                'details' => 'Production deployment without .git directory; pre-commit guard enforced in source repo.',
            ];
        }

        return [
            'id' => 'pre_commit_hook',
            'name' => 'Git PII/Secret Pre-Commit Guard',
            'passed' => false,
            'severity' => 'warning',
            'details' => 'Missing .githooks/pre-commit in git repository.',
        ];
    }
}
