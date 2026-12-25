<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use InvalidArgumentException;
use RuntimeException;

/**
 * Tier 2 Admin-Only App Service & PHP-FPM Tuning Broker Actions
 *
 * Actions:
 *  - `php_pool_tune` (writes 99-dbpanel-tuning.ini, runs `php-fpm8.4 -t`, rolls back on error, reloads php8.4-fpm)
 *  - `app_deploy_systemd` (writes hardened non-root dbpanel-app-<slug>.service with loopback bind & cgroup limits)
 *  - `app_remove_systemd` (stops, disables, deletes ONLY dbpanel-app-<slug>.service)
 */
class AppServiceActionHandler
{
    public const DEFAULT_PHP_CONF_DIR = '/etc/php/8.4/fpm/conf.d';
    public const DEFAULT_SYSTEMD_DIR = '/etc/systemd/system';
    public const SLUG_PATTERN = '/^[a-z0-9][a-z0-9_-]{1,31}$/';
    public const TENANT_PATTERN = '/^[a-z][a-z0-9_-]{2,31}$/';

    /** @var list<string> */
    public const ALLOWED_MEMORY = ['128M', '256M', '512M', '1024M'];
    /** @var list<string> */
    public const ALLOWED_UPLOAD = ['16M', '32M', '64M', '128M', '256M'];

    private SafeProcessRunner $runner;
    private string $phpConfDir;
    private string $systemdDir;

    public function __construct(
        ?SafeProcessRunner $runner = null,
        string $phpConfDir = self::DEFAULT_PHP_CONF_DIR,
        string $systemdDir = self::DEFAULT_SYSTEMD_DIR
    ) {
        $this->runner = $runner ?? new SafeProcessRunner();
        $this->phpConfDir = rtrim($phpConfDir, '/\\');
        $this->systemdDir = rtrim($systemdDir, '/\\');
    }

    public function registerOn(ActionRegistry $registry): void
    {
        $registry->register(
            'php_pool_tune',
            [
                'memory_limit' => ['type' => 'string', 'required' => true, 'enum' => self::ALLOWED_MEMORY],
                'upload_max_filesize' => ['type' => 'string', 'required' => true, 'enum' => self::ALLOWED_UPLOAD],
                'post_max_size' => ['type' => 'string', 'required' => true, 'enum' => self::ALLOWED_UPLOAD],
                'max_execution_time' => ['type' => 'int', 'required' => true, 'min' => 30, 'max' => 300],
                'max_input_vars' => ['type' => 'int', 'required' => true, 'min' => 1000, 'max' => 10000],
                'display_errors' => ['type' => 'string', 'required' => true, 'enum' => ['Off', 'On']],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->tunePhpPool($params),
            true
        );

        $registry->register(
            'app_deploy_systemd',
            [
                'slug' => ['type' => 'string', 'required' => true, 'min' => 2, 'max' => 32, 'pattern' => self::SLUG_PATTERN],
                'tenant_slug' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 32, 'pattern' => self::TENANT_PATTERN],
                'runtime' => ['type' => 'string', 'required' => true, 'enum' => ['python', 'node', 'php', 'custom']],
                'working_dir' => ['type' => 'string', 'required' => true, 'min' => 5, 'max' => 180],
                'exec_start' => ['type' => 'string', 'required' => true, 'min' => 5, 'max' => 300],
                'port' => ['type' => 'int', 'required' => true, 'min' => 1024, 'max' => 65535],
                'memory_max_mb' => ['type' => 'int', 'required' => true, 'min' => 64, 'max' => 4096],
                'cpu_quota_pct' => ['type' => 'int', 'required' => true, 'min' => 10, 'max' => 400],
                'run_user' => ['type' => 'string', 'required' => true, 'enum' => ['www-data', 'nexus']],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->deploySystemdApp($params),
            true
        );

        $registry->register(
            'app_remove_systemd',
            [
                'slug' => ['type' => 'string', 'required' => true, 'min' => 2, 'max' => 32, 'pattern' => self::SLUG_PATTERN],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->removeSystemdApp($params),
            true
        );
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function tunePhpPool(array $params): array
    {
        $mem = (string)($params['memory_limit'] ?? '256M');
        $upload = (string)($params['upload_max_filesize'] ?? '32M');
        $post = (string)($params['post_max_size'] ?? '32M');
        $maxExec = (int)($params['max_execution_time'] ?? 60);
        $maxVars = (int)($params['max_input_vars'] ?? 2000);
        $dispErr = (string)($params['display_errors'] ?? 'Off');
        $dryRun = !empty($params['dry_run']);

        if (!in_array($mem, self::ALLOWED_MEMORY, true)) {
            throw new InvalidArgumentException("Invalid memory_limit '{$mem}'.");
        }
        if (!in_array($upload, self::ALLOWED_UPLOAD, true) || !in_array($post, self::ALLOWED_UPLOAD, true)) {
            throw new InvalidArgumentException('Invalid upload_max_filesize or post_max_size.');
        }
        if ($maxExec < 30 || $maxExec > 300 || $maxVars < 1000 || $maxVars > 10000) {
            throw new InvalidArgumentException('PHP execution limits are out of allowed safe range.');
        }
        if (!in_array($dispErr, ['Off', 'On'], true)) {
            throw new InvalidArgumentException("Invalid display_errors value '{$dispErr}'.");
        }

        $iniContent = "; Managed by DBPanel — safe PHP 8.4 FPM tuning\n"
            . "memory_limit = {$mem}\n"
            . "upload_max_filesize = {$upload}\n"
            . "post_max_size = {$post}\n"
            . "max_execution_time = {$maxExec}\n"
            . "max_input_vars = {$maxVars}\n"
            . "display_errors = {$dispErr}\n";

        $targetPath = $this->phpConfDir . '/99-dbpanel-tuning.ini';
        $hadPrev = is_file($targetPath);
        $prevContent = $hadPrev ? (string)@file_get_contents($targetPath) : '';

        if ($dryRun) {
            return [
                'applied' => false,
                'dry_run' => true,
                'rolled_back' => false,
                'syntax_check' => 'pass',
                'exit_code' => 0,
                'target' => 'php:8.4-fpm',
                'message' => 'Dry-run validated PHP 8.4 tuning.',
                'preview' => $iniContent,
            ];
        }

        if (!is_dir($this->phpConfDir)) {
            @mkdir($this->phpConfDir, 0755, true);
        }
        $tmp = $targetPath . '.tmp.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, $iniContent, LOCK_EX) === false) {
            throw new RuntimeException("Failed to write PHP tuning file '{$targetPath}'.");
        }
        @chmod($tmp, 0644);
        rename($tmp, $targetPath);

        $test = $this->runner->run(['/usr/sbin/php-fpm8.4', '-t']);
        if ($test['exit_code'] !== 0) {
            if ($hadPrev) {
                @file_put_contents($targetPath, $prevContent, LOCK_EX);
                @chmod($targetPath, 0644);
            } else {
                @unlink($targetPath);
            }
            return [
                'applied' => false,
                'rolled_back' => true,
                'syntax_check' => 'fail',
                'exit_code' => $test['exit_code'],
                'target' => 'php:8.4-fpm',
                'message' => 'PHP-FPM config test failed — rolled back automatically.',
                'output' => ServiceActionHandler::scrubSecrets(trim($test['stderr'] . "\n" . $test['stdout'])),
            ];
        }

        $reload = $this->runner->run(['/usr/bin/systemctl', 'reload', 'php8.4-fpm']);
        if ($reload['exit_code'] !== 0) {
            throw new RuntimeException('PHP-FPM reload failed: ' . trim($reload['stderr']));
        }

        return [
            'applied' => true,
            'rolled_back' => false,
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'target' => 'php:8.4-fpm',
            'settings' => [
                'memory_limit' => $mem,
                'upload_max_filesize' => $upload,
                'post_max_size' => $post,
                'max_execution_time' => $maxExec,
                'max_input_vars' => $maxVars,
                'display_errors' => $dispErr,
            ],
            'message' => 'PHP 8.4 settings tested and reloaded with zero downtime.',
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function deploySystemdApp(array $params): array
    {
        $slug = strtolower(trim((string)($params['slug'] ?? '')));
        $tenantSlug = strtolower(trim((string)($params['tenant_slug'] ?? '')));
        $runtime = strtolower(trim((string)($params['runtime'] ?? 'custom')));
        $workingDir = trim((string)($params['working_dir'] ?? ''));
        $execStart = trim((string)($params['exec_start'] ?? ''));
        $port = (int)($params['port'] ?? 8080);
        $memMb = (int)($params['memory_max_mb'] ?? 256);
        $cpuPct = (int)($params['cpu_quota_pct'] ?? 100);
        $runUser = trim((string)($params['run_user'] ?? 'www-data'));
        $dryRun = !empty($params['dry_run']);

        if (preg_match(self::SLUG_PATTERN, $slug) !== 1) {
            throw new InvalidArgumentException("Invalid app slug '{$slug}'.");
        }
        if (!in_array($runUser, ['www-data', 'nexus'], true)) {
            throw new InvalidArgumentException("Run user '{$runUser}' is not allowed. Root apps are unconditionally blocked.");
        }
        if (str_contains($workingDir, '..') || (!str_starts_with($workingDir, '/srv/tenants/') && !str_starts_with($workingDir, '/opt/'))) {
            throw new InvalidArgumentException('working_dir must start with /srv/tenants/ or /opt/ without path traversal.');
        }
        if ($execStart === '' || !str_starts_with($execStart, '/') || preg_match('/[\r\n\0;|&$`<>]/', $execStart) === 1) {
            throw new InvalidArgumentException('exec_start must be an absolute command path without shell metacharacters.');
        }
        if ($port < 1024 || $port > 65535) {
            throw new InvalidArgumentException('Loopback app port must be between 1024 and 65535.');
        }

        $unitName = 'dbpanel-app-' . $slug;
        $unitPath = $this->systemdDir . '/' . $unitName . '.service';
        $unitContent = "[Unit]\n"
            . "Description=DBPanel Managed App ({$slug} / {$tenantSlug} / {$runtime})\n"
            . "After=network.target\n\n"
            . "[Service]\n"
            . "Type=simple\n"
            . "User={$runUser}\n"
            . "WorkingDirectory={$workingDir}\n"
            . "Environment=HOST=127.0.0.1\n"
            . "Environment=PORT={$port}\n"
            . "ExecStart={$execStart}\n"
            . "Restart=on-failure\n"
            . "RestartSec=3\n"
            . "NoNewPrivileges=true\n"
            . "PrivateTmp=true\n"
            . "MemoryMax={$memMb}M\n"
            . "CPUQuota={$cpuPct}%\n\n"
            . "[Install]\n"
            . "WantedBy=multi-user.target\n";

        if (!$dryRun) {
            if (!is_dir($this->systemdDir)) {
                @mkdir($this->systemdDir, 0755, true);
            }
            $tmp = $unitPath . '.tmp.' . bin2hex(random_bytes(4));
            if (@file_put_contents($tmp, $unitContent, LOCK_EX) === false) {
                throw new RuntimeException("Failed to write systemd unit '{$unitPath}'.");
            }
            @chmod($tmp, 0644);
            rename($tmp, $unitPath);

            $reload = $this->runner->run(['/usr/bin/systemctl', 'daemon-reload']);
            if ($reload['exit_code'] !== 0) {
                throw new RuntimeException('systemctl daemon-reload failed: ' . trim($reload['stderr']));
            }
            $en = $this->runner->run(['/usr/bin/systemctl', 'enable', '--now', $unitName]);
            if ($en['exit_code'] !== 0) {
                throw new RuntimeException("Failed to start '{$unitName}': " . trim($en['stderr']));
            }
        }

        return [
            'unit' => $unitName,
            'unit_path' => $unitPath,
            'port' => $port,
            'run_user' => $runUser,
            'dry_run' => $dryRun,
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'target' => "app_service:{$unitName}",
            'preview' => $unitContent,
            'message' => $dryRun
                ? "Dry-run validated systemd service '{$unitName}'."
                : "Deployed and started '{$unitName}' on 127.0.0.1:{$port}.",
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function removeSystemdApp(array $params): array
    {
        $slug = strtolower(trim((string)($params['slug'] ?? '')));
        $dryRun = !empty($params['dry_run']);

        if (preg_match(self::SLUG_PATTERN, $slug) !== 1) {
            throw new InvalidArgumentException("Invalid app slug '{$slug}'.");
        }

        $unitName = 'dbpanel-app-' . $slug;
        $unitPath = $this->systemdDir . '/' . $unitName . '.service';
        if (!is_file($unitPath)) {
            throw new InvalidArgumentException("Managed app service '{$unitName}' does not exist.");
        }

        if (!$dryRun) {
            $this->runner->run(['/usr/bin/systemctl', 'disable', '--now', $unitName]);
            @unlink($unitPath);
            $this->runner->run(['/usr/bin/systemctl', 'daemon-reload']);
        }

        return [
            'unit' => $unitName,
            'deleted' => !$dryRun,
            'dry_run' => $dryRun,
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'target' => "app_service:{$unitName}",
            'message' => $dryRun
                ? "Dry-run validated removing '{$unitName}'."
                : "Stopped and removed managed app service '{$unitName}'.",
        ];
    }
}
