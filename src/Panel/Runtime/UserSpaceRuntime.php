<?php
declare(strict_types=1);

namespace Nexus\Panel\Runtime;

use InvalidArgumentException;
use RuntimeException;

/**
 * Tier 1 User-Space Application Runtime (`systemd --user` + Rootless Podman/Docker)
 *
 * Strictly enforces:
 *  - Zero root container daemon access (`/var/run/docker.sock` unconditionally blocked)
 *  - Zero host PID/net/IPC/userns sharing or `--privileged`
 *  - Mandatory cgroup v2 CPU/RAM/Tasks limits on every app and container
 *  - Strict tenant `working_dir` confinement (`/srv/tenants/<tenant_slug>`)
 *  - Safe env key validation (blocks LD_PRELOAD, DOCKER_HOST, PATH, etc.)
 *  - Multi-PHP, Node.js, Python, and rootless container unit generation
 */
class UserSpaceRuntime
{
    /** @var list<string> */
    public const VALID_RUNTIMES = ['php', 'node', 'python', 'container'];
    /** @var list<string> */
    public const VALID_ACTIONS = ['start', 'stop', 'restart', 'logs'];
    /** @var list<string> */
    public const FORBIDDEN_ENV_KEYS = ['LD_PRELOAD', 'LD_LIBRARY_PATH', 'DOCKER_HOST', 'PATH', 'IFS', 'BASH_ENV', 'ENV'];
    /** @var list<string> */
    public const FORBIDDEN_PATTERNS = [
        '/var/run/docker.sock',
        '/run/docker.sock',
        'docker.sock',
        '--privileged',
        '--pid=host',
        '--net=host',
        '--ipc=host',
        '--userns=host',
        'sys_admin',
        '--cap-add=all',
    ];

    /**
     * @param array<string, mixed> $spec
     * @return array<string, mixed>
     */
    public static function validateSpec(array $spec): array
    {
        self::assertNoForbiddenPatterns($spec);

        $slug = strtolower(trim((string)($spec['slug'] ?? '')));
        if (preg_match('/^[a-z][a-z0-9-]{2,40}$/', $slug) !== 1) {
            throw new InvalidArgumentException("Invalid app slug '{$slug}'.");
        }

        $tenantSlug = strtolower(trim((string)($spec['tenant_slug'] ?? ($spec['tenant_id'] ?? ''))));
        if (preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }

        $runtime = strtolower(trim((string)($spec['runtime'] ?? '')));
        if (!in_array($runtime, self::VALID_RUNTIMES, true)) {
            throw new InvalidArgumentException("Invalid runtime '{$runtime}'. Allowed: " . implode(', ', self::VALID_RUNTIMES) . '.');
        }

        $tenantRoot = '/srv/tenants/' . $tenantSlug;
        $workingDir = rtrim(trim((string)($spec['working_dir'] ?? ($tenantRoot . '/' . $slug))), '/');
        if (
            str_contains($workingDir, '..')
            || preg_match('/[\r\n\0]/', $workingDir) === 1
            || ($workingDir !== $tenantRoot && !str_starts_with($workingDir, $tenantRoot . '/'))
        ) {
            throw new InvalidArgumentException("working_dir must reside strictly under {$tenantRoot} with no path traversal.");
        }

        $memoryMaxMb = isset($spec['memory_max_mb']) ? (int)$spec['memory_max_mb'] : 256;
        if ($memoryMaxMb < 64 || $memoryMaxMb > 8192) {
            throw new InvalidArgumentException('memory_max_mb must be between 64 and 8192 MB.');
        }

        $cpuQuotaPct = isset($spec['cpu_quota_pct']) ? (int)$spec['cpu_quota_pct'] : 100;
        if ($cpuQuotaPct < 10 || $cpuQuotaPct > 400) {
            throw new InvalidArgumentException('cpu_quota_pct must be between 10 and 400%.');
        }

        $tasksMax = isset($spec['tasks_max']) ? (int)$spec['tasks_max'] : 128;
        if ($tasksMax < 16 || $tasksMax > 1024) {
            throw new InvalidArgumentException('tasks_max must be between 16 and 1024.');
        }

        $port = isset($spec['port']) ? (int)$spec['port'] : 8080;
        if ($port < 1024 || $port > 65535) {
            throw new InvalidArgumentException('port must be an unprivileged port between 1024 and 65535.');
        }

        $env = [];
        if (isset($spec['env']) && is_array($spec['env'])) {
            if (count($spec['env']) > 50) {
                throw new InvalidArgumentException('Maximum 50 environment variables allowed.');
            }
            foreach ($spec['env'] as $ek => $ev) {
                $key = strtoupper(trim((string)$ek));
                if (preg_match('/^[A-Z][A-Z0-9_]{1,63}$/', $key) !== 1) {
                    throw new InvalidArgumentException("Invalid env key '{$key}'.");
                }
                if (in_array($key, self::FORBIDDEN_ENV_KEYS, true)) {
                    throw new InvalidArgumentException("Environment variable '{$key}' is forbidden in Tier 1 user space.");
                }
                $val = (string)$ev;
                if (preg_match('/[\r\n\0]/', $val) === 1) {
                    throw new InvalidArgumentException("Environment variable '{$key}' contains forbidden control characters.");
                }
                $env[$key] = $val;
            }
        }

        $norm = [
            'slug' => $slug,
            'tenant_slug' => $tenantSlug,
            'runtime' => $runtime,
            'working_dir' => $workingDir,
            'memory_max_mb' => $memoryMaxMb,
            'cpu_quota_pct' => $cpuQuotaPct,
            'tasks_max' => $tasksMax,
            'port' => $port,
            'env' => $env,
            'env_keys' => array_keys($env),
            'php_version' => null,
            'php_ini' => [],
            'node_version' => null,
            'python_version' => null,
            'python_runner' => null,
            'entrypoint' => null,
            'image' => null,
            'container_port' => null,
            'volumes' => [],
        ];

        if ($runtime === 'php') {
            $phpVersion = PhpIniPolicy::validatePhpVersion((string)($spec['php_version'] ?? '8.4'));
            $phpIni = is_array($spec['php_ini'] ?? null) ? PhpIniPolicy::validateDirectives($spec['php_ini']) : [];
            $norm['php_version'] = $phpVersion;
            $norm['php_ini'] = $phpIni;
        } elseif ($runtime === 'node') {
            $nodeVer = trim((string)($spec['node_version'] ?? '20'));
            if (!in_array($nodeVer, ['18', '20', '22'], true)) {
                throw new InvalidArgumentException("Unsupported node_version '{$nodeVer}'. Allowed: 18, 20, 22.");
            }
            $entry = trim((string)($spec['entrypoint'] ?? 'server.js'));
            if (str_contains($entry, '..') || preg_match('/^[a-zA-Z0-9._\/-]{1,120}$/', $entry) !== 1) {
                throw new InvalidArgumentException("Invalid Node.js entrypoint '{$entry}'.");
            }
            $norm['node_version'] = $nodeVer;
            $norm['entrypoint'] = $entry;
        } elseif ($runtime === 'python') {
            $pyVer = trim((string)($spec['python_version'] ?? '3.12'));
            if (!in_array($pyVer, ['3.10', '3.11', '3.12', '3.13'], true)) {
                throw new InvalidArgumentException("Unsupported python_version '{$pyVer}'. Allowed: 3.10, 3.11, 3.12, 3.13.");
            }
            $runner = strtolower(trim((string)($spec['python_runner'] ?? 'gunicorn')));
            if (!in_array($runner, ['python', 'gunicorn', 'uvicorn'], true)) {
                throw new InvalidArgumentException("Invalid python_runner '{$runner}'. Allowed: python, gunicorn, uvicorn.");
            }
            $entry = trim((string)($spec['entrypoint'] ?? 'app:app'));
            if (str_contains($entry, '..') || preg_match('/^[a-zA-Z0-9._:\/-]{1,120}$/', $entry) !== 1) {
                throw new InvalidArgumentException("Invalid Python entrypoint '{$entry}'.");
            }
            $norm['python_version'] = $pyVer;
            $norm['python_runner'] = $runner;
            $norm['entrypoint'] = $entry;
        } elseif ($runtime === 'container') {
            $image = trim((string)($spec['image'] ?? ''));
            if ($image === '' || preg_match('/^[a-z0-9][a-z0-9._\/:@-]{2,180}$/i', $image) !== 1) {
                throw new InvalidArgumentException("Invalid container image '{$image}'.");
            }
            $cPort = isset($spec['container_port']) ? (int)$spec['container_port'] : 8080;
            if ($cPort < 1 || $cPort > 65535) {
                throw new InvalidArgumentException('container_port must be between 1 and 65535.');
            }
            $volumes = [];
            if (isset($spec['volumes']) && is_array($spec['volumes'])) {
                if (count($spec['volumes']) > 10) {
                    throw new InvalidArgumentException('Maximum 10 volume mounts allowed.');
                }
                foreach ($spec['volumes'] as $vol) {
                    $v = trim((string)$vol);
                    if (!str_contains($v, ':')) {
                        throw new InvalidArgumentException("Volume '{$v}' must be '<host_path>:<container_path>'.");
                    }
                    [$hostPath, $ctrPath] = explode(':', $v, 2);
                    if (
                        str_contains($hostPath, '..')
                        || !str_starts_with($hostPath, $tenantRoot . '/')
                        || str_contains($ctrPath, '..')
                        || !str_starts_with($ctrPath, '/')
                    ) {
                        throw new InvalidArgumentException("Volume host path must reside strictly under {$tenantRoot}/ with no traversal.");
                    }
                    $volumes[] = $hostPath . ':' . $ctrPath;
                }
            }
            $norm['image'] = $image;
            $norm['container_port'] = $cPort;
            $norm['volumes'] = $volumes;
        }

        return $norm;
    }

    /**
     * Compile a validated app spec into a hardened `systemd --user` unit file.
     *
     * @param array<string, mixed> $spec
     * @return array{unit_name: string, unit_content: string, diff_hash: string, spec: array<string, mixed>, php_ini_rendered: ?array<string, mixed>}
     */
    public static function renderSystemdUserUnit(array $spec): array
    {
        $norm = self::validateSpec($spec);
        $unitName = "dbpanel-app-{$norm['tenant_slug']}-{$norm['slug']}.service";
        $cpus = number_format(((int)$norm['cpu_quota_pct']) / 100, 2, '.', '');
        $phpIniRendered = null;

        switch ($norm['runtime']) {
            case 'php':
                $phpIniRendered = PhpIniPolicy::renderUserIni((string)$norm['php_version'], (array)$norm['php_ini']);
                $execStart = "/usr/bin/php{$norm['php_version']} -S 127.0.0.1:{$norm['port']} -t {$norm['working_dir']}";
                break;
            case 'node':
                $execStart = "/usr/bin/node {$norm['working_dir']}/{$norm['entrypoint']}";
                break;
            case 'python':
                $venvBin = "{$norm['working_dir']}/.venv/bin";
                if ($norm['python_runner'] === 'gunicorn') {
                    $execStart = "{$venvBin}/gunicorn --bind 127.0.0.1:{$norm['port']} {$norm['entrypoint']}";
                } elseif ($norm['python_runner'] === 'uvicorn') {
                    $execStart = "{$venvBin}/uvicorn {$norm['entrypoint']} --host 127.0.0.1 --port {$norm['port']}";
                } else {
                    $execStart = "{$venvBin}/python {$norm['working_dir']}/{$norm['entrypoint']}";
                }
                break;
            default:
                $volArgs = '';
                foreach ((array)$norm['volumes'] as $v) {
                    $volArgs .= " -v {$v}:Z";
                }
                $execStart = "/usr/bin/podman run --rm --name dbp-{$norm['slug']}"
                    . ' --userns=keep-id'
                    . ' --security-opt=no-new-privileges'
                    . ' --cap-drop=ALL'
                    . " --memory={$norm['memory_max_mb']}m"
                    . " --cpus={$cpus}"
                    . " --pids-limit={$norm['tasks_max']}"
                    . " -p 127.0.0.1:{$norm['port']}:{$norm['container_port']}"
                    . $volArgs
                    . " {$norm['image']}";
                break;
        }

        $lines = [
            "# Managed by DBPanel Tier 1 User-Space Runtime ({$norm['runtime']})",
            '[Unit]',
            "Description=DBPanel App {$norm['slug']} (tenant={$norm['tenant_slug']}, runtime={$norm['runtime']})",
            'After=network.target',
            '',
            '[Service]',
            'Type=simple',
            "WorkingDirectory={$norm['working_dir']}",
            "EnvironmentFile=-%h/.config/dbpanel/apps/{$norm['slug']}.env",
            "ExecStart={$execStart}",
            'Restart=on-failure',
            'RestartSec=5',
            '',
            '# Mandatory cgroup v2 & Tier 1 containment limits',
            "MemoryMax={$norm['memory_max_mb']}M",
            "CPUQuota={$norm['cpu_quota_pct']}%",
            "TasksMax={$norm['tasks_max']}",
            'NoNewPrivileges=true',
            'PrivateTmp=true',
            'LockPersonality=true',
            '',
            '[Install]',
            'WantedBy=default.target',
        ];
        $unitContent = implode("\n", $lines) . "\n";

        return [
            'unit_name' => $unitName,
            'unit_content' => $unitContent,
            'diff_hash' => hash('sha256', $unitContent),
            'spec' => $norm,
            'php_ini_rendered' => $phpIniRendered,
        ];
    }

    /**
     * Execute a lifecycle action (start, stop, restart, logs) via safe parameterized argv.
     *
     * @param array<string, mixed> $app
     * @return array{action: string, unit_name: string, argv: list<string>, exit_code: int, output: string, dry_run: bool}
     */
    public static function executeLifecycleAction(
        array $app,
        string $action,
        int $logLines = 50,
        bool $dryRun = false,
        ?callable $execFn = null
    ): array {
        $action = strtolower(trim($action));
        if (!in_array($action, self::VALID_ACTIONS, true)) {
            throw new InvalidArgumentException("Invalid lifecycle action '{$action}'. Allowed: " . implode(', ', self::VALID_ACTIONS) . '.');
        }
        $unitName = trim((string)($app['unit_name'] ?? ''));
        if ($unitName === '' || preg_match('/^dbpanel-app-[a-z0-9_-]+\.service$/', $unitName) !== 1) {
            throw new InvalidArgumentException('Invalid unit_name for lifecycle action.');
        }

        $logLines = max(10, min(500, $logLines));
        $argv = $action === 'logs'
            ? ['/usr/bin/journalctl', '--user', '-u', $unitName, '-n', (string)$logLines, '--no-pager']
            : ['/usr/bin/systemctl', '--user', $action, $unitName];

        if ($dryRun) {
            return ['action' => $action, 'unit_name' => $unitName, 'argv' => $argv, 'exit_code' => 0, 'output' => '', 'dry_run' => true];
        }

        if ($execFn !== null) {
            $res = $execFn($argv);
            return [
                'action' => $action,
                'unit_name' => $unitName,
                'argv' => $argv,
                'exit_code' => (int)($res['exit_code'] ?? 0),
                'output' => (string)($res['output'] ?? ''),
                'dry_run' => false,
            ];
        }

        $descriptors = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = proc_open($argv, $descriptors, $pipes);
        if (!is_resource($proc)) {
            throw new RuntimeException('Failed to execute Tier 1 lifecycle command.');
        }
        fclose($pipes[0]);
        $out = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);

        return ['action' => $action, 'unit_name' => $unitName, 'argv' => $argv, 'exit_code' => $code, 'output' => trim($out), 'dry_run' => false];
    }

    /**
     * Detect host Tier 1 user-space runtime capabilities.
     *
     * @return array<string, mixed>
     */
    public static function detectCapabilities(): array
    {
        $phpSockets = [];
        $glob = @glob('/run/php/php*-fpm.sock') ?: [];
        foreach ($glob as $sock) {
            if (preg_match('/php(\d+\.\d+)-fpm\.sock$/', $sock, $m) === 1) {
                $phpSockets[] = $m[1];
            }
        }
        sort($phpSockets);

        return [
            'cgroup_v2' => is_file('/sys/fs/cgroup/cgroup.controllers'),
            'systemctl' => is_executable('/usr/bin/systemctl'),
            'loginctl' => is_executable('/usr/bin/loginctl'),
            'podman' => is_executable('/usr/bin/podman'),
            'node' => is_executable('/usr/bin/node'),
            'python3' => is_executable('/usr/bin/python3'),
            'php_fpm_versions' => $phpSockets,
            'root_docker_socket_blocked' => true,
        ];
    }

    /**
     * @param array<mixed> $data
     */
    private static function assertNoForbiddenPatterns(array $data): void
    {
        foreach ($data as $k => $v) {
            if (is_string($v)) {
                $lower = strtolower($v);
                foreach (self::FORBIDDEN_PATTERNS as $pat) {
                    if (str_contains($lower, $pat)) {
                        throw new InvalidArgumentException("Forbidden Tier 1 containment pattern '{$pat}' detected in field '{$k}'.");
                    }
                }
            } elseif (is_array($v)) {
                self::assertNoForbiddenPatterns($v);
            }
        }
    }
}
