<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use DateTimeZone;
use InvalidArgumentException;
use RuntimeException;

/**
 * Tier 2 Admin-Only Host System, UFW Firewall & Cron Broker Actions
 *
 * Actions:
 *  - `host_info` (read-only CPU/RAM/Disk/OS/uptime/timezone/reboot-required)
 *  - `host_set_timezone` (validated DateTimeZone identifier)
 *  - `host_firewall_list` (`ufw status numbered`)
 *  - `host_firewall_rule` (allow/deny/delete with hard anti-lockout on ports 22 & 443)
 *  - `host_cron_list` (reads /etc/cron.d/)
 *  - `host_cron_save` (writes ONLY /etc/cron.d/dbpanel-<slug>)
 *  - `host_cron_delete` (deletes ONLY /etc/cron.d/dbpanel-<slug>)
 */
class HostSystemActionHandler
{
    public const DEFAULT_CRON_DIR = '/etc/cron.d';
    public const SLUG_PATTERN = '/^[a-z0-9][a-z0-9_-]{1,31}$/';
    public const COMMENT_PATTERN = '/^[a-zA-Z0-9._ -]{0,64}$/';
    public const PROTECTED_PORTS = [22, 443];

    private SafeProcessRunner $runner;
    private string $cronDir;

    public function __construct(?SafeProcessRunner $runner = null, string $cronDir = self::DEFAULT_CRON_DIR)
    {
        $this->runner = $runner ?? new SafeProcessRunner();
        $this->cronDir = rtrim($cronDir, '/\\');
    }

    public function registerOn(ActionRegistry $registry): void
    {
        $registry->register('host_info', [], fn (): array => $this->getHostInfo(), true);

        $registry->register(
            'host_set_timezone',
            [
                'timezone' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 64],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->setTimezone($params),
            true
        );

        $registry->register('host_firewall_list', [], fn (): array => $this->listFirewall(), true);

        $registry->register(
            'host_firewall_rule',
            [
                'action' => ['type' => 'string', 'required' => true, 'enum' => ['allow', 'deny', 'delete']],
                'port' => ['type' => 'int', 'required' => false, 'min' => 1, 'max' => 65535],
                'proto' => ['type' => 'string', 'required' => false, 'enum' => ['tcp', 'udp', 'any']],
                'from_ip' => ['type' => 'string', 'required' => false, 'min' => 3, 'max' => 50],
                'rule_num' => ['type' => 'int', 'required' => false, 'min' => 1, 'max' => 9999],
                'comment' => ['type' => 'string', 'required' => false, 'max' => 64, 'pattern' => self::COMMENT_PATTERN],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->manageFirewallRule($params),
            true
        );

        $registry->register('host_cron_list', [], fn (): array => $this->listCronJobs(), true);

        $registry->register(
            'host_cron_save',
            [
                'slug' => ['type' => 'string', 'required' => true, 'min' => 2, 'max' => 32, 'pattern' => self::SLUG_PATTERN],
                'schedule' => ['type' => 'string', 'required' => true, 'min' => 9, 'max' => 64],
                'user' => ['type' => 'string', 'required' => true, 'enum' => ['www-data', 'nexus', 'root']],
                'command' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 300],
                'description' => ['type' => 'string', 'required' => false, 'max' => 120],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->saveCronJob($params),
            true
        );

        $registry->register(
            'host_cron_delete',
            [
                'slug' => ['type' => 'string', 'required' => true, 'min' => 2, 'max' => 32, 'pattern' => self::SLUG_PATTERN],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->deleteCronJob($params),
            true
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function getHostInfo(): array
    {
        $hostname = (string)(@gethostname() ?: php_uname('n'));
        $kernel = php_uname('r');
        $osName = php_uname('s');
        if (is_readable('/etc/os-release')) {
            $osRaw = (string)@file_get_contents('/etc/os-release');
            if (preg_match('/^PRETTY_NAME="([^"]+)"/m', $osRaw, $m)) {
                $osName = $m[1];
            }
        }

        $uptimeSec = 0;
        if (is_readable('/proc/uptime')) {
            $parts = explode(' ', trim((string)@file_get_contents('/proc/uptime')));
            $uptimeSec = (int)floor((float)($parts[0] ?? 0));
        }

        $memTotalMb = 0;
        $memAvailMb = 0;
        if (is_readable('/proc/meminfo')) {
            $mi = (string)@file_get_contents('/proc/meminfo');
            if (preg_match('/MemTotal:\s+(\d+)\s+kB/', $mi, $m)) {
                $memTotalMb = (int)round(((int)$m[1]) / 1024);
            }
            if (preg_match('/MemAvailable:\s+(\d+)\s+kB/', $mi, $m)) {
                $memAvailMb = (int)round(((int)$m[1]) / 1024);
            }
        }
        $memUsedMb = max(0, $memTotalMb - $memAvailMb);
        $memPct = $memTotalMb > 0 ? round(($memUsedMb / $memTotalMb) * 100, 1) : 0.0;

        $diskTotal = (float)(@disk_total_space('/') ?: 0);
        $diskFree = (float)(@disk_free_space('/') ?: 0);
        $diskUsed = max(0.0, $diskTotal - $diskFree);
        $diskPct = $diskTotal > 0 ? round(($diskUsed / $diskTotal) * 100, 1) : 0.0;

        $cpuCores = 1;
        if (is_readable('/proc/cpuinfo')) {
            $cnt = preg_match_all('/^processor\s*:/m', (string)@file_get_contents('/proc/cpuinfo'));
            if ($cnt > 0) {
                $cpuCores = $cnt;
            }
        }
        $loadAvg = function_exists('sys_getloadavg') ? (sys_getloadavg() ?: [0.0, 0.0, 0.0]) : [0.0, 0.0, 0.0];

        $tzRes = $this->runner->run(['/usr/bin/timedatectl', 'show', '-p', 'Timezone', '--value']);
        $timezone = trim($tzRes['stdout']);
        if ($timezone === '' && is_readable('/etc/timezone')) {
            $timezone = trim((string)@file_get_contents('/etc/timezone'));
        }
        if ($timezone === '') {
            $timezone = date_default_timezone_get();
        }

        return [
            'hostname' => $hostname,
            'os' => $osName,
            'kernel' => $kernel,
            'uptime_seconds' => $uptimeSec,
            'cpu_cores' => $cpuCores,
            'load_avg' => [round((float)$loadAvg[0], 2), round((float)$loadAvg[1], 2), round((float)$loadAvg[2], 2)],
            'memory' => [
                'used_mb' => $memUsedMb,
                'total_mb' => $memTotalMb,
                'percent' => $memPct,
            ],
            'disk' => [
                'used_gb' => round($diskUsed / 1073741824, 1),
                'total_gb' => round($diskTotal / 1073741824, 1),
                'percent' => $diskPct,
            ],
            'timezone' => $timezone,
            'reboot_required' => is_file('/var/run/reboot-required'),
            'target' => 'host:info',
            'syntax_check' => 'n/a',
            'exit_code' => 0,
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function setTimezone(array $params): array
    {
        $tz = trim((string)($params['timezone'] ?? ''));
        $dryRun = !empty($params['dry_run']);

        if (!in_array($tz, DateTimeZone::listIdentifiers(), true)) {
            throw new InvalidArgumentException("Invalid timezone '{$tz}'. Choose a valid IANA timezone such as UTC or America/Chicago.");
        }

        $res = $this->runner->run(['/usr/bin/timedatectl', 'set-timezone', $tz], $dryRun);
        if ($res['exit_code'] !== 0) {
            throw new RuntimeException('Failed to update timezone: ' . (trim($res['stderr']) ?: "exit {$res['exit_code']}"));
        }

        return [
            'timezone' => $tz,
            'dry_run' => $dryRun,
            'message' => $dryRun ? "Dry-run validated timezone '{$tz}'." : "Server timezone updated to '{$tz}'.",
            'target' => 'host:timezone',
            'syntax_check' => 'n/a',
            'exit_code' => 0,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function listFirewall(): array
    {
        $res = $this->runner->run(['/usr/sbin/ufw', 'status', 'numbered']);
        $stdout = trim($res['stdout']);
        $active = (bool)preg_match('/^Status:\s*active/im', $stdout);
        $rules = [];

        foreach (preg_split('/\r?\n/', $stdout) ?: [] as $line) {
            if (preg_match('/^\[\s*(\d+)\]\s+(.+?)\s+(ALLOW IN|DENY IN|REJECT IN|LIMIT IN|ALLOW|DENY|REJECT|LIMIT)\s+(.+)$/i', $line, $m)) {
                $num = (int)$m[1];
                $to = trim($m[2]);
                $act = strtoupper(trim($m[3]));
                $rest = trim($m[4]);
                $comment = '';
                if (str_contains($rest, '#')) {
                    [$from, $comment] = array_map('trim', explode('#', $rest, 2));
                } else {
                    $from = $rest;
                }
                $protected = (bool)preg_match('/\b(22|443)(?:\/tcp|\/udp|\b)/i', $to) && str_starts_with($act, 'ALLOW');
                $rules[] = [
                    'num' => $num,
                    'to' => $to,
                    'action' => $act,
                    'from' => $from,
                    'comment' => $comment,
                    'protected' => $protected,
                ];
            }
        }

        return [
            'active' => $active,
            'rules' => $rules,
            'count' => count($rules),
            'target' => 'host:firewall',
            'syntax_check' => 'n/a',
            'exit_code' => 0,
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function manageFirewallRule(array $params): array
    {
        $action = strtolower(trim((string)($params['action'] ?? '')));
        $dryRun = !empty($params['dry_run']);

        if ($action === 'delete') {
            $num = (int)($params['rule_num'] ?? 0);
            if ($num < 1) {
                throw new InvalidArgumentException('A valid rule number is required to delete a firewall rule.');
            }
            $current = $this->listFirewall();
            foreach ($current['rules'] as $r) {
                if ((int)$r['num'] === $num && !empty($r['protected'])) {
                    throw new InvalidArgumentException("Rule #{$num} ({$r['to']}) is protected (SSH/HTTPS anti-lockout) and cannot be deleted from the web panel.");
                }
            }
            $res = $this->runner->run(['/usr/sbin/ufw', '--force', 'delete', (string)$num], $dryRun);
            if ($res['exit_code'] !== 0) {
                throw new RuntimeException('Failed to delete firewall rule: ' . (trim($res['stderr']) ?: "exit {$res['exit_code']}"));
            }
            return [
                'action' => 'delete',
                'rule_num' => $num,
                'dry_run' => $dryRun,
                'message' => $dryRun ? "Dry-run validated deleting rule #{$num}." : "Deleted firewall rule #{$num}.",
                'target' => "firewall:rule:{$num}",
                'syntax_check' => 'n/a',
                'exit_code' => 0,
            ];
        }

        $port = isset($params['port']) ? (int)$params['port'] : 0;
        $proto = strtolower(trim((string)($params['proto'] ?? 'tcp')));
        $fromIp = trim((string)($params['from_ip'] ?? ''));
        $comment = trim((string)($params['comment'] ?? ''));

        if ($action === 'deny' && in_array($port, self::PROTECTED_PORTS, true) && $fromIp === '') {
            throw new InvalidArgumentException("Cannot deny port {$port} globally — that would lock you out of SSH or HTTPS.");
        }
        if ($fromIp !== '') {
            if ($fromIp === '0.0.0.0/0' || $fromIp === '::/0') {
                throw new InvalidArgumentException('Global wildcard 0.0.0.0/0 rules are blocked for safety.');
            }
            $ipPart = str_contains($fromIp, '/') ? explode('/', $fromIp, 2)[0] : $fromIp;
            if (filter_var($ipPart, FILTER_VALIDATE_IP) === false) {
                throw new InvalidArgumentException("Invalid IP or CIDR address '{$fromIp}'.");
            }
        }
        if ($port <= 0 && $fromIp === '') {
            throw new InvalidArgumentException('Provide either a port number (1-65535) or an IP address.');
        }

        $argv = ['/usr/sbin/ufw', $action];
        if ($fromIp !== '') {
            $argv[] = 'from';
            $argv[] = $fromIp;
        }
        if ($port > 0) {
            if ($fromIp !== '') {
                $argv[] = 'to';
                $argv[] = 'any';
                $argv[] = 'port';
                $argv[] = (string)$port;
                if ($proto !== 'any') {
                    $argv[] = 'proto';
                    $argv[] = $proto;
                }
            } else {
                $argv[] = $proto === 'any' ? (string)$port : ($port . '/' . $proto);
            }
        }
        if ($comment !== '') {
            $argv[] = 'comment';
            $argv[] = $comment;
        }

        $res = $this->runner->run($argv, $dryRun);
        if ($res['exit_code'] !== 0) {
            throw new RuntimeException('UFW rule failed: ' . (trim($res['stderr']) ?: trim($res['stdout'])));
        }

        return [
            'action' => $action,
            'port' => $port > 0 ? $port : null,
            'from_ip' => $fromIp !== '' ? $fromIp : null,
            'dry_run' => $dryRun,
            'message' => $dryRun ? 'Dry-run validated firewall rule.' : 'Firewall rule applied.',
            'target' => 'host:firewall',
            'syntax_check' => 'n/a',
            'exit_code' => 0,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function listCronJobs(): array
    {
        $jobs = [];
        if (!is_dir($this->cronDir)) {
            return ['jobs' => [], 'count' => 0, 'target' => 'host:cron', 'syntax_check' => 'n/a', 'exit_code' => 0];
        }

        $entries = @scandir($this->cronDir) ?: [];
        sort($entries);
        foreach ($entries as $file) {
            if ($file === '.' || $file === '..' || str_starts_with($file, '.') || $file === 'README') {
                continue;
            }
            $path = $this->cronDir . '/' . $file;
            if (!is_file($path) || !is_readable($path)) {
                continue;
            }
            $managed = str_starts_with($file, 'dbpanel-');
            $slug = $managed ? substr($file, 8) : '';
            $lines = preg_split('/\r?\n/', (string)@file_get_contents($path)) ?: [];
            $description = '';
            foreach ($lines as $line) {
                $t = trim($line);
                if ($t === '') {
                    continue;
                }
                if (str_starts_with($t, '#')) {
                    if (str_starts_with($t, '# DBPanel:')) {
                        $description = trim(substr($t, 10));
                    }
                    continue;
                }
                if (preg_match('/^([A-Za-z_][A-Za-z0-9_]*)=/', $t)) {
                    continue;
                }
                if (preg_match('/^(\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(\S+)\s+(.+)$/', $t, $m)) {
                    $jobs[] = [
                        'file' => $file,
                        'slug' => $slug,
                        'managed' => $managed,
                        'schedule' => $m[1],
                        'user' => $m[2],
                        'command' => $m[3],
                        'description' => $description,
                    ];
                }
            }
        }

        return [
            'jobs' => $jobs,
            'count' => count($jobs),
            'target' => 'host:cron',
            'syntax_check' => 'n/a',
            'exit_code' => 0,
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function saveCronJob(array $params): array
    {
        $slug = strtolower(trim((string)($params['slug'] ?? '')));
        $schedule = trim((string)($params['schedule'] ?? ''));
        $user = trim((string)($params['user'] ?? 'www-data'));
        $command = trim((string)($params['command'] ?? ''));
        $description = trim((string)($params['description'] ?? ''));
        $dryRun = !empty($params['dry_run']);

        if (preg_match(self::SLUG_PATTERN, $slug) !== 1) {
            throw new InvalidArgumentException("Invalid cron job name '{$slug}'. Use lowercase letters, numbers, dashes, or underscores.");
        }
        if (preg_match('/^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)$/', $schedule) !== 1 || !preg_match('/^[0-9*,\/\- ]+$/', $schedule)) {
            throw new InvalidArgumentException("Invalid 5-field cron schedule '{$schedule}'. Example: 0 2 * * * (daily at 2:00 AM).");
        }
        if (!in_array($user, ['www-data', 'nexus', 'root'], true)) {
            throw new InvalidArgumentException("Unsupported cron run user '{$user}'.");
        }
        if ($command === '' || preg_match('/[\r\n\0]/', $command) === 1) {
            throw new InvalidArgumentException('Cron command must be a single non-empty line.');
        }

        $safeDesc = preg_replace('/[\r\n\0]+/', ' ', $description) ?? '';
        $content = "# Managed by DBPanel — do not edit manually\n"
            . ($safeDesc !== '' ? "# DBPanel: {$safeDesc}\n" : '')
            . "SHELL=/bin/bash\n"
            . "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
            . "{$schedule} {$user} {$command}\n";

        $targetPath = $this->cronDir . '/dbpanel-' . $slug;
        if (!$dryRun) {
            if (!is_dir($this->cronDir)) {
                @mkdir($this->cronDir, 0755, true);
            }
            $tmp = $targetPath . '.tmp.' . bin2hex(random_bytes(4));
            if (@file_put_contents($tmp, $content, LOCK_EX) === false) {
                throw new RuntimeException("Failed to write cron job file '{$targetPath}'.");
            }
            @chmod($tmp, 0644);
            rename($tmp, $targetPath);
        }

        return [
            'slug' => $slug,
            'file' => 'dbpanel-' . $slug,
            'schedule' => $schedule,
            'user' => $user,
            'dry_run' => $dryRun,
            'message' => $dryRun ? "Dry-run validated cron job '{$slug}'." : "Scheduled task '{$slug}' saved.",
            'target' => "cron:dbpanel-{$slug}",
            'syntax_check' => 'pass',
            'exit_code' => 0,
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function deleteCronJob(array $params): array
    {
        $slug = strtolower(trim((string)($params['slug'] ?? '')));
        $dryRun = !empty($params['dry_run']);

        if (preg_match(self::SLUG_PATTERN, $slug) !== 1) {
            throw new InvalidArgumentException("Invalid cron job name '{$slug}'.");
        }

        $targetPath = $this->cronDir . '/dbpanel-' . $slug;
        if (!is_file($targetPath)) {
            throw new InvalidArgumentException("Managed cron job 'dbpanel-{$slug}' does not exist (system cron jobs cannot be deleted here).");
        }

        if (!$dryRun) {
            if (!@unlink($targetPath)) {
                throw new RuntimeException("Failed to delete cron job file '{$targetPath}'.");
            }
        }

        return [
            'slug' => $slug,
            'deleted' => !$dryRun,
            'dry_run' => $dryRun,
            'message' => $dryRun ? "Dry-run validated deleting '{$slug}'." : "Deleted scheduled task '{$slug}'.",
            'target' => "cron:dbpanel-{$slug}",
            'syntax_check' => 'n/a',
            'exit_code' => 0,
        ];
    }
}
