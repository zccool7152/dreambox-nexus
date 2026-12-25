<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use InvalidArgumentException;
use RuntimeException;

/**
 * Tier 2 Admin-Only Systemd Service Manager Broker Actions (`service_list`, `service_control`, `service_logs`)
 *
 * Strictly allowlisted units, hard anti-lockout blocks on `ssh`/`panel-agent` and stopping
 * `nginx`/`mongod`, mandatory `nginx -t` pre-check before reloading/restarting Nginx, and
 * secret scrubbing on journald log output. Zero raw shell execution.
 */
class ServiceActionHandler
{
    /** @var array<string, array{label: string, role: string, protected: bool, can_stop: bool, can_restart: bool, can_reload: bool}> */
    public const ALLOWED_SERVICES = [
        'nginx' => [
            'label' => 'Nginx Web Server',
            'role' => 'Serves all websites, HTTPS/SSL certificates, and reverse proxies.',
            'protected' => false,
            'can_stop' => false,
            'can_restart' => true,
            'can_reload' => true,
        ],
        'php8.4-fpm' => [
            'label' => 'PHP 8.4 FPM',
            'role' => 'Runs PHP websites including Dreambox Nexus, DBPanel, and WordPress sites.',
            'protected' => false,
            'can_stop' => true,
            'can_restart' => true,
            'can_reload' => true,
        ],
        'mongod' => [
            'label' => 'MongoDB Database Server',
            'role' => 'Primary database for Dreambox Nexus, DBPanel, and managed MongoDB apps.',
            'protected' => false,
            'can_stop' => false,
            'can_restart' => true,
            'can_reload' => false,
        ],
        'mariadb' => [
            'label' => 'MariaDB / MySQL Server',
            'role' => 'Optional relational database server for WordPress and SQL apps.',
            'protected' => false,
            'can_stop' => true,
            'can_restart' => true,
            'can_reload' => true,
        ],
        'postfix' => [
            'label' => 'Postfix Mail Server',
            'role' => 'Sends and receives SMTP email for hosted domains.',
            'protected' => false,
            'can_stop' => true,
            'can_restart' => true,
            'can_reload' => true,
        ],
        'dovecot' => [
            'label' => 'Dovecot IMAP/POP3',
            'role' => 'Allows email clients (Outlook, Apple Mail, Thunderbird) to read mail.',
            'protected' => false,
            'can_stop' => true,
            'can_restart' => true,
            'can_reload' => true,
        ],
        'rspamd' => [
            'label' => 'Rspamd Spam Filter',
            'role' => 'Scans incoming emails for spam and phishing signals.',
            'protected' => false,
            'can_stop' => true,
            'can_restart' => true,
            'can_reload' => true,
        ],
        'clamav-daemon' => [
            'label' => 'ClamAV Antivirus',
            'role' => 'Scans uploaded files and email attachments for malware.',
            'protected' => false,
            'can_stop' => true,
            'can_restart' => true,
            'can_reload' => true,
        ],
        'fail2ban' => [
            'label' => 'Fail2Ban Intrusion Guard',
            'role' => 'Automatically bans IP addresses that try brute-force logins.',
            'protected' => false,
            'can_stop' => true,
            'can_restart' => true,
            'can_reload' => true,
        ],
        'cron' => [
            'label' => 'Cron Task Scheduler',
            'role' => 'Runs scheduled maintenance, SSL renewals, and automated backups.',
            'protected' => false,
            'can_stop' => true,
            'can_restart' => true,
            'can_reload' => false,
        ],
        'second-brain-mcp' => [
            'label' => 'Second Brain MCP Server',
            'role' => 'Hosts persistent shared memory API behind brain.t1md.com.',
            'protected' => false,
            'can_stop' => true,
            'can_restart' => true,
            'can_reload' => false,
        ],
        'panel-agent' => [
            'label' => 'DBPanel Root Broker Daemon',
            'role' => 'Protected daemon that safely executes allowlisted server commands.',
            'protected' => true,
            'can_stop' => false,
            'can_restart' => false,
            'can_reload' => false,
        ],
        'ssh' => [
            'label' => 'OpenSSH Remote Access',
            'role' => 'Protected remote terminal access — stopping this would lock you out.',
            'protected' => true,
            'can_stop' => false,
            'can_restart' => false,
            'can_reload' => false,
        ],
    ];

    private SafeProcessRunner $runner;

    public function __construct(?SafeProcessRunner $runner = null)
    {
        $this->runner = $runner ?? new SafeProcessRunner();
    }

    public function registerOn(ActionRegistry $registry): void
    {
        $registry->register(
            'service_list',
            [],
            fn (): array => $this->listServices(),
            true
        );

        $registry->register(
            'service_control',
            [
                'unit' => ['type' => 'string', 'required' => true, 'min' => 2, 'max' => 48],
                'action' => ['type' => 'string', 'required' => true, 'enum' => ['start', 'stop', 'restart', 'reload']],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->controlService($params),
            true
        );

        $registry->register(
            'service_logs',
            [
                'unit' => ['type' => 'string', 'required' => true, 'min' => 2, 'max' => 48],
                'lines' => ['type' => 'int', 'required' => false, 'min' => 10, 'max' => 200],
            ],
            fn (array $params): array => $this->getServiceLogs($params),
            true
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function listServices(): array
    {
        $services = [];
        foreach (self::ALLOWED_SERVICES as $unit => $meta) {
            $res = $this->runner->run([
                '/usr/bin/systemctl',
                'show',
                $unit,
                '--property=LoadState,ActiveState,SubState,MemoryCurrent,Description',
            ]);

            $props = [];
            foreach (preg_split('/\r?\n/', $res['stdout']) ?: [] as $line) {
                if (str_contains($line, '=')) {
                    [$k, $v] = explode('=', $line, 2);
                    $props[trim($k)] = trim($v);
                }
            }

            $loadState = (string)($props['LoadState'] ?? 'not-found');
            $activeState = (string)($props['ActiveState'] ?? 'inactive');
            $subState = (string)($props['SubState'] ?? '');
            $memRaw = (string)($props['MemoryCurrent'] ?? '');
            $memoryMb = (ctype_digit($memRaw) && (int)$memRaw > 0 && (int)$memRaw < 1e15)
                ? round(((int)$memRaw) / 1048576, 1)
                : null;

            $services[] = [
                'unit' => $unit,
                'label' => $meta['label'],
                'role' => $meta['role'],
                'installed' => $loadState !== 'not-found',
                'load_state' => $loadState,
                'active_state' => $activeState,
                'sub_state' => $subState,
                'memory_mb' => $memoryMb,
                'protected' => $meta['protected'],
                'can_stop' => $meta['can_stop'],
                'can_restart' => $meta['can_restart'],
                'can_reload' => $meta['can_reload'],
            ];
        }

        return [
            'services' => $services,
            'count' => count($services),
            'target' => 'services:all',
            'syntax_check' => 'n/a',
            'exit_code' => 0,
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function controlService(array $params): array
    {
        $unit = strtolower(trim((string)($params['unit'] ?? '')));
        $action = strtolower(trim((string)($params['action'] ?? '')));
        $dryRun = !empty($params['dry_run']);

        if (!isset(self::ALLOWED_SERVICES[$unit])) {
            throw new InvalidArgumentException("Service '{$unit}' is not in the allowlisted DBPanel service manager.");
        }
        if (!in_array($action, ['start', 'stop', 'restart', 'reload'], true)) {
            throw new InvalidArgumentException("Unsupported service action '{$action}'.");
        }

        $meta = self::ALLOWED_SERVICES[$unit];
        if ($meta['protected']) {
            throw new InvalidArgumentException("Service '{$unit}' is protected and cannot be stopped or restarted from the web panel (anti-lockout).");
        }
        if ($action === 'stop' && !$meta['can_stop']) {
            throw new InvalidArgumentException("Service '{$unit}' is critical and cannot be stopped from the web panel. Use Reload or Restart instead.");
        }
        if ($action === 'reload' && !$meta['can_reload']) {
            throw new InvalidArgumentException("Service '{$unit}' does not support graceful reload. Use Restart instead.");
        }

        $syntaxCheck = 'n/a';
        if ($unit === 'nginx' && in_array($action, ['reload', 'restart'], true)) {
            $test = $this->runner->run(['/usr/sbin/nginx', '-t'], $dryRun);
            if ($test['exit_code'] !== 0) {
                return [
                    'unit' => $unit,
                    'action' => $action,
                    'applied' => false,
                    'active_state' => 'unchanged',
                    'message' => 'Nginx config test failed — live Nginx was NOT reloaded.',
                    'output' => self::scrubSecrets(trim($test['stderr'] . "\n" . $test['stdout'])),
                    'syntax_check' => 'fail',
                    'exit_code' => $test['exit_code'],
                    'target' => "service:{$unit}",
                ];
            }
            $syntaxCheck = 'pass';
        }

        $res = $this->runner->run(['/usr/bin/systemctl', $action, $unit], $dryRun);
        if ($res['exit_code'] !== 0) {
            throw new RuntimeException(
                "Failed to {$action} '{$unit}': " . (self::scrubSecrets(trim($res['stderr'])) ?: "exit {$res['exit_code']}")
            );
        }

        $stateRes = $this->runner->run(['/usr/bin/systemctl', 'is-active', $unit], $dryRun);
        $activeState = $dryRun ? 'dry-run' : (trim($stateRes['stdout']) ?: 'unknown');

        return [
            'unit' => $unit,
            'action' => $action,
            'applied' => !$dryRun,
            'dry_run' => $dryRun,
            'active_state' => $activeState,
            'message' => $dryRun
                ? "Dry-run passed for {$action} on {$unit}."
                : "Service '{$meta['label']}' {$action} completed (state: {$activeState}).",
            'syntax_check' => $syntaxCheck,
            'exit_code' => 0,
            'target' => "service:{$unit}",
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function getServiceLogs(array $params): array
    {
        $unit = strtolower(trim((string)($params['unit'] ?? '')));
        $lines = max(10, min(200, (int)($params['lines'] ?? 60)));

        if (!isset(self::ALLOWED_SERVICES[$unit])) {
            throw new InvalidArgumentException("Service '{$unit}' is not in the allowlisted DBPanel service manager.");
        }

        $res = $this->runner->run([
            '/usr/bin/journalctl',
            '-u',
            $unit,
            '-n',
            (string)$lines,
            '--no-pager',
            '--output=short-iso',
        ]);

        $raw = trim($res['stdout'] !== '' ? $res['stdout'] : $res['stderr']);

        return [
            'unit' => $unit,
            'label' => self::ALLOWED_SERVICES[$unit]['label'],
            'lines' => $lines,
            'logs' => self::scrubSecrets($raw),
            'syntax_check' => 'n/a',
            'exit_code' => $res['exit_code'],
            'target' => "service_logs:{$unit}",
        ];
    }

    public static function scrubSecrets(string $text): string
    {
        if ($text === '') {
            return '';
        }
        $text = preg_replace('/(Authorization:\s*Bearer\s+)[A-Za-z0-9._\-]+/i', '$1[REDACTED]', $text) ?? $text;
        $text = preg_replace('/((?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*)[^\s"\',;]+/i', '$1[REDACTED]', $text) ?? $text;
        $text = preg_replace('/-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----/s', '[REDACTED PRIVATE KEY]', $text) ?? $text;
        return $text;
    }
}
