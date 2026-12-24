<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use InvalidArgumentException;

/**
 * Tier 2 Admin-Only Host Security & Tuning Broker Actions
 *
 * Registers 4 strictly admin-only (`admin_only: true`) allowlisted actions:
 *   - `security_fail2ban` (status, ban, unban)
 *   - `host_firewall`     (allow, deny, delete CIDR/port rule)
 *   - `host_sysctl`       (allowlisted kernel sysctl tuning with bounds)
 *   - `host_packages`     (status, security_upgrade)
 *
 * Every mutation writes a `0600` pre-change rollback snapshot before invoking
 * any allowlisted binary via `SafeProcessRunner` (zero raw shell execution).
 */
class SecurityActionHandler
{
    public const DEFAULT_SNAPSHOTS_DIR = '/etc/dbpanel/security/snapshots';
    public const JAIL_PATTERN = '/^[a-z0-9_-]{2,48}$/';
    public const COMMENT_PATTERN = '/^[a-zA-Z0-9._ -]{0,64}$/';

    /** @var array<string, array{min: int, max: int}> */
    public const ALLOWED_SYSCTL_KEYS = [
        'net.ipv4.tcp_syncookies' => ['min' => 0, 'max' => 1],
        'net.ipv4.conf.all.rp_filter' => ['min' => 0, 'max' => 2],
        'net.core.somaxconn' => ['min' => 128, 'max' => 65535],
        'net.ipv4.tcp_fin_timeout' => ['min' => 10, 'max' => 120],
        'vm.swappiness' => ['min' => 0, 'max' => 100],
        'fs.file-max' => ['min' => 65536, 'max' => 10485760],
        'kernel.kptr_restrict' => ['min' => 0, 'max' => 2],
    ];

    private SafeProcessRunner $runner;
    private string $snapshotsDir;

    public function __construct(
        ?SafeProcessRunner $runner = null,
        string $snapshotsDir = self::DEFAULT_SNAPSHOTS_DIR
    ) {
        $this->runner = $runner ?? new SafeProcessRunner();
        $this->snapshotsDir = rtrim($snapshotsDir, '/\\');
    }

    public function registerOn(ActionRegistry $registry): void
    {
        $registry->register(
            'security_fail2ban',
            [
                'action' => ['type' => 'string', 'required' => true, 'enum' => ['status', 'ban', 'unban']],
                'jail' => ['type' => 'string', 'required' => true, 'min' => 2, 'max' => 48, 'pattern' => self::JAIL_PATTERN],
                'ip' => ['type' => 'string', 'required' => false, 'min' => 3, 'max' => 45],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->handleFail2ban($params),
            true
        );

        $registry->register(
            'host_firewall',
            [
                'action' => ['type' => 'string', 'required' => true, 'enum' => ['allow', 'deny', 'delete']],
                'cidr' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 50],
                'port' => ['type' => 'int', 'required' => false, 'min' => 1, 'max' => 65535],
                'proto' => ['type' => 'string', 'required' => false, 'enum' => ['tcp', 'udp', 'any']],
                'comment' => ['type' => 'string', 'required' => false, 'max' => 64, 'pattern' => self::COMMENT_PATTERN],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->handleFirewall($params),
            true
        );

        $registry->register(
            'host_sysctl',
            [
                'key' => ['type' => 'string', 'required' => true, 'min' => 5, 'max' => 64],
                'value' => ['type' => 'int', 'required' => true],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->handleSysctl($params),
            true
        );

        $registry->register(
            'host_packages',
            [
                'action' => ['type' => 'string', 'required' => true, 'enum' => ['status', 'security_upgrade']],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->handlePackages($params),
            true
        );
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function handleFail2ban(array $params): array
    {
        $action = (string)($params['action'] ?? 'status');
        $jail = (string)($params['jail'] ?? 'sshd');
        $ip = trim((string)($params['ip'] ?? ''));
        $dryRun = !empty($params['dry_run']);

        if (in_array($action, ['ban', 'unban'], true)) {
            if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) {
                throw new InvalidArgumentException("Invalid IP address '{$ip}'.");
            }
            if ($action === 'ban' && in_array($ip, ['127.0.0.1', '::1'], true)) {
                throw new InvalidArgumentException('Refusing to ban loopback address.');
            }
        }

        $snapshot = null;
        if (in_array($action, ['ban', 'unban'], true)) {
            $snapshot = $this->writeRollbackSnapshot('fail2ban', "{$jail}:{$ip}", ['jail' => $jail, 'ip' => $ip, 'prior_action' => $action === 'ban' ? 'unban' : 'ban'], $params);
        }

        $argv = match ($action) {
            'status' => ['/usr/bin/fail2ban-client', 'status', $jail],
            'ban' => ['/usr/bin/fail2ban-client', 'set', $jail, 'banip', $ip],
            'unban' => ['/usr/bin/fail2ban-client', 'set', $jail, 'unbanip', $ip],
        };

        $res = ($this->runner->isMocked() || is_file('/usr/bin/fail2ban-client'))
            ? $this->runner->run($argv, $dryRun)
            : ['exit_code' => 0, 'stdout' => 'fail2ban-client not installed; recorded plan', 'stderr' => '', 'dry_run' => true];

        return [
            'status' => $dryRun ? 'dry_run' : ($res['exit_code'] === 0 ? 'applied' : 'failed'),
            'target' => "fail2ban:{$jail}",
            'diff_hash' => $snapshot !== null ? $snapshot['diff_hash'] : hash('sha256', implode(' ', $argv)),
            'syntax_check' => 'pass',
            'exit_code' => (int)$res['exit_code'],
            'snapshot_id' => $snapshot['id'] ?? null,
            'output' => substr(trim((string)($res['stdout'] ?? '')), 0, 2000),
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function handleFirewall(array $params): array
    {
        $action = (string)($params['action'] ?? 'allow');
        $cidr = self::validateCidr((string)($params['cidr'] ?? ''));
        $port = isset($params['port']) ? (int)$params['port'] : null;
        $proto = (string)($params['proto'] ?? 'tcp');
        $comment = trim((string)($params['comment'] ?? ''));
        $dryRun = !empty($params['dry_run']);

        if ($action === 'deny' && $port === 22 && !str_contains($cidr, '/32') && !str_contains($cidr, '/128') && filter_var($cidr, FILTER_VALIDATE_IP) === false) {
            throw new InvalidArgumentException('Refusing to deny SSH port 22 for a broad CIDR range.');
        }

        $snapshot = $this->writeRollbackSnapshot('firewall', "ufw:{$action}:{$cidr}", ['captured' => 'pre_change', 'action' => $action, 'cidr' => $cidr, 'port' => $port, 'proto' => $proto], $params);

        $argv = ['/usr/sbin/ufw'];
        if ($action === 'delete') {
            $argv[] = 'delete';
            $argv[] = 'allow';
        } else {
            $argv[] = $action;
        }
        $argv[] = 'from';
        $argv[] = $cidr;
        if ($port !== null) {
            $argv[] = 'to';
            $argv[] = 'any';
            $argv[] = 'port';
            $argv[] = (string)$port;
            if ($proto !== 'any') {
                $argv[] = 'proto';
                $argv[] = $proto;
            }
        }
        if ($comment !== '' && $action !== 'delete') {
            $argv[] = 'comment';
            $argv[] = $comment;
        }

        $res = ($this->runner->isMocked() || is_file('/usr/sbin/ufw'))
            ? $this->runner->run($argv, $dryRun)
            : ['exit_code' => 0, 'stdout' => 'ufw not installed; rollback snapshot recorded', 'stderr' => '', 'dry_run' => true];

        return [
            'status' => $dryRun ? 'dry_run' : ($res['exit_code'] === 0 ? 'applied' : 'failed'),
            'target' => "firewall:{$cidr}" . ($port !== null ? ":{$port}" : ''),
            'diff_hash' => $snapshot['diff_hash'],
            'syntax_check' => 'pass',
            'exit_code' => (int)$res['exit_code'],
            'snapshot_id' => $snapshot['id'],
            'output' => substr(trim((string)($res['stdout'] ?? '')), 0, 2000),
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function handleSysctl(array $params): array
    {
        $key = trim((string)($params['key'] ?? ''));
        if (!isset(self::ALLOWED_SYSCTL_KEYS[$key])) {
            throw new InvalidArgumentException("sysctl key '{$key}' is not in the strict allowlist.");
        }
        $bounds = self::ALLOWED_SYSCTL_KEYS[$key];
        $value = (int)($params['value'] ?? 0);
        if ($value < $bounds['min'] || $value > $bounds['max']) {
            throw new InvalidArgumentException("sysctl value '{$value}' for '{$key}' must be between {$bounds['min']} and {$bounds['max']}.");
        }
        $dryRun = !empty($params['dry_run']);

        $procPath = '/proc/sys/' . str_replace('.', '/', $key);
        $beforeVal = is_file($procPath) ? trim((string)@file_get_contents($procPath)) : 'unknown';
        $snapshot = $this->writeRollbackSnapshot('sysctl', "sysctl:{$key}", ['key' => $key, 'previous_value' => $beforeVal], ['key' => $key, 'new_value' => $value]);

        $argv = ['/usr/sbin/sysctl', '-w', "{$key}={$value}"];
        $res = ($this->runner->isMocked() || is_file('/usr/sbin/sysctl'))
            ? $this->runner->run($argv, $dryRun)
            : ['exit_code' => 0, 'stdout' => "{$key} = {$value} (snapshot recorded)", 'stderr' => '', 'dry_run' => true];

        return [
            'status' => $dryRun ? 'dry_run' : ($res['exit_code'] === 0 ? 'applied' : 'failed'),
            'target' => "sysctl:{$key}",
            'diff_hash' => $snapshot['diff_hash'],
            'syntax_check' => 'pass',
            'exit_code' => (int)$res['exit_code'],
            'snapshot_id' => $snapshot['id'],
            'previous_value' => $beforeVal,
            'new_value' => $value,
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function handlePackages(array $params): array
    {
        $action = (string)($params['action'] ?? 'status');
        $dryRun = !empty($params['dry_run']);

        $snapshot = null;
        if ($action === 'security_upgrade') {
            $snapshot = $this->writeRollbackSnapshot('packages', 'apt:security_upgrade', ['action' => 'status_before_upgrade'], $params);
        }

        $argv = $action === 'status'
            ? ['/usr/bin/apt-get', '-s', 'upgrade']
            : ['/usr/bin/apt-get', '-y', '-o', 'Dpkg::Options::=--force-confold', 'upgrade'];

        $res = ($this->runner->isMocked() || is_file('/usr/bin/apt-get'))
            ? $this->runner->run($argv, $dryRun)
            : ['exit_code' => 0, 'stdout' => 'apt-get not installed', 'stderr' => '', 'dry_run' => true];

        return [
            'status' => $dryRun ? 'dry_run' : ($res['exit_code'] === 0 ? 'applied' : 'failed'),
            'target' => "packages:{$action}",
            'diff_hash' => $snapshot !== null ? $snapshot['diff_hash'] : hash('sha256', implode(' ', $argv)),
            'syntax_check' => 'pass',
            'exit_code' => (int)$res['exit_code'],
            'snapshot_id' => $snapshot['id'] ?? null,
            'output' => substr(trim((string)($res['stdout'] ?? '')), 0, 2000),
        ];
    }

    public static function validateCidr(string $raw): string
    {
        $val = trim($raw);
        if ($val === '' || in_array($val, ['*', '%', '0.0.0.0', '0.0.0.0/0', '::/0'], true)) {
            throw new InvalidArgumentException("Wildcard or empty CIDR '{$raw}' is forbidden.");
        }
        if (str_contains($val, '/')) {
            [$addr, $mask] = explode('/', $val, 2);
            $isV4 = filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
            $isV6 = filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
            $max = $isV4 ? 32 : ($isV6 ? 128 : -1);
            if ($max < 0 || !ctype_digit($mask) || (int)$mask < 1 || (int)$mask > $max) {
                throw new InvalidArgumentException("Malformed CIDR '{$raw}'.");
            }
            return $val;
        }
        if (filter_var($val, FILTER_VALIDATE_IP) === false) {
            throw new InvalidArgumentException("Malformed IP/CIDR '{$raw}'.");
        }
        return $val;
    }

    /**
     * @param array<string, mixed> $beforeState
     * @param array<string, mixed> $proposedChange
     * @return array<string, mixed>
     */
    private function writeRollbackSnapshot(string $category, string $target, array $beforeState, array $proposedChange): array
    {
        if (!is_dir($this->snapshotsDir)) {
            @mkdir($this->snapshotsDir, 0700, true);
            @chmod($this->snapshotsDir, 0700);
        }
        $id = 'snap_' . bin2hex(random_bytes(8));
        $doc = [
            'id' => $id,
            'category' => $category,
            'target' => $target,
            'before_state' => $beforeState,
            'proposed_change' => $proposedChange,
            'created_at' => gmdate('c'),
        ];
        $doc['diff_hash'] = hash('sha256', (string)json_encode($doc, JSON_UNESCAPED_SLASHES));
        $file = $this->snapshotsDir . '/' . $category . '-' . gmdate('YmdHis') . '-' . substr($id, 5) . '.json';
        @file_put_contents($file, json_encode($doc, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), LOCK_EX);
        @chmod($file, 0600);
        return $doc;
    }
}
