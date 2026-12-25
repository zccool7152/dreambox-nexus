<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use InvalidArgumentException;
use RuntimeException;

/**
 * Allowlisted Binary-Only Process Runner for Tier 2 `panel-agent`
 *
 * Uses PHP's array-form proc_open(array $argv, ...) which NEVER invokes /bin/sh.
 * Only explicitly allowlisted absolute binary paths may be executed.
 */
class SafeProcessRunner
{
    /** @var list<string> */
    public const ALLOWED_BINARIES = [
        '/usr/sbin/useradd',
        '/usr/sbin/groupadd',
        '/usr/sbin/usermod',
        '/usr/bin/loginctl',
        '/usr/sbin/setquota',
        '/usr/sbin/nginx',
        '/usr/bin/certbot',
        '/usr/sbin/postmap',
        '/usr/sbin/postfix',
        '/usr/bin/doveadm',
        '/usr/bin/fail2ban-client',
        '/usr/sbin/ufw',
        '/usr/sbin/nft',
        '/usr/sbin/sysctl',
        '/usr/bin/apt-get',
        '/usr/bin/systemctl',
        '/usr/bin/journalctl',
        '/usr/bin/timedatectl',
        '/usr/sbin/php-fpm8.4',
        '/usr/bin/mongosh',
        '/usr/bin/mongodump',
        '/usr/bin/mariadb',
        '/usr/bin/mysqldump',
    ];

    /** @var callable|null */
    private $mockExecutor;

    public function __construct(?callable $mockExecutor = null)
    {
        $this->mockExecutor = $mockExecutor;
    }

    public function isMocked(): bool
    {
        return $this->mockExecutor !== null;
    }

    /**
     * Execute an allowlisted binary with parameterized argv (zero shell expansion).
     *
     * @param list<string> $argv
     * @return array{exit_code: int, stdout: string, stderr: string, argv: list<string>, dry_run: bool}
     */
    public function run(array $argv, bool $dryRun = false): array
    {
        if (empty($argv)) {
            throw new InvalidArgumentException('Command argv cannot be empty.');
        }

        $normalized = [];
        foreach ($argv as $arg) {
            if (!is_string($arg) || str_contains($arg, "\0")) {
                throw new InvalidArgumentException('Command arguments must be NUL-free strings.');
            }
            $normalized[] = $arg;
        }

        $binary = $normalized[0];
        if (!in_array($binary, self::ALLOWED_BINARIES, true)) {
            throw new InvalidArgumentException("Binary '{$binary}' is not in the Tier 2 allowlist.");
        }

        if ($dryRun) {
            return [
                'exit_code' => 0,
                'stdout' => '',
                'stderr' => '',
                'argv' => $normalized,
                'dry_run' => true,
            ];
        }

        if ($this->mockExecutor !== null) {
            $res = ($this->mockExecutor)($normalized);
            return [
                'exit_code' => (int)($res['exit_code'] ?? 0),
                'stdout' => (string)($res['stdout'] ?? ''),
                'stderr' => (string)($res['stderr'] ?? ''),
                'argv' => $normalized,
                'dry_run' => false,
            ];
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        $proc = proc_open($normalized, $descriptors, $pipes);
        if (!is_resource($proc)) {
            throw new RuntimeException("Failed to execute allowlisted binary '{$binary}'.");
        }

        fclose($pipes[0]);
        $stdout = (string)stream_get_contents($pipes[1]);
        $stderr = (string)stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($proc);

        return [
            'exit_code' => $exitCode,
            'stdout' => $stdout,
            'stderr' => $stderr,
            'argv' => $normalized,
            'dry_run' => false,
        ];
    }
}
