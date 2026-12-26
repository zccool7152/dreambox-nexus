<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

use InvalidArgumentException;
use RuntimeException;

/**
 * Tier 2 Multi-Tenant OS Isolation & Disk Quota Broker Actions
 *
 * Registers `provision_tenant` and `set_quota` on ActionRegistry with strict
 * UID range enforcement (20000..59999), reserved OS username blocking, 0750 home
 * directory skeletons, systemd --user lingering, and ext4 usrquota enforcement.
 */
class TenantActionHandler
{
    public const UID_MIN = 20000;
    public const UID_MAX = 59999;
    public const TENANTS_BASE_DIR = '/srv/tenants';

    /** @var list<string> */
    public const RESERVED_USERNAMES = [
        'root', 'daemon', 'bin', 'sys', 'sync', 'games', 'man', 'lp', 'mail',
        'news', 'uucp', 'proxy', 'www-data', 'backup', 'list', 'irc', 'nobody',
        'systemd-network', 'systemd-resolve', 'sshd', 'nginx', 'postfix',
        'dovecot', 'mysql', 'postgres', 'mongodb', 'mongod', 'redis', 'nexus',
        'panel-sys', 'panel-web', 'panel-agent', 'admin', 'operator',
    ];

    /**
     * Resolve reserved OS usernames dynamically (static list + env overrides).
     *
     * @return list<string>
     */
    public static function getReservedUsernames(): array
    {
        $names = self::RESERVED_USERNAMES;

        foreach (['DBPANEL_RESERVED_OS_USERS', 'APP_OWNER_USER'] as $key) {
            $rawEnv = getenv($key);
            $val = $rawEnv !== false ? trim((string)$rawEnv) : trim((string)\Nexus\Core\Env::get($key, ''));
            if ($val !== '') {
                foreach (explode(',', $val) as $item) {
                    $clean = strtolower(trim($item));
                    if ($clean !== '') {
                        $names[] = $clean;
                    }
                }
            }
        }

        return array_values(array_unique($names));
    }

    private SafeProcessRunner $runner;
    private string $tenantsBaseDir;

    public function __construct(?SafeProcessRunner $runner = null, string $tenantsBaseDir = self::TENANTS_BASE_DIR)
    {
        $this->runner = $runner ?? new SafeProcessRunner();
        $this->tenantsBaseDir = rtrim($tenantsBaseDir, '/');
    }

    public function registerOn(ActionRegistry $registry): void
    {
        $registry->register(
            'provision_tenant',
            [
                'slug' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 32, 'pattern' => '/^[a-z][a-z0-9_-]{2,31}$/'],
                'os_username' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 28, 'pattern' => '/^[a-z][a-z0-9_]{2,27}$/'],
                'uid' => ['type' => 'int', 'required' => true, 'min' => self::UID_MIN, 'max' => self::UID_MAX],
                'quota_mb' => ['type' => 'int', 'required' => true, 'min' => 64, 'max' => 1048576],
                'inode_limit' => ['type' => 'int', 'required' => false, 'min' => 1000, 'max' => 10000000],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->provisionTenant($params),
            true
        );

        $registry->register(
            'set_quota',
            [
                'os_username' => ['type' => 'string', 'required' => true, 'min' => 3, 'max' => 28, 'pattern' => '/^[a-z][a-z0-9_]{2,27}$/'],
                'uid' => ['type' => 'int', 'required' => true, 'min' => self::UID_MIN, 'max' => self::UID_MAX],
                'soft_mb' => ['type' => 'int', 'required' => true, 'min' => 64, 'max' => 1048576],
                'hard_mb' => ['type' => 'int', 'required' => true, 'min' => 64, 'max' => 1048576],
                'soft_inodes' => ['type' => 'int', 'required' => false, 'min' => 1000, 'max' => 10000000],
                'hard_inodes' => ['type' => 'int', 'required' => false, 'min' => 1000, 'max' => 10000000],
                'dry_run' => ['type' => 'bool', 'required' => false],
            ],
            fn (array $params): array => $this->setQuota($params),
            true
        );
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function provisionTenant(array $params): array
    {
        $slug = (string)$params['slug'];
        $osUsername = (string)$params['os_username'];
        $uid = (int)$params['uid'];
        $quotaMb = (int)$params['quota_mb'];
        $inodeLimit = (int)($params['inode_limit'] ?? 100000);
        $dryRun = (bool)($params['dry_run'] ?? false);

        $this->assertAllowedUsername($osUsername);
        $homeDir = $this->tenantsBaseDir . '/' . $osUsername;
        $commands = [];

        $skipGroup = false;
        $skipUser = false;
        if (!$dryRun && !$this->runner->isMocked() && function_exists('posix_getgrnam') && function_exists('posix_getpwnam')) {
            $grp = @posix_getgrnam($osUsername);
            if (is_array($grp)) {
                if ((int)($grp['gid'] ?? -1) !== $uid) {
                    throw new RuntimeException("Group '{$osUsername}' already exists with mismatched GID.");
                }
                $skipGroup = true;
            }
            $usr = @posix_getpwnam($osUsername);
            if (is_array($usr)) {
                if ((int)($usr['uid'] ?? -1) !== $uid) {
                    throw new RuntimeException("User '{$osUsername}' already exists with mismatched UID.");
                }
                $skipUser = true;
            }
        }

        if (!$skipGroup) {
            $res = $this->runner->run(['/usr/sbin/groupadd', '--gid', (string)$uid, $osUsername], $dryRun);
            $commands[] = $res['argv'];
            $this->assertExitZero($res, 'groupadd');
        }

        if (!$skipUser) {
            $res = $this->runner->run([
                '/usr/sbin/useradd',
                '--uid', (string)$uid,
                '--gid', (string)$uid,
                '--home-dir', $homeDir,
                '--create-home',
                '--shell', '/usr/sbin/nologin',
                $osUsername,
            ], $dryRun);
            $commands[] = $res['argv'];
            $this->assertExitZero($res, 'useradd');
        }

        if (!$dryRun && !$this->runner->isMocked()) {
            $this->ensureHomeSkeleton($homeDir, $uid);
        }

        $lingerRes = $this->runner->run(['/usr/bin/loginctl', 'enable-linger', $osUsername], $dryRun);
        $commands[] = $lingerRes['argv'];
        $this->assertExitZero($lingerRes, 'loginctl');

        $blocksKb = (string)($quotaMb * 1024);
        $quotaRes = $this->runner->run([
            '/usr/sbin/setquota',
            '-u',
            $osUsername,
            $blocksKb,
            $blocksKb,
            (string)$inodeLimit,
            (string)$inodeLimit,
            '/',
        ], $dryRun);
        $commands[] = $quotaRes['argv'];
        $this->assertExitZero($quotaRes, 'setquota');

        return [
            'target' => "tenant:{$slug}",
            'slug' => $slug,
            'os_username' => $osUsername,
            'uid' => $uid,
            'home_dir' => $homeDir,
            'quota_mb' => $quotaMb,
            'inode_limit' => $inodeLimit,
            'dry_run' => $dryRun,
            'commands' => $commands,
            'syntax_check' => 'pass',
            'exit_code' => 0,
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function setQuota(array $params): array
    {
        $osUsername = (string)$params['os_username'];
        $uid = (int)$params['uid'];
        $softMb = (int)$params['soft_mb'];
        $hardMb = (int)$params['hard_mb'];
        $softInodes = (int)($params['soft_inodes'] ?? 100000);
        $hardInodes = (int)($params['hard_inodes'] ?? $softInodes);
        $dryRun = (bool)($params['dry_run'] ?? false);

        $this->assertAllowedUsername($osUsername);

        if ($hardMb < $softMb) {
            throw new InvalidArgumentException('hard_mb must be greater than or equal to soft_mb.');
        }
        if ($hardInodes < $softInodes) {
            throw new InvalidArgumentException('hard_inodes must be greater than or equal to soft_inodes.');
        }

        if (!$dryRun && !$this->runner->isMocked() && function_exists('posix_getpwnam')) {
            $usr = @posix_getpwnam($osUsername);
            if (!is_array($usr) || (int)($usr['uid'] ?? -1) !== $uid) {
                throw new RuntimeException("Managed tenant user '{$osUsername}' (uid={$uid}) not found.");
            }
        }

        $res = $this->runner->run([
            '/usr/sbin/setquota',
            '-u',
            $osUsername,
            (string)($softMb * 1024),
            (string)($hardMb * 1024),
            (string)$softInodes,
            (string)$hardInodes,
            '/',
        ], $dryRun);
        $this->assertExitZero($res, 'setquota');

        return [
            'target' => "quota:{$osUsername}",
            'os_username' => $osUsername,
            'uid' => $uid,
            'soft_mb' => $softMb,
            'hard_mb' => $hardMb,
            'soft_inodes' => $softInodes,
            'hard_inodes' => $hardInodes,
            'dry_run' => $dryRun,
            'commands' => [$res['argv']],
            'syntax_check' => 'pass',
            'exit_code' => 0,
        ];
    }

    private function assertAllowedUsername(string $username): void
    {
        if (in_array(strtolower($username), self::getReservedUsernames(), true)) {
            throw new InvalidArgumentException("Username '{$username}' is reserved and cannot be managed as a tenant.");
        }
    }

    private function ensureHomeSkeleton(string $homeDir, int $uid): void
    {
        if (!is_dir($this->tenantsBaseDir)) {
            @mkdir($this->tenantsBaseDir, 0755, true);
        }
        @chmod($homeDir, 0750);
        foreach (['public_html', 'apps', 'logs', 'tmp', '.config/systemd/user'] as $sub) {
            $path = $homeDir . '/' . $sub;
            if (!is_dir($path)) {
                @mkdir($path, 0750, true);
            }
            @chmod($path, 0750);
            @chown($path, $uid);
            @chgrp($path, $uid);
        }
    }

    /**
     * @param array{exit_code: int, stdout: string, stderr: string} $res
     */
    private function assertExitZero(array $res, string $label): void
    {
        if ($res['exit_code'] !== 0) {
            $err = trim($res['stderr'] !== '' ? $res['stderr'] : $res['stdout']);
            throw new RuntimeException("{$label} failed (exit {$res['exit_code']}): {$err}");
        }
    }
}
