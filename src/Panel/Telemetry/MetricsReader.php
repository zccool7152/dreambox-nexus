<?php
declare(strict_types=1);

namespace Nexus\Panel\Telemetry;

use InvalidArgumentException;
use Nexus\Panel\Broker\TenantActionHandler;
use Nexus\Panel\Edge\Cloudflare\CloudflareTunnelRepository;
use Nexus\Panel\Runtime\AppRuntimeRepository;
use Nexus\Panel\TenantRepository;

/**
 * DBPanel Tier 0 Read-Only Resource Metrics Reader
 *
 * Reads host CPU/RAM/load/uptime/disk metrics (`/proc`, `disk_*_space`), per-tenant
 * cgroup v2 usage, disk quota utilization (never following symlinks), rootless app
 * allocations, and Cloudflare tunnel health strictly within the caller's RBAC scope.
 */
class MetricsReader
{
    public const TENANT_SLUG_PATTERN = '/^[a-z][a-z0-9_-]{2,31}$/';

    private ?TenantRepository $tenantRepo;
    private ?CloudflareTunnelRepository $tunnelRepo;
    private ?AppRuntimeRepository $appRepo;
    private string $procDir;
    private string $cgroupBaseDir;
    private string $tenantsBaseDir;
    private string $diskMountPath;

    public function __construct(
        ?TenantRepository $tenantRepo = null,
        ?CloudflareTunnelRepository $tunnelRepo = null,
        ?AppRuntimeRepository $appRepo = null,
        string $procDir = '/proc',
        string $cgroupBaseDir = '/sys/fs/cgroup',
        string $tenantsBaseDir = TenantActionHandler::TENANTS_BASE_DIR,
        string $diskMountPath = '/'
    ) {
        $this->tenantRepo = $tenantRepo;
        $this->tunnelRepo = $tunnelRepo;
        $this->appRepo = $appRepo;
        $this->procDir = rtrim($procDir, '/\\');
        $this->cgroupBaseDir = rtrim($cgroupBaseDir, '/\\');
        $this->tenantsBaseDir = rtrim($tenantsBaseDir, '/\\');
        $this->diskMountPath = $diskMountPath !== '' ? $diskMountPath : '/';
    }

    /**
     * @return array<string, mixed>
     */
    public function readHostMetrics(): array
    {
        // Load average
        $load1 = 0.0;
        $load5 = 0.0;
        $load15 = 0.0;
        $loadRaw = @file_get_contents($this->procDir . '/loadavg');
        if (is_string($loadRaw)) {
            $parts = preg_split('/\s+/', trim($loadRaw)) ?: [];
            $load1 = isset($parts[0]) ? (float)$parts[0] : 0.0;
            $load5 = isset($parts[1]) ? (float)$parts[1] : 0.0;
            $load15 = isset($parts[2]) ? (float)$parts[2] : 0.0;
        }

        // CPU cores
        $cores = 1;
        $cpuRaw = @file_get_contents($this->procDir . '/cpuinfo');
        if (is_string($cpuRaw)) {
            $cnt = preg_match_all('/^processor\s*:/m', $cpuRaw);
            if (is_int($cnt) && $cnt > 0) {
                $cores = $cnt;
            }
        }
        $cpuPct = min(100.0, round(($load1 / max(1, $cores)) * 100.0, 1));

        // Memory
        $memInfo = [];
        $memRaw = @file_get_contents($this->procDir . '/meminfo');
        if (is_string($memRaw)) {
            foreach (preg_split('/\r?\n/', $memRaw) ?: [] as $line) {
                if (preg_match('/^([A-Za-z_()]+):\s+(\d+)/', $line, $m) === 1) {
                    $memInfo[$m[1]] = (int)$m[2]; // kB
                }
            }
        }
        $memTotalKb = (int)($memInfo['MemTotal'] ?? 0);
        $memAvailKb = (int)($memInfo['MemAvailable'] ?? ($memInfo['MemFree'] ?? 0));
        $memUsedKb = max(0, $memTotalKb - $memAvailKb);
        $memPct = $memTotalKb > 0 ? round(($memUsedKb / $memTotalKb) * 100.0, 1) : 0.0;

        $swapTotalKb = (int)($memInfo['SwapTotal'] ?? 0);
        $swapFreeKb = (int)($memInfo['SwapFree'] ?? 0);
        $swapUsedMb = round(max(0, $swapTotalKb - $swapFreeKb) / 1024.0, 1);

        // Uptime
        $uptimeSec = 0;
        $upRaw = @file_get_contents($this->procDir . '/uptime');
        if (is_string($upRaw)) {
            $parts = preg_split('/\s+/', trim($upRaw)) ?: [];
            $uptimeSec = isset($parts[0]) ? (int)floor((float)$parts[0]) : 0;
        }

        // Disk
        $diskTotal = (float)(@disk_total_space($this->diskMountPath) ?: 0);
        $diskFree = (float)(@disk_free_space($this->diskMountPath) ?: 0);
        $diskUsed = max(0.0, $diskTotal - $diskFree);
        $diskPct = $diskTotal > 0 ? round(($diskUsed / $diskTotal) * 100.0, 1) : 0.0;

        return [
            'cpu_cores' => $cores,
            'load_1m' => $load1,
            'load_5m' => $load5,
            'load_15m' => $load15,
            'cpu_load_pct' => $cpuPct,
            'mem_total_mb' => round($memTotalKb / 1024.0, 1),
            'mem_used_mb' => round($memUsedKb / 1024.0, 1),
            'mem_available_mb' => round($memAvailKb / 1024.0, 1),
            'mem_used_pct' => $memPct,
            'swap_total_mb' => round($swapTotalKb / 1024.0, 1),
            'swap_used_mb' => $swapUsedMb,
            'disk_total_gb' => round($diskTotal / 1073741824.0, 2),
            'disk_used_gb' => round($diskUsed / 1073741824.0, 2),
            'disk_free_gb' => round($diskFree / 1073741824.0, 2),
            'disk_used_pct' => $diskPct,
            'uptime_seconds' => $uptimeSec,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function readTenantMetrics(string $tenantSlug): array
    {
        $tenantSlug = strtolower(trim($tenantSlug));
        if (preg_match(self::TENANT_SLUG_PATTERN, $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }

        $tenantDoc = null;
        if ($this->tenantRepo !== null) {
            foreach ($this->tenantRepo->listAll($tenantSlug) as $row) {
                if (($row['slug'] ?? '') === $tenantSlug) {
                    $tenantDoc = $row;
                    break;
                }
            }
        }

        $uid = $tenantDoc !== null ? (int)($tenantDoc['uid'] ?? 0) : 0;
        $quotaMb = $tenantDoc !== null ? (int)($tenantDoc['quota_hard_mb'] ?? $tenantDoc['quota_soft_mb'] ?? 1024) : 1024;

        // cgroup v2 per-user slice
        $cgroup = [
            'available' => false,
            'memory_current_mb' => 0.0,
            'memory_max_mb' => null,
            'cpu_usage_usec' => 0,
        ];
        if ($uid > 0) {
            $cgDir = $this->cgroupBaseDir . '/user.slice/user-' . $uid . '.slice';
            if (is_dir($cgDir)) {
                $cgroup['available'] = true;
                $memCur = @file_get_contents($cgDir . '/memory.current');
                if (is_string($memCur) && ctype_digit(trim($memCur))) {
                    $cgroup['memory_current_mb'] = round(((int)trim($memCur)) / 1048576.0, 2);
                }
                $memMax = @file_get_contents($cgDir . '/memory.max');
                if (is_string($memMax) && trim($memMax) !== 'max' && ctype_digit(trim($memMax))) {
                    $cgroup['memory_max_mb'] = round(((int)trim($memMax)) / 1048576.0, 2);
                }
                $cpuStat = @file_get_contents($cgDir . '/cpu.stat');
                if (is_string($cpuStat) && preg_match('/^usage_usec\s+(\d+)/m', $cpuStat, $m) === 1) {
                    $cgroup['cpu_usage_usec'] = (int)$m[1];
                }
            }
        }

        // Tenant disk usage (never follows symlinks)
        $homeDir = $this->tenantsBaseDir . DIRECTORY_SEPARATOR . $tenantSlug;
        $usedBytes = is_dir($homeDir) && !is_link($homeDir) ? $this->safeDirSize($homeDir) : 0;
        $quotaBytes = max(1, $quotaMb) * 1048576;
        $quotaPct = round(($usedBytes / $quotaBytes) * 100.0, 2);

        // Cloudflare tunnels
        $tunnels = $this->tunnelRepo !== null ? $this->tunnelRepo->listAll($tenantSlug) : [];
        $activeTunnels = count(array_filter(
            $tunnels,
            static fn (array $t): bool => in_array(strtolower((string)($t['status'] ?? '')), ['active', 'healthy', 'running'], true)
        ));

        // Rootless apps
        $apps = $this->appRepo !== null ? $this->appRepo->listAll($tenantSlug) : [];
        $runningApps = count(array_filter(
            $apps,
            static fn (array $a): bool => in_array(strtolower((string)($a['status'] ?? '')), ['active', 'running'], true)
        ));
        $allocMemMb = 0;
        foreach ($apps as $a) {
            $allocMemMb += (int)($a['memory_max_mb'] ?? ($a['resources']['memory_max_mb'] ?? 0));
        }

        return [
            'tenant_slug' => $tenantSlug,
            'uid' => $uid > 0 ? $uid : null,
            'cgroup' => $cgroup,
            'disk_used_bytes' => $usedBytes,
            'disk_used_mb' => round($usedBytes / 1048576.0, 2),
            'quota_mb' => $quotaMb,
            'quota_used_pct' => $quotaPct,
            'tunnels_total' => count($tunnels),
            'tunnels_active' => $activeTunnels,
            'apps_total' => count($apps),
            'apps_running' => $runningApps,
            'allocated_mem_mb' => $allocMemMb,
        ];
    }

    /**
     * Build RBAC- and context-scoped telemetry snapshot.
     *
     * @param array<string, mixed> $activeContext
     * @return array<string, mixed>
     */
    public function buildSnapshot(array $activeContext, ?string $requestedTenant = null): array
    {
        $role = (string)($activeContext['context_role'] ?? 'user');
        $ctxTenant = (string)($activeContext['tenant_id'] ?? '');
        $ts = gmdate('c');

        if ($role === 'user') {
            $t = $ctxTenant !== '' && $ctxTenant !== 'global' ? $this->readTenantMetrics($ctxTenant) : null;
            return [
                'timestamp' => $ts,
                'scope' => 'tenant',
                'host' => null,
                'tenant' => $t,
                'tenants' => $t !== null ? [$t] : [],
                'tunnels_summary' => [
                    'total' => $t !== null ? (int)$t['tunnels_total'] : 0,
                    'active' => $t !== null ? (int)$t['tunnels_active'] : 0,
                    'health_pct' => ($t !== null && (int)$t['tunnels_total'] > 0)
                        ? round(((int)$t['tunnels_active'] / (int)$t['tunnels_total']) * 100.0, 1)
                        : 100.0,
                ],
            ];
        }

        // Admin / Operator scope
        $host = $this->readHostMetrics();
        $tenants = [];
        if ($requestedTenant !== null && trim($requestedTenant) !== '') {
            $tenants[] = $this->readTenantMetrics($requestedTenant);
        } elseif ($this->tenantRepo !== null) {
            foreach ($this->tenantRepo->listAll(null) as $row) {
                $slug = (string)($row['slug'] ?? '');
                if ($slug !== '' && preg_match(self::TENANT_SLUG_PATTERN, $slug) === 1) {
                    $tenants[] = $this->readTenantMetrics($slug);
                }
            }
        }

        $allTunnels = $this->tunnelRepo !== null ? $this->tunnelRepo->listAll(null) : [];
        $activeTunnels = count(array_filter(
            $allTunnels,
            static fn (array $t): bool => in_array(strtolower((string)($t['status'] ?? '')), ['active', 'healthy', 'running'], true)
        ));

        return [
            'timestamp' => $ts,
            'scope' => $role,
            'host' => $host,
            'tenant' => null,
            'tenants' => $tenants,
            'tunnels_summary' => [
                'total' => count($allTunnels),
                'active' => $activeTunnels,
                'health_pct' => count($allTunnels) > 0
                    ? round(($activeTunnels / count($allTunnels)) * 100.0, 1)
                    : 100.0,
            ],
        ];
    }

    private function safeDirSize(string $dir): int
    {
        $items = @scandir($dir);
        if ($items === false) {
            return 0;
        }
        $sum = 0;
        foreach ($items as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            $full = $dir . DIRECTORY_SEPARATOR . $name;
            if (is_link($full)) {
                continue;
            }
            if (is_dir($full)) {
                $sum += $this->safeDirSize($full);
            } elseif (is_file($full)) {
                $sum += (int)(@filesize($full) ?: 0);
            }
        }
        return $sum;
    }
}
