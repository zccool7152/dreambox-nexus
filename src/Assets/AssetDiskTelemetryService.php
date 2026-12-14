<?php
declare(strict_types=1);

namespace Nexus\Assets;

/**
 * Live Disk & Storage Telemetry Service
 *
 * Computes real-time partition capacity, private storage footprint, per-vault
 * quota utilization, MIME family & source distribution, encryption coverage,
 * integrity health, share link telemetry, and orphaned disk file counts.
 */
class AssetDiskTelemetryService
{
    private AssetRepository $repo;
    private AssetStorageService $storage;

    public function __construct(AssetRepository $repo, AssetStorageService $storage)
    {
        $this->repo = $repo;
        $this->storage = $storage;
    }

    /**
     * Build the full Disk & Storage Telemetry HUD payload.
     *
     * @return array<string, mixed>
     */
    public function snapshot(): array
    {
        $privateRoot = $this->storage->getPrivateRoot();
        if (!is_dir($privateRoot)) {
            @mkdir($privateRoot, 0700, true);
        }

        $diskTotal = (int)@disk_total_space($privateRoot);
        $diskFree = (int)@disk_free_space($privateRoot);
        $diskUsed = max(0, $diskTotal - $diskFree);
        $diskUsedPct = $diskTotal > 0 ? round(($diskUsed / $diskTotal) * 100, 1) : 0.0;

        $vaults = $this->repo->listVaults();
        $assets = $this->repo->listAssets();
        $shares = $this->repo->listAllShareLinks();

        $totalAssets = count($assets);
        $totalPlainBytes = 0;
        $totalDiskBytes = 0;
        $encryptedCount = 0;
        $totalDownloads = 0;

        $integrityCounts = ['verified' => 0, 'mismatch' => 0, 'missing' => 0, 'unverified' => 0];
        $bySource = [
            'upload' => ['count' => 0, 'bytes' => 0],
            'pm_attachment' => ['count' => 0, 'bytes' => 0],
            'system' => ['count' => 0, 'bytes' => 0],
        ];
        $byMimeGroup = [
            'image' => ['count' => 0, 'bytes' => 0],
            'document' => ['count' => 0, 'bytes' => 0],
            'text' => ['count' => 0, 'bytes' => 0],
            'archive' => ['count' => 0, 'bytes' => 0],
            'other' => ['count' => 0, 'bytes' => 0],
        ];
        $connections = $this->repo->listConnections();
        $connById = [];
        $cloudTotalBytes = 0;
        $cloudUsedBytes = 0;
        $cloudProviders = [];
        foreach ($connections as $c) {
            $connById[(string)$c['id']] = $c;
            $cfg = is_array($c['config'] ?? null) ? $c['config'] : [];
            $cLimit = isset($cfg['quota_limit_bytes']) ? (int)$cfg['quota_limit_bytes'] : 0;
            $cUsed = isset($cfg['quota_used_bytes']) ? (int)$cfg['quota_used_bytes'] : 0;
            if ($cLimit > 0) {
                $cFree = max(0, $cLimit - $cUsed);
                $cloudTotalBytes += $cLimit;
                $cloudUsedBytes += $cUsed;
                $cloudProviders[] = [
                    'id' => $c['id'],
                    'name' => $c['name'],
                    'provider' => $c['provider'],
                    'total_bytes' => $cLimit,
                    'used_bytes' => $cUsed,
                    'free_bytes' => $cFree,
                    'used_pct' => round(($cUsed / $cLimit) * 100, 2),
                    'updated_at' => $cfg['quota_updated_at'] ?? null,
                ];
            }
        }

        $vaultStats = [];
        foreach ($vaults as $v) {
            $mountedConnId = !empty($v['storage_connection_id']) ? (string)$v['storage_connection_id'] : null;
            $mountedConn = $mountedConnId !== null ? ($connById[$mountedConnId] ?? null) : null;
            $mountedCfg = ($mountedConn !== null && is_array($mountedConn['config'] ?? null)) ? $mountedConn['config'] : [];
            $cloudLimit = isset($mountedCfg['quota_limit_bytes']) ? (int)$mountedCfg['quota_limit_bytes'] : 0;
            $cloudUsed = isset($mountedCfg['quota_used_bytes']) ? (int)$mountedCfg['quota_used_bytes'] : 0;
            $hasCloudQuota = $cloudLimit > 0;

            $vaultStats[(string)$v['id']] = [
                'id' => $v['id'],
                'slug' => $v['slug'],
                'name' => $v['name'],
                'default_encrypted' => (bool)$v['default_encrypted'],
                'visibility' => $v['visibility'],
                'quota_bytes' => $hasCloudQuota ? $cloudLimit : (int)$v['quota_bytes'],
                'quota_is_cloud' => $hasCloudQuota,
                'cloud_total_bytes' => $hasCloudQuota ? $cloudLimit : null,
                'cloud_used_bytes' => $hasCloudQuota ? $cloudUsed : null,
                'cloud_other_used_bytes' => null,
                'vault_available_capacity_bytes' => $hasCloudQuota ? $cloudLimit : (int)$v['quota_bytes'],
                'cloud_free_bytes' => $hasCloudQuota ? max(0, $cloudLimit - $cloudUsed) : null,
                'storage_connection_id' => $mountedConnId,
                'remote_prefix' => $v['remote_prefix'] ?? null,
                'mounted_provider' => $mountedConn['provider'] ?? null,
                'mounted_connection_name' => $mountedConn['name'] ?? null,
                'asset_count' => 0,
                'plain_bytes' => 0,
                'disk_bytes' => 0,
                'quota_pct' => 0.0,
            ];
        }

        $knownRelPaths = [];
        foreach ($assets as $a) {
            $plain = (int)($a['size_bytes'] ?? 0);
            $disk = (int)($a['disk_bytes'] ?? $plain);
            $totalPlainBytes += $plain;
            $totalDiskBytes += $disk;
            $totalDownloads += (int)($a['download_count'] ?? 0);
            if (!empty($a['is_encrypted'])) {
                $encryptedCount++;
            }

            $ist = (string)($a['integrity_status'] ?? 'unverified');
            $integrityCounts[$ist] = ($integrityCounts[$ist] ?? 0) + 1;

            $src = (string)($a['source_type'] ?? 'upload');
            if (!isset($bySource[$src])) {
                $bySource[$src] = ['count' => 0, 'bytes' => 0];
            }
            $bySource[$src]['count']++;
            $bySource[$src]['bytes'] += $disk;

            $mg = (string)($a['mime_group'] ?? AssetRepository::classifyMimeGroup((string)($a['mime_type'] ?? '')));
            if (!isset($byMimeGroup[$mg])) {
                $byMimeGroup[$mg] = ['count' => 0, 'bytes' => 0];
            }
            $byMimeGroup[$mg]['count']++;
            $byMimeGroup[$mg]['bytes'] += $disk;

            $vid = (string)($a['vault_id'] ?? '');
            if (isset($vaultStats[$vid])) {
                $vaultStats[$vid]['asset_count']++;
                $vaultStats[$vid]['plain_bytes'] += $plain;
                $vaultStats[$vid]['disk_bytes'] += $disk;
            }

            if (!empty($a['storage_rel_path'])) {
                $knownRelPaths[ltrim(str_replace('\\', '/', (string)$a['storage_rel_path']), '/')] = true;
            }
        }

        foreach ($vaultStats as &$vs) {
            if (!empty($vs['quota_is_cloud']) && (int)$vs['cloud_total_bytes'] > 0) {
                $cloudTotal = (int)$vs['cloud_total_bytes'];
                $cloudUsed = (int)$vs['cloud_used_bytes'];
                $folderUsed = (int)$vs['disk_bytes'];
                // Space used by OTHER parts of the external cloud (excluding this mounted folder)
                $otherUsed = max(0, $cloudUsed - $folderUsed);
                // Net capacity available to this mounted folder = total cloud space - other Drive usage
                $folderCapacity = max(0, $cloudTotal - $otherUsed);
                // Space currently open/free to this mounted folder = folderCapacity - folderUsed (= cloudTotal - cloudUsed)
                $folderFree = max(0, $folderCapacity - $folderUsed);

                $vs['cloud_other_used_bytes'] = $otherUsed;
                $vs['vault_available_capacity_bytes'] = $folderCapacity;
                $vs['quota_bytes'] = $folderCapacity;
                $vs['cloud_free_bytes'] = $folderFree;
                $vs['quota_pct'] = $folderCapacity > 0
                    ? round(($folderUsed / $folderCapacity) * 100, 2)
                    : 0.0;
            } else {
                $vs['vault_available_capacity_bytes'] = (int)$vs['quota_bytes'];
                $vs['quota_pct'] = $vs['quota_bytes'] > 0
                    ? round(($vs['disk_bytes'] / $vs['quota_bytes']) * 100, 2)
                    : 0.0;
            }
        }
        unset($vs);

        // Share link breakdown
        $shareCounts = ['active' => 0, 'burned' => 0, 'expired' => 0, 'revoked' => 0, 'one_time_active' => 0];
        $nowTs = time();
        foreach ($shares as $s) {
            $st = (string)($s['status'] ?? 'active');
            if ($st === 'active' && !empty($s['expires_at'])) {
                $exp = strtotime((string)$s['expires_at']);
                if ($exp !== false && $exp <= $nowTs) {
                    $st = 'expired';
                }
            }
            $shareCounts[$st] = ($shareCounts[$st] ?? 0) + 1;
            if ($st === 'active' && !empty($s['is_one_time'])) {
                $shareCounts['one_time_active']++;
            }
        }

        // Physical scan of storage/app/private/assets/vaults and pm/attachments
        $scanAssets = $this->scanDirectory($privateRoot . '/assets/vaults', 'assets/vaults', $knownRelPaths);
        $scanPm = $this->scanDirectory($privateRoot . '/pm/attachments', 'pm/attachments', $knownRelPaths);

        $rootPerms = @fileperms($privateRoot);

        return [
            'partition' => [
                'storage_root' => 'storage/app/private',
                'root_permissions_octal' => $rootPerms !== false ? sprintf('%04o', $rootPerms & 0777) : null,
                'total_bytes' => $diskTotal,
                'used_bytes' => $diskUsed,
                'free_bytes' => $diskFree,
                'used_pct' => $diskUsedPct,
            ],
            'catalog' => [
                'total_assets' => $totalAssets,
                'total_plain_bytes' => $totalPlainBytes,
                'total_disk_bytes' => $totalDiskBytes,
                'encrypted_count' => $encryptedCount,
                'encrypted_pct' => $totalAssets > 0 ? round(($encryptedCount / $totalAssets) * 100, 1) : 0.0,
                'total_downloads' => $totalDownloads,
                'physical_files_scanned' => $scanAssets['files'] + $scanPm['files'],
                'physical_bytes_scanned' => $scanAssets['bytes'] + $scanPm['bytes'],
                'orphaned_disk_files' => $scanAssets['orphans'] + $scanPm['orphans'],
            ],
            'integrity' => $integrityCounts,
            'shares' => $shareCounts,
            'by_source' => $bySource,
            'by_mime_group' => $byMimeGroup,
            'vaults' => array_values($vaultStats),
            'external_connections' => [
                'total' => count($connections),
                'connected' => count(array_filter($connections, static fn(array $c): bool => ($c['status'] ?? '') === 'connected')),
                'mounted_vaults' => count(array_filter($vaultStats, static fn(array $vs): bool => !empty($vs['storage_connection_id']))),
            ],
            'cloud_storage' => [
                'total_bytes' => $cloudTotalBytes,
                'used_bytes' => $cloudUsedBytes,
                'free_bytes' => max(0, $cloudTotalBytes - $cloudUsedBytes),
                'used_pct' => $cloudTotalBytes > 0 ? round(($cloudUsedBytes / $cloudTotalBytes) * 100, 2) : 0.0,
                'providers' => $cloudProviders,
            ],
        ];
    }

    /**
     * @param array<string, bool> $knownRelPaths
     * @return array{files: int, bytes: int, orphans: int}
     */
    private function scanDirectory(string $absDir, string $relPrefix, array $knownRelPaths): array
    {
        if (!is_dir($absDir)) {
            return ['files' => 0, 'bytes' => 0, 'orphans' => 0];
        }
        $files = 0;
        $bytes = 0;
        $orphans = 0;

        try {
            $it = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($absDir, \FilesystemIterator::SKIP_DOTS)
            );
            foreach ($it as $fileInfo) {
                if (!$fileInfo->isFile()) {
                    continue;
                }
                $name = $fileInfo->getFilename();
                if (str_starts_with($name, '.')) {
                    continue;
                }
                $files++;
                $bytes += (int)$fileInfo->getSize();

                $subPath = str_replace('\\', '/', substr($fileInfo->getPathname(), strlen($absDir)));
                $rel = ltrim($relPrefix . '/' . ltrim($subPath, '/'), '/');
                if (!isset($knownRelPaths[$rel])) {
                    $orphans++;
                }
            }
        } catch (\Throwable) {
            // Gracefully return partial scan on restricted dirs
        }

        return ['files' => $files, 'bytes' => $bytes, 'orphans' => $orphans];
    }
}
