<?php
declare(strict_types=1);

namespace Nexus\Panel\Files;

use FilesystemIterator;
use InvalidArgumentException;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\Broker\TenantActionHandler;
use Nexus\Panel\TenantRepository;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;

/**
 * DBPanel Scoped File Manager (Strict realpath() Jail)
 *
 * Enforces:
 *  - Canonical `realpath()` prefix confinement inside `<tenantsBaseDir>/<tenant_slug>`
 *  - Rejects `../`, URL-encoded / double-encoded traversal, backslashes, NUL bytes,
 *    control characters, and escaping/dangling symlinks (HTTP 403)
 *  - Protects internal `.dbpanel_trash` manifest from direct browser tampering
 *  - Respects tenant disk quotas from `TenantRepository`
 *  - Safe octal `chmod` policy (forbids SUID/SGID/sticky and world-writable modes)
 *  - DirectAdmin-style Trash / Recycle Bin with restore & purge
 *  - Recursive Disk Usage analyzer (never follows symlinks)
 *  - Logs write/rename/chmod/trash/restore/purge metadata to `AuditLedger`
 */
class ScopedFileManager
{
    public const TRASH_DIR = '.dbpanel_trash';
    public const TRASH_MANIFEST = '.manifest.json';
    public const MAX_READ_BYTES = 2097152;
    public const MAX_WRITE_BYTES = 10485760;
    public const TENANT_SLUG_PATTERN = '/^[a-z][a-z0-9_-]{2,31}$/';
    public const TRASH_ID_PATTERN = '/^tr_[a-f0-9]{16}$/';

    private string $tenantsBaseDir;
    private ?TenantRepository $tenantRepo;
    private ?AuditLedger $audit;
    private int $defaultQuotaMb;

    public function __construct(
        string $tenantsBaseDir = TenantActionHandler::TENANTS_BASE_DIR,
        ?TenantRepository $tenantRepo = null,
        ?AuditLedger $audit = null,
        int $defaultQuotaMb = 1024
    ) {
        $this->tenantsBaseDir = rtrim($tenantsBaseDir, '/\\');
        $this->tenantRepo = $tenantRepo;
        $this->audit = $audit;
        $this->defaultQuotaMb = max(1, $defaultQuotaMb);
    }

    /**
     * Resolve and strictly confine a tenant-relative path inside the tenant root.
     *
     * @return array{root: string, absolute: string, relative: string}
     */
    public function resolveJailedPath(
        string $tenantSlug,
        string $relativePath,
        bool $mustExist = true,
        bool $allowRoot = false,
        bool $allowTrashInternal = false
    ): array {
        $tenantSlug = strtolower(trim($tenantSlug));
        if (preg_match(self::TENANT_SLUG_PATTERN, $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }

        // Reject NUL, control chars, backslashes, and raw/encoded/double-encoded traversal BEFORE touching the FS.
        $candidates = [
            $relativePath,
            rawurldecode($relativePath),
            rawurldecode(rawurldecode($relativePath)),
        ];
        foreach ($candidates as $cand) {
            if (
                str_contains($cand, "\0")
                || str_contains($cand, '\\')
                || preg_match('/[\x00-\x1F\x7F]/', $cand) === 1
                || preg_match('#(^|/)\.\.(/|$)#', $cand) === 1
            ) {
                throw new RuntimeException('Path traversal or invalid character attempt blocked.', 403);
            }
        }

        $tenantRoot = realpath($this->tenantsBaseDir . DIRECTORY_SEPARATOR . $tenantSlug);
        if ($tenantRoot === false || !is_dir($tenantRoot)) {
            throw new RuntimeException("Tenant home directory not found for '{$tenantSlug}'.", 404);
        }

        $trimmed = trim($relativePath, '/');
        if ($trimmed === '') {
            if (!$allowRoot) {
                throw new InvalidArgumentException('Target path cannot be tenant root.');
            }
            return [
                'root' => $tenantRoot,
                'absolute' => $tenantRoot,
                'relative' => '',
            ];
        }

        $segments = array_values(array_filter(explode('/', $trimmed), static fn (string $s): bool => $s !== ''));
        if ($segments === []) {
            if (!$allowRoot) {
                throw new InvalidArgumentException('Target path cannot be tenant root.');
            }
            return [
                'root' => $tenantRoot,
                'absolute' => $tenantRoot,
                'relative' => '',
            ];
        }

        if (!$allowTrashInternal && $segments[0] === self::TRASH_DIR) {
            throw new RuntimeException('Direct access to internal trash directory is forbidden.', 403);
        }

        $cursor = $tenantRoot;
        $cleanSegments = [];
        foreach ($segments as $seg) {
            if ($seg === '.' || $seg === '..') {
                throw new RuntimeException('Path traversal segment blocked.', 403);
            }
            $cleanSegments[] = $seg;
            $cursor .= DIRECTORY_SEPARATOR . $seg;

            if (is_link($cursor)) {
                $linkReal = realpath($cursor);
                if ($linkReal === false || !self::isWithinRoot($linkReal, $tenantRoot)) {
                    throw new RuntimeException('Escaping or dangling symlink blocked.', 403);
                }
            } elseif (file_exists($cursor)) {
                $stepReal = realpath($cursor);
                if ($stepReal === false || !self::isWithinRoot($stepReal, $tenantRoot)) {
                    throw new RuntimeException('Resolved path escapes tenant jail.', 403);
                }
            }
        }

        if ($mustExist) {
            if (!file_exists($cursor) && !is_link($cursor)) {
                throw new RuntimeException('Target path not found.', 404);
            }
            $real = realpath($cursor);
            if ($real === false || !self::isWithinRoot($real, $tenantRoot)) {
                throw new RuntimeException('Resolved path escapes tenant jail.', 403);
            }
            return [
                'root' => $tenantRoot,
                'absolute' => $real,
                'relative' => implode('/', $cleanSegments),
            ];
        }

        // For non-existent targets, verify deepest existing ancestor stays inside tenant root.
        $ancestor = dirname($cursor);
        while ($ancestor !== $tenantRoot && !file_exists($ancestor) && dirname($ancestor) !== $ancestor) {
            $ancestor = dirname($ancestor);
        }
        $ancestorReal = realpath($ancestor);
        if ($ancestorReal === false || !self::isWithinRoot($ancestorReal, $tenantRoot)) {
            throw new RuntimeException('Target parent directory escapes tenant jail.', 403);
        }

        return [
            'root' => $tenantRoot,
            'absolute' => $cursor,
            'relative' => implode('/', $cleanSegments),
        ];
    }

    public static function isWithinRoot(string $realPath, string $tenantRoot): bool
    {
        return $realPath === $tenantRoot || str_starts_with($realPath, $tenantRoot . DIRECTORY_SEPARATOR);
    }

    /**
     * @return array<string, mixed>
     */
    public function listDirectory(string $tenantSlug, string $relativePath = ''): array
    {
        $resolved = $this->resolveJailedPath($tenantSlug, $relativePath, true, true, false);
        if (!is_dir($resolved['absolute'])) {
            throw new InvalidArgumentException('Path is not a directory.');
        }

        $items = @scandir($resolved['absolute']);
        if ($items === false) {
            throw new RuntimeException('Unable to read directory.', 403);
        }

        $entries = [];
        foreach ($items as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            if ($resolved['relative'] === '' && $name === self::TRASH_DIR) {
                continue;
            }
            $full = $resolved['absolute'] . DIRECTORY_SEPARATOR . $name;
            $isLink = is_link($full);
            if ($isLink) {
                $linkReal = realpath($full);
                if ($linkReal === false || !self::isWithinRoot($linkReal, $resolved['root'])) {
                    // Never expose escaping or dangling symlinks.
                    continue;
                }
            }
            $entryRel = $resolved['relative'] === '' ? $name : ($resolved['relative'] . '/' . $name);
            $stat = @lstat($full);
            $permsRaw = @fileperms($full);
            $entries[] = [
                'name' => $name,
                'path' => $entryRel,
                'type' => $isLink ? 'symlink' : (is_dir($full) ? 'dir' : 'file'),
                'size_bytes' => is_array($stat) ? (int)($stat['size'] ?? 0) : 0,
                'perms' => $permsRaw !== false ? substr(sprintf('%o', $permsRaw), -4) : '0000',
                'mtime' => is_array($stat) ? gmdate('c', (int)($stat['mtime'] ?? 0)) : '',
            ];
        }

        usort($entries, static function (array $a, array $b): int {
            $ta = $a['type'] === 'dir' ? 0 : 1;
            $tb = $b['type'] === 'dir' ? 0 : 1;
            if ($ta !== $tb) {
                return $ta <=> $tb;
            }
            return strcasecmp((string)$a['name'], (string)$b['name']);
        });

        return [
            'tenant_slug' => strtolower(trim($tenantSlug)),
            'path' => $resolved['relative'],
            'entries' => $entries,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function readFile(string $tenantSlug, string $relativePath, bool $asBase64 = false): array
    {
        $resolved = $this->resolveJailedPath($tenantSlug, $relativePath, true, false, false);
        if (is_dir($resolved['absolute'])) {
            throw new InvalidArgumentException('Cannot read a directory as a file.');
        }
        $size = (int)(@filesize($resolved['absolute']) ?: 0);
        if ($size > self::MAX_READ_BYTES) {
            throw new InvalidArgumentException('File exceeds maximum inline read size (2 MB).');
        }
        $raw = @file_get_contents($resolved['absolute']);
        if ($raw === false) {
            throw new RuntimeException('Unable to read target file.', 403);
        }
        $permsRaw = @fileperms($resolved['absolute']);
        return [
            'tenant_slug' => strtolower(trim($tenantSlug)),
            'path' => $resolved['relative'],
            'size_bytes' => strlen($raw),
            'perms' => $permsRaw !== false ? substr(sprintf('%o', $permsRaw), -4) : '0000',
            'encoding' => $asBase64 ? 'base64' : 'utf-8',
            'content' => $asBase64 ? base64_encode($raw) : $raw,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function writeFile(
        string $tenantSlug,
        string $relativePath,
        string $content,
        bool $isBase64,
        string $actor,
        string $traceId = ''
    ): array {
        $bytes = $content;
        if ($isBase64) {
            $decoded = base64_decode($content, true);
            if ($decoded === false) {
                throw new InvalidArgumentException('Invalid base64 payload.');
            }
            $bytes = $decoded;
        }
        if (strlen($bytes) > self::MAX_WRITE_BYTES) {
            throw new InvalidArgumentException('File exceeds maximum write size (10 MB).');
        }

        $resolved = $this->resolveJailedPath($tenantSlug, $relativePath, false, false, false);
        if (file_exists($resolved['absolute']) && is_dir($resolved['absolute'])) {
            throw new InvalidArgumentException('Cannot overwrite a directory with file content.');
        }

        $existingSize = (file_exists($resolved['absolute']) && is_file($resolved['absolute']))
            ? (int)(@filesize($resolved['absolute']) ?: 0)
            : 0;
        $quotaBytes = $this->getQuotaBytes(strtolower(trim($tenantSlug)));
        $currentBytes = $this->computeDirectoryBytes($resolved['root'], $resolved['root']);
        $projected = max(0, $currentBytes - $existingSize) + strlen($bytes);
        if ($projected > $quotaBytes) {
            throw new RuntimeException('Tenant disk quota exceeded.', 422);
        }

        $parentDir = dirname($resolved['absolute']);
        if (!is_dir($parentDir)) {
            if (!@mkdir($parentDir, 0750, true) && !is_dir($parentDir)) {
                throw new RuntimeException('Failed to create parent directory inside tenant jail.', 500);
            }
        }
        // Re-verify parent directory confinement after creation.
        $parentReal = realpath($parentDir);
        if ($parentReal === false || !self::isWithinRoot($parentReal, $resolved['root'])) {
            throw new RuntimeException('Parent directory escaped tenant jail.', 403);
        }

        $isNew = !file_exists($resolved['absolute']);
        $written = @file_put_contents($resolved['absolute'], $bytes, LOCK_EX);
        if ($written === false) {
            throw new RuntimeException('Failed to write file.', 500);
        }
        if ($isNew) {
            @chmod($resolved['absolute'], 0644);
        }

        $result = [
            'tenant_slug' => strtolower(trim($tenantSlug)),
            'path' => $resolved['relative'],
            'bytes_written' => $written,
            'quota_bytes' => $quotaBytes,
            'projected_bytes' => $projected,
            'created' => $isNew,
        ];

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'files.write',
            'target' => $tenantSlug . ':' . $resolved['relative'],
            'diff' => ['bytes_written' => $written, 'created' => $isNew],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $result;
    }

    /**
     * @return array<string, mixed>
     */
    public function renamePath(
        string $tenantSlug,
        string $fromPath,
        string $toPath,
        string $actor,
        string $traceId = ''
    ): array {
        $src = $this->resolveJailedPath($tenantSlug, $fromPath, true, false, false);
        $dst = $this->resolveJailedPath($tenantSlug, $toPath, false, false, false);
        if (file_exists($dst['absolute']) || is_link($dst['absolute'])) {
            throw new InvalidArgumentException('Destination path already exists.');
        }

        $dstParent = dirname($dst['absolute']);
        if (!is_dir($dstParent)) {
            @mkdir($dstParent, 0750, true);
        }
        $dstParentReal = realpath($dstParent);
        if ($dstParentReal === false || !self::isWithinRoot($dstParentReal, $dst['root'])) {
            throw new RuntimeException('Destination parent escaped tenant jail.', 403);
        }

        if (!@rename($src['absolute'], $dst['absolute'])) {
            throw new RuntimeException('Rename operation failed.', 500);
        }

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'files.rename',
            'target' => $tenantSlug . ':' . $src['relative'],
            'diff' => ['from' => $src['relative'], 'to' => $dst['relative']],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return [
            'tenant_slug' => strtolower(trim($tenantSlug)),
            'from' => $src['relative'],
            'to' => $dst['relative'],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function chmodPath(
        string $tenantSlug,
        string $relativePath,
        string $modeOctal,
        string $actor,
        string $traceId = ''
    ): array {
        $modeStr = trim($modeOctal);
        if (preg_match('/^0?[0-7]{3}$/', $modeStr) !== 1) {
            throw new InvalidArgumentException("Invalid permission mode '{$modeOctal}'. Use 3-digit octal (e.g. 0640, 0755); SUID/SGID/sticky bits are forbidden.");
        }
        $mode = intval($modeStr, 8);
        if (($mode & 0002) !== 0) {
            throw new InvalidArgumentException("World-writable permission mode '{$modeStr}' (e.g. 0777/0666) is forbidden.");
        }
        if (($mode & 0400) === 0) {
            throw new InvalidArgumentException('Owner read bit must remain enabled.');
        }

        $resolved = $this->resolveJailedPath($tenantSlug, $relativePath, true, false, false);
        $oldPerms = @fileperms($resolved['absolute']);
        $oldMode = $oldPerms !== false ? substr(sprintf('%o', $oldPerms), -4) : '0000';
        $newMode = sprintf('0%o', $mode);

        if (!@chmod($resolved['absolute'], $mode)) {
            throw new RuntimeException('Failed to update file permissions.', 500);
        }

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'files.chmod',
            'target' => $tenantSlug . ':' . $resolved['relative'],
            'diff' => ['old_mode' => $oldMode, 'new_mode' => $newMode],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return [
            'tenant_slug' => strtolower(trim($tenantSlug)),
            'path' => $resolved['relative'],
            'old_mode' => $oldMode,
            'new_mode' => $newMode,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function moveToTrash(
        string $tenantSlug,
        string $relativePath,
        string $actor,
        string $traceId = ''
    ): array {
        $resolved = $this->resolveJailedPath($tenantSlug, $relativePath, true, false, false);
        $trashBase = $this->ensureTrashDir($resolved['root']);
        $trashId = 'tr_' . bin2hex(random_bytes(8));
        $itemDir = $trashBase . DIRECTORY_SEPARATOR . $trashId;
        if (!@mkdir($itemDir, 0700, true)) {
            throw new RuntimeException('Failed to create trash container.', 500);
        }

        $sizeBytes = $this->computeDirectoryBytes($resolved['absolute'], $resolved['root']);
        $type = is_dir($resolved['absolute']) ? 'dir' : 'file';
        $payloadDest = $itemDir . DIRECTORY_SEPARATOR . 'payload';
        if (!@rename($resolved['absolute'], $payloadDest)) {
            @rmdir($itemDir);
            throw new RuntimeException('Failed to move item to trash.', 500);
        }

        $entry = [
            'id' => $trashId,
            'original_path' => $resolved['relative'],
            'name' => basename($resolved['relative']),
            'type' => $type,
            'size_bytes' => $sizeBytes,
            'deleted_by' => $actor,
            'deleted_at' => gmdate('c'),
        ];
        $manifest = $this->readTrashManifest($resolved['root']);
        $manifest[] = $entry;
        $this->writeTrashManifest($resolved['root'], $manifest);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'files.trash',
            'target' => $tenantSlug . ':' . $resolved['relative'],
            'diff' => ['trash_id' => $trashId, 'size_bytes' => $sizeBytes, 'type' => $type],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $entry;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listTrash(string $tenantSlug): array
    {
        $resolved = $this->resolveJailedPath($tenantSlug, '', true, true, false);
        return $this->readTrashManifest($resolved['root']);
    }

    /**
     * @return array<string, mixed>
     */
    public function restoreFromTrash(
        string $tenantSlug,
        string $trashId,
        string $actor,
        string $traceId = ''
    ): array {
        if (preg_match(self::TRASH_ID_PATTERN, $trashId) !== 1) {
            throw new InvalidArgumentException("Invalid trash_id '{$trashId}'.");
        }
        $rootInfo = $this->resolveJailedPath($tenantSlug, '', true, true, false);
        $manifest = $this->readTrashManifest($rootInfo['root']);
        $found = null;
        $remaining = [];
        foreach ($manifest as $item) {
            if (($item['id'] ?? '') === $trashId) {
                $found = $item;
            } else {
                $remaining[] = $item;
            }
        }
        if ($found === null) {
            throw new RuntimeException('Trash item not found.', 404);
        }

        $origRel = (string)($found['original_path'] ?? '');
        $dst = $this->resolveJailedPath($tenantSlug, $origRel, false, false, false);
        if (file_exists($dst['absolute']) || is_link($dst['absolute'])) {
            throw new InvalidArgumentException("Cannot restore: '{$origRel}' already exists.");
        }

        $itemDir = $rootInfo['root'] . DIRECTORY_SEPARATOR . self::TRASH_DIR . DIRECTORY_SEPARATOR . $trashId;
        $payload = $itemDir . DIRECTORY_SEPARATOR . 'payload';
        if (!file_exists($payload) && !is_link($payload)) {
            throw new RuntimeException('Trash payload missing.', 404);
        }

        $dstParent = dirname($dst['absolute']);
        if (!is_dir($dstParent)) {
            @mkdir($dstParent, 0750, true);
        }
        if (!@rename($payload, $dst['absolute'])) {
            throw new RuntimeException('Failed to restore item from trash.', 500);
        }
        @rmdir($itemDir);
        $this->writeTrashManifest($rootInfo['root'], $remaining);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'files.trash.restore',
            'target' => $tenantSlug . ':' . $dst['relative'],
            'diff' => ['trash_id' => $trashId],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return [
            'tenant_slug' => strtolower(trim($tenantSlug)),
            'trash_id' => $trashId,
            'restored_path' => $dst['relative'],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function emptyTrash(
        string $tenantSlug,
        ?string $trashId,
        string $actor,
        string $traceId = ''
    ): array {
        $rootInfo = $this->resolveJailedPath($tenantSlug, '', true, true, false);
        $trashBase = $rootInfo['root'] . DIRECTORY_SEPARATOR . self::TRASH_DIR;
        if (!is_dir($trashBase)) {
            return ['purged_count' => 0, 'purged_bytes' => 0];
        }

        $manifest = $this->readTrashManifest($rootInfo['root']);
        $purgedCount = 0;
        $purgedBytes = 0;
        $remaining = [];

        if ($trashId !== null && $trashId !== '') {
            if (preg_match(self::TRASH_ID_PATTERN, $trashId) !== 1) {
                throw new InvalidArgumentException("Invalid trash_id '{$trashId}'.");
            }
            foreach ($manifest as $item) {
                if (($item['id'] ?? '') === $trashId) {
                    $dir = $trashBase . DIRECTORY_SEPARATOR . $trashId;
                    $this->safeRecursiveDelete($dir);
                    $purgedCount++;
                    $purgedBytes += (int)($item['size_bytes'] ?? 0);
                } else {
                    $remaining[] = $item;
                }
            }
        } else {
            foreach ($manifest as $item) {
                $id = (string)($item['id'] ?? '');
                if (preg_match(self::TRASH_ID_PATTERN, $id) === 1) {
                    $this->safeRecursiveDelete($trashBase . DIRECTORY_SEPARATOR . $id);
                }
                $purgedCount++;
                $purgedBytes += (int)($item['size_bytes'] ?? 0);
            }
        }

        $this->writeTrashManifest($rootInfo['root'], $remaining);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'files.trash.purge',
            'target' => $tenantSlug . ($trashId !== null && $trashId !== '' ? (':trash/' . $trashId) : ':trash/*'),
            'diff' => ['purged_count' => $purgedCount, 'purged_bytes' => $purgedBytes],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return [
            'tenant_slug' => strtolower(trim($tenantSlug)),
            'purged_count' => $purgedCount,
            'purged_bytes' => $purgedBytes,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function analyzeDiskUsage(string $tenantSlug, string $relativePath = '', int $maxDepth = 2): array
    {
        $maxDepth = max(1, min(5, $maxDepth));
        $resolved = $this->resolveJailedPath($tenantSlug, $relativePath, true, true, false);
        if (!is_dir($resolved['absolute'])) {
            throw new InvalidArgumentException('Disk usage path must be a directory.');
        }

        $totalBytes = 0;
        $trashBytes = 0;
        $fileCount = 0;
        $dirCount = 0;
        $breakdownMap = [];

        $this->scanDiskUsage(
            $resolved['root'],
            $resolved['absolute'],
            $resolved['relative'],
            0,
            $maxDepth,
            $totalBytes,
            $trashBytes,
            $fileCount,
            $dirCount,
            $breakdownMap
        );

        $breakdown = array_values($breakdownMap);
        usort($breakdown, static fn (array $a, array $b): int => ((int)$b['bytes']) <=> ((int)$a['bytes']));

        $quotaBytes = $this->getQuotaBytes(strtolower(trim($tenantSlug)));
        $usedPct = $quotaBytes > 0 ? round(($totalBytes / $quotaBytes) * 100, 2) : 0.0;

        return [
            'tenant_slug' => strtolower(trim($tenantSlug)),
            'path' => $resolved['relative'],
            'total_bytes' => $totalBytes,
            'trash_bytes' => $trashBytes,
            'file_count' => $fileCount,
            'dir_count' => $dirCount,
            'quota_bytes' => $quotaBytes,
            'quota_used_pct' => $usedPct,
            'breakdown' => $breakdown,
        ];
    }

    /**
     * @param array<string, array<string, mixed>> $breakdownMap
     */
    private function scanDiskUsage(
        string $root,
        string $dir,
        string $relBase,
        int $depth,
        int $maxDepth,
        int &$totalBytes,
        int &$trashBytes,
        int &$fileCount,
        int &$dirCount,
        array &$breakdownMap
    ): int {
        $items = @scandir($dir);
        if ($items === false) {
            return 0;
        }
        $subtotal = 0;
        foreach ($items as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            $full = $dir . DIRECTORY_SEPARATOR . $name;
            if (is_link($full)) {
                // Never follow symlinks during disk usage calculation.
                continue;
            }
            $rel = $relBase === '' ? $name : ($relBase . '/' . $name);
            $isTrash = ($depth === 0 && $relBase === '' && $name === self::TRASH_DIR)
                || str_starts_with($rel, self::TRASH_DIR . '/');

            if (is_dir($full)) {
                $dirCount++;
                $childBytes = $this->scanDiskUsage(
                    $root,
                    $full,
                    $rel,
                    $depth + 1,
                    $maxDepth,
                    $totalBytes,
                    $trashBytes,
                    $fileCount,
                    $dirCount,
                    $breakdownMap
                );
                $subtotal += $childBytes;
                if ($depth === 0 && !$isTrash) {
                    $breakdownMap[$rel] = [
                        'path' => $rel,
                        'type' => 'dir',
                        'bytes' => $childBytes,
                    ];
                }
            } elseif (is_file($full)) {
                $sz = (int)(@filesize($full) ?: 0);
                $fileCount++;
                $totalBytes += $sz;
                $subtotal += $sz;
                if ($isTrash) {
                    $trashBytes += $sz;
                } elseif ($depth === 0) {
                    $breakdownMap[$rel] = [
                        'path' => $rel,
                        'type' => 'file',
                        'bytes' => $sz,
                    ];
                }
            }
        }
        return $subtotal;
    }

    private function getQuotaBytes(string $tenantSlug): int
    {
        if ($this->tenantRepo !== null) {
            foreach ($this->tenantRepo->listAll($tenantSlug) as $t) {
                $mb = (int)($t['quota_hard_mb'] ?? $t['quota_soft_mb'] ?? $this->defaultQuotaMb);
                if ($mb > 0) {
                    return $mb * 1048576;
                }
            }
        }
        return $this->defaultQuotaMb * 1048576;
    }

    private function computeDirectoryBytes(string $path, string $root): int
    {
        if (is_link($path)) {
            return 0;
        }
        if (is_file($path)) {
            return (int)(@filesize($path) ?: 0);
        }
        if (!is_dir($path)) {
            return 0;
        }
        $sum = 0;
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::SELF_FIRST
        );
        foreach ($it as $info) {
            if ($info->isLink()) {
                continue;
            }
            if ($info->isFile()) {
                $sum += (int)$info->getSize();
            }
        }
        return $sum;
    }

    private function ensureTrashDir(string $tenantRoot): string
    {
        $dir = $tenantRoot . DIRECTORY_SEPARATOR . self::TRASH_DIR;
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        return $dir;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function readTrashManifest(string $tenantRoot): array
    {
        $file = $tenantRoot . DIRECTORY_SEPARATOR . self::TRASH_DIR . DIRECTORY_SEPARATOR . self::TRASH_MANIFEST;
        if (!is_file($file)) {
            return [];
        }
        $raw = @file_get_contents($file);
        if ($raw === false || trim($raw) === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? array_values($decoded) : [];
    }

    /**
     * @param list<array<string, mixed>> $entries
     */
    private function writeTrashManifest(string $tenantRoot, array $entries): void
    {
        $dir = $this->ensureTrashDir($tenantRoot);
        $file = $dir . DIRECTORY_SEPARATOR . self::TRASH_MANIFEST;
        $encoded = json_encode($entries, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        @file_put_contents($file, $encoded === false ? '[]' : $encoded, LOCK_EX);
        @chmod($file, 0600);
    }

    private function safeRecursiveDelete(string $path): void
    {
        if (is_link($path) || is_file($path)) {
            @unlink($path);
            return;
        }
        if (!is_dir($path)) {
            return;
        }
        $items = @scandir($path);
        if ($items !== false) {
            foreach ($items as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                $this->safeRecursiveDelete($path . DIRECTORY_SEPARATOR . $name);
            }
        }
        @rmdir($path);
    }
}
