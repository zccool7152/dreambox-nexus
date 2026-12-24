<?php
declare(strict_types=1);

namespace Nexus\Panel\Migration;

use InvalidArgumentException;
use RuntimeException;

/**
 * Pure-PHP Hardened USTAR TAR / TAR.GZ Extractor & Fixture Builder
 *
 * Zero external dependencies (uses native zlib when gzip-compressed).
 * Enforces:
 *  - Zip-slip / path traversal rejection (leading /, .., backslashes, NUL, drive letters)
 *  - Symlink / hardlink escape rejection
 *  - Block/char device & FIFO rejection
 *  - Automatic SUID/SGID/sticky/world-writable permission stripping
 *  - Canonical realpath() confinement inside destination root
 */
class SafeTarExtractor
{
    public const MAX_UNCOMPRESSED_BYTES = 134217728; // 128 MB

    /**
     * @return array{archive_sha256: string, extracted_files: int, extracted_bytes: int, stripped_suid_count: int}
     */
    public static function extractSafely(string $archivePath, string $destDir): array
    {
        if (!is_file($archivePath)) {
            throw new InvalidArgumentException("Archive file not found: '{$archivePath}'.");
        }
        $archiveSha = (string)hash_file('sha256', $archivePath);
        $raw = (string)@file_get_contents($archivePath);
        if ($raw === '') {
            throw new RuntimeException('Archive file is empty.', 422);
        }

        // Decompress gzip if magic header 0x1f 0x8b is present
        if (strlen($raw) >= 2 && ord($raw[0]) === 0x1f && ord($raw[1]) === 0x8b) {
            if (!function_exists('gzdecode')) {
                throw new RuntimeException('zlib extension required to decompress .tar.gz archives.', 500);
            }
            $decoded = @gzdecode($raw, self::MAX_UNCOMPRESSED_BYTES);
            if (!is_string($decoded)) {
                throw new RuntimeException('Failed to decompress gzip archive (corrupt or exceeds 128 MB limit).', 422);
            }
            $tar = $decoded;
        } else {
            if (strlen($raw) > self::MAX_UNCOMPRESSED_BYTES) {
                throw new RuntimeException('Archive exceeds maximum allowed size (128 MB).', 422);
            }
            $tar = $raw;
        }

        if (!is_dir($destDir)) {
            @mkdir($destDir, 0700, true);
            @chmod($destDir, 0700);
        }
        $destReal = realpath($destDir);
        if ($destReal === false) {
            throw new RuntimeException('Failed to resolve extraction directory.', 500);
        }

        $len = strlen($tar);
        $pos = 0;
        $extractedFiles = 0;
        $extractedBytes = 0;
        $strippedSuid = 0;

        while ($pos + 512 <= $len) {
            $header = substr($tar, $pos, 512);
            $pos += 512;

            // Two consecutive zero blocks mark end-of-archive
            if ($header === str_repeat("\0", 512)) {
                break;
            }

            $name = rtrim(substr($header, 0, 100), "\0");
            $prefix = rtrim(substr($header, 345, 155), "\0");
            $relPath = $prefix !== '' ? ($prefix . '/' . $name) : $name;
            $modeRaw = trim(substr($header, 100, 8), "\0 ");
            $sizeRaw = trim(substr($header, 124, 12), "\0 ");
            $typeFlag = substr($header, 156, 1);
            $linkName = rtrim(substr($header, 157, 100), "\0");

            $mode = $modeRaw !== '' ? intval($modeRaw, 8) : 0644;
            $size = $sizeRaw !== '' ? intval($sizeRaw, 8) : 0;
            if ($size < 0 || $pos + $size > $len) {
                throw new RuntimeException('Truncated or malformed TAR entry size.', 422);
            }

            $data = $size > 0 ? substr($tar, $pos, $size) : '';
            $pad = (512 - ($size % 512)) % 512;
            $pos += $size + $pad;

            if ($relPath === '' || $relPath === '.' || $relPath === './') {
                continue;
            }
            $cleanRel = self::assertSafeEntryPath($relPath);

            // Reject device nodes & FIFOs
            if (in_array($typeFlag, ['3', '4', '6'], true)) {
                throw new RuntimeException("Forbidden device/FIFO entry '{$cleanRel}' in archive.", 422);
            }

            // Reject escaping symlinks and hardlinks
            if ($typeFlag === '1' || $typeFlag === '2') {
                if (
                    $linkName === ''
                    || str_contains($linkName, "\0")
                    || str_contains($linkName, '\\')
                    || str_starts_with($linkName, '/')
                    || preg_match('#(^|/)\.\.(/|$)#', $linkName) === 1
                ) {
                    throw new RuntimeException("Escaping symlink/hardlink '{$cleanRel}' -> '{$linkName}' blocked in archive.", 422);
                }
                continue; // Do not materialize symlinks during safe staging extraction
            }

            // Detect & strip SUID/SGID/sticky bits
            if (($mode & 07000) !== 0) {
                $strippedSuid++;
            }

            $fullPath = $destReal . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $cleanRel);
            if ($typeFlag === '5' || str_ends_with($relPath, '/')) {
                if (!is_dir($fullPath)) {
                    @mkdir($fullPath, 0700, true);
                }
                $safeDirMode = ($mode & 0755) | 0700;
                @chmod($fullPath, $safeDirMode);
                continue;
            }

            // Regular file ('0' or "\0")
            $parent = dirname($fullPath);
            if (!is_dir($parent)) {
                @mkdir($parent, 0700, true);
            }
            $parentReal = realpath($parent);
            if ($parentReal === false || ($parentReal !== $destReal && !str_starts_with($parentReal, $destReal . DIRECTORY_SEPARATOR))) {
                throw new RuntimeException("Tar extraction path escaped staging directory: '{$cleanRel}'.", 422);
            }
            file_put_contents($fullPath, $data, LOCK_EX);
            $safeFileMode = ($mode & 0755) | 0400;
            @chmod($fullPath, $safeFileMode);
            $extractedFiles++;
            $extractedBytes += strlen($data);
        }

        return [
            'archive_sha256' => $archiveSha,
            'extracted_files' => $extractedFiles,
            'extracted_bytes' => $extractedBytes,
            'stripped_suid_count' => $strippedSuid,
        ];
    }

    /**
     * Build a valid USTAR `.tar.gz` archive (used by tests/fixtures).
     *
     * @param list<array{path: string, content?: string, mode?: int, type?: string, linkname?: string}> $entries
     */
    public static function createTarGz(string $destFile, array $entries): void
    {
        $tar = '';
        foreach ($entries as $ent) {
            $path = (string)$ent['path'];
            $content = (string)($ent['content'] ?? '');
            $mode = (int)($ent['mode'] ?? 0644);
            $type = (string)($ent['type'] ?? '0');
            $linkname = (string)($ent['linkname'] ?? '');
            $size = $type === '0' ? strlen($content) : 0;

            $header = str_pad(substr($path, 0, 100), 100, "\0");
            $header .= str_pad(sprintf('%07o', $mode), 7, '0', STR_PAD_LEFT) . "\0";
            $header .= str_pad('0000000', 7, '0', STR_PAD_LEFT) . "\0";
            $header .= str_pad('0000000', 7, '0', STR_PAD_LEFT) . "\0";
            $header .= str_pad(sprintf('%011o', $size), 11, '0', STR_PAD_LEFT) . "\0";
            $header .= str_pad(sprintf('%011o', time()), 11, '0', STR_PAD_LEFT) . "\0";
            $header .= '        '; // checksum placeholder
            $header .= substr($type, 0, 1);
            $header .= str_pad(substr($linkname, 0, 100), 100, "\0");
            $header .= "ustar\0" . '00';
            $header .= str_pad('', 32, "\0");
            $header .= str_pad('', 32, "\0");
            $header .= str_pad('', 8, "\0");
            $header .= str_pad('', 8, "\0");
            $header .= str_pad('', 155, "\0");
            $header .= str_pad('', 12, "\0");

            $chk = 0;
            for ($i = 0; $i < 512; $i++) {
                $chk += ord($header[$i]);
            }
            $chkStr = str_pad(sprintf('%06o', $chk), 6, '0', STR_PAD_LEFT) . "\0 ";
            $header = substr_replace($header, $chkStr, 148, 8);

            $tar .= $header;
            if ($size > 0) {
                $tar .= $content;
                $pad = (512 - ($size % 512)) % 512;
                if ($pad > 0) {
                    $tar .= str_repeat("\0", $pad);
                }
            }
        }
        $tar .= str_repeat("\0", 1024);

        $dir = dirname($destFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $gz = function_exists('gzencode') ? gzencode($tar, 6) : $tar;
        file_put_contents($destFile, is_string($gz) ? $gz : $tar, LOCK_EX);
        @chmod($destFile, 0600);
    }

    private static function assertSafeEntryPath(string $rawPath): string
    {
        if (str_contains($rawPath, "\0") || str_contains($rawPath, '\\')) {
            throw new RuntimeException("Zip-slip / invalid character blocked in archive entry '{$rawPath}'.", 422);
        }
        if (preg_match('/^[a-zA-Z]:/', $rawPath) === 1 || str_starts_with($rawPath, '/')) {
            throw new RuntimeException("Absolute path blocked in archive entry '{$rawPath}'.", 422);
        }
        $normalized = ltrim($rawPath, './');
        if ($normalized === '') {
            throw new RuntimeException('Invalid empty archive entry path.', 422);
        }
        if (preg_match('#(^|/)\.\.(/|$)#', $rawPath) === 1) {
            throw new RuntimeException("Zip-slip / tar path traversal blocked: '{$rawPath}'.", 422);
        }
        $parts = array_values(array_filter(explode('/', $rawPath), static fn (string $p): bool => $p !== '' && $p !== '.'));
        if ($parts === []) {
            throw new RuntimeException('Invalid archive entry path.', 422);
        }
        foreach ($parts as $seg) {
            if ($seg === '..') {
                throw new RuntimeException("Zip-slip segment blocked: '{$rawPath}'.", 422);
            }
        }
        return implode('/', $parts);
    }
}
