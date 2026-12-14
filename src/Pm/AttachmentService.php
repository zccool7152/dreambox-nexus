<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Core\Request;
use Nexus\Storage\FileUploader;
use RuntimeException;

/**
 * Private PM Attachment Pipeline
 *
 * Enforces binary magic-byte MIME sniffing, SVG sanitization, executable/script rejection,
 * UUID filenames, 0700/0600 private storage outside web root, and RBAC-gated downloads.
 */
class AttachmentService
{
    public const MAX_BYTES = 10485760; // 10 MB

    public const ALLOWED_MIMES = [
        'image/jpeg' => 'jpg',
        'image/png' => 'png',
        'image/webp' => 'webp',
        'image/svg+xml' => 'svg',
        'application/pdf' => 'pdf',
        'text/plain' => 'txt',
        'application/json' => 'json',
    ];

    private CollaborationRepository $collabRepo;
    private NotificationService $notifService;
    private string $attachmentsDir;

    public function __construct(
        CollaborationRepository $collabRepo,
        NotificationService $notifService,
        ?string $attachmentsDir = null
    ) {
        $this->collabRepo = $collabRepo;
        $this->notifService = $notifService;
        $this->attachmentsDir = rtrim(
            $attachmentsDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm/attachments'),
            '/\\'
        );
    }

    /**
     * Store a private attachment from raw bytes (works for both multipart uploads and API base64 uploads).
     *
     * @param array<string, mixed> $task
     * @return array<string, mixed>
     */
    public function storeFromBytes(
        array $task,
        string $originalFilename,
        string $rawBytes,
        string $uploaderId,
        string $uploaderType = 'human'
    ): array {
        $size = strlen($rawBytes);
        if ($size <= 0 || $size > self::MAX_BYTES) {
            throw new InvalidArgumentException('Attachment size must be between 1 byte and 10 MB.', 422);
        }

        // Sanitize display filename (basename only, strip control chars)
        $cleanName = basename(str_replace(['\\', "\0", "\r", "\n"], ['/', '', '', ''], trim($originalFilename)));
        if ($cleanName === '' || $cleanName === '.' || $cleanName === '..') {
            $cleanName = 'attachment.bin';
        }
        $cleanName = substr($cleanName, 0, 200);

        // Block dangerous filename extensions upfront
        $extLower = strtolower((string)pathinfo($cleanName, PATHINFO_EXTENSION));
        $blockedExts = ['php', 'phtml', 'phar', 'exe', 'dll', 'bat', 'cmd', 'sh', 'js', 'mjs', 'html', 'htm', 'xhtml', 'jsp', 'asp', 'aspx'];
        if (in_array($extLower, $blockedExts, true)) {
            throw new InvalidArgumentException("Disallowed file extension '.{$extLower}'. Upload rejected.", 422);
        }

        // 1. Binary magic-byte MIME sniffing (never trust client Content-Type)
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $detectedMime = $finfo !== false ? (string)finfo_buffer($finfo, $rawBytes) : 'application/octet-stream';
        if ($finfo !== false) {
            finfo_close($finfo);
        }

        // Recognize clean SVG payloads even when finfo reports text/xml or text/plain
        if (($detectedMime === 'text/xml' || $detectedMime === 'application/xml' || $detectedMime === 'text/plain') && $extLower === 'svg' && stripos($rawBytes, '<svg') !== false) {
            $detectedMime = 'image/svg+xml';
        }
        // Recognize valid JSON when finfo reports text/plain
        if ($detectedMime === 'text/plain' && $extLower === 'json') {
            json_decode($rawBytes);
            if (json_last_error() === JSON_ERROR_NONE) {
                $detectedMime = 'application/json';
            }
        }

        if (!isset(self::ALLOWED_MIMES[$detectedMime])) {
            throw new InvalidArgumentException("Illegal file MIME type detected: '{$detectedMime}'. Upload rejected.", 422);
        }

        // 2. Reject embedded PHP/HTML/script payloads in text-based formats
        if ($detectedMime === 'text/plain' || $detectedMime === 'application/json') {
            if (preg_match('/<\?php|<\?=|<script\b|<!doctype\s+html|<html\b/i', $rawBytes)) {
                throw new InvalidArgumentException('Active script or HTML markup detected in text attachment. Upload rejected.', 422);
            }
        }

        // 3. Strictly sanitize SVG payloads via FileUploader::sanitizeSvg()
        $finalBytes = $rawBytes;
        if ($detectedMime === 'image/svg+xml') {
            $finalBytes = FileUploader::sanitizeSvg($rawBytes);
            if (stripos($finalBytes, '<svg') === false) {
                throw new InvalidArgumentException('Sanitized SVG payload is empty or invalid.', 422);
            }
        }

        // 4. Write to isolated 0700 private storage with UUID v4 filename
        $this->ensurePrivateDir();
        $extension = self::ALLOWED_MIMES[$detectedMime];
        $storedFilename = Request::generateUuidV4() . '.' . $extension;
        $targetPath = $this->attachmentsDir . DIRECTORY_SEPARATOR . $storedFilename;

        $written = @file_put_contents($targetPath, $finalBytes, LOCK_EX);
        if ($written === false) {
            throw new RuntimeException('Failed to persist private attachment to isolated storage.', 500);
        }
        @chmod($targetPath, 0600);

        $hash = hash('sha256', $finalBytes);
        $projectId = (string)$task['project_id'];
        $taskId = (string)$task['id'];
        $taskKey = (string)($task['task_key'] ?? $taskId);

        try {
            $record = $this->collabRepo->createAttachment([
                'project_id' => $projectId,
                'task_id' => $taskId,
                'uploader_id' => $uploaderId,
                'uploader_type' => $uploaderType,
                'original_filename' => $cleanName,
                'stored_filename' => $storedFilename,
                'mime_type' => $detectedMime,
                'size_bytes' => strlen($finalBytes),
                'sha256_hash' => $hash,
            ]);
        } catch (\Throwable $e) {
            @unlink($targetPath);
            throw $e;
        }

        $this->notifService->recordActivity(
            $projectId,
            $taskId,
            $uploaderId,
            $uploaderType,
            'attachment.uploaded',
            "{$uploaderId} attached {$cleanName} to {$taskKey}",
            [
                'attachment_id' => $record['id'],
                'mime_type' => $detectedMime,
                'size_bytes' => $record['size_bytes'],
            ]
        );

        // Live-sync into Dreambox Nexus Asset Manager catalog (non-blocking)
        try {
            $db = $this->collabRepo->getDatabase();
            if ($db !== null && class_exists(\Nexus\Assets\AssetRepository::class)) {
                $privateRoot = dirname($this->attachmentsDir, 2);
                $assetRepo = new \Nexus\Assets\AssetRepository($db, $privateRoot . '/assets');
                $assetStorage = new \Nexus\Assets\AssetStorageService($privateRoot);
                $pmSync = new \Nexus\Assets\AssetPmSyncService($assetRepo, $assetStorage);
                $pmSync->indexSinglePmAttachment($record, $taskKey);
            }
        } catch (\Throwable) {
            // Asset Manager sync is best-effort; never interrupt PM attachment upload
        }

        return $record;
    }

    /**
     * Read verified private attachment bytes for an authorized download.
     *
     * @param array<string, mixed> $attachment
     * @return array{bytes: string, mime_type: string, original_filename: string}
     */
    public function readBytes(array $attachment): array
    {
        $stored = (string)($attachment['stored_filename'] ?? '');
        if ($stored === '' || str_contains($stored, '/') || str_contains($stored, '\\') || str_contains($stored, '..')) {
            throw new RuntimeException('Invalid stored attachment filename.', 400);
        }

        $path = $this->attachmentsDir . DIRECTORY_SEPARATOR . $stored;
        if (!is_file($path)) {
            throw new RuntimeException('Attachment binary not found in private storage.', 404);
        }

        $bytes = file_get_contents($path);
        if ($bytes === false) {
            throw new RuntimeException('Unable to read attachment from private storage.', 500);
        }

        return [
            'bytes' => $bytes,
            'mime_type' => (string)($attachment['mime_type'] ?? 'application/octet-stream'),
            'original_filename' => (string)($attachment['original_filename'] ?? 'download.bin'),
        ];
    }

    /**
     * Soft-delete attachment metadata and shred the private file on disk.
     *
     * @param array<string, mixed> $attachment
     */
    public function deleteAttachment(array $attachment): bool
    {
        $stored = (string)($attachment['stored_filename'] ?? '');
        if ($stored !== '' && !str_contains($stored, '/') && !str_contains($stored, '\\') && !str_contains($stored, '..')) {
            $path = $this->attachmentsDir . DIRECTORY_SEPARATOR . $stored;
            if (is_file($path)) {
                @unlink($path);
            }
        }
        $deleted = $this->collabRepo->deleteAttachment((string)$attachment['id']);

        // Mirror deletion into Dreambox Nexus Asset Manager catalog (non-blocking)
        try {
            $db = $this->collabRepo->getDatabase();
            if ($db !== null && class_exists(\Nexus\Assets\AssetRepository::class)) {
                $privateRoot = dirname($this->attachmentsDir, 2);
                $assetRepo = new \Nexus\Assets\AssetRepository($db, $privateRoot . '/assets');
                $mirrored = $assetRepo->findAssetBySource('pm_attachment', (string)$attachment['id']);
                if ($mirrored !== null) {
                    $assetRepo->revokeAllShareLinksForAsset((string)$mirrored['id'], 'pm_sync');
                    $assetRepo->softDeleteAsset((string)$mirrored['id']);
                }
            }
        } catch (\Throwable) {
            // best-effort sync
        }

        return $deleted;
    }

    public function getAttachmentsDir(): string
    {
        return $this->attachmentsDir;
    }

    private function ensurePrivateDir(): void
    {
        if (!is_dir($this->attachmentsDir)) {
            @mkdir($this->attachmentsDir, 0700, true);
        }
        @chmod($this->attachmentsDir, 0700);
    }
}
