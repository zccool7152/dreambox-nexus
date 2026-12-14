<?php
declare(strict_types=1);

namespace Nexus\Assets;

/**
 * Unified PM Ticket Attachment Indexer
 *
 * Mirrors existing & newly uploaded `pm_attachments` into the `vlt_pm_attachments`
 * ("Ticket Attachments") vault in Asset Manager with full project/task backlinks,
 * preserving zero file duplication on disk.
 */
class AssetPmSyncService
{
    private AssetRepository $repo;
    private AssetStorageService $storage;

    public function __construct(AssetRepository $repo, AssetStorageService $storage)
    {
        $this->repo = $repo;
        $this->storage = $storage;
    }

    /**
     * Index a single PM attachment record if not already present in the Asset catalog.
     *
     * @param array<string, mixed> $pmAttachment
     * @return array<string, mixed>|null Newly indexed asset or null if already indexed
     */
    public function indexSinglePmAttachment(array $pmAttachment, ?string $taskKey = null): ?array
    {
        $pmId = (string)($pmAttachment['id'] ?? '');
        if ($pmId === '') {
            return null;
        }
        $existing = $this->repo->findAssetBySource('pm_attachment', $pmId);
        if ($existing !== null) {
            return null;
        }

        $stored = basename((string)($pmAttachment['stored_filename'] ?? ''));
        if ($stored === '') {
            return null;
        }

        $relPath = 'pm/attachments/' . $stored;
        $ext = strtolower((string)pathinfo((string)($pmAttachment['original_filename'] ?? $stored), PATHINFO_EXTENSION));
        $size = (int)($pmAttachment['size_bytes'] ?? 0);

        $absPath = $this->storage->getPrivateRoot() . DIRECTORY_SEPARATOR . 'pm' . DIRECTORY_SEPARATOR . 'attachments' . DIRECTORY_SEPARATOR . $stored;
        $exists = is_file($absPath);
        $diskBytes = $exists ? (int)@filesize($absPath) : $size;

        $resolvedKey = $taskKey ?? ($pmAttachment['task_key'] ?? null);
        $tags = ['pm-attachment'];
        if ($resolvedKey) {
            $tags[] = strtolower((string)$resolvedKey);
        }

        return $this->repo->createAsset([
            'vault_id' => 'vlt_pm_attachments',
            'owner_id' => (string)($pmAttachment['uploader_id'] ?? 'system'),
            'owner_type' => (string)($pmAttachment['uploader_type'] ?? 'human'),
            'source_type' => 'pm_attachment',
            'source_id' => $pmId,
            'linked_project_id' => $pmAttachment['project_id'] ?? null,
            'linked_task_id' => $pmAttachment['task_id'] ?? null,
            'linked_task_key' => $resolvedKey,
            'original_filename' => (string)($pmAttachment['original_filename'] ?? $stored),
            'stored_filename' => $stored,
            'storage_driver' => 'pm_private',
            'storage_rel_path' => $relPath,
            'mime_type' => (string)($pmAttachment['mime_type'] ?? 'application/octet-stream'),
            'extension' => $ext,
            'size_bytes' => $size,
            'disk_bytes' => $diskBytes,
            'sha256_hash' => (string)($pmAttachment['sha256_hash'] ?? ''),
            'is_encrypted' => 0,
            'encryption_algo' => null,
            'visibility' => 'restricted',
            'classification' => 'internal',
            'tags' => $tags,
            'metadata' => [
                'synced_from' => 'pm_attachments',
                'pm_attachment_id' => $pmId,
            ],
            'integrity_status' => $exists ? 'verified' : 'missing',
            'created_at' => $pmAttachment['created_at'] ?? AssetRepository::nowUtc(),
        ]);
    }

    /**
     * Reconcile all active PM attachments into the Asset Manager catalog.
     *
     * @return array{scanned: int, indexed: int, skipped: int}
     */
    public function syncAll(): array
    {
        $this->repo->ensureDefaultVaults();
        $rows = $this->repo->listPmAttachmentsRaw();
        $indexed = 0;
        $skipped = 0;

        foreach ($rows as $row) {
            $created = $this->indexSinglePmAttachment($row, isset($row['task_key']) ? (string)$row['task_key'] : null);
            if ($created !== null) {
                $indexed++;
            } else {
                $skipped++;
            }
        }

        return [
            'scanned' => count($rows),
            'indexed' => $indexed,
            'skipped' => $skipped,
        ];
    }
}
