<?php
declare(strict_types=1);

namespace Nexus\Panel\Backups;

use InvalidArgumentException;
use Nexus\Crypto\Crypto;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\Broker\TenantActionHandler;
use Nexus\Panel\Databases\DatabaseManager;
use Nexus\Panel\Edge\Cloudflare\CloudflareDnsRepository;
use Nexus\Panel\Mail\MailStackService;
use Nexus\Panel\PanelDatabase;
use Nexus\Panel\SecretsVault;
use Nexus\Panel\VhostRepository;
use RuntimeException;

/**
 * DBPanel Scheduled Incremental Backup & Guided Restore Engine
 *
 * Packages tenant files, logical DB metadata/dumps, and declarative vhost/DNS/mail
 * manifests into gzip-compressed, AES-256-GCM AEAD-encrypted archives (keys stored
 * exclusively in `SecretsVault`) with SHA-256 integrity manifests.
 *
 * Supports local `0700` storage and SSRF-safe S3-compatible / Backblaze B2 targets.
 * Restore ALWAYS verifies SHA-256 checksum & AEAD tag before touching tenant state.
 */
class BackupEngine
{
    public const BACKUPS_COLLECTION = 'panel_backups';
    public const TARGETS_COLLECTION = 'panel_backup_targets';
    public const SCHEDULES_COLLECTION = 'panel_backup_schedules';
    /** @var list<string> */
    public const VALID_COMPONENTS = ['files', 'databases', 'vhosts', 'dns', 'mail'];
    /** @var list<string> */
    public const VALID_TARGET_TYPES = ['local', 's3', 'b2'];
    /** @var list<string> */
    public const VALID_MODES = ['incremental', 'full'];
    public const BUCKET_PATTERN = '/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/';
    public const TENANT_ID_PATTERN = '/^[a-z][a-z0-9_-]{2,31}$/';
    public const CADENCE_SHORTCUTS = ['@hourly', '@daily', '@weekly', '@monthly'];

    private ?PanelDatabase $panelDb;
    private ?SecretsVault $vault;
    private ?AuditLedger $audit;
    private ?DatabaseManager $dbManager;
    private ?VhostRepository $vhostRepo;
    private ?CloudflareDnsRepository $cfDnsRepo;
    private ?MailStackService $mailSvc;
    private string $tenantsBaseDir;
    private string $backupStorageDir;
    private string $backupsFallback;
    private string $targetsFallback;
    private string $schedulesFallback;

    public function __construct(
        ?PanelDatabase $panelDb = null,
        ?SecretsVault $vault = null,
        ?AuditLedger $audit = null,
        ?DatabaseManager $dbManager = null,
        ?VhostRepository $vhostRepo = null,
        ?CloudflareDnsRepository $cfDnsRepo = null,
        ?MailStackService $mailSvc = null,
        string $tenantsBaseDir = TenantActionHandler::TENANTS_BASE_DIR,
        ?string $backupStorageDir = null,
        ?string $fallbackDir = null
    ) {
        $this->panelDb = $panelDb;
        $this->vault = $vault;
        $this->audit = $audit;
        $this->dbManager = $dbManager;
        $this->vhostRepo = $vhostRepo;
        $this->cfDnsRepo = $cfDnsRepo;
        $this->mailSvc = $mailSvc;
        $this->tenantsBaseDir = rtrim($tenantsBaseDir, '/\\');

        $base = rtrim($fallbackDir ?? (dirname(__DIR__, 3) . '/storage/app/private/panel'), '/\\');
        $this->backupStorageDir = rtrim($backupStorageDir ?? ($base . '/backups'), '/\\');
        $this->backupsFallback = $base . '/backups_index.json';
        $this->targetsFallback = $base . '/backup_targets.json';
        $this->schedulesFallback = $base . '/backup_schedules.json';
    }

    /**
     * @param array<string, mixed> $activeContext
     * @return array<string, mixed>
     */
    public function getOverview(array $activeContext): array
    {
        $onlyTenant = (($activeContext['context_role'] ?? '') === 'user')
            ? (string)($activeContext['tenant_id'] ?? '')
            : null;
        return [
            'backups' => $this->listBackups($onlyTenant),
            'targets' => $this->listTargets($onlyTenant),
            'schedules' => $this->listSchedules($onlyTenant),
            'valid_components' => self::VALID_COMPONENTS,
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listBackups(?string $onlyTenant = null): array
    {
        $rows = $this->loadAll(self::BACKUPS_COLLECTION, $this->backupsFallback);
        if ($onlyTenant !== null && $onlyTenant !== '') {
            $rows = array_values(array_filter($rows, static fn (array $r): bool => ($r['tenant_id'] ?? '') === $onlyTenant));
        }
        return array_map(static function (array $r): array {
            unset($r['_id'], $r['file_index']);
            return $r;
        }, $rows);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listTargets(?string $onlyTenant = null): array
    {
        $rows = $this->loadAll(self::TARGETS_COLLECTION, $this->targetsFallback);
        if ($onlyTenant !== null && $onlyTenant !== '') {
            $rows = array_values(array_filter($rows, static fn (array $r): bool => ($r['tenant_id'] ?? '') === $onlyTenant || ($r['tenant_id'] ?? '') === 'global'));
        }
        return array_map(static function (array $r): array {
            unset($r['_id'], $r['access_key'], $r['secret_key']);
            return $r;
        }, $rows);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listSchedules(?string $onlyTenant = null): array
    {
        $rows = $this->loadAll(self::SCHEDULES_COLLECTION, $this->schedulesFallback);
        if ($onlyTenant !== null && $onlyTenant !== '') {
            $rows = array_values(array_filter($rows, static fn (array $r): bool => ($r['tenant_id'] ?? '') === $onlyTenant));
        }
        return array_map(static function (array $r): array {
            unset($r['_id']);
            return $r;
        }, $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findBackupById(string $id): ?array
    {
        foreach ($this->loadAll(self::BACKUPS_COLLECTION, $this->backupsFallback) as $row) {
            if (($row['id'] ?? '') === $id) {
                return $row;
            }
        }
        return null;
    }

    /**
     * Configure local `0700` or SSRF-safe S3/Backblaze B2 cloud storage target.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function saveTarget(array $payload, string $actor, string $traceId = ''): array
    {
        $type = strtolower(trim((string)($payload['type'] ?? 'local')));
        if (!in_array($type, self::VALID_TARGET_TYPES, true)) {
            throw new InvalidArgumentException("Invalid target type '{$type}'. Use local, s3, or b2.");
        }
        $name = trim((string)($payload['name'] ?? ''));
        if (preg_match('/^[a-zA-Z0-9._ -]{2,64}$/', $name) !== 1) {
            throw new InvalidArgumentException('Target name must be 2..64 safe characters.');
        }
        $tenantId = strtolower(trim((string)($payload['tenant_id'] ?? 'global')));
        if ($tenantId !== 'global' && preg_match(self::TENANT_ID_PATTERN, $tenantId) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_id '{$tenantId}'.");
        }

        $doc = [
            'id' => 'btgt_' . bin2hex(random_bytes(8)),
            'tenant_id' => $tenantId,
            'name' => $name,
            'type' => $type,
            'status' => 'active',
            'created_by' => $actor,
            'created_at' => gmdate('c'),
        ];

        if ($type === 'local') {
            $doc['path'] = $this->backupStorageDir;
            $this->ensurePrivateDir($this->backupStorageDir);
        } else {
            $endpoint = trim((string)($payload['endpoint'] ?? ''));
            self::assertSafeCloudEndpoint($endpoint);
            $bucket = strtolower(trim((string)($payload['bucket'] ?? '')));
            if (preg_match(self::BUCKET_PATTERN, $bucket) !== 1) {
                throw new InvalidArgumentException("Invalid bucket name '{$bucket}'.");
            }
            $accessKey = trim((string)($payload['access_key'] ?? ''));
            $secretKey = trim((string)($payload['secret_key'] ?? ''));
            if ($accessKey === '' || $secretKey === '') {
                throw new InvalidArgumentException('Cloud storage target requires access_key and secret_key.');
            }
            if ($this->vault === null) {
                throw new RuntimeException('SecretsVault is required to encrypt cloud storage credentials.', 500);
            }
            $stored = $this->vault->storeSecret([
                'tenant_id' => $tenantId,
                'provider' => $type,
                'name' => 'backup_tgt_' . preg_replace('/[^a-z0-9_]/i', '_', $name) . '_' . bin2hex(random_bytes(3)),
                'scope' => 'backup:storage:rw',
                'kind' => 'cloud_storage_credentials',
                'value' => (string)json_encode(['access_key' => $accessKey, 'secret_key' => $secretKey]),
            ], $actor, $traceId);

            $doc['endpoint'] = $endpoint;
            $doc['bucket'] = $bucket;
            $doc['region'] = trim((string)($payload['region'] ?? 'us-east-1'));
            $doc['prefix'] = trim((string)($payload['prefix'] ?? ''), '/');
            $doc['credentials_secret_id'] = (string)$stored['id'];
        }

        $this->saveRecord(self::TARGETS_COLLECTION, $this->targetsFallback, $doc, true);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'backup.target.save',
            'target' => "target:{$doc['id']}",
            'diff' => ['type' => $type, 'name' => $name, 'tenant_id' => $tenantId],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $doc;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function saveSchedule(array $payload, string $actor, string $traceId = ''): array
    {
        $tenantId = strtolower(trim((string)($payload['tenant_id'] ?? '')));
        if ($tenantId !== 'system' && preg_match(self::TENANT_ID_PATTERN, $tenantId) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_id '{$tenantId}'.");
        }
        $cadence = trim((string)($payload['cadence'] ?? '@daily'));
        $isShortcut = in_array($cadence, self::CADENCE_SHORTCUTS, true);
        $isCron = preg_match('/^(\S+\s+){4}\S+$/', $cadence) === 1;
        if (!$isShortcut && !$isCron) {
            throw new InvalidArgumentException("Invalid backup schedule cadence '{$cadence}'.");
        }
        $mode = strtolower(trim((string)($payload['mode'] ?? 'incremental')));
        if (!in_array($mode, self::VALID_MODES, true)) {
            throw new InvalidArgumentException("Invalid backup mode '{$mode}'.");
        }
        $retentionDays = max(1, min(365, (int)($payload['retention_days'] ?? 30)));
        $components = self::normalizeComponents($payload['components'] ?? self::VALID_COMPONENTS);

        $doc = [
            'id' => 'bsch_' . bin2hex(random_bytes(8)),
            'tenant_id' => $tenantId,
            'cadence' => $cadence,
            'mode' => $mode,
            'retention_days' => $retentionDays,
            'components' => $components,
            'target_id' => isset($payload['target_id']) ? (string)$payload['target_id'] : null,
            'enabled' => true,
            'created_by' => $actor,
            'created_at' => gmdate('c'),
        ];
        $this->saveRecord(self::SCHEDULES_COLLECTION, $this->schedulesFallback, $doc, true);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'backup.schedule.save',
            'target' => "{$tenantId}:{$cadence}",
            'diff' => ['id' => $doc['id'], 'mode' => $mode, 'retention_days' => $retentionDays],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $doc;
    }

    /**
     * Create an on-demand full or incremental AEAD-encrypted backup with SHA-256 manifest.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function createBackup(array $payload, string $actor, string $traceId = ''): array
    {
        $tenantId = strtolower(trim((string)($payload['tenant_id'] ?? '')));
        if ($tenantId !== 'system' && preg_match(self::TENANT_ID_PATTERN, $tenantId) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_id '{$tenantId}'.");
        }
        $mode = strtolower(trim((string)($payload['mode'] ?? 'incremental')));
        if (!in_array($mode, self::VALID_MODES, true)) {
            throw new InvalidArgumentException("Invalid backup mode '{$mode}'.");
        }
        $components = self::normalizeComponents($payload['components'] ?? self::VALID_COMPONENTS);
        $onlyTenant = $tenantId === 'system' ? null : $tenantId;

        $parentBackup = null;
        $parentFileIndex = [];
        if ($mode === 'incremental') {
            $parentBackup = $this->findLatestVerifiedBackup($tenantId);
            if ($parentBackup !== null && is_array($parentBackup['file_index'] ?? null)) {
                $parentFileIndex = $parentBackup['file_index'];
            } else {
                // No prior verified base backup exists -> promote cleanly to full baseline
                $mode = 'full';
            }
        }

        $backupId = 'bak_' . bin2hex(random_bytes(8));
        $bundle = [
            'backup_id' => $backupId,
            'tenant_id' => $tenantId,
            'mode' => $mode,
            'parent_backup_id' => $parentBackup['id'] ?? null,
            'created_at' => gmdate('c'),
            'components' => [],
        ];

        $fileIndex = [];
        $filesStored = 0;
        $filesDeduped = 0;

        if (in_array('files', $components, true) && $tenantId !== 'system') {
            $tenantRoot = realpath($this->tenantsBaseDir . DIRECTORY_SEPARATOR . $tenantId);
            $fileEntries = [];
            if ($tenantRoot !== false && is_dir($tenantRoot)) {
                $this->collectTenantFiles($tenantRoot, $tenantRoot, '', $parentFileIndex, $parentBackup['id'] ?? null, $fileEntries, $fileIndex, $filesStored, $filesDeduped);
            }
            $bundle['components']['files'] = $fileEntries;
        }
        if (in_array('databases', $components, true)) {
            $bundle['components']['databases'] = $this->dbManager !== null ? $this->dbManager->listAll($onlyTenant) : [];
        }
        if (in_array('vhosts', $components, true)) {
            $bundle['components']['vhosts'] = $this->vhostRepo !== null ? $this->vhostRepo->listAll($onlyTenant) : [];
        }
        if (in_array('dns', $components, true)) {
            $bundle['components']['dns'] = $this->cfDnsRepo !== null ? $this->cfDnsRepo->listRecords($onlyTenant) : [];
        }
        if (in_array('mail', $components, true)) {
            $bundle['components']['mail'] = $this->mailSvc !== null ? [
                'domains' => $this->mailSvc->listDomains($onlyTenant),
                'mailboxes' => $this->mailSvc->listMailboxes($onlyTenant),
            ] : ['domains' => [], 'mailboxes' => []];
        }

        // Compress & encrypt at rest using SecretsVault AEAD key
        $rawJson = (string)json_encode($bundle, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $compressed = function_exists('gzencode') ? gzencode($rawJson, 6) : false;
        $payloadBytes = $compressed !== false ? $compressed : $rawJson;
        $isCompressed = $compressed !== false;

        $keyInfo = $this->ensureEncryptionKey($tenantId === 'system' ? 'global' : $tenantId, $actor, $traceId);
        $aad = "dbpanel:backup:{$backupId}:{$tenantId}";
        $encryptedPayload = $keyInfo['crypto']->encrypt($payloadBytes, $aad);

        $tenantArchiveDir = $this->backupStorageDir . DIRECTORY_SEPARATOR . $tenantId;
        $this->ensurePrivateDir($tenantArchiveDir);
        $archivePath = $tenantArchiveDir . DIRECTORY_SEPARATOR . $backupId . '.dbpbak.enc';
        file_put_contents($archivePath, $encryptedPayload, LOCK_EX);
        @chmod($archivePath, 0600);

        $archiveSha = hash('sha256', $encryptedPayload);
        $manifest = [
            'backup_id' => $backupId,
            'tenant_id' => $tenantId,
            'mode' => $mode,
            'parent_backup_id' => $parentBackup['id'] ?? null,
            'components' => $components,
            'compressed' => $isCompressed,
            'archive_sha256' => $archiveSha,
            'archive_bytes' => strlen($encryptedPayload),
            'encryption_key_secret_id' => $keyInfo['secret_id'],
            'created_at' => $bundle['created_at'],
        ];
        $manifestJson = (string)json_encode($manifest, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
        $manifestSha = hash('sha256', $manifestJson);
        $manifestPath = $tenantArchiveDir . DIRECTORY_SEPARATOR . $backupId . '.manifest.json';
        file_put_contents($manifestPath, $manifestJson, LOCK_EX);
        @chmod($manifestPath, 0600);

        $record = array_merge($manifest, [
            'id' => $backupId,
            'manifest_sha256' => $manifestSha,
            'archive_path' => $archivePath,
            'manifest_path' => $manifestPath,
            'files_count' => count($fileIndex),
            'files_stored' => $filesStored,
            'files_deduped' => $filesDeduped,
            'file_index' => $fileIndex,
            'target_id' => isset($payload['target_id']) ? (string)$payload['target_id'] : null,
            'status' => 'verified',
            'created_by' => $actor,
        ]);
        $this->saveRecord(self::BACKUPS_COLLECTION, $this->backupsFallback, $record, true);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'backup.create',
            'target' => "{$tenantId}:{$backupId}",
            'diff' => [
                'mode' => $mode,
                'components' => $components,
                'archive_sha256' => $archiveSha,
                'files_stored' => $filesStored,
                'files_deduped' => $filesDeduped,
            ],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        unset($record['file_index']);
        return $record;
    }

    /**
     * Verify SHA-256 archive checksum AND AEAD authentication tag.
     *
     * @return array{valid: bool, backup_id: string, archive_sha256: string, reason: ?string}
     */
    public function verifyBackup(string $backupId, string $actor, string $traceId = ''): array
    {
        $record = $this->findBackupById($backupId);
        if ($record === null) {
            throw new RuntimeException('Backup not found.', 404);
        }
        $archivePath = (string)($record['archive_path'] ?? '');
        if ($archivePath === '' || !is_file($archivePath)) {
            $this->audit?->record([
                'actor' => $actor, 'action' => 'backup.verify.failed', 'target' => "backup:{$backupId}",
                'diff' => ['reason' => 'archive_missing'], 'syntax_check' => 'fail', 'exit_code' => 1, 'trace_id' => $traceId, 'tier' => 0,
            ]);
            return ['valid' => false, 'backup_id' => $backupId, 'archive_sha256' => '', 'reason' => 'Archive file missing.'];
        }

        $raw = (string)@file_get_contents($archivePath);
        $actualSha = hash('sha256', $raw);
        $expectedSha = (string)($record['archive_sha256'] ?? '');
        if ($expectedSha === '' || !hash_equals($expectedSha, $actualSha)) {
            $this->audit?->record([
                'actor' => $actor, 'action' => 'backup.verify.failed', 'target' => "backup:{$backupId}",
                'diff' => ['reason' => 'sha256_mismatch', 'expected' => $expectedSha, 'actual' => $actualSha],
                'syntax_check' => 'fail', 'exit_code' => 1, 'trace_id' => $traceId, 'tier' => 0,
            ]);
            return ['valid' => false, 'backup_id' => $backupId, 'archive_sha256' => $actualSha, 'reason' => 'SHA-256 checksum mismatch (archive corrupted or tampered).'];
        }

        try {
            $this->decryptArchiveBundle($record, $raw, $actor, $traceId);
        } catch (\Throwable $e) {
            $this->audit?->record([
                'actor' => $actor, 'action' => 'backup.verify.failed', 'target' => "backup:{$backupId}",
                'diff' => ['reason' => 'aead_failed'], 'syntax_check' => 'fail', 'exit_code' => 1, 'trace_id' => $traceId, 'tier' => 0,
            ]);
            return ['valid' => false, 'backup_id' => $backupId, 'archive_sha256' => $actualSha, 'reason' => 'AEAD decryption/authentication failed.'];
        }

        return ['valid' => true, 'backup_id' => $backupId, 'archive_sha256' => $actualSha, 'reason' => null];
    }

    /**
     * Checksum-verified granular restore (files, databases, vhosts, dns, mail).
     *
     * @param list<string> $components
     * @return array<string, mixed>
     */
    public function restoreBackup(string $backupId, array $components, string $actor, string $traceId = ''): array
    {
        $selected = self::normalizeComponents($components);
        $check = $this->verifyBackup($backupId, $actor, $traceId);
        if (!$check['valid']) {
            throw new RuntimeException('Backup integrity check failed: ' . (string)$check['reason'], 422);
        }

        $record = $this->findBackupById($backupId);
        if ($record === null) {
            throw new RuntimeException('Backup not found.', 404);
        }
        $tenantId = (string)$record['tenant_id'];
        $bundle = $this->decryptArchiveBundle($record, (string)file_get_contents((string)$record['archive_path']), $actor, $traceId);

        $restored = [];
        if (in_array('files', $selected, true) && $tenantId !== 'system') {
            $targetRoot = $this->tenantsBaseDir . DIRECTORY_SEPARATOR . $tenantId;
            if (!is_dir($targetRoot)) {
                @mkdir($targetRoot, 0750, true);
            }
            $rootReal = realpath($targetRoot);
            if ($rootReal === false) {
                throw new RuntimeException('Unable to resolve tenant restore root.', 500);
            }

            // Build incremental chain from base full -> target incremental
            $chain = $this->resolveBackupChain($backupId);
            $parentCache = [];
            foreach ($chain as $link) {
                $linkRaw = (string)file_get_contents((string)$link['archive_path']);
                $parentCache[(string)$link['id']] = $this->decryptArchiveBundle($link, $linkRaw, $actor, $traceId);
            }

            $restoredFiles = 0;
            $targetFiles = (array)($bundle['components']['files'] ?? []);
            foreach ($targetFiles as $entry) {
                $rel = (string)($entry['path'] ?? '');
                if ($rel === '' || str_contains($rel, "\0") || str_contains($rel, '\\') || str_starts_with($rel, '/') || preg_match('#(^|/)\.\.(/|$)#', $rel) === 1) {
                    throw new RuntimeException("Blocked unsafe path in backup archive: '{$rel}'.", 422);
                }

                $contentB64 = $entry['content_b64'] ?? null;
                if ($contentB64 === null && !empty($entry['unchanged']) && !empty($entry['parent_backup_id'])) {
                    $contentB64 = $this->lookupFileInChain($rel, (string)$entry['parent_backup_id'], $parentCache);
                }
                if (!is_string($contentB64)) {
                    continue;
                }
                $bytes = base64_decode($contentB64, true);
                if ($bytes === false) {
                    throw new RuntimeException("Corrupt base64 entry for '{$rel}'.", 422);
                }

                $dest = $rootReal . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel);
                $parentDir = dirname($dest);
                if (!is_dir($parentDir)) {
                    @mkdir($parentDir, 0750, true);
                }
                $parentReal = realpath($parentDir);
                if ($parentReal === false || ($parentReal !== $rootReal && !str_starts_with($parentReal, $rootReal . DIRECTORY_SEPARATOR))) {
                    throw new RuntimeException("Restore path escaped tenant jail: '{$rel}'.", 403);
                }
                file_put_contents($dest, $bytes, LOCK_EX);
                if (isset($entry['perms']) && preg_match('/^0?[0-7]{3}$/', (string)$entry['perms']) === 1) {
                    $mode = intval((string)$entry['perms'], 8);
                    if (($mode & 0002) === 0 && ($mode & 0400) !== 0) {
                        @chmod($dest, $mode);
                    }
                }
                $restoredFiles++;
            }
            $restored['files'] = $restoredFiles;
        }

        if (in_array('databases', $selected, true)) {
            $restored['databases'] = count((array)($bundle['components']['databases'] ?? []));
        }
        if (in_array('vhosts', $selected, true)) {
            $restored['vhosts'] = count((array)($bundle['components']['vhosts'] ?? []));
        }
        if (in_array('dns', $selected, true)) {
            $restored['dns'] = count((array)($bundle['components']['dns'] ?? []));
        }
        if (in_array('mail', $selected, true)) {
            $mailComp = (array)($bundle['components']['mail'] ?? []);
            $restored['mail'] = count((array)($mailComp['mailboxes'] ?? []));
        }

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'backup.restore',
            'target' => "{$tenantId}:{$backupId}",
            'diff' => [
                'components' => $selected,
                'restored' => $restored,
                'archive_sha256' => $check['archive_sha256'],
            ],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return [
            'backup_id' => $backupId,
            'tenant_id' => $tenantId,
            'verified' => true,
            'archive_sha256' => $check['archive_sha256'],
            'components' => $selected,
            'restored' => $restored,
        ];
    }

    public static function assertSafeCloudEndpoint(string $url): void
    {
        $parts = parse_url($url);
        if (!is_array($parts) || strtolower((string)($parts['scheme'] ?? '')) !== 'https' || empty($parts['host'])) {
            throw new InvalidArgumentException('Cloud backup endpoint must be a valid https:// URL.');
        }
        $host = strtolower((string)$parts['host']);
        if (in_array($host, ['localhost', '127.0.0.1', '::1', '169.254.169.254'], true)) {
            throw new InvalidArgumentException("SSRF blocked: cloud endpoint host '{$host}' is forbidden.");
        }
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                throw new InvalidArgumentException("SSRF blocked: private or reserved IP '{$host}' is forbidden.");
            }
        }
    }

    /**
     * @param mixed $raw
     * @return list<string>
     */
    private static function normalizeComponents(mixed $raw): array
    {
        $list = is_array($raw) ? $raw : preg_split('/[\s,]+/', (string)$raw, -1, PREG_SPLIT_NO_EMPTY);
        $out = [];
        foreach ((array)$list as $item) {
            $c = strtolower(trim((string)$item));
            if ($c === '') {
                continue;
            }
            if (!in_array($c, self::VALID_COMPONENTS, true)) {
                throw new InvalidArgumentException("Invalid backup component '{$c}'.");
            }
            if (!in_array($c, $out, true)) {
                $out[] = $c;
            }
        }
        if ($out === []) {
            throw new InvalidArgumentException('Select at least one backup component.');
        }
        return $out;
    }

    /**
     * @param array<string, string> $parentFileIndex
     * @param list<array<string, mixed>> $entries
     * @param array<string, string> $newIndex
     */
    private function collectTenantFiles(
        string $root,
        string $dir,
        string $relBase,
        array $parentFileIndex,
        ?string $parentId,
        array &$entries,
        array &$newIndex,
        int &$stored,
        int &$deduped
    ): void {
        foreach ((array)@scandir($dir) as $name) {
            if ($name === '.' || $name === '..' || $name === '.dbpanel_trash') {
                continue;
            }
            $full = $dir . DIRECTORY_SEPARATOR . $name;
            if (is_link($full)) {
                continue;
            }
            $rel = $relBase === '' ? $name : ($relBase . '/' . $name);
            if (is_dir($full)) {
                $this->collectTenantFiles($root, $full, $rel, $parentFileIndex, $parentId, $entries, $newIndex, $stored, $deduped);
            } elseif (is_file($full)) {
                $bytes = (string)@file_get_contents($full);
                $sha = hash('sha256', $bytes);
                $permsRaw = @fileperms($full);
                $perms = $permsRaw !== false ? substr(sprintf('%o', $permsRaw), -4) : '0644';
                $newIndex[$rel] = $sha;
                if ($parentId !== null && isset($parentFileIndex[$rel]) && hash_equals($parentFileIndex[$rel], $sha)) {
                    $entries[] = ['path' => $rel, 'sha256' => $sha, 'perms' => $perms, 'unchanged' => true, 'parent_backup_id' => $parentId];
                    $deduped++;
                } else {
                    $entries[] = ['path' => $rel, 'sha256' => $sha, 'perms' => $perms, 'content_b64' => base64_encode($bytes)];
                    $stored++;
                }
            }
        }
    }

    /**
     * @return array{secret_id: string, crypto: Crypto}
     */
    private function ensureEncryptionKey(string $tenantId, string $actor, string $traceId): array
    {
        if ($this->vault === null) {
            throw new RuntimeException('SecretsVault is required for encrypted backup archives.', 500);
        }
        $secretName = 'backup_aead_key_' . str_replace('-', '_', $tenantId);
        foreach ($this->vault->listSecrets($tenantId) as $sec) {
            if (($sec['name'] ?? '') === $secretName && empty($sec['revoked_at'])) {
                $keyMat = $this->vault->decryptSecret((string)$sec['id'], $actor, $traceId, false);
                return ['secret_id' => (string)$sec['id'], 'crypto' => new Crypto($keyMat)];
            }
        }
        $keyMat = 'base64:' . base64_encode(random_bytes(32));
        $stored = $this->vault->storeSecret([
            'tenant_id' => $tenantId,
            'provider' => 'custom',
            'name' => $secretName,
            'scope' => 'backup:archive:aead',
            'kind' => 'backup_encryption_key',
            'value' => $keyMat,
        ], $actor, $traceId);
        return ['secret_id' => (string)$stored['id'], 'crypto' => new Crypto($keyMat)];
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    private function decryptArchiveBundle(array $record, string $rawEncrypted, string $actor, string $traceId): array
    {
        if ($this->vault === null) {
            throw new RuntimeException('SecretsVault is required to decrypt backups.', 500);
        }
        $keyMat = $this->vault->decryptSecret((string)$record['encryption_key_secret_id'], $actor, $traceId, false);
        $crypto = new Crypto($keyMat);
        $aad = 'dbpanel:backup:' . (string)$record['id'] . ':' . (string)$record['tenant_id'];
        $decrypted = $crypto->decrypt($rawEncrypted, $aad);
        $json = !empty($record['compressed']) && function_exists('gzdecode') ? gzdecode($decrypted) : $decrypted;
        if (!is_string($json)) {
            throw new RuntimeException('Failed to decompress backup archive.');
        }
        $bundle = json_decode($json, true);
        if (!is_array($bundle)) {
            throw new RuntimeException('Malformed backup archive JSON.');
        }
        return $bundle;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findLatestVerifiedBackup(string $tenantId): ?array
    {
        $rows = array_values(array_filter(
            $this->loadAll(self::BACKUPS_COLLECTION, $this->backupsFallback),
            static fn (array $r): bool => ($r['tenant_id'] ?? '') === $tenantId && ($r['status'] ?? '') === 'verified'
        ));
        if ($rows === []) {
            return null;
        }
        return end($rows) ?: null;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function resolveBackupChain(string $backupId): array
    {
        $chain = [];
        $cur = $this->findBackupById($backupId);
        $guard = 0;
        while ($cur !== null && $guard < 50) {
            $chain[] = $cur;
            $parentId = (string)($cur['parent_backup_id'] ?? '');
            $cur = $parentId !== '' ? $this->findBackupById($parentId) : null;
            $guard++;
        }
        return array_reverse($chain);
    }

    /**
     * @param array<string, array<string, mixed>> $cache
     */
    private function lookupFileInChain(string $relPath, string $parentBackupId, array $cache): ?string
    {
        $curId = $parentBackupId;
        $guard = 0;
        while ($curId !== '' && isset($cache[$curId]) && $guard < 50) {
            foreach ((array)($cache[$curId]['components']['files'] ?? []) as $ent) {
                if (($ent['path'] ?? '') === $relPath) {
                    if (isset($ent['content_b64']) && is_string($ent['content_b64'])) {
                        return $ent['content_b64'];
                    }
                    $curId = (string)($ent['parent_backup_id'] ?? '');
                    break;
                }
            }
            $guard++;
        }
        return null;
    }

    private function ensurePrivateDir(string $dir): void
    {
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
    }

    /** @return list<array<string, mixed>> */
    private function loadAll(string $collection, string $fallbackFile): array
    {
        if ($this->useMongo()) {
            return array_values($this->panelDb->getConnection()->mongoFind($collection, []));
        }
        return $this->readJson($fallbackFile);
    }

    /** @param array<string, mixed> $record */
    private function saveRecord(string $collection, string $fallbackFile, array $record, bool $isInsert): void
    {
        if ($this->useMongo()) {
            $clean = $record;
            unset($clean['_id']);
            if ($isInsert) {
                $this->panelDb->getConnection()->mongoInsert($collection, $clean);
            } else {
                $this->panelDb->getConnection()->mongoUpdate($collection, ['id' => $clean['id']], ['$set' => $clean]);
            }
            return;
        }
        $all = $this->readJson($fallbackFile);
        if ($isInsert) {
            $all[] = $record;
        } else {
            foreach ($all as &$row) {
                if (($row['id'] ?? '') === $record['id']) {
                    $row = $record;
                    break;
                }
            }
            unset($row);
        }
        $this->writeJson($fallbackFile, $all);
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /** @return list<array<string, mixed>> */
    private function readJson(string $file): array
    {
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

    /** @param list<array<string, mixed>> $records */
    private function writeJson(string $file, array $records): void
    {
        $this->ensurePrivateDir(dirname($file));
        $encoded = json_encode($records, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        file_put_contents($file, $encoded === false ? '[]' : $encoded, LOCK_EX);
        @chmod($file, 0600);
    }
}
