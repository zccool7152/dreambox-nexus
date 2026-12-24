<?php
declare(strict_types=1);

namespace Nexus\Panel\Migration;

use InvalidArgumentException;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\Broker\BrokerClient;
use Nexus\Panel\Broker\TenantActionHandler;
use Nexus\Panel\DomainRepository;
use Nexus\Panel\Edge\Cloudflare\CloudflareDnsService;
use Nexus\Panel\PanelDatabase;
use RuntimeException;

/**
 * DBPanel Two-Stage Control Panel Migration Engine (cPanel / DirectAdmin / Plesk)
 *
 * Stage 1 (`analyzeArchive`): Safely extracts inside isolated `0700` temp dir via
 *   `SafeTarExtractor`, auto-detects source panel parser, produces dry-run compatibility
 *   report with SHA-256 hash, entity counts, disk estimate & warnings.
 * Stage 2 (`executeImport`): Re-verifies archive SHA-256, provisions tenant via
 *   allowlisted broker (`provision_tenant`), copies files inside jailed tenant dir with
 *   SUID/SGID stripped, registers domains, prepares DNS dry-run diff, and logs full trail.
 */
class MigrationEngine
{
    public const COLLECTION = 'panel_migrations';

    private ?PanelDatabase $panelDb;
    private ?AuditLedger $audit;
    private ?BrokerClient $broker;
    private ?DomainRepository $domainRepo;
    private string $tenantsBaseDir;
    private string $inboxDir;
    private string $fallbackFile;
    /** @var list<ArchiveParserInterface> */
    private array $parsers;

    public function __construct(
        ?PanelDatabase $panelDb = null,
        ?AuditLedger $audit = null,
        ?BrokerClient $broker = null,
        ?DomainRepository $domainRepo = null,
        string $tenantsBaseDir = TenantActionHandler::TENANTS_BASE_DIR,
        ?string $inboxDir = null,
        ?string $fallbackFile = null
    ) {
        $this->panelDb = $panelDb;
        $this->audit = $audit;
        $this->broker = $broker;
        $this->domainRepo = $domainRepo;
        $this->tenantsBaseDir = rtrim($tenantsBaseDir, '/\\');
        $base = dirname(__DIR__, 3) . '/storage/app/private/panel';
        $this->inboxDir = rtrim($inboxDir ?? ($base . '/migrations_inbox'), '/\\');
        $this->fallbackFile = $fallbackFile ?? ($base . '/migrations.json');
        $this->parsers = [
            new CpanelArchiveParser(),
            new DirectAdminArchiveParser(),
            new PleskArchiveParser(),
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listJobs(): array
    {
        $rows = $this->useMongo()
            ? array_values($this->panelDb->getConnection()->mongoFind(self::COLLECTION, []))
            : $this->readJson($this->fallbackFile);
        return array_map(static function (array $r): array {
            unset($r['_id'], $r['archive_path']);
            return $r;
        }, $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findJobById(string $id): ?array
    {
        $rows = $this->useMongo()
            ? array_values($this->panelDb->getConnection()->mongoFind(self::COLLECTION, ['id' => $id]))
            : $this->readJson($this->fallbackFile);
        foreach ($rows as $r) {
            if (($r['id'] ?? '') === $id) {
                return $r;
            }
        }
        return null;
    }

    /**
     * Decode base64 uploaded archive into `0700` inbox and run Stage 1 dry-run analysis.
     *
     * @return array<string, mixed>
     */
    public function analyzeBase64Archive(
        string $archiveB64,
        string $filename,
        ?string $panelHint,
        string $actor,
        string $traceId = ''
    ): array {
        $bytes = base64_decode($archiveB64, true);
        if ($bytes === false || $bytes === '') {
            throw new InvalidArgumentException('Invalid or empty base64 archive payload.');
        }
        $this->ensurePrivateDir($this->inboxDir);
        $tmpName = 'upl_' . bin2hex(random_bytes(8)) . '.tar.gz';
        $dest = $this->inboxDir . DIRECTORY_SEPARATOR . $tmpName;
        file_put_contents($dest, $bytes, LOCK_EX);
        @chmod($dest, 0600);

        try {
            return $this->analyzeArchive($dest, $panelHint, $actor, $traceId, basename($filename));
        } catch (\Throwable $e) {
            @unlink($dest);
            throw $e;
        }
    }

    /**
     * Stage 1: Safe extraction & dry-run compatibility report.
     *
     * @return array<string, mixed>
     */
    public function analyzeArchive(
        string $archivePath,
        ?string $panelHint,
        string $actor,
        string $traceId = '',
        ?string $displayName = null
    ): array {
        $stageDir = sys_get_temp_dir() . '/dbp_mig_' . bin2hex(random_bytes(6));
        try {
            $extractMeta = SafeTarExtractor::extractSafely($archivePath, $stageDir);
            $parser = $this->selectParser($stageDir, $panelHint);
            $plan = $parser->parse($stageDir);
            unset($plan['homedir_path']);

            $warnings = $plan['warnings'];
            if ($extractMeta['stripped_suid_count'] > 0) {
                $warnings[] = "Stripped SUID/SGID/sticky bits from {$extractMeta['stripped_suid_count']} archive entries.";
            }

            $job = [
                'id' => 'mig_' . bin2hex(random_bytes(8)),
                'filename' => $displayName ?? basename($archivePath),
                'source_panel' => $parser->panelType(),
                'archive_sha256' => $extractMeta['archive_sha256'],
                'archive_path' => $archivePath,
                'stripped_suid_count' => $extractMeta['stripped_suid_count'],
                'estimated_disk_bytes' => $extractMeta['extracted_bytes'],
                'extracted_files' => $extractMeta['extracted_files'],
                'summary' => [
                    'domains' => count($plan['domains']),
                    'databases' => count($plan['databases']),
                    'mailboxes' => count($plan['mailboxes']),
                    'forwarders' => count($plan['forwarders']),
                    'dns_records' => count($plan['dns_records']),
                    'cron_jobs' => count($plan['cron_jobs']),
                    'ssl_certs' => count($plan['ssl_certs']),
                ],
                'warnings' => $warnings,
                'plan' => $plan,
                'status' => 'analyzed',
                'created_by' => $actor,
                'created_at' => gmdate('c'),
                'imported_at' => null,
            ];
            $this->saveJob($job, true);

            $this->audit?->record([
                'actor' => $actor,
                'action' => 'migration.analyze',
                'target' => $parser->panelType() . ':' . $job['id'],
                'diff' => [
                    'source_panel' => $parser->panelType(),
                    'archive_sha256' => $extractMeta['archive_sha256'],
                    'summary' => $job['summary'],
                    'warnings_count' => count($warnings),
                    'stripped_suid_count' => $extractMeta['stripped_suid_count'],
                ],
                'syntax_check' => 'pass',
                'exit_code' => 0,
                'trace_id' => $traceId,
                'tier' => 0,
            ]);

            unset($job['archive_path']);
            return $job;
        } finally {
            $this->removeDir($stageDir);
        }
    }

    /**
     * Stage 2: Execute checksum-verified staged import into tenant home & control plane.
     *
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    public function executeImport(string $jobId, array $options, string $actor, string $traceId = ''): array
    {
        $job = $this->findJobById($jobId);
        if ($job === null) {
            throw new RuntimeException('Migration job not found.', 404);
        }
        $archivePath = (string)($job['archive_path'] ?? '');
        if ($archivePath === '' || !is_file($archivePath)) {
            throw new RuntimeException('Migration archive file is missing.', 422);
        }
        $liveSha = (string)hash_file('sha256', $archivePath);
        if (!hash_equals((string)$job['archive_sha256'], $liveSha)) {
            throw new RuntimeException('Archive SHA-256 mismatch; aborting staged import.', 422);
        }

        $tenantSlug = strtolower(trim((string)($options['tenant_slug'] ?? ($job['plan']['account']['username'] ?? 'migrated'))));
        $tenantSlug = preg_replace('/[^a-z0-9_-]/', '_', $tenantSlug) ?? 'migrated';
        if (strlen($tenantSlug) < 3) {
            $tenantSlug = 'mig_' . $tenantSlug;
        }
        $tenantSlug = substr($tenantSlug, 0, 32);

        $stageDir = sys_get_temp_dir() . '/dbp_imp_' . bin2hex(random_bytes(6));
        try {
            $extractMeta = SafeTarExtractor::extractSafely($archivePath, $stageDir);
            $parser = $this->selectParser($stageDir, (string)$job['source_panel']);
            $plan = $parser->parse($stageDir);

            // Provision tenant via allowlisted broker when available
            $brokerResult = ['status' => 'local_staged'];
            if ($this->broker !== null) {
                try {
                    $brokerResult = $this->broker->call('provision_tenant', [
                        'username' => $tenantSlug,
                        'uid' => (int)($options['uid'] ?? 20050),
                        'quota_mb' => (int)($options['quota_mb'] ?? 2048),
                    ], $actor, $traceId);
                } catch (\Throwable $e) {
                    $brokerResult = ['status' => 'broker_skipped', 'note' => $e->getMessage()];
                }
            }

            // Copy homedir files safely inside tenant jail with SUID/SGID stripped
            $copiedFiles = 0;
            $homeSrc = $plan['homedir_path'] ?? null;
            if (is_string($homeSrc) && is_dir($homeSrc)) {
                $destHome = $this->tenantsBaseDir . DIRECTORY_SEPARATOR . $tenantSlug . DIRECTORY_SEPARATOR . 'public_html';
                $this->ensurePrivateDir($destHome);
                $destReal = realpath($destHome);
                if ($destReal !== false) {
                    $copiedFiles = $this->copyDirSafely($homeSrc, $destReal, $destReal);
                }
            }

            // Register domains if DomainRepository wired
            $importedDomains = 0;
            if ($this->domainRepo !== null) {
                foreach ($plan['domains'] as $dom) {
                    try {
                        $this->domainRepo->upsertDomain([
                            'fqdn' => $dom,
                            'tenant_id' => $tenantSlug,
                            'type' => $importedDomains === 0 ? 'primary' : 'addon',
                        ], $actor);
                        $importedDomains++;
                    } catch (\Throwable) {
                        // Skip reserved or invalid domains cleanly
                    }
                }
            } else {
                $importedDomains = count($plan['domains']);
            }

            // Queue DNS dry-run diff plan if DNS records exist
            $dnsDiffHash = null;
            $validDns = [];
            foreach ($plan['dns_records'] as $rec) {
                try {
                    $validDns[] = CloudflareDnsService::validateRecord($rec);
                } catch (\Throwable) {
                    // skip non-standard BIND line
                }
            }
            if ($validDns !== []) {
                $diff = CloudflareDnsService::computeDiff('mig_zone_' . $tenantSlug, [], $validDns, false);
                $dnsDiffHash = $diff['diff_hash'];
            }

            $importedCounts = [
                'tenant_slug' => $tenantSlug,
                'files_copied' => $copiedFiles,
                'domains' => $importedDomains,
                'databases_staged' => count($plan['databases']),
                'mailboxes_staged' => count($plan['mailboxes']),
                'dns_records_planned' => count($validDns),
                'dns_diff_hash' => $dnsDiffHash,
                'stripped_suid_count' => $extractMeta['stripped_suid_count'],
            ];

            $job['status'] = 'imported';
            $job['imported_at'] = gmdate('c');
            $job['imported_counts'] = $importedCounts;
            $job['broker_status'] = $brokerResult['status'] ?? 'staged';
            $this->saveJob($job, false);

            $this->audit?->record([
                'actor' => $actor,
                'action' => 'migration.import',
                'target' => (string)$job['source_panel'] . ':' . $tenantSlug,
                'diff' => [
                    'job_id' => $jobId,
                    'source_panel' => (string)$job['source_panel'],
                    'archive_sha256' => $liveSha,
                    'imported_counts' => $importedCounts,
                    'warnings_count' => count((array)($job['warnings'] ?? [])),
                ],
                'syntax_check' => 'pass',
                'exit_code' => 0,
                'trace_id' => $traceId,
                'tier' => 2,
            ]);

            unset($job['archive_path']);
            return $job;
        } finally {
            $this->removeDir($stageDir);
        }
    }

    private function selectParser(string $stageDir, ?string $hint): ArchiveParserInterface
    {
        $h = $hint !== null ? strtolower(trim($hint)) : '';
        if ($h !== '' && $h !== 'auto') {
            foreach ($this->parsers as $p) {
                if ($p->panelType() === $h) {
                    return $p;
                }
            }
            throw new InvalidArgumentException("Unsupported source panel type '{$hint}'.");
        }
        foreach ($this->parsers as $p) {
            if ($p->canParse($stageDir)) {
                return $p;
            }
        }
        throw new InvalidArgumentException('Unable to auto-detect backup archive format (expected cPanel, DirectAdmin, or Plesk).');
    }

    private function copyDirSafely(string $src, string $dest, string $destRoot): int
    {
        $count = 0;
        foreach ((array)@scandir($src) as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            $s = $src . DIRECTORY_SEPARATOR . $name;
            if (is_link($s)) {
                continue;
            }
            $d = $dest . DIRECTORY_SEPARATOR . $name;
            if (is_dir($s)) {
                if (!is_dir($d)) {
                    @mkdir($d, 0750, true);
                }
                $count += $this->copyDirSafely($s, $d, $destRoot);
            } elseif (is_file($s)) {
                $parentReal = realpath(dirname($d));
                if ($parentReal !== false && ($parentReal === $destRoot || str_starts_with($parentReal, $destRoot . DIRECTORY_SEPARATOR))) {
                    @copy($s, $d);
                    $mode = ((int)(@fileperms($s) ?: 0644) & 0755) | 0400;
                    @chmod($d, $mode);
                    $count++;
                }
            }
        }
        return $count;
    }

    private function ensurePrivateDir(string $dir): void
    {
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach ((array)@scandir($dir) as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $full = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_dir($full) && !is_link($full)) {
                $this->removeDir($full);
            } else {
                @unlink($full);
            }
        }
        @rmdir($dir);
    }

    /** @param array<string, mixed> $job */
    private function saveJob(array $job, bool $isInsert): void
    {
        if ($this->useMongo()) {
            $clean = $job;
            unset($clean['_id']);
            if ($isInsert) {
                $this->panelDb->getConnection()->mongoInsert(self::COLLECTION, $clean);
            } else {
                $this->panelDb->getConnection()->mongoUpdate(self::COLLECTION, ['id' => $clean['id']], ['$set' => $clean]);
            }
            return;
        }
        $all = $this->readJson($this->fallbackFile);
        if ($isInsert) {
            $all[] = $job;
        } else {
            foreach ($all as &$row) {
                if (($row['id'] ?? '') === $job['id']) {
                    $row = $job;
                    break;
                }
            }
            unset($row);
        }
        $this->ensurePrivateDir(dirname($this->fallbackFile));
        file_put_contents($this->fallbackFile, (string)json_encode($all, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), LOCK_EX);
        @chmod($this->fallbackFile, 0600);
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
        $decoded = json_decode((string)@file_get_contents($file), true);
        return is_array($decoded) ? array_values($decoded) : [];
    }
}
