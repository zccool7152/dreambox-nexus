<?php
declare(strict_types=1);

namespace Nexus\Panel\DevTools;

use InvalidArgumentException;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\Broker\BrokerClient;
use Nexus\Panel\PanelDatabase;
use Nexus\Panel\WebServer\VhostTemplateEngine;
use RuntimeException;

/**
 * DBPanel One-Click Staging / Site Cloning & Promote-to-Production Service
 */
class StagingService
{
    public const COLLECTION = 'panel_staging_envs';

    private ?PanelDatabase $panelDb;
    private BrokerClient $broker;
    private ?AuditLedger $audit;
    private string $fallbackFile;

    public function __construct(
        ?PanelDatabase $panelDb,
        BrokerClient $broker,
        ?AuditLedger $audit = null,
        ?string $fallbackFile = null
    ) {
        $this->panelDb = $panelDb;
        $this->broker = $broker;
        $this->audit = $audit;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 3) . '/storage/app/private/panel/staging_envs.json');
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createStaging(array $input, string $actor, string $traceId = '', ?callable $cloneFn = null): array
    {
        $tenantSlug = strtolower(trim((string)($input['tenant_slug'] ?? '')));
        $sourceDomain = strtolower(trim((string)($input['source_domain'] ?? '')));
        $stagingDomain = strtolower(trim((string)($input['staging_domain'] ?? '')));
        $mode = strtolower(trim((string)($input['mode'] ?? 'static')));
        $dryRun = !empty($input['dry_run']);

        if (preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }
        if (preg_match(VhostTemplateEngine::FQDN_PATTERN, $sourceDomain) !== 1 || in_array($sourceDomain, VhostTemplateEngine::RESERVED_DOMAINS, true)) {
            throw new InvalidArgumentException("Invalid or reserved source_domain '{$sourceDomain}'.");
        }
        if (preg_match(VhostTemplateEngine::FQDN_PATTERN, $stagingDomain) !== 1 || in_array($stagingDomain, VhostTemplateEngine::RESERVED_DOMAINS, true)) {
            throw new InvalidArgumentException("Invalid or reserved staging_domain '{$stagingDomain}'.");
        }
        if ($sourceDomain === $stagingDomain) {
            throw new InvalidArgumentException('staging_domain must differ from source_domain.');
        }

        $tenantRoot = '/srv/tenants/' . $tenantSlug;
        $sourcePath = rtrim(trim((string)($input['source_path'] ?? ($tenantRoot . '/public'))), '/');
        $stagingPath = rtrim(trim((string)($input['staging_path'] ?? ($tenantRoot . '/staging-' . str_replace('.', '-', $stagingDomain)))), '/');
        if (str_contains($sourcePath, '..') || !str_starts_with($sourcePath, $tenantRoot . '/')) {
            throw new InvalidArgumentException("source_path must reside strictly under {$tenantRoot}/.");
        }
        if (str_contains($stagingPath, '..') || !str_starts_with($stagingPath, $tenantRoot . '/')) {
            throw new InvalidArgumentException("staging_path must reside strictly under {$tenantRoot}/.");
        }

        $sourceDb = trim((string)($input['source_db'] ?? ''));
        $stagingDb = trim((string)($input['staging_db'] ?? ''));
        if ($sourceDb !== '' && preg_match('/^[a-z][a-z0-9_]{2,48}$/', $sourceDb) !== 1) {
            throw new InvalidArgumentException("Invalid source_db '{$sourceDb}'.");
        }
        if ($stagingDb !== '' && preg_match('/^[a-z][a-z0-9_]{2,48}$/', $stagingDb) !== 1) {
            throw new InvalidArgumentException("Invalid staging_db '{$stagingDb}'.");
        }

        $spec = [
            'domain' => $stagingDomain,
            'tenant_slug' => $tenantSlug,
            'mode' => in_array($mode, VhostTemplateEngine::VALID_MODES, true) ? $mode : 'static',
            'docroot' => $stagingPath,
            'tls_mode' => 'http_only',
        ];
        if ($mode === 'reverse_proxy') {
            $spec['upstream_port'] = (int)($input['upstream_port'] ?? 8080);
            unset($spec['docroot']);
        }
        $rendered = VhostTemplateEngine::render($spec);

        if ($cloneFn !== null) {
            $cloneFn($sourcePath, $stagingPath, $sourceDb, $stagingDb);
        }

        $rpcParams = $rendered['spec'];
        $rpcParams['dry_run'] = $dryRun;
        foreach ($rpcParams as $k => $v) {
            if ($v === null) {
                unset($rpcParams[$k]);
            }
        }
        $this->broker->call('reload_vhost', $rpcParams, $actor, $traceId);

        $now = gmdate('c');
        $record = [
            'id' => 'stg_' . bin2hex(random_bytes(8)),
            'tenant_slug' => $tenantSlug,
            'source_domain' => $sourceDomain,
            'staging_domain' => $stagingDomain,
            'source_path' => $sourcePath,
            'staging_path' => $stagingPath,
            'source_db' => $sourceDb !== '' ? $sourceDb : null,
            'staging_db' => $stagingDb !== '' ? $stagingDb : null,
            'mode' => $rendered['spec']['mode'],
            'vhost_diff_hash' => $rendered['diff_hash'],
            'status' => 'active',
            'created_by' => $actor,
            'created_at' => $now,
            'updated_at' => $now,
            'promoted_at' => null,
        ];

        $this->persist($record);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'devtools.staging.create',
            'target' => "staging:{$stagingDomain}",
            'diff_hash' => $rendered['diff_hash'],
            'diff' => ['source_domain' => $sourceDomain, 'staging_domain' => $stagingDomain, 'dry_run' => $dryRun],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return $record;
    }

    /**
     * @return array<string, mixed>
     */
    public function promoteToProduction(string $stagingId, string $actor, string $traceId = '', ?callable $promoteFn = null): array
    {
        $record = $this->findById($stagingId);
        if ($record === null) {
            throw new RuntimeException("Staging environment '{$stagingId}' not found.", 404);
        }
        if ($promoteFn !== null) {
            $promoteFn($record);
        }

        $record['status'] = 'promoted';
        $record['promoted_at'] = gmdate('c');
        $record['updated_at'] = gmdate('c');
        $this->persist($record);

        $diffHash = AuditLedger::computeDiffHash(['staging_id' => $stagingId, 'from' => $record['staging_domain'], 'to' => $record['source_domain']]);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'devtools.staging.promote',
            'target' => 'staging:' . (string)$record['staging_domain'],
            'diff_hash' => $diffHash,
            'diff' => ['source_domain' => $record['source_domain'], 'staging_domain' => $record['staging_domain']],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return $record;
    }

    /** @return array<string, mixed>|null */
    public function findById(string $id): ?array
    {
        $id = trim($id);
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['id' => $id]);
            if ($doc !== null) {
                unset($doc['_id']);
                return $doc;
            }
            return null;
        }
        foreach ($this->readAll() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $row;
            }
        }
        return null;
    }

    /** @return list<array<string, mixed>> */
    public function listAll(?string $tenantSlug = null): array
    {
        if ($this->useMongo()) {
            $filter = ($tenantSlug !== null && $tenantSlug !== '') ? ['tenant_slug' => $tenantSlug] : [];
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['created_at' => -1]]);
            return array_map(static function (array $d): array {
                unset($d['_id']);
                return $d;
            }, $docs);
        }
        $all = $this->readAll();
        if ($tenantSlug !== null && $tenantSlug !== '') {
            return array_values(array_filter($all, static fn (array $r): bool => ($r['tenant_slug'] ?? '') === $tenantSlug));
        }
        return $all;
    }

    /** @param array<string, mixed> $record */
    private function persist(array $record): void
    {
        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoUpdate(self::COLLECTION, ['id' => $record['id']], ['$set' => $record], ['upsert' => true]);
            return;
        }
        $all = $this->readAll();
        $found = false;
        foreach ($all as &$row) {
            if (($row['id'] ?? '') === $record['id']) {
                $row = $record;
                $found = true;
                break;
            }
        }
        unset($row);
        if (!$found) {
            $all[] = $record;
        }
        $dir = dirname($this->fallbackFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        file_put_contents($this->fallbackFile, (string)json_encode($all, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), LOCK_EX);
        @chmod($this->fallbackFile, 0600);
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /** @return list<array<string, mixed>> */
    private function readAll(): array
    {
        if (!is_file($this->fallbackFile)) {
            return [];
        }
        $d = json_decode((string)@file_get_contents($this->fallbackFile), true);
        return is_array($d) ? array_values($d) : [];
    }
}
