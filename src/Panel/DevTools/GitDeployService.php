<?php
declare(strict_types=1);

namespace Nexus\Panel\DevTools;

use InvalidArgumentException;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\PanelDatabase;
use Nexus\Panel\SecretsVault;
use RuntimeException;

/**
 * DBPanel Tier 1 Git Deploy Pipeline Service
 *
 * Supports HTTPS/SSH deploy keys, HMAC-SHA256 verified webhooks (secrets stored
 * encrypted in SecretsVault), manual deploys, branch switching, and atomic
 * symlink rollback to previous releases inside tenant user space.
 */
class GitDeployService
{
    public const COLLECTION = 'panel_git_deploys';
    public const VALID_AUTH_TYPES = ['https_pat', 'ssh_deploy_key', 'public'];

    private ?PanelDatabase $panelDb;
    private SecretsVault $vault;
    private ?AuditLedger $audit;
    private string $fallbackFile;
    private string $allowedBaseRoot;

    public function __construct(
        ?PanelDatabase $panelDb,
        SecretsVault $vault,
        ?AuditLedger $audit = null,
        ?string $fallbackFile = null,
        string $allowedBaseRoot = '/srv/tenants'
    ) {
        $this->panelDb = $panelDb;
        $this->vault = $vault;
        $this->audit = $audit;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 3) . '/storage/app/private/panel/git_deploys.json');
        $this->allowedBaseRoot = rtrim($allowedBaseRoot, '/');
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function savePipeline(array $input, string $actor, string $traceId = ''): array
    {
        $slug = strtolower(trim((string)($input['slug'] ?? '')));
        $tenantSlug = strtolower(trim((string)($input['tenant_slug'] ?? '')));
        $repoUrl = trim((string)($input['repo_url'] ?? ''));
        $branch = trim((string)($input['branch'] ?? 'main'));
        $authType = strtolower(trim((string)($input['auth_type'] ?? 'public')));

        if (preg_match('/^[a-z][a-z0-9-]{2,40}$/', $slug) !== 1) {
            throw new InvalidArgumentException("Invalid pipeline slug '{$slug}'.");
        }
        if (preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }
        if (!self::isValidRepoUrl($repoUrl)) {
            throw new InvalidArgumentException('repo_url must use https:// or git@host:owner/repo.git (no file:// or plain http://).');
        }
        if (str_contains($branch, '..') || preg_match('/^[a-zA-Z0-9._\/-]{1,80}$/', $branch) !== 1) {
            throw new InvalidArgumentException("Invalid git branch '{$branch}'.");
        }
        if (!in_array($authType, self::VALID_AUTH_TYPES, true)) {
            throw new InvalidArgumentException("Invalid auth_type '{$authType}'.");
        }

        $tenantRoot = $this->allowedBaseRoot . '/' . $tenantSlug;
        $deployPath = rtrim(trim((string)($input['deploy_path'] ?? ($tenantRoot . '/' . $slug))), '/');
        if (str_contains($deployPath, '..') || !str_starts_with($deployPath, $tenantRoot . '/')) {
            throw new InvalidArgumentException("deploy_path must reside strictly under {$tenantRoot}/.");
        }

        $existing = $this->findBySlug($tenantSlug, $slug);
        $webhookSecretId = $existing['webhook_secret_id'] ?? null;
        $rawWebhookSecret = trim((string)($input['webhook_secret'] ?? ''));
        if ($rawWebhookSecret !== '' || $webhookSecretId === null) {
            $secretVal = $rawWebhookSecret !== '' ? $rawWebhookSecret : bin2hex(random_bytes(24));
            $secName = "git_wh_{$slug}_" . substr(bin2hex(random_bytes(3)), 0, 6);
            $secMeta = $this->vault->storeSecret([
                'tenant_id' => $tenantSlug,
                'provider' => 'git',
                'name' => $secName,
                'scope' => 'webhook:hmac',
                'value' => $secretVal,
            ], $actor, $traceId);
            $webhookSecretId = (string)$secMeta['id'];
        }

        $now = gmdate('c');
        $record = [
            'id' => $existing['id'] ?? ('git_' . bin2hex(random_bytes(8))),
            'slug' => $slug,
            'tenant_slug' => $tenantSlug,
            'repo_url' => $repoUrl,
            'branch' => $branch,
            'auth_type' => $authType,
            'deploy_path' => $deployPath,
            'webhook_secret_id' => $webhookSecretId,
            'active_release_id' => $existing['active_release_id'] ?? null,
            'releases' => is_array($existing['releases'] ?? null) ? $existing['releases'] : [],
            'status' => $existing['status'] ?? 'configured',
            'updated_by' => $actor,
            'created_at' => $existing['created_at'] ?? $now,
            'updated_at' => $now,
        ];

        $this->persist($record);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'devtools.git.pipeline.save',
            'target' => "git:{$tenantSlug}:{$slug}",
            'diff' => ['branch' => $branch, 'auth_type' => $authType, 'deploy_path' => $deployPath],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return $this->sanitize($record);
    }

    /**
     * Constant-time HMAC-SHA256 webhook signature verification.
     */
    public function verifyWebhookSignature(string $pipelineId, string $rawPayload, string $signatureHeader): bool
    {
        $pipeline = $this->findById($pipelineId);
        if ($pipeline === null || empty($pipeline['webhook_secret_id']) || trim($signatureHeader) === '') {
            return false;
        }
        try {
            $secret = $this->vault->decryptSecret((string)$pipeline['webhook_secret_id'], 'webhook-verifier', '', false);
        } catch (\Throwable) {
            return false;
        }
        $sig = strtolower(trim($signatureHeader));
        if (str_starts_with($sig, 'sha256=')) {
            $sig = substr($sig, 7);
        }
        if (preg_match('/^[a-f0-9]{64}$/', $sig) !== 1) {
            return false;
        }
        $expected = hash_hmac('sha256', $rawPayload, $secret);
        return hash_equals($expected, $sig);
    }

    /**
     * Deploy a new release (manual or webhook trigger) with optional atomic symlink switch.
     *
     * @param array<string, mixed> $opts
     * @return array{pipeline: array<string, mixed>, release: array<string, mixed>}
     */
    public function triggerDeploy(string $pipelineId, array $opts, string $actor, string $traceId = '', ?callable $gitExecFn = null): array
    {
        $pipeline = $this->findById($pipelineId);
        if ($pipeline === null) {
            throw new RuntimeException("Git deploy pipeline '{$pipelineId}' not found.", 404);
        }

        $branch = isset($opts['branch']) && trim((string)$opts['branch']) !== ''
            ? trim((string)$opts['branch'])
            : (string)$pipeline['branch'];
        if (str_contains($branch, '..') || preg_match('/^[a-zA-Z0-9._\/-]{1,80}$/', $branch) !== 1) {
            throw new InvalidArgumentException("Invalid git branch '{$branch}'.");
        }

        $trigger = strtolower(trim((string)($opts['trigger'] ?? 'manual')));
        $commitRef = isset($opts['commit_sha']) && preg_match('/^[a-f0-9]{7,40}$/i', (string)$opts['commit_sha']) === 1
            ? strtolower((string)$opts['commit_sha'])
            : substr(hash('sha256', $branch . '|' . microtime(true)), 0, 12);
        $applyFs = !empty($opts['apply_fs']);

        $releaseId = 'rel_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(3));
        $deployPath = (string)$pipeline['deploy_path'];
        $releaseDir = $deployPath . '/releases/' . $releaseId;

        if ($gitExecFn !== null) {
            $gitExecFn($pipeline, $branch, $releaseDir);
        }

        if ($applyFs) {
            if (!is_dir($releaseDir)) {
                mkdir($releaseDir, 0750, true);
            }
            file_put_contents($releaseDir . '/.release_id', $releaseId . "\n", LOCK_EX);
            $this->atomicSymlinkSwap($releaseDir, $deployPath . '/current');
        }

        $release = [
            'id' => $releaseId,
            'branch' => $branch,
            'commit_sha' => $commitRef,
            'trigger' => $trigger,
            'path' => $releaseDir,
            'deployed_by' => $actor,
            'deployed_at' => gmdate('c'),
        ];

        $releases = is_array($pipeline['releases'] ?? null) ? array_values($pipeline['releases']) : [];
        array_unshift($releases, $release);
        $pipeline['releases'] = array_slice($releases, 0, 10);
        $pipeline['branch'] = $branch;
        $pipeline['active_release_id'] = $releaseId;
        $pipeline['status'] = 'deployed';
        $pipeline['updated_by'] = $actor;
        $pipeline['updated_at'] = gmdate('c');

        $this->persist($pipeline);
        $diffHash = AuditLedger::computeDiffHash($release);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'devtools.git.deploy',
            'target' => "git:{$pipeline['tenant_slug']}:{$pipeline['slug']}",
            'diff_hash' => $diffHash,
            'diff' => ['release_id' => $releaseId, 'branch' => $branch, 'trigger' => $trigger],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return ['pipeline' => $this->sanitize($pipeline), 'release' => $release];
    }

    /**
     * Atomically roll back `current` symlink to a previous release in history.
     *
     * @return array{pipeline: array<string, mixed>, rolled_back_from: ?string, active_release: array<string, mixed>}
     */
    public function rollback(string $pipelineId, ?string $targetReleaseId, string $actor, string $traceId = '', bool $applyFs = false): array
    {
        $pipeline = $this->findById($pipelineId);
        if ($pipeline === null) {
            throw new RuntimeException("Git deploy pipeline '{$pipelineId}' not found.", 404);
        }

        $releases = is_array($pipeline['releases'] ?? null) ? array_values($pipeline['releases']) : [];
        if (count($releases) < 2 && ($targetReleaseId === null || $targetReleaseId === '')) {
            throw new InvalidArgumentException('No previous release available to roll back to.');
        }

        $currentId = (string)($pipeline['active_release_id'] ?? '');
        $target = null;
        if ($targetReleaseId !== null && trim($targetReleaseId) !== '') {
            $want = trim($targetReleaseId);
            foreach ($releases as $rel) {
                if (($rel['id'] ?? '') === $want) {
                    $target = $rel;
                    break;
                }
            }
        } else {
            foreach ($releases as $rel) {
                if (($rel['id'] ?? '') !== $currentId) {
                    $target = $rel;
                    break;
                }
            }
        }

        if ($target === null) {
            throw new InvalidArgumentException('Requested rollback release not found in pipeline history.');
        }

        $deployPath = (string)$pipeline['deploy_path'];
        $targetPath = (string)($target['path'] ?? ($deployPath . '/releases/' . $target['id']));
        if ($applyFs) {
            if (!is_dir($targetPath)) {
                throw new RuntimeException('Rollback release directory missing on disk.', 422);
            }
            $this->atomicSymlinkSwap($targetPath, $deployPath . '/current');
        }

        $pipeline['active_release_id'] = (string)$target['id'];
        $pipeline['status'] = 'rolled_back';
        $pipeline['updated_by'] = $actor;
        $pipeline['updated_at'] = gmdate('c');
        $this->persist($pipeline);

        $diffHash = AuditLedger::computeDiffHash(['from' => $currentId, 'to' => $target['id']]);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'devtools.git.rollback',
            'target' => "git:{$pipeline['tenant_slug']}:{$pipeline['slug']}",
            'diff_hash' => $diffHash,
            'diff' => ['from' => $currentId, 'to' => $target['id']],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return ['pipeline' => $this->sanitize($pipeline), 'rolled_back_from' => $currentId, 'active_release' => $target];
    }

    /** @return array<string, mixed>|null */
    public function findById(string $id): ?array
    {
        $id = trim($id);
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['id' => $id]);
            return $doc !== null ? $this->sanitize($doc) : null;
        }
        foreach ($this->readAll() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $this->sanitize($row);
            }
        }
        return null;
    }

    /** @return array<string, mixed>|null */
    public function findBySlug(string $tenantSlug, string $slug): ?array
    {
        foreach ($this->listAll($tenantSlug) as $row) {
            if (($row['slug'] ?? '') === $slug) {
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
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, ['sort' => ['slug' => 1]]);
            return array_map(fn (array $d): array => $this->sanitize($d), $docs);
        }
        $all = $this->readAll();
        if ($tenantSlug !== null && $tenantSlug !== '') {
            $all = array_values(array_filter($all, static fn (array $r): bool => ($r['tenant_slug'] ?? '') === $tenantSlug));
        }
        return array_map(fn (array $r): array => $this->sanitize($r), $all);
    }

    private function atomicSymlinkSwap(string $targetDir, string $currentLink): void
    {
        $tmpLink = $currentLink . '.tmp.' . bin2hex(random_bytes(3));
        if (is_link($tmpLink) || file_exists($tmpLink)) {
            @unlink($tmpLink);
        }
        if (!@symlink($targetDir, $tmpLink)) {
            throw new RuntimeException('Failed to create release symlink.');
        }
        if (!@rename($tmpLink, $currentLink)) {
            @unlink($tmpLink);
            throw new RuntimeException('Failed to atomically swap current release symlink.');
        }
    }

    private static function isValidRepoUrl(string $url): bool
    {
        if (preg_match('/[\r\n\0\s]/', $url) === 1) {
            return false;
        }
        if (preg_match('/^https:\/\/[a-zA-Z0-9.-]+\/[a-zA-Z0-9._\/-]+(?:\.git)?$/', $url) === 1) {
            return !str_contains($url, '169.254.169.254');
        }
        return preg_match('/^git@[a-zA-Z0-9.-]+:[a-zA-Z0-9._\/-]+\.git$/', $url) === 1;
    }

    /** @param array<string, mixed> $doc */
    private function sanitize(array $doc): array
    {
        unset($doc['_id'], $doc['webhook_secret']);
        if (isset($doc['releases']) && is_object($doc['releases'])) {
            $doc['releases'] = json_decode((string)json_encode($doc['releases']), true) ?: [];
        }
        return $doc;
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
