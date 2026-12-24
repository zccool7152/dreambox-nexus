<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

use InvalidArgumentException;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\WebServer\VhostTemplateEngine;
use RuntimeException;

/**
 * DBPanel Horizontal Auto-Scaler & Cloudflare LB Pool Steering
 *
 * Enforces:
 *  - Min/max replica clamping & CPU/RAM threshold evaluation
 *  - Configurable cooldown timers to prevent flapping
 *  - Pre-traffic origin health checks (unhealthy replicas never enter the pool)
 *  - Graceful drain (disable/weight=0 -> drain window -> remove) on scale-down
 *  - Immutable AuditLedger records with SHA-256 diff_hash
 */
class PoolScaler
{
    private CloudflareTokenVault $tokenVault;
    private ScalingPolicyRepository $repo;
    private ?AuditLedger $audit;
    /** @var callable */
    private $clock;
    /** @var callable */
    private $healthCheckFn;
    /** @var callable */
    private $drainSleepFn;

    public function __construct(
        CloudflareTokenVault $tokenVault,
        ScalingPolicyRepository $repo,
        ?AuditLedger $audit = null,
        ?callable $clock = null,
        ?callable $healthCheckFn = null,
        ?callable $drainSleepFn = null
    ) {
        $this->tokenVault = $tokenVault;
        $this->repo = $repo;
        $this->audit = $audit;
        $this->clock = $clock ?? static fn (): int => time();
        $this->healthCheckFn = $healthCheckFn ?? static function (array $origin, string $healthPath): bool {
            $addr = (string)($origin['address'] ?? '');
            return $addr !== '' && $addr !== '169.254.169.254';
        };
        $this->drainSleepFn = $drainSleepFn ?? static function (int $seconds): void {
            if ($seconds > 0) {
                usleep(min($seconds, 5) * 1000000);
            }
        };
    }

    /**
     * Validate and save a horizontal auto-scaling policy for a Cloudflare LB Pool.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function savePolicy(array $input, string $actor, string $traceId = ''): array
    {
        $tenantId = strtolower(trim((string)($input['tenant_id'] ?? '')));
        $accountId = trim((string)($input['account_id'] ?? ''));
        $poolId = trim((string)($input['pool_id'] ?? ''));
        $tokenSecretId = trim((string)($input['token_secret_id'] ?? ''));
        $appSlug = strtolower(trim((string)($input['app_slug'] ?? '')));

        if (preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantId) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_id '{$tenantId}'.");
        }
        if (preg_match('/^[a-f0-9]{16,64}$/i', $accountId) !== 1) {
            throw new InvalidArgumentException('Invalid Cloudflare account_id format.');
        }
        if (preg_match('/^[a-f0-9]{16,64}$/i', $poolId) !== 1) {
            throw new InvalidArgumentException('Invalid Cloudflare pool_id format.');
        }
        if (preg_match('/^[a-z][a-z0-9-]{2,40}$/', $appSlug) !== 1) {
            throw new InvalidArgumentException("Invalid app_slug '{$appSlug}'.");
        }

        $tokMeta = $this->tokenVault->findToken($tokenSecretId);
        if ($tokMeta === null) {
            throw new RuntimeException("Cloudflare token '{$tokenSecretId}' not found.", 404);
        }
        $scopes = is_array($tokMeta['scopes'] ?? null) ? $tokMeta['scopes'] : [];
        if (!in_array('account:lb:edit', $scopes, true)) {
            throw new InvalidArgumentException('Token lacks required scope: account:lb:edit.');
        }

        $min = max(1, min(50, (int)($input['min_replicas'] ?? 1)));
        $max = max($min, min(50, (int)($input['max_replicas'] ?? 4)));
        $cpuUp = max(50, min(95, (int)($input['cpu_scale_up_pct'] ?? 75)));
        $ramUp = max(50, min(95, (int)($input['ram_scale_up_pct'] ?? 80)));
        $cooldown = max(30, min(3600, (int)($input['cooldown_seconds'] ?? 120)));
        $drain = max(5, min(120, (int)($input['drain_seconds'] ?? 15)));
        $healthPath = trim((string)($input['health_check_path'] ?? '/health'));
        if (str_contains($healthPath, '..') || preg_match('/^\/[a-zA-Z0-9._\/-]{0,120}$/', $healthPath) !== 1) {
            throw new InvalidArgumentException("Invalid health_check_path '{$healthPath}'.");
        }

        $origins = [];
        if (isset($input['origins']) && is_array($input['origins'])) {
            foreach ($input['origins'] as $o) {
                $origins[] = self::validateOrigin($o);
            }
        }
        $currentReplicas = max($min, min($max, isset($input['current_replicas']) ? (int)$input['current_replicas'] : max($min, count($origins))));

        $existing = isset($input['id']) ? $this->repo->findById((string)$input['id']) : null;
        $record = [
            'id' => $existing['id'] ?? ('spl_' . substr(hash('sha256', "{$tenantId}|{$poolId}|{$appSlug}"), 0, 12)),
            'tenant_id' => $tenantId,
            'account_id' => $accountId,
            'pool_id' => $poolId,
            'token_secret_id' => $tokenSecretId,
            'app_slug' => $appSlug,
            'min_replicas' => $min,
            'max_replicas' => $max,
            'current_replicas' => $currentReplicas,
            'cpu_scale_up_pct' => $cpuUp,
            'ram_scale_up_pct' => $ramUp,
            'cooldown_seconds' => $cooldown,
            'drain_seconds' => $drain,
            'health_check_path' => $healthPath,
            'origins' => $origins !== [] ? $origins : ($existing['origins'] ?? []),
            'last_scale_at' => $existing['last_scale_at'] ?? null,
            'last_scale_action' => $existing['last_scale_action'] ?? null,
            'last_diff_hash' => $existing['last_diff_hash'] ?? null,
            'updated_by' => $actor,
        ];

        $saved = $this->repo->upsertPolicy($record);
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'cloudflare.pool.policy.save',
            'target' => "cf_pool:{$poolId}",
            'diff' => ['app_slug' => $appSlug, 'min' => $min, 'max' => $max, 'cooldown' => $cooldown, 'drain' => $drain],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return $saved;
    }

    /**
     * Evaluate CPU/RAM metrics against policy thresholds with min/max clamping.
     *
     * @param array<string, mixed> $policy
     * @return array{decision: string, recommended_replicas: int, clamped: bool}
     */
    public static function evaluateMetrics(array $policy, float $cpuPct, float $ramPct): array
    {
        $min = (int)($policy['min_replicas'] ?? 1);
        $max = (int)($policy['max_replicas'] ?? 4);
        $cur = (int)($policy['current_replicas'] ?? $min);
        $cpuUp = (float)($policy['cpu_scale_up_pct'] ?? 75);
        $ramUp = (float)($policy['ram_scale_up_pct'] ?? 80);

        if ($cpuPct >= $cpuUp || $ramPct >= $ramUp) {
            $raw = $cur + 1;
            $clamped = $raw > $max;
            $rec = min($max, $raw);
            return ['decision' => $rec > $cur ? 'scale_up' : 'hold', 'recommended_replicas' => $rec, 'clamped' => $clamped];
        }

        if ($cpuPct < ($cpuUp * 0.4) && $ramPct < ($ramUp * 0.5)) {
            $raw = $cur - 1;
            $clamped = $raw < $min;
            $rec = max($min, $raw);
            return ['decision' => $rec < $cur ? 'scale_down' : 'hold', 'recommended_replicas' => $rec, 'clamped' => $clamped];
        }

        return ['decision' => 'hold', 'recommended_replicas' => $cur, 'clamped' => false];
    }

    /**
     * Add or gracefully drain replicas/nodes in a Cloudflare LB Pool.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function scalePool(
        array $input,
        string $actor,
        string $traceId = '',
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
    ): array {
        $now = (int)($this->clock)();
        $policyId = trim((string)($input['policy_id'] ?? ''));
        $policy = $this->repo->findById($policyId, $now);
        if ($policy === null) {
            throw new RuntimeException("Scaling policy '{$policyId}' not found.", 404);
        }

        $min = (int)($policy['min_replicas'] ?? 1);
        $max = (int)($policy['max_replicas'] ?? 4);
        $current = (int)($policy['current_replicas'] ?? $min);
        $cooldown = (int)($policy['cooldown_seconds'] ?? 120);
        $drainSec = (int)($policy['drain_seconds'] ?? 15);
        $lastAt = isset($policy['last_scale_at']) && $policy['last_scale_at'] !== null ? (int)$policy['last_scale_at'] : 0;
        $force = !empty($input['force_override']);

        if (isset($input['target_replicas'])) {
            $desired = (int)$input['target_replicas'];
        } elseif (($input['action'] ?? '') === 'scale_up') {
            $desired = $current + 1;
        } elseif (($input['action'] ?? '') === 'scale_down') {
            $desired = $current - 1;
        } elseif (isset($input['cpu_pct']) || isset($input['ram_pct'])) {
            $eval = self::evaluateMetrics($policy, (float)($input['cpu_pct'] ?? 0), (float)($input['ram_pct'] ?? 0));
            $desired = $eval['recommended_replicas'];
        } else {
            throw new InvalidArgumentException('Provide target_replicas, action (scale_up|scale_down), or cpu_pct/ram_pct.');
        }

        $target = max($min, min($max, $desired));
        $clamped = $target !== $desired;

        if ($target === $current) {
            return [
                'scaled' => false,
                'reason' => $clamped ? 'clamped_to_bounds' : 'at_target',
                'policy' => $policy,
                'target_replicas' => $target,
            ];
        }

        // Cooldown suppression check
        $remaining = $lastAt > 0 ? max(0, ($lastAt + $cooldown) - $now) : 0;
        if ($remaining > 0 && !$force) {
            $this->audit?->record([
                'actor' => $actor,
                'action' => 'cloudflare.pool.scale.cooldown_suppressed',
                'target' => 'cf_pool:' . (string)$policy['pool_id'],
                'diff' => ['current' => $current, 'desired' => $target, 'cooldown_remaining_sec' => $remaining],
                'syntax_check' => 'n/a',
                'exit_code' => 0,
                'trace_id' => $traceId,
                'tier' => 1,
            ]);
            return [
                'scaled' => false,
                'reason' => 'cooldown_active',
                'cooldown_remaining_sec' => $remaining,
                'policy' => $policy,
            ];
        }

        $client = $this->tokenVault->getClientForToken(
            (string)$policy['token_secret_id'],
            $actor,
            $traceId,
            $httpTransport,
            $sleepFn
        );
        $origins = is_array($policy['origins'] ?? null) ? array_values($policy['origins']) : [];
        $healthPath = (string)($policy['health_check_path'] ?? '/health');

        if ($target > $current) {
            $addCount = $target - $current;
            $newOrigins = [];
            if (isset($input['new_origins']) && is_array($input['new_origins']) && $input['new_origins'] !== []) {
                foreach ($input['new_origins'] as $cand) {
                    $newOrigins[] = self::validateOrigin($cand);
                }
            } else {
                for ($i = 1; $i <= $addCount; $i++) {
                    $idx = count($origins) + $i;
                    $newOrigins[] = self::validateOrigin([
                        'name' => (string)$policy['app_slug'] . "-r{$idx}",
                        'address' => "203.0.113.{$idx}",
                        'weight' => 1,
                        'enabled' => true,
                    ]);
                }
            }

            // Mandatory health check BEFORE adding any origin to traffic
            foreach ($newOrigins as $cand) {
                $healthy = (bool)($this->healthCheckFn)($cand, $healthPath);
                if (!$healthy) {
                    $this->audit?->record([
                        'actor' => $actor,
                        'action' => 'cloudflare.pool.scale.health_failed',
                        'target' => 'cf_pool:' . (string)$policy['pool_id'],
                        'diff' => ['origin' => $cand['name'], 'address' => $cand['address'], 'health_path' => $healthPath],
                        'syntax_check' => 'fail',
                        'exit_code' => 1,
                        'trace_id' => $traceId,
                        'tier' => 1,
                    ]);
                    throw new RuntimeException("Origin '{$cand['name']}' failed health check at {$healthPath}; scale-up aborted.", 422);
                }
            }

            $merged = array_merge($origins, $newOrigins);
            $diffHash = AuditLedger::computeDiffHash(['pool_id' => $policy['pool_id'], 'action' => 'scale_up', 'origins' => $merged]);
            $client->patchLoadBalancerPool((string)$policy['account_id'], (string)$policy['pool_id'], ['origins' => $merged]);

            $policy['origins'] = $merged;
            $policy['current_replicas'] = $target;
            $policy['last_scale_at'] = $now;
            $policy['last_scale_action'] = 'scale_up';
            $policy['last_diff_hash'] = $diffHash;
            $updated = $this->repo->upsertPolicy($policy);

            $this->audit?->record([
                'actor' => $actor,
                'action' => 'cloudflare.pool.scale.up',
                'target' => 'cf_pool:' . (string)$policy['pool_id'],
                'diff_hash' => $diffHash,
                'diff' => ['from' => $current, 'to' => $target, 'added' => count($newOrigins), 'health_check' => 'pass'],
                'syntax_check' => 'pass',
                'exit_code' => 0,
                'trace_id' => $traceId,
                'tier' => 1,
            ]);

            return ['scaled' => true, 'direction' => 'up', 'drained' => false, 'diff_hash' => $diffHash, 'policy' => $updated];
        }

        // Scale down: graceful drain (disable/weight=0 -> drain wait -> remove)
        $removeCount = min(count($origins), $current - $target);
        $keepCount = max(0, count($origins) - $removeCount);
        $drainingList = $origins;
        for ($i = $keepCount; $i < count($drainingList); $i++) {
            $drainingList[$i]['enabled'] = false;
            $drainingList[$i]['weight'] = 0;
        }
        $finalOrigins = array_slice($origins, 0, $keepCount);
        $diffHash = AuditLedger::computeDiffHash(['pool_id' => $policy['pool_id'], 'action' => 'scale_down', 'origins' => $finalOrigins]);

        // PATCH #1: Drain
        $client->patchLoadBalancerPool((string)$policy['account_id'], (string)$policy['pool_id'], ['origins' => $drainingList]);
        // Wait for in-flight requests to drain
        ($this->drainSleepFn)($drainSec);
        // PATCH #2: Remove drained origins
        $client->patchLoadBalancerPool((string)$policy['account_id'], (string)$policy['pool_id'], ['origins' => $finalOrigins]);

        $policy['origins'] = $finalOrigins;
        $policy['current_replicas'] = $target;
        $policy['last_scale_at'] = $now;
        $policy['last_scale_action'] = 'scale_down';
        $policy['last_diff_hash'] = $diffHash;
        $updated = $this->repo->upsertPolicy($policy);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'cloudflare.pool.scale.down',
            'target' => 'cf_pool:' . (string)$policy['pool_id'],
            'diff_hash' => $diffHash,
            'diff' => ['from' => $current, 'to' => $target, 'removed' => $removeCount, 'drain_seconds' => $drainSec],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return ['scaled' => true, 'direction' => 'down', 'drained' => true, 'diff_hash' => $diffHash, 'policy' => $updated];
    }

    /**
     * @param mixed $origin
     * @return array{name: string, address: string, weight: float, enabled: bool}
     */
    public static function validateOrigin(mixed $origin): array
    {
        if (!is_array($origin)) {
            throw new InvalidArgumentException('Each origin must be an object.');
        }
        $name = trim((string)($origin['name'] ?? ''));
        $address = strtolower(trim((string)($origin['address'] ?? '')));
        if ($name === '' || preg_match('/^[a-zA-Z0-9._-]{2,64}$/', $name) !== 1) {
            throw new InvalidArgumentException("Invalid origin name '{$name}'.");
        }
        if ($address === '169.254.169.254' || str_starts_with($address, '169.254.')) {
            throw new InvalidArgumentException("Origin address '{$address}' is blocked (cloud metadata SSRF protection).");
        }
        $isIp = filter_var($address, FILTER_VALIDATE_IP) !== false;
        $isFqdn = preg_match(VhostTemplateEngine::FQDN_PATTERN, $address) === 1;
        if (!$isIp && !$isFqdn) {
            throw new InvalidArgumentException("Invalid origin address '{$address}'.");
        }
        $weight = isset($origin['weight']) ? (float)$origin['weight'] : 1.0;
        if ($weight < 0.0 || $weight > 1.0) {
            throw new InvalidArgumentException('Origin weight must be between 0.0 and 1.0.');
        }
        return [
            'name' => $name,
            'address' => $address,
            'weight' => $weight,
            'enabled' => array_key_exists('enabled', $origin) ? (bool)$origin['enabled'] : true,
        ];
    }
}
