<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

use InvalidArgumentException;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\WebServer\VhostTemplateEngine;
use RuntimeException;

/**
 * DBPanel Idempotent Cloudflare DNS Reconciliation Engine
 *
 * Computes deterministic create/update/delete diff plans with SHA-256 diff_hash,
 * protects against accidental zone wipes and bulk deletes, supports DDNS A/AAAA
 * updates, and records every applied reconciliation in AuditLedger.
 */
class CloudflareDnsService
{
    /** @var list<string> */
    public const VALID_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA'];
    /** @var list<string> */
    public const PROXYABLE_TYPES = ['A', 'AAAA', 'CNAME'];
    /** RFC 8552 underscore labels allowed for TXT (DKIM/DMARC), SRV, CNAME, CAA. */
    public const UNDERSCORE_DNS_NAME_PATTERN = '/^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$/';
    public const DEFAULT_MAX_BULK_DELETE = 10;
    public const HARD_MAX_BULK_DELETE = 25;

    private CloudflareTokenVault $tokenVault;
    private CloudflareDnsRepository $repo;
    private ?AuditLedger $audit;

    public function __construct(
        CloudflareTokenVault $tokenVault,
        CloudflareDnsRepository $repo,
        ?AuditLedger $audit = null
    ) {
        $this->tokenVault = $tokenVault;
        $this->repo = $repo;
        $this->audit = $audit;
    }

    /**
     * Validate and canonically normalize a single DNS record specification.
     *
     * @param array<string, mixed> $rec
     * @return array{type: string, name: string, content: string, ttl: int, proxied: bool, priority: ?int, comment: string}
     */
    public static function validateRecord(array $rec): array
    {
        $type = strtoupper(trim((string)($rec['type'] ?? '')));
        if (!in_array($type, self::VALID_TYPES, true)) {
            throw new InvalidArgumentException("Unsupported DNS record type '{$type}'. Allowed: " . implode(', ', self::VALID_TYPES) . '.');
        }

        $name = rtrim(strtolower(trim((string)($rec['name'] ?? ''))), '.');
        $namePattern = in_array($type, ['TXT', 'SRV', 'CNAME', 'CAA'], true)
            ? self::UNDERSCORE_DNS_NAME_PATTERN
            : VhostTemplateEngine::FQDN_PATTERN;
        if ($name === '' || preg_match('/[\r\n\0]/', $name) === 1 || preg_match($namePattern, $name) !== 1) {
            throw new InvalidArgumentException("Invalid DNS record hostname '{$name}'.");
        }

        $content = trim((string)($rec['content'] ?? ''));
        if ($content === '' || preg_match('/[\r\n\0]/', $content) === 1) {
            throw new InvalidArgumentException("Invalid or empty content for {$type} record '{$name}'.");
        }

        $ttl = isset($rec['ttl']) ? (int)$rec['ttl'] : 1;
        if ($ttl !== 1 && ($ttl < 60 || $ttl > 86400)) {
            throw new InvalidArgumentException("Invalid TTL '{$ttl}'. Use 1 (Auto) or 60..86400 seconds.");
        }

        $proxied = in_array($type, self::PROXYABLE_TYPES, true) ? !empty($rec['proxied']) : false;
        $priority = isset($rec['priority']) && $rec['priority'] !== '' && $rec['priority'] !== null
            ? (int)$rec['priority']
            : null;
        $comment = substr(trim((string)($rec['comment'] ?? '')), 0, 100);

        switch ($type) {
            case 'A':
                if (filter_var($content, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                    throw new InvalidArgumentException("A record '{$name}' requires a valid IPv4 address.");
                }
                break;
            case 'AAAA':
                if (filter_var($content, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                    throw new InvalidArgumentException("AAAA record '{$name}' requires a valid IPv6 address.");
                }
                break;
            case 'CNAME':
            case 'MX':
                $content = rtrim(strtolower($content), '.');
                if (preg_match(VhostTemplateEngine::FQDN_PATTERN, $content) !== 1) {
                    throw new InvalidArgumentException("{$type} record '{$name}' requires a valid target FQDN.");
                }
                if ($type === 'MX') {
                    $priority = $priority ?? 10;
                    if ($priority < 0 || $priority > 65535) {
                        throw new InvalidArgumentException('MX priority must be between 0 and 65535.');
                    }
                }
                break;
            case 'TXT':
                if (strlen($content) > 2048) {
                    throw new InvalidArgumentException("TXT record '{$name}' exceeds 2048 bytes.");
                }
                break;
            case 'SRV':
                if (preg_match('/^\d+\s+\d+\s+\d+\s+(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$/i', $content) !== 1) {
                    throw new InvalidArgumentException("SRV record '{$name}' must match '<priority> <weight> <port> <target>'.");
                }
                break;
            case 'CAA':
                if (preg_match('/^(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\s+(?:issue|issuewild|iodef)\s+"[^"]{1,255}"$/i', $content) !== 1) {
                    throw new InvalidArgumentException("CAA record '{$name}' must match '<flags> <issue|issuewild|iodef> \"<value>\"'.");
                }
                break;
        }

        return [
            'type' => $type,
            'name' => $name,
            'content' => $content,
            'ttl' => $ttl,
            'proxied' => $proxied,
            'priority' => $type === 'MX' ? $priority : null,
            'comment' => $comment,
        ];
    }

    /**
     * Compute a deterministic, idempotent diff plan between remote and desired DNS records.
     *
     * @param list<array<string, mixed>> $remoteRecords
     * @param list<array<string, mixed>> $desiredRecords
     * @return array<string, mixed>
     */
    public static function computeDiff(
        string $zoneId,
        array $remoteRecords,
        array $desiredRecords,
        bool $prune = false,
        int $maxBulkDelete = self::DEFAULT_MAX_BULK_DELETE
    ): array {
        if ($prune && $desiredRecords === []) {
            throw new InvalidArgumentException('Refusing to prune zone with an empty desired record set (accidental zone wipe protection).');
        }

        $desired = [];
        foreach ($desiredRecords as $rec) {
            if (!is_array($rec)) {
                throw new InvalidArgumentException('Each desired DNS record must be an object.');
            }
            $desired[] = self::validateRecord($rec);
        }

        $remote = [];
        foreach ($remoteRecords as $r) {
            $type = strtoupper(trim((string)($r['type'] ?? '')));
            if (!in_array($type, self::VALID_TYPES, true)) {
                continue;
            }
            $name = rtrim(strtolower(trim((string)($r['name'] ?? ''))), '.');
            $content = trim((string)($r['content'] ?? ''));
            if ($type === 'CNAME' || $type === 'MX') {
                $content = rtrim(strtolower($content), '.');
            }
            $remote[] = [
                'id' => (string)($r['id'] ?? ''),
                'type' => $type,
                'name' => $name,
                'content' => $content,
                'ttl' => (int)($r['ttl'] ?? 1),
                'proxied' => in_array($type, self::PROXYABLE_TYPES, true) ? !empty($r['proxied']) : false,
                'priority' => $type === 'MX' ? (int)($r['priority'] ?? 10) : null,
            ];
        }

        $matchedRemote = [];
        $matchedDesired = [];
        $unchanged = [];
        $updates = [];

        // Pass 1: exact (type, name, content) match
        foreach ($desired as $dIdx => $dRec) {
            foreach ($remote as $rIdx => $rRec) {
                if (isset($matchedRemote[$rIdx])) {
                    continue;
                }
                if ($rRec['type'] === $dRec['type'] && $rRec['name'] === $dRec['name'] && $rRec['content'] === $dRec['content']) {
                    $matchedRemote[$rIdx] = true;
                    $matchedDesired[$dIdx] = true;
                    if (
                        $rRec['ttl'] === $dRec['ttl']
                        && $rRec['proxied'] === $dRec['proxied']
                        && $rRec['priority'] === $dRec['priority']
                    ) {
                        $unchanged[] = ['id' => $rRec['id'], 'record' => $dRec];
                    } else {
                        $updates[] = ['id' => $rRec['id'], 'before' => $rRec, 'after' => $dRec];
                    }
                    break;
                }
            }
        }

        // Pass 2: 1-to-1 in-place update by (type, name) for clean IP/target changes (DDNS)
        $unmatchedDesiredByKey = [];
        foreach ($desired as $dIdx => $dRec) {
            if (isset($matchedDesired[$dIdx])) {
                continue;
            }
            $k = $dRec['type'] . '|' . $dRec['name'];
            $unmatchedDesiredByKey[$k][] = $dIdx;
        }
        $unmatchedRemoteByKey = [];
        foreach ($remote as $rIdx => $rRec) {
            if (isset($matchedRemote[$rIdx])) {
                continue;
            }
            $k = $rRec['type'] . '|' . $rRec['name'];
            $unmatchedRemoteByKey[$k][] = $rIdx;
        }

        foreach ($unmatchedDesiredByKey as $k => $dIdxs) {
            $rIdxs = $unmatchedRemoteByKey[$k] ?? [];
            if (count($dIdxs) === 1 && count($rIdxs) === 1) {
                $dIdx = $dIdxs[0];
                $rIdx = $rIdxs[0];
                $matchedDesired[$dIdx] = true;
                $matchedRemote[$rIdx] = true;
                $updates[] = [
                    'id' => $remote[$rIdx]['id'],
                    'before' => $remote[$rIdx],
                    'after' => $desired[$dIdx],
                ];
            }
        }

        $creates = [];
        foreach ($desired as $dIdx => $dRec) {
            if (!isset($matchedDesired[$dIdx])) {
                $creates[] = $dRec;
            }
        }

        $deletes = [];
        if ($prune) {
            foreach ($remote as $rIdx => $rRec) {
                if (!isset($matchedRemote[$rIdx])) {
                    $deletes[] = $rRec;
                }
            }
            $cap = max(1, min($maxBulkDelete, self::HARD_MAX_BULK_DELETE));
            $deleteCount = count($deletes);
            if ($deleteCount > $cap) {
                throw new InvalidArgumentException("Bulk DNS delete safety cap exceeded ({$deleteCount} > {$cap}). Review and split deletions.");
            }
        }

        // Canonical deterministic ordering for stable diff_hash
        $sortKey = static fn (array $r): string => ($r['type'] ?? '') . '|' . ($r['name'] ?? '') . '|' . ($r['content'] ?? '');
        usort($creates, static fn (array $a, array $b): int => strcmp($sortKey($a), $sortKey($b)));
        usort($updates, static fn (array $a, array $b): int => strcmp($sortKey($a['after']), $sortKey($b['after'])));
        usort($deletes, static fn (array $a, array $b): int => strcmp($sortKey($a), $sortKey($b)));

        $diffHash = AuditLedger::computeDiffHash([
            'zone_id' => $zoneId,
            'create' => $creates,
            'update' => array_map(static fn (array $u): array => ['id' => $u['id'], 'after' => $u['after']], $updates),
            'delete' => array_map(static fn (array $d): array => ['id' => $d['id'], 'type' => $d['type'], 'name' => $d['name'], 'content' => $d['content']], $deletes),
        ]);

        $totalChanges = count($creates) + count($updates) + count($deletes);

        return [
            'zone_id' => $zoneId,
            'diff_hash' => $diffHash,
            'create' => $creates,
            'update' => $updates,
            'delete' => $deletes,
            'unchanged' => $unchanged,
            'summary' => [
                'create' => count($creates),
                'update' => count($updates),
                'delete' => count($deletes),
                'unchanged' => count($unchanged),
                'total_changes' => $totalChanges,
            ],
            'changed' => $totalChanges > 0,
        ];
    }

    /**
     * Execute dry-run diff or idempotent DNS reconciliation against Cloudflare v4 API.
     *
     * @param list<array<string, mixed>> $desiredRecords
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    public function syncZone(
        string $tokenSecretId,
        string $zoneId,
        string $tenantId,
        array $desiredRecords,
        array $options,
        string $actor,
        string $traceId = '',
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
    ): array {
        $zoneId = trim($zoneId);
        if (preg_match('/^[a-f0-9]{16,64}$/i', $zoneId) !== 1) {
            throw new InvalidArgumentException('Invalid Cloudflare zone_id format.');
        }

        $dryRun = array_key_exists('dry_run', $options) ? (bool)$options['dry_run'] : true;
        $prune = !empty($options['prune']);
        $confirmDestructive = !empty($options['confirm_destructive']);
        $maxBulkDelete = isset($options['max_bulk_delete']) ? (int)$options['max_bulk_delete'] : self::DEFAULT_MAX_BULK_DELETE;

        $tokMeta = $this->tokenVault->findToken($tokenSecretId);
        if ($tokMeta === null) {
            throw new RuntimeException("Cloudflare token '{$tokenSecretId}' not found.", 404);
        }
        $scopes = is_array($tokMeta['scopes'] ?? null) ? $tokMeta['scopes'] : [];
        if ($dryRun) {
            if (array_intersect($scopes, ['zone:dns:read', 'zone:dns:edit']) === []) {
                throw new InvalidArgumentException('Token lacks required scope: zone:dns:read or zone:dns:edit.');
            }
        } elseif (!in_array('zone:dns:edit', $scopes, true)) {
            throw new InvalidArgumentException('Applying DNS mutations requires zone:dns:edit scope.');
        }

        $client = $this->tokenVault->getClientForToken($tokenSecretId, $actor, $traceId, $httpTransport, $sleepFn);
        $remoteRes = $client->listDnsRecords($zoneId);
        $remoteList = is_array($remoteRes['result'] ?? null) ? array_values($remoteRes['result']) : [];

        $plan = self::computeDiff($zoneId, $remoteList, $desiredRecords, $prune, $maxBulkDelete);

        if (!$dryRun && count($plan['delete']) > 0 && !$confirmDestructive) {
            throw new InvalidArgumentException('Destructive DNS deletions require confirm_destructive=true after reviewing dry-run diff.');
        }

        $applied = ['created' => 0, 'updated' => 0, 'deleted' => 0];
        if (!$dryRun) {
            foreach ($plan['create'] as $rec) {
                $client->createDnsRecord($zoneId, $this->toCfPayload($rec));
                $applied['created']++;
            }
            foreach ($plan['update'] as $upd) {
                $client->updateDnsRecord($zoneId, (string)$upd['id'], $this->toCfPayload($upd['after']));
                $applied['updated']++;
            }
            foreach ($plan['delete'] as $del) {
                $client->deleteDnsRecord($zoneId, (string)$del['id']);
                $applied['deleted']++;
            }

            if ($plan['changed']) {
                $refreshed = $client->listDnsRecords($zoneId);
                $this->repo->replaceZoneRecords($zoneId, $tenantId, is_array($refreshed['result'] ?? null) ? array_values($refreshed['result']) : []);
            } else {
                $this->repo->replaceZoneRecords($zoneId, $tenantId, $remoteList);
            }

            $this->audit?->record([
                'actor' => $actor,
                'action' => 'cloudflare.dns.sync',
                'target' => "cf_zone:{$zoneId}",
                'diff_hash' => $plan['diff_hash'],
                'diff' => $plan['summary'],
                'syntax_check' => 'pass',
                'exit_code' => 0,
                'trace_id' => $traceId,
                'tier' => 1,
            ]);
        }

        $job = $this->repo->recordSyncJob([
            'zone_id' => $zoneId,
            'tenant_id' => $tenantId,
            'actor' => $actor,
            'status' => $dryRun ? 'dry_run' : 'applied',
            'dry_run' => $dryRun,
            'diff_hash' => $plan['diff_hash'],
            'summary' => $plan['summary'],
        ]);

        return [
            'dry_run' => $dryRun,
            'plan' => $plan,
            'applied' => $applied,
            'job' => $job,
            'ray_id' => $remoteRes['ray_id'] ?? null,
        ];
    }

    /**
     * Idempotent Dynamic DNS (DDNS) A/AAAA record update.
     *
     * @return array<string, mixed>
     */
    public function updateDdns(
        string $tokenSecretId,
        string $zoneId,
        string $tenantId,
        string $hostname,
        string $ip,
        bool $proxied,
        string $actor,
        string $traceId = '',
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
    ): array {
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $type = 'A';
        } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $type = 'AAAA';
        } else {
            throw new InvalidArgumentException("Invalid IP address '{$ip}' for DDNS update.");
        }

        return $this->syncZone(
            $tokenSecretId,
            $zoneId,
            $tenantId,
            [[
                'type' => $type,
                'name' => $hostname,
                'content' => $ip,
                'ttl' => $proxied ? 1 : 120,
                'proxied' => $proxied,
            ]],
            ['dry_run' => false, 'prune' => false],
            $actor,
            $traceId,
            $httpTransport,
            $sleepFn
        );
    }

    /**
     * @param array<string, mixed> $rec
     * @return array<string, mixed>
     */
    private function toCfPayload(array $rec): array
    {
        $payload = [
            'type' => (string)$rec['type'],
            'name' => (string)$rec['name'],
            'content' => (string)$rec['content'],
            'ttl' => (int)($rec['ttl'] ?? 1),
            'proxied' => !empty($rec['proxied']),
        ];
        if (($rec['type'] ?? '') === 'MX') {
            $payload['priority'] = (int)($rec['priority'] ?? 10);
        }
        if (trim((string)($rec['comment'] ?? '')) !== '') {
            $payload['comment'] = trim((string)$rec['comment']);
        }
        return $payload;
    }
}
