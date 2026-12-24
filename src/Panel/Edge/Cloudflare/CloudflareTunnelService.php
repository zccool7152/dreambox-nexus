<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

use InvalidArgumentException;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\WebServer\VhostTemplateEngine;
use RuntimeException;

/**
 * DBPanel Tier 1 Cloudflare Tunnel Orchestration Service
 *
 * Manages create -> route update -> inspect -> delete lifecycle with SSRF-safe
 * loopback/unix upstream validation, outbound port 7844 preflight probing,
 * zero runner-token persistence, and immutable AuditLedger logging.
 */
class CloudflareTunnelService
{
    public const REQUIRED_SCOPES = ['account:tunnel:edit', 'account:cloudflare_one:edit'];
    public const READ_SCOPES = ['account:tunnel:read', 'account:tunnel:edit', 'account:cloudflare_one:edit'];

    private CloudflareTokenVault $tokenVault;
    private CloudflareTunnelRepository $repo;
    private ?AuditLedger $audit;

    public function __construct(
        CloudflareTokenVault $tokenVault,
        CloudflareTunnelRepository $repo,
        ?AuditLedger $audit = null
    ) {
        $this->tokenVault = $tokenVault;
        $this->repo = $repo;
        $this->audit = $audit;
    }

    /**
     * Validate ingress hostname-to-upstream mappings and append a trailing 404 catch-all.
     *
     * Strictly allows only loopback TCP ports 1024..65535, tenant unix sockets under
     * `/srv/tenants/`, or `http_status:404`/`http_status:503` (blocks SSRF metadata,
     * LAN/RFC1918 IPs, external hosts, privileged ports, and reserved control-plane domains).
     *
     * @param list<mixed> $routes
     * @return array{routes: list<array<string, string>>, ingress: list<array<string, string>>}
     */
    public static function validateRoutes(array $routes): array
    {
        if ($routes === []) {
            throw new InvalidArgumentException('At least one ingress route is required.');
        }
        if (count($routes) > 50) {
            throw new InvalidArgumentException('Maximum 50 ingress routes allowed per tunnel.');
        }

        $normalized = [];
        $ingress = [];
        $seen = [];

        foreach ($routes as $idx => $rule) {
            if (!is_array($rule)) {
                throw new InvalidArgumentException("Route at index {$idx} must be an object.");
            }
            $hostname = strtolower(trim((string)($rule['hostname'] ?? '')));
            $service = trim((string)($rule['service'] ?? ''));
            $path = isset($rule['path']) ? trim((string)$rule['path']) : '';

            if ($hostname === '' || preg_match(VhostTemplateEngine::FQDN_PATTERN, $hostname) !== 1) {
                throw new InvalidArgumentException("Invalid ingress hostname '{$hostname}'.");
            }
            if (in_array($hostname, VhostTemplateEngine::RESERVED_DOMAINS, true)) {
                throw new InvalidArgumentException("Hostname '{$hostname}' is reserved for the control plane.");
            }

            if ($path !== '' && (str_contains($path, '..') || preg_match('/^\/[a-zA-Z0-9._\/-]{0,120}$/', $path) !== 1)) {
                throw new InvalidArgumentException("Invalid ingress path '{$path}'.");
            }

            if (!self::isAllowedUpstreamService($service)) {
                throw new InvalidArgumentException("Forbidden or invalid upstream service '{$service}'. Only loopback (127.0.0.1/localhost/[::1]:1024-65535), /srv/tenants/ unix sockets, or http_status:404/503 are allowed.");
            }

            $key = $hostname . '|' . $path;
            if (isset($seen[$key])) {
                throw new InvalidArgumentException("Duplicate ingress mapping for '{$hostname}{$path}'.");
            }
            $seen[$key] = true;

            $entry = ['hostname' => $hostname, 'service' => $service];
            if ($path !== '') {
                $entry['path'] = $path;
            }
            $normalized[] = $entry;
            $ingress[] = $entry;
        }

        // Cloudflare requires a catch-all rule at the end of ingress
        $ingress[] = ['service' => 'http_status:404'];

        return ['routes' => $normalized, 'ingress' => $ingress];
    }

    /**
     * Provision a remotely managed Cloudflare Tunnel via `/accounts/{account_id}/cfd_tunnel`.
     * Returns `runner_token` ONCE in the response; NEVER persists it to DB or audit logs.
     *
     * @return array{tunnel: array<string, mixed>, runner_token: string, ray_id: ?string}
     */
    public function createTunnel(
        string $tokenSecretId,
        string $accountId,
        string $tenantId,
        string $name,
        string $actor,
        string $traceId = '',
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
    ): array {
        $accountId = trim($accountId);
        $name = strtolower(trim($name));
        $tenantId = strtolower(trim($tenantId));

        if (preg_match('/^[a-f0-9]{16,64}$/i', $accountId) !== 1) {
            throw new InvalidArgumentException('Invalid Cloudflare account_id format.');
        }
        if (preg_match('/^[a-z0-9][a-z0-9_-]{2,62}$/', $name) !== 1) {
            throw new InvalidArgumentException('Invalid tunnel name (3-63 chars, alphanumeric, hyphen, underscore).');
        }

        $tokMeta = $this->tokenVault->findToken($tokenSecretId);
        if ($tokMeta === null) {
            throw new RuntimeException("Cloudflare token '{$tokenSecretId}' not found.", 404);
        }
        $scopes = is_array($tokMeta['scopes'] ?? null) ? $tokMeta['scopes'] : [];
        if (array_intersect($scopes, self::REQUIRED_SCOPES) === []) {
            throw new InvalidArgumentException('Token lacks required scope: account:tunnel:edit or account:cloudflare_one:edit.');
        }

        $client = $this->tokenVault->getClientForToken($tokenSecretId, $actor, $traceId, $httpTransport, $sleepFn);
        $cfRes = $client->createTunnel($accountId, $name, 'cloudflare');
        $result = is_array($cfRes['result'] ?? null) ? $cfRes['result'] : [];
        $cfTunnelId = (string)($result['id'] ?? '');
        if ($cfTunnelId === '') {
            throw new RuntimeException('Cloudflare did not return a tunnel ID.', 502);
        }

        $runnerToken = is_string($result['token'] ?? null) ? $result['token'] : '';
        if ($runnerToken === '') {
            $tokRes = $client->getTunnelToken($accountId, $cfTunnelId);
            $runnerToken = is_string($tokRes['result'] ?? null) ? $tokRes['result'] : '';
        }

        $tunnel = $this->repo->upsertTunnel([
            'id' => 'cft_' . bin2hex(random_bytes(8)),
            'cf_tunnel_id' => $cfTunnelId,
            'account_id' => $accountId,
            'token_secret_id' => $tokenSecretId,
            'tenant_id' => $tenantId,
            'name' => $name,
            'status' => (string)($result['status'] ?? 'inactive'),
            'connections_count' => 0,
            'routes' => [],
            'created_by' => $actor,
        ]);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'cloudflare.tunnel.create',
            'target' => "cf_tunnel:{$cfTunnelId}",
            'diff' => ['id' => $tunnel['id'], 'name' => $name, 'tenant_id' => $tenantId, 'account_id' => $accountId],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return [
            'tunnel' => $tunnel,
            'runner_token' => $runnerToken,
            'ray_id' => $cfRes['ray_id'] ?? null,
        ];
    }

    /**
     * Update Cloudflare Tunnel ingress hostname-to-upstream mappings.
     *
     * @param list<mixed> $routes
     * @return array{tunnel: array<string, mixed>, ingress: list<array<string, string>>, ray_id: ?string}
     */
    public function updateRoutes(
        string $id,
        array $routes,
        string $actor,
        string $traceId = '',
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
    ): array {
        $existing = $this->repo->findById($id);
        if ($existing === null || ($existing['status'] ?? '') === 'deleted') {
            throw new RuntimeException("Tunnel '{$id}' not found.", 404);
        }

        $validated = self::validateRoutes($routes);
        $client = $this->tokenVault->getClientForToken(
            (string)$existing['token_secret_id'],
            $actor,
            $traceId,
            $httpTransport,
            $sleepFn
        );

        $cfRes = $client->putTunnelConfiguration(
            (string)$existing['account_id'],
            (string)$existing['cf_tunnel_id'],
            ['ingress' => $validated['ingress']]
        );

        $previousRoutes = is_array($existing['routes'] ?? null) ? $existing['routes'] : [];
        $existing['routes'] = $validated['routes'];
        $existing['updated_by'] = $actor;
        $updated = $this->repo->upsertTunnel($existing);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'cloudflare.tunnel.routes.update',
            'target' => 'cf_tunnel:' . (string)$existing['cf_tunnel_id'],
            'diff' => ['previous_routes' => $previousRoutes, 'new_routes' => $validated['routes']],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return [
            'tunnel' => $updated,
            'ingress' => $validated['ingress'],
            'ray_id' => $cfRes['ray_id'] ?? null,
        ];
    }

    /**
     * Inspect live tunnel metadata and active edge connections from Cloudflare.
     *
     * @return array{tunnel: array<string, mixed>, connections: list<mixed>, ray_id: ?string}
     */
    public function inspectTunnel(
        string $id,
        string $actor,
        string $traceId = '',
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
    ): array {
        $existing = $this->repo->findById($id);
        if ($existing === null) {
            throw new RuntimeException("Tunnel '{$id}' not found.", 404);
        }

        $client = $this->tokenVault->getClientForToken(
            (string)$existing['token_secret_id'],
            $actor,
            $traceId,
            $httpTransport,
            $sleepFn
        );

        $infoRes = $client->getTunnel((string)$existing['account_id'], (string)$existing['cf_tunnel_id']);
        $connRes = $client->getTunnelConnections((string)$existing['account_id'], (string)$existing['cf_tunnel_id']);
        $connections = is_array($connRes['result'] ?? null) ? array_values($connRes['result']) : [];

        $existing['status'] = (string)($infoRes['result']['status'] ?? ($connections !== [] ? 'healthy' : 'inactive'));
        $existing['connections_count'] = count($connections);
        $updated = $this->repo->upsertTunnel($existing);

        return [
            'tunnel' => $updated,
            'connections' => $connections,
            'ray_id' => $connRes['ray_id'] ?? ($infoRes['ray_id'] ?? null),
        ];
    }

    /**
     * Delete a Cloudflare Tunnel remotely and mark deleted locally.
     *
     * @return array{tunnel: array<string, mixed>, deleted: bool, ray_id: ?string}
     */
    public function deleteTunnel(
        string $id,
        string $actor,
        string $traceId = '',
        ?callable $httpTransport = null,
        ?callable $sleepFn = null
    ): array {
        $existing = $this->repo->findById($id);
        if ($existing === null || ($existing['status'] ?? '') === 'deleted') {
            throw new RuntimeException("Tunnel '{$id}' not found.", 404);
        }

        $client = $this->tokenVault->getClientForToken(
            (string)$existing['token_secret_id'],
            $actor,
            $traceId,
            $httpTransport,
            $sleepFn
        );

        $cfRes = $client->deleteTunnel((string)$existing['account_id'], (string)$existing['cf_tunnel_id']);
        $deleted = $this->repo->markDeleted($id, $actor) ?? $existing;

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'cloudflare.tunnel.delete',
            'target' => 'cf_tunnel:' . (string)$existing['cf_tunnel_id'],
            'diff' => ['id' => $id, 'name' => $existing['name'] ?? '', 'tenant_id' => $existing['tenant_id'] ?? ''],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 1,
        ]);

        return [
            'tunnel' => $deleted,
            'deleted' => true,
            'ray_id' => $cfRes['ray_id'] ?? null,
        ];
    }

    /**
     * Pre-flight connectivity probe for outbound port 7844 (zero inbound ports required).
     *
     * @return array{reachable: bool, host: string, port: int, latency_ms: ?float, inbound_ports_required: int, error: ?string}
     */
    public static function probeConnectivity(
        ?callable $probeFn = null,
        string $host = 'region1.v2.argotunnel.com',
        int $port = 7844,
        float $timeoutSec = 2.0
    ): array {
        $start = microtime(true);
        if ($probeFn !== null) {
            $res = $probeFn($host, $port, $timeoutSec);
            return [
                'reachable' => !empty($res['reachable']),
                'host' => $host,
                'port' => $port,
                'latency_ms' => isset($res['latency_ms']) ? (float)$res['latency_ms'] : round((microtime(true) - $start) * 1000, 2),
                'inbound_ports_required' => 0,
                'error' => isset($res['error']) && $res['error'] !== '' ? (string)$res['error'] : null,
            ];
        }

        $errno = 0;
        $errstr = '';
        $fp = @fsockopen($host, $port, $errno, $errstr, $timeoutSec);
        $latency = round((microtime(true) - $start) * 1000, 2);
        if (is_resource($fp)) {
            fclose($fp);
            return [
                'reachable' => true,
                'host' => $host,
                'port' => $port,
                'latency_ms' => $latency,
                'inbound_ports_required' => 0,
                'error' => null,
            ];
        }

        return [
            'reachable' => false,
            'host' => $host,
            'port' => $port,
            'latency_ms' => $latency,
            'inbound_ports_required' => 0,
            'error' => trim($errstr !== '' ? $errstr : "errno={$errno}"),
        ];
    }

    private static function isAllowedUpstreamService(string $service): bool
    {
        if (in_array($service, ['http_status:404', 'http_status:503'], true)) {
            return true;
        }
        // Tenant unix socket (strictly under /srv/tenants/, no traversal)
        if (str_starts_with($service, 'unix:')) {
            $sockPath = substr($service, 5);
            return !str_contains($sockPath, '..')
                && preg_match('/^\/srv\/tenants\/[a-zA-Z0-9._\/-]{3,180}\.sock$/', $sockPath) === 1;
        }
        // Loopback TCP only, unprivileged port 1024..65535
        if (preg_match('/^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\]):(\d{4,5})(?:\/[a-zA-Z0-9._\/-]*)?$/', $service, $m) === 1) {
            $port = (int)$m[1];
            return $port >= 1024 && $port <= 65535;
        }
        return false;
    }
}
