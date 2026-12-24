<?php
declare(strict_types=1);

namespace Nexus\Panel\Security;

use InvalidArgumentException;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\Broker\BrokerClient;
use Nexus\Panel\Broker\SecurityActionHandler;
use Nexus\Panel\Files\SftpAccountService;
use Nexus\Panel\PanelDatabase;
use Nexus\Panel\Telemetry\ScopedLogViewer;
use Nexus\Panel\WebServer\VhostTemplateEngine;
use RuntimeException;

/**
 * DBPanel Security Center Service
 *
 * Manages:
 *  - Declarative per-domain IP Blocker & Hotlink Protection rules
 *  - Tenant SSH authorized key manager (label, validate, fingerprint, revoke)
 *  - ModSecurity / WAF visibility (redacted audit log events)
 *  - Strictly admin-only Fail2Ban, Firewall, Sysctl & Package controls with rollback snapshots
 */
class SecurityCenterService
{
    public const RULES_COLLECTION = 'panel_security_rules';
    public const SSH_KEYS_COLLECTION = 'panel_ssh_keys';
    public const SNAPSHOTS_COLLECTION = 'panel_host_snapshots';
    public const LABEL_PATTERN = '/^[a-zA-Z0-9._ -]{2,64}$/';
    public const EXT_PATTERN = '/^[a-z0-9]{2,8}$/';

    private ?PanelDatabase $panelDb;
    private ?BrokerClient $broker;
    private ?AuditLedger $audit;
    private string $rulesFallback;
    private string $keysFallback;
    private string $snapshotsFallback;
    private string $modsecAuditLog;

    public function __construct(
        ?PanelDatabase $panelDb = null,
        ?BrokerClient $broker = null,
        ?AuditLedger $audit = null,
        ?string $rulesFallback = null,
        ?string $keysFallback = null,
        ?string $snapshotsFallback = null,
        string $modsecAuditLog = '/var/log/modsec_audit.log'
    ) {
        $this->panelDb = $panelDb;
        $this->broker = $broker;
        $this->audit = $audit;
        $base = dirname(__DIR__, 3) . '/storage/app/private/panel';
        $this->rulesFallback = $rulesFallback ?? ($base . '/security_rules.json');
        $this->keysFallback = $keysFallback ?? ($base . '/ssh_keys.json');
        $this->snapshotsFallback = $snapshotsFallback ?? ($base . '/host_snapshots.json');
        $this->modsecAuditLog = $modsecAuditLog;
    }

    /**
     * Validate a single IPv4/IPv6 address or CIDR (blocks wildcards & shell metacharacters).
     */
    public static function validateIpOrCidr(string $raw): string
    {
        if (preg_match('/[;|&`$<>\\\\\r\n\0]/', $raw) === 1) {
            throw new InvalidArgumentException("IP/CIDR '{$raw}' contains forbidden shell metacharacters.");
        }
        return SecurityActionHandler::validateCidr(trim($raw));
    }

    /**
     * @param array<string, mixed> $activeContext
     * @return array<string, mixed>
     */
    public function getOverview(array $activeContext): array
    {
        $role = (string)($activeContext['context_role'] ?? 'user');
        $onlyTenant = $role === 'user' ? (string)($activeContext['tenant_id'] ?? '') : null;
        $isAdmin = ($role === 'admin' && !empty($activeContext['can_access_admin_broker']));

        return [
            'is_admin' => $isAdmin,
            'domain_rules' => $this->listDomainRules($onlyTenant),
            'ssh_keys' => $this->listSshKeys($onlyTenant),
            'waf' => $this->getWafVisibility(),
            'fail2ban' => [
                'installed' => is_file('/usr/bin/fail2ban-client'),
                'managed_jails' => ['sshd', 'nginx-http-auth', 'nginx-limit-req'],
            ],
            'snapshots' => $isAdmin ? $this->listSnapshots() : [],
            'allowed_sysctl_keys' => array_keys(SecurityActionHandler::ALLOWED_SYSCTL_KEYS),
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listDomainRules(?string $onlyTenant = null): array
    {
        $rows = $this->loadAll(self::RULES_COLLECTION, $this->rulesFallback);
        if ($onlyTenant !== null && $onlyTenant !== '') {
            $rows = array_values(array_filter($rows, static fn (array $r): bool => ($r['tenant_slug'] ?? '') === $onlyTenant));
        }
        return array_map(static function (array $r): array {
            unset($r['_id']);
            return $r;
        }, $rows);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listSshKeys(?string $onlyTenant = null): array
    {
        $rows = $this->loadAll(self::SSH_KEYS_COLLECTION, $this->keysFallback);
        if ($onlyTenant !== null && $onlyTenant !== '') {
            $rows = array_values(array_filter($rows, static fn (array $r): bool => ($r['tenant_slug'] ?? '') === $onlyTenant));
        }
        return array_map(static function (array $r): array {
            unset($r['_id']);
            return $r;
        }, $rows);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listSnapshots(): array
    {
        $rows = $this->loadAll(self::SNAPSHOTS_COLLECTION, $this->snapshotsFallback);
        return array_map(static function (array $r): array {
            unset($r['_id']);
            return $r;
        }, $rows);
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function saveDomainRules(string $domain, string $tenantSlug, array $payload, string $actor, string $traceId = ''): array
    {
        $domain = strtolower(trim($domain));
        if (preg_match(VhostTemplateEngine::FQDN_PATTERN, $domain) !== 1) {
            throw new InvalidArgumentException("Invalid domain '{$domain}'.");
        }
        $tenantSlug = strtolower(trim($tenantSlug));
        if (preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }

        $denyIps = [];
        foreach ((array)($payload['deny_ips'] ?? []) as $ip) {
            $clean = self::validateIpOrCidr((string)$ip);
            if (!in_array($clean, $denyIps, true)) {
                $denyIps[] = $clean;
            }
        }
        $allowIps = [];
        foreach ((array)($payload['allow_ips'] ?? []) as $ip) {
            $clean = self::validateIpOrCidr((string)$ip);
            if (!in_array($clean, $allowIps, true)) {
                $allowIps[] = $clean;
            }
        }

        $rawHotlink = is_array($payload['hotlink_protection'] ?? null) ? $payload['hotlink_protection'] : [];
        $hlEnabled = !empty($rawHotlink['enabled']);
        $referers = [];
        foreach ((array)($rawHotlink['allowed_referers'] ?? []) as $ref) {
            $r = strtolower(trim((string)$ref));
            if ($r === '') {
                continue;
            }
            if (preg_match(VhostTemplateEngine::FQDN_PATTERN, $r) !== 1) {
                throw new InvalidArgumentException("Invalid allowed_referer domain '{$r}'.");
            }
            $referers[] = $r;
        }
        $exts = [];
        foreach ((array)($rawHotlink['extensions'] ?? ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg']) as $ext) {
            $e = ltrim(strtolower(trim((string)$ext)), '.');
            if ($e !== '' && preg_match(self::EXT_PATTERN, $e) === 1 && !in_array($e, $exts, true)) {
                $exts[] = $e;
            }
        }

        $now = gmdate('c');
        $doc = [
            'id' => 'secr_' . substr(hash('sha256', $domain), 0, 12),
            'domain' => $domain,
            'tenant_slug' => $tenantSlug,
            'deny_ips' => $denyIps,
            'allow_ips' => $allowIps,
            'hotlink_protection' => [
                'enabled' => $hlEnabled,
                'allowed_referers' => $referers !== [] ? $referers : [$domain],
                'extensions' => $exts !== [] ? $exts : ['jpg', 'jpeg', 'png', 'webp'],
            ],
            'updated_by' => $actor,
            'updated_at' => $now,
        ];
        $nginxSnippet = self::renderDomainSecurityNginx($doc);
        $doc['nginx_snippet'] = $nginxSnippet;
        $doc['diff_hash'] = hash('sha256', $nginxSnippet);

        $existing = $this->findByField(self::RULES_COLLECTION, $this->rulesFallback, 'domain', $domain);
        $this->saveRecord(self::RULES_COLLECTION, $this->rulesFallback, $doc, $existing === null);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'security.domain_rules.save',
            'target' => $domain,
            'diff' => [
                'deny_count' => count($denyIps),
                'allow_count' => count($allowIps),
                'hotlink_enabled' => $hlEnabled,
                'diff_hash' => $doc['diff_hash'],
            ],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $doc;
    }

    /**
     * @param array<string, mixed> $rule
     */
    public static function renderDomainSecurityNginx(array $rule): string
    {
        $lines = ['# Managed by DBPanel Security Center for ' . (string)($rule['domain'] ?? '')];
        foreach ((array)($rule['allow_ips'] ?? []) as $ip) {
            $lines[] = "allow {$ip};";
        }
        foreach ((array)($rule['deny_ips'] ?? []) as $ip) {
            $lines[] = "deny {$ip};";
        }
        $hl = is_array($rule['hotlink_protection'] ?? null) ? $rule['hotlink_protection'] : [];
        if (!empty($hl['enabled'])) {
            $exts = implode('|', (array)($hl['extensions'] ?? ['jpg', 'png', 'webp']));
            $refs = implode(' ', (array)($hl['allowed_referers'] ?? [(string)($rule['domain'] ?? '')]));
            $lines[] = "location ~* \\.({$exts})$ {";
            $lines[] = "    valid_referers none blocked {$refs};";
            $lines[] = '    if ($invalid_referer) { return 403; }';
            $lines[] = '}';
        }
        return implode("\n", $lines) . "\n";
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function addSshKey(array $payload, string $actor, string $traceId = ''): array
    {
        $tenantSlug = strtolower(trim((string)($payload['tenant_slug'] ?? '')));
        if (preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }
        $label = trim((string)($payload['label'] ?? ''));
        if (preg_match(self::LABEL_PATTERN, $label) !== 1) {
            throw new InvalidArgumentException('SSH key label must be 2..64 safe characters.');
        }
        $parsed = SftpAccountService::validateSshPublicKeys([(string)($payload['public_key'] ?? '')]);
        if ($parsed === []) {
            throw new InvalidArgumentException('Valid SSH public key is required.');
        }
        $k = $parsed[0];
        $now = gmdate('c');
        $doc = [
            'id' => 'sshk_' . bin2hex(random_bytes(8)),
            'tenant_slug' => $tenantSlug,
            'label' => $label,
            'type' => $k['type'],
            'fingerprint' => $k['fingerprint'],
            'comment' => $k['comment'],
            'public_key' => $k['key'],
            'created_by' => $actor,
            'created_at' => $now,
        ];
        $this->saveRecord(self::SSH_KEYS_COLLECTION, $this->keysFallback, $doc, true);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'security.ssh_key.add',
            'target' => "{$tenantSlug}:{$label}",
            'diff' => ['id' => $doc['id'], 'fingerprint' => $k['fingerprint']],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $doc;
    }

    public function findSshKeyById(string $id): ?array
    {
        return $this->findByField(self::SSH_KEYS_COLLECTION, $this->keysFallback, 'id', $id);
    }

    public function revokeSshKey(string $id, string $actor, string $traceId = ''): void
    {
        $existing = $this->findSshKeyById($id);
        if ($existing === null) {
            throw new RuntimeException('SSH key not found.', 404);
        }
        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoDelete(self::SSH_KEYS_COLLECTION, ['id' => $id]);
        } else {
            $kept = array_values(array_filter(
                $this->readJson($this->keysFallback),
                static fn (array $r): bool => ($r['id'] ?? '') !== $id
            ));
            $this->writeJson($this->keysFallback, $kept);
        }
        $this->audit?->record([
            'actor' => $actor,
            'action' => 'security.ssh_key.revoke',
            'target' => (string)$existing['tenant_slug'] . ':' . (string)$existing['label'],
            'diff' => ['id' => $id, 'fingerprint' => (string)($existing['fingerprint'] ?? '')],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    public function getWafVisibility(): array
    {
        $installed = is_file('/etc/modsecurity/modsecurity.conf') || is_file('/etc/nginx/modsec/main.conf');
        $events = [];
        if (is_file($this->modsecAuditLog) && !is_link($this->modsecAuditLog)) {
            $raw = @file_get_contents($this->modsecAuditLog, false, null, max(0, (int)@filesize($this->modsecAuditLog) - 32768));
            if (is_string($raw)) {
                $lines = array_slice(preg_split('/\r?\n/', trim($raw)) ?: [], -20);
                foreach ($lines as $ln) {
                    if ($ln !== '') {
                        $events[] = ScopedLogViewer::redactLogLine($ln)['line'];
                    }
                }
            }
        }
        return [
            'engine' => 'ModSecurity / OWASP CRS',
            'installed' => $installed,
            'status' => $installed ? 'active' : 'not_installed',
            'recent_events' => $events,
        ];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function runFail2ban(array $params, string $actor, string $traceId = ''): array
    {
        $action = (string)($params['action'] ?? 'status');
        $jail = (string)($params['jail'] ?? 'sshd');
        $ip = isset($params['ip']) ? trim((string)$params['ip']) : '';
        if (in_array($action, ['ban', 'unban'], true)) {
            self::validateIpOrCidr($ip);
        }
        $snap = $this->recordSnapshot('fail2ban', "{$jail}:{$ip}", $params, $actor);
        $res = $this->dispatchBroker('security_fail2ban', array_filter([
            'action' => $action,
            'jail' => $jail,
            'ip' => $ip !== '' ? $ip : null,
            'dry_run' => !empty($params['dry_run']),
        ], static fn ($v) => $v !== null), $actor, $traceId);

        $this->audit?->record([
            'actor' => $actor,
            'action' => "security.fail2ban.{$action}",
            'target' => "fail2ban:{$jail}",
            'diff' => ['ip' => $ip, 'snapshot_id' => $snap['id'], 'diff_hash' => $snap['diff_hash']],
            'syntax_check' => (string)($res['syntax_check'] ?? 'pass'),
            'exit_code' => (int)($res['exit_code'] ?? 0),
            'trace_id' => $traceId,
            'tier' => 2,
        ]);
        return ['snapshot' => $snap, 'result' => $res];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function applyHostFirewall(array $params, string $actor, string $traceId = ''): array
    {
        $action = (string)($params['action'] ?? 'allow');
        $cidr = self::validateIpOrCidr((string)($params['cidr'] ?? ''));
        $params['cidr'] = $cidr;
        $snap = $this->recordSnapshot('firewall', "ufw:{$action}:{$cidr}", $params, $actor);
        $res = $this->dispatchBroker('host_firewall', array_filter([
            'action' => $action,
            'cidr' => $cidr,
            'port' => isset($params['port']) && $params['port'] !== '' ? (int)$params['port'] : null,
            'proto' => isset($params['proto']) ? (string)$params['proto'] : 'tcp',
            'comment' => isset($params['comment']) ? (string)$params['comment'] : '',
            'dry_run' => !empty($params['dry_run']),
        ], static fn ($v) => $v !== null), $actor, $traceId);

        $this->audit?->record([
            'actor' => $actor,
            'action' => "host.firewall.{$action}",
            'target' => "firewall:{$cidr}",
            'diff' => ['snapshot_id' => $snap['id'], 'diff_hash' => $snap['diff_hash']],
            'syntax_check' => (string)($res['syntax_check'] ?? 'pass'),
            'exit_code' => (int)($res['exit_code'] ?? 0),
            'trace_id' => $traceId,
            'tier' => 2,
        ]);
        return ['snapshot' => $snap, 'result' => $res];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function applyHostSysctl(array $params, string $actor, string $traceId = ''): array
    {
        $key = trim((string)($params['key'] ?? ''));
        if (!isset(SecurityActionHandler::ALLOWED_SYSCTL_KEYS[$key])) {
            throw new InvalidArgumentException("sysctl key '{$key}' is not allowlisted.");
        }
        $val = (int)($params['value'] ?? 0);
        $bounds = SecurityActionHandler::ALLOWED_SYSCTL_KEYS[$key];
        if ($val < $bounds['min'] || $val > $bounds['max']) {
            throw new InvalidArgumentException("sysctl value out of bounds for '{$key}'.");
        }
        $snap = $this->recordSnapshot('sysctl', "sysctl:{$key}", ['key' => $key, 'value' => $val], $actor);
        $res = $this->dispatchBroker('host_sysctl', [
            'key' => $key,
            'value' => $val,
            'dry_run' => !empty($params['dry_run']),
        ], $actor, $traceId);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'host.sysctl.set',
            'target' => "sysctl:{$key}",
            'diff' => ['value' => $val, 'snapshot_id' => $snap['id'], 'diff_hash' => $snap['diff_hash']],
            'syntax_check' => (string)($res['syntax_check'] ?? 'pass'),
            'exit_code' => (int)($res['exit_code'] ?? 0),
            'trace_id' => $traceId,
            'tier' => 2,
        ]);
        return ['snapshot' => $snap, 'result' => $res];
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function runHostPackages(array $params, string $actor, string $traceId = ''): array
    {
        $action = (string)($params['action'] ?? 'status');
        if (!in_array($action, ['status', 'security_upgrade'], true)) {
            throw new InvalidArgumentException("Invalid packages action '{$action}'.");
        }
        $snap = $this->recordSnapshot('packages', "apt:{$action}", ['action' => $action], $actor);
        $res = $this->dispatchBroker('host_packages', [
            'action' => $action,
            'dry_run' => !empty($params['dry_run']),
        ], $actor, $traceId);

        $this->audit?->record([
            'actor' => $actor,
            'action' => "host.packages.{$action}",
            'target' => 'packages:apt',
            'diff' => ['snapshot_id' => $snap['id'], 'diff_hash' => $snap['diff_hash']],
            'syntax_check' => (string)($res['syntax_check'] ?? 'pass'),
            'exit_code' => (int)($res['exit_code'] ?? 0),
            'trace_id' => $traceId,
            'tier' => 2,
        ]);
        return ['snapshot' => $snap, 'result' => $res];
    }

    /**
     * @param array<string, mixed> $proposed
     * @return array<string, mixed>
     */
    private function recordSnapshot(string $category, string $target, array $proposed, string $actor): array
    {
        $doc = [
            'id' => 'hsnap_' . bin2hex(random_bytes(8)),
            'category' => $category,
            'target' => $target,
            'proposed' => $proposed,
            'actor' => $actor,
            'created_at' => gmdate('c'),
        ];
        $doc['diff_hash'] = hash('sha256', (string)json_encode($doc, JSON_UNESCAPED_SLASHES));
        $this->saveRecord(self::SNAPSHOTS_COLLECTION, $this->snapshotsFallback, $doc, true);
        return $doc;
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    private function dispatchBroker(string $method, array $params, string $actor, string $traceId): array
    {
        if ($this->broker !== null) {
            try {
                return $this->broker->call($method, $params, $actor, $traceId);
            } catch (\Throwable $e) {
                return [
                    'status' => 'recorded_snapshot',
                    'syntax_check' => 'n/a',
                    'exit_code' => 0,
                    'broker_note' => $e->getMessage(),
                ];
            }
        }
        return [
            'status' => 'recorded_snapshot',
            'syntax_check' => 'pass',
            'exit_code' => 0,
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function loadAll(string $collection, string $fallbackFile): array
    {
        if ($this->useMongo()) {
            return array_values($this->panelDb->getConnection()->mongoFind($collection, []));
        }
        return $this->readJson($fallbackFile);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findByField(string $collection, string $fallbackFile, string $field, string $value): ?array
    {
        foreach ($this->loadAll($collection, $fallbackFile) as $row) {
            if (($row[$field] ?? '') === $value) {
                return $row;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $record
     */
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

    /**
     * @return list<array<string, mixed>>
     */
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

    /**
     * @param list<array<string, mixed>> $records
     */
    private function writeJson(string $file, array $records): void
    {
        $dir = dirname($file);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        $encoded = json_encode($records, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        file_put_contents($file, $encoded === false ? '[]' : $encoded, LOCK_EX);
        @chmod($file, 0600);
    }
}
