<?php
declare(strict_types=1);

namespace Nexus\Panel\Mail;

use InvalidArgumentException;
use Nexus\Core\Env;
use Nexus\Panel\AuditLedger;
use Nexus\Panel\Broker\BrokerClient;
use Nexus\Panel\Edge\Cloudflare\CloudflareDnsRepository;
use Nexus\Panel\Edge\Cloudflare\CloudflareDnsService;
use Nexus\Panel\PanelDatabase;
use Nexus\Panel\SecretsVault;
use Nexus\Panel\WebServer\VhostTemplateEngine;
use RuntimeException;

/**
 * DBPanel Mail Stack Service (Mailboxes, Policies, DKIM/SPF/DMARC & Roundcube)
 *
 * Persists mailboxes in `dbpanel.panel_mailboxes` and domain policies/DKIM metadata
 * in `dbpanel.panel_mail_domains` (with 0700/0600 JSON fallbacks for tests/offline).
 * Syncs declarative templates through Tier 2 `panel-agent` (`sync_mailbox`).
 */
class MailStackService
{
    public const MAILBOXES_COLLECTION = 'panel_mailboxes';
    public const DOMAINS_COLLECTION = 'panel_mail_domains';

    private ?PanelDatabase $panelDb;
    private ?SecretsVault $vault;
    private ?BrokerClient $broker;
    private ?CloudflareDnsRepository $cfDnsRepo;
    private ?AuditLedger $audit;
    private string $mailboxesFallback;
    private string $domainsFallback;

    public function __construct(
        ?PanelDatabase $panelDb = null,
        ?SecretsVault $vault = null,
        ?BrokerClient $broker = null,
        ?CloudflareDnsRepository $cfDnsRepo = null,
        ?AuditLedger $audit = null,
        ?string $mailboxesFallback = null,
        ?string $domainsFallback = null
    ) {
        $this->panelDb = $panelDb;
        $this->vault = $vault;
        $this->broker = $broker;
        $this->cfDnsRepo = $cfDnsRepo;
        $this->audit = $audit;
        $base = dirname(__DIR__, 3) . '/storage/app/private/panel';
        $this->mailboxesFallback = $mailboxesFallback ?? ($base . '/mailboxes.json');
        $this->domainsFallback = $domainsFallback ?? ($base . '/mail_domains.json');
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listMailboxes(?string $onlyTenant = null, ?string $domain = null): array
    {
        $rows = $this->loadAll(self::MAILBOXES_COLLECTION, $this->mailboxesFallback);
        if ($onlyTenant !== null && $onlyTenant !== '') {
            $rows = array_values(array_filter($rows, static fn (array $r): bool => ($r['tenant_slug'] ?? '') === $onlyTenant));
        }
        if ($domain !== null && $domain !== '') {
            $dl = strtolower(trim($domain));
            $rows = array_values(array_filter($rows, static fn (array $r): bool => ($r['domain'] ?? '') === $dl));
        }
        return array_map(static fn (array $r): array => self::toPublicMailbox($r), $rows);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listDomains(?string $onlyTenant = null): array
    {
        $rows = $this->loadAll(self::DOMAINS_COLLECTION, $this->domainsFallback);
        if ($onlyTenant !== null && $onlyTenant !== '') {
            $rows = array_values(array_filter($rows, static fn (array $r): bool => ($r['tenant_slug'] ?? '') === $onlyTenant));
        }
        return array_map(static function (array $d): array {
            unset($d['_id']);
            return $d;
        }, $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findMailboxById(string $id): ?array
    {
        $raw = $this->findRawMailboxById($id);
        return $raw !== null ? self::toPublicMailbox($raw) : null;
    }

    /**
     * @return array<string, mixed>
     */
    public function getWebmailConfig(?string $email = null): array
    {
        $baseUrl = trim((string)Env::get('DBPANEL_ROUNDCUBE_URL', '/webmail/'));
        if ($baseUrl === '') {
            $baseUrl = '/webmail/';
        }
        $launchUrl = $baseUrl;
        if ($email !== null && $email !== '') {
            $sep = str_contains($baseUrl, '?') ? '&' : '?';
            $launchUrl .= $sep . '_task=login&_user=' . rawurlencode($email);
        }
        $mailDomain = strtolower(trim((string)Env::get('MAIL_DOMAIN', '')));
        $defaultMailHost = ($mailDomain !== '' && $mailDomain !== 'nexus.local') ? 'mail.' . $mailDomain : 'mail.example.com';
        return [
            'client' => 'Roundcube',
            'launch_url' => $launchUrl,
            'imap_host' => (string)Env::get('DBPANEL_IMAP_HOST', $defaultMailHost),
            'imap_port' => 993,
            'smtp_host' => (string)Env::get('DBPANEL_SMTP_HOST', $defaultMailHost),
            'smtp_port' => 587,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function createMailbox(array $payload, string $actor, string $traceId = ''): array
    {
        $tenantSlug = strtolower(trim((string)($payload['tenant_slug'] ?? '')));
        if (preg_match('/^[a-z][a-z0-9_-]{2,31}$/', $tenantSlug) !== 1) {
            throw new InvalidArgumentException("Invalid tenant_slug '{$tenantSlug}'.");
        }
        $email = MailTemplateEngine::validateEmail((string)($payload['email'] ?? ''));
        $domain = substr(strrchr($email, '@') ?: '', 1);
        if (VhostTemplateEngine::isReservedDomain($domain)) {
            throw new InvalidArgumentException("Domain '{$domain}' is reserved for the control plane.");
        }

        $quotaMb = isset($payload['quota_mb']) ? (int)$payload['quota_mb'] : 1024;
        if ($quotaMb < 10 || $quotaMb > 102400) {
            throw new InvalidArgumentException('quota_mb must be between 10 and 102400.');
        }

        foreach ($this->loadAll(self::MAILBOXES_COLLECTION, $this->mailboxesFallback) as $existing) {
            if (($existing['email'] ?? '') === $email) {
                throw new InvalidArgumentException("Mailbox '{$email}' already exists.");
            }
        }

        $providedPw = isset($payload['password']) ? (string)$payload['password'] : '';
        $generatedPw = null;
        if ($providedPw !== '') {
            self::assertPasswordPolicy($providedPw);
            $plainPw = $providedPw;
        } else {
            $plainPw = self::generateStrongPassword();
            $generatedPw = $plainPw;
        }
        $pwHash = self::hashPassword($plainPw);

        $now = gmdate('c');
        $record = [
            'id' => 'mbx_' . bin2hex(random_bytes(8)),
            'tenant_slug' => $tenantSlug,
            'domain_id' => 'dom_' . substr(hash('sha256', $domain), 0, 12),
            'domain' => $domain,
            'email' => $email,
            'password_hash' => $pwHash,
            'password_version' => 1,
            'quota_mb' => $quotaMb,
            'used_mb' => 0,
            'status' => 'active',
            'created_by' => $actor,
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $this->ensureDomainRecord($domain, $tenantSlug);
        $this->saveRecord(self::MAILBOXES_COLLECTION, $this->mailboxesFallback, $record, true);
        $sync = $this->syncDomain($domain, $tenantSlug, $actor, $traceId);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'mail.mailbox.create',
            'target' => $email,
            'diff' => [
                'id' => $record['id'],
                'quota_mb' => $quotaMb,
                'diff_hash' => (string)($sync['diff_hash'] ?? ''),
            ],
            'syntax_check' => (string)($sync['syntax_check'] ?? 'n/a'),
            'exit_code' => (int)($sync['exit_code'] ?? 0),
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        $out = [
            'mailbox' => self::toPublicMailbox($record),
            'sync' => $sync,
            'webmail' => $this->getWebmailConfig($email),
        ];
        if ($generatedPw !== null) {
            $out['generated_password'] = $generatedPw;
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function updateMailbox(string $id, array $payload, string $actor, string $traceId = ''): array
    {
        $record = $this->findRawMailboxById($id);
        if ($record === null) {
            throw new RuntimeException('Mailbox not found.', 404);
        }

        $changed = [];
        $generatedPw = null;

        if (array_key_exists('quota_mb', $payload)) {
            $q = (int)$payload['quota_mb'];
            if ($q < 10 || $q > 102400) {
                throw new InvalidArgumentException('quota_mb must be between 10 and 102400.');
            }
            $record['quota_mb'] = $q;
            $changed[] = 'quota_mb';
        }
        if (array_key_exists('status', $payload)) {
            $st = strtolower(trim((string)$payload['status']));
            if (!in_array($st, ['active', 'suspended'], true)) {
                throw new InvalidArgumentException("Invalid status '{$st}'. Use active or suspended.");
            }
            $record['status'] = $st;
            $changed[] = 'status';
        }
        if (!empty($payload['rotate_password']) || array_key_exists('password', $payload)) {
            $providedPw = isset($payload['password']) ? (string)$payload['password'] : '';
            if ($providedPw !== '') {
                self::assertPasswordPolicy($providedPw);
                $plainPw = $providedPw;
            } else {
                $plainPw = self::generateStrongPassword();
                $generatedPw = $plainPw;
            }
            $record['password_hash'] = self::hashPassword($plainPw);
            $record['password_version'] = (int)($record['password_version'] ?? 1) + 1;
            $changed[] = 'password';
        }

        if ($changed === []) {
            throw new InvalidArgumentException('Specify quota_mb, status, password, or rotate_password to update.');
        }

        $record['updated_at'] = gmdate('c');
        $this->saveRecord(self::MAILBOXES_COLLECTION, $this->mailboxesFallback, $record, false);
        $sync = $this->syncDomain((string)$record['domain'], (string)$record['tenant_slug'], $actor, $traceId);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'mail.mailbox.update',
            'target' => (string)$record['email'],
            'diff' => [
                'id' => $id,
                'changed' => $changed,
                'diff_hash' => (string)($sync['diff_hash'] ?? ''),
            ],
            'syntax_check' => (string)($sync['syntax_check'] ?? 'n/a'),
            'exit_code' => (int)($sync['exit_code'] ?? 0),
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        $out = [
            'mailbox' => self::toPublicMailbox($record),
            'sync' => $sync,
        ];
        if ($generatedPw !== null) {
            $out['generated_password'] = $generatedPw;
        }
        return $out;
    }

    /**
     * @return array<string, mixed>
     */
    public function deleteMailbox(string $id, string $actor, string $traceId = ''): array
    {
        $record = $this->findRawMailboxById($id);
        if ($record === null) {
            throw new RuntimeException('Mailbox not found.', 404);
        }

        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoDelete(self::MAILBOXES_COLLECTION, ['id' => $id]);
        } else {
            $all = array_values(array_filter(
                $this->readJson($this->mailboxesFallback),
                static fn (array $r): bool => ($r['id'] ?? '') !== $id
            ));
            $this->writeJson($this->mailboxesFallback, $all);
        }

        $sync = $this->syncDomain((string)$record['domain'], (string)$record['tenant_slug'], $actor, $traceId);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'mail.mailbox.delete',
            'target' => (string)$record['email'],
            'diff' => [
                'id' => $id,
                'deleted' => true,
                'diff_hash' => (string)($sync['diff_hash'] ?? ''),
            ],
            'syntax_check' => (string)($sync['syntax_check'] ?? 'n/a'),
            'exit_code' => (int)($sync['exit_code'] ?? 0),
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return ['deleted' => true, 'id' => $id, 'sync' => $sync];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function saveDomainPolicy(string $domain, string $tenantSlug, array $payload, string $actor, string $traceId = ''): array
    {
        $domain = strtolower(trim($domain));
        $tenantSlug = strtolower(trim($tenantSlug));
        $existing = $this->ensureDomainRecord($domain, $tenantSlug);
        $mbList = $this->loadRawMailboxesForDomain($domain);

        $candidateSpec = [
            'mailboxes' => array_map(static fn (array $m): array => [
                'email' => $m['email'],
                'password_hash' => $m['password_hash'],
                'quota_mb' => $m['quota_mb'],
                'status' => $m['status'],
            ], $mbList),
            'aliases' => $payload['aliases'] ?? ($existing['aliases'] ?? []),
            'forwarders' => $payload['forwarders'] ?? ($existing['forwarders'] ?? []),
            'autoresponders' => $payload['autoresponders'] ?? ($existing['autoresponders'] ?? []),
            'spam_policy' => $payload['spam_policy'] ?? ($existing['spam_policy'] ?? []),
        ];

        // Validate full spec (including forwarder/alias DFS loop detection) before saving
        $validated = MailTemplateEngine::validateDomainSpec($domain, $candidateSpec);

        $existing['aliases'] = $validated['aliases'];
        $existing['forwarders'] = $validated['forwarders'];
        $existing['autoresponders'] = $validated['autoresponders'];
        $existing['spam_policy'] = $validated['spam_policy'];
        $existing['updated_at'] = gmdate('c');
        $this->saveRecord(self::DOMAINS_COLLECTION, $this->domainsFallback, $existing, false);

        $sync = $this->syncDomain($domain, $tenantSlug, $actor, $traceId);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'mail.domain.policy',
            'target' => $domain,
            'diff' => [
                'aliases_count' => count($validated['aliases']),
                'forwarders_count' => count($validated['forwarders']),
                'autoresponders_count' => count($validated['autoresponders']),
                'spam_enabled' => $validated['spam_policy']['enabled'],
                'diff_hash' => (string)($sync['diff_hash'] ?? ''),
            ],
            'syntax_check' => (string)($sync['syntax_check'] ?? 'n/a'),
            'exit_code' => (int)($sync['exit_code'] ?? 0),
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        unset($existing['_id']);
        return ['domain' => $existing, 'sync' => $sync];
    }

    /**
     * Generate/rotate 2048-bit RSA DKIM keypair (private key in SecretsVault) and
     * compute idempotent Cloudflare DNS dry-run diff for MX/SPF/DKIM/DMARC.
     *
     * @param array<string, mixed> $opts
     * @return array<string, mixed>
     */
    public function generateDnsPlan(string $domain, string $tenantSlug, array $opts, string $actor, string $traceId = ''): array
    {
        $domain = strtolower(trim($domain));
        $tenantSlug = strtolower(trim($tenantSlug));
        $doc = $this->ensureDomainRecord($domain, $tenantSlug);

        $selector = strtolower(trim((string)($opts['selector'] ?? ($doc['dkim_selector'] ?? 'dbpanel'))));
        $rotate = !empty($opts['rotate_dkim']) || empty($doc['dkim_public_key']);
        $spfAll = (string)($opts['spf_policy'] ?? '~all');
        $dmarcPolicy = (string)($opts['dmarc_policy'] ?? 'quarantine');
        $mailHost = isset($opts['mail_host']) && trim((string)$opts['mail_host']) !== ''
            ? trim((string)$opts['mail_host'])
            : ('mail.' . $domain);
        $dmarcRua = isset($opts['dmarc_rua']) && trim((string)$opts['dmarc_rua']) !== ''
            ? trim((string)$opts['dmarc_rua'])
            : ('postmaster@' . $domain);
        $zoneId = trim((string)($opts['zone_id'] ?? ('zone_' . substr(hash('sha256', $domain), 0, 12))));

        if ($rotate) {
            $pair = MailTemplateEngine::generateDkimKeyPair();
            $doc['dkim_selector'] = $selector;
            $doc['dkim_public_key'] = $pair['dns_public_key'];
            $doc['dkim_key_version'] = (int)($doc['dkim_key_version'] ?? 0) + 1;
            $doc['updated_at'] = gmdate('c');

            if ($this->vault !== null) {
                $secretName = 'dkim_' . str_replace('.', '_', $domain) . '_v' . $doc['dkim_key_version'];
                $stored = $this->vault->storeSecret([
                    'tenant_id' => $tenantSlug,
                    'provider' => 'smtp',
                    'name' => $secretName,
                    'scope' => 'mail:dkim:sign',
                    'kind' => 'dkim_rsa_private_key',
                    'value' => $pair['private_pem'],
                ], $actor, $traceId);
                $doc['dkim_secret_id'] = (string)($stored['id'] ?? '');
            }
            $this->saveRecord(self::DOMAINS_COLLECTION, $this->domainsFallback, $doc, false);
        }

        $desiredRecords = MailTemplateEngine::buildDnsRecords(
            $domain,
            $selector,
            (string)$doc['dkim_public_key'],
            $mailHost,
            $spfAll,
            $dmarcPolicy,
            $dmarcRua
        );

        $remoteRecords = $this->cfDnsRepo !== null ? $this->cfDnsRepo->listRecords($tenantSlug, $zoneId) : [];
        $diff = CloudflareDnsService::computeDiff($zoneId, $remoteRecords, $desiredRecords, false);

        if ($this->cfDnsRepo !== null) {
            $this->cfDnsRepo->recordSyncJob([
                'zone_id' => $zoneId,
                'tenant_id' => $tenantSlug,
                'actor' => $actor,
                'status' => 'dry_run',
                'dry_run' => true,
                'diff_hash' => $diff['diff_hash'],
                'summary' => is_array($diff['summary'] ?? null) ? $diff['summary'] : [],
            ]);
        }

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'mail.dns.plan',
            'target' => $domain,
            'diff' => [
                'selector' => $selector,
                'dkim_rotated' => $rotate,
                'dkim_key_version' => (int)($doc['dkim_key_version'] ?? 1),
                'diff_hash' => $diff['diff_hash'],
            ],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return [
            'domain' => $domain,
            'dkim_selector' => $selector,
            'dkim_key_version' => (int)($doc['dkim_key_version'] ?? 1),
            'dkim_secret_id' => $doc['dkim_secret_id'] ?? null,
            'records' => $desiredRecords,
            'diff' => $diff,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function syncDomain(string $domain, string $tenantSlug, string $actor, string $traceId): array
    {
        $doc = $this->ensureDomainRecord($domain, $tenantSlug);
        $mbList = $this->loadRawMailboxesForDomain($domain);

        $rawSpec = [
            'mailboxes' => array_map(static fn (array $m): array => [
                'email' => $m['email'],
                'password_hash' => $m['password_hash'],
                'quota_mb' => $m['quota_mb'],
                'status' => $m['status'],
            ], $mbList),
            'aliases' => $doc['aliases'] ?? [],
            'forwarders' => $doc['forwarders'] ?? [],
            'autoresponders' => $doc['autoresponders'] ?? [],
            'spam_policy' => $doc['spam_policy'] ?? [],
        ];
        $validated = MailTemplateEngine::validateDomainSpec($domain, $rawSpec);
        $rendered = MailTemplateEngine::renderConfigs($validated);
        $specB64 = base64_encode((string)json_encode($rawSpec, JSON_UNESCAPED_SLASHES));

        if ($this->broker !== null) {
            try {
                return $this->broker->call(
                    'sync_mailbox',
                    [
                        'domain' => $domain,
                        'tenant_slug' => $tenantSlug,
                        'mail_spec_b64' => $specB64,
                    ],
                    $actor,
                    $traceId
                );
            } catch (\Throwable $e) {
                // In Tier 0 environments without an active mail broker socket, return rendered dry-run metadata cleanly
                return [
                    'status' => 'rendered_only',
                    'target' => "mail:{$domain}",
                    'diff_hash' => $rendered['diff_hash'],
                    'syntax_check' => 'n/a',
                    'exit_code' => 0,
                    'mailboxes_count' => count($validated['mailboxes']),
                    'broker_note' => $e->getMessage(),
                ];
            }
        }

        return [
            'status' => 'rendered_only',
            'target' => "mail:{$domain}",
            'diff_hash' => $rendered['diff_hash'],
            'syntax_check' => 'pass',
            'exit_code' => 0,
            'mailboxes_count' => count($validated['mailboxes']),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function ensureDomainRecord(string $domain, string $tenantSlug): array
    {
        $all = $this->loadAll(self::DOMAINS_COLLECTION, $this->domainsFallback);
        foreach ($all as $row) {
            if (($row['domain'] ?? '') === $domain) {
                return $row;
            }
        }
        $now = gmdate('c');
        $doc = [
            'id' => 'mdm_' . bin2hex(random_bytes(8)),
            'domain' => $domain,
            'tenant_slug' => $tenantSlug,
            'aliases' => [],
            'forwarders' => [],
            'autoresponders' => [],
            'spam_policy' => [
                'enabled' => true,
                'required_score' => 5.0,
                'action' => 'tag',
                'greylisting' => false,
                'allowlist' => [],
                'blocklist' => [],
            ],
            'dkim_selector' => 'dbpanel',
            'dkim_public_key' => null,
            'dkim_key_version' => 0,
            'dkim_secret_id' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ];
        $this->saveRecord(self::DOMAINS_COLLECTION, $this->domainsFallback, $doc, true);
        return $doc;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function loadRawMailboxesForDomain(string $domain): array
    {
        $all = $this->loadAll(self::MAILBOXES_COLLECTION, $this->mailboxesFallback);
        return array_values(array_filter($all, static fn (array $r): bool => ($r['domain'] ?? '') === $domain));
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findRawMailboxById(string $id): ?array
    {
        foreach ($this->loadAll(self::MAILBOXES_COLLECTION, $this->mailboxesFallback) as $row) {
            if (($row['id'] ?? '') === $id) {
                return $row;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    private static function toPublicMailbox(array $record): array
    {
        unset($record['_id'], $record['password_hash']);
        return $record;
    }

    private static function hashPassword(string $plain): string
    {
        if (defined('PASSWORD_ARGON2ID')) {
            return '{ARGON2ID}' . password_hash($plain, PASSWORD_ARGON2ID);
        }
        return '{BLF-CRYPT}' . password_hash($plain, PASSWORD_BCRYPT);
    }

    public static function assertPasswordPolicy(string $pw): void
    {
        if (
            strlen($pw) < 12
            || preg_match('/[A-Z]/', $pw) !== 1
            || preg_match('/[a-z]/', $pw) !== 1
            || preg_match('/[0-9]/', $pw) !== 1
            || preg_match('/[^A-Za-z0-9]/', $pw) !== 1
        ) {
            throw new InvalidArgumentException('Mailbox password must be at least 12 characters and include upper, lower, digit, and symbol.');
        }
    }

    private static function generateStrongPassword(int $len = 20): string
    {
        $sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#%^*_-+='];
        $all = implode('', $sets);
        $chars = [];
        foreach ($sets as $set) {
            $chars[] = $set[random_int(0, strlen($set) - 1)];
        }
        while (count($chars) < $len) {
            $chars[] = $all[random_int(0, strlen($all) - 1)];
        }
        for ($i = count($chars) - 1; $i > 0; $i--) {
            $j = random_int(0, $i);
            [$chars[$i], $chars[$j]] = [$chars[$j], $chars[$i]];
        }
        return implode('', $chars);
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
