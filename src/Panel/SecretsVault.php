<?php
declare(strict_types=1);

namespace Nexus\Panel;

use InvalidArgumentException;
use Nexus\Core\Env;
use Nexus\Crypto\Crypto;
use RuntimeException;

/**
 * DBPanel Encrypted-at-Rest Secrets Vault (AEAD AES-256-GCM + Per-Record AAD)
 *
 * Stores scoped API credentials (Cloudflare Bearer tokens, Proxmox tokens,
 * S3/B2 backup keys, Git deploy secrets) encrypted with a domain-separated
 * HKDF-SHA256 subkey. Explicitly rejects Cloudflare Global API Keys and never
 * exposes ciphertext or raw values in public/API arrays.
 */
class SecretsVault
{
    public const COLLECTION = 'panel_secrets_vault';
    public const ALLOWED_PROVIDERS = ['cloudflare', 'proxmox', 's3', 'b2', 'git', 'smtp', 'custom'];
    public const BLOCKED_SCOPES = ['global_api_key', 'global', 'x-auth-key', 'x_auth_key', 'x-auth-email', 'x_auth_email', '*'];

    private ?PanelDatabase $panelDb;
    private Crypto $crypto;
    private ?AuditLedger $audit;
    private string $fallbackFile;

    public function __construct(
        ?PanelDatabase $panelDb = null,
        ?string $masterKey = null,
        ?AuditLedger $audit = null,
        ?string $fallbackFile = null
    ) {
        $this->panelDb = $panelDb;
        $this->audit = $audit;
        $this->fallbackFile = $fallbackFile ?? (dirname(__DIR__, 2) . '/storage/app/private/panel/secrets_vault.json');

        $resolvedKey = $masterKey ?? '';
        if ($resolvedKey === '' && class_exists(Env::class)) {
            $resolvedKey = (string)Env::get('DBPANEL_VAULT_KEY', '');
            if ($resolvedKey === '') {
                $resolvedKey = (string)Env::get('APP_KEY', '');
            }
        }
        if ($resolvedKey === '') {
            throw new InvalidArgumentException('SecretsVault requires DBPANEL_VAULT_KEY or APP_KEY.');
        }

        $this->crypto = Crypto::fromMasterKey($resolvedKey, 'dbpanel-secrets-vault-v1');
    }

    /**
     * Store a new scoped secret encrypted with per-record AAD binding.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed> Public metadata only (never includes ciphertext or value).
     */
    public function storeSecret(array $input, string $actor, string $traceId = ''): array
    {
        $tenantId = trim((string)($input['tenant_id'] ?? 'global'));
        $provider = strtolower(trim((string)($input['provider'] ?? '')));
        $name = trim((string)($input['name'] ?? ''));
        $scope = strtolower(trim((string)($input['scope'] ?? '')));
        $kind = strtolower(trim((string)($input['kind'] ?? 'scoped_bearer_token')));
        $value = (string)($input['value'] ?? '');
        $expiresAt = isset($input['expires_at']) && trim((string)$input['expires_at']) !== ''
            ? trim((string)$input['expires_at'])
            : null;
        $ipConditions = is_array($input['ip_conditions'] ?? null)
            ? array_values(array_filter(array_map('strval', $input['ip_conditions']), static fn (string $s): bool => trim($s) !== ''))
            : [];

        if ($tenantId === '' || !preg_match('/^[a-zA-Z0-9._-]{1,64}$/', $tenantId)) {
            throw new InvalidArgumentException('Invalid tenant_id.');
        }
        if (!in_array($provider, self::ALLOWED_PROVIDERS, true)) {
            throw new InvalidArgumentException("Invalid secret provider '{$provider}'.");
        }
        if ($name === '' || !preg_match('/^[a-zA-Z0-9._-]{1,80}$/', $name)) {
            throw new InvalidArgumentException('Invalid secret name (1-80 alphanumeric, dot, underscore, or hyphen characters).');
        }
        if (in_array($scope, self::BLOCKED_SCOPES, true) || in_array($kind, self::BLOCKED_SCOPES, true)) {
            throw new InvalidArgumentException('Global API Keys are strictly prohibited; use scoped Bearer API tokens only.');
        }
        if ($value === '') {
            throw new InvalidArgumentException('Secret value cannot be empty.');
        }

        $id = 'psec_' . bin2hex(random_bytes(10));
        $now = gmdate('c');
        $aad = self::buildAad($id, $tenantId, $provider, $name);
        $ciphertext = $this->crypto->encrypt($value, $aad);

        $record = [
            'id' => $id,
            'tenant_id' => $tenantId,
            'provider' => $provider,
            'name' => $name,
            'scope' => $scope !== '' ? $scope : 'scoped',
            'kind' => $kind,
            'ip_conditions' => $ipConditions,
            'expires_at' => $expiresAt,
            'ciphertext' => $ciphertext,
            'key_version' => 1,
            'revoked_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $this->insertRecord($record);
        $public = self::toPublicArray($record);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'secret.store',
            'target' => "secret:{$id}",
            'diff' => $public,
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $public;
    }

    /**
     * Rotate an existing secret's plaintext value and increment key_version.
     *
     * @return array<string, mixed> Public metadata only.
     */
    public function rotateSecret(
        string $id,
        string $newValue,
        string $actor,
        ?string $newExpiresAt = null,
        string $traceId = ''
    ): array {
        if ($newValue === '') {
            throw new InvalidArgumentException('New secret value cannot be empty.');
        }

        $existing = $this->findRawById($id);
        if ($existing === null) {
            throw new RuntimeException("Secret '{$id}' not found.");
        }
        if (!empty($existing['revoked_at'])) {
            throw new RuntimeException("Cannot rotate revoked secret '{$id}'.");
        }

        $aad = self::buildAad(
            (string)$existing['id'],
            (string)$existing['tenant_id'],
            (string)$existing['provider'],
            (string)$existing['name']
        );
        $now = gmdate('c');
        $updates = [
            'ciphertext' => $this->crypto->encrypt($newValue, $aad),
            'key_version' => ((int)($existing['key_version'] ?? 1)) + 1,
            'updated_at' => $now,
        ];
        if ($newExpiresAt !== null) {
            $updates['expires_at'] = $newExpiresAt === '' ? null : $newExpiresAt;
        }

        $this->updateRecord($id, $updates);
        $updated = array_merge($existing, $updates);
        $public = self::toPublicArray($updated);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'secret.rotate',
            'target' => "secret:{$id}",
            'diff' => ['key_version' => $updated['key_version'], 'expires_at' => $updated['expires_at']],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $public;
    }

    /**
     * Permanently revoke a secret and wipe its stored ciphertext.
     *
     * @return array<string, mixed> Public metadata only.
     */
    public function revokeSecret(string $id, string $actor, string $traceId = ''): array
    {
        $existing = $this->findRawById($id);
        if ($existing === null) {
            throw new RuntimeException("Secret '{$id}' not found.");
        }

        $now = gmdate('c');
        $updates = [
            'ciphertext' => '',
            'revoked_at' => $now,
            'updated_at' => $now,
        ];

        $this->updateRecord($id, $updates);
        $updated = array_merge($existing, $updates);
        $public = self::toPublicArray($updated);

        $this->audit?->record([
            'actor' => $actor,
            'action' => 'secret.revoke',
            'target' => "secret:{$id}",
            'diff' => ['revoked_at' => $now],
            'syntax_check' => 'n/a',
            'exit_code' => 0,
            'trace_id' => $traceId,
            'tier' => 0,
        ]);

        return $public;
    }

    /**
     * Decrypt a secret strictly in memory for outbound Tier 0/1 API execution.
     */
    public function decryptSecret(string $id, string $actor, string $traceId = '', bool $auditAccess = true): string
    {
        $record = $this->findRawById($id);
        if ($record === null) {
            throw new RuntimeException("Secret '{$id}' not found.");
        }
        if (!empty($record['revoked_at']) || (string)($record['ciphertext'] ?? '') === '') {
            throw new RuntimeException("Secret '{$id}' has been revoked.");
        }

        $aad = self::buildAad(
            (string)$record['id'],
            (string)$record['tenant_id'],
            (string)$record['provider'],
            (string)$record['name']
        );

        $plaintext = $this->crypto->decrypt((string)$record['ciphertext'], $aad);

        if ($auditAccess) {
            $this->audit?->record([
                'actor' => $actor,
                'action' => 'secret.decrypt',
                'target' => "secret:{$id}",
                'diff' => ['provider' => $record['provider'], 'name' => $record['name']],
                'syntax_check' => 'n/a',
                'exit_code' => 0,
                'trace_id' => $traceId,
                'tier' => 0,
            ]);
        }

        return $plaintext;
    }

    /**
     * Fetch public metadata for a single secret by ID (never includes ciphertext or raw value).
     *
     * @return array<string, mixed>|null
     */
    public function findPublicById(string $id): ?array
    {
        $raw = $this->findRawById($id);
        return $raw !== null ? self::toPublicArray($raw) : null;
    }

    /**
     * List public metadata for stored secrets (never returns raw values or ciphertext).
     *
     * @return list<array<string, mixed>>
     */
    public function listSecrets(?string $tenantId = null, ?string $provider = null, bool $includeRevoked = false): array
    {
        if ($this->useMongo()) {
            $filter = [];
            if ($tenantId !== null && $tenantId !== '') {
                $filter['tenant_id'] = $tenantId;
            }
            if ($provider !== null && $provider !== '') {
                $filter['provider'] = strtolower($provider);
            }
            if (!$includeRevoked) {
                $filter['revoked_at'] = null;
            }
            $docs = $this->panelDb->getConnection()->mongoFind(self::COLLECTION, $filter, [
                'sort' => ['created_at' => -1],
            ]);
            return array_map(static fn (array $d): array => self::toPublicArray($d), $docs);
        }

        $results = [];
        foreach ($this->readFallbackAll() as $rec) {
            if ($tenantId !== null && $tenantId !== '' && (string)($rec['tenant_id'] ?? '') !== $tenantId) {
                continue;
            }
            if ($provider !== null && $provider !== '' && strtolower((string)($rec['provider'] ?? '')) !== strtolower($provider)) {
                continue;
            }
            if (!$includeRevoked && !empty($rec['revoked_at'])) {
                continue;
            }
            $results[] = self::toPublicArray($rec);
        }

        return $results;
    }

    /**
     * Strip ciphertext, raw values, and internal _id before returning metadata to callers or views.
     *
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public static function toPublicArray(array $record): array
    {
        $hasValue = (string)($record['ciphertext'] ?? '') !== '';
        $isRevoked = !empty($record['revoked_at']);

        return [
            'id' => (string)($record['id'] ?? ''),
            'tenant_id' => (string)($record['tenant_id'] ?? ''),
            'provider' => (string)($record['provider'] ?? ''),
            'name' => (string)($record['name'] ?? ''),
            'scope' => (string)($record['scope'] ?? ''),
            'kind' => (string)($record['kind'] ?? 'scoped_bearer_token'),
            'ip_conditions' => is_array($record['ip_conditions'] ?? null) ? array_values($record['ip_conditions']) : [],
            'expires_at' => $record['expires_at'] ?? null,
            'key_version' => (int)($record['key_version'] ?? 1),
            'has_value' => $hasValue,
            'is_revoked' => $isRevoked,
            'revoked_at' => $record['revoked_at'] ?? null,
            'created_at' => $record['created_at'] ?? null,
            'updated_at' => $record['updated_at'] ?? null,
        ];
    }

    public static function buildAad(string $id, string $tenantId, string $provider, string $name): string
    {
        return "{$id}|{$tenantId}|{$provider}|{$name}";
    }

    private function useMongo(): bool
    {
        return $this->panelDb !== null && $this->panelDb->isAlive();
    }

    /**
     * @param array<string, mixed> $record
     */
    private function insertRecord(array $record): void
    {
        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoInsert(self::COLLECTION, $record);
            return;
        }

        $all = $this->readFallbackAll();
        foreach ($all as $existing) {
            if (
                ($existing['tenant_id'] ?? '') === $record['tenant_id']
                && ($existing['provider'] ?? '') === $record['provider']
                && ($existing['name'] ?? '') === $record['name']
            ) {
                throw new RuntimeException('A secret with this tenant_id, provider, and name already exists.');
            }
        }
        $all[] = $record;
        $this->writeFallbackAll($all);
    }

    /**
     * @param array<string, mixed> $updates
     */
    private function updateRecord(string $id, array $updates): void
    {
        if ($this->useMongo()) {
            $this->panelDb->getConnection()->mongoUpdate(
                self::COLLECTION,
                ['id' => $id],
                ['$set' => $updates]
            );
            return;
        }

        $all = $this->readFallbackAll();
        foreach ($all as &$row) {
            if (($row['id'] ?? '') === $id) {
                $row = array_merge($row, $updates);
                break;
            }
        }
        unset($row);
        $this->writeFallbackAll($all);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findRawById(string $id): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->panelDb->getConnection()->mongoFindOne(self::COLLECTION, ['id' => $id]);
            return $doc !== null ? (array)$doc : null;
        }

        foreach ($this->readFallbackAll() as $row) {
            if (($row['id'] ?? '') === $id) {
                return $row;
            }
        }
        return null;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function readFallbackAll(): array
    {
        if (!is_file($this->fallbackFile)) {
            return [];
        }
        $raw = @file_get_contents($this->fallbackFile);
        if ($raw === false || trim($raw) === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? array_values($decoded) : [];
    }

    /**
     * @param list<array<string, mixed>> $records
     */
    private function writeFallbackAll(array $records): void
    {
        $dir = dirname($this->fallbackFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
            @chmod($dir, 0700);
        }
        $encoded = json_encode($records, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        file_put_contents($this->fallbackFile, $encoded === false ? '[]' : $encoded, LOCK_EX);
        @chmod($this->fallbackFile, 0600);
    }
}
