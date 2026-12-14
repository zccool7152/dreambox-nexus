<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Core\Env;
use Nexus\Crypto\Crypto;
use Nexus\Database\Database;

/**
 * Dual-Storage Webhooks, Delivery Logs, Automation Rules & Runs Repository
 * Supports MongoDB + SQL + 0700 Private File Fallback.
 */
class AutomationRepository
{
    public const SECRET_ENC_PREFIX = 'enc:v1:';

    private ?Database $db;
    private string $storeDir;
    private bool $sqlTablesEnsured = false;

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
    }

    // ── Webhooks ─────────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createWebhook(string $projectId, array $input, string $createdBy): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $signingSecret = 'whsec_' . bin2hex(random_bytes(24));
        $events = array_values(array_unique(array_filter(array_map('strval', (array)($input['events'] ?? ['*'])))));
        if ($events === []) {
            $events = ['*'];
        }

        $storedSecret = $this->encryptSigningSecret($signingSecret);
        $record = [
            'id' => 'whk_' . bin2hex(random_bytes(10)),
            'project_id' => $projectId,
            'name' => trim((string)($input['name'] ?? 'Webhook')),
            'target_url' => trim((string)$input['target_url']),
            'secret_hash' => hash('sha256', $signingSecret),
            'signing_secret' => $signingSecret,
            'events' => $events,
            'is_active' => true,
            'created_by' => $createdBy,
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        $eventsJson = json_encode($events, JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $record;
            $doc['signing_secret'] = $storedSecret;
            $doc['events_json'] = $eventsJson;
            unset($doc['events']);
            $this->db->mongoInsert('pm_webhooks', $doc);
            return $record;
        }

        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_webhooks (id, project_id, name, target_url, secret_hash, signing_secret, events_json, is_active, created_by, created_at, updated_at, deleted_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $projectId, $record['name'], $record['target_url'],
                    $record['secret_hash'], $storedSecret, $eventsJson, 1,
                    $createdBy, $now, $now, null,
                ]
            );
            return $record;
        }

        $store = $this->loadFileStore();
        $fileRecord = $record;
        $fileRecord['signing_secret'] = $storedSecret;
        $store['webhooks'][] = $fileRecord;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findWebhookById(string $id): ?array
    {
        $id = trim($id);
        if ($id === '') {
            return null;
        }
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_webhooks', ['id' => $id, 'deleted_at' => null]);
            return $doc !== null ? $this->hydrateWebhook($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_webhooks WHERE id = ? AND deleted_at IS NULL', [$id]);
            return $row !== null ? $this->hydrateWebhook($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['webhooks'] as $w) {
            if (($w['id'] ?? '') === $id && ($w['deleted_at'] ?? null) === null) {
                return $this->hydrateWebhook($w);
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listWebhooksByProject(string $projectId, bool $activeOnly = false): array
    {
        if ($this->useMongo()) {
            $filter = ['project_id' => $projectId, 'deleted_at' => null];
            if ($activeOnly) {
                $filter['is_active'] = true;
            }
            $docs = $this->db->mongoFind('pm_webhooks', $filter, ['sort' => ['created_at' => -1]]);
            return array_map([$this, 'hydrateWebhook'], $docs);
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_webhooks WHERE project_id = ? AND deleted_at IS NULL';
            if ($activeOnly) {
                $sql .= ' AND is_active = 1';
            }
            $sql .= ' ORDER BY created_at DESC';
            return array_map([$this, 'hydrateWebhook'], $this->db->fetchAll($sql, [$projectId]));
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['webhooks'] as $w) {
            if (($w['project_id'] ?? '') !== $projectId || ($w['deleted_at'] ?? null) !== null) {
                continue;
            }
            if ($activeOnly && empty($w['is_active'])) {
                continue;
            }
            $out[] = $this->hydrateWebhook($w);
        }
        return $out;
    }

    public function deleteWebhook(string $id): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_webhooks', ['id' => $id, 'deleted_at' => null], ['$set' => ['deleted_at' => $now, 'is_active' => false]]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('UPDATE pm_webhooks SET deleted_at = ?, is_active = 0 WHERE id = ? AND deleted_at IS NULL', [$now, $id]) > 0;
        }
        $store = $this->loadFileStore();
        foreach ($store['webhooks'] as &$w) {
            if (($w['id'] ?? '') === $id && ($w['deleted_at'] ?? null) === null) {
                $w['deleted_at'] = $now;
                $w['is_active'] = false;
                $this->saveFileStore($store);
                return true;
            }
        }
        return false;
    }

    // ── Webhook Deliveries ───────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $delivery
     * @return array<string, mixed>
     */
    public function recordDelivery(array $delivery): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $record = [
            'id' => 'whd_' . bin2hex(random_bytes(10)),
            'webhook_id' => (string)$delivery['webhook_id'],
            'project_id' => (string)$delivery['project_id'],
            'event_type' => (string)$delivery['event_type'],
            'payload_json' => (string)$delivery['payload_json'],
            'signature_header' => (string)$delivery['signature_header'],
            'http_status' => isset($delivery['http_status']) ? (int)$delivery['http_status'] : null,
            'response_excerpt' => isset($delivery['response_excerpt']) ? substr((string)$delivery['response_excerpt'], 0, 500) : null,
            'status' => (string)($delivery['status'] ?? 'pending'),
            'attempt' => (int)($delivery['attempt'] ?? 1),
            'duration_ms' => (int)($delivery['duration_ms'] ?? 0),
            'created_at' => $now,
        ];

        if ($this->useMongo()) {
            $this->db->mongoInsert('pm_webhook_deliveries', $record);
            return $record;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_webhook_deliveries (id, webhook_id, project_id, event_type, payload_json, signature_header, http_status, response_excerpt, status, attempt, duration_ms, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $record['webhook_id'], $record['project_id'], $record['event_type'],
                    $record['payload_json'], $record['signature_header'], $record['http_status'],
                    $record['response_excerpt'], $record['status'], $record['attempt'],
                    $record['duration_ms'], $now,
                ]
            );
            return $record;
        }
        $store = $this->loadFileStore();
        $store['deliveries'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listDeliveriesByWebhook(string $webhookId, int $limit = 30): array
    {
        $limit = max(1, min(100, $limit));
        if ($this->useMongo()) {
            return $this->db->mongoFind('pm_webhook_deliveries', ['webhook_id' => $webhookId], ['sort' => ['created_at' => -1], 'limit' => $limit]);
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->fetchAll('SELECT * FROM pm_webhook_deliveries WHERE webhook_id = ? ORDER BY created_at DESC LIMIT ' . $limit, [$webhookId]);
        }
        $store = $this->loadFileStore();
        $out = array_values(array_filter($store['deliveries'], static fn(array $d): bool => ($d['webhook_id'] ?? '') === $webhookId));
        return array_slice(array_reverse($out), 0, $limit);
    }

    // ── Automation Rules ─────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createRule(string $projectId, array $input, string $createdBy): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $conditions = is_array($input['conditions'] ?? null) ? $input['conditions'] : [];
        $actions = is_array($input['actions'] ?? null) ? array_values($input['actions']) : [];

        $record = [
            'id' => 'rul_' . bin2hex(random_bytes(10)),
            'project_id' => $projectId,
            'name' => trim((string)($input['name'] ?? 'Automation Rule')),
            'trigger_event' => strtolower(trim((string)($input['trigger_event'] ?? 'task.created'))),
            'conditions' => $conditions,
            'actions' => $actions,
            'is_active' => !isset($input['is_active']) || (bool)$input['is_active'],
            'created_by' => $createdBy,
            'created_at' => $now,
            'updated_at' => $now,
            'deleted_at' => null,
        ];

        $condJson = json_encode($conditions, JSON_UNESCAPED_SLASHES);
        $actJson = json_encode($actions, JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $record;
            $doc['conditions_json'] = $condJson;
            $doc['actions_json'] = $actJson;
            unset($doc['conditions'], $doc['actions']);
            $this->db->mongoInsert('pm_automation_rules', $doc);
            return $record;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_automation_rules (id, project_id, name, trigger_event, conditions_json, actions_json, is_active, created_by, created_at, updated_at, deleted_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $projectId, $record['name'], $record['trigger_event'],
                    $condJson, $actJson, $record['is_active'] ? 1 : 0, $createdBy, $now, $now, null,
                ]
            );
            return $record;
        }
        $store = $this->loadFileStore();
        $store['rules'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findRuleById(string $id): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_automation_rules', ['id' => $id, 'deleted_at' => null]);
            return $doc !== null ? $this->hydrateRule($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_automation_rules WHERE id = ? AND deleted_at IS NULL', [$id]);
            return $row !== null ? $this->hydrateRule($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['rules'] as $r) {
            if (($r['id'] ?? '') === $id && ($r['deleted_at'] ?? null) === null) {
                return $this->hydrateRule($r);
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listRulesByProject(string $projectId, ?string $triggerEvent = null, bool $activeOnly = false): array
    {
        if ($this->useMongo()) {
            $filter = ['project_id' => $projectId, 'deleted_at' => null];
            if ($triggerEvent !== null) {
                $filter['trigger_event'] = $triggerEvent;
            }
            if ($activeOnly) {
                $filter['is_active'] = true;
            }
            return array_map([$this, 'hydrateRule'], $this->db->mongoFind('pm_automation_rules', $filter, ['sort' => ['created_at' => 1]]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $sql = 'SELECT * FROM pm_automation_rules WHERE project_id = ? AND deleted_at IS NULL';
            $params = [$projectId];
            if ($triggerEvent !== null) {
                $sql .= ' AND trigger_event = ?';
                $params[] = $triggerEvent;
            }
            if ($activeOnly) {
                $sql .= ' AND is_active = 1';
            }
            $sql .= ' ORDER BY created_at ASC';
            return array_map([$this, 'hydrateRule'], $this->db->fetchAll($sql, $params));
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach ($store['rules'] as $r) {
            if (($r['project_id'] ?? '') !== $projectId || ($r['deleted_at'] ?? null) !== null) {
                continue;
            }
            if ($triggerEvent !== null && ($r['trigger_event'] ?? '') !== $triggerEvent) {
                continue;
            }
            if ($activeOnly && empty($r['is_active'])) {
                continue;
            }
            $out[] = $this->hydrateRule($r);
        }
        return $out;
    }

    public function updateRuleActive(string $id, bool $isActive): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_automation_rules', ['id' => $id, 'deleted_at' => null], ['$set' => ['is_active' => $isActive, 'updated_at' => $now]]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('UPDATE pm_automation_rules SET is_active = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL', [$isActive ? 1 : 0, $now, $id]) > 0;
        }
        $store = $this->loadFileStore();
        foreach ($store['rules'] as &$r) {
            if (($r['id'] ?? '') === $id && ($r['deleted_at'] ?? null) === null) {
                $r['is_active'] = $isActive;
                $r['updated_at'] = $now;
                $this->saveFileStore($store);
                return true;
            }
        }
        return false;
    }

    public function deleteRule(string $id): bool
    {
        $now = gmdate('Y-m-d H:i:s');
        if ($this->useMongo()) {
            return $this->db->mongoUpdate('pm_automation_rules', ['id' => $id, 'deleted_at' => null], ['$set' => ['deleted_at' => $now, 'is_active' => false]]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('UPDATE pm_automation_rules SET deleted_at = ?, is_active = 0 WHERE id = ? AND deleted_at IS NULL', [$now, $id]) > 0;
        }
        $store = $this->loadFileStore();
        foreach ($store['rules'] as &$r) {
            if (($r['id'] ?? '') === $id && ($r['deleted_at'] ?? null) === null) {
                $r['deleted_at'] = $now;
                $r['is_active'] = false;
                $this->saveFileStore($store);
                return true;
            }
        }
        return false;
    }

    // ── Automation Runs ──────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $run
     * @return array<string, mixed>
     */
    public function recordRun(array $run): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $applied = is_array($run['actions_applied'] ?? null) ? array_values($run['actions_applied']) : [];
        $record = [
            'id' => 'run_' . bin2hex(random_bytes(10)),
            'rule_id' => (string)$run['rule_id'],
            'project_id' => (string)$run['project_id'],
            'task_id' => isset($run['task_id']) && $run['task_id'] !== '' ? (string)$run['task_id'] : null,
            'trigger_event' => (string)$run['trigger_event'],
            'status' => (string)($run['status'] ?? 'executed'),
            'actions_applied' => $applied,
            'error_message' => isset($run['error_message']) ? (string)$run['error_message'] : null,
            'created_at' => $now,
        ];

        $appliedJson = json_encode($applied, JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $record;
            $doc['actions_applied_json'] = $appliedJson;
            unset($doc['actions_applied']);
            $this->db->mongoInsert('pm_automation_runs', $doc);
            return $record;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_automation_runs (id, rule_id, project_id, task_id, trigger_event, status, actions_applied_json, error_message, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [
                    $record['id'], $record['rule_id'], $record['project_id'], $record['task_id'],
                    $record['trigger_event'], $record['status'], $appliedJson, $record['error_message'], $now,
                ]
            );
            return $record;
        }
        $store = $this->loadFileStore();
        $store['runs'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listRunsByProject(string $projectId, int $limit = 50): array
    {
        $limit = max(1, min(100, $limit));
        if ($this->useMongo()) {
            return array_map([$this, 'hydrateRun'], $this->db->mongoFind('pm_automation_runs', ['project_id' => $projectId], ['sort' => ['created_at' => -1], 'limit' => $limit]));
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return array_map([$this, 'hydrateRun'], $this->db->fetchAll('SELECT * FROM pm_automation_runs WHERE project_id = ? ORDER BY created_at DESC LIMIT ' . $limit, [$projectId]));
        }
        $store = $this->loadFileStore();
        $out = [];
        foreach (array_reverse($store['runs']) as $r) {
            if (($r['project_id'] ?? '') === $projectId) {
                $out[] = $this->hydrateRun($r);
            }
        }
        return array_slice($out, 0, $limit);
    }

    // ── Hydration & Storage ──────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateWebhook(array $raw): array
    {
        $events = isset($raw['events']) && is_array($raw['events'])
            ? $raw['events']
            : (json_decode((string)($raw['events_json'] ?? '[]'), true) ?: ['*']);
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'name' => (string)($raw['name'] ?? ''),
            'target_url' => (string)($raw['target_url'] ?? ''),
            'secret_hash' => (string)($raw['secret_hash'] ?? ''),
            'signing_secret' => $this->decryptSigningSecret((string)($raw['signing_secret'] ?? '')),
            'events' => array_values($events),
            'is_active' => (bool)($raw['is_active'] ?? true),
            'created_by' => (string)($raw['created_by'] ?? ''),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
            'deleted_at' => $raw['deleted_at'] ?? null,
        ];
    }

    /**
     * Encrypt a webhook signing secret at rest using HKDF-derived AES-256-GCM when APP_KEY is configured.
     */
    public function encryptSigningSecret(string $plaintext): string
    {
        if ($plaintext === '' || str_starts_with($plaintext, self::SECRET_ENC_PREFIX)) {
            return $plaintext;
        }
        $crypto = $this->getSecretCrypto();
        if ($crypto === null) {
            return $plaintext;
        }
        return self::SECRET_ENC_PREFIX . $crypto->encrypt($plaintext, 'pm_webhook_signing_secret');
    }

    /**
     * Transparently decrypt an encrypted webhook signing secret (preserving legacy plaintext whsec_ rows).
     */
    public function decryptSigningSecret(string $stored): string
    {
        if ($stored === '') {
            return '';
        }
        if (!str_starts_with($stored, self::SECRET_ENC_PREFIX)) {
            return $stored;
        }
        $crypto = $this->getSecretCrypto();
        if ($crypto === null) {
            return '';
        }
        try {
            return $crypto->decrypt(substr($stored, strlen(self::SECRET_ENC_PREFIX)), 'pm_webhook_signing_secret');
        } catch (\Throwable) {
            return '';
        }
    }

    private function getSecretCrypto(): ?Crypto
    {
        $appKey = (string)Env::get('APP_KEY', '');
        if (trim($appKey) === '' || strlen($appKey) < 16) {
            return null;
        }
        try {
            return Crypto::fromMasterKey($appKey, 'nexus-pm-webhooks-v1');
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateRule(array $raw): array
    {
        $conditions = isset($raw['conditions']) && is_array($raw['conditions'])
            ? $raw['conditions']
            : (json_decode((string)($raw['conditions_json'] ?? '{}'), true) ?: []);
        $actions = isset($raw['actions']) && is_array($raw['actions'])
            ? $raw['actions']
            : (json_decode((string)($raw['actions_json'] ?? '[]'), true) ?: []);
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'name' => (string)($raw['name'] ?? ''),
            'trigger_event' => (string)($raw['trigger_event'] ?? ''),
            'conditions' => $conditions,
            'actions' => array_values($actions),
            'is_active' => (bool)($raw['is_active'] ?? true),
            'created_by' => (string)($raw['created_by'] ?? ''),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
            'deleted_at' => $raw['deleted_at'] ?? null,
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateRun(array $raw): array
    {
        $applied = isset($raw['actions_applied']) && is_array($raw['actions_applied'])
            ? $raw['actions_applied']
            : (json_decode((string)($raw['actions_applied_json'] ?? '[]'), true) ?: []);
        return [
            'id' => (string)($raw['id'] ?? ''),
            'rule_id' => (string)($raw['rule_id'] ?? ''),
            'project_id' => (string)($raw['project_id'] ?? ''),
            'task_id' => isset($raw['task_id']) && $raw['task_id'] !== '' ? (string)$raw['task_id'] : null,
            'trigger_event' => (string)($raw['trigger_event'] ?? ''),
            'status' => (string)($raw['status'] ?? 'executed'),
            'actions_applied' => array_values($applied),
            'error_message' => $raw['error_message'] ?? null,
            'created_at' => (string)($raw['created_at'] ?? ''),
        ];
    }

    private function useMongo(): bool
    {
        return $this->db !== null && !$this->db->isSql() && $this->db->isAlive();
    }

    private function useSql(): bool
    {
        return $this->db !== null && $this->db->isSql() && $this->db->isAlive();
    }

    private function ensureSqlTables(): void
    {
        if ($this->sqlTablesEnsured || !$this->useSql()) {
            return;
        }
        if ($this->db->getDriver() === 'sqlite') {
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_webhooks (id VARCHAR(64) PRIMARY KEY, project_id VARCHAR(64) NOT NULL, name VARCHAR(120) NOT NULL, target_url VARCHAR(512) NOT NULL, secret_hash VARCHAR(64) NOT NULL, signing_secret VARCHAR(128) NOT NULL, events_json TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1, created_by VARCHAR(64) NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP, deleted_at TEXT NULL)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_webhook_deliveries (id VARCHAR(64) PRIMARY KEY, webhook_id VARCHAR(64) NOT NULL, project_id VARCHAR(64) NOT NULL, event_type VARCHAR(64) NOT NULL, payload_json TEXT NOT NULL, signature_header VARCHAR(160) NOT NULL, http_status INTEGER NULL, response_excerpt TEXT NULL, status VARCHAR(24) NOT NULL DEFAULT \'pending\', attempt INTEGER NOT NULL DEFAULT 1, duration_ms INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_automation_rules (id VARCHAR(64) PRIMARY KEY, project_id VARCHAR(64) NOT NULL, name VARCHAR(140) NOT NULL, trigger_event VARCHAR(64) NOT NULL, conditions_json TEXT NOT NULL, actions_json TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1, created_by VARCHAR(64) NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP, deleted_at TEXT NULL)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_automation_runs (id VARCHAR(64) PRIMARY KEY, rule_id VARCHAR(64) NOT NULL, project_id VARCHAR(64) NOT NULL, task_id VARCHAR(64) NULL, trigger_event VARCHAR(64) NOT NULL, status VARCHAR(24) NOT NULL DEFAULT \'executed\', actions_applied_json TEXT NULL, error_message TEXT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)');
        } else {
            $migrationFile = dirname(__DIR__, 2) . '/database/migrations/026_create_pm_automation_tables.sql';
            if (is_file($migrationFile)) {
                $sql = (string)file_get_contents($migrationFile);
                foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) {
                    if ($stmt !== '' && !str_starts_with($stmt, '--')) {
                        $this->db->execute($stmt);
                    }
                }
            }
        }
        $this->sqlTablesEnsured = true;
    }

    /**
     * @return array{webhooks: array<int, array<string, mixed>>, deliveries: array<int, array<string, mixed>>, rules: array<int, array<string, mixed>>, runs: array<int, array<string, mixed>>}
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . '/automations_store.json';
        if (!is_file($file)) {
            return ['webhooks' => [], 'deliveries' => [], 'rules' => [], 'runs' => []];
        }
        $dec = json_decode((string)file_get_contents($file), true);
        if (!is_array($dec)) {
            return ['webhooks' => [], 'deliveries' => [], 'rules' => [], 'runs' => []];
        }
        return [
            'webhooks' => is_array($dec['webhooks'] ?? null) ? $dec['webhooks'] : [],
            'deliveries' => is_array($dec['deliveries'] ?? null) ? $dec['deliveries'] : [],
            'rules' => is_array($dec['rules'] ?? null) ? $dec['rules'] : [],
            'runs' => is_array($dec['runs'] ?? null) ? $dec['runs'] : [],
        ];
    }

    /**
     * @param array<string, mixed> $store
     */
    private function saveFileStore(array $store): void
    {
        if (!is_dir($this->storeDir)) {
            @mkdir($this->storeDir, 0700, true);
        }
        @chmod($this->storeDir, 0700);
        $file = $this->storeDir . '/automations_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }
}
