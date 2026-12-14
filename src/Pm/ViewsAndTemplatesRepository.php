<?php
declare(strict_types=1);

namespace Nexus\Pm;

use Nexus\Database\Database;

/**
 * Dual-Storage Repository for Executive Saved Views & Reusable Project Templates
 * Supports MongoDB + SQL + 0700 Private File Fallback.
 */
class ViewsAndTemplatesRepository
{
    private ?Database $db;
    private string $storeDir;
    private bool $sqlTablesEnsured = false;

    public function __construct(?Database $db = null, ?string $storeDir = null)
    {
        $this->db = $db;
        $this->storeDir = rtrim($storeDir ?? (dirname(__DIR__, 2) . '/storage/app/private/pm'), '/\\');
    }

    // ── Built-in Starter Templates ───────────────────────────────────────────

    /**
     * @return array<int, array<string, mixed>>
     */
    public static function getBuiltinTemplates(): array
    {
        return [
            [
                'id' => 'tpl_agile_software_sprint',
                'slug' => 'agile-software-sprint',
                'name' => 'Agile Software Sprint',
                'category' => 'engineering',
                'description' => 'Full-stack software delivery sprint with architecture spec, API contract, backend, frontend, and QA sign-off tasks.',
                'is_builtin' => true,
                'starter_tasks' => [
                    ['title' => 'Define OpenAPI 3.0.3 contract & schema', 'item_type' => 'story', 'priority' => 'high', 'story_points' => 3, 'labels' => ['api', 'spec']],
                    ['title' => 'Implement core domain service & repository', 'item_type' => 'task', 'priority' => 'high', 'story_points' => 5, 'labels' => ['backend']],
                    ['title' => 'Build CSP-safe UI views & client interactions', 'item_type' => 'task', 'priority' => 'medium', 'story_points' => 5, 'labels' => ['frontend']],
                    ['title' => 'Write automated regression & security tests', 'item_type' => 'task', 'priority' => 'high', 'story_points' => 3, 'labels' => ['qa', 'security']],
                ],
            ],
            [
                'id' => 'tpl_ai_agent_research',
                'slug' => 'ai-agent-research-pipeline',
                'name' => 'AI Agent Research Pipeline',
                'category' => 'ai-agents',
                'description' => 'Multi-agent research and synthesis workflow with HITL review gates, context packs, and evaluation checkpoints.',
                'is_builtin' => true,
                'starter_tasks' => [
                    ['title' => 'Scope research objectives & agent guardrails', 'item_type' => 'epic', 'priority' => 'high', 'story_points' => 3, 'labels' => ['governance']],
                    ['title' => 'Agent literature & codebase ingestion pass', 'item_type' => 'task', 'priority' => 'high', 'story_points' => 5, 'labels' => ['agent-ready', 'research']],
                    ['title' => 'Human-in-the-Loop quality & citation sign-off', 'item_type' => 'task', 'priority' => 'critical', 'story_points' => 2, 'labels' => ['hitl', 'review']],
                    ['title' => 'Publish executive synthesis report', 'item_type' => 'story', 'priority' => 'medium', 'story_points' => 3, 'labels' => ['deliverable']],
                ],
            ],
            [
                'id' => 'tpl_secops_incident',
                'slug' => 'secops-incident-response',
                'name' => 'SecOps Incident Response',
                'category' => 'security',
                'description' => 'NIST CSF 2.0 / PCI-DSS compliant incident triage, containment, forensic audit, and post-mortem workflow.',
                'is_builtin' => true,
                'starter_tasks' => [
                    ['title' => 'Triage alert & verify blast radius', 'item_type' => 'bug', 'priority' => 'critical', 'story_points' => 2, 'labels' => ['secops', 'triage']],
                    ['title' => 'Contain affected credentials & isolate host', 'item_type' => 'task', 'priority' => 'critical', 'story_points' => 3, 'labels' => ['containment']],
                    ['title' => 'Verify SHA-256 audit hash-chain & export forensic logs', 'item_type' => 'task', 'priority' => 'high', 'story_points' => 3, 'labels' => ['forensics', 'compliance']],
                    ['title' => 'Author blameless post-mortem & remediation backlog', 'item_type' => 'story', 'priority' => 'medium', 'story_points' => 2, 'labels' => ['postmortem']],
                ],
            ],
        ];
    }

    // ── Saved Views ──────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function createSavedView(string $ownerId, array $input): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $filters = is_array($input['filters'] ?? null) ? $input['filters'] : [];
        $record = [
            'id' => 'viw_' . bin2hex(random_bytes(10)),
            'project_id' => isset($input['project_id']) && trim((string)$input['project_id']) !== '' ? trim((string)$input['project_id']) : null,
            'owner_id' => $ownerId,
            'name' => trim((string)($input['name'] ?? 'Saved View')),
            'filters' => $filters,
            'is_shared' => !empty($input['is_shared']),
            'created_at' => $now,
            'updated_at' => $now,
        ];
        $filtersJson = json_encode($filters, JSON_UNESCAPED_SLASHES);

        if ($this->useMongo()) {
            $doc = $record;
            $doc['filters_json'] = $filtersJson;
            unset($doc['filters']);
            $this->db->mongoInsert('pm_saved_views', $doc);
            return $record;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $this->db->execute(
                'INSERT INTO pm_saved_views (id, project_id, owner_id, name, filters_json, is_shared, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                [$record['id'], $record['project_id'], $ownerId, $record['name'], $filtersJson, $record['is_shared'] ? 1 : 0, $now, $now]
            );
            return $record;
        }
        $store = $this->loadFileStore();
        $store['saved_views'][] = $record;
        $this->saveFileStore($store);
        return $record;
    }

    /**
     * @param array<int, string>|null $accessibleProjectIds When provided, shared views scoped to a project_id are only returned if that project_id is in this list.
     * @return array<int, array<string, mixed>>
     */
    public function listSavedViewsForUser(string $userId, ?string $projectId = null, ?array $accessibleProjectIds = null): array
    {
        if ($this->useMongo()) {
            $docs = $this->db->mongoFind('pm_saved_views', []);
            $all = array_map([$this, 'hydrateSavedView'], $docs);
        } elseif ($this->useSql()) {
            $this->ensureSqlTables();
            $rows = $this->db->fetchAll('SELECT * FROM pm_saved_views WHERE owner_id = ? OR is_shared = 1 ORDER BY created_at DESC', [$userId]);
            $all = array_map([$this, 'hydrateSavedView'], $rows);
        } else {
            $store = $this->loadFileStore();
            $all = array_map([$this, 'hydrateSavedView'], $store['saved_views']);
        }

        $out = [];
        foreach ($all as $v) {
            $isOwner = ($v['owner_id'] ?? '') === $userId;
            if (!$isOwner && empty($v['is_shared'])) {
                continue;
            }
            if (!$isOwner && $accessibleProjectIds !== null && !empty($v['project_id'])) {
                if (!in_array((string)$v['project_id'], $accessibleProjectIds, true)) {
                    continue;
                }
            }
            if ($projectId !== null && $projectId !== '' && ($v['project_id'] ?? null) !== $projectId) {
                continue;
            }
            $out[] = $v;
        }
        return $out;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findSavedViewById(string $id): ?array
    {
        if ($this->useMongo()) {
            $doc = $this->db->mongoFindOne('pm_saved_views', ['id' => $id]);
            return $doc !== null ? $this->hydrateSavedView($doc) : null;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            $row = $this->db->fetch('SELECT * FROM pm_saved_views WHERE id = ?', [$id]);
            return $row !== null ? $this->hydrateSavedView($row) : null;
        }
        $store = $this->loadFileStore();
        foreach ($store['saved_views'] as $v) {
            if (($v['id'] ?? '') === $id) {
                return $this->hydrateSavedView($v);
            }
        }
        return null;
    }

    public function deleteSavedView(string $id): bool
    {
        if ($this->useMongo()) {
            return $this->db->mongoDelete('pm_saved_views', ['id' => $id]) > 0;
        }
        if ($this->useSql()) {
            $this->ensureSqlTables();
            return $this->db->execute('DELETE FROM pm_saved_views WHERE id = ?', [$id]) > 0;
        }
        $store = $this->loadFileStore();
        $before = count($store['saved_views']);
        $store['saved_views'] = array_values(array_filter($store['saved_views'], static fn(array $v): bool => ($v['id'] ?? '') !== $id));
        if (count($store['saved_views']) < $before) {
            $this->saveFileStore($store);
            return true;
        }
        return false;
    }

    // ── Templates ────────────────────────────────────────────────────────────

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listTemplates(): array
    {
        $builtins = self::getBuiltinTemplates();
        $custom = [];
        if ($this->useMongo()) {
            $custom = array_map([$this, 'hydrateTemplate'], $this->db->mongoFind('pm_project_templates', []));
        } elseif ($this->useSql()) {
            $this->ensureSqlTables();
            $custom = array_map([$this, 'hydrateTemplate'], $this->db->fetchAll('SELECT * FROM pm_project_templates ORDER BY created_at DESC'));
        } else {
            $store = $this->loadFileStore();
            $custom = array_map([$this, 'hydrateTemplate'], $store['templates']);
        }
        return array_merge($builtins, $custom);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findTemplateByIdOrSlug(string $idOrSlug): ?array
    {
        foreach ($this->listTemplates() as $t) {
            if (($t['id'] ?? '') === $idOrSlug || ($t['slug'] ?? '') === $idOrSlug) {
                return $t;
            }
        }
        return null;
    }

    // ── Hydration & Storage ──────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateSavedView(array $raw): array
    {
        $filters = isset($raw['filters']) && is_array($raw['filters'])
            ? $raw['filters']
            : (json_decode((string)($raw['filters_json'] ?? '{}'), true) ?: []);
        return [
            'id' => (string)($raw['id'] ?? ''),
            'project_id' => isset($raw['project_id']) && $raw['project_id'] !== '' ? (string)$raw['project_id'] : null,
            'owner_id' => (string)($raw['owner_id'] ?? ''),
            'name' => (string)($raw['name'] ?? ''),
            'filters' => $filters,
            'is_shared' => (bool)($raw['is_shared'] ?? false),
            'created_at' => (string)($raw['created_at'] ?? ''),
            'updated_at' => (string)($raw['updated_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    private function hydrateTemplate(array $raw): array
    {
        $tasks = isset($raw['starter_tasks']) && is_array($raw['starter_tasks'])
            ? $raw['starter_tasks']
            : (json_decode((string)($raw['starter_tasks_json'] ?? '[]'), true) ?: []);
        return [
            'id' => (string)($raw['id'] ?? ''),
            'slug' => (string)($raw['slug'] ?? ''),
            'name' => (string)($raw['name'] ?? ''),
            'category' => (string)($raw['category'] ?? 'general'),
            'description' => $raw['description'] ?? null,
            'starter_tasks' => $tasks,
            'is_builtin' => (bool)($raw['is_builtin'] ?? false),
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
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_saved_views (id VARCHAR(64) PRIMARY KEY, project_id VARCHAR(64) NULL, owner_id VARCHAR(64) NOT NULL, name VARCHAR(120) NOT NULL, filters_json TEXT NOT NULL, is_shared INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)');
            $this->db->execute('CREATE TABLE IF NOT EXISTS pm_project_templates (id VARCHAR(64) PRIMARY KEY, slug VARCHAR(80) NOT NULL UNIQUE, name VARCHAR(140) NOT NULL, category VARCHAR(64) NOT NULL DEFAULT \'general\', description TEXT NULL, default_statuses_json TEXT NULL, starter_tasks_json TEXT NOT NULL, is_builtin INTEGER NOT NULL DEFAULT 0, created_by VARCHAR(64) NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)');
        } else {
            $migrationFile = dirname(__DIR__, 2) . '/database/migrations/028_create_pm_views_and_templates_tables.sql';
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
     * @return array{saved_views: array<int, array<string, mixed>>, templates: array<int, array<string, mixed>>}
     */
    private function loadFileStore(): array
    {
        $file = $this->storeDir . '/views_templates_store.json';
        if (!is_file($file)) {
            return ['saved_views' => [], 'templates' => []];
        }
        $dec = json_decode((string)file_get_contents($file), true);
        if (!is_array($dec)) {
            return ['saved_views' => [], 'templates' => []];
        }
        return [
            'saved_views' => is_array($dec['saved_views'] ?? null) ? $dec['saved_views'] : [],
            'templates' => is_array($dec['templates'] ?? null) ? $dec['templates'] : [],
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
        $file = $this->storeDir . '/views_templates_store.json';
        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0600);
        rename($tmp, $file);
    }
}
