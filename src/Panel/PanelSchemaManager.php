<?php
declare(strict_types=1);

namespace Nexus\Panel;

/**
 * DBPanel MongoDB 8.0 Schema & Index Manager
 *
 * Idempotently creates all 12 core DBPanel collections and unique/compound
 * indexes inside the dedicated `dbpanel` MongoDB database.
 */
class PanelSchemaManager
{
    public const SCHEMA_VERSION = '2026.12.24.01';

    private PanelDatabase $panelDb;

    public function __construct(?PanelDatabase $panelDb = null)
    {
        $this->panelDb = $panelDb ?? new PanelDatabase();
    }

    /**
     * Authoritative definition of all 12 DBPanel core MongoDB collections & indexes.
     *
     * @return array<string, list<array<string, mixed>>>
     */
    public static function definitions(): array
    {
        return [
            'panel_tenants' => [
                ['key' => ['id' => 1], 'name' => 'uniq_tenant_id', 'unique' => true],
                ['key' => ['slug' => 1], 'name' => 'uniq_tenant_slug', 'unique' => true],
                ['key' => ['os_username' => 1], 'name' => 'uniq_tenant_os_user', 'unique' => true],
                ['key' => ['uid' => 1], 'name' => 'uniq_tenant_uid', 'unique' => true],
                ['key' => ['status' => 1], 'name' => 'idx_tenant_status'],
            ],
            'panel_role_contexts' => [
                ['key' => ['id' => 1], 'name' => 'uniq_role_ctx_id', 'unique' => true],
                ['key' => ['user_id' => 1, 'tenant_id' => 1, 'context_role' => 1], 'name' => 'uniq_user_tenant_role', 'unique' => true],
                ['key' => ['user_id' => 1], 'name' => 'idx_role_ctx_user'],
            ],
            'panel_domains' => [
                ['key' => ['id' => 1], 'name' => 'uniq_domain_id', 'unique' => true],
                ['key' => ['fqdn' => 1], 'name' => 'uniq_domain_fqdn', 'unique' => true],
                ['key' => ['tenant_id' => 1, 'status' => 1], 'name' => 'idx_domain_tenant_status'],
            ],
            'panel_vhosts' => [
                ['key' => ['id' => 1], 'name' => 'uniq_vhost_id', 'unique' => true],
                ['key' => ['domain_id' => 1], 'name' => 'uniq_vhost_domain', 'unique' => true],
                ['key' => ['tenant_id' => 1, 'active_revision' => 1], 'name' => 'idx_vhost_tenant_rev'],
            ],
            'panel_ssl_certs' => [
                ['key' => ['id' => 1], 'name' => 'uniq_ssl_id', 'unique' => true],
                ['key' => ['domain_id' => 1, 'status' => 1], 'name' => 'idx_ssl_domain_status'],
                ['key' => ['expires_at' => 1], 'name' => 'idx_ssl_expires_at'],
            ],
            'panel_cf_tunnels' => [
                ['key' => ['id' => 1], 'name' => 'uniq_cf_tunnel_id', 'unique' => true],
                ['key' => ['cf_tunnel_id' => 1], 'name' => 'uniq_cf_remote_tunnel_id', 'unique' => true],
                ['key' => ['tenant_id' => 1, 'status' => 1], 'name' => 'idx_cf_tunnel_tenant_status'],
            ],
            'panel_cf_dns_records' => [
                ['key' => ['id' => 1], 'name' => 'uniq_cf_dns_id', 'unique' => true],
                ['key' => ['zone_id' => 1, 'name' => 1, 'type' => 1], 'name' => 'idx_cf_dns_zone_name_type'],
                ['key' => ['domain_id' => 1], 'name' => 'idx_cf_dns_domain'],
            ],
            'panel_dns_sync_jobs' => [
                ['key' => ['id' => 1], 'name' => 'uniq_dns_sync_id', 'unique' => true],
                ['key' => ['zone_id' => 1, 'created_at' => -1], 'name' => 'idx_dns_sync_zone_created'],
                ['key' => ['status' => 1], 'name' => 'idx_dns_sync_status'],
            ],
            'panel_mailboxes' => [
                ['key' => ['id' => 1], 'name' => 'uniq_mailbox_id', 'unique' => true],
                ['key' => ['email' => 1], 'name' => 'uniq_mailbox_email', 'unique' => true],
                ['key' => ['domain_id' => 1, 'status' => 1], 'name' => 'idx_mailbox_domain_status'],
            ],
            'panel_backups' => [
                ['key' => ['id' => 1], 'name' => 'uniq_backup_id', 'unique' => true],
                ['key' => ['tenant_id' => 1, 'created_at' => -1], 'name' => 'idx_backup_tenant_created'],
                ['key' => ['status' => 1], 'name' => 'idx_backup_status'],
            ],
            'panel_secrets_vault' => [
                ['key' => ['id' => 1], 'name' => 'uniq_secret_id', 'unique' => true],
                ['key' => ['tenant_id' => 1, 'provider' => 1, 'name' => 1], 'name' => 'uniq_secret_tenant_provider_name', 'unique' => true],
                ['key' => ['expires_at' => 1], 'name' => 'idx_secret_expires_at'],
            ],
            'panel_audit_ledger' => [
                ['key' => ['id' => 1], 'name' => 'uniq_panel_audit_id', 'unique' => true],
                ['key' => ['seq' => 1], 'name' => 'uniq_panel_audit_seq', 'unique' => true],
                ['key' => ['entry_hash' => 1], 'name' => 'uniq_panel_audit_entry_hash', 'unique' => true],
                ['key' => ['timestamp' => -1, 'actor' => 1], 'name' => 'idx_panel_audit_ts_actor'],
                ['key' => ['action' => 1, 'target' => 1], 'name' => 'idx_panel_audit_action_target'],
            ],
        ];
    }

    /**
     * Create all collections and indexes idempotently in MongoDB.
     *
     * @return array{schema_version: string, collections: array<string, int>, indexes_ensured: int}
     */
    public function migrate(): array
    {
        $db = $this->panelDb->getConnection();
        $defs = self::definitions();
        $summary = [];
        $totalIndexes = 0;

        foreach ($defs as $collection => $indexes) {
            try {
                $db->mongoCommand(['create' => $collection]);
            } catch (\Throwable $e) {
                $msg = $e->getMessage();
                $code = $e->getCode();
                if ($code !== 48 && stripos($msg, 'already exists') === false) {
                    throw $e;
                }
            }

            $db->mongoCommand([
                'createIndexes' => $collection,
                'indexes' => $indexes,
            ]);

            $summary[$collection] = count($indexes);
            $totalIndexes += count($indexes);
        }

        $db->mongoUpdate(
            '_panel_meta',
            ['key' => 'schema_version'],
            [
                '$set' => [
                    'key' => 'schema_version',
                    'version' => self::SCHEMA_VERSION,
                    'collections_count' => count($defs),
                    'indexes_count' => $totalIndexes,
                    'updated_at' => gmdate('c'),
                ],
            ],
            ['upsert' => true]
        );

        return [
            'schema_version' => self::SCHEMA_VERSION,
            'collections' => $summary,
            'indexes_ensured' => $totalIndexes,
        ];
    }
}
