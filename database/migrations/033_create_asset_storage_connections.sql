-- 033_create_asset_storage_connections.sql
-- Dreambox Nexus Asset Manager: External Storage Providers & Hybrid Vault Mounting
-- Supports: AWS S3 & S3-Compatible (R2, B2, MinIO, Wasabi, Spaces), Google Drive,
-- Azure Blob Storage, WebDAV / Nextcloud, and SFTP.
-- Compatible with MySQL 8+ / MariaDB 10.6+ / SQLite 3+

CREATE TABLE IF NOT EXISTS asset_storage_connections (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    endpoint_url VARCHAR(512) NULL DEFAULT NULL,
    region VARCHAR(64) NULL DEFAULT NULL,
    bucket_or_root VARCHAR(255) NULL DEFAULT NULL,
    base_prefix VARCHAR(255) NULL DEFAULT NULL,
    auth_mode VARCHAR(32) NOT NULL DEFAULT 'keys',
    config_json TEXT NULL,
    encrypted_credentials TEXT NULL,
    secret_hint VARCHAR(48) NULL DEFAULT NULL,
    allow_private_endpoint TINYINT(1) NOT NULL DEFAULT 0,
    visibility VARCHAR(24) NOT NULL DEFAULT 'private',
    status VARCHAR(24) NOT NULL DEFAULT 'unverified',
    last_verified_at TIMESTAMP NULL DEFAULT NULL,
    last_latency_ms INT NULL DEFAULT NULL,
    last_error TEXT NULL,
    created_by VARCHAR(64) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL
);

CREATE INDEX idx_asset_storage_conn_provider ON asset_storage_connections (provider, deleted_at);
CREATE INDEX idx_asset_storage_conn_owner ON asset_storage_connections (created_by, deleted_at);

ALTER TABLE asset_vaults ADD COLUMN storage_connection_id VARCHAR(64) NULL DEFAULT NULL;
ALTER TABLE asset_vaults ADD COLUMN remote_prefix VARCHAR(255) NULL DEFAULT NULL;

ALTER TABLE assets ADD COLUMN storage_connection_id VARCHAR(64) NULL DEFAULT NULL;
ALTER TABLE assets ADD COLUMN remote_key VARCHAR(512) NULL DEFAULT NULL;
ALTER TABLE assets ADD COLUMN mirror_connection_id VARCHAR(64) NULL DEFAULT NULL;
ALTER TABLE assets ADD COLUMN mirror_remote_key VARCHAR(512) NULL DEFAULT NULL;
ALTER TABLE assets ADD COLUMN last_mirrored_at TIMESTAMP NULL DEFAULT NULL;
