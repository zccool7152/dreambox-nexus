-- 032_create_assets_tables.sql
-- Dreambox Nexus Asset Manager: Vaults, Unified Assets, Granular ACL Permissions,
-- One-Time/Expiring Share Links & Deep Access Audit Logs
-- Compatible with MySQL 8+ / MariaDB 10.6+ / SQLite 3+

CREATE TABLE IF NOT EXISTS asset_vaults (
    id VARCHAR(64) PRIMARY KEY,
    slug VARCHAR(80) NOT NULL UNIQUE,
    name VARCHAR(120) NOT NULL,
    description TEXT NULL,
    default_encrypted TINYINT(1) NOT NULL DEFAULT 0,
    visibility VARCHAR(24) NOT NULL DEFAULT 'private',
    quota_bytes BIGINT NOT NULL DEFAULT 1073741824,
    allowed_mimes_json TEXT NULL,
    is_system TINYINT(1) NOT NULL DEFAULT 0,
    created_by VARCHAR(64) NOT NULL DEFAULT 'system',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL
);

CREATE INDEX idx_asset_vaults_slug ON asset_vaults (slug);
CREATE INDEX idx_asset_vaults_deleted ON asset_vaults (deleted_at);

CREATE TABLE IF NOT EXISTS assets (
    id VARCHAR(64) PRIMARY KEY,
    vault_id VARCHAR(64) NOT NULL,
    owner_id VARCHAR(64) NOT NULL,
    owner_type VARCHAR(16) NOT NULL DEFAULT 'human',
    source_type VARCHAR(32) NOT NULL DEFAULT 'upload',
    source_id VARCHAR(64) NULL DEFAULT NULL,
    linked_project_id VARCHAR(64) NULL DEFAULT NULL,
    linked_task_id VARCHAR(64) NULL DEFAULT NULL,
    linked_task_key VARCHAR(40) NULL DEFAULT NULL,
    original_filename VARCHAR(255) NOT NULL,
    stored_filename VARCHAR(255) NOT NULL,
    storage_driver VARCHAR(32) NOT NULL DEFAULT 'local_private',
    storage_rel_path VARCHAR(512) NOT NULL,
    mime_type VARCHAR(120) NOT NULL,
    extension VARCHAR(24) NOT NULL DEFAULT '',
    size_bytes BIGINT NOT NULL DEFAULT 0,
    disk_bytes BIGINT NOT NULL DEFAULT 0,
    sha256_hash VARCHAR(64) NOT NULL,
    is_encrypted TINYINT(1) NOT NULL DEFAULT 0,
    encryption_algo VARCHAR(32) NULL DEFAULT NULL,
    visibility VARCHAR(24) NOT NULL DEFAULT 'private',
    classification VARCHAR(32) NOT NULL DEFAULT 'internal',
    tags_json TEXT NULL,
    metadata_json TEXT NULL,
    download_count INT NOT NULL DEFAULT 0,
    last_accessed_at TIMESTAMP NULL DEFAULT NULL,
    last_verified_at TIMESTAMP NULL DEFAULT NULL,
    integrity_status VARCHAR(24) NOT NULL DEFAULT 'verified',
    expires_at TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL,
    CONSTRAINT fk_assets_vault FOREIGN KEY (vault_id) REFERENCES asset_vaults(id) ON DELETE RESTRICT
);

CREATE INDEX idx_assets_vault ON assets (vault_id, deleted_at);
CREATE INDEX idx_assets_owner ON assets (owner_id, deleted_at);
CREATE INDEX idx_assets_source ON assets (source_type, source_id);
CREATE INDEX idx_assets_task ON assets (linked_task_id);
CREATE INDEX idx_assets_mime ON assets (mime_type);
CREATE INDEX idx_assets_sha256 ON assets (sha256_hash);
CREATE INDEX idx_assets_deleted ON assets (deleted_at, created_at);

CREATE TABLE IF NOT EXISTS asset_permissions (
    id VARCHAR(64) PRIMARY KEY,
    asset_id VARCHAR(64) NULL DEFAULT NULL,
    vault_id VARCHAR(64) NULL DEFAULT NULL,
    subject_type VARCHAR(16) NOT NULL,
    subject_id VARCHAR(64) NOT NULL,
    can_view TINYINT(1) NOT NULL DEFAULT 1,
    can_download TINYINT(1) NOT NULL DEFAULT 1,
    can_share TINYINT(1) NOT NULL DEFAULT 0,
    can_manage TINYINT(1) NOT NULL DEFAULT 0,
    can_shred TINYINT(1) NOT NULL DEFAULT 0,
    granted_by VARCHAR(64) NOT NULL,
    expires_at TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_asset_perms_asset ON asset_permissions (asset_id, subject_type, subject_id);
CREATE INDEX idx_asset_perms_vault ON asset_permissions (vault_id, subject_type, subject_id);
CREATE INDEX idx_asset_perms_subject ON asset_permissions (subject_type, subject_id);

CREATE TABLE IF NOT EXISTS asset_share_links (
    id VARCHAR(64) PRIMARY KEY,
    asset_id VARCHAR(64) NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    token_prefix VARCHAR(16) NOT NULL,
    label VARCHAR(160) NULL DEFAULT NULL,
    created_by VARCHAR(64) NOT NULL,
    is_one_time TINYINT(1) NOT NULL DEFAULT 1,
    max_downloads INT NOT NULL DEFAULT 1,
    download_count INT NOT NULL DEFAULT 0,
    require_auth TINYINT(1) NOT NULL DEFAULT 0,
    passphrase_hash VARCHAR(255) NULL DEFAULT NULL,
    allowed_ip_cidr VARCHAR(64) NULL DEFAULT NULL,
    expires_at TIMESTAMP NULL DEFAULT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'active',
    burned_at TIMESTAMP NULL DEFAULT NULL,
    revoked_at TIMESTAMP NULL DEFAULT NULL,
    revoked_by VARCHAR(64) NULL DEFAULT NULL,
    last_accessed_at TIMESTAMP NULL DEFAULT NULL,
    last_accessed_ip VARCHAR(64) NULL DEFAULT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_asset_share_asset FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
);

CREATE INDEX idx_asset_shares_asset ON asset_share_links (asset_id, status);
CREATE INDEX idx_asset_shares_status ON asset_share_links (status, expires_at);
CREATE INDEX idx_asset_shares_creator ON asset_share_links (created_by, created_at);

CREATE TABLE IF NOT EXISTS asset_access_logs (
    id VARCHAR(64) PRIMARY KEY,
    asset_id VARCHAR(64) NULL DEFAULT NULL,
    vault_id VARCHAR(64) NULL DEFAULT NULL,
    share_link_id VARCHAR(64) NULL DEFAULT NULL,
    event_type VARCHAR(48) NOT NULL,
    actor_id VARCHAR(64) NULL DEFAULT NULL,
    actor_type VARCHAR(16) NOT NULL DEFAULT 'human',
    ip_address VARCHAR(64) NULL DEFAULT NULL,
    user_agent VARCHAR(255) NULL DEFAULT NULL,
    trace_id VARCHAR(64) NULL DEFAULT NULL,
    status_code INT NOT NULL DEFAULT 200,
    bytes_transferred BIGINT NOT NULL DEFAULT 0,
    details_json TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_asset_logs_asset ON asset_access_logs (asset_id, created_at);
CREATE INDEX idx_asset_logs_event ON asset_access_logs (event_type, created_at);
CREATE INDEX idx_asset_logs_actor ON asset_access_logs (actor_id, created_at);
CREATE INDEX idx_asset_logs_share ON asset_access_logs (share_link_id, created_at);
