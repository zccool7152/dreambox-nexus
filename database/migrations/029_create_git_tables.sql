-- 029_create_git_tables.sql
-- Dreambox Nexus Git Front End: Provider Connections & Mirrored Repositories
-- Compatible with MySQL 8+ / MariaDB 10.6+ / SQLite 3+

CREATE TABLE IF NOT EXISTS git_connections (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    label VARCHAR(128) NOT NULL,
    provider VARCHAR(32) NOT NULL DEFAULT 'github',
    base_url VARCHAR(512) NOT NULL,
    auth_type VARCHAR(16) NOT NULL DEFAULT 'pat',
    username VARCHAR(191) NULL,
    encrypted_secret TEXT NULL,
    secret_hint VARCHAR(32) NULL,
    scopes VARCHAR(512) NULL,
    visibility VARCHAR(16) NOT NULL DEFAULT 'private',
    status VARCHAR(24) NOT NULL DEFAULT 'unverified',
    last_verified_at TIMESTAMP NULL DEFAULT NULL,
    last_error TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL
);

CREATE INDEX idx_git_connections_user ON git_connections (user_id, deleted_at);
CREATE INDEX idx_git_connections_provider ON git_connections (provider);
CREATE INDEX idx_git_connections_visibility ON git_connections (visibility, deleted_at);
CREATE INDEX idx_git_connections_deleted ON git_connections (deleted_at);

CREATE TABLE IF NOT EXISTS git_repositories (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    connection_id VARCHAR(64) NULL,
    name VARCHAR(160) NOT NULL,
    slug VARCHAR(191) NOT NULL,
    remote_url VARCHAR(1024) NOT NULL,
    provider VARCHAR(32) NOT NULL DEFAULT 'generic',
    remote_full_name VARCHAR(255) NULL,
    default_branch VARCHAR(128) NOT NULL DEFAULT 'main',
    description TEXT NULL,
    visibility VARCHAR(16) NOT NULL DEFAULT 'private',
    is_private_remote TINYINT(1) NOT NULL DEFAULT 0,
    mirror_path VARCHAR(512) NULL,
    sync_status VARCHAR(24) NOT NULL DEFAULT 'pending',
    last_synced_at TIMESTAMP NULL DEFAULT NULL,
    last_error TEXT NULL,
    head_commit_sha VARCHAR(64) NULL,
    head_commit_message VARCHAR(512) NULL,
    head_commit_at TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL,
    CONSTRAINT fk_git_repositories_connection FOREIGN KEY (connection_id) REFERENCES git_connections(id) ON DELETE SET NULL
);

CREATE INDEX idx_git_repositories_user ON git_repositories (user_id, deleted_at);
CREATE INDEX idx_git_repositories_connection ON git_repositories (connection_id);
CREATE INDEX idx_git_repositories_provider ON git_repositories (provider);
CREATE INDEX idx_git_repositories_visibility ON git_repositories (visibility, deleted_at);
CREATE INDEX idx_git_repositories_slug ON git_repositories (slug);
CREATE INDEX idx_git_repositories_deleted ON git_repositories (deleted_at);
