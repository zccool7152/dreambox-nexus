-- 034_mail_domains_settings_folders_tags_filters.sql
-- Dual-domain Webmail (nexus.local + public domain), aliases, catch-all routing,
-- custom folders, custom tags, email filters, and message archiving.

ALTER TABLE users
    ADD COLUMN mail_permissions JSON NULL AFTER mailbox_address;

ALTER TABLE mailboxes
    ADD COLUMN internal_address VARCHAR(191) NULL AFTER domain,
    ADD COLUMN domain_address VARCHAR(191) NULL AFTER internal_address,
    ADD COLUMN default_from_address VARCHAR(191) NULL AFTER domain_address,
    ADD COLUMN signature TEXT NULL AFTER default_from_address,
    ADD COLUMN settings_json JSON NULL AFTER signature,
    ADD UNIQUE INDEX idx_mailboxes_internal_address (internal_address),
    ADD UNIQUE INDEX idx_mailboxes_domain_address (domain_address);

ALTER TABLE mail_messages
    MODIFY COLUMN folder VARCHAR(80) NOT NULL DEFAULT 'inbox',
    ADD COLUMN tags JSON NULL AFTER is_starred,
    ADD COLUMN archived_at DATETIME NULL AFTER tags;

CREATE TABLE IF NOT EXISTS mail_aliases (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    mailbox_id VARCHAR(64) NOT NULL,
    local_part VARCHAR(64) NOT NULL,
    domain VARCHAR(128) NOT NULL,
    address VARCHAR(191) NOT NULL UNIQUE,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_mail_aliases_user (user_id),
    INDEX idx_mail_aliases_mailbox (mailbox_id),
    INDEX idx_mail_aliases_address (address),
    CONSTRAINT fk_mail_aliases_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_mail_aliases_mailbox FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS mail_domain_settings (
    id VARCHAR(64) PRIMARY KEY,
    domain VARCHAR(128) NOT NULL UNIQUE,
    catchall_enabled TINYINT(1) NOT NULL DEFAULT 0,
    catchall_user_id VARCHAR(64) NULL,
    catchall_address VARCHAR(191) NULL,
    updated_by VARCHAR(64) NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_mail_domain_settings_domain (domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS mail_folders (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    name VARCHAR(80) NOT NULL,
    slug VARCHAR(80) NOT NULL,
    color VARCHAR(16) NOT NULL DEFAULT '#0369a1',
    sort_order INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_mail_folders_user_slug (user_id, slug),
    INDEX idx_mail_folders_user (user_id),
    CONSTRAINT fk_mail_folders_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS mail_tags (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    name VARCHAR(64) NOT NULL,
    color VARCHAR(16) NOT NULL DEFAULT '#087068',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_mail_tags_user_name (user_id, name),
    INDEX idx_mail_tags_user (user_id),
    CONSTRAINT fk_mail_tags_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS mail_filters (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    priority INT NOT NULL DEFAULT 10,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    match_mode VARCHAR(8) NOT NULL DEFAULT 'all',
    conditions_json JSON NOT NULL,
    actions_json JSON NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_mail_filters_user_priority (user_id, priority),
    CONSTRAINT fk_mail_filters_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
