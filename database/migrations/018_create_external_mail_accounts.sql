-- 018_create_external_mail_accounts.sql
CREATE TABLE IF NOT EXISTS mail_accounts (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    email_address VARCHAR(191) NOT NULL,
    from_name VARCHAR(128) NULL,
    smtp_host VARCHAR(255) NOT NULL,
    smtp_port INT NOT NULL DEFAULT 587,
    smtp_encryption VARCHAR(16) NOT NULL DEFAULT 'tls',
    smtp_username VARCHAR(255) NOT NULL,
    smtp_password_encrypted TEXT NOT NULL,
    incoming_protocol VARCHAR(16) NOT NULL DEFAULT 'imap',
    incoming_host VARCHAR(255) NOT NULL,
    incoming_port INT NOT NULL DEFAULT 993,
    incoming_encryption VARCHAR(16) NOT NULL DEFAULT 'ssl',
    incoming_username VARCHAR(255) NOT NULL,
    incoming_password_encrypted TEXT NOT NULL,
    allow_self_signed TINYINT(1) NOT NULL DEFAULT 0,
    is_default TINYINT(1) NOT NULL DEFAULT 0,
    last_synced_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_mail_accounts_user (user_id),
    CONSTRAINT fk_mail_accounts_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

