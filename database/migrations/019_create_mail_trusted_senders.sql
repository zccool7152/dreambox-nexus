-- 019_create_mail_trusted_senders.sql
CREATE TABLE IF NOT EXISTS mail_trusted_senders (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    pattern VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_mail_trusted_user_pattern (user_id, pattern),
    INDEX idx_mail_trusted_user (user_id),
    CONSTRAINT fk_mail_trusted_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

