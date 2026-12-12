-- 020_create_executive_inquiries_table.sql
CREATE TABLE IF NOT EXISTS executive_inquiries (
    id VARCHAR(64) PRIMARY KEY,
    reference_code VARCHAR(32) NOT NULL,
    engagement_track VARCHAR(64) NOT NULL,
    sender_name_encrypted TEXT NOT NULL,
    sender_email_encrypted TEXT NOT NULL,
    sender_email_masked VARCHAR(191) NOT NULL,
    organization_encrypted TEXT NULL,
    message_encrypted TEXT NOT NULL,
    consent_version VARCHAR(32) NOT NULL DEFAULT 'v1.0',
    scan_status VARCHAR(32) NOT NULL DEFAULT 'clean',
    spam_score DECIMAL(6,2) NOT NULL DEFAULT 0.00,
    audit_hash VARCHAR(64) NOT NULL,
    trace_id VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'new',
    ip_hash VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_exec_inquiries_ref (reference_code),
    INDEX idx_exec_inquiries_status (status),
    INDEX idx_exec_inquiries_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
