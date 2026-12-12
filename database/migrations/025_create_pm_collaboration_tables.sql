-- Migration: 025_create_pm_collaboration_tables.sql
-- Nexus PM Sprint 5: Threaded Comments, Private Attachments, Notifications & Activity Feed
-- Compatible with MySQL 8+ / MariaDB 10.6+ (UTF8MB4)

CREATE TABLE IF NOT EXISTS pm_comments (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    task_id VARCHAR(64) NOT NULL,
    parent_comment_id VARCHAR(64) NULL DEFAULT NULL,
    author_id VARCHAR(64) NOT NULL,
    author_type VARCHAR(16) NOT NULL DEFAULT 'human',
    body_raw TEXT NOT NULL,
    body_html TEXT NOT NULL,
    mentions_json TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL,
    INDEX idx_pm_comments_task (task_id, created_at),
    INDEX idx_pm_comments_project (project_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_attachments (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    task_id VARCHAR(64) NOT NULL,
    uploader_id VARCHAR(64) NOT NULL,
    uploader_type VARCHAR(16) NOT NULL DEFAULT 'human',
    original_filename VARCHAR(255) NOT NULL,
    stored_filename VARCHAR(128) NOT NULL,
    mime_type VARCHAR(120) NOT NULL,
    size_bytes INT NOT NULL DEFAULT 0,
    sha256_hash VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL,
    INDEX idx_pm_attachments_task (task_id, created_at),
    INDEX idx_pm_attachments_project (project_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_notifications (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    recipient_id VARCHAR(64) NOT NULL,
    recipient_type VARCHAR(16) NOT NULL DEFAULT 'human',
    project_id VARCHAR(64) NOT NULL,
    task_id VARCHAR(64) NULL DEFAULT NULL,
    event_type VARCHAR(48) NOT NULL,
    title VARCHAR(200) NOT NULL,
    body TEXT NULL,
    actor_id VARCHAR(64) NOT NULL,
    actor_type VARCHAR(16) NOT NULL DEFAULT 'human',
    is_read TINYINT(1) NOT NULL DEFAULT 0,
    read_at TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_pm_notifications_recipient (recipient_id, is_read, created_at),
    INDEX idx_pm_notifications_project (project_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_activity_events (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    task_id VARCHAR(64) NULL DEFAULT NULL,
    actor_id VARCHAR(64) NOT NULL,
    actor_type VARCHAR(16) NOT NULL DEFAULT 'human',
    event_type VARCHAR(48) NOT NULL,
    summary VARCHAR(255) NOT NULL,
    payload_json TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_pm_activity_project (project_id, created_at),
    INDEX idx_pm_activity_task (task_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
