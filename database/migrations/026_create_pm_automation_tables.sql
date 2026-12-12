-- Migration: 026_create_pm_automation_tables.sql
-- Nexus PM Sprint 6: Outbound Webhooks, Delivery Logs, Workflow Automation Rules & Runs
-- Compatible with MySQL 8+ / MariaDB 10.6+ (UTF8MB4)

CREATE TABLE IF NOT EXISTS pm_webhooks (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    name VARCHAR(120) NOT NULL,
    target_url VARCHAR(512) NOT NULL,
    secret_hash VARCHAR(64) NOT NULL,
    signing_secret VARCHAR(128) NOT NULL,
    events_json TEXT NOT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_by VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL,
    INDEX idx_pm_webhooks_project (project_id, is_active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_webhook_deliveries (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    webhook_id VARCHAR(64) NOT NULL,
    project_id VARCHAR(64) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    payload_json TEXT NOT NULL,
    signature_header VARCHAR(160) NOT NULL,
    http_status INT NULL DEFAULT NULL,
    response_excerpt TEXT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'pending',
    attempt INT NOT NULL DEFAULT 1,
    duration_ms INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_pm_wh_deliv_webhook (webhook_id, created_at),
    INDEX idx_pm_wh_deliv_project (project_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_automation_rules (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    name VARCHAR(140) NOT NULL,
    trigger_event VARCHAR(64) NOT NULL,
    conditions_json TEXT NOT NULL,
    actions_json TEXT NOT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_by VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL,
    INDEX idx_pm_auto_rules_project (project_id, trigger_event, is_active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_automation_runs (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    rule_id VARCHAR(64) NOT NULL,
    project_id VARCHAR(64) NOT NULL,
    task_id VARCHAR(64) NULL DEFAULT NULL,
    trigger_event VARCHAR(64) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'executed',
    actions_applied_json TEXT NULL,
    error_message TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_pm_auto_runs_project (project_id, created_at),
    INDEX idx_pm_auto_runs_rule (rule_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
