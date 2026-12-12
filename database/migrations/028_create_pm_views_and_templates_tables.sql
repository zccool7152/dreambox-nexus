-- Dreambox Nexus PM — Sprint 8: Executive Saved Views & Reusable Project Templates
-- Compatible with MySQL 8+ / MariaDB 10.6+ / SQLite 3+

CREATE TABLE IF NOT EXISTS pm_saved_views (
    id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(64) NULL,
    owner_id VARCHAR(64) NOT NULL,
    name VARCHAR(120) NOT NULL,
    filters_json TEXT NOT NULL,
    is_shared TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_pm_saved_views_owner ON pm_saved_views (owner_id, project_id);

CREATE TABLE IF NOT EXISTS pm_project_templates (
    id VARCHAR(64) PRIMARY KEY,
    slug VARCHAR(80) NOT NULL UNIQUE,
    name VARCHAR(140) NOT NULL,
    category VARCHAR(64) NOT NULL DEFAULT 'general',
    description TEXT NULL,
    default_statuses_json TEXT NULL,
    starter_tasks_json TEXT NOT NULL,
    is_builtin TINYINT(1) NOT NULL DEFAULT 0,
    created_by VARCHAR(64) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_pm_templates_category ON pm_project_templates (category);
