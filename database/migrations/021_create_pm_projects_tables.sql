-- 021_create_pm_projects_tables.sql
-- Dreambox Nexus PM (Sprint 1): Projects, Project Members & Workflow Statuses

CREATE TABLE IF NOT EXISTS pm_projects (
    id VARCHAR(64) PRIMARY KEY,
    project_key VARCHAR(16) NOT NULL,
    name VARCHAR(160) NOT NULL,
    description TEXT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'active',
    visibility VARCHAR(32) NOT NULL DEFAULT 'private',
    owner_id VARCHAR(64) NOT NULL,
    agent_policy_json TEXT NULL,
    settings_json TEXT NULL,
    version INT NOT NULL DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL,
    UNIQUE KEY uk_pm_projects_key (project_key),
    INDEX idx_pm_projects_status (status),
    INDEX idx_pm_projects_owner (owner_id),
    INDEX idx_pm_projects_deleted (deleted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_project_members (
    id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NOT NULL,
    member_type VARCHAR(16) NOT NULL DEFAULT 'human',
    role VARCHAR(32) NOT NULL DEFAULT 'member',
    added_by VARCHAR(64) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_pm_project_member (project_id, user_id),
    INDEX idx_pm_members_project (project_id),
    INDEX idx_pm_members_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_workflow_statuses (
    id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    slug VARCHAR(48) NOT NULL,
    name VARCHAR(64) NOT NULL,
    category VARCHAR(24) NOT NULL DEFAULT 'todo',
    color VARCHAR(16) NOT NULL DEFAULT '#38bdf8',
    position INT NOT NULL DEFAULT 0,
    wip_limit INT NULL,
    is_default TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_pm_workflow_slug (project_id, slug),
    INDEX idx_pm_workflow_order (project_id, position)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
