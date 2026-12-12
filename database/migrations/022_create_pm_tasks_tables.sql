-- 022_create_pm_tasks_tables.sql
-- Dreambox Nexus PM (Sprint 2): Work Items, Dependencies, Counters & Idempotency Keys

CREATE TABLE IF NOT EXISTS pm_task_counters (
    project_id VARCHAR(64) PRIMARY KEY,
    last_number INT NOT NULL DEFAULT 0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_tasks (
    id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    task_key VARCHAR(32) NOT NULL,
    parent_id VARCHAR(64) NULL,
    item_type VARCHAR(24) NOT NULL DEFAULT 'task',
    title VARCHAR(255) NOT NULL,
    description TEXT NULL,
    acceptance_criteria TEXT NULL,
    status_slug VARCHAR(48) NOT NULL DEFAULT 'todo',
    priority VARCHAR(16) NOT NULL DEFAULT 'medium',
    assignee_id VARCHAR(64) NULL,
    assignee_type VARCHAR(16) NOT NULL DEFAULT 'human',
    reporter_id VARCHAR(64) NOT NULL,
    story_points INT NULL,
    due_date VARCHAR(32) NULL,
    labels_json TEXT NULL,
    metadata_json TEXT NULL,
    position INT NOT NULL DEFAULT 0,
    version INT NOT NULL DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL,
    UNIQUE KEY uk_pm_tasks_key (project_id, task_key),
    INDEX idx_pm_tasks_project_status (project_id, status_slug, deleted_at),
    INDEX idx_pm_tasks_parent (parent_id),
    INDEX idx_pm_tasks_assignee (assignee_id),
    INDEX idx_pm_tasks_priority (priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_task_dependencies (
    id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    blocker_task_id VARCHAR(64) NOT NULL,
    blocked_task_id VARCHAR(64) NOT NULL,
    relation_type VARCHAR(24) NOT NULL DEFAULT 'blocks',
    created_by VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_pm_dep_edge (blocker_task_id, blocked_task_id),
    INDEX idx_pm_dep_project (project_id),
    INDEX idx_pm_dep_blocker (blocker_task_id),
    INDEX idx_pm_dep_blocked (blocked_task_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_idempotency_keys (
    idempotency_key VARCHAR(128) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    method VARCHAR(12) NOT NULL,
    path VARCHAR(255) NOT NULL,
    request_hash VARCHAR(64) NOT NULL,
    status_code INT NOT NULL,
    response_body MEDIUMTEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at INT NOT NULL,
    INDEX idx_pm_idem_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
