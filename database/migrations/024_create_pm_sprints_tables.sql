-- Migration: 024_create_pm_sprints_tables.sql
-- Nexus PM Sprint 4: Sprints, Milestones, Burndown Snapshots & Task Links
-- Compatible with MySQL 8+ / MariaDB 10.6+ (UTF8MB4)

CREATE TABLE IF NOT EXISTS pm_sprints (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    name VARCHAR(120) NOT NULL,
    goal TEXT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'planned',
    start_date VARCHAR(32) NULL,
    end_date VARCHAR(32) NULL,
    started_at TIMESTAMP NULL DEFAULT NULL,
    completed_at TIMESTAMP NULL DEFAULT NULL,
    committed_points INT NOT NULL DEFAULT 0,
    completed_points INT NOT NULL DEFAULT 0,
    version INT NOT NULL DEFAULT 1,
    created_by VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL,
    INDEX idx_pm_sprints_project_status (project_id, status),
    INDEX idx_pm_sprints_dates (project_id, start_date, end_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_milestones (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    title VARCHAR(160) NOT NULL,
    description TEXT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'open',
    start_date VARCHAR(32) NULL,
    due_date VARCHAR(32) NULL,
    color VARCHAR(16) NOT NULL DEFAULT '#0369a1',
    version INT NOT NULL DEFAULT 1,
    created_by VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL DEFAULT NULL,
    INDEX idx_pm_milestones_project_status (project_id, status),
    INDEX idx_pm_milestones_due (project_id, due_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_sprint_snapshots (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    sprint_id VARCHAR(64) NOT NULL,
    snapshot_date VARCHAR(16) NOT NULL,
    total_points INT NOT NULL DEFAULT 0,
    completed_points INT NOT NULL DEFAULT 0,
    remaining_points INT NOT NULL DEFAULT 0,
    total_tasks INT NOT NULL DEFAULT 0,
    completed_tasks INT NOT NULL DEFAULT 0,
    remaining_tasks INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_pm_sprint_snapshot_day (sprint_id, snapshot_date),
    INDEX idx_pm_snapshots_project (project_id, sprint_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE pm_tasks
    ADD COLUMN IF NOT EXISTS sprint_id VARCHAR(64) NULL AFTER parent_id,
    ADD COLUMN IF NOT EXISTS milestone_id VARCHAR(64) NULL AFTER sprint_id,
    ADD INDEX IF NOT EXISTS idx_pm_tasks_sprint (project_id, sprint_id),
    ADD INDEX IF NOT EXISTS idx_pm_tasks_milestone (project_id, milestone_id);
