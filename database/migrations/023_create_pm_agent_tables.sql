-- 023_create_pm_agent_tables.sql
-- Dreambox Nexus PM (Sprint 3): AI Agent Profiles, Scoped API Tokens, Task Leases & Handoffs

CREATE TABLE IF NOT EXISTS pm_agent_profiles (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    slug VARCHAR(64) NOT NULL,
    model_hint VARCHAR(80) NULL,
    capabilities_json TEXT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'active',
    created_by VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_pm_agent_slug (slug),
    INDEX idx_pm_agent_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_api_tokens (
    id VARCHAR(64) PRIMARY KEY,
    agent_id VARCHAR(64) NOT NULL,
    name VARCHAR(120) NOT NULL,
    token_prefix VARCHAR(24) NOT NULL,
    token_hash VARCHAR(64) NOT NULL,
    scopes_json TEXT NOT NULL,
    project_ids_json TEXT NULL,
    expires_at INT NULL,
    last_used_at TIMESTAMP NULL DEFAULT NULL,
    revoked_at TIMESTAMP NULL DEFAULT NULL,
    created_by VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_pm_token_hash (token_hash),
    INDEX idx_pm_token_agent (agent_id),
    INDEX idx_pm_token_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_task_leases (
    id VARCHAR(64) PRIMARY KEY,
    task_id VARCHAR(64) NOT NULL,
    project_id VARCHAR(64) NOT NULL,
    holder_id VARCHAR(64) NOT NULL,
    holder_type VARCHAR(16) NOT NULL DEFAULT 'agent',
    lease_token VARCHAR(64) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'active',
    claimed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    heartbeat_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at INT NOT NULL,
    released_at TIMESTAMP NULL DEFAULT NULL,
    INDEX idx_pm_lease_task_status (task_id, status),
    INDEX idx_pm_lease_project_status (project_id, status),
    INDEX idx_pm_lease_holder (holder_id),
    INDEX idx_pm_lease_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pm_task_handoffs (
    id VARCHAR(64) PRIMARY KEY,
    task_id VARCHAR(64) NOT NULL,
    project_id VARCHAR(64) NOT NULL,
    author_id VARCHAR(64) NOT NULL,
    author_type VARCHAR(16) NOT NULL DEFAULT 'agent',
    summary TEXT NOT NULL,
    next_steps TEXT NULL,
    artifacts_json TEXT NULL,
    status_hint VARCHAR(48) NULL,
    trace_id VARCHAR(64) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_pm_handoff_task (task_id, created_at),
    INDEX idx_pm_handoff_project (project_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
