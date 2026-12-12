-- Dreambox Nexus PM — Sprint 7: Human-in-the-Loop (HITL) Governance, Time & AI Cost Ledger
-- Compatible with MySQL 8+ / MariaDB 10.6+ / SQLite 3+

CREATE TABLE IF NOT EXISTS pm_approvals (
    id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    task_id VARCHAR(64) NOT NULL,
    requester_id VARCHAR(64) NOT NULL,
    requester_type VARCHAR(16) NOT NULL DEFAULT 'agent',
    action_type VARCHAR(64) NOT NULL,
    summary VARCHAR(255) NOT NULL,
    proposal_json TEXT NOT NULL,
    before_json TEXT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'pending',
    reviewer_id VARCHAR(64) NULL,
    decision_reason TEXT NULL,
    decided_at TIMESTAMP NULL DEFAULT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_pm_approvals_project_status ON pm_approvals (project_id, status);
CREATE INDEX idx_pm_approvals_task ON pm_approvals (task_id, status);

CREATE TABLE IF NOT EXISTS pm_time_entries (
    id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    task_id VARCHAR(64) NOT NULL,
    actor_id VARCHAR(64) NOT NULL,
    actor_type VARCHAR(16) NOT NULL DEFAULT 'human',
    minutes INTEGER NOT NULL,
    billable TINYINT(1) NOT NULL DEFAULT 1,
    note TEXT NULL,
    logged_date VARCHAR(16) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_pm_time_project ON pm_time_entries (project_id, logged_date);
CREATE INDEX idx_pm_time_task ON pm_time_entries (task_id);
CREATE INDEX idx_pm_time_actor ON pm_time_entries (actor_id);

CREATE TABLE IF NOT EXISTS pm_agent_usage_logs (
    id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(64) NOT NULL,
    task_id VARCHAR(64) NOT NULL,
    agent_id VARCHAR(64) NOT NULL,
    model_name VARCHAR(120) NOT NULL,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd DECIMAL(12, 6) NOT NULL DEFAULT 0.000000,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    trace_id VARCHAR(64) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_pm_usage_project ON pm_agent_usage_logs (project_id, created_at);
CREATE INDEX idx_pm_usage_task ON pm_agent_usage_logs (task_id);
CREATE INDEX idx_pm_usage_agent ON pm_agent_usage_logs (agent_id);
