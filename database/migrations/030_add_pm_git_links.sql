-- 030_add_pm_git_links.sql
-- Dreambox Nexus PM <-> Git Workspace Integration
-- Ties PM project workspaces to Git repositories and tracks per-ticket Git branches.

ALTER TABLE pm_projects
    ADD COLUMN git_repo_id VARCHAR(64) NULL AFTER owner_id,
    ADD INDEX idx_pm_projects_git_repo (git_repo_id);

ALTER TABLE pm_tasks
    ADD COLUMN git_branch VARCHAR(160) NULL AFTER task_key,
    ADD INDEX idx_pm_tasks_git_branch (project_id, git_branch);
