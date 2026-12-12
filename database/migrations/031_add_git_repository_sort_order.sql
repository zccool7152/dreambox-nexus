-- 031_add_git_repository_sort_order.sql
-- Dreambox Nexus Git Front End: Persistent Repository Ordering
-- Compatible with MySQL 8+ / MariaDB 10.6+ / SQLite 3+

ALTER TABLE git_repositories
    ADD COLUMN sort_order INT NOT NULL DEFAULT 0;

CREATE INDEX idx_git_repositories_sort_order ON git_repositories (sort_order, updated_at);
