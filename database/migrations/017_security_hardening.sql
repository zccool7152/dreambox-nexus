-- 017_security_hardening.sql
ALTER TABLE mail_messages
    MODIFY COLUMN subject TEXT NOT NULL;

ALTER TABLE users
    ADD COLUMN session_version INT UNSIGNED NOT NULL DEFAULT 1;

