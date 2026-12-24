# DBPanel v1.0 Backup & Guided Restore Runbook

Preserves **PCI-DSS v4.0 Req 12.10**, **HIPAA contingency backup controls**, and **EU GDPR Art 32** availability requirements.

## Encryption & Storage

- All backup archives are gzip-compressed and **AES-256-GCM AEAD-encrypted** using per-tenant keys stored exclusively in `SecretsVault` (`scope: backup:archive:aead`).
- Local archives are stored under `0700` directories with `0600` file permissions alongside a SHA-256 `.manifest.json`.
- Cloud targets (**S3-compatible** and **Backblaze B2**) require strict `https://` endpoints (SSRF-blocked against `localhost`, private RFC1918/ULA, and `169.254.169.254`) with credentials encrypted in `SecretsVault`.

## On-Demand & Scheduled Backups

- Navigate to `/panel` → **Backups & Restore** (or call `POST /api/v1/panel/backups`).
- Choose **Incremental (Deduped)** (links `parent_backup_id` and deduplicates unchanged files by SHA-256; promotes cleanly to `full` if no baseline exists) or **Full Baseline**.
- Select granular components: `files`, `databases`, `vhosts`, `dns`, `mail`.
- Configure automated schedules (`@hourly`, `@daily`, `@weekly`, `@monthly`, or 5-field cron) via `POST /api/v1/panel/backups/schedules`.

## Integrity Verification & Guided Restore Drill

1. Click **Verify** (or call `POST /api/v1/panel/backups/{id}/verify`) to validate both the **SHA-256 archive checksum** and the **AES-256-GCM authentication tag**.
2. Any corrupted or tampered archive fails verification (`422`) and logs `backup.verify.failed` to `AuditLedger`.
3. Select the snapshot and desired components (`files`, `databases`, `vhosts`, `dns`, `mail`), then execute **Verify & Restore Selected** (`POST /api/v1/panel/backups/{id}/restore`).
4. Restore unconditionally re-verifies integrity BEFORE writing any file, resolves incremental parent chains automatically, enforces `realpath()` confinement inside the tenant root, and audits `backup.restore`.
