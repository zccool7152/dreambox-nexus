# cPanel, DirectAdmin & Plesk Migration Guide

DBPanel v1.0 provides an **admin-only two-stage migration importer** (`GET /api/v1/panel/migrations`, `POST /api/v1/panel/migrations/analyze`, `POST /api/v1/panel/migrations/{id}/execute`) using a pure-PHP hardened USTAR `.tar`/`.tar.gz` extractor.

## Supported Source Formats

| Source Panel | Auto-Detection Markers | Mapped Entities |
| :--- | :--- | :--- |
| **cPanel** (`cpmove-*.tar.gz`) | `cp/` + `homedir/` (or `cpmove-*` wrapper) | Primary/addon domains, MySQL dumps, mailboxes, forwarders, BIND DNS zones, cron jobs, SSL certs, `public_html` |
| **DirectAdmin** | `backup/user.conf` or `user.conf` + `domains.list` | Domains, MySQL dumps, mailboxes, aliases/forwarders, DNS zones, cron jobs, `public_html` |
| **Plesk** | `backup_info_*.xml` or `manifest.xml` | Client/domains, MySQL/PostgreSQL DBs, mailboxes, DNS records, cron jobs, SSL certs, `httpdocs` |

## Security Protections During Extraction

- **Zip-slip / Traversal Defense**: Rejects leading `/`, `..` segments, backslashes, NUL bytes, and Windows drive letters (`422`).
- **Symlink & Device Blocking**: Rejects escaping symlinks/hardlinks and block/char device or FIFO entries (`422`).
- **SUID/SGID Stripping**: Strips `07000` special bits from all imported files and logs `stripped_suid_count`.
- **Plesk XXE Defense**: Rejects `<!DOCTYPE` and `<!ENTITY` declarations before parsing XML with `LIBXML_NONET`.

## Two-Stage Import Workflow

1. **Stage 1 — Dry-Run Compatibility Report**:
   - Open `/panel` → **Migrator**, select source panel (`auto` or explicit), and upload `.tar.gz`.
   - DBPanel extracts into an isolated `0700` temp directory, computes `archive_sha256`, flags warnings (e.g., Apache `.htaccess` `php_flag`/`mod_rewrite` directives or Plesk IIS hosting), and cleans up the temp directory.
2. **Stage 2 — Staged Execution**:
   - Review entity counts and warnings, then click **Execute Import**.
   - Re-verifies `archive_sha256`, invokes allowlisted `provision_tenant`, copies homedir files into the jailed tenant root (SUID stripped), registers domains, prepares the Cloudflare DNS dry-run diff (`dns_diff_hash`), and records the full trail in `AuditLedger`.
