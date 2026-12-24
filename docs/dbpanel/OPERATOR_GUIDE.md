# DBPanel v1.0 Operator Guide

DBPanel v1.0 is a **100% native PHP 8.2+ zero-dependency, zero-licensing** hosting control plane built inside Dreambox Nexus. There are **zero per-account or per-domain licensing fees**, zero Composer packages, and zero external JS/CSS frameworks.

## Architecture Overview

- **Tier 0 (`panel-web`)**: Non-root web plane (`panel-sys` / `www-data`, zero sudo) serving `/panel` UI, Auth/JWT/RBAC/2FA, Scoped File Manager, Telemetry SVG gauges, Scoped Log Viewer, and Backups.
- **Tier 1 (User-Space / Scoped API)**: Per-tenant `systemd --user`, rootless Podman/Docker, Cloudflare scoped Bearer APIs, and `cloudflared@.service` tunnels (outbound port `7844`).
- **Tier 2 (`panel-agent`)**: Allowlisted JSON-RPC 2.0 broker daemon listening exclusively on `/run/panel/agent.sock` (`0660 root:panel-sys`, kernel `SO_PEERCRED` verification) with **11** schema-validated actions.
- **Data Store**: Dedicated MongoDB 8.0 database `dbpanel` (least-privilege user `dbpanel_app`).

## Live Resource Footprint Benchmark (`usvds9001`, Debian 13, 2 vCPU, 3921 MB RAM)

| Component | Live Process(es) | Idle RSS | Idle CPU | Target / Comparison |
| :--- | :--- | :---: | :---: | :--- |
| **`panel-agent`** (Tier 2 broker) | 1 PHP CLI daemon | **42.67 MB** | **0.0%** | Lightweight JSON-RPC daemon |
| **`nginx`** (reverse proxy + vhosts) | master + 2 workers | **35.70 MB** | **0.0%** | DirectAdmin-class web edge |
| **`php-fpm8.4`** (Tier 0 web plane) | master + 2 pool workers | **164.86 MB** | **0.0%** | Shared across all control plane tabs |
| **Total DBPanel Control Plane** | `panel-agent` + `nginx` + `php-fpm8.4` | **243.23 MB** | **0.0%** | vs. heavy legacy `cpsrvd` stacks (~1.2–2.0 GB) |
| **MongoDB 8.0** (`dbpanel` DB) | `mongod` (shared cluster DB) | 300.92 MB | 0.7% | 0 MB swap used (3191 MB available) |

## Self-Hosted Installation

```bash
# Preview every action safely
bash bin/install-dbpanel.sh --dry-run

# Execute idempotent production install
sudo bash bin/install-dbpanel.sh --app-dir=/var/www/dreambox-nexus
```

## Essential Operator CLI Commands

```bash
sudo -u www-data php bin/nexus panel:env-check       # Verify Tier 0 + live panel-agent socket & actions
sudo -u www-data php bin/nexus panel:schema:init     # Idempotently initialize MongoDB dbpanel collections
sudo -u www-data php bin/nexus compliance:verify     # Run all 10 PCI-DSS/HIPAA/NIST/GDPR gates
```
