# DBPanel v1.0 Privilege Matrix & Broker Reference

## Three-Tier Privilege Model

| Tier | Component | Execution User | Allowed Operations | Forbidden Operations |
| :---: | :--- | :--- | :--- | :--- |
| **0** | `panel-web` | `www-data` / `panel-sys` (zero sudo) | UI, Auth/JWT/2FA, RBAC, `realpath()`-jailed files, `/proc` & log reads, AEAD vault & backups | Raw shell, `sudo`, arbitrary file reads, editing `/etc/nginx` |
| **1** | User-Space APIs | Tenant UID / scoped tokens | `systemd --user`, rootless Podman, Cloudflare Tunnel/DNS/LB APIs | `--privileged`, `/var/run/docker.sock`, Global API Keys |
| **2** | `panel-agent` | `root` daemon on `/run/panel/agent.sock` (`0660 root:panel-sys`, kernel `SO_PEERCRED`) | 11 allowlisted schema-validated JSON-RPC 2.0 actions only | Arbitrary bash, raw paths, extra keys (`additionalProperties: false`) |

## All 11 Allowlisted `panel-agent` Actions

| Action | Admin-Only? | Validation / Safety |
| :--- | :---: | :--- |
| `broker.ping` | No | Returns daemon version, PID, EUID, and registered action list |
| `broker.list_actions` | No | Lists action schemas & `admin_only` flags |
| `provision_tenant` | No | Allowlisted `useradd`/`groupadd` within tenant UID range |
| `set_quota` | No | Allowlisted `setquota` with soft/hard bounds |
| `reload_vhost` | No | Staging + `nginx -t` + atomic swap/rollback |
| `issue_ssl` | No | Certbot ACME webroot or validated PEM (`0644` cert / `0600` key) |
| `sync_mailbox` | No | Staged `postmap` + `postfix check`, atomic swap, `0600` `dovecot_passwd` |
| `security_fail2ban` | **Yes (`-32003`)** | Blocks loopback ban, writes `0600` rollback snapshot |
| `host_firewall` | **Yes (`-32003`)** | Strict IP/CIDR (blocks `0.0.0.0/0`), `0600` rollback snapshot |
| `host_sysctl` | **Yes (`-32003`)** | Allowlisted 7 keys only with integer bounds, `0600` rollback snapshot |
| `host_packages` | **Yes (`-32003`)** | `status` or non-interactive `security_upgrade`, `0600` rollback snapshot |

## Context RBAC Enforcement

- **`admin:global`**: Full control plane + Tier 2 `admin_only` host controls + Migration Importer.
- **`operator`**: Scoped operational management; unconditionally blocked (`403` + `admin.access.denied`) from host firewall, `sysctl`, packages, Fail2Ban, and Migrations.
- **`user` (tenant)**: Strictly isolated to own `tenant_id` across files, databases, mail, backups, tunnels, and telemetry (`host: null`).

Every mutation writes an append-only, SHA-256 hash-chained entry to `panel_audit_ledger` (`actor`, `action`, `target`, `diff_hash`, `syntax_check`, `exit_code`, `trace_id`, `tier`).
