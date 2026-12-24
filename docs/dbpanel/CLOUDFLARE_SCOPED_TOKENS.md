# Cloudflare Scoped Tokens, Tunnels & DNS Sync Guide

DBPanel **strictly prohibits Cloudflare Global API Keys** (`X-Auth-Key` / `X-Auth-Email`). Only least-privilege **Scoped Bearer Tokens** are accepted and stored AES-256-GCM encrypted inside `SecretsVault`.

## Recommended Scoped Token Permissions

1. In Cloudflare Dashboard → **My Profile → API Tokens → Create Token** (Custom Token).
2. Grant only the minimum scopes needed:
   - **Zone → DNS → Edit** (scoped to specific managed zones)
   - **Zone → Zone → Read**
   - **Account → Cloudflare Tunnel → Edit** (when provisioning zero-root tunnels)
   - **Account → Load Balancing → Edit** (optional, for `DBPANEL-19` auto-scaling pools)
3. Set an explicit **TTL / Expiration Date** and IP allowlist conditions where applicable.

## Storing Tokens in DBPanel

- Submit via `/panel` → **Secrets Vault** or **Cloudflare Edge & DNS** (`POST /api/v1/edge/cloudflare/tokens`).
- Raw tokens are encrypted with per-record AAD (`SecretsVault`), masked in `__debugInfo()`, redacted in `ScopedLogViewer`, and **never** returned to browsers or written to `AuditLedger`.

## Zero-Root Tunnels (`cloudflared@.service`)

- Deploy remotely managed tunnels with `deploy/systemd/cloudflared@.service` using a `0600` `EnvironmentFile` (never passing `--token` on the CLI).
- Outbound-only connectivity over port **`7844`** (no inbound 80/443 firewall holes required).
- Ingress validation enforces loopback/Unix origins with trailing `http_status:404` catch-all (SSRF-protected).

## Idempotent DNS Reconciliation & Dry-Run Diff

- Supports `A`, `AAAA`, `CNAME`, `MX`, `TXT` (including RFC 8552 underscore labels like `_domainkey` and `_dmarc`), `SRV`, and `CAA`.
- Always execute **dry-run** first to review the deterministic `diff_hash`, creates, updates, and deletes in the **Visual Diff Confirmation Modal**.
- Destructive pruning refuses empty desired sets (accidental zone-wipe protection) and enforces bulk-delete confirmation caps.
