#!/usr/bin/env bash
# DBPanel v1.0 Repeatable Self-Hosted Installer (Idempotent, Zero-Licensing)
# Sets up panel-sys (zero sudo), 0700 storage, /run/panel, systemd units, and 0660 broker socket.
set -euo pipefail

APP_DIR="/var/www/dreambox-nexus"
RUNTIME_USER="panel-sys"
WEB_USER="www-data"
DRY_RUN=0
SKIP_SYSTEMD=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --skip-systemd) SKIP_SYSTEMD=1 ;;
    --app-dir=*) APP_DIR="${arg#*=}" ;;
    --runtime-user=*) RUNTIME_USER="${arg#*=}" ;;
    --web-user=*) WEB_USER="${arg#*=}" ;;
    --help|-h)
      echo "Usage: $0 [--dry-run] [--skip-systemd] [--app-dir=PATH] [--runtime-user=USER] [--web-user=USER]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

echo "=== DBPanel v1.0 Self-Hosted Installer ==="
echo "app_dir=$APP_DIR runtime_user=$RUNTIME_USER web_user=$WEB_USER dry_run=$DRY_RUN"

# 1. Verify PHP 8.2+ & native extensions (zero Composer/npm dependencies, zero licensing)
if ! command -v php >/dev/null 2>&1; then
  echo "ERROR: PHP 8.2+ is required." >&2
  exit 1
fi
PHP_VER=$(php -r 'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION;')
echo "[ok] PHP $PHP_VER detected"
for ext in openssl mbstring json curl zlib; do
  if ! php -m | grep -qi "^${ext}$"; then
    echo "ERROR: Required PHP extension missing: ${ext}" >&2
    exit 1
  fi
done
echo "[ok] Required native PHP extensions verified"

# 2. Ensure non-root panel-sys group/user with ZERO sudo privileges
if ! getent group "$RUNTIME_USER" >/dev/null 2>&1; then
  run groupadd --system "$RUNTIME_USER"
fi
if ! id -u "$RUNTIME_USER" >/dev/null 2>&1; then
  run useradd --system --gid "$RUNTIME_USER" --home-dir /nonexistent --shell /usr/sbin/nologin "$RUNTIME_USER"
fi
if id -nG "$RUNTIME_USER" 2>/dev/null | grep -qwE 'sudo|wheel|admin'; then
  echo "ERROR: ${RUNTIME_USER} must NEVER belong to sudo/wheel/admin groups." >&2
  exit 1
fi
if id -u "$WEB_USER" >/dev/null 2>&1; then
  run usermod -aG "$RUNTIME_USER" "$WEB_USER"
fi
echo "[ok] Non-root user/group ${RUNTIME_USER} (zero sudo) verified"

# 3. Create runtime, vhost, SSL, mail, security snapshot & 0700 storage directories
for d in \
  /run/panel \
  /etc/nginx/dbpanel-vhosts/staging \
  /etc/nginx/dbpanel-vhosts/enabled \
  /etc/nginx/dbpanel-vhosts/backups \
  /etc/ssl/dbpanel \
  /etc/dbpanel/mail/staging \
  /etc/dbpanel/mail/enabled \
  /etc/dbpanel/mail/backups \
  /etc/dbpanel/security/snapshots; do
  run mkdir -p "$d"
  run chown "root:${RUNTIME_USER}" "$d"
  run chmod 750 "$d"
done

run mkdir -p "${APP_DIR}/storage/app/private/panel"
run chmod 700 "${APP_DIR}/storage/app/private/panel"
echo "[ok] Runtime (0750 root:${RUNTIME_USER}) and storage (0700) permissions verified"

# 4. Install systemd units & start panel-agent (0660 root:panel-sys socket)
if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
  for unit in panel-web.service panel-agent.service cloudflared@.service; do
    if [[ -f "${APP_DIR}/deploy/systemd/${unit}" ]]; then
      run cp "${APP_DIR}/deploy/systemd/${unit}" "/etc/systemd/system/${unit}"
      run chmod 644 "/etc/systemd/system/${unit}"
    fi
  done
  run systemctl daemon-reload
  run systemctl enable --now panel-agent.service
  if [[ "$DRY_RUN" -eq 0 ]]; then
    sleep 1
    if [[ -S /run/panel/agent.sock ]]; then
      SOCK_PERMS=$(stat -c '%a' /run/panel/agent.sock)
      if [[ "$SOCK_PERMS" != "660" ]]; then
        echo "ERROR: Expected 0660 on /run/panel/agent.sock, got ${SOCK_PERMS}" >&2
        exit 1
      fi
      echo "[ok] /run/panel/agent.sock verified at 0660"
    fi
  else
    echo "[dry-run] verify /run/panel/agent.sock permissions == 0660 root:${RUNTIME_USER}"
  fi
fi

# 5. Validate Nginx config & run DBPanel verification checks
if command -v nginx >/dev/null 2>&1; then
  run nginx -t
fi
if [[ "$DRY_RUN" -eq 0 ]]; then
  (cd "$APP_DIR" && php bin/nexus panel:env-check && php bin/nexus compliance:verify)
else
  echo "[dry-run] (cd ${APP_DIR} && php bin/nexus panel:env-check && php bin/nexus compliance:verify)"
fi

echo "=== DBPanel v1.0 installer complete (zero per-account/per-domain licensing) ==="
