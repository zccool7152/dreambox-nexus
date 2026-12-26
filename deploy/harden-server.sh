#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "ERROR: Run this script as root via sudo:" >&2
    echo "  sudo bash \"$0\"" >&2
    exit 1
fi

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NGINX_TEMPLATE="${APP_DIR}/deploy/nginx-dreambox-nexus.conf"

if [[ ! -f "${NGINX_TEMPLATE}" ]]; then
    echo "ERROR: Missing Nginx hardened template: ${NGINX_TEMPLATE}" >&2
    exit 1
fi

# Detect active PHP-FPM version directory (prefer 8.5 if present, else highest installed)
PHP_FPM_DIR=""
if [[ -d "/etc/php/8.5/fpm" ]]; then
    PHP_FPM_DIR="/etc/php/8.5/fpm"
else
    for candidate in $(ls -d /etc/php/*/fpm 2>/dev/null | sort -V -r); do
        if [[ -d "${candidate}" ]]; then
            PHP_FPM_DIR="${candidate}"
            break
        fi
    done
fi

if [[ -z "${PHP_FPM_DIR}" ]]; then
    echo "ERROR: Could not locate PHP-FPM configuration directory under /etc/php/*/fpm." >&2
    exit 1
fi

PHP_VER="$(basename "$(dirname "${PHP_FPM_DIR}")")"
PHP_FPM_UNIT="php${PHP_VER}-fpm"
PHP_FPM_BIN="php-fpm${PHP_VER}"

echo "==> Dreambox Nexus Host Hardening"
echo "    App Dir   : ${APP_DIR}"
echo "    PHP-FPM   : ${PHP_FPM_UNIT} (${PHP_FPM_DIR})"

# 1. Local ECDSA P-256 CA & SAN TLS certificate (idempotent)
SSL_DIR="/etc/nginx/ssl"
CA_KEY="${SSL_DIR}/dreambox-nexus-ca.key"
CA_CRT="${SSL_DIR}/dreambox-nexus-ca.crt"
LEAF_KEY="${SSL_DIR}/dreambox-nexus.key"
LEAF_CRT="${SSL_DIR}/dreambox-nexus.crt"
SYSTEM_CA_CRT="/usr/local/share/ca-certificates/dreambox-nexus-local-ca.crt"

mkdir -p "${SSL_DIR}"
chmod 0700 "${SSL_DIR}"

if [[ ! -f "${LEAF_CRT}" || ! -f "${LEAF_KEY}" ]]; then
    if ! command -v openssl >/dev/null 2>&1; then
        echo "ERROR: openssl is required to generate local TLS certificates." >&2
        exit 1
    fi

    TMP_TLS_DIR="$(mktemp -d)"
    trap 'rm -rf "${TMP_TLS_DIR}"' EXIT

    if [[ ! -f "${CA_KEY}" || ! -f "${CA_CRT}" ]]; then
        openssl ecparam -name prime256v1 -genkey -noout -out "${CA_KEY}"
        chmod 0600 "${CA_KEY}"
        cat <<'CA_EXT' > "${TMP_TLS_DIR}/ca.cnf"
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = Dreambox Nexus Local Dev CA
O = Dreambox Nexus

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
CA_EXT
        openssl req -x509 -new -nodes -key "${CA_KEY}" -sha256 -days 3650 \
            -out "${CA_CRT}" -config "${TMP_TLS_DIR}/ca.cnf"
        chmod 0644 "${CA_CRT}"
    fi

    openssl ecparam -name prime256v1 -genkey -noout -out "${LEAF_KEY}"
    chmod 0600 "${LEAF_KEY}"

    cat <<'LEAF_CNF' > "${TMP_TLS_DIR}/leaf.cnf"
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no

[dn]
CN = localhost
O = Dreambox Nexus

[v3_req]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
IP.2 = ::1
LEAF_CNF

    openssl req -new -key "${LEAF_KEY}" -out "${TMP_TLS_DIR}/leaf.csr" -config "${TMP_TLS_DIR}/leaf.cnf"
    openssl x509 -req -in "${TMP_TLS_DIR}/leaf.csr" -CA "${CA_CRT}" -CAkey "${CA_KEY}" \
        -CAcreateserial -CAserial "${TMP_TLS_DIR}/ca.srl" \
        -out "${LEAF_CRT}" -days 825 -sha256 \
        -extensions v3_req -extfile "${TMP_TLS_DIR}/leaf.cnf"
    chmod 0644 "${LEAF_CRT}"
    echo "[OK] Generated ECDSA P-256 CA and TLS certificate for localhost / 127.0.0.1 / ::1."
else
    echo "[OK] Existing TLS certificate found at ${LEAF_CRT}."
fi

if [[ -f "${CA_CRT}" ]]; then
    install -m 0644 "${CA_CRT}" "${SYSTEM_CA_CRT}"
    if command -v update-ca-certificates >/dev/null 2>&1; then
        update-ca-certificates >/dev/null
        echo "[OK] Installed local CA into Linux trust store (${SYSTEM_CA_CRT})."
    fi
fi

# 2. Nginx hardening with automatic backup & rollback
BACKUP_DIR="/var/backups/dreambox-nexus/$(date +%Y%m%d-%H%M%S)"
mkdir -p "${BACKUP_DIR}"
chmod 0700 "${BACKUP_DIR}"

NGINX_MAIN="/etc/nginx/nginx.conf"
NGINX_SITE_AVAIL="/etc/nginx/sites-available/default"
NGINX_SITE_ENABLED="/etc/nginx/sites-enabled/default"

cp -a "${NGINX_MAIN}" "${BACKUP_DIR}/nginx.conf.bak"
if [[ -f "${NGINX_SITE_AVAIL}" ]]; then
    cp -a "${NGINX_SITE_AVAIL}" "${BACKUP_DIR}/default.site.bak"
fi

if grep -Eq '^[[:space:]]*#?[[:space:]]*server_tokens[[:space:]]+(on|off|build)[[:space:]]*;' "${NGINX_MAIN}"; then
    sed -ri 's/^[[:space:]]*#?[[:space:]]*server_tokens[[:space:]]+(on|off|build)[[:space:]]*;.*$/\tserver_tokens off;/' "${NGINX_MAIN}"
else
    sed -ri '/^[[:space:]]*http[[:space:]]*\{/a \\tserver_tokens off;' "${NGINX_MAIN}"
fi

install -m 0644 "${NGINX_TEMPLATE}" "${NGINX_SITE_AVAIL}"
ln -sfn "${NGINX_SITE_AVAIL}" "${NGINX_SITE_ENABLED}"

if ! nginx -t; then
    echo "ERROR: nginx -t failed; restoring backups from ${BACKUP_DIR}..." >&2
    cp -a "${BACKUP_DIR}/nginx.conf.bak" "${NGINX_MAIN}"
    if [[ -f "${BACKUP_DIR}/default.site.bak" ]]; then
        cp -a "${BACKUP_DIR}/default.site.bak" "${NGINX_SITE_AVAIL}"
    fi
    exit 1
fi

systemctl reload nginx
echo "[OK] Nginx hardened and reloaded (HTTP -> HTTPS redirect + TLS 1.2/1.3 on 443)."

# 3. PHP-FPM hardening (FPM-only drop-in so CLI keeps proc_open/shell_exec)
FPM_HARDENING_INI="${PHP_FPM_DIR}/conf.d/99-dreambox-nexus-hardening.ini"
cat <<'INI' > "${FPM_HARDENING_INI}"
; Dreambox Nexus PHP-FPM Security Hardening
cgi.fix_pathinfo = 0
disable_functions = exec,shell_exec,system,passthru,proc_open,popen,pcntl_exec,dl
expose_php = Off
display_errors = Off
display_startup_errors = Off
allow_url_include = Off
INI
chmod 0644 "${FPM_HARDENING_INI}"

if command -v "${PHP_FPM_BIN}" >/dev/null 2>&1; then
    if ! "${PHP_FPM_BIN}" -t; then
        echo "ERROR: ${PHP_FPM_BIN} -t failed; removing ${FPM_HARDENING_INI}." >&2
        rm -f "${FPM_HARDENING_INI}"
        exit 1
    fi
fi

systemctl restart "${PHP_FPM_UNIT}"
echo "[OK] ${PHP_FPM_UNIT} hardened and restarted."

# 4. Filesystem & secret permissions (zero-downtime owner:www-data group access)
OWNER_USER="${APP_OWNER_USER:-${SUDO_USER:-$(stat -c '%U' "${APP_DIR}" 2>/dev/null || echo www-data)}}"
if [[ -z "${OWNER_USER}" || "${OWNER_USER}" == "root" ]] || ! id "${OWNER_USER}" >/dev/null 2>&1; then
    OWNER_USER="www-data"
fi

if [[ -f "${APP_DIR}/.env" ]]; then
    chown "${OWNER_USER}:www-data" "${APP_DIR}/.env"
    chmod 0640 "${APP_DIR}/.env"
fi

if [[ -d "${APP_DIR}/storage/logs" ]]; then
    chown -R "${OWNER_USER}:www-data" "${APP_DIR}/storage/logs"
    chmod 0750 "${APP_DIR}/storage/logs"
    for f in nexus.log audit_chain.json audit_chain.json.lock; do
        if [[ -e "${APP_DIR}/storage/logs/${f}" ]]; then
            chown "${OWNER_USER}:www-data" "${APP_DIR}/storage/logs/${f}"
            chmod 0660 "${APP_DIR}/storage/logs/${f}"
        fi
    done
fi

if [[ -d "${APP_DIR}/storage/app/private" ]]; then
    chown -R "${OWNER_USER}:www-data" "${APP_DIR}/storage/app/private"
    find "${APP_DIR}/storage/app/private" -type d -exec chmod 0750 {} +
    find "${APP_DIR}/storage/app/private" -type f -exec chmod 0640 {} +
fi

if [[ -d "${APP_DIR}/storage/cache" ]]; then
    chown -R "${OWNER_USER}:www-data" "${APP_DIR}/storage/cache"
    find "${APP_DIR}/storage/cache" -type d -exec chmod 0750 {} +
    find "${APP_DIR}/storage/cache" -type f -exec chmod 0640 {} +
fi

if [[ -d "${APP_DIR}/storage/framework" ]]; then
    chown -R "${OWNER_USER}:www-data" "${APP_DIR}/storage/framework"
    find "${APP_DIR}/storage/framework" -type d -exec chmod 0700 {} +
    find "${APP_DIR}/storage/framework" -type f -exec chmod 0600 {} +
fi

if [[ -d "${APP_DIR}/storage/sessions" ]]; then
    chown -R "${OWNER_USER}:www-data" "${APP_DIR}/storage/sessions"
    chmod 0700 "${APP_DIR}/storage/sessions"
fi
echo "[OK] Filesystem and secret permissions tightened."

# 5. Kernel sysctl hardening (+ systemd post-network unit so WSL2 NIC init does not reset rp_filter to 0)
SYSCTL_CONF="/etc/sysctl.d/99-dreambox-nexus-hardening.conf"
cat <<'SYSCTL' > "${SYSCTL_CONF}"
# Dreambox Nexus Kernel Security Hardening
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
SYSCTL
chmod 0644 "${SYSCTL_CONF}"
sysctl -p "${SYSCTL_CONF}"

if command -v systemctl >/dev/null 2>&1 && [[ -d "/etc/systemd/system" ]]; then
    cat <<'UNIT' > "/etc/systemd/system/dreambox-nexus-sysctl.service"
[Unit]
Description=Re-apply Dreambox Nexus Kernel Sysctl Hardening after network init
After=network-online.target systemd-sysctl.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/sbin/sysctl -p /etc/sysctl.d/99-dreambox-nexus-hardening.conf
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
    chmod 0644 "/etc/systemd/system/dreambox-nexus-sysctl.service"
    systemctl daemon-reload
    systemctl enable --now dreambox-nexus-sysctl.service >/dev/null 2>&1 || true
fi
echo "[OK] Kernel sysctl hardening applied (with post-network persistence)."

# 6. Post-apply HTTP & HTTPS smoke verification
if command -v curl >/dev/null 2>&1; then
    HTTP_REDIR_CODE="$(curl -s -o /dev/null -w '%{http_code}' 'http://127.0.0.1/Dreambox%20Nexus/health/' || true)"
    ENV_CODE="$(curl -s -o /dev/null -w '%{http_code}' 'https://localhost/Dreambox%20Nexus/.env' || true)"
    SRC_CODE="$(curl -s -o /dev/null -w '%{http_code}' 'https://localhost/Dreambox%20Nexus/src/Core/App.php' || true)"
    HEALTH_CODE="$(curl -s -o /dev/null -w '%{http_code}' 'https://localhost/Dreambox%20Nexus/health/' || true)"
    HTTPS_HEADERS="$(curl -sI 'https://localhost/Dreambox%20Nexus/health/' || true)"
    SERVER_HDR="$(printf '%s\n' "${HTTPS_HEADERS}" | awk -F': ' 'tolower($1)=="server"{print $2}' | tr -d '\r' | head -n 1 || true)"
    HSTS_HDR="$(printf '%s\n' "${HTTPS_HEADERS}" | awk -F': ' 'tolower($1)=="strict-transport-security"{print $2}' | tr -d '\r' | head -n 1 || true)"

    echo "==> Smoke Verification:"
    echo "    HTTP  /health/        -> HTTP ${HTTP_REDIR_CODE} (expected 301)"
    echo "    HTTPS /.env           -> HTTP ${ENV_CODE} (expected 404)"
    echo "    HTTPS /src/Core/App.php -> HTTP ${SRC_CODE} (expected 404)"
    echo "    HTTPS /health/        -> HTTP ${HEALTH_CODE} (expected 200)"
    echo "    Server header         -> ${SERVER_HDR}"
    echo "    Strict-Transport-Security -> ${HSTS_HDR}"

    if [[ "${HTTP_REDIR_CODE}" != "301" || "${ENV_CODE}" != "404" || "${SRC_CODE}" != "404" || "${HEALTH_CODE}" != "200" ]]; then
        echo "ERROR: Post-apply HTTP/HTTPS smoke verification failed!" >&2
        exit 1
    fi
    if [[ "${SERVER_HDR}" =~ nginx/[0-9] ]]; then
        echo "ERROR: Server header still exposes Nginx version: ${SERVER_HDR}" >&2
        exit 1
    fi
    if [[ -z "${HSTS_HDR}" ]]; then
        echo "ERROR: Missing Strict-Transport-Security header on HTTPS response!" >&2
        exit 1
    fi
else
    echo "[WARN] curl not installed; skipped HTTP/HTTPS smoke checks."
fi

DISTRO_NAME="${WSL_DISTRO_NAME:-Ubuntu}"
echo ""
echo "✔ Host hardening complete."
echo "  Optional (Windows browser trust for https://localhost): run in Windows PowerShell/CMD:"
echo "    certutil -user -addstore Root \"\\\\wsl.localhost\\${DISTRO_NAME}\\usr\\local\\share\\ca-certificates\\dreambox-nexus-local-ca.crt\""
echo ""
echo "  Open https://localhost/Dreambox%20Nexus/admin/server-security/ to view the updated audit."
