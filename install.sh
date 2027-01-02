#!/usr/bin/env bash
# Hoist Panel — CloudPanel-Style One-Line Installer
# Repository: https://github.com/raptordnj/hosting-panel
#
# Quick Install:
#   curl -fsSL https://raptordnj.github.io/hosting-panel/install.sh | sudo bash
#
# Custom Install:
#   curl -fsSL https://raptordnj.github.io/hosting-panel/install.sh | \
#     sudo PANEL_DOMAIN=panel.example.com PANEL_PORT=8443 ADMIN_EMAIL=admin@example.com bash
#
# Supported OS (64-bit amd64 / arm64):
#   - Ubuntu 22.04 / 24.04 / 26.04 LTS
#   - Debian 12 / 13
#   - Rocky Linux 9 / 10 (SELinux Enforcing preserved)

set -euo pipefail

readonly SCRIPT_NAME="hosting-panel-installer"
readonly DEFAULT_REPO="raptordnj/hosting-panel"
readonly PANEL_USER="hosting-panel"
readonly PANEL_GROUP="hosting-panel"
readonly PANEL_ETC_DIR="/etc/hosting-panel"
readonly PANEL_ENV_FILE="${PANEL_ETC_DIR}/panel.env"
readonly PANEL_BOOTSTRAP_FILE="${PANEL_ETC_DIR}/bootstrap.env"
readonly PANEL_PKI_DIR="${PANEL_ETC_DIR}/pki"
readonly PANEL_TLS_DIR="${PANEL_ETC_DIR}/tls"
readonly PANEL_VAR_DIR="/var/lib/hosting-panel"
readonly PANEL_ACCOUNT_BACKUPS_DIR="/var/lib/hosting-panel/account-backups"
readonly PANEL_CAGES_DIR="/var/lib/hosting-panel/cages"
readonly PANEL_HOSTING_SECRETS_DIR="/etc/platform/hosting-secrets"
readonly TENANT_VALKEY_ADMIN_USER="hoist_admin"
readonly TENANT_VALKEY_ADMIN_PASS_FILE="/etc/hosting-panel/valkey-tenant-admin.pass"
readonly TENANT_VALKEY_ACL_BASENAME="hoist-tenant.acl"
readonly PANEL_BIN_DIR="/usr/local/bin"
readonly PANEL_SOCKET="/run/hosting-panel/agent.sock"
readonly NGINX_PANEL_CONF="/etc/nginx/conf.d/hosting-panel.conf"
readonly NGINX_MANAGED_DIR="/etc/nginx/conf.d/platform-managed"

# Configurable via environment variables or CLI flags.
PANEL_REPO="${PANEL_REPO:-${DEFAULT_REPO}}"
PANEL_VERSION="${PANEL_VERSION:-latest}"
PANEL_PORT="${PANEL_PORT:-8443}"
PANEL_DOMAIN="${PANEL_DOMAIN:-}"
ADMIN_EMAIL="${ADMIN_EMAIL:-admin@panel.local}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"
INSTALL_MODE="${INSTALL_MODE:-auto}" # auto | release | source
WEBHOOK_URL="${WEBHOOK_URL:-http://127.0.0.1:8082/healthz}"
SKIP_FIREWALL="${SKIP_FIREWALL:-0}"
DRY_RUN=0

OS_ID=""
OS_VERSION_ID=""
OS_PRETTY=""
PKG_MANAGER=""
ARCH=""
KV_BIN=""
KV_CLI=""
GENERATED_ADMIN_PASSWORD=0
TMP_WORK_DIR=""

if [[ -t 1 ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_CYAN=$'\033[36m'
else
  C_RESET=""
  C_BOLD=""
  C_GREEN=""
  C_YELLOW=""
  C_RED=""
  C_CYAN=""
fi

log_info()  { printf '%s[INFO]%s %s\n'  "${C_CYAN}"   "${C_RESET}" "$*"; }
log_ok()    { printf '%s[OK]%s   %s\n'  "${C_GREEN}"  "${C_RESET}" "$*"; }
log_warn()  { printf '%s[WARN]%s %s\n'  "${C_YELLOW}" "${C_RESET}" "$*" >&2; }
log_error() { printf '%s[ERR]%s  %s\n'  "${C_RED}"    "${C_RESET}" "$*" >&2; }
die()       { log_error "$*"; exit 1; }

cleanup() {
  if [[ -n "${TMP_WORK_DIR}" && -d "${TMP_WORK_DIR}" ]]; then
    rm -rf "${TMP_WORK_DIR}"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Hoist Panel Installer (Universal Multi-Runtime Application Hosting Platform)

Usage:
  curl -fsSL https://raptordnj.github.io/hosting-panel/install.sh | sudo bash
  sudo bash install.sh [OPTIONS]

Options:
  --port <PORT>                HTTPS panel port via Nginx (default: 8443)
  --domain <DOMAIN>            Optional panel hostname (default: server IP)
  --admin-email <EMAIL>        Initial global_admin email (default: admin@panel.local)
  --admin-password <PASSWORD>  Initial global_admin password (default: auto-generated)
  --version <TAG|latest>       Release tag to install (default: latest)
  --from-source                Build all binaries + React 19 SPA from source instead of release tarball
  --skip-firewall              Do not modify ufw/firewalld rules
  --dry-run                    Print detected OS/arch and planned actions without modifying the system
  -h, --help                   Show this help message and exit

Environment Variables (CloudPanel-style):
  PANEL_PORT, PANEL_DOMAIN, ADMIN_EMAIL, ADMIN_PASSWORD,
  PANEL_VERSION, INSTALL_MODE (auto|release|source), PANEL_REPO,
  WEBHOOK_URL, SKIP_FIREWALL
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --port)
        [[ $# -ge 2 ]] || die "--port requires a value"
        PANEL_PORT="$2"
        shift 2
        ;;
      --domain)
        [[ $# -ge 2 ]] || die "--domain requires a value"
        PANEL_DOMAIN="$2"
        shift 2
        ;;
      --admin-email)
        [[ $# -ge 2 ]] || die "--admin-email requires a value"
        ADMIN_EMAIL="$2"
        shift 2
        ;;
      --admin-password)
        [[ $# -ge 2 ]] || die "--admin-password requires a value"
        ADMIN_PASSWORD="$2"
        shift 2
        ;;
      --version)
        [[ $# -ge 2 ]] || die "--version requires a value"
        PANEL_VERSION="$2"
        shift 2
        ;;
      --from-source)
        INSTALL_MODE="source"
        shift
        ;;
      --skip-firewall)
        SKIP_FIREWALL="1"
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "Unknown option: $1 (run with --help for usage)"
        ;;
    esac
  done
}

validate_inputs() {
  if ! [[ "${PANEL_PORT}" =~ ^[0-9]+$ ]] || (( PANEL_PORT < 1 || PANEL_PORT > 65535 )); then
    die "Invalid PANEL_PORT '${PANEL_PORT}' (expected integer 1-65535)"
  fi
  if [[ -n "${PANEL_DOMAIN}" ]] && ! [[ "${PANEL_DOMAIN}" =~ ^[A-Za-z0-9._-]+$ ]]; then
    die "Invalid PANEL_DOMAIN '${PANEL_DOMAIN}'"
  fi
  if ! [[ "${ADMIN_EMAIL}" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; then
    die "Invalid ADMIN_EMAIL '${ADMIN_EMAIL}' (expected a valid email with a domain dot, e.g. admin@panel.local)"
  fi
  if ! [[ "${PANEL_VERSION}" =~ ^(latest|v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9._-]+)?)$ ]]; then
    die "Invalid PANEL_VERSION '${PANEL_VERSION}' (expected 'latest' or semver tag like 'v0.1.0')"
  fi
  if ! [[ "${PANEL_REPO}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
    die "Invalid PANEL_REPO '${PANEL_REPO}'"
  fi
  case "${INSTALL_MODE}" in
    auto|release|source) ;;
    *) die "Invalid INSTALL_MODE '${INSTALL_MODE}' (expected auto, release, or source)" ;;
  esac
}

detect_platform() {
  local uname_arch
  uname_arch="$(uname -m)"
  case "${uname_arch}" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) die "Unsupported CPU architecture '${uname_arch}' (supported: x86_64/amd64, aarch64/arm64)" ;;
  esac

  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_VERSION_ID="${VERSION_ID:-unknown}"
    OS_PRETTY="${PRETTY_NAME:-${OS_ID} ${OS_VERSION_ID}}"
  else
    OS_ID="unknown"
    OS_VERSION_ID="unknown"
    OS_PRETTY="Unknown Linux"
  fi

  case "${OS_ID}" in
    ubuntu)
      PKG_MANAGER="apt"
      if [[ "${OS_VERSION_ID}" != "22.04" && "${OS_VERSION_ID}" != "24.04" && "${OS_VERSION_ID}" != "26.04" ]]; then
        log_warn "Ubuntu ${OS_VERSION_ID} is outside Tier-1 matrix (22.04 / 24.04 / 26.04); proceeding anyway."
      fi
      ;;
    debian)
      PKG_MANAGER="apt"
      if [[ "${OS_VERSION_ID}" != "12" ]]; then
        log_warn "Debian ${OS_VERSION_ID} is outside Tier-1 matrix (12); proceeding anyway."
      fi
      ;;
    rocky|almalinux|rhel)
      PKG_MANAGER="dnf"
      if [[ "${OS_VERSION_ID%%.*}" != "9" ]]; then
        log_warn "${OS_PRETTY} is outside Tier-1 matrix (Rocky Linux 9); proceeding anyway."
      fi
      ;;
    *)
      if [[ "${DRY_RUN}" -eq 1 ]]; then
        PKG_MANAGER="unsupported"
      else
        die "Unsupported OS '${OS_PRETTY}'. Supported Tier-1 distros: Ubuntu 22.04/24.04, Debian 12, Rocky Linux 9."
      fi
      ;;
  esac
}

print_dry_run_plan() {
  cat <<EOF
======================================================================
  Hoist Panel — Dry-Run Installation Plan
======================================================================
  Detected OS:         ${OS_PRETTY} (${OS_ID} ${OS_VERSION_ID})
  Architecture:        linux/${ARCH}
  Package Manager:     ${PKG_MANAGER}
  Repository:          https://github.com/${PANEL_REPO}
  Release Version:     ${PANEL_VERSION} (mode: ${INSTALL_MODE})
  Panel URL:           https://${PANEL_DOMAIN:-<server-ip>}:${PANEL_PORT}
  Admin Email:         ${ADMIN_EMAIL}

  Planned Components:
  1. System packages:  postgresql, nginx, valkey/redis, openssl, git, acl, curl, bubblewrap, quota, nftables
  2. Isolated KV stores:
     - hosting-panel-cache.service (127.0.0.1:16379, maxmemory-policy=allkeys-lru, --save "", --appendonly no)
     - hosting-panel-queue.service (127.0.0.1:16380, maxmemory-policy=noeviction, --appendonly yes)
     - valkey-server/redis-server (127.0.0.1:6379, standalone tenant store with user default off + ${TENANT_VALKEY_ADMIN_PASS_FILE})
  3. Kernel & cPanel/WHM user isolation:
     - /proc hidepid=invisible,subset=pid,gid=${PANEL_GROUP} (safe fallback if container restricts remount)
     - /etc/systemd/system/hoist-hosting.slice (2-tier LVE cgroup v2 parent slice)
     - ${PANEL_ACCOUNT_BACKUPS_DIR} (0700 root:root), ${PANEL_CAGES_DIR} (0711 root:root), ${PANEL_HOSTING_SECRETS_DIR} (0750 root:root)
  4. Verified binaries in ${PANEL_BIN_DIR} (SHA-256 checked via SHA256SUMS):
     - panel-server (embedded React 19 SPA)
     - orchestrator
     - node-agent (Unix socket ${PANEL_SOCKET}, mode 0660)
     - telemetry-service
     - gate-runner
  5. Hardened systemd units:
     - hosting-panel-agent.service
     - hosting-panel-server.service
     - hosting-panel-orchestrator.service
     - hosting-panel-telemetry.service
  6. Nginx HTTPS reverse proxy on :${PANEL_PORT} + managed app include:
     - ${NGINX_PANEL_CONF}
     - include ${NGINX_MANAGED_DIR}/*.conf;
  7. Secrets & bootstrap hygiene:
     - ${PANEL_ENV_FILE} (0640 root:${PANEL_GROUP})
     - ${PANEL_BOOTSTRAP_FILE} (0600, auto-deleted after /readyz)
     - ${PANEL_PKI_DIR}/ca.key & ${PANEL_TLS_DIR}/panel.key (0600)
======================================================================
Dry-run complete. No changes were made to this host.
EOF
}

require_root_and_systemd() {
  if [[ "${EUID}" -ne 0 ]]; then
    die "Please run as root (e.g. curl -fsSL https://raptordnj.github.io/hosting-panel/install.sh | sudo bash)"
  fi
  if ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
    die "systemd is required as PID 1 to install Hoist Panel."
  fi
}

install_system_packages() {
  log_info "Installing system prerequisites via ${PKG_MANAGER}..."
  if [[ "${PKG_MANAGER}" == "apt" ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq \
      curl ca-certificates gnupg openssl git acl nginx \
      postgresql postgresql-client tar gzip \
      bubblewrap quota nftables
    if apt-cache show valkey-server >/dev/null 2>&1; then
      apt-get install -y -qq valkey-server valkey-tools
    else
      apt-get install -y -qq redis-server redis-tools
    fi
  elif [[ "${PKG_MANAGER}" == "dnf" ]]; then
    dnf install -y -q \
      curl ca-certificates gnupg2 openssl git acl nginx \
      postgresql-server postgresql tar gzip policycoreutils-python-utils \
      bubblewrap quota nftables || \
    dnf install -y -q \
      curl ca-certificates gnupg2 openssl git acl nginx \
      postgresql-server postgresql tar gzip \
      bubblewrap quota nftables
    if dnf info valkey >/dev/null 2>&1; then
      dnf install -y -q valkey
    else
      dnf install -y -q redis
    fi
  else
    die "Unsupported package manager: ${PKG_MANAGER}"
  fi

  KV_BIN="$(command -v valkey-server || command -v redis-server || true)"
  KV_CLI="$(command -v valkey-cli || command -v redis-cli || true)"
  [[ -n "${KV_BIN}" && -n "${KV_CLI}" ]] || die "Neither valkey-server nor redis-server was found after package install."

  # Reset any failed state from initial package install before setup_dual_valkey configures
  # dedicated internal ports (16379/16380) and enables standalone tenant KV on 6379.
  for unit in redis-server.service redis.service valkey-server.service valkey.service; do
    if systemctl list-unit-files "${unit}" >/dev/null 2>&1; then
      systemctl reset-failed "${unit}" >/dev/null 2>&1 || true
    fi
  done

  # Rocky Linux 9 / RHEL 9: NEVER disable SELinux; explicitly permit Nginx upstream loopback connections.
  if [[ "${PKG_MANAGER}" == "dnf" ]] && command -v getenforce >/dev/null 2>&1; then
    local se_mode
    se_mode="$(getenforce || true)"
    if [[ "${se_mode}" == "Enforcing" || "${se_mode}" == "Permissive" ]]; then
      log_info "SELinux is ${se_mode}; preserving SELinux mode and enabling httpd_can_network_connect."
      if command -v setsebool >/dev/null 2>&1; then
        setsebool -P httpd_can_network_connect 1 || log_warn "setsebool httpd_can_network_connect failed; verify SELinux booleans manually."
      fi
      if command -v semanage >/dev/null 2>&1 && [[ "${PANEL_PORT}" != "80" && "${PANEL_PORT}" != "443" ]]; then
        semanage port -a -t http_port_t -p tcp "${PANEL_PORT}" 2>/dev/null || \
        semanage port -m -t http_port_t -p tcp "${PANEL_PORT}" 2>/dev/null || true
      fi
    fi
  fi

  log_ok "System prerequisites installed (KV engine: ${KV_BIN})."
}

setup_users_and_dirs() {
  log_info "Configuring service account '${PANEL_USER}' and directory permissions..."
  if ! getent group "${PANEL_GROUP}" >/dev/null 2>&1; then
    groupadd --system "${PANEL_GROUP}"
  fi
  if ! id -u "${PANEL_USER}" >/dev/null 2>&1; then
    useradd --system --gid "${PANEL_GROUP}" --home-dir "${PANEL_VAR_DIR}" \
      --no-create-home --shell /usr/sbin/nologin "${PANEL_USER}"
  fi

  install -d -m 0750 -o root -g "${PANEL_GROUP}" "${PANEL_ETC_DIR}" "${PANEL_PKI_DIR}" "${PANEL_TLS_DIR}"
  install -d -m 0750 -o root -g "${PANEL_GROUP}" /etc/platform /etc/platform/secrets
  install -d -m 0750 -o root -g root /etc/platform/hosting-secrets
  install -d -m 0750 -o root -g root /etc/nftables.d
  install -d -m 0755 -o root -g root /srv/apps /opt/runtimes "${NGINX_MANAGED_DIR}"
  install -d -m 0751 -o "${PANEL_USER}" -g "${PANEL_GROUP}" "${PANEL_VAR_DIR}"
  install -d -m 0750 -o "${PANEL_USER}" -g "${PANEL_GROUP}" \
    "${PANEL_VAR_DIR}/blobs" "${PANEL_VAR_DIR}/nginx-staging" "${PANEL_VAR_DIR}/queue-data"
  install -d -m 0700 -o root -g root "${PANEL_ACCOUNT_BACKUPS_DIR}"
  install -d -m 0711 -o root -g root "${PANEL_CAGES_DIR}"

  cat >/etc/tmpfiles.d/hosting-panel.conf <<EOF
d /run/hosting-panel 0750 root ${PANEL_GROUP} -
d /run/hosting-panel/locks 0750 root ${PANEL_GROUP} -
d /run/hoist-users 0711 root root -
EOF
  systemd-tmpfiles --create /etc/tmpfiles.d/hosting-panel.conf >/dev/null 2>&1 || true

  log_ok "Users and directories prepared."
}

read_existing_env_var() {
  local key="$1"
  if [[ -r "${PANEL_ENV_FILE}" ]]; then
    grep -E "^${key}=" "${PANEL_ENV_FILE}" | head -n1 | cut -d'=' -f2- || true
  fi
}

setup_postgresql() {
  log_info "Configuring PostgreSQL..."
  if [[ "${PKG_MANAGER}" == "dnf" ]]; then
    if [[ ! -f /var/lib/pgsql/data/PG_VERSION ]]; then
      postgresql-setup --initdb
    fi
    local pg_hba="/var/lib/pgsql/data/pg_hba.conf"
    if [[ -f "${pg_hba}" ]]; then
      sed -i -E 's/^(host[[:space:]]+all[[:space:]]+all[[:space:]]+(127\.0\.0\.1\/32|::1\/128)[[:space:]]+)ident/\1scram-sha-256/' "${pg_hba}"
    fi
  fi

  systemctl enable --now postgresql.service

  local existing_dsn
  existing_dsn="$(read_existing_env_var "DATABASE_URL")"
  if [[ -n "${existing_dsn}" ]]; then
    DATABASE_URL="${existing_dsn}"
    log_ok "Reusing existing PostgreSQL credentials from ${PANEL_ENV_FILE}."
    return 0
  fi

  local db_pass
  db_pass="$(openssl rand -hex 24)"

  su - postgres -c "psql -v ON_ERROR_STOP=1" >/dev/null <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hosting_panel') THEN
    CREATE ROLE hosting_panel LOGIN PASSWORD '${db_pass}';
  ELSE
    ALTER ROLE hosting_panel WITH LOGIN PASSWORD '${db_pass}';
  END IF;
END
\$\$;
SQL

  if ! su - postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='hosting_panel'\"" | grep -qx '1'; then
    su - postgres -c "createdb -O hosting_panel hosting_panel"
  fi

  DATABASE_URL="postgres://hosting_panel:${db_pass}@127.0.0.1:5432/hosting_panel?sslmode=disable"
  log_ok "PostgreSQL database 'hosting_panel' ready."
}

setup_dual_valkey() {
  log_info "Configuring strictly isolated Cache (:16379 allkeys-lru), Queue (:16380 noeviction + AOF), and Tenant KV (:6379)..."

  cat >/etc/sysctl.d/60-hoist-valkey.conf <<'EOF'
# Required by Valkey/Redis jemalloc allocator for reliable background saves and low-memory safety
vm.overcommit_memory = 1
EOF
  sysctl -w vm.overcommit_memory=1 >/dev/null 2>&1 || true

  cat >/etc/systemd/system/hosting-panel-cache.service <<EOF
[Unit]
Description=Hoist Panel L2 Cache Valkey/Redis (allkeys-lru, persistence disabled)
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=${PANEL_USER}
Group=${PANEL_GROUP}
ExecStart=${KV_BIN} --bind 127.0.0.1 --port 16379 --protected-mode yes --maxmemory 256mb --maxmemory-policy allkeys-lru --save "" --appendonly no --daemonize no
Restart=always
RestartSec=1s
TimeoutStopSec=15s
LimitNOFILE=65536
OOMScoreAdjust=-400
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

  cat >/etc/systemd/system/hosting-panel-queue.service <<EOF
[Unit]
Description=Hoist Panel Durable Queue Valkey/Redis (noeviction, AOF enabled)
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=${PANEL_USER}
Group=${PANEL_GROUP}
ExecStart=${KV_BIN} --bind 127.0.0.1 --port 16380 --protected-mode yes --maxmemory-policy noeviction --appendonly yes --appendfsync everysec --dir ${PANEL_VAR_DIR}/queue-data --daemonize no
Restart=always
RestartSec=1s
TimeoutStopSec=15s
LimitNOFILE=65536
OOMScoreAdjust=-400
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${PANEL_VAR_DIR}/queue-data

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable hosting-panel-cache.service hosting-panel-queue.service
  systemctl restart hosting-panel-cache.service hosting-panel-queue.service

  local tries=20
  while (( tries > 0 )); do
    if "${KV_CLI}" -h 127.0.0.1 -p 16379 ping 2>/dev/null | grep -qx "PONG" && \
       "${KV_CLI}" -h 127.0.0.1 -p 16380 ping 2>/dev/null | grep -qx "PONG"; then
      break
    fi
    sleep 0.5
    tries=$((tries - 1))
  done
  (( tries > 0 )) || die "Dual Valkey/Redis services failed to respond to PING."

  local cache_pol queue_pol
  cache_pol="$("${KV_CLI}" -h 127.0.0.1 -p 16379 CONFIG GET maxmemory-policy | tail -n1 | tr -d '\r')"
  queue_pol="$("${KV_CLI}" -h 127.0.0.1 -p 16380 CONFIG GET maxmemory-policy | tail -n1 | tr -d '\r')"
  [[ "${cache_pol}" == "allkeys-lru" ]] || die "Cache instance policy mismatch: got '${cache_pol}', want 'allkeys-lru'"
  [[ "${queue_pol}" == "noeviction" ]]  || die "Queue instance policy mismatch: got '${queue_pol}', want 'noeviction'"

  # Now that internal control-plane cache/queue are isolated on 16379/16380, harden and start the
  # standalone distro Valkey/Redis daemon on 127.0.0.1:6379 for hosted tenant workloads.
  configure_tenant_valkey_acls

  log_ok "KV isolation verified (cache :16379 = allkeys-lru; queue :16380 = noeviction + AOF; tenant KV :6379 ACL locked)."
}

configure_tenant_valkey_acls() {
  log_info "Hardening standalone tenant Valkey (:6379) with user default off and root-only admin ACL..."

  local admin_pass
  if [[ -f "${TENANT_VALKEY_ADMIN_PASS_FILE}" ]]; then
    admin_pass="$(tr -d '\r\n' <"${TENANT_VALKEY_ADMIN_PASS_FILE}")"
  else
    admin_pass="$(openssl rand -hex 32)"
    (
      umask 0077
      printf '%s\n' "${admin_pass}" >"${TENANT_VALKEY_ADMIN_PASS_FILE}.tmp"
      chown root:root "${TENANT_VALKEY_ADMIN_PASS_FILE}.tmp"
      chmod 0600 "${TENANT_VALKEY_ADMIN_PASS_FILE}.tmp"
      mv -f "${TENANT_VALKEY_ADMIN_PASS_FILE}.tmp" "${TENANT_VALKEY_ADMIN_PASS_FILE}"
    )
  fi
  chmod 0600 "${TENANT_VALKEY_ADMIN_PASS_FILE}"
  chown root:root "${TENANT_VALKEY_ADMIN_PASS_FILE}"

  # Place the tenant ACL file in the distro Valkey/Redis writable data directory so the
  # valkey/redis service user can both read it on startup and write to it via `ACL SAVE`
  # within systemd ReadWritePaths (never under root-only /etc/hosting-panel).
  local kv_user="root"
  for candidate in valkey redis; do
    if id -u "${candidate}" >/dev/null 2>&1; then
      kv_user="${candidate}"
      break
    fi
  done

  local kv_data_dir="/var/lib/${kv_user}"
  local tenant_acl_file="${kv_data_dir}/${TENANT_VALKEY_ACL_BASENAME}"
  install -d -m 0750 -o "${kv_user}" -g "${kv_user}" "${kv_data_dir}"

  if [[ ! -f "${tenant_acl_file}" ]]; then
    (
      umask 0077
      cat >"${tenant_acl_file}.tmp" <<EOF
user default off
user ${TENANT_VALKEY_ADMIN_USER} on >${admin_pass} ~* &* +@all
EOF
      chown "${kv_user}:${kv_user}" "${tenant_acl_file}.tmp"
      chmod 0600 "${tenant_acl_file}.tmp"
      mv -f "${tenant_acl_file}.tmp" "${tenant_acl_file}"
    )
  else
    chown "${kv_user}:${kv_user}" "${tenant_acl_file}"
    chmod 0600 "${tenant_acl_file}"
  fi

  # Wire aclfile into the distro tenant Valkey/Redis config BEFORE restarting the unit.
  local kv_conf=""
  for cfg in /etc/valkey/valkey.conf /etc/redis/redis.conf /etc/redis.conf; do
    if [[ -f "${cfg}" ]]; then
      kv_conf="${cfg}"
      break
    fi
  done
  if [[ -n "${kv_conf}" ]]; then
    if ! grep -Eq "^aclfile[[:space:]]+${tenant_acl_file}$" "${kv_conf}"; then
      sed -i -E '/^aclfile[[:space:]]+/d' "${kv_conf}"
      printf '\n# Managed by Hoist Panel — tenant Valkey ACL persistence\naclfile %s\n' "${tenant_acl_file}" >>"${kv_conf}"
    fi
  fi

  local tenant_unit=""
  for unit in valkey-server.service valkey.service redis-server.service redis.service; do
    if systemctl list-unit-files "${unit}" 2>/dev/null | grep -q "^${unit}"; then
      tenant_unit="${unit}"
      mkdir -p "/etc/systemd/system/${unit}.d"
      cat >"/etc/systemd/system/${unit}.d/10-hoist-resilience.conf" <<'EOF'
[Unit]
StartLimitIntervalSec=0

[Service]
Restart=always
RestartSec=1s
EOF
      systemctl daemon-reload
      systemctl reset-failed "${unit}" >/dev/null 2>&1 || true
      systemctl enable "${unit}" >/dev/null 2>&1 || true
      systemctl restart "${unit}" || die "Failed to restart standalone tenant KV unit ${unit} with ACL file ${tenant_acl_file}."
      break
    fi
  done
  [[ -n "${tenant_unit}" ]] || die "No standalone tenant Valkey/Redis systemd unit found for :6379."

  # Verify tenant Valkey (:6379) accepts hoist_admin, persists ACL SAVE, and rejects anonymous default.
  local kv_tries=20
  while (( kv_tries > 0 )); do
    if REDISCLI_AUTH="${admin_pass}" "${KV_CLI}" --no-auth-warning --user "${TENANT_VALKEY_ADMIN_USER}" -h 127.0.0.1 -p 6379 ping 2>/dev/null | grep -qx "PONG"; then
      break
    fi
    sleep 0.5
    kv_tries=$((kv_tries - 1))
  done
  (( kv_tries > 0 )) || die "Tenant Valkey (:6379) failed authenticated PING as '${TENANT_VALKEY_ADMIN_USER}'."

  REDISCLI_AUTH="${admin_pass}" "${KV_CLI}" --no-auth-warning --user "${TENANT_VALKEY_ADMIN_USER}" -h 127.0.0.1 -p 6379 ACL SAVE >/dev/null \
    || die "Tenant Valkey (:6379) ACL SAVE failed for ${tenant_acl_file}."

  if "${KV_CLI}" -h 127.0.0.1 -p 6379 ping 2>/dev/null | grep -qx "PONG"; then
    die "Tenant Valkey (:6379) still permits anonymous default PING after ACL lockout!"
  fi

  log_ok "Tenant Valkey (:6379) hardened (user default off; aclfile=${tenant_acl_file}; admin pass at ${TENANT_VALKEY_ADMIN_PASS_FILE})."
}

setup_hosting_isolation() {
  log_info "Configuring kernel /proc hidepid isolation, hoist-hosting.slice, and nftables foundation..."

  # 1. Test live /proc hidepid remount FIRST; only persist to /etc/fstab if the kernel/container supports it.
  local proc_opts="defaults,hidepid=invisible,subset=pid,gid=${PANEL_GROUP}"
  if mount -o "remount,hidepid=invisible,subset=pid,gid=${PANEL_GROUP}" /proc 2>/dev/null; then
    if [[ -f /etc/fstab ]] && ! grep -Eq '^[[:space:]]*proc[[:space:]]+/proc[[:space:]]+proc[[:space:]].*hidepid=invisible' /etc/fstab; then
      printf '\n# Managed by Hoist Panel — hide sibling user processes in /proc\nproc /proc proc %s 0 0\n' "${proc_opts}" >>/etc/fstab
    fi
  else
    log_warn "Could not remount /proc with hidepid=invisible,subset=pid,gid=${PANEL_GROUP} (kernel or container restriction); skipping /etc/fstab entry."
  fi

  # 2. Root 2-tier LVE cgroup v2 parent slice: /etc/systemd/system/hoist-hosting.slice.
  cat >/etc/systemd/system/hoist-hosting.slice <<'EOF'
[Unit]
Description=Hoist Panel Hosting Accounts Root Slice
Before=slices.target

[Slice]
CPUAccounting=true
MemoryAccounting=true
IOAccounting=true
TasksAccounting=true
EOF
  chmod 0644 /etc/systemd/system/hoist-hosting.slice

  # 3. Enable nftables daemon if present so node-agent atomic inet hoist_user_isolation rules persist cleanly.
  if systemctl list-unit-files nftables.service >/dev/null 2>&1; then
    systemctl enable nftables.service >/dev/null 2>&1 || true
  fi

  systemctl daemon-reload
  log_ok "Hosting isolation bootstrap complete (/proc hidepid, hoist-hosting.slice, account-backups, cages)."
}

resolve_release_tag() {
  if [[ "${PANEL_VERSION}" != "latest" ]]; then
    printf '%s\n' "${PANEL_VERSION}"
    return 0
  fi
  local final_url tag
  final_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${PANEL_REPO}/releases/latest" 2>/dev/null || true)"
  tag="${final_url##*/}"
  if [[ -n "${tag}" && "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+ ]]; then
    printf '%s\n' "${tag}"
    return 0
  fi
  return 1
}

install_binaries_from_release() {
  local tag
  if ! tag="$(resolve_release_tag)"; then
    return 1
  fi

  local base_url="https://github.com/${PANEL_REPO}/releases/download/${tag}"
  local tarball="hosting-panel_${tag}_linux_${ARCH}.tar.gz"
  TMP_WORK_DIR="$(mktemp -d /tmp/hosting-panel-install.XXXXXX)"

  log_info "Downloading verified release ${tag} (${tarball})..."
  if ! curl -fsSL "${base_url}/${tarball}" -o "${TMP_WORK_DIR}/${tarball}"; then
    log_warn "Release tarball ${base_url}/${tarball} not found."
    return 1
  fi
  if ! curl -fsSL "${base_url}/SHA256SUMS" -o "${TMP_WORK_DIR}/SHA256SUMS"; then
    log_warn "Release SHA256SUMS not found at ${base_url}/SHA256SUMS."
    return 1
  fi

  log_info "Verifying SHA-256 checksum..."
  (cd "${TMP_WORK_DIR}" && sha256sum -c --ignore-missing SHA256SUMS) || die "SHA-256 checksum verification FAILED for ${tarball}!"

  mkdir -p "${TMP_WORK_DIR}/extract"
  tar -xzf "${TMP_WORK_DIR}/${tarball}" -C "${TMP_WORK_DIR}/extract"

  for bin in panel-server orchestrator node-agent telemetry-service gate-runner; do
    local src="${TMP_WORK_DIR}/extract/${bin}"
    [[ -f "${src}" ]] || die "Release archive missing binary: ${bin}"
    install -m 0755 -o root -g root "${src}" "${PANEL_BIN_DIR}/${bin}.new"
    mv -f "${PANEL_BIN_DIR}/${bin}.new" "${PANEL_BIN_DIR}/${bin}"
  done

  for opt_bin in panel-addon addon-docker-compose addon-app-toolkit addon-docker-apps; do
    local opt_src="${TMP_WORK_DIR}/extract/${opt_bin}"
    if [[ -f "${opt_src}" ]]; then
      install -m 0755 -o root -g root "${opt_src}" "${PANEL_BIN_DIR}/${opt_bin}.new"
      mv -f "${PANEL_BIN_DIR}/${opt_bin}.new" "${PANEL_BIN_DIR}/${opt_bin}"
    fi
  done

  log_ok "Installed SHA-256 verified binaries (${tag}, linux/${ARCH}) into ${PANEL_BIN_DIR}."
  return 0
}

install_binaries_from_source() {
  log_info "Building Hoist Panel from source (https://github.com/${PANEL_REPO})..."
  command -v go >/dev/null 2>&1   || die "Go 1.24+ is required for --from-source installation."
  command -v pnpm >/dev/null 2>&1 || die "pnpm + Node.js are required for --from-source installation."

  TMP_WORK_DIR="$(mktemp -d /tmp/hosting-panel-src.XXXXXX)"
  local ref="main"
  if [[ "${PANEL_VERSION}" != "latest" ]]; then
    ref="${PANEL_VERSION}"
  fi
  git clone --depth 1 --branch "${ref}" "https://github.com/${PANEL_REPO}.git" "${TMP_WORK_DIR}/src"

  (
    cd "${TMP_WORK_DIR}/src"
    pnpm --dir web install --frozen-lockfile
    pnpm --dir web build
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${TMP_WORK_DIR}/panel-server" ./cmd/panel-server
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${TMP_WORK_DIR}/orchestrator" ./cmd/orchestrator
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${TMP_WORK_DIR}/node-agent" ./cmd/node-agent
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${TMP_WORK_DIR}/telemetry-service" ./cmd/telemetry-service
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${TMP_WORK_DIR}/gate-runner" ./cmd/gate-runner
  )

  for bin in panel-server orchestrator node-agent telemetry-service gate-runner; do
    install -m 0755 -o root -g root "${TMP_WORK_DIR}/${bin}" "${PANEL_BIN_DIR}/${bin}.new"
    mv -f "${PANEL_BIN_DIR}/${bin}.new" "${PANEL_BIN_DIR}/${bin}"
  done

  log_ok "Built and installed all 5 binaries from source into ${PANEL_BIN_DIR}."
}

install_binaries() {
  case "${INSTALL_MODE}" in
    release)
      install_binaries_from_release || die "Release install failed (use --from-source to build locally)."
      ;;
    source)
      install_binaries_from_source
      ;;
    auto)
      if ! install_binaries_from_release; then
        log_warn "Falling back to source build..."
        install_binaries_from_source
      fi
      ;;
  esac
}

setup_certificates_and_env() {
  log_info "Configuring internal mTLS CA, panel TLS certificate, and 0640 secrets..."

  # Persistent ECDSA internal CA compatible with nodes.LoadCA().
  if [[ ! -f "${PANEL_PKI_DIR}/ca.crt" || ! -f "${PANEL_PKI_DIR}/ca.key" ]]; then
    (
      umask 0077
      openssl ecparam -name prime256v1 -genkey -noout -out "${PANEL_PKI_DIR}/ca.key"
      openssl req -x509 -new -key "${PANEL_PKI_DIR}/ca.key" -sha256 -days 3650 \
        -subj "/CN=Hoist Panel Internal Root CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "${PANEL_PKI_DIR}/ca.crt"
      chown root:"${PANEL_GROUP}" "${PANEL_PKI_DIR}/ca.key" "${PANEL_PKI_DIR}/ca.crt"
      chmod 0640 "${PANEL_PKI_DIR}/ca.key"
      chmod 0644 "${PANEL_PKI_DIR}/ca.crt"
    )
  fi

  # Self-signed ECDSA TLS cert for immediate CloudPanel-style HTTPS on :8443.
  if [[ ! -f "${PANEL_TLS_DIR}/panel.crt" || ! -f "${PANEL_TLS_DIR}/panel.key" ]]; then
    local cn="${PANEL_DOMAIN:-$(hostname -f 2>/dev/null || hostname)}"
    local pub_ip
    pub_ip="$(detect_server_ip)"
    local san="DNS:${cn},DNS:localhost,IP:127.0.0.1"
    if [[ "${pub_ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      san="${san},IP:${pub_ip}"
    fi
    (
      umask 0077
      openssl ecparam -name prime256v1 -genkey -noout -out "${PANEL_TLS_DIR}/panel.key"
      openssl req -x509 -new -key "${PANEL_TLS_DIR}/panel.key" -sha256 -days 825 \
        -subj "/CN=${cn}" \
        -addext "subjectAltName=${san}" \
        -out "${PANEL_TLS_DIR}/panel.crt"
      chown root:root "${PANEL_TLS_DIR}/panel.key" "${PANEL_TLS_DIR}/panel.crt"
      chmod 0600 "${PANEL_TLS_DIR}/panel.key"
      chmod 0644 "${PANEL_TLS_DIR}/panel.crt"
    )
  fi

  local master_kek webhook_secret
  master_kek="$(read_existing_env_var "MASTER_KEK")"
  if [[ -z "${master_kek}" ]]; then
    master_kek="$(openssl rand -base64 32 | tr -d '\n')"
  fi

  webhook_secret="$(read_existing_env_var "WEBHOOK_SECRET")"
  if [[ -z "${webhook_secret}" ]]; then
    webhook_secret="$(openssl rand -hex 32)"
  fi

  local panel_domain
  panel_domain="${PANEL_DOMAIN:-$(read_existing_env_var "PANEL_DOMAIN")}"

  local is_fresh_install=0
  if [[ ! -f "${PANEL_ENV_FILE}" ]]; then
    is_fresh_install=1
  fi

  (
    umask 0027
    cat >"${PANEL_ENV_FILE}.tmp" <<EOF
PANEL_LISTEN_ADDR=127.0.0.1:8080
DATABASE_URL=${DATABASE_URL}
CACHE_REDIS_URL=redis://127.0.0.1:16379/0
QUEUE_REDIS_URL=redis://127.0.0.1:16380/0
MASTER_KEK=${master_kek}
BLOB_STORE_DIR=${PANEL_VAR_DIR}/blobs
AGENT_SOCKET_PATH=${PANEL_SOCKET}
PANEL_ENV=production
SESSION_COOKIE_SECURE=true
PANEL_CA_CERT_FILE=${PANEL_PKI_DIR}/ca.crt
PANEL_CA_KEY_FILE=${PANEL_PKI_DIR}/ca.key
WEBHOOK_URL=${WEBHOOK_URL}
WEBHOOK_SECRET=${webhook_secret}
EOF
    if [[ -n "${panel_domain}" ]]; then
      printf 'PANEL_DOMAIN=%s\n' "${panel_domain}" >>"${PANEL_ENV_FILE}.tmp"
    fi
    chown root:"${PANEL_GROUP}" "${PANEL_ENV_FILE}.tmp"
    chmod 0640 "${PANEL_ENV_FILE}.tmp"
    mv -f "${PANEL_ENV_FILE}.tmp" "${PANEL_ENV_FILE}"
  )

  # Ephemeral bootstrap admin credentials (0600, deleted immediately once /readyz passes).
  if [[ "${is_fresh_install}" -eq 1 || -f "${PANEL_BOOTSTRAP_FILE}" || -n "${ADMIN_PASSWORD}" ]]; then
    if [[ -z "${ADMIN_PASSWORD}" ]]; then
      ADMIN_PASSWORD="$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 20)"
      GENERATED_ADMIN_PASSWORD=1
    fi
    (
      umask 0077
      cat >"${PANEL_BOOTSTRAP_FILE}" <<EOF
BOOTSTRAP_ADMIN_EMAIL=${ADMIN_EMAIL}
BOOTSTRAP_ADMIN_PASSWORD=${ADMIN_PASSWORD}
EOF
      chown root:root "${PANEL_BOOTSTRAP_FILE}"
      chmod 0600 "${PANEL_BOOTSTRAP_FILE}"
    )
  fi

  log_ok "Secrets and TLS certificates configured."
}

install_systemd_services() {
  log_info "Installing hardened systemd service units..."

  local systemd_ver backoff_lines=""
  systemd_ver="$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' || echo 0)"
  if [[ "${systemd_ver}" =~ ^[0-9]+$ ]] && (( systemd_ver >= 254 )); then
    backoff_lines=$'RestartSteps=3\nRestartMaxDelaySec=3s'
  fi

  cat >/etc/systemd/system/hosting-panel-agent.service <<EOF
[Unit]
Description=Hoist Panel Privileged Node Agent (Schema-Validated gRPC)
After=network-online.target nginx.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
Group=${PANEL_GROUP}
RuntimeDirectory=hosting-panel
RuntimeDirectoryMode=0750
ExecStart=${PANEL_BIN_DIR}/node-agent --unix-socket ${PANEL_SOCKET} --socket-mode 0660 --apps-root /srv/apps --secrets-dir /etc/platform/secrets --nginx-managed-dir ${NGINX_MANAGED_DIR} --nginx-staging-dir ${PANEL_VAR_DIR}/nginx-staging --lock-dir /run/hosting-panel/locks
Restart=always
RestartSec=1s
${backoff_lines}
TimeoutStopSec=15s
LimitNOFILE=65536
OOMScoreAdjust=-500

[Install]
WantedBy=multi-user.target
EOF

  cat >/etc/systemd/system/hosting-panel-server.service <<EOF
[Unit]
Description=Hoist Panel Control Plane Server (Modular Monolith + Embedded SPA)
After=network-online.target postgresql.service hosting-panel-cache.service hosting-panel-queue.service hosting-panel-agent.service
Wants=postgresql.service hosting-panel-cache.service hosting-panel-queue.service hosting-panel-agent.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=${PANEL_USER}
Group=${PANEL_GROUP}
EnvironmentFile=${PANEL_ENV_FILE}
EnvironmentFile=-${PANEL_BOOTSTRAP_FILE}
ExecStart=${PANEL_BIN_DIR}/panel-server
KillMode=mixed
Restart=always
RestartSec=1s
${backoff_lines}
TimeoutStopSec=15s
LimitNOFILE=65536
OOMScoreAdjust=-500
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
ReadWritePaths=${PANEL_VAR_DIR}/blobs

[Install]
WantedBy=multi-user.target
EOF

  cat >/etc/systemd/system/hosting-panel-orchestrator.service <<EOF
[Unit]
Description=Hoist Panel Fault-Tolerant Deployment Orchestrator
After=network-online.target postgresql.service hosting-panel-cache.service hosting-panel-queue.service hosting-panel-agent.service hosting-panel-server.service
Wants=postgresql.service hosting-panel-cache.service hosting-panel-queue.service hosting-panel-agent.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=${PANEL_USER}
Group=${PANEL_GROUP}
EnvironmentFile=${PANEL_ENV_FILE}
Environment=HEALTH_ADDR=127.0.0.1:8081
ExecStart=${PANEL_BIN_DIR}/orchestrator
Restart=always
RestartSec=1s
${backoff_lines}
TimeoutStopSec=15s
LimitNOFILE=65536
OOMScoreAdjust=-300
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
ReadWritePaths=${PANEL_VAR_DIR}/blobs

[Install]
WantedBy=multi-user.target
EOF

  cat >/etc/systemd/system/hosting-panel-telemetry.service <<EOF
[Unit]
Description=Hoist Panel Telemetry & Multi-Channel Alerting Service
After=network-online.target postgresql.service hosting-panel-queue.service hosting-panel-server.service
Wants=hosting-panel-queue.service postgresql.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=${PANEL_USER}
Group=${PANEL_GROUP}
EnvironmentFile=${PANEL_ENV_FILE}
Environment=HEALTH_ADDR=127.0.0.1:8082
ExecStart=${PANEL_BIN_DIR}/telemetry-service
Restart=always
RestartSec=1s
${backoff_lines}
TimeoutStopSec=15s
LimitNOFILE=65536
OOMScoreAdjust=-300
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
EOF

  # Ensure core infrastructure daemons auto-recover from OOM kills or unexpected crashes
  # (including Debian/Ubuntu templated postgresql@<ver>-main.service instances).
  for infra_unit in nginx.service postgresql.service "postgresql@.service"; do
    mkdir -p "/etc/systemd/system/${infra_unit}.d"
    cat >"/etc/systemd/system/${infra_unit}.d/10-hoist-resilience.conf" <<'EOF'
[Unit]
StartLimitIntervalSec=0

[Service]
Restart=on-failure
RestartSec=2s
OOMScoreAdjust=-900
EOF
  done

  # When Docker is present, enable live-restore so tenant containers keep serving across dockerd crashes/restarts.
  if command -v dockerd >/dev/null 2>&1 || systemctl list-unit-files docker.service >/dev/null 2>&1; then
    mkdir -p /etc/docker /etc/systemd/system/docker.service.d
    if [[ ! -f /etc/docker/daemon.json ]]; then
      printf '{\n  "live-restore": true\n}\n' >/etc/docker/daemon.json
    elif command -v python3 >/dev/null 2>&1; then
      python3 -c 'import json; p="/etc/docker/daemon.json"; d=json.load(open(p)); d["live-restore"]=True; json.dump(d, open(p, "w"), indent=2)' || true
    fi
    cat >/etc/systemd/system/docker.service.d/10-hoist-resilience.conf <<'EOF'
[Unit]
StartLimitIntervalSec=0

[Service]
Restart=always
RestartSec=2s
EOF
  fi

  systemctl daemon-reload
  systemctl enable \
    hosting-panel-agent.service \
    hosting-panel-server.service \
    hosting-panel-orchestrator.service \
    hosting-panel-telemetry.service
  systemctl reset-failed \
    hosting-panel-agent.service \
    hosting-panel-server.service \
    hosting-panel-orchestrator.service \
    hosting-panel-telemetry.service >/dev/null 2>&1 || true
  systemctl restart \
    hosting-panel-agent.service \
    hosting-panel-server.service \
    hosting-panel-orchestrator.service \
    hosting-panel-telemetry.service

  log_ok "All 4 Hoist Panel services enabled and started."
}

configure_nginx() {
  log_info "Configuring Nginx HTTPS reverse proxy on port ${PANEL_PORT}..."
  local server_name="${PANEL_DOMAIN:-_}"

  cat >"${NGINX_PANEL_CONF}.tmp" <<EOF
# Managed by Hoist Panel Installer
include ${NGINX_MANAGED_DIR}/*.conf;

server {
    listen ${PANEL_PORT} ssl;
    listen [::]:${PANEL_PORT} ssl;
    server_name ${server_name};

    ssl_certificate     ${PANEL_TLS_DIR}/panel.crt;
    ssl_certificate_key ${PANEL_TLS_DIR}/panel.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    client_max_body_size 512m;

    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;

    location ~ ^/api/v1/(apps/[^/]+/logs/stream|deployments/[^/]+/stream)$ {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }

    location ~ ^/api/v1/apps/[^/]+/terminal/ws$ {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Connection "";
        proxy_buffers 16 64k;
        proxy_buffer_size 64k;
        proxy_max_temp_file_size 0;
        proxy_read_timeout 300s;
    }
}
EOF

  if [[ -d /var/lib/nginx ]]; then
    if id www-data >/dev/null 2>&1; then
      chown -R www-data:root /var/lib/nginx
    elif id nginx >/dev/null 2>&1; then
      chown -R nginx:nginx /var/lib/nginx
    fi
  fi

  mv -f "${NGINX_PANEL_CONF}.tmp" "${NGINX_PANEL_CONF}"
  nginx -t || die "Nginx configuration test failed; inspect ${NGINX_PANEL_CONF}."
  systemctl enable --now nginx.service
  systemctl reload nginx.service
  log_ok "Nginx HTTPS proxy active on port ${PANEL_PORT}."
}

configure_firewall() {
  if [[ "${SKIP_FIREWALL}" == "1" ]]; then
    log_info "Skipping firewall configuration (SKIP_FIREWALL=1)."
    return 0
  fi

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    log_info "Opening ports 80, 443, and ${PANEL_PORT}/tcp in UFW..."
    ufw allow 80/tcp >/dev/null || true
    ufw allow 443/tcp >/dev/null || true
    ufw allow "${PANEL_PORT}/tcp" >/dev/null || true
  elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    log_info "Opening ports 80, 443, and ${PANEL_PORT}/tcp in firewalld..."
    firewall-cmd --permanent --add-service=http >/dev/null || true
    firewall-cmd --permanent --add-service=https >/dev/null || true
    firewall-cmd --permanent --add-port="${PANEL_PORT}/tcp" >/dev/null || true
    firewall-cmd --reload >/dev/null || true
  fi
}

wait_for_ready() {
  log_info "Waiting for control plane and operational services to become ready..."
  local tries=40
  while (( tries > 0 )); do
    if curl -fsS http://127.0.0.1:8080/readyz >/dev/null 2>&1 && \
       curl -fsS http://127.0.0.1:8081/readyz >/dev/null 2>&1 && \
       curl -fsS http://127.0.0.1:8082/readyz >/dev/null 2>&1 && \
       [[ -S "${PANEL_SOCKET}" ]]; then
      break
    fi
    sleep 0.5
    tries=$((tries - 1))
  done

  if (( tries == 0 )); then
    log_error "One or more services did not reach /readyz within timeout. Recent logs:"
    journalctl -u hosting-panel-server -u hosting-panel-orchestrator -u hosting-panel-telemetry -u hosting-panel-agent -n 30 --no-pager >&2 || true
    die "Installation verification failed."
  fi

  # Remove ephemeral bootstrap credentials file immediately now that admin seeding completed.
  if [[ -f "${PANEL_BOOTSTRAP_FILE}" ]]; then
    rm -f "${PANEL_BOOTSTRAP_FILE}"
  fi

  log_ok "All services passed /readyz (panel-server, orchestrator, telemetry-service, node-agent)."
}

detect_server_ip() {
  local ip
  ip="$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || true)"
  if [[ ! "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  if [[ -z "${ip}" ]]; then
    ip="127.0.0.1"
  fi
  printf '%s' "${ip}"
}

print_success_banner() {
  local host_display
  if [[ -n "${PANEL_DOMAIN}" ]]; then
    host_display="${PANEL_DOMAIN}"
  else
    host_display="$(detect_server_ip)"
  fi

  cat <<EOF

${C_GREEN}${C_BOLD}======================================================================
  Hoist Panel Installed Successfully!
======================================================================${C_RESET}

  ${C_BOLD}Panel URL:${C_RESET}       https://${host_display}:${PANEL_PORT}
  ${C_BOLD}Admin Email:${C_RESET}     ${ADMIN_EMAIL}
EOF

  if [[ -n "${ADMIN_PASSWORD}" ]]; then
    cat <<EOF
  ${C_BOLD}Admin Password:${C_RESET}  ${ADMIN_PASSWORD}
  ${C_YELLOW}(Save this password now — ${PANEL_BOOTSTRAP_FILE} has been removed from disk.)${C_RESET}
EOF
  else
    cat <<EOF
  ${C_BOLD}Admin Password:${C_RESET}  (existing account preserved)
EOF
  fi

  cat <<EOF

  ${C_BOLD}Note:${C_RESET} Your browser will show a self-signed certificate warning on first
        visit to :${PANEL_PORT} until you attach a domain TLS certificate.

  ${C_BOLD}Service Management:${C_RESET}
    systemctl status hosting-panel-server hosting-panel-orchestrator \\
                     hosting-panel-telemetry hosting-panel-agent \\
                     hosting-panel-cache hosting-panel-queue

  ${C_BOLD}Uninstall:${C_RESET}
    curl -fsSL https://raptordnj.github.io/hosting-panel/uninstall.sh | sudo bash

${C_GREEN}${C_BOLD}======================================================================${C_RESET}
EOF
}

main() {
  parse_args "$@"
  validate_inputs
  detect_platform

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    print_dry_run_plan
    exit 0
  fi

  require_root_and_systemd
  install_system_packages
  setup_users_and_dirs
  setup_postgresql
  setup_dual_valkey
  setup_hosting_isolation
  install_binaries
  setup_certificates_and_env
  install_systemd_services
  configure_nginx
  configure_firewall
  wait_for_ready
  print_success_banner
}

main "$@"
