#!/usr/bin/env bash
# Hoist Panel — Uninstaller
# Usage:
#   curl -fsSL https://raptordnj.github.io/hosting-panel/uninstall.sh | sudo bash
#   sudo bash uninstall.sh [--purge] [--purge-apps] [--dry-run]

set -euo pipefail

PURGE=0
PURGE_APPS=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Hoist Panel Uninstaller

Usage:
  sudo bash uninstall.sh [OPTIONS]

Options:
  --purge        Also remove /etc/hosting-panel, /var/lib/hosting-panel, and drop PostgreSQL DB/role
  --purge-apps   Also remove hosted tenant applications under /srv/apps and /etc/platform/secrets
  --dry-run      Show what would be removed without modifying the system
  -h, --help     Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge)      PURGE=1; shift ;;
    --purge-apps) PURGE_APPS=1; shift ;;
    --dry-run)    DRY_RUN=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

UNITS=(
  hosting-panel-server.service
  hosting-panel-orchestrator.service
  hosting-panel-telemetry.service
  hosting-panel-agent.service
  hosting-panel-cache.service
  hosting-panel-queue.service
)

BINARIES=(
  /usr/local/bin/panel-server
  /usr/local/bin/orchestrator
  /usr/local/bin/node-agent
  /usr/local/bin/telemetry-service
  /usr/local/bin/gate-runner
)

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "Hoist Panel Uninstall Dry-Run:"
  echo "  Stop/disable & remove units: ${UNITS[*]}"
  echo "  Remove hosting cgroup slices: hoist-hosting.slice, hoist-reseller-*.slice, hoist-user-*.slice"
  echo "  Remove nftables isolation table & rules: inet hoist_user_isolation (/etc/nftables.d/hoist-user-isolation.nft)"
  echo "  Remove tenant Valkey admin credential & managed aclfile: /etc/hosting-panel/valkey-tenant-admin.pass, /var/lib/*/hoist-tenant.acl"
  echo "  Remove binaries: ${BINARIES[*]}"
  echo "  Remove Nginx panel vhost: /etc/nginx/conf.d/hosting-panel.conf"
  echo "  Remove tmpfiles rule: /etc/tmpfiles.d/hosting-panel.conf"
  [[ "${PURGE}" -eq 1 ]] && echo "  [PURGE] Remove /etc/hosting-panel, /var/lib/hosting-panel, drop PostgreSQL DB/role 'hosting_panel'"
  [[ "${PURGE_APPS}" -eq 1 ]] && echo "  [PURGE-APPS] Remove /srv/apps, /etc/platform/secrets, /etc/platform/hosting-secrets, /etc/nginx/conf.d/platform-managed"
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (sudo bash uninstall.sh)" >&2
  exit 1
fi

for unit in "${UNITS[@]}"; do
  systemctl disable --now "${unit}" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/${unit}"
done
systemctl stop hoist-hosting.slice >/dev/null 2>&1 || true
rm -f /etc/systemd/system/hoist-hosting.slice /etc/systemd/system/hoist-reseller-*.slice /etc/systemd/system/hoist-user-*.slice
rm -f /etc/systemd/system/*.service.d/10-hoist-resilience.conf /etc/sysctl.d/60-hoist-valkey.conf
systemctl daemon-reload

if command -v nft >/dev/null 2>&1; then
  nft delete table inet hoist_user_isolation >/dev/null 2>&1 || true
fi
rm -f /etc/nftables.d/hoist-user-isolation.nft /etc/hosting-panel/valkey-tenant-admin.pass \
  /var/lib/valkey/hoist-tenant.acl /var/lib/redis/hoist-tenant.acl /var/lib/root/hoist-tenant.acl

for kv_conf in /etc/valkey/valkey.conf /etc/redis/redis.conf /etc/redis.conf; do
  if [[ -f "${kv_conf}" ]]; then
    sed -i -E '/^# Managed by Hoist Panel — tenant Valkey ACL persistence$/d; /^aclfile[[:space:]]+.*(hoist-tenant\.acl|valkey-tenant\.acl)$/d' "${kv_conf}"
  fi
done

rm -f "${BINARIES[@]}" /etc/tmpfiles.d/hosting-panel.conf /etc/nginx/conf.d/hosting-panel.conf

if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then
  systemctl reload nginx.service >/dev/null 2>&1 || true
fi

if [[ "${PURGE}" -eq 1 ]]; then
  rm -rf /etc/hosting-panel /var/lib/hosting-panel /run/hosting-panel
  if command -v psql >/dev/null 2>&1 && id -u postgres >/dev/null 2>&1; then
    su - postgres -c "psql -v ON_ERROR_STOP=0 -c 'DROP DATABASE IF EXISTS hosting_panel;'" >/dev/null 2>&1 || true
    su - postgres -c "psql -v ON_ERROR_STOP=0 -c 'DROP ROLE IF EXISTS hosting_panel;'" >/dev/null 2>&1 || true
  fi
fi

if [[ "${PURGE_APPS}" -eq 1 ]]; then
  rm -rf /srv/apps /etc/platform/secrets /etc/platform/hosting-secrets /etc/nginx/conf.d/platform-managed
fi

echo "Hoist Panel uninstalled successfully."
