#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
TESTBED_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd -- "${TESTBED_DIR}/../.." && pwd -P)"
COMPOSE_FILE="${TESTBED_DIR}/docker-compose.testbed.yml"

DISTROS_RAW="${DISTROS:-ubuntu-22.04 ubuntu-24.04 debian-12 rocky-9}"
PACKAGES_RAW="${GO_TEST_PACKAGES:-./tests/testbed/... ./tests/integration/realos/...}"
KEEP_STACK="false"
DRY_RUN="false"
STARTED_STACK="false"

usage() {
  cat <<'EOF'
Usage: run-docker-matrix.sh [OPTIONS]

Runs the multi-distro systemd Docker testbed matrix and executes 'go test -race'
against each target Linux distribution container.

Options:
  --distros "<list>"   Space-separated distro list (default: "ubuntu-22.04 ubuntu-24.04 debian-12 rocky-9")
  --packages "<list>"  Space-separated Go test package patterns (default: "./tests/testbed/... ./tests/integration/realos/...")
  --keep               Leave docker-compose testbed containers running on exit
  --dry-run            Validate distro allowlist, compose config, and exit without starting containers
  -h, --help           Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --distros)
      if [[ $# -lt 2 ]]; then
        printf 'error: --distros requires a value\n' >&2
        exit 2
      fi
      DISTROS_RAW="$2"
      shift 2
      ;;
    --packages)
      if [[ $# -lt 2 ]]; then
        printf 'error: --packages requires a value\n' >&2
        exit 2
      fi
      PACKAGES_RAW="$2"
      shift 2
      ;;
    --keep)
      KEEP_STACK="true"
      shift
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'error: unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

distro_to_service() {
  local distro="$1"
  case "${distro}" in
    ubuntu-22.04) printf '%s' "node-ubuntu-2204" ;;
    ubuntu-24.04) printf '%s' "node-ubuntu-2404" ;;
    debian-12)    printf '%s' "node-debian-12" ;;
    rocky-9)      printf '%s' "node-rocky-9" ;;
    *)
      printf 'error: unsupported distro %q (allowed: ubuntu-22.04, ubuntu-24.04, debian-12, rocky-9)\n' "${distro}" >&2
      return 1
      ;;
  esac
}

validate_package_pattern() {
  local pkg="$1"
  if [[ ! "${pkg}" =~ ^(\./)?[a-zA-Z0-9._/-]+$ ]]; then
    printf 'error: invalid Go test package pattern %q\n' "${pkg}" >&2
    return 1
  fi
}

read -r -a TARGET_DISTROS <<< "${DISTROS_RAW}"
read -r -a TEST_PACKAGES <<< "${PACKAGES_RAW}"

if [[ ${#TARGET_DISTROS[@]} -eq 0 ]]; then
  printf 'error: at least one distro must be specified\n' >&2
  exit 2
fi

if [[ ${#TEST_PACKAGES[@]} -eq 0 ]]; then
  printf 'error: at least one Go test package pattern must be specified\n' >&2
  exit 2
fi

NODE_SERVICES=()
for distro in "${TARGET_DISTROS[@]}"; do
  svc="$(distro_to_service "${distro}")"
  NODE_SERVICES+=("${svc}")
done

for pkg in "${TEST_PACKAGES[@]}"; do
  validate_package_pattern "${pkg}"
done

if [[ ! -f "${COMPOSE_FILE}" ]]; then
  printf 'error: compose file not found: %s\n' "${COMPOSE_FILE}" >&2
  exit 1
fi

cleanup() {
  if [[ "${STARTED_STACK}" == "true" && "${KEEP_STACK}" != "true" ]]; then
    printf '[testbed] tearing down docker compose stack...\n'
    docker compose -f "${COMPOSE_FILE}" down -v --remove-orphans || true
  fi
}
trap cleanup EXIT

if [[ "${DRY_RUN}" == "true" ]]; then
  printf '[testbed] dry-run validated distros: %s\n' "${TARGET_DISTROS[*]}"
  printf '[testbed] dry-run validated services: %s\n' "${NODE_SERVICES[*]}"
  printf '[testbed] dry-run validated packages: %s\n' "${TEST_PACKAGES[*]}"
  if command -v docker >/dev/null 2>&1; then
    docker compose -f "${COMPOSE_FILE}" config --quiet
  fi
  exit 0
fi

command -v docker >/dev/null 2>&1 || { printf 'error: docker is required\n' >&2; exit 1; }
command -v go >/dev/null 2>&1 || { printf 'error: go is required\n' >&2; exit 1; }

CORE_SERVICES=(postgres valkey-cache valkey-queue challtestsrv pebble gitea)

printf '[testbed] starting core services and %d systemd distro nodes...\n' "${#NODE_SERVICES[@]}"
STARTED_STACK="true"
docker compose -f "${COMPOSE_FILE}" up -d --build "${CORE_SERVICES[@]}" "${NODE_SERVICES[@]}"

wait_for_service_healthy() {
  local svc="$1"
  local max_attempts=60
  local attempt=1
  while [[ ${attempt} -le ${max_attempts} ]]; do
    if docker compose -f "${COMPOSE_FILE}" exec -T "${svc}" systemctl is-active --quiet nginx.service >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
    attempt=$((attempt + 1))
  done
  printf 'error: timed out waiting for systemd + nginx on service %s\n' "${svc}" >&2
  return 1
}

verify_node_prereqs() {
  local distro="$1"
  local svc="$2"

  printf '[testbed][%s] waiting for systemd + nginx readiness (%s)...\n' "${distro}" "${svc}"
  wait_for_service_healthy "${svc}"

  docker compose -f "${COMPOSE_FILE}" exec -T "${svc}" test -d /srv/apps
  docker compose -f "${COMPOSE_FILE}" exec -T "${svc}" test -d /etc/platform/secrets
  docker compose -f "${COMPOSE_FILE}" exec -T "${svc}" test -d /opt/runtimes
  docker compose -f "${COMPOSE_FILE}" exec -T "${svc}" test -f /etc/os-release

  local secrets_mode
  secrets_mode="$(docker compose -f "${COMPOSE_FILE}" exec -T "${svc}" stat -c '%a' /etc/platform/secrets)"
  if [[ "${secrets_mode}" != "750" ]]; then
    printf 'error: [%s] expected /etc/platform/secrets mode 750, got %s\n' "${distro}" "${secrets_mode}" >&2
    return 1
  fi

  if [[ "${distro}" == "rocky-9" ]]; then
    docker compose -f "${COMPOSE_FILE}" exec -T "${svc}" command -v semanage >/dev/null
    docker compose -f "${COMPOSE_FILE}" exec -T "${svc}" command -v setsebool >/dev/null
  fi
}

cd -- "${REPO_ROOT}"
for idx in "${!TARGET_DISTROS[@]}"; do
  distro="${TARGET_DISTROS[$idx]}"
  svc="${NODE_SERVICES[$idx]}"

  verify_node_prereqs "${distro}" "${svc}"

  printf '[testbed][%s] running go test -race against %s...\n' "${distro}" "${svc}"
  TESTBED_MODE="docker" \
  TESTBED_DISTRO="${distro}" \
  TESTBED_NODE_SERVICE="${svc}" \
  TESTBED_COMPOSE_FILE="${COMPOSE_FILE}" \
    go test -race -count=1 -v "${TEST_PACKAGES[@]}"
done

printf '[testbed] docker matrix completed successfully for: %s\n' "${TARGET_DISTROS[*]}"
