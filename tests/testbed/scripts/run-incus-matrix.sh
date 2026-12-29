#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
TESTBED_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd -- "${TESTBED_DIR}/../.." && pwd -P)"
INCUS_DIR="${TESTBED_DIR}/incus"

DISTROS_RAW="${DISTROS:-ubuntu-22.04 ubuntu-24.04 debian-12 rocky-9}"
PACKAGES_RAW="${GO_TEST_PACKAGES:-./tests/testbed/... ./tests/integration/realos/...}"
VM_PREFIX="${INCUS_VM_PREFIX:-hp-testbed}"
KEEP_VMS="false"
DRY_RUN="false"
LAUNCHED_VMS=()

usage() {
  cat <<'EOF'
Usage: run-incus-matrix.sh [OPTIONS]

Provisions full-kernel Incus VMs from tests/testbed/incus/*.cloud-init.yaml,
verifies systemd/nginx/SELinux Enforcing readiness, and runs 'go test -race'
against each target Linux distribution VM.

Options:
  --distros "<list>"   Space-separated distro list (default: "ubuntu-22.04 ubuntu-24.04 debian-12 rocky-9")
  --packages "<list>"  Space-separated Go test package patterns (default: "./tests/testbed/... ./tests/integration/realos/...")
  --vm-prefix "<name>" Prefix for ephemeral Incus VM names (default: "hp-testbed")
  --keep               Keep provisioned Incus VMs running on exit
  --dry-run            Validate distro allowlist and cloud-init profiles without launching VMs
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
    --vm-prefix)
      if [[ $# -lt 2 ]]; then
        printf 'error: --vm-prefix requires a value\n' >&2
        exit 2
      fi
      VM_PREFIX="$2"
      shift 2
      ;;
    --keep)
      KEEP_VMS="true"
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

if [[ ! "${VM_PREFIX}" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  printf 'error: invalid --vm-prefix %q (must match ^[a-z0-9][a-z0-9-]{0,31}$)\n' "${VM_PREFIX}" >&2
  exit 2
fi

distro_to_image() {
  local distro="$1"
  case "${distro}" in
    ubuntu-22.04) printf '%s' "images:ubuntu/22.04/cloud" ;;
    ubuntu-24.04) printf '%s' "images:ubuntu/24.04/cloud" ;;
    debian-12)    printf '%s' "images:debian/12/cloud" ;;
    rocky-9)      printf '%s' "images:rockylinux/9/cloud" ;;
    *)
      printf 'error: unsupported distro %q (allowed: ubuntu-22.04, ubuntu-24.04, debian-12, rocky-9)\n' "${distro}" >&2
      return 1
      ;;
  esac
}

distro_to_slug() {
  local distro="$1"
  case "${distro}" in
    ubuntu-22.04) printf '%s' "ubuntu-2204" ;;
    ubuntu-24.04) printf '%s' "ubuntu-2404" ;;
    debian-12)    printf '%s' "debian-12" ;;
    rocky-9)      printf '%s' "rocky-9" ;;
    *)
      printf 'error: unsupported distro %q\n' "${distro}" >&2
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

for pkg in "${TEST_PACKAGES[@]}"; do
  validate_package_pattern "${pkg}"
done

for distro in "${TARGET_DISTROS[@]}"; do
  _="$(distro_to_image "${distro}")"
  cloud_init_file="${INCUS_DIR}/${distro}.cloud-init.yaml"
  if [[ ! -f "${cloud_init_file}" ]]; then
    printf 'error: cloud-init profile not found: %s\n' "${cloud_init_file}" >&2
    exit 1
  fi
done

cleanup() {
  if [[ "${KEEP_VMS}" != "true" && ${#LAUNCHED_VMS[@]} -gt 0 ]]; then
    for vm_name in "${LAUNCHED_VMS[@]}"; do
      printf '[incus] deleting ephemeral VM %s...\n' "${vm_name}"
      incus delete --force "${vm_name}" >/dev/null 2>&1 || true
    done
  fi
}
trap cleanup EXIT

if [[ "${DRY_RUN}" == "true" ]]; then
  printf '[incus] dry-run validated distros: %s\n' "${TARGET_DISTROS[*]}"
  printf '[incus] dry-run validated packages: %s\n' "${TEST_PACKAGES[*]}"
  exit 0
fi

command -v incus >/dev/null 2>&1 || { printf 'error: incus CLI is required\n' >&2; exit 1; }
command -v go >/dev/null 2>&1 || { printf 'error: go is required\n' >&2; exit 1; }

wait_for_vm_agent() {
  local vm_name="$1"
  local max_attempts=120
  local attempt=1
  while [[ ${attempt} -le ${max_attempts} ]]; do
    if incus exec "${vm_name}" -- true >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
    attempt=$((attempt + 1))
  done
  printf 'error: timed out waiting for Incus VM agent on %s\n' "${vm_name}" >&2
  return 1
}

verify_vm_prereqs() {
  local distro="$1"
  local vm_name="$2"

  wait_for_vm_agent "${vm_name}"
  incus exec "${vm_name}" -- cloud-init status --wait >/dev/null
  incus exec "${vm_name}" -- systemctl is-active --quiet nginx.service
  incus exec "${vm_name}" -- test -d /srv/apps
  incus exec "${vm_name}" -- test -d /etc/platform/secrets
  incus exec "${vm_name}" -- test -d /opt/runtimes

  local secrets_mode
  secrets_mode="$(incus exec "${vm_name}" -- stat -c '%a' /etc/platform/secrets)"
  if [[ "${secrets_mode}" != "750" ]]; then
    printf 'error: [%s] expected /etc/platform/secrets mode 750, got %s\n' "${distro}" "${secrets_mode}" >&2
    return 1
  fi

  if [[ "${distro}" == "rocky-9" ]]; then
    local enforce_mode
    enforce_mode="$(incus exec "${vm_name}" -- getenforce)"
    if [[ "${enforce_mode}" != "Enforcing" ]]; then
      printf 'error: [rocky-9] expected SELinux Enforcing, got %q\n' "${enforce_mode}" >&2
      return 1
    fi
  fi
}

cd -- "${REPO_ROOT}"
for distro in "${TARGET_DISTROS[@]}"; do
  image="$(distro_to_image "${distro}")"
  slug="$(distro_to_slug "${distro}")"
  vm_name="${VM_PREFIX}-${slug}"
  cloud_init_file="${INCUS_DIR}/${distro}.cloud-init.yaml"
  cloud_init_data="$(<"${cloud_init_file}")"

  printf '[incus][%s] launching VM %s from %s...\n' "${distro}" "${vm_name}" "${image}"
  incus delete --force "${vm_name}" >/dev/null 2>&1 || true
  incus launch "${image}" "${vm_name}" --vm --config="cloud-init.user-data=${cloud_init_data}"
  LAUNCHED_VMS+=("${vm_name}")

  verify_vm_prereqs "${distro}" "${vm_name}"

  printf '[incus][%s] running go test -race against VM %s...\n' "${distro}" "${vm_name}"
  TESTBED_MODE="incus" \
  TESTBED_DISTRO="${distro}" \
  TESTBED_INCUS_VM="${vm_name}" \
  REALOS_VM_TARGET="1" \
    go test -race -count=1 -v "${TEST_PACKAGES[@]}"
done

printf '[incus] incus VM matrix completed successfully for: %s\n' "${TARGET_DISTROS[*]}"
