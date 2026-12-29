# Milestone 4 Implementation Plan: ACME TLS Automation, Multi-Distro Testbed, Real-OS Integration Suite, Playwright E2E & 15-Gate Compatibility Matrix

> **Architecture:** Hybrid Go Modular Monolith (`cmd/panel-server` + embedded React 19 SPA) + Independent Fault-Tolerant Services (`cmd/orchestrator`, `cmd/node-agent`, `cmd/telemetry-service`) + CLI Gate Runner (`cmd/gate-runner`).
> **Execution Model:** Parallel `/swarm` workers in strictly disjoint isolated `git worktree` checkouts with dedicated XHigh verifiers (`m4-verifier`, `m4-verifier-2`).
> **Non-Negotiable Invariants:** Zero mocked infrastructure success responses in Integration, BDD, or E2E suites; strict `0640`/`0600` secret permissions; atomic `rename(2)` certificate & config activation; Global High-RPS Cache Policy compliance; zero-flake (`retries: 0`) Playwright E2E against the real compiled stack.

---

## Worktree & Ownership Partitioning (Disjoint Paths)

| Worker | Branch / Worktree | Model | Owned Paths (Strict) | Verifier |
| --- | --- | --- | --- | --- |
| `m4-acme` | `m4/acme` (`.worktrees/m4-acme`) | `gemini-4-neon-xhigh` | `internal/agent/acme/{client,http01,dns01,watcher,acme_test}.go` | `m4-verifier` |
| `m4-testbed` | `m4/testbed` (`.worktrees/m4-testbed`) | `gemini-4-neon-high` | `tests/testbed/**` | `m4-verifier` |
| `m4-realos-int` | `m4/realos-int` (`.worktrees/m4-realos-int`) | `gemini-4-neon-xhigh` | `tests/integration/realos/{realos_test,isolation_test,nginx_resilience_test,oom_reboot_vm_test}.go` | `m4-verifier` |
| `m4-gates-ci` | `m4/gates-ci` (`.worktrees/m4-gates-ci`) | `gemini-4-neon-xhigh` | `internal/platform/gates/{matrix,manifest,gates_test}.go`, `cmd/gate-runner/{main,main_test}.go`, `.github/workflows/{ci.yml,nightly-matrix.yml}`, `docs/compatibility-matrix.json` | `m4-verifier` |
| `m4-playwright-e2e` | `m4/playwright-e2e` (`.worktrees/m4-playwright-e2e`) | `gemini-4-neon-xhigh` | `tests/e2e/**`, `.gitignore` (append e2e ignores only) | `m4-verifier-2` |

---

## Workstream Details

### 1. `m4-acme`: RFC 8555 ACME v2 TLS Automation & Cert Expiry Watcher
- Pure Go stdlib implementation (no `go.mod`/`go.sum` edits) using `crypto/ecdsa`, `crypto/x509`, `crypto/sha256`, `encoding/base64`, `encoding/pem`, `net/http`.
- **RFC 8555 ACME v2 Client (`client.go`):** Configurable `DirectoryURL` and custom Root CA PEM pool (for Let's Encrypt Pebble / Staging / Production), JWS ES256 signed requests with automatic `Replay-Nonce` tracking & `badNonce` retry, account creation/lookup, order creation, authorization fetching, challenge triggering, polling to `valid`, CSR finalization, and fullchain certificate download.
- **HTTP-01 Solver (`http01.go`):** Atomic traversal-safe challenge token writer under `<webroot>/.well-known/acme-challenge/<token>` validating strict token charset (`[A-Za-z0-9_-]+`), atomic temp-file + `rename(2)`, and `Cleanup()` removal.
- **DNS-01 Solver (`dns01.go`):** Pluggable `DNSChallengeProvider` interface (`Present(ctx, fqdn, value)`, `CleanUp(ctx, fqdn, value)`), SHA-256 base64url key-authorization TXT record computation for apex and wildcard (`*.domain`) certificates, and built-in `WebhookDNSProvider` speaking Pebble `challtestsrv` HTTP API (`/set-txt` and `/clear-txt`). Credentials are kept ephemeral in memory—never logged or persisted to disk.
- **Atomic Certificate Persistence & Watcher (`watcher.go`):** Atomic `0600` private key + `0644` certificate chain deployment (`tmp` + `fsync` + `rename(2)`) and `CertWatcher` scanning cert directories, parsing leaf X.509 `NotAfter`, flagging certificates expiring in `< 14 days` (matching Section F TLS expiry alerting rule), and invoking optional renewal/alert callbacks.
- **Verification (`acme_test.go`):** Real in-process RFC 8555 ACME directory + `challtestsrv` HTTP test server (`httptest.Server` with ephemeral TLS CA), proving full HTTP-01 issuance, wildcard DNS-01 issuance, path-traversal rejection, `0600`/`0644` file modes, `< 14d` expiry flagging, and zero credential leaks in logs.

### 2. `m4-testbed`: Multi-Distro systemd + Dual-Valkey + Pebble + Gitea Testbed
- **Systemd Distro Images (`tests/testbed/docker/`):** `ubuntu-22.04.Dockerfile`, `ubuntu-24.04.Dockerfile`, `debian-12.Dockerfile`, `rocky-9.Dockerfile` with `systemd`, `nginx`, `ca-certificates`, `curl`, `git`, and non-root platform prerequisites.
- **Docker Compose Testbed (`tests/testbed/docker-compose.testbed.yml`):** Full isolated stack with PostgreSQL 18, **isolated Cache Valkey** (`allkeys-lru --save "" --appendonly no`), **isolated Queue Valkey** (`noeviction --appendonly yes`), Let's Encrypt Pebble + `challtestsrv`, Gitea local Git server, and all 4 systemd target distro nodes.
- **Incus / LXD Cloud-Init Profiles (`tests/testbed/incus/`):** `ubuntu-22.04.cloud-init.yaml`, `ubuntu-24.04.cloud-init.yaml`, `debian-12.cloud-init.yaml`, `rocky-9.cloud-init.yaml` — preserving SELinux `Enforcing` mode on Rocky Linux 9 (`setsebool -P httpd_can_network_connect 1` rather than disabling SELinux).
- **Pebble Config & Matrix Runners (`tests/testbed/pebble/`, `tests/testbed/scripts/`):** `pebble-config.json`, `README.md`, `run-docker-matrix.sh`, and `run-incus-matrix.sh` (strict `set -euo pipefail`, zero shell-injection patterns).
- **Verification (`tests/testbed/testbed_test.go`):** Automated Go validation parsing every Dockerfile, Compose YAML, Incus cloud-init YAML (asserting Rocky 9 never disables SELinux and dual Valkey enforces separate eviction/persistence flags), Pebble JSON config, and `bash -n` syntax validation on every shell script.

### 3. `m4-realos-int`: Real-OS Infrastructure Integration Suite
- **Host-Runnable Real-OS Tests (run on every `go test -race ./...` with zero mocks):**
  - `realos_test.go`: Dual-version runtime coexistence via real `internal/agent/runtimeops.Installer` (SHA-256 verification + kernel `flock(2)` concurrency lock + atomic install into isolated temp prefixes), executing both versions concurrently without `PATH`/binary collisions, verifying `UninstallVersion` refuses with `ErrRuntimeInUse` while an app references the version, and succeeds cleanly after unbinding.
  - `nginx_resilience_test.go`: Real Nginx config staging & validation (`nginx -t` if installed or real staged validator + real live HTTP proxy traffic polling), injecting a malformed custom directive and proving active traffic experiences 0 dropped requests and the live config file remains untouched.
  - `isolation_test.go`: Real `node-agent` directory provisioning (`0750` app root, `0640` root/group secret env file), generated hardened `systemd` unit assertions (`NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`, `CapabilityBoundingSet=`, cgroups v2 limits), and cross-app path containment rejection (`EACCES`/containment errors on `../` and peer app paths).
- **VM / Root-Gated Real-Kernel Tests (`oom_reboot_vm_test.go`, guarded by `REALOS_VM_TARGET=1 && os.Geteuid() == 0`):**
  - Full `systemctl reboot` / service auto-recovery SLA check.
  - Real cgroups v2 `MemoryMax=128M` memory-bomb fixture proving kernel OOM-kill isolates *only* the offending app's cgroup while neighbor apps remain healthy and telemetry records the OOM event.
  - Real OS UID probe (`su -s /bin/sh app_a`) attempting to read `/srv/apps/app_b/current`, `/etc/platform/secrets/app_b.env`, and `/tmp` artifacts, asserting `EACCES`/`ENOENT`.
  - Rocky Linux 9 `getenforce == Enforcing` verification.

### 4. `m4-gates-ci`: 15-Gate Compatibility Matrix, Gate Runner CLI & GitHub Actions CI
- **15-Gate Engine (`internal/platform/gates/`):**
  - Models all 15 Production-Readiness Gates (Section H) across all 6 runtime groups (`php`, `nodejs`, `python`, `go`, `dotnet`, `static-proxy`) × 4 Tier-1 distros (`ubuntu-22.04`, `ubuntu-24.04`, `debian-12`, `rocky-9`).
  - Enforces strict promotion rules: `Experimental -> Verified` requires `15/15` gates passing with `0` flaky retries; ANY nightly failure or flaky retry automatically downgrades `Verified -> Degraded` in the release manifest.
  - Deterministic JSON manifest read/write (`docs/compatibility-matrix.json`) and Markdown compatibility table renderer.
- **CLI Runner (`cmd/gate-runner/`):** `evaluate`, `downgrade`, and `render` subcommands with exit code non-zero on gate failure or invalid manifest; clean `go build ./cmd/gate-runner` and unit tests (`main_test.go`).
- **GitHub Actions Workflows (`.github/workflows/`):**
  - `ci.yml`: PR fast-lane (Go unit/arch/race + Web typecheck/Vitest/Vite build + Godog BDD + Playwright headless Chromium E2E + `gate-runner` validation).
  - `nightly-matrix.yml`: Scheduled multi-distro matrix across Ubuntu 22.04, Ubuntu 24.04, Debian 12, Rocky Linux 9 invoking `gate-runner` and auto-downgrading failed cells.

### 5. `m4-playwright-e2e`: Real Headless Chromium Full-Stack Playwright E2E Suite
- **Zero-Mock Real-Stack Harness (`tests/e2e/helpers/live-stack.ts`):**
  - Boots the real compiled binaries (`panel-server` with embedded React 19 SPA, `orchestrator`, `node-agent` on `0660` Unix socket, `telemetry-service`) backed by real ephemeral PostgreSQL 18, real isolated Cache Valkey (`allkeys-lru`) + Queue Valkey (`noeviction + AOF`), and a real in-process HMAC-SHA256 webhook receiver server.
  - Configured in `playwright.config.ts` with `retries: 0`, headless system Chromium (`process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || '/usr/bin/chromium'`), `launchOptions: { args: ['--no-sandbox', '--disable-dev-shm-usage'] }`.
  - **Strict rule:** ZERO `page.route` backend mocking anywhere in `tests/e2e/`.
- **Real Browser Specs (`tests/e2e/specs/`):**
  - `wizard-matrix.spec.ts`: Walks the real 10-step Creation Wizard in Chromium verifying dynamic runtime-specific field visibility across runtimes, provisioning live apps end-to-end, and verifying live app pages.
  - `lifecycle-secrets-logs.spec.ts`: Live dashboard inspection—environment variable add/update with masked UI display + real `0640` file permission check on disk, Start/Stop/Restart process lifecycle controls, live SSE log stream viewer, and metrics cards.
  - `chaos-rollback-alerts.spec.ts`: Triggers deployments, rolls back to a prior release from Deployment History UI, configures an alert rule, and verifies live alert delivery to the real HMAC-SHA256 webhook receiver.
  - `rbac-tenancy.spec.ts`: Verifies 4-scope composable RBAC (`global`, `zone_cascade`, `zone_only`, `subzone_only`) in the real browser—admin manages tenancy/runtimes/nodes while scoped users only see authorized zone/subzone apps and are blocked from admin routes.
- **Gitignore Hygiene:** Appends `tests/e2e/node_modules/`, `tests/e2e/test-results/`, and `tests/e2e/playwright-report/` to `.gitignore`.

---

## Final Verification Gate on `main`
```bash
pnpm --dir web install --frozen-lockfile && pnpm --dir web typecheck && pnpm --dir web test && pnpm --dir web build && \
go test -race -count=1 ./... && go vet ./... && \
make build && go build -o bin/gate-runner ./cmd/gate-runner && ls -lh bin/ && \
pnpm --dir tests/e2e install --frozen-lockfile && pnpm --dir tests/e2e test && \
make clean && rm -rf tests/e2e/test-results tests/e2e/playwright-report && git status -s && git worktree list
```
