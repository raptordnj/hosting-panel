# Hosting Panel — Universal Multi-Runtime Application Hosting Platform

Production-grade, fault-tolerant application hosting platform for **PHP, Node.js/Bun, Python, Go, ASP.NET Core, Static SPAs, and Reverse Proxies**, engineered as a **Go Modular Monolith Control Plane** (`panel-server` + embedded React 19 SPA) paired with **independent fault-tolerant operational services** (`orchestrator`, `node-agent`, `telemetry-service`).

---

## Quick Install (CloudPanel-Style One-Liner)

Install on a fresh **Ubuntu 22.04 / 24.04 LTS**, **Debian 12**, or **Rocky Linux 9** server (`amd64` or `arm64`):

```bash
curl -sSL https://raptordnj.github.io/hosting-panel/install.sh | sudo bash
```

Direct GitHub Raw URL:

```bash
curl -sSL https://raw.githubusercontent.com/raptordnj/hosting-panel/main/install.sh | sudo bash
```

### Custom Domain, Port & Admin Email

```bash
curl -sSL https://raptordnj.github.io/hosting-panel/install.sh | \
  sudo PANEL_DOMAIN=panel.example.com PANEL_PORT=8443 ADMIN_EMAIL=admin@example.com bash
```

### Preview Without Modifying the Host (Dry Run)

```bash
curl -sSL https://raptordnj.github.io/hosting-panel/install.sh | bash -s -- --dry-run
```

### Build From Source Instead of Release Binaries

```bash
curl -sSL https://raptordnj.github.io/hosting-panel/install.sh | sudo bash -s -- --from-source
```

After installation completes, open **`https://<SERVER_IP>:8443`** and sign in with the one-time bootstrap administrator credentials printed in the terminal (ephemeral `/etc/hosting-panel/bootstrap.env` is automatically removed from disk as soon as `/readyz` succeeds).

### Uninstall

```bash
curl -sSL https://raptordnj.github.io/hosting-panel/uninstall.sh | sudo bash
# Add --purge to also remove config, data, and PostgreSQL database:
curl -sSL https://raptordnj.github.io/hosting-panel/uninstall.sh | sudo bash -s -- --purge
```

---

## Architecture Highlights

| Component | Binary | Responsibility |
| --- | --- | --- |
| **Control Plane** | `panel-server` | Go Modular Monolith (`identity`, `tenancy`, `nodes`, `runtimes`, `applications`, `workflows`, `observability`) + embedded React 19 / TypeScript / Tailwind v4 SPA |
| **Deployment Orchestrator** | `orchestrator` | Checkpointed 9-stage transactional deployment saga, Blue/Green cutover, lease heartbeat, crash-recovery sweeper, per-node circuit breaker & DLQ |
| **Privileged Node Agent** | `node-agent` | Schema-validated gRPC over `0660` Unix socket or `RequireAndVerifyClientCert` mTLS, atomic `rename(2)` releases, zero raw shell concatenation |
| **Telemetry & Alerting** | `telemetry-service` | Readiness/liveness probes, cgroups v2 & Nginx p50/p95/p99 rollups, 7-condition alert engine, multi-channel Slack / PagerDuty / SMTP / HMAC Webhook dispatcher |
| **15-Gate Matrix CLI** | `gate-runner` | Production-readiness gate evaluator (`Experimental -> Verified` at 15/15 with 0 retries, automatic `Verified -> Degraded` downgrade on failure) |

### Core Security & Performance Invariants
- **4-Scope Composable RBAC:** `global`, `zone_cascade`, `zone_only`, and `subzone_only` bindings with hard quota reservation (`sum(subzone.quota) + direct_zone_apps <= zone.quota`).
- **Strict Dual Cache/Queue Isolation:** `hosting-panel-cache.service` (`allkeys-lru --save "" --appendonly no`) is completely isolated from `hosting-panel-queue.service` (`noeviction --appendonly yes`).
- **Tenant Isolation:** Dedicated `app_<short_id>` Linux UID/GID, `0750` app directories, `0640` AES-256-GCM-decrypted secret files, `systemd` kernel sandboxing (`NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`), cgroups v2 limits, and **SELinux `Enforcing` preserved** on Rocky Linux 9.
- **Automated ACME v2 TLS:** Pure-stdlib RFC 8555 HTTP-01 and wildcard DNS-01 client + `< 14d` certificate expiry watcher.

---

## Supported Runtimes & Tier-1 Distributions

- **Runtimes:** PHP (per-app PHP-FPM pools, Laravel/Symfony/WordPress), Node.js / Bun (Next.js, NestJS, Express, Fastify, optional single-unit PM2), Python (isolated venv/uv/Poetry, Django/FastAPI/Flask + Gunicorn/Uvicorn/Celery), Go (source builds & zero-toolchain precompiled binaries), ASP.NET Core (FDD/SCD Kestrel), Static SPAs/SSGs, and Managed Reverse Proxies.
- **Tier-1 Distros:** Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12, Rocky Linux 9 (tracked in [`docs/compatibility-matrix.json`](docs/compatibility-matrix.json)).

---

## Local Development & Verification

```bash
# Start local PostgreSQL 18 + Dual Valkey (cache LRU + durable AOF queue)
docker compose -f docker-compose.dev.yml up -d

# Frontend checks & build
pnpm --dir web install --frozen-lockfile
pnpm --dir web typecheck && pnpm --dir web test && pnpm --dir web build

# Full Go test suite with race detector (unit, arch, conformance, golden, BDD, real-OS integration)
go test -race -count=1 ./... && go vet ./...

# Build all 5 binaries
make build && go build -o bin/gate-runner ./cmd/gate-runner

# Real headless Chromium Playwright E2E against the compiled stack (zero mocks)
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 pnpm --dir tests/e2e install --frozen-lockfile
pnpm --dir tests/e2e test
```
