<p align="center">
  <img src="docs/media/hoist-panel-logo.svg" alt="Hoist Panel" width="380" />
</p>

# Hoist Panel — Universal Multi-Runtime Application Hosting Platform

[![CI](https://github.com/raptordnj/hosting-panel/actions/workflows/ci.yml/badge.svg)](https://github.com/raptordnj/hosting-panel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/raptordnj/hosting-panel?label=release)](https://github.com/raptordnj/hosting-panel/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![React](https://img.shields.io/badge/React-19%20%2B%20TypeScript-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Distros](https://img.shields.io/badge/Linux-Ubuntu%2022.04%2F24.04%20%7C%20Debian%2012%2F13%20%7C%20Rocky%209-FCC624?logo=linux&logoColor=black)](docs/compatibility-matrix.json)

Production-grade, fault-tolerant application hosting platform for **PHP, Node.js/Bun, Python, Go, ASP.NET Core, Static SPAs, and Reverse Proxies** — featuring a calm, anxiety-free **CloudPanel / Plesk-inspired UI** with Light-first & Soft-Slate Dark themes, an isolated 2-pane File Manager, SSH/SFTP & live Web Terminal, Nginx Studio, managed PostgreSQL/MySQL/MariaDB databases, encrypted backups, and UFW/Fail2Ban/2FA security controls.

Built as a **Go Modular Monolith Control Plane** (`panel-server` with an embedded React 19 SPA) paired with **independent fault-tolerant operational services** (`orchestrator`, `node-agent`, `telemetry-service`) — enforcing per-app Linux UID/GID & `cgroups v2` tenant isolation, Blue/Green zero-downtime deployments, 4-scope composable RBAC, strict dual cache/queue isolation, and automated ACME v2 TLS.

---

## Live Demo Walkthrough

<p align="center">
  <a href="docs/media/demo-walkthrough.mp4">
    <img src="docs/media/demo-preview.gif" alt="Hoist Panel — Smooth Live Walkthrough (Dashboard, Dark Mode, 7-Tab Site Control Deck, Isolated File Manager, Nginx Studio, Managed Databases, Quick Create & 10-Step Wizard, Runtimes Matrix, Command Palette)" width="100%" />
  </a>
</p>

<p align="center">
  <strong><a href="docs/media/demo-walkthrough.mp4">▶ Watch Full-Resolution HD Walkthrough (1440×900 · 30 fps · H.264 MP4)</a></strong>
</p>

> Recorded directly against a live Debian 13 node running **Node.js 22**, **PHP 8.4 (Laravel & FleetCart)**, **.NET 10**, **PostgreSQL**, and **MariaDB** with zero UI mocks.

---

## Calm Light-First & Soft-Slate Dark Themes

| Calm Light-First (Default) | Soft-Slate Dark Mode |
| :---: | :---: |
| ![Calm Light-First Infrastructure Dashboard](docs/media/dashboard-light.png) | ![Soft-Slate Dark Infrastructure Dashboard](docs/media/dashboard-dark.png) |
| *Breathable light canvas (`#f7f9fc`), quiet 5-item sidebar, 4-card health strip, and spacious site directory.* | *Instant zero-flicker Soft-Slate Dark theme (`#0f141e`) persisted across reloads.* |

---

## Feature Tour & Screenshots

| 7-Tab Site Control Deck | Isolated 2-Pane File Manager & Inspector |
| :---: | :---: |
| ![7-Tab Site Control Deck](docs/media/site-control-deck.png) | ![Isolated 2-Pane File Manager with Details Slide-Over Drawer](docs/media/file-manager.png) |
| *Single-row site header, live `systemd` PID/uptime/restart controls, and 7 plain-English tabs (`Overview`, `Files`, `SSH & FTP`, `Deployments`, `Domains & Web`, `Data & Automation`, `Security & Logs`).* | *Kernel `openat2` symlink-jailed 2-pane File Manager with CodeMirror 6 editor, contextual floating selection bar, and slide-over Details Drawer with SHA-256 & POSIX permissions.* |

| Quick Create (1-Page) + Full 10-Step Wizard | Nginx Studio — Protocol, Cache & Live `nginx -t` |
| :---: | :---: |
| ![Quick Create and Full 10-Step Application Creation Wizard](docs/media/quick-create-wizard.png) | ![Nginx Studio Protocol Optimization and Payload Controls](docs/media/nginx-studio.png) |
| *Launch any of all 7 runtimes in seconds with smart defaults, or toggle seamlessly to the Full 10-Step Guided Wizard preserving your draft state.* | *Toggle HTTP/2, HTTP/3 (QUIC), Gzip/Brotli, WebSocket/gRPC, FastCGI cache, rate limits, and custom directives with staged `nginx -t` validation before reload.* |

| Managed PostgreSQL / MySQL / MariaDB Databases | Coexisting Runtimes & 15-Gate Distro Matrix |
| :---: | :---: |
| ![Managed Databases with Masked DSN and One-Click Dump/Restore](docs/media/databases-view.png) | ![Installed Runtimes and 15-Gate Distro Compatibility Matrix](docs/media/runtimes-matrix.png) |
| *Provision isolated per-app databases with AES-256-GCM encrypted credentials, masked DSNs, one-click password rotation, and SQL dump/restore.* | *Manage coexisting PHP, Node.js, Python, Go, and .NET versions with cryptographic verification, reference-counted uninstall protection (`409`), and live 15-Gate CI tracking.* |

---

## Quick Install (One-Line, CloudPanel-Style)

Run on a fresh **Ubuntu 22.04 LTS**, **Ubuntu 24.04 LTS**, **Debian 12 / 13**, or **Rocky Linux 9** host (`linux/amd64` or `linux/arm64`):

```bash
curl -sSL https://raptordnj.github.io/hosting-panel/install.sh | sudo bash
```

**Direct GitHub Raw Mirror:**

```bash
curl -sSL https://raw.githubusercontent.com/raptordnj/hosting-panel/main/install.sh | sudo bash
```

### Custom Domain, Port & Admin Email

```bash
curl -sSL https://raptordnj.github.io/hosting-panel/install.sh | \
  sudo PANEL_DOMAIN=panel.example.com PANEL_PORT=8443 ADMIN_EMAIL=admin@example.com bash
```

### Download & Inspect Before Running

```bash
curl -sSL https://raptordnj.github.io/hosting-panel/install.sh -o install.sh
bash install.sh --dry-run
sudo bash install.sh
```

### Build From Source Instead of Prebuilt Release Tarballs

```bash
curl -sSL https://raptordnj.github.io/hosting-panel/install.sh | sudo bash -s -- --from-source
```

> **First Login:** Open **`https://<SERVER_IP>:8443`** (or your `PANEL_DOMAIN`) and sign in with the one-time `global_admin` password printed at the end of installation. The ephemeral `/etc/hosting-panel/bootstrap.env` (`0600`) is automatically deleted from disk immediately after `/readyz` succeeds.

### Installer Environment Variables & CLI Flags

| Environment Variable | CLI Flag | Default | Description |
| --- | --- | --- | --- |
| `PANEL_PORT` | `--port <PORT>` | `8443` | HTTPS port served by Nginx reverse proxy |
| `PANEL_DOMAIN` | `--domain <HOST>` | Server IP | Optional hostname for Nginx `server_name` and TLS SAN |
| `ADMIN_EMAIL` | `--admin-email <EMAIL>` | `admin@panel.local` | Initial `global_admin` account email |
| `ADMIN_PASSWORD` | `--admin-password <PW>` | Auto-generated (20 chars) | Initial `global_admin` password (ephemeral bootstrap file deleted post-`/readyz`) |
| `PANEL_VERSION` | `--version <TAG\|latest>` | `latest` | Release tag to install (verified against `SHA256SUMS`) |
| `INSTALL_MODE` | `--from-source` | `auto` (`release` -> `source`) | `auto`, `release`, or `source` |
| `WEBHOOK_URL` | — | `http://127.0.0.1:8082/healthz` | Default webhook sink for `telemetry-service` |
| `SKIP_FIREWALL` | `--skip-firewall` | `0` | Set `1` to skip UFW / `firewalld` port rules |
| — | `--dry-run` | Off | Preview detected OS/arch and planned actions without root |

---

## Architecture

```mermaid
flowchart LR
    User["Browser / API Client"] -->|HTTPS :8443| Nginx["Nginx Reverse Proxy\n(TLS + WebSocket + SSE)"]
    Nginx -->|HTTP 127.0.0.1:8080| Panel["panel-server\n(Go Modular Monolith +\nEmbedded React 19 SPA)"]

    Panel --> PG["PostgreSQL 18\n(23 module-prefixed tables)"]
    Panel --> Cache["Cache Valkey/Redis :6379\n(allkeys-lru, persistence OFF)"]
    Panel --> Queue["Queue Valkey/Redis :6380\n(noeviction, AOF ON)"]

    Queue --> Orch["orchestrator\n(9-stage saga + lease sweeper)"]
    Queue --> Tele["telemetry-service\n(probes, rollups, multi-channel alerts)"]

    Panel -->|gRPC 0660 Unix / mTLS| Agent["node-agent\n(zero shell concat,\natomic symlinks, cgroups v2)"]
    Orch -->|gRPC 0660 Unix / mTLS| Agent
    Agent --> Apps["Isolated Tenant Apps\n(app_<id> UID/GID, systemd,\n0640 secrets, Nginx vhosts)"]
```

### Binaries & Responsibilities

| Binary | Role | Key Capabilities |
| --- | --- | --- |
| **`panel-server`** | Control Plane Modular Monolith | 7 strictly bounded vertical modules (`identity`, `tenancy`, `nodes`, `runtimes`, `applications`, `workflows`, `observability`) verified by AST import boundary tests + embedded React 19 / TypeScript / Tailwind v4 SPA (`go:embed`) |
| **`orchestrator`** | Fault-Tolerant Deployment Engine | PostgreSQL-checkpointed 9-stage transactional saga, Blue/Green port handoff, Valkey Streams consumer groups, lease heartbeat & crash-recovery sweeper (`XAUTOCLAIM`), per-node circuit breaker, automatic rollback & DLQ |
| **`node-agent`** | Privileged Host Daemon | Narrow schema-validated gRPC over `0660` Unix socket or `RequireAndVerifyClientCert` mTLS (`:9443`), argv-only OS execution (zero `sh -c` concatenation), atomic `rename(2)` release cutovers, RFC 8555 ACME v2 HTTP-01/DNS-01 client, drift reconciliation |
| **`telemetry-service`** | Probes & Multi-Channel Alerting | Readiness/liveness probes, cgroups v2 & Nginx JSON p50/p95/p99 latency rollups, 7-condition alert engine, isolated Slack / PagerDuty / SMTP / HMAC-SHA256 Webhook dispatcher with retries & DLQ |
| **`gate-runner`** | 15-Gate Matrix CLI | Evaluates all 15 Production-Readiness Gates across 24 runtime×distro cells (`Experimental -> Verified` at 15/15 with 0 flaky retries; automatic `Verified -> Degraded` downgrade on nightly failure) |

---

## Supported Runtimes (All 7 Built-In Providers)

Every runtime implements the typed `RuntimeProvider` contract with SHA-256/GPG verification, kernel `flock(2)` concurrency locking, coexistence detection, and reference-counted safe uninstall (`ErrRuntimeInUse`):

| Runtime | Frameworks & Tooling | Execution & Isolation | Highlights |
| --- | --- | --- | --- |
| **PHP** | Laravel, Symfony, WordPress, CodeIgniter, Composer v2 | Dedicated per-app PHP-FPM pools over `0660` Unix sockets | Auto `pm.max_children` from `MemoryMax`, `MANUAL_ONLY` migration safety policy, Queue/Horizon/Reverb/Octane + `systemd.timer` |
| **Node.js / Bun** | Next.js (SSR/standalone/static), NestJS, Express, Fastify, Nuxt, Remix, SvelteKit, Astro; `npm`/`pnpm`/`yarn`/Corepack | Native `systemd` (default) or single-unit isolated PM2 | Separate Install/Build/Start + monorepo cwd, WebSocket upgrades, non-HTTP background workers |
| **Python** | Django, FastAPI, Flask, Starlette, Sanic, Pyramid; `venv`/`uv`/Poetry/PDM/`pip` | Gunicorn / Uvicorn / Hypercorn / Waitress via `systemd` | Strict per-app venv (never mutates system Python), `collectstatic` + direct Nginx `/static/` & `/media/`, Celery/RQ units |
| **Go** | Gin, Fiber, Echo, Chi, `net/http`, workers/daemons | Native `systemd` binary + Nginx reverse proxy | `go.mod` auto-detection, cross-compilation, **zero-toolchain precompiled binary hosting** on minimal production nodes |
| **ASP.NET Core** | Kestrel HTTP & `IHostedService` Worker Services | `systemd` (`Type=notify`) + Nginx forwarded headers | Strict Runtime vs. SDK separation, FDD & SCD deployment models, `ASPNETCORE_ENVIRONMENT` profiles |
| **Static SPA / SSG** | React, Vue, Vite, Hugo, Eleventy, Next.js/Astro exports | Direct Nginx serving (zero background process footprint) | SPA fallback (`try_files`), Brotli/Gzip, immutable asset cache headers |
| **Reverse Proxy** | Managed Nginx vhosts & upstream pools | Nginx only (zero app process) | Load-balanced pools, WebSocket & gRPC proxying, custom headers, rate limiting, ACME TLS |

---

## Hierarchical Tenancy & 4-Scope Composable RBAC

Users can hold multiple composable role bindings across **Zones** and **Subzones**, evaluated with strict fail-closed precedence and hard quota reservation (`sum(subzone.quota) + direct_zone_apps <= zone.quota`):

| Scope Type | Access Boundary | Typical Role |
| --- | --- | --- |
| **`global`** | Entire platform (all Zones, Subzones, Nodes, Runtimes, Tenancy Admin) | `global_admin`, `global_auditor` |
| **`zone_cascade`** | Target Zone **and** all child Subzones beneath it | Organization / Region Owner |
| **`zone_only`** | **Strictly** direct resources in the Zone (explicitly excludes child Subzones) | Direct Zone Operator |
| **`subzone_only`** | **Strictly** a single Subzone (excludes parent Zone and sibling Subzones) | Team / Project Developer |

---

## Security & High-RPS Caching Invariants

- **Strict Dual Cache/Queue Isolation:**
  - L2 Cache (`127.0.0.1:6379`): `maxmemory-policy allkeys-lru --save "" --appendonly no`
  - Durable Streams Queue (`127.0.0.1:6380`): `maxmemory-policy noeviction --appendonly yes --appendfsync everysec`
  - Startup and `/readyz` fail closed if both URLs point to the same endpoint or wrong eviction policy.
- **Zero-Copy Two-Tier Caching & Post-Commit Invalidation:** Immutable L1+L2 snapshots, `CachedBox[T]` negative caching + 128-stripe `SingleFlightCache`, L1-only hot catalogs, post-commit `UnitOfWork` eviction + Pub/Sub cross-replica L1 sync, and strict `Cache-Control: no-store, max-age=0` on auth, secrets, live process status, SSE streams, and active alerts.
- **Kernel Tenant Sandboxing:** Dedicated `app_<short_id>` UID/GID, `0750` app directories, `0640` AES-256-GCM-decrypted secret files, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`, `CapabilityBoundingSet=`, `cgroups v2` limits (`CPUQuota`, `MemoryHigh`, `MemoryMax`, `TasksMax`, `OOMPolicy=kill`), and **SELinux `Enforcing` preserved** on Rocky Linux 9.

---

## Operations, Services & Uninstall

### Installed Services & Local Ports

| Service Unit | Listen Address | Purpose |
| --- | --- | --- |
| `nginx.service` | `0.0.0.0:8443` (TLS), `:80`, `:443` | Panel HTTPS reverse proxy + hosted app vhosts (`/etc/nginx/conf.d/platform-managed/*.conf`) |
| `hosting-panel-server.service` | `127.0.0.1:8080` | Control Plane API + embedded React 19 SPA (`/healthz`, `/readyz`) |
| `hosting-panel-orchestrator.service` | `127.0.0.1:8081` | Deployment saga worker & crash-recovery sweeper (`/healthz`, `/readyz`) |
| `hosting-panel-telemetry.service` | `127.0.0.1:8082` | Probes & multi-channel alert dispatcher (`/healthz`, `/readyz`) |
| `hosting-panel-agent.service` | `/run/hosting-panel/agent.sock` (`0660`) | Privileged schema-validated gRPC host agent |
| `hosting-panel-cache.service` | `127.0.0.1:6379` | Isolated L2 cache (`allkeys-lru`, persistence off) |
| `hosting-panel-queue.service` | `127.0.0.1:6380` | Isolated durable queue (`noeviction`, AOF on) |

### Common Day-2 Commands

```bash
# Check status of all Hoist Panel services
systemctl status hosting-panel-server hosting-panel-orchestrator \
  hosting-panel-telemetry hosting-panel-agent \
  hosting-panel-cache hosting-panel-queue

# Tail live structured logs
journalctl -u hosting-panel-server -u hosting-panel-orchestrator -f

# Verify readiness checks locally
curl -s http://127.0.0.1:8080/readyz
curl -s http://127.0.0.1:8081/readyz
curl -s http://127.0.0.1:8082/readyz
```

### Uninstall

```bash
# Remove services, binaries, and panel Nginx vhost (preserves config, DB, and /srv/apps)
curl -sSL https://raptordnj.github.io/hosting-panel/uninstall.sh | sudo bash

# Also purge /etc/hosting-panel, /var/lib/hosting-panel, and PostgreSQL database/role
curl -sSL https://raptordnj.github.io/hosting-panel/uninstall.sh | sudo bash -s -- --purge
```

---

## Local Development & 4-Tier Verification Suite

All four automated testing tiers run cleanly with zero mocked infrastructure in Integration, BDD, and E2E:

```bash
# 1. Start local PostgreSQL 18 + Dual Valkey (cache LRU + durable AOF queue)
docker compose -f docker-compose.dev.yml up -d

# 2. Tier 1 — Unit Tests: Web typecheck + Vitest (29 suites / 144 tests) + Go unit, AST boundary,
#    golden snapshots, provider conformance & PostgreSQL migrations (-race)
make test-unit

# 3. Tier 2 — Live Integration: Multi-replica panel-server + orchestrator + node-agent + telemetry,
#    real PostgreSQL, dual isolated Valkey (0-SQL warm cache hits & Pub/Sub L1 eviction), openat2 jail & PTY (-race)
make test-integration

# 4. Tier 3 — Gherkin BDD: All 10 .feature files (34 scenarios, 220 steps, -race)
make test-bdd

# 5. Tier 4 — Headless Chromium Playwright E2E: All 10 .spec.ts files (7/7 runtimes, retries: 0, 0 console/page errors)
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 pnpm --dir tests/e2e install --frozen-lockfile
make test-e2e

# Or run all 4 tiers sequentially
make test-all

# Build all 5 binaries (panel-server, orchestrator, node-agent, telemetry-service, gate-runner)
make build && go build -o bin/gate-runner ./cmd/gate-runner
./bin/gate-runner validate --manifest docs/compatibility-matrix.json
```

### Multi-Distro Testbed & 15-Gate Matrix

- Systemd Dockerfiles (`ubuntu-22.04`, `ubuntu-24.04`, `debian-12`, `rocky-9`), Incus `#cloud-config` profiles, Pebble ACME + `challtestsrv`, and Gitea live under [`tests/testbed/`](tests/testbed/).
- Production-Readiness compatibility manifest is tracked in [`docs/compatibility-matrix.json`](docs/compatibility-matrix.json) and enforced by [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/nightly-matrix.yml`](.github/workflows/nightly-matrix.yml).
