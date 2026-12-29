# Universal Multi-Runtime Application Hosting Platform — Architectural Design Specification

- **Date:** 2026-12-29
- **Status:** Approved
- **Architecture Style:** Go Modular Monolith Control Plane (`cmd/panel-server`) + Fault-Tolerant Operational Services (`cmd/orchestrator`, `cmd/node-agent`, `cmd/telemetry-service`) + Embedded React/TypeScript SPA
- **Notation:** Decisions not mandated verbatim by the user are explicitly tagged `[Our Call]` so they can be reviewed or overridden prior to planning.

---

## 1. Intent & Why

Build a production-grade, fault-tolerant, multi-runtime application hosting platform capable of hosting **PHP**, **Node.js (and optional Bun)**, **Python**, **Go**, **ASP.NET Core**, **Static Websites**, and **Reverse Proxy** workloads on Linux infrastructure. The platform is operated by **Global Platform Admins** and **Scoped Tenant Users** partitioned hierarchically into **Zones** and **Subzones**, where users can be granted access to a Zone plus its Subzones, strictly a Zone only, strictly one or more Subzones only, or explicit combinations thereof.

Every component in the control plane and node agent enforces five non-negotiable engineering invariants:

1. **Idempotency & State Reconciliation:** All provisioning, configuration, and runtime installation operations are safely repeatable. A background reconciliation loop continuously detects and flags configuration drift (e.g., manually edited Nginx configs, altered secret file modes, or stopped `systemd` units).
2. **Transactional Atomicity:** Deployments, Nginx reloads, and runtime switches operate exclusively on staged files and atomic filesystem symlinks (`rename(2)`). Partial failures never leave a live application in a half-deployed state.
3. **Fail-Closed Security:** Every application executes under a dedicated unprivileged Linux UID/GID (`app_<short_id>`) with `0750` directory isolation, `0640` root-owned environment files, strict `systemd` sandboxing, and cgroups v2 limits. All privileged host actions execute through a narrow, protobuf schema-validated node daemon—never via raw shell string concatenation.
4. **Zero-Downtime by Default:** HTTP services default to blue/green local-port cutovers (boot new release on alternate localhost port → verify readiness probe → validate staged Nginx with `nginx -t` → atomically flip symlink and `nginx -s reload` → gracefully drain previous instance).
5. **Verified Infrastructure Over Mocked Assumptions:** No runtime or Linux distribution pair is promoted to `Production-Ready` until it passes automated real-OS integration, BDD, and Playwright E2E suites covering all 15 production-readiness gates.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Modular Monolith Control Plane (`cmd/panel-server`):** Single deployable Go binary containing strictly bounded vertical domain modules (`identity`, `tenancy`, `nodes`, `runtimes`, `applications`, `workflows`), embedding the React/TypeScript SPA (`web/dist`) via `go:embed` in production builds `[Our Call]`.
- **Fault-Tolerant Workflow Orchestrator (`cmd/orchestrator`):** Independent crash-recoverable service (`internal/services/orchestrator/`) backed by PostgreSQL workflow/step checkpoints and durable AOF Valkey (`noeviction`) Streams consumer groups, providing lease heartbeats + crash-recovery sweeper, exponential backoff + jitter retries, per-node circuit breakers, panic-safe lock release + rollback + DLQ, and split build/runtime node orchestration via `BlobStore`.
- **Minimal Privileged Node Agent (`cmd/node-agent`):** Single static Go binary running as root on managed Linux hosts, serving a narrow schema-validated gRPC API over a local Unix domain socket (`0660`, single-host mode) or mTLS TCP (`:9443`, multi-node cluster mode) `[Our Call]`.
- **Fault-Tolerant Telemetry & Alerting Service (`cmd/telemetry-service`):** Independent operational service (`internal/services/telemetry/`) running readiness/liveness probes, crash-loop/drift alert evaluation, durable Valkey alert queues, retries, DLQ, and webhook/multi-channel dispatching.
- **4-Scope Hierarchical Tenancy & RBAC:** Explicit, composable fail-closed authorization across `global`, `zone_cascade`, `zone_only`, and `subzone_only` scopes.
- **Modular Runtime Providers:** Strict typed `RuntimeProvider` contract implemented independently for `php`, `nodejs`, `python`, `go`, `dotnet`, `static`, and `proxy`.
- **Unified 9-Stage Transactional Deployment Engine:** Common state-machine orchestrator with Git/archive/prebuilt-binary/CI-API sources, staging environments with promotion, and instant atomic rollback.
- **10-Step Creation Wizard, Telemetry & Alerting:** Schema-driven dynamic UI with pre-flight checks, real-time `journald`/build/Nginx log streaming, cgroup/Nginx latency metrics, readiness/liveness probes, crash-loop detection, and multi-channel alerting.
- **Mandatory High-RPS Caching Architecture:** Two-tier immutable L1 + L2 (dedicated LRU Valkey/Redis) caching, negative caching with striped single-flight protection, post-commit transactional eviction with Pub/Sub L1 sync, versioned keys, strict separation from durable AOF Valkey/Redis queues/locks, and strict `Cache-Control: no-store` boundaries.
- **4-Tier Verification & 15-Gate Matrix:** Automated Unit, real-OS Integration, Gherkin BDD, and Playwright E2E suites targeting Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12, and Rocky Linux 9.

### Non-Goals
- **Not a Kubernetes or container orchestration PaaS:** Native Linux `systemd` + cgroups v2 is the primary isolation mechanism; optional rootless Podman/OCI isolation is exposed strictly as an extensible backend interface (`IsolationBackend`) rather than a cluster scheduler.
- **Not a billing, invoicing, or domain registrar SaaS:** No payment gateways, wallets, or registrar integrations in scope. (If financial endpoints are ever added later, they remain strictly `Cache-Control: no-store`.)
- **Not an active-active multi-region geo-replicated control plane in v1 `[Our Call]`:** The Control Plane scales horizontally across stateless replicas against a primary PostgreSQL cluster + Dual Valkey/Redis pair while managing 1..N regional Linux nodes.

### Anti-Goals (Failure Conditions Even If Technically Functional)
- Any cross-zone, cross-subzone, or cross-tenant data, filesystem, `/tmp`, or secret leakage (e.g., `zone_only` user reading child Subzone apps, `subzone_only` user discovering parent Zone or sibling Subzones, or `app_a` reading `/srv/apps/app_b` or `/etc/platform/secrets/app_b.env`).
- Raw shell string concatenation (`sh -c "cmd " + userInput`) anywhere in the Control Plane or Node Agent.
- Mocked OS/systemd/Nginx/cgroups success responses in Integration or E2E test tiers.
- Half-deployed or offline applications when builds, `nginx -t`, or readiness probes fail.
- Competing process supervisors (e.g., unmanaged PM2 fighting `systemd`).
- Pre-commit cache eviction, mutable objects shared from L1 cache, cache stampedes on missing lookups, or sharing LRU cache Redis with durable job queues/distributed locks.

---

## 3. Approaches Considered & Architectural Choice

Three concrete architectures were evaluated against the spec, the local host environment, and the Modular Monolith + Global Cache Policy constraints:

| Approach | Summary | Trade-offs | Verdict |
|---|---|---|---|
| **Approach A: Go Modular Monolith Control Plane + Go Privileged Node Agent + Embedded React/TS UI** | One Go workspace containing `cmd/panel-server` (bounded vertical modules + `go:embed` SPA) and `cmd/node-agent` (static root daemon over Unix socket or mTLS gRPC), PostgreSQL 18, and Dual Valkey/Redis. | Two languages in repo (Go backend/agent + TypeScript UI); explicit `pgx`/`sqlc` + Unit-of-Work wiring rather than an all-in-one ORM. | **Selected** (user confirmed recommended + modular monolith) |
| **Approach B: .NET 10 Control Plane + Go Node Agent + React/TS UI** | ASP.NET Core + EF Core + native `HybridCache` for Control Plane, Go binary for Linux Node Agent, React/TS UI. | Three distinct language toolchains to build/test/maintain; runtime provider contracts split across C# (control plane) and Go (host execution). | Rejected |
| **Approach C: TypeScript/Node.js Control Plane + Go Node Agent + React/TS UI** | Shared TS types between Control Plane and UI, with Go Node Agent on Linux hosts. | Still splits provider logic between TS and Go; weaker streaming/multiplexing ergonomics; extra runtime discipline needed for zero-copy L1 immutability in JS. | Rejected |

**Why Approach A wins:**
1. **Zero-dependency Linux systems agent:** Minimal production nodes hosting precompiled Go binaries cannot require Node.js or .NET runtimes installed just to run the hosting agent. A static Go binary gives direct access to Linux syscalls (`rename(2)`, `flock(2)`), cgroups v2 filesystems, `systemd`/D-Bus, Unix sockets, and `journald`.
2. **True Modular Monolith without cross-language drift:** Control Plane modules, `RuntimeProvider` contracts, validation schemas, and Node Agent adapters share one strongly typed Go codebase inside a single deployable Control Plane binary—zero microservices network/deployment sprawl while preserving strict internal module isolation.
3. **Native fit for high-RPS concurrency and BDD:** Go provides low-allocation concurrency, `singleflight`/striped locking, native gRPC log streaming, and `godog` (Cucumber/Gherkin BDD).

---

## 4. Modular Monolith Architecture & Strict Module Boundaries

### 4.1 Deployment Topologies (Same Binaries)
- **Single-Host / All-in-One Mode `[Our Call]`:** `panel-server` (running as unprivileged `panel` user) connects to `node-agent` (running as `root`) over a local Unix domain socket `/run/hosting-panel/agent.sock` (`0660`, `root:panel`).
- **Multi-Node Cluster Mode `[Our Call]`:** One or more stateless `panel-server` replicas connect to remote `node-agent` daemons over mutually authenticated TLS gRPC (`:9443`) using per-node X.509 client/server certificates minted by the platform internal CA during enrollment.

### 4.2 Repository Layout

```text
hosting-panel/
├── cmd/
│   ├── panel-server/                 # Modular Monolith Control Plane (wires modules + embeds web/dist)
│   ├── orchestrator/                 # Durable, crash-recoverable workflow orchestrator service
│   ├── node-agent/                   # Minimal privileged Linux daemon (root; Unix socket or mTLS gRPC)
│   └── telemetry-service/            # Fault-tolerant probe runner, alert evaluator & webhook dispatcher
├── proto/
│   └── agent/v1/                     # Narrow schema-validated protobuf contracts (Control/Services <-> Node Agent)
├── gen/
│   └── agent/v1/                     # Generated protobuf & gRPC Go bindings
├── internal/
│   ├── platform/                     # Shared Kernel (zero domain logic):
│   │   ├── config/                   # Typed environment/YAML config loader
│   │   ├── db/                       # pgxpool, SQL migrations, UnitOfWork with AfterCommit hooks
│   │   ├── cache/                    # Two-tier L1 (immutable) + L2 (Valkey LRU) + CachedBox + SingleFlight + PubSub sync
│   │   ├── queue/                    # Dedicated durable Valkey (noeviction + AOF) for job queues, streams & distributed locks
│   │   ├── storage/                  # Pluggable BlobStore (LocalFS default for single-host, S3-compatible for multi-node) for artifacts & DB snapshots
│   │   ├── eventbus/                 # Typed in-process domain event bus (dispatched post-commit only)
│   │   ├── httpkit/                  # Chi/stdlib HTTP router, RFC 9457 errors, Cache-Control middleware, SSE/WS helpers
│   │   └── crypto/                   # AES-256-GCM envelope encryption, Argon2id password hashing, SHA-256/GPG verification
│   ├── modules/                      # Strictly isolated vertical business modules (cmd/panel-server):
│   │   ├── identity/                 # Users, auth sessions (no-store), API tokens, CSRF, audit log
│   │   ├── tenancy/                  # Zones, Subzones, 4-scope RBAC bindings, policy evaluator, quotas
│   │   ├── nodes/                    # Node inventory, enrollment/mTLS CA, heartbeats, OSInfo, drift views, AgentClient port
│   │   ├── runtimes/                 # RuntimeProvider interface, registry, ref-counting, compatibility matrix
│   │   │   └── providers/            # Independent provider plugins:
│   │   │       ├── php/
│   │   │       ├── nodejs/
│   │   │       ├── python/
│   │   │       ├── go/
│   │   │       ├── dotnet/
│   │   │       ├── static/
│   │   │       └── proxy/
│   │   ├── applications/             # AppSpecs, domains/TLS/Nginx specs, secrets metadata, DB/cache attachments, staging, 10-step preflight
│   │   └── workflows/                # Thin submission & query facade writing durable workflows to PostgreSQL & enqueueing commands to QUEUE_REDIS_URL post-commit
│   ├── services/                     # Independent fault-tolerant operational services:
│   │   ├── orchestrator/             # Durable PG checkpoints + Valkey Streams consumer groups, lease heartbeats, crash-recovery sweeper, backoff+jitter, circuit breakers, panic-safe lock/rollback/DLQ
│   │   └── telemetry/                # Readiness/liveness probe runner, crash-loop/drift alert evaluator, durable Valkey alert queue + retry + DLQ + webhook dispatcher
│   └── agent/                        # Privileged Node Agent internals (behind OS-testable interfaces):
│       ├── server/                   # gRPC handlers + strict schema validation (rejects unsafe input fail-closed)
│       ├── exec/                     # Argv-only command runner (no shell concat) + build cgroup + timeouts
│       ├── linux/                    # useradd/groupadd (app_<short_id>), 0750 dirs, 0640 secrets, rename(2) symlink, flock
│       ├── systemd/                  # Unit/timer generator, daemon-reload, lifecycle, StartLimitBurst, journald streamer
│       ├── cgroups/                  # cgroups v2 configuration + cpu.stat / memory.current / memory.events (OOM) reader
│       ├── nginx/                    # Server block / FPM / WS / gRPC / static / proxy templates, staged nginx -t, atomic reload, JSON log tailer
│       ├── acme/                     # ACME client (Let's Encrypt & Pebble), HTTP-01/DNS-01, certificate expiry watcher
│       ├── runtimeops/               # Distro-aware APT/DNF/tarball installers + SHA-256/GPG check + version detection
│       └── reconcile/                # Periodic drift detector (Nginx checksum, unit state, 0640 permissions, active processes)
├── web/                              # React 19 + TypeScript + Vite + TanStack Router & Query + Tailwind CSS
│   └── src/features/
│       ├── auth/                     # Login, session state, API tokens
│       ├── tenancy/                  # Zone/Subzone switcher + RBAC & quota admin UI
│       ├── wizard/                   # Dynamic schema-driven 10-step Application Creation Wizard
│       ├── apps/                     # App overview, process controls, env/secrets, domains/TLS, staging, deployment history/rollback
│       ├── runtimes/                 # Admin runtime manager + live 15-gate compatibility matrix
│       ├── nodes/                    # Admin node inventory & drift reconciliation
│       └── observability/            # Unified live logs (build/journald/Nginx), metrics charts, health probes, alerts
└── tests/
    ├── arch/                         # Modular monolith Go import-boundary enforcement tests
    ├── conformance/                  # Parameterized RuntimeProvider Contract Conformance Suite (Unit)
    ├── golden/                       # Golden-file snapshots for systemd, PHP-FPM, Nginx configs (Unit)
    ├── integration/                  # Real-OS systemd/cgroups/Nginx/OOM/isolation/reboot tests (Docker-systemd & Incus)
    ├── bdd/                          # Gherkin .feature specs + Godog step definitions against live API + Node Agent
    ├── e2e/                          # Playwright browser/API E2E + Pebble ACME + local Git server
    └── testbed/                      # Multi-distro Docker-systemd Dockerfiles + Incus VM profiles (Ubuntu 22.04/24.04, Debian 12, Rocky 9) + 15-gate runner
```

### 4.3 Modular Monolith Boundary Laws (Enforced by Automated Tests)
1. **No Cross-Module or Execution-Service Internal Imports:** Each module in `internal/modules/<name>` exposes only its public package contract (narrow `Service` interfaces, immutable DTOs, and domain event structs). Repositories (`internal/modules/<name>/repo`), SQL queries, and HTTP handlers (`internal/modules/<name>/http`) are strictly private to that module. No module in `internal/modules/*` may import `internal/agent/...` or `internal/services/...`; `internal/platform/...` may never import `internal/modules/...`, `internal/services/...`, or `internal/agent/...`.
2. **Explicit Composition Root:** Cross-module dependencies are wired exclusively in `cmd/panel-server/wire.go` via exported Go interfaces (manual constructor DI, zero reflection magic `[Our Call]`) or asynchronous post-commit domain events via `internal/platform/eventbus`. Operational execution is dispatched durably via PostgreSQL workflow records + post-commit `QUEUE_REDIS_URL` streams consumed by `cmd/orchestrator` and `cmd/telemetry-service`.
3. **Database Table Ownership:** Each module/service owns its own table prefix (`identity_*`, `tenancy_*`, `nodes_*`, `runtimes_*`, `apps_*`, `workflows_*` / `deployments_*`, `telemetry_*`) inside the shared PostgreSQL database. Direct SQL `JOIN`s across another module's tables are forbidden; cross-module reads go through cached module service interfaces.
4. **Architecture Gate Test:** `tests/arch/boundaries_test.go` inspects `go list -json ./internal/...` on every commit and fails CI if any module imports another module's private packages, `internal/agent/...`, or `internal/services/...`, or if `internal/platform/...` imports domain modules/services/agent.

---

## 5. Hierarchical Tenancy & Fail-Closed RBAC (Admin + Zone + Subzone)

### 5.1 Tenancy Entities
- **Zone (`tenancy_zones`):** Top-level hosting boundary owning:
  - `id`, `slug`, `name`, `status` (`active` | `suspended`)
  - `allowed_domains[]` (optional domain suffix whitelist, e.g., `acme.com`, `*.acme.com`)
  - `quota` (`max_apps`, `cpu_millicores`, `memory_mb`, `disk_gb`)
  - `assigned_node_ids[]` (which host nodes apps in this Zone may target)
- **Subzone (`tenancy_subzones`):** Child partition strictly nested under one `zone_id`:
  - `id`, `zone_id`, `slug`, `name`, `status`
  - `allowed_domains[]` (must be equal to or a strict subdomain/subset of parent Zone's `allowed_domains` when parent restricts domains `[Our Call]`)
  - `quota` — **Hard Reservation model `[Our Call]`:** Subzone quotas carve out dedicated capacity from their parent Zone so `sum(subzone.quota) + direct_zone_apps <= zone.quota` is enforced atomically at Subzone create/update and direct Zone app allocation time. This eliminates cross-subzone lock contention and TOCTOU races during concurrent sibling deployments.
- **Disk Quota Enforcement (`disk_gb`) `[Our Call]`:** Enforced in v1 via periodic per-app disk usage accounting + pre-deploy admission checks against remaining Zone/Subzone `disk_gb` + `logrotate`/`journald` caps + `> 85%` alerting (works universally on any Linux filesystem and Docker-with-systemd). An optional kernel `prjquota` backend hook in `internal/agent/linux` activates hard `EDQUOT` enforcement automatically on nodes whose `/srv/apps` mount supports XFS/ext4 project quotas.
- **Application Scope Binding (`apps_applications`):**
  - `zone_id` (UUID, NOT NULL)
  - `subzone_id` (UUID, NULLABLE — `NULL` designates a direct Zone-level application; non-null designates a Subzone-scoped application).

### 5.2 Four Explicit Binding Scopes (`tenancy_role_bindings`)

Every authorization grant is stored as a row `(user_id, scope_type, zone_id, subzone_id, role)`:

| `scope_type` | `zone_id` | `subzone_id` | Effective Resource Visibility & Access |
|---|---|---|---|
| `global` | `NULL` | `NULL` | **Global Admin:** Full access across all nodes, runtimes, zones, subzones, policies, drift views, and users. |
| `zone_cascade` | `Z` | `NULL` | **Zone + All Subzones:** Access to Zone `Z` direct resources (`subzone_id IS NULL`) AND all child Subzones belonging to `Z`. |
| `zone_only` | `Z` | `NULL` | **Strictly Zone Only:** Access ONLY to direct Zone `Z` resources (`app.zone_id = Z AND app.subzone_id IS NULL`). **Zero** visibility or mutation rights on any child Subzone of `Z` unless separately granted. |
| `subzone_only` | `Z` | `S` | **Strictly Subzone Only:** Access ONLY to Subzone `S` (`app.subzone_id = S`). **Zero** visibility into parent Zone `Z`'s direct resources, Zone-level settings, or sibling Subzones (`S2`). |

**Composability:** A single user may hold multiple `tenancy_role_bindings` rows. For example:
- `zone_only(Z)` + `subzone_only(Z, S1)` grants access to Zone `Z` and Subzone `S1` while completely hiding Subzone `S2`.
- `subzone_only(Z, S1)` + `subzone_only(Z, S2)` grants access to specific Subzones only, with zero access to parent Zone `Z`.

### 5.3 Role Tiers & Fail-Closed Enforcement `[Our Call]`
- **Global Roles:** `global_admin` (full control), `global_auditor` (read-only platform audit/metrics).
- **Scoped Roles (applicable to `zone_cascade`, `zone_only`, `subzone_only`):**
  - `owner`: Full app/deployment/secret/env/domain/staging lifecycle + manage members within granted scope (+ manage subzones if `zone_cascade`).
  - `operator`: Create/deploy/rollback/start/stop/restart apps, view logs/metrics, manage env vars (cannot delete scope or manage RBAC grants).
  - `viewer`: Read-only access to apps, deployment history, metrics, and non-secret metadata/logs (cannot read decrypted secrets or trigger mutations).
- **Host/Cluster Privileges `[Our Call]`:** Installing, upgrading, or uninstalling host runtimes, registering/removing Linux nodes, modifying global compatibility policies, creating Zones, and viewing cross-tenant host drift require `global_admin`. Scoped users select from already-installed compatible runtimes during app creation.
- **Fail-Closed Query Filtering:** Every list/get/mutate/stream query resolves the caller's immutable `AuthzSnapshot` (via cached `tenancy` evaluator) and injects an explicit SQL predicate matching the caller's allowed `(zone_id, subzone_id)` tuples. Unauthorized resource IDs return `404 Not Found` (preventing cross-tenant ID existence enumeration) or `403 Forbidden` for known-scope action denials.

---

## 6. Global High-RPS Cache Policy & Data Architecture (Mandatory)

This platform strictly enforces the two-tier immutable cache architecture across all read-mostly data paths.

### 6.1 Strict Dual Valkey/Redis Isolation
Two completely separate Valkey/Redis instances (or clusters) are provisioned and configured via distinct env vars:
1. **Cache Valkey (`CACHE_REDIS_URL`):** `maxmemory-policy allkeys-lru`, `--save ""`, `--appendonly no`. Ephemeral L2 cache + L1 invalidation Pub/Sub channel (`panel:cache:invalidate:v1`). Safe to flush or evict at any time.
2. **Durable Queue & Lock Valkey (`QUEUE_REDIS_URL`):** `maxmemory-policy noeviction`, `--appendonly yes`. Stores background deployment jobs, alert dispatch queues, and distributed per-app/per-node locks. Never shares an instance with L2 cache.

### 6.2 Core Cache Primitives (`internal/platform/cache`)
1. **Zero-Copy L1 Immutability:** Every cached DTO, collection, and wrapper is a deeply immutable Go snapshot type (constructed once with defensive copies of slices/maps, accessed via read-only structs/getters; callers must never mutate returned values, enforced by unit tests and `go test -race`). L1 returns pointers/values directly with zero deserialization or allocation.
2. **Two-Tier Read Hierarchy:**
   - **L1 (In-Process Bounded Cache):** Short TTL (`15s–60s`) for microsecond hot-path latency.
   - **L2 (Cache Valkey):** Longer TTL (`5m–24h`) for cross-replica warmth and cold-start resilience.
   - **L1-Only Hot Catalogs (`DisableL2: true`):** Small global catalogs read on nearly every request (`RuntimeCompatibilityMatrix`, `DistroCatalog`) stay in L1 only and synchronize solely via Valkey Pub/Sub invalidation (0 Redis hops, 0 DB queries in steady state).
3. **Negative Caching (`CachedBox[T]`) & Striped Single-Flight (`SingleFlightCache`):**
   - Nullable lookups wrap results in immutable `CachedBox[T]{ Found bool; Value T }`, caching misses explicitly with a shorter **miss TTL (`15s–60s`)** than **hit TTL (`5m–24h`)**.
   - Lookups perform a lock-free `ProbeOnly` check (L1 → L2) first. On miss, concurrent callers coalesce under a 128-stripe per-key mutex (`[128]sync.Mutex` indexed by FNV-1a hash of the cache key) with a double-check `ProbeOnly` inside the lock before invoking the PostgreSQL loader and writing `CachedBox[T]` to L1+L2.
4. **Post-Commit Transactional Eviction & Multi-Instance L1 Sync:**
   - **Never evict before DB commit.** `internal/platform/db.UnitOfWork` buffers affected keys and tags via `uow.DeferEvict(keys, tags)` during the PostgreSQL transaction.
   - On `Commit()` success, `UnitOfWork` executes all `AfterCommit` callbacks, invoking `ICacheInvalidator.Evict(ctx, keys, tags)`. On rollback or error, buffered evictions are discarded untouched.
   - `ICacheInvalidator` deletes L2 keys/tag-sets and publishes `{ instanceId, keys, tags }` over Cache Valkey Pub/Sub. Every `panel-server` replica subscribes and drops matching L1 entries immediately while ignoring messages carrying its own `CacheInstanceId`.
   - Any raw SQL, batch `UPDATE`/`DELETE`, migration backfill, or integration-test SQL helper that bypasses standard repository `UnitOfWork` **must** explicitly invoke `ICacheInvalidator` immediately after commit.
5. **Deterministic Keys, Tag Separation & Wire-Format Versioning:**
   - Key format: `<module>:<entity>:v<N>:<scope_or_id>`.
   - Analytical/telemetry tags (`telemetry:analytics:app:<id>`) are strictly separated from hot transactional tags (`apps:app:<id>`, `tenancy:zone:<id>`) so routine operational writes do not flush metrics caches and vice versa.
   - Any change to a cached struct's fields, wrapper shape, or JSON encoding **must** bump the key version segment (`:v1:` → `:v2:`) to guarantee zero-crash rolling deploys against existing L2 entries.

### 6.3 Mandatory Per-Feature Read Path Classification

| Read Path / Endpoint | Classification | Tier & Single-Flight | Key Pattern & Version | Hit TTL (L1 / L2) | Miss TTL | Post-Commit Invalidation Trigger(s) |
|---|---|---|---|---|---|---|
| Runtime compatibility matrix & distro catalog | **Cached (L1-Only)** | L1 only + Pub/Sub | `runtimes:catalog:v1:matrix` | `5m` / disabled | `30s` | Matrix manifest update / CI gate commit |
| User effective RBAC grants (`AuthzSnapshot`) | **Cached** | L1 + L2 + `SingleFlight` + `CachedBox` | `tenancy:grants:v1:user:{userId}` | `30s` / `15m` | `30s` | `tenancy_role_bindings`, `tenancy_zones`, `tenancy_subzones` commit |
| Zone & Subzone config/quotas | **Cached** | L1 + L2 + `SingleFlight` + `CachedBox` | `tenancy:zone:v1:{zoneId}`, `tenancy:subzone:v1:{subzoneId}` | `30s` / `30m` | `30s` | Zone/Subzone create, update, quota change, delete commit |
| Domain → Application routing lookup | **Cached** | L1 + L2 + `SingleFlight` + `CachedBox` | `apps:domain:v1:{fqdn}` | `30s` / `1h` | `30s` | Domain bind/unbind, app create/delete commit |
| Application read spec & deployment summary | **Cached** | L1 + L2 + `SingleFlight` + `CachedBox` | `apps:spec:v1:{appId}` | `30s` / `15m` | `30s` | App update, env metadata update, deployment cutover/rollback commit |
| Node installed runtime versions | **Cached** | L1 + L2 + `SingleFlight` + `CachedBox` | `runtimes:installed:v1:node:{nodeId}` | `30s` / `10m` | `30s` | Runtime install/upgrade/uninstall/reconcile commit |
| Telemetry analytical summaries (p50/p95/p99, error rate) | **Cached** | L1 + L2 + `SingleFlight` (separate analytics tag) | `telemetry:summary:v1:app:{appId}:{window}` | `30s` / `5m` | `30s` | Metrics rollup commit (or TTL expiry) |
| `/api/v1/auth/session`, `/login`, `/logout`, `/csrf`, `/tokens` | **Strict No-Cache** | None (`Cache-Control: no-store`) | — | — | — | Always fresh PostgreSQL read |
| `/api/v1/apps/{id}/secrets` (decrypted env values) | **Strict No-Cache** | None (`Cache-Control: no-store`) | — | — | — | Always decrypted directly from DB on demand |
| `/api/v1/apps/{id}/process/status` (live systemd PID/state) | **Strict No-Cache** | None (`Cache-Control: no-store`) | — | — | — | Direct live Node Agent gRPC query |
| `/api/v1/deployments/{id}/stream`, `/api/v1/apps/{id}/logs/stream` | **Strict No-Cache** | None (`Cache-Control: no-store`) | — | — | — | Live SSE / WebSocket stream |
| `/api/v1/alerts/active` (live operational alert queue) | **Strict No-Cache** | None (`Cache-Control: no-store`) | — | — | — | Always fresh query |

- **HTTP & Client Alignment:** `internal/platform/httpkit` emits `Cache-Control: no-store, max-age=0` + `Pragma: no-cache` on all Strict No-Cache routes. The React UI uses TanStack Query with immediate `queryClient.invalidateQueries(...)` on every mutation success rather than waiting for stale timers.

---

## 7. Modular Runtime Provider Architecture (`internal/modules/runtimes`)

### 7.1 Core `RuntimeProvider` Contract (Go 1:1 Mirror of Spec)

```go
type ProviderID string

const (
    ProviderPHP    ProviderID = "php"
    ProviderNodeJS ProviderID = "nodejs"
    ProviderPython ProviderID = "python"
    ProviderGo     ProviderID = "go"
    ProviderDotNet ProviderID = "dotnet"
    ProviderStatic ProviderID = "static"
    ProviderProxy  ProviderID = "proxy"
)

type RuntimeProvider interface {
    ID() ProviderID
    SupportedDistros() []DistroCompatibilityMatrix

    // Lifecycle & Version Management
    DetectInstalledVersions(ctx context.Context, node NodeClient) ([]InstalledVersion, error)
    DiscoverAvailableVersions(ctx context.Context, channel VersionChannel) ([]AvailableVersion, error)
    InstallVersion(ctx context.Context, node NodeClient, version string, opts InstallOptions) (InstallResult, error)
    UninstallVersion(ctx context.Context, node NodeClient, version string, opts UninstallOptions) error
    UpgradeVersion(ctx context.Context, node NodeClient, fromVersion, toVersion string, opts UpgradeOptions) (UpgradeResult, error)
    ReportCompatibility(osInfo OSReleaseInfo) CompatibilityReport

    // Application Provisioning & Validation
    ValidateRequirements(ctx context.Context, spec AppSpec, hostState HostState) (ValidationReport, error)
    ConfigureEnvironment(ctx context.Context, app AppContext) (EnvConfigResult, error)
    BuildApplication(ctx context.Context, app AppContext, releaseDir string, logs LogSink) (BuildArtifact, error)
    ProvisionService(ctx context.Context, app AppContext, release ReleaseContext) (ServiceUnitSpec, error)
    GenerateNginxConfig(ctx context.Context, app AppContext, upstream UpstreamTarget) (NginxSiteSpec, error)

    // Operations & Observability
    GetHealthProbeDefaults(app AppContext) HealthProbeConfig
    ManageLifecycle(ctx context.Context, app AppContext, action LifecycleAction) error
    GetRuntimeMetrics(ctx context.Context, app AppContext) (RuntimeMetrics, error)
    PrepareRollback(ctx context.Context, app AppContext, targetRelease ReleaseContext) error
}
```

### 7.2 Cross-Provider Stability & Safety Controls
1. **Dependency Reference Counting:** `UninstallVersion` (with `Force: false`, the only default) queries `applications` via its narrow interface for any `active` or `paused` application bound to `(node_id, provider_id, version)` and fails closed with `ErrRuntimeInUse` listing blocking application IDs.
2. **Cryptographic Verification:** All downloaded runtime binaries, tarballs, and SDKs verify SHA-256 digests and official GPG signatures via `internal/platform/crypto` before extraction; verification failures abort and clean up staging directories.
3. **Dual Concurrency Locking:** Runtime and package manager operations acquire (a) a distributed Control Plane lock in durable Valkey (`lock:node:{nodeId}:runtime:{providerId}` / `lock:node:{nodeId}:pkg`) AND (b) host-level kernel `flock(2)` (`/run/hosting-panel/locks/pkg.lock` for `apt`/`dnf` and `/run/hosting-panel/locks/runtime-<id>.lock`) inside `node-agent` to guarantee zero package database corruption.

### 7.3 Runtime-Specific Hosting Specifications (All 7 Providers)

1. **Node.js (and Optional Bun) (`providers/nodejs`):**
   - Coexisting LTS/Current installs under `/opt/runtimes/node/<version>` (plus optional `/opt/runtimes/bun/<version>`), supporting `npm`, `pnpm`, `Yarn`, and `Corepack`.
   - Overridable framework presets: Next.js (SSR, `output: 'standalone'`, static export), NestJS, Express, Fastify, Nuxt, Remix, SvelteKit, Astro, generic HTTP/worker.
   - Native `systemd` default; optional per-app isolated PM2 strictly supervised under a single `systemd` unit with `PM2_HOME=/srv/apps/<app_id>/.pm2` (preventing competing supervisors).
   - Separate Install, Build, and Start commands with configurable `working_dir` (monorepo support: Turborepo/Nx).
   - Graceful `SIGTERM` + configurable `TimeoutStopSec` for HTTP keep-alive and WebSocket draining; native Nginx `Upgrade`/`Connection` headers and configurable proxy timeouts.
   - Non-HTTP background workers (BullMQ, Agenda, custom consumers) provisioned without exposing a port or Nginx vhost.

2. **Python (`providers/python`):**
   - Isolated interpreters under `/opt/runtimes/python/<version>`. **Strict invariant:** never install application packages into system Python; every app gets an isolated venv supporting `venv`, `uv`, `Poetry`, `PDM`, `pip-tools`, and `pip` (`requirements.txt`/`pyproject.toml`).
   - Frameworks & servers: Django, Flask, FastAPI, Starlette, Sanic, Pyramid, generic WSGI/ASGI via `Gunicorn`, `Uvicorn`, `Hypercorn`, or `Waitress`, always supervised by `systemd`.
   - Django workflows: `manage.py` runs inside app venv and app UID; database migrations (`migrate --noinput`) strictly policy-gated (`MANUAL_ONLY` default `[Our Call]`); automated `collectstatic --noinput`; direct Nginx serving of `/static/` and `/media/` with immutable/cache headers; dedicated `systemd` units for Celery/Dramatiq/RQ workers and `systemd.timer` (or Celery Beat) for scheduled jobs.
   - Graceful Gunicorn `SIGHUP` worker reload + default `max-requests` and `max-requests-jitter` to curb memory leaks.

3. **Go (`providers/go`):**
   - Coexisting Go toolchains under `/opt/runtimes/go/<version>`, `go.mod` auto-detection, isolated/read-only build module cache, cross-compilation (`GOOS`/`GOARCH`), and **precompiled native binary deployments**.
   - **Minimal production node invariant:** Nodes hosting precompiled Go binaries require zero Go toolchain installed.
   - Frameworks: Gin, Fiber, Echo, Chi, Beego, `net/http`, generic workers/daemons.
   - Pipeline: Git fetch or binary upload → optional `go.mod` validation → build (`-ldflags="-s -w"`) → SHA-256 checksum & ELF executable verification → release deployment → hardened `systemd` unit → Nginx reverse proxy → readiness check → atomic cutover.
   - First-class long-running worker binaries and `systemd.timer` scheduled executables.

4. **PHP (`providers/php`):**
   - Coexisting PHP versions (e.g., 8.2, 8.3, 8.4) with dedicated **per-application PHP-FPM pools** running under `app_<short_id>:<short_id>`, communicating over `0660` Unix sockets (`app_<short_id>:www-data` on Debian/Ubuntu, `app_<short_id>:nginx` on Rocky).
   - Automatic `pm.max_children` calculated from `MemoryMax` cgroup limit (reserving headroom and dividing by per-worker estimate `[Our Call]`); per-version extension management; isolated `open_basedir`, `upload_tmp_dir`, and `session.save_path`; Composer v2 with encrypted auth token support.
   - Frameworks: Laravel, Symfony, WordPress, CodeIgniter, generic PHP.
   - Laravel automation: `composer install --no-dev --optimize-autoloader`, `storage:link`, `config:cache`, `route:cache`, `view:cache`.
   - **Strict Migration Safety Policy:** `artisan migrate --force` is **never** executed automatically unless explicitly enabled in the app's deployment policy (`MANUAL_ONLY` default; optional automated pre-migration DB snapshot when `AUTO_WITH_SNAPSHOT` is enabled).
   - Dedicated `systemd` units for Queue Workers (`queue:work` / Horizon), Laravel Reverb (WebSocket server + Nginx proxy), optional Laravel Octane (Swoole/FrankenPHP/RoadRunner), and `systemd.timer` for `schedule:run`.

5. **ASP.NET Core (`providers/dotnet`):**
   - Strict separation between `.NET`/`ASP.NET Core Runtime` (production nodes) and `.NET SDK` (build/source-build nodes), coexisting under `/opt/runtimes/dotnet`.
   - Supports Framework-Dependent Deployments (FDD), Self-Contained Deployments (SCD), and background `IHostedService`/Worker Services.
   - Kestrel bound to localhost or Unix socket, supervised by `systemd` (`Type=notify` when `Microsoft.Extensions.Hosting.Systemd` is enabled), Nginx reverse proxy forwarding `X-Forwarded-For`/`X-Forwarded-Proto`, `ASPNETCORE_ENVIRONMENT` profiles, and atomic rollback.

6. **Static Websites (`providers/static`):**
   - Pure HTML/CSS/JS and compiled SPAs/SSGs (React, Vue, Vite, Hugo, Eleventy, Next.js/Astro static exports).
   - Optional build step in resource-limited build cgroup, SPA fallback (`try_files $uri $uri/ /index.html`), Brotli/Gzip pre-compression, immutable hashed-asset cache headers, and zero background process footprint.

7. **Reverse Proxy (`providers/proxy`):**
   - Managed Nginx proxy vhosts for external/internal upstreams, load-balanced upstream pools with passive health params, WebSocket/gRPC proxying, custom header rules, rate limiting (`limit_req_zone`), and automated ACME TLS termination.

---

## 8. Unified Transactional Deployment Engine, Supervision & Security

### 8.1 9-Stage Transactional State Machine (`internal/modules/workflows` + `internal/services/orchestrator`)

Deployment, rollback, and operational commands are submitted through `internal/modules/workflows` (which writes durable workflow rows to PostgreSQL and enqueues commands to `QUEUE_REDIS_URL` post-commit) and executed by the independent `cmd/orchestrator` (`internal/services/orchestrator/`) service. The orchestrator persists PostgreSQL workflow/step checkpoints, consumes durable AOF Valkey (`noeviction`) Streams via consumer groups, maintains lease heartbeats with a crash-recovery sweeper, applies exponential backoff + jitter retries and per-node circuit breakers, and enforces panic-safe lock release, rollback, and DLQ handling. All runtimes execute through this single state machine; providers plug into adapter hooks without bypassing locks, secret permissions, or `nginx -t` validation.

- **Single-Node & Optional Split Build/Runtime Node Topology `[Our Call]`:** Each node advertises capabilities/roles (`build`, `runtime`, or `both`, default `both`). By default, `app.build_node_id == app.target_node_id` and all 9 stages run on the target node (with Stage 4 skipped for precompiled Go binaries, .NET SCDs, and prebuilt uploads on runtime-only/no-toolchain nodes). When an app explicitly targets a runtime-only node for a Git source build, `app.build_node_id` points to a designated `build` node (carrying SDKs like `.NET SDK` or Go): Stages 3–4 execute on `build_node_id`, push the verified immutable build artifact to `internal/platform/storage.BlobStore`, and Stages 5–9 fetch that artifact onto `target_node_id` for deployment.
- **Artifact & Snapshot Storage (`internal/platform/storage.BlobStore`) `[Our Call]`:** Uploaded archives/binaries, cross-node build outputs, promotable staging artifacts, and `AUTO_WITH_SNAPSHOT` DB dumps are stored via a narrow `BlobStore` interface: `LocalFSBlobStore` (default for single-host Modular Monolith installs under `/var/lib/hosting-panel/blobs`) and `S3BlobStore` (S3/MinIO-compatible, required when running multiple stateless `panel-server` replicas or multi-node build/staging promotion).

| Stage | Operation | Failure / Rollback Behavior |
|---|---|---|
| **1. Lock & Validate** | Acquire per-app distributed lock (durable Valkey) + host `flock`. Validate AppSpec, Zone/Subzone quota, runtime presence, disk headroom, and port availability. | Release lock; abort with actionable error; live release untouched. |
| **2. Prepare Release** | Create isolated `/srv/apps/<app_id>/releases/<release_id>` (`0750`, `app_<short_id>`). | Remove partial directory; release lock. |
| **3. Acquire Artifact** | Clone pinned Git SHA (SSH deploy key / HTTPS token), extract verified archive, or verify uploaded prebuilt binary SHA-256 + ELF header. | Clean up release dir; live release untouched. |
| **4. Build & Dependencies** | Execute runtime install & build inside a transient resource-limited `systemd-run` cgroup (`MemoryMax`/`CPUQuota`), streaming logs to `LogSink`. | Mark `FAILED`; prune failed build dir; live release untouched. |
| **5. Stage Secrets & Env** | Decrypt app secrets on demand and write root-owned `0640` (`root:app_<short_id>`) `/etc/platform/secrets/<app_id>.env` atomically (`tmp` + `rename(2)`). Never pass secrets via CLI args. | Abort prior to service/Nginx changes. |
| **6. Provision & Stage** | Generate hardened `systemd` unit(s) (and PHP-FPM pool if PHP) + staged Nginx config; validate Nginx using `nginx -t` against the staged tree. | Discard staged files; live traffic unaffected. |
| **7. Boot & Probe (Blue/Green)** | For HTTP services, start new release on alternate localhost port (from per-node managed port pool) and run readiness probes (HTTP/TCP/command). For FPM/static, validate staged target. | Stop & clean up failed staged unit; preserve previous active release (`ROLLED_BACK`). |
| **8. Atomic Cutover** | Atomically swap `current` symlink (`ln -sfn` to temp link + `rename(2)`/`mv -T`), promote staged Nginx config, execute `nginx -s reload`, then gracefully drain (`SIGTERM` + `TimeoutStopSec`) and stop previous unit. | On cutover failure, atomically restore previous symlink, unit, and Nginx config (`ROLLED_BACK`). |
| **9. Post-Deploy & Prune** | Commit immutable release metadata & pinned env snapshot in DB (triggering post-commit cache invalidation), emit audit event, and prune retained releases beyond retention count (default: keep last 5). | Log warning only; never fail live deployment. |

### 8.2 Sources, Staging, Database/Cache Attachments & Instant Rollback
- **Sources:** Git (per-app SSH deploy keys, HTTPS PATs, signed webhook auto-deploy), archive/binary upload API (persisted via `BlobStore`), and CI/CD API push (Bearer API token scoped to Zone/Subzone).
- **Managed Database & Cache Attachments (`apps` module) `[Our Call]`:** In v1, `global_admin` registers PostgreSQL, MySQL, and Redis/Valkey **database/cache engines** (either running locally on a host or as external managed services) with admin credentials encrypted via AES-256-GCM. The hosting panel does **not** install or operate DB server daemons itself in v1 (deferring host DB server lifecycle management to an optional future module). When a user attaches a database/cache in Wizard Step 8 or clones a Staging environment, the platform provisions an isolated logical database + least-privilege user/namespace (or binds a reusable encrypted connection profile), auto-injects connection env vars into the app's `0640` env file, and executes logical `pg_dump`/`mysqldump` snapshots into `BlobStore` when `AUTO_WITH_SNAPSHOT` migrations run.
- **Staging Environments:** Clone production AppSpec into an isolated staging app within the same Zone/Subzone with its own staging domain, dedicated Linux UID/GID, separate logical DB/cache attachment, and separate env vars; supports one-click promotion of a verified release artifact (from `BlobStore` or pinned Git SHA) to production.
- **Instant Rollback:** Atomically reactivates any retained release (1..5), restoring its pinned environment snapshot, `systemd` unit, and Nginx site spec. Emits an explicit warning if an irreversible DB migration occurred between the active and target releases.

### 8.3 Process Supervision, Host Ownership, Isolation & Drift Reconciliation
- **`systemd` Single Source of Truth:** All application processes (Node.js, Python WSGI/ASGI, Go binaries, PHP-FPM pools, Kestrel, Celery/Laravel workers, isolated PM2 daemons) are supervised solely by `systemd`.
- **Host Ownership & Rocky Linux 9 SELinux Policy `[Our Call]`:**
  - Managed nodes are assumed to be dedicated hosting nodes. To stay clean and non-destructive, `node-agent` manages its own isolated drop-in trees (`/etc/nginx/conf.d/platform-managed/*.conf`, `/etc/systemd/journald.conf.d/90-hosting-panel.conf`, `/etc/logrotate.d/hosting-panel`) included from the host Nginx config rather than blindly overwriting unrelated system files, and runs drift checks strictly over platform-managed assets.
  - On Rocky Linux 9, **SELinux remains in `Enforcing` mode** (never disabled, honoring Fail-Closed Security). `node-agent` idempotently applies the required SELinux booleans (`httpd_can_network_connect`, `httpd_read_user_content`) and persistent `semanage fcontext` / `restorecon` labels for `/srv/apps`, PHP-FPM sockets, and managed Nginx configs—validated on full-kernel Rocky 9 Incus VMs in CI.
- **Crash-Loop Protection:** Units enforce `Restart=on-failure`, `RestartSec=3s`, `StartLimitIntervalSec=60`, `StartLimitBurst=5`. Exceeding the burst transitions app status to `CRASH_LOOP_BACKOFF` and dispatches a critical alert.
- **Hardened Unit Template (Default):**
  - `User=app_<short_id>`, `Group=app_<short_id>`, `WorkingDirectory=/srv/apps/<app_id>/current`, `EnvironmentFile=/etc/platform/secrets/<app_id>.env` (`0640`).
  - cgroups v2: `CPUQuota`, `MemoryHigh`, `MemoryMax`, `TasksMax`, `OOMPolicy=kill`.
  - Kernel sandboxing: `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`, `ProtectKernelTunables=true`, `ProtectControlGroups=true`, `RestrictSUIDSGID=true`, `ReadWritePaths=/srv/apps/<app_id>/shared /srv/apps/<app_id>/logs`, `CapabilityBoundingSet=`.
- **Tenant Isolation Boundary (v1 Native vs Optional Container) `[Our Call]`:** Under the default `SystemdNativeBackend`, v1 enforces strict filesystem (`0750`/`0640`), `/tmp` (`PrivateTmp`), credential, process, and cgroups v2 isolation (Gate 12), using `0660` Unix domain sockets where runtimes natively support them (PHP-FPM, optional Kestrel). HTTP blue/green workloads bind ephemeral localhost ports in the host network namespace; full L3/L4 localhost network-namespace isolation for untrusted multi-tenant workloads is provided by the optional `RootlessPodmanBackend` behind the `IsolationBackend` interface.
- **Container Isolation Extension Hook:** `internal/agent/systemd` sits behind an `IsolationBackend` interface (`SystemdNativeBackend` default), allowing per-app opt-in to `RootlessPodmanBackend` without altering Control Plane orchestration.
- **Background Drift Reconciliation Loop:** Node Agent periodically verifies SHA-256 checksums of managed Nginx configs and `systemd` unit files, checks `0640`/`0750` file permissions, and compares active `systemd` state against desired Control Plane state, reporting `DRIFT_DETECTED` events to the Control Plane for operator visibility and idempotent re-sync.

### 8.4 Authentication & Secrets Storage `[Our Call]`
- **Browser UI Auth:** Argon2id password hashes; HttpOnly, Secure, SameSite=Lax server-side session cookies backed by PostgreSQL (`identity_sessions`, strictly `Cache-Control: no-store`) + double-submit/synchronizer CSRF token on mutating endpoints.
- **CI/CD & API Auth:** Scoped Bearer API tokens (SHA-256 hashed at rest, bound to explicit Zone/Subzone scope & permissions, strictly `Cache-Control: no-store`).
- **Secrets at Rest:** Environment variable values are envelope-encrypted in PostgreSQL using AES-256-GCM with a rotatable master KEK configured via environment/HSM hook. UI always masks secret values by default; decrypted values are never cached in L1/L2 and never logged.

---

## 9. 10-Step Application Creation Wizard, Monitoring & Alerting

### 9.1 Schema-Driven 10-Step Creation Wizard (`web/src/features/wizard`)
Renders dynamically from backend-provided runtime schemas, enforcing the caller's Zone/Subzone bindings and executing real-time pre-flight checks (`POST /api/v1/apps/preflight`) before provisioning:

1. **Application Type:** PHP, Node.js/Bun, Python, Go, ASP.NET Core, Static Website, Reverse Proxy.
2. **Scope, Domain & Target Server:** Zone / Subzone selector (filtered strictly to caller's authorized scopes), primary domain, aliases, target node (restricted to Zone's assigned nodes).
3. **Runtime Version:** Installed versions on target node + Global-Admin one-click install of compatible upstream versions.
4. **Source:** Git repository (branch/tag, deploy key/token), archive upload, existing directory, or precompiled native binary.
5. **Build & Startup Configuration:** Framework auto-detection with manual override, package manager, install/build/start commands, working directory, worker processes/timers, migration safety policy.
6. **Environment Variables:** Key-value editor, `.env` paste/import, secret masking, per-environment scoping.
7. **Port, Process & Resource Limits:** Auto-assigned free internal localhost port, process manager (`systemd` or isolated PM2 for Node.js), worker count, CPU/Memory/Task quotas (validated against Zone/Subzone remaining quota).
8. **Database & Cache Association:** Attach managed PostgreSQL/MySQL/Redis/Valkey instances and auto-inject connection strings.
9. **SSL & Nginx Configuration:** Automated ACME TLS (Let's Encrypt / Pebble), HTTPS redirect, HSTS, WebSocket/gRPC toggles, custom `/static/` & `/media/` paths. **ACME Challenge Scope `[Our Call]`:** **HTTP-01** is the zero-config v1 default (verified with Pebble in E2E). Wildcard certificates use a pluggable `DNSChallengeProvider` interface shipping with a built-in **RFC 2136 / Webhook** reference provider in v1 (compatible with Pebble `challtestsrv` for E2E); DNS provider API credentials are AES-256-GCM encrypted in PostgreSQL, scoped strictly to `global_admin` or Zone `owner`s for their Zone's `allowed_domains`, and delivered ephemerally over mTLS/Unix-socket gRPC only during certificate issuance/renewal.
10. **Review & Provision:** Dry-run rendered config preview (Nginx + `systemd` unit + FPM pool), pre-flight validation checklist (DNS, port availability, runtime installed, domain scope ownership, quota headroom), and live streaming provisioning progress.

### 9.2 Monitoring, Health Probes, Logs & Alerting (`cmd/telemetry-service` / `internal/services/telemetry`)
- **Health Probes:**
  - *Readiness Probe:* HTTP(S) `GET` (status code/body assertion), TCP dial, or custom argv command—gates Stage 7 blue/green cutover.
  - *Liveness Probe:* Continuous periodic check triggering `systemd` restart or alerting after configurable consecutive failures.
- **Collected Telemetry:** `systemd` active/sub state, PID tree, uptime, restart count, last restart timestamp, last exit code, cgroup `cpu.stat`, `memory.current` vs `MemoryMax`, cgroup OOM kills (`memory.events`), Nginx JSON access log latency percentiles (`p50`/`p95`/`p99`) & 4xx/5xx error rates, build/deployment status, and per-app disk usage.
- **Unified Log Aggregation:** Real-time SSE/WebSocket viewer in the dashboard streaming build logs, `journald` stdout/stderr, and Nginx access/error logs; bounded disk usage enforced via `logrotate` and `journald` `SystemMaxUse` caps.
- **Alerting:** Rule engine evaluating crash-loop (`CRASH_LOOP_BACKOFF`), OOM kill, consecutive liveness failure, TLS expiry `< 14 days`, 5xx spike threshold, and disk quota `> 85%`, dispatched reliably via the durable Valkey queue to webhooks, SMTP email, Slack, and PagerDuty.

---

## 10. Four-Tier Testing Strategy & 15-Gate Compatibility Matrix

**Strict Invariant:** Mocked OS/infrastructure success responses are strictly forbidden in Integration (Tier 2), BDD (Tier 3), and E2E (Tier 4).

| Tier | Scope | Execution Environment | Trigger |
|---|---|---|---|
| **1. Unit** | Provider Contract Conformance Suite, Golden-file snapshots (`systemd`, PHP-FPM, Nginx + injection escaping), Deployment State Machine & locking/rollback tests, Validation/Fuzz tests, Modular Monolith import-boundary test, Cache Policy tests (`0` SQL hit, miss box, post-commit eviction, Pub/Sub L1 sync). | Fast in-memory CI runners (`go test -race ./...`, Vitest) — no root required. | Every commit / PR (< 2 min) |
| **2. Real-OS Integration** | Real Linux `systemd`, cgroups v2, Nginx, `flock`, Linux UID/GID isolation, DB migrations: dual-version coexistence + uninstall blocking, reboot persistence, `MemoryMax=128M` OOM bomb isolation, `app_a` → `app_b` `EACCES`/`ENOENT` probe, malformed Nginx `nginx -t` rejection with 0 dropped requests, Zone/Subzone RBAC enforcement. | Local **Docker-with-systemd** containers (Ubuntu 22.04/24.04, Debian 12, Rocky 9) `[Our Call]` + **Incus VMs** in CI for full kernel `systemctl reboot` & strict cgroups v2 gates. | Every PR merge & nightly matrix |
| **3. BDD (Gherkin)** | Executable specs in `tests/bdd/features/*.feature` via **Godog**: Zero-downtime upgrade & automatic rollback under live load, Laravel `MANUAL_ONLY` migration policy, Precompiled Go binary on zero-toolchain node, and Zone/Subzone RBAC isolation (`zone_only` vs `subzone_only` vs `zone_cascade`). | Live Control Plane API + Real Node Agent on ephemeral systemd container/VM. | Every PR merge & release candidate |
| **4. Full E2E** | **Playwright** driving real Browser UI + REST API against multi-distro testbed + **Pebble ACME** + local **Gitea/Git** server: full 10-step wizard matrix across all 7 runtimes (HTTPS + WebSocket), operational lifecycle (live logs, masked env UI + `0640` disk check, Stop/Start/Restart, metrics), chaos (`kill -9`, `StartLimitBurst` crash-loop + webhook alert, manual rollback), and runtime upgrade + failed upgrade recovery. | Full staging cluster / multi-distro CI runners (Ubuntu 22.04/24.04, Debian 12, Rocky 9). | Release candidates & nightly runs |

### 15 Production-Readiness Gates & Automated Release Manifest
A `(runtime, distro)` cell is promoted from `Experimental` to `Verified` (`Production-Ready`) only when all 15 automated gates pass with 100% pass rate and zero flaky retries:
1. Fresh-OS runtime installation.
2. Dual-version coexistence serving concurrent traffic.
3. End-to-end provisioning via API and 10-step Wizard.
4. Nginx reverse proxy / FastCGI / static routing + WebSocket upgrades.
5. Automated ACME TLS + HTTPS redirect.
6. Secrets `0640` permissions + excluded from process argv and logs.
7. Full OS reboot survival within boot SLA.
8. Start, Stop, Restart, Graceful Drain with zero orphaned processes.
9. Accurate live streaming of build, `journald`, and Nginx logs.
10. Accurate readiness and liveness detection of healthy/degraded states.
11. Zero-downtime deployment & auto/manual rollback under continuous HTTP load (zero 5xx).
12. Cross-tenant filesystem, secret, and process isolation (`EACCES`/`ENOENT`).
13. cgroups v2 enforcement (`CPUQuota`, `MemoryMax`, `TasksMax`).
14. Runtime upgrade, reference-counted uninstall blocking, and failure recovery.
15. 100% pass rate across Unit, Integration, BDD, and E2E with zero retries.

The CI manifest generator automatically downgrades any cell from `Verified` to `Degraded` on a nightly failure until resolved.

---

## 11. Phased Delivery Roadmap (4 Vertical Milestones)

To keep implementation focused, verifiable, and safe for parallel swarm execution, the platform is decomposed into four vertical milestones—each producing independently runnable and tested software:

1. **Milestone 1 — Modular Monolith Core, Tenancy RBAC, Cache Layer, Node Agent & Deployment Engine:**
   - Go workspace, PostgreSQL migrations, Dual Valkey setup, `internal/platform` (UnitOfWork, Two-tier immutable Cache + SingleFlight + Pub/Sub, Queue, EventBus, Crypto, HTTPKit), `identity` + `tenancy` (4-scope Zone/Subzone RBAC), `nodes` + protobuf/gRPC `node-agent` (Unix socket & mTLS), Linux/systemd/cgroups/Nginx/secret primitives, 9-stage Deployment State Machine, Modular Monolith import-boundary tests, Cache Policy tests, and core Unit + real-OS Integration tests.
2. **Milestone 2 — All 7 Modular Runtime Providers, Blue/Green Cutovers, Staging/Rollback & BDD Suite:**
   - Parameterized `RuntimeProvider` Contract Conformance Suite, Golden-file snapshot suite, all 7 provider implementations (`static`, `proxy`, `go`, `nodejs`, `python`, `php`, `dotnet`) with distro-aware host installers & SHA-256/GPG verification, Blue/Green cutover + graceful drain + staging/promotion + rollback, and full Godog Gherkin BDD suite.
3. **Milestone 3 — Web Dashboard, 10-Step Creation Wizard, Telemetry & Alerting:**
   - React 19 + TypeScript + Vite + TanStack Router/Query UI embedded via `go:embed`, Zone/Subzone switcher, RBAC admin screens, schema-driven 10-step Creation Wizard with live pre-flight checks, live build/`journald`/Nginx log viewer, cgroup/Nginx latency metrics charts, health probes, crash-loop detection, drift reconciliation UI, and multi-channel alert dispatcher.
4. **Milestone 4 — Multi-Distro Real-OS Testbed, Playwright E2E, Chaos & 15-Gate CI Matrix:**
   - Docker-with-systemd images + Incus VM definitions for Ubuntu 22.04, Ubuntu 24.04, Debian 12, and Rocky Linux 9; local Pebble ACME + Git server harness; full Playwright Wizard-to-Production, Chaos (`kill -9`, OOM, crash-loop, reboot, rollback), and Upgrade E2E suites; automated 15-gate compatibility matrix CI pipeline and manifest generator.

---

## 12. Consolidated `[Our Call]` Decisions (For User Review)

1. **Managed Database & Cache Scope:** `global_admin` registers PostgreSQL/MySQL/Redis/Valkey servers (local or external); the platform provisions isolated logical databases/users, injects encrypted connection strings, clones separate logical DBs for Staging, and takes logical `pg_dump`/`mysqldump` snapshots for `AUTO_WITH_SNAPSHOT`. Installing/operating DB server daemons on Linux nodes is excluded from v1 (extensible via a future `databases` module).
2. **Split Build vs. Runtime Nodes & Artifact Storage:** Nodes carry `build`/`runtime`/`both` roles (default `both`); optional `app.build_node_id != app.target_node_id` enables two-node SDK-build → runtime-only deployment. Uploaded archives/binaries, cross-node build outputs, staging artifacts, and DB snapshots use a pluggable `BlobStore` (`LocalFSBlobStore` default for single-host; `S3BlobStore` for multi-replica/multi-node).
3. **Stack & Topology:** Go Modular Monolith Control Plane (`cmd/panel-server`, embedding React 19/TypeScript SPA via `go:embed`) + minimal static Go `cmd/node-agent` + PostgreSQL 18 + Dual Valkey/Redis.
4. **Agent Transport:** Protobuf/gRPC over local Unix domain socket (`0660`) for single-node installs and mTLS TCP (`:9443`) for multi-node clusters.
5. **Tenancy Scoping & Hard Quota Reservation:** Four explicit composable binding types (`global`, `zone_cascade`, `zone_only` strictly excluding child Subzones, `subzone_only` strictly excluding parent Zone & siblings); Subzone domains constrained by parent Zone; Subzone quotas use **hard reservation** (`sum(subzone.quota) + direct_zone_apps <= zone.quota`) to prevent concurrent TOCTOU breaches.
6. **Host Ownership & Rocky Linux 9 SELinux:** Dedicated managed nodes using isolated platform drop-in trees (`/etc/nginx/conf.d/platform-managed/`, `/etc/systemd/journald.conf.d/90-hosting-panel.conf`); Rocky Linux 9 retains **SELinux `Enforcing`** via idempotent `semanage`/`restorecon` rules applied by `node-agent` and verified in Incus VMs.
7. **Disk Quotas (`disk_gb`) & Localhost Network Boundary:** Soft disk-usage accounting + pre-deploy admission + `logrotate`/`journald` caps + `> 85%` alerting in v1 (plus optional kernel `prjquota` hook when supported by `/srv/apps`). v1 `SystemdNativeBackend` enforces filesystem, secret, `/tmp`, process, and cgroups v2 isolation (plus `0660` Unix sockets where supported); full L3/L4 localhost network isolation is owned by the optional `RootlessPodmanBackend` hook.
8. **ACME TLS Scope:** HTTP-01 default in v1 + pluggable `DNSChallengeProvider` with built-in RFC 2136/Webhook provider for wildcards; encrypted credentials scoped to `global_admin` and Zone `owner`s.
9. **Runtime & Node Administration:** Installing/upgrading/uninstalling host runtimes, registering nodes, and creating Zones are `global_admin`-only by default; scoped users choose from installed runtimes.
10. **Default Migration Safety Policy:** Both Laravel and Django default to `MANUAL_ONLY` (never auto-run migrations unless explicitly opted into per-app).
11. **Auth & Secrets:** Argon2id + HttpOnly/SameSite/Secure session cookies (`no-store`) + CSRF for browser UI; scoped Bearer API tokens (`no-store`) for CI/CD; AES-256-GCM envelope encryption for secrets at rest.
12. **Local vs CI Real-OS Testbed & PHP-FPM Tuning:** Docker-with-systemd containers locally (compatible with installed Docker 29 on Arch Linux) paired with Incus VM profiles in CI for full kernel reboot, SELinux, and strict cgroups v2 gates; PHP-FPM `pm.max_children` auto-derived from `MemoryMax`.

---

## 13. Explicitly Left to the Builder

The following implementation details are intentionally left to the implementation plan and engineers so long as they preserve every invariant above:
- Exact protobuf field numbers and streaming chunk sizes in `proto/agent/v1/*.proto`.
- Choice of Go HTTP router (`chi` vs Go 1.22+ `net/http` ServeMux) and SQL layer (`sqlc` vs handwritten `pgx` repositories) within `internal/platform`.
- Exact Tailwind component library / design tokens for the React UI (must preserve dynamic 10-step wizard flow, secret masking, and real-time log/metrics UX).
- Exact CLI flags, structured log JSON keys, and Prometheus/OpenMetrics exposition paths.
- Internal helper naming and file subdivisions inside each bounded module (subject to the Modular Monolith import-boundary test).
