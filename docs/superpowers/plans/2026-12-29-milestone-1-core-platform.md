# Milestone 1: Core Platform, Tenancy RBAC, Cache Layer, Node Agent & Deployment Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (or `/swarm` parallel wave execution per the Swarm Parallelization Map below) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and verify the Modular Monolith Control Plane foundation, 4-scope Zone/Subzone RBAC, Global High-RPS two-tier cache & durable queue layer, privileged gRPC Node Agent core, Linux/systemd/cgroups/Nginx/drift primitives, and 9-stage transactional deployment engine.

**Architecture:** A single deployable Go Modular Monolith (`cmd/panel-server`) organized into strictly isolated vertical modules under `internal/modules/{identity,tenancy,nodes,runtimes,applications,workflows}` submits operational workflows durably to PostgreSQL + `QUEUE_REDIS_URL` (post-commit), while independent fault-tolerant operational services — `cmd/orchestrator` (`internal/services/orchestrator/`), `cmd/node-agent` (`internal/agent/`, minimal root gRPC over Unix socket `0660` or mTLS `:9443`), and `cmd/telemetry-service` (`internal/services/telemetry/`) — execute workflows, host actions, health probes, and alerting against PostgreSQL 18 and strictly separated Cache (LRU) and Queue (AOF `noeviction`) Valkey instances. Cross-module wiring happens exclusively through narrow consumer-defined interfaces in `cmd/panel-server/wire.go` and post-commit domain events.

**Tech Stack:** Go `>= 1.24` (host `go1.27.5`), `github.com/jackc/pgx/v5`, `github.com/redis/go-redis/v9` (Valkey 9.2 compatible), `google.golang.org/grpc`, `google.golang.org/protobuf`, `golang.org/x/crypto/argon2`, `protoc` (`libprotoc 37.0`), PostgreSQL 18, Valkey 9.2.

**Spec:** [2026-12-29-hosting-panel-design.md](file:///home/touhid/Documents/projects/hosting-panel/docs/superpowers/specs/2026-12-29-hosting-panel-design.md)

## Global Constraints

- Go module path: `github.com/hosting-panel/hosting-panel`; minimum Go version floor `go 1.24`; all Go test suites MUST pass under `go test -race ./...`.
- Modular Monolith & Service boundary law: `internal/modules/<A>` MUST NEVER import `internal/modules/<B>/repo`, `internal/modules/<B>/http`, `internal/agent/...`, or `internal/services/...`, and `internal/platform/...` MUST NEVER import `internal/modules/...`, `internal/services/...`, or `internal/agent/...`, nor join another module's PostgreSQL tables (`identity_*`, `tenancy_*`, `nodes_*`, `runtimes_*`, `apps_*`, `workflows_*` / `deployments_*`, `telemetry_*`); enforced by `tests/arch/boundaries_test.go`.
- Zero raw shell concatenation (`sh -c ...`) anywhere in Control Plane or Node Agent; every host command executes via argv slice (`exec.CommandContext`).
- Dual Valkey isolation: `CACHE_REDIS_URL` (`allkeys-lru`, `--save "" --appendonly no`) MUST NOT equal `QUEUE_REDIS_URL` (`noeviction`, `--appendonly yes`); startup fails fast if equal or misconfigured.
- Two-tier immutable cache: L1 (`15s–60s`) zero-copy immutable snapshots + L2 (`5m–24h`) Cache Valkey, `CachedBox[T]` negative caching (`15s–60s` miss TTL), 128-stripe `SingleFlightCache` with lock-free `ProbeOnly`, L1-only (`DisableL2`) + Pub/Sub for `runtimes:catalog:v1:matrix`, post-commit `UnitOfWork` eviction + Valkey Pub/Sub L1 sync ignoring self `CacheInstanceId`, deterministic `:v1:` versioned keys.
- Strict `Cache-Control: no-store, max-age=0` + `Pragma: no-cache` on `/api/v1/auth/*`, `/api/v1/apps/{id}/secrets`, `/api/v1/apps/{id}/process/status`, live log/deployment streams, and `/api/v1/alerts/active`.
- Linux isolation invariants: dedicated `app_<short_id>` UID/GID, `0750` app/release/shared/logs dirs, `0640` `root:app_<short_id>` `/etc/platform/secrets/<app_id>.env`, atomic symlink flip via `rename(2)`, kernel `flock(2)` locks, hardened `systemd` unit directives (`Restart=on-failure`, `RestartSec=3s`, `StartLimitIntervalSec=60`, `StartLimitBurst=5`, `OOMPolicy=kill`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`, `ProtectKernelTunables=true`, `ProtectControlGroups=true`, `RestrictSUIDSGID=true`, `CapabilityBoundingSet=`).
- Hierarchical 4-scope composable RBAC (`global`, `zone_cascade`, `zone_only`, `subzone_only`) + hard quota reservation (`sum(subzone.quota) + direct_zone_apps <= zone.quota`).
- Milestone 1 unit and integration tests MUST run locally without requiring the Docker daemon to be running (using local PostgreSQL + ephemeral `valkey-server` processes and local Unix-socket `node-agent` in temp rootfs dirs). Milestones 2–4 receive separate dedicated plans after Milestone 1 passes verification.

## Review Focus

1. **Cross-scope IDOR & existence enumeration (`zone_only` vs `subzone_only`):** A user with `zone_only(Z)` requesting a child Subzone app, or a `subzone_only(Z, S1)` user requesting a Zone direct app or sibling `S2` app, MUST receive `404 Not Found` with zero metadata or cache leakage. *(Pinned in Tasks 6, 8, 9.)*
2. **Pre-commit & rolled-back DB transaction cache pollution:** Mutating `tenancy_role_bindings` or `apps_domains` inside a transaction that subsequently rolls back MUST NOT evict existing cache entries or allow a concurrent reader to cache uncommitted data. *(Pinned in Tasks 2, 6.)*
3. **Config & command injection via domains, env keys, paths, or headers:** Payloads containing `\n`, `;`, `../`, `$(...)`, quotes, or NUL bytes MUST be rejected fail-closed at both Control Plane validators and the `node-agent` gRPC schema validator, never reaching rendered Nginx/`systemd` files or `exec`. *(Pinned in Tasks 3, 4.)*
4. **Deployment lock leak on panic, timeout, or mid-stage failure:** A panic or context cancellation during Stage 4 (Build) or Stage 7 (Boot & Probe) MUST release both the durable Valkey distributed lock and host `flock`, clean up staged directories, and preserve the live `current` symlink. *(Pinned in Tasks 3, 8.)*
5. **Single-Valkey misconfiguration (Cache == Queue violation):** Starting with identical `CACHE_REDIS_URL` and `QUEUE_REDIS_URL` or mismatched eviction policies (`noeviction` on Cache, `allkeys-lru` on Queue) MUST fail fast at startup with an explicit error. *(Pinned in Tasks 1, 2.)*

## Swarm Parallelization Map

| Wave | Tasks | Disjoint Owned Paths | Concurrency |
|---|---|---|---|
| **Wave 1** | Task 1 | `go.mod`, `Makefile`, `.gitignore`, `docker-compose.dev.yml`, `proto/`, `gen/`, `internal/platform/{config,crypto,storage,httpkit,eventbus}`, `tests/arch/` | Sequential foundation |
| **Wave 2** | Task 2, Task 3 | **T2:** `migrations/`, `internal/platform/{db,cache,queue}` · **T3:** `internal/agent/{exec,linux,systemd,cgroups,nginx,reconcile}`, `tests/golden/` | 2 parallel workers + verifier |
| **Wave 3** | Task 4, Task 5, Task 6 | **T4:** `internal/agent/server/`, `cmd/node-agent/` · **T5:** `internal/modules/identity/` · **T6:** `internal/modules/tenancy/` | 3 parallel workers + verifier |
| **Wave 4** | Task 7, Task 8 | **T7:** `internal/modules/{nodes,runtimes}/`, `tests/conformance/` · **T8:** `internal/modules/{applications,workflows}/`, `internal/services/{orchestrator,telemetry}/`, `cmd/{orchestrator,telemetry-service}/` | 2 parallel workers + verifier |
| **Wave 5** | Task 9 | `cmd/panel-server/`, `tests/integration/milestone1/` | Final integration + verifier |

---

### Task 1: Go Workspace, Protobuf Agent Contract, Shared Kernel Primitives & Architecture Boundary Gate

**Files:**
- Create: `go.mod`, `Makefile`, `.gitignore`, `docker-compose.dev.yml`
- Create: `proto/agent/v1/agent.proto`, `gen/agent/v1/agent.pb.go`, `gen/agent/v1/agent_grpc.pb.go`
- Create: `internal/platform/config/config.go`, `internal/platform/config/config_test.go`
- Create: `internal/platform/crypto/crypto.go`, `internal/platform/crypto/crypto_test.go`
- Create: `internal/platform/storage/blobstore.go`, `internal/platform/storage/blobstore_test.go`
- Create: `internal/platform/httpkit/httpkit.go`, `internal/platform/httpkit/httpkit_test.go`
- Create: `internal/platform/eventbus/eventbus.go`, `internal/platform/eventbus/eventbus_test.go`
- Create: `tests/arch/boundaries_test.go`

**Interfaces:**
- Consumes: none (foundation layer).
- Produces:
  - `proto/agent/v1.NodeAgentService` (`GetHostInfo`, `EnsureAppUser`, `StageRelease`, `RunBuild` server-streaming, `WriteSecretsFile`, `ApplyServiceUnit`, `StageAndValidateNginx`, `AtomicCutover`, `ManageProcess`, `RunHealthProbe`, `GetMetrics`, `StreamLogs` server-streaming, `CheckDrift`)
  - `config.Config` & `config.Load() (Config, error)` (rejects `CacheRedisURL == QueueRedisURL` or empty master KEK)
  - `crypto.HashPassword(pw string) (string, error)`, `crypto.VerifyPassword(pw, encoded string) (bool, error)`, `crypto.Encryptor` (`Encrypt(plaintext []byte) ([]byte, error)`, `Decrypt(ciphertext []byte) ([]byte, error)`), `crypto.VerifySHA256(r io.Reader, expectedHex string) error`, `crypto.GPGVerifier` interface
  - `storage.BlobStore` interface (`Put(ctx, key string, r io.Reader) (BlobMeta, error)`, `Open(ctx, key string) (io.ReadCloser, error)`, `Delete(ctx, key string) error`) + `storage.NewLocalFSBlobStore(rootDir string) (*LocalFSBlobStore, error)`
  - `httpkit.Principal{UserID, Email string; TokenScopes []string}`, `httpkit.WithPrincipal`/`httpkit.PrincipalFromContext`, `httpkit.NoStoreMiddleware`, `httpkit.WriteProblem(w, status, title, detail)`, `httpkit.WriteJSON(w, status, v)`
  - `eventbus.Event` interface (`EventName() string`), `eventbus.Bus` (`Subscribe(name string, fn HandlerFunc)`, `Publish(ctx context.Context, evt Event) error`)

- [ ] **Step 1: Initialize Go module, tooling files, and `proto/agent/v1/agent.proto`**
  - Create `go.mod` (`module github.com/hosting-panel/hosting-panel`, `go 1.24`), `.gitignore` (include `.worktrees/`, `bin/`, `*.out`, `.env`), `Makefile` (targets: `proto`, `test`, `test-race`, `lint`, `build` building all 4 binaries `panel-server`, `orchestrator`, `node-agent`, `telemetry-service`), and `docker-compose.dev.yml` (PostgreSQL 18 + `valkey-cache` with `--maxmemory-policy allkeys-lru --save "" --appendonly no` + `valkey-queue` with `--maxmemory-policy noeviction --appendonly yes`).
  - Write `proto/agent/v1/agent.proto` defining `NodeAgentService` with all 13 typed RPCs and explicit request/response messages (including `BuildLogChunk`, `LogChunk`, `DriftItem`, `CgroupLimits`, `HardeningOptions`, `UpstreamTarget`).
  - Generate Go bindings into `gen/agent/v1/` using `protoc` (`libprotoc 37.0`) + `protoc-gen-go` + `protoc-gen-go-grpc`.

- [ ] **Step 2: Write failing unit tests for shared kernel packages & architecture boundary gate**
  - `internal/platform/config/config_test.go`:
    - `TestLoadRejectsIdenticalCacheAndQueueRedisURL` (Review Focus #5): asserts `config.Load()` returns error containing `"CACHE_REDIS_URL and QUEUE_REDIS_URL must be distinct"` when both point to `redis://127.0.0.1:6379/0`.
    - `TestLoadValidatesMasterKEKLength`: asserts 32-byte base64 key succeeds and shorter key fails.
  - `internal/platform/crypto/crypto_test.go`:
    - `TestArgon2idHashAndVerify`: asserts valid password returns `true`, wrong password returns `false`, tampered hash returns error.
    - `TestAES256GCMEnvelopeRoundTrip`: asserts encrypt produces distinct nonces per call, decrypt recovers plaintext, tampered ciphertext fails auth tag.
    - `TestVerifySHA256`: asserts matching digest returns `nil` and mismatched digest returns error.
  - `internal/platform/storage/blobstore_test.go`:
    - `TestLocalFSBlobStoreRoundTripAndRejectsTraversal`: asserts `Put`/`Open`/`Delete` succeed and key `"../../etc/passwd"` returns `ErrInvalidKey`.
  - `internal/platform/httpkit/httpkit_test.go`:
    - `TestNoStoreMiddlewareSetsStrictHeaders`: asserts `Cache-Control: no-store, max-age=0` and `Pragma: no-cache`.
    - `TestWriteProblemRFC9457`: asserts `Content-Type: application/problem+json` and JSON fields `type`, `title`, `status`, `detail`.
  - `internal/platform/eventbus/eventbus_test.go`:
    - `TestBusDispatchesToSubscribersByName`: asserts multiple subscribers receive published event and non-matching subscribers do not.
  - `tests/arch/boundaries_test.go`:
    - `TestModularMonolithImportBoundaries`: runs `go list -json ./internal/...` and fails if any package in `internal/modules/<A>` imports `internal/modules/<B>/repo`, `internal/modules/<B>/http`, `internal/agent/...`, or `internal/services/...`, or if `internal/platform/...` imports `internal/modules/...`, `internal/services/...`, or `internal/agent/...`.

- [ ] **Step 3: Run tests to verify failure**
  - Run: `go test ./internal/platform/... ./tests/arch/...`
  - Expected: FAIL with undefined packages/symbols.

- [ ] **Step 4: Implement `config`, `crypto`, `storage`, `httpkit`, and `eventbus`**
  - Implement all signatures listed in **Interfaces** above:
    - `config.Load()` normalizes Redis URLs (`host:port`) before comparing so `localhost:6379` and `127.0.0.1:6379` are caught as identical.
    - `crypto` uses Argon2id (`time=3, memory=64*1024, threads=4, keyLen=32`) and AES-256-GCM with 12-byte random nonce prepended to ciphertext.
    - `storage.LocalFSBlobStore` validates keys against `^[a-zA-Z0-9._/-]+$` with no `..` segment and writes atomically via temp file + `os.Rename`.

- [ ] **Step 5: Run tests with race detector to verify pass**
  - Run: `go test -race -v ./internal/platform/... ./tests/arch/... ./gen/...`
  - Expected: PASS (0 failures, 0 race warnings).

- [ ] **Step 6: Commit**
  - Run: `git add go.mod go.sum Makefile .gitignore docker-compose.dev.yml proto gen internal/platform tests/arch && git commit -m "feat(platform): add Go workspace, agent proto contract, shared kernel, and boundary gate"`

---

### Task 2: PostgreSQL Migrations, Post-Commit Unit-of-Work, Two-Tier Immutable Cache & Durable Queue

**Files:**
- Create: `migrations/0001_initial_schema.sql`, `migrations/embed.go`
- Create: `internal/platform/db/db.go`, `internal/platform/db/uow.go`, `internal/platform/db/uow_test.go`
- Create: `internal/platform/cache/cache.go`, `internal/platform/cache/singleflight.go`, `internal/platform/cache/invalidator.go`, `internal/platform/cache/cache_test.go`
- Create: `internal/platform/queue/queue.go`, `internal/platform/queue/locker.go`, `internal/platform/queue/queue_test.go`

**Interfaces:**
- Consumes: `config.Config`, `eventbus.Bus`, `eventbus.Event`.
- Produces:
  - `db.OpenPool(ctx, dsn string) (*pgxpool.Pool, error)` & `db.RunMigrations(ctx, pool *pgxpool.Pool) error`
  - `db.TxManager` interface (`RunInTx(ctx context.Context, fn func(ctx context.Context, uow *db.UnitOfWork) error) error`)
  - `db.UnitOfWork` (`Tx() pgx.Tx`, `DeferEvict(keys []string, tags []string)`, `DeferEvent(evt eventbus.Event)`) — executes deferred evictions via `cache.Invalidator` and events via `eventbus.Bus` **strictly after `tx.Commit()` succeeds**; discards on rollback/error.
  - `cache.CachedBox[T any]{ Found bool; Value T }` (value-immutable wrapper)
  - `cache.EntryOptions{ L1TTL, L2TTL, MissTTL time.Duration; DisableL2 bool; Tags []string }`
  - `cache.TwoTierCache` (`ProbeOnly[T]`, `GetOrLoad[T]` via 128-stripe `SingleFlightCache`, `DeleteLocal(keys, tags []string)`, `InstanceID() string`)
  - `cache.Invalidator` interface (`Evict(ctx context.Context, keys []string, tags []string) error`, `StartSubscriber(ctx context.Context) error`)
  - `queue.VerifyValkeyPolicy(ctx, client *redis.Client, expectedPolicy string) error`
  - `queue.DistributedLocker` interface (`Acquire(ctx context.Context, key string, ttl time.Duration) (LockLease, error)`) where `LockLease` has `Release(ctx context.Context) error` (Lua compare-and-delete token check) and `Extend(ctx context.Context, ttl time.Duration) error`
  - `queue.DurableQueue` interface (`Enqueue(ctx, stream string, payload []byte) (string, error)`, `Consume(...)`)

- [ ] **Step 1: Write `migrations/0001_initial_schema.sql`**
  - Define module-prefixed tables: `identity_users`, `identity_sessions`, `identity_api_tokens`, `identity_audit_logs`, `tenancy_zones`, `tenancy_subzones`, `tenancy_role_bindings`, `nodes_hosts`, `nodes_drift_reports`, `runtimes_installed`, `runtimes_compatibility_matrix`, `apps_applications`, `apps_domains`, `apps_secrets`, `apps_db_engines`, `apps_db_attachments`, `deployments_releases`, `deployments_records`, `telemetry_probe_results`, `telemetry_alert_rules`.
  - Enforce SQL `CHECK` constraint on `tenancy_role_bindings`:
    ```sql
    CHECK (
      (scope_type = 'global' AND zone_id IS NULL AND subzone_id IS NULL) OR
      (scope_type IN ('zone_cascade', 'zone_only') AND zone_id IS NOT NULL AND subzone_id IS NULL) OR
      (scope_type = 'subzone_only' AND zone_id IS NOT NULL AND subzone_id IS NOT NULL)
    )
    ```

- [ ] **Step 2: Write failing tests for UnitOfWork, TwoTierCache, Pub/Sub sync, and Durable Queue/Locker**
  - `internal/platform/db/uow_test.go`:
    - `TestUnitOfWorkEvictsAndPublishesOnlyAfterCommit` (Review Focus #2): asserts `Invalidator.Evict` and `Bus.Publish` receive `0` calls while inside `fn` and `1` call after `RunInTx` commits.
    - `TestUnitOfWorkDiscardsEvictionsOnRollback` (Review Focus #2): returns an error from `fn` and asserts `Invalidator.Evict` and `Bus.Publish` receive `0` calls.
  - `internal/platform/cache/cache_test.go` (spawns an ephemeral local `valkey-server --port 0 --maxmemory-policy allkeys-lru --save "" --appendonly no`):
    - `TestTwoTierCacheZeroLoaderCallsOnSteadyStateHit`: asserts second `GetOrLoad` invokes DB loader `0` times.
    - `TestCachedBoxNegativeCachingShortMissTTL`: asserts `Found: false` is cached with `MissTTL` (not `L1TTL`/`L2TTL`) and avoids repeated loader calls until `MissTTL` expires.
    - `TestSingleFlight128StripeCoalescesConcurrentMisses`: launches 50 concurrent goroutines for one missing key; asserts DB loader executes **exactly 1 time** and all 50 receive the same snapshot.
    - `TestL1OnlyCatalogSkipsL2Completely`: with `DisableL2: true`, asserts 0 keys written to Valkey L2 while L1 serves hits and Pub/Sub drops L1 on eviction.
    - `TestPubSubL1SyncDropsSiblingReplicaAndIgnoresSelfEcho`: instantiates two `TwoTierCache` instances (distinct `InstanceID`) against the same Valkey; Replica A calls `Invalidator.Evict` -> Replica B's L1 entry is dropped within 200ms while Replica A ignores its own Pub/Sub echo.
  - `internal/platform/queue/queue_test.go` (spawns an ephemeral local `valkey-server --maxmemory-policy noeviction --appendonly yes`):
    - `TestVerifyValkeyPolicyRejectsWrongEvictionPolicy` (Review Focus #5): asserts `VerifyValkeyPolicy` fails when Queue client points to an `allkeys-lru` server or Cache client points to a `noeviction` server.
    - `TestDistributedLockerMutualExclusionAndTokenRelease`: asserts second concurrent `Acquire` fails with `ErrLockHeld`, `Release` frees lock for next caller, and expired lease cannot unlock a newer holder's lock.

- [ ] **Step 3: Run tests to verify failure**
  - Run: `go test ./internal/platform/db/... ./internal/platform/cache/... ./internal/platform/queue/...`
  - Expected: FAIL with undefined packages/symbols.

- [ ] **Step 4: Implement `db`, `cache`, and `queue`**
  - `cache.SingleFlightCache` uses `[128]sync.Mutex` indexed by `fnv1a(key) % 128`, performing lock-free `ProbeOnly` before locking and double-check `ProbeOnly` inside the stripe lock before invoking the loader.
  - `cache.Invalidator` tracks tag-to-key sets in L2 (`tag:<tag>`) and L1 so `Evict(ctx, keys, tags)` removes both direct keys and all keys associated with each tag, then publishes JSON `{instance_id, keys, tags}` to `panel:cache:invalidate:v1`.
  - `queue.VerifyValkeyPolicy` executes `CONFIG GET maxmemory-policy` and fails fast if mismatched.

- [ ] **Step 5: Run tests with race detector to verify pass**
  - Run: `go test -race -v ./internal/platform/db/... ./internal/platform/cache/... ./internal/platform/queue/...`
  - Expected: PASS (0 failures, 0 race warnings).

- [ ] **Step 6: Commit**
  - Run: `git add migrations internal/platform/db internal/platform/cache internal/platform/queue && git commit -m "feat(platform): add SQL migrations, post-commit UnitOfWork, two-tier cache, and durable Valkey queue"`

---

### Task 3: Privileged Node Agent Primitives (`exec`, `linux`, `systemd`, `cgroups`, `nginx`, `reconcile`) & Golden Snapshots

**Files:**
- Create: `internal/agent/exec/runner.go`, `internal/agent/exec/runner_test.go`
- Create: `internal/agent/linux/host.go`, `internal/agent/linux/flock.go`, `internal/agent/linux/selinux.go`, `internal/agent/linux/host_test.go`
- Create: `internal/agent/systemd/backend.go`, `internal/agent/systemd/unit.go`, `internal/agent/systemd/unit_test.go`
- Create: `internal/agent/cgroups/reader.go`, `internal/agent/cgroups/reader_test.go`
- Create: `internal/agent/nginx/manager.go`, `internal/agent/nginx/template.go`, `internal/agent/nginx/manager_test.go`
- Create: `internal/agent/reconcile/drift.go`, `internal/agent/reconcile/drift_test.go`
- Create: `tests/golden/systemd_unit.golden`, `tests/golden/nginx_site.golden`, `tests/golden/golden_test.go`

**Interfaces:**
- Consumes: none from `internal/modules/*`.
- Produces:
  - `exec.Runner` interface (`Run(ctx, spec CmdSpec, sink LogSink) error`) — strictly argv-only; rejects empty binary, relative/traversal binary names, or shell wrapper abuse.
  - `linux.HostManager` (`WriteSecretsAtomic(path string, uid, gid int, env map[string]string) error`, `FlipSymlinkAtomic(linkPath, target string) error`, `EnsureAppDirs(root, appID string, uid, gid int) error`) + `linux.FlockManager` (`Lock(ctx, name string) (func() error, error)`) + `linux.SELinuxAdapter` (Rocky 9 `Enforcing` `semanage`/`restorecon` argv commands behind OS detector) + `linux.QuotaEnforcer` interface (soft accounting default + optional `prjquota` hook).
  - `systemd.IsolationBackend` interface (`RenderUnit(spec UnitSpec) (string, error)`, `ApplyUnit(ctx, spec UnitSpec) error`, `Manage(ctx, unitName, action string) error`, `ClassifyState(active, sub string, restarts int32, burst int32) ProcessStatus`) + `systemd.SystemdNativeBackend`.
  - `cgroups.Reader` (`ReadStats(cgroupDir string) (CgroupStats, error)` parsing `cpu.stat`, `memory.current`, `memory.max`, `memory.events` `oom_kill`).
  - `nginx.Manager` (`RenderSite(spec SiteSpec) (string, error)`, `StageAndValidate(ctx, appID, content string) (string, error)`, `PromoteAndReload(ctx, appID, stagedPath string) error`, `ParseAccessLogLine(line []byte) (AccessLogEntry, error)`).
  - `reconcile.DriftDetector` (`Check(ctx, desired []ManagedAsset) ([]DriftItem, error)`).

- [ ] **Step 1: Write failing unit & golden-file snapshot tests**
  - `internal/agent/linux/host_test.go`:
    - `TestWriteSecretsAtomicPermissionsAndNoPartialWrite`: writes env file in `t.TempDir()`, asserts mode `0640`, sorted `KEY=VALUE`, and rejects env keys containing `\n`, `=`, or `$(...)` (Review Focus #3).
    - `TestFlipSymlinkAtomicSwapsTarget`: creates `v1` and `v2` dirs, flips `current` from `v1` to `v2` via `rename(2)`, asserts `os.Readlink` equals `v2` with zero gap.
    - `TestFlockMutualExclusionAndRelease` (Review Focus #4): acquires lock in goroutine 1, verifies non-blocking/timed contention in goroutine 2, releases lock (including via `defer` after simulated panic), verifies goroutine 2 acquires immediately.
  - `tests/golden/golden_test.go`:
    - `TestSystemdUnitMatchesGolden`: renders `SystemdNativeBackend` unit and asserts exact match with `tests/golden/systemd_unit.golden` containing EVERY mandatory directive (`User=app_a1b2c3`, `Group=app_a1b2c3`, `CPUQuota=100%`, `MemoryHigh=450M`, `MemoryMax=512M`, `TasksMax=128`, `OOMPolicy=kill`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`, `ProtectKernelTunables=true`, `ProtectControlGroups=true`, `RestrictSUIDSGID=true`, `CapabilityBoundingSet=`, `Restart=on-failure`, `RestartSec=3s`, `StartLimitIntervalSec=60`, `StartLimitBurst=5`).
    - `TestNginxSiteMatchesGoldenAndRejectsInjection` (Review Focus #3): verifies golden match against `tests/golden/nginx_site.golden` (including WebSocket `Upgrade`/`Connection` and `X-Forwarded-Proto`) AND fuzzes malicious domains/headers (`evil.com;\nreturn 200;`, `../etc/shadow`, `\x00`) asserting error return.
  - `internal/agent/cgroups/reader_test.go`:
    - `TestReadStatsParsesCgroupsV2Files`: writes synthetic `cpu.stat`, `memory.current`, `memory.max`, `memory.events` (`oom_kill 2`) in `t.TempDir()`, asserts exact parsed metrics.
  - `internal/agent/reconcile/drift_test.go`:
    - `TestDriftDetectorFlagsChecksumAndModeTampering`: writes a managed file with expected SHA-256 and `0640`, mutates file content and permissions (`0644`), asserts `DriftDetector.Check` reports both `CHECKSUM_MISMATCH` and `PERMISSION_DRIFT`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/agent/... ./tests/golden/...`
  - Expected: FAIL with undefined packages/symbols.

- [ ] **Step 3: Implement all 6 Node Agent primitive packages & golden files**
  - Ensure `nginx.Manager` validates staged configs via `nginx -t -c <staged_wrapper>` using `exec.Runner` (argv slice) and never touches live `/etc/nginx/conf.d/platform-managed/<app_id>.conf` when validation fails.
  - Ensure `systemd.ClassifyState` returns `CRASH_LOOP_BACKOFF` when `restarts >= StartLimitBurst` and state is failed/activating.

- [ ] **Step 4: Run tests with race detector to verify pass**
  - Run: `go test -race -v ./internal/agent/... ./tests/golden/...`
  - Expected: PASS (0 failures, 0 race warnings).

- [ ] **Step 5: Commit**
  - Run: `git add internal/agent/exec internal/agent/linux internal/agent/systemd internal/agent/cgroups internal/agent/nginx internal/agent/reconcile tests/golden && git commit -m "feat(agent): add Linux isolation, systemd, cgroups v2, Nginx, flock, and drift primitives"`

---

### Task 4: Node Agent gRPC Server, Schema Validator & `cmd/node-agent` Binary

**Files:**
- Create: `internal/agent/server/validator.go`, `internal/agent/server/server.go`, `internal/agent/server/server_test.go`
- Create: `cmd/node-agent/main.go`

**Interfaces:**
- Consumes: `gen/agent/v1`, `internal/agent/{exec,linux,systemd,cgroups,nginx,reconcile}`.
- Produces:
  - `server.New(deps Dependencies) *server.AgentServer` implementing `agentv1.NodeAgentServiceServer`
  - `server.ListenAndServe(ctx context.Context, cfg ServerConfig, srv *server.AgentServer) error` supporting Unix socket (`unix:///run/hosting-panel/agent.sock`, `0660`) and mTLS TCP (`:9443`, `tls.RequireAndVerifyClientCert`).
  - Compilable binary `cmd/node-agent`.

- [ ] **Step 1: Write failing gRPC server & validation tests**
  - `internal/agent/server/server_test.go`:
    - `TestValidatorRejectsMaliciousInputs` (Review Focus #3): table test covering invalid `app_id` (`../root`, `app;rm`), domain injection (`a.com\nlisten 80`), env key injection (`FOO;BAR`, `PATH=x\nY=z`), out-of-range port (`80`, `70000`), and zero/negative cgroup `MemoryMax`; asserts `codes.InvalidArgument` on every case.
    - `TestUnixSocketGRPCRoundTripAndStreamingBuild`: starts `AgentServer` on `filepath.Join(t.TempDir(), "agent.sock")`, asserts socket mode `0660`, calls `GetHostInfo`, `WriteSecretsFile`, `AtomicCutover`, and server-streaming `RunBuild`, verifying streamed stdout chunks arrive in order.
    - `TestMTLSRejectsUnauthenticatedClient`: starts `AgentServer` on ephemeral TCP port with self-signed CA + server cert, verifies client without valid CA-signed cert is rejected at TLS handshake and client with valid cert succeeds on `GetHostInfo`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/agent/server/... ./cmd/node-agent/...`
  - Expected: FAIL with undefined packages/symbols.

- [ ] **Step 3: Implement `internal/agent/server` and `cmd/node-agent/main.go`**
  - Implement strict regex/allowlist validation in `validator.go` (`app_id`: `^[a-z0-9][a-z0-9_-]{2,31}$`, managed port pool `10000–60000`, env key `^[A-Z_][A-Z0-9_]*$`, domain RFC 1123 with optional leading `*.`).
  - Implement all 13 RPC handlers delegating to Task 3 primitives, plus `cmd/node-agent/main.go` with signal-driven graceful shutdown.

- [ ] **Step 4: Run tests and build binary to verify pass**
  - Run: `go test -race -v ./internal/agent/server/... && go build ./cmd/node-agent`
  - Expected: PASS and clean binary compilation.

- [ ] **Step 5: Commit**
  - Run: `git add internal/agent/server cmd/node-agent && git commit -m "feat(agent): add schema-validated gRPC server and node-agent binary"`

---

### Task 5: `identity` Module (Users, No-Store Sessions, CSRF, Scoped API Tokens & Audit Log)

**Files:**
- Create: `internal/modules/identity/types.go`, `internal/modules/identity/service.go`
- Create: `internal/modules/identity/repo/repo.go`
- Create: `internal/modules/identity/http/handlers.go`, `internal/modules/identity/http/middleware.go`
- Create: `internal/modules/identity/service_test.go`, `internal/modules/identity/http/handlers_test.go`

**Interfaces:**
- Consumes: `db.TxManager`, `crypto` (Argon2id), `httpkit` (`Principal`, `NoStoreMiddleware`, `WriteProblem`).
- Produces:
  - `identity.Service` (`CreateUser`, `AuthenticatePassword`, `CreateSession`, `ValidateSession`, `RevokeSession`, `CreateAPIToken`, `ValidateAPIToken`, `RecordAudit`, `ListAuditLogs`)
  - `identityhttp.AuthMiddleware(svc identity.Service)` (resolves session cookie or Bearer API token into `httpkit.Principal`; sets `Cache-Control: no-store` on auth paths; enforces CSRF token on cookie-authenticated state-changing requests)
  - `identityhttp.RegisterRoutes(mux, svc)` (`/api/v1/auth/login`, `/logout`, `/session`, `/csrf`, `/tokens`, `/audit`)

- [ ] **Step 1: Write failing unit & HTTP tests**
  - `internal/modules/identity/service_test.go`:
    - `TestPasswordLoginSessionLifecycleAndRevocation`: creates user, verifies Argon2id login, validates active session, revokes session, asserts revoked session fails validation.
    - `TestScopedAPITokenHashedAtRestAndValidated`: asserts raw token returned once on create, DB stores SHA-256 hash only, valid Bearer authenticates, revoked token fails.
  - `internal/modules/identity/http/handlers_test.go`:
    - `TestAllAuthEndpointsEmitNoStoreHeaders`: hits `/api/v1/auth/session`, `/login`, `/logout`, `/csrf`, `/tokens` and asserts `Cache-Control: no-store, max-age=0` on every response.
    - `TestCSRFRequiredForCookieMutationsBypassedForBearerToken`: asserts cookie `POST` without `X-CSRF-Token` returns `403`, with matching token succeeds, and Bearer `POST` succeeds without CSRF header.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/modules/identity/...`
  - Expected: FAIL with undefined packages/symbols.

- [ ] **Step 3: Implement `internal/modules/identity`**
  - Implement immutable DTOs, repository over `identity_*` tables only, Argon2id/session/token/audit service, and `no-store` HTTP handlers + middleware.

- [ ] **Step 4: Run tests with race detector & boundary check**
  - Run: `go test -race -v ./internal/modules/identity/... ./tests/arch/...`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - Run: `git add internal/modules/identity && git commit -m "feat(identity): add auth sessions, CSRF, scoped API tokens, and audit log module"`

---

### Task 6: `tenancy` Module (Zones, Subzones, 4-Scope Composable RBAC & Hard Quota Reservation)

**Files:**
- Create: `internal/modules/tenancy/types.go`, `internal/modules/tenancy/authorizer.go`, `internal/modules/tenancy/service.go`
- Create: `internal/modules/tenancy/repo/repo.go`
- Create: `internal/modules/tenancy/http/handlers.go`
- Create: `internal/modules/tenancy/authorizer_test.go`, `internal/modules/tenancy/service_test.go`

**Interfaces:**
- Consumes: `db.TxManager`, `cache.TwoTierCache`, `httpkit.Principal`.
- Produces:
  - `tenancy.ScopeType` (`ScopeGlobal`, `ScopeZoneCascade`, `ScopeZoneOnly`, `ScopeSubzoneOnly`)
  - `tenancy.Role` (`RoleGlobalAdmin`, `RoleGlobalAuditor`, `RoleOwner`, `RoleOperator`, `RoleViewer`)
  - `tenancy.AuthzSnapshot` (deeply immutable struct: `UserID string`, `IsGlobalAdmin bool`, read-only binding slice)
  - `tenancy.Authorizer` interface:
    - `ResolveSnapshot(ctx context.Context, userID string) (AuthzSnapshot, error)` — cached under `tenancy:grants:v1:user:{userId}` (`L1=30s`, `L2=15m`, `Miss=30s`, `SingleFlight` + `CachedBox`)
    - `CanAccess(snap AuthzSnapshot, perm Permission, zoneID string, subzoneID *string) bool`
    - `SQLScopeFilter(snap AuthzSnapshot) ScopeFilter` (produces explicit allowed `(zone_id, subzone_id)` predicates for fail-closed SQL queries)
  - `tenancy.QuotaChecker` interface (`ReserveDirectZoneAllocation`, `VerifyDomainAllowed(ctx, zoneID string, subzoneID *string, fqdn string) error`)
  - `tenancy.Service` (Zone CRUD, Subzone CRUD with hard quota reservation + domain-subset validation, RoleBinding CRUD with post-commit eviction of `tenancy:grants:v1:user:{uid}`, `tenancy:zone:v1:{zid}`, `tenancy:subzone:v1:{sid}`)

- [ ] **Step 1: Write failing RBAC truth-table, quota reservation, and cache invalidation tests**
  - `internal/modules/tenancy/authorizer_test.go`:
    - `TestFourScopeRBACTruthTable` (Review Focus #1): exhaustive matrix verifying:
      - `global` (`global_admin`) -> allows all Zones, Subzones, and `runtimes:manage`/`nodes:manage`.
      - `zone_cascade(Z)` -> allows Zone `Z` direct (`subzoneID == nil`) AND any Subzone `S` in `Z`; denies Zone `Z2` and `nodes:manage`.
      - `zone_only(Z)` -> allows Zone `Z` direct (`subzoneID == nil`); **strictly denies** child Subzone `S1` in `Z`.
      - `subzone_only(Z, S1)` -> allows `S1`; **strictly denies** Zone `Z` direct (`subzoneID == nil`) AND sibling `S2`.
      - Composable `zone_only(Z)` + `subzone_only(Z, S1)` -> allows Zone `Z` direct AND `S1`; **strictly denies** `S2`.
  - `internal/modules/tenancy/service_test.go`:
    - `TestHardQuotaReservationRejectsSubzoneExceedingParentZone`: Zone `Z` has `memory_mb=1024`; Subzone `S1` reserves `700`; creating Subzone `S2` with `400` fails with `ErrQuotaExceeded`; creating `S2` with `324` succeeds.
    - `TestSubzoneDomainMustBeSubsetOfParentZone`: Zone allows `acme.com`; Subzone `app.acme.com` succeeds; Subzone `evil.org` fails with `ErrDomainOutOfScope`.
    - `TestRoleBindingCommitEvictsCacheAndRollbackDoesNot` (Review Focus #2): asserts steady-state `ResolveSnapshot` makes `0` repo calls on hit; granting a binding commits and invalidates `tenancy:grants:v1:user:{uid}`; a failed/rolled-back transaction leaves existing cache untouched.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/modules/tenancy/...`
  - Expected: FAIL with undefined packages/symbols.

- [ ] **Step 3: Implement `internal/modules/tenancy`**
  - Implement immutable `AuthzSnapshot`, `Authorizer`, hard-reservation transactional Subzone/Zone CRUD (locking the parent `tenancy_zones` row `FOR UPDATE` during Subzone quota mutation so concurrent Subzone creations cannot breach parent quota), and HTTP routes (`/api/v1/zones`, `/api/v1/zones/{id}/subzones`, `/api/v1/role-bindings`).

- [ ] **Step 4: Run tests with race detector & boundary check**
  - Run: `go test -race -v ./internal/modules/tenancy/... ./tests/arch/...`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - Run: `git add internal/modules/tenancy && git commit -m "feat(tenancy): add 4-scope composable Zone/Subzone RBAC and hard quota reservation"`

---

### Task 7: `nodes` & `runtimes` Core Modules + `RuntimeProvider` Conformance Harness

**Files:**
- Create: `internal/modules/nodes/types.go`, `internal/modules/nodes/service.go`, `internal/modules/nodes/client.go`, `internal/modules/nodes/repo/repo.go`, `internal/modules/nodes/http/handlers.go`, `internal/modules/nodes/service_test.go`
- Create: `internal/modules/runtimes/provider.go`, `internal/modules/runtimes/registry.go`, `internal/modules/runtimes/service.go`, `internal/modules/runtimes/repo/repo.go`, `internal/modules/runtimes/http/handlers.go`, `internal/modules/runtimes/service_test.go`
- Create: `tests/conformance/provider_conformance.go`, `tests/conformance/fixture_provider_test.go`

**Interfaces:**
- Consumes: `db.TxManager`, `cache.TwoTierCache`, `queue.DistributedLocker`, `gen/agent/v1`, narrow `tenancy.Authorizer`, narrow `runtimes.RuntimeUsageCounter` (`CountDependentApps(ctx, nodeID, providerID, version string) ([]string, error)`).
- Produces:
  - `nodes.NodeRole` (`RoleBuild`, `RoleRuntime`, `RoleBoth`), `nodes.AgentDialer` interface (`Dial(ctx, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error)`), `nodes.NodeLookup` interface (`GetNode(ctx, nodeID string) (NodeInfo, error)`), `nodes.Service` (enrollment with internal CA mTLS cert minting, heartbeats, drift recording).
  - `runtimes.RuntimeProvider` Go interface matching Design Doc §7.1 verbatim (all 16 methods across Lifecycle, Provisioning/Validation, Operations/Observability).
  - `runtimes.Registry` (`Register(p RuntimeProvider)`, `Get(id ProviderID) (RuntimeProvider, error)`, `All() []RuntimeProvider`).
  - `runtimes.Service` (`GetCompatibilityMatrix` cached **L1-only + Pub/Sub** under `runtimes:catalog:v1:matrix`, `ListInstalledVersions` cached L1+L2 under `runtimes:installed:v1:node:{nodeId}`, `UninstallVersion` enforcing reference counting when `Force == false`).
  - `conformance.RunProviderContractSuite(t *testing.T, p runtimes.RuntimeProvider)` reusable harness for all 7 Milestone 2 providers.

- [ ] **Step 1: Write failing tests for `nodes`, `runtimes`, and the conformance harness**
  - `internal/modules/nodes/service_test.go`:
    - `TestEnrollNodeMintsMTLSCertAndEnforcesGlobalAdmin`: asserts `global_admin` succeeds and returns CA-signed leaf cert, while `zone_cascade` user receives `ErrForbidden`.
    - `TestRecordDriftStoresAndListsManagedDrift`: asserts `nodes_drift_reports` persists tampered asset reports.
  - `internal/modules/runtimes/service_test.go`:
    - `TestUninstallVersionBlocksWhenActiveOrPausedAppDependsOnIt`: stubs `RuntimeUsageCounter` returning `["app_1"]`, asserts `UninstallVersion(..., Force: false)` returns `ErrRuntimeInUse` naming `"app_1"` and never calls provider uninstall; when counter returns empty, succeeds and evicts `runtimes:installed:v1:node:{nodeId}` post-commit.
    - `TestCompatibilityMatrixUsesL1OnlyZeroL2Hops`: asserts `GetCompatibilityMatrix` populates L1 with `DisableL2: true` and performs `0` L2 Valkey commands on steady-state reads.
  - `tests/conformance/fixture_provider_test.go`:
    - `TestFixtureProviderPassesContractConformanceSuite`: exercises `conformance.RunProviderContractSuite` against a minimal test fixture provider verifying ID validity, semver sorting, compatibility reporting, and typed error contracts.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/modules/nodes/... ./internal/modules/runtimes/... ./tests/conformance/...`
  - Expected: FAIL with undefined packages/symbols.

- [ ] **Step 3: Implement `nodes`, `runtimes`, and `tests/conformance`**
  - Implement all interfaces above; keep `nodes` and `runtimes` decoupled from `applications` via the narrow `RuntimeUsageCounter` interface wired in Task 9.

- [ ] **Step 4: Run tests with race detector & boundary check**
  - Run: `go test -race -v ./internal/modules/nodes/... ./internal/modules/runtimes/... ./tests/conformance/... ./tests/arch/...`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - Run: `git add internal/modules/nodes internal/modules/runtimes tests/conformance && git commit -m "feat(nodes,runtimes): add node enrollment, RuntimeProvider contract, ref-counting, and conformance harness"`

---

### Task 8: `applications` & `deployments` Modules (Scoped AppSpecs, Encrypted Secrets, Preflight & 9-Stage State Machine)

**Files:**
- Create: `internal/modules/applications/types.go`, `internal/modules/applications/service.go`, `internal/modules/applications/preflight.go`, `internal/modules/applications/repo/repo.go`, `internal/modules/applications/http/handlers.go`, `internal/modules/applications/service_test.go`
- Create: `internal/modules/deployments/types.go`, `internal/modules/deployments/engine.go`, `internal/modules/deployments/repo/repo.go`, `internal/modules/deployments/http/handlers.go`, `internal/modules/deployments/engine_test.go`

**Interfaces:**
- Consumes: `db.TxManager`, `cache.TwoTierCache`, `queue.DistributedLocker`, `crypto.Encryptor`, `storage.BlobStore`, `gen/agent/v1`, `tenancy.Authorizer`, `tenancy.QuotaChecker`, plus narrow consumer-defined interfaces (`applications.NodeLookup`, `applications.RuntimeCatalog`, `deployments.AgentDialer`, `deployments.ProviderLookup`) wired to Task 7's `nodes` & `runtimes` concrete implementations in Task 9 (`cmd/panel-server/wire.go`) so Tasks 7 & 8 compile and test in parallel with zero coupling.
- Produces:
  - `applications.Service` (scoped CRUD over `apps_*` tables, `ResolveByDomain` cached `apps:domain:v1:{fqdn}`, `GetAppSpec` cached `apps:spec:v1:{id}`, `SetSecrets`/`GetDecryptedSecrets` with AES-256-GCM + strictly `no-store` HTTP endpoint, `RegisterDBEngine`/`AttachDB`, `RunPreflight`, `CountDependentApps` implementing `runtimes.RuntimeUsageCounter`).
  - `deployments.Engine` (`Deploy(ctx, req DeployRequest) (DeploymentRecord, error)`, `Rollback(ctx, appID, targetReleaseID string) (DeploymentRecord, error)`) implementing all 9 stages (`LOCK_VALIDATE` → `PREPARE_RELEASE` → `ACQUIRE_ARTIFACT` → `BUILD` → `STAGE_SECRETS` → `PROVISION_STAGE` → `BOOT_PROBE` → `ATOMIC_CUTOVER` → `POST_DEPLOY_PRUNE`), supporting `build_node_id != target_node_id` via `BlobStore`, retaining last 5 releases, and emitting post-commit invalidation of `apps:spec:v1:{appId}`.

- [ ] **Step 1: Write failing tests for scoped AppSpecs, secrets `no-store`, preflight, and exhaustive 9-stage Deployment Engine**
  - `internal/modules/applications/service_test.go`:
    - `TestScopedAppAccessReturns404ForUnauthorizedZoneOrSubzone` (Review Focus #1): creates direct Zone app and Subzone `S1`/`S2` apps; asserts `zone_only(Z)` sees direct app only and gets `ErrNotFound` (`404`) for `S1`; asserts `subzone_only(Z, S1)` gets `ErrNotFound` (`404`) for direct app and `S2`.
    - `TestSecretsEncryptedAtRestMaskedByDefaultAndNoStore`: asserts DB ciphertext != plaintext, default list returns masked values (`********`), and `GET /api/v1/apps/{id}/secrets` emits `Cache-Control: no-store, max-age=0`.
    - `TestAppSpecAndDomainCacheHitAndPostCommitEviction`: asserts `0` repo calls on cache hit and immediate eviction after domain update commit.
  - `internal/modules/deployments/engine_test.go`:
    - `TestDeploymentEngineHappyPathAll9StagesAndRetentionPrune`: deploys 6 releases, asserts exact 9-stage transition order and that releases 2..6 are retained while release 1 is pruned.
    - `TestDeploymentEngineRollbackOnEveryFailureStage`: table test injecting failures at Stage 1, 3, 4, 6 (`nginx -t`), 7 (readiness probe), and 8 (cutover); asserts live release stays active, status is `FAILED` (Stages 1–5) or `ROLLED_BACK` (Stages 6–8), and staged dirs are cleaned up.
    - `TestDeploymentEngineReleasesLockOnPanicAndTimeout` (Review Focus #4): injects a panic in Stage 4 and a `context.DeadlineExceeded` in Stage 7; asserts `DistributedLocker` lease `Release()` is called in both cases and live release is untouched.
    - `TestDeploymentEngineSplitBuildAndRuntimeNodesViaBlobStore`: configures `build_node_id != target_node_id`; asserts Stages 3–4 run on build node, artifact is stored in `BlobStore`, and Stages 5–9 fetch from `BlobStore` and execute on target node.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/modules/applications/... ./internal/modules/deployments/...`
  - Expected: FAIL with undefined packages/symbols.

- [ ] **Step 3: Implement `internal/modules/applications` and `internal/modules/deployments`**
  - Implement strict `defer` panic-recovery + lock-release wrapper in `deployments.Engine.Deploy` so a panic converts into a structured error, cleans staged artifacts, releases the Valkey lock, and never leaves a stuck deployment lock.

- [ ] **Step 4: Run tests with race detector & boundary check**
  - Run: `go test -race -v ./internal/modules/applications/... ./internal/modules/deployments/... ./tests/arch/...`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - Run: `git add internal/modules/applications internal/modules/deployments && git commit -m "feat(apps,deployments): add scoped apps, encrypted secrets, preflight, and 9-stage deployment engine"`

---

### Task 9: Modular Monolith Composition Root (`cmd/panel-server`) & Real-Infrastructure Milestone 1 Integration Suite

**Files:**
- Create: `cmd/panel-server/wire.go`, `cmd/panel-server/main.go`
- Create: `tests/integration/milestone1/harness_test.go`, `tests/integration/milestone1/e2e_core_test.go`

**Interfaces:**
- Consumes: All platform packages (`config`, `db`, `cache`, `queue`, `storage`, `crypto`, `httpkit`, `eventbus`) and all Milestone 1 modules (`identity`, `tenancy`, `nodes`, `runtimes`, `applications`, `deployments`).
- Produces:
  - Compilable Modular Monolith Control Plane binary `cmd/panel-server` (`GET /healthz`, `GET /readyz`, all `/api/v1/*` routes, graceful shutdown).
  - Real-infrastructure Milestone 1 integration test suite (`tests/integration/milestone1`).

- [ ] **Step 1: Write failing Milestone 1 real-infrastructure integration tests**
  - `tests/integration/milestone1/harness_test.go`:
    - Spins up an isolated PostgreSQL test database (or isolated schema on local `127.0.0.1:5432`), TWO separate real ephemeral `valkey-server` processes (Cache: `--maxmemory-policy allkeys-lru --save "" --appendonly no`; Queue: `--maxmemory-policy noeviction --appendonly yes`), TWO `panel-server` instances (Replica A & Replica B sharing PostgreSQL + Dual Valkey to verify cross-replica Pub/Sub L1 invalidation), and ONE real `node-agent` listening on a temp Unix domain socket (`0660`) operating inside a temp `/srv/apps` + `/etc/platform/secrets` root.
  - `tests/integration/milestone1/e2e_core_test.go`:
    - `TestMilestone1ZoneSubzoneRBACAndCrossReplicaCacheSync` (Review Focus #1, #2):
      - Boots admin, creates Zone `acme` + Subzones `staging` and `prod` + users with `zone_only(acme)`, `subzone_only(acme, staging)`, and composable `zone_only(acme)+subzone_only(acme, staging)`.
      - Verifies every user sees ONLY authorized apps and gets `404` on unauthorized IDs.
      - Warms `tenancy:grants:v1:user:{uid}` on BOTH Replica A and Replica B (`0` SQL queries on repeat read); mutates role binding on Replica A; asserts Replica B immediately reflects the revoked permission via Valkey Pub/Sub L1 invalidation!
      - Verifies `Cache-Control: no-store, max-age=0` on `/api/v1/auth/session` and `/api/v1/apps/{id}/secrets`.
    - `TestMilestone1RealNodeAgentAtomicCutoverRollbackAndDrift`:
      - Triggers a deployment through Replica A -> Unix-socket `node-agent` -> verifies `0640` env file on disk, atomic `rename(2)` `current` symlink pointing to release `v1`, triggers a second deployment that fails Stage 7 readiness probe -> asserts automatic rollback leaves `current` pointing to `v1` -> tampers with managed file checksum -> triggers drift check -> asserts `DRIFT_DETECTED` recorded in `nodes_drift_reports`.

- [ ] **Step 2: Run integration tests to verify failure**
  - Run: `go test ./cmd/panel-server/... ./tests/integration/milestone1/...`
  - Expected: FAIL with undefined `wire.go` / `main.go`.

- [ ] **Step 3: Implement `cmd/panel-server/wire.go` and `cmd/panel-server/main.go`**
  - Wire all modules via explicit constructor DI, enforce startup Valkey eviction-policy verification (`queue.VerifyValkeyPolicy`), run SQL migrations, start Cache Pub/Sub invalidation subscriber, mount all module HTTP routers + `/healthz` + `/readyz`, and handle `SIGINT`/`SIGTERM` graceful shutdown.

- [ ] **Step 4: Run full Milestone 1 verification suite**
  - Run:
    ```bash
    go test -race -v ./tests/arch/... ./tests/golden/... ./tests/conformance/... ./internal/... ./tests/integration/milestone1/...
    go build -o /tmp/panel-server ./cmd/panel-server && go build -o /tmp/node-agent ./cmd/node-agent && rm -f /tmp/panel-server /tmp/node-agent
    ```
  - Expected: 100% PASS across architecture boundaries, golden snapshots, conformance harness, unit tests, and real-PostgreSQL + Dual-Valkey + Unix-socket `node-agent` integration tests with 0 data races and both binaries compiling cleanly.

- [ ] **Step 5: Commit**
  - Run: `git add cmd/panel-server tests/integration/milestone1 && git commit -m "feat(panel): wire modular monolith composition root and Milestone 1 integration suite"`
