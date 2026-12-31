# cPanel/WHM Reseller & Hard-Isolated End-User Hosting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement a full cPanel/WHM + CloudLinux (LVE/CageFS) Reseller and End-User hosting ecosystem inside Hoist Panel where every End-User Hosting Account is an isolated Linux POSIX user (`/home/<username>`, UID/GID `2000–60000`) anchored by a primary domain and bounded by Reseller Hosting Packages, WHM ACLs, Feature Lists, and 8 layers of hard OS/network/DB/cache isolation.

**Architecture:** Introduce a dedicated vertical domain module `internal/modules/hosting/{.,repo,http}` backed by additive migration `migrations/0004_cpanel_reseller_accounts.sql` and a dedicated privileged host package `internal/agent/hosting` exposed via typed `proto/agent/v1` gRPC RPCs. Existing enterprise `tenancy_zones`/`tenancy_subzones` tables remain untouched for backward compatibility, while `identity_users` gains `username`, `persona` (`root_admin`, `reseller`, `end_user`, `zone_user`), and audited non-chainable WHM SSO sessions. Three role-native React 19 portals (`/whm/*`, `/reseller/*`, `/cpanel/*`) render over strict Two-Tier L1/L2 cached gates (`:16379`) and `Cache-Control: no-store` auth/credential/telemetry endpoints.

**Tech Stack:** Go `>= 1.24`, `pgx/v5`, `go-redis/v9` (3-port Valkey `:16379` Cache / `:16380` Queue / `:6379` Tenant ACL), `google.golang.org/grpc`, `golang.org/x/net/publicsuffix`, `golang.org/x/crypto/hkdf`, Bubblewrap (`bwrap`), Linux Cgroups v2, `setquota`/`repquota` (`usrquota`), `nftables`, React 19, TypeScript, TanStack Query v5, Vitest, Godog BDD, Playwright Chromium.

**Spec:** [2027-01-01-cpanel-reseller-and-user-isolation-design.md](file:///home/touhid/Documents/projects/hosting-panel/docs/superpowers/specs/2027-01-01-cpanel-reseller-and-user-isolation-design.md)

## Global Constraints

- Go module path `github.com/hosting-panel/hosting-panel`; Go `>= 1.24`; all Go tests MUST pass under `GOFLAGS="-p=2" go test -race -count=1 ./...` (sequential OOM-safe execution on host).
- Modular Monolith boundary law (`tests/arch/boundaries_test.go`): `internal/modules/hosting` MUST NEVER import sibling `internal/modules/<B>/repo`, `internal/modules/<B>/http`, `internal/agent/...`, or `internal/services/...`; cross-module wiring happens exclusively in `cmd/panel-server/wire.go`.
- Existing shipped migrations `migrations/0001_initial_schema.sql`, `0002_panel_expansion.sql`, and `0003_enterprise_core.sql` MUST NEVER be modified; all schema additions go strictly in idempotent `migrations/0004_cpanel_reseller_accounts.sql`.
- Zero raw shell concatenation (`sh -c ...`) anywhere in `panel-server`, `orchestrator`, or `node-agent`; every OS command (`useradd`, `usermod`, `setquota`, `repquota`, `bwrap`, `nft`, `systemctl`, `psql`, `mysql`, `valkey-cli`) executes via strict argv slices (`CommandRunner`).
- 3-Port Valkey isolation: control-plane L2 Cache on `127.0.0.1:16379` (`allkeys-lru`, `--save "" --appendonly no`), Durable Queue on `127.0.0.1:16380` (`noeviction`, `--appendonly yes`), Tenant Valkey on `127.0.0.1:6379` (`user default off` + per-user ACLs `~<username>:*`).
- Two-Tier Immutable Cache (`cpanel:*:v1:*`): deeply immutable `Clone()` snapshots, `CachedBox[T]` negative caching (`30s` miss TTL), 128-stripe `SingleFlightCache`, post-commit `UnitOfWork` eviction + Redis Pub/Sub L1 sync, and strict `Cache-Control: no-store, max-age=0` on WHM SSO, password/credential responses, backup downloads, and live LVE/disk/bandwidth metrics.
- V1 implements 22 cPanel features end-to-end; `docker_apps` and `git_deploy` are seeded `false` in Root's `disabled` master ceiling for Phase 2 so no rootful container escape weakens V1 isolation.

## Review Focus

1. **Cross-Reseller & Cross-User IDOR + Existence Enumeration:** Reseller A attempting to read, suspend, upgrade, reset password for, or SSO into Reseller B's or `root`'s user MUST receive `404 Not Found` with zero cache or error-detail leakage; nested SSO chaining (`impersonator_user_id != ""`) MUST return `403 Forbidden`. *(Pinned in Tasks 3, 4, 8, 10.)*
2. **Legacy Zone User Escalation & Duplicate cPanel Contact Emails:** Existing non-`global_admin` rows in `identity_users` MUST migrate to `persona = 'zone_user'` (never `'root_admin'`), WHM Root routes MUST verify both `persona == 'root_admin'` AND `RoleGlobalAdmin`, and two cPanel accounts sharing the same `contact_email` MUST provision cleanly without violating `identity_users.email` uniqueness. *(Pinned in Tasks 1, 4, 8.)*
3. **Suspension Cascade & Monthly Bandwidth Reset Preservation:** Root unsuspending a Reseller MUST NOT unsuspend an End User whose `suspended_by == 'reseller'` or `'root'`, and the 1st-of-month UTC bandwidth reset MUST ONLY unsuspend accounts with `suspended_by == 'bandwidth_limit'`. *(Pinned in Tasks 4, 8, 10.)*
4. **Loopback TCP Port Sniffing, `/etc/passwd` & `/proc` Enumeration, and `eTLD+1` Subdomain Takeover:** User `alice` (`UID 2001`) MUST fail to read `/home/bob`, see `bob` in virtualized `/etc/passwd` or `/proc`, connect to `bob`'s TCP port or `127.0.0.1:8080`/`16379`/`16380`, claim `sub.bob.com`, query `bob_*` DBs / `bob:*` Valkey keys, or restore `bob`'s HKDF-AAD backup archive. *(Pinned in Tasks 5, 6, 7, 10.)*
5. **Concurrent Reseller Pool Race & In-Use Package Edit Reconciliation:** Two concurrent `CreateHostingAccount` requests against a non-oversold Reseller with capacity for only 1 more account MUST serialize via `SELECT ... FOR UPDATE` on `hosting_resellers` so exactly one succeeds and one returns `422 Quota Exceeded`, and `edit_pkg` must grandfather existing counts while asynchronously reconciling OS limits. *(Pinned in Tasks 3, 4, 6, 8.)*

## Swarm Parallelization Map

| Wave | Tasks | Disjoint Owned Paths | Concurrency |
|---|---|---|---|
| **Wave 1** | Task 1, Task 2 | **T1:** `migrations/0004_cpanel_reseller_accounts.sql`, `migrations/migrations_test.go`, `internal/modules/identity/` · **T2:** `proto/agent/v1/agent.proto`, `gen/agent/v1/` | 2 parallel workers + verifier |
| **Wave 2** | Task 3, Task 5 | **T3:** `internal/modules/hosting/{types,quota,acl,cache,service}.go` · **T5:** `internal/agent/hosting/{user,quota,slice,cage,firewall}.go` | 2 parallel workers + verifier |
| **Wave 3** | Task 4, Task 6, Task 7 | **T4:** `internal/modules/hosting/repo/` · **T6:** `internal/agent/hosting/{runtime,nginx}.go` · **T7:** `internal/agent/hosting/{db,valkey,ftp,cron,backup}.go`, `internal/modules/hosting/resources.go` | 3 parallel workers + verifier |
| **Wave 4** | Task 8, Task 9 | **T8:** `internal/modules/hosting/http/`, `cmd/panel-server/`, `cmd/node-agent/`, `cmd/orchestrator/` · **T9:** `web/src/features/{whm,reseller,cpanel}/`, `web/src/App.tsx`, `web/src/components/Layout.tsx` | 2 parallel workers + verifier |
| **Wave 5** | Task 10 | `install.sh`, `uninstall.sh`, `tests/installer/`, `tests/integration/hosting/`, `tests/bdd/`, `tests/e2e/specs/cpanel-reseller-isolation.spec.ts` | Final integration + penetration verifier |

---

### Task 1: Additive Schema (`0004_cpanel_reseller_accounts.sql`), Identity Persona/Username/SSO & Migration Tests

**Files:**
- Create: `migrations/0004_cpanel_reseller_accounts.sql`
- Modify: `migrations/migrations_test.go`
- Modify: `internal/modules/identity/types.go`, `internal/modules/identity/store.go`, `internal/modules/identity/service.go`, `internal/modules/identity/repo/postgres.go`, `internal/modules/identity/http/handlers.go`
- Test: `internal/modules/identity/service_test.go`, `internal/modules/identity/repo/postgres_test.go`

**Interfaces:**
- Consumes: `migrations/0001_initial_schema.sql` (`identity_users`, `identity_sessions`, `identity_audit_logs`, `nodes_hosts`, `backup_targets`).
- Produces:
  - `identity.Persona` (`PersonaRootAdmin`, `PersonaReseller`, `PersonaEndUser`, `PersonaZoneUser`)
  - `identity.User` extended with `Username string`, `Persona Persona`, `OwnerResellerID *string`
  - `identity.Session` & `identity.ValidatedSession` extended with `ImpersonatorUserID *string`, `ImpersonatedResellerID *string`, `ImpersonatedAccountID *string`
  - `identity.Service.AuthenticateIdentifier(ctx, identifier, password string) (User, error)` (strict `username`-only for `end_user`, `email` or `username` for others)
  - `identity.Service.CreateImpersonationSession(ctx, input CreateImpersonationSessionInput) (CreatedSession, error)` (enforces `30m` max TTL and rejects nested impersonation `ErrForbidden`)
  - SQL tables: `hosting_acl_lists`, `hosting_resellers`, `hosting_feature_lists`, `hosting_packages`, `hosting_accounts`, `hosting_domains`, `hosting_domain_env_vars`, `hosting_domain_redirects`, `hosting_domain_security_rules`, `hosting_claimed_root_domains`, `hosting_databases`, `hosting_db_users`, `hosting_db_privileges`, `hosting_ftp_accounts`, `hosting_cron_jobs`, `hosting_account_backups`, `hosting_account_usage`, sequence `hosting_linux_uid_seq`.

- [ ] **Step 1: Write failing migration & identity tests (Review Focus #2)**
  - In `migrations/migrations_test.go`: add `"0004_cpanel_reseller_accounts.sql"` to `TestEmbeddedMigrationsFilesPresent` and add `TestMigration0004PersonaBackfillAndHostingConstraints` asserting:
    1. Pre-existing `global_admin` user migrates to `persona='root_admin'` while pre-existing `subzone_only` `owner` migrates to `persona='zone_user'` (NEVER `'root_admin'`).
    2. `hosting_databases` rejects `db_name='bob_wp'` for `account_username='alice'` via SQL `CHECK`.
    3. `hosting_accounts` rejects `is_reseller_self=true` with non-null `owner_reseller_id` via SQL `CHECK`.
    4. Running `db.RunMigrations` twice is 100% idempotent.
  - In `internal/modules/identity/service_test.go`: add `TestEndUserAuthenticatesByUsernameOnlyAndNestedImpersonationRejected` asserting `end_user` login by `username` succeeds, login by duplicate `contact_email` fails, and `CreateImpersonationSession` called from an already-impersonated session returns `ErrForbidden`.
- [ ] **Step 2: Run tests to verify RED**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./migrations/... ./internal/modules/identity/...`
  - Expected: FAIL (`0004_cpanel_reseller_accounts.sql` missing; `Persona` / `AuthenticateIdentifier` undefined).
- [ ] **Step 3: Create `migrations/0004_cpanel_reseller_accounts.sql` and update `internal/modules/identity`**
  - Write the complete DDL from Spec §4 including seeded Root `hosting_feature_lists` (`disabled`, `default`) and default `hosting_acl_lists` (`standard_reseller`).
  - Implement `AuthenticateIdentifier`, `CreateImpersonationSession`, `RevokeUserSessions(ctx, userID)`, and audit `ImpersonatorUserID`/`ResellerID`/`AccountID` persistence in `internal/modules/identity`.
- [ ] **Step 4: Run tests to verify GREEN**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./migrations/... ./internal/modules/identity/... ./tests/arch/...`
  - Expected: PASS (all green, zero boundary violations).
- [ ] **Step 5: Commit**
  - `git add migrations/ internal/modules/identity/ && git commit -m "feat(hosting): add 0004 cPanel reseller schema and identity persona/SSO support"`

---

### Task 2: Protobuf `NodeAgentService` Hosting-User, Cage, Quota, Valkey ACL & Loopback Firewall Contract

**Files:**
- Modify: `proto/agent/v1/agent.proto`
- Regenerate: `gen/agent/v1/agent.pb.go`, `gen/agent/v1/agent_grpc.pb.go`
- Modify: `internal/agent/server/deps.go`, `internal/agent/server/server.go`
- Test: `internal/agent/server/server_test.go`

**Interfaces:**
- Consumes: `proto/agent/v1/agent.proto`.
- Produces:
  - `NodeAgentService` RPCs:
    - `ProvisionHostingUser(ProvisionHostingUserRequest) returns (ProvisionHostingUserResponse)`
    - `UpdateHostingUserLimits(UpdateHostingUserLimitsRequest) returns (UpdateHostingUserLimitsResponse)`
    - `SetHostingUserSuspended(SetHostingUserSuspendedRequest) returns (SetHostingUserSuspendedResponse)`
    - `TerminateHostingUser(TerminateHostingUserRequest) returns (TerminateHostingUserResponse)`
    - `ApplyHostingDomainVhost(ApplyHostingDomainVhostRequest) returns (ApplyHostingDomainVhostResponse)`
    - `ProvisionUserDatabase(ProvisionUserDatabaseRequest) returns (ProvisionUserDatabaseResponse)`
    - `ProvisionValkeyACL(ProvisionValkeyACLRequest) returns (ProvisionValkeyACLResponse)`
    - `SyncLoopbackFirewall(SyncLoopbackFirewallRequest) returns (SyncLoopbackFirewallResponse)`
    - `MeasureHostingUsage(MeasureHostingUsageRequest) returns (MeasureHostingUsageResponse)`
    - `RunAccountBackup(RunAccountBackupRequest) returns (RunAccountBackupResponse)`
    - `RestoreAccountBackup(RestoreAccountBackupRequest) returns (RestoreAccountBackupResponse)`

- [ ] **Step 1: Extend `proto/agent/v1/agent.proto` and run `make proto`**
  - Define fail-closed message types for all 11 RPCs with explicit UID (`2000–60000`), username, slice limits, `usrquota` bytes/inodes, domain runtime/socket/port, branded `503`/`509` template kind, and HKDF-AAD backup metadata.
  - Run `make proto`.
- [ ] **Step 2: Write failing gRPC validation tests in `internal/agent/server/server_test.go`**
  - Add `TestAgentServerHostingUserRPCValidation` asserting reserved usernames (`root`, `www-data`), UID `< 2000`, path traversal in `docroot_relpath`, or DB names lacking `<username>_` prefix are rejected `codes.InvalidArgument` before reaching host adapters.
- [ ] **Step 3: Run test to verify RED**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/agent/server/...`
  - Expected: FAIL (`ProvisionHostingUser` unimplemented).
- [ ] **Step 4: Wire `HostingOps` interface in `internal/agent/server/{deps.go,server.go}`**
  - Add strict input validation on all 11 RPC handlers delegating to `s.deps.Hosting`.
- [ ] **Step 5: Run test to verify GREEN and commit**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/agent/server/...`
  - Commit: `feat(proto): add NodeAgentService cPanel hosting user and isolation RPCs`

---

### Task 3: `internal/modules/hosting` Domain Models, Quota/Overselling Engine, WHM ACL & Feature Ceiling + Two-Tier Cache

**Files:**
- Create: `internal/modules/hosting/types.go`
- Create: `internal/modules/hosting/quota.go`
- Create: `internal/modules/hosting/features.go`
- Create: `internal/modules/hosting/cache.go`
- Create: `internal/modules/hosting/service.go`
- Test: `internal/modules/hosting/quota_features_test.go`, `internal/modules/hosting/cache_test.go`, `internal/modules/hosting/service_test.go`

**Interfaces:**
- Consumes: `internal/platform/cache`, `golang.org/x/net/publicsuffix`.
- Produces:
  - `hosting.Service` (`CreateReseller`, `UpdateReseller`, `SuspendReseller`, `UnsuspendReseller`, `CreatePackage`, `UpdatePackage`, `CreateFeatureList`, `UpdateFeatureList`, `CreateAccount`, `ModifyAccount`, `UpgradeAccountPackage`, `TransferAccountOwner`, `SuspendAccount`, `UnsuspendAccount`, `TerminateAccount`, `CreateDomain`, `DeleteDomain`, `CheckFeatureGate`, `ResolveEffectiveAccountGate`)
  - `hosting.NormalizeAndExtractETLDPlusOne(domain string, reservedHosts []string) (fqdn, etld string, err error)`
  - `hosting.EvaluateResellerPool(reseller Reseller, existingAlloc, existingUsage PoolUsage, delta PackageLimits) error`
  - `hosting.ResolveEffectiveFeatures(rootDisabled, pkgFeatures FeatureMap, acl ResellerACL) FeatureMap`
  - Cache keys/tags: `AccountGateCacheKey(accountID)`, `ResellerCacheKey(resellerID)`, `DomainOwnerCacheKey(etld)` (strictly `cpanel:*:v1:*`, zero-copy `Clone()` + `CachedBox` + `SingleFlight`).

- [ ] **Step 1: Write failing unit tests (Review Focus #1, #3, #5)**
  - `quota_features_test.go`:
    - `TestEvaluateResellerPoolStrictVsOverselling`: proves `overselling_disk=false` rejects when sum of package allocations exceeds pool while `overselling_disk=true` allows allocation when measured usage fits (but rejects single package `> reseller.disk_quota_mb`).
    - `TestMasterDisabledFeatureListOverridesResellerAndPackage`: proves any feature `false` in Root's `disabled` list is `false` in `ResolveEffectiveFeatures` even if Reseller and Package set it `true`.
    - `TestNormalizeAndExtractETLDPlusOneRejectsIPAndPanelHost`: verifies `api.shop.co.uk -> shop.co.uk`, rejects `127.0.0.1`, `localhost`, and `hoist.envaysoft.com`.
    - `TestSuspensionStateMachineTruthTable`: pins all 8 transitions in Spec §5 Layer 8 (`root`, `reseller`, `root_reseller_cascade`, `bandwidth_limit`).
  - `cache_test.go`: verifies L1/L2 hit (`0` repo calls on repeat `ResolveEffectiveAccountGate`), L1-cold/L2-warm tag eviction on `cpanel:features:disabled` and `cpanel:pkg:{id}`, and `CachedBox` negative caching on missing accounts.
- [ ] **Step 2: Run tests to verify RED**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/modules/hosting/...`
  - Expected: FAIL (package does not exist).
- [ ] **Step 3: Implement `types.go`, `quota.go`, `features.go`, `cache.go`, and `service.go`**
  - Implement all domain validation, username allowlist (`^[a-z][a-z0-9]{2,15}$` + reserved blocklist), Reseller pool/overselling checks, WHM ACL enforcement, `edit_pkg` grandfathering + outbox event emission (`hosting.package.updated`), and post-commit Two-Tier cache invalidation.
- [ ] **Step 4: Run tests to verify GREEN & check architecture boundaries**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/modules/hosting/... ./tests/arch/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Commit: `feat(hosting): implement cPanel reseller domain logic, quota/overselling, ACL/features, and two-tier cache`

---

### Task 4: `internal/modules/hosting/repo` PostgreSQL Repository (Transactional Pool Locks, `eTLD+1` Lock & Suspension Cascade)

**Files:**
- Create: `internal/modules/hosting/repo/postgres.go`
- Create: `internal/modules/hosting/repo/accounts.go`
- Create: `internal/modules/hosting/repo/domains.go`
- Create: `internal/modules/hosting/repo/resources.go`
- Test: `internal/modules/hosting/repo/postgres_test.go`

**Interfaces:**
- Consumes: `internal/platform/db`, `internal/modules/hosting`.
- Produces:
  - `repo.NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository` satisfying `hosting.Repository` and `hosting.TxRunner` (post-commit deferred cache eviction + outbox insert in same SQL transaction).

- [ ] **Step 1: Write failing real-PostgreSQL repository tests (Review Focus #1, #2, #3, #5)**
  - Use `os.MkdirTemp("/tmp", "hp-hostrepo-*")` for ephemeral PG sockets (never `t.TempDir()` >107-byte `sun_path`).
  - `TestConcurrentCreateAccountSerializesResellerPoolLock`: spawns 5 concurrent `CreateAccount` goroutines against a Reseller with `max_accounts=2` and asserts **exactly 2 succeed and 3 fail with `ErrQuotaExceeded`**.
  - `TestDuplicateContactEmailAllowedAcrossEndUsers`: creates `alice` and `bob` with identical `contact_email='owner@agency.test'` and verifies both succeed with distinct `identity_users` rows.
  - `TestClaimedETLDPlusOneBlocksCrossAccountSubdomain`: `alice` owns `brand.com`; `bob` attempting to add `brand.com` or `api.brand.com` returns `ErrDomainConflict`.
  - `TestResellerCascadeSuspendAndUnsuspendPreservesResellerSuspendedUser`: pins `root_reseller_cascade` vs `reseller` vs `bandwidth_limit` exact restoration semantics.
  - `TestRollbackDoesNotEvictCache`: verifies rolled-back transaction executes `0` cache evictions.
- [ ] **Step 2: Run tests to verify RED**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/modules/hosting/repo/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement PostgreSQL repository with `SELECT ... FOR UPDATE` locks and transactional outbox**
  - Allocate `linux_uid` via `nextval('hosting_linux_uid_seq')`, insert `hosting_claimed_root_domains` atomically, and enforce `owner_reseller_id` scoping on every query so cross-reseller lookups return `ErrNotFound`.
- [ ] **Step 4: Run tests to verify GREEN**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/modules/hosting/repo/... ./tests/arch/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Commit: `feat(hosting): implement transactional PostgreSQL repository with FOR UPDATE pool locks and eTLD+1 lock`

---

### Task 5: `internal/agent/hosting` Kernel Isolation Primitives (POSIX UIDs, `usrquota`, 2-Tier Cgroups, `hoist-cage` & `nftables skuid`)

**Files:**
- Create: `internal/agent/hosting/user.go` (UID/GID `2000–60000`, `/home/<username>` `0711`/`0750`/`0700` layout, `usermod -L/-U`)
- Create: `internal/agent/hosting/quota.go` (`setquota -u` / `repquota` + `usrquota` capability probe & fallback)
- Create: `internal/agent/hosting/slice.go` (`hoist-hosting.slice` → `hoist-reseller-<r>.slice` → `hoist-user-<u >.slice` renderer & updater)
- Create: `internal/agent/hosting/cage.go` (virtualized `/var/lib/hosting-panel/cages/<username>/{passwd,group}` + `bwrap` `hoist-cage` argv builder)
- Create: `internal/agent/hosting/firewall.go` (atomic `nft -f -` `table inet hoist_user_isolation` `meta skuid` loopback & metadata firewall)
- Test: `internal/agent/hosting/isolation_test.go`

**Interfaces:**
- Consumes: `internal/agent/ops.CommandRunner`, `internal/agent/linux`.
- Produces:
  - `hostingagent.Manager` implementing `server.HostingOps` (`ProvisionUser`, `UpdateLimits`, `SetSuspended`, `TerminateUser`, `SyncLoopbackFirewall`, `MeasureUsage`).

- [ ] **Step 1: Write failing unit tests for all 5 kernel isolation builders (Review Focus #4)**
  - `TestEnsureUserHomeLayoutPermissions`: verifies `/home/alice/ssl`, `logs`, `tmp`, `.ssh` are strictly `0700`, `public_html` is `0750`, and backups dir is `/var/lib/hosting-panel/account-backups/alice` (`0700`), never inside `/home/alice`.
  - `TestVirtualizedPasswdHidesSiblingHostingUsers`: feeds a sample `/etc/passwd` containing `root`, `www-data`, `alice (2001)`, `bob (2002)` and asserts generated `/var/lib/hosting-panel/cages/alice/passwd` contains `root`, `www-data`, `alice` and **NOT** `bob`.
  - `TestCgroupSliceHierarchyRendersLVELimits`: verifies `hoist-user-alice.slice` sets `Slice=hoist-reseller-acme.slice`, `CPUQuota=100%`, `MemoryHigh=870M`, `MemoryMax=1024M`, `TasksMax=64`, `OOMPolicy=kill`.
  - `TestNftablesLoopbackRulesBlockControlPlaneAndCrossUID`: asserts rendered `nft` ruleset rejects `meta skuid 2000-60000` to `8080-8090`, `16379`, `16380`, `169.254.169.254`, and permits only `uid 2001` + `www-data` to alice's registered port `10421`.
  - `TestSetQuotaAndFallback`: verifies exact `setquota -u` argv (`90%` soft / `100%` hard bytes & inodes) and graceful fallback when `usrquota` is absent.
- [ ] **Step 2: Run tests to verify RED**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/agent/hosting/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `user.go`, `quota.go`, `slice.go`, `cage.go`, `firewall.go`**
  - Strictly argv-only commands; atomic temp-file + `fsync` + `rename(2)` for unit files, virtualized `passwd`/`group`, and `nft` rules.
- [ ] **Step 4: Run tests to verify GREEN**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/agent/hosting/... ./tests/arch/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Commit: `feat(agent): implement cPanel POSIX user, usrquota, LVE cgroup slices, hoist-cage, and nftables skuid isolation`

---

### Task 6: Per-User Unix-Socket Runtimes (PHP-FPM + Non-PHP) & Multi-Domain Nginx Vhost Manager

**Files:**
- Create: `internal/agent/hosting/runtime.go` (per-`(username, php_ver)` on-demand PHP-FPM pool renderer + non-PHP systemd service renderer inside `hoist-user-<username>.slice` with `EnvironmentFile=/etc/platform/hosting-secrets/<username>/<domain_id>.env`)
- Create: `internal/agent/hosting/nginx.go` (multi-domain vhosts for `primary`/`addon`/`subdomain`/`alias`, redirects, `ip_deny`/`dir_privacy`, branded `503 Account Suspended` and `509 Bandwidth Limit Exceeded` templates, AutoSSL under `/home/<username>/ssl/`)
- Test: `internal/agent/hosting/runtime_nginx_test.go`

**Interfaces:**
- Consumes: `internal/agent/nginx`, `internal/agent/systemd`, `internal/agent/acme`, `internal/agent/hosting` (Task 5).
- Produces:
  - `Manager.ApplyDomainVhost(ctx, DomainVhostSpec) error`
  - `Manager.EnsurePHPFPMUserPool(ctx, PHPFPMUserPoolSpec) error`
  - `Manager.ApplyUserAppUnit(ctx, UserAppUnitSpec) error`
  - `Manager.RenderSuspendedVhost(ctx, SuspendedVhostSpec) error` (supports `503` manual/reseller suspension and `509` bandwidth exceeded with HTML-escaped Reseller branding).

- [ ] **Step 1: Write failing tests for PHP-FPM pool hardening, non-PHP slice placement & suspended vhosts**
  - Verify rendered PHP-FPM pool enforces `user = alice`, `group = alice`, `listen = /run/hoist-users/alice/php-8.3.sock`, `listen.mode = 0660`, `php_admin_value[open_basedir] = /home/alice:/tmp`, `php_admin_value[sys_temp_dir] = /home/alice/tmp`, and `disable_functions` when `shell_access == 'disabled'`.
  - Verify rendered non-PHP unit runs inside `Slice=hoist-user-alice.slice` as `User=alice` with `HOIST_SOCKET` / `PORT` and `0640` env secrets file.
  - Verify `503` and `509` branded suspended vhosts HTML-escape XSS payloads in Reseller branding and pass `nginx -t` validation before atomic cutover.
- [ ] **Step 2: Run tests to verify RED**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/agent/hosting/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `runtime.go` and `nginx.go`**
- [ ] **Step 4: Run tests to verify GREEN**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/agent/hosting/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Commit: `feat(agent): add per-user PHP-FPM/runtime pools and multi-domain Nginx suspended vhost manager`

---

### Task 7: `<username>_*` Database Wizard, Valkey 8 Per-User ACLs, `/home/<username>` Files, FTP, Cron & HKDF-AAD Backups

**Files:**
- Create: `internal/agent/hosting/db_valkey.go` (`<username>_*` PG/MySQL provisioning + `REVOKE PUBLIC` + `CONNECTION LIMIT` + Valkey 8 `ACL SETUSER <username> on >pass ~<username>:* &<username>:* +@all -@admin -@dangerous -keys -flushdb -flushall` + `ACL SAVE`)
- Create: `internal/agent/hosting/ftp_cron_backup.go` (`<subuser>@<domain>` SFTP/FTP sub-accounts jailed under `/home/<username>/<relpath>`, user cron timers inside `hoist-user-<username>.slice` + `hoist-cage`, and HKDF-AAD encrypted account backups in `/var/lib/hosting-panel/account-backups/<username>/`)
- Create: `internal/modules/hosting/resources.go` (control-plane service methods for Databases, DB Users/Grants, Valkey ACL credentials [`no-store`], File Manager jail rooted at `/home/<username>`, FTP sub-accounts, Cron jobs, and Account Backup/Restore/Stream-Download)
- Test: `internal/agent/hosting/db_valkey_backup_test.go`, `internal/modules/hosting/resources_test.go`

**Interfaces:**
- Consumes: `internal/agent/ops` (`DatabaseManager`), `internal/agent/files` (`Jail`), `internal/platform/crypto`, `internal/modules/hosting` (Tasks 3–4).
- Produces:
  - `hosting.Service` resource methods (`CreateUserDatabase`, `CreateUserDBUser`, `GrantUserDBPrivileges`, `RotateValkeyACL`, `CreateFTPAccount`, `CreateUserCronJob`, `TriggerAccountBackup`, `RestoreAccountBackup`, `StreamAccountBackupDownload`)
  - `hostingagent.EncryptAccountArchive` / `DecryptAccountArchive` using `HKDF-SHA256(MASTER_KEK, "hosting-panel:backup-archive-key:v1:account:" + accountID)` + AES-256-GCM AAD `"account:" + accountID + ":" + username`.

- [ ] **Step 1: Write failing tests (Review Focus #4)**
  - `TestValkeyACLCommandConfinement`: verifies `ACL SETUSER alice on >... ~alice:* &alice:* +@all -@admin -@dangerous -keys -flushdb -flushall` followed by `ACL SAVE` (never exposes password in error messages).
  - `TestBackupHKDFAADRejectsCrossAccountRestore`: encrypts an archive for `alice` (`acct_1`), attempts to decrypt/restore under `bob` (`acct_2`), and asserts cryptographic AEAD failure (`ErrBackupAuthFailed`).
  - `TestDatabasePrefixAndPackageLimitEnforced`: proves `alice` creating `wp` produces `alice_wp`, rejects creating DB #6 when `package.max_databases == 5`, and blocks access to `bob_wp` (`404`).
- [ ] **Step 2: Run tests to verify RED**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/agent/hosting/... ./internal/modules/hosting/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `db_valkey.go`, `ftp_cron_backup.go`, and `internal/modules/hosting/resources.go`**
- [ ] **Step 4: Run tests to verify GREEN**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/agent/hosting/... ./internal/modules/hosting/... ./tests/arch/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Commit: `feat(hosting): add <username>_* DB wizard, Valkey 8 per-user ACLs, jailed FTP/cron, and HKDF-AAD backups`

---

### Task 8: `internal/modules/hosting/http` REST API, Audited WHM SSO, Hot-Path Suspension/Feature Middleware & Wiring

**Files:**
- Create: `internal/modules/hosting/http/handlers.go`, `internal/modules/hosting/http/middleware.go`, `internal/modules/hosting/http/sso.go`
- Create: `internal/services/orchestrator/hosting_reconciler.go` (async `hosting.package.updated` fan-out + 5-min leader-elected bandwidth auto-suspension & 1st-of-month UTC reset worker)
- Modify: `cmd/node-agent/adapters_core.go`, `cmd/node-agent/adapters_ops.go` (wire `internal/agent/hosting` into `AgentServer` + `--dry-run-os` stub)
- Modify: `cmd/panel-server/wire.go`, `cmd/panel-server/adapters_ops.go`, `cmd/orchestrator/main.go`
- Test: `internal/modules/hosting/http/handlers_test.go`, `internal/services/orchestrator/hosting_reconciler_test.go`

**Interfaces:**
- Consumes: `internal/modules/hosting`, `internal/modules/identity`, `internal/modules/tenancy`, `internal/platform/httpkit`.
- Produces HTTP route groups (all JSON `DisallowUnknownFields`, RFC 9457 errors, CSRF-protected mutations):
  - **WHM Root (`/api/v1/whm/*` — requires `persona == 'root_admin' && RoleGlobalAdmin`):**
    - `GET/POST /api/v1/whm/acl-lists`, `PUT/DELETE /api/v1/whm/acl-lists/{id}`
    - `GET/POST /api/v1/whm/resellers`, `GET/PUT/DELETE /api/v1/whm/resellers/{id}`, `POST /api/v1/whm/resellers/{id}/{suspend|unsuspend|sso}`
    - `GET/POST /api/v1/whm/accounts`, `POST /api/v1/whm/accounts/{id}/{suspend|unsuspend|transfer-owner|terminate|sso}`
    - `GET/POST /api/v1/whm/packages`, `PUT/DELETE /api/v1/whm/packages/{id}`, `GET/PUT /api/v1/whm/features/{id}`
  - **WHM Reseller (`/api/v1/reseller/*` — requires `persona == 'reseller'` or impersonated reseller):**
    - `GET /api/v1/reseller/overview` (`no-store`), `GET/PUT /api/v1/reseller/branding`
    - `GET/POST /api/v1/reseller/packages`, `PUT/DELETE /api/v1/reseller/packages/{id}`
    - `GET/POST /api/v1/reseller/features`, `PUT/DELETE /api/v1/reseller/features/{id}`
    - `GET/POST /api/v1/reseller/accounts`, `GET/PUT /api/v1/reseller/accounts/{id}`, `POST /api/v1/reseller/accounts/{id}/{upgrade|suspend|unsuspend|password|terminate|sso}`
  - **End-User cPanel (`/api/v1/cpanel/*` — requires active `hosting_accounts` session or `self_account_id`, gated by cached suspension + feature-list middleware):**
    - `GET /api/v1/cpanel/account` & `GET /api/v1/cpanel/usage` (`no-store`)
    - `GET/POST /api/v1/cpanel/domains`, `PUT/DELETE /api/v1/cpanel/domains/{id}`, `GET/PUT /api/v1/cpanel/domains/{id}/env` (`no-store`), `GET/POST/DELETE /api/v1/cpanel/domains/{id}/redirects`, `GET/POST/DELETE /api/v1/cpanel/domains/{id}/security`
    - `GET/POST/DELETE /api/v1/cpanel/databases`, `GET/POST/DELETE /api/v1/cpanel/db-users`, `POST /api/v1/cpanel/db-privileges`, `POST /api/v1/cpanel/valkey/rotate` (`no-store`)
    - `GET/POST/DELETE /api/v1/cpanel/ftp`, `GET/POST/DELETE /api/v1/cpanel/cron`, `GET/POST /api/v1/cpanel/backups`, `POST /api/v1/cpanel/backups/{id}/restore`, `GET /api/v1/cpanel/backups/{id}/download` (`no-store`)
  - **SSO Exit:** `POST /api/v1/auth/sso/exit` (`no-store`).

- [ ] **Step 1: Write failing HTTP handler, SSO & bandwidth reconciler tests (Review Focus #1, #2, #3)**
  - Assert `zone_user` or `reseller` hitting `/api/v1/whm/*` receives `403 Forbidden`.
  - Assert Reseller A hitting Reseller B's account (`GET`, `suspend`, `sso`) receives `404 Not Found`.
  - Assert `/sso` responses emit `Cache-Control: no-store, max-age=0`, nested `/sso` returns `403`, and mutations under SSO record both `actor_user_id` and `impersonator_user_id`.
  - Assert `bandwidth_limit` worker auto-suspends over-limit accounts (`509`), and 1st-of-month UTC reset unsuspends `bandwidth_limit` while keeping `reseller` & `root` suspensions untouched.
- [ ] **Step 2: Run tests to verify RED**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/modules/hosting/http/... ./internal/services/orchestrator/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement HTTP handlers, SSO, hot-path suspension/feature middleware, orchestrator worker & `cmd/*` wiring**
- [ ] **Step 4: Run tests to verify GREEN**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./internal/modules/hosting/... ./internal/services/orchestrator/... ./cmd/panel-server/... ./cmd/node-agent/... ./tests/arch/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Commit: `feat(hosting): expose WHM/Reseller/cPanel REST APIs, audited SSO, and bandwidth/package reconciler`

---

### Task 9: Three-Persona React 19 Portals (`/whm/*`, `/reseller/*`, `/cpanel/*`, Sticky SSO Banner & Vitest Suites)

**Files:**
- Create: `web/src/features/hosting/hostingApi.ts`
- Create: `web/src/features/hosting/ImpersonationBanner.tsx`
- Create: `web/src/features/whm/ResellerCenterPage.tsx`, `web/src/features/whm/WHMAccountsPage.tsx`, `web/src/features/whm/WHMPackagesAndFeaturesPage.tsx`
- Create: `web/src/features/reseller/ResellerPortalPage.tsx`, `web/src/features/reseller/ResellerAccountsPage.tsx`, `web/src/features/reseller/ResellerPackagesPage.tsx`, `web/src/features/reseller/ResellerBrandingPage.tsx`
- Create: `web/src/features/cpanel/CPanelDashboardPage.tsx` (categorized cPanel tools + right-hand Account Information & LVE/Disk/Inode/Bandwidth Statistics sidebar + Domains/DB Wizard/FTP/Cron/Backups drawers)
- Modify: `web/src/features/auth/LoginPage.tsx` (accept `Username or Email`), `web/src/components/Layout.tsx` (persona-aware sidebar & sticky SSO banner), `web/src/App.tsx` (routes & persona route guards)
- Test: `web/src/features/hosting/__tests__/WHMAndResellerPortals.test.tsx`, `web/src/features/cpanel/__tests__/CPanelWorkspace.test.tsx`

**Interfaces:**
- Consumes: Task 8 REST endpoints (`/api/v1/whm/*`, `/api/v1/reseller/*`, `/api/v1/cpanel/*`, `/api/v1/auth/sso/exit`).
- Produces: Three persona-isolated SPA experiences with immediate TanStack Query `invalidateQueries` on every mutation and `cache: 'no-store'` on SSO/usage/credential requests.

- [ ] **Step 1: Write failing Vitest suites for WHM Root, Reseller Portal, and End-User cPanel**
  - `WHMAndResellerPortals.test.tsx`: verifies creating a Reseller (with & without personal cPanel account, overselling checkboxes), creating a Package (`acme_Starter`), creating an End User (`alice` + `alicebrand.com`), clicking one-click **"Log in to cPanel"** SSO (rendering sticky return banner), and clicking **"Return to Reseller Portal"**.
  - `CPanelWorkspace.test.tsx`: verifies `alice` sees Primary Domain + Addon Domain + Subdomain + Alias controls, `<username>_` prefix auto-applied in Database Wizard, disabled Feature List modules hidden (`ssh_terminal=false` hides Terminal card), and Account Statistics sidebar renders Disk/Inodes/Bandwidth/Addon Domains `used/max` accurately.
- [ ] **Step 2: Run Vitest to verify RED**
  - Run: `pnpm --dir web test src/features/hosting/__tests__/WHMAndResellerPortals.test.tsx src/features/cpanel/__tests__/CPanelWorkspace.test.tsx`
  - Expected: FAIL.
- [ ] **Step 3: Implement `hostingApi.ts`, `ImpersonationBanner.tsx`, WHM/Reseller/cPanel portals, and `LoginPage`/`Layout`/`App` routing**
- [ ] **Step 4: Run web typecheck, full Vitest suite, and SPA build to verify GREEN**
  - Run: `pnpm --dir web typecheck && pnpm --dir web test && pnpm --dir web build`
  - Expected: PASS (all Vitest suites green, clean Vite bundle).
- [ ] **Step 5: Commit**
  - Commit: `feat(web): build WHM Root, Reseller Portal, and End-User cPanel React 19 portals with SSO banner`

---

### Task 10: `install.sh` Production Isolation Bootstrap & 4-Tier Adversarial Multi-Tenant Penetration Suite

**Files:**
- Modify: `install.sh` (install `bubblewrap`, `quota`, `nftables`; configure `/proc` `hidepid=invisible,subset=pid,gid=hosting-panel`; configure tenant Valkey `:6379` `user default off` + admin ACL file `/etc/hosting-panel/valkey-tenant-admin.pass` `0600`; create `/var/lib/hosting-panel/account-backups` `0700 root:root` and `/etc/systemd/system/hoist-hosting.slice`)
- Modify: `uninstall.sh` (clean up `hoist-hosting.slice`, `nft` table, and `/etc/hosting-panel/valkey-tenant-admin.pass`)
- Modify: `tests/installer/installer_test.go` (assert new isolation directives in `install.sh`)
- Create: `tests/integration/hosting/cpanel_isolation_test.go` (multi-replica + real PostgreSQL + 3-port Valkey + real `node-agent` verifying Reseller A vs. B isolation, `alice` vs. `bob` `eTLD+1` lock, `<username>_*` DB & Valkey ACL confinement, HKDF-AAD backup cross-restore rejection, two-tier suspension cascade, `509` bandwidth auto-suspend/reset, and 0-SQL steady-state cache hits + Pub/Sub L1 eviction)
- Create: `tests/bdd/features/cpanel_reseller_isolation.feature` & `tests/bdd/steps_hosting_test.go`
- Create: `tests/e2e/specs/cpanel-reseller-isolation.spec.ts` (Playwright Chromium E2E walking Root → Create Reseller → Reseller creates Package & User `alice` (`alicebrand.com`) → SSO into `alice` cPanel → Add Addon Domain + Subdomain + `alice_app` DB → verify Reseller B cannot see `alice` → Suspend & Unsuspend cascade with `0` console/page errors)

- [ ] **Step 1: Write failing installer, integration, BDD, and Playwright E2E penetration tests (Review Focus #1–#5)**
- [ ] **Step 2: Run installer & integration tests to verify RED**
  - Run: `GOFLAGS="-p=2" go test -race -count=1 ./tests/installer/... ./tests/integration/hosting/...`
  - Expected: FAIL.
- [ ] **Step 3: Update `install.sh` and `uninstall.sh` and finish test harness wiring**
- [ ] **Step 4: Run full 4-tier local verification pyramid sequentially (`GOFLAGS="-p=2"`)**
  - `go vet ./...`
  - `GOFLAGS="-p=2" make test-unit`
  - `GOFLAGS="-p=2" make test-integration`
  - `GOFLAGS="-p=2" make test-bdd`
  - `make test-e2e`
  - `make build`
  - Verify `git diff -- migrations/0001_initial_schema.sql migrations/0002_panel_expansion.sql migrations/0003_enterprise_core.sql` is empty.
- [ ] **Step 5: Commit, push, and watch GitHub Actions CI (`gh run watch --exit-status --compact` by full 40-char SHA) until all 6 jobs pass green**
  - Commit: `feat(hosting): add installer kernel cage bootstrap and 4-tier adversarial reseller isolation test suite`

---

## Plan Self-Review Checklist (Completed)

1. **Spec Coverage:** Every section of [2027-01-01-cpanel-reseller-and-user-isolation-design.md](file:///home/touhid/Documents/projects/hosting-panel/docs/superpowers/specs/2027-01-01-cpanel-reseller-and-user-isolation-design.md) — including all 6 builder-check resolutions (backup dir outside `/home`, `docker_apps`/`git_deploy` deferred in `disabled`, non-PHP `PORT` + `nftables skuid` rules, `is_reseller_self` Root ownership, `zone_user` backfill + non-unique `contact_email`, `509` bandwidth auto-suspension/monthly reset, and `edit_pkg` grandfathering + async fan-out) — maps directly to Tasks 1–10.
2. **Step Scan:** Every task specifies exact files, interfaces (`Consumes`/`Produces`), named RED-first test assertions, and runnable verification commands with zero placeholder lines.
3. **Type Consistency:** `identity.Persona` (`root_admin`/`reseller`/`end_user`/`zone_user`), `hosting_accounts.suspended_by` (`''`/`root`/`reseller`/`root_reseller_cascade`/`bandwidth_limit`), `hosting_linux_uid_seq` (`2000–60000`), `hoist-reseller-<r>.slice`/`hoist-user-<username>.slice`, and `cpanel:*:v1:*` cache keys match identically across Tasks 1–10.
4. **Review Focus:** All 5 high-risk adversarial failure modes are explicitly pinned to named tests in owning tasks.
5. **Proportion:** Concise task contracts without bloated code transcripts; ready for parallel wave or sequential subagent execution.
