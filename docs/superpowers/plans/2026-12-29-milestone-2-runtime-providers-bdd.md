# Milestone 2: All 7 Modular Runtime Providers, Host RuntimeOps, Blue/Green Cutovers, Staging/Rollback & Godog BDD Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement host distro-aware runtime installation (`internal/agent/runtimeops`), all 7 modular `RuntimeProvider` plugins (`static`, `proxy`, `go`, `nodejs`, `python`, `php`, `dotnet`) passing `conformance.RunProviderContractSuite`, provider registration & Staging clone/promotion + Blue/Green zero-downtime + migration safety policy enforcement, and the real-infrastructure Godog Gherkin BDD suite (`tests/bdd/`).

**Architecture:** Each runtime provider lives as an independent Go package under `internal/modules/runtimes/providers/<id>/` sharing only small pure helpers in `providers/common` and implementing `runtimes.RuntimeProvider` verbatim without touching host-agent or other module internals. Host-side distro detection, SHA-256/GPG verification, TarSlip-safe atomic extraction, and `flock(2)` serialization live under `internal/agent/runtimeops`. All 7 providers register into `cmd/panel-server` via `providers.RegisterAll`, while `internal/services/orchestrator` enforces `MANUAL_ONLY` migration safety, `IrreversibleMigrationWarning` on rollback, and Blue/Green alternate-port zero-downtime cutovers verified end-to-end by Godog Gherkin BDD specs.

**Tech Stack:** Go `>= 1.24`, `github.com/cucumber/godog`, PostgreSQL 18, Dual Valkey 9.2 (`allkeys-lru` + `noeviction`), gRPC/protobuf (`gen/agent/v1`).

**Spec:** [2026-12-29-hosting-panel-design.md](file:///home/touhid/Documents/projects/hosting-panel/docs/superpowers/specs/2026-12-29-hosting-panel-design.md)

## Global Constraints

- Module `github.com/hosting-panel/hosting-panel`, Go `>= 1.24`, `go test -race -count=1 ./...` & `go vet ./...` 100% clean.
- Modular Monolith & service boundaries enforced by `tests/arch/boundaries_test.go`: `internal/modules/<A>` never imports `internal/modules/<B>/{repo,http}`, `internal/agent/...`, or `internal/services/...`; `internal/platform/...` never imports domain modules/services/agent.
- Zero raw shell concatenation (`sh -c ...`) anywhere; strict argv-only commands (`exec.CommandContext` / `runtimes.CommandRequest{Command: []string{...}}`).
- All 7 providers (`static`, `proxy`, `go`, `nodejs`, `python`, `php`, `dotnet`) MUST implement `runtimes.RuntimeProvider` verbatim and pass `conformance.RunProviderContractSuite` across all 4 Tier-1 distros (Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12, Rocky Linux 9).
- Global High-RPS Cache Policy preserved: L1-only + Pub/Sub `runtimes:catalog:v1:matrix`, post-commit `UnitOfWork` eviction on staging/app mutations, `Cache-Control: no-store, max-age=0` on auth/secrets/workflows/process status.
- Security invariants: SHA-256 + GPG verification before runtime extraction, host `flock(2)` on pkg/runtime installs, never install Python packages into system Python (always app venv), never pass Composer/DB secrets on CLI argv, Laravel & Django default `MANUAL_ONLY` migration policy, per-app PHP-FPM `0660` Unix sockets (`www-data` on Debian/Ubuntu, `nginx` on Rocky 9), optional Node PM2 strictly supervised under a single `systemd` unit (`PM2_HOME=/srv/apps/<app_id>/.pm2`), zero Go toolchain required on nodes hosting precompiled Go binaries, strict `.NET Runtime` vs `.NET SDK` separation.
- Zero mocked infrastructure success responses in BDD/integration suites (real PostgreSQL 18, real Dual Valkey, real `panel-server`, real `orchestrator`, real Unix-socket `node-agent`, real local HTTP servers for zero-downtime polling).

## Review Focus

1. **Archive/TarSlip & SHA-256/GPG bypass during runtime install:** Tampered digest, missing/invalid GPG signature when `VerifySignature: true`, or `../` / symlink tar member MUST fail closed and leave `/opt/runtimes` untouched. *(Pinned in Task 1.)*
2. **Nginx / PHP-FPM config injection via provider options:** Injection payloads (`\n`, `;`, `}`, `../`, `$(...)`, NUL) in `static_locations`, `extra_headers`, `pool_addresses`, `open_basedir`, or `extensions` MUST be rejected fail-closed before rendering. *(Pinned in Tasks 2, 5.)*
3. **Laravel / Django migration policy bypass:** Under default `MANUAL_ONLY`, deploying an app with pending migrations MUST NOT execute `artisan migrate` or `manage.py migrate` and MUST emit `"migrations skipped by policy"` in step metadata and audit log. *(Pinned in Tasks 4, 5, 6, 7.)*
4. **Zero-toolchain precompiled Go & .NET SCD deployment:** `ValidateRequirements` & `BuildApplication` MUST succeed on a node with zero Go/.NET SDK installed when deploying a precompiled Go binary or .NET SCD, while rejecting source builds when SDK is missing. *(Pinned in Tasks 3, 7.)*
5. **Blue/Green zero-downtime & cross-migration rollback warning:** Rolling back across a release that ran an irreversible DB migration MUST succeed atomically AND return an explicit `IrreversibleMigrationWarning`; failed Stage 7 readiness probes MUST preserve the active release with 0 HTTP 5xx under continuous polling. *(Pinned in Tasks 6, 7.)*

---

### Task 1: Host RuntimeOps (`internal/agent/runtimeops`) — Distro Detection, SHA-256/GPG Verification, TarSlip-Safe Extraction & Host `flock`

**Files:**
- Create: `internal/agent/runtimeops/distro.go`
- Create: `internal/agent/runtimeops/verify.go`
- Create: `internal/agent/runtimeops/installer.go`
- Create: `internal/agent/runtimeops/runtimeops_test.go`

**Interfaces:**
- Consumes: `internal/agent/exec.Runner`, `internal/agent/linux.FlockManager`, `internal/platform/crypto.{VerifySHA256,GPGVerifier}`.
- Produces:
  - `runtimeops.OSRelease{ID, VersionID, PrettyName, Arch string}`, `runtimeops.ParseOSRelease(r io.Reader) (OSRelease, error)`
  - `runtimeops.PackageManager` (`PkgApt`, `PkgDnf`) + `runtimeops.DetectPackageManager(os OSRelease) (PackageManager, error)` + `runtimeops.PackageInstallArgs(pm PackageManager, pkgs []string) ([]string, error)` (argv-only, rejecting unsafe package names)
  - `runtimeops.VerifyAndExtractTarGz(ctx context.Context, archivePath, destDir, expectedSHA256 string, verifyGPG bool, sigPath string, gpg crypto.GPGVerifier) error` (verifies SHA-256 & optional GPG signature BEFORE opening tar; rejects `..`, absolute paths, symlinks escaping `destDir`, device nodes; extracts into temp dir and atomically `os.Rename`s into `destDir`)
  - `runtimeops.Installer` (`InstallTarball(ctx, req TarballInstallRequest) (InstallOutcome, error)`, `InstallPackages(ctx, os OSRelease, pkgs []string) error`, `DetectVersions(runtimeName, binaryRelPath string) ([]DetectedVersion, error)`) serialized via `linux.FlockManager` (`pkg.lock` and `runtime-<name>.lock`)

- [ ] **Step 1: Write failing unit tests in `internal/agent/runtimeops/runtimeops_test.go`**
  - `TestParseOSReleaseAndDetectPackageManager`: parses Ubuntu 22.04, Ubuntu 24.04, Debian 12 (`apt-get`), Rocky Linux 9 (`dnf`), rejects unsupported distros and shell-injected package names (`php8.3;rm -rf /`).
  - `TestVerifyAndExtractTarGzRejectsTamperedDigestMissingGPGAndTarSlip` (Review Focus #1): tests valid `.tar.gz` extraction into temp `/opt/runtimes/go/1.23.0`, tampered SHA-256 fails closed leaving dest untouched, `verifyGPG=true` with failing/nil `GPGVerifier` fails closed, `../escape` tar entry fails closed, symlink escaping root fails closed.
  - `TestInstallerFlockSerializationAndMultiVersionCoexistence`: installs two versions (`20.18.0` and `22.14.0`) under temp `/opt/runtimes/node/`, verifies concurrent installs serialize on `runtime-node.lock`, and `DetectVersions("node", "bin/node")` returns both coexisting versions cleanly.
- [ ] **Step 2: Run test to verify failure**
  - Run: `go test ./internal/agent/runtimeops/...`
  - Expected: FAIL with undefined package/symbols.
- [ ] **Step 3: Implement `distro.go`, `verify.go`, and `installer.go`**
  - Strictly argv-only package commands (`apt-get -y -o Dpkg::Options::=--force-confdef install -- <pkgs...>`, `dnf -y install -- <pkgs...>`). Validate package names against `^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$`.
- [ ] **Step 4: Run tests with race detector & boundary check**
  - Run: `go test -race -count=1 -v ./internal/agent/runtimeops/... ./tests/arch/... && go vet ./...`
  - Expected: PASS (0 failures, 0 races, 0 vet issues).
- [ ] **Step 5: Commit**
  - Run: `git add internal/agent/runtimeops && git commit -m "feat(agent): add distro-aware runtimeops installer with SHA-256/GPG verification and flock"`

---

### Task 2: Shared Provider Helpers + `static` & `proxy` Providers + Nginx Pool/Compression/gRPC/Rate-Limit Extensions

**Files:**
- Modify: `internal/agent/nginx/template.go`
- Create: `internal/modules/runtimes/providers/common/common.go`
- Create: `internal/modules/runtimes/providers/static/provider.go`, `internal/modules/runtimes/providers/static/provider_test.go`
- Create: `internal/modules/runtimes/providers/proxy/provider.go`, `internal/modules/runtimes/providers/proxy/provider_test.go`
- Create: `tests/golden/nginx_static.golden`, `tests/golden/nginx_proxy.golden`
- Modify: `tests/golden/golden_test.go`

**Interfaces:**
- Consumes: `internal/modules/runtimes.RuntimeProvider`, `tests/conformance.RunProviderContractSuite`, `internal/agent/nginx.SiteSpec`.
- Produces:
  - `nginx.UpstreamProxyPool` + `SiteSpec` fields `PoolAddresses []string`, `GRPCEnabled bool`, `RateLimitRPS int`, `EnableCompression bool` (rendering Brotli/Gzip + immutable asset cache headers for static sites, `upstream` pool + `grpc_pass` + `limit_req_zone`/`limit_req` for reverse proxy, strictly sanitizing every field against `\n`, `;`, `}`, `../`, `$(...)`, NUL while keeping existing `nginx_site.golden` byte-identical!).
  - `common.Tier1Distros(id runtimes.ProviderID, minVer, maxVer string) []runtimes.DistroCompatibilityMatrix`, `common.ReportTier1Compatibility(...)`, `common.ValidateSafeVersion(v string) error`, `common.ValidateNoInjection(field, val string) error`, `common.SortAvailableDesc(...)`.
  - `static.NewProvider() *static.Provider` implementing `runtimes.RuntimeProvider` (HTML/CSS/JS, React/Vue/Vite/Hugo/Eleventy/Next.js/Astro static export, optional build step, SPA fallback `try_files $uri $uri/ /index.html`, Brotli/Gzip, immutable assets, zero background process footprint).
  - `proxy.NewProvider() *proxy.Provider` implementing `runtimes.RuntimeProvider` (managed Nginx proxy vhosts, load-balanced upstream pools, WebSocket/gRPC, custom headers, rate limiting, TLS termination, zero background process footprint).

- [ ] **Step 1: Write failing provider conformance, injection & golden snapshot tests**
  - `internal/modules/runtimes/providers/static/provider_test.go`: runs `conformance.RunProviderContractSuite(t, static.NewProvider(), fakeNode)`, verifies SPA fallback, optional Vite/Hugo build command, zero background service (`UnitName == ""`), and rejects injection in `static_root`/`extra_headers` (Review Focus #2).
  - `internal/modules/runtimes/providers/proxy/provider_test.go`: runs `conformance.RunProviderContractSuite(t, proxy.NewProvider(), fakeNode)`, verifies load-balanced `UpstreamProxyPool`, WebSocket/gRPC toggles, rate limit, custom headers, zero background process, and rejects injection in `pool_addresses`/`extra_headers` (Review Focus #2).
  - `tests/golden/golden_test.go`: add `TestNginxStaticMatchesGolden`, `TestNginxProxyMatchesGolden`, and injection tests for `PoolAddresses`/`StaticLocations`/`ExtraHeaders` while verifying existing `TestNginxSiteMatchesGolden` remains unchanged.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/modules/runtimes/providers/... ./tests/golden/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `nginx` extensions, `providers/common`, `providers/static`, `providers/proxy`, and golden files**
- [ ] **Step 4: Run tests with race detector & boundary check**
  - Run: `go test -race -count=1 -v ./internal/agent/nginx/... ./internal/modules/runtimes/providers/... ./tests/golden/... ./tests/arch/... && go vet ./...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Run: `git add internal/agent/nginx internal/modules/runtimes/providers/common internal/modules/runtimes/providers/static internal/modules/runtimes/providers/proxy tests/golden && git commit -m "feat(runtimes): add static and reverse proxy providers with Nginx pool, gRPC, compression, and golden tests"`

---

### Task 3: Go (`providers/golang`) & ASP.NET Core (`providers/dotnet`) Runtime Providers

**Files:**
- Create: `internal/modules/runtimes/providers/golang/provider.go`, `internal/modules/runtimes/providers/golang/provider_test.go`
- Create: `internal/modules/runtimes/providers/dotnet/provider.go`, `internal/modules/runtimes/providers/dotnet/provider_test.go`

**Interfaces:**
- Consumes: `internal/modules/runtimes`, `internal/modules/runtimes/providers/common`, `tests/conformance`.
- Produces:
  - `golang.NewProvider() *golang.Provider` (`ID() == runtimes.ProviderGo`):
    - Coexisting `/opt/runtimes/go/<ver>`, `go.mod` auto-detection, isolated `GOMODCACHE`, cross-compilation (`GOOS`/`GOARCH`), source build (`go build -ldflags="-s -w"`), ELF binary header + SHA-256 verification.
    - **Precompiled native binary mode (`options["artifact_mode"] == "prebuilt_binary"`):** `ValidateRequirements` succeeds with **zero Go toolchain installed** on the host (Review Focus #4), whereas source builds fail validation when Go is missing!
    - Frameworks: Gin, Fiber, Echo, Chi, Beego, `net/http`, generic worker (`IsWorker: true` skips Nginx), scheduled `systemd.timer` metadata support.
  - `dotnet.NewProvider() *dotnet.Provider` (`ID() == runtimes.ProviderDotNet`):
    - Strict `.NET`/`ASP.NET Core Runtime` vs `.NET SDK` separation under `/opt/runtimes/dotnet/<ver>` (`InstallOptions.IncludeSDK` installs SDK on build nodes; runtime-only on production nodes).
    - Supports `deployment_mode`: `fdd` (requires ASP.NET Core Runtime only, zero SDK needed), `scd` (self-contained binary — requires zero runtime/SDK on prod host!), `source` (requires `.NET SDK` — Review Focus #4).
    - Kestrel localhost or Unix socket (`ASPNETCORE_URLS`), `ASPNETCORE_ENVIRONMENT`, `ServiceType = "notify"` when `options["systemd_notify"] == "true"`, Nginx `X-Forwarded-For`/`X-Forwarded-Proto`, background `IHostedService` workers (`IsWorker: true`).

- [ ] **Step 1: Write failing conformance & runtime-specific unit tests**
  - `golang/provider_test.go`: `conformance.RunProviderContractSuite`, zero-toolchain precompiled Go binary validation & ELF verification (Review Focus #4), source build `-ldflags="-s -w"` + isolated `GOMODCACHE` + cross-compile env, missing Go toolchain fails source build, worker mode skips Nginx.
  - `dotnet/provider_test.go`: `conformance.RunProviderContractSuite`, FDD vs SCD vs source-build Runtime/SDK separation (Review Focus #4), Kestrel Unix socket vs localhost, `Type=notify` unit spec, `ASPNETCORE_ENVIRONMENT`, `IHostedService` worker.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/modules/runtimes/providers/golang/... ./internal/modules/runtimes/providers/dotnet/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `golang/provider.go` and `dotnet/provider.go`**
- [ ] **Step 4: Run tests with race detector & boundary check**
  - Run: `go test -race -count=1 -v ./internal/modules/runtimes/providers/golang/... ./internal/modules/runtimes/providers/dotnet/... ./tests/arch/... && go vet ./...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Run: `git add internal/modules/runtimes/providers/golang internal/modules/runtimes/providers/dotnet && git commit -m "feat(runtimes): add Go (source + zero-toolchain binary) and ASP.NET Core providers"`

---

### Task 4: Node.js / Bun (`providers/nodejs`) & Python (`providers/python`) Runtime Providers

**Files:**
- Create: `internal/modules/runtimes/providers/nodejs/provider.go`, `internal/modules/runtimes/providers/nodejs/provider_test.go`
- Create: `internal/modules/runtimes/providers/python/provider.go`, `internal/modules/runtimes/providers/python/provider_test.go`

**Interfaces:**
- Consumes: `internal/modules/runtimes`, `internal/modules/runtimes/providers/common`, `tests/conformance`.
- Produces:
  - `nodejs.NewProvider() *nodejs.Provider` (`ID() == runtimes.ProviderNodeJS`):
    - Coexisting `/opt/runtimes/node/<ver>` + optional `/opt/runtimes/bun/<ver>`, package managers (`npm`, `pnpm`, `yarn`, `corepack`, `bun`).
    - Overridable framework presets: Next.js (`ssr`, `standalone`, `static`), NestJS, Express, Fastify, Nuxt, Remix, SvelteKit, Astro, generic HTTP/worker.
    - Separate install/build/start + monorepo `working_dir`; native `systemd` default + optional isolated PM2 strictly under ONE `systemd` unit with `PM2_HOME=/srv/apps/<app_id>/.pm2` (`pm2-runtime`); `SIGTERM` + configurable `TimeoutStopSec`; Nginx WebSocket `Upgrade`/`Connection` + configurable proxy read timeouts; non-HTTP background workers (`IsWorker: true` without port/vhost).
  - `python.NewProvider() *python.Provider` (`ID() == runtimes.ProviderPython`):
    - Coexisting `/opt/runtimes/python/<ver>`, **strict invariant: NEVER installs into system Python** (dedicated app venv under `<releaseDir>/.venv`, supporting `venv`, `uv`, `poetry`, `pdm`, `pip-tools`, `pip`).
    - Frameworks: Django, Flask, FastAPI, Starlette, Sanic, Pyramid, generic WSGI/ASGI via `gunicorn`, `uvicorn`, `hypercorn`, `waitress` under `systemd`.
    - Django workflows: `manage.py` inside app venv, strictly policy-gated `migrate --noinput` (`MANUAL_ONLY` default recording `"migrations skipped by policy"` in artifact metadata — Review Focus #3), `collectstatic --noinput`, Nginx `/static/` + `/media/` `StaticLocations`, Celery/Dramatiq/RQ worker unit specs + `systemd.timer` metadata; Gunicorn `ExecReload` `HUP` + `--max-requests 1000 --max-requests-jitter 100`.

- [ ] **Step 1: Write failing conformance & runtime-specific unit tests**
  - `nodejs/provider_test.go`: `conformance.RunProviderContractSuite`, framework presets (Next.js standalone/SSR/static, NestJS, Fastify, Bun), monorepo `working_dir`, isolated PM2 `PM2_HOME=/srv/apps/<app_id>/.pm2` under single `systemd` unit, WebSocket headers + `TimeoutStopSec`, non-HTTP worker mode.
  - `python/provider_test.go`: `conformance.RunProviderContractSuite`, strict venv isolation (asserting `pip`/`uv`/`poetry` ALWAYS target `<releaseDir>/.venv`, never `/usr/bin/pip`), Django `MANUAL_ONLY` skips `migrate --noinput` and records `"migrations skipped by policy"` (Review Focus #3), `AUTO` runs `migrate --noinput`, `collectstatic --noinput` + `/static/` & `/media/` Nginx locations, Gunicorn `HUP` reload & `max-requests`/`max-requests-jitter`, Celery worker unit.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/modules/runtimes/providers/nodejs/... ./internal/modules/runtimes/providers/python/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `nodejs/provider.go` and `python/provider.go`**
- [ ] **Step 4: Run tests with race detector & boundary check**
  - Run: `go test -race -count=1 -v ./internal/modules/runtimes/providers/nodejs/... ./internal/modules/runtimes/providers/python/... ./tests/arch/... && go vet ./...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Run: `git add internal/modules/runtimes/providers/nodejs internal/modules/runtimes/providers/python && git commit -m "feat(runtimes): add Node.js/Bun and Python (venv/Django/WSGI-ASGI) providers"`

---

### Task 5: PHP (`providers/php`) Provider — Per-App FPM Pools, Auto-Tuning & Laravel Safety Policy

**Files:**
- Create: `internal/modules/runtimes/providers/php/fpm.go`
- Create: `internal/modules/runtimes/providers/php/laravel.go`
- Create: `internal/modules/runtimes/providers/php/provider.go`
- Create: `internal/modules/runtimes/providers/php/provider_test.go`
- Create: `tests/golden/php_fpm_pool.golden`
- Modify: `tests/golden/golden_test.go`

**Interfaces:**
- Consumes: `internal/modules/runtimes`, `internal/modules/runtimes/providers/common`, `tests/conformance`.
- Produces:
  - `php.NewProvider() *php.Provider` (`ID() == runtimes.ProviderPHP`)
  - `php.CalculateMaxChildren(memoryMaxMB, perWorkerMB int64) int` (reserves 64 MiB headroom, minimum 2 workers, default `perWorkerMB = 48`)
  - `php.RenderFPMPool(spec FPMPoolSpec) (string, error)` (per-app pool `[app_<short_id>]`, `user`/`group = app_<short_id>`, `listen.owner = app_<short_id>`, `listen.group = www-data` on Ubuntu/Debian or `nginx` on Rocky 9, `listen.mode = 0660`, `pm.max_children`, isolated `open_basedir`, `upload_tmp_dir`, `session.save_path`; rejects injection payloads in every field — Review Focus #2!)
  - Laravel automation (`laravel.go`): `composer install --no-dev --optimize-autoloader` (with Composer auth strictly via `COMPOSER_AUTH` env/file — NEVER CLI argv!), `artisan storage:link`, `config:cache`, `route:cache`, `view:cache`; **strict migration safety policy (`MANUAL_ONLY` default):** NEVER executes `artisan migrate --force` unless policy is `AUTO_WITH_SNAPSHOT` or `AUTO`, recording `"migrations skipped by policy"` in `BuildArtifact.Metadata["migration_audit"]` (Review Focus #3); companion unit builders for Queue Workers (`queue:work` / Horizon), Laravel Reverb (WS + Nginx proxy), Laravel Octane (Swoole/FrankenPHP/RoadRunner), and `systemd.timer` for `schedule:run`.

- [ ] **Step 1: Write failing conformance, golden FPM, injection & Laravel policy tests**
  - `php/provider_test.go`: `conformance.RunProviderContractSuite`, `CalculateMaxChildren` boundary math, Ubuntu/Debian `www-data` vs Rocky 9 `nginx` socket group `0660`, Composer auth never in argv, Laravel `MANUAL_ONLY` skips `artisan migrate` and records `"migrations skipped by policy"` (Review Focus #3), `AUTO_WITH_SNAPSHOT` records snapshot + runs `artisan migrate --force`, Queue/Horizon/Reverb/Octane/timer specs, injection rejection in `open_basedir`/`extensions` (Review Focus #2).
  - `tests/golden/golden_test.go`: `TestPHPFPMMatchesGolden` matching `tests/golden/php_fpm_pool.golden` + injection fuzz/table test.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/modules/runtimes/providers/php/... ./tests/golden/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `fpm.go`, `laravel.go`, `provider.go`, and `php_fpm_pool.golden`**
- [ ] **Step 4: Run tests with race detector & boundary check**
  - Run: `go test -race -count=1 -v ./internal/modules/runtimes/providers/php/... ./tests/golden/... ./tests/arch/... && go vet ./...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Run: `git add internal/modules/runtimes/providers/php tests/golden && git commit -m "feat(runtimes): add PHP provider with per-app FPM auto-tuning, golden tests, and Laravel migration policy"`

---

### Task 6: All-7 Provider Registration, Staging Clone/Promotion, Blue/Green Zero-Downtime & Migration Audit Wiring

**Files:**
- Create: `internal/modules/runtimes/providers/register.go`, `internal/modules/runtimes/providers/register_test.go`
- Modify: `cmd/panel-server/wire.go`
- Modify: `internal/modules/applications/types.go`, `internal/modules/applications/service.go`, `internal/modules/applications/http/handlers.go`, `internal/modules/applications/service_test.go`
- Modify: `internal/modules/workflows/types.go`, `internal/modules/workflows/service.go`, `internal/modules/workflows/http/handlers.go`
- Modify: `internal/services/orchestrator/types.go`, `internal/services/orchestrator/saga.go`, `internal/services/orchestrator/orchestrator_test.go`
- Modify: `cmd/orchestrator/hydrator.go`

**Interfaces:**
- Consumes: All 7 provider packages, `applications.Service`, `workflows.Service`, `orchestrator.Orchestrator`, `identity.AuditLog` (via narrow interface in `cmd/panel-server`).
- Produces:
  - `providers.RegisterAll(reg *runtimes.Registry) error` (registers all 7 providers; wired into `cmd/panel-server/wire.go`!)
  - `applications.Service.CloneToStaging(ctx, userID, prodAppID string, req CloneToStagingRequest) (AppSpec, error)` (`POST /api/v1/apps/{id}/staging/clone`) — clones prod AppSpec within the same `(ZoneID, SubzoneID)` with isolated staging domain, separate logical DB attachment, separate secrets, and `StagingOfAppID = prodAppID` (enforcing quota, domain scope, fail-closed `404`, and post-commit cache eviction).
  - `POST /api/v1/apps/{id}/staging/promote` — promotes a verified staging app's active release artifact/commit SHA into a production `DEPLOY_APP` workflow (fail-closed `404` if caller lacks access to both staging and prod!).
  - Orchestrator migration policy & rollback warning:
    - Hydrates `MigrationPolicy` (`MANUAL_ONLY` default) and `HasPendingMigrations`/`MigrationCommand` into `DeployPayload`.
    - When `MigrationPolicy == "MANUAL_ONLY"` and `HasPendingMigrations == true`: NEVER runs migration command, records `"migrations skipped by policy"` in step output JSON AND invokes optional `AuditSink` (`RecordAudit`) (Review Focus #3).
    - When migrations run (`AUTO`/`AUTO_WITH_SNAPSHOT`): persists `IrreversibleMigrationRan: true` on `ReleaseRecord`.
    - On `ROLLBACK_APP`: if any intermediate release between active and target had `IrreversibleMigrationRan == true`, completes rollback atomically AND records explicit `IrreversibleMigrationWarning` in workflow step output & result (Review Focus #5).
    - Live Blue/Green test proving alternate-port switch (`Port` <-> `AlternatePort`) + graceful drain of `PreviousUnitName` serves 0 HTTP 5xx under continuous HTTP polling!

- [ ] **Step 1: Write failing tests**
  - `providers/register_test.go`: `TestRegisterAllPassesConformanceSuiteForAll7Providers` iterating over all 7 registered providers and running `conformance.RunProviderContractSuite` on every single one!
  - `applications/service_test.go`: `TestCloneToStagingEnforcesScopeIsolationQuotaAndPostCommitEviction`.
  - `orchestrator/orchestrator_test.go`: `TestMigrationPolicyManualOnlySkipsAndAudits`, `TestRollbackAcrossIrreversibleMigrationEmitsWarning` (Review Focus #5), and `TestBlueGreenAlternatePortCutoverZero5xxUnderLiveLoad` (real `httptest` / local TCP servers toggled behind a switching reverse proxy under continuous HTTP polling!).
- [ ] **Step 2: Run tests to verify failure**
  - Run: `go test ./internal/modules/runtimes/providers ./internal/modules/applications/... ./internal/services/orchestrator/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `register.go`, `wire.go` registration, Staging clone/promote, and orchestrator migration/rollback/Blue-Green hooks**
- [ ] **Step 4: Run full workspace tests with race detector & boundary check**
  - Run: `go test -race -count=1 -v ./internal/modules/runtimes/providers/... ./internal/modules/applications/... ./internal/modules/workflows/... ./internal/services/orchestrator/... ./cmd/panel-server/... ./cmd/orchestrator/... ./tests/arch/... && go vet ./...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - Run: `git add internal/modules/runtimes/providers/register.go internal/modules/runtimes/providers/register_test.go cmd/panel-server/wire.go cmd/orchestrator/hydrator.go internal/modules/applications internal/modules/workflows internal/services/orchestrator && git commit -m "feat(platform): register all 7 runtime providers, add staging clone/promote, migration policy audit, and blue/green rollback warnings"`

---

### Task 7: Godog Gherkin BDD Test Suite (`tests/bdd/`)

**Files:**
- Modify: `go.mod`, `go.sum` (add `github.com/cucumber/godog`)
- Create: `tests/bdd/features/zero_downtime_rollback.feature`
- Create: `tests/bdd/features/laravel_migration_policy.feature`
- Create: `tests/bdd/features/go_precompiled_binary.feature`
- Create: `tests/bdd/features/zone_subzone_rbac.feature`
- Create: `tests/bdd/bdd_test.go`
- Create: `tests/bdd/steps_deploy_test.go`
- Create: `tests/bdd/steps_runtimes_test.go`
- Create: `tests/bdd/steps_rbac_test.go`

**Interfaces:**
- Consumes: All 4 real compiled binaries (`cmd/panel-server`, `cmd/orchestrator`, `cmd/node-agent`, `cmd/telemetry-service`), real ephemeral PostgreSQL 18 + Dual Valkey, real local HTTP reverse proxy/load poller, and a real compiled Linux `amd64` Go binary fixture for `edge-worker`!
- Produces: Executable `go test -race -count=1 -v ./tests/bdd/...` running all 4 Gherkin feature suites with zero mocked OS/API success responses:
  1. `zero_downtime_rollback.feature`: Exact scenarios from Enterprise Spec §G.3 (successful zero-downtime v1 -> v2 upgrade under continuous polling with 0 HTTP 5xx + v1 drained; broken v3-bad failing readiness probe after 3 attempts -> `ROLLED_BACK`, v1 continues serving, 0 HTTP 5xx, failure logs accessible via API).
  2. `laravel_migration_policy.feature`: Exact scenario from Enterprise Spec §G.3 (`billing-api` PHP Laravel with `MANUAL_ONLY` deploys commit with pending migration -> completes without executing `artisan migrate` + audit/step log records `"migrations skipped by policy"`).
  3. `go_precompiled_binary.feature`: Exact scenario from Enterprise Spec §G.3 (minimal node with no Go toolchain installed -> upload real compiled Linux amd64 Go binary for `edge-worker` -> hardened `systemd` unit provisioned -> app starts and responds HTTP 200 through live proxy!).
  4. `zone_subzone_rbac.feature`: Executable scenarios verifying `global_admin`, `zone_cascade`, `zone_only` strictly hiding child Subzones (`404`), `subzone_only` strictly hiding parent Zone & sibling Subzones (`404`), and composable `zone_only + subzone_only` seeing exact union!

- [ ] **Step 1: Add `github.com/cucumber/godog` and write all 4 `.feature` files + initial failing `bdd_test.go`**
- [ ] **Step 2: Run test to verify failure**
  - Run: `go test -v ./tests/bdd/...`
  - Expected: FAIL with undefined step definitions.
- [ ] **Step 3: Implement real-infrastructure BDD step definitions (`steps_deploy_test.go`, `steps_runtimes_test.go`, `steps_rbac_test.go`)**
- [ ] **Step 4: Run full BDD suite + full repo test suite with race detector**
  - Run: `go test -race -count=1 -v ./tests/bdd/... ./tests/arch/... && go test -race -count=1 ./... && go vet ./...`
  - Expected: 100% PASS (all Gherkin scenarios green, 0 skipped, 0 pending, 0 races, 0 vet issues).
- [ ] **Step 5: Commit**
  - Run: `git add go.mod go.sum tests/bdd && git commit -m "test(bdd): add real-infrastructure Godog Gherkin BDD suite for Milestone 2"`
