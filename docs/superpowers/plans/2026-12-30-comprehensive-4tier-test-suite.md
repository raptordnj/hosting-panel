# Comprehensive 4-Tier Testing Suite (Unit, Integration, BDD & Playwright E2E) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Achieve complete, zero-mock, 4-tier automated test coverage (**Unit**, **Integration**, **Gherkin BDD**, and **Playwright Headless Chromium E2E**) across every feature domain of the Hosting Panel platform (`v0.1`–`v0.3.1`), including targeted TDD fixes for the 5 real-OS Debian 13.8.0 findings, wired into `Makefile` and `.github/workflows/ci.yml`.

**Architecture:** Build directly on the existing real-infrastructure harnesses (`tests/bdd/bdd_test.go`, `tests/e2e/helpers/live-stack.ts`, and `tests/integration/milestone1/harness_test.go`) booting compiled `panel-server`, `orchestrator`, `node-agent`, and `telemetry-service` binaries against real ephemeral PostgreSQL + dual isolated Valkey instances (`allkeys-lru` cache + `noeviction` AOF queue). Fill all Go and React/TS unit gaps, add a multi-replica full-stack integration suite covering all `v0.3.0`/`v0.3.1` modules and cross-replica cache policy verification, expand Godog BDD from 4 to 10 `.feature` files, and expand Playwright E2E from 4 to 10 `.spec.ts` files with `retries: 0` and zero console/page errors.

**Tech Stack:** Go (`testing`, `-race`, `httptest`, `pgxpool`, `go-redis`, `godog` Cucumber/Gherkin), TypeScript + Vitest + React Testing Library (`web/`), Playwright + headless Chromium (`tests/e2e/`), real PostgreSQL, real Valkey, real Nginx (`nginx -t`).

**Spec:** `docs/superpowers/specs/2026-12-29-hosting-panel-design.md`

---

## Global Constraints

- **Zero mocked infrastructure in Integration, BDD, and E2E tiers:** Every Tier 2–4 test runs against real compiled binaries, real PostgreSQL, and real dual Valkey (`allkeys-lru` + `noeviction` AOF).
- **Zero flaky retries:** `go test -race -count=1` and Playwright `retries: 0` with `0` console errors and `0` uncaught `pageerror` exceptions.
- **Modular Monolith import boundaries preserved:** `go test -race -count=1 ./tests/arch/...` must remain 100% green.
- **Global High-RPS Cache Policy verified:** Cached read paths assert `0` redundant SQL queries on repeat hits and cross-replica L1 Pub/Sub invalidation post-commit; all sensitive/live paths (`/auth/*`, `/secrets`, `/files/*`, `/access/*`, `/terminal/ws`, `/cron/*/run*`, `/backups*`, `/services`, `/fail2ban`, `/audit`, `/2fa/*`, `/metrics/live`) strictly assert `Cache-Control: no-store`.
- **Fail-closed security:** Cross-scope reads/writes return `404` (IDOR prevention); unauthenticated calls return `401`; zero secret/password leakage in API responses, FileZilla XML, or logs.

## Review Focus

1. **Cross-scope `404` IDOR leakage across `v0.3.0` modules:** A `zone_only` or `subzone_only` user targeting an out-of-scope `appId` on `/files/*`, `/access/*`, `/terminal/ws`, `/domains/*`, `/cron/*`, `/databases/*`, `/backups/*`, or `/security/rules` must receive `404` (never `403` revealing existence or `200`). *(Pinned in Tasks 5, 6, 7, 8, 10)*
2. **Filesystem & Backup jail escapes:** Relative `..` paths, nested symlinks escaping `/srv/apps/<appId>`, setuid/setgid `chmod` (`4755`/`2755`), and local backup paths escaping `BackupsDir/<appId>` must fail closed (`400`/`403`). *(Pinned in Tasks 2, 5, 7)*
3. **WebSocket PTY privilege & origin isolation:** Terminal PTY must refuse `uid=0`/`gid=0`, drop the `hosting-panel` supplementary group, reject unauthenticated or cross-origin upgrades, and reap child processes on disconnect. *(Pinned in Tasks 2, 3, 5, 7, 10)*
4. **Deployment/Rollback lifecycle races & cleanup:** `ROLLBACK_CUTOVER` cold-start readiness grace polling, release-scoped unit lookup in process control, active unit `EnableOnBoot` across reboot, and Nginx vhost cleanup on `DELETE /api/v1/apps/{id}`. *(Pinned in Tasks 2, 6, 11)*
5. **Cross-replica L1 cache staleness & `no-store` header regressions:** Mutations on `panel-server` replica A must evict cached L1 snapshots on replica B post-commit via Valkey Pub/Sub; live/sensitive routes must never omit `Cache-Control: no-store`. *(Pinned in Tasks 1, 5, 6, 8)*

---

### Task 1: Untested Go HTTP Packages & SQL Migrations Integrity

**Files:**
- Create: `internal/modules/nodes/http/handlers_test.go`
- Create: `internal/modules/workflows/http/handlers_test.go`
- Create: `migrations/migrations_test.go`

**Interfaces:**
- Consumes: `internal/modules/nodes` (`Service`, `HTTP` handlers in `internal/modules/nodes/http`), `internal/modules/workflows` (`Service`, `Handler` in `internal/modules/workflows/http`), `internal/platform/db` (`ApplyMigrations`), `migrations` embedded SQL files.
- Produces: Complete unit test coverage for `internal/modules/nodes/http`, `internal/modules/workflows/http`, and `migrations`.

- [ ] **Step 1: Add complete unit tests for `internal/modules/nodes/http`**
  - Create `internal/modules/nodes/http/handlers_test.go` testing every registered route: `GET /api/v1/nodes`, `POST /api/v1/nodes`, `GET /api/v1/nodes/{id}`, `DELETE /api/v1/nodes/{id}`, `POST /api/v1/nodes/{id}/heartbeat`, `POST /api/v1/nodes/{id}/drift`, `GET /api/v1/nodes/{id}/drift`.
  - Assert unauthenticated `401`, non-admin `403`, unknown node `404`, malformed JSON `400`, happy-path responses (`200`/`201`/`204`), and `Cache-Control: no-store` on `POST /api/v1/nodes`, `heartbeat`, `POST/GET drift`.

- [ ] **Step 2: Add complete unit tests for `internal/modules/workflows/http`**
  - Create `internal/modules/workflows/http/handlers_test.go` testing every registered route: `POST /api/v1/apps/{id}/deploy`, `POST /api/v1/apps/{id}/rollback`, `POST /api/v1/apps/{id}/staging/promote`, `GET /api/v1/workflows/{id}`, `GET /api/v1/apps/{id}/workflows`.
  - Assert `Idempotency-Key` header fallback when omitted from JSON body, `401` unauth, `403` forbidden, `404` out-of-scope IDOR, `400` invalid payload, `409` idempotency conflict, `503` enqueue failed, `202 Accepted` / `200 OK`, and `Cache-Control: no-store` on every endpoint.

- [ ] **Step 3: Add real PostgreSQL SQL migration integrity tests in `migrations/migrations_test.go`**
  - Spin up ephemeral local PostgreSQL (using `initdb`/`postgres` on an ephemeral port, matching `internal/platform/db` patterns) and apply `0001_initial_schema.sql` and `0002_panel_expansion.sql`.
  - Verify both versions are recorded in `schema_migrations`, re-running migrations is idempotent, all 13 `v0.3.0` expansion tables exist (`app_access_accounts`, `app_ssh_keys`, `app_certificates`, `app_redirects`, `app_nginx_settings`, `app_cron_jobs`, `app_cron_runs`, `app_databases`, `backup_targets`, `app_backup_policies`, `app_backup_snapshots`, `node_firewall_rules`, `app_security_rules`, `identity_totp_factors` — verify exact table names from `0002_panel_expansion.sql`), and key FK cascades & unique constraints hold.

- [ ] **Step 4: Run verification**
  - Run: `go test -race -count=1 -v ./internal/modules/nodes/http ./internal/modules/workflows/http ./migrations`
  - Expected: All tests PASS with 0 warnings and 0 race findings.

- [ ] **Step 5: Commit**
  - `git add internal/modules/nodes/http/handlers_test.go internal/modules/workflows/http/handlers_test.go migrations/migrations_test.go`
  - `git commit -m "test(unit): add nodes/http, workflows/http, and SQL migrations unit suites"`

---

### Task 2: TDD Regression Unit Tests & Targeted Fixes for Real-OS Findings

**Files:**
- Modify: `cmd/panel-server/adapters.go`
- Create: `cmd/panel-server/adapters_test.go`
- Modify: `internal/modules/observability/service.go`
- Modify: `internal/modules/observability/service_test.go`
- Modify: `internal/services/orchestrator/saga.go`
- Modify: `internal/services/orchestrator/rollback.go`
- Create: `internal/services/orchestrator/rollback_test.go`
- Modify: `internal/agent/systemd/unit.go` (if `Environment=PORT=` needs emission when `Port > 0`) & `internal/agent/systemd/unit_test.go` (update golden if needed — verify `tests/golden/...` stays green!)
- Modify: `internal/modules/applications/service.go` & `internal/modules/applications/service_test.go`
- Modify: `internal/agent/files/jail_test.go`
- Modify: `internal/agent/access/terminal_test.go`

**Interfaces:**
- Produces:
  1. `backupsAppScopeLookupAdapter.GetAppScope` leaves `AppDir: ""` so `node-agent` cleanly resolves `filepath.Join(a.cfg.AppsRoot, appID)` across both production `/srv/apps` and isolated test `--apps-root` temp dirs; and `backups` local snapshot destination resolves cleanly inside `<local_path>/<appID>/<snapshotId>.tar.gz.enc` matching `ensureAllowedAppBackupPath`.
  2. `observability.Service` resolves the active release-scoped systemd unit (`app-<appId>-<releaseId>.service`) via an optional active-release lookup port (falling back cleanly to `app-<appId>.service`) so `GET .../process/status` and `POST .../process/{action}` operate on the real live unit.
  3. `orchestrator` `ROLLBACK_CUTOVER` uses bounded startup grace polling (`5s..60s`, matching `DEPLOY_APP` Stage 7) instead of a single immediate probe; `AtomicCutover` enables the active release unit on boot (`EnableOnBoot`) and disables the previous release unit; `ApplyServiceUnit` emits `Environment=PORT=<Port>` (before `EnvironmentFile=` or as explicit runtime env without breaking existing `tests/golden/systemd_unit.golden` — inspect `tests/golden/golden_test.go` first so golden expectations stay consistent!).
  4. `applications.Service.DeleteApp` invokes an optional `NginxDecommissioner` port (best-effort/clean removal of managed Nginx vhost config on `DELETE /api/v1/apps/{id}`, wired in `cmd/panel-server`).
  5. Extended fuzz/edge unit tests in `internal/agent/files/jail_test.go` (nested relative symlink escape, double-dot normalization) and `internal/agent/access/terminal_test.go` (fail-closed `uid==0`/`gid==0` and supplementary group drop).

- [ ] **Step 1: TDD Backup adapter & path resolution (`cmd/panel-server/adapters_test.go` + `adapters.go` + `internal/modules/backups/service.go`)**
  - Write failing test verifying `backupsAppScopeLookupAdapter.GetAppScope` returns empty `AppDir` (delegating root resolution to `node-agent`'s `AppsRoot`) and `CreateSnapshot` builds `LocalDestPath` under `<local_path>/<appID>/<snapID>.tar.gz.enc` (matching `node-agent` `ensureAllowedAppBackupPath`). Fix minimally and verify PASS.

- [ ] **Step 2: TDD Release-scoped unit resolution in `observability` (`internal/modules/observability/service.go` & `cmd/panel-server/adapters.go`)**
  - Write failing test in `internal/modules/observability/service_test.go` verifying `GetProcessStatus` and `ControlProcess` target the active release unit `app-<appId>-<releaseId>.service` when an active release exists, and fall back to `app-<appId>.service` when none exists. Wire active-release lookup in `cmd/panel-server/adapters.go`. Verify PASS.

- [ ] **Step 3: TDD Rollback startup grace polling, `EnableOnBoot` on `AtomicCutover`, and blue/green `PORT` handling**
  - Write failing test in `internal/services/orchestrator/rollback_test.go` proving `ROLLBACK_CUTOVER` tolerates a brief cold-start `connection refused` (e.g. 2 initial probe failures followed by HTTP 200 within grace window) and succeeds, AND proving `AtomicCutover` enables the active release unit on boot (`EnableOnBoot: true` / `systemctl enable` semantics) while disabling the replaced unit.
  - Implement minimal fix in `rollback.go` and `saga.go` (and `Environment=PORT=` if `Port > 0` without breaking `tests/golden/...` — inspect `tests/golden/` before touching `systemd/unit.go`). Verify PASS including `go test -race ./tests/golden/...`.

- [ ] **Step 4: TDD Managed Nginx vhost cleanup on `DELETE /api/v1/apps/{id}`**
  - Write failing test in `internal/modules/applications/service_test.go` verifying `DeleteApp` calls the optional vhost cleanup port after DB delete commit (non-fatal if node unavailable, cleans `/etc/nginx/conf.d/platform-managed/<appId>.conf` via node-agent). Wire in `cmd/panel-server/adapters.go` & `main.go`. Verify PASS.

- [ ] **Step 5: Extend `internal/agent/files/jail_test.go` & `internal/agent/access/terminal_test.go`**
  - Add table-driven symlink-escape fuzz cases (deep relative `a/b/../../../etc/passwd`, chained symlinks, null byte, broken symlink write) and PTY credential edge tests (`uid=0`, `gid=0`, `Groups=[]uint32{gid}`, `NoSetGroups=false`).

- [ ] **Step 6: Run verification across affected packages, `tests/arch`, and `tests/golden`**
  - Run: `go test -race -count=1 ./cmd/panel-server ./internal/modules/observability/... ./internal/services/orchestrator/... ./internal/modules/applications/... ./internal/modules/backups/... ./internal/agent/files ./internal/agent/access ./internal/agent/systemd ./tests/arch/... ./tests/golden/...`
  - Expected: 100% PASS, 0 race warnings.

- [ ] **Step 7: Commit**
  - `git commit -m "fix(panel,orchestrator): resolve real-OS backup path, release unit control, rollback grace, boot enablement, and vhost cleanup with TDD tests"`

---

### Task 3: Complete React/TypeScript Frontend Unit Tests (`web/src/`)

**Files:**
- Create: `web/src/lib/__tests__/theme.test.tsx`
- Create: `web/src/components/__tests__/LayoutAndNavigation.test.tsx`
- Create: `web/src/features/auth/__tests__/SessionGuard.test.tsx`
- Create: `web/src/features/files/__tests__/FileEditorAndModals.test.tsx`
- Create: `web/src/features/access/__tests__/WebTerminalPane.test.tsx`
- Create: `web/src/features/modules/__tests__/ModuleWorkspacePage.test.tsx`
- Create: `web/src/features/apps/__tests__/StagingAndProcessPanels.test.tsx`
- Create: `web/src/features/backups/__tests__/BackupTargetsCard.test.tsx`
- Create: `web/src/features/security/__tests__/TwoFactorCard.test.tsx`

**Interfaces:**
- Consumes: Existing React components & Vitest/RTL test utilities in `web/src/`.
- Produces: Comprehensive frontend unit tests covering every remaining untested component and modal across all 13 feature domains.

- [ ] **Step 1: Add Shell, Theme, Navigation & Auth Guard unit tests**
  - `web/src/lib/__tests__/theme.test.tsx`: Dark/Light toggle updates `document.documentElement` theme attribute/class, persists in `localStorage`, and respects initial fallback.
  - `web/src/components/__tests__/LayoutAndNavigation.test.tsx`: `Layout` sidebar/breadcrumbs, `ScopeSwitcher` scope filtering, `CommandPalette` `Ctrl+K` open, filter query, keyboard navigation, Escape close, `ErrorBanner`, `StatusBadge`.
  - `web/src/features/auth/__tests__/SessionGuard.test.tsx`: loading state, unauthenticated redirect to `/login`, authenticated child render, expired `401` handling.

- [ ] **Step 2: Add File Manager Modals, Web Terminal & Global Module Workspace unit tests**
  - `web/src/features/files/__tests__/FileEditorAndModals.test.tsx`: `CodeEditorModal` dirty state & save-with-backup toggle, `ChmodModal` octal preview & setuid (`4755`) validation error, `FileActionModals` (create/rename/compress/delete), `UploadDropzone`, and `fileUtils` helpers.
  - `web/src/features/access/__tests__/WebTerminalPane.test.tsx`: mocks WebSocket & xterm cleanly in jsdom to verify WS URL construction (no credentials/tokens in query), `input`/`resize` JSON framing, `output` rendering, disconnect banner, and cleanup on unmount.
  - `web/src/features/modules/__tests__/ModuleWorkspacePage.test.tsx`: app-picker workspace switching across `files`, `databases`, `domains`, `backups`, `cron`, `access` module kinds.

- [ ] **Step 3: Add App Panels, Backup Targets & 2FA Card unit tests**
  - `web/src/features/apps/__tests__/StagingAndProcessPanels.test.tsx`: `StagingPanel` clone/promote actions, `ProcessControlCard` start/stop/restart/drain buttons & status rendering, `DeploymentsPanel` rollback dialog, `SecretsEditorCard` reveal/mask & save.
  - `web/src/features/backups/__tests__/BackupTargetsCard.test.tsx`: Local vs S3 target form fields, masked S3 credential display, delete confirmation.
  - `web/src/features/security/__tests__/TwoFactorCard.test.tsx`: 2FA setup renders `otpauth_uri` + 8 recovery codes, verify submits 6-digit code, disable flow.

- [ ] **Step 4: Run verification**
  - Run: `pnpm --dir web typecheck && pnpm --dir web test && pnpm --dir web build`
  - Expected: 0 TypeScript errors, all Vitest test files PASS, Vite production build succeeds cleanly.

- [ ] **Step 5: Commit**
  - `git commit -m "test(web): add unit tests covering theme, navigation, file modals, web terminal, staging, backups, and 2FA"`

---

### Task 4: Reusable Multi-Replica Full-Stack Live Integration Harness

**Files:**
- Create: `tests/integration/fullstack/harness_test.go`

**Interfaces:**
- Consumes: Compiled `./cmd/panel-server`, `./cmd/orchestrator`, `./cmd/node-agent`, `./cmd/telemetry-service`, local PostgreSQL (`initdb`/`postgres`), local Valkey (`valkey-server`).
- Produces: Package `fullstack_test` with `fullStackHarness` struct and helpers:
  - `startFullStackHarness(t *testing.T) *fullStackHarness` (boots Replica A + Replica B `panel-server` sharing ephemeral PostgreSQL + dual Valkey `allkeys-lru` cache & `noeviction` AOF queue + `orchestrator` + `node-agent` with `--apps-root`, `--backups-dir`, `--nginx-managed-dir`, `--systemd-dir` + `telemetry-service`)
  - `loginAs(t, baseURL, email, password) *httpSession`
  - `createScopedUser(t, email, password, bindings...) *httpSession`
  - `doJSON(t, baseURL, sess, method, path, body) (int, http.Header, []byte)`
  - `assertNoStore(t, hdr, label)`
  - `dialTerminalWS(t, baseURL, sess, appID) (*wsClient)` (RFC 6455 raw TCP client for live PTY I/O)
  - `queryCountForTable(t, tableName) int64` (via PostgreSQL `pg_stat_user_tables` `seq_scan + idx_scan` delta to prove `0` redundant SQL reads on L1/L2 cache hits!)

- [ ] **Step 1: Implement `tests/integration/fullstack/harness_test.go` and smoke test `TestFullStackHarnessBoot`**
  - Verify Replica A and Replica B both return HTTP 200 `"status":"ready"` on `/readyz`, `0001`+`0002` migrations are applied, dual Valkey policies match (`allkeys-lru` vs `noeviction`), and local node is enrolled & `online`.

- [ ] **Step 2: Run verification**
  - Run: `go test -race -count=1 -v -run TestFullStackHarnessBoot ./tests/integration/fullstack/...`
  - Expected: PASS, clean process & temp directory teardown.

- [ ] **Step 3: Commit**
  - `git commit -m "test(integration): add multi-replica full-stack live integration harness"`

---

### Task 5: Live Integration Suite — File Manager (`openat2`), Isolated SSH/SFTP/FTPS, FileZilla & Live WebSocket PTY

**Files:**
- Create: `tests/integration/fullstack/files_and_access_test.go`

**Interfaces:**
- Consumes: `fullStackHarness` from Task 4 (`tests/integration/fullstack/harness_test.go`).

- [ ] **Step 1: Implement `TestIntegration_FileManager_FullLifecycleAndContainment`**
  - Provision a zone (`zone-a`), subzone (`sub-a1`), app (`app-fm`), and out-of-scope `subzone_only` user (`other-user`).
  - Exercise real `panel-server` → gRPC `node-agent` `openat2` jail:
    - `GET .../files/list` (`200`, `no-store`)
    - Traversal (`../../etc/passwd`) and absolute `/etc/platform/secrets` (`400`); symlink inside app root pointing to `/etc/passwd` rejected (`400`)
    - `POST .../files/create` (dir & file), `PUT .../files/content` (v1 then v2 with `create_backup: true` → asserts `backup_rel_path`), `GET .../files/content` matches v2
    - `POST .../files/chmod` (`0640` succeeds; `4755` setuid rejected `400`)
    - `GET .../files/search?path=shared&q=...` finds file
    - `POST .../files/compress` (`.zip` & `.tar.gz`), `POST .../files/extract`
    - `POST .../files/upload` (multipart) & `GET .../files/download` (exact byte equality)
    - `POST .../files/delete` (soft delete to `.trash` + verify `.trash` entry + restore or permanent delete)
    - Out-of-scope `other-user` receives `404` on `files/list` & `files/content`; unauth receives `401`.

- [ ] **Step 2: Implement `TestIntegration_Access_SFTP_FileZilla_SSHKeys_And_LiveWebSocketPTY`**
  - SFTP/FTPS account CRUD (`POST/GET/PATCH/DELETE .../access/accounts`, assert `no-store` on write/secret endpoints and zero `password_hash` in JSON)
  - `POST .../rotate-password` (`200`, `no-store`, non-empty password)
  - `GET .../filezilla` (`200`, `no-store`, contains `<FileZilla3`, zero `<Pass>`)
  - Ed25519 SSH key CRUD (`POST/GET/DELETE .../access/ssh-keys`, asserts `SHA256:` fingerprint, `no-store`)
  - `GET .../access/sessions` (`200`, `no-store`)
  - Live RFC 6455 WebSocket `GET /api/v1/apps/{id}/terminal/ws`: asserts `HTTP/1.1 101`, sends `echo INTEG_PTY_OK\n`, reads output frame containing `INTEG_PTY_OK`, closes cleanly; verifies unauth `401` and cross-scope `other-user` `404`.

- [ ] **Step 3: Run verification**
  - Run: `go test -race -count=1 -v -run 'TestIntegration_(FileManager|Access)' ./tests/integration/fullstack/...`
  - Expected: PASS with 0 race warnings.

- [ ] **Step 4: Commit**
  - `git commit -m "test(integration): add real-stack File Manager, SFTP/SSH, FileZilla, and WebSocket PTY integration tests"`

---

### Task 6: Live Integration Suite — Domains/Nginx Studio, Cron, DBs, Backups, Security/2FA, Host Services, Staging, Runtimes & Cache Coherence

**Files:**
- Create: `tests/integration/fullstack/panel_modules_test.go`

**Interfaces:**
- Consumes: `fullStackHarness` from Task 4 (`tests/integration/fullstack/harness_test.go`).

- [ ] **Step 1: Implement `TestIntegration_Domains_TLS_Redirects_And_NginxStudio`**
  - Upload valid self-signed PEM cert+key (`201`, `no-store`, private key omitted in `GET .../certificates`); upload mismatched cert/key (`400`).
  - Redirects CRUD (`POST/GET/DELETE .../redirects`).
  - Nginx Studio: `GET .../nginx`, `POST .../nginx/validate` valid directive (`valid: true`, diff preview present, `no-store`), brace/include breakout (`} include /etc/shadow; server {`) rejected `400`, `PUT .../nginx` persists and evicts cached `domains:site:v1:{appId}` across Replica A & Replica B.

- [ ] **Step 2: Implement `TestIntegration_Cron_ArgvEnforcement_And_RunNow`**
  - Reject `/bin/sh -c id` and shell metacharacters (`400`).
  - Create valid argv job (`["/bin/echo", "INTEG_CRON_OK"]` or `/usr/bin/echo`), trigger `POST .../run` (`200`, `no-store`, `exit_code: 0`, output contains `INTEG_CRON_OK`), verify `GET .../runs` (`no-store`), delete job; verify cross-scope `404`.

- [ ] **Step 3: Implement `TestIntegration_Databases_And_EncryptedBackups`**
  - Managed Databases: `GET/POST/DELETE .../databases`, `POST .../rotate-password` (`no-store`), `POST .../dump` (`no-store`), cross-scope `404`.
  - Backups: create Local target (`local_path: h.backupsDir`) and S3 target (verify S3 `secret_access_key` is masked in `GET /api/v1/backup-targets`), upsert backup policy, trigger `POST .../backups` (`encrypt: true`, `no-store`) → verify encrypted snapshot created with `size_bytes > 0` & `encrypted: true` → restore snapshot (`POST .../restore`, `no-store`) → delete snapshot & targets; verify out-of-root local path rejected (`403`/`400`) and cross-scope `404`.

- [ ] **Step 4: Implement `TestIntegration_Security_Firewall_Fail2Ban_SiteRules_HostServices_2FA_Tokens_Audit`**
  - Firewall rules CRUD (`GET/POST/DELETE /api/v1/nodes/{nodeId}/firewall`) + anti-lockout refusing deny on port `22` / `8443`.
  - Fail2Ban (`GET /api/v1/nodes/{nodeId}/fail2ban`, `no-store`).
  - Site Security rules (`ip_allow`, `ip_deny`, `basic_auth` with `$2y$` masked value, `no-store` on write).
  - Host Services (`GET /api/v1/nodes/{nodeId}/services` returns 15 allowlisted services, `no-store`; non-allowlisted service action rejected `400`).
  - 2FA/TOTP: `GET /api/v1/auth/2fa/status` (`enabled: false`, `no-store`), `POST .../setup` (`otpauth_uri` + 8 codes, `no-store`), compute real RFC 6238 code → `POST .../verify` (`enabled: true`), verify login enforces TOTP, then `POST .../disable` (`enabled: false`).
  - API Tokens (`POST/GET/DELETE /api/v1/auth/tokens`, authenticate request with minted bearer token, verify revoked token returns `401`, `no-store`) & Audit Log (`GET /api/v1/audit`, `no-store`, confirms recorded mutations).

- [ ] **Step 5: Implement `TestIntegration_StagingClonePromote_RuntimesRefCount_And_CrossReplicaCachePolicy`**
  - `POST /api/v1/apps/{id}/staging/clone` (`201`, `no-store`) → `POST .../staging/promote` (`202`, `no-store`).
  - `GET /api/v1/runtimes/available`, `GET /api/v1/runtimes/matrix`, and reference-counted `DELETE /api/v1/nodes/{nodeId}/runtimes` refused while active app binds that version.
  - **Cross-Replica Cache Policy Proof:** Warm cached endpoints on Replica A & Replica B (`GET /api/v1/apps/{id}`, `GET /api/v1/apps/{id}/redirects`, `GET /api/v1/apps/{id}/cron`), assert repeat read executes `0` SQL table scans (`pg_stat_user_tables` delta == 0), mutate via Replica A, assert Replica B serves updated value immediately after post-commit Pub/Sub eviction!

- [ ] **Step 6: Run verification**
  - Run: `go test -race -count=1 -v ./tests/integration/fullstack/...`
  - Expected: All integration tests PASS with 0 race warnings.

- [ ] **Step 7: Commit**
  - `git commit -m "test(integration): add full-stack integration tests for domains, cron, databases, backups, security, 2FA, services, staging, and cache policy"`

---

### Task 7: BDD Gherkin Features & Steps — File Manager Isolation & Isolated SSH/SFTP/Web Terminal

**Files:**
- Create: `tests/bdd/features/file_manager_isolation.feature`
- Create: `tests/bdd/features/isolated_access_terminal.feature`
- Create: `tests/bdd/steps_files_access_test.go`
- Modify: `tests/bdd/bdd_test.go` (pass `--backups-dir` to `node-agent` in `startNodeAgentInstance`, register `filesAccessSteps` + cleanup)

**Interfaces:**
- Consumes: `bddHarness` in `tests/bdd/bdd_test.go`.
- Produces: `filesAccessSteps` registered in `godog.TestSuite`.

- [ ] **Step 1: Author `file_manager_isolation.feature` & `isolated_access_terminal.feature`**
  - `file_manager_isolation.feature` scenarios:
    1. Creating, editing with atomic backup, and reading files inside the jailed app root
    2. Blocking path traversal and symlink escapes outside the app root (`400`)
    3. Allowing `0640` chmod while rejecting setuid `4755` (`400`)
    4. Compressing, extracting, and soft-deleting files to `.trash`
    5. Out-of-scope tenant receives `404` when probing another app's File Manager
  - `isolated_access_terminal.feature` scenarios:
    1. Creating an SFTP account omits `password_hash` and exports FileZilla XML with zero `<Pass>` tags
    2. Adding an Ed25519 SSH key records its `SHA256:` fingerprint
    3. Authenticated Web Terminal PTY upgrades over WebSocket and executes commands inside the app scope
    4. Out-of-scope tenant receives `404` on SFTP accounts and Web Terminal WebSocket

- [ ] **Step 2: Implement `tests/bdd/steps_files_access_test.go` and register in `tests/bdd/bdd_test.go`**

- [ ] **Step 3: Run verification**
  - Run: `go test -race -count=1 -v ./tests/bdd/...`
  - Expected: All 6 feature files PASS (0 undefined, 0 pending, 0 retries).

- [ ] **Step 4: Commit**
  - `git commit -m "test(bdd): add Gherkin features and steps for isolated File Manager and SSH/SFTP/Web Terminal"`

---

### Task 8: BDD Gherkin Features & Steps — Domains/Nginx, Cron/DBs/Backups, Security/2FA/Services & Staging/Runtimes

**Files:**
- Create: `tests/bdd/features/domains_ssl_nginx_studio.feature`
- Create: `tests/bdd/features/cron_databases_backups.feature`
- Create: `tests/bdd/features/security_2fa_services_audit.feature`
- Create: `tests/bdd/features/staging_and_runtimes.feature`
- Create: `tests/bdd/steps_panel_modules_test.go`
- Modify: `tests/bdd/bdd_test.go` (register `panelModulesSteps` + cleanup)

**Interfaces:**
- Consumes: `bddHarness` in `tests/bdd/bdd_test.go`.
- Produces: `panelModulesSteps` registered in `godog.TestSuite` completing all 10 `.feature` files.

- [ ] **Step 1: Author the 4 Gherkin `.feature` files**
  - `domains_ssl_nginx_studio.feature`: HTTP redirect CRUD, mismatched TLS cert/key rejection (`400`), Nginx Studio valid directive `nginx -t` diff preview, directive breakout rejection (`400`).
  - `cron_databases_backups.feature`: Cron rejects `/bin/sh` (`400`) & runs safe argv job via Run Now (`exit_code: 0`), Managed DB password rotation emits `no-store`, Encrypted local backup snapshot succeeds under allowed root while escaped backup path fails closed.
  - `security_2fa_services_audit.feature`: Firewall anti-lockout protects SSH/Panel ports, Site IP & Basic Auth rules enforced, 15 allowlisted host services listed (`no-store`), 2FA/TOTP enroll→verify→disable lifecycle, API token auth + audit log trail.
  - `staging_and_runtimes.feature`: Staging clone & promote workflow, Python / ASP.NET Core / Static / Reverse Proxy provider validation & specs, runtime uninstall blocked while active app binds that version.

- [ ] **Step 2: Implement `tests/bdd/steps_panel_modules_test.go` and register in `tests/bdd/bdd_test.go`**

- [ ] **Step 3: Run verification**
  - Run: `go test -race -count=1 -v ./tests/bdd/...`
  - Expected: All 10 `.feature` files PASS with `-race -count=1` and zero retries.

- [ ] **Step 4: Commit**
  - `git commit -m "test(bdd): add Gherkin features and steps for domains, cron, databases, backups, security, 2FA, services, staging, and runtimes"`

---

### Task 9: Playwright E2E Harness Extensions & Dashboard / Shell / Auth / 2FA / Audit Spec

**Files:**
- Modify: `tests/e2e/helpers/live-stack.ts` (pass `--backups-dir=${backupsDir}` to `node-agent`, expose `backupsDir` on `LiveStack`, export `attachZeroErrorGuards(page)` and RFC 6238 `generateTOTP(base32Secret)`)
- Create: `tests/e2e/specs/dashboard-shell-auth-audit.spec.ts`

**Interfaces:**
- Produces: `attachZeroErrorGuards(page: Page): { assertZeroErrors: () => void }` and `generateTOTP(base32Secret: string): string` exported from `tests/e2e/helpers/live-stack.ts` for Tasks 9–11.

- [ ] **Step 1: Extend `tests/e2e/helpers/live-stack.ts`**
  - Add `backupsDir` temp directory and pass `--backups-dir=${backupsDir}` to `node-agent`.
  - Add `attachZeroErrorGuards(page)` capturing `console` errors and `pageerror` events and failing the test if either count > 0.
  - Add pure Node `crypto` RFC 6238 `generateTOTP(base32Secret)` helper.

- [ ] **Step 2: Implement `tests/e2e/specs/dashboard-shell-auth-audit.spec.ts`**
  - Login as bootstrap admin, verify `/dashboard` KPI cards (`nodes`, `apps`, health).
  - Toggle Dark/Light theme, reload page, assert theme persisted.
  - Press `Control+k` to open Command Palette, search `audit`, navigate to `/audit`.
  - Mint an API token via `/audit` UI, verify token shown once, verify audit log lists mutations, revoke token.
  - Navigate to `/security`, start 2FA setup, extract secret/URI, generate real RFC 6238 TOTP code, verify 2FA enabled, then disable 2FA cleanly.
  - Assert `0` console errors and `0` uncaught page errors.

- [ ] **Step 3: Run verification**
  - Run: `pnpm --dir tests/e2e typecheck && pnpm --dir tests/e2e exec playwright test specs/dashboard-shell-auth-audit.spec.ts`
  - Expected: PASS (`retries=0`, `0` console/page errors).

- [ ] **Step 4: Commit**
  - `git commit -m "test(e2e): extend live-stack helper and add dashboard, theme, command palette, 2FA, and audit Playwright spec"`

---

### Task 10: Playwright E2E — Isolated File Manager & SSH/SFTP/Web Terminal

**Files:**
- Create: `tests/e2e/specs/file-manager.spec.ts`
- Create: `tests/e2e/specs/access-ssh-terminal.spec.ts`

**Interfaces:**
- Consumes: `LiveStack`, `attachZeroErrorGuards` from `tests/e2e/helpers/live-stack.ts`.

- [ ] **Step 1: Implement `tests/e2e/specs/file-manager.spec.ts`**
  - Provision app via API helper, open `/apps/{id}?tab=files`.
  - Create directory & file via UI, open lazy-loaded CodeMirror 6 editor, edit content & save with backup enabled, reload and confirm content persisted.
  - Run `chmod` (`0640` succeeds; `4755` shows validation error), search for file, compress to `.zip` & extract, delete file to trash.
  - Visit global `/files` workspace and switch app cleanly.
  - Assert `0` console errors and `0` uncaught page errors.

- [ ] **Step 2: Implement `tests/e2e/specs/access-ssh-terminal.spec.ts`**
  - Open `/apps/{id}?tab=access`.
  - Create SFTP account via UI, rotate password, trigger FileZilla XML download & assert downloaded file contains `<FileZilla3` and zero `<Pass>` tags.
  - Add Ed25519 SSH key (`SHA256:` fingerprint displayed) and delete it.
  - Open live `xterm.js` Web Terminal, send `echo E2E_TERM_OK` + Enter, assert terminal renders output without errors.
  - Visit global `/access` workspace and assert `0` console/page errors.

- [ ] **Step 3: Run verification**
  - Run: `pnpm --dir tests/e2e exec playwright test specs/file-manager.spec.ts specs/access-ssh-terminal.spec.ts`
  - Expected: PASS (`retries=0`, `0` console/page errors).

- [ ] **Step 4: Commit**
  - `git commit -m "test(e2e): add Playwright E2E specs for isolated File Manager, SSH/SFTP, FileZilla, and live Web Terminal"`

---

### Task 11: Playwright E2E — Domains/Nginx/Cron, Databases/Backups/Security/Services, Staging & Full 7-Runtime Matrix

**Files:**
- Create: `tests/e2e/specs/domains-nginx-cron.spec.ts`
- Create: `tests/e2e/specs/databases-backups-security-services.spec.ts`
- Create: `tests/e2e/specs/staging-and-runtimes-full-matrix.spec.ts`

**Interfaces:**
- Consumes: `LiveStack`, `attachZeroErrorGuards` from `tests/e2e/helpers/live-stack.ts`.

- [ ] **Step 1: Implement `tests/e2e/specs/domains-nginx-cron.spec.ts`**
  - Domains & SSL tab: add/list/delete HTTP redirect, verify invalid TLS cert error handling.
  - Nginx Studio tab: toggle gzip/WebSocket, click Validate to view diff preview, test invalid directive rejection, save valid config.
  - Cron tab: reject `/bin/sh`, create valid argv job (`/usr/bin/echo` or `/bin/echo`), click Run Now, verify exit code `0` in Run History, delete job.
  - Assert `0` console/page errors.

- [ ] **Step 2: Implement `tests/e2e/specs/databases-backups-security-services.spec.ts`**
  - Databases tab: create/list/rotate-password/delete database.
  - Backups tab: create Local target (`stack.backupsDir`), configure policy, trigger encrypted snapshot, verify snapshot listed, delete snapshot & target.
  - Site Security tab: create/delete IP deny & Basic Auth rules.
  - `/security` page: Firewall rules CRUD + Fail2Ban card; `/services` page: 15 allowlisted host services visible; `/nodes` page: node health visible; global `/databases`, `/domains`, `/backups`, `/cron` workspaces load cleanly.
  - Assert `0` console/page errors.

- [ ] **Step 3: Implement `tests/e2e/specs/staging-and-runtimes-full-matrix.spec.ts`**
  - Staging clone & promote workflow in Site Control Deck.
  - `/runtimes` page: verify 15-gate compatibility matrix and available versions list render cleanly.
  - 10-Step Creation Wizard provisioning for **Python**, **ASP.NET Core (.NET 10)**, and **Reverse Proxy** (completing all 7/7 runtime providers alongside `wizard-matrix.spec.ts`).
  - Cross-scope `subzone_only` user verification across new `v0.3.0` tabs & `/services`/`/security` admin route guards (zero leakage, `0` uncaught errors).

- [ ] **Step 4: Run full Playwright E2E suite**
  - Run: `pnpm --dir tests/e2e typecheck && pnpm --dir tests/e2e test`
  - Expected: All 10 Playwright `.spec.ts` files PASS (`retries=0`, `0` console errors, `0` page errors).

- [ ] **Step 5: Commit**
  - `git commit -m "test(e2e): add Playwright E2E specs for domains, nginx, cron, databases, backups, security, services, staging, and full 7-runtime matrix"`

---

### Task 12: Makefile Targets, CI Pipeline Wiring & Full 4-Tier Verification Pass

**Files:**
- Modify: `Makefile`
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Produces: Make targets `test-unit`, `test-integration`, `test-bdd`, `test-e2e`, `test-all` and CI workflow jobs covering all 4 tiers with zero retries.

- [ ] **Step 1: Add 4-tier test targets to `Makefile`**
  - `test-unit`: runs `pnpm --dir web typecheck && pnpm --dir web test` + Go unit/arch/golden/conformance tests (`-race -count=1`).
  - `test-integration`: runs `go test -race -count=1 -v ./tests/integration/...`.
  - `test-bdd`: builds `web` dist and runs `go test -race -count=1 -v ./tests/bdd/...`.
  - `test-e2e`: builds `web` dist and runs `pnpm --dir tests/e2e typecheck && pnpm --dir tests/e2e test`.
  - `test-all`: runs all 4 tiers sequentially.

- [ ] **Step 2: Update `.github/workflows/ci.yml`**
  - Ensure `go-unit-arch-race` (or dedicated `go-integration` job) runs `tests/integration/fullstack/...` with PostgreSQL + Valkey + Nginx installed (`-race -count=1`), `godog-bdd` runs all 10 `.feature` files, and `playwright-e2e` runs all 10 `.spec.ts` files with `retries=0`.

- [ ] **Step 3: Execute full 4-tier verification locally (zero skips, zero retries)**
  1. `pnpm --dir web typecheck && pnpm --dir web test && pnpm --dir web build`
  2. `go vet ./... && go test -race -count=1 ./tests/arch/...`
  3. `go test -race -count=1 $(go list ./... | grep -v '/tests/bdd')`
  4. `go test -race -count=1 -v ./tests/bdd/...`
  5. `pnpm --dir tests/e2e typecheck && pnpm --dir tests/e2e test`

- [ ] **Step 4: Commit**
  - `git commit -m "ci: wire full 4-tier unit, integration, BDD, and Playwright E2E targets into Makefile and GitHub Actions"`
