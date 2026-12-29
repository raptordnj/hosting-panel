# Milestone 3: Web Dashboard, 10-Step Creation Wizard, Observability Streams, Metrics & Multi-Channel Alerting Plan

> **For agentic workers:** Executed via parallel `/swarm` waves on branch `milestone-3` off `main` (`bc24e6c`).

**Goal:** Deliver the backend observability/live-streaming/wizard-schema API (`internal/modules/observability`), multi-channel alert dispatchers (Slack, PagerDuty, SMTP, MultiSink) & Nginx latency percentile rollups (`internal/services/telemetry`), and the React 19 + TypeScript + Vite + TanStack Query + Tailwind CSS web dashboard & schema-driven 10-step Application Creation Wizard embedded directly into `cmd/panel-server` via `go:embed`.

**Spec:** [2026-12-29-hosting-panel-design.md](file:///home/touhid/Documents/projects/hosting-panel/docs/superpowers/specs/2026-12-29-hosting-panel-design.md) (§6.3, §9, §11)

## Global Constraints
- Go `>= 1.24`, `go test -race -count=1 ./...` & `go vet ./...` 100% clean; `tests/arch/boundaries_test.go` passes with zero cross-module internal imports.
- Node v26 + pnpm 12 (`web/`): `pnpm --dir web typecheck && pnpm --dir web test && pnpm --dir web build` 100% clean; `web/dist/*` gitignored except `web/dist/.gitkeep`.
- Global High-RPS Cache Policy:
  - Strict `Cache-Control: no-store, max-age=0` + `Pragma: no-cache` on `/api/v1/auth/*`, `/api/v1/apps/{id}/secrets`, `/api/v1/apps/{id}/process/*`, `/api/v1/apps/{id}/logs/stream`, `/api/v1/deployments/{id}/stream`, `/api/v1/apps/{id}/metrics/live`, `/api/v1/alerts/active`, and `index.html`.
  - Two-tier cached analytical summaries (`telemetry:summary:v1:app:{appId}:{window}`, L1 30s / L2 5m / Miss 30s) tagged separately (`telemetry:analytics:app:{appId}`).
  - L1-only catalog for `/api/v1/wizard/schemas`.
  - Frontend TanStack Query calls `queryClient.invalidateQueries` immediately on every mutation success.
- Fail-closed `404` cross-scope IDOR isolation across all 4 Zone/Subzone scopes (`global`, `zone_cascade`, `zone_only`, `subzone_only`); zero raw shell concatenation; strict SMTP `\r`/`\n` header-injection rejection.

## Parallel Swarm Waves
- **Wave 1 (3 disjoint parallel workers + 2 XHigh verifiers):**
  - `m3-obs-api`: `internal/modules/observability/` (live process controls/status, SSE build/`journald`/Nginx log streaming, cached p50/p95/p99 & cgroup metrics summaries, active alerts & rules, `/api/v1/wizard/schemas`).
  - `m3-alert-channels`: `internal/services/telemetry/{sinks,metrics_rollup}*`, `cmd/telemetry-service/channels*` (Slack, PagerDuty, SMTP, MultiSink, Nginx latency rollup aggregator).
  - `m3-web-core`: `web/` foundation (React 19, TypeScript, Vite, TanStack Query, Tailwind CSS, Vitest, `web/embed.go`, typed CSRF-aware API client, `ScopeSwitcher`, `LoginPage`/`SessionGuard`, `TenancyAdminPage`).
- **Wave 2 (3 disjoint parallel workers):**
  - `m3-web-wizard`: `web/src/features/wizard/` (all 10 dynamic schema-driven steps for all 7 runtimes + `.env` import/masking + live preflight + SSE provisioning + Vitest/RTL suite).
  - `m3-web-dashboard`: `web/src/features/{apps,observability,runtimes,nodes}/` (scoped app dashboard, process controls, masked secrets, staging clone/promote, rollback + `IrreversibleMigrationWarning`, unified SSE log viewer, metrics charts, alerts, runtime 15-gate matrix, node drift viewer).
  - `m3-panel-embed`: `cmd/panel-server/{wire.go,adapters.go,spa.go,server_test.go}`, `Makefile`, `.gitignore` (wires `observability`, mounts embedded SPA with fallback & cache headers, updates `Makefile`).
- **Wave 3 (Integration & Verification):**
  - `m3-final`: `web/src/{App.tsx,App.test.tsx,components/Layout.tsx}` routing all views + full `pnpm typecheck/test/build` + `go test -race -count=1 ./...` + `make build` -> merge `milestone-3` onto `main`.
