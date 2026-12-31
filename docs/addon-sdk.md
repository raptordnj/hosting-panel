# Hosting Panel Addon SDK & Extension Developer Guide

Hosting Panel uses a **Microkernel + 3-Tier Addon Architecture**. Every platform extension—whether a built-in core domain or a third-party external daemon—implements the narrow, capability-scoped `pkg/sdk.Addon` contract and is governed by least-privilege RBAC, fail-closed caching (`Cache-Control: no-store`), circuit-breaker/bulkhead fault isolation, and Ed25519 cryptographic signing.

---

## 1. 3-Tier Addon Architecture

| Tier | `sdk.AddonTier` | Execution Model | Transport | Fault Isolation | Use Cases |
|---|---|---|---|---|---|
| **Tier 1** | `built_in` | In-process Go module | Direct Go calls | Per-addon `AddonBreaker` + bulkhead + panic recovery | Core domains (`builtin-*`, `runtime-*`) |
| **Tier 2** | `out_of_process` | Supervised OS daemon (Linux `cgroups v2` + process group) | gRPC over `0600` Unix domain socket (or mTLS TCP) | OS process crash boundary (`SIGKILL`-safe) + auto-restart + `AddonBreaker` | Official & third-party extensions (`docker-compose`, `app-toolkit`, billing, integrations) |
| **Tier 3** | `wasm` *(reserved)* | Sandboxed WebAssembly runtime | Host ABI | Linear-memory sandbox + fuel limits | Lightweight untrusted hooks & policies |

### Architecture Boundary Laws

Enforced automatically by `tests/arch/boundaries_test.go`:

- **`pkg/sdk/...`** (including `pkg/sdk/addonrpc` and `pkg/sdk/conformance`) **MUST NEVER import any `internal/...` package**. External addons compile against public SDK packages + generated `gen/addon/v1` stubs only.
- **`internal/core/...`** and **`internal/addons/...`** must never import `internal/modules/*/repo`, `internal/modules/*/http`, `internal/services/...`, or `internal/agent/...`.

---

## 2. `pkg/sdk` Core Contracts

Every addon implements `pkg/sdk.Addon`:

```go
type Addon interface {
    Manifest() AddonManifest
    Init(ctx context.Context, host HostServices) error
    Start(ctx context.Context) error
    Stop(ctx context.Context) error
    Health(ctx context.Context) HealthStatus
    Routes() []RouteSpec
    SyncHooks() []SyncHookSpec
    AsyncEvents() []AsyncEventSpec
    WorkflowHandlers() []WorkflowHandlerSpec
    UISlots() []UISlotContribution
}
```

Addons that declare `Capabilities.DBSchema` may also implement the optional `sdk.MigrationProvider` interface:

```go
type MigrationProvider interface {
    Migrations() []MigrationSpec
}
```

### Least-Privilege Capabilities (`sdk.CapabilitySpec`)

Every route, hook, event, workflow step, UI slot, permission, or database schema exposed by an addon **must** be explicitly declared in `Manifest().Capabilities`. Undeclared capabilities are rejected fail-closed at registration time:

- `id`: must match `^[a-z0-9][a-z0-9-]{1,47}$`
- `version` / `min_core_version`: Semantic Versioning 2.0.0
- `tier`: `built_in`, `out_of_process`, or `wasm` (`core: true` is permitted only on `built_in` addons)
- `capabilities.db_schema`: must match the canonical `addon_<slug>` derived from `id` (`-` replaced by `_`)
- `capabilities.permissions`: scoped `<namespace>:<resource>:<action>` strings registered dynamically with tenancy RBAC
- `capabilities.routes`: route patterns (`"/status"`, `"GET /stacks"`, `"POST /stacks/*"`); `/enable` and `/disable` are reserved by the lifecycle API
- `capabilities.ui_slots`: subset of the 8 fixed micro-frontend UI slots
- `capabilities.cgroup_limits`: optional Linux cgroups v2 ceilings (`cpu_quota_percent`, `memory_max_mb`, `tasks_max`, `io_read_bps`, `io_write_bps`)

### Conformance Testing (`pkg/sdk/conformance`)

Every addon should run the standard conformance suite in its unit tests:

```go
func TestAddonConformance(t *testing.T) {
    conformance.RunAddonConformanceSuite(t, func() sdk.Addon {
        return NewAddon()
    })
}
```

This verifies manifest validity, idempotent `Init`/`Start`/`Stop`, valid `Health()` reporting, route safety & fail-closed `no_store` defaults, sync hook specs, async event handlers, workflow handlers, and UI slot schemas.

---

## 3. Building a Tier-2 Out-of-Process Addon (`pkg/sdk/addonrpc`)

Tier-2 addons run as standalone binaries communicating over `addon.v1.AddonService` (`proto/addon/v1/addon.proto`) across a `0600` Unix domain socket.

### Service RPCs (`proto/addon/v1/addon.proto`)

| RPC | Purpose |
|---|---|
| `GetManifest` | Returns canonical `sdk.AddonManifest`, route/hook/event/workflow descriptors, and optional SQL migrations |
| `Init` | Injects `addon_id`, isolated `db_schema`, least-privilege `db_dsn`, and read-only config map |
| `Start` / `Stop` | Idempotent lifecycle transitions |
| `Health` | Live health probe (`healthy`, `degraded`, `isolated`, `unknown`) |
| `HandleHTTP` | Proxies authenticated HTTP requests under `/api/v1/addons/<id>/*` (4 MiB bounded body) |
| `InvokeSyncHook` | Executes a bounded-timeout synchronous lifecycle hook |
| `HandleEvent` | Delivers an asynchronous domain event |
| `ExecuteWorkflow` | Runs a workflow step (`Execute` or `Compensate`) |
| `GetUISlots` | Returns live declarative UI slot contributions for `/api/v1/ui/manifest` |

### Minimal Entrypoint Using `addonrpc.RunMain`

```go
package main

import (
    "fmt"
    "os"

    "github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
)

func main() {
    if err := addonrpc.RunMain(NewAddon()); err != nil {
        fmt.Fprintf(os.Stderr, "my-addon: %v\n", err)
        os.Exit(1)
    }
}
```

`addonrpc.RunMain`:
1. Supports `--manifest` to print `addon.Manifest()` JSON and exit `0` (used by `panel-addon sign --binary`).
2. Reads socket path from `--socket` or `PANEL_ADDON_SOCKET`.
3. Traps `SIGINT` and `SIGTERM` and invokes `addonrpc.ServeUnix(ctx, socketPath, addon)`.
4. Safely removes any stale socket file (refusing to overwrite non-sockets), binds with `0600` permissions, serves gRPC with 4 MiB message caps, performs `GracefulStop` on shutdown, and cleans up the socket file.

### Environment & Forwarded Request Context

The host supervisor (`internal/core/addons/rpc/supervisor.go`) runs each external daemon in a dedicated process group (`Setpgid: true`) with a sanitized environment (blocking `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `GODEBUG`, `GOTRACEBACK`) and injects:

- `PANEL_ADDON_SOCKET`: `0600` Unix domain socket path
- `PANEL_ADDON_ID`: Addon identifier
- `PANEL_ADDON_DB_SCHEMA`: Isolated `addon_<slug>` schema (when declared)
- `PANEL_ADDON_DB_DSN`: Least-privilege PostgreSQL DSN for `addon_role_<slug>` (when declared; also accessible via `host.Config.GetString("db_dsn", "")`)

On `HandleHTTP` requests:
- Control-plane `Cookie`, `Authorization`, and `X-Csrf-Token` headers are **stripped** before forwarding.
- Authenticated caller identity is supplied via `X-Panel-User-ID`, `X-Panel-User-Email`, and `X-Trace-Id`.
- `Set-Cookie` headers returned by external addons are stripped so external binaries cannot mint or mutate control-plane sessions.

---

## 4. Ed25519 Bundle Signing & `panel-addon` CLI

External Tier-2 addons live inside `PANEL_ADDONS_DIR/<addon-id>/`:

```text
$PANEL_ADDONS_DIR/
└── docker-compose/
    ├── addon.json            # Signed BundleManifest JSON
    └── addon-docker-compose  # Executable regular file (0755; zero symlinks)
```

### Signed `addon.json` Schema

```json
{
  "id": "docker-compose",
  "name": "Docker Compose",
  "version": "1.0.0",
  "tier": "out_of_process",
  "description": "Manage rootless Compose stacks",
  "author": "Hosting Panel",
  "min_core_version": "1.0.0",
  "capabilities": {
    "permissions": ["addon:docker-compose:read", "addon:docker-compose:write"],
    "routes": ["GET /status", "GET /stacks", "POST /stacks/deploy"],
    "ui_slots": ["site_deck.tabs", "dashboard.widgets"],
    "cgroup_limits": {
      "cpu_quota_percent": 100,
      "memory_max_mb": 512,
      "tasks_max": 128
    }
  },
  "binary": "addon-docker-compose",
  "binary_sha256": "<64 lowercase hex SHA-256 of binary>",
  "key_id": "release-2026",
  "signature": "<base64 Ed25519 over 'hosting-panel-addon-v1:' + sha256(canonical_bundle_json)>",
  "signed_at": "2026-12-31T00:00:00Z",
  "manifest_signature": {
    "algorithm": "ed25519",
    "key_id": "release-2026",
    "checksum_sha256": "<sha256 of canonical sdk.AddonManifest>",
    "signature_base64": "<base64 Ed25519>",
    "signed_at": "2026-12-31T00:00:00Z"
  }
}
```

Verification runs **before** executing the binary:
1. Rejects symlinked bundle directories, symlinked files, absolute paths, and `..` traversal.
2. Computes the binary's SHA-256 and constant-time compares it with `binary_sha256`.
3. Verifies the Ed25519 bundle signature and `manifest_signature` against `PANEL_ADDON_TRUSTED_KEYS` (fails closed when missing, untrusted, or tampered).
4. After startup, confirms the daemon's `GetManifest` identity, version, tier, and `db_schema` match the signed `addon.json`.

### `panel-addon` CLI Workflow

```bash
# 1. Scaffold a new Tier-2 Go addon
panel-addon scaffold --id my-addon --name "My Addon" --out ./my-addon --with-db

# 2. Generate an Ed25519 signing keypair (0600 private key)
panel-addon keygen --out-dir ./keys --key-id release-2026

# 3. Compile your Tier-2 binary
go build -o ./my-addon/addon-my-addon ./my-addon

# 4. Sign the bundle (auto-generates addon.json via `<binary> --manifest` if absent)
panel-addon sign \
  --dir ./my-addon \
  --key ./keys/release-2026.key \
  --key-id release-2026 \
  --binary addon-my-addon

# 5. Verify bundle integrity & signature
panel-addon verify \
  --dir ./my-addon \
  --trusted-keys "release-2026:$(cat ./keys/release-2026.pub)"

# 6. Install verified bundle into PANEL_ADDONS_DIR
panel-addon install \
  --src ./my-addon \
  --addons-dir /var/lib/hosting-panel/addons \
  --trusted-keys "release-2026:$(cat ./keys/release-2026.pub)"

# 7. Manage live addons via API or disk
panel-addon list --addons-dir /var/lib/hosting-panel/addons
panel-addon list --api https://panel.example.com --token "$PANEL_API_TOKEN"
panel-addon enable --id my-addon --api https://panel.example.com --token "$PANEL_API_TOKEN"
panel-addon disable --id my-addon --api https://panel.example.com --token "$PANEL_API_TOKEN"
panel-addon uninstall --id my-addon --api https://panel.example.com --token "$PANEL_API_TOKEN" --addons-dir /var/lib/hosting-panel/addons
```

### `panel-server` Configuration Environment Variables

| Env Var | Default | Description |
|---|---|---|
| `PANEL_ADDONS_DIR` | *(empty — disabled)* | Directory containing `<addon-id>/` Tier-2 bundles |
| `PANEL_ADDON_TRUSTED_KEYS` | *(empty)* | Trusted Ed25519 public keys in any of 3 formats: inline `keyId:base64PubKey[,...]`, path to JSON `{"keyId": "base64PubKey"}`, or path to PEM public key file |
| `PANEL_ADDON_RUNTIME_DIR` | `<os.TempDir()>/hp-ext-*` | Short runtime directory for `0600` Unix domain sockets (kept well under Linux's 108-byte `sun_path` limit) |
| `PANEL_ADDON_BREAKER_COOLDOWN_MS` | `30000` (30s) | Optional circuit breaker isolation cooldown override (ms) |
| `PANEL_ADDON_RESTART_BACKOFF_MS` | `1500` (1.5s) | Optional initial supervisor auto-restart backoff override (ms) |

---

## 5. Isolated PostgreSQL Schemas & Least-Privilege Roles

Addons that need relational storage declare `capabilities.db_schema: "addon_<slug>"`:

1. **`SchemaProvisioner` (`internal/core/addons/rpc/provisioner.go`)**:
   - Strictly validates `addon_<slug>` (`^addon_[a-z0-9][a-z0-9_]{1,47}$`) and `addon_role_<slug>` (`^addon_role_[a-z0-9][a-z0-9_]{1,47}$`).
   - Creates `addon_<slug>` with `REVOKE ALL ON SCHEMA addon_<slug> FROM PUBLIC`.
   - Creates `addon_role_<slug>` with `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS` and a 32-byte random hex password.
   - Pins `ALTER ROLE addon_role_<slug> SET search_path TO addon_<slug>` (excluding `public`).
   - Revokes `CREATE` on the database, revokes `ALL` on `public` (schema, tables, sequences, functions), and revokes `ALL` on every sibling `addon_*` schema.
   - Grants `USAGE, CREATE` on `addon_<slug>`, DML on existing tables/sequences, and `ALTER DEFAULT PRIVILEGES IN SCHEMA addon_<slug>` so tables created by `SchemaMigrator` are immediately accessible to `addon_role_<slug>`.
   - Any attempt by `addon_role_<slug>` to read `public.identity_users`, `public.core_addons`, sibling `addon_*` tables, or create objects outside `addon_<slug>` fails inside PostgreSQL with `SQLSTATE 42501` (`insufficient_privilege`).

2. **`SchemaMigrator` (`internal/core/addons/migrator.go`)**:
   - Runs migrations exported via `MigrationProvider` inside a transaction with `SET LOCAL search_path TO addon_<slug>`.
   - Lexically tokenizes migration SQL and rejects escape attempts (`SET search_path`, `COMMIT`/`ROLLBACK`, `DO $$`, `E'...'`, `U&'...'`, `CREATE FUNCTION`, `public.*`, sibling `addon_*.*`, core control-plane tables) with `ErrSchemaEscapeAttempt`.
   - Records SHA-256 checksums in `public.addon_schema_migrations` and fails closed on checksum tampering.

---

## 6. Micro-Frontend UI Extension Slots & `SchemaAddonView`

Enabled, non-isolated addons publish UI contributions returned by `GET /api/v1/ui/manifest` (always `Cache-Control: no-store, max-age=0` and filtered by the authenticated user's effective RBAC permissions).

### The 8 Fixed UI Extension Slots

| Slot ID (`sdk.UISlotID`) | Where It Renders |
|---|---|
| `sidebar.primary` | Primary left navigation links |
| `sidebar.server` | Server-section navigation links |
| `dashboard.health_cards` | Compact KPI health cards on the main Overview dashboard |
| `dashboard.widgets` | Full card widgets on the Overview dashboard |
| `site_deck.tabs` | Dynamic tabs inside each application's Site Control Deck (receives `appId` context) |
| `wizard.app_types` | External/third-party app-type cards inside the Create App Wizard (do not duplicate the 7 native runtimes) |
| `command_palette.actions` | Quick actions in the `Cmd+K` / `Ctrl+K` Command Palette |
| `settings.panels` | Configuration panels inside Settings |

### Declarative `SchemaAddonView` JSON Contract

Addons do **not** need to ship JavaScript to extend the UI. Populate `UISlotContribution.Schema` with the safe declarative JSON schema rendered by `web/src/core/extensions/SchemaAddonView.tsx` (zero raw HTML / zero `dangerouslySetInnerHTML`):

```json
{
  "kind": "panel",
  "title": "Container Stacks",
  "description": "Manage rootless Compose stacks for this application",
  "badge": { "label": "Active", "tone": "success" },
  "badges": ["Rootless", "cgroups v2"],
  "stats": [
    { "label": "Running Stacks", "value": 2, "status": "healthy", "hint": "All services up" }
  ],
  "fields": [
    { "label": "Runtime", "value": "podman-compose", "mono": true }
  ],
  "table": {
    "columns": [
      { "key": "name", "label": "Stack" },
      { "key": "state", "label": "State", "mono": true }
    ],
    "rows": [
      { "name": "web-stack", "state": "running" }
    ]
  },
  "actions": [
    {
      "id": "restart-stack",
      "label": "Restart Stack",
      "method": "POST",
      "endpoint": "/stacks/restart",
      "body": { "stack": "web-stack" },
      "variant": "secondary",
      "confirm": "Restart all containers in web-stack?"
    }
  ]
}
```

#### Action Endpoint Security Rules
- Only `GET` and `POST` methods are permitted.
- Relative endpoints (e.g. `"/stacks/restart"`) automatically resolve to `/api/v1/addons/<addonId>/stacks/restart`.
- External URLs, protocol-relative URLs, path traversal (`..`), nested percent-encoding, and reserved `/enable` or `/disable` endpoints are blocked fail-closed.
- When rendered inside `site_deck.tabs`, `POST` actions automatically include `"app_id": "<currentAppId>"` in the JSON payload.
- On action completion, `SchemaAddonView` immediately invalidates `['addons']` and `UI_MANIFEST_QUERY_KEY` (and any `invalidate_keys`), and because `ProxyAddon.UISlots()` queries `GetUISlots` live over gRPC, updated state appears immediately in the UI.

#### Supported Icon Keys (`web/src/core/extensions/iconMap.ts`)
`activity`, `archive`, `bar-chart`, `box`, `clock`, `cog`, `cpu`, `database`, `file-code`, `file-text`, `folder`, `globe`, `hard-drive`, `key`, `layers`, `dashboard`, `layout-dashboard`, `mail`, `network`, `package`, `puzzle`, `rocket`, `server`, `settings`, `shield`, `shield-check`, `sparkles`, `terminal`, `wrench`, `zap`.

---

## 7. Caching Policy, Fault Isolation & Operational Security

### Fail-Closed Caching Policy
- Every addon HTTP route defaults to `sdk.CachePolicyNoStore` (`Cache-Control: no-store, max-age=0`, `Pragma: no-cache`).
- Every mutating route (`POST`, `PUT`, `PATCH`, `DELETE`) and every error response (`>= 400`) is unconditionally forced to `no-store`.
- Read-only `GET`/`HEAD` routes may opt into `sdk.CachePolicyTwoTier` only when ALL invariants are satisfied:
  - `ImmutableSnapshot: true`
  - `KeyPrefix` matches `addon:<addon-id>:<entity>:v<N>:` (versioned wire format)
  - Positive `HitTTL` and `MissTTL` (`MissTTL <= HitTTL`, `L1TTL <= HitTTL`)
  - At least one scoped invalidation tag prefixed with `addon:<addon-id>:`
- Never cache sensitive credentials, tokens, sessions, or live operational streams.

### Circuit Breaker, Bulkhead & `SIGKILL` Resilience
- Every addon runs behind a per-addon `AddonBreaker` (`HEALTHY -> DEGRADED -> ISOLATED`) and concurrency bulkhead semaphore.
- If a Tier-2 addon daemon crashes or receives `SIGKILL`:
  - Core API routes (`/api/v1/apps`, `/api/v1/nodes`, etc.) and `/readyz` stay `200 OK`.
  - `/readyz` surfaces the crashed addon inside `addons.degraded_ids` / `addons.isolated_ids`.
  - Repeated requests to the dead addon return `503 Service Unavailable` (`no-store`) and trip the breaker cleanly to `ISOLATED` (`Retry-After: 5`).
  - The supervisor automatically relaunches the daemon after `RestartBackoff` (with exponential backoff), completes the `0600` Unix socket readiness handshake, reconnects gRPC, and replays `Init` + `Start`.
  - Once the breaker cooldown expires, the next half-open probe succeeds (`200 OK`) and restores `HEALTHY` automatically.

### Safe Mode (`--safe-mode` / `PANEL_SAFE_MODE=true`)
- Starts all 15 built-in core (`Core: true`) Tier-1 addons while keeping non-core and external Tier-2 addons stopped/disabled (`0` external OS processes spawned).
- Persisted `core_addons` status in PostgreSQL is **not** overwritten, so restarting in normal mode automatically restores previously enabled addons.

### Systemd `cgroups v2` Production Units
Use `rpc.RenderSystemdUnit(cfg)` to generate hardened systemd `.service` units enforcing `CPUAccounting=true`, `MemoryAccounting=true`, `TasksAccounting=true`, `IOAccounting=true`, `CPUQuota`, `MemoryMax`, `TasksMax`, `IOReadBandwidthMax`, `IOWriteBandwidthMax`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`, `CapabilityBoundingSet=`, and `UMask=0077`.

---

## 8. Troubleshooting

| Symptom | Cause & Resolution |
|---|---|
| External addon missing from `/api/v1/addons` | Check `panel-server` startup logs for `rejected external Tier-2 addon bundle`; run `panel-addon verify --dir <bundle> --trusted-keys <spec>` to inspect signature or SHA-256 mismatch. |
| `socket path exceeds safe sun_path limit` | Set `PANEL_ADDON_RUNTIME_DIR` to a short directory path (e.g. `/run/hosting-panel/addons`, `< 50` chars) so `<dir>/<id>.sock` stays under 104 bytes. |
| `addon circuit breaker is isolated` (`503`, `Retry-After: 5`) | Inspect `GET /api/v1/addons/<id>` (admin-only) for `last_error`, `breaker`, and `health.details.{pid,restarts}`; fix underlying failure or re-enable via `POST /api/v1/addons/<id>/enable`. |
| PostgreSQL `SQLSTATE 42501` (`permission denied`) | Expected when addon SQL tries to query `public.*` or sibling `addon_*` schemas. Ensure all queries target tables inside the addon's own `addon_<slug>` schema. |
| UI slot not showing for a user | Confirm the addon is `enabled` (not `isolated`), the slot ID is declared in `capabilities.ui_slots`, and the user's role grants `required_permission`. |
