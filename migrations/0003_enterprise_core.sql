-- Hosting Panel Enterprise Core Schema (0003)
-- Additive, idempotent migration introducing enterprise platform tables for:
--   core_outbox_events     (transactional outbox for guaranteed at-least-once event delivery)
--   core_leader_leases     (durable PostgreSQL leader election with monotonic fencing tokens)
--   core_addons            (addon registry, capabilities, isolation and health tracking)
--   addon_schema_migrations (per-addon isolated schema migration history)

-- =============================================================================
-- TRANSACTIONAL OUTBOX
-- =============================================================================

CREATE TABLE IF NOT EXISTS core_outbox_events (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    event_name TEXT NOT NULL CHECK (length(trim(event_name)) > 0),
    aggregate_id TEXT NOT NULL DEFAULT '',
    payload_json JSONB NOT NULL,
    trace_id TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'published', 'dead_letter')),
    attempts INT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error TEXT NOT NULL DEFAULT '',
    available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_core_outbox_events_idempotency_key
    ON core_outbox_events (idempotency_key)
    WHERE idempotency_key IS NOT NULL AND idempotency_key <> '';

CREATE INDEX IF NOT EXISTS idx_core_outbox_events_pending_scan
    ON core_outbox_events (status, available_at, created_at);

-- =============================================================================
-- DURABLE LEADER ELECTION LEASES
-- =============================================================================

CREATE TABLE IF NOT EXISTS core_leader_leases (
    lease_name TEXT PRIMARY KEY CHECK (length(trim(lease_name)) > 0),
    holder_id TEXT NOT NULL CHECK (length(trim(holder_id)) > 0),
    fencing_token BIGINT NOT NULL DEFAULT 1 CHECK (fencing_token >= 1),
    expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_core_leader_leases_expires_at
    ON core_leader_leases (expires_at);

-- =============================================================================
-- ADDON REGISTRY & PER-ADDON SCHEMA MIGRATIONS
-- =============================================================================

CREATE TABLE IF NOT EXISTS core_addons (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    version TEXT NOT NULL CHECK (length(trim(version)) > 0),
    tier TEXT NOT NULL CHECK (tier IN ('built_in', 'out_of_process', 'wasm')),
    status TEXT NOT NULL CHECK (status IN ('installed', 'enabled', 'disabled', 'degraded', 'isolated')),
    manifest_json JSONB NOT NULL,
    capabilities_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    health_status TEXT NOT NULL DEFAULT 'unknown',
    last_error TEXT NOT NULL DEFAULT '',
    installed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_core_addons_status_tier
    ON core_addons (status, tier);

CREATE TABLE IF NOT EXISTS addon_schema_migrations (
    addon_id TEXT NOT NULL CHECK (length(trim(addon_id)) > 0),
    version TEXT NOT NULL CHECK (length(trim(version)) > 0),
    checksum TEXT NOT NULL CHECK (length(trim(checksum)) > 0),
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (addon_id, version)
);
