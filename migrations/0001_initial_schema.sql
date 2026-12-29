-- Hosting Panel Initial Schema (0001)
-- Enforces strict module-prefixed table ownership:
--   identity_*, tenancy_*, nodes_*, runtimes_*, apps_*,
--   deployments_*, orchestrator_*, telemetry_*

-- =============================================================================
-- IDENTITY MODULE
-- =============================================================================

CREATE TABLE identity_users (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE identity_sessions (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    user_id TEXT NOT NULL REFERENCES identity_users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_identity_sessions_user_id ON identity_sessions (user_id);
CREATE INDEX idx_identity_sessions_expires_at ON identity_sessions (expires_at);

CREATE TABLE identity_api_tokens (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    user_id TEXT NOT NULL REFERENCES identity_users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes TEXT[] NOT NULL DEFAULT '{}',
    zone_id TEXT,
    subzone_id TEXT,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_identity_api_tokens_user_id ON identity_api_tokens (user_id);

CREATE TABLE identity_audit_logs (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    actor_user_id TEXT,
    actor_email TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL DEFAULT '',
    zone_id TEXT,
    subzone_id TEXT,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_identity_audit_logs_created_at ON identity_audit_logs (created_at DESC);
CREATE INDEX idx_identity_audit_logs_actor ON identity_audit_logs (actor_user_id);
CREATE INDEX idx_identity_audit_logs_resource ON identity_audit_logs (resource_type, resource_id);

-- =============================================================================
-- TENANCY MODULE
-- =============================================================================

CREATE TABLE tenancy_zones (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    allowed_domains TEXT[] NOT NULL DEFAULT '{}',
    assigned_node_ids TEXT[] NOT NULL DEFAULT '{}',
    max_apps INTEGER NOT NULL DEFAULT 0 CHECK (max_apps >= 0),
    cpu_millicores INTEGER NOT NULL DEFAULT 0 CHECK (cpu_millicores >= 0),
    memory_mb INTEGER NOT NULL DEFAULT 0 CHECK (memory_mb >= 0),
    disk_gb INTEGER NOT NULL DEFAULT 0 CHECK (disk_gb >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE tenancy_subzones (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    zone_id TEXT NOT NULL REFERENCES tenancy_zones(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    allowed_domains TEXT[] NOT NULL DEFAULT '{}',
    max_apps INTEGER NOT NULL DEFAULT 0 CHECK (max_apps >= 0),
    cpu_millicores INTEGER NOT NULL DEFAULT 0 CHECK (cpu_millicores >= 0),
    memory_mb INTEGER NOT NULL DEFAULT 0 CHECK (memory_mb >= 0),
    disk_gb INTEGER NOT NULL DEFAULT 0 CHECK (disk_gb >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (zone_id, slug),
    UNIQUE (id, zone_id)
);

CREATE INDEX idx_tenancy_subzones_zone_id ON tenancy_subzones (zone_id);

CREATE TABLE tenancy_role_bindings (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    user_id TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('global', 'zone_cascade', 'zone_only', 'subzone_only')),
    zone_id TEXT REFERENCES tenancy_zones(id) ON DELETE CASCADE,
    subzone_id TEXT REFERENCES tenancy_subzones(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('global_admin', 'global_auditor', 'owner', 'operator', 'viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (subzone_id, zone_id) REFERENCES tenancy_subzones(id, zone_id) ON DELETE CASCADE,
    CONSTRAINT chk_tenancy_role_bindings_scope CHECK (
        (scope_type = 'global' AND zone_id IS NULL AND subzone_id IS NULL) OR
        (scope_type IN ('zone_cascade', 'zone_only') AND zone_id IS NOT NULL AND subzone_id IS NULL) OR
        (scope_type = 'subzone_only' AND zone_id IS NOT NULL AND subzone_id IS NOT NULL)
    )
);

CREATE INDEX idx_tenancy_role_bindings_user_id ON tenancy_role_bindings (user_id);
CREATE UNIQUE INDEX idx_tenancy_role_bindings_unique_grant
    ON tenancy_role_bindings (user_id, scope_type, COALESCE(zone_id, ''), COALESCE(subzone_id, ''), role);

-- =============================================================================
-- NODES MODULE
-- =============================================================================

CREATE TABLE nodes_hosts (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    name TEXT NOT NULL UNIQUE,
    address TEXT NOT NULL,
    transport TEXT NOT NULL DEFAULT 'mtls' CHECK (transport IN ('unix', 'mtls')),
    role TEXT NOT NULL DEFAULT 'both' CHECK (role IN ('build', 'runtime', 'both')),
    status TEXT NOT NULL DEFAULT 'online' CHECK (status IN ('pending', 'online', 'offline', 'degraded', 'draining')),
    os_distro TEXT NOT NULL DEFAULT '',
    os_version TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    kernel_version TEXT NOT NULL DEFAULT '',
    selinux_mode TEXT NOT NULL DEFAULT '',
    cert_fingerprint TEXT NOT NULL DEFAULT '',
    cert_expires_at TIMESTAMPTZ,
    capabilities_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_heartbeat_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE nodes_drift_reports (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    node_id TEXT NOT NULL REFERENCES nodes_hosts(id) ON DELETE CASCADE,
    app_id TEXT,
    asset_path TEXT NOT NULL,
    drift_type TEXT NOT NULL,
    expected_state TEXT NOT NULL DEFAULT '',
    actual_state TEXT NOT NULL DEFAULT '',
    resolved BOOLEAN NOT NULL DEFAULT FALSE,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
);

CREATE INDEX idx_nodes_drift_reports_node_status ON nodes_drift_reports (node_id, resolved, detected_at DESC);

-- =============================================================================
-- RUNTIMES MODULE
-- =============================================================================

CREATE TABLE runtimes_installed (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    node_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    version TEXT NOT NULL,
    install_path TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'installed' CHECK (status IN ('installing', 'installed', 'upgrading', 'failed', 'removing')),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    installed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (node_id, provider_id, version)
);

CREATE INDEX idx_runtimes_installed_node_id ON runtimes_installed (node_id);

CREATE TABLE runtimes_compatibility_matrix (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    provider_id TEXT NOT NULL,
    distro TEXT NOT NULL,
    distro_version TEXT NOT NULL,
    arch TEXT NOT NULL DEFAULT 'amd64',
    runtime_versions TEXT[] NOT NULL DEFAULT '{}',
    support_tier TEXT NOT NULL DEFAULT 'experimental' CHECK (support_tier IN ('experimental', 'verified', 'degraded', 'unsupported')),
    gates_passed INTEGER NOT NULL DEFAULT 0 CHECK (gates_passed >= 0 AND gates_passed <= 15),
    manifest_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider_id, distro, distro_version, arch)
);

-- =============================================================================
-- APPLICATIONS MODULE
-- =============================================================================

CREATE TABLE apps_applications (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    zone_id TEXT NOT NULL,
    subzone_id TEXT,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    runtime_provider TEXT NOT NULL,
    runtime_version TEXT NOT NULL DEFAULT '',
    target_node_id TEXT NOT NULL,
    build_node_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'created',
    environment TEXT NOT NULL DEFAULT 'production' CHECK (environment IN ('production', 'staging')),
    parent_app_id TEXT REFERENCES apps_applications(id) ON DELETE SET NULL,
    active_release_id TEXT,
    listen_port INTEGER CHECK (listen_port IS NULL OR (listen_port >= 10000 AND listen_port <= 60000)),
    cpu_millicores INTEGER NOT NULL DEFAULT 500 CHECK (cpu_millicores >= 0),
    memory_mb INTEGER NOT NULL DEFAULT 256 CHECK (memory_mb >= 0),
    disk_gb INTEGER NOT NULL DEFAULT 1 CHECK (disk_gb >= 0),
    tasks_max INTEGER NOT NULL DEFAULT 128 CHECK (tasks_max > 0),
    migration_policy TEXT NOT NULL DEFAULT 'MANUAL_ONLY' CHECK (migration_policy IN ('MANUAL_ONLY', 'AUTO_WITH_SNAPSHOT', 'AUTO_UNSAFE')),
    spec_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_apps_applications_scope ON apps_applications (zone_id, subzone_id);
CREATE INDEX idx_apps_applications_node_runtime ON apps_applications (target_node_id, runtime_provider, runtime_version);
CREATE UNIQUE INDEX idx_apps_applications_unique_slug
    ON apps_applications (zone_id, COALESCE(subzone_id, ''), slug);

CREATE TABLE apps_domains (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL REFERENCES apps_applications(id) ON DELETE CASCADE,
    fqdn TEXT NOT NULL UNIQUE,
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    tls_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    tls_challenge TEXT NOT NULL DEFAULT 'http-01' CHECK (tls_challenge IN ('http-01', 'dns-01', 'none')),
    force_https BOOLEAN NOT NULL DEFAULT TRUE,
    hsts_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    cert_expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_apps_domains_app_id ON apps_domains (app_id);

CREATE TABLE apps_secrets (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL REFERENCES apps_applications(id) ON DELETE CASCADE,
    key_name TEXT NOT NULL,
    ciphertext BYTEA NOT NULL,
    is_secret BOOLEAN NOT NULL DEFAULT TRUE,
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (app_id, key_name)
);

CREATE TABLE apps_db_engines (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    name TEXT NOT NULL UNIQUE,
    engine_type TEXT NOT NULL CHECK (engine_type IN ('postgresql', 'mysql', 'redis', 'valkey')),
    host TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port > 0 AND port <= 65535),
    credentials_ciphertext BYTEA NOT NULL,
    tls_mode TEXT NOT NULL DEFAULT 'prefer',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE apps_db_attachments (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL REFERENCES apps_applications(id) ON DELETE CASCADE,
    engine_id TEXT NOT NULL REFERENCES apps_db_engines(id) ON DELETE RESTRICT,
    database_name TEXT NOT NULL,
    username TEXT NOT NULL,
    env_var_name TEXT NOT NULL DEFAULT 'DATABASE_URL',
    connection_ciphertext BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (app_id, env_var_name)
);

-- =============================================================================
-- DEPLOYMENTS & WORKFLOW ORCHESTRATOR
-- =============================================================================

CREATE TABLE deployments_releases (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL,
    workflow_id TEXT,
    version_seq INTEGER NOT NULL CHECK (version_seq > 0),
    source_type TEXT NOT NULL,
    source_ref TEXT NOT NULL DEFAULT '',
    artifact_key TEXT NOT NULL DEFAULT '',
    artifact_sha256 TEXT NOT NULL DEFAULT '',
    env_snapshot_ciphertext BYTEA,
    status TEXT NOT NULL DEFAULT 'pending',
    is_active BOOLEAN NOT NULL DEFAULT FALSE,
    irreversible_migration BOOLEAN NOT NULL DEFAULT FALSE,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    activated_at TIMESTAMPTZ,
    UNIQUE (app_id, version_seq)
);

CREATE INDEX idx_deployments_releases_app_created ON deployments_releases (app_id, created_at DESC);

CREATE TABLE orchestrator_workflows (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    workflow_type TEXT NOT NULL,
    app_id TEXT,
    node_id TEXT,
    build_node_id TEXT,
    idempotency_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'rolled_back', 'dead_lettered', 'cancelled')),
    current_stage TEXT NOT NULL DEFAULT '',
    attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts > 0),
    lease_owner TEXT,
    lease_expires_at TIMESTAMPTZ,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_orchestrator_workflows_status_lease ON orchestrator_workflows (status, lease_expires_at);
CREATE INDEX idx_orchestrator_workflows_app_created ON orchestrator_workflows (app_id, created_at DESC);

CREATE TABLE orchestrator_workflow_steps (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    workflow_id TEXT NOT NULL REFERENCES orchestrator_workflows(id) ON DELETE CASCADE,
    stage_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'skipped', 'rolled_back')),
    attempt INTEGER NOT NULL DEFAULT 1 CHECK (attempt > 0),
    output_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message TEXT NOT NULL DEFAULT '',
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    UNIQUE (workflow_id, stage_name, attempt)
);

CREATE INDEX idx_orchestrator_workflow_steps_workflow ON orchestrator_workflow_steps (workflow_id, started_at);

CREATE TABLE orchestrator_dead_letters (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    workflow_id TEXT REFERENCES orchestrator_workflows(id) ON DELETE SET NULL,
    stream_name TEXT NOT NULL,
    message_id TEXT NOT NULL,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    reason TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    replayed_at TIMESTAMPTZ
);

CREATE INDEX idx_orchestrator_dead_letters_created_at ON orchestrator_dead_letters (created_at DESC);

-- =============================================================================
-- TELEMETRY & ALERTING SERVICE
-- =============================================================================

CREATE TABLE telemetry_probe_results (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    probe_type TEXT NOT NULL CHECK (probe_type IN ('readiness', 'liveness')),
    healthy BOOLEAN NOT NULL,
    status_code INTEGER,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_telemetry_probe_results_app_time ON telemetry_probe_results (app_id, probe_type, checked_at DESC);

CREATE TABLE telemetry_alert_rules (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    zone_id TEXT,
    subzone_id TEXT,
    app_id TEXT,
    name TEXT NOT NULL,
    rule_type TEXT NOT NULL CHECK (rule_type IN ('crash_loop', 'oom_kill', 'liveness_failure', 'tls_expiry', 'error_rate_5xx', 'disk_quota', 'drift_detected')),
    threshold_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    channel_type TEXT NOT NULL CHECK (channel_type IN ('webhook', 'email', 'slack', 'pagerduty')),
    channel_config_ciphertext BYTEA,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_telemetry_alert_rules_app_enabled ON telemetry_alert_rules (app_id, enabled);

CREATE TABLE telemetry_alerts (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    rule_id TEXT REFERENCES telemetry_alert_rules(id) ON DELETE SET NULL,
    app_id TEXT,
    node_id TEXT,
    severity TEXT NOT NULL DEFAULT 'critical' CHECK (severity IN ('info', 'warning', 'critical')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'acknowledged', 'resolved')),
    summary TEXT NOT NULL,
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    fired_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    last_dispatched_at TIMESTAMPTZ
);

CREATE INDEX idx_telemetry_alerts_status_fired ON telemetry_alerts (status, fired_at DESC);
CREATE INDEX idx_telemetry_alerts_app_status ON telemetry_alerts (app_id, status);
