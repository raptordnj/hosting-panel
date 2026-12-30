-- Hosting Panel Expansion Schema (0002)
-- Additive, idempotent migration introducing module-prefixed tables for:
--   access_*, domains_*, apps_nginx_settings, cron_*, backup_*,
--   security_*, identity_totp_factors

-- =============================================================================
-- ACCESS MODULE (SFTP / SSH / FTPS Accounts & SSH Keys)
-- =============================================================================

CREATE TABLE IF NOT EXISTS access_accounts (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL CHECK (length(trim(app_id)) > 0),
    username TEXT NOT NULL CHECK (length(trim(username)) > 0),
    protocol TEXT NOT NULL DEFAULT 'sftp' CHECK (protocol IN ('sftp', 'ssh', 'ftps', 'sftp_ftps')),
    home_subpath TEXT NOT NULL DEFAULT '',
    read_only BOOLEAN NOT NULL DEFAULT FALSE,
    password_hash TEXT NOT NULL DEFAULT '',
    ip_allowlist JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(ip_allowlist) = 'array'),
    quota_mb INTEGER NOT NULL DEFAULT 0 CHECK (quota_mb >= 0),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'expired', 'revoked', 'suspended')),
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (app_id, username)
);

CREATE INDEX IF NOT EXISTS idx_access_accounts_app_id ON access_accounts (app_id);
CREATE INDEX IF NOT EXISTS idx_access_accounts_username ON access_accounts (username);
CREATE INDEX IF NOT EXISTS idx_access_accounts_status_expires ON access_accounts (status, expires_at);

CREATE TABLE IF NOT EXISTS access_ssh_keys (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    account_id TEXT NOT NULL REFERENCES access_accounts(id) ON DELETE CASCADE,
    app_id TEXT NOT NULL CHECK (length(trim(app_id)) > 0),
    label TEXT NOT NULL DEFAULT '',
    public_key TEXT NOT NULL CHECK (length(trim(public_key)) > 0),
    fingerprint_sha256 TEXT NOT NULL CHECK (length(trim(fingerprint_sha256)) > 0),
    key_type TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (account_id, fingerprint_sha256)
);

CREATE INDEX IF NOT EXISTS idx_access_ssh_keys_account_id ON access_ssh_keys (account_id);
CREATE INDEX IF NOT EXISTS idx_access_ssh_keys_app_id ON access_ssh_keys (app_id);

-- =============================================================================
-- DOMAINS MODULE (TLS Certificates & Redirect Rules)
-- =============================================================================

CREATE TABLE IF NOT EXISTS domains_certificates (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL CHECK (length(trim(app_id)) > 0),
    domain TEXT NOT NULL CHECK (length(trim(domain)) > 0),
    issuer TEXT NOT NULL DEFAULT 'letsencrypt',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'issuing', 'active', 'expiring', 'expired', 'failed', 'revoked')),
    cert_path TEXT NOT NULL DEFAULT '',
    key_path TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    auto_renew BOOLEAN NOT NULL DEFAULT TRUE,
    is_custom BOOLEAN NOT NULL DEFAULT FALSE,
    force_https BOOLEAN NOT NULL DEFAULT TRUE,
    hsts_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (app_id, domain)
);

CREATE INDEX IF NOT EXISTS idx_domains_certificates_app_id ON domains_certificates (app_id);
CREATE INDEX IF NOT EXISTS idx_domains_certificates_domain ON domains_certificates (domain);
CREATE INDEX IF NOT EXISTS idx_domains_certificates_status_expires ON domains_certificates (status, expires_at);

CREATE TABLE IF NOT EXISTS domains_redirects (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL CHECK (length(trim(app_id)) > 0),
    source_host TEXT NOT NULL DEFAULT '',
    source_path TEXT NOT NULL DEFAULT '/',
    target_url TEXT NOT NULL CHECK (length(trim(target_url)) > 0),
    status_code INTEGER NOT NULL DEFAULT 301 CHECK (status_code IN (301, 302, 307, 308)),
    preserve_query BOOLEAN NOT NULL DEFAULT TRUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (app_id, source_host, source_path)
);

CREATE INDEX IF NOT EXISTS idx_domains_redirects_app_enabled ON domains_redirects (app_id, enabled);

-- =============================================================================
-- APPLICATIONS MODULE EXTENSION (Per-App Nginx & Caching Settings)
-- =============================================================================

CREATE TABLE IF NOT EXISTS apps_nginx_settings (
    app_id TEXT PRIMARY KEY CHECK (length(trim(app_id)) > 0) REFERENCES apps_applications(id) ON DELETE CASCADE,
    http2_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    http3_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    gzip_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    brotli_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    websocket_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    grpc_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    fastcgi_cache_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    cache_ttl_seconds INTEGER NOT NULL DEFAULT 60 CHECK (cache_ttl_seconds >= 0),
    rate_limit_rps INTEGER NOT NULL DEFAULT 0 CHECK (rate_limit_rps >= 0),
    client_max_body_mb INTEGER NOT NULL DEFAULT 64 CHECK (client_max_body_mb > 0),
    custom_directives TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- CRON MODULE (Scheduled Jobs & Execution History)
-- =============================================================================

CREATE TABLE IF NOT EXISTS cron_jobs (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL CHECK (length(trim(app_id)) > 0),
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    schedule TEXT NOT NULL CHECK (length(trim(schedule)) > 0),
    command_argv JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(command_argv) = 'array'),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    timeout_seconds INTEGER NOT NULL DEFAULT 300 CHECK (timeout_seconds > 0),
    last_run_at TIMESTAMPTZ,
    last_exit_code INTEGER,
    last_output_tail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cron_jobs_app_enabled ON cron_jobs (app_id, enabled);

CREATE TABLE IF NOT EXISTS cron_runs (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    job_id TEXT NOT NULL REFERENCES cron_jobs(id) ON DELETE CASCADE,
    app_id TEXT NOT NULL CHECK (length(trim(app_id)) > 0),
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    exit_code INTEGER,
    output TEXT NOT NULL DEFAULT '',
    triggered_by TEXT NOT NULL DEFAULT 'schedule'
);

CREATE INDEX IF NOT EXISTS idx_cron_runs_job_started ON cron_runs (job_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_cron_runs_app_started ON cron_runs (app_id, started_at DESC);

-- =============================================================================
-- BACKUP MODULE (Storage Targets, Policies & Snapshots)
-- =============================================================================

CREATE TABLE IF NOT EXISTS backup_targets (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    name TEXT NOT NULL UNIQUE CHECK (length(trim(name)) > 0),
    kind TEXT NOT NULL CHECK (kind IN ('local', 's3')),
    config_ciphertext BYTEA NOT NULL,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_backup_targets_kind_default ON backup_targets (kind, is_default);

CREATE TABLE IF NOT EXISTS backup_policies (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL CHECK (length(trim(app_id)) > 0),
    target_id TEXT NOT NULL REFERENCES backup_targets(id) ON DELETE RESTRICT,
    schedule TEXT NOT NULL CHECK (length(trim(schedule)) > 0),
    include_files BOOLEAN NOT NULL DEFAULT TRUE,
    include_databases BOOLEAN NOT NULL DEFAULT TRUE,
    retention_count INTEGER NOT NULL DEFAULT 7 CHECK (retention_count > 0),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_backup_policies_app_enabled ON backup_policies (app_id, enabled);
CREATE INDEX IF NOT EXISTS idx_backup_policies_target_id ON backup_policies (target_id);

CREATE TABLE IF NOT EXISTS backup_snapshots (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL CHECK (length(trim(app_id)) > 0),
    policy_id TEXT REFERENCES backup_policies(id) ON DELETE SET NULL,
    target_id TEXT REFERENCES backup_targets(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'succeeded', 'failed', 'restoring', 'deleted')),
    kind TEXT NOT NULL DEFAULT 'full',
    storage_path TEXT NOT NULL DEFAULT '',
    size_bytes BIGINT NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    sha256 TEXT NOT NULL DEFAULT '',
    encrypted BOOLEAN NOT NULL DEFAULT TRUE,
    error_message TEXT NOT NULL DEFAULT '',
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_backup_snapshots_app_created ON backup_snapshots (app_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_backup_snapshots_policy_id ON backup_snapshots (policy_id);
CREATE INDEX IF NOT EXISTS idx_backup_snapshots_status_created ON backup_snapshots (status, created_at DESC);

-- =============================================================================
-- SECURITY MODULE (Host Firewall Rules & Per-Site Access Rules)
-- =============================================================================

CREATE TABLE IF NOT EXISTS security_firewall_rules (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    node_id TEXT NOT NULL CHECK (length(trim(node_id)) > 0),
    direction TEXT NOT NULL DEFAULT 'in' CHECK (direction IN ('in', 'out', 'inbound', 'outbound')),
    action TEXT NOT NULL DEFAULT 'allow' CHECK (action IN ('allow', 'deny', 'reject', 'limit')),
    protocol TEXT NOT NULL DEFAULT 'tcp' CHECK (protocol IN ('tcp', 'udp', 'any', 'icmp')),
    port_range TEXT NOT NULL DEFAULT '',
    source_cidr TEXT NOT NULL DEFAULT '0.0.0.0/0',
    comment TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_firewall_rules_node_enabled ON security_firewall_rules (node_id, enabled);

CREATE TABLE IF NOT EXISTS security_site_rules (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    app_id TEXT NOT NULL CHECK (length(trim(app_id)) > 0),
    kind TEXT NOT NULL CHECK (kind IN ('basic_auth', 'ip_allow', 'ip_deny')),
    path_prefix TEXT NOT NULL DEFAULT '/',
    value_ciphertext BYTEA NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_site_rules_app_kind ON security_site_rules (app_id, kind, enabled);

-- =============================================================================
-- IDENTITY MODULE EXTENSION (TOTP Two-Factor Authentication)
-- =============================================================================

CREATE TABLE IF NOT EXISTS identity_totp_factors (
    user_id TEXT PRIMARY KEY CHECK (length(trim(user_id)) > 0) REFERENCES identity_users(id) ON DELETE CASCADE,
    secret_ciphertext BYTEA NOT NULL,
    recovery_codes_ciphertext BYTEA NOT NULL DEFAULT '\x'::bytea,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
