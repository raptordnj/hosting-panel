-- Hosting Panel cPanel/WHM Reseller & Hard-Isolated End-User Hosting Schema (0004)
-- Additive, idempotent migration introducing:
--   - identity_users persona, username, owner_reseller_id + backfill
--   - identity_sessions & identity_audit_logs impersonation/reseller/account columns
--   - hosting_* tables & hosting_linux_uid_seq
--   - Seeded Root feature lists ('disabled', 'default') and default WHM ACL list ('standard_reseller')

-- =============================================================================
-- 1. IDENTITY EXTENSIONS (Username Login, Persona, Reseller Ownership & Audited SSO)
-- =============================================================================

ALTER TABLE identity_users
    ADD COLUMN IF NOT EXISTS username TEXT,
    ADD COLUMN IF NOT EXISTS persona TEXT NOT NULL DEFAULT 'zone_user'
        CHECK (persona IN ('root_admin', 'reseller', 'end_user', 'zone_user')),
    ADD COLUMN IF NOT EXISTS owner_reseller_id TEXT;

UPDATE identity_users
SET persona = 'root_admin'
WHERE persona = 'zone_user'
  AND id IN (
      SELECT user_id FROM tenancy_role_bindings
      WHERE scope_type = 'global' AND role = 'global_admin'
  );

CREATE UNIQUE INDEX IF NOT EXISTS idx_identity_users_username_lower
    ON identity_users (LOWER(username))
    WHERE username IS NOT NULL AND length(trim(username)) > 0;

ALTER TABLE identity_sessions
    ADD COLUMN IF NOT EXISTS impersonator_user_id TEXT REFERENCES identity_users(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS impersonated_reseller_id TEXT,
    ADD COLUMN IF NOT EXISTS impersonated_account_id TEXT;

ALTER TABLE identity_audit_logs
    ADD COLUMN IF NOT EXISTS impersonator_user_id TEXT,
    ADD COLUMN IF NOT EXISTS reseller_id TEXT,
    ADD COLUMN IF NOT EXISTS account_id TEXT;

-- =============================================================================
-- 2. WHM ACL LISTS
-- =============================================================================

CREATE TABLE IF NOT EXISTS hosting_acl_lists (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    name TEXT NOT NULL UNIQUE CHECK (length(trim(name)) > 0),
    acl_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- 3. RESELLERS
-- =============================================================================

CREATE TABLE IF NOT EXISTS hosting_resellers (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    username TEXT NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9]{2,15}$'),
    identity_user_id TEXT NOT NULL UNIQUE REFERENCES identity_users(id) ON DELETE RESTRICT,
    company_name TEXT NOT NULL DEFAULT '',
    owns_self_account BOOLEAN NOT NULL DEFAULT FALSE,
    self_account_id TEXT,
    acl_list_id TEXT REFERENCES hosting_acl_lists(id) ON DELETE SET NULL,
    acl_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    max_accounts INTEGER NOT NULL DEFAULT 10 CHECK (max_accounts >= -1),
    disk_quota_mb BIGINT NOT NULL DEFAULT 51200 CHECK (disk_quota_mb >= 0),
    bandwidth_quota_mb BIGINT NOT NULL DEFAULT 512000 CHECK (bandwidth_quota_mb >= 0),
    max_inodes BIGINT NOT NULL DEFAULT 0 CHECK (max_inodes >= -1),
    cpu_millicores INTEGER NOT NULL DEFAULT 0 CHECK (cpu_millicores >= 0),
    memory_mb BIGINT NOT NULL DEFAULT 0 CHECK (memory_mb >= 0),
    max_databases INTEGER NOT NULL DEFAULT -1 CHECK (max_databases >= -1),
    overselling_disk BOOLEAN NOT NULL DEFAULT FALSE,
    overselling_bandwidth BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_node_ids TEXT[] NOT NULL DEFAULT '{}',
    allowed_runtimes TEXT[] NOT NULL DEFAULT '{static,php,nodejs,python,go,dotnet}',
    nameservers TEXT[] NOT NULL DEFAULT '{}',
    branding_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    suspended_by TEXT NOT NULL DEFAULT '' CHECK (suspended_by IN ('', 'root')),
    suspend_reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- 4. FEATURE LISTS (owner_reseller_id IS NULL => Root-owned, including 'disabled' & 'default')
-- =============================================================================

CREATE TABLE IF NOT EXISTS hosting_feature_lists (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    owner_reseller_id TEXT REFERENCES hosting_resellers(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    is_system BOOLEAN NOT NULL DEFAULT FALSE,
    features_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_hosting_feature_lists_owner_name
    ON hosting_feature_lists (COALESCE(owner_reseller_id, '__root__'), LOWER(name));

-- =============================================================================
-- 5. HOSTING PACKAGES
-- =============================================================================

CREATE TABLE IF NOT EXISTS hosting_packages (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    owner_reseller_id TEXT REFERENCES hosting_resellers(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    shared_with_resellers BOOLEAN NOT NULL DEFAULT FALSE,
    feature_list_id TEXT NOT NULL REFERENCES hosting_feature_lists(id) ON DELETE RESTRICT,
    disk_quota_mb BIGINT NOT NULL CHECK (disk_quota_mb > 0),
    bandwidth_quota_mb BIGINT NOT NULL CHECK (bandwidth_quota_mb > 0),
    max_inodes BIGINT NOT NULL DEFAULT 250000 CHECK (max_inodes > 0),
    cpu_millicores INTEGER NOT NULL DEFAULT 1000 CHECK (cpu_millicores >= 100),
    memory_mb INTEGER NOT NULL DEFAULT 1024 CHECK (memory_mb >= 128),
    io_mbps INTEGER NOT NULL DEFAULT 50 CHECK (io_mbps >= 5),
    max_processes INTEGER NOT NULL DEFAULT 64 CHECK (max_processes >= 16),
    max_addon_domains INTEGER NOT NULL DEFAULT 0 CHECK (max_addon_domains >= -1),
    max_subdomains INTEGER NOT NULL DEFAULT 5 CHECK (max_subdomains >= -1),
    max_parked_domains INTEGER NOT NULL DEFAULT 0 CHECK (max_parked_domains >= -1),
    max_databases INTEGER NOT NULL DEFAULT 5 CHECK (max_databases >= -1),
    max_db_connections INTEGER NOT NULL DEFAULT 25 CHECK (max_db_connections >= 5),
    max_ftp_accounts INTEGER NOT NULL DEFAULT 5 CHECK (max_ftp_accounts >= -1),
    max_cron_jobs INTEGER NOT NULL DEFAULT 10 CHECK (max_cron_jobs >= -1),
    shell_access TEXT NOT NULL DEFAULT 'disabled' CHECK (shell_access IN ('disabled', 'jailed_shell')),
    allowed_runtimes TEXT[] NOT NULL DEFAULT '{static,php}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_hosting_packages_owner_name
    ON hosting_packages (COALESCE(owner_reseller_id, '__root__'), LOWER(name));

-- =============================================================================
-- 6. END-USER HOSTING ACCOUNTS (1 Account = 1 Dedicated Linux OS User /home/<username>)
-- =============================================================================

CREATE SEQUENCE IF NOT EXISTS hosting_linux_uid_seq
    START WITH 2000
    INCREMENT BY 1
    MINVALUE 2000
    MAXVALUE 60000
    NO CYCLE;

CREATE TABLE IF NOT EXISTS hosting_accounts (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    username TEXT NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9]{2,15}$'),
    linux_uid INTEGER NOT NULL UNIQUE CHECK (linux_uid >= 2000 AND linux_uid <= 60000),
    linux_gid INTEGER NOT NULL CHECK (linux_gid = linux_uid),
    node_id TEXT NOT NULL REFERENCES nodes_hosts(id) ON DELETE RESTRICT,
    owner_reseller_id TEXT REFERENCES hosting_resellers(id) ON DELETE RESTRICT,
    identity_user_id TEXT NOT NULL UNIQUE REFERENCES identity_users(id) ON DELETE RESTRICT,
    package_id TEXT NOT NULL REFERENCES hosting_packages(id) ON DELETE RESTRICT,
    primary_domain TEXT NOT NULL UNIQUE CHECK (length(trim(primary_domain)) > 0),
    home_dir TEXT NOT NULL UNIQUE CHECK (home_dir = '/home/' || username),
    contact_email TEXT NOT NULL CHECK (length(trim(contact_email)) > 0),
    is_reseller_self BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('provisioning', 'active', 'suspended', 'terminating')),
    suspended_by TEXT NOT NULL DEFAULT '' CHECK (suspended_by IN ('', 'root', 'reseller', 'root_reseller_cascade', 'bandwidth_limit')),
    suspend_reason TEXT NOT NULL DEFAULT '',
    suspended_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_hosting_accounts_self_root_owned CHECK (NOT is_reseller_self OR owner_reseller_id IS NULL)
);

CREATE INDEX IF NOT EXISTS idx_hosting_accounts_owner ON hosting_accounts (owner_reseller_id, status);
CREATE INDEX IF NOT EXISTS idx_hosting_accounts_node ON hosting_accounts (node_id, status);

-- =============================================================================
-- 7. HOSTING DOMAINS, ENV VARS, REDIRECTS, SECURITY RULES, BACKUPS & eTLD+1 LOCK
-- =============================================================================

CREATE TABLE IF NOT EXISTS hosting_domains (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    account_id TEXT NOT NULL REFERENCES hosting_accounts(id) ON DELETE CASCADE,
    domain TEXT NOT NULL UNIQUE CHECK (domain = LOWER(domain) AND length(trim(domain)) > 0),
    etld_plus_one TEXT NOT NULL CHECK (etld_plus_one = LOWER(etld_plus_one) AND length(trim(etld_plus_one)) > 0),
    kind TEXT NOT NULL CHECK (kind IN ('primary', 'addon', 'subdomain', 'alias')),
    parent_domain_id TEXT REFERENCES hosting_domains(id) ON DELETE CASCADE,
    docroot_relpath TEXT NOT NULL CHECK (length(trim(docroot_relpath)) > 0 AND docroot_relpath NOT LIKE '/%' AND docroot_relpath NOT LIKE '%..%'),
    runtime_type TEXT NOT NULL DEFAULT 'static' CHECK (runtime_type IN ('static', 'php', 'nodejs', 'python', 'go', 'dotnet')),
    runtime_version TEXT NOT NULL DEFAULT '',
    entry_argv JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(entry_argv) = 'array'),
    socket_path TEXT NOT NULL DEFAULT '',
    listen_port INTEGER CHECK (listen_port IS NULL OR (listen_port >= 10000 AND listen_port <= 60000)),
    force_https BOOLEAN NOT NULL DEFAULT TRUE,
    ssl_status TEXT NOT NULL DEFAULT 'pending' CHECK (ssl_status IN ('pending', 'active', 'failed', 'custom')),
    ssl_expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_hosting_domains_parent CHECK (
        (kind = 'subdomain' AND parent_domain_id IS NOT NULL) OR
        (kind <> 'subdomain')
    )
);

CREATE TABLE IF NOT EXISTS hosting_domain_env_vars (
    domain_id TEXT NOT NULL REFERENCES hosting_domains(id) ON DELETE CASCADE,
    env_key TEXT NOT NULL CHECK (env_key ~ '^[A-Z_][A-Z0-9_]{0,127}$'),
    value_ciphertext BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (domain_id, env_key)
);

CREATE TABLE IF NOT EXISTS hosting_domain_redirects (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    domain_id TEXT NOT NULL REFERENCES hosting_domains(id) ON DELETE CASCADE,
    source_path TEXT NOT NULL DEFAULT '/',
    target_url TEXT NOT NULL CHECK (length(trim(target_url)) > 0),
    status_code INTEGER NOT NULL DEFAULT 301 CHECK (status_code IN (301, 302, 307, 308)),
    preserve_query BOOLEAN NOT NULL DEFAULT TRUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (domain_id, source_path)
);

CREATE TABLE IF NOT EXISTS hosting_domain_security_rules (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    domain_id TEXT NOT NULL REFERENCES hosting_domains(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('ip_deny', 'ip_allow', 'dir_privacy')),
    path_prefix TEXT NOT NULL DEFAULT '/',
    value_ciphertext BYTEA NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hosting_account_backups (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    account_id TEXT NOT NULL REFERENCES hosting_accounts(id) ON DELETE CASCADE,
    target_id TEXT REFERENCES backup_targets(id) ON DELETE SET NULL,
    kind TEXT NOT NULL DEFAULT 'full' CHECK (kind IN ('full', 'home', 'databases')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed', 'restoring')),
    storage_path TEXT NOT NULL DEFAULT '',
    size_bytes BIGINT NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    sha256 TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_hosting_domains_one_primary
    ON hosting_domains (account_id) WHERE kind = 'primary';
CREATE INDEX IF NOT EXISTS idx_hosting_domains_etld ON hosting_domains (etld_plus_one, account_id);
CREATE INDEX IF NOT EXISTS idx_hosting_domains_account_kind ON hosting_domains (account_id, kind);

-- Enforce global single-owner eTLD+1 root domain ownership across all accounts
CREATE TABLE IF NOT EXISTS hosting_claimed_root_domains (
    etld_plus_one TEXT PRIMARY KEY CHECK (etld_plus_one = LOWER(etld_plus_one) AND length(trim(etld_plus_one)) > 0),
    account_id TEXT NOT NULL REFERENCES hosting_accounts(id) ON DELETE CASCADE,
    claimed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- 8. USER-SCOPED DATABASES (<username>_*), DB USERS & PRIVILEGES
-- =============================================================================

CREATE TABLE IF NOT EXISTS hosting_databases (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    account_id TEXT NOT NULL REFERENCES hosting_accounts(id) ON DELETE CASCADE,
    account_username TEXT NOT NULL,
    engine TEXT NOT NULL CHECK (engine IN ('postgres', 'mysql', 'mariadb')),
    db_name TEXT NOT NULL UNIQUE CHECK (
        db_name ~ '^[a-z][a-z0-9_]{2,47}$'
        AND db_name LIKE account_username || '\_%' ESCAPE '\'
        AND length(db_name) > length(account_username) + 1
    ),
    size_bytes BIGINT NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hosting_db_users (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    account_id TEXT NOT NULL REFERENCES hosting_accounts(id) ON DELETE CASCADE,
    account_username TEXT NOT NULL,
    engine TEXT NOT NULL CHECK (engine IN ('postgres', 'mysql', 'mariadb')),
    db_username TEXT NOT NULL UNIQUE CHECK (
        db_username ~ '^[a-z][a-z0-9_]{2,47}$'
        AND db_username LIKE account_username || '\_%' ESCAPE '\'
        AND length(db_username) > length(account_username) + 1
    ),
    password_ciphertext BYTEA NOT NULL,
    max_connections INTEGER NOT NULL DEFAULT 25 CHECK (max_connections >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hosting_db_privileges (
    database_id TEXT NOT NULL REFERENCES hosting_databases(id) ON DELETE CASCADE,
    db_user_id TEXT NOT NULL REFERENCES hosting_db_users(id) ON DELETE CASCADE,
    privileges TEXT[] NOT NULL DEFAULT '{ALL}',
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (database_id, db_user_id)
);

-- =============================================================================
-- 9. USER-SCOPED FTP SUB-ACCOUNTS (<subuser>@<domain>) & USER CRON JOBS
-- =============================================================================

CREATE TABLE IF NOT EXISTS hosting_ftp_accounts (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    account_id TEXT NOT NULL REFERENCES hosting_accounts(id) ON DELETE CASCADE,
    login TEXT NOT NULL UNIQUE CHECK (length(trim(login)) > 0),
    home_relpath TEXT NOT NULL DEFAULT '' CHECK (home_relpath NOT LIKE '/%' AND home_relpath NOT LIKE '%..%'),
    password_hash TEXT NOT NULL,
    quota_mb INTEGER NOT NULL DEFAULT 0 CHECK (quota_mb >= 0),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hosting_cron_jobs (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    account_id TEXT NOT NULL REFERENCES hosting_accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    schedule TEXT NOT NULL CHECK (length(trim(schedule)) > 0),
    command_argv JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(command_argv) = 'array'),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at TIMESTAMPTZ,
    last_exit_code INTEGER,
    last_output_tail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- 10. MEASURED PER-ACCOUNT RESOURCE USAGE ROLLUP
-- =============================================================================

CREATE TABLE IF NOT EXISTS hosting_account_usage (
    account_id TEXT PRIMARY KEY REFERENCES hosting_accounts(id) ON DELETE CASCADE,
    fs_disk_bytes BIGINT NOT NULL DEFAULT 0 CHECK (fs_disk_bytes >= 0),
    db_disk_bytes BIGINT NOT NULL DEFAULT 0 CHECK (db_disk_bytes >= 0),
    backup_disk_bytes BIGINT NOT NULL DEFAULT 0 CHECK (backup_disk_bytes >= 0),
    inodes_used BIGINT NOT NULL DEFAULT 0 CHECK (inodes_used >= 0),
    bandwidth_month TEXT NOT NULL DEFAULT to_char(NOW() AT TIME ZONE 'UTC', 'YYYY-MM'),
    bandwidth_bytes BIGINT NOT NULL DEFAULT 0 CHECK (bandwidth_bytes >= 0),
    over_disk_quota BOOLEAN NOT NULL DEFAULT FALSE,
    measured_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- 11. IDEMPOTENT SYSTEM SEEDS (Root Feature Lists & Default WHM Reseller ACL)
-- =============================================================================

INSERT INTO hosting_feature_lists (id, owner_reseller_id, name, is_system, features_json)
VALUES (
    'fl_root_disabled',
    NULL,
    'disabled',
    TRUE,
    '{
        "domains": true,
        "subdomains": true,
        "aliases": true,
        "redirects": true,
        "autossl": true,
        "custom_ssl": true,
        "file_manager": true,
        "ftp_accounts": true,
        "databases_pg": true,
        "databases_mysql": true,
        "valkey_cache": true,
        "runtime_php": true,
        "runtime_nodejs": true,
        "runtime_python": true,
        "runtime_go": true,
        "runtime_dotnet": true,
        "cron_jobs": true,
        "ssh_terminal": true,
        "backups": true,
        "ip_blocker": true,
        "dir_privacy": true,
        "metrics": true,
        "docker_apps": false,
        "git_deploy": false
    }'::jsonb
)
ON CONFLICT DO NOTHING;

INSERT INTO hosting_feature_lists (id, owner_reseller_id, name, is_system, features_json)
VALUES (
    'fl_root_default',
    NULL,
    'default',
    TRUE,
    '{
        "domains": true,
        "subdomains": true,
        "aliases": true,
        "redirects": true,
        "autossl": true,
        "custom_ssl": true,
        "file_manager": true,
        "ftp_accounts": true,
        "databases_pg": true,
        "databases_mysql": true,
        "valkey_cache": true,
        "runtime_php": true,
        "runtime_nodejs": true,
        "runtime_python": true,
        "runtime_go": true,
        "runtime_dotnet": true,
        "cron_jobs": true,
        "ssh_terminal": true,
        "backups": true,
        "ip_blocker": true,
        "dir_privacy": true,
        "metrics": true
    }'::jsonb
)
ON CONFLICT DO NOTHING;

INSERT INTO hosting_acl_lists (id, name, acl_json, is_default)
VALUES (
    'acl_standard_reseller',
    'standard_reseller',
    '{
        "create_acct": true,
        "suspend_acct": true,
        "kill_acct": true,
        "upgrade_acct": true,
        "modify_acct": true,
        "passwd": true,
        "quota": true,
        "add_pkg": true,
        "edit_pkg": true,
        "delete_pkg": true,
        "add_pkg_shell": false,
        "add_pkg_docker": false,
        "list_accts": true,
        "show_bandwidth": true,
        "manage_features": true,
        "ssl_manage": true,
        "backup_manage": true,
        "custom_branding": true
    }'::jsonb,
    TRUE
)
ON CONFLICT DO NOTHING;
