# Hoist Panel — cPanel/WHM Reseller & Hard-Isolated End-User Hosting Design Specification

**Date:** 2027-01-01  
**Status:** Approved for Planning  
**Target Stack:** Go `>= 1.24` Modular Monolith (`panel-server`), Privileged gRPC Node Agent (`node-agent`), PostgreSQL 17/18, Isolated 3-Port Valkey (`:16379` L2 Cache `allkeys-lru`, `:16380` Durable Queue `noeviction`, `:6379` Tenant Valkey ACLs), Linux Cgroups v2, Bubblewrap (`bwrap`), `nftables`, React 19 + TanStack Query v5 SPA.

---

## 1. Intent, Goals, Non-Goals & Anti-Goals

### 1.1 Intent & Why
Hoist Panel currently models multi-tenancy via enterprise `Zone` / `Subzone` RBAC scopes and per-application synthetic Linux users (`hp_<shortId>` under `/srv/apps/<appId>`). While suitable for internal DevOps teams, shared web hosting providers and agencies require the **cPanel / WHM + CloudLinux (LVE + CageFS)** operational model:

- **Root Administrator (WHM Root)** delegates bounded hosting capacity (**max users, disk space, bandwidth, CPU, RAM, inodes, databases, overselling rules, and WHM ACL privileges**) to **Resellers**.
- **Resellers (WHM Reseller)** define reusable **Hosting Packages** and **Feature Lists**, and create/manage isolated **End-User Hosting Accounts** (`<username>` + mandatory **`primary_domain`**).
- **End Users (cPanel Account)** own a single hard-isolated Linux account (`/home/<username>`) that hosts **1 primary domain plus 0..N addon domains, subdomains, and parked/alias domains**, `<username>_*` databases, Valkey ACL namespaces, `<subuser>@<domain>` FTP accounts, multi-runtime apps (PHP-FPM, Node.js, Python, Go, .NET, Static, Docker), Cron jobs, AutoSSL certificates, and encrypted account backups—strictly bounded by the Package assigned by their Reseller.

### 1.2 Confirmed Product Decisions
1. **User-Centric Isolation (NOT `Zone`/`Subzone`):** Isolation is anchored at the **Hosting User Account (`<username>`, POSIX UID/GID `2000–60000`, `/home/<username>`)**, not `tenancy_zones`/`tenancy_subzones`. Existing `Zones & Access` tables and APIs remain untouched for backward compatibility.
2. **Dual Reseller Creation Modes:** Root Admin may create a Reseller either:
   - **With a personal cPanel account** (`owns_self_account = true`, WHM *"Make the account a reseller"* mode: has `<username>` + `primary_domain` at `/home/<username>` plus WHM Reseller Portal), **or**
   - **As a standalone WHM-only Reseller login** (`owns_self_account = false`, no personal `/home/<username>` hosting directory).
3. **Overselling Default:** New Resellers default to **`overselling_disk = false` and `overselling_bandwidth = false`** (strict non-oversold package-sum reservation against the Reseller pool). Root Admin can toggle Disk and/or Bandwidth Overselling per Reseller in the Reseller Center (`true` validates sum of actual measured usage `<=` Reseller pool).

### 1.3 Goals
- Full 3-tier WHM Root → WHM Reseller → cPanel End-User workflow with zero cross-reseller or cross-user visibility.
- Hard OS-level isolation across filesystem DAC, mount/PID/IPC namespaces (`hoist-cage`), `/etc/passwd` & `/proc` virtualization, 2-tier systemd cgroup v2 slices (LVE equivalent), kernel `usrquota` (bytes + inodes), Unix-socket upstreams + `nftables` `meta skuid` loopback firewall, `<username>_*` DB prefixes, Valkey 8 per-user ACLs, global `eTLD+1` domain ownership locks, and AES-256-GCM AAD backup key binding.
- Zero-query steady-state hot-path authorization/suspension checks via Two-Tier immutable L1/L2 caching (`:16379`) with post-commit invalidation and Pub/Sub L1 sync.

### 1.4 Non-Goals (Out of Scope for This Spec)
- Integrated payment gateways, invoicing, or automated recurring billing (delegated to future external WHMCS/Blesta/Stripe connector addons consuming the Reseller REST API).
- Full IMAP/SMTP mail server stack (Postfix/Dovecot/Roundcube) and authoritative BIND/PowerDNS server clustering (Reseller custom nameserver hints and DNS TXT verification records are supported, but MTA/DNS daemon management is a separate subsystem).
- Live cross-node account migration (accounts are pinned to a `node_id` chosen from the Reseller's `allowed_node_ids`).

### 1.5 Anti-Goals (Unacceptable Failures Even If Features "Work")
- User `alice` (`UID 2001`) reading/listing `/home/bob`, discovering `bob` in `/etc/passwd` or `/proc`, connecting to `bob`'s HTTP upstream or `panel-server`/`valkey-cache` over `127.0.0.1`, querying `bob_*` SQL databases or `bob:*` Valkey keys, claiming `sub.bob.com`, or decrypting/restoring `bob`'s backup archive.
- Reseller A enumerating, viewing, suspending, resetting passwords for, or SSO-impersonating Reseller B's users or `root`-owned users (must fail closed with `404 Not Found`).
- Suspending a user or reseller while leaving their Nginx vhosts, PHP-FPM/Node/Docker processes, Cron timers, SSH/FTP logins, or active panel sessions operational.
- Unsuspending a Reseller accidentally reactivating an End User whom the Reseller had independently suspended prior to Root's cascade suspension.

---

## 2. Architectural Approaches Considered

| Approach | Summary | Tradeoffs | Verdict |
|---|---|---|---|
| **A. Dedicated First-Class cPanel/WHM Account Engine (`internal/modules/hosting` + `internal/agent/hosting`)** | First-class `hosting_*` tables (`hosting_resellers`, `hosting_packages`, `hosting_accounts`, `hosting_domains`, etc.) where 1 End User = 1 POSIX UID (`2000–60000`) at `/home/<username>` with kernel `usrquota`, 2-tier cgroup v2 slices, Bubblewrap `hoist-cage`, Unix sockets, `nftables skuid`, and Valkey 8 ACLs. | Touches additive migration `0004`, `identity`, `node-agent`, and `web`; keeps existing `tenancy_zones` intact. Zero idle VM RAM overhead and authentic cPanel/WHM UX & isolation. | **Selected** |
| **B. Map Resellers/Users onto `tenancy_zones`/`tenancy_subzones`** | Overload enterprise `Zone`/`Subzone` RBAC and per-app `hp_<shortId>` users. | Breaks cPanel mental model (1 user owning N domains under `/home/<username>`), prevents native kernel `usrquota` per user, and exposes "Zone/Subzone" terminology. | **Rejected** |
| **C. Pure Tier-2 Out-of-Process Addon (`addons/reseller`)** | External gRPC addon calling core APIs without modifying core `identity`/`node-agent`. | Cannot enforce `identity_sessions` SSO, kernel cgroups/cage, loopback `nftables`, Valkey ACLs, or HKDF backup AAD. | **Rejected** |
| **D. Container/MicroVM per End-User Account (LXC/Kata)** | Dedicated OS container per cPanel account. | `150–300 MB` idle RAM overhead per customer; conflicts with shared Nginx/PostgreSQL/Valkey density and `addon-docker-apps`. | **Rejected** |

---

## 3. Three-Persona Model, Auth, WHM ACLs, Packages & Feature Manager

### 3.1 Personas, Authentication & Reseller Self-Account Semantics *(Builder-Checked Calls)*
- `identity_users` gains:
  - `username TEXT` (unique case-insensitive partial index; nullable for legacy admins; required for all Resellers and End Users, matching `^[a-z][a-z0-9]{2,15}$`, rejecting reserved OS/panel names: `root`, `admin`, `daemon`, `bin`, `sys`, `sync`, `www-data`, `nginx`, `postgres`, `mysql`, `mariadb`, `valkey`, `redis`, `docker`, `ubuntu`, `debian`, `hosting-panel`, `hoist`, `nobody`, `sshd`, `mail`, `ftp`, `test`).
  - `persona TEXT NOT NULL DEFAULT 'zone_user' CHECK (persona IN ('root_admin', 'reseller', 'end_user', 'zone_user'))`. Migration `0004` backfills `persona = 'root_admin'` ONLY for users holding a `global_admin` binding in `tenancy_role_bindings`; existing non-admin Zone/Subzone users remain `zone_user` on the existing Zone UI. WHM Root API middleware enforces **both** `persona == 'root_admin'` **and** `tenancy.RoleGlobalAdmin` (defense-in-depth).
  - `owner_reseller_id TEXT` (NULL for `root_admin`/`zone_user`/root-owned `end_user`, owning `hosting_resellers.id` for reseller-owned `end_user`).
- **Contact Email vs. Login (`POST /api/v1/auth/login`):**
  - `identity_users.email` retains `0001`'s `UNIQUE` constraint untouched. To support agencies/customers owning multiple cPanel accounts with the same notification email, `hosting_accounts.contact_email` is **non-unique**, while an `end_user`'s `identity_users.email` defaults to `<username>@<primary_domain>` (falling back to `<username>.acct@hoist.internal` on collision).
  - **`end_user` authenticates strictly via `username` + Argon2id password (+ optional TOTP)** (standard cPanel login). `root_admin`, `reseller`, and `zone_user` authenticate via `email` OR `username`.
- **Reseller Self-Account (`owns_self_account = true`):**
  - When Root creates a Reseller with a personal cPanel account (`owns_self_account = true`), `hosting_resellers.self_account_id` points to a `hosting_accounts` row whose `identity_user_id` is the Reseller's same `identity_users.id` (with `is_reseller_self = TRUE`), allowing direct switching between `/reseller/*` and `/cpanel/*` without nested SSO.
  - **Ownership & Anti-Escalation:** `self_account_id` has `owner_reseller_id IS NULL` (`root`-owned), sits **outside** the Reseller's `max_accounts`/`disk`/`bandwidth` customer sales pool, and runs in `hoist-user-<reseller>.slice` directly under `hoist-hosting.slice`. Only **Root Admin** may upgrade, modify, suspend, or terminate `self_account_id`. Suspending `self_account_id` freezes only the Reseller's personal hosting site/cPanel; WHM Reseller login remains active unless Root suspends the `hosting_resellers` record itself.
- **Account Ownership:** Every non-self `hosting_accounts` row has `owner_reseller_id TEXT NULL` (`NULL` = `root`-owned; non-null = Reseller-owned). Root Admin may transfer ownership (`POST /api/v1/whm/accounts/{id}/transfer-owner`) between `root` and any Reseller (re-validating target Reseller quota pool and updating cgroup slice parent atomically).

### 3.2 WHM Reseller Resource Limits & ACL Lists (`hosting_acl_lists`)
Root Admin configures each Reseller with:
- **Capacity Pool (`-1` means unlimited where allowed by Root, `>= 0` means hard numeric limit):**
  - `max_accounts INT NOT NULL` (`>= 0`, or `-1` unlimited)
  - `disk_quota_mb BIGINT NOT NULL` (`>= 0`)
  - `bandwidth_quota_mb BIGINT NOT NULL` (`>= 0`)
  - `max_inodes BIGINT NOT NULL DEFAULT 0` (`0` = inherit default `250000` per account or `-1` unlimited)
  - `cpu_millicores INT NOT NULL DEFAULT 0` (aggregate Reseller slice `CPUQuota`, `0` = no extra reseller slice cap beyond sum of user slices)
  - `memory_mb BIGINT NOT NULL DEFAULT 0` (aggregate Reseller slice `MemoryMax`, `0` = uncapped reseller slice)
  - `max_databases INT NOT NULL DEFAULT -1`
  - `overselling_disk BOOLEAN NOT NULL DEFAULT FALSE`
  - `overselling_bandwidth BOOLEAN NOT NULL DEFAULT FALSE`
  - `allowed_node_ids TEXT[] NOT NULL DEFAULT '{}'` (empty = all online runtime nodes)
  - `allowed_runtimes TEXT[] NOT NULL DEFAULT '{static,php,nodejs,python,go,dotnet}'` (Docker opt-in via ACL `add_pkg_docker`)
- **WHM ACL Privileges (`acl_json` JSONB, optionally linked to a reusable `hosting_acl_lists` preset):**
  - `create_acct`, `suspend_acct`, `kill_acct`, `upgrade_acct`, `modify_acct`, `passwd`, `quota`, `add_pkg`, `edit_pkg`, `delete_pkg`, `add_pkg_shell`, `add_pkg_docker`, `list_accts`, `show_bandwidth`, `manage_features`, `ssl_manage`, `backup_manage`, `custom_branding`.
  - **Hard Security Invariant:** Resellers can **never** hold server-root permissions (`PermNodesManage`, `PermRuntimesManage`, `PermAddonsManage`, host firewall, host systemd services, or managing other Resellers).

### 3.3 Hosting Packages (`hosting_packages`) & Quota/Overselling Semantics
- Packages are owned by `root` (`owner_reseller_id IS NULL`, usable by Root and optionally marked `shared_with_resellers = true` read-only) OR by a Reseller (`owner_reseller_id = reseller.id`, canonical name `<reseller_username>_<slug>`).
- Each Package defines per-End-User limits (`-1` = unlimited for count dimensions only; CPU/RAM/Disk/Inodes MUST be finite positive limits for non-root packages to guarantee neighbor isolation):
  - `disk_quota_mb BIGINT NOT NULL CHECK (disk_quota_mb > 0)`
  - `bandwidth_quota_mb BIGINT NOT NULL CHECK (bandwidth_quota_mb > 0)`
  - `max_inodes BIGINT NOT NULL CHECK (max_inodes > 0)` (default `250000`)
  - `cpu_millicores INT NOT NULL CHECK (cpu_millicores >= 100)` (e.g. `1000` = 100% = 1 vCPU)
  - `memory_mb INT NOT NULL CHECK (memory_mb >= 128)`
  - `io_mbps INT NOT NULL DEFAULT 50 CHECK (io_mbps >= 5)`
  - `max_processes INT NOT NULL DEFAULT 64 CHECK (max_processes >= 16)` (NPROC / `TasksMax`)
  - `max_addon_domains INT NOT NULL DEFAULT 0 CHECK (max_addon_domains >= -1)`
  - `max_subdomains INT NOT NULL DEFAULT 5 CHECK (max_subdomains >= -1)`
  - `max_parked_domains INT NOT NULL DEFAULT 0 CHECK (max_parked_domains >= -1)`
  - `max_databases INT NOT NULL DEFAULT 5 CHECK (max_databases >= -1)`
  - `max_db_connections INT NOT NULL DEFAULT 25 CHECK (max_db_connections >= 5)`
  - `max_ftp_accounts INT NOT NULL DEFAULT 5 CHECK (max_ftp_accounts >= -1)`
  - `max_cron_jobs INT NOT NULL DEFAULT 10 CHECK (max_cron_jobs >= -1)`
  - `shell_access TEXT NOT NULL DEFAULT 'disabled' CHECK (shell_access IN ('disabled', 'jailed_shell'))`
  - `allowed_runtimes TEXT[] NOT NULL DEFAULT '{static,php}'` (must be a subset of owning Reseller's `allowed_runtimes`)
  - `feature_list_id TEXT NOT NULL REFERENCES hosting_feature_lists(id)`
- **Atomic Quota & Overselling Enforcement (`SELECT ... FOR UPDATE` on `hosting_resellers`):**
  - On `CreateHostingAccount`, `UpgradeAccountPackage`, or `TransferAccountOwner`:
    1. Account count check: if `reseller.max_accounts >= 0`, `active_and_suspended_count + 1 <= reseller.max_accounts`.
    2. Disk check:
       - If `overselling_disk == false`: `SUM(child_accounts.package.disk_quota_mb) + new_pkg.disk_quota_mb <= reseller.disk_quota_mb`.
       - If `overselling_disk == true`: `SUM(child_accounts.usage.total_disk_mb) <= reseller.disk_quota_mb` AND `new_pkg.disk_quota_mb <= reseller.disk_quota_mb` (a single user's package can never exceed the Reseller's entire pool).
    3. Bandwidth check: identical `overselling_bandwidth` rule against `reseller.bandwidth_quota_mb`.
    4. Database cap check: if `reseller.max_databases >= 0` and `!overselling_disk`, validate aggregate DB allocation or actual DB count.
    5. **Downgrade Safety & In-Use Package Edits (`edit_pkg`):**
       - Raising limits on an in-use `hosting_packages` row locks (`SELECT ... FOR UPDATE`) every affected non-oversold Reseller and rejects `422 Quota Exceeded` if any Reseller's pool would be exceeded (unless Root passes `force_grandfather = true` on a Root-shared package).
       - Lowering limits or removing features on an in-use package **grandfathers** existing customer domains/DBs/FTP/cron (never silently deletes data), immediately blocks *new* creations above the new cap, enforces removed feature gates on API/UI, and enqueues an outbox event (`hosting.package.updated`) so `orchestrator` asynchronously fans out `UpdateHostingUserLimits` (`setquota`, cgroup slice, PHP-FPM `max_children`) to every affected account's `node_id` with retry and drift tracking.

### 3.4 Feature Manager (`hosting_feature_lists`) & V1 vs. Phase 2 Feature Scope
- Root owns two seeded lists:
  1. `disabled` (Master Server Ceiling): any feature set to `false` here is **forcibly disabled for ALL Resellers and ALL End Users**, overriding every other Feature List (exact WHM semantics).
  2. `default`: default enabled feature set for new packages.
- Effective feature calculation for an End User:
  `effective[f] = root_disabled_ceiling[f] && reseller_acl_allows(f) && package_feature_list[f]`
- **V1 Implemented End-to-End (22 features):**
  `domains`, `subdomains`, `aliases`, `redirects`, `autossl`, `custom_ssl`, `file_manager`, `ftp_accounts`, `databases_pg`, `databases_mysql`, `valkey_cache`, `runtime_php`, `runtime_nodejs`, `runtime_python`, `runtime_go`, `runtime_dotnet`, `cron_jobs`, `ssh_terminal`, `backups`, `ip_blocker`, `dir_privacy`, `metrics`.
- **Phase 2 Feature Keys (Seeded `false` in Root's `disabled` Master Ceiling for V1):**
  - `docker_apps`: Deferred to Phase 2 because rootful Docker bridge traffic (`hp_net_*`) bypasses host `output` `meta skuid 2000-60000` rules and `/var/lib/docker` bypasses `/home` `usrquota`; Phase 2 will add `DOCKER-USER` nftables isolation + container storage quotas/rootless runtime.
  - `git_deploy`: Deferred to Phase 2 multi-stage Git build pipelines (V1 non-PHP apps run `entry_command` in `docroot_relpath` with per-domain encrypted env vars).
- Enforced at **both** UI (hidden/locked icons) and API middleware (`403 Forbidden: feature "<name>" disabled by hosting package`).

---

## 4. Additive PostgreSQL Schema (`migrations/0004_cpanel_reseller_accounts.sql`)

All existing migrations `0001..0003` remain unmodified. `0004_cpanel_reseller_accounts.sql` is fully idempotent (`IF NOT EXISTS`):

```sql
-- 1. Identity Extensions (Username Login, Persona, Reseller Ownership & Audited SSO)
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

-- 2. WHM ACL Lists
CREATE TABLE IF NOT EXISTS hosting_acl_lists (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    name TEXT NOT NULL UNIQUE CHECK (length(trim(name)) > 0),
    acl_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Resellers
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

-- 4. Feature Lists (owner_reseller_id IS NULL => Root-owned, including 'disabled' & 'default')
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

-- 5. Hosting Packages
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

-- 6. End-User Hosting Accounts (1 Account = 1 Dedicated Linux OS User /home/<username>)
CREATE SEQUENCE IF NOT EXISTS hosting_linux_uid_seq START WITH 2000 INCREMENT BY 1 MINVALUE 2000 MAXVALUE 60000 NO CYCLE;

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

-- 7. Hosting Domains (Primary, Addon, Subdomain, Alias), Env Vars, Redirects, Security Rules & eTLD+1 Lock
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

-- 8. User-Scoped Databases (<username>_*), DB Users & Privileges
CREATE TABLE IF NOT EXISTS hosting_databases (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    account_id TEXT NOT NULL REFERENCES hosting_accounts(id) ON DELETE CASCADE,
    account_username TEXT NOT NULL,
    engine TEXT NOT NULL CHECK (engine IN ('postgres', 'mysql', 'mariadb')),
    db_name TEXT NOT NULL UNIQUE CHECK (db_name ~ '^[a-z][a-z0-9_]{2,47}$' AND db_name LIKE account_username || '_%'),
    size_bytes BIGINT NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hosting_db_users (
    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
    account_id TEXT NOT NULL REFERENCES hosting_accounts(id) ON DELETE CASCADE,
    account_username TEXT NOT NULL,
    engine TEXT NOT NULL CHECK (engine IN ('postgres', 'mysql', 'mariadb')),
    db_username TEXT NOT NULL UNIQUE CHECK (db_username ~ '^[a-z][a-z0-9_]{2,47}$' AND db_username LIKE account_username || '_%'),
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

-- 9. User-Scoped FTP Sub-Accounts (<subuser>@<domain>) & User Cron Jobs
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

-- 10. Measured Per-Account Resource Usage Rollup (Disk, Inodes, DB, Monthly Bandwidth)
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
```

---

## 5. Eight-Layer Hard Kernel & Service Isolation Architecture

### Layer 1 — Dedicated POSIX User (`UID/GID 2000–60000`) & `/home/<username>` DAC Layout
- `hosting_linux_uid_seq` allocates monotonic host-unique `UID == GID` (`2000–60000`). On provisioning, `node-agent` verifies via `/etc/passwd` that the candidate UID is unused locally (skipping any pre-existing host UID if needed).
- Directory permissions under `/home/<username>`:
  - `/home/<username>`: `0711 <username>:<username>` (or `0750 <username>:www-data` — **no** hosting user `2000–60000` is ever added to `www-data`, so only Nginx `www-data` and `<username>` can traverse to `public_html`!).
  - `/home/<username>/public_html`, `domains/<addon>/public_html`, `subdomains/<sub>`: `0750 <username>:www-data`.
  - `/home/<username>/{apps,ssl,logs,tmp,.ssh}`: **`0700 <username>:<username>`** (strictly unreadable by Nginx workers and every other user!). Authoritative encrypted account backups live **outside** `/home` under `/var/lib/hosting-panel/account-backups/<username>/` (`0700 root:root`) so compromised user code cannot delete or tamper with backups and `repquota` never double-counts `backup_disk_bytes`.
  - `/run/hoist-users/<username>`: `0710 <username>:www-data` holding Unix domain sockets (`0660 <username>:www-data`).

### Layer 2 — `hoist-cage` Namespace Jail (CloudLinux CageFS Equivalent)
- **`/proc` HidePID:** `install.sh` configures `/etc/fstab` / systemd remount of `/proc` with `hidepid=invisible,subset=pid,gid=hosting-panel` so UIDs `2000–60000` cannot see any PID owned by root, control plane, or sibling hosting users.
- **`hoist-cage` Wrapper (`/usr/local/bin/hoist-cage`):** Uses Bubblewrap (`bwrap`) with `--unshare-user-try --unshare-pid --unshare-ipc --unshare-uts --die-with-parent --new-session`:
  - Read-only mounts: `/usr`, `/bin`, `/lib`, `/lib64`, `/opt/runtimes`, plus curated `/etc` files (`resolv.conf`, `hosts`, `ssl/certs`, `localtime`, `nsswitch.conf`, `ld.so.cache`).
  - **Virtualized `/etc/passwd` & `/etc/group`:** `node-agent` generates `/var/lib/hosting-panel/cages/<username>/{passwd,group}` (`0644 root:root`) containing ONLY system UIDs `< 1000` + `<username>`, bind-mounted read-only over `/etc/passwd` and `/etc/group` inside the cage! Other hosting usernames are completely invisible.
  - **Empty `/home` + Single Bind:** `--tmpfs /home --bind /home/<username> /home/<username>`.
  - **Private `/tmp`:** `--bind /home/<username>/tmp /tmp --bind /home/<username>/tmp /var/tmp` (counted toward `<username>`'s disk & inode quota!).
  - Applied to **Jailed SSH (`ForceCommand /usr/local/bin/hoist-cage --shell`)**, **Web Terminal PTYs**, **User Cron Jobs**, and **non-Docker runtime units**.

### Layer 3 — CloudLinux LVE-Equivalent 2-Tier Cgroup v2 Slice Hierarchy
- `node-agent` manages `/etc/systemd/system/hoist-hosting.slice`:
  - `hoist-reseller-<reseller_username>.slice` (parent `hoist-hosting.slice`; enforces Reseller `CPUQuota` and `MemoryMax` when `> 0`)
    - `hoist-user-<username>.slice` (parent `hoist-reseller-<reseller_username>.slice` or `hoist-hosting.slice` for `root`-owned users):
      - `CPUAccounting=true`, `MemoryAccounting=true`, `IOAccounting=true`, `TasksAccounting=true`
      - `CPUQuota=<cpu_millicores/10>%`
      - `MemoryHigh=<85% of memory_mb>M`, `MemoryMax=<memory_mb>M`
      - `IOReadBandwidthMax=/ <io_mbps>M`, `IOWriteBandwidthMax=/ <io_mbps>M`
      - `TasksMax=<max_processes>`
      - `OOMPolicy=kill`
- Every process belonging to `<username>`—PHP-FPM pool (`hoist-php-<ver>-<username>.service`), Node/Python/Go/.NET domain units (`hoist-uapp-<username>-<domainId>.service`), Cron timers (`hoist-ucron-<username>-<jobId>.service`), SSH session scopes, and Docker containers (`--cgroup-parent=hoist-user-<username>.slice`)—executes inside **`hoist-user-<username>.slice`**.

### Layer 4 — Kernel `usrquota` (Bytes + Inodes) & Total Storage Rollup
- On filesystems mounted with ext4/XFS `usrquota`, `node-agent` applies synchronous kernel limits via argv-only `setquota -u <username> <bsoft_kb> <bhard_kb> <isoft> <ihard> <mount>` (`bsoft = 90%`, `bhard = 100%`, `isoft = 90%`, `ihard = 100%`).
- Capability probe detects whether `usrquota` is active on `/home`; on unprivileged CI/container testbeds without kernel quota support, `node-agent` degrades gracefully to `SoftQuotaEnforcer` accounting and reports `kernel_usrquota=fallback` in host capabilities.
- A 60-second accounting sweep records `fs_disk_bytes` (`repquota`), `db_disk_bytes` (`pg_database_size` / MySQL `information_schema.TABLES` for `<username>_%`), `backup_disk_bytes` (under `/var/lib/hosting-panel/account-backups/<username>/`), `inodes_used`, and monthly Nginx access-log `bandwidth_bytes` into `hosting_account_usage`.
- **Over-Quota Runtime Enforcement *(Builder-Checked Call)*:**
  - **Bandwidth exceeded (`bandwidth_bytes > package.bandwidth_quota_mb * 1 MiB`):** Leader-elected 5-minute worker auto-suspends the account with `suspended_by = 'bandwidth_limit'`, swaps Nginx vhosts to a Reseller-brandable **`509 Bandwidth Limit Exceeded`** response, and **auto-unsuspends** ONLY `suspended_by = 'bandwidth_limit'` accounts at `00:00 UTC` on the 1st of the next calendar month (never clearing manual `root`/`reseller`/`root_reseller_cascade` suspensions).
  - **Total disk exceeded (`fs + db + backup > disk_quota_mb`):** Kernel `usrquota` blocks filesystem writes synchronously (`EDQUOT`); sets `over_disk_quota = true` to block new DB/domain/backup allocations and raise alerts without corrupting existing databases.
  - **Oversold Reseller pool exceeded:** Blocks new account creation and package upgrades (`422 Reseller Pool Exceeded`) and alerts Root + Reseller without abruptly taking existing customers offline.

### Layer 5 — Per-User Unix Sockets, Per-UID Loopback Port Rules & `nftables` `meta skuid` Firewall
- **PHP-FPM & Unix-Socket Apps:** Bind Unix sockets under `/run/hoist-users/<username>/<slug>.sock` (`0660 <username>:www-data`), consumed by Nginx via `UpstreamFastCGI` / `UpstreamUnixSocket` ([template.go](file:///home/touhid/Documents/projects/hosting-panel/internal/agent/nginx/template.go#L21)).
- **TCP `PORT`-Binding Non-PHP Apps (`nodejs`/`python`/`go`/`dotnet`) *(Builder-Checked Call)*:** Apps that natively bind `$HOIST_SOCKET` use Unix sockets; apps that only bind `127.0.0.1:$PORT` receive an exclusive allocated port (`10000–60000`) plus per-domain encrypted `.env` (`/etc/platform/hosting-secrets/<username>/<domain_id>.env` `0640 root:<username>`), and `node-agent` registers an explicit per-UID `nftables` allow rule permitting **only `www-data` (Nginx) and `<username>`'s own UID** to connect to `127.0.0.1:<listen_port>`.
- `node-agent` maintains an atomic `nftables` table `inet hoist_user_isolation` (applied via `nft -f -` stdin, never shell concatenation):
  - Chain `output` (`type filter hook output priority 0;`):
    - Reject packets where `meta skuid 2000-60000` and `ip daddr 127.0.0.0/8` (or `ip6 daddr ::1`) targeting control-plane ports `{ 8080-8090, 16379, 16380 }` or any port in `10000-60000` not explicitly mapped to that exact `skuid` (allowing shared host DB/Valkey ports `5432`, `3306`, `6379` protected by Layer 6 auth/ACLs).
    - Drop packets to cloud metadata IP `169.254.169.254` from `meta skuid 2000-60000`.

### Layer 6 — `<username>_*` Relational Databases & Valkey 8 Per-User ACLs
- **PostgreSQL / MySQL / MariaDB:**
  - Every database is strictly named `<username>_<suffix>` and every DB user `<username>_<usersuffix>` (enforced in Go validators AND PostgreSQL `CHECK` constraints).
  - PostgreSQL: `REVOKE ALL ON DATABASE "<db>" FROM PUBLIC; ALTER ROLE "<user>" NOSUPERUSER NOCREATEDB NOCREATEROLE CONNECTION LIMIT <max_db_connections>;`.
  - MySQL/MariaDB: `CREATE USER '<user>'@'localhost' ... WITH MAX_USER_CONNECTIONS <max_db_connections>; GRANT <privs> ON '<db>'.* TO '<user>'@'localhost';`.
- **Tenant Valkey (`127.0.0.1:6379`):**
  - `install.sh` sets `user default off` (retaining an admin ACL user for `node-agent` stored in `/etc/hosting-panel/valkey-tenant-admin.pass` `0600 root:root`).
  - When `valkey_cache` is enabled for `<username>`, `node-agent` runs `ACL SETUSER <username> on ><secret> ~<username>:* &<username>:* +@all -@admin -@dangerous -keys -flushdb -flushall` + `ACL SAVE`.

### Layer 7 — Multi-Domain Engine & Global `eTLD+1` Ownership Lock
- Uses `golang.org/x/net/publicsuffix.EffectiveTLDPlusOne(domain)` (with explicit rejection of IPs, localhost, `*.local` reserved panel hostnames, and the configured `PANEL_DOMAIN`).
- **Ownership Rules:**
  - Creating `primary` or `addon` or `alias` domain `shop.co.uk`: inserts `(shop.co.uk, account_id)` into `hosting_claimed_root_domains`. If `shop.co.uk` is already owned by a *different* `account_id`, fails **`409 Conflict: domain root already owned by another account`**.
  - Creating `subdomain` `api.shop.co.uk`: requires `parent_domain_id` owned by the SAME `account_id` whose `domain` is a suffix of the subdomain (e.g., `shop.co.uk`) AND checks `subdomain_count < package.max_subdomains`.
  - Deleting the last domain under an `eTLD+1` releases the row in `hosting_claimed_root_domains` transactionally.
- **Docroot Confinement:** Every domain's `docroot_relpath` resolves strictly within `/home/<username>` via `O_NOFOLLOW` / `jail.go`.
- **PHP-FPM Pool Lifecycle:** One shared on-demand PHP-FPM pool per `(username, php_version)` (`pm = ondemand`, `pm.max_children` derived from `memory_mb / 48`, `pm.process_idle_timeout = 30s`, `user = <username>`, `group = <username>`, `listen = /run/hoist-users/<username>/php-<ver>.sock`, `listen.owner = <username>`, `listen.group = www-data`, `listen.mode = 0660`, `php_admin_value[open_basedir] = /home/<username>:/tmp`, `php_admin_value[sys_temp_dir] = /home/<username>/tmp`, `php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen` unless `shell_access == 'jailed_shell'`).

### Layer 8 — Two-Tier Suspension Cascade, HKDF-AAD Backups & Audited Non-Chainable WHM SSO
- **Suspension Truth Table:**
  | Action | Target State Before | Target State After | `suspended_by` After |
  |---|---|---|---|
  | Reseller suspends User | `active` | `suspended` | `reseller` |
  | Root suspends User | `active` | `suspended` | `root` |
  | Root suspends Reseller (cascade) | User `active` | `suspended` | `root_reseller_cascade` |
  | Root suspends Reseller (cascade) | User `suspended` (`reseller`) | `suspended` | **`reseller` (preserved!)** |
  | Root unsuspends Reseller | User `suspended` (`root_reseller_cascade`) | `active` | `''` |
  | Root unsuspends Reseller | User `suspended` (`reseller`) | **stays `suspended`** | **`reseller` (preserved!)** |
  | Reseller tries to unsuspend User | User `suspended` (`root` or `root_reseller_cascade`) | **403 Forbidden** | unchanged |
  | Monthly Bandwidth Exceeded | `active` | `suspended` (`509` vhost) | `bandwidth_limit` |
  | 1st of Next UTC Month Reset | User `suspended` (`bandwidth_limit`) | `active` | `''` (never clears manual suspensions!) |
- **OS Suspension Enforcement (`SetHostingUserSuspended`):**
  1. Swap every Nginx vhost for `<username>`'s domains to a Reseller-branded `503 Service Unavailable` ("Account Suspended") or `509 Bandwidth Limit Exceeded` template.
  2. `systemctl stop` all units in `hoist-user-<username>.slice` + disable cron timers.
  3. Lock Linux password (`usermod -L <username>`) and suspend FTP sub-accounts (`status = 'suspended'`).
  4. Revoke active `identity_sessions` of the End User and evict `cpanel:acct:v1:{accountId}` post-commit.
- **HKDF-AAD Account Backup Keys & Portable Downloads:**
  - Authoritative snapshots live in `/var/lib/hosting-panel/account-backups/<username>/` (`0700 root:root`) or Reseller/Global S3 jailed to `resellers/<reseller_id>/accounts/<username>/`.
  - Derive per-account 32-byte key via `HKDF-SHA256(MASTER_KEK, salt="hosting-panel:backup-archive-key:v1:account:" + accountID)` and bind AES-256-GCM AAD = `"account:" + accountID + ":" + username`. Restoring a tampered or cross-account archive fails authentication tag verification deterministically.
  - End Users may download a portable decrypted `.tar.gz` streamed on-the-fly (`Cache-Control: no-store`) with zero plaintext temp files left on disk.
- **Audited Non-Chainable WHM SSO (`Cache-Control: no-store`):**
  - Endpoints: `POST /api/v1/whm/resellers/{id}/sso` (Root → Reseller), `POST /api/v1/whm/accounts/{id}/sso` (Root → any User), `POST /api/v1/reseller/accounts/{id}/sso` (Reseller → own User only), `POST /api/v1/auth/sso/exit`.
  - **Rules:**
    1. Max TTL `30m`, non-renewable.
    2. **Non-chainable:** If `session.ImpersonatorUserID != ""`, calling any `/sso` endpoint returns **`403 Forbidden: nested impersonation is forbidden`**.
    3. `root_admin` accounts can **never** be impersonation targets.
    4. Every mutation performed under an SSO session writes both `actor_user_id` (target user) and `impersonator_user_id` (Root/Reseller) into `identity_audit_logs`.

---

## 6. Global High-RPS Two-Tier Cache & `no-store` Policy (`<RULE[user_global]>`)

All cached structs are deeply immutable (`Clone()` on read/write), boxed via `cache.CachedBox[T]` for negative caching (`30s` miss TTL), protected by 128-stripe `SingleFlightCache`, stored in L1 (`30s–60s`) + L2 (`:16379` `allkeys-lru`), and evicted strictly **post-commit** via `UnitOfWork` + Redis Pub/Sub L1 sync:

| Data / Endpoint | Policy | Versioned Key (`:v1:`) & Tags | TTLs |
|---|---|---|---|
| Effective Account Gate (status, package limits, effective feature bitmap) | **Two-Tier L1+L2** | `cpanel:acct:v1:{accountId}`<br>Tags: `cpanel:acct:{accountId}`, `cpanel:reseller:{resellerId}`, `cpanel:pkg:{packageId}`, `cpanel:features:disabled` | L1 `30s`, L2 `15m`, Miss `30s` |
| Reseller Profile, ACLs & White-Label Branding | **Two-Tier L1+L2** | `cpanel:reseller:v1:{resellerId}`<br>Tag: `cpanel:reseller:{resellerId}` | L1 `60s`, L2 `30m`, Miss `30s` |
| Packages & Feature Lists by Owner | **Two-Tier L1+L2** | `cpanel:pkgs:v1:owner:{ownerKey}`, `cpanel:features:v1:owner:{ownerKey}` | L1 `30s`, L2 `15m`, Miss `30s` |
| Claimed `eTLD+1` Root Domain Ownership | **Two-Tier L1+L2** | `cpanel:domain-owner:v1:{etldPlusOne}`<br>Tag: `cpanel:domain-owner:{etldPlusOne}` | L1 `30s`, L2 `15m`, Miss `30s` |
| WHM SSO Mint/Exit, Account Creation/Reset Passwords, DB/Valkey Credentials, SSH Keys, Live LVE/Disk/Bandwidth Usage | **Strict `Cache-Control: no-store, max-age=0`** | None (`0ms`) | N/A |

---

## 7. Three-Portal React 19 UI Architecture

Login redirects automatically by `session.user.persona` (with a sticky top amber banner `"Impersonating <username> (<role>) — Return to <WHM/Reseller>"` whenever `session.impersonator` is present):

1. **WHM Root Admin (`/whm/*` + existing Server tabs):**
   - `/whm/resellers` — Reseller Center (Create Reseller with optional personal cPanel account, edit resource pool/overselling/ACL list, suspend/unsuspend with cascade toggle, one-click SSO into Reseller WHM).
   - `/whm/acl-lists` — WHM ACL Preset Editor.
   - `/whm/accounts` — All Hosting Accounts across all Resellers & `root`, Transfer Ownership, Create Root Account, Suspend/Terminate, one-click SSO into User cPanel.
   - `/whm/packages` & `/whm/features` — Global Packages & Master `disabled` Feature Ceiling.
2. **WHM Reseller Portal (`/reseller/*`):**
   - `/reseller/overview` — Pool gauges (Accounts `used/max`, Disk allocated vs. actual, Bandwidth, Overselling badges).
   - `/reseller/accounts` & `/reseller/create-account` — List/Filter/Search own Users, Create User (`username` + `primary_domain` + `email` + `password` + `package`), Upgrade/Downgrade Package, Suspend/Unsuspend, Password Reset, Terminate, one-click **"Log in to cPanel"**.
   - `/reseller/packages` & `/reseller/features` — Reseller Package Builder (`<reseller>_*`) & Feature List toggles (features disabled by Root's `disabled` master list shown locked).
   - `/reseller/branding` — White-Label company name, logo URL, nameservers, custom `503` suspended page HTML/text.
3. **End-User cPanel Workspace (`/cpanel/*`):**
   - Categorized cPanel dashboard (*Domains*, *Files*, *Databases*, *Software & Apps*, *Security*, *Advanced & Metrics*) + persistent right-hand **Account Information & Statistics sidebar** (Primary Domain, Home Dir `/home/<username>`, Shared IP, Disk `used/limit`, Inodes `used/limit`, Monthly Bandwidth, Addon Domains `used/max`, Subdomains `used/max`, Aliases `used/max`, Databases `used/max`, FTP `used/max`, LVE CPU/RAM/NPROC bars).
   - Features disabled by the user's Package Feature List are hidden from the UI and blocked `403` on the API.

---

## 8. Modular Monolith Boundary Compliance (`tests/arch/boundaries_test.go`)
- New control-plane module lives strictly under `internal/modules/hosting/{.,repo,http}` (importing only `internal/platform/...`, `gen/agent/v1`, and narrow consumer interfaces—never `internal/agent/...`, `internal/services/...`, or sibling `*/repo` / `*/http`).
- New host primitives live strictly under `internal/agent/hosting/...` (wired in `cmd/node-agent/`).
- Cross-module wiring (`identity`, `hosting`, `nodes`, `backups`, `orchestrator`) occurs exclusively in `cmd/panel-server/wire.go`.
