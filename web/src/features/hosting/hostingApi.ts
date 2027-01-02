import type { QueryClient } from '@tanstack/react-query';
import { apiRequest, clearCsrfToken, setCsrfToken } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import type { ItemsResponse, Persona, User } from '../../lib/types';

// ============================================================================
// Constants & Feature / ACL Metadata (aligned with internal/modules/hosting)
// ============================================================================

export type HostingRuntimeType = 'static' | 'php' | 'nodejs' | 'python' | 'go' | 'dotnet';

export const HOSTING_RUNTIMES: ReadonlyArray<{ id: HostingRuntimeType; label: string }> = [
  { id: 'static', label: 'Static HTML/Assets' },
  { id: 'php', label: 'PHP-FPM' },
  { id: 'nodejs', label: 'Node.js' },
  { id: 'python', label: 'Python' },
  { id: 'go', label: 'Go' },
  { id: 'dotnet', label: '.NET' },
];

export const V1_FEATURES: ReadonlyArray<{ key: string; label: string; category: string }> = [
  { key: 'domains', label: 'Addon Domains', category: 'Domains' },
  { key: 'subdomains', label: 'Subdomains', category: 'Domains' },
  { key: 'aliases', label: 'Aliases / Parked Domains', category: 'Domains' },
  { key: 'redirects', label: 'Redirects', category: 'Domains' },
  { key: 'autossl', label: 'AutoSSL Certificates', category: 'Domains' },
  { key: 'custom_ssl', label: 'Custom SSL Upload', category: 'Domains' },
  { key: 'file_manager', label: 'File Manager', category: 'Files' },
  { key: 'ftp_accounts', label: 'FTP Accounts', category: 'Files' },
  { key: 'backups', label: 'Account Backups', category: 'Files' },
  { key: 'databases_pg', label: 'PostgreSQL Databases', category: 'Databases' },
  { key: 'databases_mysql', label: 'MySQL / MariaDB Databases', category: 'Databases' },
  { key: 'valkey_cache', label: 'Valkey Cache ACL', category: 'Databases' },
  { key: 'runtime_php', label: 'PHP Runtime', category: 'Software & Apps' },
  { key: 'runtime_nodejs', label: 'Node.js Runtime', category: 'Software & Apps' },
  { key: 'runtime_python', label: 'Python Runtime', category: 'Software & Apps' },
  { key: 'runtime_go', label: 'Go Runtime', category: 'Software & Apps' },
  { key: 'runtime_dotnet', label: '.NET Runtime', category: 'Software & Apps' },
  { key: 'ip_blocker', label: 'IP Blocker', category: 'Security' },
  { key: 'dir_privacy', label: 'Directory Privacy', category: 'Security' },
  { key: 'cron_jobs', label: 'Cron Jobs', category: 'Advanced' },
  { key: 'ssh_terminal', label: 'Jailed SSH / Terminal', category: 'Advanced' },
  { key: 'metrics', label: 'Resource Metrics', category: 'Advanced' },
];

export const PHASE2_FEATURES: ReadonlyArray<{ key: string; label: string; category: string }> = [
  { key: 'docker_apps', label: 'Docker Apps (Phase 2)', category: 'Phase 2' },
  { key: 'git_deploy', label: 'Git Deploy Pipelines (Phase 2)', category: 'Phase 2' },
];

export const WHM_ACL_PRIVILEGES: ReadonlyArray<{ key: string; label: string }> = [
  { key: 'create_acct', label: 'Create Accounts' },
  { key: 'suspend_acct', label: 'Suspend / Unsuspend Accounts' },
  { key: 'kill_acct', label: 'Terminate Accounts' },
  { key: 'upgrade_acct', label: 'Upgrade / Downgrade Package' },
  { key: 'modify_acct', label: 'Modify Account Details' },
  { key: 'passwd', label: 'Reset Account Passwords' },
  { key: 'quota', label: 'Manage Quotas' },
  { key: 'add_pkg', label: 'Create Packages' },
  { key: 'edit_pkg', label: 'Edit Packages' },
  { key: 'delete_pkg', label: 'Delete Packages' },
  { key: 'add_pkg_shell', label: 'Allow Jailed Shell in Packages' },
  { key: 'add_pkg_docker', label: 'Allow Docker in Packages' },
  { key: 'list_accts', label: 'List Customer Accounts' },
  { key: 'show_bandwidth', label: 'View Bandwidth Usage' },
  { key: 'manage_features', label: 'Manage Feature Lists' },
  { key: 'ssl_manage', label: 'Manage SSL / TLS' },
  { key: 'backup_manage', label: 'Manage Backups' },
  { key: 'custom_branding', label: 'Custom White-Label Branding' },
];

export type FeatureMap = Record<string, boolean>;
export type ResellerACL = Record<string, boolean>;

export function defaultFeatureMap(): FeatureMap {
  const out: FeatureMap = {};
  for (const f of V1_FEATURES) {
    out[f.key] = true;
  }
  return out;
}

export function defaultResellerACL(): ResellerACL {
  return {
    create_acct: true,
    suspend_acct: true,
    kill_acct: true,
    upgrade_acct: true,
    modify_acct: true,
    passwd: true,
    quota: true,
    add_pkg: true,
    edit_pkg: true,
    delete_pkg: true,
    add_pkg_shell: false,
    add_pkg_docker: false,
    list_accts: true,
    show_bandwidth: true,
    manage_features: true,
    ssl_manage: true,
    backup_manage: true,
    custom_branding: true,
  };
}

// ============================================================================
// Domain Models (100% aligned with internal/modules/hosting Go structs)
// ============================================================================

export type ResellerStatus = 'active' | 'suspended';
export type AccountStatus = 'provisioning' | 'active' | 'suspended' | 'terminating';
export type SuspendedBy = '' | 'root' | 'reseller' | 'root_reseller_cascade' | 'bandwidth_limit';
export type ShellAccess = 'disabled' | 'jailed_shell';
export type DomainKind = 'primary' | 'addon' | 'subdomain' | 'alias';
export type SSLStatus = 'pending' | 'active' | 'failed' | 'custom';

export interface ACLList {
  id: string;
  name: string;
  acl: ResellerACL;
  is_default: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateACLListRequest {
  name: string;
  acl: ResellerACL;
  is_default?: boolean;
}

export interface UpdateACLListRequest {
  name?: string;
  acl: ResellerACL;
  is_default?: boolean;
}

export interface ResellerBranding {
  company_name?: string;
  logo_url?: string;
  support_url?: string;
  suspended_html?: string;
  bandwidth_exceeded_html?: string;
  custom_css?: string;
}

export interface Reseller {
  id: string;
  username: string;
  identity_user_id: string;
  company_name: string;
  owns_self_account: boolean;
  self_account_id?: string | null;
  acl_list_id?: string | null;
  acl: ResellerACL;
  max_accounts: number;
  disk_quota_mb: number;
  bandwidth_quota_mb: number;
  max_inodes: number;
  cpu_millicores: number;
  memory_mb: number;
  max_databases: number;
  overselling_disk: boolean;
  overselling_bandwidth: boolean;
  allowed_node_ids: string[];
  allowed_runtimes: string[];
  nameservers: string[];
  branding: ResellerBranding;
  status: ResellerStatus;
  suspended_by: SuspendedBy;
  suspend_reason: string;
  created_at: string;
  updated_at: string;
}

export interface PoolUsage {
  accounts: number;
  disk_mb: number;
  bandwidth_mb: number;
  databases: number;
}

export interface HostingNodeSummary {
  id: string;
  name: string;
  status?: string;
}

export interface ResellerOverview {
  reseller: Reseller;
  allocated: PoolUsage;
  measured: PoolUsage;
  active_accounts: number;
  suspended_accounts: number;
  available_nodes?: HostingNodeSummary[];
}

export interface ResellerDetail extends Reseller {
  allocated: PoolUsage;
  measured: PoolUsage;
  active_accounts: number;
  suspended_accounts: number;
}

export interface CreateResellerRequest {
  username: string;
  identity_user_id?: string;
  email?: string;
  password?: string;
  company_name?: string;
  owns_self_account: boolean;
  self_primary_domain?: string;
  self_package_id?: string;
  self_node_id?: string;
  self_contact_email?: string;
  acl_list_id?: string | null;
  acl?: ResellerACL;
  max_accounts: number;
  disk_quota_mb: number;
  bandwidth_quota_mb: number;
  max_inodes: number;
  cpu_millicores: number;
  memory_mb: number;
  max_databases: number;
  overselling_disk: boolean;
  overselling_bandwidth: boolean;
  allowed_node_ids?: string[];
  allowed_runtimes?: string[];
  nameservers?: string[];
  branding?: ResellerBranding;
}

export interface UpdateResellerRequest {
  company_name?: string;
  acl_list_id?: string | null;
  acl?: ResellerACL;
  max_accounts: number;
  disk_quota_mb: number;
  bandwidth_quota_mb: number;
  max_inodes: number;
  cpu_millicores: number;
  memory_mb: number;
  max_databases: number;
  overselling_disk: boolean;
  overselling_bandwidth: boolean;
  allowed_node_ids?: string[];
  allowed_runtimes?: string[];
  nameservers?: string[];
  branding?: ResellerBranding;
}

export interface SuspendResellerRequest {
  reason: string;
  cascade_accounts: boolean;
}

export interface ResellerBrandingPayload {
  company_name: string;
  nameservers: string[];
  branding: ResellerBranding;
}

export interface UpdateResellerBrandingRequest {
  company_name?: string;
  nameservers?: string[];
  branding: ResellerBranding;
}

export interface FeatureList {
  id: string;
  owner_reseller_id?: string | null;
  name: string;
  is_system: boolean;
  features: FeatureMap;
  created_at: string;
  updated_at: string;
}

export interface CreateFeatureListRequest {
  name: string;
  features: FeatureMap;
}

export interface UpdateFeatureListRequest {
  name?: string;
  features: FeatureMap;
}

export interface PackageLimits {
  disk_quota_mb: number;
  bandwidth_quota_mb: number;
  max_inodes: number;
  cpu_millicores: number;
  memory_mb: number;
  io_mbps: number;
  max_processes: number;
  max_addon_domains: number;
  max_subdomains: number;
  max_parked_domains: number;
  max_databases: number;
  max_db_connections: number;
  max_ftp_accounts: number;
  max_cron_jobs: number;
  shell_access: ShellAccess;
  allowed_runtimes: string[];
}

export interface Package extends PackageLimits {
  id: string;
  owner_reseller_id?: string | null;
  name: string;
  shared_with_resellers: boolean;
  feature_list_id: string;
  created_at: string;
  updated_at: string;
}

export interface CreatePackageRequest {
  name: string;
  shared_with_resellers?: boolean;
  feature_list_id: string;
  limits: PackageLimits;
}

export interface UpdatePackageRequest {
  name?: string;
  shared_with_resellers?: boolean;
  feature_list_id: string;
  limits: PackageLimits;
  force_grandfather?: boolean;
}

export interface Account {
  id: string;
  username: string;
  linux_uid: number;
  linux_gid: number;
  node_id: string;
  owner_reseller_id?: string | null;
  identity_user_id: string;
  package_id: string;
  primary_domain: string;
  home_dir: string;
  contact_email: string;
  is_reseller_self: boolean;
  status: AccountStatus;
  suspended_by: SuspendedBy;
  suspend_reason: string;
  suspended_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface AccountUsage {
  account_id: string;
  fs_disk_bytes: number;
  db_disk_bytes: number;
  backup_disk_bytes: number;
  inodes_used: number;
  bandwidth_month: string;
  bandwidth_bytes: number;
  over_disk_quota: boolean;
  measured_at: string;
}

export interface EffectiveAccountGate {
  account_id: string;
  username: string;
  linux_uid: number;
  node_id: string;
  owner_reseller_id?: string | null;
  package_id: string;
  is_reseller_self: boolean;
  status: AccountStatus;
  suspended_by: SuspendedBy;
  suspend_reason?: string;
  limits: PackageLimits;
  features: FeatureMap;
}

export interface Domain {
  id: string;
  account_id: string;
  domain: string;
  etld_plus_one: string;
  kind: DomainKind;
  parent_domain_id?: string | null;
  docroot_relpath: string;
  runtime_type: string;
  runtime_version: string;
  entry_argv: string[];
  socket_path: string;
  listen_port?: number | null;
  force_https: boolean;
  ssl_status: SSLStatus;
  ssl_expires_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface AccountDetail extends Account {
  package?: Package;
  usage: AccountUsage;
  domains: Domain[];
  gate?: EffectiveAccountGate;
}

export interface AccountUsageSummary {
  account_id: string;
  username: string;
  status: AccountStatus;
  suspended_by: SuspendedBy;
  suspend_reason?: string;
  usage: AccountUsage;
  limits: PackageLimits;
  addon_domains_used: number;
  subdomains_used: number;
  aliases_used: number;
  databases_used: number;
  ftp_accounts_used: number;
  cron_jobs_used: number;
}

export interface AccountListFilter {
  status?: AccountStatus | '';
  owner_reseller_id?: string;
  node_id?: string;
}

export interface CreateAccountRequest {
  username: string;
  primary_domain: string;
  contact_email: string;
  password?: string;
  identity_user_id?: string;
  package_id: string;
  node_id: string;
  owner_reseller_id?: string | null;
}

export interface ModifyAccountRequest {
  contact_email: string;
}

export interface TransferAccountOwnerRequest {
  target_reseller_id: string | null;
  target_package_id?: string;
}

export interface CreateDomainRequest {
  domain: string;
  kind: DomainKind;
  parent_domain_id?: string | null;
  docroot_relpath: string;
  runtime_type: string;
  runtime_version?: string;
  entry_argv?: string[];
  force_https?: boolean;
}

export interface UpdateDomainRequest {
  docroot_relpath?: string;
  runtime_type?: string;
  runtime_version?: string;
  entry_argv?: string[];
  force_https?: boolean;
}

export interface DomainRedirect {
  id: string;
  domain_id: string;
  source_path: string;
  target_url: string;
  status_code: number;
  preserve_query: boolean;
  enabled: boolean;
  created_at: string;
}

export interface CreateDomainRedirectRequest {
  source_path: string;
  target_url: string;
  status_code?: number;
  preserve_query?: boolean;
  enabled?: boolean;
}

export interface DomainSecurityRuleView {
  id: string;
  domain_id: string;
  kind: 'ip_deny' | 'ip_allow' | 'dir_privacy';
  path_prefix: string;
  value?: string;
  enabled: boolean;
  created_at: string;
}

export interface CreateDomainSecurityRuleRequest {
  kind: 'ip_deny' | 'ip_allow' | 'dir_privacy';
  path_prefix?: string;
  value: string;
  enabled?: boolean;
}

export interface UserDatabase {
  id: string;
  account_id: string;
  account_username: string;
  engine: 'postgres' | 'mysql' | 'mariadb' | string;
  db_name: string;
  size_bytes: number;
  created_at: string;
}

export interface CreateUserDatabaseRequest {
  engine: 'postgres' | 'mysql' | 'mariadb';
  name: string;
}

export interface UserDBUser {
  id: string;
  account_id: string;
  account_username: string;
  engine: 'postgres' | 'mysql' | 'mariadb' | string;
  db_username: string;
  max_connections: number;
  created_at: string;
  updated_at: string;
}

export interface CreateUserDBUserRequest {
  engine: 'postgres' | 'mysql' | 'mariadb';
  username: string;
  password: string;
  max_connections?: number;
}

export interface UserDBPrivilege {
  database_id: string;
  db_user_id: string;
  privileges: string[];
  granted_at: string;
}

export interface GrantUserDBPrivilegesRequest {
  database_id: string;
  db_user_id: string;
  privileges: string[];
}

export interface ValkeyACLCredentials {
  host: string;
  port: number;
  username: string;
  password: string;
  key_prefix: string;
  cache_control?: string;
}

export interface FTPAccount {
  id: string;
  account_id: string;
  login: string;
  home_relpath: string;
  quota_mb: number;
  status: string;
  created_at: string;
  updated_at: string;
}

export interface CreateFTPAccountRequest {
  subuser: string;
  domain?: string;
  home_relpath?: string;
  password: string;
  quota_mb?: number;
}

export interface UserCronJob {
  id: string;
  account_id: string;
  name: string;
  schedule: string;
  command_argv: string[];
  enabled: boolean;
  last_run_at?: string | null;
  last_exit_code?: number | null;
  last_output_tail: string;
  created_at: string;
  updated_at: string;
}

export interface CreateUserCronJobRequest {
  name: string;
  schedule: string;
  command_argv: string[];
  enabled?: boolean;
}

export interface AccountBackup {
  id: string;
  account_id: string;
  target_id?: string | null;
  kind: 'full' | 'home' | 'databases' | string;
  status: string;
  storage_path: string;
  size_bytes: number;
  sha256: string;
  error_message?: string;
  created_at: string;
  completed_at?: string | null;
}

export interface TriggerAccountBackupRequest {
  kind?: 'full' | 'home' | 'databases';
  target_id?: string | null;
}

export interface UserFileEntry {
  path: string;
  is_dir: boolean;
  size_bytes: number;
  mode?: string;
  modified_at?: string;
}

export interface UserFileReadResponse {
  path: string;
  content: string;
  content_base64: string;
  size_bytes: number;
}

export interface SSOResponse {
  session_id: string;
  csrf_token: string;
  expires_at: string;
  impersonator_user_id: string;
  impersonated_reseller_id?: string;
  impersonated_account_id?: string;
  target_user_id: string;
  target_username: string;
  persona: Persona;
  redirect_url: string;
}

export interface SSOExitResponse {
  restored: boolean;
  session_id?: string;
  csrf_token?: string;
  user?: User;
  persona?: Persona;
  redirect_url: string;
}

// ============================================================================
// SSO Return Target Hint (for accurate "Return to WHM" vs "Return to Reseller Portal")
// ============================================================================

const SSO_RETURN_TARGET_KEY = 'hosting-panel:sso-return-target';

export type SSOReturnTarget = 'whm' | 'reseller';

export function setSSOReturnTarget(target: SSOReturnTarget): void {
  try {
    window.sessionStorage.setItem(SSO_RETURN_TARGET_KEY, target);
  } catch {
    // noop
  }
}

export function getSSOReturnTarget(): SSOReturnTarget | null {
  try {
    const val = window.sessionStorage.getItem(SSO_RETURN_TARGET_KEY);
    return val === 'whm' || val === 'reseller' ? val : null;
  } catch {
    return null;
  }
}

export function clearSSOReturnTarget(): void {
  try {
    window.sessionStorage.removeItem(SSO_RETURN_TARGET_KEY);
  } catch {
    // noop
  }
}

// ============================================================================
// Canonical TanStack Query Keys for Hosting Portals
// ============================================================================

export const hostingQueryKeys = {
  all: ['hosting'] as const,
  whm: {
    all: ['hosting', 'whm'] as const,
    aclLists: ['hosting', 'whm', 'acl-lists'] as const,
    resellers: ['hosting', 'whm', 'resellers'] as const,
    reseller: (id: string) => ['hosting', 'whm', 'resellers', id] as const,
    accounts: (filter?: AccountListFilter) =>
      filter ? (['hosting', 'whm', 'accounts', filter] as const) : (['hosting', 'whm', 'accounts'] as const),
    account: (id: string) => ['hosting', 'whm', 'accounts', id] as const,
    packages: ['hosting', 'whm', 'packages'] as const,
    features: ['hosting', 'whm', 'features'] as const,
  },
  reseller: {
    all: ['hosting', 'reseller'] as const,
    overview: ['hosting', 'reseller', 'overview'] as const,
    branding: ['hosting', 'reseller', 'branding'] as const,
    packages: ['hosting', 'reseller', 'packages'] as const,
    features: ['hosting', 'reseller', 'features'] as const,
    accounts: (filter?: AccountListFilter) =>
      filter
        ? (['hosting', 'reseller', 'accounts', filter] as const)
        : (['hosting', 'reseller', 'accounts'] as const),
    account: (id: string) => ['hosting', 'reseller', 'accounts', id] as const,
  },
  cpanel: {
    all: ['hosting', 'cpanel'] as const,
    account: ['hosting', 'cpanel', 'account'] as const,
    usage: ['hosting', 'cpanel', 'usage'] as const,
    domains: ['hosting', 'cpanel', 'domains'] as const,
    domainEnv: (id: string) => ['hosting', 'cpanel', 'domains', id, 'env'] as const,
    domainRedirects: (id: string) => ['hosting', 'cpanel', 'domains', id, 'redirects'] as const,
    domainSecurity: (id: string) => ['hosting', 'cpanel', 'domains', id, 'security'] as const,
    databases: ['hosting', 'cpanel', 'databases'] as const,
    dbUsers: ['hosting', 'cpanel', 'db-users'] as const,
    dbPrivileges: (dbId: string) => ['hosting', 'cpanel', 'db-privileges', dbId] as const,
    ftp: ['hosting', 'cpanel', 'ftp'] as const,
    cron: ['hosting', 'cpanel', 'cron'] as const,
    backups: ['hosting', 'cpanel', 'backups'] as const,
    files: (path: string) => ['hosting', 'cpanel', 'files', path] as const,
  },
} as const;

// ============================================================================
// Helpers
// ============================================================================

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

function buildAccountQuery(filter?: AccountListFilter): string {
  if (!filter) return '';
  const sp = new URLSearchParams();
  if (filter.status) sp.set('status', filter.status);
  if (filter.owner_reseller_id) sp.set('owner_reseller_id', filter.owner_reseller_id);
  if (filter.node_id) sp.set('node_id', filter.node_id);
  const qs = sp.toString();
  return qs ? `?${qs}` : '';
}

export function bytesToMBCeil(bytes: number): number {
  if (!Number.isFinite(bytes) || bytes <= 0) return 0;
  return Math.ceil(bytes / (1024 * 1024));
}

export function formatLimitCount(limit: number): string {
  return limit < 0 ? '∞' : limit.toLocaleString();
}

// ============================================================================
// Typed Hosting REST Client
// ============================================================================

export const hostingApi = {
  whm: {
    async listACLLists(): Promise<ACLList[]> {
      const res = await apiRequest<ItemsResponse<ACLList>>('/api/v1/whm/acl-lists');
      return res.items ?? [];
    },
    createACLList(req: CreateACLListRequest): Promise<ACLList> {
      return apiRequest<ACLList>('/api/v1/whm/acl-lists', { method: 'POST', body: req });
    },
    updateACLList(id: string, req: UpdateACLListRequest): Promise<ACLList> {
      return apiRequest<ACLList>(`/api/v1/whm/acl-lists/${enc(id)}`, { method: 'PUT', body: req });
    },
    deleteACLList(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/whm/acl-lists/${enc(id)}`, { method: 'DELETE' });
    },

    async listResellers(): Promise<Reseller[]> {
      const res = await apiRequest<ItemsResponse<Reseller>>('/api/v1/whm/resellers');
      return res.items ?? [];
    },
    createReseller(req: CreateResellerRequest): Promise<Reseller> {
      return apiRequest<Reseller>('/api/v1/whm/resellers', { method: 'POST', body: req });
    },
    getReseller(id: string): Promise<ResellerDetail> {
      return apiRequest<ResellerDetail>(`/api/v1/whm/resellers/${enc(id)}`);
    },
    updateReseller(id: string, req: UpdateResellerRequest): Promise<Reseller> {
      return apiRequest<Reseller>(`/api/v1/whm/resellers/${enc(id)}`, { method: 'PUT', body: req });
    },
    deleteReseller(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/whm/resellers/${enc(id)}`, { method: 'DELETE' });
    },
    suspendReseller(id: string, req: SuspendResellerRequest): Promise<Reseller> {
      return apiRequest<Reseller>(`/api/v1/whm/resellers/${enc(id)}/suspend`, {
        method: 'POST',
        body: req,
      });
    },
    unsuspendReseller(id: string): Promise<Reseller> {
      return apiRequest<Reseller>(`/api/v1/whm/resellers/${enc(id)}/unsuspend`, {
        method: 'POST',
      });
    },
    async ssoIntoReseller(id: string): Promise<SSOResponse> {
      const res = await apiRequest<SSOResponse>(`/api/v1/whm/resellers/${enc(id)}/sso`, {
        method: 'POST',
        noStore: true,
      });
      if (res.csrf_token) {
        setCsrfToken(res.csrf_token);
      }
      setSSOReturnTarget('whm');
      return res;
    },

    async listAccounts(filter?: AccountListFilter): Promise<Account[]> {
      const res = await apiRequest<ItemsResponse<Account>>(
        `/api/v1/whm/accounts${buildAccountQuery(filter)}`,
      );
      return res.items ?? [];
    },
    createAccount(req: CreateAccountRequest): Promise<Account> {
      return apiRequest<Account>('/api/v1/whm/accounts', { method: 'POST', body: req });
    },
    getAccount(id: string): Promise<AccountDetail> {
      return apiRequest<AccountDetail>(`/api/v1/whm/accounts/${enc(id)}`);
    },
    suspendAccount(id: string, reason: string): Promise<Account> {
      return apiRequest<Account>(`/api/v1/whm/accounts/${enc(id)}/suspend`, {
        method: 'POST',
        body: { reason },
      });
    },
    unsuspendAccount(id: string): Promise<Account> {
      return apiRequest<Account>(`/api/v1/whm/accounts/${enc(id)}/unsuspend`, {
        method: 'POST',
      });
    },
    transferAccountOwner(id: string, req: TransferAccountOwnerRequest): Promise<Account> {
      return apiRequest<Account>(`/api/v1/whm/accounts/${enc(id)}/transfer-owner`, {
        method: 'POST',
        body: req,
      });
    },
    terminateAccount(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/whm/accounts/${enc(id)}/terminate`, {
        method: 'POST',
      });
    },
    async ssoIntoAccount(id: string): Promise<SSOResponse> {
      const res = await apiRequest<SSOResponse>(`/api/v1/whm/accounts/${enc(id)}/sso`, {
        method: 'POST',
        noStore: true,
      });
      if (res.csrf_token) {
        setCsrfToken(res.csrf_token);
      }
      setSSOReturnTarget('whm');
      return res;
    },

    async listPackages(): Promise<Package[]> {
      const res = await apiRequest<ItemsResponse<Package>>('/api/v1/whm/packages');
      return res.items ?? [];
    },
    createPackage(req: CreatePackageRequest): Promise<Package> {
      return apiRequest<Package>('/api/v1/whm/packages', { method: 'POST', body: req });
    },
    updatePackage(id: string, req: UpdatePackageRequest): Promise<Package> {
      return apiRequest<Package>(`/api/v1/whm/packages/${enc(id)}`, { method: 'PUT', body: req });
    },
    deletePackage(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/whm/packages/${enc(id)}`, { method: 'DELETE' });
    },

    async listFeatureLists(): Promise<FeatureList[]> {
      const res = await apiRequest<ItemsResponse<FeatureList>>('/api/v1/whm/features');
      return res.items ?? [];
    },
    createFeatureList(req: CreateFeatureListRequest): Promise<FeatureList> {
      return apiRequest<FeatureList>('/api/v1/whm/features', { method: 'POST', body: req });
    },
    updateFeatureList(id: string, req: UpdateFeatureListRequest): Promise<FeatureList> {
      return apiRequest<FeatureList>(`/api/v1/whm/features/${enc(id)}`, {
        method: 'PUT',
        body: req,
      });
    },
    deleteFeatureList(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/whm/features/${enc(id)}`, { method: 'DELETE' });
    },
  },

  reseller: {
    getOverview(): Promise<ResellerOverview> {
      return apiRequest<ResellerOverview>('/api/v1/reseller/overview', {
        method: 'GET',
        noStore: true,
      });
    },
    getBranding(): Promise<ResellerBrandingPayload> {
      return apiRequest<ResellerBrandingPayload>('/api/v1/reseller/branding');
    },
    updateBranding(req: UpdateResellerBrandingRequest): Promise<ResellerBrandingPayload> {
      return apiRequest<ResellerBrandingPayload>('/api/v1/reseller/branding', {
        method: 'PUT',
        body: req,
      });
    },

    async listPackages(): Promise<Package[]> {
      const res = await apiRequest<ItemsResponse<Package>>('/api/v1/reseller/packages');
      return res.items ?? [];
    },
    createPackage(req: CreatePackageRequest): Promise<Package> {
      return apiRequest<Package>('/api/v1/reseller/packages', { method: 'POST', body: req });
    },
    updatePackage(id: string, req: UpdatePackageRequest): Promise<Package> {
      return apiRequest<Package>(`/api/v1/reseller/packages/${enc(id)}`, {
        method: 'PUT',
        body: req,
      });
    },
    deletePackage(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/reseller/packages/${enc(id)}`, { method: 'DELETE' });
    },

    async listFeatureLists(): Promise<FeatureList[]> {
      const res = await apiRequest<ItemsResponse<FeatureList>>('/api/v1/reseller/features');
      return res.items ?? [];
    },
    createFeatureList(req: CreateFeatureListRequest): Promise<FeatureList> {
      return apiRequest<FeatureList>('/api/v1/reseller/features', { method: 'POST', body: req });
    },
    updateFeatureList(id: string, req: UpdateFeatureListRequest): Promise<FeatureList> {
      return apiRequest<FeatureList>(`/api/v1/reseller/features/${enc(id)}`, {
        method: 'PUT',
        body: req,
      });
    },
    deleteFeatureList(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/reseller/features/${enc(id)}`, { method: 'DELETE' });
    },

    async listAccounts(filter?: AccountListFilter): Promise<Account[]> {
      const res = await apiRequest<ItemsResponse<Account>>(
        `/api/v1/reseller/accounts${buildAccountQuery(filter)}`,
      );
      return res.items ?? [];
    },
    createAccount(req: CreateAccountRequest): Promise<Account> {
      return apiRequest<Account>('/api/v1/reseller/accounts', { method: 'POST', body: req });
    },
    getAccount(id: string): Promise<AccountDetail> {
      return apiRequest<AccountDetail>(`/api/v1/reseller/accounts/${enc(id)}`);
    },
    modifyAccount(id: string, req: ModifyAccountRequest): Promise<Account> {
      return apiRequest<Account>(`/api/v1/reseller/accounts/${enc(id)}`, {
        method: 'PUT',
        body: req,
      });
    },
    upgradeAccount(id: string, packageId: string): Promise<Account> {
      return apiRequest<Account>(`/api/v1/reseller/accounts/${enc(id)}/upgrade`, {
        method: 'POST',
        body: { package_id: packageId },
      });
    },
    suspendAccount(id: string, reason: string): Promise<Account> {
      return apiRequest<Account>(`/api/v1/reseller/accounts/${enc(id)}/suspend`, {
        method: 'POST',
        body: { reason },
      });
    },
    unsuspendAccount(id: string): Promise<Account> {
      return apiRequest<Account>(`/api/v1/reseller/accounts/${enc(id)}/unsuspend`, {
        method: 'POST',
      });
    },
    resetAccountPassword(id: string, password: string): Promise<{ reset: boolean; account_id: string }> {
      return apiRequest<{ reset: boolean; account_id: string }>(
        `/api/v1/reseller/accounts/${enc(id)}/password`,
        {
          method: 'POST',
          body: { password },
          noStore: true,
        },
      );
    },
    terminateAccount(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/reseller/accounts/${enc(id)}/terminate`, {
        method: 'POST',
      });
    },
    async ssoIntoAccount(id: string): Promise<SSOResponse> {
      const res = await apiRequest<SSOResponse>(`/api/v1/reseller/accounts/${enc(id)}/sso`, {
        method: 'POST',
        noStore: true,
      });
      if (res.csrf_token) {
        setCsrfToken(res.csrf_token);
      }
      setSSOReturnTarget('reseller');
      return res;
    },
  },

  cpanel: {
    getAccount(): Promise<AccountDetail> {
      return apiRequest<AccountDetail>('/api/v1/cpanel/account');
    },
    getUsage(): Promise<AccountUsageSummary> {
      return apiRequest<AccountUsageSummary>('/api/v1/cpanel/usage', {
        method: 'GET',
        noStore: true,
      });
    },

    async listDomains(): Promise<Domain[]> {
      const res = await apiRequest<ItemsResponse<Domain>>('/api/v1/cpanel/domains');
      return res.items ?? [];
    },
    createDomain(req: CreateDomainRequest): Promise<Domain> {
      return apiRequest<Domain>('/api/v1/cpanel/domains', { method: 'POST', body: req });
    },
    updateDomain(id: string, req: UpdateDomainRequest): Promise<Domain> {
      return apiRequest<Domain>(`/api/v1/cpanel/domains/${enc(id)}`, { method: 'PUT', body: req });
    },
    deleteDomain(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/cpanel/domains/${enc(id)}`, { method: 'DELETE' });
    },
    async getDomainEnv(id: string): Promise<Record<string, string>> {
      const res = await apiRequest<{ env: Record<string, string> }>(
        `/api/v1/cpanel/domains/${enc(id)}/env`,
        { method: 'GET', noStore: true },
      );
      return res.env ?? {};
    },
    async putDomainEnv(id: string, env: Record<string, string>): Promise<Record<string, string>> {
      const res = await apiRequest<{ env: Record<string, string> }>(
        `/api/v1/cpanel/domains/${enc(id)}/env`,
        { method: 'PUT', body: { env }, noStore: true },
      );
      return res.env ?? {};
    },
    async listRedirects(domainId: string): Promise<DomainRedirect[]> {
      const res = await apiRequest<ItemsResponse<DomainRedirect>>(
        `/api/v1/cpanel/domains/${enc(domainId)}/redirects`,
      );
      return res.items ?? [];
    },
    createRedirect(domainId: string, req: CreateDomainRedirectRequest): Promise<DomainRedirect> {
      return apiRequest<DomainRedirect>(`/api/v1/cpanel/domains/${enc(domainId)}/redirects`, {
        method: 'POST',
        body: req,
      });
    },
    deleteRedirect(domainId: string, ruleId: string): Promise<void> {
      return apiRequest<void>(
        `/api/v1/cpanel/domains/${enc(domainId)}/redirects/${enc(ruleId)}`,
        { method: 'DELETE' },
      );
    },
    async listSecurityRules(domainId: string): Promise<DomainSecurityRuleView[]> {
      const res = await apiRequest<ItemsResponse<DomainSecurityRuleView>>(
        `/api/v1/cpanel/domains/${enc(domainId)}/security`,
      );
      return res.items ?? [];
    },
    createSecurityRule(
      domainId: string,
      req: CreateDomainSecurityRuleRequest,
    ): Promise<DomainSecurityRuleView> {
      return apiRequest<DomainSecurityRuleView>(
        `/api/v1/cpanel/domains/${enc(domainId)}/security`,
        { method: 'POST', body: req },
      );
    },
    deleteSecurityRule(domainId: string, ruleId: string): Promise<void> {
      return apiRequest<void>(
        `/api/v1/cpanel/domains/${enc(domainId)}/security/${enc(ruleId)}`,
        { method: 'DELETE' },
      );
    },

    async listDatabases(): Promise<UserDatabase[]> {
      const res = await apiRequest<ItemsResponse<UserDatabase>>('/api/v1/cpanel/databases');
      return res.items ?? [];
    },
    createDatabase(req: CreateUserDatabaseRequest): Promise<UserDatabase> {
      return apiRequest<UserDatabase>('/api/v1/cpanel/databases', { method: 'POST', body: req });
    },
    deleteDatabase(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/cpanel/databases/${enc(id)}`, { method: 'DELETE' });
    },
    async listDBUsers(): Promise<UserDBUser[]> {
      const res = await apiRequest<ItemsResponse<UserDBUser>>('/api/v1/cpanel/db-users');
      return res.items ?? [];
    },
    createDBUser(req: CreateUserDBUserRequest): Promise<UserDBUser> {
      return apiRequest<UserDBUser>('/api/v1/cpanel/db-users', { method: 'POST', body: req });
    },
    deleteDBUser(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/cpanel/db-users/${enc(id)}`, { method: 'DELETE' });
    },
    async listDBPrivileges(databaseId: string): Promise<UserDBPrivilege[]> {
      const res = await apiRequest<ItemsResponse<UserDBPrivilege>>(
        `/api/v1/cpanel/db-privileges?database_id=${enc(databaseId)}`,
      );
      return res.items ?? [];
    },
    grantDBPrivileges(req: GrantUserDBPrivilegesRequest): Promise<UserDBPrivilege> {
      return apiRequest<UserDBPrivilege>('/api/v1/cpanel/db-privileges', {
        method: 'POST',
        body: req,
      });
    },
    revokeDBPrivileges(databaseId: string, dbUserId: string): Promise<void> {
      return apiRequest<void>(
        `/api/v1/cpanel/db-privileges?database_id=${enc(databaseId)}&db_user_id=${enc(dbUserId)}`,
        { method: 'DELETE' },
      );
    },
    rotateValkey(): Promise<ValkeyACLCredentials> {
      return apiRequest<ValkeyACLCredentials>('/api/v1/cpanel/valkey/rotate', {
        method: 'POST',
        noStore: true,
      });
    },

    async listFTP(): Promise<FTPAccount[]> {
      const res = await apiRequest<ItemsResponse<FTPAccount>>('/api/v1/cpanel/ftp');
      return res.items ?? [];
    },
    createFTP(req: CreateFTPAccountRequest): Promise<FTPAccount> {
      return apiRequest<FTPAccount>('/api/v1/cpanel/ftp', { method: 'POST', body: req });
    },
    deleteFTP(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/cpanel/ftp/${enc(id)}`, { method: 'DELETE' });
    },

    async listCron(): Promise<UserCronJob[]> {
      const res = await apiRequest<ItemsResponse<UserCronJob>>('/api/v1/cpanel/cron');
      return res.items ?? [];
    },
    createCron(req: CreateUserCronJobRequest): Promise<UserCronJob> {
      return apiRequest<UserCronJob>('/api/v1/cpanel/cron', { method: 'POST', body: req });
    },
    deleteCron(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/cpanel/cron/${enc(id)}`, { method: 'DELETE' });
    },

    async listBackups(): Promise<AccountBackup[]> {
      const res = await apiRequest<ItemsResponse<AccountBackup>>('/api/v1/cpanel/backups');
      return res.items ?? [];
    },
    createBackup(req: TriggerAccountBackupRequest = {}): Promise<AccountBackup> {
      return apiRequest<AccountBackup>('/api/v1/cpanel/backups', { method: 'POST', body: req });
    },
    deleteBackup(id: string): Promise<void> {
      return apiRequest<void>(`/api/v1/cpanel/backups/${enc(id)}`, { method: 'DELETE' });
    },
    restoreBackup(id: string): Promise<{ restored: boolean; backup_id: string }> {
      return apiRequest<{ restored: boolean; backup_id: string }>(
        `/api/v1/cpanel/backups/${enc(id)}/restore`,
        { method: 'POST' },
      );
    },
    async downloadBackup(id: string): Promise<Blob> {
      const res = await fetch(`/api/v1/cpanel/backups/${enc(id)}/download`, {
        method: 'GET',
        credentials: 'include',
        cache: 'no-store',
      });
      if (!res.ok) {
        throw new Error(`Backup download failed (HTTP ${res.status})`);
      }
      return res.blob();
    },

    async listFiles(path = ''): Promise<UserFileEntry[]> {
      const qs = path ? `?path=${enc(path)}` : '';
      const res = await apiRequest<{ path: string; items: UserFileEntry[] }>(
        `/api/v1/cpanel/files${qs}`,
        { method: 'GET', noStore: true },
      );
      return res.items ?? [];
    },
    readFile(path: string): Promise<UserFileReadResponse> {
      return apiRequest<UserFileReadResponse>(`/api/v1/cpanel/files/content?path=${enc(path)}`, {
        method: 'GET',
        noStore: true,
      });
    },
    writeFile(path: string, content: string): Promise<{ path: string; size_bytes: number }> {
      return apiRequest<{ path: string; size_bytes: number }>('/api/v1/cpanel/files', {
        method: 'PUT',
        body: { path, content },
        noStore: true,
      });
    },
    deleteFile(path: string): Promise<void> {
      return apiRequest<void>(`/api/v1/cpanel/files?path=${enc(path)}`, {
        method: 'DELETE',
        noStore: true,
      });
    },
  },

  sso: {
    async exit(): Promise<SSOExitResponse> {
      const res = await apiRequest<SSOExitResponse>('/api/v1/auth/sso/exit', {
        method: 'POST',
        noStore: true,
      });
      if (res.csrf_token) {
        setCsrfToken(res.csrf_token);
      } else {
        clearCsrfToken();
      }
      clearSSOReturnTarget();
      return res;
    },
  },
};

/**
 * Transitions the UI across a persona/SSO boundary without triggering stale-cookie 403s
 * on still-mounted components OR serving pre-SSO cached portal data within staleTime:
 *  1. Cancels in-flight hosting queries and purges inactive cached hosting queries BEFORE navigating
 *     so returning to a previously visited portal always fetches fresh server state.
 *  2. Navigates to the new persona's target path (unmounting the old persona component).
 *  3. Refetches `/api/v1/auth/session` and purges the newly-inactive old persona queries.
 */
export async function completeSSOTransition(
  queryClient: QueryClient,
  targetPath: string,
  onNavigatePath?: (path: string) => void,
): Promise<void> {
  await queryClient.cancelQueries({ queryKey: hostingQueryKeys.all });
  queryClient.removeQueries({ queryKey: hostingQueryKeys.all, type: 'inactive' });
  if (onNavigatePath) {
    onNavigatePath(targetPath);
  } else {
    window.history.pushState(null, '', targetPath);
    window.dispatchEvent(new PopStateEvent('popstate'));
  }
  await queryClient.refetchQueries({ queryKey: queryKeys.auth.session });
  queryClient.removeQueries({ queryKey: hostingQueryKeys.all, type: 'inactive' });
}
