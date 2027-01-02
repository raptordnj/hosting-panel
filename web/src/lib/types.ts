// Strongly typed API models matching every Hoist Panel backend route.

// ============================================================================
// RFC 9457 Problem Details & Generic List Wrappers
// ============================================================================

export interface ProblemDetail {
  type: string;
  title: string;
  status: number;
  detail?: string;
}

export interface ItemsResponse<T> {
  items: T[];
}

// ============================================================================
// Identity & Auth (/api/v1/auth/*, /api/v1/audit)
// ============================================================================

export type UserStatus = 'active' | 'disabled';
export type Persona = 'root_admin' | 'reseller' | 'end_user' | 'zone_user';

export interface User {
  id: string;
  email: string;
  username?: string;
  persona?: Persona;
  owner_reseller_id?: string | null;
  display_name: string;
  status: UserStatus;
  created_at: string;
  updated_at: string;
}

export interface LoginRequest {
  identifier?: string;
  email?: string;
  password: string;
  totp_code?: string;
}

export interface LoginResponse {
  user: User;
  username?: string;
  persona?: Persona;
  session_id: string;
  csrf_token: string;
  expires_at: string;
}

export type AuthMethod = 'session' | 'bearer';

export interface SessionResponse {
  user_id: string;
  email: string;
  username?: string;
  persona?: Persona;
  owner_reseller_id?: string;
  impersonator_user_id?: string;
  impersonated_reseller_id?: string;
  impersonated_account_id?: string;
  auth_method: AuthMethod;
  token_scopes?: string[];
  session_id?: string;
  csrf_token?: string;
  expires_at?: string;
  role_bindings?: RoleBinding[];
}

export interface CSRFResponse {
  csrf_token: string;
}

export interface APIToken {
  id: string;
  user_id: string;
  name: string;
  prefix: string;
  scopes: string[];
  expires_at?: string;
  revoked_at?: string;
  created_at: string;
}

export interface CreateAPITokenRequest {
  name: string;
  scopes: string[];
  ttl_seconds?: number;
}

export interface CreateAPITokenResponse {
  token: APIToken;
  raw_token: string;
}

export interface AuditLog {
  id: string;
  actor_user_id?: string;
  actor_email?: string;
  action: string;
  resource_type?: string;
  resource_id?: string;
  ip_address?: string;
  user_agent?: string;
  metadata?: Record<string, string>;
  created_at: string;
}

export interface AuditLogFilter {
  actor_user_id?: string;
  action?: string;
  resource_type?: string;
  limit?: number;
  offset?: number;
}

// ============================================================================
// Tenancy & 4-Scope RBAC (/api/v1/zones*, /api/v1/role-bindings)
// ============================================================================

export type ScopeType = 'global' | 'zone_cascade' | 'zone_only' | 'subzone_only';

export type Role = 'global_admin' | 'global_auditor' | 'owner' | 'operator' | 'viewer';

export type TenancyStatus = 'active' | 'suspended';

export interface Quota {
  max_apps: number;
  cpu_millicores: number;
  memory_mb: number;
  disk_gb: number;
}

export interface Zone {
  id: string;
  slug: string;
  name: string;
  status: TenancyStatus;
  allowed_domains?: string[];
  quota: Quota;
  assigned_node_ids?: string[];
  created_at: string;
  updated_at: string;
}

export interface CreateZoneRequest {
  slug: string;
  name: string;
  status?: TenancyStatus;
  allowed_domains?: string[];
  quota: Quota;
  assigned_node_ids?: string[];
}

export type UpdateZoneRequest = CreateZoneRequest;

export interface Subzone {
  id: string;
  zone_id: string;
  slug: string;
  name: string;
  status: TenancyStatus;
  allowed_domains?: string[];
  quota: Quota;
  created_at: string;
  updated_at: string;
}

export interface CreateSubzoneRequest {
  slug: string;
  name: string;
  status?: TenancyStatus;
  allowed_domains?: string[];
  quota: Quota;
}

export type UpdateSubzoneRequest = CreateSubzoneRequest;

export interface RoleBinding {
  id: string;
  user_id: string;
  scope_type: ScopeType;
  zone_id?: string | null;
  subzone_id?: string | null;
  role: Role;
  created_at: string;
}

export interface CreateRoleBindingRequest {
  user_id: string;
  scope_type: ScopeType;
  zone_id?: string | null;
  subzone_id?: string | null;
  role: Role;
}

export interface RoleBindingFilter {
  user_id?: string;
  zone_id?: string;
  subzone_id?: string;
}

// ============================================================================
// Nodes & Drift Reconciliation (/api/v1/nodes*)
// ============================================================================

export type NodeRole = 'build' | 'runtime' | 'both';
export type NodeStatus = 'pending' | 'online' | 'offline' | 'degraded';

export interface OSInfo {
  hostname: string;
  os_id: string;
  os_version_id: string;
  os_pretty_name: string;
  arch: string;
  kernel_version: string;
  selinux_mode: string;
  cgroup_version: number;
  cpu_cores: number;
  memory_total_bytes: number;
  disk_total_bytes: number;
  disk_free_bytes: number;
  agent_version: string;
}

export interface NodeInfo {
  id: string;
  name: string;
  address: string;
  role: NodeRole;
  status: NodeStatus;
  os_info: OSInfo;
  cert_serial: string;
  cert_fingerprint: string;
  cert_expires_at: string;
  last_heartbeat_at: string;
  created_at: string;
  updated_at: string;
}

export interface NodesListResponse {
  nodes: NodeInfo[];
}

export interface EnrollNodeRequest {
  name: string;
  address: string;
  role: NodeRole;
  dns_names?: string[];
  ip_addresses?: string[];
  os_info?: Partial<OSInfo>;
}

export interface EnrollmentBundle {
  node: NodeInfo;
  cert_pem: string;
  key_pem: string;
  ca_cert_pem: string;
  serial_number: string;
  fingerprint: string;
  not_before: string;
  not_after: string;
}

export type DriftKind =
  | 'CHECKSUM_MISMATCH'
  | 'PERMISSION_DRIFT'
  | 'MISSING_FILE'
  | 'UNIT_STATE_DRIFT';

export interface DriftItem {
  asset_type: string;
  path: string;
  drift_kind: DriftKind;
  expected_value: string;
  actual_value: string;
  detail?: string;
}

export interface DriftReport {
  id: string;
  node_id: string;
  app_id?: string;
  drifted: boolean;
  items: DriftItem[];
  checked_at: string;
  recorded_at: string;
}

export interface DriftReportsResponse {
  reports: DriftReport[];
}

// ============================================================================
// Runtimes & Compatibility Matrix (/api/v1/runtimes/*, /api/v1/nodes/{id}/runtimes)
// ============================================================================

export type ProviderID = 'php' | 'nodejs' | 'python' | 'go' | 'dotnet' | 'static' | 'proxy';
export type SupportLevel = 'tier1' | 'tier2' | 'unsupported';
export type VersionChannel = 'lts' | 'stable' | 'current' | 'all';

export interface DistroCompatibilityMatrix {
  provider_id: ProviderID;
  distro_id: string;
  distro_version: string;
  arch: string;
  support: SupportLevel;
  min_version?: string;
  max_version?: string;
  notes?: string;
  gates_passed?: number;
  support_tier?: 'experimental' | 'verified' | 'degraded' | 'unsupported';
}

export interface CompatibilityMatrixSnapshot {
  entries: DistroCompatibilityMatrix[];
  generated_at: string;
}

export interface InstalledVersion {
  provider_id: ProviderID;
  version: string;
  binary_path: string;
  install_dir?: string;
  is_default?: boolean;
  installed_at?: string;
}

export interface AvailableVersion {
  provider_id: ProviderID;
  version: string;
  channel: VersionChannel;
  lts?: boolean;
  eol?: string;
  download_url?: string;
}

export interface InstalledVersionsSnapshot {
  node_id: string;
  versions: InstalledVersion[];
  fetched_at: string;
}

export interface InstallRuntimeOptions {
  channel?: VersionChannel;
  set_default?: boolean;
  verify_signature?: boolean;
  extensions?: string[];
  include_sdk?: boolean;
}

export interface UpgradeRuntimeOptions {
  keep_previous?: boolean;
  set_default?: boolean;
  verify_signature?: boolean;
  channel?: VersionChannel;
}

export interface InstallOrUpgradeRuntimeRequest {
  provider_id: ProviderID;
  version: string;
  from_version?: string;
  to_version?: string;
  action?: 'install' | 'upgrade';
  options?: InstallRuntimeOptions;
  upgrade_options?: UpgradeRuntimeOptions;
}

export interface InstallRuntimeResult {
  provider_id: ProviderID;
  version: string;
  binary_path: string;
  install_dir?: string;
  checksum?: string;
  installed_at: string;
}

export interface UpgradeRuntimeResult {
  provider_id: ProviderID;
  from_version: string;
  to_version: string;
  binary_path: string;
  upgraded_at: string;
}

export interface UninstallRuntimeRequest {
  provider_id: ProviderID;
  version: string;
  force?: boolean;
  purge_cache?: boolean;
}

// ============================================================================
// Applications, Secrets, DB Engines & Preflight (/api/v1/apps*, /api/v1/db-engines)
// ============================================================================

export type MigrationPolicy = 'MANUAL_ONLY' | 'AUTO_WITH_SNAPSHOT' | 'AUTO';
export type AppStatus = 'active' | 'paused' | 'stopped' | 'provisioning' | 'deleted';
export type DBEngineType = 'postgres' | 'mysql' | 'redis' | 'valkey';

export interface ResourceLimits {
  cpu_millicores: number;
  memory_mb: number;
  disk_gb: number;
  tasks_max: number;
}

export interface AppSpec {
  id: string;
  name: string;
  slug: string;
  zone_id: string;
  subzone_id?: string | null;
  build_node_id?: string;
  target_node_id?: string;
  provider_id: ProviderID;
  runtime_version?: string;
  migration_policy: MigrationPolicy;
  status: AppStatus;
  port?: number;
  primary_domain?: string;
  domains?: string[];
  resources: ResourceLimits;
  staging_of_app_id?: string | null;
  active_release_id?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateAppRequest {
  name: string;
  slug: string;
  zone_id: string;
  subzone_id?: string | null;
  build_node_id?: string;
  target_node_id?: string;
  provider_id: ProviderID;
  runtime_version?: string;
  migration_policy?: MigrationPolicy;
  port?: number;
  primary_domain?: string;
  domains?: string[];
  resources: ResourceLimits;
  staging_of_app_id?: string | null;
}

export interface UpdateAppRequest {
  name?: string;
  build_node_id?: string;
  target_node_id?: string;
  runtime_version?: string;
  migration_policy?: MigrationPolicy;
  status?: AppStatus;
  port?: number;
  primary_domain?: string;
  domains?: string[];
  resources?: ResourceLimits;
}

export interface SecretMetadata {
  key: string;
  masked_value: string;
  updated_at: string;
}

export type DecryptedSecrets = Record<string, string>;

export interface DBEngine {
  id: string;
  name: string;
  engine_type: DBEngineType;
  host?: string;
  masked_admin_dsn: string;
  created_by: string;
  created_at: string;
}

export interface RegisterDBEngineRequest {
  name: string;
  engine_type: DBEngineType;
  host?: string;
  admin_dsn: string;
}

export interface DBAttachment {
  id: string;
  app_id: string;
  engine_id: string;
  engine_type: DBEngineType;
  logical_db_name: string;
  db_user: string;
  env_prefix: string;
  masked_dsn: string;
  created_at: string;
}

export interface AttachDBRequest {
  engine_id: string;
  logical_db_name: string;
  db_user: string;
  env_prefix: string;
  connection_dsn: string;
}

export interface CloneToStagingRequest {
  name?: string;
  slug?: string;
  primary_domain: string;
  domains?: string[];
  port?: number;
  target_node_id?: string;
  build_node_id?: string;
  resources?: ResourceLimits;
  migration_policy?: MigrationPolicy;
  clone_secrets?: boolean;
  secrets?: Record<string, string>;
  db_attachment?: AttachDBRequest;
}

export interface QuotaRequest {
  apps: number;
  cpu_millicores: number;
  memory_mb: number;
  disk_gb: number;
}

export interface PreflightRequest {
  zone_id: string;
  subzone_id?: string | null;
  build_node_id?: string;
  target_node_id: string;
  provider_id: ProviderID;
  runtime_version?: string;
  primary_domain?: string;
  domains?: string[];
  port?: number;
  worker_only?: boolean;
  skip_runtime_check?: boolean;
  quota: QuotaRequest;
}

export interface PreflightCheck {
  name: string;
  passed: boolean;
  code?: string;
  message: string;
}

export interface PreflightReport {
  ready: boolean;
  checks: PreflightCheck[];
}

// ============================================================================
// Workflows & Deployments (/api/v1/workflows*, /api/v1/apps/{id}/{deploy,rollback,staging/promote})
// ============================================================================

export type WorkflowKind =
  | 'DEPLOY_APP'
  | 'ROLLBACK_APP'
  | 'INSTALL_RUNTIME'
  | 'UPGRADE_RUNTIME'
  | 'UNINSTALL_RUNTIME'
  | 'RECONCILE_NODE_DRIFT';

export type WorkflowStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'SUCCEEDED'
  | 'FAILED'
  | 'ROLLED_BACK'
  | 'DEAD_LETTERED';

export interface Workflow {
  id: string;
  kind: WorkflowKind;
  status: WorkflowStatus;
  idempotency_key: string;
  app_id?: string;
  node_id?: string;
  zone_id?: string;
  subzone_id?: string | null;
  submitted_by: string;
  payload?: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface ReadinessProbe {
  probe_type?: 'http' | 'tcp' | 'command';
  url?: string;
  host?: string;
  port?: number;
  path?: string;
  expected_status_code?: number;
  expected_body_substring?: string;
  command?: string[];
  timeout_ms?: number;
  headers?: Record<string, string>;
}

export interface DeployRequest {
  idempotency_key: string;
  git_url?: string;
  git_ref?: string;
  commit_sha?: string;
  artifact_blob_id?: string;
  release_id?: string;
  exec_start?: string[];
  readiness_probe?: ReadinessProbe;
  skip_build?: boolean;
  build_command?: string[];
  port?: number;
  alternate_port?: number;
  artifact_type?: string;
  artifact_sha256?: string;
  binary_name?: string;
  migration_policy?: MigrationPolicy;
  has_pending_migrations?: boolean;
  migration_command?: string[];
  promoted_from_app_id?: string;
  promoted_from_release_id?: string;
}

export interface StagingPromoteRequest {
  idempotency_key: string;
  release_id?: string;
  commit_sha?: string;
  artifact_blob_id?: string;
  artifact_sha256?: string;
  artifact_type?: string;
  binary_name?: string;
  git_url?: string;
  git_ref?: string;
  exec_start?: string[];
  readiness_probe?: ReadinessProbe;
  has_pending_migrations?: boolean;
  migration_command?: string[];
}

export interface RollbackRequest {
  idempotency_key: string;
  target_release_id: string;
  exec_start?: string[];
  readiness_probe?: ReadinessProbe;
}

// ============================================================================
// Observability, Process Controls, Logs, Metrics, Alerts & Wizard Schemas
// ============================================================================

export type ProcessAction =
  | 'start'
  | 'stop'
  | 'restart'
  | 'reload'
  | 'enable'
  | 'disable'
  | 'drain';

export type ProcessState =
  | 'ACTIVE'
  | 'INACTIVE'
  | 'ACTIVATING'
  | 'DEACTIVATING'
  | 'FAILED'
  | 'CRASH_LOOP_BACKOFF';

export interface ProcessStatusResponse {
  app_id?: string;
  unit_name: string;
  status: ProcessState | string;
  active_state: string;
  sub_state: string;
  main_pid: number;
  restart_count: number;
  uptime_seconds: number;
  last_exit_code: number;
  last_restart_unix_ms?: number;
}

export type LogSource = 'journald' | 'nginx_access' | 'nginx_error' | 'build';

export interface LogChunk {
  timestamp_unix_ms: number;
  source: LogSource | string;
  stream: string;
  line: string;
  unit_name?: string;
}

export interface DeploymentStreamEvent {
  workflow_id: string;
  stage: string;
  status: WorkflowStatus | string;
  message?: string;
  timestamp?: string;
  done?: boolean;
}

export type MetricsWindow = '15m' | '1h' | '24h';

export interface LiveMetrics {
  app_id?: string;
  node_id?: string;
  unit_name?: string;
  cpu_usage_usec: number;
  cpu_user_usec?: number;
  cpu_system_usec?: number;
  memory_current_bytes: number;
  memory_max_bytes: number;
  memory_percent?: number;
  oom_kill_count: number;
  pids_current: number;
  disk_usage_bytes: number;
  active_state: string;
  sub_state: string;
  restart_count: number;
  collected_at_unix_ms: number;
  collected_at?: string;
}

export interface MetricsSummary {
  app_id: string;
  window: MetricsWindow;
  cpu_percent: number;
  memory_current_bytes: number;
  memory_max_bytes: number;
  memory_percent?: number;
  oom_kill_count: number;
  disk_usage_bytes: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
  latency_p99_ms: number;
  request_count: number;
  error_4xx_rate: number;
  error_5xx_rate: number;
  total_samples?: number;
  error_rate_4xx?: number;
  error_rate_5xx?: number;
  healthy_samples?: number;
  status_4xx_count?: number;
  status_5xx_count?: number;
  generated_at?: string;
}

export type AlertSeverity = 'info' | 'warning' | 'critical';
export type AlertStatus = 'active' | 'acknowledged' | 'resolved';
export type AlertRuleType =
  | 'crash_loop'
  | 'oom_kill'
  | 'liveness_failure'
  | 'tls_expiry'
  | 'error_rate_5xx'
  | 'disk_quota'
  | 'drift_detected';
export type AlertChannelType = 'webhook' | 'email' | 'slack' | 'pagerduty';

export interface ActiveAlert {
  id: string;
  rule_id?: string;
  app_id?: string;
  node_id?: string;
  severity: AlertSeverity;
  status: AlertStatus;
  summary: string;
  details?: Record<string, unknown>;
  fired_at: string;
  resolved_at?: string;
  last_dispatched_at?: string;
}

export interface AlertRuleRecord {
  id: string;
  zone_id?: string | null;
  subzone_id?: string | null;
  app_id?: string | null;
  name: string;
  rule_type: AlertRuleType;
  threshold: Record<string, unknown>;
  channel_type: AlertChannelType;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateAlertRuleRequest {
  zone_id?: string | null;
  subzone_id?: string | null;
  app_id?: string | null;
  name: string;
  rule_type: AlertRuleType;
  threshold: Record<string, unknown>;
  channel_type: AlertChannelType;
  channel_config?: Record<string, unknown>;
  enabled?: boolean;
}

export interface WizardFrameworkPreset {
  id: string;
  name: string;
  display_name?: string;
  install_command?: string[];
  build_command?: string[];
  start_command?: string[];
  static_paths?: string[];
  supports_migrations?: boolean;
  supports_workers?: boolean;
}

export interface WizardRuntimeSchema {
  provider_id: ProviderID;
  display_name: string;
  description: string;
  frameworks: WizardFrameworkPreset[];
  package_managers?: string[];
  default_migration_policy: MigrationPolicy;
  supports_migrations: boolean;
  supports_workers: boolean;
  supports_port: boolean;
  supports_build: boolean;
  supports_pm2?: boolean;
  supports_static_paths?: boolean;
  default_probe?: ReadinessProbe;
  visible_fields?: Record<string, boolean>;
}

export interface WizardSchemasResponse {
  schemas: WizardRuntimeSchema[];
  runtimes?: WizardRuntimeSchema[];
  version?: string;
  generated_at?: string;
}
