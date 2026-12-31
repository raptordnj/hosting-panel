import type * as React from 'react';
import type { ComponentType } from 'react';

/**
 * Canonical 8 micro-frontend UI extension slots matching pkg/sdk/manifest.go.
 */
export const UI_SLOT_IDS = [
  'sidebar.primary',
  'sidebar.server',
  'dashboard.health_cards',
  'dashboard.widgets',
  'site_deck.tabs',
  'wizard.app_types',
  'command_palette.actions',
  'settings.panels',
] as const;

export type UISlotID = (typeof UI_SLOT_IDS)[number];

const UI_SLOT_ID_SET: ReadonlySet<string> = new Set(UI_SLOT_IDS);

export function isValidUISlotId(value: string): value is UISlotID {
  return UI_SLOT_ID_SET.has(value);
}

/**
 * Addon execution isolation tier matching pkg/sdk.AddonTier.
 */
export type AddonTier = 'built_in' | 'out_of_process' | 'wasm';

/**
 * Persisted addon lifecycle status matching pkg/sdk.AddonStatus.
 */
export type AddonStatus =
  | 'installed'
  | 'enabled'
  | 'disabled'
  | 'degraded'
  | 'isolated';

/**
 * Runtime health classification matching pkg/sdk.HealthState.
 */
export type HealthState = 'healthy' | 'degraded' | 'isolated' | 'unknown';

/**
 * Health probe result matching pkg/sdk.HealthStatus.
 */
export interface HealthStatus {
  state: HealthState;
  message?: string;
  details?: Record<string, string>;
  checked_at?: string;
}

/**
 * Circuit breaker state matching internal/core/addons.BreakerState.
 */
export type BreakerState = 'HEALTHY' | 'DEGRADED' | 'ISOLATED';

/**
 * Point-in-time circuit breaker & bulkhead snapshot matching internal/core/addons.BreakerSnapshot.
 */
export interface BreakerSnapshot {
  addon_id: string;
  state: BreakerState;
  consecutive_failures: number;
  total_requests: number;
  total_failures: number;
  total_panics: number;
  total_rejected: number;
  total_bulkhead_rejected: number;
  last_error?: string;
  last_failure_at?: string;
  isolated_until?: string;
  in_flight: number;
  bulkhead_capacity: number;
}

/**
 * Optional Linux cgroup v2 resource ceilings matching pkg/sdk.CgroupLimits.
 */
export interface CgroupLimits {
  cpu_quota_percent?: number;
  memory_max_mb?: number;
  tasks_max?: number;
  io_read_bps?: number;
  io_write_bps?: number;
}

/**
 * Least-privilege declared capability specification matching pkg/sdk.CapabilitySpec.
 */
export interface CapabilitySpec {
  db_schema?: string;
  permissions?: string[];
  routes?: string[];
  hooks?: string[];
  events?: string[];
  workflows?: string[];
  agent_ops?: string[];
  ui_slots?: UISlotID[];
  cgroup_limits?: CgroupLimits | null;
}

/**
 * Full addon lifecycle & telemetry view matching internal/core/addons.AddonView.
 */
export interface AddonView {
  id: string;
  name: string;
  version: string;
  tier: AddonTier;
  core: boolean;
  description?: string;
  author?: string;
  status: AddonStatus;
  health: HealthStatus;
  breaker: BreakerSnapshot;
  capabilities: CapabilitySpec;
  dependencies?: string[];
  last_error?: string;
  installed_at: string;
  updated_at: string;
}

/**
 * Response envelope returned by GET /api/v1/addons.
 */
export interface AddonsListResponse {
  addons: AddonView[];
  safe_mode: boolean;
}

/**
 * Enabled addon metadata returned inside GET /api/v1/ui/manifest.
 */
export interface UIAddonMetadata {
  id: string;
  name: string;
  version: string;
  tier: AddonTier;
  status: AddonStatus;
  capabilities: CapabilitySpec;
}

/**
 * Safe declarative badge descriptor rendered inside SchemaAddonView.
 */
export interface DeclarativeBadgeSpec {
  label: string;
  status?: string;
  tone?: 'neutral' | 'info' | 'success' | 'warning' | 'danger' | string;
}

/**
 * Safe declarative stat card item rendered inside SchemaAddonView.
 */
export interface DeclarativeStatItem {
  label: string;
  value: string | number;
  hint?: string;
  status?: string;
  badge?: string;
}

/**
 * Safe declarative key-value row rendered inside SchemaAddonView.
 */
export interface DeclarativeFieldItem {
  label: string;
  value: string | number | boolean | null | undefined;
  mono?: boolean;
  status?: string;
}

/**
 * Safe declarative tabular view specification rendered inside SchemaAddonView.
 */
export interface DeclarativeTableColumn {
  key: string;
  label: string;
  mono?: boolean;
}

export interface DeclarativeTableSpec {
  columns: ReadonlyArray<DeclarativeTableColumn>;
  rows: ReadonlyArray<Record<string, string | number | boolean | null | undefined>>;
}

/**
 * Safe declarative action button specification.
 * Network actions are strictly restricted to GET/POST under /api/v1/addons/<addonId>/...
 */
export interface DeclarativeActionSpec {
  id?: string;
  label: string;
  method?: 'GET' | 'POST';
  endpoint?: string;
  path?: string;
  body?: Record<string, unknown>;
  variant?: 'primary' | 'secondary' | 'outline' | 'ghost' | 'danger';
  confirm?: string;
  invalidate_keys?: ReadonlyArray<string | ReadonlyArray<string>>;
}

/**
 * Structured declarative JSON schema rendered safely by SchemaAddonView (zero raw HTML).
 */
export interface DeclarativeViewSchema {
  kind?: 'card' | 'stats' | 'table' | 'panel' | 'action' | 'wizard_type' | 'nav' | string;
  title?: string;
  subtitle?: string;
  description?: string;
  badge?: DeclarativeBadgeSpec;
  stats?: ReadonlyArray<DeclarativeStatItem>;
  fields?: ReadonlyArray<DeclarativeFieldItem>;
  table?: DeclarativeTableSpec;
  actions?: ReadonlyArray<DeclarativeActionSpec>;
  path?: string;
  keywords?: string;
  provider_id?: string;
  badges?: ReadonlyArray<string>;
  empty_message?: string;
  [key: string]: unknown;
}

/**
 * Single UI slot contribution matching pkg/sdk.UISlotContribution.
 */
export interface UISlotContribution {
  id: string;
  slot: UISlotID;
  title: string;
  icon?: string;
  order: number;
  required_permission?: string;
  entry_url?: string;
  schema?: DeclarativeViewSchema;
  addon_id?: string;
}

/**
 * Active permission-filtered UI manifest matching internal/core/addons.UIManifest.
 */
export interface UIManifest {
  safe_mode: boolean;
  generated_at: string;
  addons: UIAddonMetadata[];
  slots: Partial<Record<UISlotID, UISlotContribution[]>>;
}

/**
 * Host context object passed down to slot renderers and addon views.
 */
export interface SlotContext {
  appId?: string;
  app?: unknown;
  subPath?: string;
  search?: string;
  onNavigatePath?: (path: string) => void;
  onSelectProvider?: (providerId: string) => void;
  onSelectAddonWizardType?: (contribution: UISlotContribution) => void;
  [key: string]: unknown;
}

/**
 * Narrow, capability-scoped host facade injected into native ESM and built-in addon views.
 * - `React`: host's single React instance (prevents duplicate hook dispatcher bugs).
 * - `apiFetch`: fail-closed CSRF-aware JSON fetch scoped strictly to `/api/v1/addons/<addonId>/...`.
 * - `navigate`: safe in-app SPA navigation validated with `isSafeInAppPath`.
 */
export interface AddonHostRuntime {
  React: typeof React;
  apiFetch: <T = unknown>(path: string, init?: RequestInit) => Promise<T>;
  navigate: (path: string) => void;
}

/**
 * Props contract passed to native ESM and local built-in addon view components.
 */
export interface AddonViewProps<TContext extends SlotContext = SlotContext> {
  addonId: string;
  contribution: UISlotContribution;
  context?: TContext;
  onNavigatePath?: (path: string) => void;
  host: AddonHostRuntime;
}

/**
 * Expected export shape of a dynamically loaded same-origin addon ESM module.
 */
export interface AddonModuleExports {
  default?: ComponentType<AddonViewProps>;
  AddonView?: ComponentType<AddonViewProps>;
  Component?: ComponentType<AddonViewProps>;
}

/**
 * Local built-in extension registration (supports both declarative schema and React components).
 */
export interface LocalSlotRegistration extends UISlotContribution {
  component?: ComponentType<AddonViewProps>;
}

/**
 * Resolved contribution stored in ExtensionRegistry with optional local component attached.
 */
export interface ResolvedSlotContribution extends UISlotContribution {
  source: 'remote' | 'builtin';
  component?: ComponentType<AddonViewProps>;
}
