export type CanonicalSiteTabId =
  | 'overview'
  | 'files'
  | 'access'
  | 'deployments'
  | 'domains'
  | 'data'
  | 'security';

export type LegacySiteTabId =
  | 'secrets'
  | 'staging'
  | 'nginx'
  | 'databases'
  | 'backups'
  | 'cron'
  | 'telemetry'
  | 'logs';

export type SiteTabId = CanonicalSiteTabId | LegacySiteTabId;

export type AddonSiteTabId = `addon:${string}`;

export type SiteDeckTabId = SiteTabId | AddonSiteTabId;

const ADDON_SITE_TAB_RE = /^addon:[a-z0-9][a-z0-9-]{1,47}:[a-zA-Z0-9._-]+$/;

/**
 * Reports whether value is a valid dynamic addon Site Deck tab ID (`addon:<addonId>:<tabId>`).
 */
export function isAddonSiteTab(value?: string | null): value is AddonSiteTabId {
  return Boolean(value && ADDON_SITE_TAB_RE.test(value.trim()));
}

/**
 * Constructs a deterministic dynamic tab ID for a `site_deck.tabs` addon contribution.
 */
export function makeAddonSiteTabId(
  addonId: string,
  contributionId: string,
): AddonSiteTabId {
  return `addon:${addonId}:${contributionId}`;
}

export type DeploymentsSubTabId = 'releases' | 'secrets' | 'staging';
export type DomainsSubTabId = 'domains' | 'nginx';
export type DataSubTabId = 'databases' | 'backups' | 'cron';
export type SecuritySubTabId = 'telemetry' | 'security';

export type SiteSubTabId =
  | DeploymentsSubTabId
  | DomainsSubTabId
  | DataSubTabId
  | SecuritySubTabId;

export interface SiteTabSelection {
  tab: CanonicalSiteTabId;
  subTab?: SiteSubTabId;
}

export const CANONICAL_SITE_TAB_IDS: ReadonlyArray<CanonicalSiteTabId> = [
  'overview',
  'files',
  'access',
  'deployments',
  'domains',
  'data',
  'security',
];

export const LEGACY_SITE_TAB_IDS: ReadonlyArray<LegacySiteTabId> = [
  'secrets',
  'staging',
  'nginx',
  'databases',
  'backups',
  'cron',
  'telemetry',
  'logs',
];

export const SITE_TAB_IDS: ReadonlyArray<SiteTabId> = [
  ...CANONICAL_SITE_TAB_IDS,
  ...LEGACY_SITE_TAB_IDS,
];

/**
 * Accepts both the 7 canonical Site Control Deck tabs and all legacy `?tab=` aliases
 * so bookmarks, deep links, and App.tsx routing remain 100% backward compatible.
 */
export function isValidSiteTab(value?: string | null): value is SiteTabId {
  return Boolean(value && (SITE_TAB_IDS as ReadonlyArray<string>).includes(value));
}

/**
 * Normalizes query-string `?tab=` values while preserving sub-tab intent across App.tsx routing.
 * Maps `?tab=logs` to `'telemetry'`.
 */
export function normalizeSiteTab(value?: string | null): SiteTabId | undefined {
  if (!value) return undefined;
  const trimmed = value.trim().toLowerCase();
  if (trimmed === 'logs') return 'telemetry';
  return isValidSiteTab(trimmed) ? trimmed : undefined;
}

/**
 * Resolves any canonical or legacy `?tab=` value into the active canonical 7-tab ID
 * and matching segmented sub-tab.
 */
export function resolveSiteTabSelection(raw?: string | null): SiteTabSelection {
  const normalized = normalizeSiteTab(raw);
  switch (normalized) {
    case 'files':
      return { tab: 'files' };
    case 'access':
      return { tab: 'access' };
    case 'deployments':
      return { tab: 'deployments', subTab: 'releases' };
    case 'secrets':
      return { tab: 'deployments', subTab: 'secrets' };
    case 'staging':
      return { tab: 'deployments', subTab: 'staging' };
    case 'domains':
      return { tab: 'domains', subTab: 'domains' };
    case 'nginx':
      return { tab: 'domains', subTab: 'nginx' };
    case 'data':
    case 'databases':
      return { tab: 'data', subTab: 'databases' };
    case 'backups':
      return { tab: 'data', subTab: 'backups' };
    case 'cron':
      return { tab: 'data', subTab: 'cron' };
    case 'telemetry':
      return { tab: 'security', subTab: 'telemetry' };
    case 'security':
      return { tab: 'security', subTab: 'security' };
    case 'overview':
    default:
      return { tab: 'overview' };
  }
}

const RUNTIME_DISPLAY_NAMES: Record<string, string> = {
  php: 'PHP',
  nodejs: 'Node.js',
  python: 'Python',
  go: 'Go',
  dotnet: 'ASP.NET Core',
  static: 'Static',
  proxy: 'Reverse Proxy',
};

export function formatRuntimeName(providerId: string): string {
  const key = providerId.trim().toLowerCase();
  return RUNTIME_DISPLAY_NAMES[key] ?? providerId;
}

export function formatRuntimeLabel(providerId: string, version?: string): string {
  const base = formatRuntimeName(providerId);
  const ver = version?.trim();
  return ver ? `${base} ${ver}` : base;
}
