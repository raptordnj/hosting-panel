export type SiteTabId =
  | 'overview'
  | 'files'
  | 'access'
  | 'deployments'
  | 'secrets'
  | 'domains'
  | 'nginx'
  | 'databases'
  | 'cron'
  | 'backups'
  | 'security'
  | 'telemetry';

export const SITE_TAB_IDS: ReadonlyArray<SiteTabId> = [
  'overview',
  'files',
  'access',
  'deployments',
  'secrets',
  'domains',
  'nginx',
  'databases',
  'cron',
  'backups',
  'security',
  'telemetry',
];

export function isValidSiteTab(value?: string | null): value is SiteTabId {
  return Boolean(value && (SITE_TAB_IDS as ReadonlyArray<string>).includes(value));
}

/**
 * Normalizes query-string tab names, accepting `?tab=logs` as an alias for `'telemetry'`.
 */
export function normalizeSiteTab(value?: string | null): SiteTabId | undefined {
  if (!value) return undefined;
  const trimmed = value.trim().toLowerCase();
  if (trimmed === 'logs') return 'telemetry';
  return isValidSiteTab(trimmed) ? trimmed : undefined;
}
