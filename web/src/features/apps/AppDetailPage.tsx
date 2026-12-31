import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  Archive,
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  Clock,
  Database,
  ExternalLink,
  FolderOpen,
  GitBranch,
  Globe,
  History,
  Info,
  KeyRound,
  LayoutGrid,
  MoreHorizontal,
  Rocket,
  RotateCcw,
  Shield,
  Square,
  Terminal,
  Zap,
} from 'lucide-react';
import { api } from '../../lib/api';
import {
  formatCPU,
  formatMemory,
  formatMigrationPolicy,
  formatRelativeDate,
} from '../../lib/formatters';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { ProcessAction } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  CardHeader,
  Drawer,
  SkeletonCard,
  Tabs,
  useToast,
  type TabItem,
} from '../../components/ui';
import { LiveLogViewer } from '../observability/LiveLogViewer';
import { MetricsChartsCard } from '../observability/MetricsChartsCard';
import { DeploymentsPanel } from './DeploymentsPanel';
import { ProcessControlCard } from './ProcessControlCard';
import { SecretsEditorCard } from './SecretsEditorCard';
import {
  SiteAccessTab,
  SiteBackupsTab,
  SiteCronTab,
  SiteDatabasesTab,
  SiteDomainsTab,
  SiteFilesTab,
  SiteNginxTab,
  SiteSecurityTab,
} from './SiteModuleTabs';
import { StagingPanel } from './StagingPanel';
import {
  AddonErrorBoundary,
  resolveAddonIcon,
  SlotContributionContent,
  useSlotContributions,
} from '../../core/extensions';
import {
  formatRuntimeLabel,
  isAddonSiteTab,
  isValidSiteTab,
  makeAddonSiteTabId,
  normalizeSiteTab,
  resolveSiteTabSelection,
  type AddonSiteTabId,
  type CanonicalSiteTabId,
  type DataSubTabId,
  type DeploymentsSubTabId,
  type DomainsSubTabId,
  type SecuritySubTabId,
  type SiteDeckTabId,
  type SiteTabId,
} from './siteTabs';

export {
  isAddonSiteTab,
  isValidSiteTab,
  makeAddonSiteTabId,
  normalizeSiteTab,
  resolveSiteTabSelection,
  type AddonSiteTabId,
  type CanonicalSiteTabId,
  type SiteDeckTabId,
  type SiteTabId,
};

export const SITE_TABS: ReadonlyArray<TabItem<CanonicalSiteTabId>> = [
  { id: 'overview', label: 'Overview', icon: LayoutGrid },
  { id: 'files', label: 'Files', icon: FolderOpen },
  { id: 'access', label: 'SSH & FTP', icon: Terminal },
  { id: 'deployments', label: 'Deployments', icon: History },
  { id: 'domains', label: 'Domains & Web', icon: Globe },
  { id: 'data', label: 'Data & Automation', icon: Database },
  { id: 'security', label: 'Security & Logs', icon: Shield },
];

const DEPLOYMENTS_SUB_TABS: ReadonlyArray<TabItem<DeploymentsSubTabId>> = [
  { id: 'releases', label: 'Releases & Rollback', icon: History },
  { id: 'secrets', label: 'Env & Secrets', icon: KeyRound },
  { id: 'staging', label: 'Staging', icon: GitBranch },
];

const DOMAINS_SUB_TABS: ReadonlyArray<TabItem<DomainsSubTabId>> = [
  { id: 'domains', label: 'Domains & SSL', icon: Globe },
  { id: 'nginx', label: 'Nginx & Cache', icon: Zap },
];

const DATA_SUB_TABS: ReadonlyArray<TabItem<DataSubTabId>> = [
  { id: 'databases', label: 'Databases', icon: Database },
  { id: 'backups', label: 'Backups', icon: Archive },
  { id: 'cron', label: 'Cron Jobs', icon: Clock },
];

const SECURITY_SUB_TABS: ReadonlyArray<TabItem<SecuritySubTabId>> = [
  { id: 'telemetry', label: 'Logs & Metrics', icon: Activity },
  { id: 'security', label: 'Site Security', icon: Shield },
];

export interface AppDetailPageProps {
  appId: string;
  initialTab?: SiteDeckTabId;
  onTabChange?: (tab: SiteDeckTabId) => void;
  onBack?: () => void;
  onSelectApp?: (appId: string) => void;
}

export function AppDetailPage({
  appId,
  initialTab = 'overview',
  onTabChange,
  onBack,
  onSelectApp,
}: AppDetailPageProps) {
  const toast = useToast();
  const addonTabContributions = useSlotContributions('site_deck.tabs');
  const initialSelection = resolveSiteTabSelection(initialTab);

  const [activeTab, setActiveTab] = useState<CanonicalSiteTabId>(initialSelection.tab);
  const [activeAddonTabId, setActiveAddonTabId] = useState<AddonSiteTabId | null>(() =>
    isAddonSiteTab(initialTab) ? initialTab : null,
  );
  const [deploymentsSubTab, setDeploymentsSubTab] = useState<DeploymentsSubTabId>(
    initialSelection.tab === 'deployments' && initialSelection.subTab
      ? (initialSelection.subTab as DeploymentsSubTabId)
      : 'releases',
  );
  const [domainsSubTab, setDomainsSubTab] = useState<DomainsSubTabId>(
    initialSelection.tab === 'domains' && initialSelection.subTab
      ? (initialSelection.subTab as DomainsSubTabId)
      : 'domains',
  );
  const [dataSubTab, setDataSubTab] = useState<DataSubTabId>(
    initialSelection.tab === 'data' && initialSelection.subTab
      ? (initialSelection.subTab as DataSubTabId)
      : 'databases',
  );
  const [securitySubTab, setSecuritySubTab] = useState<SecuritySubTabId>(
    initialSelection.tab === 'security' && initialSelection.subTab
      ? (initialSelection.subTab as SecuritySubTabId)
      : 'telemetry',
  );

  const [menuOpen, setMenuOpen] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [limitsExpanded, setLimitsExpanded] = useState(false);
  const [pendingHeaderAction, setPendingHeaderAction] = useState<ProcessAction | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (isAddonSiteTab(initialTab)) {
      setActiveAddonTabId(initialTab);
      return;
    }
    setActiveAddonTabId(null);
    const resolved = resolveSiteTabSelection(initialTab);
    setActiveTab(resolved.tab);
    if (resolved.tab === 'deployments' && resolved.subTab) {
      setDeploymentsSubTab(resolved.subTab as DeploymentsSubTabId);
    } else if (resolved.tab === 'domains' && resolved.subTab) {
      setDomainsSubTab(resolved.subTab as DomainsSubTabId);
    } else if (resolved.tab === 'data' && resolved.subTab) {
      setDataSubTab(resolved.subTab as DataSubTabId);
    } else if (resolved.tab === 'security' && resolved.subTab) {
      setSecuritySubTab(resolved.subTab as SecuritySubTabId);
    }
  }, [appId, initialTab]);

  useEffect(() => {
    if (!menuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuOpen(false);
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [menuOpen]);

  const navigateToTarget = (target: SiteTabId) => {
    setActiveAddonTabId(null);
    const resolved = resolveSiteTabSelection(target);
    setActiveTab(resolved.tab);
    if (resolved.tab === 'deployments' && resolved.subTab) {
      setDeploymentsSubTab(resolved.subTab as DeploymentsSubTabId);
    } else if (resolved.tab === 'domains' && resolved.subTab) {
      setDomainsSubTab(resolved.subTab as DomainsSubTabId);
    } else if (resolved.tab === 'data' && resolved.subTab) {
      setDataSubTab(resolved.subTab as DataSubTabId);
    } else if (resolved.tab === 'security' && resolved.subTab) {
      setSecuritySubTab(resolved.subTab as SecuritySubTabId);
    }
    onTabChange?.(target);
  };

  const addonTabsById = useMemo(
    () =>
      new Map(
        addonTabContributions.map((contrib) => [
          makeAddonSiteTabId(contrib.addon_id ?? 'ext', contrib.id),
          contrib,
        ]),
      ),
    [addonTabContributions],
  );

  const deckTabItems = useMemo<ReadonlyArray<TabItem<string>>>(() => {
    if (addonTabContributions.length === 0) {
      return SITE_TABS;
    }
    return [
      ...SITE_TABS,
      ...addonTabContributions.map((contrib) => ({
        id: makeAddonSiteTabId(contrib.addon_id ?? 'ext', contrib.id),
        label: contrib.title,
        icon: resolveAddonIcon(contrib.icon),
      })),
    ];
  }, [addonTabContributions]);

  const activeAddonContribution =
    activeAddonTabId ? (addonTabsById.get(activeAddonTabId) ?? null) : null;
  const displayedActiveTab: string = activeAddonContribution ? activeAddonTabId! : activeTab;

  const handleTopTabChange = (next: string) => {
    if (isAddonSiteTab(next)) {
      setActiveAddonTabId(next);
      onTabChange?.(next);
      return;
    }
    navigateToTarget(next as CanonicalSiteTabId);
  };

  const handleDeploymentsSubTabChange = (next: DeploymentsSubTabId) => {
    setDeploymentsSubTab(next);
    onTabChange?.(next === 'releases' ? 'deployments' : next);
  };

  const handleDomainsSubTabChange = (next: DomainsSubTabId) => {
    setDomainsSubTab(next);
    onTabChange?.(next);
  };

  const handleDataSubTabChange = (next: DataSubTabId) => {
    setDataSubTab(next);
    onTabChange?.(next);
  };

  const handleSecuritySubTabChange = (next: SecuritySubTabId) => {
    setSecuritySubTab(next);
    onTabChange?.(next);
  };

  const appQuery = useQuery({
    queryKey: queryKeys.apps.detail(appId),
    queryFn: () => api.apps.getApp(appId),
    enabled: Boolean(appId),
  });

  const allAppsQuery = useQuery({
    queryKey: queryKeys.apps.all,
    queryFn: () => api.apps.listApps(),
  });

  const headerProcessMutation = useApiMutation({
    mutationFn: (action: ProcessAction) => api.observability.triggerProcessAction(appId, action),
    invalidateKeys: [
      queryKeys.observability.processStatus(appId),
      queryKeys.apps.detail(appId),
      queryKeys.apps.all,
    ],
    onSuccess: (_data, action) => {
      setPendingHeaderAction(null);
      toast.success(action === 'restart' ? 'Site restarted' : 'Site stopped');
    },
    onError: () => {
      setPendingHeaderAction(null);
    },
  });

  const triggerHeaderProcess = (action: ProcessAction) => {
    setMenuOpen(false);
    setPendingHeaderAction(action);
    headerProcessMutation.mutate(action);
  };

  const app = appQuery.data;

  const stagingClones = useMemo(() => {
    if (!app || app.staging_of_app_id) return [];
    return (allAppsQuery.data ?? []).filter((candidate) => candidate.staging_of_app_id === app.id);
  }, [allAppsQuery.data, app]);

  if (appQuery.isLoading && !app) {
    return (
      <div className="space-y-4">
        <SkeletonCard rows={2} />
        <div className="grid gap-4 lg:grid-cols-2">
          <SkeletonCard rows={4} />
          <SkeletonCard rows={4} />
        </div>
      </div>
    );
  }

  if (appQuery.error || !app) {
    return (
      <div className="space-y-4">
        {onBack && (
          <Button
            variant="secondary"
            size="xs"
            leftIcon={<ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={onBack}
          >
            Sites
          </Button>
        )}
        <ErrorBanner error={appQuery.error ?? 'Site not found.'} />
      </div>
    );
  }

  const runtimeLabel = formatRuntimeLabel(app.provider_id, app.runtime_version);
  const cpuLabel = formatCPU(app.resources.cpu_millicores);
  const memoryLabel = formatMemory(app.resources.memory_mb);
  const migrationLabel = formatMigrationPolicy(app.migration_policy);

  return (
    <div className="space-y-5">
      {/* Single-Row Calm Header (~68px) */}
      <section
        aria-label="Site header"
        className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] px-4 py-3 shadow-[var(--hp-shadow-card)] sm:px-5"
      >
        <div className="flex min-w-0 flex-wrap items-center gap-2.5">
          {onBack && (
            <>
              <button
                type="button"
                onClick={onBack}
                className="inline-flex items-center gap-1 rounded-md px-1.5 py-1 text-xs font-medium text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
              >
                <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                Sites
              </button>
              <span className="h-4 w-px bg-[var(--hp-border-strong)]" aria-hidden="true" />
            </>
          )}

          <h2 className="truncate text-lg font-semibold tracking-tight text-[var(--hp-text-strong)]">
            {app.name}
          </h2>

          <StatusBadge status={app.status} />

          {app.staging_of_app_id && (
            <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
              Staging
            </span>
          )}

          {app.primary_domain && (
            <a
              href={`http://${app.primary_domain}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex max-w-[240px] items-center gap-1 font-mono text-xs text-[var(--hp-text-secondary)] transition-colors hover:text-[var(--hp-accent-text)] hover:underline"
            >
              <Globe className="h-3.5 w-3.5 shrink-0 opacity-75" aria-hidden="true" />
              <span className="truncate">{app.primary_domain}</span>
              <ExternalLink className="h-3 w-3 shrink-0 opacity-60" aria-hidden="true" />
            </a>
          )}

          <span className="inline-flex items-center whitespace-nowrap rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
            {runtimeLabel}
          </span>
        </div>

        {/* Primary Deploy + Restart + Overflow Menu */}
        <div className="flex shrink-0 items-center gap-2">
          <Button
            variant="primary"
            size="sm"
            leftIcon={<Rocket className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => navigateToTarget('deployments')}
          >
            Deploy
          </Button>

          <Button
            variant="secondary"
            size="sm"
            loading={headerProcessMutation.isPending && pendingHeaderAction === 'restart'}
            disabled={headerProcessMutation.isPending}
            leftIcon={<RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => triggerHeaderProcess('restart')}
          >
            Restart
          </Button>

          <div ref={menuRef} className="relative">
            <Button
              variant="secondary"
              size="sm"
              aria-label="More site actions"
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen((open) => !open)}
              className="px-2"
            >
              <MoreHorizontal className="h-4 w-4" aria-hidden="true" />
            </Button>

            {menuOpen && (
              <div
                role="menu"
                aria-label="Site actions"
                className="hp-animate-slide-up absolute right-0 z-30 mt-1.5 w-52 rounded-xl border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] p-1.5 shadow-[var(--hp-shadow-overlay)]"
              >
                <button
                  type="button"
                  role="menuitem"
                  disabled={headerProcessMutation.isPending}
                  onClick={() => triggerHeaderProcess('stop')}
                  className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium text-rose-400 transition-colors hover:bg-rose-500/10 disabled:opacity-50"
                >
                  <Square className="h-3.5 w-3.5" aria-hidden="true" />
                  Stop Site
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMenuOpen(false);
                    navigateToTarget('telemetry');
                  }}
                  className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium text-[var(--hp-text)] transition-colors hover:bg-[var(--hp-subtle)]"
                >
                  <Activity className="h-3.5 w-3.5 text-[var(--hp-text-secondary)]" aria-hidden="true" />
                  View Logs
                </button>
                <div className="my-1 border-t border-[var(--hp-border)]" role="separator" />
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMenuOpen(false);
                    setDetailsOpen(true);
                  }}
                  className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium text-[var(--hp-text)] transition-colors hover:bg-[var(--hp-subtle)]"
                >
                  <Info className="h-3.5 w-3.5 text-[var(--hp-text-secondary)]" aria-hidden="true" />
                  Site Details &amp; Limits
                </button>
              </div>
            )}
          </div>
        </div>
      </section>

      <ErrorBanner error={headerProcessMutation.error} />

      {/* 7 Spacious, Plain-English Horizontal Tabs + Dynamic `site_deck.tabs` Extension Tabs */}
      <Tabs
        items={deckTabItems}
        activeTab={displayedActiveTab}
        onChange={handleTopTabChange}
        ariaLabel="Site control deck tabs"
      />

      {/* Tab Content Area */}
      <div
        role="tabpanel"
        aria-label={deckTabItems.find((t) => t.id === displayedActiveTab)?.label}
      >
        {activeAddonContribution ? (
          <AddonErrorBoundary
            key={`${app.id}:${activeAddonContribution.addon_id ?? activeAddonContribution.id}:${activeAddonContribution.id}`}
            resetKey={`${app.id}:${activeAddonContribution.addon_id ?? activeAddonContribution.id}:${activeAddonContribution.id}`}
            addonId={activeAddonContribution.addon_id ?? activeAddonContribution.id}
            slotId="site_deck.tabs"
            title={activeAddonContribution.title}
          >
            <SlotContributionContent
              contribution={activeAddonContribution}
              context={{ appId: app.id, app }}
            />
          </AddonErrorBoundary>
        ) : (
          <>
            {activeTab === 'overview' && (
          <div className="space-y-6">
            {/* 4 Calm Quick-Links */}
            <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
              <button
                type="button"
                onClick={() => navigateToTarget('files')}
                className="flex items-center justify-between rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] px-4 py-3.5 text-left shadow-[var(--hp-shadow-card)] transition-colors hover:border-[var(--hp-border-strong)] hover:bg-[var(--hp-elevated)]"
              >
                <div className="min-w-0">
                  <div className="text-sm font-medium text-[var(--hp-text-strong)]">Files</div>
                  <div className="mt-0.5 truncate font-mono text-xs text-[var(--hp-text-secondary)]">
                    /srv/apps/{app.slug}
                  </div>
                </div>
                <FolderOpen
                  className="h-4 w-4 shrink-0 text-[var(--hp-text-secondary)]"
                  aria-hidden="true"
                />
              </button>

              <button
                type="button"
                onClick={() => navigateToTarget('access')}
                className="flex items-center justify-between rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] px-4 py-3.5 text-left shadow-[var(--hp-shadow-card)] transition-colors hover:border-[var(--hp-border-strong)] hover:bg-[var(--hp-elevated)]"
              >
                <div className="min-w-0">
                  <div className="text-sm font-medium text-[var(--hp-text-strong)]">
                    SSH &amp; FTP
                  </div>
                  <div className="mt-0.5 truncate font-mono text-xs text-[var(--hp-text-secondary)]">
                    app-{app.slug}
                  </div>
                </div>
                <Terminal
                  className="h-4 w-4 shrink-0 text-[var(--hp-text-secondary)]"
                  aria-hidden="true"
                />
              </button>

              <button
                type="button"
                onClick={() => navigateToTarget('deployments')}
                className="flex items-center justify-between rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] px-4 py-3.5 text-left shadow-[var(--hp-shadow-card)] transition-colors hover:border-[var(--hp-border-strong)] hover:bg-[var(--hp-elevated)]"
              >
                <div className="min-w-0">
                  <div className="text-sm font-medium text-[var(--hp-text-strong)]">
                    Active Release
                  </div>
                  <div className="hp-num mt-0.5 truncate font-mono text-xs text-[var(--hp-text-secondary)]">
                    {app.active_release_id || 'Pending initial deploy'}
                  </div>
                </div>
                <History
                  className="h-4 w-4 shrink-0 text-[var(--hp-text-secondary)]"
                  aria-hidden="true"
                />
              </button>

              <button
                type="button"
                onClick={() => navigateToTarget('telemetry')}
                className="flex items-center justify-between rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] px-4 py-3.5 text-left shadow-[var(--hp-shadow-card)] transition-colors hover:border-[var(--hp-border-strong)] hover:bg-[var(--hp-elevated)]"
              >
                <div className="min-w-0">
                  <div className="text-sm font-medium text-[var(--hp-text-strong)]">
                    Logs &amp; Security
                  </div>
                  <div className="mt-0.5 truncate text-xs text-[var(--hp-text-secondary)]">
                    Live telemetry · IP rules
                  </div>
                </div>
                <Activity
                  className="h-4 w-4 shrink-0 text-[var(--hp-text-secondary)]"
                  aria-hidden="true"
                />
              </button>
            </div>

            <div className="grid gap-6 lg:grid-cols-12">
              <div className="lg:col-span-7">
                <ProcessControlCard key={`proc-${app.id}`} appId={app.id} />
              </div>

              <div className="space-y-5 lg:col-span-5">
                {/* Active Release Summary Card */}
                <Card>
                  <CardHeader
                    icon={
                      <History
                        className="h-4 w-4 text-[var(--hp-text-secondary)]"
                        aria-hidden="true"
                      />
                    }
                    title="Active Release"
                    description="Current deployment state and environment shortcuts."
                  />

                  <dl className="mt-4 divide-y divide-[var(--hp-border)] text-xs">
                    <div className="flex items-center justify-between py-2.5">
                      <dt className="text-[var(--hp-text-secondary)]">Release ID</dt>
                      <dd className="hp-num font-mono font-medium text-[var(--hp-text-strong)]">
                        {app.active_release_id || 'Not deployed yet'}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between py-2.5">
                      <dt className="text-[var(--hp-text-secondary)]">Runtime</dt>
                      <dd className="font-medium text-[var(--hp-text-strong)]">{runtimeLabel}</dd>
                    </div>
                    <div className="flex items-center justify-between py-2.5">
                      <dt className="text-[var(--hp-text-secondary)]">Migrations</dt>
                      <dd className="font-medium text-[var(--hp-text-strong)]">{migrationLabel}</dd>
                    </div>
                    <div className="flex items-center justify-between py-2.5">
                      <dt className="text-[var(--hp-text-secondary)]">Updated</dt>
                      <dd className="hp-num text-[var(--hp-text-secondary)]">
                        {formatRelativeDate(app.updated_at)}
                      </dd>
                    </div>
                  </dl>

                  <div className="mt-4 flex flex-wrap gap-2 border-t border-[var(--hp-border)] pt-4">
                    <Button
                      variant="primary"
                      size="xs"
                      leftIcon={<Rocket className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => navigateToTarget('deployments')}
                    >
                      Releases
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      leftIcon={<KeyRound className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => navigateToTarget('secrets')}
                    >
                      Env &amp; Secrets
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      leftIcon={<GitBranch className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => navigateToTarget('staging')}
                    >
                      Staging
                      {stagingClones.length > 0 ? ` (${stagingClones.length})` : ''}
                    </Button>
                  </div>
                </Card>

                {/* Collapsible Resource Limits Summary */}
                <Card padded={false}>
                  <button
                    type="button"
                    aria-expanded={limitsExpanded}
                    onClick={() => setLimitsExpanded((open) => !open)}
                    className="flex w-full items-center justify-between gap-3 px-5 py-4 text-left transition-colors hover:bg-[var(--hp-elevated)]"
                  >
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-[var(--hp-text-strong)]">
                        Resource Limits &amp; Placement
                      </div>
                      <div className="hp-num mt-0.5 text-xs text-[var(--hp-text-secondary)]">
                        {cpuLabel} · {memoryLabel} · {app.resources.disk_gb} GB disk
                      </div>
                    </div>
                    {limitsExpanded ? (
                      <ChevronDown
                        className="h-4 w-4 shrink-0 text-[var(--hp-text-secondary)]"
                        aria-hidden="true"
                      />
                    ) : (
                      <ChevronRight
                        className="h-4 w-4 shrink-0 text-[var(--hp-text-secondary)]"
                        aria-hidden="true"
                      />
                    )}
                  </button>

                  {limitsExpanded && (
                    <div className="border-t border-[var(--hp-border)] px-5 py-4">
                      <dl className="grid grid-cols-2 gap-3 text-xs">
                        <div>
                          <dt className="text-[var(--hp-text-secondary)]">CPU Limit</dt>
                          <dd className="hp-num mt-0.5 font-medium text-[var(--hp-text-strong)]">
                            {cpuLabel}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[var(--hp-text-secondary)]">Memory Limit</dt>
                          <dd className="hp-num mt-0.5 font-medium text-[var(--hp-text-strong)]">
                            {memoryLabel}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[var(--hp-text-secondary)]">Disk Quota</dt>
                          <dd className="hp-num mt-0.5 font-medium text-[var(--hp-text-strong)]">
                            {app.resources.disk_gb} GB
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[var(--hp-text-secondary)]">Listen Port</dt>
                          <dd className="hp-num mt-0.5 font-mono font-medium text-[var(--hp-text-strong)]">
                            {app.port ? `:${app.port}` : 'None'}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[var(--hp-text-secondary)]">Target Node</dt>
                          <dd className="mt-0.5 font-mono font-medium text-[var(--hp-text-strong)]">
                            {app.target_node_id || 'Auto-assigned'}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[var(--hp-text-secondary)]">Migration Policy</dt>
                          <dd className="mt-0.5 font-medium text-[var(--hp-text-strong)]">
                            {migrationLabel}
                          </dd>
                        </div>
                      </dl>

                      <div className="mt-4 border-t border-[var(--hp-border)] pt-3">
                        <button
                          type="button"
                          onClick={() => setDetailsOpen(true)}
                          className="text-xs font-medium text-[var(--hp-accent-text)] hover:underline"
                        >
                          Open Site Details &amp; Limits →
                        </button>
                      </div>
                    </div>
                  )}
                </Card>
              </div>
            </div>
          </div>
        )}

        {activeTab === 'files' && <SiteFilesTab app={app} />}
        {activeTab === 'access' && <SiteAccessTab app={app} />}

        {activeTab === 'deployments' && (
          <div className="space-y-5">
            <Tabs
              variant="segmented"
              items={DEPLOYMENTS_SUB_TABS}
              activeTab={deploymentsSubTab}
              onChange={handleDeploymentsSubTabChange}
              ariaLabel="Deployment sections"
            />
            {deploymentsSubTab === 'releases' && (
              <DeploymentsPanel key={`deploys-${app.id}`} app={app} />
            )}
            {deploymentsSubTab === 'secrets' && (
              <div className="max-w-4xl">
                <SecretsEditorCard key={`secrets-${app.id}`} appId={app.id} />
              </div>
            )}
            {deploymentsSubTab === 'staging' && (
              <div className="max-w-3xl">
                <StagingPanel
                  key={`staging-${app.id}`}
                  app={app}
                  stagingClones={stagingClones}
                  onStagingCreated={(created) => onSelectApp?.(created.id)}
                />
              </div>
            )}
          </div>
        )}

        {activeTab === 'domains' && (
          <div className="space-y-5">
            <Tabs
              variant="segmented"
              items={DOMAINS_SUB_TABS}
              activeTab={domainsSubTab}
              onChange={handleDomainsSubTabChange}
              ariaLabel="Domains and web sections"
            />
            {domainsSubTab === 'domains' && <SiteDomainsTab app={app} />}
            {domainsSubTab === 'nginx' && <SiteNginxTab app={app} />}
          </div>
        )}

        {activeTab === 'data' && (
          <div className="space-y-5">
            <Tabs
              variant="segmented"
              items={DATA_SUB_TABS}
              activeTab={dataSubTab}
              onChange={handleDataSubTabChange}
              ariaLabel="Data and automation sections"
            />
            {dataSubTab === 'databases' && <SiteDatabasesTab app={app} />}
            {dataSubTab === 'backups' && <SiteBackupsTab app={app} />}
            {dataSubTab === 'cron' && <SiteCronTab app={app} />}
          </div>
        )}

        {activeTab === 'security' && (
          <div className="space-y-5">
            <Tabs
              variant="segmented"
              items={SECURITY_SUB_TABS}
              activeTab={securitySubTab}
              onChange={handleSecuritySubTabChange}
              ariaLabel="Security and logs sections"
            />
            {securitySubTab === 'telemetry' && (
              <div className="space-y-6">
                <MetricsChartsCard key={`metrics-${app.id}`} appId={app.id} />
                <LiveLogViewer key={`logs-${app.id}`} appId={app.id} />
              </div>
            )}
            {securitySubTab === 'security' && <SiteSecurityTab app={app} />}
          </div>
        )}
          </>
        )}
      </div>

      {/* Site Details & Limits Drawer */}
      <Drawer
        open={detailsOpen}
        onClose={() => setDetailsOpen(false)}
        title="Site Details & Limits"
        description={`Resource allocation, placement, and runtime configuration for ${app.name}.`}
      >
        <div className="space-y-6">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
              Compute &amp; Storage Limits
            </h3>
            <dl className="mt-3 grid grid-cols-2 gap-3">
              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <dt className="text-xs text-[var(--hp-text-secondary)]">CPU Limit</dt>
                <dd className="hp-num mt-1 text-base font-semibold text-[var(--hp-text-strong)]">
                  {cpuLabel}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <dt className="text-xs text-[var(--hp-text-secondary)]">Memory Limit</dt>
                <dd className="hp-num mt-1 text-base font-semibold text-[var(--hp-text-strong)]">
                  {memoryLabel}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <dt className="text-xs text-[var(--hp-text-secondary)]">Disk Quota</dt>
                <dd className="hp-num mt-1 text-base font-semibold text-[var(--hp-text-strong)]">
                  {app.resources.disk_gb} GB
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <dt className="text-xs text-[var(--hp-text-secondary)]">Max Tasks</dt>
                <dd className="hp-num mt-1 text-base font-semibold text-[var(--hp-text-strong)]">
                  {app.resources.tasks_max}
                </dd>
              </div>
            </dl>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
              Runtime &amp; Placement
            </h3>
            <dl className="mt-3 divide-y divide-[var(--hp-border)] rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] px-4 text-xs">
              <div className="flex items-center justify-between py-3">
                <dt className="text-[var(--hp-text-secondary)]">Runtime</dt>
                <dd className="font-medium text-[var(--hp-text-strong)]">{runtimeLabel}</dd>
              </div>
              <div className="flex items-center justify-between py-3">
                <dt className="text-[var(--hp-text-secondary)]">Listen Port</dt>
                <dd className="hp-num font-mono font-medium text-[var(--hp-text-strong)]">
                  {app.port ? `:${app.port}` : 'None'}
                </dd>
              </div>
              <div className="flex items-center justify-between py-3">
                <dt className="text-[var(--hp-text-secondary)]">Target Node</dt>
                <dd className="font-mono font-medium text-[var(--hp-text-strong)]">
                  {app.target_node_id || 'Auto-assigned'}
                </dd>
              </div>
              <div className="flex items-center justify-between py-3">
                <dt className="text-[var(--hp-text-secondary)]">Migration Policy</dt>
                <dd className="font-medium text-[var(--hp-text-strong)]">{migrationLabel}</dd>
              </div>
            </dl>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
              Identity
            </h3>
            <dl className="mt-3 divide-y divide-[var(--hp-border)] rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] px-4 text-xs">
              <div className="flex items-center justify-between py-3">
                <dt className="text-[var(--hp-text-secondary)]">Slug</dt>
                <dd className="font-mono font-medium text-[var(--hp-text-strong)]">{app.slug}</dd>
              </div>
              <div className="flex items-center justify-between py-3">
                <dt className="text-[var(--hp-text-secondary)]">Primary Domain</dt>
                <dd className="font-mono font-medium text-[var(--hp-text-strong)]">
                  {app.primary_domain || 'Not configured'}
                </dd>
              </div>
              <div className="flex items-center justify-between py-3">
                <dt className="text-[var(--hp-text-secondary)]">Active Release</dt>
                <dd className="hp-num font-mono font-medium text-[var(--hp-text-strong)]">
                  {app.active_release_id || 'Pending initial deploy'}
                </dd>
              </div>
              <div className="flex items-center justify-between py-3">
                <dt className="text-[var(--hp-text-secondary)]">Created</dt>
                <dd className="hp-num text-[var(--hp-text-secondary)]">
                  {formatRelativeDate(app.created_at)}
                </dd>
              </div>
              <div className="flex items-center justify-between py-3">
                <dt className="text-[var(--hp-text-secondary)]">Last Updated</dt>
                <dd className="hp-num text-[var(--hp-text-secondary)]">
                  {formatRelativeDate(app.updated_at)}
                </dd>
              </div>
            </dl>
          </div>
        </div>
      </Drawer>
    </div>
  );
}

export default AppDetailPage;
