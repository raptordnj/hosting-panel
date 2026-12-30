import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  Archive,
  ArrowLeft,
  Box,
  Clock,
  Database,
  ExternalLink,
  FolderOpen,
  Globe,
  History,
  KeyRound,
  LayoutGrid,
  Rocket,
  Server,
  Shield,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, SkeletonCard, Tabs, type TabItem } from '../../components/ui';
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
import { isValidSiteTab, normalizeSiteTab, type SiteTabId } from './siteTabs';

export { isValidSiteTab, normalizeSiteTab, type SiteTabId };

export const SITE_TABS: ReadonlyArray<TabItem<SiteTabId>> = [
  { id: 'overview', label: 'Overview', icon: LayoutGrid },
  { id: 'files', label: 'File Manager', icon: FolderOpen },
  { id: 'access', label: 'SSH & FTP', icon: Terminal },
  { id: 'deployments', label: 'Deployments', icon: History },
  { id: 'secrets', label: 'Env & Secrets', icon: KeyRound },
  { id: 'domains', label: 'Domains & SSL', icon: Globe },
  { id: 'nginx', label: 'Nginx & Cache', icon: Zap },
  { id: 'databases', label: 'Databases', icon: Database },
  { id: 'cron', label: 'Cron & Workers', icon: Clock },
  { id: 'backups', label: 'Backups', icon: Archive },
  { id: 'security', label: 'Security', icon: Shield },
  { id: 'telemetry', label: 'Logs & Metrics', icon: Activity },
];

export interface AppDetailPageProps {
  appId: string;
  initialTab?: SiteTabId;
  onTabChange?: (tab: SiteTabId) => void;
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
  const [activeTab, setActiveTab] = useState<SiteTabId>(initialTab);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [appId, initialTab]);

  const handleTabChange = (next: SiteTabId) => {
    setActiveTab(next);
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
            Back to Applications
          </Button>
        )}
        <ErrorBanner error={appQuery.error ?? 'Application not found.'} />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Compact Sticky Site Control Deck Header */}
      <div className="sticky top-[57px] z-20 rounded-2xl border border-slate-800/90 bg-slate-900/95 p-4 shadow-sm backdrop-blur">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              {onBack && (
                <button
                  type="button"
                  onClick={onBack}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-950 px-2.5 py-1 text-xs font-medium text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800 hover:text-slate-100"
                >
                  <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  Back
                </button>
              )}
              <div className="flex h-7 w-7 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/10 text-sky-400">
                <Box className="h-4 w-4" aria-hidden="true" />
              </div>
              <h2 className="text-lg font-semibold tracking-tight text-slate-50">{app.name}</h2>
              <StatusBadge status={app.status} />
              {app.staging_of_app_id && <StatusBadge status="provisioning" label="Staging" />}
            </div>

            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 font-mono text-xs text-slate-400">
              <span className="text-slate-300">{app.slug}</span>
              <span className="rounded bg-slate-800/90 px-2 py-0.5 text-[11px] text-sky-300">
                {app.provider_id}
                {app.runtime_version ? ` ${app.runtime_version}` : ''}
              </span>
              {app.primary_domain && (
                <a
                  href={`http://${app.primary_domain}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-sky-400 transition-colors hover:text-sky-300 hover:underline"
                >
                  <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                  {app.primary_domain}
                  <ExternalLink className="h-3 w-3 opacity-80" aria-hidden="true" />
                </a>
              )}
              {app.target_node_id && (
                <span className="inline-flex items-center gap-1">
                  <Server className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                  Node {app.target_node_id}
                </span>
              )}
              <span className="inline-flex items-center gap-1">
                <ShieldCheck className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                Migrations: {app.migration_policy}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Resource Pills */}
            <div className="hp-num flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-slate-300">
              {app.port && (
                <span className="rounded-lg border border-slate-800 bg-slate-950 px-2 py-1 text-sky-300">
                  :{app.port}
                </span>
              )}
              <span className="rounded-lg border border-slate-800 bg-slate-950 px-2 py-1">
                {app.resources.cpu_millicores}m CPU
              </span>
              <span className="rounded-lg border border-slate-800 bg-slate-950 px-2 py-1">
                {app.resources.memory_mb} MB RAM
              </span>
              <span className="rounded-lg border border-slate-800 bg-slate-950 px-2 py-1">
                {app.resources.disk_gb} GB Disk
              </span>
            </div>

            {/* Instant Actions */}
            <div className="flex items-center gap-1.5 border-l border-slate-800 pl-2">
              <Button
                size="xs"
                variant="primary"
                leftIcon={<Rocket className="h-3 w-3" aria-hidden="true" />}
                onClick={() => handleTabChange('deployments')}
              >
                Deploy
              </Button>
              <Button
                size="xs"
                variant="secondary"
                leftIcon={<Activity className="h-3 w-3" aria-hidden="true" />}
                onClick={() => handleTabChange('telemetry')}
              >
                Logs
              </Button>
            </div>
          </div>
        </div>

        {/* 12-Tab Horizontal Control Deck Bar */}
        <div className="mt-3.5 -mb-4">
          <Tabs
            items={SITE_TABS}
            activeTab={activeTab}
            onChange={handleTabChange}
            ariaLabel="Site control deck tabs"
            className="border-b-0"
          />
        </div>
      </div>

      {/* Tab Content Area */}
      <div role="tabpanel" aria-label={SITE_TABS.find((t) => t.id === activeTab)?.label}>
        {activeTab === 'overview' && (
          <div className="space-y-6">
            {/* Quick-Jump Operational Strip */}
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <button
                type="button"
                onClick={() => handleTabChange('files')}
                className="flex items-center justify-between rounded-xl border border-slate-800/90 bg-slate-900/70 px-4 py-3 text-left transition-colors hover:border-sky-500/40 hover:bg-slate-800/50"
              >
                <div>
                  <div className="text-xs font-semibold text-slate-100">File Manager</div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                    /srv/apps/{app.slug}
                  </div>
                </div>
                <FolderOpen className="h-4 w-4 text-sky-400" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() => handleTabChange('access')}
                className="flex items-center justify-between rounded-xl border border-slate-800/90 bg-slate-900/70 px-4 py-3 text-left transition-colors hover:border-indigo-500/40 hover:bg-slate-800/50"
              >
                <div>
                  <div className="text-xs font-semibold text-slate-100">SSH &amp; SFTP</div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                    app-{app.slug}
                  </div>
                </div>
                <Terminal className="h-4 w-4 text-indigo-400" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() => handleTabChange('security')}
                className="flex items-center justify-between rounded-xl border border-slate-800/90 bg-slate-900/70 px-4 py-3 text-left transition-colors hover:border-amber-500/40 hover:bg-slate-800/50"
              >
                <div>
                  <div className="text-xs font-semibold text-slate-100">Site Security</div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                    Basic Auth · IP Rules
                  </div>
                </div>
                <Shield className="h-4 w-4 text-amber-400" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() => handleTabChange('deployments')}
                className="flex items-center justify-between rounded-xl border border-slate-800/90 bg-slate-900/70 px-4 py-3 text-left transition-colors hover:border-emerald-500/40 hover:bg-slate-800/50"
              >
                <div>
                  <div className="text-xs font-semibold text-slate-100">Active Release</div>
                  <div className="hp-num mt-0.5 font-mono text-[11px] text-slate-400">
                    {app.active_release_id || 'Pending initial deploy'}
                  </div>
                </div>
                <History className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              </button>
            </div>

            <div className="grid gap-6 lg:grid-cols-12">
              <div className="lg:col-span-6">
                <ProcessControlCard key={`proc-${app.id}`} appId={app.id} />
              </div>
              <div className="lg:col-span-6">
                <StagingPanel
                  key={`staging-${app.id}`}
                  app={app}
                  stagingClones={stagingClones}
                  onStagingCreated={(created) => onSelectApp?.(created.id)}
                />
              </div>
            </div>
          </div>
        )}

        {activeTab === 'files' && <SiteFilesTab app={app} />}
        {activeTab === 'access' && <SiteAccessTab app={app} />}

        {activeTab === 'deployments' && (
          <div className="space-y-6">
            <DeploymentsPanel key={`deploys-${app.id}`} app={app} />
            <StagingPanel
              key={`deploy-staging-${app.id}`}
              app={app}
              stagingClones={stagingClones}
              onStagingCreated={(created) => onSelectApp?.(created.id)}
            />
          </div>
        )}

        {activeTab === 'secrets' && (
          <div className="max-w-4xl">
            <SecretsEditorCard key={`secrets-${app.id}`} appId={app.id} />
          </div>
        )}

        {activeTab === 'domains' && <SiteDomainsTab app={app} />}
        {activeTab === 'nginx' && <SiteNginxTab app={app} />}
        {activeTab === 'databases' && <SiteDatabasesTab app={app} />}
        {activeTab === 'cron' && <SiteCronTab app={app} />}
        {activeTab === 'backups' && <SiteBackupsTab app={app} />}
        {activeTab === 'security' && <SiteSecurityTab app={app} />}

        {activeTab === 'telemetry' && (
          <div className="space-y-6">
            <MetricsChartsCard key={`metrics-${app.id}`} appId={app.id} />
            <LiveLogViewer key={`logs-${app.id}`} appId={app.id} />
          </div>
        )}
      </div>
    </div>
  );
}

export default AppDetailPage;
