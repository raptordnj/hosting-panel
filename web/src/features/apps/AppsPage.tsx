import { lazy, Suspense, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowRight,
  Box,
  ExternalLink,
  FolderOpen,
  Globe,
  LayoutGrid,
  List,
  Search,
  Sparkles,
  Terminal,
} from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import { matchesActiveScope, useScope } from '../../lib/scope';
import type { ProviderID } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, EmptyState, SkeletonCard } from '../../components/ui';
import type { SiteTabId } from './siteTabs';

const LazyAppDetailPage = lazy(() =>
  import('./AppDetailPage').then((m) => ({ default: m.AppDetailPage })),
);

export interface AppsPageProps {
  onNavigateToWizard?: () => void;
  onSelectApp?: (appId: string, tab?: SiteTabId) => void;
  initialAppId?: string | null;
}

const RUNTIME_TONES: Record<string, string> = {
  php: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
  nodejs: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  python: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  go: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  dotnet: 'border-violet-500/30 bg-violet-500/10 text-violet-300',
  static: 'border-teal-500/30 bg-teal-500/10 text-teal-300',
  proxy: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
};

export function AppsPage({
  onNavigateToWizard,
  onSelectApp,
  initialAppId = null,
}: AppsPageProps) {
  const { activeScope, effectiveScope, zones, subzones } = useScope();
  const [selectedAppId, setSelectedAppId] = useState<string | null>(initialAppId);
  const [selectedTab, setSelectedTab] = useState<SiteTabId>('overview');
  const [searchQuery, setSearchQuery] = useState('');
  const [providerFilter, setProviderFilter] = useState<ProviderID | 'all'>('all');
  const [viewMode, setViewMode] = useState<'cards' | 'table'>('cards');

  const appsQuery = useQuery({
    queryKey: queryKeys.apps.all,
    queryFn: () => api.apps.listApps(),
  });

  const scopedApps = useMemo(() => {
    const all = appsQuery.data ?? [];
    return all.filter((app) => matchesActiveScope(activeScope, effectiveScope, app));
  }, [appsQuery.data, activeScope, effectiveScope]);

  const activeProviders = useMemo(() => {
    const set = new Set<ProviderID>();
    for (const app of scopedApps) {
      set.add(app.provider_id);
    }
    return Array.from(set);
  }, [scopedApps]);

  const filteredApps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scopedApps.filter((app) => {
      if (providerFilter !== 'all' && app.provider_id !== providerFilter) return false;
      if (!q) return true;
      return (
        app.name.toLowerCase().includes(q) ||
        app.slug.toLowerCase().includes(q) ||
        app.provider_id.toLowerCase().includes(q) ||
        (app.primary_domain?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [scopedApps, searchQuery, providerFilter]);

  const zoneNames = useMemo(() => new Map(zones.map((z) => [z.id, z.name])), [zones]);
  const subzoneNames = useMemo(() => new Map(subzones.map((s) => [s.id, s.name])), [subzones]);

  const stats = useMemo(() => {
    const active = scopedApps.filter((a) => a.status === 'active').length;
    const staging = scopedApps.filter((a) => Boolean(a.staging_of_app_id)).length;
    const totalMemMb = scopedApps.reduce((sum, a) => sum + (a.resources?.memory_mb ?? 0), 0);
    return { total: scopedApps.length, active, staging, totalMemMb };
  }, [scopedApps]);

  const handleOpenApp = (appId: string, tab?: SiteTabId) => {
    if (onSelectApp) {
      if (tab && tab !== 'overview') {
        onSelectApp(appId, tab);
      } else {
        onSelectApp(appId);
      }
    } else {
      setSelectedAppId(appId);
      setSelectedTab(tab ?? 'overview');
    }
  };

  const handleCreateWizard = () => {
    if (onNavigateToWizard) {
      onNavigateToWizard();
      return;
    }
    if (window.location.pathname !== '/wizard') {
      window.history.pushState(null, '', '/wizard');
      window.dispatchEvent(new PopStateEvent('popstate'));
    }
  };

  if (selectedAppId && !onSelectApp) {
    return (
      <Suspense fallback={<SkeletonCard rows={4} />}>
        <LazyAppDetailPage
          appId={selectedAppId}
          initialTab={selectedTab}
          onBack={() => setSelectedAppId(null)}
          onSelectApp={(nextId) => {
            setSelectedAppId(nextId);
            setSelectedTab('overview');
          }}
        />
      </Suspense>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-50">
            Sites &amp; Applications
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Workloads strictly scoped to your active Zone / Subzone selection.
          </p>
        </div>

        <Button
          variant="primary"
          size="md"
          leftIcon={<Sparkles className="h-4 w-4" aria-hidden="true" />}
          onClick={handleCreateWizard}
        >
          Create Application
        </Button>
      </div>

      {/* Fleet Summary Strip */}
      <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4">
          <div className="text-xs text-slate-400">Total Sites in Scope</div>
          <div className="hp-num mt-1 font-mono text-2xl font-semibold text-slate-50">
            {stats.total}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4">
          <div className="text-xs text-slate-400">Running / Active</div>
          <div className="hp-num mt-1 font-mono text-2xl font-semibold text-emerald-300">
            {stats.active}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4">
          <div className="text-xs text-slate-400">Staging Clones</div>
          <div className="hp-num mt-1 font-mono text-2xl font-semibold text-sky-300">
            {stats.staging}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4">
          <div className="text-xs text-slate-400">Reserved Memory</div>
          <div className="hp-num mt-1 font-mono text-2xl font-semibold text-slate-50">
            {(stats.totalMemMb / 1024).toFixed(1)} GiB
          </div>
        </div>
      </div>

      <ErrorBanner error={appsQuery.error} />

      {/* Search, Runtime Chips & Layout Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[240px] flex-1 sm:max-w-sm">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Filter applications"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search apps by name, domain, runtime…"
              className="w-full rounded-lg border border-slate-700/80 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          {activeProviders.length > 1 && (
            <div className="flex flex-wrap items-center gap-1">
              <button
                type="button"
                onClick={() => setProviderFilter('all')}
                className={`rounded-lg px-2.5 py-1.5 font-mono text-xs transition-colors ${
                  providerFilter === 'all'
                    ? 'bg-sky-500/15 text-sky-300 ring-1 ring-inset ring-sky-500/35'
                    : 'border border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                }`}
              >
                All
              </button>
              {activeProviders.map((prov) => (
                <button
                  key={prov}
                  type="button"
                  onClick={() => setProviderFilter(prov)}
                  className={`rounded-lg px-2.5 py-1.5 font-mono text-xs transition-colors ${
                    providerFilter === prov
                      ? 'bg-sky-500/15 text-sky-300 ring-1 ring-inset ring-sky-500/35'
                      : 'border border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {prov}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="flex items-center gap-3">
          <div className="hp-num font-mono text-xs text-slate-400">
            {filteredApps.length} visible app{filteredApps.length === 1 ? '' : 's'} in active scope
          </div>
          <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5">
            <button
              type="button"
              onClick={() => setViewMode('cards')}
              aria-pressed={viewMode === 'cards'}
              aria-label="Card view"
              className={`rounded-md p-1.5 ${
                viewMode === 'cards' ? 'bg-slate-800 text-sky-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <LayoutGrid className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={() => setViewMode('table')}
              aria-pressed={viewMode === 'table'}
              aria-label="Table view"
              className={`rounded-md p-1.5 ${
                viewMode === 'table' ? 'bg-slate-800 text-sky-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <List className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      </div>

      {/* App Inventory */}
      {appsQuery.isLoading ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          <SkeletonCard rows={3} />
          <SkeletonCard rows={3} />
          <SkeletonCard rows={3} />
        </div>
      ) : filteredApps.length === 0 ? (
        <EmptyState
          icon={<Box className="h-5 w-5" aria-hidden="true" />}
          title="No applications match the active scope."
          description="Switch your Zone/Subzone scope above or launch the 10-Step Creation Wizard to deploy a new app."
          action={
            <Button
              variant="primary"
              size="sm"
              leftIcon={<Sparkles className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={handleCreateWizard}
            >
              Launch Creation Wizard
            </Button>
          }
        />
      ) : viewMode === 'cards' ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filteredApps.map((app) => {
            const zoneLabel = zoneNames.get(app.zone_id) ?? app.zone_id;
            const subzoneLabel = app.subzone_id
              ? (subzoneNames.get(app.subzone_id) ?? app.subzone_id)
              : null;
            const runtimeTone =
              RUNTIME_TONES[app.provider_id] ?? 'border-slate-700 bg-slate-800 text-slate-300';

            return (
              <article
                key={app.id}
                className="flex flex-col justify-between rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm transition-all hover:border-slate-700"
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h3 className="truncate text-base font-semibold text-slate-100">{app.name}</h3>
                      <div className="truncate font-mono text-xs text-slate-400">{app.slug}</div>
                    </div>
                    <StatusBadge status={app.status} />
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span
                      className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${runtimeTone}`}
                    >
                      {app.provider_id}
                      {app.runtime_version ? ` ${app.runtime_version}` : ''}
                    </span>
                    <span className="rounded-md bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                      {subzoneLabel ? `${zoneLabel} / ${subzoneLabel}` : zoneLabel}
                    </span>
                    {app.port && (
                      <span className="hp-num rounded-md border border-slate-800 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                        :{app.port}
                      </span>
                    )}
                    {app.staging_of_app_id && (
                      <StatusBadge status="provisioning" label="Staging" />
                    )}
                  </div>

                  {app.primary_domain && (
                    <a
                      href={`http://${app.primary_domain}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex max-w-full items-center gap-1.5 font-mono text-xs text-sky-400 transition-colors hover:text-sky-300 hover:underline"
                    >
                      <Globe className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span className="truncate">{app.primary_domain}</span>
                      <ExternalLink className="h-3 w-3 shrink-0 opacity-75" aria-hidden="true" />
                    </a>
                  )}

                  <div className="hp-num font-mono text-[11px] text-slate-500">
                    {app.resources.cpu_millicores}m CPU · {app.resources.memory_mb} MB RAM ·{' '}
                    {app.resources.disk_gb} GB Disk
                  </div>
                </div>

                <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3">
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => handleOpenApp(app.id, 'files')}
                      title="Open File Manager"
                      className="inline-flex items-center gap-1 rounded-md border border-slate-800 bg-slate-950/70 px-2 py-1 text-[11px] text-slate-300 hover:border-slate-700 hover:bg-slate-800"
                    >
                      <FolderOpen className="h-3 w-3 text-sky-400" aria-hidden="true" />
                      Files
                    </button>
                    <button
                      type="button"
                      onClick={() => handleOpenApp(app.id, 'access')}
                      title="SSH & FTP Access"
                      className="inline-flex items-center gap-1 rounded-md border border-slate-800 bg-slate-950/70 px-2 py-1 text-[11px] text-slate-300 hover:border-slate-700 hover:bg-slate-800"
                    >
                      <Terminal className="h-3 w-3 text-indigo-400" aria-hidden="true" />
                      SSH
                    </button>
                  </div>

                  <button
                    type="button"
                    onClick={() => handleOpenApp(app.id, 'overview')}
                    className="inline-flex items-center gap-1 text-xs font-semibold text-sky-400 transition-colors hover:text-sky-300"
                  >
                    Manage App
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      ) : (
        <div className="overflow-x-auto rounded-2xl border border-slate-800/90 bg-slate-900/75 p-4 shadow-sm">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="pb-2.5 pr-3">Site</th>
                <th className="pb-2.5 pr-3">Domain</th>
                <th className="pb-2.5 pr-3">Runtime</th>
                <th className="pb-2.5 pr-3">Status</th>
                <th className="pb-2.5 pr-3">Resources</th>
                <th className="pb-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredApps.map((app) => (
                <tr key={app.id} className="hover:bg-slate-800/30">
                  <td className="py-3 pr-3">
                    <div className="font-semibold text-slate-100">{app.name}</div>
                    <div className="font-mono text-[11px] text-slate-500">{app.slug}</div>
                  </td>
                  <td className="py-3 pr-3">
                    {app.primary_domain ? (
                      <a
                        href={`http://${app.primary_domain}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 font-mono text-sky-400 hover:underline"
                      >
                        {app.primary_domain}
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>
                  <td className="py-3 pr-3 font-mono text-slate-300">
                    {app.provider_id}
                    {app.runtime_version ? ` ${app.runtime_version}` : ''}
                  </td>
                  <td className="py-3 pr-3">
                    <StatusBadge status={app.status} />
                  </td>
                  <td className="hp-num py-3 pr-3 font-mono text-slate-400">
                    {app.resources.cpu_millicores}m · {app.resources.memory_mb} MB ·{' '}
                    {app.resources.disk_gb} GB
                  </td>
                  <td className="py-3 text-right">
                    <button
                      type="button"
                      onClick={() => handleOpenApp(app.id, 'overview')}
                      className="inline-flex items-center gap-1 text-xs font-semibold text-sky-400 hover:text-sky-300"
                    >
                      Manage App
                      <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
