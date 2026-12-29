import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight, Box, Globe, Search, Sparkles } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import { matchesActiveScope, useScope } from '../../lib/scope';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { AppDetailPage } from './AppDetailPage';

export interface AppsPageProps {
  onNavigateToWizard?: () => void;
  onSelectApp?: (appId: string) => void;
  initialAppId?: string | null;
}

export function AppsPage({
  onNavigateToWizard,
  onSelectApp,
  initialAppId = null,
}: AppsPageProps) {
  const { activeScope, effectiveScope, zones, subzones } = useScope();
  const [selectedAppId, setSelectedAppId] = useState<string | null>(initialAppId);
  const [searchQuery, setSearchQuery] = useState('');

  const appsQuery = useQuery({
    queryKey: queryKeys.apps.all,
    queryFn: () => api.apps.listApps(),
  });

  const scopedApps = useMemo(() => {
    const all = appsQuery.data ?? [];
    return all.filter((app) => matchesActiveScope(activeScope, effectiveScope, app));
  }, [appsQuery.data, activeScope, effectiveScope]);

  const filteredApps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return scopedApps;
    return scopedApps.filter(
      (app) =>
        app.name.toLowerCase().includes(q) ||
        app.slug.toLowerCase().includes(q) ||
        app.provider_id.toLowerCase().includes(q) ||
        (app.primary_domain?.toLowerCase().includes(q) ?? false),
    );
  }, [scopedApps, searchQuery]);

  const zoneNames = useMemo(() => new Map(zones.map((z) => [z.id, z.name])), [zones]);
  const subzoneNames = useMemo(() => new Map(subzones.map((s) => [s.id, s.name])), [subzones]);

  const handleOpenApp = (appId: string) => {
    if (onSelectApp) {
      onSelectApp(appId);
    } else {
      setSelectedAppId(appId);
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
      <AppDetailPage
        appId={selectedAppId}
        onBack={() => setSelectedAppId(null)}
        onSelectApp={(nextId) => setSelectedAppId(nextId)}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-50">Applications</h2>
          <p className="mt-1 text-sm text-slate-400">
            Workloads strictly scoped to your active Zone / Subzone selection.
          </p>
        </div>

        <button
          type="button"
          onClick={handleCreateWizard}
          className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 transition-colors hover:bg-sky-400"
        >
          <Sparkles className="h-4 w-4" aria-hidden="true" />
          Create Application
        </button>
      </div>

      <ErrorBanner error={appsQuery.error} />

      {/* Search & Scope Summary */}
      <div className="flex flex-wrap items-center justify-between gap-3">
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
            className="w-full rounded-lg border border-slate-700 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="font-mono text-xs text-slate-400">
          {filteredApps.length} visible app{filteredApps.length === 1 ? '' : 's'} in active scope
        </div>
      </div>

      {/* App Inventory */}
      {appsQuery.isLoading ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
          Loading applications…
        </div>
      ) : filteredApps.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/50 p-10 text-center">
          <Box className="mx-auto h-8 w-8 text-slate-600" aria-hidden="true" />
          <p className="mt-3 text-sm font-medium text-slate-300">
            No applications match the active scope.
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Switch your Zone/Subzone scope above or launch the 10-Step Creation Wizard to deploy a
            new app.
          </p>
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filteredApps.map((app) => {
            const zoneLabel = zoneNames.get(app.zone_id) ?? app.zone_id;
            const subzoneLabel = app.subzone_id
              ? (subzoneNames.get(app.subzone_id) ?? app.subzone_id)
              : null;

            return (
              <article
                key={app.id}
                className="flex flex-col justify-between rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 transition-colors hover:border-slate-700"
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <h3 className="text-base font-semibold text-slate-100">{app.name}</h3>
                      <div className="font-mono text-xs text-slate-400">{app.slug}</div>
                    </div>
                    <StatusBadge status={app.status} />
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-sky-300">
                      {app.provider_id}
                      {app.runtime_version ? ` ${app.runtime_version}` : ''}
                    </span>
                    <span className="rounded bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                      {subzoneLabel ? `${zoneLabel} / ${subzoneLabel}` : zoneLabel}
                    </span>
                    {app.staging_of_app_id && (
                      <StatusBadge status="provisioning" label="Staging" />
                    )}
                  </div>

                  {app.primary_domain && (
                    <div className="flex items-center gap-1.5 font-mono text-xs text-slate-300">
                      <Globe className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                      <span className="truncate">{app.primary_domain}</span>
                    </div>
                  )}

                  <div className="font-mono text-[11px] text-slate-500">
                    {app.resources.cpu_millicores}m CPU · {app.resources.memory_mb} MB RAM ·{' '}
                    {app.resources.disk_gb} GB Disk
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between border-t border-slate-800/80 pt-3">
                  <span className="font-mono text-[11px] text-slate-500">
                    {app.active_release_id ? `Release ${app.active_release_id}` : 'No release yet'}
                  </span>
                  <button
                    type="button"
                    onClick={() => handleOpenApp(app.id)}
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
      )}
    </div>
  );
}
