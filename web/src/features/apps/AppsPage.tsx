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
  Plus,
  Search,
  Terminal,
} from 'lucide-react';
import { api } from '../../lib/api';
import { formatCPU, formatMemory } from '../../lib/formatters';
import { queryKeys } from '../../lib/queryClient';
import { matchesActiveScope, useScope } from '../../lib/scope';
import type { ProviderID } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, Card, EmptyState, SkeletonCard } from '../../components/ui';
import { formatRuntimeLabel, formatRuntimeName, type SiteTabId } from './siteTabs';

const LazyAppDetailPage = lazy(() =>
  import('./AppDetailPage').then((m) => ({ default: m.AppDetailPage })),
);

export interface AppsPageProps {
  onNavigateToWizard?: () => void;
  onSelectApp?: (appId: string, tab?: SiteTabId) => void;
  initialAppId?: string | null;
}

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
  const [viewMode, setViewMode] = useState<'table' | 'cards'>('table');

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
        formatRuntimeLabel(app.provider_id, app.runtime_version).toLowerCase().includes(q) ||
        (app.primary_domain?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [scopedApps, searchQuery, providerFilter]);

  const zoneNames = useMemo(() => new Map(zones.map((z) => [z.id, z.name])), [zones]);
  const subzoneNames = useMemo(() => new Map(subzones.map((s) => [s.id, s.name])), [subzones]);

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
      {/* Quiet Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Sites
          </h2>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Manage hosted sites, domains, and deployments in your active scope.
          </p>
        </div>

        <Button
          variant="primary"
          size="md"
          leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
          onClick={handleCreateWizard}
        >
          New Site
        </Button>
      </div>

      <ErrorBanner error={appsQuery.error} />

      {/* Clean Search, Calm Runtime Filter Pills & Layout Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative min-w-[240px] flex-1 sm:max-w-sm">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--hp-text-muted)]"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Filter applications"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search sites by name, domain, or runtime…"
              className="h-9 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] pl-9 pr-3 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
            />
          </div>

          {activeProviders.length > 1 && (
            <div
              role="group"
              aria-label="Filter by runtime"
              className="flex flex-wrap items-center gap-1.5"
            >
              <button
                type="button"
                onClick={() => setProviderFilter('all')}
                aria-pressed={providerFilter === 'all'}
                className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors ${
                  providerFilter === 'all'
                    ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)] ring-1 ring-inset ring-[var(--hp-accent-border)]'
                    : 'border border-[var(--hp-border)] bg-[var(--hp-surface)] text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
                }`}
              >
                All
              </button>
              {activeProviders.map((prov) => (
                <button
                  key={prov}
                  type="button"
                  onClick={() => setProviderFilter(prov)}
                  aria-pressed={providerFilter === prov}
                  className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors ${
                    providerFilter === prov
                      ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)] ring-1 ring-inset ring-[var(--hp-accent-border)]'
                      : 'border border-[var(--hp-border)] bg-[var(--hp-surface)] text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
                  }`}
                >
                  {formatRuntimeName(prov)}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="flex items-center gap-3">
          <div className="hp-num text-xs text-[var(--hp-text-secondary)]">
            {filteredApps.length} site{filteredApps.length === 1 ? '' : 's'}
          </div>
          <div
            role="group"
            aria-label="Sites layout"
            className="inline-flex rounded-lg border border-[var(--hp-border)] bg-[var(--hp-subtle)] p-0.5"
          >
            <button
              type="button"
              onClick={() => setViewMode('table')}
              aria-pressed={viewMode === 'table'}
              aria-label="Table view"
              className={`rounded-md p-1.5 transition-colors ${
                viewMode === 'table'
                  ? 'bg-[var(--hp-surface)] text-[var(--hp-text-strong)] shadow-[var(--hp-shadow-xs)]'
                  : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
              }`}
            >
              <List className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={() => setViewMode('cards')}
              aria-pressed={viewMode === 'cards'}
              aria-label="Card view"
              className={`rounded-md p-1.5 transition-colors ${
                viewMode === 'cards'
                  ? 'bg-[var(--hp-surface)] text-[var(--hp-text-strong)] shadow-[var(--hp-shadow-xs)]'
                  : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
              }`}
            >
              <LayoutGrid className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      </div>

      {/* Site Inventory */}
      {appsQuery.isLoading ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          <SkeletonCard rows={3} />
          <SkeletonCard rows={3} />
          <SkeletonCard rows={3} />
        </div>
      ) : filteredApps.length === 0 ? (
        <EmptyState
          icon={<Box className="h-5 w-5" aria-hidden="true" />}
          title="No sites match the active scope."
          description="Adjust your search or scope filter, or create a new site to get started."
          action={
            <Button
              variant="primary"
              size="sm"
              leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={handleCreateWizard}
            >
              New Site
            </Button>
          }
        />
      ) : viewMode === 'table' ? (
        <Card padded={false}>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-xs font-medium text-[var(--hp-text-secondary)]">
                  <th className="py-3 pl-5 pr-4 font-medium sm:pl-6">Site</th>
                  <th className="py-3 pr-4 font-medium">Domain</th>
                  <th className="py-3 pr-4 font-medium">Runtime</th>
                  <th className="py-3 pr-4 font-medium">Status</th>
                  <th className="hidden py-3 pr-4 font-medium lg:table-cell">Resources</th>
                  <th className="py-3 pl-4 pr-5 text-right font-medium sm:pr-6">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--hp-border)]">
                {filteredApps.map((app) => {
                  const zoneLabel = zoneNames.get(app.zone_id) ?? app.zone_id;
                  const subzoneLabel = app.subzone_id
                    ? (subzoneNames.get(app.subzone_id) ?? app.subzone_id)
                    : null;
                  return (
                    <tr
                      key={app.id}
                      className="transition-colors hover:bg-[var(--hp-elevated)]"
                    >
                      <td className="py-3.5 pl-5 pr-4 sm:pl-6">
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => handleOpenApp(app.id, 'overview')}
                            className="text-left text-sm font-semibold text-[var(--hp-text-strong)] transition-colors hover:text-[var(--hp-accent-text)]"
                          >
                            {app.name}
                          </button>
                          {app.staging_of_app_id && (
                            <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--hp-text-secondary)]">
                              Staging
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
                          <span className="font-mono">{app.slug}</span>
                          <span> · </span>
                          <span>{subzoneLabel ? `${zoneLabel} / ${subzoneLabel}` : zoneLabel}</span>
                        </div>
                      </td>

                      <td className="py-3.5 pr-4">
                        {app.primary_domain ? (
                          <a
                            href={`http://${app.primary_domain}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex max-w-[220px] items-center gap-1.5 font-mono text-xs text-[var(--hp-text-secondary)] transition-colors hover:text-[var(--hp-accent-text)] hover:underline"
                          >
                            <Globe className="h-3 w-3 shrink-0 opacity-75" aria-hidden="true" />
                            <span className="truncate">{app.primary_domain}</span>
                            <ExternalLink className="h-2.5 w-2.5 shrink-0 opacity-60" aria-hidden="true" />
                          </a>
                        ) : (
                          <span className="text-xs text-[var(--hp-text-muted)]">—</span>
                        )}
                      </td>

                      <td className="py-3.5 pr-4">
                        <span className="inline-flex items-center whitespace-nowrap rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                          {formatRuntimeLabel(app.provider_id, app.runtime_version)}
                        </span>
                      </td>

                      <td className="py-3.5 pr-4">
                        <StatusBadge status={app.status} />
                      </td>

                      <td className="hp-num hidden whitespace-nowrap py-3.5 pr-4 text-xs text-[var(--hp-text-secondary)] lg:table-cell">
                        {formatCPU(app.resources.cpu_millicores)} ·{' '}
                        {formatMemory(app.resources.memory_mb)} · {app.resources.disk_gb} GB
                      </td>

                      <td className="whitespace-nowrap py-3.5 pl-4 pr-5 text-right sm:pr-6">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <Button
                            variant="ghost"
                            size="xs"
                            aria-label={`Files for ${app.name}`}
                            leftIcon={<FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => handleOpenApp(app.id, 'files')}
                          >
                            Files
                          </Button>
                          <Button
                            variant="ghost"
                            size="xs"
                            aria-label={`Terminal for ${app.name}`}
                            leftIcon={<Terminal className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => handleOpenApp(app.id, 'access')}
                          >
                            Terminal
                          </Button>
                          <Button
                            variant="secondary"
                            size="xs"
                            rightIcon={<ArrowRight className="h-3 w-3" aria-hidden="true" />}
                            onClick={() => handleOpenApp(app.id, 'overview')}
                          >
                            Manage
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filteredApps.map((app) => {
            const zoneLabel = zoneNames.get(app.zone_id) ?? app.zone_id;
            const subzoneLabel = app.subzone_id
              ? (subzoneNames.get(app.subzone_id) ?? app.subzone_id)
              : null;

            return (
              <Card key={app.id} interactive className="flex flex-col justify-between">
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <button
                        type="button"
                        onClick={() => handleOpenApp(app.id, 'overview')}
                        className="truncate text-left text-base font-semibold text-[var(--hp-text-strong)] hover:text-[var(--hp-accent-text)]"
                      >
                        {app.name}
                      </button>
                      <div className="mt-0.5 truncate font-mono text-xs text-[var(--hp-text-secondary)]">
                        {app.slug}
                      </div>
                    </div>
                    <StatusBadge status={app.status} />
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                      {formatRuntimeLabel(app.provider_id, app.runtime_version)}
                    </span>
                    <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2 py-0.5 text-xs text-[var(--hp-text-secondary)]">
                      {subzoneLabel ? `${zoneLabel} / ${subzoneLabel}` : zoneLabel}
                    </span>
                    {app.staging_of_app_id && (
                      <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                        Staging
                      </span>
                    )}
                  </div>

                  {app.primary_domain && (
                    <a
                      href={`http://${app.primary_domain}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex max-w-full items-center gap-1.5 font-mono text-xs text-[var(--hp-text-secondary)] transition-colors hover:text-[var(--hp-accent-text)] hover:underline"
                    >
                      <Globe className="h-3.5 w-3.5 shrink-0 opacity-75" aria-hidden="true" />
                      <span className="truncate">{app.primary_domain}</span>
                      <ExternalLink className="h-3 w-3 shrink-0 opacity-60" aria-hidden="true" />
                    </a>
                  )}

                  <div className="hp-num text-xs text-[var(--hp-text-secondary)]">
                    {formatCPU(app.resources.cpu_millicores)} ·{' '}
                    {formatMemory(app.resources.memory_mb)} · {app.resources.disk_gb} GB disk
                  </div>
                </div>

                <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-[var(--hp-border)] pt-3.5">
                  <div className="flex items-center gap-1">
                    <Button
                      variant="ghost"
                      size="xs"
                      leftIcon={<FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => handleOpenApp(app.id, 'files')}
                    >
                      Files
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      leftIcon={<Terminal className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => handleOpenApp(app.id, 'access')}
                    >
                      Terminal
                    </Button>
                  </div>

                  <Button
                    variant="secondary"
                    size="xs"
                    rightIcon={<ArrowRight className="h-3 w-3" aria-hidden="true" />}
                    onClick={() => handleOpenApp(app.id, 'overview')}
                  >
                    Manage
                  </Button>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
