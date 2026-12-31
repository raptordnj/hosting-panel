import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  Eye,
  Plus,
  Power,
  Puzzle,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { useUIManifest, type AddonView } from '../../core/extensions';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  EmptyState,
  SkeletonCard,
  useToast,
} from '../../components/ui';
import {
  addonsApi,
  addonsQueryKeys,
  formatAddonTier,
  isAddonDegradedOrIsolated,
  isAddonEnabled,
  isAddonExternal,
  resolveAddonHealthBadge,
  useDisableAddonMutation,
  useEnableAddonMutation,
  useUninstallAddonMutation,
} from './addonsApi';
import { AddonCapabilitiesDrawer } from './AddonCapabilitiesDrawer';
import { AddonInstallDrawer } from './AddonInstallDrawer';

type AddonFilterChip = 'all' | 'built_in' | 'external' | 'degraded';

export interface AddonsPageProps {
  onNavigatePath?: (path: string) => void;
}

function summarizeCapabilities(addon: AddonView): string {
  const caps = addon.capabilities ?? {};
  const parts: string[] = [];
  if (caps.routes?.length) parts.push(`${caps.routes.length} route${caps.routes.length === 1 ? '' : 's'}`);
  if (caps.ui_slots?.length) parts.push(`${caps.ui_slots.length} UI slot${caps.ui_slots.length === 1 ? '' : 's'}`);
  if (caps.hooks?.length) parts.push(`${caps.hooks.length} hook${caps.hooks.length === 1 ? '' : 's'}`);
  if (caps.workflows?.length) parts.push(`${caps.workflows.length} workflow${caps.workflows.length === 1 ? '' : 's'}`);
  if (caps.db_schema) parts.push(caps.db_schema);
  return parts.length > 0 ? parts.join(' · ') : 'No elevated capabilities';
}

/**
 * Calm CloudPanel / Plesk style Addons Manager (`Server -> Addons`).
 * Displays lifecycle controls, fault-isolation breaker states, Safe-Mode banner,
 * capability inspection drawer, and signed bundle installation instructions.
 */
export function AddonsPage({ onNavigatePath: _onNavigatePath }: AddonsPageProps = {}) {
  const toast = useToast();
  const { manifest } = useUIManifest();

  const [filter, setFilter] = useState<AddonFilterChip>('all');
  const [search, setSearch] = useState('');
  const [selectedAddonId, setSelectedAddonId] = useState<string | null>(null);
  const [installDrawerOpen, setInstallDrawerOpen] = useState(false);
  const [mutatingAddonId, setMutatingAddonId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);

  const addonsQuery = useQuery({
    queryKey: addonsQueryKeys.all,
    queryFn: () => addonsApi.list(),
    staleTime: 0,
  });

  const enableMutation = useEnableAddonMutation({
    onSuccess: (updated) => {
      setActionError(null);
      setMutatingAddonId(null);
      toast.success('Addon enabled', `${updated.name} is now active.`);
    },
    onError: (err) => {
      setActionError(err);
      setMutatingAddonId(null);
    },
  });

  const disableMutation = useDisableAddonMutation({
    onSuccess: (updated) => {
      setActionError(null);
      setMutatingAddonId(null);
      toast.info('Addon disabled', `${updated.name} has been stopped and detached.`);
    },
    onError: (err) => {
      setActionError(err);
      setMutatingAddonId(null);
    },
  });

  const uninstallMutation = useUninstallAddonMutation({
    onSuccess: (removedId) => {
      setActionError(null);
      setMutatingAddonId(null);
      if (selectedAddonId === removedId) {
        setSelectedAddonId(null);
      }
      toast.success('Addon uninstalled', `${removedId} was removed from the registry.`);
    },
    onError: (err) => {
      setActionError(err);
      setMutatingAddonId(null);
    },
  });

  const addons = useMemo(() => addonsQuery.data?.addons ?? [], [addonsQuery.data]);
  const safeMode = Boolean(manifest.safe_mode || addonsQuery.data?.safe_mode);

  const summary = useMemo(() => {
    let enabled = 0;
    let healthy = 0;
    let degradedOrIsolated = 0;
    let builtIn = 0;
    let external = 0;

    for (const addon of addons) {
      if (addon.tier === 'built_in') builtIn += 1;
      if (isAddonExternal(addon)) external += 1;

      const badge = resolveAddonHealthBadge(addon);
      if (isAddonEnabled(addon)) {
        enabled += 1;
      }
      if (badge.kind === 'healthy') {
        healthy += 1;
      } else if (badge.kind === 'degraded' || badge.kind === 'isolated') {
        degradedOrIsolated += 1;
      }
    }

    return {
      total: addons.length,
      enabled,
      healthy,
      degradedOrIsolated,
      builtIn,
      external,
    };
  }, [addons]);

  const filteredAddons = useMemo(() => {
    const q = search.trim().toLowerCase();
    return addons.filter((addon) => {
      if (filter === 'built_in' && addon.tier !== 'built_in') return false;
      if (filter === 'external' && !isAddonExternal(addon)) return false;
      if (filter === 'degraded' && !isAddonDegradedOrIsolated(addon)) return false;

      if (!q) return true;
      return (
        addon.name.toLowerCase().includes(q) ||
        addon.id.toLowerCase().includes(q) ||
        (addon.description ?? '').toLowerCase().includes(q) ||
        formatAddonTier(addon.tier).toLowerCase().includes(q)
      );
    });
  }, [addons, filter, search]);

  const selectedAddon = useMemo(
    () => (selectedAddonId ? addons.find((a) => a.id === selectedAddonId) ?? null : null),
    [addons, selectedAddonId],
  );

  const handleToggleAddon = (addon: AddonView) => {
    setActionError(null);
    setMutatingAddonId(addon.id);
    if (isAddonEnabled(addon)) {
      disableMutation.mutate(addon.id);
    } else {
      enableMutation.mutate(addon.id);
    }
  };

  const handleUninstallAddon = (addon: AddonView) => {
    setActionError(null);
    setMutatingAddonId(addon.id);
    uninstallMutation.mutate(addon.id);
  };

  const filterChips: ReadonlyArray<{ id: AddonFilterChip; label: string; count: number }> = [
    { id: 'all', label: 'All', count: summary.total },
    { id: 'built_in', label: 'Built-in', count: summary.builtIn },
    { id: 'external', label: 'External', count: summary.external },
    { id: 'degraded', label: 'Degraded', count: summary.degradedOrIsolated },
  ];

  const isMutatingAny =
    enableMutation.isPending || disableMutation.isPending || uninstallMutation.isPending;

  return (
    <div className="space-y-6">
      {/* Calm Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="text-xs font-medium text-[var(--hp-text-secondary)]">Server Extensions</p>
          <h2 className="mt-1 text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Addons
          </h2>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Manage built-in and isolated external extensions, health probes, and declared
            capabilities.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            leftIcon={
              <RefreshCw
                className={`h-3.5 w-3.5 ${addonsQuery.isFetching ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
            }
            onClick={() => void addonsQuery.refetch()}
          >
            Refresh
          </Button>
          <Button
            variant="primary"
            size="sm"
            leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => setInstallDrawerOpen(true)}
          >
            Install Addon
          </Button>
        </div>
      </div>

      {/* Safe-Mode Banner (only rendered when safe_mode === true) */}
      {safeMode && (
        <div
          role="status"
          aria-label="Safe mode active"
          data-testid="safe-mode-banner"
          className="flex flex-wrap items-start gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3.5"
        >
          <ShieldAlert
            className="mt-0.5 h-4 w-4 shrink-0 text-amber-500"
            aria-hidden="true"
          />
          <div className="min-w-0 space-y-0.5">
            <p className="text-sm font-semibold text-[var(--hp-text-strong)]">
              Safe Mode Active — Non-Core Addons Suspended
            </p>
            <p className="text-xs leading-relaxed text-[var(--hp-text-secondary)]">
              The control plane booted with{' '}
              <code className="rounded bg-[var(--hp-surface)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--hp-text-strong)]">
                PANEL_SAFE_MODE=true
              </code>
              . Only core built-in addons are started; previously enabled external addons remain
              preserved for normal restart.
            </p>
          </div>
        </div>
      )}

      <ErrorBanner error={addonsQuery.error ?? actionError} />

      {/* Calm 4-Column Summary Strip */}
      <section
        aria-label="Addons Summary"
        className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <Card padded={false} className="p-5">
          <div className="text-xs font-medium text-[var(--hp-text-secondary)]">Total Addons</div>
          <div className="hp-num mt-2 text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            {summary.total}
          </div>
          <div className="mt-2 text-xs text-[var(--hp-text-secondary)]">
            {summary.builtIn} built-in · {summary.external} external
          </div>
        </Card>

        <Card padded={false} className="p-5">
          <div className="text-xs font-medium text-[var(--hp-text-secondary)]">Enabled</div>
          <div className="hp-num mt-2 flex items-baseline gap-1.5 text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            <span>{summary.enabled}</span>
            <span className="text-sm font-normal text-[var(--hp-text-muted)]">
              / {summary.total}
            </span>
          </div>
          <div className="mt-2 text-xs text-[var(--hp-text-secondary)]">
            Active lifecycle extensions
          </div>
        </Card>

        <Card padded={false} className="p-5">
          <div className="text-xs font-medium text-[var(--hp-text-secondary)]">Healthy</div>
          <div className="mt-2 flex items-center gap-2">
            <span className="h-2.5 w-2.5 shrink-0 rounded-full bg-emerald-500" aria-hidden="true" />
            <span className="hp-num text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
              {summary.healthy}
            </span>
          </div>
          <div className="mt-2 text-xs text-[var(--hp-text-secondary)]">
            Passing health &amp; breaker probes
          </div>
        </Card>

        <Card padded={false} className="p-5">
          <div className="text-xs font-medium text-[var(--hp-text-secondary)]">
            Degraded / Isolated
          </div>
          <div className="mt-2 flex items-center gap-2">
            <span
              className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                summary.degradedOrIsolated > 0 ? 'bg-amber-500' : 'bg-emerald-500'
              }`}
              aria-hidden="true"
            />
            <span className="hp-num text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
              {summary.degradedOrIsolated}
            </span>
          </div>
          <div className="mt-2 text-xs text-[var(--hp-text-secondary)]">
            {summary.degradedOrIsolated > 0
              ? 'Fault-isolated by circuit breaker'
              : 'No fault-isolated addons'}
          </div>
        </Card>
      </section>

      {/* Filter Bar + Addons List */}
      <Card padded={false}>
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--hp-border)] px-5 py-4 sm:px-6">
          {/* Filter Chips */}
          <div
            role="group"
            aria-label="Filter addons"
            className="flex flex-wrap items-center gap-1.5"
          >
            {filterChips.map((chip) => {
              const active = filter === chip.id;
              return (
                <button
                  key={chip.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilter(chip.id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
                    active
                      ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                      : 'border-[var(--hp-border)] bg-[var(--hp-surface)] text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
                  }`}
                >
                  <span>{chip.label}</span>
                  <span className="hp-num rounded-full bg-[var(--hp-subtle)] px-1.5 py-0.5 text-[10px] leading-none text-[var(--hp-text-secondary)]">
                    {chip.count}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Search Input */}
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--hp-text-muted)]"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Search addons"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search addons…"
              className="h-8 w-56 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] pl-8 pr-3 text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)] sm:w-64"
            />
          </div>
        </div>

        {/* Addon Rows */}
        {addonsQuery.isLoading ? (
          <div className="grid gap-4 p-5 sm:p-6 md:grid-cols-2">
            <SkeletonCard rows={3} />
            <SkeletonCard rows={3} />
          </div>
        ) : filteredAddons.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={<Puzzle className="h-5 w-5" aria-hidden="true" />}
              title={
                addons.length === 0
                  ? 'No addons registered'
                  : 'No addons match the current filter'
              }
              description={
                addons.length === 0
                  ? 'Install a signed Tier-2 addon bundle or enable built-in extensions to extend Hosting Panel.'
                  : 'Try clearing the search query or switching to the All filter.'
              }
              action={
                addons.length === 0 ? (
                  <Button
                    variant="primary"
                    size="sm"
                    leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => setInstallDrawerOpen(true)}
                  >
                    Install Addon
                  </Button>
                ) : (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      setFilter('all');
                      setSearch('');
                    }}
                  >
                    Reset Filters
                  </Button>
                )
              }
            />
          </div>
        ) : (
          <ul
            aria-label="Installed addons"
            className="divide-y divide-[var(--hp-border)]"
          >
            {filteredAddons.map((addon) => {
              const healthBadge = resolveAddonHealthBadge(addon);
              const enabled = isAddonEnabled(addon);
              const isRowMutating = isMutatingAny && mutatingAddonId === addon.id;
              const tierLabel = formatAddonTier(addon.tier);
              const breakerAlert =
                addon.breaker?.state === 'ISOLATED' || addon.breaker?.state === 'DEGRADED';

              return (
                <li
                  key={addon.id}
                  data-testid={`addon-row-${addon.id}`}
                  className="flex flex-col justify-between gap-4 px-5 py-4 transition-colors hover:bg-[var(--hp-elevated)]/70 sm:flex-row sm:items-center sm:px-6"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[15px] font-semibold tracking-tight text-[var(--hp-text-strong)]">
                        {addon.name}
                      </span>
                      <span className="hp-num rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--hp-text-secondary)]">
                        v{addon.version}
                      </span>
                      <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2 py-0.5 text-[11px] font-medium text-[var(--hp-text-secondary)]">
                        {tierLabel}
                      </span>
                      {addon.core && (
                        <span className="rounded-md border border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] px-2 py-0.5 text-[11px] font-medium text-[var(--hp-accent-text)]">
                          Core
                        </span>
                      )}
                      <StatusBadge
                        status={healthBadge.statusTone}
                        label={healthBadge.label}
                      />
                      {breakerAlert && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-amber-300">
                          <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                          {addon.breaker.state}
                        </span>
                      )}
                    </div>

                    {addon.description && (
                      <p className="text-xs leading-relaxed text-[var(--hp-text-secondary)]">
                        {addon.description}
                      </p>
                    )}

                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-[var(--hp-text-muted)]">
                      <code className="font-mono text-[var(--hp-text-secondary)]">
                        {addon.id}
                      </code>
                      <span aria-hidden="true">·</span>
                      <span>{summarizeCapabilities(addon)}</span>
                    </div>

                    {addon.last_error && (
                      <p className="truncate font-mono text-[11px] text-rose-400">
                        Last error: {addon.last_error}
                      </p>
                    )}
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <Button
                      variant={enabled ? 'secondary' : 'primary'}
                      size="xs"
                      loading={isRowMutating}
                      disabled={isMutatingAny && !isRowMutating}
                      aria-label={
                        enabled ? `Disable ${addon.name}` : `Enable ${addon.name}`
                      }
                      leftIcon={<Power className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => handleToggleAddon(addon)}
                    >
                      {enabled ? 'Disable' : 'Enable'}
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      aria-label={`Details for ${addon.name}`}
                      leftIcon={<Eye className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => setSelectedAddonId(addon.id)}
                    >
                      Details
                    </Button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </Card>

      {/* Slide-Over Capabilities & Telemetry Drawer */}
      <AddonCapabilitiesDrawer
        addon={selectedAddon}
        open={Boolean(selectedAddon)}
        onClose={() => setSelectedAddonId(null)}
        onToggleEnable={handleToggleAddon}
        onUninstall={handleUninstallAddon}
        isToggling={
          Boolean(selectedAddon) &&
          mutatingAddonId === selectedAddon?.id &&
          (enableMutation.isPending || disableMutation.isPending)
        }
        isUninstalling={
          Boolean(selectedAddon) &&
          mutatingAddonId === selectedAddon?.id &&
          uninstallMutation.isPending
        }
        actionError={actionError}
      />

      {/* Slide-Over Signed Addon Install Drawer */}
      <AddonInstallDrawer
        open={installDrawerOpen}
        onClose={() => setInstallDrawerOpen(false)}
      />
    </div>
  );
}

export default AddonsPage;
