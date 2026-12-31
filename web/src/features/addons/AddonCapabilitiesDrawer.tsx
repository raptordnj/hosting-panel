import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  Cpu,
  Database,
  GitBranch,
  Globe,
  KeyRound,
  LayoutGrid,
  Power,
  Radio,
  Shield,
  Terminal,
  Trash2,
  Workflow,
  Zap,
} from 'lucide-react';
import type { AddonView } from '../../core/extensions';
import { formatMemory, formatRelativeDate } from '../../lib/formatters';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, Drawer } from '../../components/ui';
import {
  addonsApi,
  addonsQueryKeys,
  formatAddonTier,
  formatBytesPerSec,
  isAddonEnabled,
  resolveAddonHealthBadge,
} from './addonsApi';

export interface AddonCapabilitiesDrawerProps {
  addon: AddonView | null;
  open: boolean;
  onClose: () => void;
  onToggleEnable: (addon: AddonView) => void;
  onUninstall: (addon: AddonView) => void;
  isToggling?: boolean;
  isUninstalling?: boolean;
  actionError?: unknown;
}

function CapabilitySection({
  icon: Icon,
  title,
  items,
  emptyLabel = 'None declared',
}: {
  icon: typeof Shield;
  title: string;
  items?: ReadonlyArray<string>;
  emptyLabel?: string;
}) {
  const list = items ?? [];
  return (
    <div className="space-y-2 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)]/60 p-3.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-semibold text-[var(--hp-text-strong)]">
          <Icon className="h-3.5 w-3.5 text-[var(--hp-text-secondary)]" aria-hidden="true" />
          <span>{title}</span>
        </div>
        <span className="hp-num rounded-full bg-[var(--hp-subtle)] px-2 py-0.5 text-[11px] font-medium text-[var(--hp-text-secondary)]">
          {list.length}
        </span>
      </div>

      {list.length === 0 ? (
        <p className="text-xs text-[var(--hp-text-muted)]">{emptyLabel}</p>
      ) : (
        <div className="flex flex-wrap gap-1.5">
          {list.map((entry) => (
            <span
              key={entry}
              className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-surface)] px-2 py-0.5 font-mono text-[11px] text-[var(--hp-text)]"
            >
              {entry}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * Slide-over capabilities & runtime telemetry drawer for an installed addon.
 * Surfaces all declared least-privilege capabilities, circuit-breaker metrics,
 * last error details, and safe two-step uninstall for non-core addons.
 */
export function AddonCapabilitiesDrawer({
  addon,
  open,
  onClose,
  onToggleEnable,
  onUninstall,
  isToggling = false,
  isUninstalling = false,
  actionError,
}: AddonCapabilitiesDrawerProps) {
  const [confirmUninstall, setConfirmUninstall] = useState(false);

  useEffect(() => {
    setConfirmUninstall(false);
  }, [addon?.id, open]);

  // Fetch latest snapshot while open while showing passed AddonView immediately.
  const detailQuery = useQuery({
    queryKey: addonsQueryKeys.detail(addon?.id ?? ''),
    queryFn: () => addonsApi.get(addon!.id),
    enabled: Boolean(open && addon?.id),
    placeholderData: addon ?? undefined,
    staleTime: 0,
    retry: false,
  });

  const resolved = detailQuery.data ?? addon;
  if (!resolved) {
    return null;
  }

  const healthBadge = resolveAddonHealthBadge(resolved);
  const enabled = isAddonEnabled(resolved);
  const caps = resolved.capabilities ?? {};
  const breaker = resolved.breaker;
  const lastError = resolved.last_error || breaker?.last_error || '';

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={resolved.name}
      description={`${resolved.id} · v${resolved.version} · ${formatAddonTier(resolved.tier)}`}
      widthClassName="max-w-xl"
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <Button variant="ghost" size="sm" onClick={onClose}>
            Close
          </Button>
          <Button
            variant={enabled ? 'secondary' : 'primary'}
            size="sm"
            loading={isToggling}
            leftIcon={<Power className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => onToggleEnable(resolved)}
          >
            {enabled ? 'Disable Addon' : 'Enable Addon'}
          </Button>
        </div>
      }
    >
      <div className="space-y-6" data-testid="addon-capabilities-drawer">
        <ErrorBanner error={actionError} />

        {/* Status & Summary Header */}
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge status={healthBadge.statusTone} label={healthBadge.label} />
            <span className="rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2.5 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
              {formatAddonTier(resolved.tier)}
            </span>
            {resolved.core && (
              <span className="rounded-full border border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] px-2.5 py-0.5 text-xs font-medium text-[var(--hp-accent-text)]">
                Core Built-in
              </span>
            )}
            {breaker && (
              <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2.5 py-0.5 font-mono text-[11px] text-[var(--hp-text-secondary)]">
                Breaker: {breaker.state}
              </span>
            )}
          </div>

          {resolved.description && (
            <p className="text-xs leading-relaxed text-[var(--hp-text-secondary)]">
              {resolved.description}
            </p>
          )}

          <dl className="grid grid-cols-2 gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5 text-xs">
            <div>
              <dt className="text-[var(--hp-text-secondary)]">Addon ID</dt>
              <dd className="mt-0.5 font-mono font-medium text-[var(--hp-text-strong)]">
                {resolved.id}
              </dd>
            </div>
            <div>
              <dt className="text-[var(--hp-text-secondary)]">Author</dt>
              <dd className="mt-0.5 font-medium text-[var(--hp-text-strong)]">
                {resolved.author || 'Hosting Panel'}
              </dd>
            </div>
            <div>
              <dt className="text-[var(--hp-text-secondary)]">Installed</dt>
              <dd className="hp-num mt-0.5 text-[var(--hp-text-strong)]">
                {formatRelativeDate(resolved.installed_at)}
              </dd>
            </div>
            <div>
              <dt className="text-[var(--hp-text-secondary)]">Updated</dt>
              <dd className="hp-num mt-0.5 text-[var(--hp-text-strong)]">
                {formatRelativeDate(resolved.updated_at)}
              </dd>
            </div>
          </dl>
        </div>

        {/* Last Error Banner (only when present) */}
        {lastError && (
          <div
            role="status"
            data-testid="addon-last-error"
            className="flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3.5 text-xs"
          >
            <AlertTriangle
              className="mt-0.5 h-4 w-4 shrink-0 text-rose-500"
              aria-hidden="true"
            />
            <div className="min-w-0">
              <div className="font-semibold text-[var(--hp-text-strong)]">Last Error</div>
              <p className="mt-0.5 break-words font-mono text-[11px] leading-relaxed text-[var(--hp-text)]">
                {lastError}
              </p>
            </div>
          </div>
        )}

        {/* Circuit Breaker & Bulkhead Telemetry */}
        {breaker && (
          <section aria-label="Fault Isolation & Circuit Breaker" className="space-y-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
              Fault Isolation &amp; Circuit Breaker
            </h3>
            <dl className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3">
                <dt className="text-[11px] text-[var(--hp-text-secondary)]">Requests</dt>
                <dd className="hp-num mt-1 text-sm font-semibold text-[var(--hp-text-strong)]">
                  {breaker.total_requests}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3">
                <dt className="text-[11px] text-[var(--hp-text-secondary)]">Failures</dt>
                <dd className="hp-num mt-1 text-sm font-semibold text-[var(--hp-text-strong)]">
                  {breaker.total_failures}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3">
                <dt className="text-[11px] text-[var(--hp-text-secondary)]">Panics</dt>
                <dd className="hp-num mt-1 text-sm font-semibold text-[var(--hp-text-strong)]">
                  {breaker.total_panics}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3">
                <dt className="text-[11px] text-[var(--hp-text-secondary)]">Bulkhead</dt>
                <dd className="hp-num mt-1 text-sm font-semibold text-[var(--hp-text-strong)]">
                  {breaker.in_flight} / {breaker.bulkhead_capacity}
                </dd>
              </div>
            </dl>
            {breaker.isolated_until && (
              <p className="hp-num text-xs text-amber-500">
                Isolated until {formatRelativeDate(breaker.isolated_until)} (
                {breaker.consecutive_failures} consecutive failures)
              </p>
            )}
          </section>
        )}

        {/* Dependencies */}
        {resolved.dependencies && resolved.dependencies.length > 0 && (
          <CapabilitySection
            icon={GitBranch}
            title="Dependencies"
            items={resolved.dependencies}
          />
        )}

        {/* Declared Capabilities */}
        <section aria-label="Declared Capabilities" className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
            Declared Capabilities
          </h3>

          {/* DB Schema */}
          <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)]/60 px-3.5 py-2.5 text-xs">
            <span className="flex items-center gap-2 font-semibold text-[var(--hp-text-strong)]">
              <Database className="h-3.5 w-3.5 text-[var(--hp-text-secondary)]" aria-hidden="true" />
              Isolated DB Schema
            </span>
            {caps.db_schema ? (
              <code className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-surface)] px-2 py-0.5 font-mono text-[11px] text-[var(--hp-text-strong)]">
                {caps.db_schema}
              </code>
            ) : (
              <span className="text-[var(--hp-text-muted)]">None</span>
            )}
          </div>

          <CapabilitySection icon={KeyRound} title="Permissions" items={caps.permissions} />
          <CapabilitySection icon={Globe} title="HTTP Routes" items={caps.routes} />
          <CapabilitySection icon={Zap} title="Sync Hooks" items={caps.hooks} />
          <CapabilitySection icon={Radio} title="Async Events" items={caps.events} />
          <CapabilitySection icon={Workflow} title="Workflows" items={caps.workflows} />
          <CapabilitySection icon={Terminal} title="Agent Ops" items={caps.agent_ops} />
          <CapabilitySection icon={LayoutGrid} title="UI Slots" items={caps.ui_slots} />

          {/* Cgroup v2 Limits */}
          <div className="space-y-2 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)]/60 p-3.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-[var(--hp-text-strong)]">
              <Cpu className="h-3.5 w-3.5 text-[var(--hp-text-secondary)]" aria-hidden="true" />
              <span>Linux Cgroup v2 Limits</span>
            </div>
            {caps.cgroup_limits ? (
              <dl className="grid grid-cols-2 gap-2.5 pt-1 text-xs sm:grid-cols-3">
                <div>
                  <dt className="text-[11px] text-[var(--hp-text-secondary)]">CPU Quota</dt>
                  <dd className="hp-num font-mono font-medium text-[var(--hp-text-strong)]">
                    {caps.cgroup_limits.cpu_quota_percent
                      ? `${caps.cgroup_limits.cpu_quota_percent}%`
                      : 'Default'}
                  </dd>
                </div>
                <div>
                  <dt className="text-[11px] text-[var(--hp-text-secondary)]">Memory Max</dt>
                  <dd className="hp-num font-mono font-medium text-[var(--hp-text-strong)]">
                    {caps.cgroup_limits.memory_max_mb
                      ? formatMemory(caps.cgroup_limits.memory_max_mb)
                      : 'Default'}
                  </dd>
                </div>
                <div>
                  <dt className="text-[11px] text-[var(--hp-text-secondary)]">Tasks Max</dt>
                  <dd className="hp-num font-mono font-medium text-[var(--hp-text-strong)]">
                    {caps.cgroup_limits.tasks_max ?? 'Default'}
                  </dd>
                </div>
                <div>
                  <dt className="text-[11px] text-[var(--hp-text-secondary)]">I/O Read Cap</dt>
                  <dd className="hp-num font-mono font-medium text-[var(--hp-text-strong)]">
                    {formatBytesPerSec(caps.cgroup_limits.io_read_bps)}
                  </dd>
                </div>
                <div>
                  <dt className="text-[11px] text-[var(--hp-text-secondary)]">I/O Write Cap</dt>
                  <dd className="hp-num font-mono font-medium text-[var(--hp-text-strong)]">
                    {formatBytesPerSec(caps.cgroup_limits.io_write_bps)}
                  </dd>
                </div>
              </dl>
            ) : (
              <p className="text-xs text-[var(--hp-text-muted)]">
                No explicit cgroup v2 ceilings declared (in-process bulkhead applies).
              </p>
            )}
          </div>
        </section>

        {/* Safe Uninstall Section */}
        <section
          aria-label="Uninstall Addon"
          className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4"
        >
          {resolved.core ? (
            <div className="flex items-start gap-2.5 text-xs text-[var(--hp-text-secondary)]">
              <Shield className="mt-0.5 h-4 w-4 shrink-0 text-[var(--hp-accent)]" aria-hidden="true" />
              <div>
                <div className="font-semibold text-[var(--hp-text-strong)]">Core Built-in Addon</div>
                <p className="mt-0.5 leading-relaxed">
                  Core addons are bundled with the Hosting Panel binary and cannot be uninstalled.
                </p>
              </div>
            </div>
          ) : !confirmUninstall ? (
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-xs font-semibold text-[var(--hp-text-strong)]">
                  Uninstall Addon
                </div>
                <p className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
                  Stops the addon, unregisters hooks and dynamic permissions, and removes it from
                  the registry.
                </p>
              </div>
              <Button
                variant="danger"
                size="xs"
                leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => setConfirmUninstall(true)}
              >
                Uninstall
              </Button>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex items-start gap-2.5 text-xs">
                <AlertTriangle
                  className="mt-0.5 h-4 w-4 shrink-0 text-rose-500"
                  aria-hidden="true"
                />
                <div>
                  <div className="font-semibold text-[var(--hp-text-strong)]">
                    Confirm uninstall of {resolved.name}
                  </div>
                  <p className="mt-0.5 leading-relaxed text-[var(--hp-text-secondary)]">
                    All active routes, UI slots, and sync hooks for{' '}
                    <code className="font-mono text-[var(--hp-text-strong)]">{resolved.id}</code>{' '}
                    will be removed immediately.
                  </p>
                </div>
              </div>
              <div className="flex items-center justify-end gap-2">
                <Button
                  variant="ghost"
                  size="xs"
                  disabled={isUninstalling}
                  onClick={() => setConfirmUninstall(false)}
                >
                  Cancel
                </Button>
                <Button
                  variant="danger"
                  size="xs"
                  loading={isUninstalling}
                  leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={() => onUninstall(resolved)}
                >
                  Confirm Uninstall
                </Button>
              </div>
            </div>
          )}
        </section>
      </div>
    </Drawer>
  );
}
