import { useQuery } from '@tanstack/react-query';
import {
  AlertOctagon,
  Play,
  Power,
  PowerOff,
  RefreshCw,
  RotateCcw,
  Square,
  TerminalSquare,
} from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { ProcessAction } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, Card, CardHeader, type ButtonVariant } from '../../components/ui';

export interface ProcessControlCardProps {
  appId: string;
}

const PROCESS_ACTIONS: ReadonlyArray<{
  action: ProcessAction;
  label: string;
  variant: ButtonVariant;
  icon: typeof Play;
}> = [
  { action: 'start', label: 'Start', variant: 'success', icon: Play },
  { action: 'stop', label: 'Stop', variant: 'danger', icon: Square },
  { action: 'restart', label: 'Restart', variant: 'secondary', icon: RotateCcw },
  { action: 'reload', label: 'Reload', variant: 'secondary', icon: RefreshCw },
  { action: 'enable', label: 'Enable', variant: 'secondary', icon: Power },
  { action: 'disable', label: 'Disable', variant: 'secondary', icon: PowerOff },
];

function formatUptime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '0s';
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = Math.floor(seconds % 60);
  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0) parts.push(`${hours}h`);
  if (minutes > 0) parts.push(`${minutes}m`);
  if (parts.length === 0 || secs > 0) parts.push(`${secs}s`);
  return parts.join(' ');
}

export function ProcessControlCard({ appId }: ProcessControlCardProps) {
  const statusQuery = useQuery({
    queryKey: queryKeys.observability.processStatus(appId),
    queryFn: () => api.observability.getProcessStatus(appId),
    enabled: Boolean(appId),
    staleTime: 0,
    gcTime: 0,
  });

  const actionMutation = useApiMutation({
    mutationFn: (action: ProcessAction) => api.observability.triggerProcessAction(appId, action),
    invalidateKeys: [
      queryKeys.observability.processStatus(appId),
      queryKeys.apps.detail(appId),
      queryKeys.apps.all,
    ],
  });

  const proc = statusQuery.data;
  const isCrashLoop =
    proc?.status === 'CRASH_LOOP_BACKOFF' ||
    proc?.sub_state?.toLowerCase() === 'crash-loop-backoff';

  return (
    <Card>
      <section aria-label="Process Supervision">
        <CardHeader
          icon={
            <TerminalSquare
              className="h-4 w-4 text-[var(--hp-text-secondary)]"
              aria-hidden="true"
            />
          }
          title="Process Control"
          description="Live systemd service state and lifecycle controls."
          badge={proc ? <StatusBadge status={proc.status} /> : undefined}
          actions={
            <Button
              variant="secondary"
              size="xs"
              onClick={() => void statusQuery.refetch()}
              disabled={statusQuery.isFetching}
              leftIcon={
                <RefreshCw
                  className={`h-3.5 w-3.5 ${statusQuery.isFetching ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
              }
            >
              Refresh
            </Button>
          }
        />

        <ErrorBanner error={statusQuery.error ?? actionMutation.error} className="mt-4" />

        {isCrashLoop && (
          <div
            role="alert"
            data-testid="crash-loop-alert"
            className="mt-4 flex items-start gap-3 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3.5 text-sm text-[var(--hp-text-strong)]"
          >
            <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" aria-hidden="true" />
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 font-semibold text-rose-300">
                <span>Crash-Loop Protection Triggered</span>
                <StatusBadge status="CRASH_LOOP_BACKOFF" />
              </div>
              <p className="text-xs leading-relaxed text-[var(--hp-text-secondary)]">
                Unit <code className="font-mono text-[var(--hp-text)]">{proc?.unit_name}</code>{' '}
                exceeded <code className="font-mono text-[var(--hp-text)]">StartLimitBurst</code>{' '}
                after {proc?.restart_count ?? 0} restarts (last exit code{' '}
                {proc?.last_exit_code ?? 0}). Inspect logs before restarting.
              </p>
            </div>
          </div>
        )}

        {statusQuery.isLoading && !proc ? (
          <p className="mt-5 rounded-xl border border-dashed border-[var(--hp-border-strong)] p-6 text-center text-sm text-[var(--hp-text-secondary)]">
            Fetching live service status…
          </p>
        ) : proc ? (
          <div className="mt-5 space-y-5">
            <div className="hp-num grid grid-cols-2 gap-3 sm:grid-cols-3">
              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <div className="text-xs text-[var(--hp-text-secondary)]">Main PID</div>
                <div className="mt-1 font-mono text-sm font-semibold text-[var(--hp-text-strong)]">
                  {proc.main_pid > 0 ? proc.main_pid : '—'}
                </div>
              </div>

              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <div className="text-xs text-[var(--hp-text-secondary)]">Service State</div>
                <div className="mt-1 font-mono text-sm font-semibold text-[var(--hp-text-strong)]">
                  {proc.active_state} / {proc.sub_state}
                </div>
              </div>

              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <div className="text-xs text-[var(--hp-text-secondary)]">Uptime</div>
                <div className="mt-1 font-mono text-sm font-semibold text-[var(--hp-text-strong)]">
                  {formatUptime(proc.uptime_seconds)}
                </div>
              </div>

              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <div className="text-xs text-[var(--hp-text-secondary)]">Restarts</div>
                <div className="mt-1 font-mono text-sm font-semibold text-[var(--hp-text-strong)]">
                  {proc.restart_count}
                </div>
              </div>

              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <div className="text-xs text-[var(--hp-text-secondary)]">Last Exit Code</div>
                <div
                  className={`mt-1 font-mono text-sm font-semibold ${
                    proc.last_exit_code !== 0 ? 'text-rose-400' : 'text-[var(--hp-text-strong)]'
                  }`}
                >
                  {proc.last_exit_code}
                </div>
              </div>

              <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <div className="text-xs text-[var(--hp-text-secondary)]">Service Unit</div>
                <div
                  title={proc.unit_name}
                  className="mt-1 truncate font-mono text-xs font-medium text-[var(--hp-text)]"
                >
                  {proc.unit_name}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap gap-2 border-t border-[var(--hp-border)] pt-4">
              {PROCESS_ACTIONS.map(({ action, label, variant, icon: Icon }) => (
                <Button
                  key={action}
                  variant={variant}
                  size="sm"
                  onClick={() => actionMutation.mutate(action)}
                  disabled={actionMutation.isPending}
                  leftIcon={<Icon className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  {label}
                </Button>
              ))}
            </div>
          </div>
        ) : null}
      </section>
    </Card>
  );
}
