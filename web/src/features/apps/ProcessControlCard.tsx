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

export interface ProcessControlCardProps {
  appId: string;
}

const PROCESS_ACTIONS: ReadonlyArray<{
  action: ProcessAction;
  label: string;
  tone: string;
  icon: typeof Play;
}> = [
  {
    action: 'start',
    label: 'Start',
    tone: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20',
    icon: Play,
  },
  {
    action: 'stop',
    label: 'Stop',
    tone: 'border-rose-500/30 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20',
    icon: Square,
  },
  {
    action: 'restart',
    label: 'Restart',
    tone: 'border-sky-500/30 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20',
    icon: RotateCcw,
  },
  {
    action: 'reload',
    label: 'Reload',
    tone: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300 hover:bg-indigo-500/20',
    icon: RefreshCw,
  },
  {
    action: 'enable',
    label: 'Enable',
    tone: 'border-teal-500/30 bg-teal-500/10 text-teal-300 hover:bg-teal-500/20',
    icon: Power,
  },
  {
    action: 'disable',
    label: 'Disable',
    tone: 'border-amber-500/30 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20',
    icon: PowerOff,
  },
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
    <section
      aria-label="Process Supervision"
      className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <TerminalSquare className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            systemd Process Control
          </h3>
          {proc && <StatusBadge status={proc.status} />}
        </div>

        <button
          type="button"
          onClick={() => void statusQuery.refetch()}
          disabled={statusQuery.isFetching}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800 disabled:opacity-50"
        >
          <RefreshCw
            className={`h-3 w-3 ${statusQuery.isFetching ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          Refresh
        </button>
      </div>

      <ErrorBanner error={statusQuery.error ?? actionMutation.error} className="mt-4" />

      {isCrashLoop && (
        <div
          role="alert"
          data-testid="crash-loop-alert"
          className="mt-4 flex items-start gap-3 rounded-lg border border-rose-500/50 bg-rose-950/50 px-4 py-3 text-sm text-rose-100"
        >
          <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 font-semibold text-rose-200">
              <span>Crash-Loop Protection Triggered</span>
              <StatusBadge status="CRASH_LOOP_BACKOFF" />
            </div>
            <p className="text-xs text-rose-200/90">
              Unit <code className="font-mono">{proc?.unit_name}</code> exceeded{' '}
              <code className="font-mono">StartLimitBurst</code> after {proc?.restart_count ?? 0}{' '}
              restarts (last exit code {proc?.last_exit_code ?? 0}). Inspect journald logs before
              restarting.
            </p>
          </div>
        </div>
      )}

      {statusQuery.isLoading && !proc ? (
        <p className="mt-4 rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-400">
          Fetching live systemd process status…
        </p>
      ) : proc ? (
        <div className="mt-4 space-y-4">
          <div className="hp-num grid grid-cols-2 gap-3 sm:grid-cols-3">
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-500">Main PID</div>
              <div className="mt-1 font-mono text-base font-semibold text-slate-100">
                {proc.main_pid > 0 ? proc.main_pid : '—'}
              </div>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-500">
                Active / Sub State
              </div>
              <div className="mt-1 font-mono text-sm font-semibold text-slate-100">
                {proc.active_state} / {proc.sub_state}
              </div>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-500">Uptime</div>
              <div className="mt-1 font-mono text-base font-semibold text-slate-100">
                {formatUptime(proc.uptime_seconds)}
              </div>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-500">
                Restart Count
              </div>
              <div className="mt-1 font-mono text-base font-semibold text-slate-100">
                {proc.restart_count}
              </div>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-500">
                Last Exit Code
              </div>
              <div
                className={`mt-1 font-mono text-base font-semibold ${
                  proc.last_exit_code !== 0 ? 'text-rose-300' : 'text-slate-100'
                }`}
              >
                {proc.last_exit_code}
              </div>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-500">Unit Name</div>
              <div
                title={proc.unit_name}
                className="mt-1 truncate font-mono text-xs font-medium text-slate-300"
              >
                {proc.unit_name}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap gap-2 pt-1">
            {PROCESS_ACTIONS.map(({ action, label, tone, icon: Icon }) => (
              <button
                key={action}
                type="button"
                onClick={() => actionMutation.mutate(action)}
                disabled={actionMutation.isPending}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${tone}`}
              >
                <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                {label}
              </button>
            ))}
          </div>
        </div>
      ) : null}
    </section>
  );
}
