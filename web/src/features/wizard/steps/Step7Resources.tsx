import { Cpu, Gauge, Info, RefreshCw, Shield } from 'lucide-react';
import { useScope } from '../../../lib/scope';
import { StatusBadge } from '../../../components/StatusBadge';
import {
  calculatePhpFpmMaxChildren,
  MAX_MANAGED_PORT,
  MIN_MANAGED_PORT,
  pickNextFreePort,
} from '../wizardSchema';
import type {
  ProcessManager,
  WizardDraft,
  WizardVisibility,
} from '../wizardTypes';

interface Step7ResourcesProps {
  draft: WizardDraft;
  visibility: WizardVisibility;
  usedPorts: readonly number[];
  onChange: (patch: Partial<WizardDraft>) => void;
}

function parseNonNeg(raw: string, fallback: number): number {
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

export function Step7Resources({
  draft,
  visibility,
  usedPorts,
  onChange,
}: Step7ResourcesProps) {
  const { zones, subzones } = useScope();

  const activeQuota = draft.subzoneId
    ? subzones.find((s) => s.id === draft.subzoneId)?.quota
    : zones.find((z) => z.id === draft.zoneId)?.quota;

  // Zero-footprint workload view for Static Website & Reverse Proxy
  if (visibility.zeroBackgroundFootprint) {
    return (
      <div className="space-y-5">
        <div
          data-testid="zero-footprint-notice"
          className="flex items-start gap-3 rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-5"
        >
          <Info className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" aria-hidden="true" />
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-semibold text-emerald-100">
                Zero Background Process Footprint
              </h3>
              <StatusBadge status="verified" label="0 Resident Workers" />
            </div>
            <p className="text-sm text-emerald-200/85">
              {draft.providerId === 'static'
                ? 'Static Websites are served directly by host Nginx with zero resident backend processes, no internal localhost port allocation, and no per-app runtime memory ceiling. Optional Stage 4 builds run inside a short-lived resource-capped build cgroup.'
                : 'Reverse Proxy vhosts operate purely inside managed Nginx with zero background application processes, no internal localhost port binding, and no per-app cgroup worker pool.'}
            </p>
          </div>
        </div>

        {draft.providerId === 'static' && (
          <div className="max-w-sm space-y-1.5 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
            <label
              htmlFor="wizard-static-disk"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Static Assets Disk Quota (GB)
            </label>
            <input
              id="wizard-static-disk"
              type="number"
              min={1}
              value={draft.diskGb}
              onChange={(e) =>
                onChange({ diskGb: parseNonNeg(e.target.value, 5) })
              }
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>
        )}
      </div>
    );
  }

  const portOutOfRange =
    visibility.supportsPort &&
    (draft.port < MIN_MANAGED_PORT || draft.port > MAX_MANAGED_PORT);

  return (
    <div className="space-y-6">
      {/* Port Allocation */}
      <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Gauge className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Internal Localhost Port & Binding</span>
          </div>
          {visibility.supportsPort && (
            <span className="font-mono text-xs text-slate-400">
              Managed pool: {MIN_MANAGED_PORT}–{MAX_MANAGED_PORT}
            </span>
          )}
        </div>

        {visibility.usesPhpFpm ? (
          <p className="text-xs text-slate-300">
            PHP-FPM communicates over a private <code className="font-mono">0660</code> Unix domain socket (
            <code className="font-mono">/run/php-fpm/app_&lt;slug&gt;.sock</code>) — no TCP localhost port required.
            Auto-calculated <code className="font-mono">pm.max_children = {calculatePhpFpmMaxChildren(draft.memoryMb)}</code> based on MemoryMax.
          </p>
        ) : draft.workerOnly ? (
          <p className="text-xs text-slate-300">
            Worker-only workload: no HTTP port is bound or exposed to Nginx.
          </p>
        ) : (
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[200px] flex-1 space-y-1.5">
              <label
                htmlFor="wizard-port"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Internal Localhost Port (127.0.0.1)
              </label>
              <input
                id="wizard-port"
                type="number"
                min={MIN_MANAGED_PORT}
                max={MAX_MANAGED_PORT}
                value={draft.port}
                onChange={(e) =>
                  onChange({ port: parseNonNeg(e.target.value, MIN_MANAGED_PORT) })
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
            </div>
            <button
              type="button"
              onClick={() =>
                onChange({ port: pickNextFreePort(draft.port, usedPorts) })
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:border-sky-500/50 hover:text-sky-200"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Auto-Assign Free Port</span>
            </button>
          </div>
        )}

        {portOutOfRange && (
          <p role="alert" className="text-xs text-rose-400">
            Port must be within the managed localhost range {MIN_MANAGED_PORT}–{MAX_MANAGED_PORT}.
          </p>
        )}
      </div>

      {/* Process Supervisor (systemd default, optional isolated PM2 for Node.js ONLY!) */}
      <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
          <Shield className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <span>Process Supervision & Graceful Drain</span>
        </div>

        {visibility.supportsPm2 ? (
          <div className="space-y-2">
            <label
              htmlFor="wizard-process-manager"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Process Manager
            </label>
            <select
              id="wizard-process-manager"
              value={draft.processManager}
              onChange={(e) =>
                onChange({ processManager: e.target.value as ProcessManager })
              }
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              <option value="systemd">
                systemd (Native Supervision — Recommended Default)
              </option>
              <option value="pm2">
                Isolated PM2 (Supervised under single systemd unit with per-app PM2_HOME)
              </option>
            </select>
            {draft.processManager === 'pm2' && (
              <p className="text-xs text-sky-200/85">
                PM2 runs strictly inside a dedicated systemd unit with{' '}
                <code className="font-mono">PM2_HOME=/srv/apps/&lt;app_id&gt;/.pm2</code> to prevent competing supervisors.
              </p>
            )}
          </div>
        ) : (
          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-xs">
            <span className="text-slate-300">
              Process Manager: <strong className="font-mono text-slate-100">systemd</strong> (Hardened single source of truth)
            </span>
            <StatusBadge status="verified" label="systemd" />
          </div>
        )}

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label
              htmlFor="wizard-worker-count"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Worker / Instance Count
            </label>
            <input
              id="wizard-worker-count"
              type="number"
              min={1}
              max={64}
              value={draft.workerCount}
              onChange={(e) =>
                onChange({ workerCount: Math.max(1, parseNonNeg(e.target.value, 1)) })
              }
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="wizard-timeout-stop"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Graceful Drain Timeout (TimeoutStopSec)
            </label>
            <input
              id="wizard-timeout-stop"
              type="number"
              min={5}
              max={300}
              value={draft.timeoutStopSec}
              onChange={(e) =>
                onChange({
                  timeoutStopSec: Math.max(5, parseNonNeg(e.target.value, 30)),
                })
              }
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </div>
      </div>

      {/* cgroups v2 Resource Quotas */}
      <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Cpu className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>cgroups v2 Resource Limits</span>
          </div>
          {activeQuota && (
            <span className="font-mono text-xs text-slate-400">
              Scope ceiling: {activeQuota.cpu_millicores}m CPU · {activeQuota.memory_mb}MB RAM · {activeQuota.disk_gb}GB Disk
            </span>
          )}
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="space-y-1.5">
            <label
              htmlFor="wizard-cpu-limit"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              CPU (millicores)
            </label>
            <input
              id="wizard-cpu-limit"
              type="number"
              min={100}
              step={100}
              value={draft.cpuMillicores}
              onChange={(e) =>
                onChange({ cpuMillicores: parseNonNeg(e.target.value, 500) })
              }
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="wizard-memory-limit"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              MemoryMax (MB)
            </label>
            <input
              id="wizard-memory-limit"
              type="number"
              min={64}
              step={64}
              value={draft.memoryMb}
              onChange={(e) =>
                onChange({ memoryMb: parseNonNeg(e.target.value, 256) })
              }
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="wizard-disk-limit"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Disk Quota (GB)
            </label>
            <input
              id="wizard-disk-limit"
              type="number"
              min={1}
              value={draft.diskGb}
              onChange={(e) =>
                onChange({ diskGb: parseNonNeg(e.target.value, 5) })
              }
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="wizard-tasks-max"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              TasksMax (PIDs)
            </label>
            <input
              id="wizard-tasks-max"
              type="number"
              min={16}
              value={draft.tasksMax}
              onChange={(e) =>
                onChange({ tasksMax: parseNonNeg(e.target.value, 128) })
              }
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </div>
      </div>
    </div>
  );
}
