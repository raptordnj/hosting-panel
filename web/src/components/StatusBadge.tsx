interface StatusBadgeProps {
  status: string;
  label?: string;
  className?: string;
}

const STATUS_STYLES: Record<string, string> = {
  // Healthy / Running
  active: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',
  running: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',
  online: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',
  succeeded: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',
  verified: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',
  tier1: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',
  healthy: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',
  resolved: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',

  // Deploying / Informational / Scopes
  provisioning: 'border-sky-500/25 bg-sky-500/10 text-sky-300',
  activating: 'border-sky-500/25 bg-sky-500/10 text-sky-300',
  pending: 'border-sky-500/25 bg-sky-500/10 text-sky-300',
  info: 'border-sky-500/25 bg-sky-500/10 text-sky-300',
  global: 'border-violet-500/25 bg-violet-500/10 text-violet-300',
  global_admin: 'border-violet-500/25 bg-violet-500/10 text-violet-300',
  global_auditor: 'border-sky-500/25 bg-sky-500/10 text-sky-300',
  zone_cascade: 'border-sky-500/25 bg-sky-500/10 text-sky-300',
  zone_only: 'border-indigo-500/25 bg-indigo-500/10 text-indigo-300',
  subzone_only: 'border-teal-500/25 bg-teal-500/10 text-teal-300',

  // Attention / Degraded
  warning: 'border-amber-500/25 bg-amber-500/10 text-amber-300',
  degraded: 'border-amber-500/25 bg-amber-500/10 text-amber-300',
  paused: 'border-amber-500/25 bg-amber-500/10 text-amber-300',
  suspended: 'border-amber-500/25 bg-amber-500/10 text-amber-300',
  tier2: 'border-amber-500/25 bg-amber-500/10 text-amber-300',
  experimental: 'border-amber-500/25 bg-amber-500/10 text-amber-300',
  rolled_back: 'border-amber-500/25 bg-amber-500/10 text-amber-300',
  acknowledged: 'border-amber-500/25 bg-amber-500/10 text-amber-300',

  // Critical / Failure
  failed: 'border-rose-500/25 bg-rose-500/10 text-rose-300',
  offline: 'border-rose-500/25 bg-rose-500/10 text-rose-300',
  critical: 'border-rose-500/25 bg-rose-500/10 text-rose-300',
  crash_loop_backoff: 'border-rose-500/30 bg-rose-500/12 text-rose-300',
  dead_lettered: 'border-rose-500/30 bg-rose-500/12 text-rose-300',
  unsupported: 'border-rose-500/25 bg-rose-500/10 text-rose-300',

  // Neutral / Stopped
  disabled: 'border-slate-500/25 bg-slate-500/10 text-slate-400',
  stopped: 'border-slate-500/25 bg-slate-500/10 text-slate-300',
  inactive: 'border-slate-500/25 bg-slate-500/10 text-slate-300',
};

const HUMAN_LABELS: Record<string, string> = {
  active: 'Running',
  running: 'Running',
  online: 'Online',
  healthy: 'Healthy',
  succeeded: 'Succeeded',
  verified: 'Verified',
  tier1: 'Verified',
  resolved: 'Resolved',
  provisioning: 'Deploying',
  activating: 'Deploying',
  pending: 'Pending',
  stopped: 'Stopped',
  inactive: 'Stopped',
  disabled: 'Disabled',
  paused: 'Paused',
  suspended: 'Suspended',
  warning: 'Attention',
  degraded: 'Attention',
  tier2: 'Degraded',
  experimental: 'Experimental',
  rolled_back: 'Rolled Back',
  acknowledged: 'Acknowledged',
  failed: 'Failed',
  offline: 'Offline',
  critical: 'Critical',
  crash_loop_backoff: 'Attention',
  dead_lettered: 'Dead Lettered',
  unsupported: 'Unsupported',
  global: 'Global',
  global_admin: 'Administrator',
  global_auditor: 'Auditor',
  zone_cascade: 'Zone (Cascade)',
  zone_only: 'Zone (Direct)',
  subzone_only: 'Subzone',
};

export function StatusBadge({ status, label, className = '' }: StatusBadgeProps) {
  const key = status.trim().toLowerCase();
  const tone =
    STATUS_STYLES[key] ?? 'border-slate-500/25 bg-slate-500/10 text-slate-300';
  const display = label ?? HUMAN_LABELS[key] ?? status;
  const includeTechnicalCode = !label && key === 'crash_loop_backoff';

  return (
    <span
      title={label ? undefined : status}
      className={`hp-num inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium tracking-tight ${tone} ${className}`.trim()}
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-current opacity-85" aria-hidden="true" />
      <span>{display}</span>
      {includeTechnicalCode && <span className="sr-only"> ({status})</span>}
    </span>
  );
}
