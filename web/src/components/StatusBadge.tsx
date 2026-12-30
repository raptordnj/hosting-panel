interface StatusBadgeProps {
  status: string;
  label?: string;
  className?: string;
}

const STATUS_STYLES: Record<string, string> = {
  // Healthy / Positive
  active: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  online: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  succeeded: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  verified: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  tier1: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  healthy: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  resolved: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',

  // In-progress / Informational / Scopes
  provisioning: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  running: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  activating: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  pending: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  info: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  global: 'border-violet-500/30 bg-violet-500/10 text-violet-300',
  global_admin: 'border-violet-500/30 bg-violet-500/10 text-violet-300',
  zone_cascade: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  zone_only: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
  subzone_only: 'border-teal-500/30 bg-teal-500/10 text-teal-300',

  // Warning / Degraded
  warning: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  degraded: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  paused: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  suspended: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  tier2: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  experimental: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  rolled_back: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  acknowledged: 'border-amber-500/30 bg-amber-500/10 text-amber-300',

  // Critical / Failure
  failed: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  offline: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  critical: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  crash_loop_backoff: 'border-rose-500/40 bg-rose-500/20 text-rose-200',
  dead_lettered: 'border-rose-500/40 bg-rose-500/20 text-rose-200',
  unsupported: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  disabled: 'border-slate-600/50 bg-slate-800/70 text-slate-400',
  stopped: 'border-slate-600/50 bg-slate-800/70 text-slate-300',
  inactive: 'border-slate-600/50 bg-slate-800/70 text-slate-300',
};

export function StatusBadge({ status, label, className = '' }: StatusBadgeProps) {
  const key = status.toLowerCase();
  const tone =
    STATUS_STYLES[key] ?? 'border-slate-700 bg-slate-800/80 text-slate-300';
  const display = label ?? status;

  return (
    <span
      className={`hp-num inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium tracking-tight ${tone} ${className}`.trim()}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current opacity-85" aria-hidden="true" />
      {display}
    </span>
  );
}
