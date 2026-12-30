/**
 * Human-readable copy formatters for Hosting Panel resources, roles,
 * deployment policies, and relative timestamps.
 */

export function formatCPU(millicores: number): string {
  if (!Number.isFinite(millicores) || millicores <= 0) {
    return '0 vCPU';
  }
  const cores = millicores / 1000;
  const formatted = Number.isInteger(cores)
    ? String(cores)
    : Number(cores.toFixed(2)).toString();
  return `${formatted} vCPU`;
}

export function formatMemory(mb: number): string {
  if (!Number.isFinite(mb) || mb <= 0) {
    return '0 MB';
  }
  if (mb >= 1024) {
    const gb = mb / 1024;
    const formatted = Number.isInteger(gb)
      ? String(gb)
      : Number(gb.toFixed(1)).toString();
    return `${formatted} GB`;
  }
  const formattedMb = Number.isInteger(mb)
    ? String(mb)
    : Number(mb.toFixed(1)).toString();
  return `${formattedMb} MB`;
}

const ROLE_LABELS: Record<string, string> = {
  global_admin: 'Administrator',
  global_auditor: 'Auditor',
  scoped: 'Team Member',
  owner: 'Owner',
  operator: 'Operator',
  viewer: 'Viewer',
};

function humanizeToken(raw: string): string {
  return raw
    .trim()
    .split(/[_\-\s]+/)
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
    .join(' ');
}

export function formatRoleLabel(role: string): string {
  const normalized = role.trim().toLowerCase();
  if (!normalized) {
    return 'Team Member';
  }
  return ROLE_LABELS[normalized] ?? humanizeToken(normalized);
}

const MIGRATION_POLICY_LABELS: Record<string, string> = {
  MANUAL_ONLY: 'Manual',
  AUTO_WITH_SNAPSHOT: 'Auto (with snapshot)',
  AUTO: 'Automatic',
};

export function formatMigrationPolicy(policy: string): string {
  const normalized = policy.trim().toUpperCase();
  if (!normalized) {
    return 'Manual';
  }
  return MIGRATION_POLICY_LABELS[normalized] ?? humanizeToken(normalized);
}

const SHORT_DATE_FORMATTER = new Intl.DateTimeFormat('en-US', {
  month: 'short',
  day: 'numeric',
  year: 'numeric',
});

export function formatRelativeDate(iso?: string): string {
  if (!iso || !iso.trim()) {
    return '—';
  }

  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) {
    return '—';
  }

  const diffMs = Date.now() - parsed;
  const absSec = Math.round(Math.abs(diffMs) / 1000);
  const isFuture = diffMs < 0;

  if (absSec < 45) {
    return isFuture ? 'in a moment' : 'just now';
  }

  const absMin = Math.round(absSec / 60);
  if (absMin < 60) {
    return isFuture ? `in ${absMin}m` : `${absMin}m ago`;
  }

  const absHours = Math.round(absMin / 60);
  if (absHours < 24) {
    return isFuture ? `in ${absHours}h` : `${absHours}h ago`;
  }

  const absDays = Math.round(absHours / 24);
  if (absDays < 7) {
    return isFuture ? `in ${absDays}d` : `${absDays}d ago`;
  }

  return SHORT_DATE_FORMATTER.format(new Date(parsed));
}
