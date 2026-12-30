import { Layers } from 'lucide-react';
import { useScope, type ActiveScope } from '../lib/scope';

function encodeScope(scope: ActiveScope | null): string {
  if (!scope) return '';
  if (scope.kind === 'all') return 'all';
  if (scope.kind === 'zone') return `zone:${scope.zoneId}:${scope.mode}`;
  return `subzone:${scope.zoneId}:${scope.subzoneId}`;
}

function decodeScope(raw: string): ActiveScope | null {
  if (!raw) return null;
  if (raw === 'all') return { kind: 'all' };
  const parts = raw.split(':');
  if (parts[0] === 'zone' && parts.length === 3) {
    const mode = parts[2] === 'cascade' ? 'cascade' : 'direct_only';
    return { kind: 'zone', zoneId: parts[1], mode };
  }
  if (parts[0] === 'subzone' && parts.length === 3) {
    return { kind: 'subzone', zoneId: parts[1], subzoneId: parts[2] };
  }
  return null;
}

export function ScopeSwitcher() {
  const { effectiveScope, activeScope, setActiveScope, isLoading } = useScope();

  if (isLoading) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-[var(--hp-border)] bg-[var(--hp-surface)] px-3 py-1.5 text-xs text-[var(--hp-text-secondary)]">
        <Layers className="h-3.5 w-3.5 animate-pulse text-[var(--hp-accent)]" aria-hidden="true" />
        <span>Loading scopes…</span>
      </div>
    );
  }

  if (!effectiveScope.hasAnyAccess) {
    return (
      <div
        role="status"
        className="flex items-center gap-2 rounded-lg border border-amber-500/25 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-300"
      >
        <Layers className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>No assigned scopes</span>
      </div>
    );
  }

  // Keep the header quiet when there is only a single zone and no subzones to switch between.
  if (effectiveScope.visibleZones.length <= 1 && effectiveScope.visibleSubzones.length === 0) {
    return null;
  }

  const currentValue = encodeScope(activeScope);

  return (
    <div className="flex items-center gap-2">
      <label
        htmlFor="scope-switcher-select"
        className="flex items-center gap-1.5 text-xs font-medium text-[var(--hp-text-secondary)]"
      >
        <Layers className="h-3.5 w-3.5 text-[var(--hp-accent)]" aria-hidden="true" />
        <span className="sr-only sm:not-sr-only">Active Scope</span>
      </label>
      <select
        id="scope-switcher-select"
        aria-label="Active Scope"
        value={currentValue}
        onChange={(e) => {
          const parsed = decodeScope(e.target.value);
          if (parsed) setActiveScope(parsed);
        }}
        className="h-8 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 text-xs font-medium text-[var(--hp-text)] shadow-[var(--hp-shadow-xs)] transition-colors hover:bg-[var(--hp-elevated)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
      >
        {effectiveScope.canSelectAllScopes && (
          <option value="all">All Scopes (Global)</option>
        )}

        {effectiveScope.visibleZones.map(({ zone, mode }) => (
          <option key={`zone:${zone.id}`} value={`zone:${zone.id}:${mode}`}>
            {mode === 'cascade'
              ? `Zone: ${zone.name} (Cascade)`
              : `Zone: ${zone.name} (Direct Only)`}
          </option>
        ))}

        {effectiveScope.visibleSubzones.map((sz) => (
          <option key={`subzone:${sz.zone_id}:${sz.id}`} value={`subzone:${sz.zone_id}:${sz.id}`}>
            {`Subzone: ${sz.name} (${sz.slug})`}
          </option>
        ))}
      </select>
    </div>
  );
}
