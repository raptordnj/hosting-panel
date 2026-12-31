import { useMemo } from 'react';
import { ArrowLeft, Puzzle } from 'lucide-react';
import {
  AddonErrorBoundary,
  SlotContributionContent,
  useExtensionRegistry,
  type ResolvedSlotContribution,
} from '../../core/extensions';
import { Button, EmptyState } from '../../components/ui';

export interface AddonPageViewProps {
  addonId: string;
  subPath?: string;
  search?: string;
  onNavigatePath: (path: string) => void;
}

/**
 * Dedicated workspace route (`/addons/:addonId/*`) for addons that contribute
 * navigation entries into `sidebar.primary` or `sidebar.server`.
 */
export function AddonPageView({
  addonId,
  subPath,
  search,
  onNavigatePath,
}: AddonPageViewProps) {
  const { manifest, slots } = useExtensionRegistry();

  const [rawSubPath, inlineSearch] = (subPath ?? '').split('?', 2);
  const cleanSub = rawSubPath.replace(/^\/+|\/+$/g, '');
  const resolvedSearch =
    search !== undefined
      ? search
      : inlineSearch
        ? `?${inlineSearch}`
        : typeof window !== 'undefined'
          ? window.location.search
          : '';

  const addonMeta = useMemo(
    () => manifest.addons.find((a) => a.id === addonId),
    [manifest.addons, addonId],
  );

  const contribution = useMemo<ResolvedSlotContribution | null>(() => {
    const candidates = [
      ...(slots['sidebar.primary'] ?? []),
      ...(slots['sidebar.server'] ?? []),
    ].filter((item) => item.addon_id === addonId);

    if (candidates.length === 0) {
      return null;
    }

    if (cleanSub) {
      const exact = candidates.find(
        (c) =>
          c.id === cleanSub ||
          c.schema?.path === `/addons/${addonId}/${cleanSub}`,
      );
      if (exact) return exact;
    }
    return candidates[0];
  }, [slots, addonId, cleanSub]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Button
            variant="secondary"
            size="xs"
            leftIcon={<ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => onNavigatePath('/addons')}
          >
            Addons
          </Button>
          <h2 className="text-lg font-semibold tracking-tight text-[var(--hp-text-strong)]">
            {contribution?.title ?? addonMeta?.name ?? addonId}
          </h2>
          {addonMeta?.version && (
            <span className="hp-num rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 font-mono text-xs text-[var(--hp-text-secondary)]">
              v{addonMeta.version}
            </span>
          )}
        </div>
      </div>

      {!contribution ? (
        <EmptyState
          icon={<Puzzle className="h-5 w-5" aria-hidden="true" />}
          title="Addon view unavailable"
          description={`No active sidebar view is registered for addon "${addonId}". It may be disabled, isolated, or missing permissions.`}
          action={
            <Button
              variant="secondary"
              size="sm"
              onClick={() => onNavigatePath('/addons')}
            >
              Open Addons Manager
            </Button>
          }
        />
      ) : (
        <AddonErrorBoundary
          key={`${addonId}:${contribution.id}`}
          resetKey={`${addonId}:${contribution.id}`}
          addonId={addonId}
          slotId={contribution.slot}
          title={contribution.title}
        >
          <SlotContributionContent
            contribution={contribution}
            context={{
              onNavigatePath,
              subPath: cleanSub || undefined,
              search: resolvedSearch || undefined,
            }}
            onNavigatePath={onNavigatePath}
          />
        </AddonErrorBoundary>
      )}
    </div>
  );
}

export default AddonPageView;
