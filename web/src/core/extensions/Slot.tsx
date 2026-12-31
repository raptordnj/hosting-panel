import { Fragment, type ReactNode } from 'react';
import { AddonErrorBoundary } from './AddonErrorBoundary';
import {
  AddonModuleLoader,
  useAddonHostRuntime,
  type AddonModuleImporter,
} from './AddonModuleLoader';
import { useSlotContributions } from './ExtensionRegistry';
import { SchemaAddonView } from './SchemaAddonView';
import type {
  ResolvedSlotContribution,
  SlotContext,
  UISlotID,
} from './types';

export interface SlotContributionContentProps<TContext extends SlotContext = SlotContext> {
  contribution: ResolvedSlotContribution;
  context?: TContext;
  onNavigatePath?: (path: string) => void;
  compact?: boolean;
  importer?: AddonModuleImporter;
}

/**
 * Renders the inner content of a single resolved slot contribution:
 *   1. Local built-in React component (if registered locally)
 *   2. Same-origin native ESM module via AddonModuleLoader (if entry_url is declared)
 *   3. Safe declarative SchemaAddonView (if schema is declared)
 */
export function SlotContributionContent<TContext extends SlotContext = SlotContext>({
  contribution,
  context,
  onNavigatePath,
  compact = false,
  importer,
}: SlotContributionContentProps<TContext>): ReactNode {
  const addonId = contribution.addon_id ?? contribution.id;
  const navigate = onNavigatePath ?? context?.onNavigatePath;
  const host = useAddonHostRuntime(addonId, navigate);

  if (contribution.component) {
    const BuiltinComponent = contribution.component;
    return (
      <BuiltinComponent
        addonId={addonId}
        contribution={contribution}
        context={context}
        onNavigatePath={navigate}
        host={host}
      />
    );
  }

  if (contribution.entry_url && contribution.entry_url.trim()) {
    return (
      <AddonModuleLoader
        addonId={addonId}
        entryUrl={contribution.entry_url}
        contribution={contribution}
        context={context}
        onNavigatePath={navigate}
        compact={compact}
        importer={importer}
      />
    );
  }

  if (contribution.schema) {
    return (
      <SchemaAddonView
        addonId={addonId}
        contribution={contribution}
        schema={contribution.schema}
        context={context}
        onNavigatePath={navigate}
      />
    );
  }

  return null;
}

export interface SlotProps<TContext extends SlotContext = SlotContext> {
  id: UISlotID;
  context?: TContext;
  renderItem?: (
    contribution: ResolvedSlotContribution,
    defaultContent: ReactNode,
  ) => ReactNode;
  className?: string;
  fallback?: ReactNode;
  compactErrors?: boolean;
  onNavigatePath?: (path: string) => void;
  importer?: AddonModuleImporter;
}

/**
 * Renders ordered contributions for one of the 8 fixed Hosting Panel UI slots.
 * Wraps EVERY individual contribution in its own `<AddonErrorBoundary>` so a single
 * faulty addon never disrupts sibling extensions or the host layout.
 * Renders nothing (`null`) when the slot has zero contributions (zero layout shift).
 */
export function Slot<TContext extends SlotContext = SlotContext>({
  id,
  context,
  renderItem,
  className,
  fallback = null,
  compactErrors = false,
  onNavigatePath,
  importer,
}: SlotProps<TContext>) {
  const contributions = useSlotContributions(id);

  if (contributions.length === 0) {
    return <>{fallback}</>;
  }

  const items = contributions.map((contribution) => {
    const key = `${contribution.addon_id ?? 'ext'}:${contribution.id}`;
    const defaultContent = (
      <SlotContributionContent
        contribution={contribution}
        context={context}
        onNavigatePath={onNavigatePath}
        compact={compactErrors}
        importer={importer}
      />
    );

    return (
      <AddonErrorBoundary
        key={key}
        addonId={contribution.addon_id ?? contribution.id}
        slotId={id}
        title={contribution.title}
        compact={compactErrors}
      >
        {renderItem ? renderItem(contribution, defaultContent) : defaultContent}
      </AddonErrorBoundary>
    );
  });

  if (className) {
    return (
      <div className={className} data-ui-slot={id}>
        {items}
      </div>
    );
  }

  return <Fragment>{items}</Fragment>;
}
