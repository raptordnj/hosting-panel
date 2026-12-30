import type { ReactNode } from 'react';

export interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  className = '',
}: EmptyStateProps) {
  return (
    <div
      className={`flex flex-col items-center justify-center rounded-xl border border-dashed border-[var(--hp-border-strong)] bg-[var(--hp-elevated)] px-6 py-12 text-center ${className}`.trim()}
    >
      {icon && (
        <div className="mb-3.5 flex h-11 w-11 items-center justify-center rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] text-[var(--hp-text-secondary)] shadow-[var(--hp-shadow-xs)]">
          {icon}
        </div>
      )}
      <h4 className="text-sm font-semibold text-[var(--hp-text-strong)]">{title}</h4>
      {description && (
        <p className="mt-1.5 max-w-md text-xs leading-relaxed text-[var(--hp-text-secondary)]">
          {description}
        </p>
      )}
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}
