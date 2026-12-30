import type { HTMLAttributes, ReactNode } from 'react';

export interface CardProps extends HTMLAttributes<HTMLDivElement> {
  elevated?: boolean;
  interactive?: boolean;
  padded?: boolean;
}

export function Card({
  elevated = false,
  interactive = false,
  padded = true,
  className = '',
  children,
  ...rest
}: CardProps) {
  return (
    <div
      className={`rounded-xl border transition-colors ${
        elevated
          ? 'border-[var(--hp-border-strong)] bg-[var(--hp-elevated)] shadow-[var(--hp-shadow-xs)]'
          : 'border-[var(--hp-border)] bg-[var(--hp-surface)] shadow-[var(--hp-shadow-card)]'
      } ${interactive ? 'hover:border-[var(--hp-border-strong)]' : ''} ${
        padded ? 'p-5 sm:p-6' : ''
      } ${className}`.trim()}
      {...rest}
    >
      {children}
    </div>
  );
}

export interface CardHeaderProps {
  title: ReactNode;
  description?: ReactNode;
  icon?: ReactNode;
  badge?: ReactNode;
  actions?: ReactNode;
  className?: string;
}

export function CardHeader({
  title,
  description,
  icon,
  badge,
  actions,
  className = '',
}: CardHeaderProps) {
  return (
    <div className={`flex flex-wrap items-start justify-between gap-3 ${className}`.trim()}>
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          {icon}
          <h3 className="text-[15px] font-semibold tracking-tight text-[var(--hp-text-strong)]">
            {title}
          </h3>
          {badge}
        </div>
        {description && <p className="text-xs leading-relaxed text-[var(--hp-text-secondary)]">{description}</p>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

export function CardContent({
  className = '',
  children,
  ...rest
}: HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={`mt-4 ${className}`.trim()} {...rest}>
      {children}
    </div>
  );
}

export function CardFooter({
  className = '',
  children,
  ...rest
}: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={`mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--hp-border)] pt-4 ${className}`.trim()}
      {...rest}
    >
      {children}
    </div>
  );
}
