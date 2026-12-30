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
          ? 'border-slate-700/70 bg-slate-800/70 shadow-sm'
          : 'border-slate-800/90 bg-slate-900/75 shadow-sm'
      } ${interactive ? 'hover:border-slate-600/80' : ''} ${
        padded ? 'p-5' : ''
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
          <h3 className="text-sm font-semibold tracking-tight text-slate-100">{title}</h3>
          {badge}
        </div>
        {description && <p className="text-xs text-slate-400">{description}</p>}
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
      className={`mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-3.5 ${className}`.trim()}
      {...rest}
    >
      {children}
    </div>
  );
}
