import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from 'react';
import { Loader2 } from 'lucide-react';

export type ButtonVariant = 'primary' | 'secondary' | 'outline' | 'ghost' | 'danger' | 'success';
export type ButtonSize = 'xs' | 'sm' | 'md' | 'lg';

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  leftIcon?: ReactNode;
  rightIcon?: ReactNode;
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    'bg-[var(--hp-accent)] text-white font-medium shadow-[var(--hp-shadow-xs)] enabled:hover:bg-[var(--hp-accent-hover)] focus-visible:ring-[var(--hp-ring)]',
  secondary:
    'border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] text-[var(--hp-text)] shadow-[var(--hp-shadow-xs)] enabled:hover:bg-[var(--hp-subtle)] enabled:hover:text-[var(--hp-text-strong)] focus-visible:ring-[var(--hp-ring)]',
  outline:
    'border border-[var(--hp-border-strong)] bg-transparent text-[var(--hp-text)] enabled:hover:bg-[var(--hp-subtle)] enabled:hover:text-[var(--hp-text-strong)] focus-visible:ring-[var(--hp-ring)]',
  ghost:
    'bg-transparent text-[var(--hp-text-secondary)] enabled:hover:bg-[var(--hp-subtle)] enabled:hover:text-[var(--hp-text-strong)] focus-visible:ring-[var(--hp-ring)]',
  danger:
    'border border-rose-500/25 bg-rose-500/10 text-rose-300 enabled:hover:bg-rose-500/15 focus-visible:ring-rose-500/30',
  success:
    'border border-emerald-500/25 bg-emerald-500/10 text-emerald-300 enabled:hover:bg-emerald-500/15 focus-visible:ring-emerald-500/30',
};

const SIZE_CLASSES: Record<ButtonSize, string> = {
  xs: 'h-7 gap-1.5 rounded-md px-2.5 text-xs',
  sm: 'h-8 gap-1.5 rounded-lg px-3 text-xs',
  md: 'h-9 gap-2 rounded-lg px-3.5 text-sm',
  lg: 'h-10 gap-2 rounded-lg px-4 text-sm',
};

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  {
    variant = 'secondary',
    size = 'md',
    loading = false,
    leftIcon,
    rightIcon,
    disabled,
    type = 'button',
    className = '',
    children,
    ...rest
  },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      className={`inline-flex shrink-0 items-center justify-center font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 disabled:cursor-not-allowed disabled:opacity-40 ${VARIANT_CLASSES[variant]} ${SIZE_CLASSES[size]} ${className}`.trim()}
      {...rest}
    >
      {loading ? (
        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
      ) : (
        leftIcon
      )}
      {children}
      {!loading && rightIcon}
    </button>
  );
});
