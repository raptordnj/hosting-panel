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
    'bg-sky-500 text-slate-950 font-semibold shadow-sm hover:bg-sky-400 focus-visible:ring-sky-400/50',
  secondary:
    'border border-slate-700/80 bg-slate-900 text-slate-200 hover:border-slate-600 hover:bg-slate-800 hover:text-slate-50 focus-visible:ring-sky-500/40',
  outline:
    'border border-slate-700/70 bg-transparent text-slate-300 hover:border-slate-500 hover:bg-slate-800/60 hover:text-slate-100 focus-visible:ring-sky-500/40',
  ghost:
    'bg-transparent text-slate-300 hover:bg-slate-800/70 hover:text-slate-100 focus-visible:ring-sky-500/40',
  danger:
    'border border-rose-500/35 bg-rose-500/12 text-rose-300 hover:bg-rose-500/20 focus-visible:ring-rose-500/40',
  success:
    'border border-emerald-500/35 bg-emerald-500/12 text-emerald-300 hover:bg-emerald-500/20 focus-visible:ring-emerald-500/40',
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
      className={`inline-flex shrink-0 items-center justify-center font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 disabled:cursor-not-allowed disabled:opacity-50 ${VARIANT_CLASSES[variant]} ${SIZE_CLASSES[size]} ${className}`.trim()}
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
