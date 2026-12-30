import { useEffect, type ReactNode } from 'react';
import { X } from 'lucide-react';

export interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title?: string;
  description?: string;
  side?: 'right' | 'left';
  widthClassName?: string;
  footer?: ReactNode;
  children: ReactNode;
}

export function Drawer({
  open,
  onClose,
  title,
  description,
  side = 'right',
  widthClassName = 'max-w-lg',
  footer,
  children,
}: DrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className={`fixed inset-0 z-50 flex ${side === 'right' ? 'justify-end' : 'justify-start'}`}
      role="dialog"
      aria-modal="true"
      aria-label={title ?? 'Panel'}
    >
      <div
        className="hp-animate-fade fixed inset-0 bg-black/35 backdrop-blur-[2px] dark:bg-black/60"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        className={`relative z-10 flex h-full w-full flex-col border-[var(--hp-border-strong)] bg-[var(--hp-surface)] shadow-[var(--hp-shadow-overlay)] ${
          side === 'right' ? 'border-l' : 'border-r'
        } ${widthClassName}`}
      >
        {(title || description) && (
          <div className="flex items-start justify-between gap-4 border-b border-[var(--hp-border)] px-6 py-4">
            <div className="min-w-0">
              {title && (
                <h2 className="text-base font-semibold text-[var(--hp-text-strong)]">{title}</h2>
              )}
              {description && (
                <p className="mt-1 text-xs leading-relaxed text-[var(--hp-text-secondary)]">
                  {description}
                </p>
              )}
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close drawer"
              className="rounded-lg p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        <div className="flex-1 overflow-y-auto p-6">{children}</div>

        {footer && (
          <div className="flex items-center justify-end gap-2 border-t border-[var(--hp-border)] bg-[var(--hp-elevated)] px-6 py-4">
            {footer}
          </div>
        )}
      </aside>
    </div>
  );
}
