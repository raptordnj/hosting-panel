import { useEffect, type ReactNode } from 'react';
import { X } from 'lucide-react';

export interface ModalProps {
  open: boolean;
  onClose: () => void;
  title?: string;
  description?: string;
  maxWidthClassName?: string;
  footer?: ReactNode;
  children: ReactNode;
}

export function Modal({
  open,
  onClose,
  title,
  description,
  maxWidthClassName = 'max-w-lg',
  footer,
  children,
}: ModalProps) {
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
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title ?? 'Dialog'}
    >
      <div
        className="hp-animate-fade fixed inset-0 bg-black/40 backdrop-blur-[2px] dark:bg-black/65"
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        className={`hp-animate-slide-up relative z-10 w-full overflow-hidden rounded-2xl border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] shadow-[var(--hp-shadow-overlay)] ${maxWidthClassName}`}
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
              aria-label="Close modal"
              className="rounded-lg p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        <div className="max-h-[75vh] overflow-y-auto p-6">{children}</div>

        {footer && (
          <div className="flex items-center justify-end gap-2 border-t border-[var(--hp-border)] bg-[var(--hp-elevated)] px-6 py-4">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
