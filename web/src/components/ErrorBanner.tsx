import { AlertTriangle, X } from 'lucide-react';
import { ApiError } from '../lib/api';

interface ErrorBannerProps {
  error: unknown;
  title?: string;
  onDismiss?: () => void;
  className?: string;
}

export function ErrorBanner({ error, title, onDismiss, className = '' }: ErrorBannerProps) {
  if (!error) return null;

  let heading = title ?? 'Request Error';
  let detail = '';
  let status: number | undefined;

  if (error instanceof ApiError) {
    heading = title ?? error.title;
    detail = error.detail || error.message;
    status = error.status;
  } else if (error instanceof Error) {
    detail = error.message;
  } else if (typeof error === 'string') {
    detail = error;
  } else {
    detail = 'An unexpected error occurred.';
  }

  return (
    <div
      role="alert"
      className={`flex items-start justify-between gap-3 rounded-lg border border-rose-500/40 bg-rose-950/40 px-4 py-3 text-sm text-rose-100 ${className}`.trim()}
    >
      <div className="flex items-start gap-3">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2 font-semibold text-rose-200">
            <span>{heading}</span>
            {status !== undefined && (
              <span className="rounded bg-rose-900/70 px-1.5 py-0.5 font-mono text-xs text-rose-300">
                HTTP {status}
              </span>
            )}
          </div>
          {detail && <p className="text-rose-200/90">{detail}</p>}
        </div>
      </div>

      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss error"
          className="rounded p-1 text-rose-300 transition-colors hover:bg-rose-900/60 hover:text-rose-100"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
