import { Component, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { Button } from '../../components/ui';
import type { UISlotID } from './types';

export interface AddonErrorBoundaryProps {
  addonId?: string;
  slotId?: UISlotID;
  title?: string;
  compact?: boolean;
  resetKey?: string | number;
  onError?: (error: Error, info: ErrorInfo) => void;
  onReset?: () => void;
  children: ReactNode;
}

interface AddonErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
  retryCount: number;
}

function sanitizeErrorMessage(error: unknown): string {
  if (error instanceof Error && error.message.trim()) {
    return error.message.trim().slice(0, 180);
  }
  if (typeof error === 'string' && error.trim()) {
    return error.trim().slice(0, 180);
  }
  return 'This extension encountered an unexpected rendering error.';
}

/**
 * Dedicated fault-isolation Error Boundary wrapping each individual addon slot contribution.
 * Guarantees that a throwing addon NEVER crashes sibling slots or the host Hosting Panel UI.
 */
export class AddonErrorBoundary extends Component<
  AddonErrorBoundaryProps,
  AddonErrorBoundaryState
> {
  state: AddonErrorBoundaryState = {
    hasError: false,
    errorMessage: '',
    retryCount: 0,
  };

  static getDerivedStateFromError(error: unknown): Partial<AddonErrorBoundaryState> {
    return {
      hasError: true,
      errorMessage: sanitizeErrorMessage(error),
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    this.props.onError?.(error, info);
  }

  componentDidUpdate(prevProps: AddonErrorBoundaryProps): void {
    if (
      this.state.hasError &&
      prevProps.resetKey !== undefined &&
      prevProps.resetKey !== this.props.resetKey
    ) {
      this.setState({ hasError: false, errorMessage: '' });
    }
  }

  private handleRetry = (): void => {
    this.setState((prev) => ({
      hasError: false,
      errorMessage: '',
      retryCount: prev.retryCount + 1,
    }));
    this.props.onReset?.();
  };

  render(): ReactNode {
    const { addonId, slotId, title, compact = false, children } = this.props;
    const { hasError, errorMessage, retryCount } = this.state;

    if (!hasError) {
      return (
        <div key={retryCount} className="contents">
          {children}
        </div>
      );
    }

    const label = title?.trim() || addonId?.trim() || 'Extension';

    if (compact) {
      return (
        <div
          role="region"
          aria-label={`Addon unavailable: ${label}`}
          data-testid="addon-error-fallback"
          data-addon-id={addonId ?? 'unknown'}
          data-slot-id={slotId ?? ''}
          className="flex items-center justify-between gap-2 rounded-lg border border-amber-500/25 bg-[var(--hp-surface)] px-2.5 py-2 text-xs shadow-[var(--hp-shadow-xs)]"
        >
          <div className="flex min-w-0 items-center gap-2">
            <AlertTriangle
              className="h-3.5 w-3.5 shrink-0 text-amber-500"
              aria-hidden="true"
            />
            <div className="min-w-0">
              <div className="truncate font-medium text-[var(--hp-text-strong)]">
                Addon unavailable
              </div>
              <div className="truncate text-[11px] text-[var(--hp-text-secondary)]">
                {label}
              </div>
            </div>
          </div>

          <Button
            variant="ghost"
            size="xs"
            aria-label={`Retry ${label}`}
            onClick={this.handleRetry}
            leftIcon={<RefreshCw className="h-3 w-3" aria-hidden="true" />}
          >
            Retry
          </Button>
        </div>
      );
    }

    return (
      <div
        role="region"
        aria-label={`Addon unavailable: ${label}`}
        data-testid="addon-error-fallback"
        data-addon-id={addonId ?? 'unknown'}
        data-slot-id={slotId ?? ''}
        className="rounded-xl border border-amber-500/25 bg-[var(--hp-surface)] p-4 shadow-[var(--hp-shadow-card)]"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex min-w-0 items-start gap-2.5">
            <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-amber-500/25 bg-amber-500/10 text-amber-500">
              <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h4 className="text-sm font-semibold text-[var(--hp-text-strong)]">
                  Addon unavailable
                </h4>
                {addonId && (
                  <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--hp-text-secondary)]">
                    {addonId}
                  </span>
                )}
              </div>
              <p className="mt-1 text-xs leading-relaxed text-[var(--hp-text-secondary)]">
                {errorMessage}
              </p>
            </div>
          </div>

          <Button
            variant="secondary"
            size="xs"
            aria-label={`Retry ${label}`}
            onClick={this.handleRetry}
            leftIcon={<RefreshCw className="h-3 w-3" aria-hidden="true" />}
          >
            Retry
          </Button>
        </div>
      </div>
    );
  }
}
