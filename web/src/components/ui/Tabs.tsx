import type { ComponentType, KeyboardEvent } from 'react';

export interface TabItem<T extends string = string> {
  id: T;
  label: string;
  icon?: ComponentType<{ className?: string }>;
  badge?: string | number;
  disabled?: boolean;
}

export interface TabsProps<T extends string = string> {
  items: ReadonlyArray<TabItem<T>>;
  activeTab: T;
  onChange: (tabId: T) => void;
  ariaLabel?: string;
  variant?: 'underline' | 'pills' | 'segmented';
  className?: string;
}

export function Tabs<T extends string = string>({
  items,
  activeTab,
  onChange,
  ariaLabel = 'Tabs',
  variant = 'underline',
  className = '',
}: TabsProps<T>) {
  const handleKeyDown = (e: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const enabledIndices = items
      .map((item, idx) => (item.disabled ? -1 : idx))
      .filter((idx) => idx >= 0);
    if (enabledIndices.length === 0) return;

    const pos = enabledIndices.indexOf(index);
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') {
      nextIdx = enabledIndices[(pos + 1) % enabledIndices.length];
    } else if (e.key === 'ArrowLeft') {
      nextIdx = enabledIndices[(pos - 1 + enabledIndices.length) % enabledIndices.length];
    } else if (e.key === 'Home') {
      nextIdx = enabledIndices[0];
    } else if (e.key === 'End') {
      nextIdx = enabledIndices[enabledIndices.length - 1];
    }

    if (nextIdx !== null) {
      e.preventDefault();
      onChange(items[nextIdx].id);
    }
  };

  if (variant === 'segmented') {
    return (
      <div
        role="tablist"
        aria-label={ariaLabel}
        className={`inline-flex flex-wrap items-center gap-1 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-subtle)] p-1 ${className}`.trim()}
      >
        {items.map((item, idx) => {
          const Icon = item.icon;
          const active = item.id === activeTab;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={active}
              disabled={item.disabled}
              onClick={() => onChange(item.id)}
              onKeyDown={(e) => handleKeyDown(e, idx)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[13px] font-medium transition-all disabled:cursor-not-allowed disabled:opacity-40 ${
                active
                  ? 'bg-[var(--hp-surface)] text-[var(--hp-text-strong)] shadow-[var(--hp-shadow-xs)] ring-1 ring-inset ring-[var(--hp-border)]'
                  : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
              }`}
            >
              {Icon && <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
              <span className="whitespace-nowrap">{item.label}</span>
              {item.badge !== undefined && (
                <span
                  className={`hp-num rounded-full px-1.5 py-0.5 text-[11px] leading-none ${
                    active
                      ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                      : 'bg-[var(--hp-surface)]/70 text-[var(--hp-text-secondary)]'
                  }`}
                >
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>
    );
  }

  if (variant === 'pills') {
    return (
      <div
        role="tablist"
        aria-label={ariaLabel}
        className={`inline-flex flex-wrap items-center gap-1 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-1 ${className}`.trim()}
      >
        {items.map((item, idx) => {
          const Icon = item.icon;
          const active = item.id === activeTab;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={active}
              disabled={item.disabled}
              onClick={() => onChange(item.id)}
              onKeyDown={(e) => handleKeyDown(e, idx)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[13px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${
                active
                  ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)] ring-1 ring-inset ring-[var(--hp-accent-border)]'
                  : 'text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
              }`}
            >
              {Icon && <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
              <span className="whitespace-nowrap">{item.label}</span>
              {item.badge !== undefined && (
                <span className="hp-num rounded-full bg-[var(--hp-subtle)] px-1.5 py-0.5 text-[11px] leading-none text-[var(--hp-text-secondary)]">
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>
    );
  }

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={`flex items-center gap-1 overflow-x-auto border-b border-[var(--hp-border)] pb-px ${className}`.trim()}
    >
      {items.map((item, idx) => {
        const Icon = item.icon;
        const active = item.id === activeTab;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={active}
            disabled={item.disabled}
            onClick={() => onChange(item.id)}
            onKeyDown={(e) => handleKeyDown(e, idx)}
            className={`relative inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-[13px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${
              active
                ? 'border-[var(--hp-accent)] text-[var(--hp-accent-text)]'
                : 'border-transparent text-[var(--hp-text-secondary)] hover:border-[var(--hp-border-strong)] hover:text-[var(--hp-text-strong)]'
            }`}
          >
            {Icon && <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
            <span className="whitespace-nowrap">{item.label}</span>
            {item.badge !== undefined && (
              <span
                className={`hp-num rounded-full px-1.5 py-0.5 text-[11px] leading-none ${
                  active
                    ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                    : 'bg-[var(--hp-subtle)] text-[var(--hp-text-secondary)]'
                }`}
              >
                {item.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
