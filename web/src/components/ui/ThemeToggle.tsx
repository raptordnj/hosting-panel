import { Moon, Sun } from 'lucide-react';
import { useTheme } from '../../lib/theme';

export interface ThemeToggleProps {
  compact?: boolean;
  className?: string;
}

export function ThemeToggle({ compact = false, className = '' }: ThemeToggleProps) {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === 'dark';

  return (
    <button
      type="button"
      onClick={toggleTheme}
      aria-label={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
      title={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
      className={`inline-flex items-center gap-1.5 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] text-xs font-medium text-[var(--hp-text-secondary)] shadow-[var(--hp-shadow-xs)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--hp-ring)] ${
        compact ? 'h-8 w-8 justify-center p-0' : 'h-8 px-2.5'
      } ${className}`.trim()}
    >
      {isDark ? (
        <Sun className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
      ) : (
        <Moon className="h-3.5 w-3.5 text-[var(--hp-text-secondary)]" aria-hidden="true" />
      )}
      {!compact && <span className="hidden sm:inline">{isDark ? 'Light' : 'Dark'}</span>}
    </button>
  );
}
