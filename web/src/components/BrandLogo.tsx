import { useId } from 'react';

export interface HoistLogoMarkProps {
  /** Width and height in pixels (square aspect ratio). Defaults to 32. */
  size?: number;
  /**
   * 'badge': Full futuristic faceted dark-slate chassis + luminous H-chevron monolith.
   * 'mark':  Borderless geometric H-chevron emblem for inline/monochrome contexts.
   */
  variant?: 'badge' | 'mark';
  className?: string;
  /** Set true when an adjacent label already provides the accessible name. */
  decorative?: boolean;
}

/**
 * Futuristic geometric emblem for Hoist Panel:
 * two precision-beveled vertical monolith pylons forming an "H", bridged by an
 * ascending lift-chevron vector and apex telemetry node inside a faceted aerospace frame.
 */
export function HoistLogoMark({
  size = 32,
  variant = 'badge',
  className = '',
  decorative = false,
}: HoistLogoMarkProps) {
  const rawId = useId();
  const uid = rawId.replace(/[^a-zA-Z0-9_-]/g, '');
  const bgGradId = `hoist-bg-${uid}`;
  const rimGradId = `hoist-rim-${uid}`;
  const chevronGradId = `hoist-chevron-${uid}`;
  const pylonGradId = `hoist-pylon-${uid}`;
  const coreGradId = `hoist-core-${uid}`;

  const a11yProps = decorative
    ? { 'aria-hidden': true as const }
    : { role: 'img' as const, 'aria-label': 'Hoist Panel' };

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      fill="none"
      className={`shrink-0 ${className}`.trim()}
      {...a11yProps}
    >
      <defs>
        <linearGradient id={bgGradId} x1="6" y1="4" x2="58" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0f172a" />
          <stop offset="52%" stopColor="#142347" />
          <stop offset="100%" stopColor="#1e1b4b" />
        </linearGradient>
        <linearGradient id={rimGradId} x1="8" y1="4" x2="56" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.85" />
          <stop offset="48%" stopColor="#2563eb" stopOpacity="0.55" />
          <stop offset="100%" stopColor="#6366f1" stopOpacity="0.75" />
        </linearGradient>
        <linearGradient id={pylonGradId} x1="16" y1="14" x2="48" y2="52" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#f8fafc" />
          <stop offset="100%" stopColor="#bae6fd" />
        </linearGradient>
        <linearGradient id={chevronGradId} x1="20" y1="44" x2="44" y2="16" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#2563eb" />
          <stop offset="55%" stopColor="#06b6d4" />
          <stop offset="100%" stopColor="#67e8f9" />
        </linearGradient>
        <radialGradient id={coreGradId} cx="32" cy="18" r="10" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ffffff" />
          <stop offset="55%" stopColor="#38bdf8" />
          <stop offset="100%" stopColor="#2563eb" stopOpacity="0" />
        </radialGradient>
      </defs>

      {variant === 'badge' && (
        <>
          {/* Faceted aerospace squircle chassis */}
          <rect
            x="2.5"
            y="2.5"
            width="59"
            height="59"
            rx="15"
            fill={`url(#${bgGradId})`}
            stroke={`url(#${rimGradId})`}
            strokeWidth="2"
          />
          {/* Subtle top specular horizon highlight */}
          <path
            d="M17 5.5H47"
            stroke="#7dd3fc"
            strokeOpacity="0.45"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
          {/* Precision orbital corner ticks */}
          <path
            d="M11 17V13C11 11.9 11.9 11 13 11H17M47 11H51C52.1 11 53 11.9 53 13V17M53 47V51C53 52.1 52.1 53 51 53H47M17 53H13C11.9 53 11 52.1 11 51V47"
            stroke="#38bdf8"
            strokeOpacity="0.24"
            strokeWidth="1.35"
            strokeLinecap="round"
          />
        </>
      )}

      {/* Left beveled monolith pylon of "H" */}
      <path
        d="M16.5 18.5L22.5 14.5V49.5L16.5 46V18.5Z"
        fill={variant === 'badge' ? `url(#${pylonGradId})` : `url(#${chevronGradId})`}
      />

      {/* Right beveled monolith pylon of "H" */}
      <path
        d="M47.5 18.5L41.5 14.5V49.5L47.5 46V18.5Z"
        fill={variant === 'badge' ? `url(#${pylonGradId})` : `url(#${chevronGradId})`}
      />

      {/* Ascending lift-chevron bridge (transforms H crossbar into upward hoist thrust) */}
      <path
        d="M22.5 38.5L32 27.5L41.5 38.5V44.8L32 34.2L22.5 44.8V38.5Z"
        fill={`url(#${chevronGradId})`}
      />

      {/* Secondary upper vector chevron for futuristic depth */}
      <path
        d="M25.5 29L32 21.8L38.5 29"
        stroke="#67e8f9"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />

      {/* Apex telemetry diamond node */}
      <path
        d="M32 13L35.2 16.5L32 20L28.8 16.5L32 13Z"
        fill={variant === 'badge' ? '#e0f2fe' : '#06b6d4'}
      />
      {variant === 'badge' && (
        <circle cx="32" cy="16.5" r="2.2" fill={`url(#${coreGradId})`} />
      )}
    </svg>
  );
}

export interface HoistWordmarkProps {
  compact?: boolean;
  subtitle?: string;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

const WORDMARK_SIZES: Record<'sm' | 'md' | 'lg', { mark: number; title: string; sub: string }> = {
  sm: { mark: 28, title: 'text-xs', sub: 'text-[10px]' },
  md: { mark: 32, title: 'text-sm', sub: 'text-[11px]' },
  lg: { mark: 44, title: 'text-lg', sub: 'text-xs' },
};

/**
 * Paired Hoist Panel futuristic logo mark + typography lockup.
 */
export function HoistWordmark({
  compact = false,
  subtitle = 'Cloud Control',
  size = 'md',
  className = '',
}: HoistWordmarkProps) {
  const dims = WORDMARK_SIZES[size];
  return (
    <span className={`inline-flex min-w-0 items-center gap-2.5 ${className}`.trim()}>
      <HoistLogoMark size={dims.mark} decorative={true} />
      {!compact && (
        <span className="min-w-0 text-left">
          <span
            className={`block truncate font-semibold tracking-tight text-[var(--hp-text-strong)] ${dims.title}`}
          >
            Hoist Panel
          </span>
          {subtitle && (
            <span className={`block truncate text-[var(--hp-text-secondary)] ${dims.sub}`}>
              {subtitle}
            </span>
          )}
        </span>
      )}
    </span>
  );
}
