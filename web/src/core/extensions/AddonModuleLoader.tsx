import * as React from 'react';
import { useEffect, useMemo, useRef, useState, type ComponentType } from 'react';
import { ShieldAlert } from 'lucide-react';
import { apiFetch } from '../../lib/api';
import { Skeleton, SkeletonCard } from '../../components/ui';
import { AddonErrorBoundary } from './AddonErrorBoundary';
import { isSafeInAppPath } from './SchemaAddonView';
import type {
  AddonHostRuntime,
  AddonModuleExports,
  AddonViewProps,
  SlotContext,
  UISlotContribution,
} from './types';

const ADDON_ID_RE = /^[a-z0-9][a-z0-9-]{1,47}$/;
const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const ALLOWED_MODULE_PREFIX_RE = /^\/(?:api\/v1\/)?addons\/([a-z0-9][a-z0-9-]{1,47})\/(.+)$/;

export type AddonUrlValidationResult =
  | { valid: true; normalizedUrl: string; addonId: string }
  | { valid: false; reason: string };

/**
 * Fail-closed validator permitting ONLY same-origin relative URLs strictly under:
 *   - `/addons/<addonId>/...`
 *   - `/api/v1/addons/<addonId>/...`
 *
 * Rejects external origins (`http://`, `https://`, `//...`), dangerous schemes
 * (`javascript:`, `data:`, `blob:`, `file:`), traversal (`..`), and cross-addon paths.
 */
export function validateSameOriginAddonUrl(
  rawUrl: string,
  expectedAddonId?: string,
): AddonUrlValidationResult {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, reason: 'Addon module URL must not be empty.' };
  }
  if (CONTROL_CHAR_RE.test(trimmed) || trimmed.includes('\\')) {
    return { valid: false, reason: 'Addon module URL contains forbidden characters.' };
  }
  if (trimmed.startsWith('//') || SCHEME_RE.test(trimmed)) {
    return {
      valid: false,
      reason: 'External or schemed addon module URLs are strictly forbidden.',
    };
  }
  if (!trimmed.startsWith('/')) {
    return {
      valid: false,
      reason: 'Addon module URL must be a same-origin path starting with /addons/ or /api/v1/addons/.',
    };
  }

  const [pathOnly] = trimmed.split(/[?#]/, 1);
  const decodedForms: string[] = [pathOnly];
  let current = pathOnly;
  const MAX_DECODE_ROUNDS = 4;
  for (let i = 0; i < MAX_DECODE_ROUNDS; i += 1) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      return { valid: false, reason: 'Addon module URL has invalid percent-encoding.' };
    }
    if (next === current) break;
    decodedForms.push(next);
    current = next;
  }

  // Fail closed if percent-encoding has not converged to a fixed point (blocks multi-encoded traversal).
  try {
    if (decodeURIComponent(current) !== current) {
      return {
        valid: false,
        reason: 'Addon module URL contains excessive nested percent-encoding.',
      };
    }
  } catch {
    return { valid: false, reason: 'Addon module URL has invalid percent-encoding.' };
  }

  for (const candidate of decodedForms) {
    if (
      CONTROL_CHAR_RE.test(candidate) ||
      candidate.includes('\\') ||
      candidate.includes('//')
    ) {
      return { valid: false, reason: 'Addon module URL failed safety normalization.' };
    }
    const segments = candidate.split('/');
    if (segments.some((seg) => seg === '..' || seg === '.')) {
      return { valid: false, reason: 'Addon module URL must not contain path traversal segments.' };
    }
    if (candidate.endsWith('/')) {
      return { valid: false, reason: 'Addon module URL must reference a concrete module file.' };
    }
    if (!ALLOWED_MODULE_PREFIX_RE.test(candidate)) {
      return {
        valid: false,
        reason: 'Addon module URL must reside strictly under /addons/<id>/ or /api/v1/addons/<id>/.',
      };
    }
  }

  const finalDecoded = decodedForms[decodedForms.length - 1];
  const rawMatch = ALLOWED_MODULE_PREFIX_RE.exec(pathOnly);
  const decodedMatch = ALLOWED_MODULE_PREFIX_RE.exec(finalDecoded);
  if (!rawMatch || !decodedMatch) {
    return {
      valid: false,
      reason: 'Addon module URL must reside strictly under /addons/<id>/ or /api/v1/addons/<id>/.',
    };
  }

  const resolvedAddonId = rawMatch[1];
  if (resolvedAddonId !== decodedMatch[1] || !ADDON_ID_RE.test(resolvedAddonId)) {
    return { valid: false, reason: 'Invalid addon namespace in module URL.' };
  }

  if (expectedAddonId !== undefined) {
    if (!ADDON_ID_RE.test(expectedAddonId)) {
      return { valid: false, reason: 'Invalid expected addon identifier.' };
    }
    if (resolvedAddonId !== expectedAddonId) {
      return {
        valid: false,
        reason: `Module URL targets addon "${resolvedAddonId}" instead of "${expectedAddonId}".`,
      };
    }
  }

  try {
    const parsed = new URL(trimmed, 'https://panel.local');
    if (
      parsed.origin !== 'https://panel.local' ||
      !ALLOWED_MODULE_PREFIX_RE.test(parsed.pathname)
    ) {
      return { valid: false, reason: 'Module URL resolved outside same-origin addon scope.' };
    }
  } catch {
    return { valid: false, reason: 'Malformed addon module URL.' };
  }

  return {
    valid: true,
    normalizedUrl: trimmed,
    addonId: resolvedAddonId,
  };
}

export type ScopedAddonApiPathResult =
  | { valid: true; normalizedPath: string }
  | { valid: false; reason: string };

/**
 * Fail-closed validator restricting addon `host.apiFetch` calls strictly to the
 * addon's own same-origin `/api/v1/addons/<addonId>/...` API prefix.
 * Blocks cross-addon paths, core `/api/v1/*` routes, schemes, traversal (`..`),
 * multi-encoded traversal, and reserved lifecycle endpoints (`/enable`, `/disable`).
 */
export function validateScopedAddonApiPath(
  rawPath: string,
  addonId: string,
): ScopedAddonApiPathResult {
  if (!ADDON_ID_RE.test(addonId)) {
    return { valid: false, reason: 'Invalid addon identifier for scoped API request.' };
  }
  if (typeof rawPath !== 'string') {
    return { valid: false, reason: 'Addon API request path must be a string.' };
  }
  const trimmed = rawPath.trim();
  if (!trimmed) {
    return { valid: false, reason: 'Addon API request path must not be empty.' };
  }
  if (CONTROL_CHAR_RE.test(trimmed) || trimmed.includes('\\')) {
    return { valid: false, reason: 'Addon API request path contains forbidden characters.' };
  }
  if (trimmed.startsWith('//') || SCHEME_RE.test(trimmed)) {
    return {
      valid: false,
      reason: 'External or schemed URLs are strictly forbidden in addon apiFetch.',
    };
  }
  if (!trimmed.startsWith('/')) {
    return {
      valid: false,
      reason: `Addon API request must be a same-origin path under /api/v1/addons/${addonId}/.`,
    };
  }

  const basePrefix = `/api/v1/addons/${addonId}/`;
  const [pathOnly] = trimmed.split(/[?#]/, 1);
  const decodedForms: string[] = [pathOnly];
  let current = pathOnly;
  const MAX_DECODE_ROUNDS = 4;
  for (let i = 0; i < MAX_DECODE_ROUNDS; i += 1) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      return { valid: false, reason: 'Addon API request path has invalid percent-encoding.' };
    }
    if (next === current) break;
    decodedForms.push(next);
    current = next;
  }

  try {
    if (decodeURIComponent(current) !== current) {
      return {
        valid: false,
        reason: 'Addon API request path contains excessive nested percent-encoding.',
      };
    }
  } catch {
    return { valid: false, reason: 'Addon API request path has invalid percent-encoding.' };
  }

  for (const candidate of decodedForms) {
    if (
      CONTROL_CHAR_RE.test(candidate) ||
      candidate.includes('\\') ||
      candidate.includes('//')
    ) {
      return { valid: false, reason: 'Addon API request path failed safety normalization.' };
    }
    const segments = candidate.split('/');
    if (segments.some((seg) => seg === '..' || seg === '.')) {
      return {
        valid: false,
        reason: 'Path traversal segments are strictly forbidden in addon apiFetch.',
      };
    }
    if (!candidate.startsWith(basePrefix) || candidate.length <= basePrefix.length) {
      return {
        valid: false,
        reason: `Addon API request must stay strictly inside ${basePrefix}.`,
      };
    }
    const relSub = candidate.slice(basePrefix.length).replace(/\/+$/, '').toLowerCase();
    if (
      relSub === 'enable' ||
      relSub === 'disable' ||
      relSub.startsWith('enable/') ||
      relSub.startsWith('disable/')
    ) {
      return {
        valid: false,
        reason: 'Reserved addon lifecycle endpoints (/enable, /disable) are forbidden.',
      };
    }
  }

  try {
    const parsed = new URL(trimmed, 'https://panel.local');
    if (
      parsed.origin !== 'https://panel.local' ||
      !parsed.pathname.startsWith(basePrefix) ||
      parsed.pathname.length <= basePrefix.length
    ) {
      return {
        valid: false,
        reason: `Addon API request resolved outside ${basePrefix}.`,
      };
    }
    const parsedRelSub = parsed.pathname.slice(basePrefix.length).replace(/\/+$/, '').toLowerCase();
    if (
      parsedRelSub === 'enable' ||
      parsedRelSub === 'disable' ||
      parsedRelSub.startsWith('enable/') ||
      parsedRelSub.startsWith('disable/')
    ) {
      return {
        valid: false,
        reason: 'Reserved addon lifecycle endpoints (/enable, /disable) are forbidden.',
      };
    }
  } catch {
    return { valid: false, reason: 'Malformed addon API request path.' };
  }

  return { valid: true, normalizedPath: trimmed };
}

/**
 * Constructs a frozen, least-privilege `AddonHostRuntime` facade scoped to `addonId`.
 */
export function createAddonHostRuntime(
  addonId: string,
  getNavigate?: () => ((path: string) => void) | undefined,
): AddonHostRuntime {
  const scopedApiFetch = async <T = unknown>(
    path: string,
    init?: RequestInit,
  ): Promise<T> => {
    const check = validateScopedAddonApiPath(path, addonId);
    if (!check.valid) {
      throw new Error(check.reason);
    }
    return apiFetch<T>(check.normalizedPath, {
      ...init,
      cache: 'no-store',
    });
  };

  const safeNavigate = (rawPath: string): void => {
    const trimmed = typeof rawPath === 'string' ? rawPath.trim() : '';
    if (!isSafeInAppPath(trimmed)) {
      throw new Error(`Blocked unsafe in-app navigation path: "${String(rawPath)}"`);
    }
    const nav = getNavigate?.();
    if (nav) {
      nav(trimmed);
      return;
    }
    if (typeof window !== 'undefined' && window.history?.pushState) {
      const current = `${window.location.pathname}${window.location.search}`;
      if (current !== trimmed) {
        window.history.pushState(null, '', trimmed);
      }
      window.dispatchEvent(new PopStateEvent('popstate'));
    }
  };

  return Object.freeze({
    React,
    apiFetch: scopedApiFetch,
    navigate: safeNavigate,
  });
}

/**
 * React hook returning a referentially stable `AddonHostRuntime` for an addon view.
 */
export function useAddonHostRuntime(
  addonId: string,
  onNavigatePath?: (path: string) => void,
): AddonHostRuntime {
  const navRef = useRef(onNavigatePath);
  navRef.current = onNavigatePath;

  return useMemo(
    () => createAddonHostRuntime(addonId, () => navRef.current),
    [addonId],
  );
}

export type AddonModuleImporter = (url: string) => Promise<AddonModuleExports>;

const defaultNativeImporter: AddonModuleImporter = (url) =>
  import(/* @vite-ignore */ url) as Promise<AddonModuleExports>;

export interface AddonModuleLoaderProps {
  addonId: string;
  entryUrl: string;
  contribution: UISlotContribution;
  context?: SlotContext;
  onNavigatePath?: (path: string) => void;
  compact?: boolean;
  /** Optional custom importer injected in unit tests; defaults to native ESM dynamic import(). */
  importer?: AddonModuleImporter;
}

function AddonModuleLoaderInner({
  addonId,
  entryUrl,
  contribution,
  context,
  onNavigatePath,
  compact = false,
  importer = defaultNativeImporter,
}: AddonModuleLoaderProps) {
  const resolvedNavigate = onNavigatePath ?? context?.onNavigatePath;
  const host = useAddonHostRuntime(addonId, resolvedNavigate);
  const validation = validateSameOriginAddonUrl(entryUrl, addonId);
  const [loadedComponent, setLoadedComponent] =
    useState<ComponentType<AddonViewProps> | null>(null);
  const [loadError, setLoadError] = useState<Error | null>(null);
  const [loading, setLoading] = useState<boolean>(validation.valid);

  const normalizedUrl = validation.valid ? validation.normalizedUrl : null;

  useEffect(() => {
    if (!normalizedUrl) {
      setLoadedComponent(null);
      setLoadError(null);
      setLoading(false);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setLoadError(null);
    setLoadedComponent(null);

    importer(normalizedUrl)
      .then((mod) => {
        if (cancelled) return;
        const Comp = mod?.default ?? mod?.AddonView ?? mod?.Component;
        if (typeof Comp !== 'function') {
          throw new Error(
            `Addon module "${normalizedUrl}" did not export a valid React component.`,
          );
        }
        setLoadedComponent(() => Comp);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setLoadError(
          err instanceof Error ? err : new Error('Failed to load addon ESM module.'),
        );
        setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [normalizedUrl, importer]);

  // Fail-closed security block for unsafe / cross-origin URLs (NEVER calls import()).
  if (!validation.valid) {
    return (
      <div
        role="region"
        aria-label={`Blocked addon module: ${contribution.title}`}
        data-testid="addon-module-blocked"
        data-addon-id={addonId}
        className={`rounded-xl border border-rose-500/25 bg-[var(--hp-surface)] shadow-[var(--hp-shadow-xs)] ${
          compact ? 'px-3 py-2 text-xs' : 'p-4'
        }`}
      >
        <div className="flex items-start gap-2.5">
          <ShieldAlert
            className="mt-0.5 h-4 w-4 shrink-0 text-rose-500"
            aria-hidden="true"
          />
          <div className="min-w-0">
            <div className="text-xs font-semibold text-[var(--hp-text-strong)]">
              Blocked unsafe addon module
            </div>
            <p className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
              {validation.reason}
            </p>
          </div>
        </div>
      </div>
    );
  }

  // Propagate runtime import failure into AddonErrorBoundary so user gets calm fallback + retry.
  if (loadError) {
    throw loadError;
  }

  if (loading || !loadedComponent) {
    if (compact) {
      return (
        <div
          role="status"
          aria-label={`Loading ${contribution.title}`}
          data-testid="addon-module-loading"
          className="rounded-lg border border-[var(--hp-border)] bg-[var(--hp-surface)] px-3 py-2"
        >
          <Skeleton className="h-3.5 w-24" />
        </div>
      );
    }
    return (
      <div
        role="status"
        aria-label={`Loading ${contribution.title}`}
        data-testid="addon-module-loading"
      >
        <SkeletonCard rows={2} />
      </div>
    );
  }

  const AddonComponent = loadedComponent;
  return (
    <AddonComponent
      addonId={addonId}
      contribution={contribution}
      context={context}
      onNavigatePath={resolvedNavigate}
      host={host}
    />
  );
}

/**
 * Native ESM dynamic module loader restricted strictly to same-origin `/addons/<id>/...`
 * or `/api/v1/addons/<id>/...` paths, with built-in loading skeleton and Error Boundary containment.
 */
export function AddonModuleLoader(props: AddonModuleLoaderProps) {
  return (
    <AddonErrorBoundary
      addonId={props.addonId}
      slotId={props.contribution.slot}
      title={props.contribution.title}
      compact={props.compact}
      resetKey={props.entryUrl}
    >
      <AddonModuleLoaderInner {...props} />
    </AddonErrorBoundary>
  );
}
