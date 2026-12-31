import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiRequest } from '../../lib/api';
import {
  isValidUISlotId,
  UI_SLOT_IDS,
  type LocalSlotRegistration,
  type ResolvedSlotContribution,
  type UIAddonMetadata,
  type UIManifest,
  type UISlotContribution,
  type UISlotID,
} from './types';

/**
 * Canonical TanStack Query key for GET /api/v1/ui/manifest.
 * Must be invalidated immediately on addon enable/disable/uninstall mutations.
 */
export const UI_MANIFEST_QUERY_KEY = ['ui-manifest'] as const;

export const EMPTY_UI_MANIFEST: UIManifest = {
  safe_mode: false,
  generated_at: '',
  addons: [],
  slots: {},
};

interface ManifestQueryPayload {
  manifest: UIManifest;
  error: unknown;
}

export function normalizeUIManifest(raw: unknown): UIManifest {
  if (!raw || typeof raw !== 'object') {
    return EMPTY_UI_MANIFEST;
  }

  const obj = raw as Partial<UIManifest>;
  const safeMode = Boolean(obj.safe_mode);
  const generatedAt = typeof obj.generated_at === 'string' ? obj.generated_at : '';
  const addons: UIAddonMetadata[] = Array.isArray(obj.addons) ? obj.addons : [];
  const normalizedSlots: Partial<Record<UISlotID, UISlotContribution[]>> = {};

  if (obj.slots && typeof obj.slots === 'object') {
    for (const [rawSlotId, rawList] of Object.entries(obj.slots)) {
      if (!isValidUISlotId(rawSlotId) || !Array.isArray(rawList)) {
        continue;
      }
      normalizedSlots[rawSlotId] = rawList
        .filter(
          (item): item is UISlotContribution =>
            Boolean(item && typeof item === 'object' && typeof item.id === 'string' && item.id.trim()),
        )
        .map((item) => ({
          ...item,
          slot: rawSlotId,
          order: typeof item.order === 'number' && Number.isFinite(item.order) ? item.order : 0,
        }));
    }
  }

  return {
    safe_mode: safeMode,
    generated_at: generatedAt,
    addons,
    slots: normalizedSlots,
  };
}

function compareContributions(
  a: ResolvedSlotContribution,
  b: ResolvedSlotContribution,
): number {
  const orderA = typeof a.order === 'number' && Number.isFinite(a.order) ? a.order : 0;
  const orderB = typeof b.order === 'number' && Number.isFinite(b.order) ? b.order : 0;
  if (orderA !== orderB) return orderA - orderB;

  const addonA = a.addon_id ?? '';
  const addonB = b.addon_id ?? '';
  if (addonA !== addonB) return addonA.localeCompare(addonB);

  return a.id.localeCompare(b.id);
}

export interface ExtensionRegistryContextValue {
  manifest: UIManifest;
  safeMode: boolean;
  isLoading: boolean;
  isFetching: boolean;
  error: unknown;
  refetch: () => Promise<void>;
  slots: Record<UISlotID, ReadonlyArray<ResolvedSlotContribution>>;
  getSlotContributions: (slotId: UISlotID) => ReadonlyArray<ResolvedSlotContribution>;
  registerBuiltin: (registration: LocalSlotRegistration) => () => void;
  unregisterBuiltin: (slotId: UISlotID, contributionId: string) => void;
}

const EMPTY_SLOTS_RECORD: Record<UISlotID, ReadonlyArray<ResolvedSlotContribution>> =
  UI_SLOT_IDS.reduce(
    (acc, slotId) => {
      acc[slotId] = [];
      return acc;
    },
    {} as Record<UISlotID, ReadonlyArray<ResolvedSlotContribution>>,
  );

const DEFAULT_CONTEXT_VALUE: ExtensionRegistryContextValue = {
  manifest: EMPTY_UI_MANIFEST,
  safeMode: false,
  isLoading: false,
  isFetching: false,
  error: null,
  refetch: async () => {},
  slots: EMPTY_SLOTS_RECORD,
  getSlotContributions: () => [],
  registerBuiltin: () => () => {},
  unregisterBuiltin: () => {},
};

const ExtensionRegistryContext =
  createContext<ExtensionRegistryContextValue>(DEFAULT_CONTEXT_VALUE);

export interface ExtensionRegistryProviderProps {
  children: ReactNode;
  /** Set to false when unauthenticated to skip fetching /api/v1/ui/manifest. */
  enabled?: boolean;
  /** Optional initial or static manifest (used immediately or in tests with disableFetch). */
  initialManifest?: UIManifest;
  /** Disable network fetching of /api/v1/ui/manifest (e.g. unit tests with initialManifest). */
  disableFetch?: boolean;
  /** Optional initial local built-in slot registrations. */
  initialBuiltins?: ReadonlyArray<LocalSlotRegistration>;
}

/**
 * Fetches GET /api/v1/ui/manifest via TanStack Query and merges remote contributions
 * with local built-in registrations. Degrades gracefully to an empty manifest on
 * unauthenticated responses or transient backend errors without breaking the core UI.
 */
export function ExtensionRegistryProvider({
  children,
  enabled = true,
  initialManifest,
  disableFetch = false,
  initialBuiltins,
}: ExtensionRegistryProviderProps) {
  const [builtins, setBuiltins] = useState<LocalSlotRegistration[]>(() =>
    initialBuiltins ? [...initialBuiltins] : [],
  );

  const manifestQuery = useQuery<ManifestQueryPayload>({
    queryKey: UI_MANIFEST_QUERY_KEY,
    enabled: enabled && !disableFetch,
    staleTime: 0,
    retry: false,
    queryFn: async ({ signal }) => {
      try {
        const raw = await apiRequest<UIManifest>('/api/v1/ui/manifest', {
          method: 'GET',
          noStore: true,
          signal,
        });
        return {
          manifest: normalizeUIManifest(raw),
          error: null,
        };
      } catch (err) {
        // Propagate cancelled fetches so React StrictMode / rapid invalidations do not
        // overwrite a valid cached manifest with EMPTY_UI_MANIFEST.
        if (
          signal?.aborted ||
          (err instanceof DOMException && err.name === 'AbortError')
        ) {
          throw err;
        }
        // Fail-safe degradation: never crash or block the core Hosting Panel UI.
        return {
          manifest: EMPTY_UI_MANIFEST,
          error: err,
        };
      }
    },
  });

  const manifest = useMemo<UIManifest>(() => {
    if (disableFetch) {
      return initialManifest ? normalizeUIManifest(initialManifest) : EMPTY_UI_MANIFEST;
    }
    if (manifestQuery.data?.manifest) {
      return manifestQuery.data.manifest;
    }
    return initialManifest ? normalizeUIManifest(initialManifest) : EMPTY_UI_MANIFEST;
  }, [disableFetch, initialManifest, manifestQuery.data]);

  const registerBuiltin = useCallback((registration: LocalSlotRegistration): (() => void) => {
    if (!isValidUISlotId(registration.slot)) {
      return () => {};
    }
    setBuiltins((prev) => {
      const next = prev.filter(
        (existing) =>
          !(existing.slot === registration.slot && existing.id === registration.id),
      );
      return [...next, registration];
    });
    return () => {
      setBuiltins((prev) =>
        prev.filter(
          (existing) =>
            !(existing.slot === registration.slot && existing.id === registration.id),
        ),
      );
    };
  }, []);

  const unregisterBuiltin = useCallback((slotId: UISlotID, contributionId: string): void => {
    setBuiltins((prev) =>
      prev.filter(
        (existing) => !(existing.slot === slotId && existing.id === contributionId),
      ),
    );
  }, []);

  const slots = useMemo<Record<UISlotID, ReadonlyArray<ResolvedSlotContribution>>>(() => {
    const map = {} as Record<UISlotID, ResolvedSlotContribution[]>;
    for (const slotId of UI_SLOT_IDS) {
      map[slotId] = [];
    }

    const seenBySlot = new Map<UISlotID, Set<string>>();
    for (const slotId of UI_SLOT_IDS) {
      seenBySlot.set(slotId, new Set<string>());
    }

    // Add remote manifest contributions first
    for (const slotId of UI_SLOT_IDS) {
      const remoteItems = manifest.slots[slotId] ?? [];
      const seen = seenBySlot.get(slotId)!;
      for (const item of remoteItems) {
        const key = `${item.addon_id ?? ''}::${item.id}`;
        if (seen.has(key)) continue;
        seen.add(key);
        map[slotId].push({
          ...item,
          slot: slotId,
          source: 'remote',
        });
      }
    }

    // Merge local built-in registrations
    for (const reg of builtins) {
      if (!isValidUISlotId(reg.slot)) continue;
      const seen = seenBySlot.get(reg.slot)!;
      const key = `${reg.addon_id ?? 'builtin'}::${reg.id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      map[reg.slot].push({
        ...reg,
        addon_id: reg.addon_id ?? 'builtin',
        source: 'builtin',
      });
    }

    for (const slotId of UI_SLOT_IDS) {
      map[slotId].sort(compareContributions);
    }

    return map;
  }, [manifest, builtins]);

  const getSlotContributions = useCallback(
    (slotId: UISlotID): ReadonlyArray<ResolvedSlotContribution> => slots[slotId] ?? [],
    [slots],
  );

  const refetch = useCallback(async () => {
    if (enabled && !disableFetch) {
      await manifestQuery.refetch();
    }
  }, [enabled, disableFetch, manifestQuery]);

  const value = useMemo<ExtensionRegistryContextValue>(
    () => ({
      manifest,
      safeMode: manifest.safe_mode,
      isLoading: enabled && !disableFetch ? manifestQuery.isLoading : false,
      isFetching: enabled && !disableFetch ? manifestQuery.isFetching : false,
      error: manifestQuery.data?.error ?? null,
      refetch,
      slots,
      getSlotContributions,
      registerBuiltin,
      unregisterBuiltin,
    }),
    [
      manifest,
      enabled,
      disableFetch,
      manifestQuery.isLoading,
      manifestQuery.isFetching,
      manifestQuery.data?.error,
      refetch,
      slots,
      getSlotContributions,
      registerBuiltin,
      unregisterBuiltin,
    ],
  );

  return (
    <ExtensionRegistryContext.Provider value={value}>
      {children}
    </ExtensionRegistryContext.Provider>
  );
}

/**
 * Full access to the ExtensionRegistry context (manifest, slots, local registration).
 */
export function useExtensionRegistry(): ExtensionRegistryContextValue {
  return useContext(ExtensionRegistryContext);
}

/**
 * Reads the active UIManifest fetched from GET /api/v1/ui/manifest.
 */
export function useUIManifest() {
  const { manifest, safeMode, isLoading, isFetching, error, refetch } =
    useExtensionRegistry();
  return {
    manifest,
    safeMode,
    isLoading,
    isFetching,
    error,
    refetch,
  };
}

/**
 * Returns deterministically ordered contributions for one of the 8 fixed UI slots.
 */
export function useSlotContributions(
  slotId: UISlotID,
): ReadonlyArray<ResolvedSlotContribution> {
  const { slots } = useExtensionRegistry();
  return slots[slotId] ?? [];
}
