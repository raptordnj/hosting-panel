import { apiRequest } from '../../lib/api';
import { useApiMutation } from '../../lib/queryClient';
import {
  UI_MANIFEST_QUERY_KEY,
  type AddonTier,
  type AddonView,
  type AddonsListResponse,
} from '../../core/extensions';

/**
 * Canonical TanStack Query keys for addon lifecycle management & UI manifest.
 */
export const addonsQueryKeys = {
  all: ['addons'] as const,
  detail: (id: string) => ['addons', id] as const,
  uiManifest: UI_MANIFEST_QUERY_KEY,
} as const;

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

/**
 * Typed HTTP client for the microkernel Addon Lifecycle API (/api/v1/addons/*).
 * All lifecycle endpoints are strictly no-store per Global Cache Policy §6/§7.
 */
export const addonsApi = {
  async list(): Promise<AddonsListResponse> {
    const res = await apiRequest<AddonsListResponse>('/api/v1/addons', {
      method: 'GET',
      noStore: true,
    });
    return {
      addons: Array.isArray(res?.addons) ? res.addons : [],
      safe_mode: Boolean(res?.safe_mode),
    };
  },

  get(id: string): Promise<AddonView> {
    return apiRequest<AddonView>(`/api/v1/addons/${enc(id)}`, {
      method: 'GET',
      noStore: true,
    });
  },

  enable(id: string): Promise<AddonView> {
    return apiRequest<AddonView>(`/api/v1/addons/${enc(id)}/enable`, {
      method: 'POST',
      noStore: true,
    });
  },

  disable(id: string): Promise<AddonView> {
    return apiRequest<AddonView>(`/api/v1/addons/${enc(id)}/disable`, {
      method: 'POST',
      noStore: true,
    });
  },

  uninstall(id: string): Promise<void> {
    return apiRequest<void>(`/api/v1/addons/${enc(id)}`, {
      method: 'DELETE',
      noStore: true,
    });
  },
};

export function useEnableAddonMutation(options?: {
  onSuccess?: (addon: AddonView) => void;
  onError?: (err: unknown) => void;
}) {
  return useApiMutation<AddonView, unknown, string>({
    mutationFn: (id) => addonsApi.enable(id),
    invalidateKeys: (_data, id) => [
      addonsQueryKeys.all,
      addonsQueryKeys.detail(id),
      addonsQueryKeys.uiManifest,
    ],
    onSuccess: (addon) => {
      options?.onSuccess?.(addon);
    },
    onError: (err) => {
      options?.onError?.(err);
    },
  });
}

export function useDisableAddonMutation(options?: {
  onSuccess?: (addon: AddonView) => void;
  onError?: (err: unknown) => void;
}) {
  return useApiMutation<AddonView, unknown, string>({
    mutationFn: (id) => addonsApi.disable(id),
    invalidateKeys: (_data, id) => [
      addonsQueryKeys.all,
      addonsQueryKeys.detail(id),
      addonsQueryKeys.uiManifest,
    ],
    onSuccess: (addon) => {
      options?.onSuccess?.(addon);
    },
    onError: (err) => {
      options?.onError?.(err);
    },
  });
}

export function useUninstallAddonMutation(options?: {
  onSuccess?: (id: string) => void;
  onError?: (err: unknown) => void;
}) {
  return useApiMutation<void, unknown, string>({
    mutationFn: (id) => addonsApi.uninstall(id),
    invalidateKeys: (_data, id) => [
      addonsQueryKeys.all,
      addonsQueryKeys.detail(id),
      addonsQueryKeys.uiManifest,
    ],
    onSuccess: (_data, id) => {
      options?.onSuccess?.(id);
    },
    onError: (err) => {
      options?.onError?.(err);
    },
  });
}

export function formatAddonTier(tier: AddonTier): string {
  switch (tier) {
    case 'built_in':
      return 'Built-in';
    case 'out_of_process':
      return 'Out-of-process';
    case 'wasm':
      return 'WASM';
    default:
      return tier;
  }
}

export function isAddonExternal(addon: AddonView): boolean {
  return addon.tier === 'out_of_process' || addon.tier === 'wasm';
}

export type AddonHealthBadgeKind = 'healthy' | 'degraded' | 'isolated' | 'disabled';

export interface AddonHealthBadgeInfo {
  kind: AddonHealthBadgeKind;
  statusTone: string;
  label: string;
}

/**
 * Resolves the primary health & circuit-breaker presentation for an AddonView,
 * mirroring the aggregation precedence in internal/core/addons/registry.go.
 */
export function resolveAddonHealthBadge(addon: AddonView): AddonHealthBadgeInfo {
  if (addon.status === 'disabled' || addon.status === 'installed') {
    return { kind: 'disabled', statusTone: 'disabled', label: 'Disabled' };
  }
  if (
    addon.breaker?.state === 'ISOLATED' ||
    addon.status === 'isolated' ||
    addon.health?.state === 'isolated'
  ) {
    return { kind: 'isolated', statusTone: 'failed', label: 'Isolated' };
  }
  if (
    addon.breaker?.state === 'DEGRADED' ||
    addon.status === 'degraded' ||
    addon.health?.state === 'degraded'
  ) {
    return { kind: 'degraded', statusTone: 'degraded', label: 'Degraded' };
  }
  return { kind: 'healthy', statusTone: 'healthy', label: 'Healthy' };
}

export function isAddonDegradedOrIsolated(addon: AddonView): boolean {
  const badge = resolveAddonHealthBadge(addon);
  return badge.kind === 'degraded' || badge.kind === 'isolated';
}

export function isAddonEnabled(addon: AddonView): boolean {
  return addon.status !== 'disabled' && addon.status !== 'installed';
}

export function formatBytesPerSec(bps?: number): string {
  if (!bps || !Number.isFinite(bps) || bps <= 0) return 'Unlimited';
  if (bps >= 1024 * 1024 * 1024) {
    return `${(bps / (1024 * 1024 * 1024)).toFixed(1)} GB/s`;
  }
  if (bps >= 1024 * 1024) {
    return `${(bps / (1024 * 1024)).toFixed(1)} MB/s`;
  }
  if (bps >= 1024) {
    return `${(bps / 1024).toFixed(0)} KB/s`;
  }
  return `${bps} B/s`;
}
