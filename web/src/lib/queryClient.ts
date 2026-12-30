import {
  QueryClient,
  useMutation,
  useQueryClient,
  type QueryKey,
  type UseMutationOptions,
  type UseMutationResult,
} from '@tanstack/react-query';
import { ApiError } from './api';
import type { AuditLogFilter, MetricsWindow, RoleBindingFilter } from './types';

/**
 * Canonical TanStack Query keys aligned with backend cache key namespaces.
 */
export const queryKeys = {
  auth: {
    session: ['auth', 'session'] as const,
    tokens: ['auth', 'tokens'] as const,
    audit: ['auth', 'audit'] as const,
    auditFiltered: (filter?: AuditLogFilter) =>
      filter ? (['auth', 'audit', filter] as const) : (['auth', 'audit'] as const),
  },
  tenancy: {
    zones: ['tenancy', 'zones'] as const,
    zone: (zoneId: string) => ['tenancy', 'zones', zoneId] as const,
    allSubzones: ['tenancy', 'subzones'] as const,
    subzones: (zoneId: string) => ['tenancy', 'subzones', zoneId] as const,
    roleBindings: (filter?: RoleBindingFilter) =>
      filter ? (['tenancy', 'role-bindings', filter] as const) : (['tenancy', 'role-bindings'] as const),
  },
  nodes: {
    all: ['nodes'] as const,
    detail: (nodeId: string) => ['nodes', nodeId] as const,
    drift: (nodeId: string) => ['nodes', nodeId, 'drift'] as const,
  },
  runtimes: {
    matrix: ['runtimes', 'matrix'] as const,
    available: (providerId?: string) =>
      providerId ? (['runtimes', 'available', providerId] as const) : (['runtimes', 'available'] as const),
    installed: (nodeId: string) => ['runtimes', 'installed', nodeId] as const,
  },
  apps: {
    all: ['apps'] as const,
    detail: (appId: string) => ['apps', appId] as const,
    secretsMasked: (appId: string) => ['apps', appId, 'secrets', 'masked'] as const,
    dbEngines: ['db-engines'] as const,
    dbAttachments: (appId: string) => ['apps', appId, 'db-attachments'] as const,
    workflows: (appId: string) => ['apps', appId, 'workflows'] as const,
  },
  observability: {
    processStatus: (appId: string) => ['observability', 'process', appId] as const,
    liveMetrics: (appId: string) => ['observability', 'metrics', 'live', appId] as const,
    metricsSummary: (appId: string, window: MetricsWindow) =>
      ['observability', 'metrics', 'summary', appId, window] as const,
    activeAlerts: ['observability', 'alerts', 'active'] as const,
    alertRules: ['observability', 'alert-rules'] as const,
    wizardSchemas: ['observability', 'wizard', 'schemas'] as const,
  },
} as const;

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 15_000,
        refetchOnWindowFocus: false,
        retry: (failureCount, error) => {
          if (
            error instanceof ApiError &&
            (error.status === 401 || error.status === 403 || error.status === 404)
          ) {
            return false;
          }
          return failureCount < 1;
        },
      },
      mutations: {
        retry: false,
      },
    },
  });
}

export type InvalidateKeysSpec<TData, TVariables> =
  | ReadonlyArray<QueryKey>
  | ((data: TData, variables: TVariables) => ReadonlyArray<QueryKey>);

export interface UseApiMutationOptions<
  TData = unknown,
  TError = ApiError,
  TVariables = void,
  TContext = unknown,
> extends UseMutationOptions<TData, TError, TVariables, TContext> {
  /**
   * Query keys to invalidate IMMEDIATELY upon mutation success (Global Cache Policy §7).
   */
  invalidateKeys: InvalidateKeysSpec<TData, TVariables>;
}

/**
 * TanStack Query mutation wrapper enforcing Global High-RPS Cache Policy §7:
 * immediately calls `queryClient.invalidateQueries` for every affected query key
 * on mutation success rather than waiting for stale timers.
 */
export function useApiMutation<
  TData = unknown,
  TError = ApiError,
  TVariables = void,
  TContext = unknown,
>(
  options: UseApiMutationOptions<TData, TError, TVariables, TContext>,
): UseMutationResult<TData, TError, TVariables, TContext> {
  const queryClient = useQueryClient();
  const { invalidateKeys, onSuccess, ...rest } = options;

  return useMutation<TData, TError, TVariables, TContext>({
    ...rest,
    onSuccess: async (data, variables, onMutateResult, context) => {
      const keys =
        typeof invalidateKeys === 'function' ? invalidateKeys(data, variables) : invalidateKeys;
      await Promise.all(
        keys.map((queryKey) => queryClient.invalidateQueries({ queryKey })),
      );
      if (onSuccess) {
        await onSuccess(data, variables, onMutateResult, context);
      }
    },
  });
}
