import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { useQueries, useQuery } from '@tanstack/react-query';
import { api, ApiError } from './api';
import { queryKeys } from './queryClient';
import type { Role, RoleBinding, Subzone, Zone } from './types';

export type ZoneAccessMode = 'cascade' | 'direct_only';

export type ActiveScope =
  | { kind: 'all' }
  | { kind: 'zone'; zoneId: string; mode: ZoneAccessMode }
  | { kind: 'subzone'; zoneId: string; subzoneId: string };

export interface VisibleZoneEntry {
  zone: Zone;
  mode: ZoneAccessMode;
  roles: Role[];
}

export interface EffectiveScope {
  isGlobalAdmin: boolean;
  isGlobalAuditor: boolean;
  hasAllAccess: boolean;
  canSelectAllScopes: boolean;
  canViewAdminTabs: boolean;
  zoneCascadeIds: Set<string>;
  zoneOnlyIds: Set<string>;
  subzoneOnlyPairs: Map<string, Set<string>>;
  subzoneOnlyIds: Set<string>;
  visibleZones: VisibleZoneEntry[];
  visibleSubzones: Subzone[];
  hasAnyAccess: boolean;
  defaultScope: ActiveScope | null;
  canViewZoneSettings: (zoneId: string) => boolean;
  canManageSubzones: (zoneId: string) => boolean;
  canManageMembers: (zoneId?: string | null, subzoneId?: string | null) => boolean;
}

/**
 * Computes fail-closed visible Zones, Subzones, and Admin capabilities from a user's
 * composable 4-scope RoleBindings (`global`, `zone_cascade`, `zone_only`, `subzone_only`).
 *
 * Invariants:
 * - `global_admin`: All Scopes + Admin tabs (Nodes, Runtimes, Zones & RBAC).
 * - `zone_only(Z)`: Zone Z direct scope ONLY; NEVER shows child Subzones of Z.
 * - `subzone_only(Z, S)`: Subzone S ONLY; NEVER shows parent Zone Z or sibling Subzones.
 * - Composable `zone_only(Z) + subzone_only(Z, S1)`: EXACT union of Zone Z direct + Subzone S1.
 */
export function computeEffectiveScope(
  bindings: readonly RoleBinding[],
  zones: readonly Zone[],
  subzones: readonly Subzone[],
): EffectiveScope {
  let isGlobalAdmin = false;
  let isGlobalAuditor = false;

  const zoneCascadeIds = new Set<string>();
  const zoneOnlyIds = new Set<string>();
  const subzoneOnlyIds = new Set<string>();
  const subzoneOnlyPairs = new Map<string, Set<string>>();
  const zoneRoles = new Map<string, Set<Role>>();
  const zoneCascadeOwnerIds = new Set<string>();
  const zoneOnlyOwnerIds = new Set<string>();
  const subzoneOwnerIds = new Set<string>();

  const addZoneRole = (zoneId: string, role: Role) => {
    let set = zoneRoles.get(zoneId);
    if (!set) {
      set = new Set<Role>();
      zoneRoles.set(zoneId, set);
    }
    set.add(role);
  };

  for (const b of bindings) {
    if (b.scope_type === 'global') {
      if (b.role === 'global_admin') isGlobalAdmin = true;
      if (b.role === 'global_auditor') isGlobalAuditor = true;
      continue;
    }

    if (b.scope_type === 'zone_cascade' && b.zone_id && !b.subzone_id) {
      zoneCascadeIds.add(b.zone_id);
      addZoneRole(b.zone_id, b.role);
      if (b.role === 'owner') {
        zoneCascadeOwnerIds.add(b.zone_id);
      }
      continue;
    }

    if (b.scope_type === 'zone_only' && b.zone_id && !b.subzone_id) {
      zoneOnlyIds.add(b.zone_id);
      addZoneRole(b.zone_id, b.role);
      if (b.role === 'owner') {
        zoneOnlyOwnerIds.add(b.zone_id);
      }
      continue;
    }

    if (b.scope_type === 'subzone_only' && b.zone_id && b.subzone_id) {
      subzoneOnlyIds.add(b.subzone_id);
      let subSet = subzoneOnlyPairs.get(b.zone_id);
      if (!subSet) {
        subSet = new Set<string>();
        subzoneOnlyPairs.set(b.zone_id, subSet);
      }
      subSet.add(b.subzone_id);
      if (b.role === 'owner') {
        subzoneOwnerIds.add(b.subzone_id);
      }
    }
  }

  const hasAllAccess = isGlobalAdmin || isGlobalAuditor;
  const canSelectAllScopes = hasAllAccess;
  const canViewAdminTabs = isGlobalAdmin;

  const visibleZones: VisibleZoneEntry[] = [];
  for (const z of zones) {
    if (hasAllAccess || zoneCascadeIds.has(z.id)) {
      const roles = Array.from(zoneRoles.get(z.id) ?? []);
      if (isGlobalAdmin && !roles.includes('global_admin')) roles.unshift('global_admin');
      else if (isGlobalAuditor && !roles.includes('global_auditor')) roles.unshift('global_auditor');
      visibleZones.push({ zone: z, mode: 'cascade', roles });
    } else if (zoneOnlyIds.has(z.id)) {
      visibleZones.push({
        zone: z,
        mode: 'direct_only',
        roles: Array.from(zoneRoles.get(z.id) ?? []),
      });
    }
  }

  // Strictly include ONLY subzones granted via global, zone_cascade(parent), or explicit subzone_only(parent, id).
  // A zone_only(parent) binding MUST NEVER leak child subzones.
  const visibleSubzones: Subzone[] = [];
  const seenSubzoneIds = new Set<string>();

  for (const sz of subzones) {
    const allowedByCascade = hasAllAccess || zoneCascadeIds.has(sz.zone_id);
    const allowedByExplicitSubzone = subzoneOnlyPairs.get(sz.zone_id)?.has(sz.id) ?? false;
    if (allowedByCascade || allowedByExplicitSubzone) {
      visibleSubzones.push(sz);
      seenSubzoneIds.add(sz.id);
    }
  }

  // If a subzone_only binding exists before full subzone metadata arrives, synthesize a safe placeholder
  // without exposing parent Zone settings.
  for (const [zoneId, subIds] of subzoneOnlyPairs.entries()) {
    for (const subId of subIds) {
      if (!seenSubzoneIds.has(subId)) {
        visibleSubzones.push({
          id: subId,
          zone_id: zoneId,
          slug: subId,
          name: `Subzone ${subId.slice(0, 8)}`,
          status: 'active',
          quota: { max_apps: 0, cpu_millicores: 0, memory_mb: 0, disk_gb: 0 },
          created_at: '',
          updated_at: '',
        });
        seenSubzoneIds.add(subId);
      }
    }
  }

  const canViewZoneSettings = (zoneId: string): boolean => {
    if (!zoneId) return false;
    return hasAllAccess || zoneCascadeIds.has(zoneId) || zoneOnlyIds.has(zoneId);
  };

  const canManageSubzones = (zoneId: string): boolean => {
    if (!zoneId) return false;
    return isGlobalAdmin || zoneCascadeOwnerIds.has(zoneId);
  };

  const canManageMembers = (zoneId?: string | null, subzoneId?: string | null): boolean => {
    if (isGlobalAdmin) return true;
    if (!zoneId) return false;
    if (zoneCascadeOwnerIds.has(zoneId)) return true;
    if (!subzoneId) return zoneOnlyOwnerIds.has(zoneId);
    return subzoneOwnerIds.has(subzoneId);
  };

  let defaultScope: ActiveScope | null = null;
  if (canSelectAllScopes) {
    defaultScope = { kind: 'all' };
  } else if (visibleZones.length > 0) {
    defaultScope = {
      kind: 'zone',
      zoneId: visibleZones[0].zone.id,
      mode: visibleZones[0].mode,
    };
  } else if (visibleSubzones.length > 0) {
    defaultScope = {
      kind: 'subzone',
      zoneId: visibleSubzones[0].zone_id,
      subzoneId: visibleSubzones[0].id,
    };
  }

  const hasAnyAccess =
    hasAllAccess || visibleZones.length > 0 || visibleSubzones.length > 0;

  return {
    isGlobalAdmin,
    isGlobalAuditor,
    hasAllAccess,
    canSelectAllScopes,
    canViewAdminTabs,
    zoneCascadeIds,
    zoneOnlyIds,
    subzoneOnlyPairs,
    subzoneOnlyIds,
    visibleZones,
    visibleSubzones,
    hasAnyAccess,
    defaultScope,
    canViewZoneSettings,
    canManageSubzones,
    canManageMembers,
  };
}

/**
 * Checks whether a scoped resource `(zone_id, subzone_id)` is allowed by BOTH
 * the caller's effective RBAC grants AND the currently selected ActiveScope.
 */
export function matchesActiveScope(
  activeScope: ActiveScope | null,
  effective: EffectiveScope,
  resource: { zone_id: string; subzone_id?: string | null },
): boolean {
  if (!activeScope || !resource.zone_id) {
    return false;
  }

  const subzoneId = resource.subzone_id && resource.subzone_id.trim() !== '' ? resource.subzone_id : null;

  // Fail-closed check against effective grants first
  const authorized =
    effective.hasAllAccess ||
    effective.zoneCascadeIds.has(resource.zone_id) ||
    (subzoneId === null
      ? effective.zoneOnlyIds.has(resource.zone_id)
      : (effective.subzoneOnlyPairs.get(resource.zone_id)?.has(subzoneId) ?? false));

  if (!authorized) {
    return false;
  }

  if (activeScope.kind === 'all') {
    return effective.canSelectAllScopes;
  }

  if (activeScope.kind === 'zone') {
    if (resource.zone_id !== activeScope.zoneId) return false;
    if (activeScope.mode === 'direct_only') {
      return subzoneId === null;
    }
    return true;
  }

  return (
    resource.zone_id === activeScope.zoneId &&
    subzoneId === activeScope.subzoneId
  );
}

export function isScopeStillValid(
  scope: ActiveScope | null,
  effective: EffectiveScope,
): boolean {
  if (!scope) return false;
  if (scope.kind === 'all') return effective.canSelectAllScopes;
  if (scope.kind === 'zone') {
    return effective.visibleZones.some(
      (z) => z.zone.id === scope.zoneId && z.mode === scope.mode,
    );
  }
  return effective.visibleSubzones.some(
    (s) => s.zone_id === scope.zoneId && s.id === scope.subzoneId,
  );
}

export interface ScopeContextValue {
  effectiveScope: EffectiveScope;
  activeScope: ActiveScope | null;
  setActiveScope: (scope: ActiveScope) => void;
  zones: Zone[];
  subzones: Subzone[];
  bindings: RoleBinding[];
  isLoading: boolean;
}

const ScopeContext = createContext<ScopeContextValue | null>(null);

export interface ScopeProviderProps {
  userId: string;
  initialBindings?: RoleBinding[];
  initialZones?: Zone[];
  initialSubzones?: Subzone[];
  children: ReactNode;
}

export function ScopeProvider({
  userId,
  initialBindings,
  initialZones,
  initialSubzones,
  children,
}: ScopeProviderProps) {
  const hasExplicitBindings = initialBindings !== undefined;
  const hasExplicitZones = initialZones !== undefined;
  const hasExplicitSubzones = initialSubzones !== undefined;

  const bindingsQuery = useQuery({
    queryKey: queryKeys.tenancy.roleBindings({ user_id: userId }),
    queryFn: async () => {
      try {
        return await api.tenancy.listRoleBindings({ user_id: userId });
      } catch (err) {
        // Non-admin / non-owner users receive 403 on GET /api/v1/role-bindings;
        // fail closed without crashing the session shell.
        if (err instanceof ApiError && err.status === 403) {
          return [] as RoleBinding[];
        }
        throw err;
      }
    },
    enabled: Boolean(userId) && !hasExplicitBindings,
  });

  const zonesQuery = useQuery({
    queryKey: queryKeys.tenancy.zones,
    queryFn: () => api.tenancy.listZones(),
    enabled: Boolean(userId) && !hasExplicitZones,
  });

  const bindings = useMemo(
    () => initialBindings ?? bindingsQuery.data ?? [],
    [initialBindings, bindingsQuery.data],
  );
  const zones = useMemo(
    () => initialZones ?? zonesQuery.data ?? [],
    [initialZones, zonesQuery.data],
  );

  // Determine which zones we should fetch subzones for (global, zone_cascade, or explicit subzone_only parent).
  // Deliberately skips fetching child subzones for purely zone_only bindings!
  const subzoneFetchZoneIds = useMemo(() => {
    if (hasExplicitSubzones) return [];
    const ids = new Set<string>();
    const hasGlobal = bindings.some((b) => b.scope_type === 'global');
    if (hasGlobal) {
      for (const z of zones) ids.add(z.id);
    }
    for (const b of bindings) {
      if ((b.scope_type === 'zone_cascade' || b.scope_type === 'subzone_only') && b.zone_id) {
        ids.add(b.zone_id);
      }
    }
    return Array.from(ids);
  }, [bindings, zones, hasExplicitSubzones]);

  const subzoneQueries = useQueries({
    queries: subzoneFetchZoneIds.map((zoneId) => ({
      queryKey: queryKeys.tenancy.subzones(zoneId),
      queryFn: async () => {
        try {
          return await api.tenancy.listSubzones(zoneId);
        } catch (err) {
          if (err instanceof ApiError && (err.status === 403 || err.status === 404)) {
            return [] as Subzone[];
          }
          throw err;
        }
      },
      enabled: Boolean(userId) && !hasExplicitSubzones,
    })),
  });

  const subzones = useMemo(() => {
    if (initialSubzones !== undefined) return initialSubzones;
    const merged: Subzone[] = [];
    for (const q of subzoneQueries) {
      if (q.data) merged.push(...q.data);
    }
    return merged;
  }, [initialSubzones, subzoneQueries]);

  // If bindings API returned 403 (operator/viewer without bindings listing permission),
  // derive non-admin read-only direct visibility solely from zones returned by backend SQLScopeFilter.
  const effectiveBindings = useMemo(() => {
    if (bindings.length > 0 || hasExplicitBindings) {
      return bindings;
    }
    return zones.map<RoleBinding>((z) => ({
      id: `inferred-zone-${z.id}`,
      user_id: userId,
      scope_type: 'zone_only',
      zone_id: z.id,
      role: 'viewer',
      created_at: z.created_at,
    }));
  }, [bindings, hasExplicitBindings, zones, userId]);

  const effectiveScope = useMemo(
    () => computeEffectiveScope(effectiveBindings, zones, subzones),
    [effectiveBindings, zones, subzones],
  );

  const [activeScope, setActiveScopeState] = useState<ActiveScope | null>(
    () => effectiveScope.defaultScope,
  );

  useEffect(() => {
    if (!isScopeStillValid(activeScope, effectiveScope)) {
      setActiveScopeState(effectiveScope.defaultScope);
    }
  }, [activeScope, effectiveScope]);

  const setActiveScope = (next: ActiveScope) => {
    if (isScopeStillValid(next, effectiveScope)) {
      setActiveScopeState(next);
    }
  };

  const isLoading =
    (!hasExplicitBindings && bindingsQuery.isLoading) ||
    (!hasExplicitZones && zonesQuery.isLoading) ||
    (!hasExplicitSubzones && subzoneQueries.some((q) => q.isLoading));

  const value = useMemo<ScopeContextValue>(
    () => ({
      effectiveScope,
      activeScope,
      setActiveScope,
      zones,
      subzones,
      bindings,
      isLoading,
    }),
    [effectiveScope, activeScope, zones, subzones, bindings, isLoading],
  );

  return <ScopeContext.Provider value={value}>{children}</ScopeContext.Provider>;
}

export function useScope(): ScopeContextValue {
  const ctx = useContext(ScopeContext);
  if (!ctx) {
    throw new Error('useScope must be used within a ScopeProvider');
  }
  return ctx;
}
