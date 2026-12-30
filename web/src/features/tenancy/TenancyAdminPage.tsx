import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Building2, Layers, Plus, Shield, Trash2, Users } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { useScope } from '../../lib/scope';
import type { Role, ScopeType } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';

const GLOBAL_ROLES: Role[] = ['global_admin', 'global_auditor'];
const SCOPED_ROLES: Role[] = ['owner', 'operator', 'viewer'];

function parseCsvList(raw: string): string[] | undefined {
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

function toNonNegativeInt(raw: string): number {
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

export function TenancyAdminPage() {
  const { effectiveScope } = useScope();

  // Fail-closed: non-global_admin callers MUST NEVER see Zone/Subzone/RBAC admin controls.
  if (!effectiveScope.isGlobalAdmin) {
    return (
      <div className="space-y-4">
        <div
          role="alert"
          className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-6 text-amber-100"
        >
          <div className="flex items-center gap-2 font-semibold text-amber-200">
            <Shield className="h-5 w-5 text-amber-400" aria-hidden="true" />
            <span>Administrator Access Required</span>
          </div>
          <p className="mt-2 text-sm text-amber-200/85">
            Zone, Subzone, and 4-scope RBAC management requires the{' '}
            <code className="rounded bg-amber-900/50 px-1.5 py-0.5 font-mono text-xs">
              global_admin
            </code>{' '}
            role. Scoped users only interact with their explicitly authorized scopes.
          </p>
        </div>
      </div>
    );
  }

  return <TenancyAdminWorkspace />;
}

function TenancyAdminWorkspace() {
  // --- Queries ---
  const zonesQuery = useQuery({
    queryKey: queryKeys.tenancy.zones,
    queryFn: () => api.tenancy.listZones(),
  });

  const zones = useMemo(() => zonesQuery.data ?? [], [zonesQuery.data]);
  const [selectedZoneId, setSelectedZoneId] = useState<string>('');

  useEffect(() => {
    if (zones.length === 0) {
      setSelectedZoneId('');
      return;
    }
    if (!selectedZoneId || !zones.some((z) => z.id === selectedZoneId)) {
      setSelectedZoneId(zones[0].id);
    }
  }, [zones, selectedZoneId]);

  const subzonesQuery = useQuery({
    queryKey: queryKeys.tenancy.subzones(selectedZoneId),
    queryFn: () => api.tenancy.listSubzones(selectedZoneId),
    enabled: Boolean(selectedZoneId),
  });

  const bindingsQuery = useQuery({
    queryKey: queryKeys.tenancy.roleBindings(),
    queryFn: () => api.tenancy.listRoleBindings(),
  });

  // --- Create Zone form state ---
  const [zoneSlug, setZoneSlug] = useState('');
  const [zoneName, setZoneName] = useState('');
  const [zoneDomains, setZoneDomains] = useState('');
  const [zoneNodes, setZoneNodes] = useState('');
  const [zoneMaxApps, setZoneMaxApps] = useState('10');
  const [zoneCpu, setZoneCpu] = useState('4000');
  const [zoneMemory, setZoneMemory] = useState('8192');
  const [zoneDisk, setZoneDisk] = useState('100');

  // --- Create Subzone form state ---
  const [subzoneSlug, setSubzoneSlug] = useState('');
  const [subzoneName, setSubzoneName] = useState('');
  const [subzoneDomains, setSubzoneDomains] = useState('');
  const [subzoneMaxApps, setSubzoneMaxApps] = useState('5');
  const [subzoneCpu, setSubzoneCpu] = useState('1000');
  const [subzoneMemory, setSubzoneMemory] = useState('2048');
  const [subzoneDisk, setSubzoneDisk] = useState('20');

  // --- Role Binding form state ---
  const [rbUserId, setRbUserId] = useState('');
  const [rbScopeType, setRbScopeType] = useState<ScopeType>('zone_cascade');
  const [rbZoneId, setRbZoneId] = useState('');
  const [rbSubzoneId, setRbSubzoneId] = useState('');
  const [rbRole, setRbRole] = useState<Role>('operator');

  useEffect(() => {
    if (rbScopeType === 'global') {
      if (!GLOBAL_ROLES.includes(rbRole)) setRbRole('global_admin');
      setRbZoneId('');
      setRbSubzoneId('');
    } else {
      if (!SCOPED_ROLES.includes(rbRole)) setRbRole('operator');
      if (!rbZoneId && zones.length > 0) {
        setRbZoneId(zones[0].id);
      }
      if (rbScopeType !== 'subzone_only') {
        setRbSubzoneId('');
      }
    }
  }, [rbScopeType, rbRole, rbZoneId, zones]);

  const rbSubzonesQuery = useQuery({
    queryKey: queryKeys.tenancy.subzones(rbZoneId),
    queryFn: () => api.tenancy.listSubzones(rbZoneId),
    enabled: rbScopeType === 'subzone_only' && Boolean(rbZoneId),
  });

  const rbSubzones = useMemo(() => rbSubzonesQuery.data ?? [], [rbSubzonesQuery.data]);

  useEffect(() => {
    if (rbScopeType !== 'subzone_only') return;
    if (rbSubzones.length > 0 && !rbSubzones.some((s) => s.id === rbSubzoneId)) {
      setRbSubzoneId(rbSubzones[0].id);
    }
  }, [rbScopeType, rbSubzones, rbSubzoneId]);

  // --- Mutations (Global Cache Policy §7: immediate queryClient.invalidateQueries!) ---
  const createZoneMutation = useApiMutation({
    mutationFn: () =>
      api.tenancy.createZone({
        slug: zoneSlug.trim(),
        name: zoneName.trim(),
        status: 'active',
        allowed_domains: parseCsvList(zoneDomains),
        assigned_node_ids: parseCsvList(zoneNodes),
        quota: {
          max_apps: toNonNegativeInt(zoneMaxApps),
          cpu_millicores: toNonNegativeInt(zoneCpu),
          memory_mb: toNonNegativeInt(zoneMemory),
          disk_gb: toNonNegativeInt(zoneDisk),
        },
      }),
    invalidateKeys: [queryKeys.tenancy.zones],
    onSuccess: () => {
      setZoneSlug('');
      setZoneName('');
      setZoneDomains('');
      setZoneNodes('');
    },
  });

  const deleteZoneMutation = useApiMutation({
    mutationFn: (zoneId: string) => api.tenancy.deleteZone(zoneId),
    invalidateKeys: [
      queryKeys.tenancy.zones,
      queryKeys.tenancy.allSubzones,
      queryKeys.tenancy.roleBindings(),
    ],
  });

  const createSubzoneMutation = useApiMutation({
    mutationFn: (vars: { zoneId: string }) =>
      api.tenancy.createSubzone(vars.zoneId, {
        slug: subzoneSlug.trim(),
        name: subzoneName.trim(),
        status: 'active',
        allowed_domains: parseCsvList(subzoneDomains),
        quota: {
          max_apps: toNonNegativeInt(subzoneMaxApps),
          cpu_millicores: toNonNegativeInt(subzoneCpu),
          memory_mb: toNonNegativeInt(subzoneMemory),
          disk_gb: toNonNegativeInt(subzoneDisk),
        },
      }),
    invalidateKeys: (_, vars) => [
      queryKeys.tenancy.subzones(vars.zoneId),
      queryKeys.tenancy.allSubzones,
    ],
    onSuccess: () => {
      setSubzoneSlug('');
      setSubzoneName('');
      setSubzoneDomains('');
    },
  });

  const deleteSubzoneMutation = useApiMutation({
    mutationFn: (vars: { zoneId: string; subzoneId: string }) =>
      api.tenancy.deleteSubzone(vars.zoneId, vars.subzoneId),
    invalidateKeys: (_, vars) => [
      queryKeys.tenancy.subzones(vars.zoneId),
      queryKeys.tenancy.allSubzones,
      queryKeys.tenancy.roleBindings(),
    ],
  });

  const createBindingMutation = useApiMutation({
    mutationFn: () =>
      api.tenancy.createRoleBinding({
        user_id: rbUserId.trim(),
        scope_type: rbScopeType,
        zone_id: rbScopeType === 'global' ? undefined : rbZoneId,
        subzone_id: rbScopeType === 'subzone_only' ? rbSubzoneId : undefined,
        role: rbRole,
      }),
    invalidateKeys: [queryKeys.tenancy.roleBindings()],
    onSuccess: () => {
      setRbUserId('');
    },
  });

  const revokeBindingMutation = useApiMutation({
    mutationFn: (bindingId: string) => api.tenancy.deleteRoleBinding(bindingId),
    invalidateKeys: [queryKeys.tenancy.roleBindings()],
  });

  const handleCreateZone = (e: FormEvent) => {
    e.preventDefault();
    if (!zoneSlug.trim() || !zoneName.trim()) return;
    createZoneMutation.mutate();
  };

  const handleCreateSubzone = (e: FormEvent) => {
    e.preventDefault();
    if (!selectedZoneId || !subzoneSlug.trim() || !subzoneName.trim()) return;
    createSubzoneMutation.mutate({ zoneId: selectedZoneId });
  };

  const handleCreateBinding = (e: FormEvent) => {
    e.preventDefault();
    if (!rbUserId.trim()) return;
    if (rbScopeType !== 'global' && !rbZoneId) return;
    if (rbScopeType === 'subzone_only' && !rbSubzoneId) return;
    createBindingMutation.mutate();
  };

  const activeError =
    zonesQuery.error ??
    subzonesQuery.error ??
    bindingsQuery.error ??
    createZoneMutation.error ??
    deleteZoneMutation.error ??
    createSubzoneMutation.error ??
    deleteSubzoneMutation.error ??
    createBindingMutation.error ??
    revokeBindingMutation.error;

  const zoneById = useMemo(() => new Map(zones.map((z) => [z.id, z])), [zones]);
  const subzones = subzonesQuery.data ?? [];
  const bindings = bindingsQuery.data ?? [];
  const availableRoles = rbScopeType === 'global' ? GLOBAL_ROLES : SCOPED_ROLES;

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-50">
            Zones, Subzones &amp; 4-Scope RBAC
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Manage top-level hosting Zones, hard-reserved Subzone quotas, and composable
            fail-closed role bindings.
          </p>
        </div>
        <div className="hp-num flex items-center gap-2 font-mono text-xs text-slate-300">
          <span className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5">
            {zones.length} Zones
          </span>
          <span className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5">
            {bindings.length} Role Bindings
          </span>
        </div>
      </div>

      <ErrorBanner error={activeError} />

      {/* 1. ZONES MANAGEMENT */}
      <div className="grid gap-6 lg:grid-cols-12">
        <section
          aria-label="Zones Inventory"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-7"
        >
          <div className="mb-4 flex items-center gap-2">
            <Building2 className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Hosting Zones
            </h3>
          </div>

          {zones.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
              No Zones configured yet. Create your first Zone to start partitioning workloads.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                    <th className="pb-2.5 pr-4">Zone</th>
                    <th className="pb-2.5 pr-4">Status</th>
                    <th className="pb-2.5 pr-4">Quota (Apps / CPU / RAM / Disk)</th>
                    <th className="pb-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {zones.map((z) => (
                    <tr key={z.id} className="hover:bg-slate-800/30">
                      <td className="py-3 pr-4">
                        <div className="font-medium text-slate-100">{z.name}</div>
                        <div className="font-mono text-xs text-slate-400">
                          {z.slug}
                          {z.allowed_domains && z.allowed_domains.length > 0
                            ? ` · ${z.allowed_domains.join(', ')}`
                            : ''}
                        </div>
                      </td>
                      <td className="py-3 pr-4">
                        <StatusBadge status={z.status} />
                      </td>
                      <td className="py-3 pr-4 font-mono text-xs text-slate-300">
                        {z.quota.max_apps} apps · {z.quota.cpu_millicores}m · {z.quota.memory_mb}MB
                        · {z.quota.disk_gb}GB
                      </td>
                      <td className="py-3 text-right">
                        <button
                          type="button"
                          onClick={() => deleteZoneMutation.mutate(z.id)}
                          disabled={deleteZoneMutation.isPending}
                          aria-label={`Delete zone ${z.slug}`}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20 disabled:opacity-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section
          aria-label="Create Zone"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-5"
        >
          <div className="mb-4 flex items-center gap-2">
            <Plus className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Create Zone
            </h3>
          </div>

          <form onSubmit={handleCreateZone} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="create-zone-slug" className="block text-xs text-slate-400">
                  Zone Slug
                </label>
                <input
                  id="create-zone-slug"
                  type="text"
                  required
                  value={zoneSlug}
                  onChange={(e) => setZoneSlug(e.target.value)}
                  placeholder="acme-prod"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="create-zone-name" className="block text-xs text-slate-400">
                  Zone Name
                </label>
                <input
                  id="create-zone-name"
                  type="text"
                  required
                  value={zoneName}
                  onChange={(e) => setZoneName(e.target.value)}
                  placeholder="Acme Production"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="create-zone-domains" className="block text-xs text-slate-400">
                  Allowed Domains (CSV)
                </label>
                <input
                  id="create-zone-domains"
                  type="text"
                  value={zoneDomains}
                  onChange={(e) => setZoneDomains(e.target.value)}
                  placeholder="acme.com, *.acme.com"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="create-zone-nodes" className="block text-xs text-slate-400">
                  Assigned Node IDs (CSV)
                </label>
                <input
                  id="create-zone-nodes"
                  type="text"
                  value={zoneNodes}
                  onChange={(e) => setZoneNodes(e.target.value)}
                  placeholder="node-1, node-2"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div>
                <label htmlFor="create-zone-max-apps" className="block text-xs text-slate-400">
                  Max Apps
                </label>
                <input
                  id="create-zone-max-apps"
                  type="number"
                  min={0}
                  value={zoneMaxApps}
                  onChange={(e) => setZoneMaxApps(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="create-zone-cpu" className="block text-xs text-slate-400">
                  CPU (millicores)
                </label>
                <input
                  id="create-zone-cpu"
                  type="number"
                  min={0}
                  value={zoneCpu}
                  onChange={(e) => setZoneCpu(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="create-zone-mem" className="block text-xs text-slate-400">
                  Memory (MB)
                </label>
                <input
                  id="create-zone-mem"
                  type="number"
                  min={0}
                  value={zoneMemory}
                  onChange={(e) => setZoneMemory(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="create-zone-disk" className="block text-xs text-slate-400">
                  Disk (GB)
                </label>
                <input
                  id="create-zone-disk"
                  type="number"
                  min={0}
                  value={zoneDisk}
                  onChange={(e) => setZoneDisk(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={createZoneMutation.isPending || !zoneSlug.trim() || !zoneName.trim()}
              className="w-full rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 transition-colors hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {createZoneMutation.isPending ? 'Creating Zone…' : 'Create Zone'}
            </button>
          </form>
        </section>
      </div>

      {/* 2. SUBZONES MANAGEMENT (HARD QUOTA RESERVATION) */}
      <div className="grid gap-6 lg:grid-cols-12">
        <section
          aria-label="Subzones Inventory"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-7"
        >
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Layers className="h-4 w-4 text-teal-400" aria-hidden="true" />
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
                Subzones (Hard Quota Reservation)
              </h3>
            </div>
            <div className="flex items-center gap-2">
              <label htmlFor="subzone-parent-filter" className="text-xs text-slate-400">
                Parent Zone
              </label>
              <select
                id="subzone-parent-filter"
                value={selectedZoneId}
                onChange={(e) => setSelectedZoneId(e.target.value)}
                disabled={zones.length === 0}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                {zones.map((z) => (
                  <option key={z.id} value={z.id}>
                    {z.name} ({z.slug})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {!selectedZoneId ? (
            <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
              Create a Zone first to partition Subzones.
            </p>
          ) : subzones.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
              No Subzones reserved under this Zone yet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                    <th className="pb-2.5 pr-4">Subzone</th>
                    <th className="pb-2.5 pr-4">Status</th>
                    <th className="pb-2.5 pr-4">Reserved Quota</th>
                    <th className="pb-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {subzones.map((sz) => (
                    <tr key={sz.id} className="hover:bg-slate-800/30">
                      <td className="py-3 pr-4">
                        <div className="font-medium text-slate-100">{sz.name}</div>
                        <div className="font-mono text-xs text-slate-400">
                          {sz.slug}
                          {sz.allowed_domains && sz.allowed_domains.length > 0
                            ? ` · ${sz.allowed_domains.join(', ')}`
                            : ''}
                        </div>
                      </td>
                      <td className="py-3 pr-4">
                        <StatusBadge status={sz.status} />
                      </td>
                      <td className="py-3 pr-4 font-mono text-xs text-slate-300">
                        {sz.quota.max_apps} apps · {sz.quota.cpu_millicores}m ·{' '}
                        {sz.quota.memory_mb}MB · {sz.quota.disk_gb}GB
                      </td>
                      <td className="py-3 text-right">
                        <button
                          type="button"
                          onClick={() =>
                            deleteSubzoneMutation.mutate({
                              zoneId: sz.zone_id,
                              subzoneId: sz.id,
                            })
                          }
                          disabled={deleteSubzoneMutation.isPending}
                          aria-label={`Delete subzone ${sz.slug}`}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20 disabled:opacity-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section
          aria-label="Create Subzone"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-5"
        >
          <div className="mb-4 flex items-center gap-2">
            <Plus className="h-4 w-4 text-teal-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Create Subzone
            </h3>
          </div>

          <form onSubmit={handleCreateSubzone} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="create-subzone-slug" className="block text-xs text-slate-400">
                  Subzone Slug
                </label>
                <input
                  id="create-subzone-slug"
                  type="text"
                  required
                  value={subzoneSlug}
                  onChange={(e) => setSubzoneSlug(e.target.value)}
                  placeholder="payments"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm text-slate-100 focus:border-teal-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="create-subzone-name" className="block text-xs text-slate-400">
                  Subzone Name
                </label>
                <input
                  id="create-subzone-name"
                  type="text"
                  required
                  value={subzoneName}
                  onChange={(e) => setSubzoneName(e.target.value)}
                  placeholder="Payments Team"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-teal-500 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label htmlFor="create-subzone-domains" className="block text-xs text-slate-400">
                Allowed Domains Subset (CSV)
              </label>
              <input
                id="create-subzone-domains"
                type="text"
                value={subzoneDomains}
                onChange={(e) => setSubzoneDomains(e.target.value)}
                placeholder="pay.acme.com"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-teal-500 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div>
                <label htmlFor="create-subzone-max-apps" className="block text-xs text-slate-400">
                  Max Apps
                </label>
                <input
                  id="create-subzone-max-apps"
                  type="number"
                  min={0}
                  value={subzoneMaxApps}
                  onChange={(e) => setSubzoneMaxApps(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-sm text-slate-100 focus:border-teal-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="create-subzone-cpu" className="block text-xs text-slate-400">
                  CPU (millicores)
                </label>
                <input
                  id="create-subzone-cpu"
                  type="number"
                  min={0}
                  value={subzoneCpu}
                  onChange={(e) => setSubzoneCpu(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-sm text-slate-100 focus:border-teal-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="create-subzone-mem" className="block text-xs text-slate-400">
                  Memory (MB)
                </label>
                <input
                  id="create-subzone-mem"
                  type="number"
                  min={0}
                  value={subzoneMemory}
                  onChange={(e) => setSubzoneMemory(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-sm text-slate-100 focus:border-teal-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="create-subzone-disk" className="block text-xs text-slate-400">
                  Disk (GB)
                </label>
                <input
                  id="create-subzone-disk"
                  type="number"
                  min={0}
                  value={subzoneDisk}
                  onChange={(e) => setSubzoneDisk(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-sm text-slate-100 focus:border-teal-500 focus:outline-none"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={
                createSubzoneMutation.isPending ||
                !selectedZoneId ||
                !subzoneSlug.trim() ||
                !subzoneName.trim()
              }
              className="w-full rounded-lg bg-teal-500 px-4 py-2 text-sm font-semibold text-slate-950 transition-colors hover:bg-teal-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {createSubzoneMutation.isPending ? 'Creating Subzone…' : 'Create Subzone'}
            </button>
          </form>
        </section>
      </div>

      {/* 3. COMPOSABLE 4-SCOPE RBAC ROLE BINDINGS */}
      <div className="grid gap-6 lg:grid-cols-12">
        <section
          aria-label="Role Bindings Inventory"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-7"
        >
          <div className="mb-4 flex items-center gap-2">
            <Users className="h-4 w-4 text-violet-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Active 4-Scope RBAC Bindings
            </h3>
          </div>

          {bindings.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
              No role bindings found.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                    <th className="pb-2.5 pr-4">User ID</th>
                    <th className="pb-2.5 pr-4">Scope Type</th>
                    <th className="pb-2.5 pr-4">Target</th>
                    <th className="pb-2.5 pr-4">Role</th>
                    <th className="pb-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {bindings.map((b) => {
                    const zName = b.zone_id ? (zoneById.get(b.zone_id)?.slug ?? b.zone_id) : '—';
                    const target =
                      b.scope_type === 'global'
                        ? 'Platform Global'
                        : b.scope_type === 'subzone_only'
                          ? `${zName} / ${b.subzone_id ?? ''}`
                          : zName;

                    return (
                      <tr key={b.id} className="hover:bg-slate-800/30">
                        <td className="py-3 pr-4 font-mono text-xs text-slate-200">{b.user_id}</td>
                        <td className="py-3 pr-4">
                          <StatusBadge status={b.scope_type} />
                        </td>
                        <td className="py-3 pr-4 font-mono text-xs text-slate-300">{target}</td>
                        <td className="py-3 pr-4">
                          <StatusBadge status={b.role} />
                        </td>
                        <td className="py-3 text-right">
                          <button
                            type="button"
                            onClick={() => revokeBindingMutation.mutate(b.id)}
                            disabled={revokeBindingMutation.isPending}
                            aria-label={`Revoke binding ${b.id}`}
                            className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20 disabled:opacity-50"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                            Revoke
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section
          aria-label="Assign Role Binding"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-5"
        >
          <div className="mb-4 flex items-center gap-2">
            <Shield className="h-4 w-4 text-violet-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Assign Role Binding
            </h3>
          </div>

          <form onSubmit={handleCreateBinding} className="space-y-3">
            <div>
              <label htmlFor="rb-user-id" className="block text-xs text-slate-400">
                User ID
              </label>
              <input
                id="rb-user-id"
                type="text"
                required
                value={rbUserId}
                onChange={(e) => setRbUserId(e.target.value)}
                placeholder="user-uuid"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm text-slate-100 focus:border-violet-500 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="rb-scope-type" className="block text-xs text-slate-400">
                  Scope Type
                </label>
                <select
                  id="rb-scope-type"
                  value={rbScopeType}
                  onChange={(e) => setRbScopeType(e.target.value as ScopeType)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-violet-500 focus:outline-none"
                >
                  <option value="global">global</option>
                  <option value="zone_cascade">zone_cascade</option>
                  <option value="zone_only">zone_only</option>
                  <option value="subzone_only">subzone_only</option>
                </select>
              </div>

              <div>
                <label htmlFor="rb-role" className="block text-xs text-slate-400">
                  Role
                </label>
                <select
                  id="rb-role"
                  value={rbRole}
                  onChange={(e) => setRbRole(e.target.value as Role)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-violet-500 focus:outline-none"
                >
                  {availableRoles.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {rbScopeType !== 'global' && (
              <div>
                <label htmlFor="rb-zone-id" className="block text-xs text-slate-400">
                  Target Zone
                </label>
                <select
                  id="rb-zone-id"
                  value={rbZoneId}
                  onChange={(e) => setRbZoneId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-violet-500 focus:outline-none"
                >
                  {zones.map((z) => (
                    <option key={z.id} value={z.id}>
                      {z.name} ({z.slug})
                    </option>
                  ))}
                </select>
              </div>
            )}

            {rbScopeType === 'subzone_only' && (
              <div>
                <label htmlFor="rb-subzone-id" className="block text-xs text-slate-400">
                  Target Subzone
                </label>
                <select
                  id="rb-subzone-id"
                  value={rbSubzoneId}
                  onChange={(e) => setRbSubzoneId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-violet-500 focus:outline-none"
                >
                  {rbSubzones.length === 0 ? (
                    <option value="">No subzones in selected zone</option>
                  ) : (
                    rbSubzones.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} ({s.slug})
                      </option>
                    ))
                  )}
                </select>
              </div>
            )}

            <button
              type="submit"
              disabled={
                createBindingMutation.isPending ||
                !rbUserId.trim() ||
                (rbScopeType !== 'global' && !rbZoneId) ||
                (rbScopeType === 'subzone_only' && !rbSubzoneId)
              }
              className="w-full rounded-lg bg-violet-500 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-violet-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {createBindingMutation.isPending ? 'Assigning…' : 'Assign Binding'}
            </button>
          </form>
        </section>
      </div>
    </div>
  );
}
