import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Building2, Layers, Plus, Shield, Trash2, Users } from 'lucide-react';
import { api } from '../../lib/api';
import { formatCPU, formatMemory, formatRoleLabel } from '../../lib/formatters';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { useScope } from '../../lib/scope';
import type { Role, ScopeType } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  Drawer,
  EmptyState,
} from '../../components/ui';

const GLOBAL_ROLES: Role[] = ['global_admin', 'global_auditor'];
const SCOPED_ROLES: Role[] = ['owner', 'operator', 'viewer'];

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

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
      <div
        role="alert"
        className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-6 text-[var(--hp-text)]"
      >
        <div className="flex items-center gap-2 font-semibold text-[var(--hp-text-strong)]">
          <Shield className="h-5 w-5 text-amber-500" aria-hidden="true" />
          <span>Administrator Access Required</span>
        </div>
        <p className="mt-2 text-sm text-[var(--hp-text-secondary)]">
          Zone, Subzone, and 4-scope RBAC management requires the{' '}
          <code className="rounded bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-xs text-[var(--hp-text-strong)]">
            global_admin
          </code>{' '}
          role. Scoped users only interact with their explicitly authorized scopes.
        </p>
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

  // --- Drawer visibility ---
  const [zoneDrawerOpen, setZoneDrawerOpen] = useState(false);
  const [subzoneDrawerOpen, setSubzoneDrawerOpen] = useState(false);
  const [bindingDrawerOpen, setBindingDrawerOpen] = useState(false);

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
      setZoneDrawerOpen(false);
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
      setSubzoneDrawerOpen(false);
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
      setBindingDrawerOpen(false);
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
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Zones, Subzones &amp; Access Control
          </h1>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Partition infrastructure into hosting zones, reserve subzone quotas, and assign
            scoped team roles.
          </p>
        </div>
        <div className="hp-num flex items-center gap-2 text-xs text-[var(--hp-text-secondary)]">
          <span className="rounded-full border border-[var(--hp-border)] bg-[var(--hp-surface)] px-3 py-1 font-medium">
            {zones.length} {zones.length === 1 ? 'Zone' : 'Zones'}
          </span>
          <span className="rounded-full border border-[var(--hp-border)] bg-[var(--hp-surface)] px-3 py-1 font-medium">
            {bindings.length} {bindings.length === 1 ? 'Binding' : 'Bindings'}
          </span>
        </div>
      </div>

      <ErrorBanner error={activeError} />

      {/* 1. ZONES LIST */}
      <section aria-label="Zones Inventory">
        <Card>
          <CardHeader
            icon={<Building2 className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
            title="Hosting Zones"
            description="Top-level tenant boundaries with dedicated domain allowances and resource quotas."
            badge={
              <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                {zones.length}
              </span>
            }
            actions={
              <Button
                variant="primary"
                size="sm"
                leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => {
                  createZoneMutation.reset();
                  setZoneDrawerOpen(true);
                }}
              >
                Create Zone
              </Button>
            }
          />

          <CardContent>
            {zones.length === 0 ? (
              <EmptyState
                icon={<Building2 className="h-5 w-5" aria-hidden="true" />}
                title="No zones configured yet"
                description="Create your first hosting zone to partition sites, domains, and resource limits."
                action={
                  <Button
                    variant="primary"
                    size="sm"
                    leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => setZoneDrawerOpen(true)}
                  >
                    Create Zone
                  </Button>
                }
              />
            ) : (
              <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-xs font-medium text-[var(--hp-text-secondary)]">
                      <th className="px-4 py-3">Zone</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Resource Quota</th>
                      <th className="px-4 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--hp-border)]">
                    {zones.map((z) => (
                      <tr
                        key={z.id}
                        className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                      >
                        <td className="px-4 py-3.5">
                          <div className="font-medium text-[var(--hp-text-strong)]">{z.name}</div>
                          <div className="mt-0.5 font-mono text-xs text-[var(--hp-text-secondary)]">
                            {z.slug}
                            {z.allowed_domains && z.allowed_domains.length > 0
                              ? ` · ${z.allowed_domains.join(', ')}`
                              : ''}
                          </div>
                        </td>
                        <td className="px-4 py-3.5">
                          <StatusBadge status={z.status} />
                        </td>
                        <td className="hp-num px-4 py-3.5 text-xs text-[var(--hp-text)]">
                          {z.quota.max_apps} sites · {formatCPU(z.quota.cpu_millicores)} ·{' '}
                          {formatMemory(z.quota.memory_mb)} · {z.quota.disk_gb} GB
                        </td>
                        <td className="px-4 py-3.5 text-right">
                          <Button
                            size="xs"
                            variant="danger"
                            onClick={() => deleteZoneMutation.mutate(z.id)}
                            disabled={deleteZoneMutation.isPending}
                            aria-label={`Delete zone ${z.slug}`}
                            leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                          >
                            Delete
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </section>

      {/* 2. SUBZONES LIST */}
      <section aria-label="Subzones Inventory">
        <Card>
          <CardHeader
            icon={<Layers className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
            title="Subzones"
            description="Hard-reserved capacity slices allocated inside a parent zone."
            badge={
              <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                {subzones.length}
              </span>
            }
            actions={
              <div className="flex flex-wrap items-center gap-2">
                {zones.length > 0 && (
                  <div className="flex items-center gap-2">
                    <label
                      htmlFor="subzone-parent-filter"
                      className="text-xs font-medium text-[var(--hp-text-secondary)]"
                    >
                      Parent Zone
                    </label>
                    <select
                      id="subzone-parent-filter"
                      value={selectedZoneId}
                      onChange={(e) => setSelectedZoneId(e.target.value)}
                      className="h-8 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 text-xs font-medium text-[var(--hp-text-strong)] focus:border-[var(--hp-accent)] focus:outline-none"
                    >
                      {zones.map((z) => (
                        <option key={z.id} value={z.id}>
                          {z.name} ({z.slug})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                <Button
                  variant="primary"
                  size="sm"
                  disabled={!selectedZoneId}
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={() => {
                    createSubzoneMutation.reset();
                    setSubzoneDrawerOpen(true);
                  }}
                >
                  Create Subzone
                </Button>
              </div>
            }
          />

          <CardContent>
            {!selectedZoneId ? (
              <EmptyState
                icon={<Layers className="h-5 w-5" aria-hidden="true" />}
                title="Create a zone first"
                description="Subzones reserve dedicated slices of CPU, memory, disk, and domains from a parent zone."
              />
            ) : subzones.length === 0 ? (
              <EmptyState
                icon={<Layers className="h-5 w-5" aria-hidden="true" />}
                title="No subzones reserved under this zone"
                description="Create a subzone to delegate isolated quotas to a team or environment."
                action={
                  <Button
                    variant="primary"
                    size="sm"
                    leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => setSubzoneDrawerOpen(true)}
                  >
                    Create Subzone
                  </Button>
                }
              />
            ) : (
              <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-xs font-medium text-[var(--hp-text-secondary)]">
                      <th className="px-4 py-3">Subzone</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Reserved Quota</th>
                      <th className="px-4 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--hp-border)]">
                    {subzones.map((sz) => (
                      <tr
                        key={sz.id}
                        className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                      >
                        <td className="px-4 py-3.5">
                          <div className="font-medium text-[var(--hp-text-strong)]">{sz.name}</div>
                          <div className="mt-0.5 font-mono text-xs text-[var(--hp-text-secondary)]">
                            {sz.slug}
                            {sz.allowed_domains && sz.allowed_domains.length > 0
                              ? ` · ${sz.allowed_domains.join(', ')}`
                              : ''}
                          </div>
                        </td>
                        <td className="px-4 py-3.5">
                          <StatusBadge status={sz.status} />
                        </td>
                        <td className="hp-num px-4 py-3.5 text-xs text-[var(--hp-text)]">
                          {sz.quota.max_apps} sites · {formatCPU(sz.quota.cpu_millicores)} ·{' '}
                          {formatMemory(sz.quota.memory_mb)} · {sz.quota.disk_gb} GB
                        </td>
                        <td className="px-4 py-3.5 text-right">
                          <Button
                            size="xs"
                            variant="danger"
                            onClick={() =>
                              deleteSubzoneMutation.mutate({
                                zoneId: sz.zone_id,
                                subzoneId: sz.id,
                              })
                            }
                            disabled={deleteSubzoneMutation.isPending}
                            aria-label={`Delete subzone ${sz.slug}`}
                            leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                          >
                            Delete
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </section>

      {/* 3. ROLE BINDINGS LIST */}
      <section aria-label="Role Bindings Inventory">
        <Card>
          <CardHeader
            icon={<Users className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
            title="Role Bindings"
            description="Composable 4-scope RBAC assignments across global, zone, and subzone boundaries."
            badge={
              <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                {bindings.length}
              </span>
            }
            actions={
              <Button
                variant="primary"
                size="sm"
                leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => {
                  createBindingMutation.reset();
                  setBindingDrawerOpen(true);
                }}
              >
                Assign Role Binding
              </Button>
            }
          />

          <CardContent>
            {bindings.length === 0 ? (
              <EmptyState
                icon={<Users className="h-5 w-5" aria-hidden="true" />}
                title="No role bindings assigned"
                description="Grant operators or viewers scoped access to a zone or subzone."
                action={
                  <Button
                    variant="primary"
                    size="sm"
                    leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => setBindingDrawerOpen(true)}
                  >
                    Assign Role Binding
                  </Button>
                }
              />
            ) : (
              <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-xs font-medium text-[var(--hp-text-secondary)]">
                      <th className="px-4 py-3">User ID</th>
                      <th className="px-4 py-3">Scope</th>
                      <th className="px-4 py-3">Target</th>
                      <th className="px-4 py-3">Role</th>
                      <th className="px-4 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--hp-border)]">
                    {bindings.map((b) => {
                      const zName = b.zone_id ? (zoneById.get(b.zone_id)?.slug ?? b.zone_id) : '—';
                      const target =
                        b.scope_type === 'global'
                          ? 'Platform Global'
                          : b.scope_type === 'subzone_only'
                            ? `${zName} / ${b.subzone_id ?? ''}`
                            : zName;

                      return (
                        <tr
                          key={b.id}
                          className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                        >
                          <td className="px-4 py-3.5 font-mono text-xs text-[var(--hp-text-strong)]">
                            {b.user_id}
                          </td>
                          <td className="px-4 py-3.5">
                            <StatusBadge status={b.scope_type} />
                          </td>
                          <td className="px-4 py-3.5 font-mono text-xs text-[var(--hp-text-secondary)]">
                            {target}
                          </td>
                          <td className="px-4 py-3.5">
                            <span className="inline-flex items-center rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2.5 py-0.5 text-xs font-medium text-[var(--hp-text)]">
                              {formatRoleLabel(b.role)}
                            </span>
                          </td>
                          <td className="px-4 py-3.5 text-right">
                            <Button
                              size="xs"
                              variant="danger"
                              onClick={() => revokeBindingMutation.mutate(b.id)}
                              disabled={revokeBindingMutation.isPending}
                              aria-label={`Revoke binding ${b.id}`}
                              leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                            >
                              Revoke
                            </Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </section>

      {/* DRAWER: CREATE ZONE */}
      <Drawer
        open={zoneDrawerOpen}
        onClose={() => setZoneDrawerOpen(false)}
        title="Create Zone"
        description="Define a new hosting zone with allowed domains and aggregate CPU, memory, and disk limits."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setZoneDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="create-zone-form"
              variant="primary"
              size="sm"
              loading={createZoneMutation.isPending}
              disabled={!zoneSlug.trim() || !zoneName.trim()}
            >
              Create Zone
            </Button>
          </>
        }
      >
        <form id="create-zone-form" onSubmit={handleCreateZone} className="space-y-4">
          {createZoneMutation.error && <ErrorBanner error={createZoneMutation.error} />}

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="create-zone-slug"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Zone Slug
              </label>
              <input
                id="create-zone-slug"
                type="text"
                required
                value={zoneSlug}
                onChange={(e) => setZoneSlug(e.target.value)}
                placeholder="acme-prod"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <label
                htmlFor="create-zone-name"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Zone Name
              </label>
              <input
                id="create-zone-name"
                type="text"
                required
                value={zoneName}
                onChange={(e) => setZoneName(e.target.value)}
                placeholder="Acme Production"
                className={INPUT_CLASS}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="create-zone-domains"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Allowed Domains (CSV)
              </label>
              <input
                id="create-zone-domains"
                type="text"
                value={zoneDomains}
                onChange={(e) => setZoneDomains(e.target.value)}
                placeholder="acme.com, *.acme.com"
                className={`${INPUT_CLASS} font-mono text-xs`}
              />
            </div>
            <div>
              <label
                htmlFor="create-zone-nodes"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Assigned Node IDs (CSV)
              </label>
              <input
                id="create-zone-nodes"
                type="text"
                value={zoneNodes}
                onChange={(e) => setZoneNodes(e.target.value)}
                placeholder="node-1, node-2"
                className={`${INPUT_CLASS} font-mono text-xs`}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="create-zone-max-apps"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Max Apps
              </label>
              <input
                id="create-zone-max-apps"
                type="number"
                min={0}
                value={zoneMaxApps}
                onChange={(e) => setZoneMaxApps(e.target.value)}
                className={`${INPUT_CLASS} hp-num font-mono`}
              />
            </div>
            <div>
              <label
                htmlFor="create-zone-cpu"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                CPU (millicores)
              </label>
              <input
                id="create-zone-cpu"
                type="number"
                min={0}
                value={zoneCpu}
                onChange={(e) => setZoneCpu(e.target.value)}
                className={`${INPUT_CLASS} hp-num font-mono`}
              />
            </div>
            <div>
              <label
                htmlFor="create-zone-mem"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Memory (MB)
              </label>
              <input
                id="create-zone-mem"
                type="number"
                min={0}
                value={zoneMemory}
                onChange={(e) => setZoneMemory(e.target.value)}
                className={`${INPUT_CLASS} hp-num font-mono`}
              />
            </div>
            <div>
              <label
                htmlFor="create-zone-disk"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Disk (GB)
              </label>
              <input
                id="create-zone-disk"
                type="number"
                min={0}
                value={zoneDisk}
                onChange={(e) => setZoneDisk(e.target.value)}
                className={`${INPUT_CLASS} hp-num font-mono`}
              />
            </div>
          </div>
        </form>
      </Drawer>

      {/* DRAWER: CREATE SUBZONE */}
      <Drawer
        open={subzoneDrawerOpen}
        onClose={() => setSubzoneDrawerOpen(false)}
        title="Create Subzone"
        description="Reserve a hard quota slice within the selected parent zone."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setSubzoneDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="create-subzone-form"
              variant="primary"
              size="sm"
              loading={createSubzoneMutation.isPending}
              disabled={!selectedZoneId || !subzoneSlug.trim() || !subzoneName.trim()}
            >
              Create Subzone
            </Button>
          </>
        }
      >
        <form id="create-subzone-form" onSubmit={handleCreateSubzone} className="space-y-4">
          {createSubzoneMutation.error && <ErrorBanner error={createSubzoneMutation.error} />}

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="create-subzone-slug"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Subzone Slug
              </label>
              <input
                id="create-subzone-slug"
                type="text"
                required
                value={subzoneSlug}
                onChange={(e) => setSubzoneSlug(e.target.value)}
                placeholder="payments"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <label
                htmlFor="create-subzone-name"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Subzone Name
              </label>
              <input
                id="create-subzone-name"
                type="text"
                required
                value={subzoneName}
                onChange={(e) => setSubzoneName(e.target.value)}
                placeholder="Payments Team"
                className={INPUT_CLASS}
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="create-subzone-domains"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Allowed Domains Subset (CSV)
            </label>
            <input
              id="create-subzone-domains"
              type="text"
              value={subzoneDomains}
              onChange={(e) => setSubzoneDomains(e.target.value)}
              placeholder="pay.acme.com"
              className={`${INPUT_CLASS} font-mono text-xs`}
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="create-subzone-max-apps"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Max Apps
              </label>
              <input
                id="create-subzone-max-apps"
                type="number"
                min={0}
                value={subzoneMaxApps}
                onChange={(e) => setSubzoneMaxApps(e.target.value)}
                className={`${INPUT_CLASS} hp-num font-mono`}
              />
            </div>
            <div>
              <label
                htmlFor="create-subzone-cpu"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                CPU (millicores)
              </label>
              <input
                id="create-subzone-cpu"
                type="number"
                min={0}
                value={subzoneCpu}
                onChange={(e) => setSubzoneCpu(e.target.value)}
                className={`${INPUT_CLASS} hp-num font-mono`}
              />
            </div>
            <div>
              <label
                htmlFor="create-subzone-mem"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Memory (MB)
              </label>
              <input
                id="create-subzone-mem"
                type="number"
                min={0}
                value={subzoneMemory}
                onChange={(e) => setSubzoneMemory(e.target.value)}
                className={`${INPUT_CLASS} hp-num font-mono`}
              />
            </div>
            <div>
              <label
                htmlFor="create-subzone-disk"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Disk (GB)
              </label>
              <input
                id="create-subzone-disk"
                type="number"
                min={0}
                value={subzoneDisk}
                onChange={(e) => setSubzoneDisk(e.target.value)}
                className={`${INPUT_CLASS} hp-num font-mono`}
              />
            </div>
          </div>
        </form>
      </Drawer>

      {/* DRAWER: ASSIGN ROLE BINDING */}
      <Drawer
        open={bindingDrawerOpen}
        onClose={() => setBindingDrawerOpen(false)}
        title="Assign Role Binding"
        description="Grant a user scoped access across global, zone, or subzone boundaries."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setBindingDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="assign-binding-form"
              variant="primary"
              size="sm"
              loading={createBindingMutation.isPending}
              disabled={
                !rbUserId.trim() ||
                (rbScopeType !== 'global' && !rbZoneId) ||
                (rbScopeType === 'subzone_only' && !rbSubzoneId)
              }
            >
              Assign Binding
            </Button>
          </>
        }
      >
        <form id="assign-binding-form" onSubmit={handleCreateBinding} className="space-y-4">
          {createBindingMutation.error && <ErrorBanner error={createBindingMutation.error} />}

          <div>
            <label
              htmlFor="rb-user-id"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              User ID
            </label>
            <input
              id="rb-user-id"
              type="text"
              required
              value={rbUserId}
              onChange={(e) => setRbUserId(e.target.value)}
              placeholder="user-uuid"
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="rb-scope-type"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Scope Type
              </label>
              <select
                id="rb-scope-type"
                value={rbScopeType}
                onChange={(e) => setRbScopeType(e.target.value as ScopeType)}
                className={INPUT_CLASS}
              >
                <option value="global">Global</option>
                <option value="zone_cascade">Zone (Cascade)</option>
                <option value="zone_only">Zone (Direct)</option>
                <option value="subzone_only">Subzone</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="rb-role"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Role
              </label>
              <select
                id="rb-role"
                value={rbRole}
                onChange={(e) => setRbRole(e.target.value as Role)}
                className={INPUT_CLASS}
              >
                {availableRoles.map((r) => (
                  <option key={r} value={r}>
                    {formatRoleLabel(r)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {rbScopeType !== 'global' && (
            <div>
              <label
                htmlFor="rb-zone-id"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Target Zone
              </label>
              <select
                id="rb-zone-id"
                value={rbZoneId}
                onChange={(e) => setRbZoneId(e.target.value)}
                className={INPUT_CLASS}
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
              <label
                htmlFor="rb-subzone-id"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Target Subzone
              </label>
              <select
                id="rb-subzone-id"
                value={rbSubzoneId}
                onChange={(e) => setRbSubzoneId(e.target.value)}
                className={INPUT_CLASS}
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
        </form>
      </Drawer>
    </div>
  );
}
