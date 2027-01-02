import { useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Building2,
  Edit3,
  ExternalLink,
  PauseCircle,
  PlayCircle,
  Plus,
  Trash2,
  Users,
} from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  EmptyState,
  Modal,
  SkeletonCard,
  useToast,
} from '../../components/ui';
import {
  formatLimitCount,
  HOSTING_RUNTIMES,
  hostingApi,
  hostingQueryKeys,
  type CreateResellerRequest,
  type Reseller,
  type UpdateResellerRequest,
} from '../hosting/hostingApi';

export interface ResellerCenterPageProps {
  onNavigatePath?: (path: string) => void;
}

interface ResellerFormState {
  username: string;
  email: string;
  password: string;
  companyName: string;
  ownsSelfAccount: boolean;
  selfPrimaryDomain: string;
  selfPackageId: string;
  selfNodeId: string;
  selfContactEmail: string;
  aclListId: string;
  maxAccounts: number;
  diskQuotaMB: number;
  bandwidthQuotaMB: number;
  maxInodes: number;
  cpuMillicores: number;
  memoryMB: number;
  maxDatabases: number;
  oversellingDisk: boolean;
  oversellingBandwidth: boolean;
  allowedRuntimes: string[];
}

function defaultFormState(defaultAclId = '', defaultPkgId = '', defaultNodeId = ''): ResellerFormState {
  return {
    username: '',
    email: '',
    password: '',
    companyName: '',
    ownsSelfAccount: false,
    selfPrimaryDomain: '',
    selfPackageId: defaultPkgId,
    selfNodeId: defaultNodeId,
    selfContactEmail: '',
    aclListId: defaultAclId,
    maxAccounts: 25,
    diskQuotaMB: 51200,
    bandwidthQuotaMB: 512000,
    maxInodes: 250000,
    cpuMillicores: 0,
    memoryMB: 0,
    maxDatabases: -1,
    oversellingDisk: false,
    oversellingBandwidth: false,
    allowedRuntimes: ['static', 'php', 'nodejs', 'python', 'go', 'dotnet'],
  };
}

export function ResellerCenterPage({ onNavigatePath }: ResellerCenterPageProps) {
  const toast = useToast();
  const queryClient = useQueryClient();

  const [createOpen, setCreateOpen] = useState(false);
  const [editing, setEditing] = useState<Reseller | null>(null);
  const [suspending, setSuspending] = useState<Reseller | null>(null);
  const [suspendReason, setSuspendReason] = useState('');
  const [cascadeAccounts, setCascadeAccounts] = useState(true);
  const [form, setForm] = useState<ResellerFormState>(() => defaultFormState());

  const resellersQuery = useQuery({
    queryKey: hostingQueryKeys.whm.resellers,
    queryFn: () => hostingApi.whm.listResellers(),
  });

  const aclListsQuery = useQuery({
    queryKey: hostingQueryKeys.whm.aclLists,
    queryFn: () => hostingApi.whm.listACLLists(),
  });

  const packagesQuery = useQuery({
    queryKey: hostingQueryKeys.whm.packages,
    queryFn: () => hostingApi.whm.listPackages(),
  });

  const nodesQuery = useQuery({
    queryKey: queryKeys.nodes.all,
    queryFn: () => api.nodes.listNodes(),
  });

  const createMutation = useApiMutation({
    mutationFn: (req: CreateResellerRequest) => hostingApi.whm.createReseller(req),
    invalidateKeys: [hostingQueryKeys.whm.resellers, hostingQueryKeys.whm.accounts()],
    onSuccess: (created) => {
      toast.success('Reseller Created', `${created.username} is ready for WHM Reseller access.`);
      setCreateOpen(false);
    },
  });

  const updateMutation = useApiMutation({
    mutationFn: ({ id, req }: { id: string; req: UpdateResellerRequest }) =>
      hostingApi.whm.updateReseller(id, req),
    invalidateKeys: [hostingQueryKeys.whm.resellers],
    onSuccess: (updated) => {
      toast.success('Reseller Updated', `Updated limits for ${updated.username}.`);
      setEditing(null);
    },
  });

  const suspendMutation = useApiMutation({
    mutationFn: ({ id, reason, cascade }: { id: string; reason: string; cascade: boolean }) =>
      hostingApi.whm.suspendReseller(id, { reason, cascade_accounts: cascade }),
    invalidateKeys: [hostingQueryKeys.whm.resellers, hostingQueryKeys.whm.accounts()],
    onSuccess: (updated) => {
      toast.info('Reseller Suspended', `${updated.username} has been suspended.`);
      setSuspending(null);
      setSuspendReason('');
    },
  });

  const unsuspendMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.whm.unsuspendReseller(id),
    invalidateKeys: [hostingQueryKeys.whm.resellers, hostingQueryKeys.whm.accounts()],
    onSuccess: (updated) => {
      toast.success('Reseller Unsuspended', `${updated.username} is active again.`);
    },
  });

  const deleteMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.whm.deleteReseller(id),
    invalidateKeys: [hostingQueryKeys.whm.resellers],
    onSuccess: () => {
      toast.success('Reseller Deleted', 'Reseller record removed.');
    },
  });

  const ssoMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.whm.ssoIntoReseller(id),
    invalidateKeys: [],
    onSuccess: async (res) => {
      await queryClient.cancelQueries({ queryKey: hostingQueryKeys.all });
      const target = res.redirect_url || '/reseller';
      if (onNavigatePath) {
        onNavigatePath(target);
      } else {
        window.history.pushState(null, '', target);
        window.dispatchEvent(new PopStateEvent('popstate'));
      }
      await queryClient.refetchQueries({ queryKey: queryKeys.auth.session });
      queryClient.removeQueries({ queryKey: hostingQueryKeys.all, type: 'inactive' });
    },
  });

  const openCreateModal = () => {
    const defaultAcl =
      aclListsQuery.data?.find((a) => a.is_default)?.id ?? aclListsQuery.data?.[0]?.id ?? '';
    const defaultPkg = packagesQuery.data?.[0]?.id ?? '';
    const defaultNode = nodesQuery.data?.[0]?.id ?? '';
    setForm(defaultFormState(defaultAcl, defaultPkg, defaultNode));
    setCreateOpen(true);
  };

  const openEditModal = (res: Reseller) => {
    setEditing(res);
    setForm({
      username: res.username,
      email: '',
      password: '',
      companyName: res.company_name,
      ownsSelfAccount: res.owns_self_account,
      selfPrimaryDomain: '',
      selfPackageId: '',
      selfNodeId: '',
      selfContactEmail: '',
      aclListId: res.acl_list_id ?? '',
      maxAccounts: res.max_accounts,
      diskQuotaMB: res.disk_quota_mb,
      bandwidthQuotaMB: res.bandwidth_quota_mb,
      maxInodes: res.max_inodes,
      cpuMillicores: res.cpu_millicores,
      memoryMB: res.memory_mb,
      maxDatabases: res.max_databases,
      oversellingDisk: res.overselling_disk,
      oversellingBandwidth: res.overselling_bandwidth,
      allowedRuntimes:
        res.allowed_runtimes && res.allowed_runtimes.length > 0
          ? [...res.allowed_runtimes]
          : ['static', 'php'],
    });
  };

  const toggleRuntime = (rt: string) => {
    setForm((prev) => ({
      ...prev,
      allowedRuntimes: prev.allowedRuntimes.includes(rt)
        ? prev.allowedRuntimes.filter((r) => r !== rt)
        : [...prev.allowedRuntimes, rt],
    }));
  };

  const handleCreateSubmit = (e: FormEvent) => {
    e.preventDefault();
    const req: CreateResellerRequest = {
      username: form.username.trim(),
      email: form.email.trim() || undefined,
      password: form.password || undefined,
      company_name: form.companyName.trim(),
      owns_self_account: form.ownsSelfAccount,
      ...(form.ownsSelfAccount
        ? {
            self_primary_domain: form.selfPrimaryDomain.trim(),
            self_package_id: form.selfPackageId || undefined,
            self_node_id: form.selfNodeId || undefined,
            self_contact_email: (form.selfContactEmail || form.email).trim() || undefined,
          }
        : {}),
      acl_list_id: form.aclListId || null,
      max_accounts: Number(form.maxAccounts),
      disk_quota_mb: Number(form.diskQuotaMB),
      bandwidth_quota_mb: Number(form.bandwidthQuotaMB),
      max_inodes: Number(form.maxInodes),
      cpu_millicores: Number(form.cpuMillicores),
      memory_mb: Number(form.memoryMB),
      max_databases: Number(form.maxDatabases),
      overselling_disk: form.oversellingDisk,
      overselling_bandwidth: form.oversellingBandwidth,
      allowed_runtimes: form.allowedRuntimes,
    };
    createMutation.mutate(req);
  };

  const handleEditSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    const req: UpdateResellerRequest = {
      company_name: form.companyName.trim(),
      acl_list_id: form.aclListId || null,
      max_accounts: Number(form.maxAccounts),
      disk_quota_mb: Number(form.diskQuotaMB),
      bandwidth_quota_mb: Number(form.bandwidthQuotaMB),
      max_inodes: Number(form.maxInodes),
      cpu_millicores: Number(form.cpuMillicores),
      memory_mb: Number(form.memoryMB),
      max_databases: Number(form.maxDatabases),
      overselling_disk: form.oversellingDisk,
      overselling_bandwidth: form.oversellingBandwidth,
      allowed_node_ids: editing.allowed_node_ids ?? [],
      allowed_runtimes: form.allowedRuntimes,
      nameservers: editing.nameservers ?? [],
      branding: editing.branding ?? {},
    };
    updateMutation.mutate({ id: editing.id, req });
  };

  const resellers = resellersQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            WHM Reseller Center
          </h2>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Delegate bounded hosting pools, ACL privileges, and overselling policies to resellers.
          </p>
        </div>
        <Button
          variant="primary"
          leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
          onClick={openCreateModal}
        >
          Create Reseller
        </Button>
      </div>

      <ErrorBanner
        error={
          resellersQuery.error ??
          createMutation.error ??
          updateMutation.error ??
          suspendMutation.error ??
          unsuspendMutation.error ??
          deleteMutation.error ??
          ssoMutation.error
        }
      />

      {resellersQuery.isPending ? (
        <SkeletonCard rows={4} />
      ) : resellers.length === 0 ? (
        <EmptyState
          icon={<Building2 className="h-5 w-5" aria-hidden="true" />}
          title="No Resellers Configured"
          description="Create your first WHM reseller with a standalone WHM login or a personal cPanel account."
          action={
            <Button variant="primary" onClick={openCreateModal}>
              Create Reseller
            </Button>
          }
        />
      ) : (
        <Card padded={false}>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-xs font-medium text-[var(--hp-text-secondary)]">
                  <th className="px-4 py-3">Reseller</th>
                  <th className="px-4 py-3">Mode</th>
                  <th className="px-4 py-3">Capacity Pool</th>
                  <th className="px-4 py-3">Overselling</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--hp-border)]">
                {resellers.map((res) => (
                  <tr key={res.id} className="hover:bg-[var(--hp-subtle)]/50">
                    <td className="px-4 py-3">
                      <div className="font-medium text-[var(--hp-text-strong)]">
                        {res.company_name || res.username}
                      </div>
                      <div className="font-mono text-xs text-[var(--hp-text-secondary)]">
                        {res.username}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-xs">
                      <span className="inline-flex items-center rounded-md border border-[var(--hp-border-strong)] bg-[var(--hp-elevated)] px-2 py-0.5 font-medium text-[var(--hp-text)]">
                        {res.owns_self_account ? 'Personal cPanel' : 'WHM-Only'}
                      </span>
                    </td>
                    <td className="hp-num px-4 py-3 text-xs text-[var(--hp-text-secondary)]">
                      <div>Accounts: {formatLimitCount(res.max_accounts)}</div>
                      <div>
                        Disk: {res.disk_quota_mb.toLocaleString()} MB · BW:{' '}
                        {res.bandwidth_quota_mb.toLocaleString()} MB
                      </div>
                    </td>
                    <td className="px-4 py-3 text-xs">
                      <div className="flex flex-wrap gap-1">
                        {res.overselling_disk && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-600 dark:text-amber-300">
                            Disk Oversell
                          </span>
                        )}
                        {res.overselling_bandwidth && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-600 dark:text-amber-300">
                            BW Oversell
                          </span>
                        )}
                        {!res.overselling_disk && !res.overselling_bandwidth && (
                          <span className="text-[var(--hp-text-muted)]">Strict Pool</span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge
                        status={res.status}
                        label={res.status === 'active' ? 'Active' : 'Suspended'}
                      />
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center justify-end gap-1.5">
                        <Button
                          size="xs"
                          variant="primary"
                          loading={ssoMutation.isPending && ssoMutation.variables === res.id}
                          leftIcon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}
                          onClick={() => ssoMutation.mutate(res.id)}
                        >
                          SSO to WHM
                        </Button>
                        <Button
                          size="xs"
                          variant="secondary"
                          leftIcon={<Edit3 className="h-3.5 w-3.5" aria-hidden="true" />}
                          onClick={() => openEditModal(res)}
                        >
                          Edit
                        </Button>
                        {res.status === 'active' ? (
                          <Button
                            size="xs"
                            variant="danger"
                            leftIcon={<PauseCircle className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => {
                              setSuspending(res);
                              setSuspendReason('');
                              setCascadeAccounts(true);
                            }}
                          >
                            Suspend
                          </Button>
                        ) : (
                          <Button
                            size="xs"
                            variant="success"
                            leftIcon={<PlayCircle className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => unsuspendMutation.mutate(res.id)}
                          >
                            Unsuspend
                          </Button>
                        )}
                        <Button
                          size="xs"
                          variant="ghost"
                          aria-label={`Delete reseller ${res.username}`}
                          onClick={() => deleteMutation.mutate(res.id)}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {/* Create Reseller Modal */}
      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create Reseller"
        description="Provision a WHM Reseller account with strict or oversold resource pools."
        maxWidthClassName="max-w-2xl"
      >
        <form onSubmit={handleCreateSubmit} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="res-username" className="block text-xs font-medium text-[var(--hp-text)]">
                Username
              </label>
              <input
                id="res-username"
                type="text"
                required
                value={form.username}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
                placeholder="acme"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-company" className="block text-xs font-medium text-[var(--hp-text)]">
                Company Name
              </label>
              <input
                id="res-company"
                type="text"
                value={form.companyName}
                onChange={(e) => setForm({ ...form, companyName: e.target.value })}
                placeholder="Acme Hosting"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-email" className="block text-xs font-medium text-[var(--hp-text)]">
                Email
              </label>
              <input
                id="res-email"
                type="email"
                required
                value={form.email}
                onChange={(e) => setForm({ ...form, email: e.target.value })}
                placeholder="owner@acme.example"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-password" className="block text-xs font-medium text-[var(--hp-text)]">
                Password
              </label>
              <input
                id="res-password"
                type="password"
                required
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
              />
            </div>
          </div>

          <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5 space-y-3">
            <label className="flex items-center gap-2 text-sm font-medium text-[var(--hp-text-strong)]">
              <input
                type="checkbox"
                checked={form.ownsSelfAccount}
                onChange={(e) => setForm({ ...form, ownsSelfAccount: e.target.checked })}
              />
              Create personal cPanel account (Make account a reseller)
            </label>

            {form.ownsSelfAccount && (
              <div className="grid gap-3 pt-1 sm:grid-cols-3">
                <div>
                  <label
                    htmlFor="res-self-domain"
                    className="block text-xs font-medium text-[var(--hp-text)]"
                  >
                    Personal Primary Domain
                  </label>
                  <input
                    id="res-self-domain"
                    type="text"
                    required
                    value={form.selfPrimaryDomain}
                    onChange={(e) => setForm({ ...form, selfPrimaryDomain: e.target.value })}
                    placeholder="acmehosting.com"
                    className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                  />
                </div>
                <div>
                  <label
                    htmlFor="res-self-pkg"
                    className="block text-xs font-medium text-[var(--hp-text)]"
                  >
                    Personal Package
                  </label>
                  <select
                    id="res-self-pkg"
                    value={form.selfPackageId}
                    onChange={(e) => setForm({ ...form, selfPackageId: e.target.value })}
                    className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                  >
                    <option value="">Default</option>
                    {(packagesQuery.data ?? []).map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="res-self-node"
                    className="block text-xs font-medium text-[var(--hp-text)]"
                  >
                    Personal Node
                  </label>
                  <select
                    id="res-self-node"
                    value={form.selfNodeId}
                    onChange={(e) => setForm({ ...form, selfNodeId: e.target.value })}
                    className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                  >
                    <option value="">Auto</option>
                    {(nodesQuery.data ?? []).map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            )}
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label htmlFor="res-max-accts" className="block text-xs font-medium text-[var(--hp-text)]">
                Max Accounts (-1 unlimited)
              </label>
              <input
                id="res-max-accts"
                type="number"
                value={form.maxAccounts}
                onChange={(e) => setForm({ ...form, maxAccounts: Number(e.target.value) })}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-disk" className="block text-xs font-medium text-[var(--hp-text)]">
                Disk Quota (MB)
              </label>
              <input
                id="res-disk"
                type="number"
                min={0}
                value={form.diskQuotaMB}
                onChange={(e) => setForm({ ...form, diskQuotaMB: Number(e.target.value) })}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-bw" className="block text-xs font-medium text-[var(--hp-text)]">
                Bandwidth Quota (MB)
              </label>
              <input
                id="res-bw"
                type="number"
                min={0}
                value={form.bandwidthQuotaMB}
                onChange={(e) => setForm({ ...form, bandwidthQuotaMB: Number(e.target.value) })}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="res-acl" className="block text-xs font-medium text-[var(--hp-text)]">
                WHM ACL Preset
              </label>
              <select
                id="res-acl"
                value={form.aclListId}
                onChange={(e) => setForm({ ...form, aclListId: e.target.value })}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              >
                <option value="">Default ACL</option>
                {(aclListsQuery.data ?? []).map((acl) => (
                  <option key={acl.id} value={acl.id}>
                    {acl.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex flex-col justify-end gap-2">
              <label className="flex items-center gap-2 text-xs font-medium text-[var(--hp-text)]">
                <input
                  type="checkbox"
                  checked={form.oversellingDisk}
                  onChange={(e) => setForm({ ...form, oversellingDisk: e.target.checked })}
                />
                Allow Disk Overselling
              </label>
              <label className="flex items-center gap-2 text-xs font-medium text-[var(--hp-text)]">
                <input
                  type="checkbox"
                  checked={form.oversellingBandwidth}
                  onChange={(e) => setForm({ ...form, oversellingBandwidth: e.target.checked })}
                />
                Allow Bandwidth Overselling
              </label>
            </div>
          </div>

          <div>
            <span className="block text-xs font-medium text-[var(--hp-text)]">Allowed Runtimes</span>
            <div className="mt-1.5 flex flex-wrap gap-3">
              {HOSTING_RUNTIMES.map((rt) => (
                <label key={rt.id} className="flex items-center gap-1.5 text-xs text-[var(--hp-text)]">
                  <input
                    type="checkbox"
                    checked={form.allowedRuntimes.includes(rt.id)}
                    onChange={() => toggleRuntime(rt.id)}
                  />
                  {rt.label}
                </label>
              ))}
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={createMutation.isPending}>
              Create Reseller
            </Button>
          </div>
        </form>
      </Modal>

      {/* Edit Reseller Modal */}
      <Modal
        open={Boolean(editing)}
        onClose={() => setEditing(null)}
        title={`Edit Reseller — ${editing?.username ?? ''}`}
        maxWidthClassName="max-w-xl"
      >
        <form onSubmit={handleEditSubmit} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="edit-company" className="block text-xs font-medium text-[var(--hp-text)]">
                Company Name
              </label>
              <input
                id="edit-company"
                type="text"
                value={form.companyName}
                onChange={(e) => setForm({ ...form, companyName: e.target.value })}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="edit-acl" className="block text-xs font-medium text-[var(--hp-text)]">
                WHM ACL Preset
              </label>
              <select
                id="edit-acl"
                value={form.aclListId}
                onChange={(e) => setForm({ ...form, aclListId: e.target.value })}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              >
                <option value="">Custom / None</option>
                {(aclListsQuery.data ?? []).map((acl) => (
                  <option key={acl.id} value={acl.id}>
                    {acl.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="edit-max-accts" className="block text-xs font-medium text-[var(--hp-text)]">
                Max Accounts
              </label>
              <input
                id="edit-max-accts"
                type="number"
                value={form.maxAccounts}
                onChange={(e) => setForm({ ...form, maxAccounts: Number(e.target.value) })}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="edit-disk" className="block text-xs font-medium text-[var(--hp-text)]">
                Disk Quota (MB)
              </label>
              <input
                id="edit-disk"
                type="number"
                value={form.diskQuotaMB}
                onChange={(e) => setForm({ ...form, diskQuotaMB: Number(e.target.value) })}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="edit-bw" className="block text-xs font-medium text-[var(--hp-text)]">
                Bandwidth Quota (MB)
              </label>
              <input
                id="edit-bw"
                type="number"
                value={form.bandwidthQuotaMB}
                onChange={(e) => setForm({ ...form, bandwidthQuotaMB: Number(e.target.value) })}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-4">
            <label className="flex items-center gap-2 text-xs font-medium text-[var(--hp-text)]">
              <input
                type="checkbox"
                checked={form.oversellingDisk}
                onChange={(e) => setForm({ ...form, oversellingDisk: e.target.checked })}
              />
              Allow Disk Overselling
            </label>
            <label className="flex items-center gap-2 text-xs font-medium text-[var(--hp-text)]">
              <input
                type="checkbox"
                checked={form.oversellingBandwidth}
                onChange={(e) => setForm({ ...form, oversellingBandwidth: e.target.checked })}
              />
              Allow Bandwidth Overselling
            </label>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setEditing(null)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={updateMutation.isPending}>
              Save Changes
            </Button>
          </div>
        </form>
      </Modal>

      {/* Suspend Reseller Modal */}
      <Modal
        open={Boolean(suspending)}
        onClose={() => setSuspending(null)}
        title={`Suspend Reseller — ${suspending?.username ?? ''}`}
        description="Suspending a reseller blocks their WHM portal access and can optionally cascade to all active customer accounts."
      >
        <div className="space-y-4">
          <div>
            <label htmlFor="suspend-reason" className="block text-xs font-medium text-[var(--hp-text)]">
              Suspension Reason
            </label>
            <input
              id="suspend-reason"
              type="text"
              value={suspendReason}
              onChange={(e) => setSuspendReason(e.target.value)}
              placeholder="Policy violation or non-payment"
              className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
            />
          </div>
          <label className="flex items-center gap-2 text-xs font-medium text-[var(--hp-text)]">
            <input
              type="checkbox"
              checked={cascadeAccounts}
              onChange={(e) => setCascadeAccounts(e.target.checked)}
            />
            Cascade suspend all active child accounts (preserves independently suspended accounts)
          </label>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setSuspending(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              loading={suspendMutation.isPending}
              onClick={() =>
                suspending &&
                suspendMutation.mutate({
                  id: suspending.id,
                  reason: suspendReason.trim() || 'Suspended by root administrator',
                  cascade: cascadeAccounts,
                })
              }
            >
              Confirm Suspend
            </Button>
          </div>
        </div>
      </Modal>

      <Card>
        <CardHeader
          title="Quick WHM Navigation"
          icon={<Users className="h-4 w-4 text-[var(--hp-accent)]" aria-hidden="true" />}
          description="Jump directly to global hosting accounts, packages, feature ceilings, or ACL presets."
        />
        <CardContent className="flex flex-wrap gap-2">
          <Button size="sm" variant="secondary" onClick={() => onNavigatePath?.('/whm/accounts')}>
            All Hosting Accounts
          </Button>
          <Button size="sm" variant="secondary" onClick={() => onNavigatePath?.('/whm/packages')}>
            Global Packages
          </Button>
          <Button size="sm" variant="secondary" onClick={() => onNavigatePath?.('/whm/features')}>
            Master Feature Lists
          </Button>
          <Button size="sm" variant="secondary" onClick={() => onNavigatePath?.('/whm/acl-lists')}>
            WHM ACL Lists
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
