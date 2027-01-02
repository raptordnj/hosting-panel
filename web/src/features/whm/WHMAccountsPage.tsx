import { useMemo, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowRightLeft,
  ExternalLink,
  PauseCircle,
  PlayCircle,
  Plus,
  Search,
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
  EmptyState,
  Modal,
  SkeletonCard,
  useToast,
} from '../../components/ui';
import {
  hostingApi,
  hostingQueryKeys,
  type Account,
  type AccountStatus,
  type CreateAccountRequest,
} from '../hosting/hostingApi';

export interface WHMAccountsPageProps {
  onNavigatePath?: (path: string) => void;
}

export function WHMAccountsPage({ onNavigatePath }: WHMAccountsPageProps) {
  const toast = useToast();
  const queryClient = useQueryClient();

  const [statusFilter, setStatusFilter] = useState<AccountStatus | ''>('');
  const [ownerFilter, setOwnerFilter] = useState<string>('');
  const [search, setSearch] = useState('');

  const [createOpen, setCreateOpen] = useState(false);
  const [username, setUsername] = useState('');
  const [primaryDomain, setPrimaryDomain] = useState('');
  const [contactEmail, setContactEmail] = useState('');
  const [password, setPassword] = useState('');
  const [packageId, setPackageId] = useState('');
  const [nodeId, setNodeId] = useState('');
  const [ownerResellerId, setOwnerResellerId] = useState('');

  const [transferAcct, setTransferAcct] = useState<Account | null>(null);
  const [transferTarget, setTransferTarget] = useState<string>('root');
  const [transferPkgId, setTransferPkgId] = useState<string>('');

  const [suspendAcct, setSuspendAcct] = useState<Account | null>(null);
  const [suspendReason, setSuspendReason] = useState('');

  const [terminateAcct, setTerminateAcct] = useState<Account | null>(null);

  const filterObj = useMemo(
    () => ({
      status: statusFilter || undefined,
      owner_reseller_id: ownerFilter || undefined,
    }),
    [statusFilter, ownerFilter],
  );

  const accountsQuery = useQuery({
    queryKey: hostingQueryKeys.whm.accounts(filterObj),
    queryFn: () => hostingApi.whm.listAccounts(filterObj),
  });

  const resellersQuery = useQuery({
    queryKey: hostingQueryKeys.whm.resellers,
    queryFn: () => hostingApi.whm.listResellers(),
  });

  const packagesQuery = useQuery({
    queryKey: hostingQueryKeys.whm.packages,
    queryFn: () => hostingApi.whm.listPackages(),
  });

  const nodesQuery = useQuery({
    queryKey: queryKeys.nodes.all,
    queryFn: () => api.nodes.listNodes(),
  });

  const resellerMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of resellersQuery.data ?? []) {
      map.set(r.id, r.username);
    }
    return map;
  }, [resellersQuery.data]);

  const packageMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of packagesQuery.data ?? []) {
      map.set(p.id, p.name);
    }
    return map;
  }, [packagesQuery.data]);

  const createMutation = useApiMutation({
    mutationFn: (req: CreateAccountRequest) => hostingApi.whm.createAccount(req),
    invalidateKeys: [hostingQueryKeys.whm.accounts(), hostingQueryKeys.whm.accounts(filterObj)],
    onSuccess: (created) => {
      toast.success('Account Created', `${created.username} (${created.primary_domain}) provisioned.`);
      setCreateOpen(false);
    },
  });

  const suspendMutation = useApiMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      hostingApi.whm.suspendAccount(id, reason),
    invalidateKeys: [hostingQueryKeys.whm.accounts(), hostingQueryKeys.whm.accounts(filterObj)],
    onSuccess: (updated) => {
      toast.info('Account Suspended', `${updated.username} is now suspended.`);
      setSuspendAcct(null);
      setSuspendReason('');
    },
  });

  const unsuspendMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.whm.unsuspendAccount(id),
    invalidateKeys: [hostingQueryKeys.whm.accounts(), hostingQueryKeys.whm.accounts(filterObj)],
    onSuccess: (updated) => {
      toast.success('Account Unsuspended', `${updated.username} is active again.`);
    },
  });

  const transferMutation = useApiMutation({
    mutationFn: ({
      id,
      targetResellerId,
      targetPackageId,
    }: {
      id: string;
      targetResellerId: string | null;
      targetPackageId?: string;
    }) =>
      hostingApi.whm.transferAccountOwner(id, {
        target_reseller_id: targetResellerId,
        ...(targetPackageId ? { target_package_id: targetPackageId } : {}),
      }),
    invalidateKeys: [
      hostingQueryKeys.whm.accounts(),
      hostingQueryKeys.whm.accounts(filterObj),
      hostingQueryKeys.whm.resellers,
    ],
    onSuccess: (updated) => {
      toast.success('Ownership Transferred', `${updated.username} ownership updated.`);
      setTransferAcct(null);
    },
  });

  const terminateMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.whm.terminateAccount(id),
    invalidateKeys: [hostingQueryKeys.whm.accounts(), hostingQueryKeys.whm.accounts(filterObj)],
    onSuccess: () => {
      toast.success('Account Terminated', 'Hosting account removed.');
      setTerminateAcct(null);
    },
  });

  const ssoMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.whm.ssoIntoAccount(id),
    invalidateKeys: [],
    onSuccess: async (res) => {
      await queryClient.cancelQueries({ queryKey: hostingQueryKeys.all });
      const target = res.redirect_url || '/cpanel';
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

  const openCreate = () => {
    setUsername('');
    setPrimaryDomain('');
    setContactEmail('');
    setPassword('');
    setPackageId(packagesQuery.data?.[0]?.id ?? '');
    setNodeId(nodesQuery.data?.[0]?.id ?? 'node-1');
    setOwnerResellerId('');
    setCreateOpen(true);
  };

  const handleCreate = (e: FormEvent) => {
    e.preventDefault();
    createMutation.mutate({
      username: username.trim(),
      primary_domain: primaryDomain.trim(),
      contact_email: contactEmail.trim(),
      password,
      package_id: packageId || (packagesQuery.data?.[0]?.id ?? ''),
      node_id: nodeId || (nodesQuery.data?.[0]?.id ?? 'node-1'),
      owner_reseller_id: ownerResellerId ? ownerResellerId : null,
    });
  };

  const filteredAccounts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (accountsQuery.data ?? []).filter((acct) => {
      if (!q) return true;
      return (
        acct.username.toLowerCase().includes(q) ||
        acct.primary_domain.toLowerCase().includes(q) ||
        acct.contact_email.toLowerCase().includes(q)
      );
    });
  }, [accountsQuery.data, search]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            All Hosting Accounts
          </h2>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Inspect, suspend, transfer ownership, or launch audited cPanel SSO into any account across the server.
          </p>
        </div>
        <Button
          variant="primary"
          leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
          onClick={openCreate}
        >
          Create Account
        </Button>
      </div>

      <ErrorBanner
        error={
          accountsQuery.error ??
          createMutation.error ??
          suspendMutation.error ??
          unsuspendMutation.error ??
          transferMutation.error ??
          terminateMutation.error ??
          ssoMutation.error
        }
      />

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--hp-text-muted)]"
            aria-hidden="true"
          />
          <input
            type="search"
            aria-label="Search accounts"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search username, primary domain, or email…"
            className="w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] py-2 pl-9 pr-3 text-sm"
          />
        </div>

        <select
          aria-label="Filter by owner"
          value={ownerFilter}
          onChange={(e) => setOwnerFilter(e.target.value)}
          className="rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
        >
          <option value="">All Owners</option>
          <option value="root">Root Owned</option>
          {(resellersQuery.data ?? []).map((r) => (
            <option key={r.id} value={r.id}>
              Reseller: {r.username}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as AccountStatus | '')}
          className="rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
        >
          <option value="">All Statuses</option>
          <option value="active">Active</option>
          <option value="suspended">Suspended</option>
        </select>
      </div>

      {accountsQuery.isPending ? (
        <SkeletonCard rows={5} />
      ) : filteredAccounts.length === 0 ? (
        <EmptyState
          icon={<Users className="h-5 w-5" aria-hidden="true" />}
          title="No Hosting Accounts Found"
          description="Create a root-owned cPanel account or adjust your filters."
          action={
            <Button variant="primary" onClick={openCreate}>
              Create Account
            </Button>
          }
        />
      ) : (
        <Card padded={false}>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-xs font-medium text-[var(--hp-text-secondary)]">
                  <th className="px-4 py-3">Account</th>
                  <th className="px-4 py-3">Owner</th>
                  <th className="px-4 py-3">Package / Node</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--hp-border)]">
                {filteredAccounts.map((acct) => (
                  <tr key={acct.id} className="hover:bg-[var(--hp-subtle)]/50">
                    <td className="px-4 py-3">
                      <div className="font-medium text-[var(--hp-text-strong)]">
                        {acct.primary_domain}
                      </div>
                      <div className="font-mono text-xs text-[var(--hp-text-secondary)]">
                        {acct.username} · UID {acct.linux_uid} · {acct.home_dir}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-xs text-[var(--hp-text-secondary)]">
                      {acct.is_reseller_self ? (
                        <span className="rounded bg-indigo-500/15 px-2 py-0.5 font-medium text-indigo-400">
                          Reseller Self (root)
                        </span>
                      ) : acct.owner_reseller_id ? (
                        <span>{resellerMap.get(acct.owner_reseller_id) ?? acct.owner_reseller_id}</span>
                      ) : (
                        <span className="font-medium text-[var(--hp-text-strong)]">root</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-xs text-[var(--hp-text-secondary)]">
                      <div>{packageMap.get(acct.package_id) ?? acct.package_id}</div>
                      <div className="font-mono text-[11px] text-[var(--hp-text-muted)]">
                        {acct.node_id}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge
                        status={acct.status}
                        label={
                          acct.status === 'suspended' && acct.suspended_by
                            ? `Suspended (${acct.suspended_by})`
                            : acct.status
                        }
                      />
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center justify-end gap-1.5">
                        <Button
                          size="xs"
                          variant="primary"
                          loading={ssoMutation.isPending && ssoMutation.variables === acct.id}
                          leftIcon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}
                          onClick={() => ssoMutation.mutate(acct.id)}
                        >
                          Log in to cPanel
                        </Button>
                        {!acct.is_reseller_self && (
                          <Button
                            size="xs"
                            variant="secondary"
                            leftIcon={<ArrowRightLeft className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => {
                              setTransferAcct(acct);
                              setTransferTarget(acct.owner_reseller_id ?? 'root');
                              setTransferPkgId('');
                            }}
                          >
                            Transfer
                          </Button>
                        )}
                        {acct.status === 'active' ? (
                          <Button
                            size="xs"
                            variant="danger"
                            leftIcon={<PauseCircle className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => {
                              setSuspendAcct(acct);
                              setSuspendReason('');
                            }}
                          >
                            Suspend
                          </Button>
                        ) : (
                          <Button
                            size="xs"
                            variant="success"
                            leftIcon={<PlayCircle className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => unsuspendMutation.mutate(acct.id)}
                          >
                            Unsuspend
                          </Button>
                        )}
                        <Button
                          size="xs"
                          variant="ghost"
                          aria-label={`Terminate ${acct.username}`}
                          onClick={() => setTerminateAcct(acct)}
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

      {/* Create Account Modal */}
      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create Hosting Account"
        description="Provision an isolated Linux cPanel account (/home/<username>)."
      >
        <form onSubmit={handleCreate} className="space-y-3.5">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="whm-acct-user" className="block text-xs font-medium text-[var(--hp-text)]">
                Username
              </label>
              <input
                id="whm-acct-user"
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="alice"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="whm-acct-domain" className="block text-xs font-medium text-[var(--hp-text)]">
                Primary Domain
              </label>
              <input
                id="whm-acct-domain"
                type="text"
                required
                value={primaryDomain}
                onChange={(e) => setPrimaryDomain(e.target.value)}
                placeholder="alicebrand.com"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="whm-acct-email" className="block text-xs font-medium text-[var(--hp-text)]">
                Contact Email
              </label>
              <input
                id="whm-acct-email"
                type="email"
                required
                value={contactEmail}
                onChange={(e) => setContactEmail(e.target.value)}
                placeholder="alice@example.com"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="whm-acct-pass" className="block text-xs font-medium text-[var(--hp-text)]">
                Password
              </label>
              <input
                id="whm-acct-pass"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="whm-acct-pkg" className="block text-xs font-medium text-[var(--hp-text)]">
                Hosting Package
              </label>
              <select
                id="whm-acct-pkg"
                value={packageId}
                onChange={(e) => setPackageId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              >
                {(packagesQuery.data ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="whm-acct-node" className="block text-xs font-medium text-[var(--hp-text)]">
                Target Node
              </label>
              <select
                id="whm-acct-node"
                value={nodeId}
                onChange={(e) => setNodeId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              >
                {(nodesQuery.data ?? []).map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <label htmlFor="whm-acct-owner" className="block text-xs font-medium text-[var(--hp-text)]">
              Owner (Optional Reseller)
            </label>
            <select
              id="whm-acct-owner"
              value={ownerResellerId}
              onChange={(e) => setOwnerResellerId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
            >
              <option value="">root (Direct Server Account)</option>
              {(resellersQuery.data ?? []).map((r) => (
                <option key={r.id} value={r.id}>
                  {r.username} ({r.company_name || r.username})
                </option>
              ))}
            </select>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={createMutation.isPending}>
              Create Account
            </Button>
          </div>
        </form>
      </Modal>

      {/* Transfer Ownership Modal */}
      <Modal
        open={Boolean(transferAcct)}
        onClose={() => setTransferAcct(null)}
        title={`Transfer Ownership — ${transferAcct?.username ?? ''}`}
      >
        <div className="space-y-3.5">
          <div>
            <label htmlFor="transfer-owner" className="block text-xs font-medium text-[var(--hp-text)]">
              New Owner
            </label>
            <select
              id="transfer-owner"
              value={transferTarget}
              onChange={(e) => setTransferTarget(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
            >
              <option value="root">root</option>
              {(resellersQuery.data ?? []).map((r) => (
                <option key={r.id} value={r.id}>
                  {r.username} ({r.company_name || r.username})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="transfer-pkg" className="block text-xs font-medium text-[var(--hp-text)]">
              Target Package (optional)
            </label>
            <select
              id="transfer-pkg"
              value={transferPkgId}
              onChange={(e) => setTransferPkgId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
            >
              <option value="">Keep current package</option>
              {(packagesQuery.data ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setTransferAcct(null)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={transferMutation.isPending}
              onClick={() =>
                transferAcct &&
                transferMutation.mutate({
                  id: transferAcct.id,
                  targetResellerId: transferTarget === 'root' ? null : transferTarget,
                  targetPackageId: transferPkgId || undefined,
                })
              }
            >
              Transfer Ownership
            </Button>
          </div>
        </div>
      </Modal>

      {/* Suspend Account Modal */}
      <Modal
        open={Boolean(suspendAcct)}
        onClose={() => setSuspendAcct(null)}
        title={`Suspend Account — ${suspendAcct?.username ?? ''}`}
      >
        <div className="space-y-4">
          <div>
            <label htmlFor="whm-suspend-reason" className="block text-xs font-medium text-[var(--hp-text)]">
              Reason
            </label>
            <input
              id="whm-suspend-reason"
              type="text"
              value={suspendReason}
              onChange={(e) => setSuspendReason(e.target.value)}
              placeholder="Abuse report or administrative hold"
              className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setSuspendAcct(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              loading={suspendMutation.isPending}
              onClick={() =>
                suspendAcct &&
                suspendMutation.mutate({
                  id: suspendAcct.id,
                  reason: suspendReason.trim() || 'Suspended by root administrator',
                })
              }
            >
              Suspend Account
            </Button>
          </div>
        </div>
      </Modal>

      {/* Terminate Confirm Modal */}
      <Modal
        open={Boolean(terminateAcct)}
        onClose={() => setTerminateAcct(null)}
        title={`Terminate Account — ${terminateAcct?.username ?? ''}`}
        description="This permanently removes the hosting account, its domains, databases, and home directory."
      >
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={() => setTerminateAcct(null)}>
            Cancel
          </Button>
          <Button
            variant="danger"
            loading={terminateMutation.isPending}
            onClick={() => terminateAcct && terminateMutation.mutate(terminateAcct.id)}
          >
            Terminate Permanently
          </Button>
        </div>
      </Modal>
    </div>
  );
}
