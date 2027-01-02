import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowUpCircle,
  ExternalLink,
  KeyRound,
  Lock,
  PauseCircle,
  PlayCircle,
  Plus,
  Search,
  Trash2,
  Users,
} from 'lucide-react';
import { useApiMutation } from '../../lib/queryClient';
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
  completeSSOTransition,
  hostingApi,
  hostingQueryKeys,
  type Account,
  type AccountStatus,
  type CreateAccountRequest,
} from '../hosting/hostingApi';

export interface ResellerAccountsPageProps {
  initialCreateOpen?: boolean;
  onNavigatePath?: (path: string) => void;
}

export function ResellerAccountsPage({
  initialCreateOpen = false,
  onNavigatePath,
}: ResellerAccountsPageProps) {
  const toast = useToast();
  const queryClient = useQueryClient();

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<AccountStatus | ''>('');

  const [createOpen, setCreateOpen] = useState(initialCreateOpen);
  const [username, setUsername] = useState('');
  const [primaryDomain, setPrimaryDomain] = useState('');
  const [contactEmail, setContactEmail] = useState('');
  const [password, setPassword] = useState('');
  const [packageId, setPackageId] = useState('');
  const [nodeId, setNodeId] = useState('');

  const [upgradeAcct, setUpgradeAcct] = useState<Account | null>(null);
  const [upgradePkgId, setUpgradePkgId] = useState('');

  const [passwordAcct, setPasswordAcct] = useState<Account | null>(null);
  const [newPassword, setNewPassword] = useState('');

  const [suspendAcct, setSuspendAcct] = useState<Account | null>(null);
  const [suspendReason, setSuspendReason] = useState('');

  const [terminateAcct, setTerminateAcct] = useState<Account | null>(null);

  useEffect(() => {
    if (initialCreateOpen) {
      setCreateOpen(true);
    }
  }, [initialCreateOpen]);

  const filterObj = useMemo(
    () => (statusFilter ? { status: statusFilter } : undefined),
    [statusFilter],
  );

  const accountsQuery = useQuery({
    queryKey: hostingQueryKeys.reseller.accounts(filterObj),
    queryFn: () => hostingApi.reseller.listAccounts(filterObj),
  });

  const packagesQuery = useQuery({
    queryKey: hostingQueryKeys.reseller.packages,
    queryFn: () => hostingApi.reseller.listPackages(),
  });

  const overviewQuery = useQuery({
    queryKey: hostingQueryKeys.reseller.overview,
    queryFn: () => hostingApi.reseller.getOverview(),
    staleTime: 0,
  });

  const packageMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const p of packagesQuery.data ?? []) {
      m.set(p.id, p.name);
    }
    return m;
  }, [packagesQuery.data]);

  const allowedNodes = overviewQuery.data?.reseller.allowed_node_ids ?? [];
  const availableNodes = useMemo(() => {
    const fromOverview = overviewQuery.data?.available_nodes ?? [];
    if (fromOverview.length > 0) return fromOverview;
    return allowedNodes.map((id) => ({ id, name: id }));
  }, [overviewQuery.data?.available_nodes, allowedNodes]);

  const defaultPkgId = packagesQuery.data?.[0]?.id ?? '';
  const defaultNodeId = availableNodes[0]?.id ?? '';

  const createMutation = useApiMutation({
    mutationFn: (req: CreateAccountRequest) => hostingApi.reseller.createAccount(req),
    invalidateKeys: [
      hostingQueryKeys.reseller.accounts(),
      hostingQueryKeys.reseller.accounts(filterObj),
      hostingQueryKeys.reseller.overview,
    ],
    onSuccess: (created) => {
      toast.success('Account Created', `${created.username} (${created.primary_domain}) provisioned.`);
      setCreateOpen(false);
      setUsername('');
      setPrimaryDomain('');
      setContactEmail('');
      setPassword('');
    },
  });

  const upgradeMutation = useApiMutation({
    mutationFn: ({ id, pkgId }: { id: string; pkgId: string }) =>
      hostingApi.reseller.upgradeAccount(id, pkgId),
    invalidateKeys: [
      hostingQueryKeys.reseller.accounts(),
      hostingQueryKeys.reseller.accounts(filterObj),
      hostingQueryKeys.reseller.overview,
    ],
    onSuccess: (updated) => {
      toast.success('Package Updated', `${updated.username} moved to new package.`);
      setUpgradeAcct(null);
    },
  });

  const passwordMutation = useApiMutation({
    mutationFn: ({ id, pwd }: { id: string; pwd: string }) =>
      hostingApi.reseller.resetAccountPassword(id, pwd),
    invalidateKeys: [hostingQueryKeys.reseller.accounts()],
    onSuccess: () => {
      toast.success('Password Reset', 'Account password updated and existing sessions revoked.');
      setPasswordAcct(null);
      setNewPassword('');
    },
  });

  const suspendMutation = useApiMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      hostingApi.reseller.suspendAccount(id, reason),
    invalidateKeys: [
      hostingQueryKeys.reseller.accounts(),
      hostingQueryKeys.reseller.accounts(filterObj),
      hostingQueryKeys.reseller.overview,
    ],
    onSuccess: (updated) => {
      toast.info('Account Suspended', `${updated.username} is now suspended.`);
      setSuspendAcct(null);
      setSuspendReason('');
    },
  });

  const unsuspendMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.reseller.unsuspendAccount(id),
    invalidateKeys: [
      hostingQueryKeys.reseller.accounts(),
      hostingQueryKeys.reseller.accounts(filterObj),
      hostingQueryKeys.reseller.overview,
    ],
    onSuccess: (updated) => {
      toast.success('Account Unsuspended', `${updated.username} is active again.`);
    },
  });

  const terminateMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.reseller.terminateAccount(id),
    invalidateKeys: [
      hostingQueryKeys.reseller.accounts(),
      hostingQueryKeys.reseller.accounts(filterObj),
      hostingQueryKeys.reseller.overview,
    ],
    onSuccess: () => {
      toast.success('Account Terminated', 'Customer hosting account removed.');
      setTerminateAcct(null);
    },
  });

  const ssoMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.reseller.ssoIntoAccount(id),
    invalidateKeys: [],
    onSuccess: async (res) => {
      await completeSSOTransition(queryClient, res.redirect_url || '/cpanel', onNavigatePath);
    },
  });

  const openCreateModal = () => {
    setUsername('');
    setPrimaryDomain('');
    setContactEmail('');
    setPassword('');
    setPackageId(defaultPkgId);
    setNodeId(defaultNodeId);
    setCreateOpen(true);
  };

  const handleCreate = (e: FormEvent) => {
    e.preventDefault();
    createMutation.mutate({
      username: username.trim(),
      primary_domain: primaryDomain.trim(),
      contact_email: contactEmail.trim(),
      password,
      package_id: packageId || defaultPkgId,
      node_id: nodeId || defaultNodeId,
    });
  };

  const filtered = useMemo(() => {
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
            Hosting Accounts
          </h2>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Create isolated customer cPanel accounts, adjust packages, and launch one-click audited cPanel SSO.
          </p>
        </div>
        <Button
          variant="primary"
          leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
          onClick={openCreateModal}
        >
          Create Account
        </Button>
      </div>

      <ErrorBanner
        error={
          accountsQuery.error ??
          createMutation.error ??
          upgradeMutation.error ??
          passwordMutation.error ??
          suspendMutation.error ??
          unsuspendMutation.error ??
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
            aria-label="Search customer accounts"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search username, domain, or contact email…"
            className="w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] py-2 pl-9 pr-3 text-sm"
          />
        </div>

        <select
          aria-label="Filter account status"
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
        <SkeletonCard rows={4} />
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={<Users className="h-5 w-5" aria-hidden="true" />}
          title="No Customer Accounts Yet"
          description="Provision your first customer cPanel account with a unique username and primary domain."
          action={
            <Button variant="primary" onClick={openCreateModal}>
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
                  <th className="px-4 py-3">Customer Account</th>
                  <th className="px-4 py-3">Package</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--hp-border)]">
                {filtered.map((acct) => {
                  const lockedByRoot =
                    acct.status === 'suspended' &&
                    (acct.suspended_by === 'root' || acct.suspended_by === 'root_reseller_cascade');
                  return (
                    <tr key={acct.id} className="hover:bg-[var(--hp-subtle)]/50">
                      <td className="px-4 py-3">
                        <div className="font-medium text-[var(--hp-text-strong)]">
                          {acct.primary_domain}
                        </div>
                        <div className="font-mono text-xs text-[var(--hp-text-secondary)]">
                          <span>{acct.username}</span> · <span>{acct.contact_email}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs text-[var(--hp-text-secondary)]">
                        <div>{packageMap.get(acct.package_id) ?? acct.package_id}</div>
                        <div className="font-mono text-[11px] text-[var(--hp-text-muted)]">
                          {acct.home_dir}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-1.5">
                          <StatusBadge
                            status={acct.status}
                            label={acct.status === 'active' ? 'Active' : 'Suspended'}
                          />
                          {lockedByRoot && (
                            <span
                              title="Suspended by server administrator"
                              className="inline-flex items-center gap-1 rounded bg-rose-500/15 px-1.5 py-0.5 text-[11px] text-rose-400"
                            >
                              <Lock className="h-3 w-3" aria-hidden="true" />
                              Root Lock
                            </span>
                          )}
                        </div>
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
                          <Button
                            size="xs"
                            variant="secondary"
                            leftIcon={<ArrowUpCircle className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => {
                              setUpgradeAcct(acct);
                              setUpgradePkgId(acct.package_id);
                            }}
                          >
                            Package
                          </Button>
                          <Button
                            size="xs"
                            variant="secondary"
                            leftIcon={<KeyRound className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => {
                              setPasswordAcct(acct);
                              setNewPassword('');
                            }}
                          >
                            Password
                          </Button>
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
                              disabled={lockedByRoot}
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
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {/* Create Hosting Account Modal */}
      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create Hosting Account"
        description="Provision a dedicated Linux user account and primary domain for your customer."
      >
        <form onSubmit={handleCreate} className="space-y-3.5">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="res-acct-user" className="block text-xs font-medium text-[var(--hp-text)]">
                Username
              </label>
              <input
                id="res-acct-user"
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="alice"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-acct-domain" className="block text-xs font-medium text-[var(--hp-text)]">
                Primary Domain
              </label>
              <input
                id="res-acct-domain"
                type="text"
                required
                value={primaryDomain}
                onChange={(e) => setPrimaryDomain(e.target.value)}
                placeholder="alicebrand.com or app.example.com"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-acct-email" className="block text-xs font-medium text-[var(--hp-text)]">
                Contact Email
              </label>
              <input
                id="res-acct-email"
                type="email"
                required
                value={contactEmail}
                onChange={(e) => setContactEmail(e.target.value)}
                placeholder="alice@example.com"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-acct-pass" className="block text-xs font-medium text-[var(--hp-text)]">
                Password
              </label>
              <input
                id="res-acct-pass"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-acct-pkg" className="block text-xs font-medium text-[var(--hp-text)]">
                Package
              </label>
              <select
                id="res-acct-pkg"
                value={packageId || defaultPkgId}
                onChange={(e) => setPackageId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              >
                {(packagesQuery.data ?? []).length === 0 ? (
                  <option value="">No packages available</option>
                ) : (
                  (packagesQuery.data ?? []).map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))
                )}
              </select>
            </div>
            <div>
              <label htmlFor="res-acct-node" className="block text-xs font-medium text-[var(--hp-text)]">
                Target Node
              </label>
              <select
                id="res-acct-node"
                value={nodeId || defaultNodeId}
                onChange={(e) => setNodeId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              >
                {availableNodes.length === 0 ? (
                  <option value="">Auto (Default Server Node)</option>
                ) : (
                  availableNodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.name && n.name !== n.id ? `${n.name} (${n.id})` : n.id}
                    </option>
                  ))
                )}
              </select>
            </div>
          </div>
          {(packagesQuery.data ?? []).length === 0 && !packagesQuery.isPending && (
            <p className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
              No hosting packages found yet. Create a package under <strong>Packages &amp; Features</strong> before provisioning a customer account.
            </p>
          )}
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              disabled={!packageId && !defaultPkgId}
              loading={createMutation.isPending}
            >
              Create Account
            </Button>
          </div>
        </form>
      </Modal>

      {/* Upgrade / Downgrade Package Modal */}
      <Modal
        open={Boolean(upgradeAcct)}
        onClose={() => setUpgradeAcct(null)}
        title={`Change Package — ${upgradeAcct?.username ?? ''}`}
      >
        <div className="space-y-4">
          <div>
            <label htmlFor="res-upgrade-pkg" className="block text-xs font-medium text-[var(--hp-text)]">
              Hosting Package
            </label>
            <select
              id="res-upgrade-pkg"
              value={upgradePkgId}
              onChange={(e) => setUpgradePkgId(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
            >
              {(packagesQuery.data ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setUpgradeAcct(null)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={upgradeMutation.isPending}
              onClick={() =>
                upgradeAcct && upgradeMutation.mutate({ id: upgradeAcct.id, pkgId: upgradePkgId })
              }
            >
              Apply Package
            </Button>
          </div>
        </div>
      </Modal>

      {/* Reset Password Modal */}
      <Modal
        open={Boolean(passwordAcct)}
        onClose={() => setPasswordAcct(null)}
        title={`Reset Password — ${passwordAcct?.username ?? ''}`}
      >
        <div className="space-y-4">
          <div>
            <label htmlFor="res-reset-pwd" className="block text-xs font-medium text-[var(--hp-text)]">
              New Password
            </label>
            <input
              id="res-reset-pwd"
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm"
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setPasswordAcct(null)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!newPassword}
              loading={passwordMutation.isPending}
              onClick={() =>
                passwordAcct && passwordMutation.mutate({ id: passwordAcct.id, pwd: newPassword })
              }
            >
              Reset Password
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
            <label htmlFor="res-suspend-reason" className="block text-xs font-medium text-[var(--hp-text)]">
              Suspension Reason
            </label>
            <input
              id="res-suspend-reason"
              type="text"
              value={suspendReason}
              onChange={(e) => setSuspendReason(e.target.value)}
              placeholder="Billing overdue or policy hold"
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
                  reason: suspendReason.trim() || 'Suspended by reseller',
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
        description="Permanently deletes this customer account, domains, databases, and /home directory."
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
            Terminate Account
          </Button>
        </div>
      </Modal>
    </div>
  );
}
