import { useEffect, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Flame,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserX,
  X,
} from 'lucide-react';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Slot } from '../../core/extensions';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  Drawer,
  EmptyState,
  SkeletonCard,
  SkeletonTable,
  useToast,
} from '../../components/ui';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import {
  securityApi,
  securityQueryKeys,
  type CreateFirewallRuleRequest,
  type FirewallAction,
  type FirewallDirection,
  type FirewallProtocol,
  type FirewallRule,
  type UnbanIPRequest,
} from './securityApi';
import { TwoFactorCard } from './TwoFactorCard';

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

const ACTION_BADGE_STYLES: Record<FirewallAction, string> = {
  allow: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-500',
  deny: 'border-rose-500/25 bg-rose-500/10 text-rose-500',
  limit: 'border-amber-500/25 bg-amber-500/10 text-amber-500',
};

export function ServerSecurityPage() {
  const toast = useToast();

  const [selectedNodeId, setSelectedNodeId] = useState('');

  // Add firewall rule drawer state
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [direction, setDirection] = useState<FirewallDirection>('in');
  const [action, setAction] = useState<FirewallAction>('allow');
  const [protocol, setProtocol] = useState<FirewallProtocol>('tcp');
  const [portRange, setPortRange] = useState('');
  const [sourceCidr, setSourceCidr] = useState('Anywhere');
  const [comment, setComment] = useState('');
  const [actionError, setActionError] = useState<unknown>(null);

  const nodesQuery = useQuery({
    queryKey: queryKeys.nodes.all,
    queryFn: () => api.nodes.list(),
  });

  const nodes = nodesQuery.data ?? [];

  useEffect(() => {
    if (!selectedNodeId && nodes.length > 0 && nodes[0]) {
      setSelectedNodeId(nodes[0].id);
    }
  }, [selectedNodeId, nodes]);

  const firewallQuery = useQuery({
    queryKey: securityQueryKeys.firewall(selectedNodeId),
    queryFn: () => securityApi.listFirewallRules(selectedNodeId),
    enabled: Boolean(selectedNodeId),
  });

  // Fail2Ban status is live & strictly no-store
  const fail2banQuery = useQuery({
    queryKey: securityQueryKeys.fail2ban(selectedNodeId),
    queryFn: () => securityApi.listFail2BanJails(selectedNodeId),
    enabled: Boolean(selectedNodeId),
    staleTime: 0,
    gcTime: 0,
  });

  const createRuleMutation = useApiMutation({
    mutationFn: (req: CreateFirewallRuleRequest) =>
      securityApi.createFirewallRule(selectedNodeId, req),
    invalidateKeys: () => [securityQueryKeys.firewall(selectedNodeId)],
    onSuccess: (created) => {
      setActionError(null);
      setDrawerOpen(false);
      setPortRange('');
      setSourceCidr('Anywhere');
      setComment('');
      toast.success(
        'Firewall rule applied',
        `${created.action.toUpperCase()} ${created.port_range}/${created.protocol} from ${created.source_cidr}`,
      );
    },
    onError: (err) => setActionError(err),
  });

  const deleteRuleMutation = useApiMutation({
    mutationFn: (rule: FirewallRule) => securityApi.deleteFirewallRule(selectedNodeId, rule.id),
    invalidateKeys: () => [securityQueryKeys.firewall(selectedNodeId)],
    onSuccess: () => {
      setActionError(null);
      toast.success('Firewall rule deleted');
    },
    onError: (err) => setActionError(err),
  });

  const unbanMutation = useApiMutation({
    mutationFn: (req: UnbanIPRequest) => securityApi.unbanIP(selectedNodeId, req),
    invalidateKeys: () => [securityQueryKeys.fail2ban(selectedNodeId)],
    onSuccess: (res) => {
      setActionError(null);
      toast.success('IP unbanned', `${res.ip} removed from jail ${res.jail}`);
    },
    onError: (err) => setActionError(err),
  });

  const handleAddRule = (e: FormEvent) => {
    e.preventDefault();
    if (!selectedNodeId || !portRange.trim()) return;
    setActionError(null);
    const trimmedComment = comment.trim();
    createRuleMutation.mutate({
      direction,
      action,
      protocol,
      port_range: portRange.trim(),
      source_cidr: sourceCidr.trim() || 'Anywhere',
      ...(trimmedComment ? { comment: trimmedComment } : {}),
    });
  };

  const firewallRules = firewallQuery.data?.rules ?? [];
  const fail2ban = fail2banQuery.data;

  return (
    <div className="space-y-6">
      {/* Header + Node Selector */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Server Security
          </h1>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Manage host UFW firewall rules, monitor live Fail2Ban jails, and configure account 2FA.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Server className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />
          <label htmlFor="security-node-selector" className="sr-only">
            Target Node
          </label>
          <select
            id="security-node-selector"
            aria-label="Target Node"
            value={selectedNodeId}
            onChange={(e) => {
              setSelectedNodeId(e.target.value);
              setActionError(null);
            }}
            disabled={nodes.length === 0}
            className="h-9 min-w-[220px] rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 text-xs font-medium text-[var(--hp-text-strong)] focus:border-[var(--hp-accent)] focus:outline-none disabled:opacity-50"
          >
            {nodes.length === 0 ? (
              <option value="">No nodes enrolled</option>
            ) : (
              nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.name} ({n.status})
                </option>
              ))
            )}
          </select>
        </div>
      </div>

      {nodesQuery.error && <ErrorBanner error={nodesQuery.error} title="Failed to load nodes" />}
      {actionError ? (
        <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
      ) : null}

      {/* UFW Firewall Rules Manager */}
      <Card>
        <CardHeader
          title="UFW Firewall Rules"
          description="Inbound and outbound packet filtering rules enforced on the selected host node."
          icon={<Flame className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
          badge={
            <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
              {firewallRules.length}
            </span>
          }
          actions={
            <>
              <Button
                variant="secondary"
                size="sm"
                disabled={!selectedNodeId}
                leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => void firewallQuery.refetch()}
                loading={firewallQuery.isFetching && !firewallQuery.isLoading}
              >
                Refresh
              </Button>
              <Button
                variant="primary"
                size="sm"
                disabled={!selectedNodeId}
                leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => {
                  setActionError(null);
                  setDrawerOpen(true);
                }}
              >
                Add Firewall Rule
              </Button>
            </>
          }
        />

        <CardContent className="space-y-4">
          {firewallQuery.error && (
            <ErrorBanner error={firewallQuery.error} title="Failed to load firewall rules" />
          )}

          {!selectedNodeId ? (
            <EmptyState
              icon={<Server className="h-5 w-5" aria-hidden="true" />}
              title="Select a node to inspect firewall rules"
              description="Enroll a runtime or control node first to manage UFW rules."
            />
          ) : firewallQuery.isLoading ? (
            <SkeletonTable rows={3} columns={6} />
          ) : firewallRules.length === 0 ? (
            <EmptyState
              icon={<Flame className="h-5 w-5" aria-hidden="true" />}
              title="No firewall rules configured"
              description="Add UFW allow, deny, or rate-limit rules for SSH, HTTP/HTTPS, or internal services."
              action={
                <Button
                  variant="primary"
                  size="sm"
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={() => setDrawerOpen(true)}
                >
                  Add Firewall Rule
                </Button>
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                    <th className="px-4 py-3">Action</th>
                    <th className="px-4 py-3">Direction</th>
                    <th className="px-4 py-3">Port / Protocol</th>
                    <th className="px-4 py-3">Source CIDR</th>
                    <th className="px-4 py-3">Comment</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--hp-border)]">
                  {firewallRules.map((rule) => {
                    const deleting =
                      deleteRuleMutation.isPending && deleteRuleMutation.variables?.id === rule.id;
                    return (
                      <tr
                        key={rule.id}
                        className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                      >
                        <td className="px-4 py-3.5">
                          <span
                            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium capitalize ${ACTION_BADGE_STYLES[rule.action]}`}
                          >
                            <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
                            {rule.action}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 font-mono uppercase text-[var(--hp-text-secondary)]">
                          {rule.direction}
                        </td>
                        <td className="px-4 py-3.5 font-mono font-medium text-[var(--hp-text-strong)]">
                          {rule.port_range}/{rule.protocol}
                        </td>
                        <td className="px-4 py-3.5 font-mono text-[var(--hp-text)]">
                          {rule.source_cidr}
                        </td>
                        <td className="px-4 py-3.5 text-[var(--hp-text-secondary)]">
                          {rule.comment || '—'}
                        </td>
                        <td className="px-4 py-3.5 text-right">
                          <Button
                            variant="danger"
                            size="xs"
                            loading={deleting}
                            leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                            onClick={() => {
                              setActionError(null);
                              deleteRuleMutation.mutate(rule);
                            }}
                          >
                            Delete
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

      {/* Fail2Ban Live Jails Monitor */}
      <Card>
        <CardHeader
          title="Fail2Ban Jails (Live)"
          description="Live intrusion prevention jail counters and banned IP addresses."
          icon={<ShieldAlert className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
          badge={
            fail2ban ? (
              <StatusBadge
                status={fail2ban.available ? 'active' : 'inactive'}
                label={fail2ban.available ? 'Active' : 'Unavailable'}
              />
            ) : undefined
          }
          actions={
            <Button
              variant="secondary"
              size="sm"
              disabled={!selectedNodeId}
              leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void fail2banQuery.refetch()}
              loading={fail2banQuery.isFetching && !fail2banQuery.isLoading}
            >
              Refresh Jails
            </Button>
          }
        />

        <CardContent className="space-y-4">
          {fail2banQuery.error && (
            <ErrorBanner error={fail2banQuery.error} title="Failed to load Fail2Ban jails" />
          )}

          {!selectedNodeId ? (
            <EmptyState
              icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
              title="No node selected"
              description="Choose a node above to monitor Fail2Ban jails."
            />
          ) : fail2banQuery.isLoading ? (
            <SkeletonCard rows={3} />
          ) : !fail2ban?.available ? (
            <EmptyState
              icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
              title="Fail2Ban is not running on this node"
              description="Install and enable fail2ban on the host node to monitor jails and unban IPs."
            />
          ) : fail2ban.jails.length === 0 ? (
            <EmptyState
              icon={<ShieldCheck className="h-5 w-5" aria-hidden="true" />}
              title="No active Fail2Ban jails"
              description="Fail2Ban is available, but zero jails are currently configured."
            />
          ) : (
            <div className="grid gap-4 md:grid-cols-2">
              {fail2ban.jails.map((jail) => (
                <div
                  key={jail.name}
                  className="space-y-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-semibold text-[var(--hp-text-strong)]">
                        {jail.name}
                      </span>
                      <StatusBadge
                        status={jail.currently_banned > 0 ? 'warning' : 'healthy'}
                        label={`${jail.currently_banned} banned`}
                      />
                    </div>
                    <span className="hp-num text-xs text-[var(--hp-text-secondary)]">
                      Failed: {jail.currently_failed} now / {jail.total_failed} total
                    </span>
                  </div>

                  {jail.banned_ips && jail.banned_ips.length > 0 ? (
                    <div className="flex flex-wrap gap-2">
                      {jail.banned_ips.map((ip) => {
                        const isUnbanning =
                          unbanMutation.isPending &&
                          unbanMutation.variables?.jail === jail.name &&
                          unbanMutation.variables?.ip === ip;
                        return (
                          <span
                            key={ip}
                            className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/30 bg-rose-500/10 py-1 pl-2.5 pr-1.5 font-mono text-xs text-rose-500"
                          >
                            <UserX className="h-3 w-3" aria-hidden="true" />
                            <span>{ip}</span>
                            <button
                              type="button"
                              disabled={isUnbanning}
                              aria-label={`Unban ${ip} from ${jail.name}`}
                              onClick={() => {
                                setActionError(null);
                                unbanMutation.mutate({ jail: jail.name, ip });
                              }}
                              className="inline-flex items-center gap-0.5 rounded-full border border-rose-500/30 bg-[var(--hp-surface)] px-2 py-0.5 font-sans text-[11px] font-medium text-rose-500 transition-colors hover:bg-rose-500/15 disabled:opacity-50"
                            >
                              <X className="h-2.5 w-2.5" aria-hidden="true" />
                              Unban
                            </button>
                          </span>
                        );
                      })}
                    </div>
                  ) : (
                    <p className="text-xs text-[var(--hp-text-secondary)]">
                      No IPs currently banned ({jail.total_banned} historical bans).
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Embedded Panel 2FA Management */}
      <TwoFactorCard />

      {/* Extension Slot: settings.panels (renders nothing when empty) */}
      <Slot id="settings.panels" className="space-y-4" />

      {/* Add Firewall Rule Drawer */}
      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Add UFW Firewall Rule"
        description="Apply an allow, deny, or rate-limit rule immediately on the selected node."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="add-firewall-rule-form"
              variant="primary"
              size="sm"
              loading={createRuleMutation.isPending}
              disabled={!portRange.trim()}
            >
              Apply Rule
            </Button>
          </>
        }
      >
        <form id="add-firewall-rule-form" onSubmit={handleAddRule} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <label
                htmlFor="fw-direction"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                Direction
              </label>
              <select
                id="fw-direction"
                value={direction}
                onChange={(e) => setDirection(e.target.value as FirewallDirection)}
                className={INPUT_CLASS}
              >
                <option value="in">Inbound (in)</option>
                <option value="out">Outbound (out)</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="fw-action"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                Action
              </label>
              <select
                id="fw-action"
                value={action}
                onChange={(e) => setAction(e.target.value as FirewallAction)}
                className={INPUT_CLASS}
              >
                <option value="allow">Allow</option>
                <option value="deny">Deny</option>
                <option value="limit">Limit</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="fw-protocol"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                Protocol
              </label>
              <select
                id="fw-protocol"
                value={protocol}
                onChange={(e) => setProtocol(e.target.value as FirewallProtocol)}
                className={INPUT_CLASS}
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="any">Any</option>
              </select>
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="fw-port-range"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Port or Port Range
            </label>
            <input
              id="fw-port-range"
              type="text"
              required
              placeholder="e.g. 443 or 8000:8100"
              value={portRange}
              onChange={(e) => setPortRange(e.target.value)}
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="fw-source-cidr"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Source CIDR
            </label>
            <input
              id="fw-source-cidr"
              type="text"
              placeholder="Anywhere or 10.0.0.0/8"
              value={sourceCidr}
              onChange={(e) => setSourceCidr(e.target.value)}
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="fw-comment"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Comment <span className="font-normal text-[var(--hp-text-muted)]">(optional)</span>
            </label>
            <input
              id="fw-comment"
              type="text"
              maxLength={64}
              placeholder="e.g. Public HTTPS ingress"
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              className={INPUT_CLASS}
            />
          </div>
        </form>
      </Drawer>
    </div>
  );
}
