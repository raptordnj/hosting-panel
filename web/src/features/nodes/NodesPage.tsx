import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  HardDrive,
  Plus,
  RefreshCw,
  Shield,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { api } from '../../lib/api';
import { formatRelativeDate } from '../../lib/formatters';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { useScope } from '../../lib/scope';
import type { EnrollmentBundle, NodeRole } from '../../lib/types';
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

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

const NODE_ROLE_LABELS: Record<NodeRole, string> = {
  both: 'Build & Runtime',
  build: 'Build',
  runtime: 'Runtime',
};

function parseCsvList(raw: string): string[] | undefined {
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

function formatGiB(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 GB';
  return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
}

export function NodesPage() {
  const { effectiveScope } = useScope();

  // Fail-closed: node administration & drift reconciliation are global_admin-only.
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
          Managed Linux node inventory, mTLS enrollment, and drift reconciliation require the{' '}
          <code className="rounded bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-xs text-[var(--hp-text-strong)]">
            global_admin
          </code>{' '}
          role.
        </p>
      </div>
    );
  }

  return <NodesAdminWorkspace />;
}

function NodesAdminWorkspace() {
  const nodesQuery = useQuery({
    queryKey: queryKeys.nodes.all,
    queryFn: () => api.nodes.listNodes(),
  });

  const nodes = useMemo(() => nodesQuery.data ?? [], [nodesQuery.data]);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('');

  useEffect(() => {
    if (nodes.length === 0) {
      setSelectedNodeId('');
      return;
    }
    if (!selectedNodeId || !nodes.some((n) => n.id === selectedNodeId)) {
      setSelectedNodeId(nodes[0].id);
    }
  }, [nodes, selectedNodeId]);

  const driftQuery = useQuery({
    queryKey: queryKeys.nodes.drift(selectedNodeId),
    queryFn: () => api.nodes.listDriftReports(selectedNodeId),
    enabled: Boolean(selectedNodeId),
    staleTime: 0,
  });

  // Enroll Node Drawer state
  const [enrollDrawerOpen, setEnrollDrawerOpen] = useState(false);
  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  const [role, setRole] = useState<NodeRole>('both');
  const [dnsNames, setDnsNames] = useState('');
  const [ipAddresses, setIpAddresses] = useState('');
  const [enrolledBundle, setEnrolledBundle] = useState<EnrollmentBundle | null>(null);

  const enrollMutation = useApiMutation({
    mutationFn: () =>
      api.nodes.enrollNode({
        name: name.trim(),
        address: address.trim(),
        role,
        dns_names: parseCsvList(dnsNames),
        ip_addresses: parseCsvList(ipAddresses),
      }),
    invalidateKeys: [queryKeys.nodes.all],
    onSuccess: (bundle) => {
      setEnrolledBundle(bundle);
      setEnrollDrawerOpen(false);
      setName('');
      setAddress('');
      setDnsNames('');
      setIpAddresses('');
      if (bundle.node?.id) {
        setSelectedNodeId(bundle.node.id);
      }
    },
  });

  const deleteNodeMutation = useApiMutation({
    mutationFn: (nodeId: string) => api.nodes.deleteNode(nodeId),
    invalidateKeys: [queryKeys.nodes.all],
  });

  const handleEnroll = (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !address.trim()) return;
    enrollMutation.mutate();
  };

  const selectedNode = nodes.find((n) => n.id === selectedNodeId) ?? null;
  const driftReports = driftQuery.data ?? [];

  const activeError =
    nodesQuery.error ??
    driftQuery.error ??
    enrollMutation.error ??
    deleteNodeMutation.error;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Nodes &amp; Drift Reconciliation
          </h1>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Manage dedicated Linux host nodes, mTLS enrollment certificates, OS telemetry, and
            configuration drift reports.
          </p>
        </div>

        <Button
          variant="primary"
          size="sm"
          leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
          onClick={() => {
            enrollMutation.reset();
            setEnrollDrawerOpen(true);
          }}
        >
          Enroll Node
        </Button>
      </div>

      <ErrorBanner error={activeError} />

      {/* One-Time mTLS Enrollment Bundle Notice */}
      {enrolledBundle && (
        <div
          role="status"
          className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-5 text-sm text-[var(--hp-text)]"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-[var(--hp-text-strong)]">
              <CheckCircle2 className="h-4 w-4 text-emerald-500" aria-hidden="true" />
              <span>Node Enrolled — mTLS Bootstrap Bundle Issued</span>
            </div>
            <Button size="xs" variant="secondary" onClick={() => setEnrolledBundle(null)}>
              Dismiss
            </Button>
          </div>
          <div className="mt-3 grid gap-2 font-mono text-xs text-[var(--hp-text-secondary)] sm:grid-cols-2">
            <div>
              Node: {enrolledBundle.node.name} ({enrolledBundle.node.id})
            </div>
            <div>Serial: {enrolledBundle.serial_number}</div>
            <div>Fingerprint: {enrolledBundle.fingerprint}</div>
            <div>Valid Until: {enrolledBundle.not_after}</div>
          </div>
        </div>
      )}

      {/* Managed Nodes Inventory (List-First) */}
      <section aria-label="Node Inventory">
        <Card>
          <CardHeader
            icon={<HardDrive className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
            title="Managed Nodes"
            description="Enrolled Linux nodes connected over mutual TLS."
            badge={
              <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                {nodes.length}
              </span>
            }
          />

          <CardContent>
            {nodes.length === 0 ? (
              <EmptyState
                icon={<HardDrive className="h-5 w-5" aria-hidden="true" />}
                title="No managed nodes enrolled yet"
                description="Enroll a Linux host node to issue its mTLS bootstrap certificate and monitor health."
                action={
                  <Button
                    variant="primary"
                    size="sm"
                    leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => setEnrollDrawerOpen(true)}
                  >
                    Enroll Node
                  </Button>
                }
              />
            ) : (
              <div className="space-y-3">
                {nodes.map((node) => {
                  const isSelected = node.id === selectedNodeId;
                  return (
                    <div
                      key={node.id}
                      className={`rounded-xl border p-4 transition-colors ${
                        isSelected
                          ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)]'
                          : 'border-[var(--hp-border)] bg-[var(--hp-elevated)] hover:border-[var(--hp-border-strong)]'
                      }`}
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-semibold text-[var(--hp-text-strong)]">
                              {node.name}
                            </span>
                            <StatusBadge status={node.status} />
                            <span className="inline-flex items-center rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 py-0.5 text-xs font-medium text-[var(--hp-text)]">
                              {NODE_ROLE_LABELS[node.role] ?? node.role}
                            </span>
                          </div>
                          <div className="mt-1 font-mono text-xs text-[var(--hp-text-secondary)]">
                            {node.address} ·{' '}
                            {node.os_info.os_pretty_name ||
                              `${node.os_info.os_id} ${node.os_info.os_version_id}`}{' '}
                            ({node.os_info.arch})
                          </div>
                        </div>

                        <div className="flex items-center gap-2">
                          <Button
                            size="xs"
                            variant={isSelected ? 'primary' : 'secondary'}
                            onClick={() => setSelectedNodeId(node.id)}
                          >
                            Inspect Drift
                          </Button>
                          <Button
                            size="xs"
                            variant="danger"
                            onClick={() => deleteNodeMutation.mutate(node.id)}
                            disabled={deleteNodeMutation.isPending}
                            aria-label={`Remove node ${node.name}`}
                            leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                          >
                            Remove
                          </Button>
                        </div>
                      </div>

                      <div className="hp-num mt-3 grid gap-2 border-t border-[var(--hp-border)] pt-3 text-xs text-[var(--hp-text-secondary)] sm:grid-cols-3">
                        <div>
                          Kernel {node.os_info.kernel_version || '—'} · cgroup v
                          {node.os_info.cgroup_version || 2}
                        </div>
                        <div>
                          {node.os_info.cpu_cores} vCPU · RAM{' '}
                          {formatGiB(node.os_info.memory_total_bytes)} · Disk Free{' '}
                          {formatGiB(node.os_info.disk_free_bytes)}
                        </div>
                        <div title={node.last_heartbeat_at || undefined}>
                          Heartbeat {formatRelativeDate(node.last_heartbeat_at)}
                          {node.os_info.selinux_mode
                            ? ` · SELinux: ${node.os_info.selinux_mode}`
                            : ''}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>
      </section>

      {/* Drift Reconciliation Report Viewer */}
      <section aria-label="Drift Reconciliation Reports">
        <Card>
          <CardHeader
            icon={<ShieldAlert className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
            title={`Drift Reconciliation Reports${selectedNode ? ` — ${selectedNode.name}` : ''}`}
            description="Compares managed Nginx configs, secrets permissions, and systemd units against desired state."
            actions={
              selectedNodeId ? (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => void driftQuery.refetch()}
                  loading={driftQuery.isFetching}
                  leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Refresh Drift
                </Button>
              ) : undefined
            }
          />

          <CardContent>
            {!selectedNodeId ? (
              <EmptyState
                icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
                title="Select a node to inspect drift reports"
                description="Choose a managed node above to review asset checksums and unit states."
              />
            ) : driftReports.length === 0 ? (
              <EmptyState
                icon={<CheckCircle2 className="h-5 w-5" aria-hidden="true" />}
                title="No drift reports recorded"
                description="All platform-managed assets on this node are in sync or awaiting their next check."
              />
            ) : (
              <div className="space-y-4">
                {driftReports.map((report) => (
                  <div
                    key={report.id}
                    className={`rounded-xl border p-4 ${
                      report.drifted
                        ? 'border-rose-500/35 bg-rose-500/5'
                        : 'border-[var(--hp-border)] bg-[var(--hp-elevated)]'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {report.drifted ? (
                          <>
                            <AlertTriangle className="h-4 w-4 text-rose-500" aria-hidden="true" />
                            <StatusBadge status="critical" label="DRIFT_DETECTED" />
                          </>
                        ) : (
                          <>
                            <CheckCircle2 className="h-4 w-4 text-emerald-500" aria-hidden="true" />
                            <StatusBadge status="healthy" label="IN_SYNC" />
                          </>
                        )}
                        {report.app_id && (
                          <span className="font-mono text-xs text-[var(--hp-text-secondary)]">
                            Site: {report.app_id}
                          </span>
                        )}
                      </div>
                      <span
                        title={report.checked_at}
                        className="text-xs text-[var(--hp-text-secondary)]"
                      >
                        Checked {formatRelativeDate(report.checked_at)}
                      </span>
                    </div>

                    {report.items.length > 0 && (
                      <div className="mt-3 overflow-x-auto rounded-lg border border-[var(--hp-border)] bg-[var(--hp-surface)]">
                        <table className="w-full text-left text-xs">
                          <thead>
                            <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                              <th className="px-3.5 py-2.5">Drift Kind</th>
                              <th className="px-3.5 py-2.5">Asset</th>
                              <th className="px-3.5 py-2.5">Path</th>
                              <th className="px-3.5 py-2.5">Expected</th>
                              <th className="px-3.5 py-2.5">Actual</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--hp-border)]">
                            {report.items.map((item, idx) => (
                              <tr key={`${report.id}-${idx}`}>
                                <td className="px-3.5 py-2.5">
                                  <StatusBadge status="warning" label={item.drift_kind} />
                                </td>
                                <td className="px-3.5 py-2.5 font-mono text-[var(--hp-text-secondary)]">
                                  {item.asset_type}
                                </td>
                                <td className="px-3.5 py-2.5 font-mono text-[var(--hp-text-strong)]">
                                  {item.path}
                                </td>
                                <td className="px-3.5 py-2.5 font-mono text-emerald-500">
                                  {item.expected_value}
                                </td>
                                <td className="px-3.5 py-2.5 font-mono text-rose-500">
                                  {item.actual_value}
                                  {item.detail ? ` (${item.detail})` : ''}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </section>

      {/* DRAWER: ENROLL LINUX NODE */}
      <Drawer
        open={enrollDrawerOpen}
        onClose={() => setEnrollDrawerOpen(false)}
        title="Enroll Linux Node"
        description="Register a managed Linux node and generate its one-time mTLS bootstrap certificate bundle."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setEnrollDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="enroll-node-form"
              variant="primary"
              size="sm"
              loading={enrollMutation.isPending}
              disabled={!name.trim() || !address.trim()}
            >
              Enroll Node
            </Button>
          </>
        }
      >
        <form id="enroll-node-form" onSubmit={handleEnroll} className="space-y-4">
          {enrollMutation.error && <ErrorBanner error={enrollMutation.error} />}

          <div>
            <label
              htmlFor="enroll-node-name"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Node Name
            </label>
            <input
              id="enroll-node-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="prod-eu-01"
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>

          <div>
            <label
              htmlFor="enroll-node-address"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              gRPC Address (TCP mTLS or Unix socket)
            </label>
            <input
              id="enroll-node-address"
              type="text"
              required
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="10.0.1.10:9443"
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>

          <div>
            <label
              htmlFor="enroll-node-role"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Node Role
            </label>
            <select
              id="enroll-node-role"
              value={role}
              onChange={(e) => setRole(e.target.value as NodeRole)}
              className={INPUT_CLASS}
            >
              <option value="both">Build &amp; Runtime</option>
              <option value="build">Build Node (SDKs / Compilation)</option>
              <option value="runtime">Runtime Node (Minimal Production)</option>
            </select>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="enroll-node-dns"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                mTLS DNS SANs (CSV)
              </label>
              <input
                id="enroll-node-dns"
                type="text"
                value={dnsNames}
                onChange={(e) => setDnsNames(e.target.value)}
                placeholder="node-1.internal"
                className={`${INPUT_CLASS} font-mono text-xs`}
              />
            </div>

            <div>
              <label
                htmlFor="enroll-node-ips"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                mTLS IP SANs (CSV)
              </label>
              <input
                id="enroll-node-ips"
                type="text"
                value={ipAddresses}
                onChange={(e) => setIpAddresses(e.target.value)}
                placeholder="10.0.1.10"
                className={`${INPUT_CLASS} font-mono text-xs`}
              />
            </div>
          </div>
        </form>
      </Drawer>
    </div>
  );
}
