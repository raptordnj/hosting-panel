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
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { useScope } from '../../lib/scope';
import type { EnrollmentBundle, NodeRole } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';

function parseCsvList(raw: string): string[] | undefined {
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

function formatGiB(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 GiB';
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}

export function NodesPage() {
  const { effectiveScope } = useScope();

  // Fail-closed: node administration & drift reconciliation are global_admin-only.
  if (!effectiveScope.isGlobalAdmin) {
    return (
      <div
        role="alert"
        className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-6 text-amber-100"
      >
        <div className="flex items-center gap-2 font-semibold text-amber-200">
          <Shield className="h-5 w-5 text-amber-400" aria-hidden="true" />
          <span>Administrator Access Required</span>
        </div>
        <p className="mt-2 text-sm text-amber-200/85">
          Managed Linux node inventory, mTLS enrollment, and drift reconciliation require the{' '}
          <code className="rounded bg-amber-900/50 px-1.5 py-0.5 font-mono text-xs">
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

  // Enroll Node form state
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
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-50">
            Nodes &amp; Drift Reconciliation
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Manage dedicated Linux host nodes (`build`, `runtime`, `both`), mTLS certificates, OS
            telemetry, and platform-managed asset drift reports.
          </p>
        </div>

        <span className="hp-num rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-300">
          {nodes.length} Enrolled Node{nodes.length === 1 ? '' : 's'}
        </span>
      </div>

      <ErrorBanner error={activeError} />

      {/* One-Time mTLS Enrollment Bundle Notice */}
      {enrolledBundle && (
        <div
          role="status"
          className="rounded-xl border border-emerald-500/40 bg-emerald-950/30 p-5 text-sm text-emerald-100"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-emerald-200">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              <span>Node Enrolled — mTLS Bootstrap Bundle Issued</span>
            </div>
            <button
              type="button"
              onClick={() => setEnrolledBundle(null)}
              className="rounded border border-emerald-500/40 px-2.5 py-1 text-xs text-emerald-200 hover:bg-emerald-900/50"
            >
              Dismiss
            </button>
          </div>
          <div className="mt-3 grid gap-2 font-mono text-xs text-emerald-200/90 sm:grid-cols-2">
            <div>Node: {enrolledBundle.node.name} ({enrolledBundle.node.id})</div>
            <div>Serial: {enrolledBundle.serial_number}</div>
            <div>Fingerprint: {enrolledBundle.fingerprint}</div>
            <div>Valid Until: {enrolledBundle.not_after}</div>
          </div>
        </div>
      )}

      {/* Node Inventory + Enroll Form */}
      <div className="grid gap-6 lg:grid-cols-12">
        <section
          aria-label="Node Inventory"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-7"
        >
          <div className="mb-4 flex items-center gap-2">
            <HardDrive className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Managed Nodes
            </h3>
          </div>

          {nodes.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
              No managed nodes enrolled yet.
            </p>
          ) : (
            <div className="space-y-3">
              {nodes.map((node) => {
                const isSelected = node.id === selectedNodeId;
                return (
                  <div
                    key={node.id}
                    className={`rounded-lg border p-4 transition-colors ${
                      isSelected
                        ? 'border-sky-500/50 bg-sky-950/20'
                        : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-slate-100">{node.name}</span>
                          <StatusBadge status={node.status} />
                          <StatusBadge status="info" label={`role:${node.role}`} />
                        </div>
                        <div className="mt-1 font-mono text-xs text-slate-400">
                          {node.address} · {node.os_info.os_pretty_name || `${node.os_info.os_id} ${node.os_info.os_version_id}`} ({node.os_info.arch})
                        </div>
                      </div>

                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setSelectedNodeId(node.id)}
                          className="rounded-md border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-300 transition-colors hover:bg-sky-500/20"
                        >
                          Inspect Drift
                        </button>
                        <button
                          type="button"
                          onClick={() => deleteNodeMutation.mutate(node.id)}
                          disabled={deleteNodeMutation.isPending}
                          aria-label={`Remove node ${node.name}`}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20 disabled:opacity-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Remove
                        </button>
                      </div>
                    </div>

                    <div className="mt-3 grid gap-2 border-t border-slate-800/70 pt-3 font-mono text-[11px] text-slate-400 sm:grid-cols-3">
                      <div>
                        Kernel: {node.os_info.kernel_version || '—'} · cgroup v
                        {node.os_info.cgroup_version || 2}
                      </div>
                      <div>
                        {node.os_info.cpu_cores} cores · RAM{' '}
                        {formatGiB(node.os_info.memory_total_bytes)} · Disk Free{' '}
                        {formatGiB(node.os_info.disk_free_bytes)}
                      </div>
                      <div>
                        Heartbeat: {node.last_heartbeat_at || '—'}
                        {node.os_info.selinux_mode ? ` · SELinux: ${node.os_info.selinux_mode}` : ''}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Enroll Node Form */}
        <section
          aria-label="Enroll Node"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-5"
        >
          <div className="mb-4 flex items-center gap-2">
            <Plus className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Enroll Linux Node
            </h3>
          </div>

          <form onSubmit={handleEnroll} className="space-y-3">
            <div>
              <label htmlFor="enroll-node-name" className="block text-xs text-slate-400">
                Node Name
              </label>
              <input
                id="enroll-node-name"
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="prod-eu-01"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="enroll-node-address" className="block text-xs text-slate-400">
                gRPC Address (TCP mTLS or Unix socket)
              </label>
              <input
                id="enroll-node-address"
                type="text"
                required
                value={address}
                onChange={(e) => setAddress(e.target.value)}
                placeholder="10.0.1.10:9443"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="enroll-node-role" className="block text-xs text-slate-400">
                Node Role
              </label>
              <select
                id="enroll-node-role"
                value={role}
                onChange={(e) => setRole(e.target.value as NodeRole)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                <option value="both">Both (Build + Runtime)</option>
                <option value="build">Build Node (SDKs / Compilation)</option>
                <option value="runtime">Runtime Node (Minimal Production)</option>
              </select>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="enroll-node-dns" className="block text-xs text-slate-400">
                  mTLS DNS SANs (CSV)
                </label>
                <input
                  id="enroll-node-dns"
                  type="text"
                  value={dnsNames}
                  onChange={(e) => setDnsNames(e.target.value)}
                  placeholder="node-1.internal"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div>
                <label htmlFor="enroll-node-ips" className="block text-xs text-slate-400">
                  mTLS IP SANs (CSV)
                </label>
                <input
                  id="enroll-node-ips"
                  type="text"
                  value={ipAddresses}
                  onChange={(e) => setIpAddresses(e.target.value)}
                  placeholder="10.0.1.10"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={enrollMutation.isPending || !name.trim() || !address.trim()}
              className="w-full rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 transition-colors hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {enrollMutation.isPending ? 'Enrolling Node…' : 'Enroll Node'}
            </button>
          </form>
        </section>
      </div>

      {/* Drift Reconciliation Report Viewer */}
      <section
        aria-label="Drift Reconciliation Reports"
        className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5"
      >
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-amber-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Drift Reconciliation Report Viewer
              {selectedNode ? ` — ${selectedNode.name}` : ''}
            </h3>
          </div>

          {selectedNodeId && (
            <button
              type="button"
              onClick={() => void driftQuery.refetch()}
              disabled={driftQuery.isFetching}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs font-medium text-slate-300 hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3 w-3 ${driftQuery.isFetching ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              Refresh Drift
            </button>
          )}
        </div>

        {!selectedNodeId ? (
          <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
            Select a node above to inspect platform-managed asset drift reports.
          </p>
        ) : driftReports.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
            No drift reconciliation reports recorded for this node yet.
          </p>
        ) : (
          <div className="space-y-4">
            {driftReports.map((report) => (
              <div
                key={report.id}
                className={`rounded-lg border p-4 ${
                  report.drifted
                    ? 'border-rose-500/40 bg-rose-950/20'
                    : 'border-slate-800 bg-slate-950/60'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {report.drifted ? (
                      <>
                        <AlertTriangle className="h-4 w-4 text-rose-400" aria-hidden="true" />
                        <StatusBadge status="critical" label="DRIFT_DETECTED" />
                      </>
                    ) : (
                      <>
                        <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                        <StatusBadge status="healthy" label="IN_SYNC" />
                      </>
                    )}
                    {report.app_id && (
                      <span className="font-mono text-xs text-slate-400">
                        App: {report.app_id}
                      </span>
                    )}
                  </div>
                  <span className="font-mono text-xs text-slate-500">
                    Checked: {report.checked_at}
                  </span>
                </div>

                {report.items.length > 0 && (
                  <div className="mt-3 overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-800 uppercase tracking-wider text-slate-400">
                          <th className="pb-2 pr-3">Drift Kind</th>
                          <th className="pb-2 pr-3">Asset</th>
                          <th className="pb-2 pr-3">Path</th>
                          <th className="pb-2 pr-3">Expected</th>
                          <th className="pb-2">Actual</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {report.items.map((item, idx) => (
                          <tr key={`${report.id}-${idx}`}>
                            <td className="py-2 pr-3">
                              <StatusBadge status="warning" label={item.drift_kind} />
                            </td>
                            <td className="py-2 pr-3 font-mono text-slate-300">
                              {item.asset_type}
                            </td>
                            <td className="py-2 pr-3 font-mono text-slate-200">{item.path}</td>
                            <td className="py-2 pr-3 font-mono text-emerald-300">
                              {item.expected_value}
                            </td>
                            <td className="py-2 font-mono text-rose-300">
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
      </section>
    </div>
  );
}
