import { useEffect, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  Archive,
  Check,
  Clock,
  Copy,
  Lock,
  LockOpen,
  Play,
  RefreshCw,
  RotateCcw,
  Save,
  Trash2,
} from 'lucide-react';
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
  SkeletonTable,
  useToast,
} from '../../components/ui';
import { ApiError } from '../../lib/api';
import { useApiMutation } from '../../lib/queryClient';
import {
  backupsApi,
  backupsQueryKeys,
  type BackupSnapshot,
  type UpsertPolicyRequest,
} from './backupsApi';

const SCHEDULE_PRESETS = [
  { value: '@hourly', label: 'Hourly (@hourly)' },
  { value: '@daily', label: 'Daily (@daily)' },
  { value: '@weekly', label: 'Weekly (@weekly)' },
  { value: '@monthly', label: 'Monthly (@monthly)' },
  { value: 'custom', label: 'Custom Cron Expression' },
] as const;

const KNOWN_PRESETS = new Set(['@hourly', '@daily', '@weekly', '@monthly']);

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

function formatDate(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

function Sha256CopyPill({ sha256 }: { sha256?: string }) {
  const [copied, setCopied] = useState(false);
  const toast = useToast();

  if (!sha256) {
    return <span className="text-slate-500">—</span>;
  }

  const shortHash = sha256.length > 14 ? `${sha256.slice(0, 12)}…` : sha256;

  const handleCopy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(sha256);
      }
      setCopied(true);
      toast.success('SHA-256 copied');
      setTimeout(() => setCopied(false), 1600);
    } catch {
      toast.error('Unable to copy SHA-256');
    }
  };

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      title={sha256}
      aria-label={`Copy SHA-256 ${sha256}`}
      className="inline-flex items-center gap-1.5 rounded border border-slate-700/80 bg-slate-950/80 px-2 py-0.5 font-mono text-[11px] text-slate-300 transition-colors hover:border-slate-500 hover:text-slate-100"
    >
      <span>{shortHash}</span>
      {copied ? (
        <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
      ) : (
        <Copy className="h-3 w-3 text-slate-400" aria-hidden="true" />
      )}
    </button>
  );
}

export function BackupsView({ appId }: { appId: string }) {
  const toast = useToast();

  // Policy form state
  const [targetId, setTargetId] = useState('');
  const [schedulePreset, setSchedulePreset] = useState<string>('@daily');
  const [customSchedule, setCustomSchedule] = useState('0 2 * * *');
  const [includeFiles, setIncludeFiles] = useState(true);
  const [includeDatabases, setIncludeDatabases] = useState(true);
  const [retentionCount, setRetentionCount] = useState(7);
  const [enabled, setEnabled] = useState(true);

  // Restore & Delete snapshot modals
  const [restoreTarget, setRestoreTarget] = useState<BackupSnapshot | null>(null);
  const [restoreFiles, setRestoreFiles] = useState(true);
  const [restoreDatabases, setRestoreDatabases] = useState(true);
  const [deleteTarget, setDeleteTarget] = useState<BackupSnapshot | null>(null);

  const [actionError, setActionError] = useState<unknown>(null);

  const targetsQuery = useQuery({
    queryKey: backupsQueryKeys.targets,
    queryFn: async () => {
      try {
        return await backupsApi.listTargets();
      } catch (err) {
        // Non-global_admin app operators may not have backups:targets:manage; degrade cleanly.
        if (err instanceof ApiError && err.status === 403) {
          return [];
        }
        throw err;
      }
    },
  });

  const policyQuery = useQuery({
    queryKey: backupsQueryKeys.policy(appId),
    queryFn: () => backupsApi.getPolicy(appId),
    enabled: Boolean(appId),
  });

  // Live snapshots are strictly no-store (never served stale)
  const snapshotsQuery = useQuery({
    queryKey: backupsQueryKeys.snapshots(appId),
    queryFn: () => backupsApi.listSnapshots(appId),
    enabled: Boolean(appId),
    staleTime: 0,
    gcTime: 0,
  });

  // Sync policy query into form fields
  useEffect(() => {
    const pol = policyQuery.data;
    if (pol) {
      setTargetId(pol.target_id);
      if (KNOWN_PRESETS.has(pol.schedule)) {
        setSchedulePreset(pol.schedule);
      } else {
        setSchedulePreset('custom');
        setCustomSchedule(pol.schedule);
      }
      setIncludeFiles(pol.include_files);
      setIncludeDatabases(pol.include_databases);
      setRetentionCount(pol.retention_count);
      setEnabled(pol.enabled);
    }
  }, [policyQuery.data]);

  // Default target selection when no policy exists yet
  useEffect(() => {
    if (!targetId && !policyQuery.data && targetsQuery.data && targetsQuery.data.length > 0) {
      const def = targetsQuery.data.find((t) => t.is_default) ?? targetsQuery.data[0];
      if (def) setTargetId(def.id);
    }
  }, [targetId, policyQuery.data, targetsQuery.data]);

  const savePolicyMutation = useApiMutation({
    mutationFn: (req: UpsertPolicyRequest) => backupsApi.upsertPolicy(appId, req),
    invalidateKeys: [backupsQueryKeys.policy(appId)],
    onSuccess: (saved) => {
      setActionError(null);
      toast.success(
        'Backup policy saved',
        `${saved.schedule} · keeping ${saved.retention_count} snapshots`,
      );
    },
    onError: (err) => setActionError(err),
  });

  const backupNowMutation = useApiMutation({
    mutationFn: () =>
      backupsApi.triggerBackup(appId, {
        ...(targetId ? { target_id: targetId } : {}),
        include_files: includeFiles,
        include_databases: includeDatabases,
        kind: 'manual',
      }),
    invalidateKeys: [backupsQueryKeys.snapshots(appId)],
    onSuccess: (snap) => {
      setActionError(null);
      toast.success('Backup completed', `Snapshot ${snap.id} (${formatBytes(snap.size_bytes)})`);
    },
    onError: (err) => setActionError(err),
  });

  const restoreMutation = useApiMutation({
    mutationFn: ({
      snapshotId,
      restore_files,
      restore_databases,
    }: {
      snapshotId: string;
      restore_files: boolean;
      restore_databases: boolean;
    }) =>
      backupsApi.restoreSnapshot(appId, snapshotId, {
        restore_files,
        restore_databases,
      }),
    invalidateKeys: [backupsQueryKeys.snapshots(appId)],
    onSuccess: (res) => {
      setActionError(null);
      setRestoreTarget(null);
      toast.success(
        'Backup restored',
        res.message ||
          `Restored ${res.files_restored} files and ${res.databases_restored} database(s)`,
      );
    },
    onError: (err) => setActionError(err),
  });

  const deleteSnapshotMutation = useApiMutation({
    mutationFn: (snapshotId: string) => backupsApi.deleteSnapshot(appId, snapshotId),
    invalidateKeys: [backupsQueryKeys.snapshots(appId)],
    onSuccess: () => {
      setActionError(null);
      setDeleteTarget(null);
      toast.success('Snapshot deleted');
    },
    onError: (err) => setActionError(err),
  });

  const handleSavePolicy = (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    const effectiveSchedule =
      schedulePreset === 'custom' ? customSchedule.trim() : schedulePreset;
    if (!effectiveSchedule) return;

    savePolicyMutation.mutate({
      target_id: targetId.trim(),
      schedule: effectiveSchedule,
      include_files: includeFiles,
      include_databases: includeDatabases,
      retention_count: Number(retentionCount) || 7,
      enabled,
    });
  };

  const targets = targetsQuery.data ?? [];
  const snapshots = snapshotsQuery.data ?? [];

  return (
    <div className="space-y-4">
      {actionError ? (
        <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
      ) : null}

      {/* Per-App Backup Policy Form */}
      <Card>
        <CardHeader
          title="Backup Policy"
          description="Schedule automated, encrypted snapshots of application files and attached databases."
          icon={<Clock className="h-4 w-4 text-sky-400" aria-hidden="true" />}
          badge={
            policyQuery.data ? (
              <StatusBadge
                status={policyQuery.data.enabled ? 'active' : 'disabled'}
                label={policyQuery.data.enabled ? 'Scheduled' : 'Paused'}
              />
            ) : (
              <StatusBadge status="inactive" label="Not configured" />
            )
          }
        />

        <CardContent>
          {policyQuery.error && (
            <ErrorBanner error={policyQuery.error} title="Failed to load backup policy" className="mb-4" />
          )}

          {policyQuery.isLoading ? (
            <SkeletonCard rows={3} />
          ) : (
            <form onSubmit={handleSavePolicy} className="space-y-4">
              <div className="grid gap-4 md:grid-cols-3">
                <div className="space-y-1.5">
                  <label
                    htmlFor="backup-policy-target"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Storage Target
                  </label>
                  {targets.length > 0 ? (
                    <select
                      id="backup-policy-target"
                      value={targetId}
                      onChange={(e) => setTargetId(e.target.value)}
                      className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                    >
                      <option value="">Use default storage target</option>
                      {targets.map((t) => (
                        <option key={t.id} value={t.id}>
                          {t.name} ({t.kind.toUpperCase()})
                          {t.is_default ? ' — Default' : ''}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      id="backup-policy-target"
                      type="text"
                      placeholder="Default storage target (or target ID)"
                      value={targetId}
                      onChange={(e) => setTargetId(e.target.value)}
                      className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                    />
                  )}
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor="backup-policy-schedule"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Schedule Preset
                  </label>
                  <select
                    id="backup-policy-schedule"
                    value={schedulePreset}
                    onChange={(e) => setSchedulePreset(e.target.value)}
                    className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                  >
                    {SCHEDULE_PRESETS.map((p) => (
                      <option key={p.value} value={p.value}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor="backup-policy-retention"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Retention Count (snapshots)
                  </label>
                  <input
                    id="backup-policy-retention"
                    type="number"
                    min={1}
                    max={365}
                    value={retentionCount}
                    onChange={(e) => setRetentionCount(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
              </div>

              {schedulePreset === 'custom' && (
                <div className="space-y-1.5">
                  <label
                    htmlFor="backup-policy-custom-cron"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Custom 5-Field Cron Schedule
                  </label>
                  <input
                    id="backup-policy-custom-cron"
                    type="text"
                    required
                    placeholder="0 2 * * *"
                    value={customSchedule}
                    onChange={(e) => setCustomSchedule(e.target.value)}
                    className="w-full max-w-sm rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                  />
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-4 border-t border-slate-800/80 pt-3.5">
                <div className="flex flex-wrap items-center gap-5">
                  <label className="flex items-center gap-2 text-xs text-slate-200">
                    <input
                      type="checkbox"
                      checked={includeFiles}
                      onChange={(e) => setIncludeFiles(e.target.checked)}
                      className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-sky-500"
                    />
                    Include Files
                  </label>

                  <label className="flex items-center gap-2 text-xs text-slate-200">
                    <input
                      type="checkbox"
                      checked={includeDatabases}
                      onChange={(e) => setIncludeDatabases(e.target.checked)}
                      className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-sky-500"
                    />
                    Include Databases
                  </label>

                  <label className="flex items-center gap-2 text-xs text-slate-200">
                    <input
                      type="checkbox"
                      checked={enabled}
                      onChange={(e) => setEnabled(e.target.checked)}
                      className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-sky-500"
                    />
                    Policy Enabled
                  </label>
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  loading={savePolicyMutation.isPending}
                  disabled={!includeFiles && !includeDatabases}
                  leftIcon={<Save className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Save Policy
                </Button>
              </div>
            </form>
          )}
        </CardContent>
      </Card>

      {/* Snapshot History */}
      <Card>
        <CardHeader
          title="Snapshot History"
          description="Live backup snapshots stored for this application with integrity verification and 1-click restore."
          icon={<Archive className="h-4 w-4 text-sky-400" aria-hidden="true" />}
          badge={
            <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-300">
              {snapshots.length}
            </span>
          }
          actions={
            <>
              <Button
                variant="secondary"
                size="sm"
                leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => void snapshotsQuery.refetch()}
                loading={snapshotsQuery.isFetching && !snapshotsQuery.isLoading}
              >
                Refresh
              </Button>
              <Button
                variant="primary"
                size="sm"
                leftIcon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}
                loading={backupNowMutation.isPending}
                onClick={() => {
                  setActionError(null);
                  backupNowMutation.mutate();
                }}
              >
                Backup Now
              </Button>
            </>
          }
        />

        <CardContent className="space-y-4">
          {snapshotsQuery.error && (
            <ErrorBanner error={snapshotsQuery.error} title="Failed to load backup snapshots" />
          )}

          {snapshotsQuery.isLoading ? (
            <SkeletonTable rows={3} columns={6} />
          ) : snapshots.length === 0 ? (
            <EmptyState
              icon={<Archive className="h-5 w-5" aria-hidden="true" />}
              title="No backup snapshots yet"
              description="Run an on-demand backup now or enable the backup policy above to create scheduled snapshots."
              action={
                <Button
                  variant="primary"
                  size="sm"
                  leftIcon={<Play className="h-3.5 w-3.5" aria-hidden="true" />}
                  loading={backupNowMutation.isPending}
                  onClick={() => backupNowMutation.mutate()}
                >
                  Backup Now
                </Button>
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-lg border border-slate-800/90">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5 font-medium">Status</th>
                    <th className="px-3.5 py-2.5 font-medium">Size</th>
                    <th className="px-3.5 py-2.5 font-medium">SHA-256</th>
                    <th className="px-3.5 py-2.5 font-medium">Encryption</th>
                    <th className="px-3.5 py-2.5 font-medium">Created</th>
                    <th className="px-3.5 py-2.5 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {snapshots.map((snap) => {
                    const badgeStatus = snap.status === 'completed' ? 'succeeded' : snap.status;
                    const canRestore =
                      snap.status === 'completed' || snap.status === 'succeeded';
                    return (
                      <tr key={snap.id} className="hover:bg-slate-800/35">
                        <td className="px-3.5 py-3 align-top">
                          <div className="flex flex-col items-start gap-1">
                            <StatusBadge status={badgeStatus} label={snap.status} />
                            <span
                              title={snap.storage_path}
                              className="max-w-[200px] truncate font-mono text-[11px] text-slate-400"
                            >
                              {snap.id}
                            </span>
                            {snap.error_message && (
                              <span className="max-w-[220px] text-[11px] text-rose-300">
                                {snap.error_message}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-3.5 py-3 align-top font-mono text-slate-200">
                          {formatBytes(snap.size_bytes)}
                        </td>
                        <td className="px-3.5 py-3 align-top">
                          <Sha256CopyPill sha256={snap.sha256} />
                        </td>
                        <td className="px-3.5 py-3 align-top">
                          {snap.encrypted ? (
                            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/12 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                              <Lock className="h-3 w-3" aria-hidden="true" />
                              Encrypted
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[11px] font-medium text-slate-400">
                              <LockOpen className="h-3 w-3" aria-hidden="true" />
                              Plain
                            </span>
                          )}
                        </td>
                        <td className="px-3.5 py-3 align-top text-slate-300">
                          <div>{formatDate(snap.created_at)}</div>
                          <div className="mt-0.5 text-[11px] capitalize text-slate-500">
                            {snap.kind || 'manual'}
                          </div>
                        </td>
                        <td className="px-3.5 py-3 align-top">
                          <div className="flex flex-wrap justify-end gap-1.5">
                            <Button
                              variant="secondary"
                              size="xs"
                              disabled={!canRestore}
                              leftIcon={<RotateCcw className="h-3 w-3" aria-hidden="true" />}
                              onClick={() => {
                                setActionError(null);
                                setRestoreFiles(true);
                                setRestoreDatabases(true);
                                setRestoreTarget(snap);
                              }}
                            >
                              Restore
                            </Button>
                            <Button
                              variant="danger"
                              size="xs"
                              leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                              onClick={() => {
                                setActionError(null);
                                setDeleteTarget(snap);
                              }}
                            >
                              Delete
                            </Button>
                          </div>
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

      {/* 1-Click Restore Confirmation Modal */}
      <Modal
        open={Boolean(restoreTarget)}
        onClose={() => setRestoreTarget(null)}
        title="Confirm 1-Click Restore"
        description="Restore application files and/or databases from this verified backup snapshot."
        maxWidthClassName="max-w-lg"
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setRestoreTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={restoreMutation.isPending}
              disabled={!restoreFiles && !restoreDatabases}
              leftIcon={<RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() =>
                restoreTarget &&
                restoreMutation.mutate({
                  snapshotId: restoreTarget.id,
                  restore_files: restoreFiles,
                  restore_databases: restoreDatabases,
                })
              }
            >
              Restore Snapshot
            </Button>
          </>
        }
      >
        {restoreTarget && (
          <div className="space-y-4">
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              <span>
                Restoring snapshot <strong className="font-mono">{restoreTarget.id}</strong> will
                overwrite current application state on the host node.
              </span>
            </div>

            <div className="space-y-1.5 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">Snapshot ID</span>
                <code className="font-mono text-slate-200">{restoreTarget.id}</code>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">Size</span>
                <span className="font-mono text-slate-200">
                  {formatBytes(restoreTarget.size_bytes)}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">Created</span>
                <span className="text-slate-200">{formatDate(restoreTarget.created_at)}</span>
              </div>
            </div>

            <div className="space-y-2">
              <label className="flex items-center gap-2 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={restoreFiles}
                  onChange={(e) => setRestoreFiles(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-sky-500"
                />
                Restore application files
              </label>
              <label className="flex items-center gap-2 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={restoreDatabases}
                  onChange={(e) => setRestoreDatabases(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-sky-500"
                />
                Restore attached databases
              </label>
            </div>
          </div>
        )}
      </Modal>

      {/* Delete Snapshot Confirmation Modal */}
      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Delete Backup Snapshot"
        description="Remove this snapshot record from backup history."
        maxWidthClassName="max-w-md"
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setDeleteTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={deleteSnapshotMutation.isPending}
              onClick={() => deleteTarget && deleteSnapshotMutation.mutate(deleteTarget.id)}
            >
              Delete Snapshot
            </Button>
          </>
        }
      >
        <p className="text-xs text-slate-300">
          Are you sure you want to delete snapshot{' '}
          <code className="font-mono text-slate-100">{deleteTarget?.id}</code>?
        </p>
      </Modal>
    </div>
  );
}
