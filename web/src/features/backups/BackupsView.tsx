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
  Drawer,
  EmptyState,
  Modal,
  SkeletonTable,
  useToast,
} from '../../components/ui';
import { ApiError } from '../../lib/api';
import { formatRelativeDate } from '../../lib/formatters';
import { useApiMutation } from '../../lib/queryClient';
import {
  backupsApi,
  backupsQueryKeys,
  type BackupSnapshot,
  type UpsertPolicyRequest,
} from './backupsApi';

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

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

function Sha256CopyPill({ sha256 }: { sha256?: string }) {
  const [copied, setCopied] = useState(false);
  const toast = useToast();

  if (!sha256) {
    return <span className="text-[var(--hp-text-muted)]">—</span>;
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
      className="inline-flex items-center gap-1.5 rounded-md border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2 py-0.5 font-mono text-[11px] text-[var(--hp-text)] transition-colors hover:bg-[var(--hp-elevated)]"
    >
      <span>{shortHash}</span>
      {copied ? (
        <Check className="h-3 w-3 text-emerald-500" aria-hidden="true" />
      ) : (
        <Copy className="h-3 w-3 text-[var(--hp-text-secondary)]" aria-hidden="true" />
      )}
    </button>
  );
}

export function BackupsView({ appId }: { appId: string }) {
  const toast = useToast();

  // Policy drawer & form state
  const [policyDrawerOpen, setPolicyDrawerOpen] = useState(false);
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
      setPolicyDrawerOpen(false);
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
  const activePolicy = policyQuery.data;
  const activePolicyTarget = targets.find((t) => t.id === activePolicy?.target_id);

  return (
    <div className="space-y-5">
      {actionError ? (
        <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
      ) : null}

      {/* List-First Snapshot History Card */}
      <Card>
        <CardHeader
          title="Backup Snapshots"
          description="Verified encrypted backups of application files and attached databases with 1-click restore."
          icon={<Archive className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
          badge={
            <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
              {snapshots.length}
            </span>
          }
          actions={
            <>
              <Button
                variant="secondary"
                size="sm"
                leftIcon={<Clock className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => {
                  setActionError(null);
                  setPolicyDrawerOpen(true);
                }}
              >
                Schedule Policy
              </Button>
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
          {/* Quiet single-line active schedule summary */}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-4 py-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-2 text-[var(--hp-text-secondary)]">
              <StatusBadge
                status={activePolicy ? (activePolicy.enabled ? 'active' : 'disabled') : 'inactive'}
                label={
                  activePolicy ? (activePolicy.enabled ? 'Scheduled' : 'Paused') : 'Not scheduled'
                }
              />
              {activePolicy ? (
                <span>
                  Schedule <code className="font-mono text-[var(--hp-text-strong)]">{activePolicy.schedule}</code> · Keep{' '}
                  <span className="hp-num font-medium text-[var(--hp-text-strong)]">
                    {activePolicy.retention_count}
                  </span>{' '}
                  snapshots
                  {activePolicyTarget ? ` · Target ${activePolicyTarget.name}` : ''}
                </span>
              ) : (
                <span>Automated backup schedule not configured yet.</span>
              )}
            </div>
            <button
              type="button"
              onClick={() => setPolicyDrawerOpen(true)}
              className="text-xs font-medium text-[var(--hp-accent-text)] hover:underline"
            >
              Configure
            </button>
          </div>

          {policyQuery.error && (
            <ErrorBanner error={policyQuery.error} title="Failed to load backup policy" />
          )}
          {snapshotsQuery.error && (
            <ErrorBanner error={snapshotsQuery.error} title="Failed to load backup snapshots" />
          )}

          {snapshotsQuery.isLoading ? (
            <SkeletonTable rows={3} columns={6} />
          ) : snapshots.length === 0 ? (
            <EmptyState
              icon={<Archive className="h-5 w-5" aria-hidden="true" />}
              title="No backup snapshots yet"
              description="Run an on-demand backup now or configure an automated backup schedule."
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
            <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Size</th>
                    <th className="px-4 py-3">SHA-256</th>
                    <th className="px-4 py-3">Encryption</th>
                    <th className="px-4 py-3">Created</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--hp-border)]">
                  {snapshots.map((snap) => {
                    const badgeStatus = snap.status === 'completed' ? 'succeeded' : snap.status;
                    const canRestore =
                      snap.status === 'completed' || snap.status === 'succeeded';
                    return (
                      <tr
                        key={snap.id}
                        className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                      >
                        <td className="px-4 py-3.5 align-top">
                          <div className="flex flex-col items-start gap-1">
                            <StatusBadge status={badgeStatus} label={snap.status} />
                            <span
                              title={snap.storage_path}
                              className="max-w-[200px] truncate font-mono text-[11px] text-[var(--hp-text-secondary)]"
                            >
                              {snap.id}
                            </span>
                            {snap.error_message && (
                              <span className="max-w-[220px] text-[11px] text-rose-500">
                                {snap.error_message}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="hp-num px-4 py-3.5 align-top font-mono text-[var(--hp-text-strong)]">
                          {formatBytes(snap.size_bytes)}
                        </td>
                        <td className="px-4 py-3.5 align-top">
                          <Sha256CopyPill sha256={snap.sha256} />
                        </td>
                        <td className="px-4 py-3.5 align-top">
                          {snap.encrypted ? (
                            <span className="inline-flex items-center gap-1 rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--hp-text)]">
                              <Lock className="h-3 w-3 text-emerald-500" aria-hidden="true" />
                              Encrypted
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 rounded-full border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--hp-text-secondary)]">
                              <LockOpen className="h-3 w-3" aria-hidden="true" />
                              Plain
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3.5 align-top text-[var(--hp-text-secondary)]">
                          <div title={snap.created_at}>{formatRelativeDate(snap.created_at)}</div>
                          <div className="mt-0.5 text-[11px] capitalize text-[var(--hp-text-muted)]">
                            {snap.kind || 'manual'}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 align-top">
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

      {/* Backup Schedule Policy Slide-Over Drawer */}
      <Drawer
        open={policyDrawerOpen}
        onClose={() => setPolicyDrawerOpen(false)}
        title="Backup Schedule Policy"
        description="Configure automated encrypted snapshots, storage target, and retention limits."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setPolicyDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="backup-policy-form"
              variant="primary"
              size="sm"
              loading={savePolicyMutation.isPending}
              disabled={!includeFiles && !includeDatabases}
              leftIcon={<Save className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Save Policy
            </Button>
          </>
        }
      >
        <form id="backup-policy-form" onSubmit={handleSavePolicy} className="space-y-4">
          <div className="space-y-1.5">
            <label
              htmlFor="backup-policy-target"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Storage Target
            </label>
            {targets.length > 0 ? (
              <select
                id="backup-policy-target"
                value={targetId}
                onChange={(e) => setTargetId(e.target.value)}
                className={INPUT_CLASS}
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
                className={`${INPUT_CLASS} font-mono`}
              />
            )}
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="backup-policy-schedule"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Schedule Preset
            </label>
            <select
              id="backup-policy-schedule"
              value={schedulePreset}
              onChange={(e) => setSchedulePreset(e.target.value)}
              className={INPUT_CLASS}
            >
              {SCHEDULE_PRESETS.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>

          {schedulePreset === 'custom' && (
            <div className="space-y-1.5">
              <label
                htmlFor="backup-policy-custom-cron"
                className="block text-xs font-medium text-[var(--hp-text)]"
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
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          )}

          <div className="space-y-1.5">
            <label
              htmlFor="backup-policy-retention"
              className="block text-xs font-medium text-[var(--hp-text)]"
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
              className={`${INPUT_CLASS} hp-num font-mono`}
            />
          </div>

          <div className="space-y-2.5 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5 text-xs text-[var(--hp-text)]">
            <label className="flex items-center gap-2.5">
              <input
                type="checkbox"
                checked={includeFiles}
                onChange={(e) => setIncludeFiles(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
              />
              Include Files
            </label>

            <label className="flex items-center gap-2.5">
              <input
                type="checkbox"
                checked={includeDatabases}
                onChange={(e) => setIncludeDatabases(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
              />
              Include Databases
            </label>

            <label className="flex items-center gap-2.5">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
              />
              Policy Enabled
            </label>
          </div>
        </form>
      </Drawer>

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
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-[var(--hp-text)]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" aria-hidden="true" />
              <span>
                Restoring snapshot <strong className="font-mono">{restoreTarget.id}</strong> will
                overwrite current application state on the host node.
              </span>
            </div>

            <div className="space-y-1.5 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5 text-xs">
              <div className="flex justify-between gap-2">
                <span className="text-[var(--hp-text-secondary)]">Snapshot ID</span>
                <code className="font-mono text-[var(--hp-text-strong)]">{restoreTarget.id}</code>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[var(--hp-text-secondary)]">Size</span>
                <span className="hp-num font-mono text-[var(--hp-text-strong)]">
                  {formatBytes(restoreTarget.size_bytes)}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[var(--hp-text-secondary)]">Created</span>
                <span className="text-[var(--hp-text-strong)]">
                  {formatRelativeDate(restoreTarget.created_at)}
                </span>
              </div>
            </div>

            <div className="space-y-2.5 text-xs text-[var(--hp-text)]">
              <label className="flex items-center gap-2.5">
                <input
                  type="checkbox"
                  checked={restoreFiles}
                  onChange={(e) => setRestoreFiles(e.target.checked)}
                  className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
                />
                Restore application files
              </label>
              <label className="flex items-center gap-2.5">
                <input
                  type="checkbox"
                  checked={restoreDatabases}
                  onChange={(e) => setRestoreDatabases(e.target.checked)}
                  className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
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
        <p className="text-xs text-[var(--hp-text-secondary)]">
          Are you sure you want to delete snapshot{' '}
          <code className="font-mono text-[var(--hp-text-strong)]">{deleteTarget?.id}</code>?
        </p>
      </Modal>
    </div>
  );
}
