import { useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Cloud,
  HardDrive,
  KeyRound,
  Plus,
  RefreshCw,
  Star,
  Trash2,
} from 'lucide-react';
import { ErrorBanner } from '../../components/ErrorBanner';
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
import { useApiMutation } from '../../lib/queryClient';
import {
  backupsApi,
  backupsQueryKeys,
  type BackupTarget,
  type CreateTargetRequest,
  type TargetKind,
} from './backupsApi';

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

export function BackupTargetsCard() {
  const toast = useToast();

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [name, setName] = useState('');
  const [kind, setKind] = useState<TargetKind>('local');
  const [localPath, setLocalPath] = useState('/var/backups/hosting-panel');
  const [endpoint, setEndpoint] = useState('');
  const [region, setRegion] = useState('auto');
  const [bucket, setBucket] = useState('');
  const [prefix, setPrefix] = useState('');
  const [accessKeyId, setAccessKeyId] = useState('');
  const [secretAccessKey, setSecretAccessKey] = useState('');
  const [forcePathStyle, setForcePathStyle] = useState(false);
  const [isDefault, setIsDefault] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<BackupTarget | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);

  const targetsQuery = useQuery({
    queryKey: backupsQueryKeys.targets,
    queryFn: () => backupsApi.listTargets(),
  });

  const resetForm = () => {
    setName('');
    setKind('local');
    setLocalPath('/var/backups/hosting-panel');
    setEndpoint('');
    setRegion('auto');
    setBucket('');
    setPrefix('');
    setAccessKeyId('');
    setSecretAccessKey('');
    setForcePathStyle(false);
    setIsDefault(false);
  };

  const createMutation = useApiMutation({
    mutationFn: (req: CreateTargetRequest) => backupsApi.createTarget(req),
    invalidateKeys: [backupsQueryKeys.targets],
    onSuccess: (created) => {
      setActionError(null);
      setDrawerOpen(false);
      resetForm();
      toast.success(
        'Storage target added',
        `${created.name} (${created.kind.toUpperCase()}) is ready`,
      );
    },
    onError: (err) => setActionError(err),
  });

  const deleteMutation = useApiMutation({
    mutationFn: (targetId: string) => backupsApi.deleteTarget(targetId),
    invalidateKeys: [backupsQueryKeys.targets],
    onSuccess: () => {
      const removedName = deleteTarget?.name ?? 'target';
      setActionError(null);
      setDeleteTarget(null);
      toast.success('Storage target removed', `${removedName} has been deleted`);
    },
    onError: (err) => setActionError(err),
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    const trimmedName = name.trim();
    if (!trimmedName) return;

    const req: CreateTargetRequest =
      kind === 'local'
        ? {
            name: trimmedName,
            kind: 'local',
            config: {
              local_path: localPath.trim(),
            },
            is_default: isDefault,
          }
        : {
            name: trimmedName,
            kind: 's3',
            config: {
              ...(endpoint.trim() ? { endpoint: endpoint.trim() } : {}),
              region: region.trim() || 'auto',
              bucket: bucket.trim(),
              ...(prefix.trim() ? { prefix: prefix.trim() } : {}),
              access_key_id: accessKeyId.trim(),
              secret_access_key: secretAccessKey.trim(),
              force_path_style: forcePathStyle,
            },
            is_default: isDefault,
          };

    createMutation.mutate(req);
  };

  const targets = targetsQuery.data ?? [];
  const canSubmit =
    Boolean(name.trim()) &&
    (kind === 'local'
      ? Boolean(localPath.trim())
      : Boolean(bucket.trim() && accessKeyId.trim() && secretAccessKey.trim()));

  return (
    <Card>
      <CardHeader
        title="Backup Storage Targets"
        description="Local filesystem and S3-compatible destinations (R2, MinIO, Backblaze B2). Credentials are encrypted at rest."
        icon={<Cloud className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
        badge={
          <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
            {targets.length}
          </span>
        }
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void targetsQuery.refetch()}
              loading={targetsQuery.isFetching && !targetsQuery.isLoading}
            >
              Refresh
            </Button>
            <Button
              variant="primary"
              size="sm"
              leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => {
                setActionError(null);
                setDrawerOpen(true);
              }}
            >
              Add Target
            </Button>
          </>
        }
      />

      <CardContent className="space-y-4">
        {targetsQuery.error && (
          <ErrorBanner error={targetsQuery.error} title="Failed to load backup targets" />
        )}
        {actionError ? (
          <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
        ) : null}

        {targetsQuery.isLoading ? (
          <SkeletonTable rows={3} columns={4} />
        ) : targets.length === 0 ? (
          <EmptyState
            icon={<HardDrive className="h-5 w-5" aria-hidden="true" />}
            title="No backup storage targets configured"
            description="Add a local directory or S3-compatible bucket (AWS S3, Cloudflare R2, MinIO, Backblaze B2) to store encrypted backups."
            action={
              <Button
                variant="primary"
                size="sm"
                leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => setDrawerOpen(true)}
              >
                Add Target
              </Button>
            }
          />
        ) : (
          <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                  <th className="px-4 py-3">Target</th>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Destination</th>
                  <th className="px-4 py-3">Credentials</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--hp-border)]">
                {targets.map((target) => (
                  <tr
                    key={target.id}
                    className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                  >
                    <td className="px-4 py-3.5 align-top">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-[var(--hp-text-strong)]">
                          {target.name}
                        </span>
                        {target.is_default && (
                          <span className="inline-flex items-center gap-1 rounded-full border border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] px-2 py-0.5 text-[11px] font-medium text-[var(--hp-accent-text)]">
                            <Star className="h-2.5 w-2.5" aria-hidden="true" />
                            Default
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-[var(--hp-text-muted)]">
                        {target.id}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 align-top">
                      <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--hp-text)]">
                        {target.kind === 's3' ? (
                          <>
                            <Cloud className="h-3 w-3 text-[var(--hp-text-secondary)]" aria-hidden="true" />
                            S3 / R2 / MinIO
                          </>
                        ) : (
                          <>
                            <HardDrive className="h-3 w-3 text-[var(--hp-text-secondary)]" aria-hidden="true" />
                            Local
                          </>
                        )}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 align-top font-mono text-[var(--hp-text)]">
                      {target.kind === 'local' ? (
                        <span>{target.config.local_path}</span>
                      ) : (
                        <div className="space-y-0.5">
                          <div>
                            s3://{target.config.bucket}
                            {target.config.prefix ? `/${target.config.prefix}` : ''}
                          </div>
                          <div className="text-[11px] text-[var(--hp-text-secondary)]">
                            {target.config.endpoint || 'AWS S3'} · region{' '}
                            {target.config.region || 'auto'}
                          </div>
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3.5 align-top">
                      {target.kind === 's3' ? (
                        <div className="inline-flex items-center gap-1.5 rounded-md border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2 py-1 font-mono text-[11px] text-[var(--hp-text-secondary)]">
                          <KeyRound className="h-3 w-3" aria-hidden="true" />
                          <span>
                            {target.config.access_key_id || '********'} /{' '}
                            {target.config.secret_access_key || '********'}
                          </span>
                        </div>
                      ) : (
                        <span className="text-[var(--hp-text-muted)]">Host filesystem</span>
                      )}
                    </td>
                    <td className="px-4 py-3.5 text-right align-top">
                      <Button
                        variant="danger"
                        size="xs"
                        leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                        onClick={() => {
                          setActionError(null);
                          setDeleteTarget(target);
                        }}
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

      {/* Add Storage Target Drawer */}
      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Add Backup Storage Target"
        description="Register a local directory or S3-compatible bucket. Access keys are encrypted at rest."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="add-backup-target-form"
              variant="primary"
              size="sm"
              loading={createMutation.isPending}
              disabled={!canSubmit}
            >
              Save Target
            </Button>
          </>
        }
      >
        <form id="add-backup-target-form" onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label
              htmlFor="target-name-input"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Target Name
            </label>
            <input
              id="target-name-input"
              type="text"
              required
              placeholder="e.g. cloudflare-r2-primary"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className={INPUT_CLASS}
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="target-kind-select"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Storage Backend
            </label>
            <select
              id="target-kind-select"
              value={kind}
              onChange={(e) => setKind(e.target.value as TargetKind)}
              className={INPUT_CLASS}
            >
              <option value="local">Local Filesystem</option>
              <option value="s3">S3 / Cloudflare R2 / MinIO / Backblaze B2</option>
            </select>
          </div>

          {kind === 'local' ? (
            <div className="space-y-1.5">
              <label
                htmlFor="target-local-path"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                Local Directory Path
              </label>
              <input
                id="target-local-path"
                type="text"
                required
                placeholder="/var/backups/hosting-panel"
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          ) : (
            <div className="space-y-3.5">
              <div className="space-y-1.5">
                <label
                  htmlFor="target-s3-endpoint"
                  className="block text-xs font-medium text-[var(--hp-text)]"
                >
                  Endpoint URL{' '}
                  <span className="font-normal text-[var(--hp-text-muted)]">
                    (optional for AWS S3)
                  </span>
                </label>
                <input
                  id="target-s3-endpoint"
                  type="url"
                  placeholder="https://<account>.r2.cloudflarestorage.com"
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                  className={`${INPUT_CLASS} font-mono text-xs`}
                />
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor="target-s3-bucket"
                    className="block text-xs font-medium text-[var(--hp-text)]"
                  >
                    Bucket Name
                  </label>
                  <input
                    id="target-s3-bucket"
                    type="text"
                    required
                    placeholder="hosting-panel-backups"
                    value={bucket}
                    onChange={(e) => setBucket(e.target.value)}
                    className={`${INPUT_CLASS} font-mono text-xs`}
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor="target-s3-region"
                    className="block text-xs font-medium text-[var(--hp-text)]"
                  >
                    Region
                  </label>
                  <input
                    id="target-s3-region"
                    type="text"
                    placeholder="auto"
                    value={region}
                    onChange={(e) => setRegion(e.target.value)}
                    className={`${INPUT_CLASS} font-mono text-xs`}
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="target-s3-prefix"
                  className="block text-xs font-medium text-[var(--hp-text)]"
                >
                  Key Prefix{' '}
                  <span className="font-normal text-[var(--hp-text-muted)]">(optional)</span>
                </label>
                <input
                  id="target-s3-prefix"
                  type="text"
                  placeholder="prod/apps"
                  value={prefix}
                  onChange={(e) => setPrefix(e.target.value)}
                  className={`${INPUT_CLASS} font-mono text-xs`}
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="target-s3-access-key"
                  className="block text-xs font-medium text-[var(--hp-text)]"
                >
                  Access Key ID
                </label>
                <input
                  id="target-s3-access-key"
                  type="text"
                  required
                  autoComplete="off"
                  placeholder="AKIA..."
                  value={accessKeyId}
                  onChange={(e) => setAccessKeyId(e.target.value)}
                  className={`${INPUT_CLASS} font-mono text-xs`}
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="target-s3-secret-key"
                  className="block text-xs font-medium text-[var(--hp-text)]"
                >
                  Secret Access Key
                </label>
                <input
                  id="target-s3-secret-key"
                  type="password"
                  required
                  autoComplete="new-password"
                  placeholder="••••••••••••••••"
                  value={secretAccessKey}
                  onChange={(e) => setSecretAccessKey(e.target.value)}
                  className={`${INPUT_CLASS} font-mono text-xs`}
                />
              </div>

              <label className="flex items-center gap-2.5 text-xs text-[var(--hp-text)]">
                <input
                  type="checkbox"
                  checked={forcePathStyle}
                  onChange={(e) => setForcePathStyle(e.target.checked)}
                  className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
                />
                Force path-style URLs (recommended for MinIO)
              </label>
            </div>
          )}

          <label className="flex items-center gap-2.5 border-t border-[var(--hp-border)] pt-3 text-xs text-[var(--hp-text)]">
            <input
              type="checkbox"
              checked={isDefault}
              onChange={(e) => setIsDefault(e.target.checked)}
              className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
            />
            Set as default backup storage target
          </label>
        </form>
      </Drawer>

      {/* Delete Target Confirmation Modal */}
      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Delete Backup Storage Target"
        description="Targets referenced by an active app backup policy cannot be deleted until reassigned."
        maxWidthClassName="max-w-md"
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setDeleteTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={deleteMutation.isPending}
              onClick={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
            >
              Delete Target
            </Button>
          </>
        }
      >
        <p className="text-xs text-[var(--hp-text-secondary)]">
          Remove storage target{' '}
          <strong className="text-[var(--hp-text-strong)]">{deleteTarget?.name}</strong>? Existing
          snapshot files on disk or in object storage will not be deleted automatically.
        </p>
      </Modal>
    </Card>
  );
}
