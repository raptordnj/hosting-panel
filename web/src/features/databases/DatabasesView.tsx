import { useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  Database,
  Download,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Upload,
} from 'lucide-react';
import { ErrorBanner } from '../../components/ErrorBanner';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  CopyField,
  Drawer,
  EmptyState,
  Modal,
  SkeletonTable,
  useToast,
} from '../../components/ui';
import { useApiMutation } from '../../lib/queryClient';
import {
  databasesApi,
  databasesQueryKeys,
  type CreateDatabaseRequest,
  type DatabaseAttachment,
  type DatabaseEngine,
  type DumpDatabaseResult,
} from './databasesApi';

interface RevealCredentialsState {
  title: string;
  description: string;
  engine: DatabaseEngine;
  hostPort: string;
  databaseName: string;
  username: string;
  password: string;
  connectionDsn: string;
}

const ENGINE_META: Record<DatabaseEngine, { label: string; badgeClass: string; defaultPort: number }> = {
  postgres: {
    label: 'PostgreSQL',
    badgeClass: 'border-sky-500/35 bg-sky-500/12 text-sky-300',
    defaultPort: 5432,
  },
  mysql: {
    label: 'MySQL',
    badgeClass: 'border-amber-500/35 bg-amber-500/12 text-amber-300',
    defaultPort: 3306,
  },
  mariadb: {
    label: 'MariaDB',
    badgeClass: 'border-teal-500/35 bg-teal-500/12 text-teal-300',
    defaultPort: 3306,
  },
};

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

export function DatabasesView({ appId }: { appId: string }) {
  const toast = useToast();

  // Provision drawer state
  const [provisionOpen, setProvisionOpen] = useState(false);
  const [engine, setEngine] = useState<DatabaseEngine>('postgres');
  const [databaseName, setDatabaseName] = useState('');
  const [username, setUsername] = useState('');
  const [envVarName, setEnvVarName] = useState('DATABASE_URL');
  const [engineId, setEngineId] = useState('');

  // One-time credential reveal modal state
  const [revealCreds, setRevealCreds] = useState<RevealCredentialsState | null>(null);

  // Dump modal state
  const [dumpTarget, setDumpTarget] = useState<DatabaseAttachment | null>(null);
  const [dumpOutputPath, setDumpOutputPath] = useState('');
  const [dumpGzip, setDumpGzip] = useState(true);
  const [dumpResult, setDumpResult] = useState<DumpDatabaseResult | null>(null);

  // Restore modal state
  const [restoreTarget, setRestoreTarget] = useState<DatabaseAttachment | null>(null);
  const [restoreInputPath, setRestoreInputPath] = useState('');
  const [restoreSha256, setRestoreSha256] = useState('');

  // Drop confirmation modal state
  const [dropTarget, setDropTarget] = useState<DatabaseAttachment | null>(null);
  const [dropConfirmText, setDropConfirmText] = useState('');

  const [actionError, setActionError] = useState<unknown>(null);

  const dbsQuery = useQuery({
    queryKey: databasesQueryKeys.byApp(appId),
    queryFn: () => databasesApi.list(appId),
    enabled: Boolean(appId),
  });

  const createMutation = useApiMutation({
    mutationFn: (req: CreateDatabaseRequest) => databasesApi.create(appId, req),
    invalidateKeys: [databasesQueryKeys.byApp(appId)],
    onSuccess: (created) => {
      setActionError(null);
      setProvisionOpen(false);
      setDatabaseName('');
      setUsername('');
      setEnvVarName('DATABASE_URL');
      setEngineId('');
      setRevealCreds({
        title: 'Database Provisioned — One-Time Credentials',
        description: `Save these credentials for ${created.database_name} now. The plaintext password will not be shown again.`,
        engine: created.engine,
        hostPort: `${created.host}:${created.port}`,
        databaseName: created.database_name,
        username: created.username,
        password: created.password,
        connectionDsn: created.connection_dsn,
      });
      toast.success('Database provisioned', `${created.database_name} is ready on ${created.host}:${created.port}`);
    },
    onError: (err) => setActionError(err),
  });

  const rotateMutation = useApiMutation({
    mutationFn: (db: DatabaseAttachment) => databasesApi.rotatePassword(appId, db.id),
    invalidateKeys: [databasesQueryKeys.byApp(appId)],
    onSuccess: (rotated, db) => {
      setActionError(null);
      setRevealCreds({
        title: 'Password Rotated — One-Time Credentials',
        description: `Updated credentials for ${rotated.database_name}. Update any external consumers immediately.`,
        engine: rotated.engine,
        hostPort: `${db.host}:${db.port}`,
        databaseName: rotated.database_name,
        username: rotated.username,
        password: rotated.password,
        connectionDsn: rotated.connection_dsn,
      });
      toast.success('Password rotated', `Generated a new password for ${rotated.username}`);
    },
    onError: (err) => setActionError(err),
  });

  const dumpMutation = useApiMutation({
    mutationFn: ({
      dbId,
      output_path,
      gzip,
    }: {
      dbId: string;
      output_path?: string;
      gzip: boolean;
    }) =>
      databasesApi.dump(appId, dbId, {
        ...(output_path ? { output_path } : {}),
        gzip,
      }),
    invalidateKeys: [],
    onSuccess: (res) => {
      setActionError(null);
      setDumpResult(res);
      toast.success('Database dump completed', `${formatBytes(res.size_bytes)} written to ${res.output_path}`);
    },
    onError: (err) => setActionError(err),
  });

  const restoreMutation = useApiMutation({
    mutationFn: ({
      dbId,
      input_path,
      expected_sha256,
    }: {
      dbId: string;
      input_path: string;
      expected_sha256?: string;
    }) =>
      databasesApi.restore(appId, dbId, {
        input_path,
        ...(expected_sha256 ? { expected_sha256 } : {}),
      }),
    invalidateKeys: [databasesQueryKeys.byApp(appId)],
    onSuccess: (res) => {
      setActionError(null);
      setRestoreTarget(null);
      setRestoreInputPath('');
      setRestoreSha256('');
      toast.success(
        'Database restored',
        res.message || `${res.database_name} restored in ${res.duration_ms} ms`,
      );
    },
    onError: (err) => setActionError(err),
  });

  const dropMutation = useApiMutation({
    mutationFn: (dbId: string) => databasesApi.remove(appId, dbId),
    invalidateKeys: [databasesQueryKeys.byApp(appId)],
    onSuccess: () => {
      const droppedName = dropTarget?.database_name ?? 'database';
      setActionError(null);
      setDropTarget(null);
      setDropConfirmText('');
      toast.success('Database dropped', `${droppedName} and its user have been removed`);
    },
    onError: (err) => setActionError(err),
  });

  const handleProvisionSubmit = (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    const trimmedDb = databaseName.trim();
    const trimmedUser = username.trim();
    const trimmedEnv = envVarName.trim();
    const trimmedEngineId = engineId.trim();
    if (!trimmedDb || !trimmedUser) return;

    createMutation.mutate({
      engine,
      database_name: trimmedDb,
      username: trimmedUser,
      ...(trimmedEnv ? { env_var_name: trimmedEnv } : {}),
      ...(trimmedEngineId ? { engine_id: trimmedEngineId } : {}),
    });
  };

  const handleDumpSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!dumpTarget) return;
    setActionError(null);
    dumpMutation.mutate({
      dbId: dumpTarget.id,
      output_path: dumpOutputPath.trim() || undefined,
      gzip: dumpGzip,
    });
  };

  const handleRestoreSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!restoreTarget || !restoreInputPath.trim()) return;
    setActionError(null);
    restoreMutation.mutate({
      dbId: restoreTarget.id,
      input_path: restoreInputPath.trim(),
      expected_sha256: restoreSha256.trim() || undefined,
    });
  };

  const handleDropConfirm = (e: FormEvent) => {
    e.preventDefault();
    if (!dropTarget || dropConfirmText !== dropTarget.database_name) return;
    setActionError(null);
    dropMutation.mutate(dropTarget.id);
  };

  const databases = dbsQuery.data ?? [];

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader
          title="Managed Databases"
          description="Provision isolated PostgreSQL, MySQL, and MariaDB databases with encrypted credentials, rotation, and on-host SQL dump/restore."
          icon={<Database className="h-4 w-4 text-sky-400" aria-hidden="true" />}
          badge={
            <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-300">
              {databases.length}
            </span>
          }
          actions={
            <>
              <Button
                variant="secondary"
                size="sm"
                leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => void dbsQuery.refetch()}
                loading={dbsQuery.isFetching && !dbsQuery.isLoading}
              >
                Refresh
              </Button>
              <Button
                variant="primary"
                size="sm"
                leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => {
                  setActionError(null);
                  setProvisionOpen(true);
                }}
              >
                Provision Database
              </Button>
            </>
          }
        />

        <CardContent className="space-y-4">
          {dbsQuery.error && <ErrorBanner error={dbsQuery.error} title="Failed to load databases" />}
          {actionError ? (
            <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
          ) : null}

          {dbsQuery.isLoading ? (
            <SkeletonTable rows={3} columns={5} />
          ) : databases.length === 0 ? (
            <EmptyState
              icon={<Database className="h-5 w-5" aria-hidden="true" />}
              title="No databases provisioned yet"
              description="Create a real PostgreSQL, MySQL, or MariaDB database and dedicated user for this application."
              action={
                <Button
                  variant="primary"
                  size="sm"
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={() => setProvisionOpen(true)}
                >
                  Provision Database
                </Button>
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-lg border border-slate-800/90">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5 font-medium">Database</th>
                    <th className="px-3.5 py-2.5 font-medium">Engine</th>
                    <th className="px-3.5 py-2.5 font-medium">User &amp; Host</th>
                    <th className="px-3.5 py-2.5 font-medium">Masked DSN</th>
                    <th className="px-3.5 py-2.5 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {databases.map((db) => {
                    const meta = ENGINE_META[db.engine] ?? ENGINE_META.postgres;
                    const isRotatingThis =
                      rotateMutation.isPending && rotateMutation.variables?.id === db.id;
                    return (
                      <tr key={db.id} className="hover:bg-slate-800/35">
                        <td className="px-3.5 py-3 align-top">
                          <div className="font-mono font-semibold text-slate-100">
                            {db.database_name}
                          </div>
                          <div className="mt-0.5 text-[11px] text-slate-400">
                            Env: <code className="text-slate-300">{db.env_var_name || 'DATABASE_URL'}</code>
                          </div>
                        </td>
                        <td className="px-3.5 py-3 align-top">
                          <span
                            className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium ${meta.badgeClass}`}
                          >
                            {meta.label}
                          </span>
                        </td>
                        <td className="px-3.5 py-3 align-top font-mono text-slate-300">
                          <div>{db.username}</div>
                          <div className="mt-0.5 text-[11px] text-slate-400">
                            {db.host}:{db.port}
                          </div>
                        </td>
                        <td className="max-w-xs px-3.5 py-3 align-top">
                          <code
                            title={db.masked_dsn}
                            className="block truncate rounded border border-slate-800 bg-slate-950/70 px-2 py-1 font-mono text-[11px] text-slate-300"
                          >
                            {db.masked_dsn}
                          </code>
                        </td>
                        <td className="px-3.5 py-3 align-top">
                          <div className="flex flex-wrap justify-end gap-1.5">
                            <Button
                              variant="secondary"
                              size="xs"
                              leftIcon={<KeyRound className="h-3 w-3" aria-hidden="true" />}
                              loading={isRotatingThis}
                              onClick={() => {
                                setActionError(null);
                                rotateMutation.mutate(db);
                              }}
                            >
                              Rotate Password
                            </Button>
                            <Button
                              variant="secondary"
                              size="xs"
                              leftIcon={<Download className="h-3 w-3" aria-hidden="true" />}
                              onClick={() => {
                                setActionError(null);
                                setDumpResult(null);
                                setDumpOutputPath('');
                                setDumpGzip(true);
                                setDumpTarget(db);
                              }}
                            >
                              Dump SQL
                            </Button>
                            <Button
                              variant="secondary"
                              size="xs"
                              leftIcon={<Upload className="h-3 w-3" aria-hidden="true" />}
                              onClick={() => {
                                setActionError(null);
                                setRestoreInputPath('');
                                setRestoreSha256('');
                                setRestoreTarget(db);
                              }}
                            >
                              Restore SQL
                            </Button>
                            <Button
                              variant="danger"
                              size="xs"
                              leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                              onClick={() => {
                                setActionError(null);
                                setDropConfirmText('');
                                setDropTarget(db);
                              }}
                            >
                              Drop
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

      {/* Provision Database Drawer */}
      <Drawer
        open={provisionOpen}
        onClose={() => setProvisionOpen(false)}
        title="Provision Database"
        description="Creates a real database and isolated role on the application's target node."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setProvisionOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="provision-db-form"
              variant="primary"
              size="sm"
              loading={createMutation.isPending}
              disabled={!databaseName.trim() || !username.trim()}
            >
              Provision Database
            </Button>
          </>
        }
      >
        <form id="provision-db-form" onSubmit={handleProvisionSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="db-engine-select" className="block text-xs font-medium text-slate-300">
              Database Engine
            </label>
            <select
              id="db-engine-select"
              value={engine}
              onChange={(e) => setEngine(e.target.value as DatabaseEngine)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              <option value="postgres">PostgreSQL (port 5432)</option>
              <option value="mysql">MySQL (port 3306)</option>
              <option value="mariadb">MariaDB (port 3306)</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="db-name-input" className="block text-xs font-medium text-slate-300">
              Database Name
            </label>
            <input
              id="db-name-input"
              type="text"
              required
              pattern="^[a-z][a-z0-9_]{1,47}$"
              placeholder="e.g. app_prod_db"
              value={databaseName}
              onChange={(e) => setDatabaseName(e.target.value)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
            <p className="text-[11px] text-slate-400">
              Lowercase letters, digits, and underscores only (2–48 chars, must start with a letter).
            </p>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="db-user-input" className="block text-xs font-medium text-slate-300">
              Username
            </label>
            <input
              id="db-user-input"
              type="text"
              required
              pattern="^[a-z][a-z0-9_]{1,47}$"
              placeholder="e.g. app_prod_user"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="db-env-var-input" className="block text-xs font-medium text-slate-300">
              Environment Variable Name
            </label>
            <input
              id="db-env-var-input"
              type="text"
              placeholder="DATABASE_URL"
              value={envVarName}
              onChange={(e) => setEnvVarName(e.target.value)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="db-engine-id-input" className="block text-xs font-medium text-slate-300">
              Engine ID <span className="font-normal text-slate-500">(optional)</span>
            </label>
            <input
              id="db-engine-id-input"
              type="text"
              placeholder="Leave blank to use default local host engine"
              value={engineId}
              onChange={(e) => setEngineId(e.target.value)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </form>
      </Drawer>

      {/* One-Time Credentials Reveal Modal */}
      <Modal
        open={Boolean(revealCreds)}
        onClose={() => setRevealCreds(null)}
        title={revealCreds?.title}
        description={revealCreds?.description}
        maxWidthClassName="max-w-xl"
        footer={
          <Button variant="primary" size="sm" onClick={() => setRevealCreds(null)}>
            I have saved these credentials
          </Button>
        }
      >
        {revealCreds && (
          <div className="space-y-3.5">
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-200">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              <span>
                This password and connection string are returned <strong>once</strong> over a{' '}
                <code>no-store</code> response. Closing this dialog clears them permanently from
                memory.
              </span>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <CopyField label="Host" value={revealCreds.hostPort} copyLabel="Host copied" />
              <CopyField
                label="Database"
                value={revealCreds.databaseName}
                copyLabel="Database name copied"
              />
            </div>

            <CopyField label="Username" value={revealCreds.username} copyLabel="Username copied" />
            <CopyField
              label="Password"
              value={revealCreds.password}
              masked
              copyLabel="Password copied"
            />
            <CopyField
              label="Connection DSN"
              value={revealCreds.connectionDsn}
              masked
              copyLabel="Connection DSN copied"
            />
          </div>
        )}
      </Modal>

      {/* Dump SQL Modal */}
      <Modal
        open={Boolean(dumpTarget)}
        onClose={() => setDumpTarget(null)}
        title={`Dump SQL — ${dumpTarget?.database_name ?? ''}`}
        description="Execute an on-host SQL dump via the target node-agent."
        maxWidthClassName="max-w-lg"
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setDumpTarget(null)}>
              Close
            </Button>
            <Button
              type="submit"
              form="dump-db-form"
              variant="primary"
              size="sm"
              loading={dumpMutation.isPending}
              leftIcon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Run SQL Dump
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <form id="dump-db-form" onSubmit={handleDumpSubmit} className="space-y-4">
            <div className="space-y-1.5">
              <label
                htmlFor="dump-output-path"
                className="block text-xs font-medium text-slate-300"
              >
                Output Path <span className="font-normal text-slate-500">(optional)</span>
              </label>
              <input
                id="dump-output-path"
                type="text"
                placeholder={`/var/lib/hosting-panel/dumps/${appId}/backup.sql.gz`}
                value={dumpOutputPath}
                onChange={(e) => setDumpOutputPath(e.target.value)}
                className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
              <p className="text-[11px] text-slate-400">
                Leave empty to auto-generate a timestamped dump under the app dump directory.
              </p>
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-200">
              <input
                type="checkbox"
                checked={dumpGzip}
                onChange={(e) => setDumpGzip(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-sky-500"
              />
              Compress output with gzip (.sql.gz)
            </label>
          </form>

          {dumpResult && (
            <div className="space-y-3 rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-3.5">
              <div className="flex items-center justify-between text-xs font-semibold text-emerald-300">
                <span>Dump Complete</span>
                <span className="font-mono text-[11px] text-emerald-200">
                  {formatBytes(dumpResult.size_bytes)} · {dumpResult.duration_ms} ms
                </span>
              </div>
              <CopyField
                label="Output Path"
                value={dumpResult.output_path}
                copyLabel="Dump path copied"
              />
              <CopyField
                label="SHA-256 Checksum"
                value={dumpResult.sha256}
                copyLabel="SHA-256 copied"
              />
            </div>
          )}
        </div>
      </Modal>

      {/* Restore SQL Modal */}
      <Modal
        open={Boolean(restoreTarget)}
        onClose={() => setRestoreTarget(null)}
        title={`Restore SQL — ${restoreTarget?.database_name ?? ''}`}
        description="Restore a SQL dump file on the host node into this database."
        maxWidthClassName="max-w-lg"
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setRestoreTarget(null)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="restore-db-form"
              variant="danger"
              size="sm"
              loading={restoreMutation.isPending}
              disabled={!restoreInputPath.trim()}
              leftIcon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Restore Database
            </Button>
          </>
        }
      >
        <form id="restore-db-form" onSubmit={handleRestoreSubmit} className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
            <span>
              Restoring will overwrite existing tables and records in{' '}
              <strong className="font-mono">{restoreTarget?.database_name}</strong>.
            </span>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="restore-input-path" className="block text-xs font-medium text-slate-300">
              Dump File Path
            </label>
            <input
              id="restore-input-path"
              type="text"
              required
              placeholder={`/var/lib/hosting-panel/dumps/${appId}/dump.sql.gz`}
              value={restoreInputPath}
              onChange={(e) => setRestoreInputPath(e.target.value)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="restore-sha256" className="block text-xs font-medium text-slate-300">
              Expected SHA-256 <span className="font-normal text-slate-500">(optional)</span>
            </label>
            <input
              id="restore-sha256"
              type="text"
              placeholder="64-character hex checksum for integrity verification"
              value={restoreSha256}
              onChange={(e) => setRestoreSha256(e.target.value)}
              className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </form>
      </Modal>

      {/* Drop Database Typed-Name Confirmation Modal */}
      <Modal
        open={Boolean(dropTarget)}
        onClose={() => setDropTarget(null)}
        title="Drop Database"
        description="This permanently drops the database and revokes its user on the host node."
        maxWidthClassName="max-w-md"
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setDropTarget(null)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="drop-db-form"
              variant="danger"
              size="sm"
              loading={dropMutation.isPending}
              disabled={!dropTarget || dropConfirmText !== dropTarget.database_name}
              leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Drop Database
            </Button>
          </>
        }
      >
        {dropTarget && (
          <form id="drop-db-form" onSubmit={handleDropConfirm} className="space-y-4">
            <div className="flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
              <span>
                This action is irreversible. All data in{' '}
                <strong className="font-mono">{dropTarget.database_name}</strong> (user{' '}
                <strong className="font-mono">{dropTarget.username}</strong>) will be permanently
                destroyed.
              </span>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="drop-db-confirm" className="block text-xs font-medium text-slate-300">
                Type <code className="font-mono text-rose-300">{dropTarget.database_name}</code> to
                confirm
              </label>
              <input
                id="drop-db-confirm"
                type="text"
                autoComplete="off"
                placeholder={dropTarget.database_name}
                value={dropConfirmText}
                onChange={(e) => setDropConfirmText(e.target.value)}
                className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-rose-500 focus:outline-none"
              />
            </div>
          </form>
        )}
      </Modal>
    </div>
  );
}
