import { useState } from 'react';
import {
  Clock,
  Info,
  Plus,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import type {
  MigrationPolicy,
  WizardFrameworkPreset,
  WizardRuntimeSchema,
} from '../../../lib/types';
import { StatusBadge } from '../../../components/StatusBadge';
import {
  allocateManagedPort,
  calculatePhpFpmMaxChildren,
  MIN_MANAGED_PORT,
} from '../wizardSchema';
import type {
  DotnetDeployMode,
  PythonServerType,
  WizardDraft,
  WizardVisibility,
  WorkerProcessDraft,
} from '../wizardTypes';

interface Step5BuildStartProps {
  draft: WizardDraft;
  schema: WizardRuntimeSchema;
  visibility: WizardVisibility;
  onChange: (patch: Partial<WizardDraft>) => void;
  onSelectPreset: (preset: WizardFrameworkPreset) => void;
}

export function Step5BuildStart({
  draft,
  schema,
  visibility,
  onChange,
  onSelectPreset,
}: Step5BuildStartProps) {
  const [newWorkerName, setNewWorkerName] = useState('');
  const [newWorkerCmd, setNewWorkerCmd] = useState('');
  const [newWorkerKind, setNewWorkerKind] = useState<'worker' | 'timer'>('worker');
  const [newWorkerSchedule, setNewWorkerSchedule] = useState('*:*:00');

  if (!visibility.supportsBuildStep) {
    return (
      <div className="flex items-start gap-3 rounded-xl border border-sky-500/30 bg-sky-950/20 p-5">
        <Info className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
        <div className="space-y-1">
          <h3 className="font-semibold text-slate-100">
            No Build or Startup Pipeline (Reverse Proxy)
          </h3>
          <p className="text-sm text-slate-300">
            Reverse Proxy vhosts require no dependency install, build step, or application supervisor process.
          </p>
        </div>
      </div>
    );
  }

  const isBinary = draft.sourceType === 'binary' && visibility.supportsBinarySource;

  const handleAddWorker = () => {
    const name = newWorkerName.trim();
    const command = newWorkerCmd.trim();
    if (!name || !command) return;
    const item: WorkerProcessDraft = {
      id: `wk-${Date.now()}-${draft.workers.length}`,
      name,
      command,
      kind: newWorkerKind,
      schedule: newWorkerKind === 'timer' ? newWorkerSchedule.trim() : undefined,
    };
    onChange({ workers: [...draft.workers, item] });
    setNewWorkerName('');
    setNewWorkerCmd('');
  };

  const handleRemoveWorker = (id: string) => {
    onChange({ workers: draft.workers.filter((w) => w.id !== id) });
  };

  return (
    <div className="space-y-6">
      {/* Framework Preset & Auto-Detection */}
      <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Terminal className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Framework Preset & Toolchain</span>
          </div>
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={draft.frameworkAutoDetect}
              onChange={(e) =>
                onChange({ frameworkAutoDetect: e.target.checked })
              }
              className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500"
            />
            <span>Auto-detect framework from repository</span>
          </label>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label
              htmlFor="wizard-framework-preset"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Framework Preset
            </label>
            <select
              id="wizard-framework-preset"
              value={draft.frameworkId}
              onChange={(e) => {
                const preset = schema.frameworks.find(
                  (f) => f.id === e.target.value,
                );
                if (preset) onSelectPreset(preset);
              }}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
            >
              {schema.frameworks.map((fw) => (
                <option key={fw.id} value={fw.id}>
                  {fw.name}
                </option>
              ))}
            </select>
          </div>

          {visibility.supportsPackageManager && (
            <div className="space-y-1.5">
              <label
                htmlFor="wizard-package-manager"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Package Manager
              </label>
              <select
                id="wizard-package-manager"
                value={draft.packageManager}
                onChange={(e) => onChange({ packageManager: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              >
                {(schema.package_managers ?? []).map((pm) => (
                  <option key={pm} value={pm}>
                    {pm}
                  </option>
                ))}
              </select>
            </div>
          )}

          {draft.providerId === 'python' && (
            <div className="space-y-1.5">
              <label
                htmlFor="wizard-python-server"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                WSGI / ASGI Server
              </label>
              <select
                id="wizard-python-server"
                value={draft.pythonServer}
                onChange={(e) =>
                  onChange({ pythonServer: e.target.value as PythonServerType })
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                <option value="gunicorn">Gunicorn (WSGI + SIGHUP reload)</option>
                <option value="uvicorn">Uvicorn (ASGI)</option>
                <option value="hypercorn">Hypercorn (ASGI / HTTP2)</option>
                <option value="waitress">Waitress</option>
              </select>
            </div>
          )}

          {draft.providerId === 'dotnet' && (
            <>
              <div className="space-y-1.5">
                <label
                  htmlFor="wizard-dotnet-mode"
                  className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  .NET Deployment Model
                </label>
                <select
                  id="wizard-dotnet-mode"
                  value={draft.dotnetDeployMode}
                  onChange={(e) =>
                    onChange({
                      dotnetDeployMode: e.target.value as DotnetDeployMode,
                    })
                  }
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                >
                  <option value="fdd">Framework-Dependent (FDD)</option>
                  <option value="scd">Self-Contained Deployment (SCD)</option>
                </select>
              </div>
              <div className="space-y-1.5">
                <label
                  htmlFor="wizard-dotnet-env"
                  className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  ASPNETCORE_ENVIRONMENT
                </label>
                <select
                  id="wizard-dotnet-env"
                  value={draft.dotnetEnvironment}
                  onChange={(e) => onChange({ dotnetEnvironment: e.target.value })}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                >
                  <option value="Production">Production</option>
                  <option value="Staging">Staging</option>
                  <option value="Development">Development</option>
                </select>
              </div>
            </>
          )}
        </div>

        {draft.providerId === 'python' && (
          <p className="rounded-lg border border-sky-500/30 bg-sky-950/20 px-3 py-2 text-xs text-sky-200">
            Isolated virtualenv invariant: dependencies are always installed inside an app-private venv under{' '}
            <code className="font-mono">/srv/apps/&lt;app_id&gt;/venv</code>, never into system Python.
          </p>
        )}

        {/* PHP-FPM Dedicated Pool Panel */}
        {draft.providerId === 'php' && (
          <div
            data-testid="php-fpm-info"
            className="space-y-2 rounded-lg border border-indigo-500/30 bg-indigo-950/20 p-3.5 text-xs text-[var(--hp-text)]"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-indigo-200">
                Dedicated Per-Application PHP-FPM Pool
              </span>
              <StatusBadge
                status="verified"
                label={`Auto pm.max_children = ${calculatePhpFpmMaxChildren(draft.memoryMb)}`}
              />
            </div>
            <p className="text-indigo-200/85">
              Isolated pool running as <code className="font-mono">app_&lt;id&gt;</code> over a{' '}
              <code className="font-mono">0660</code> Unix socket with strict{' '}
              <code className="font-mono">open_basedir</code>,{' '}
              <code className="font-mono">upload_tmp_dir</code>, and{' '}
              <code className="font-mono">session.save_path</code>.
              {draft.frameworkId === 'laravel' &&
                ' Laravel automation runs composer install --no-dev --optimize-autoloader, storage:link, config:cache, route:cache, and view:cache.'}
            </p>
            <label className="inline-flex cursor-pointer items-center gap-2 pt-1 text-indigo-200">
              <input
                type="checkbox"
                checked={draft.phpUseOctane}
                onChange={(e) => {
                  const enabled = e.target.checked;
                  onChange({
                    phpUseOctane: enabled,
                    port: enabled
                      ? draft.port >= MIN_MANAGED_PORT
                        ? draft.port
                        : allocateManagedPort()
                      : 0,
                  });
                }}
                className="h-3.5 w-3.5 rounded border-indigo-500/50 bg-slate-950 text-indigo-500"
              />
              <span>Use Laravel Octane (Swoole/FrankenPHP/RoadRunner over HTTP port instead of PHP-FPM)</span>
            </label>
          </div>
        )}
      </div>

      {/* Build & Startup Commands + Monorepo working_dir */}
      <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5 sm:col-span-2">
            <label
              htmlFor="wizard-working-dir"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Working Directory (Monorepo root, e.g. apps/web)
            </label>
            <input
              id="wizard-working-dir"
              type="text"
              value={draft.workingDir}
              onChange={(e) => onChange({ workingDir: e.target.value.trim() })}
              placeholder="(repository root)"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          {!isBinary && (
            <>
              <div className="space-y-1.5">
                <label
                  htmlFor="wizard-install-cmd"
                  className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  Install Command
                </label>
                <input
                  id="wizard-install-cmd"
                  type="text"
                  value={draft.installCommand}
                  onChange={(e) => onChange({ installCommand: e.target.value })}
                  placeholder="pnpm install --frozen-lockfile"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="wizard-build-cmd"
                  className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  Build Command {draft.providerId === 'static' ? '(optional)' : ''}
                </label>
                <input
                  id="wizard-build-cmd"
                  type="text"
                  value={draft.buildCommand}
                  onChange={(e) => onChange({ buildCommand: e.target.value })}
                  placeholder="pnpm build"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
            </>
          )}

          {visibility.supportsStartCommand && (
            <div className="space-y-1.5 sm:col-span-2">
              <label
                htmlFor="wizard-start-cmd"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Start Command
              </label>
              <input
                id="wizard-start-cmd"
                type="text"
                value={draft.startCommand}
                onChange={(e) => onChange({ startCommand: e.target.value })}
                placeholder="./bin/server"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
            </div>
          )}
        </div>
      </div>

      {/* Migration Safety Policy (STRICT MANUAL_ONLY default for PHP/Laravel & Python/Django) */}
      {visibility.supportsMigrations && (
        <div className="space-y-3 rounded-xl border border-amber-500/30 bg-amber-950/15 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-amber-200">
              <ShieldCheck className="h-4 w-4 text-amber-400" aria-hidden="true" />
              <span>Database Migration Safety Policy</span>
            </div>
            <StatusBadge
              status={draft.migrationPolicy === 'MANUAL_ONLY' ? 'verified' : 'warning'}
              label={draft.migrationPolicy}
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor="wizard-migration-policy"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Migration Policy
              </label>
              <select
                id="wizard-migration-policy"
                value={draft.migrationPolicy}
                onChange={(e) =>
                  onChange({
                    migrationPolicy: e.target.value as MigrationPolicy,
                  })
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-amber-400 focus:outline-none"
              >
                <option value="MANUAL_ONLY">
                  MANUAL_ONLY (Safe Default — never auto-run migrations)
                </option>
                <option value="AUTO_WITH_SNAPSHOT">
                  AUTO_WITH_SNAPSHOT (Snapshot DB to BlobStore before migrate)
                </option>
                <option value="AUTO">
                  AUTO (Execute migrations automatically on deploy)
                </option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wizard-migration-cmd"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Migration Command
              </label>
              <input
                id="wizard-migration-cmd"
                type="text"
                value={draft.migrationCommand}
                onChange={(e) => onChange({ migrationCommand: e.target.value })}
                placeholder="php artisan migrate --force"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-amber-400 focus:outline-none"
              />
            </div>
          </div>

          <p className="text-xs text-amber-200/85">
            {draft.migrationPolicy === 'MANUAL_ONLY'
              ? 'Safe guard active: schema migrations will never execute automatically during deployments until explicitly opted in.'
              : draft.migrationPolicy === 'AUTO_WITH_SNAPSHOT'
                ? 'A logical pg_dump / mysqldump snapshot will be written to BlobStore prior to executing migrations.'
                : 'Caution: migrations execute automatically during deploy; irreversible migrations cannot be undone by instant release rollback.'}
          </p>
        </div>
      )}

      {/* Sidecar Worker Processes & systemd.timer Schedules */}
      {visibility.supportsWorkers && (
        <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Clock className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Background Workers & Scheduled Timers (optional)</span>
          </div>

          {draft.workers.length > 0 && (
            <ul className="space-y-2">
              {draft.workers.map((w) => (
                <li
                  key={w.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge
                      status={w.kind === 'timer' ? 'info' : 'active'}
                      label={w.kind === 'timer' ? `timer (${w.schedule})` : 'worker'}
                    />
                    <span className="font-semibold text-slate-100">{w.name}</span>
                    <code className="font-mono text-slate-400">{w.command}</code>
                  </div>
                  <button
                    type="button"
                    aria-label={`Remove worker ${w.name}`}
                    onClick={() => handleRemoveWorker(w.id)}
                    className="rounded p-1 text-slate-400 hover:bg-rose-950/50 hover:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          )}

          <div className="grid gap-2.5 sm:grid-cols-12">
            <input
              type="text"
              aria-label="Worker Name"
              value={newWorkerName}
              onChange={(e) => setNewWorkerName(e.target.value)}
              placeholder="queue-worker"
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 sm:col-span-3"
            />
            <input
              type="text"
              aria-label="Worker Command"
              value={newWorkerCmd}
              onChange={(e) => setNewWorkerCmd(e.target.value)}
              placeholder={
                draft.providerId === 'php'
                  ? 'php artisan queue:work --tries=3'
                  : draft.providerId === 'python'
                    ? 'celery -A config worker -l info'
                    : 'node dist/worker.js'
              }
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 sm:col-span-4"
            />
            <select
              aria-label="Worker Kind"
              value={newWorkerKind}
              onChange={(e) =>
                setNewWorkerKind(e.target.value as 'worker' | 'timer')
              }
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 sm:col-span-2"
            >
              <option value="worker">Worker</option>
              <option value="timer">Timer</option>
            </select>
            {newWorkerKind === 'timer' && (
              <input
                type="text"
                aria-label="Timer OnCalendar Schedule"
                value={newWorkerSchedule}
                onChange={(e) => setNewWorkerSchedule(e.target.value)}
                placeholder="*:*:00"
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 sm:col-span-2"
              />
            )}
            <button
              type="button"
              onClick={handleAddWorker}
              className={`inline-flex items-center justify-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 hover:bg-sky-500/25 ${
                newWorkerKind === 'timer' ? 'sm:col-span-1' : 'sm:col-span-3'
              }`}
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Add</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
