import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Database, Plus, Trash2 } from 'lucide-react';
import { api } from '../../../lib/api';
import { queryKeys } from '../../../lib/queryClient';
import type { DBEngine } from '../../../lib/types';
import { ErrorBanner } from '../../../components/ErrorBanner';
import { StatusBadge } from '../../../components/StatusBadge';
import type { DBAttachmentDraft, WizardDraft } from '../wizardTypes';

interface Step8DatabaseProps {
  draft: WizardDraft;
  onChange: (patch: Partial<WizardDraft>) => void;
}

function defaultEnvPrefixFor(engine: DBEngine): string {
  return engine.engine_type === 'redis' || engine.engine_type === 'valkey'
    ? 'REDIS'
    : 'DATABASE';
}

function defaultDsnFor(engine: DBEngine, logicalDb: string, dbUser: string): string {
  const host = engine.host || '127.0.0.1';
  switch (engine.engine_type) {
    case 'postgres':
      return `postgres://${dbUser}:changeme@${host}:5432/${logicalDb}?sslmode=require`;
    case 'mysql':
      return `mysql://${dbUser}:changeme@${host}:3306/${logicalDb}`;
    case 'redis':
    case 'valkey':
      return `redis://${host}:6379/0`;
  }
}

export function Step8Database({ draft, onChange }: Step8DatabaseProps) {
  const enginesQuery = useQuery({
    queryKey: queryKeys.apps.dbEngines,
    queryFn: () => api.apps.listDBEngines(),
  });

  const engines = enginesQuery.data ?? [];
  const [selectedEngineId, setSelectedEngineId] = useState('');
  const activeEngine =
    engines.find((e) => e.id === selectedEngineId) ?? engines[0];

  const baseSlug = (draft.slug || 'app').replace(/-/g, '_');
  const [logicalDbName, setLogicalDbName] = useState('');
  const [dbUser, setDbUser] = useState('');
  const [envPrefix, setEnvPrefix] = useState('');
  const [connectionDsn, setConnectionDsn] = useState('');

  const effectiveLogicalDb = logicalDbName.trim() || `${baseSlug}_db`;
  const effectiveUser = dbUser.trim() || `${baseSlug}_user`;
  const effectivePrefix =
    envPrefix.trim() ||
    (activeEngine ? defaultEnvPrefixFor(activeEngine) : 'DATABASE');

  const handleAttach = () => {
    if (!activeEngine) return;
    const dsn =
      connectionDsn.trim() ||
      defaultDsnFor(activeEngine, effectiveLogicalDb, effectiveUser);

    const attachment: DBAttachmentDraft = {
      id: `dba-${activeEngine.id}-${Date.now()}`,
      engineId: activeEngine.id,
      engineName: activeEngine.name,
      engineType: activeEngine.engine_type,
      logicalDbName: effectiveLogicalDb,
      dbUser: effectiveUser,
      envPrefix: effectivePrefix.toUpperCase(),
      connectionDsn: dsn,
    };

    onChange({
      dbAttachments: [...draft.dbAttachments, attachment],
    });
    setLogicalDbName('');
    setDbUser('');
    setEnvPrefix('');
    setConnectionDsn('');
  };

  const handleRemove = (id: string) => {
    onChange({
      dbAttachments: draft.dbAttachments.filter((a) => a.id !== id),
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-base font-semibold text-slate-100">
            Database & Cache Association (Optional)
          </h3>
          <p className="text-sm text-slate-400">
            Attach registered PostgreSQL, MySQL, Redis, or Valkey engines to auto-inject encrypted connection environment variables.
          </p>
        </div>
        <StatusBadge
          status={engines.length > 0 ? 'online' : 'info'}
          label={`${engines.length} registered engines`}
        />
      </div>

      {enginesQuery.error && (
        <ErrorBanner
          error={enginesQuery.error}
          title="Could not load registered DB/cache engines"
        />
      )}

      {/* Engine Attachment Form */}
      <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
          <Database className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <span>Attach Registered Engine</span>
        </div>

        {engines.length === 0 ? (
          <p className="text-xs text-slate-400">
            {enginesQuery.isLoading
              ? 'Loading registered database and cache engines…'
              : 'No database/cache engines registered yet. You can continue without attaching a database, or ask a global_admin to register an engine.'}
          </p>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5 sm:col-span-2">
              <label
                htmlFor="wizard-db-engine"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Registered Engine
              </label>
              <select
                id="wizard-db-engine"
                value={activeEngine?.id ?? ''}
                onChange={(e) => {
                  const nextId = e.target.value;
                  setSelectedEngineId(nextId);
                  const found = engines.find((eng) => eng.id === nextId);
                  if (found) setEnvPrefix(defaultEnvPrefixFor(found));
                }}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                {engines.map((eng) => (
                  <option key={eng.id} value={eng.id}>
                    {`${eng.name} (${eng.engine_type.toUpperCase()}${eng.host ? ` · ${eng.host}` : ''})`}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wizard-db-logical-name"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Logical DB / Namespace
              </label>
              <input
                id="wizard-db-logical-name"
                type="text"
                value={logicalDbName}
                onChange={(e) => setLogicalDbName(e.target.value)}
                placeholder={`${baseSlug}_db`}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wizard-db-user"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Least-Privilege DB User
              </label>
              <input
                id="wizard-db-user"
                type="text"
                value={dbUser}
                onChange={(e) => setDbUser(e.target.value)}
                placeholder={`${baseSlug}_user`}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wizard-db-env-prefix"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Auto-Injected Env Prefix
              </label>
              <input
                id="wizard-db-env-prefix"
                type="text"
                value={envPrefix}
                onChange={(e) => setEnvPrefix(e.target.value.toUpperCase())}
                placeholder={activeEngine ? defaultEnvPrefixFor(activeEngine) : 'DATABASE'}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wizard-db-dsn"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Connection DSN (optional override)
              </label>
              <input
                id="wizard-db-dsn"
                type="password"
                autoComplete="off"
                value={connectionDsn}
                onChange={(e) => setConnectionDsn(e.target.value)}
                placeholder="Auto-generated encrypted connection string"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="sm:col-span-2">
              <button
                type="button"
                onClick={handleAttach}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500"
              >
                <Plus className="h-4 w-4" aria-hidden="true" />
                <span>Attach Database / Cache</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Attached List */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
        <div className="border-b border-slate-800 px-4 py-3 text-xs font-semibold uppercase tracking-wider text-slate-300">
          Attached Engines ({draft.dbAttachments.length})
        </div>

        {draft.dbAttachments.length === 0 ? (
          <div className="p-5 text-center text-xs text-slate-500">
            No databases or caches attached. Proceed to Step 9 if this workload is stateless.
          </div>
        ) : (
          <ul className="divide-y divide-slate-800/80">
            {draft.dbAttachments.map((att) => (
              <li
                key={att.id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-slate-100">
                      {att.engineName}
                    </span>
                    <StatusBadge status="active" label={att.engineType} />
                    <code className="font-mono text-slate-400">
                      {att.logicalDbName} ({att.dbUser})
                    </code>
                  </div>
                  <div className="text-slate-400">
                    Auto-injects{' '}
                    <code className="font-mono text-emerald-300">
                      {`${att.envPrefix}_URL`}
                    </code>{' '}
                    (AES-256-GCM encrypted, masked as <code className="font-mono">********</code>)
                  </div>
                </div>

                <button
                  type="button"
                  aria-label={`Detach ${att.engineName}`}
                  onClick={() => handleRemove(att.id)}
                  className="rounded p-1.5 text-slate-400 hover:bg-rose-950/50 hover:text-rose-300"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
