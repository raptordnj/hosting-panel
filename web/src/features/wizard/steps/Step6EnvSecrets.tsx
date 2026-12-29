import { useState } from 'react';
import {
  Eye,
  EyeOff,
  FileText,
  KeyRound,
  Lock,
  Plus,
  Trash2,
} from 'lucide-react';
import { StatusBadge } from '../../../components/StatusBadge';
import { parseDotEnv } from '../wizardSchema';
import type { EnvScope, EnvVarDraft, WizardDraft } from '../wizardTypes';

interface Step6EnvSecretsProps {
  draft: WizardDraft;
  onChange: (patch: Partial<WizardDraft>) => void;
}

const ENV_SCOPES: readonly { id: EnvScope; label: string }[] = [
  { id: 'production', label: 'Production' },
  { id: 'staging', label: 'Staging' },
  { id: 'shared', label: 'Shared (All Envs)' },
];

export function Step6EnvSecrets({ draft, onChange }: Step6EnvSecretsProps) {
  const [newKey, setNewKey] = useState('');
  const [newValue, setNewValue] = useState('');
  const [newValueVisible, setNewValueVisible] = useState(false);
  const [newIsSecret, setNewIsSecret] = useState(true);
  const [keyError, setKeyError] = useState('');

  const [dotEnvRaw, setDotEnvRaw] = useState('');
  const [importNotice, setImportNotice] = useState('');

  const handleAddVar = () => {
    const cleanKey = newKey.trim();
    if (!cleanKey) {
      setKeyError('Key name is required.');
      return;
    }
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(cleanKey)) {
      setKeyError('Key must match ^[A-Za-z_][A-Za-z0-9_]*$.');
      return;
    }
    setKeyError('');

    const existingIdx = draft.envVars.findIndex(
      (v) => v.key === cleanKey && v.envScope === draft.activeEnvScope,
    );
    const nextRow: EnvVarDraft = {
      id: `env-${cleanKey}-${Date.now()}`,
      key: cleanKey,
      value: newValue,
      envScope: draft.activeEnvScope,
      isSecret: newIsSecret,
      revealed: false,
    };

    const nextList =
      existingIdx >= 0
        ? draft.envVars.map((v, idx) => (idx === existingIdx ? nextRow : v))
        : [...draft.envVars, nextRow];

    onChange({ envVars: nextList });
    setNewKey('');
    setNewValue('');
    setNewValueVisible(false);
  };

  const handleImportDotEnv = () => {
    const parsed = parseDotEnv(dotEnvRaw, draft.activeEnvScope);
    if (parsed.length === 0) {
      setImportNotice('No valid KEY=VALUE entries found in pasted .env content.');
      return;
    }

    const merged = [...draft.envVars];
    for (const row of parsed) {
      const idx = merged.findIndex(
        (existing) =>
          existing.key === row.key && existing.envScope === row.envScope,
      );
      if (idx >= 0) {
        merged[idx] = { ...row, revealed: false, isSecret: true };
      } else {
        merged.push({ ...row, revealed: false, isSecret: true });
      }
    }

    onChange({ envVars: merged });
    setDotEnvRaw('');
    setImportNotice(
      `Imported ${parsed.length} variable${parsed.length === 1 ? '' : 's'} into ${draft.activeEnvScope} scope (masked by default).`,
    );
  };

  const handleToggleReveal = (id: string) => {
    onChange({
      envVars: draft.envVars.map((row) =>
        row.id === id ? { ...row, revealed: !row.revealed } : row,
      ),
    });
  };

  const handleUpdateValue = (id: string, value: string) => {
    onChange({
      envVars: draft.envVars.map((row) =>
        row.id === id ? { ...row, value } : row,
      ),
    });
  };

  const handleRemoveVar = (id: string) => {
    onChange({
      envVars: draft.envVars.filter((row) => row.id !== id),
    });
  };

  return (
    <div className="space-y-6">
      {/* Encryption Security Notice + Environment Scope */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex items-start gap-2.5 text-xs text-slate-300">
          <Lock className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
          <div>
            <div className="font-semibold text-slate-100">
              AES-256-GCM Envelope-Encrypted Secrets
            </div>
            <p className="mt-0.5 text-slate-400">
              Values are masked (<code className="font-mono">********</code>) by default, never cached in L1/L2, and written to host{' '}
              <code className="font-mono">0640</code>{' '}
              <code className="font-mono">/etc/platform/secrets/&lt;app_id&gt;.env</code>.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <label
            htmlFor="wizard-env-scope"
            className="text-xs font-medium uppercase tracking-wider text-slate-400"
          >
            Environment Scope
          </label>
          <select
            id="wizard-env-scope"
            value={draft.activeEnvScope}
            onChange={(e) =>
              onChange({ activeEnvScope: e.target.value as EnvScope })
            }
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-100 focus:border-sky-500 focus:outline-none"
          >
            {ENV_SCOPES.map((s) => (
              <option key={s.id} value={s.id}>
                {s.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* .env Paste / Import Parser */}
      <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
          <FileText className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <span>Paste / Import .env File</span>
        </div>
        <label htmlFor="wizard-dotenv-paste" className="sr-only">
          Paste .env content
        </label>
        <textarea
          id="wizard-dotenv-paste"
          rows={4}
          value={dotEnvRaw}
          onChange={(e) => setDotEnvRaw(e.target.value)}
          placeholder={'APP_ENV=production\nAPP_KEY=base64:supersecretvalue\nSTRIPE_SECRET="sk_live_12345"'}
          className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
        />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs text-slate-400">
            Supports comments (<code className="font-mono">#</code>), <code className="font-mono">export</code> prefixes, quoted values, and connection URLs with <code className="font-mono">=</code>.
          </span>
          <button
            type="button"
            onClick={handleImportDotEnv}
            disabled={!dotEnvRaw.trim()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3.5 py-1.5 text-xs font-semibold text-sky-200 transition-colors hover:bg-sky-500/25 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Import .env</span>
          </button>
        </div>
        {importNotice && (
          <div
            role="status"
            className="rounded-lg border border-emerald-500/30 bg-emerald-950/25 px-3 py-2 text-xs text-emerald-200"
          >
            {importNotice}
          </div>
        )}
      </div>

      {/* Add Individual Key-Value Row */}
      <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
          <KeyRound className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <span>Add Environment Variable</span>
        </div>

        <div className="grid gap-3 sm:grid-cols-12">
          <div className="sm:col-span-4">
            <label htmlFor="wizard-env-key" className="sr-only">
              Variable Key
            </label>
            <input
              id="wizard-env-key"
              type="text"
              value={newKey}
              onChange={(e) => setNewKey(e.target.value)}
              placeholder="API_SECRET_KEY"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="relative sm:col-span-5">
            <label htmlFor="wizard-env-value" className="sr-only">
              Variable Value
            </label>
            <input
              id="wizard-env-value"
              type={newValueVisible ? 'text' : 'password'}
              autoComplete="off"
              value={newValue}
              onChange={(e) => setNewValue(e.target.value)}
              placeholder="Secret or config value"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-3 pr-9 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
            <button
              type="button"
              aria-label={
                newValueVisible ? 'Hide new value input' : 'Show new value input'
              }
              onClick={() => setNewValueVisible((v) => !v)}
              className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-slate-400 hover:text-slate-200"
            >
              {newValueVisible ? (
                <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <Eye className="h-3.5 w-3.5" aria-hidden="true" />
              )}
            </button>
          </div>

          <div className="flex items-center justify-between gap-2 sm:col-span-3">
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={newIsSecret}
                onChange={(e) => setNewIsSecret(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 text-sky-500"
              />
              <span>Secret</span>
            </label>
            <button
              type="button"
              onClick={handleAddVar}
              className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-3 py-2 text-xs font-semibold text-white hover:bg-sky-500"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Add</span>
            </button>
          </div>
        </div>
        {keyError && <p className="text-xs text-rose-400">{keyError}</p>}
      </div>

      {/* Configured Variables Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
        <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Configured Variables ({draft.envVars.length})
          </span>
          <span className="text-xs text-slate-400">
            All secrets stay masked until explicitly revealed per row
          </span>
        </div>

        {draft.envVars.length === 0 && draft.dbAttachments.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            No environment variables configured yet. Add keys manually or paste a{' '}
            <code className="font-mono">.env</code> block above.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {draft.envVars.map((row) => (
              <div
                key={row.id}
                data-testid={`env-row-${row.key}`}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
              >
                <div className="flex min-w-[180px] items-center gap-2">
                  <code className="font-mono text-xs font-semibold text-sky-300">
                    {row.key}
                  </code>
                  <StatusBadge status="info" label={row.envScope} />
                  {row.isSecret && (
                    <StatusBadge status="verified" label="Secret" />
                  )}
                </div>

                <div className="flex flex-1 items-center justify-end gap-2">
                  {row.revealed ? (
                    <input
                      type="text"
                      aria-label={`Value for ${row.key}`}
                      value={row.value}
                      onChange={(e) => handleUpdateValue(row.id, e.target.value)}
                      className="min-w-[200px] flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                    />
                  ) : (
                    <code
                      data-testid={`env-masked-${row.key}`}
                      className="rounded border border-slate-800 bg-slate-950/80 px-2.5 py-1 font-mono text-xs tracking-widest text-slate-400"
                    >
                      ********
                    </code>
                  )}

                  <button
                    type="button"
                    aria-label={
                      row.revealed ? `Mask ${row.key}` : `Reveal ${row.key}`
                    }
                    onClick={() => handleToggleReveal(row.id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:border-slate-600 hover:text-slate-100"
                  >
                    {row.revealed ? (
                      <>
                        <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Mask</span>
                      </>
                    ) : (
                      <>
                        <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Reveal</span>
                      </>
                    )}
                  </button>

                  <button
                    type="button"
                    aria-label={`Remove ${row.key}`}
                    onClick={() => handleRemoveVar(row.id)}
                    className="rounded p-1.5 text-slate-400 hover:bg-rose-950/50 hover:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            ))}

            {draft.dbAttachments.map((att) => (
              <div
                key={`db-env-${att.id}`}
                className="flex flex-wrap items-center justify-between gap-3 bg-slate-950/40 px-4 py-2.5"
              >
                <div className="flex items-center gap-2">
                  <code className="font-mono text-xs font-semibold text-emerald-300">
                    {`${att.envPrefix}_URL`}
                  </code>
                  <StatusBadge status="active" label={`Auto-Inject (${att.engineType})`} />
                </div>
                <code className="rounded border border-slate-800 bg-slate-950 px-2.5 py-1 font-mono text-xs tracking-widest text-slate-400">
                  ********
                </code>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
