import { useEffect, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Eye, EyeOff, KeyRound, Plus, Save, Trash2 } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { DecryptedSecrets } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';

export interface SecretsEditorCardProps {
  appId: string;
}

interface SecretDraftRow {
  id: number;
  key: string;
  value: string;
}

export function SecretsEditorCard({ appId }: SecretsEditorCardProps) {
  const maskedQuery = useQuery({
    queryKey: queryKeys.apps.secretsMasked(appId),
    queryFn: () => api.apps.listSecretsMasked(appId),
    enabled: Boolean(appId),
    staleTime: 0,
  });

  // Decrypted secrets live strictly in ephemeral component state (never cached in storage or TanStack cache).
  const [revealedSecrets, setRevealedSecrets] = useState<DecryptedSecrets | null>(null);
  const [revealError, setRevealError] = useState<unknown>(null);
  const [isRevealing, setIsRevealing] = useState(false);

  const [draftRows, setDraftRows] = useState<SecretDraftRow[]>([{ id: 1, key: '', value: '' }]);
  const [nextRowId, setNextRowId] = useState(2);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);

  useEffect(() => {
    setRevealedSecrets(null);
    setRevealError(null);
    setSaveNotice(null);
    setDraftRows([{ id: 1, key: '', value: '' }]);
    setNextRowId(2);
  }, [appId]);

  const saveMutation = useApiMutation({
    mutationFn: (payload: Record<string, string>) => api.apps.setSecrets(appId, payload),
    invalidateKeys: [queryKeys.apps.secretsMasked(appId), queryKeys.apps.detail(appId)],
    onSuccess: (_data, payload) => {
      setSaveNotice(`Saved ${Object.keys(payload).length} encrypted secret(s).`);
      if (revealedSecrets !== null) {
        setRevealedSecrets({ ...revealedSecrets, ...payload });
      }
      setDraftRows([{ id: nextRowId, key: '', value: '' }]);
      setNextRowId((n) => n + 1);
    },
  });

  const handleRevealToggle = async () => {
    if (revealedSecrets !== null) {
      setRevealedSecrets(null);
      setRevealError(null);
      setDraftRows([{ id: 1, key: '', value: '' }]);
      setNextRowId(2);
      return;
    }

    setIsRevealing(true);
    setRevealError(null);
    try {
      const decrypted = await api.apps.getDecryptedSecrets(appId);
      setRevealedSecrets(decrypted);
      const entries = Object.entries(decrypted);
      if (entries.length > 0) {
        setDraftRows(
          entries.map(([key, value], idx) => ({
            id: idx + 1,
            key,
            value,
          })),
        );
        setNextRowId(entries.length + 1);
      }
    } catch (err) {
      setRevealError(err);
    } finally {
      setIsRevealing(false);
    }
  };

  const handleAddRow = () => {
    setDraftRows((prev) => [...prev, { id: nextRowId, key: '', value: '' }]);
    setNextRowId((n) => n + 1);
  };

  const handleUpdateRow = (id: number, field: 'key' | 'value', val: string) => {
    setDraftRows((prev) => prev.map((row) => (row.id === id ? { ...row, [field]: val } : row)));
  };

  const handleRemoveRow = (id: number) => {
    setDraftRows((prev) => {
      const next = prev.filter((r) => r.id !== id);
      return next.length > 0 ? next : [{ id: nextRowId, key: '', value: '' }];
    });
  };

  const handleSave = (e: FormEvent) => {
    e.preventDefault();
    setSaveNotice(null);
    const payload: Record<string, string> = {};
    for (const row of draftRows) {
      const k = row.key.trim();
      if (k) {
        payload[k] = row.value;
      }
    }
    if (Object.keys(payload).length === 0) return;
    saveMutation.mutate(payload);
  };

  const maskedList = maskedQuery.data ?? [];
  const isRevealed = revealedSecrets !== null;

  return (
    <section
      aria-label="Encrypted Secrets"
      className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-amber-400" aria-hidden="true" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            AES-256-GCM Secrets
          </h3>
        </div>

        <button
          type="button"
          onClick={() => void handleRevealToggle()}
          disabled={isRevealing}
          className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-200 transition-colors hover:bg-amber-500/20 disabled:opacity-50"
        >
          {isRevealed ? (
            <>
              <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
              Hide Secrets
            </>
          ) : (
            <>
              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
              {isRevealing ? 'Decrypting…' : 'Reveal Secrets'}
            </>
          )}
        </button>
      </div>

      <ErrorBanner
        error={maskedQuery.error ?? revealError ?? saveMutation.error}
        className="mt-4"
      />

      {saveNotice && (
        <div
          role="status"
          className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-950/40 px-3 py-2 text-xs text-emerald-200"
        >
          {saveNotice}
        </div>
      )}

      {/* Masked / Revealed Keys Inventory */}
      <div className="mt-4">
        {maskedList.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-800 p-4 text-center text-xs text-slate-500">
            No secrets stored for this application yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 uppercase tracking-wider text-slate-400">
                  <th className="pb-2 pr-3">Key</th>
                  <th className="pb-2 pr-3">Value</th>
                  <th className="pb-2 text-right">Updated</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {maskedList.map((item) => {
                  const displayVal = isRevealed
                    ? (revealedSecrets[item.key] ?? item.masked_value ?? '********')
                    : item.masked_value || '********';
                  return (
                    <tr key={item.key}>
                      <td className="py-2 pr-3 font-mono font-medium text-slate-200">
                        {item.key}
                      </td>
                      <td className="py-2 pr-3 font-mono text-slate-300">{displayVal}</td>
                      <td className="py-2 text-right font-mono text-slate-500">
                        {item.updated_at || '—'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add / Update Secrets Form */}
      <form onSubmit={handleSave} className="mt-5 space-y-3 border-t border-slate-800/80 pt-4">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-slate-300">Add or Update Secrets</span>
          <button
            type="button"
            onClick={handleAddRow}
            className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
          >
            <Plus className="h-3 w-3" aria-hidden="true" />
            Add Variable
          </button>
        </div>

        <div className="space-y-2">
          {draftRows.map((row, idx) => (
            <div key={row.id} className="grid grid-cols-12 gap-2">
              <input
                type="text"
                aria-label={`Secret key ${idx + 1}`}
                value={row.key}
                onChange={(e) => handleUpdateRow(row.id, 'key', e.target.value)}
                placeholder="DATABASE_URL"
                className="col-span-5 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              />
              <input
                type={isRevealed ? 'text' : 'password'}
                aria-label={`Secret value ${idx + 1}`}
                value={row.value}
                onChange={(e) => handleUpdateRow(row.id, 'value', e.target.value)}
                placeholder="secret-value"
                className="col-span-6 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => handleRemoveRow(row.id)}
                aria-label={`Remove secret row ${idx + 1}`}
                className="col-span-1 flex items-center justify-center rounded-lg border border-slate-800 bg-slate-950 text-slate-400 hover:border-rose-500/40 hover:text-rose-300"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          ))}
        </div>

        <button
          type="submit"
          disabled={saveMutation.isPending || !draftRows.some((r) => r.key.trim() !== '')}
          className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Save className="h-3.5 w-3.5" aria-hidden="true" />
          {saveMutation.isPending ? 'Encrypting & Saving…' : 'Save Encrypted Secrets'}
        </button>
      </form>
    </section>
  );
}
