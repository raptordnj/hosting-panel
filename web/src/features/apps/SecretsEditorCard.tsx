import { useEffect, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Eye, EyeOff, KeyRound, Plus, Save, Trash2 } from 'lucide-react';
import { api } from '../../lib/api';
import { formatRelativeDate } from '../../lib/formatters';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { DecryptedSecrets } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { Button, Card, CardHeader } from '../../components/ui';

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
    <Card>
      <section aria-label="Encrypted Secrets">
        <CardHeader
          icon={
            <KeyRound className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />
          }
          title="Environment & Secrets"
          description="Stored encrypted with AES-256-GCM. Plaintext values are fetched on demand and never cached."
          actions={
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void handleRevealToggle()}
              disabled={isRevealing}
              leftIcon={
                isRevealed ? (
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                )
              }
            >
              {isRevealed ? 'Hide Secrets' : isRevealing ? 'Decrypting…' : 'Reveal Secrets'}
            </Button>
          }
        />

        <ErrorBanner
          error={maskedQuery.error ?? revealError ?? saveMutation.error}
          className="mt-4"
        />

        {saveNotice && (
          <div
            role="status"
            className="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs font-medium text-emerald-300"
          >
            {saveNotice}
          </div>
        )}

        {/* Masked / Revealed Keys Inventory */}
        <div className="mt-5">
          {maskedList.length === 0 ? (
            <p className="rounded-xl border border-dashed border-[var(--hp-border-strong)] p-6 text-center text-sm text-[var(--hp-text-secondary)]">
              No environment secrets stored for this site yet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--hp-border)] text-xs font-medium text-[var(--hp-text-secondary)]">
                    <th className="pb-2.5 pr-4 font-medium">Key</th>
                    <th className="pb-2.5 pr-4 font-medium">Value</th>
                    <th className="pb-2.5 text-right font-medium">Updated</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--hp-border)]">
                  {maskedList.map((item) => {
                    const displayVal = isRevealed
                      ? (revealedSecrets[item.key] ?? item.masked_value ?? '********')
                      : item.masked_value || '********';
                    return (
                      <tr key={item.key} className="hover:bg-[var(--hp-elevated)]">
                        <td className="py-3 pr-4 font-mono text-[13px] font-medium text-[var(--hp-text-strong)]">
                          {item.key}
                        </td>
                        <td className="py-3 pr-4 font-mono text-xs text-[var(--hp-text)]">
                          {displayVal}
                        </td>
                        <td
                          title={item.updated_at}
                          className="hp-num whitespace-nowrap py-3 text-right text-xs text-[var(--hp-text-secondary)]"
                        >
                          {formatRelativeDate(item.updated_at)}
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
        <form
          onSubmit={handleSave}
          className="mt-6 space-y-3.5 border-t border-[var(--hp-border)] pt-5"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--hp-text-strong)]">
              Add or Update Variables
            </span>
            <Button
              variant="secondary"
              size="xs"
              onClick={handleAddRow}
              leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Add Variable
            </Button>
          </div>

          <div className="space-y-2.5">
            {draftRows.map((row, idx) => (
              <div key={row.id} className="grid grid-cols-12 gap-2.5">
                <input
                  type="text"
                  aria-label={`Secret key ${idx + 1}`}
                  value={row.key}
                  onChange={(e) => handleUpdateRow(row.id, 'key', e.target.value)}
                  placeholder="DATABASE_URL"
                  className="col-span-5 h-9 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 font-mono text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
                />
                <input
                  type={isRevealed ? 'text' : 'password'}
                  aria-label={`Secret value ${idx + 1}`}
                  value={row.value}
                  onChange={(e) => handleUpdateRow(row.id, 'value', e.target.value)}
                  placeholder="secret-value"
                  className="col-span-6 h-9 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 font-mono text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
                />
                <button
                  type="button"
                  onClick={() => handleRemoveRow(row.id)}
                  aria-label={`Remove secret row ${idx + 1}`}
                  className="col-span-1 flex h-9 items-center justify-center rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] text-[var(--hp-text-secondary)] transition-colors hover:border-rose-500/35 hover:text-rose-400"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>

          <Button
            type="submit"
            variant="primary"
            size="md"
            loading={saveMutation.isPending}
            disabled={!draftRows.some((r) => r.key.trim() !== '')}
            leftIcon={<Save className="h-3.5 w-3.5" aria-hidden="true" />}
            className="w-full"
          >
            {saveMutation.isPending ? 'Encrypting & Saving…' : 'Save Encrypted Secrets'}
          </Button>
        </form>
      </section>
    </Card>
  );
}
