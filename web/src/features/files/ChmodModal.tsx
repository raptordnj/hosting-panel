import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Button, Modal, useToast } from '../../components/ui';
import { ErrorBanner } from '../../components/ErrorBanner';
import { filesApi, type FileEntry } from './filesApi';
import {
  formatOctalMode,
  matrixToMode,
  modeToMatrix,
  modeToSymbolic,
  parseOctalMode,
  type PermissionBit,
  type PermissionMatrix,
  type PermissionSubject,
} from './fileUtils';

export interface ChmodModalProps {
  open: boolean;
  appId: string;
  entries: FileEntry[];
  onClose: () => void;
  onSuccess: () => void;
}

const SUBJECTS: ReadonlyArray<{ key: PermissionSubject; label: string; hint: string }> = [
  { key: 'owner', label: 'Owner', hint: 'App user' },
  { key: 'group', label: 'Group', hint: 'App group' },
  { key: 'other', label: 'Other', hint: 'World' },
];

const BITS: ReadonlyArray<{ key: PermissionBit; label: string; octalValue: number }> = [
  { key: 'read', label: 'Read (4)', octalValue: 4 },
  { key: 'write', label: 'Write (2)', octalValue: 2 },
  { key: 'execute', label: 'Execute (1)', octalValue: 1 },
];

const PRESETS: ReadonlyArray<{ octal: string; label: string }> = [
  { octal: '0644', label: '0644 Standard File' },
  { octal: '0640', label: '0640 Config / Secret' },
  { octal: '0600', label: '0600 Owner Only' },
  { octal: '0755', label: '0755 Directory / Exec' },
  { octal: '0750', label: '0750 Private Dir' },
];

function initialModeForEntries(entries: FileEntry[]): number {
  if (entries.length === 0) return 0o644;
  const first = entries[0];
  if (first.mode && (first.mode & 0o777) > 0) {
    return first.mode & 0o777;
  }
  if (first.mode_octal) {
    const parsed = parseOctalMode(first.mode_octal);
    if (parsed.valid) return parsed.mode;
  }
  return first.is_dir ? 0o755 : 0o644;
}

export function ChmodModal({ open, appId, entries, onClose, onSuccess }: ChmodModalProps) {
  const toast = useToast();
  const [octalInput, setOctalInput] = useState('0644');
  const [matrix, setMatrix] = useState<PermissionMatrix>(() => modeToMatrix(0o644));
  const [recursive, setRecursive] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const hasDirectory = useMemo(() => entries.some((e) => e.is_dir), [entries]);

  useEffect(() => {
    if (!open) return;
    const initMode = initialModeForEntries(entries);
    setOctalInput(formatOctalMode(initMode));
    setMatrix(modeToMatrix(initMode));
    setRecursive(false);
    setError(null);
  }, [open, entries]);

  const parsed = useMemo(() => parseOctalMode(octalInput), [octalInput]);

  const handleToggleBit = (subject: PermissionSubject, bit: PermissionBit) => {
    const nextMatrix: PermissionMatrix = {
      owner: { ...matrix.owner },
      group: { ...matrix.group },
      other: { ...matrix.other },
    };
    nextMatrix[subject][bit] = !nextMatrix[subject][bit];
    const nextMode = matrixToMode(nextMatrix);
    setMatrix(nextMatrix);
    setOctalInput(formatOctalMode(nextMode));
    setError(null);
  };

  const handleOctalChange = (raw: string) => {
    setOctalInput(raw);
    setError(null);
    const check = parseOctalMode(raw);
    if (check.valid) {
      setMatrix(modeToMatrix(check.mode));
    }
  };

  const applyPreset = (presetOctal: string) => {
    const check = parseOctalMode(presetOctal);
    if (!check.valid) return;
    setOctalInput(check.octal);
    setMatrix(modeToMatrix(check.mode));
    setError(null);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!parsed.valid || entries.length === 0) return;

    setSubmitting(true);
    setError(null);
    try {
      const res = await filesApi.chmodEntries(appId, {
        paths: entries.map((item) => item.rel_path),
        mode: parsed.octal,
        recursive,
      });
      toast.success(
        `Permissions updated to ${res.mode_octal}`,
        `${res.updated_count} item${res.updated_count === 1 ? '' : 's'} updated.`,
      );
      onSuccess();
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  const targetSummary =
    entries.length === 1
      ? entries[0].rel_path || entries[0].name
      : `${entries.length} selected items`;

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Change Permissions (chmod)"
      description={`Modify POSIX permissions for ${targetSummary}`}
      maxWidthClassName="max-w-xl"
      footer={
        <>
          <Button variant="ghost" size="sm" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            variant="primary"
            size="sm"
            type="submit"
            form="chmod-modal-form"
            loading={submitting}
            disabled={!parsed.valid || entries.length === 0}
            leftIcon={<ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Apply {parsed.valid ? parsed.octal : ''}
          </Button>
        </>
      }
    >
      <form id="chmod-modal-form" onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
        {error ? <ErrorBanner error={error} onDismiss={() => setError(null)} /> : null}

        {/* Target paths preview */}
        <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-3.5 py-2.5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-[var(--hp-text-secondary)]">
            Target{entries.length > 1 ? `s (${entries.length})` : ''}
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {entries.slice(0, 6).map((entry) => (
              <span
                key={entry.rel_path}
                className="inline-flex items-center rounded-md border border-[var(--hp-border)] bg-[var(--hp-surface)] px-2 py-0.5 font-mono text-xs text-[var(--hp-text-strong)]"
              >
                {entry.rel_path}
              </span>
            ))}
            {entries.length > 6 && (
              <span className="inline-flex items-center rounded-md bg-[var(--hp-subtle)] px-2 py-0.5 text-xs text-[var(--hp-text-secondary)]">
                +{entries.length - 6} more
              </span>
            )}
          </div>
        </div>

        {/* 3x3 Owner / Group / Other R-W-X Checkbox Matrix */}
        <div className="overflow-hidden rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)]">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-[11px] font-medium uppercase tracking-wider text-[var(--hp-text-secondary)]">
                <th className="px-3.5 py-2.5">Scope</th>
                {BITS.map((bit) => (
                  <th key={bit.key} className="px-3 py-2.5 text-center">
                    {bit.label}
                  </th>
                ))}
                <th className="px-3.5 py-2.5 text-right">Digit</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--hp-border)]">
              {SUBJECTS.map((subj) => {
                const row = matrix[subj.key];
                const digit =
                  (row.read ? 4 : 0) + (row.write ? 2 : 0) + (row.execute ? 1 : 0);
                return (
                  <tr key={subj.key} className="hover:bg-[var(--hp-elevated)]">
                    <td className="px-3.5 py-2.5">
                      <div className="font-medium text-[var(--hp-text-strong)]">{subj.label}</div>
                      <div className="text-[11px] text-[var(--hp-text-secondary)]">{subj.hint}</div>
                    </td>
                    {BITS.map((bit) => {
                      const label = `${subj.label} ${bit.key}`;
                      return (
                        <td key={bit.key} className="px-3 py-2.5 text-center">
                          <label className="inline-flex cursor-pointer items-center justify-center p-1">
                            <input
                              type="checkbox"
                              aria-label={label}
                              checked={row[bit.key]}
                              onChange={() => handleToggleBit(subj.key, bit.key)}
                              className="h-4 w-4 cursor-pointer rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)] focus:ring-2 focus:ring-[var(--hp-ring)]"
                            />
                          </label>
                        </td>
                      );
                    })}
                    <td className="hp-num px-3.5 py-2.5 text-right font-mono font-semibold text-[var(--hp-accent-text)]">
                      {digit}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Live Octal Input + Symbolic Preview */}
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label
              htmlFor="chmod-octal-input"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Numeric Octal Mode
            </label>
            <input
              id="chmod-octal-input"
              type="text"
              inputMode="numeric"
              maxLength={4}
              value={octalInput}
              onChange={(e) => handleOctalChange(e.target.value)}
              placeholder="0640"
              aria-invalid={!parsed.valid}
              className={`hp-num mt-1.5 w-full rounded-lg border bg-[var(--hp-surface)] px-3 py-2 font-mono text-sm text-[var(--hp-text-strong)] outline-none transition-colors focus:ring-2 ${
                parsed.valid
                  ? 'border-[var(--hp-border-strong)] focus:border-[var(--hp-accent)] focus:ring-[var(--hp-ring)]'
                  : 'border-rose-500/70 focus:border-rose-500 focus:ring-rose-500/25'
              }`}
            />
          </div>

          <div>
            <div className="text-xs font-medium text-[var(--hp-text)]">Symbolic Representation</div>
            <div className="mt-1.5 flex h-[38px] items-center justify-between rounded-lg border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-3 font-mono text-sm">
              <span className="text-[var(--hp-text-strong)]" data-testid="chmod-symbolic">
                {parsed.valid ? modeToSymbolic(parsed.mode) : '---------'}
              </span>
              <span className="rounded bg-[var(--hp-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--hp-accent-text)]">
                {parsed.valid ? parsed.octal : 'invalid'}
              </span>
            </div>
          </div>
        </div>

        {!parsed.valid && parsed.error && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
          >
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
            <span>{parsed.error}</span>
          </div>
        )}

        {/* Quick Presets */}
        <div className="space-y-1.5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-[var(--hp-text-secondary)]">
            Common Presets
          </div>
          <div className="flex flex-wrap gap-1.5">
            {PRESETS.map((preset) => {
              const active = parsed.valid && parsed.octal === preset.octal;
              return (
                <button
                  key={preset.octal}
                  type="button"
                  onClick={() => applyPreset(preset.octal)}
                  className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] transition-colors ${
                    active
                      ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                      : 'border-[var(--hp-border)] bg-[var(--hp-elevated)] text-[var(--hp-text)] hover:border-[var(--hp-border-strong)] hover:bg-[var(--hp-subtle)]'
                  }`}
                >
                  {preset.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Recursive toggle */}
        <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3">
          <input
            type="checkbox"
            checked={recursive}
            onChange={(e) => setRecursive(e.target.checked)}
            className="mt-0.5 h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)] focus:ring-2 focus:ring-[var(--hp-ring)]"
          />
          <div className="space-y-0.5">
            <div className="text-xs font-medium text-[var(--hp-text-strong)]">
              Apply recursively to subdirectories and files
            </div>
            <p className="text-[11px] text-[var(--hp-text-secondary)]">
              {hasDirectory
                ? 'Updates permissions across every nested file and folder inside selected directories.'
                : 'Applies only to directories; has no extra effect on individual files.'}
            </p>
          </div>
        </label>

        {/* Explicit security note on blocked special bits */}
        <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-300">
          <Lock className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
          <div>
            <span className="font-semibold text-amber-200">Security Guard:</span> Special POSIX
            permission bits (<strong>setuid</strong>, <strong>setgid</strong>, and{' '}
            <strong>sticky</strong>) are strictly blocked by both the UI and server jail
            enforcement. Only standard <code className="font-mono">0001–0777</code> modes are
            permitted.
          </div>
        </div>
      </form>
    </Modal>
  );
}
