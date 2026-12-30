import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Columns2,
  Download,
  FileCode2,
  FileWarning,
  GitCompareArrows,
  Loader2,
  Lock,
  RefreshCw,
  Rows2,
  Save,
  X,
} from 'lucide-react';
import { Button, CopyField, Skeleton, useToast } from '../../components/ui';
import { ErrorBanner } from '../../components/ErrorBanner';
import { useTheme } from '../../lib/theme';
import {
  filesApi,
  triggerBlobDownload,
  type FileContentResponse,
  type FileEntry,
} from './filesApi';
import {
  computeLineDiff,
  detectEditorLanguage,
  formatBytes,
  type DiffLine,
} from './fileUtils';

// True lazy chunk split: CodeMirror 6 + all 8 language packs load only when opening a file.
const LazyCodeEditor = lazy(() => import('./CodeEditorInner'));

export interface CodeEditorModalProps {
  open: boolean;
  appId: string;
  filePath: string | null;
  entry?: FileEntry | null;
  onClose: () => void;
  onSaved?: () => void;
}

type EditorTabMode = 'edit' | 'diff';
type DiffLayoutMode = 'unified' | 'split';

interface SplitRow {
  left: DiffLine | null;
  right: DiffLine | null;
}

function buildSplitRows(lines: DiffLine[]): SplitRow[] {
  const rows: SplitRow[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.type === 'context') {
      rows.push({ left: line, right: line });
      i++;
      continue;
    }
    const removed: DiffLine[] = [];
    const added: DiffLine[] = [];
    while (i < lines.length && lines[i].type === 'removed') {
      removed.push(lines[i]);
      i++;
    }
    while (i < lines.length && lines[i].type === 'added') {
      added.push(lines[i]);
      i++;
    }
    const count = Math.max(removed.length, added.length);
    for (let k = 0; k < count; k++) {
      rows.push({
        left: removed[k] ?? null,
        right: added[k] ?? null,
      });
    }
  }
  return rows;
}

export function CodeEditorModal({
  open,
  appId,
  filePath,
  entry,
  onClose,
  onSaved,
}: CodeEditorModalProps) {
  const { theme } = useTheme();
  const toast = useToast();

  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const [fileData, setFileData] = useState<FileContentResponse | null>(null);
  const [originalContent, setOriginalContent] = useState('');
  const [draftContent, setDraftContent] = useState('');
  const [createBackup, setCreateBackup] = useState(false);
  const [lastBackupPath, setLastBackupPath] = useState<string | null>(null);

  const [viewMode, setViewMode] = useState<EditorTabMode>('edit');
  const [diffLayout, setDiffLayout] = useState<DiffLayoutMode>('unified');
  const [confirmDiscard, setConfirmDiscard] = useState(false);

  const loadFile = useCallback(
    async (targetPath: string, signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      setConfirmDiscard(false);
      setLastBackupPath(null);
      setViewMode('edit');
      try {
        const res = await filesApi.readContent(appId, targetPath, { signal });
        setFileData(res);
        setOriginalContent(res.content ?? '');
        setDraftContent(res.content ?? '');
      } catch (err) {
        if (signal?.aborted) return;
        setFileData(null);
        setError(err);
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [appId],
  );

  useEffect(() => {
    if (!open || !filePath) return;
    const ctrl = new AbortController();
    void loadFile(filePath, ctrl.signal);
    return () => ctrl.abort();
  }, [open, filePath, loadFile]);

  const isDirty = fileData !== null && !fileData.is_binary && draftContent !== originalContent;
  const isReadOnly =
    Boolean(fileData?.truncated) || Boolean(fileData?.is_binary) || entry?.writable === false;

  const lang = useMemo(
    () => detectEditorLanguage(filePath ?? '', fileData?.mime_type ?? entry?.mime_type),
    [filePath, fileData?.mime_type, entry?.mime_type],
  );

  const diffResult = useMemo(() => {
    if (viewMode !== 'diff') {
      return { lines: [], additions: 0, deletions: 0, truncatedDiff: false };
    }
    return computeLineDiff(originalContent, draftContent);
  }, [viewMode, originalContent, draftContent]);

  const splitRows = useMemo(
    () => (viewMode === 'diff' && diffLayout === 'split' ? buildSplitRows(diffResult.lines) : []),
    [viewMode, diffLayout, diffResult.lines],
  );

  const lineCount = useMemo(
    () => (draftContent === '' ? 1 : draftContent.split('\n').length),
    [draftContent],
  );

  const handleSave = useCallback(async () => {
    if (!filePath || !fileData || fileData.is_binary || isReadOnly || saving || !isDirty) {
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const res = await filesApi.writeContent(appId, {
        path: filePath,
        content: draftContent,
        create_backup: createBackup,
        expected_sha256: fileData.sha256 || undefined,
      });
      setOriginalContent(draftContent);
      setFileData((prev) =>
        prev
          ? {
              ...prev,
              content: draftContent,
              total_size_bytes: res.size_bytes,
              sha256: res.sha256 ?? prev.sha256,
              mod_time: res.mod_time ?? prev.mod_time,
            }
          : prev,
      );
      setLastBackupPath(res.backup_rel_path || null);
      toast.success(
        `Saved ${filePath}`,
        res.backup_rel_path
          ? `Backup created at ${res.backup_rel_path}`
          : `${formatBytes(res.size_bytes)} written atomically.`,
      );
      onSaved?.();
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  }, [appId, filePath, fileData, isReadOnly, saving, isDirty, draftContent, createBackup, toast, onSaved]);

  const handleRequestClose = useCallback(() => {
    if (saving) return;
    if (isDirty && !confirmDiscard) {
      setConfirmDiscard(true);
      return;
    }
    setConfirmDiscard(false);
    onClose();
  }, [saving, isDirty, confirmDiscard, onClose]);

  // Global keyboard shortcuts while editor modal is open: Ctrl+S / Cmd+S and Escape
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        void handleSave();
      } else if (e.key === 'Escape') {
        e.preventDefault();
        handleRequestClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, handleSave, handleRequestClose]);

  const handleDownloadBinary = async () => {
    if (!filePath) return;
    setDownloading(true);
    try {
      const { blob, filename } = await filesApi.downloadFile(appId, filePath);
      triggerBlobDownload(blob, filename);
      toast.success(`Downloading ${filename}`);
    } catch (err) {
      setError(err);
    } finally {
      setDownloading(false);
    }
  };

  if (!open || !filePath) return null;

  const displaySize = fileData?.total_size_bytes ?? entry?.size_bytes ?? 0;
  const displayPerms = entry?.mode_octal || '';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-2 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-label={`Code Editor: ${filePath}`}
    >
      <div
        className="hp-animate-fade fixed inset-0 bg-black/40 backdrop-blur-[2px] dark:bg-black/65"
        onClick={handleRequestClose}
        aria-hidden="true"
      />

      <div className="hp-animate-slide-up relative z-10 flex h-[88vh] w-full max-w-6xl flex-col overflow-hidden rounded-2xl border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] shadow-[var(--hp-shadow-overlay)]">
        {/* Top Header */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] px-4 py-3">
          <div className="flex min-w-0 flex-1 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]">
              <FileCode2 className="h-4 w-4" aria-hidden="true" />
            </div>

            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="truncate font-mono text-sm font-semibold text-[var(--hp-text-strong)]">
                  {filePath}
                </h2>
                {isDirty && (
                  <span
                    data-testid="editor-dirty-indicator"
                    className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/12 px-2 py-0.5 text-[11px] font-medium text-amber-400"
                  >
                    <span className="h-1.5 w-1.5 rounded-full bg-amber-500" aria-hidden="true" />
                    Unsaved
                  </span>
                )}
                {isReadOnly && !fileData?.is_binary && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-[11px] text-[var(--hp-text-secondary)]">
                    <Lock className="h-3 w-3" aria-hidden="true" />
                    Read-only
                  </span>
                )}
              </div>

              <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-[var(--hp-text-secondary)]">
                <span className="hp-num rounded border border-[var(--hp-border)] bg-[var(--hp-surface)] px-1.5 py-0.5 font-mono text-[var(--hp-text)]">
                  {formatBytes(displaySize)}
                </span>
                {displayPerms && (
                  <span
                    data-testid="editor-perms-badge"
                    className="hp-num rounded border border-[var(--hp-border)] bg-[var(--hp-surface)] px-1.5 py-0.5 font-mono text-[var(--hp-text)]"
                  >
                    {displayPerms}
                  </span>
                )}
                <span
                  data-testid="editor-language-badge"
                  className="rounded border border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] px-1.5 py-0.5 font-medium text-[var(--hp-accent-text)]"
                >
                  {lang.label}
                </span>
                {fileData?.mime_type && (
                  <span className="hidden font-mono text-[var(--hp-text-muted)] sm:inline">
                    {fileData.mime_type}
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Button
              variant="ghost"
              size="xs"
              onClick={() => void loadFile(filePath)}
              disabled={loading || saving}
              leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              title="Reload from disk"
            >
              Reload
            </Button>
            <button
              type="button"
              onClick={handleRequestClose}
              aria-label="Close editor"
              className="rounded-lg p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* Unsaved discard confirmation bar */}
        {confirmDiscard && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/30 bg-amber-500/10 px-4 py-2 text-xs text-amber-300">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-amber-500" aria-hidden="true" />
              <span>You have unsaved changes to this file. Discard them and close?</span>
            </div>
            <div className="flex items-center gap-2">
              <Button variant="secondary" size="xs" onClick={() => setConfirmDiscard(false)}>
                Keep Editing
              </Button>
              <Button
                variant="danger"
                size="xs"
                onClick={() => {
                  setConfirmDiscard(false);
                  onClose();
                }}
              >
                Discard &amp; Close
              </Button>
            </div>
          </div>
        )}

        {/* Secondary Action Toolbar (hidden when binary file refusal is shown) */}
        {!loading && fileData && !fileData.is_binary && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--hp-border)] bg-[var(--hp-surface)] px-4 py-2">
            {/* Edit / Diff Preview toggle */}
            <div className="flex flex-wrap items-center gap-2">
              <div
                className="inline-flex rounded-lg border border-[var(--hp-border)] bg-[var(--hp-subtle)] p-0.5"
                role="tablist"
                aria-label="Editor view mode"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={viewMode === 'edit'}
                  onClick={() => setViewMode('edit')}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                    viewMode === 'edit'
                      ? 'bg-[var(--hp-surface)] text-[var(--hp-text-strong)] shadow-[var(--hp-shadow-xs)]'
                      : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
                  }`}
                >
                  Editor
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={viewMode === 'diff'}
                  onClick={() => setViewMode('diff')}
                  className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                    viewMode === 'diff'
                      ? 'bg-[var(--hp-surface)] text-[var(--hp-text-strong)] shadow-[var(--hp-shadow-xs)]'
                      : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
                  }`}
                >
                  <GitCompareArrows className="h-3.5 w-3.5" aria-hidden="true" />
                  Diff Preview
                </button>
              </div>

              {viewMode === 'diff' && (
                <div className="inline-flex rounded-lg border border-[var(--hp-border)] bg-[var(--hp-subtle)] p-0.5">
                  <button
                    type="button"
                    onClick={() => setDiffLayout('unified')}
                    className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium ${
                      diffLayout === 'unified'
                        ? 'bg-[var(--hp-surface)] text-[var(--hp-accent-text)] shadow-[var(--hp-shadow-xs)]'
                        : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
                    }`}
                  >
                    <Rows2 className="h-3 w-3" aria-hidden="true" />
                    Unified
                  </button>
                  <button
                    type="button"
                    onClick={() => setDiffLayout('split')}
                    className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium ${
                      diffLayout === 'split'
                        ? 'bg-[var(--hp-surface)] text-[var(--hp-accent-text)] shadow-[var(--hp-shadow-xs)]'
                        : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
                    }`}
                  >
                    <Columns2 className="h-3 w-3" aria-hidden="true" />
                    Side-by-Side
                  </button>
                </div>
              )}

              {viewMode === 'diff' && (
                <div className="hp-num flex items-center gap-2 font-mono text-xs">
                  <span className="text-emerald-500">+{diffResult.additions}</span>
                  <span className="text-rose-500">-{diffResult.deletions}</span>
                </div>
              )}
            </div>

            {/* Backup toggle + Save */}
            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-[var(--hp-text)]">
                <input
                  type="checkbox"
                  checked={createBackup}
                  onChange={(e) => setCreateBackup(e.target.checked)}
                  disabled={isReadOnly || saving}
                  className="h-3.5 w-3.5 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)] focus:ring-2 focus:ring-[var(--hp-ring)]"
                />
                <span>
                  Create <code className="font-mono text-[var(--hp-text-strong)]">.bak</code> backup
                </span>
              </label>

              <Button
                variant="primary"
                size="xs"
                loading={saving}
                disabled={!isDirty || isReadOnly}
                onClick={() => void handleSave()}
                leftIcon={<Save className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Save Changes
                <kbd className="ml-1 hidden rounded bg-white/15 px-1 py-0.5 font-mono text-[10px] sm:inline">
                  Ctrl+S
                </kbd>
              </Button>
            </div>
          </div>
        )}

        {/* Error banner & Truncated warning */}
        {error ? (
          <div className="border-b border-[var(--hp-border)] px-4 py-2.5">
            <ErrorBanner error={error} onDismiss={() => setError(null)} />
          </div>
        ) : null}

        {fileData?.truncated && !fileData.is_binary && (
          <div className="flex items-center gap-2 border-b border-amber-500/30 bg-amber-500/10 px-4 py-2 text-xs text-amber-300">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-500" aria-hidden="true" />
            <span>
              This file exceeds the 16 MiB inline editor limit ({formatBytes(fileData.total_size_bytes)}).
              Showing a truncated read-only preview to prevent accidental data loss.
            </span>
          </div>
        )}

        {/* Main Content Surface */}
        <div className="relative min-h-0 flex-1 overflow-hidden">
          {loading ? (
            <div className="space-y-3 p-6">
              <div className="flex items-center gap-2 text-xs text-[var(--hp-text-secondary)]">
                <Loader2
                  className="h-4 w-4 animate-spin text-[var(--hp-accent)]"
                  aria-hidden="true"
                />
                <span>Loading file contents…</span>
              </div>
              <Skeleton className="h-4 w-3/4" />
              <Skeleton className="h-4 w-full" />
              <Skeleton className="h-4 w-5/6" />
              <Skeleton className="h-4 w-2/3" />
            </div>
          ) : fileData?.is_binary ? (
            /* Binary File Refusal Guard */
            <div
              data-testid="binary-file-guard"
              className="flex h-full flex-col items-center justify-center p-8 text-center"
            >
              <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-amber-500/30 bg-amber-500/10 text-amber-500">
                <FileWarning className="h-7 w-7" aria-hidden="true" />
              </div>
              <h3 className="text-base font-semibold text-[var(--hp-text-strong)]">
                Binary File Cannot Be Edited Inline
              </h3>
              <p className="mt-1.5 max-w-md text-xs text-[var(--hp-text-secondary)]">
                <code className="font-mono text-[var(--hp-text-strong)]">{filePath}</code> was
                detected as non-UTF-8 binary data (
                {fileData.mime_type || 'application/octet-stream'},{' '}
                {formatBytes(fileData.total_size_bytes)}). Inline editing is disabled to prevent
                file corruption.
              </p>

              {fileData.sha256 && (
                <div className="mt-5 w-full max-w-md text-left">
                  <CopyField value={fileData.sha256} label="SHA-256 Checksum" />
                </div>
              )}

              <div className="mt-5 flex items-center gap-2">
                <Button
                  variant="primary"
                  size="sm"
                  loading={downloading}
                  onClick={() => void handleDownloadBinary()}
                  leftIcon={<Download className="h-4 w-4" aria-hidden="true" />}
                >
                  Download File
                </Button>
                <Button variant="secondary" size="sm" onClick={onClose}>
                  Close
                </Button>
              </div>
            </div>
          ) : fileData ? (
            viewMode === 'edit' ? (
              <Suspense
                fallback={
                  <div className="flex h-full flex-col items-center justify-center gap-2 text-xs text-[var(--hp-text-secondary)]">
                    <Loader2
                      className="h-5 w-5 animate-spin text-[var(--hp-accent)]"
                      aria-hidden="true"
                    />
                    <span>Loading CodeMirror 6 editor…</span>
                  </div>
                }
              >
                <LazyCodeEditor
                  value={draftContent}
                  languageId={lang.id}
                  theme={theme}
                  readOnly={isReadOnly}
                  onChange={setDraftContent}
                  onSaveShortcut={() => void handleSave()}
                />
              </Suspense>
            ) : (
              /* Diff Preview Surface */
              <div
                data-testid="editor-diff-preview"
                className="h-full overflow-auto bg-[var(--hp-elevated)] font-mono text-xs"
              >
                {!isDirty ? (
                  <div className="flex h-full flex-col items-center justify-center p-8 text-center text-[var(--hp-text-secondary)]">
                    <GitCompareArrows
                      className="mb-2 h-6 w-6 text-[var(--hp-text-muted)]"
                      aria-hidden="true"
                    />
                    <p className="text-sm font-medium text-[var(--hp-text-strong)]">
                      No unsaved changes
                    </p>
                    <p className="mt-1 text-xs">
                      Modify the file in Editor mode to preview line-by-line diffs before saving.
                    </p>
                  </div>
                ) : diffLayout === 'unified' ? (
                  <table className="w-full border-collapse">
                    <tbody>
                      {diffResult.lines.map((line, idx) => {
                        const rowCls =
                          line.type === 'added'
                            ? 'bg-emerald-500/12 text-emerald-300'
                            : line.type === 'removed'
                              ? 'bg-rose-500/12 text-rose-300'
                              : 'text-[var(--hp-text)]';
                        const sign =
                          line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' ';
                        return (
                          <tr key={idx} className={rowCls}>
                            <td className="hp-num w-12 select-none border-r border-[var(--hp-border)] px-2 py-0.5 text-right text-[var(--hp-text-muted)]">
                              {line.oldLineNo ?? ''}
                            </td>
                            <td className="hp-num w-12 select-none border-r border-[var(--hp-border)] px-2 py-0.5 text-right text-[var(--hp-text-muted)]">
                              {line.newLineNo ?? ''}
                            </td>
                            <td className="w-6 select-none px-1.5 py-0.5 text-center font-bold">
                              {sign}
                            </td>
                            <td className="whitespace-pre px-2 py-0.5">{line.text}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                ) : (
                  <table className="w-full table-fixed border-collapse">
                    <thead>
                      <tr className="sticky top-0 border-b border-[var(--hp-border)] bg-[var(--hp-surface)] text-[11px] uppercase tracking-wider text-[var(--hp-text-secondary)]">
                        <th className="w-12 px-2 py-1.5 text-right">Old</th>
                        <th className="w-1/2 border-r border-[var(--hp-border)] px-2 py-1.5 text-left">
                          Original
                        </th>
                        <th className="w-12 px-2 py-1.5 text-right">New</th>
                        <th className="w-1/2 px-2 py-1.5 text-left">Edited</th>
                      </tr>
                    </thead>
                    <tbody>
                      {splitRows.map((row, idx) => (
                        <tr key={idx} className="border-b border-[var(--hp-border)]">
                          <td
                            className={`hp-num select-none px-2 py-0.5 text-right text-[var(--hp-text-muted)] ${
                              row.left?.type === 'removed' ? 'bg-rose-500/12' : ''
                            }`}
                          >
                            {row.left?.oldLineNo ?? ''}
                          </td>
                          <td
                            className={`overflow-x-auto whitespace-pre border-r border-[var(--hp-border)] px-2 py-0.5 ${
                              row.left?.type === 'removed'
                                ? 'bg-rose-500/12 text-rose-300'
                                : 'text-[var(--hp-text)]'
                            }`}
                          >
                            {row.left?.text ?? ''}
                          </td>
                          <td
                            className={`hp-num select-none px-2 py-0.5 text-right text-[var(--hp-text-muted)] ${
                              row.right?.type === 'added' ? 'bg-emerald-500/12' : ''
                            }`}
                          >
                            {row.right?.newLineNo ?? ''}
                          </td>
                          <td
                            className={`overflow-x-auto whitespace-pre px-2 py-0.5 ${
                              row.right?.type === 'added'
                                ? 'bg-emerald-500/12 text-emerald-300'
                                : 'text-[var(--hp-text)]'
                            }`}
                          >
                            {row.right?.text ?? ''}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )
          ) : (
            <div className="flex h-full items-center justify-center p-6 text-xs text-[var(--hp-text-secondary)]">
              Unable to load file content.
            </div>
          )}
        </div>

        {/* Bottom Status Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--hp-border)] bg-[var(--hp-elevated)] px-4 py-2 text-[11px] text-[var(--hp-text-secondary)]">
          <div className="hp-num flex flex-wrap items-center gap-3 font-mono">
            <span>Encoding: {fileData?.encoding?.toUpperCase() || 'UTF-8'}</span>
            <span>Lines: {lineCount}</span>
            <span>Chars: {draftContent.length}</span>
            {fileData?.sha256 && (
              <span title={fileData.sha256}>SHA-256: {fileData.sha256.slice(0, 12)}…</span>
            )}
          </div>

          <div className="flex items-center gap-3">
            {lastBackupPath && (
              <span className="font-mono text-emerald-400">Backup: {lastBackupPath}</span>
            )}
            <span>Theme: {theme === 'dark' ? 'Soft Slate Dark' : 'Calm Light'}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
