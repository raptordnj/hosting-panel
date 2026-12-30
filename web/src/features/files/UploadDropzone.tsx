import { useRef, useState, type ChangeEvent, type DragEvent } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  FileUp,
  Loader2,
  Trash2,
  Upload,
} from 'lucide-react';
import { Button, Drawer, useToast } from '../../components/ui';
import { ApiError } from '../../lib/api';
import { filesApi, MAX_UPLOAD_BYTES } from './filesApi';
import { formatBytes } from './fileUtils';

export interface UploadDropzoneProps {
  open: boolean;
  appId: string;
  currentPath: string;
  onClose: () => void;
  onUploaded: () => void;
}

type UploadItemStatus = 'queued' | 'uploading' | 'done' | 'error';

interface UploadQueueItem {
  id: string;
  file: File;
  status: UploadItemStatus;
  progress: number;
  error?: string;
}

export function UploadDropzone({
  open,
  appId,
  currentPath,
  onClose,
  onUploaded,
}: UploadDropzoneProps) {
  const toast = useToast();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const idSeqRef = useRef(1);

  const [queue, setQueue] = useState<UploadQueueItem[]>([]);
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [mode, setMode] = useState('');

  const addFiles = (files: FileList | File[]) => {
    const incoming = Array.from(files);
    if (incoming.length === 0) return;

    const additions: UploadQueueItem[] = incoming.map((file) => {
      const tooLarge = file.size > MAX_UPLOAD_BYTES;
      return {
        id: `up-${idSeqRef.current++}`,
        file,
        status: tooLarge ? 'error' : 'queued',
        progress: 0,
        error: tooLarge
          ? `Exceeds maximum 64 MiB upload limit (${formatBytes(file.size)})`
          : undefined,
      };
    });
    setQueue((prev) => [...prev, ...additions]);
  };

  const handleFileInput = (e: ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) {
      addFiles(e.target.files);
      e.target.value = '';
    }
  };

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!dragging) setDragging(true);
  };

  const handleDragLeave = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragging(false);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragging(false);
    if (e.dataTransfer?.files && e.dataTransfer.files.length > 0) {
      addFiles(e.dataTransfer.files);
    }
  };

  const removeItem = (id: string) => {
    setQueue((prev) => prev.filter((item) => item.id !== id));
  };

  const clearCompleted = () => {
    setQueue((prev) => prev.filter((item) => item.status !== 'done'));
  };

  const startUploads = async () => {
    const pending = queue.filter((item) => item.status === 'queued' || item.status === 'error');
    const validPending = pending.filter((item) => item.file.size <= MAX_UPLOAD_BYTES);
    if (validPending.length === 0) return;

    setUploading(true);
    let succeeded = 0;
    let failed = 0;

    for (const item of validPending) {
      setQueue((prev) =>
        prev.map((q) =>
          q.id === item.id ? { ...q, status: 'uploading', progress: 25, error: undefined } : q,
        ),
      );

      // Smooth visual progress tick while waiting on network response
      const progressTimer = setInterval(() => {
        setQueue((prev) =>
          prev.map((q) =>
            q.id === item.id && q.status === 'uploading' && q.progress < 90
              ? { ...q, progress: Math.min(90, q.progress + 15) }
              : q,
          ),
        );
      }, 180);

      try {
        await filesApi.uploadFile(appId, {
          path: currentPath,
          file: item.file,
          mode: mode || undefined,
        });
        clearInterval(progressTimer);
        succeeded++;
        setQueue((prev) =>
          prev.map((q) => (q.id === item.id ? { ...q, status: 'done', progress: 100 } : q)),
        );
      } catch (err) {
        clearInterval(progressTimer);
        failed++;
        const msg =
          err instanceof ApiError
            ? err.detail || err.title
            : err instanceof Error
              ? err.message
              : 'Upload failed';
        setQueue((prev) =>
          prev.map((q) =>
            q.id === item.id ? { ...q, status: 'error', progress: 0, error: msg } : q,
          ),
        );
      }
    }

    setUploading(false);

    if (succeeded > 0) {
      toast.success(
        `Uploaded ${succeeded} file${succeeded === 1 ? '' : 's'}`,
        `Saved to /${currentPath || ''}`,
      );
      onUploaded();
    }
    if (failed > 0) {
      toast.error(
        `${failed} upload${failed === 1 ? '' : 's'} failed`,
        'Review individual file errors in the upload drawer.',
      );
    }
  };

  const pendingCount = queue.filter(
    (q) => (q.status === 'queued' || q.status === 'error') && q.file.size <= MAX_UPLOAD_BYTES,
  ).length;
  const doneCount = queue.filter((q) => q.status === 'done').length;
  const totalBytes = queue.reduce((sum, item) => sum + item.file.size, 0);

  return (
    <Drawer
      open={open}
      onClose={() => {
        if (!uploading) onClose();
      }}
      title="Upload Files"
      description={`Destination: /${currentPath || ''} · Max 64 MiB per file`}
      widthClassName="max-w-lg"
      footer={
        <>
          {doneCount > 0 && (
            <Button variant="ghost" size="sm" onClick={clearCompleted} disabled={uploading}>
              Clear Completed
            </Button>
          )}
          <Button variant="secondary" size="sm" onClick={onClose} disabled={uploading}>
            Close
          </Button>
          <Button
            variant="primary"
            size="sm"
            onClick={() => void startUploads()}
            loading={uploading}
            disabled={pendingCount === 0}
            leftIcon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Upload{pendingCount > 0 ? ` (${pendingCount})` : ''}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {/* Destination & optional mode */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-3.5 py-2.5 text-xs">
          <div className="min-w-0">
            <div className="text-[11px] font-medium uppercase tracking-wider text-[var(--hp-text-secondary)]">
              Target Directory
            </div>
            <div className="truncate font-mono text-[var(--hp-text-strong)]">
              /{currentPath || ''}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <label
              htmlFor="upload-mode-select"
              className="text-[11px] text-[var(--hp-text-secondary)]"
            >
              Mode
            </label>
            <select
              id="upload-mode-select"
              value={mode}
              onChange={(e) => setMode(e.target.value)}
              disabled={uploading}
              className="rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2 py-1 font-mono text-xs text-[var(--hp-text-strong)] outline-none focus:border-[var(--hp-accent)]"
            >
              <option value="">Default</option>
              <option value="0644">0644</option>
              <option value="0640">0640</option>
              <option value="0600">0600</option>
              <option value="0755">0755</option>
            </select>
          </div>
        </div>

        {/* Drag & Drop Zone */}
        <div
          role="region"
          aria-label="File upload dropzone"
          onDragEnter={handleDragOver}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          className={`flex flex-col items-center justify-center rounded-2xl border-2 border-dashed px-6 py-8 text-center transition-colors ${
            dragging
              ? 'border-[var(--hp-accent)] bg-[var(--hp-accent-soft)]'
              : 'border-[var(--hp-border-strong)] bg-[var(--hp-elevated)] hover:border-[var(--hp-accent-border)]'
          }`}
        >
          <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] text-[var(--hp-accent-text)] shadow-[var(--hp-shadow-xs)]">
            <FileUp className="h-5 w-5" aria-hidden="true" />
          </div>
          <p className="text-sm font-medium text-[var(--hp-text-strong)]">
            Drag and drop files here to upload
          </p>
          <p className="mt-1 text-xs text-[var(--hp-text-secondary)]">
            Multi-file atomic writes inside app jail · Up to 64 MiB per file
          </p>
          <input
            ref={inputRef}
            type="file"
            multiple
            aria-label="Select files to upload"
            onChange={handleFileInput}
            className="sr-only"
          />
          <Button
            variant="secondary"
            size="sm"
            className="mt-4"
            disabled={uploading}
            onClick={() => inputRef.current?.click()}
          >
            Browse Files
          </Button>
        </div>

        {/* Queue list with per-file progress bars */}
        {queue.length > 0 && (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between text-xs text-[var(--hp-text-secondary)]">
              <span>
                Queue ({queue.length} file{queue.length === 1 ? '' : 's'})
              </span>
              <span className="hp-num font-mono">{formatBytes(totalBytes)} total</span>
            </div>

            <ul className="space-y-2">
              {queue.map((item) => (
                <li
                  key={item.id}
                  className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        {item.status === 'done' && (
                          <CheckCircle2
                            className="h-4 w-4 shrink-0 text-emerald-500"
                            aria-hidden="true"
                          />
                        )}
                        {item.status === 'uploading' && (
                          <Loader2
                            className="h-4 w-4 shrink-0 animate-spin text-[var(--hp-accent)]"
                            aria-hidden="true"
                          />
                        )}
                        {item.status === 'error' && (
                          <AlertCircle
                            className="h-4 w-4 shrink-0 text-rose-500"
                            aria-hidden="true"
                          />
                        )}
                        <span className="truncate font-mono text-xs font-medium text-[var(--hp-text-strong)]">
                          {item.file.name}
                        </span>
                      </div>
                      <div className="mt-0.5 flex items-center gap-2 text-[11px] text-[var(--hp-text-secondary)]">
                        <span className="hp-num font-mono">{formatBytes(item.file.size)}</span>
                        <span>·</span>
                        <span className="capitalize">
                          {item.status === 'uploading'
                            ? `Uploading ${item.progress}%`
                            : item.status === 'done'
                              ? 'Uploaded'
                              : item.status === 'error'
                                ? 'Failed'
                                : 'Queued'}
                        </span>
                      </div>
                    </div>

                    {item.status !== 'uploading' && (
                      <button
                        type="button"
                        onClick={() => removeItem(item.id)}
                        aria-label={`Remove ${item.file.name}`}
                        className="rounded p-1 text-[var(--hp-text-muted)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    )}
                  </div>

                  {/* Per-file progress bar */}
                  <div
                    role="progressbar"
                    aria-label={`${item.file.name} upload progress`}
                    aria-valuenow={item.progress}
                    aria-valuemin={0}
                    aria-valuemax={100}
                    className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[var(--hp-subtle)]"
                  >
                    <div
                      className={`h-full rounded-full transition-all duration-200 ${
                        item.status === 'done'
                          ? 'bg-emerald-500'
                          : item.status === 'error'
                            ? 'bg-rose-500'
                            : 'bg-[var(--hp-accent)]'
                      }`}
                      style={{ width: `${item.progress}%` }}
                    />
                  </div>

                  {item.error && (
                    <p className="mt-1.5 text-[11px] text-rose-400">{item.error}</p>
                  )}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </Drawer>
  );
}
