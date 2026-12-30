import { useEffect, useState, type FormEvent } from 'react';
import {
  Archive,
  Copy,
  FilePlus2,
  FolderInput,
  FolderOutput,
  FolderPlus,
  Pencil,
  Trash2,
} from 'lucide-react';
import { Button, Modal, useToast } from '../../components/ui';
import { ErrorBanner } from '../../components/ErrorBanner';
import { filesApi, type ArchiveFormat, type FileEntry } from './filesApi';
import {
  baseName,
  joinRelPath,
  normalizeRelPath,
  parentRelPath,
  parseOctalMode,
  validateEntryName,
} from './fileUtils';

// ============================================================================
// 1. Create File / Folder Modal
// ============================================================================

export interface CreateEntryModalProps {
  open: boolean;
  appId: string;
  currentPath: string;
  isDir: boolean;
  onClose: () => void;
  onCreated: (created: FileEntry) => void;
}

export function CreateEntryModal({
  open,
  appId,
  currentPath,
  isDir,
  onClose,
  onCreated,
}: CreateEntryModalProps) {
  const toast = useToast();
  const [name, setName] = useState('');
  const [mode, setMode] = useState(isDir ? '0755' : '0644');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open) return;
    setName('');
    setMode(isDir ? '0755' : '0644');
    setError(null);
  }, [open, isDir]);

  const nameError = name ? validateEntryName(name) : null;
  const modeCheck = mode.trim() ? parseOctalMode(mode) : { valid: true, mode: 0, octal: '' };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const errMsg = validateEntryName(name);
    if (errMsg) {
      setError(errMsg);
      return;
    }
    if (!modeCheck.valid) {
      setError(modeCheck.error);
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const targetPath = joinRelPath(currentPath, name.trim());
      const created = await filesApi.createEntry(appId, {
        path: targetPath,
        is_dir: isDir,
        mode: mode.trim() ? modeCheck.octal : undefined,
      });
      toast.success(
        isDir ? `Folder "${name.trim()}" created` : `File "${name.trim()}" created`,
        `/${targetPath}`,
      );
      onCreated(created);
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={isDir ? 'New Folder' : 'New File'}
      description={`Create inside /${currentPath || ''}`}
      maxWidthClassName="max-w-md"
      footer={
        <>
          <Button variant="ghost" size="sm" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            variant="primary"
            size="sm"
            type="submit"
            form="create-entry-form"
            loading={submitting}
            disabled={!name.trim() || Boolean(nameError) || !modeCheck.valid}
            leftIcon={
              isDir ? (
                <FolderPlus className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <FilePlus2 className="h-3.5 w-3.5" aria-hidden="true" />
              )
            }
          >
            Create {isDir ? 'Folder' : 'File'}
          </Button>
        </>
      }
    >
      <form id="create-entry-form" onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
        {error ? <ErrorBanner error={error} onDismiss={() => setError(null)} /> : null}

        <div>
          <label htmlFor="create-entry-name" className="block text-xs font-medium text-slate-300">
            {isDir ? 'Folder Name' : 'File Name'}
          </label>
          <input
            id="create-entry-name"
            type="text"
            autoFocus
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              setError(null);
            }}
            placeholder={isDir ? 'e.g. uploads' : 'e.g. config.php'}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-500/30"
          />
          {nameError && <p className="mt-1 text-xs text-rose-400">{nameError}</p>}
        </div>

        <div>
          <label htmlFor="create-entry-mode" className="block text-xs font-medium text-slate-300">
            Permissions (octal, optional)
          </label>
          <input
            id="create-entry-mode"
            type="text"
            maxLength={4}
            value={mode}
            onChange={(e) => setMode(e.target.value)}
            placeholder={isDir ? '0755' : '0644'}
            className="hp-num mt-1.5 w-32 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-500/30"
          />
          {!modeCheck.valid && modeCheck.error && (
            <p className="mt-1 text-xs text-rose-400">{modeCheck.error}</p>
          )}
        </div>
      </form>
    </Modal>
  );
}

// ============================================================================
// 2. Rename Entry Modal
// ============================================================================

export interface RenameModalProps {
  open: boolean;
  appId: string;
  entry: FileEntry | null;
  onClose: () => void;
  onRenamed: () => void;
}

export function RenameModal({ open, appId, entry, onClose, onRenamed }: RenameModalProps) {
  const toast = useToast();
  const [nextName, setNextName] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open || !entry) return;
    setNextName(entry.name);
    setError(null);
  }, [open, entry]);

  const nameError = nextName ? validateEntryName(nextName) : null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!entry) return;
    const errMsg = validateEntryName(nextName);
    if (errMsg) {
      setError(errMsg);
      return;
    }
    const trimmed = nextName.trim();
    if (trimmed === entry.name) {
      onClose();
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const parent = parentRelPath(entry.rel_path);
      const dst = joinRelPath(parent, trimmed);
      await filesApi.moveEntry(appId, {
        src: entry.rel_path,
        dst,
        overwrite: false,
      });
      toast.success(`Renamed to "${trimmed}"`, `/${dst}`);
      onRenamed();
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open && Boolean(entry)}
      onClose={onClose}
      title="Rename Item"
      description={entry ? `Rename /${entry.rel_path}` : undefined}
      maxWidthClassName="max-w-md"
      footer={
        <>
          <Button variant="ghost" size="sm" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            variant="primary"
            size="sm"
            type="submit"
            form="rename-entry-form"
            loading={submitting}
            disabled={!nextName.trim() || Boolean(nameError)}
            leftIcon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Rename
          </Button>
        </>
      }
    >
      <form id="rename-entry-form" onSubmit={(e) => void handleSubmit(e)} className="space-y-3">
        {error ? <ErrorBanner error={error} onDismiss={() => setError(null)} /> : null}
        <div>
          <label htmlFor="rename-entry-input" className="block text-xs font-medium text-slate-300">
            New Name
          </label>
          <input
            id="rename-entry-input"
            type="text"
            autoFocus
            value={nextName}
            onChange={(e) => {
              setNextName(e.target.value);
              setError(null);
            }}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-500/30"
          />
          {nameError && <p className="mt-1 text-xs text-rose-400">{nameError}</p>}
        </div>
      </form>
    </Modal>
  );
}

// ============================================================================
// 3. Copy / Move Modal
// ============================================================================

export interface CopyMoveModalProps {
  open: boolean;
  mode: 'copy' | 'move';
  appId: string;
  entry: FileEntry | null;
  onClose: () => void;
  onSuccess: () => void;
}

export function CopyMoveModal({
  open,
  mode,
  appId,
  entry,
  onClose,
  onSuccess,
}: CopyMoveModalProps) {
  const toast = useToast();
  const [destination, setDestination] = useState('');
  const [overwrite, setOverwrite] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open || !entry) return;
    const parent = parentRelPath(entry.rel_path);
    const defaultDst =
      mode === 'copy'
        ? joinRelPath(parent, `${entry.name}.copy`)
        : entry.rel_path;
    setDestination(defaultDst);
    setOverwrite(false);
    setError(null);
  }, [open, entry, mode]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!entry) return;
    const cleanDst = normalizeRelPath(destination);
    if (!cleanDst) {
      setError('Destination relative path is required.');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      if (mode === 'copy') {
        const res = await filesApi.copyEntry(appId, {
          src: entry.rel_path,
          dst: cleanDst,
        });
        toast.success(
          `Copied to /${cleanDst}`,
          `${res.files_copied} file${res.files_copied === 1 ? '' : 's'} copied.`,
        );
      } else {
        await filesApi.moveEntry(appId, {
          src: entry.rel_path,
          dst: cleanDst,
          overwrite,
        });
        toast.success(`Moved to /${cleanDst}`);
      }
      onSuccess();
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open && Boolean(entry)}
      onClose={onClose}
      title={mode === 'copy' ? 'Copy Item' : 'Move Item'}
      description={entry ? `Source: /${entry.rel_path}` : undefined}
      maxWidthClassName="max-w-md"
      footer={
        <>
          <Button variant="ghost" size="sm" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            variant="primary"
            size="sm"
            type="submit"
            form="copy-move-form"
            loading={submitting}
            disabled={!destination.trim()}
            leftIcon={
              mode === 'copy' ? (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <FolderInput className="h-3.5 w-3.5" aria-hidden="true" />
              )
            }
          >
            {mode === 'copy' ? 'Copy' : 'Move'}
          </Button>
        </>
      }
    >
      <form id="copy-move-form" onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
        {error ? <ErrorBanner error={error} onDismiss={() => setError(null)} /> : null}

        <div>
          <label
            htmlFor="copy-move-dst"
            className="block text-xs font-medium text-slate-300"
          >
            Destination Relative Path
          </label>
          <input
            id="copy-move-dst"
            type="text"
            autoFocus
            value={destination}
            onChange={(e) => {
              setDestination(e.target.value);
              setError(null);
            }}
            placeholder="e.g. shared/backup.json"
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-500/30"
          />
          <p className="mt-1 text-[11px] text-slate-400">
            Path is resolved strictly relative to the application jail root.
          </p>
        </div>

        {mode === 'move' && (
          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={overwrite}
              onChange={(e) => setOverwrite(e.target.checked)}
              className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500 focus:ring-2 focus:ring-sky-500/40"
            />
            <span>Overwrite destination if it already exists</span>
          </label>
        )}
      </form>
    </Modal>
  );
}

// ============================================================================
// 4. Delete Confirmation Modal (Move to Trash vs Permanent)
// ============================================================================

export interface DeleteConfirmModalProps {
  open: boolean;
  appId: string;
  entries: FileEntry[];
  onClose: () => void;
  onDeleted: () => void;
}

export function DeleteConfirmModal({
  open,
  appId,
  entries,
  onClose,
  onDeleted,
}: DeleteConfirmModalProps) {
  const toast = useToast();
  const [permanent, setPermanent] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open) return;
    setPermanent(false);
    setError(null);
  }, [open]);

  const handleConfirm = async (e: FormEvent) => {
    e.preventDefault();
    if (entries.length === 0) return;

    setSubmitting(true);
    setError(null);
    try {
      const res = await filesApi.deleteEntries(appId, {
        paths: entries.map((item) => item.rel_path),
        permanent,
      });
      toast.success(
        permanent
          ? `Permanently deleted ${res.deleted_count} item${res.deleted_count === 1 ? '' : 's'}`
          : `Moved ${res.deleted_count} item${res.deleted_count === 1 ? '' : 's'} to Trash`,
      );
      onDeleted();
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open && entries.length > 0}
      onClose={onClose}
      title={permanent ? 'Permanently Delete Items' : 'Move Items to Trash'}
      description={`${entries.length} item${entries.length === 1 ? '' : 's'} selected`}
      maxWidthClassName="max-w-md"
      footer={
        <>
          <Button variant="ghost" size="sm" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            variant="danger"
            size="sm"
            type="submit"
            form="delete-entries-form"
            loading={submitting}
            leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            {permanent ? 'Delete Permanently' : 'Move to Trash'}
          </Button>
        </>
      }
    >
      <form id="delete-entries-form" onSubmit={(e) => void handleConfirm(e)} className="space-y-4">
        {error ? <ErrorBanner error={error} onDismiss={() => setError(null)} /> : null}

        <div className="max-h-36 overflow-y-auto rounded-xl border border-slate-800 bg-slate-950/70 p-2.5">
          <ul className="space-y-1 font-mono text-xs text-slate-200">
            {entries.map((item) => (
              <li key={item.rel_path} className="truncate">
                /{item.rel_path}
                {item.is_dir ? '/' : ''}
              </li>
            ))}
          </ul>
        </div>

        <div className="space-y-2">
          <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-slate-800 bg-slate-950/50 p-3">
            <input
              type="radio"
              name="delete-mode"
              checked={!permanent}
              onChange={() => setPermanent(false)}
              className="mt-0.5 text-sky-500"
            />
            <div>
              <div className="text-xs font-semibold text-slate-100">Move to Trash (Safe)</div>
              <p className="text-[11px] text-slate-400">
                Moves selected files into the app&apos;s isolated trash directory so they can be
                recovered if needed.
              </p>
            </div>
          </label>

          <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-rose-500/35 bg-rose-950/20 p-3">
            <input
              type="radio"
              name="delete-mode"
              checked={permanent}
              onChange={() => setPermanent(true)}
              className="mt-0.5 text-rose-500"
            />
            <div>
              <div className="text-xs font-semibold text-rose-200">
                Permanent Delete (Irreversible)
              </div>
              <p className="text-[11px] text-rose-200/80">
                Immediately unlinks files and subdirectories from disk without trash retention.
              </p>
            </div>
          </label>
        </div>
      </form>
    </Modal>
  );
}

// ============================================================================
// 5. Compress Modal (.tar.gz / .zip)
// ============================================================================

export interface CompressModalProps {
  open: boolean;
  appId: string;
  currentPath: string;
  entries: FileEntry[];
  onClose: () => void;
  onCompressed: () => void;
}

export function CompressModal({
  open,
  appId,
  currentPath,
  entries,
  onClose,
  onCompressed,
}: CompressModalProps) {
  const toast = useToast();
  const [format, setFormat] = useState<ArchiveFormat>('tar.gz');
  const [archiveName, setArchiveName] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open) return;
    const base =
      entries.length === 1 ? entries[0].name.replace(/\.[^.]+$/, '') || entries[0].name : 'archive';
    setFormat('tar.gz');
    setArchiveName(`${base}.tar.gz`);
    setError(null);
  }, [open, entries]);

  const handleFormatChange = (nextFmt: ArchiveFormat) => {
    setFormat(nextFmt);
    setArchiveName((prev) => {
      const stripped = prev.replace(/\.(tar\.gz|tgz|zip)$/i, '') || 'archive';
      return `${stripped}.${nextFmt}`;
    });
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (entries.length === 0) return;
    const trimmed = archiveName.trim();
    if (!trimmed) {
      setError('Archive filename is required.');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const dst = trimmed.includes('/')
        ? normalizeRelPath(trimmed)
        : joinRelPath(currentPath, trimmed);
      const res = await filesApi.compressEntries(appId, {
        paths: entries.map((item) => item.rel_path),
        destination: dst,
        format,
      });
      toast.success(
        `Created archive ${baseName(res.archive_path)}`,
        `${res.entry_count} entries packed into /${res.archive_path}`,
      );
      onCompressed();
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open && entries.length > 0}
      onClose={onClose}
      title="Compress Items"
      description={`Pack ${entries.length} item${entries.length === 1 ? '' : 's'} into an archive`}
      maxWidthClassName="max-w-md"
      footer={
        <>
          <Button variant="ghost" size="sm" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            variant="primary"
            size="sm"
            type="submit"
            form="compress-entries-form"
            loading={submitting}
            disabled={!archiveName.trim()}
            leftIcon={<Archive className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Create Archive
          </Button>
        </>
      }
    >
      <form id="compress-entries-form" onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
        {error ? <ErrorBanner error={error} onDismiss={() => setError(null)} /> : null}

        <div>
          <span className="block text-xs font-medium text-slate-300">Archive Format</span>
          <div className="mt-1.5 grid grid-cols-2 gap-2">
            {(['tar.gz', 'zip'] as const).map((fmt) => (
              <button
                key={fmt}
                type="button"
                onClick={() => handleFormatChange(fmt)}
                className={`rounded-lg border px-3 py-2 font-mono text-xs font-medium transition-colors ${
                  format === fmt
                    ? 'border-sky-500/60 bg-sky-500/15 text-sky-300'
                    : 'border-slate-800 bg-slate-950/60 text-slate-300 hover:border-slate-700'
                }`}
              >
                .{fmt}
              </button>
            ))}
          </div>
        </div>

        <div>
          <label htmlFor="compress-dst-input" className="block text-xs font-medium text-slate-300">
            Archive Filename
          </label>
          <input
            id="compress-dst-input"
            type="text"
            value={archiveName}
            onChange={(e) => {
              setArchiveName(e.target.value);
              setError(null);
            }}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-500/30"
          />
        </div>
      </form>
    </Modal>
  );
}

// ============================================================================
// 6. Extract Archive Modal
// ============================================================================

export interface ExtractModalProps {
  open: boolean;
  appId: string;
  currentPath: string;
  archiveEntry: FileEntry | null;
  onClose: () => void;
  onExtracted: () => void;
}

export function ExtractModal({
  open,
  appId,
  currentPath,
  archiveEntry,
  onClose,
  onExtracted,
}: ExtractModalProps) {
  const toast = useToast();
  const [destination, setDestination] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open) return;
    setDestination(currentPath);
    setError(null);
  }, [open, currentPath]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!archiveEntry) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await filesApi.extractArchive(appId, {
        archive_path: archiveEntry.rel_path,
        destination: normalizeRelPath(destination),
      });
      toast.success(
        `Extracted ${res.extracted_count} item${res.extracted_count === 1 ? '' : 's'}`,
        `Unpacked into /${res.destination || ''}`,
      );
      onExtracted();
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open && Boolean(archiveEntry)}
      onClose={onClose}
      title="Extract Archive"
      description={archiveEntry ? `Archive: /${archiveEntry.rel_path}` : undefined}
      maxWidthClassName="max-w-md"
      footer={
        <>
          <Button variant="ghost" size="sm" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            variant="primary"
            size="sm"
            type="submit"
            form="extract-archive-form"
            loading={submitting}
            leftIcon={<FolderOutput className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Extract Here
          </Button>
        </>
      }
    >
      <form id="extract-archive-form" onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
        {error ? <ErrorBanner error={error} onDismiss={() => setError(null)} /> : null}
        <div>
          <label
            htmlFor="extract-destination-input"
            className="block text-xs font-medium text-slate-300"
          >
            Destination Directory (empty for root)
          </label>
          <input
            id="extract-destination-input"
            type="text"
            value={destination}
            onChange={(e) => setDestination(e.target.value)}
            placeholder="e.g. shared/extracted"
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-500/30"
          />
          <p className="mt-1 text-[11px] text-slate-400">
            Zip-slip and symlink escape attempts are automatically rejected by the node agent.
          </p>
        </div>
      </form>
    </Modal>
  );
}
