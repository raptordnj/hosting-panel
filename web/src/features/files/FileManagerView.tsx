import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import {
  AlertTriangle,
  Archive,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronRight,
  Copy,
  CornerLeftUp,
  Download,
  Eye,
  EyeOff,
  File,
  FileArchive,
  FileCode2,
  FileJson,
  FilePlus2,
  FileSearch,
  FileText,
  Folder,
  FolderInput,
  FolderOpen,
  FolderOutput,
  FolderPlus,
  HardDrive,
  Image as ImageIcon,
  Info,
  KeyRound,
  Link2,
  Loader2,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRightClose,
  PanelRightOpen,
  Pencil,
  RefreshCw,
  Search,
  Shield,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import {
  Button,
  CopyField,
  EmptyState,
  Skeleton,
  SkeletonTable,
  useToast,
} from '../../components/ui';
import { ErrorBanner } from '../../components/ErrorBanner';
import {
  filesApi,
  triggerBlobDownload,
  type FileEntry,
  type SearchMatch,
} from './filesApi';
import {
  formatBytes,
  formatTimestamp,
  isArchiveFilename,
  isImmutableReleasePath,
  modeToSymbolic,
  normalizeRelPath,
  parentRelPath,
  parseOctalMode,
  splitBreadcrumbs,
} from './fileUtils';
import { ChmodModal } from './ChmodModal';
import { CodeEditorModal } from './CodeEditorModal';
import { UploadDropzone } from './UploadDropzone';
import {
  CompressModal,
  CopyMoveModal,
  CreateEntryModal,
  DeleteConfirmModal,
  ExtractModal,
  RenameModal,
} from './FileActionModals';

export interface FileManagerViewProps {
  appId: string;
  appName?: string;
}

type SortField = 'name' | 'size' | 'mod_time';
type SortDir = 'asc' | 'desc';

interface TreeNodeState {
  loaded: boolean;
  loading: boolean;
  children: FileEntry[];
}

function getFileIcon(entry: FileEntry): ReactNode {
  if (entry.is_dir) {
    return <Folder className="h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />;
  }
  const lower = entry.name.toLowerCase();
  if (lower.startsWith('.env') || lower.endsWith('.pem') || lower.endsWith('.key')) {
    return <KeyRound className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />;
  }
  if (isArchiveFilename(lower)) {
    return <FileArchive className="h-4 w-4 shrink-0 text-violet-400" aria-hidden="true" />;
  }
  if (lower.endsWith('.json') || lower.endsWith('.jsonc')) {
    return <FileJson className="h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />;
  }
  if (/\.(png|jpe?g|gif|webp|svg|ico|avif)$/i.test(lower)) {
    return <ImageIcon className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />;
  }
  if (/\.(ts|tsx|js|jsx|mjs|cjs|php|py|go|rs|sql|html|css|scss|sh|yml|yaml|toml|xml)$/i.test(lower)) {
    return <FileCode2 className="h-4 w-4 shrink-0 text-sky-300" aria-hidden="true" />;
  }
  if (/\.(md|txt|log|conf|ini|htaccess)$/i.test(lower)) {
    return <FileText className="h-4 w-4 shrink-0 text-slate-300" aria-hidden="true" />;
  }
  return <File className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />;
}

export function FileManagerView({ appId, appName }: FileManagerViewProps) {
  const toast = useToast();

  // Directory & listing state
  const [currentPath, setCurrentPath] = useState('');
  const [showHidden, setShowHidden] = useState(false);
  const [entries, setEntries] = useState<FileEntry[]>([]);
  const [loadingDir, setLoadingDir] = useState(true);
  const [dirError, setDirError] = useState<unknown>(null);

  // Sorting state
  const [sortField, setSortField] = useState<SortField>('name');
  const [sortDir, setSortDir] = useState<SortDir>('asc');

  // Selection & Inspector state
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(() => new Set());
  const [focusedEntry, setFocusedEntry] = useState<FileEntry | null>(null);
  const [statDetail, setStatDetail] = useState<FileEntry | null>(null);
  const [loadingStat, setLoadingStat] = useState(false);

  // Layout panels
  const [showTree, setShowTree] = useState(true);
  const [showInspector, setShowInspector] = useState(true);

  // Folder Tree state (keyed by relative path, '' = root)
  const [expandedDirs, setExpandedDirs] = useState<Set<string>>(() => new Set(['']));
  const [treeNodes, setTreeNodes] = useState<Record<string, TreeNodeState>>({});

  // Breadcrumb direct path jump state
  const [jumpingPath, setJumpingPath] = useState(false);
  const [jumpInput, setJumpInput] = useState('');

  // Search state
  const [searchQuery, setSearchQuery] = useState('');
  const [searchContentMode, setSearchContentMode] = useState(false);
  const [searchCaseSensitive, setSearchCaseSensitive] = useState(false);
  const [searching, setSearching] = useState(false);
  const [searchResults, setSearchResults] = useState<SearchMatch[] | null>(null);
  const [searchTruncated, setSearchTruncated] = useState(false);
  const [activeSearchLabel, setActiveSearchLabel] = useState('');

  // Modals & Drawers state
  const [editorTarget, setEditorTarget] = useState<{ path: string; entry?: FileEntry | null } | null>(
    null,
  );
  const [uploadOpen, setUploadOpen] = useState(false);
  const [chmodTargets, setChmodTargets] = useState<FileEntry[] | null>(null);
  const [createMode, setCreateMode] = useState<{ open: boolean; isDir: boolean }>({
    open: false,
    isDir: false,
  });
  const [renameTarget, setRenameTarget] = useState<FileEntry | null>(null);
  const [copyMoveTarget, setCopyMoveTarget] = useState<{
    mode: 'copy' | 'move';
    entry: FileEntry;
  } | null>(null);
  const [deleteTargets, setDeleteTargets] = useState<FileEntry[] | null>(null);
  const [compressTargets, setCompressTargets] = useState<FileEntry[] | null>(null);
  const [extractTarget, setExtractTarget] = useState<FileEntry | null>(null);
  const [downloadingPath, setDownloadingPath] = useState<string | null>(null);

  // Fetch directory listing (strict no-store)
  const fetchDirectory = useCallback(
    async (targetPath: string, hidden: boolean, signal?: AbortSignal) => {
      setLoadingDir(true);
      setDirError(null);
      try {
        const res = await filesApi.listDirectory(appId, targetPath, hidden, signal);
        const list = res.entries ?? [];
        setEntries(list);
        setSelectedPaths(new Set());
        setFocusedEntry(null);
        setStatDetail(null);

        // Keep folder tree synced with subdirectories of this visited folder
        const subDirs = list
          .filter((item) => item.is_dir)
          .sort((a, b) => a.name.localeCompare(b.name));
        setTreeNodes((prev) => ({
          ...prev,
          [targetPath]: { loaded: true, loading: false, children: subDirs },
        }));
      } catch (err) {
        if (signal?.aborted) return;
        setDirError(err);
      } finally {
        if (!signal?.aborted) {
          setLoadingDir(false);
        }
      }
    },
    [appId],
  );

  // Load current directory whenever appId, currentPath, or showHidden changes
  useEffect(() => {
    const ctrl = new AbortController();
    void fetchDirectory(currentPath, showHidden, ctrl.signal);
    return () => ctrl.abort();
  }, [appId, currentPath, showHidden, fetchDirectory]);

  // Reset state when switching apps
  useEffect(() => {
    setCurrentPath('');
    setTreeNodes({});
    setExpandedDirs(new Set(['']));
    setSearchResults(null);
    setSearchQuery('');
    setEditorTarget(null);
  }, [appId]);

  // Fetch detailed stat (including SHA-256) when an entry is focused in Properties Inspector
  useEffect(() => {
    if (!focusedEntry) {
      setStatDetail(null);
      return;
    }
    const ctrl = new AbortController();
    setLoadingStat(true);
    setStatDetail(focusedEntry);

    filesApi
      .statEntry(appId, focusedEntry.rel_path, ctrl.signal)
      .then((detailed) => {
        if (!ctrl.signal.aborted) {
          setStatDetail(detailed);
        }
      })
      .catch(() => {
        // Retain basic list entry metadata if stat fails transiently
      })
      .finally(() => {
        if (!ctrl.signal.aborted) {
          setLoadingStat(false);
        }
      });

    return () => ctrl.abort();
  }, [appId, focusedEntry]);

  const refreshCurrentDirectory = useCallback(() => {
    void fetchDirectory(currentPath, showHidden);
  }, [fetchDirectory, currentPath, showHidden]);

  const navigateTo = useCallback((nextPath: string) => {
    const clean = normalizeRelPath(nextPath);
    setCurrentPath(clean);
    setSearchResults(null);
    setJumpingPath(false);
    // Automatically expand ancestors in tree
    const crumbs = splitBreadcrumbs(clean);
    setExpandedDirs((prev) => {
      const next = new Set(prev);
      next.add('');
      for (const c of crumbs) {
        next.add(c.path);
      }
      return next;
    });
  }, []);

  // Lazy-expand a directory node in the left Folder Tree
  const toggleTreeExpand = async (dirPath: string) => {
    const isExpanded = expandedDirs.has(dirPath);
    if (isExpanded) {
      setExpandedDirs((prev) => {
        const next = new Set(prev);
        next.delete(dirPath);
        return next;
      });
      return;
    }

    setExpandedDirs((prev) => new Set(prev).add(dirPath));
    const existing = treeNodes[dirPath];
    if (existing?.loaded || existing?.loading) return;

    setTreeNodes((prev) => ({
      ...prev,
      [dirPath]: { loaded: false, loading: true, children: [] },
    }));
    try {
      const res = await filesApi.listDirectory(appId, dirPath, showHidden);
      const subDirs = (res.entries ?? [])
        .filter((e) => e.is_dir)
        .sort((a, b) => a.name.localeCompare(b.name));
      setTreeNodes((prev) => ({
        ...prev,
        [dirPath]: { loaded: true, loading: false, children: subDirs },
      }));
    } catch {
      setTreeNodes((prev) => ({
        ...prev,
        [dirPath]: { loaded: false, loading: false, children: [] },
      }));
    }
  };

  // Sorting logic: directories first, then sorted by field/direction
  const sortedEntries = useMemo(() => {
    const copy = [...entries];
    copy.sort((a, b) => {
      if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
      let cmp = 0;
      if (sortField === 'name') {
        cmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
      } else if (sortField === 'size') {
        cmp = a.size_bytes - b.size_bytes;
      } else if (sortField === 'mod_time') {
        cmp = Date.parse(a.mod_time || '') - Date.parse(b.mod_time || '');
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });
    return copy;
  }, [entries, sortField, sortDir]);

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('asc');
    }
  };

  const selectedEntries = useMemo(
    () => sortedEntries.filter((e) => selectedPaths.has(e.rel_path)),
    [sortedEntries, selectedPaths],
  );

  const singleSelected = selectedEntries.length === 1 ? selectedEntries[0] : null;
  const canDownload = Boolean(singleSelected && !singleSelected.is_dir);
  const canExtract = Boolean(
    singleSelected && !singleSelected.is_dir && isArchiveFilename(singleSelected.name),
  );

  const toggleSelectAll = () => {
    if (selectedPaths.size === sortedEntries.length && sortedEntries.length > 0) {
      setSelectedPaths(new Set());
    } else {
      setSelectedPaths(new Set(sortedEntries.map((e) => e.rel_path)));
    }
  };

  const toggleSelectRow = (entry: FileEntry) => {
    setSelectedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(entry.rel_path)) {
        next.delete(entry.rel_path);
      } else {
        next.add(entry.rel_path);
      }
      return next;
    });
    setFocusedEntry(entry);
  };

  const handleRowClick = (entry: FileEntry) => {
    setFocusedEntry(entry);
    setSelectedPaths(new Set([entry.rel_path]));
  };

  const handleOpenEntry = (entry: FileEntry) => {
    if (entry.is_dir) {
      navigateTo(entry.rel_path);
    } else {
      setFocusedEntry(entry);
      setEditorTarget({ path: entry.rel_path, entry });
    }
  };

  const handleDownload = async (entry: FileEntry) => {
    if (entry.is_dir) return;
    setDownloadingPath(entry.rel_path);
    try {
      const { blob, filename } = await filesApi.downloadFile(appId, entry.rel_path);
      triggerBlobDownload(blob, filename);
      toast.success(`Downloading ${filename}`);
    } catch (err) {
      toast.error('Download failed', err instanceof Error ? err.message : undefined);
    } finally {
      setDownloadingPath(null);
    }
  };

  const handleSearchSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) {
      setSearchResults(null);
      return;
    }

    setSearching(true);
    setDirError(null);
    try {
      const res = await filesApi.searchFiles(appId, {
        path: currentPath,
        q,
        content: searchContentMode,
        case_sensitive: searchCaseSensitive,
      });
      setSearchResults(res.matches ?? []);
      setSearchTruncated(Boolean(res.truncated));
      setActiveSearchLabel(q);
    } catch (err) {
      setDirError(err);
    } finally {
      setSearching(false);
    }
  };

  const clearSearch = () => {
    setSearchQuery('');
    setSearchResults(null);
    setSearchTruncated(false);
    setActiveSearchLabel('');
  };

  const handlePathJumpSubmit = (e: FormEvent) => {
    e.preventDefault();
    navigateTo(jumpInput);
  };

  const breadcrumbs = useMemo(() => splitBreadcrumbs(currentPath), [currentPath]);
  const inImmutableRelease = useMemo(() => isImmutableReleasePath(currentPath), [currentPath]);

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) {
      return <ArrowUpDown className="h-3 w-3 opacity-40" aria-hidden="true" />;
    }
    return sortDir === 'asc' ? (
      <ArrowUp className="h-3 w-3 text-sky-400" aria-hidden="true" />
    ) : (
      <ArrowDown className="h-3 w-3 text-sky-400" aria-hidden="true" />
    );
  };

  // Recursive Folder Tree renderer
  const renderTreeBranch = (dirPath: string, depth: number): ReactNode => {
    const node = treeNodes[dirPath];
    if (!node) return null;
    if (node.loading) {
      return (
        <div
          className="flex items-center gap-1.5 py-1 text-[11px] text-slate-500"
          style={{ paddingLeft: `${(depth + 1) * 14 + 8}px` }}
        >
          <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
          <span>Loading…</span>
        </div>
      );
    }
    if (node.children.length === 0) return null;

    return (
      <ul className="space-y-0.5">
        {node.children.map((dir) => {
          const isActive = currentPath === dir.rel_path;
          const isExpanded = expandedDirs.has(dir.rel_path);
          return (
            <li key={dir.rel_path}>
              <div
                className={`group flex items-center gap-1 rounded-lg py-1 pr-2 text-xs transition-colors ${
                  isActive
                    ? 'bg-sky-500/15 font-medium text-sky-300'
                    : 'text-slate-300 hover:bg-slate-800/70 hover:text-slate-100'
                }`}
                style={{ paddingLeft: `${depth * 14 + 6}px` }}
              >
                <button
                  type="button"
                  onClick={() => void toggleTreeExpand(dir.rel_path)}
                  aria-label={`${isExpanded ? 'Collapse' : 'Expand'} ${dir.name}`}
                  className="rounded p-0.5 text-slate-500 hover:bg-slate-700/60 hover:text-slate-200"
                >
                  {isExpanded ? (
                    <ChevronDown className="h-3 w-3" aria-hidden="true" />
                  ) : (
                    <ChevronRight className="h-3 w-3" aria-hidden="true" />
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => navigateTo(dir.rel_path)}
                  className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
                >
                  {isExpanded || isActive ? (
                    <FolderOpen className="h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden="true" />
                  ) : (
                    <Folder className="h-3.5 w-3.5 shrink-0 text-sky-400/80" aria-hidden="true" />
                  )}
                  <span className="truncate font-mono text-xs">{dir.name}</span>
                </button>
              </div>
              {isExpanded && renderTreeBranch(dir.rel_path, depth + 1)}
            </li>
          );
        })}
      </ul>
    );
  };

  const inspected = statDetail ?? focusedEntry;

  return (
    <div className="space-y-3" data-testid="file-manager-view">
      {/* Immutable Release Banner when browsing releases/* */}
      {inImmutableRelease && (
        <div
          role="status"
          data-testid="immutable-release-banner"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/45 bg-amber-950/35 px-4 py-3 text-xs text-amber-100"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
            <div>
              <span className="font-semibold text-amber-200">Immutable Release Snapshot:</span>{' '}
              Files inside <code className="font-mono text-amber-100">releases/*</code> belong to
              point-in-time deployments and will be replaced on the next release. Store persistent
              uploads, configs, and runtime assets in{' '}
              <code className="font-mono font-semibold text-amber-200">shared/</code>, which
              persists across deployments.
            </div>
          </div>
          <Button
            variant="outline"
            size="xs"
            onClick={() => navigateTo('shared')}
            className="border-amber-500/50 text-amber-200 hover:bg-amber-500/15"
          >
            Jump to shared/
          </Button>
        </div>
      )}

      {/* Main File Manager Frame */}
      <div className="overflow-hidden rounded-2xl border border-slate-800/90 bg-slate-900/80 shadow-sm">
        {/* Top Bar: Breadcrumb + Direct Path Jump + View Toggles */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 bg-slate-950/60 px-4 py-3">
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <button
              type="button"
              onClick={() => setShowTree((v) => !v)}
              aria-label={showTree ? 'Collapse folder tree' : 'Expand folder tree'}
              title={showTree ? 'Hide folder tree' : 'Show folder tree'}
              className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-400 transition-colors hover:border-slate-700 hover:text-slate-100"
            >
              {showTree ? (
                <PanelLeftClose className="h-4 w-4" aria-hidden="true" />
              ) : (
                <PanelLeftOpen className="h-4 w-4" aria-hidden="true" />
              )}
            </button>

            {jumpingPath ? (
              <form
                onSubmit={handlePathJumpSubmit}
                className="flex min-w-0 flex-1 items-center gap-1.5"
              >
                <span className="font-mono text-xs text-slate-500">/</span>
                <input
                  type="text"
                  autoFocus
                  aria-label="Jump to relative path"
                  value={jumpInput}
                  onChange={(e) => setJumpInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Escape') setJumpingPath(false);
                  }}
                  placeholder="e.g. current/public or shared"
                  className="min-w-0 flex-1 rounded-lg border border-sky-500/60 bg-slate-950 px-2.5 py-1 font-mono text-xs text-slate-100 outline-none focus:ring-2 focus:ring-sky-500/30"
                />
                <Button variant="primary" size="xs" type="submit">
                  Go
                </Button>
                <Button variant="ghost" size="xs" onClick={() => setJumpingPath(false)}>
                  Cancel
                </Button>
              </form>
            ) : (
              <nav
                aria-label="Directory breadcrumb"
                className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto rounded-lg border border-slate-800/90 bg-slate-950/80 px-2.5 py-1.5"
              >
                <button
                  type="button"
                  onClick={() => navigateTo('')}
                  className={`inline-flex shrink-0 items-center gap-1.5 rounded px-1.5 py-0.5 font-mono text-xs transition-colors ${
                    currentPath === ''
                      ? 'bg-sky-500/15 font-semibold text-sky-300'
                      : 'text-slate-300 hover:bg-slate-800 hover:text-slate-100'
                  }`}
                >
                  <HardDrive className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                  <span>{appName ? `${appName} (root)` : 'root'}</span>
                </button>

                {breadcrumbs.map((crumb, idx) => {
                  const isLast = idx === breadcrumbs.length - 1;
                  return (
                    <span key={crumb.path} className="inline-flex shrink-0 items-center gap-1">
                      <ChevronRight className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
                      <button
                        type="button"
                        onClick={() => navigateTo(crumb.path)}
                        className={`rounded px-1.5 py-0.5 font-mono text-xs transition-colors ${
                          isLast
                            ? 'bg-sky-500/15 font-semibold text-sky-300'
                            : 'text-slate-300 hover:bg-slate-800 hover:text-slate-100'
                        }`}
                      >
                        {crumb.label}
                      </button>
                    </span>
                  );
                })}

                <button
                  type="button"
                  onClick={() => {
                    setJumpInput(currentPath);
                    setJumpingPath(true);
                  }}
                  aria-label="Direct path jump"
                  title="Jump to path"
                  className="ml-auto shrink-0 rounded px-1.5 py-0.5 text-[11px] text-slate-500 transition-colors hover:bg-slate-800 hover:text-slate-200"
                >
                  Jump…
                </button>
              </nav>
            )}
          </div>

          <div className="flex items-center gap-1.5">
            <Button
              variant={showHidden ? 'secondary' : 'ghost'}
              size="xs"
              aria-pressed={showHidden}
              onClick={() => setShowHidden((v) => !v)}
              leftIcon={
                showHidden ? (
                  <Eye className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                ) : (
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                )
              }
            >
              Dotfiles
            </Button>

            <Button
              variant="ghost"
              size="xs"
              onClick={refreshCurrentDirectory}
              disabled={loadingDir}
              aria-label="Refresh directory"
              leftIcon={
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loadingDir ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
              }
            >
              Refresh
            </Button>

            <button
              type="button"
              onClick={() => setShowInspector((v) => !v)}
              aria-label={showInspector ? 'Hide properties inspector' : 'Show properties inspector'}
              title={showInspector ? 'Hide inspector' : 'Show inspector'}
              className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-400 transition-colors hover:border-slate-700 hover:text-slate-100"
            >
              {showInspector ? (
                <PanelRightClose className="h-4 w-4" aria-hidden="true" />
              ) : (
                <PanelRightOpen className="h-4 w-4" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>

        {/* Action Toolbar + Search Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-slate-800/80 bg-slate-900/95 px-4 py-2.5">
          {/* Primary & Selection File Actions */}
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              variant="primary"
              size="xs"
              onClick={() => setCreateMode({ open: true, isDir: false })}
              leftIcon={<FilePlus2 className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              New File
            </Button>
            <Button
              variant="secondary"
              size="xs"
              onClick={() => setCreateMode({ open: true, isDir: true })}
              leftIcon={<FolderPlus className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              New Folder
            </Button>
            <Button
              variant="secondary"
              size="xs"
              onClick={() => setUploadOpen(true)}
              leftIcon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Upload
            </Button>

            <span className="mx-0.5 hidden h-5 w-px bg-slate-800 sm:inline-block" aria-hidden="true" />

            <Button
              variant="outline"
              size="xs"
              disabled={!canDownload || Boolean(downloadingPath)}
              loading={Boolean(downloadingPath && singleSelected?.rel_path === downloadingPath)}
              onClick={() => singleSelected && void handleDownload(singleSelected)}
              leftIcon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Download
            </Button>

            <Button
              variant="outline"
              size="xs"
              disabled={!singleSelected}
              onClick={() => singleSelected && setCopyMoveTarget({ mode: 'copy', entry: singleSelected })}
              leftIcon={<Copy className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Copy
            </Button>

            <Button
              variant="outline"
              size="xs"
              disabled={!singleSelected}
              onClick={() => singleSelected && setCopyMoveTarget({ mode: 'move', entry: singleSelected })}
              leftIcon={<FolderInput className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Move
            </Button>

            <Button
              variant="outline"
              size="xs"
              disabled={!singleSelected}
              onClick={() => singleSelected && setRenameTarget(singleSelected)}
              leftIcon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Rename
            </Button>

            <Button
              variant="outline"
              size="xs"
              disabled={selectedEntries.length === 0}
              onClick={() => setChmodTargets(selectedEntries)}
              leftIcon={<Shield className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Permissions
            </Button>

            <Button
              variant="outline"
              size="xs"
              disabled={selectedEntries.length === 0}
              onClick={() => setCompressTargets(selectedEntries)}
              leftIcon={<Archive className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Compress
            </Button>

            {canExtract && singleSelected && (
              <Button
                variant="success"
                size="xs"
                onClick={() => setExtractTarget(singleSelected)}
                leftIcon={<FolderOutput className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Extract
              </Button>
            )}

            <Button
              variant="danger"
              size="xs"
              disabled={selectedEntries.length === 0}
              onClick={() => setDeleteTargets(selectedEntries)}
              leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Delete{selectedEntries.length > 1 ? ` (${selectedEntries.length})` : ''}
            </Button>
          </div>

          {/* Search Bar (Filename / Content Grep toggle) */}
          <form
            onSubmit={(e) => void handleSearchSubmit(e)}
            className="flex flex-wrap items-center gap-1.5"
          >
            <div className="relative flex items-center">
              <Search
                className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-slate-500"
                aria-hidden="true"
              />
              <input
                type="search"
                aria-label="Search files"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={searchContentMode ? 'Grep file contents…' : 'Search filenames…'}
                className="h-7 w-44 rounded-lg border border-slate-700/80 bg-slate-950 pl-8 pr-7 text-xs text-slate-100 placeholder-slate-500 outline-none focus:border-sky-500 focus:ring-2 focus:ring-sky-500/30 sm:w-52"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={clearSearch}
                  aria-label="Clear search"
                  className="absolute right-1.5 rounded p-0.5 text-slate-500 hover:text-slate-200"
                >
                  <X className="h-3 w-3" aria-hidden="true" />
                </button>
              )}
            </div>

            <button
              type="button"
              onClick={() => setSearchContentMode((v) => !v)}
              aria-pressed={searchContentMode}
              title="Toggle between filename search and file content grep"
              className={`inline-flex h-7 items-center gap-1 rounded-lg border px-2 text-[11px] font-medium transition-colors ${
                searchContentMode
                  ? 'border-sky-500/50 bg-sky-500/15 text-sky-300'
                  : 'border-slate-700/80 bg-slate-950 text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileSearch className="h-3 w-3" aria-hidden="true" />
              <span>{searchContentMode ? 'Content Grep' : 'Filename'}</span>
            </button>

            <button
              type="button"
              onClick={() => setSearchCaseSensitive((v) => !v)}
              aria-pressed={searchCaseSensitive}
              title="Match case"
              className={`h-7 rounded-lg border px-2 font-mono text-[11px] font-medium transition-colors ${
                searchCaseSensitive
                  ? 'border-sky-500/50 bg-sky-500/15 text-sky-300'
                  : 'border-slate-700/80 bg-slate-950 text-slate-400 hover:text-slate-200'
              }`}
            >
              Aa
            </button>

            <Button variant="secondary" size="xs" type="submit" loading={searching}>
              Search
            </Button>
          </form>
        </div>

        {/* Error banner */}
        {dirError ? (
          <div className="border-b border-slate-800 p-3">
            <ErrorBanner error={dirError} onDismiss={() => setDirError(null)} />
          </div>
        ) : null}

        {/* 3-Pane Explorer Workspace */}
        <div className="flex min-h-[480px] flex-col lg:flex-row">
          {/* Left Pane: Collapsible Folder Tree */}
          {showTree && (
            <aside
              aria-label="Folder tree"
              className="w-full shrink-0 border-b border-slate-800/90 bg-slate-950/45 p-3 lg:w-56 lg:border-b-0 lg:border-r"
            >
              <div className="mb-2 flex items-center justify-between px-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                <span>Folders</span>
                <span className="font-mono text-[10px] text-slate-500">/</span>
              </div>

              <div className="max-h-[440px] overflow-y-auto pr-1">
                <div
                  className={`flex items-center gap-1 rounded-lg px-1.5 py-1 text-xs transition-colors ${
                    currentPath === ''
                      ? 'bg-sky-500/15 font-medium text-sky-300'
                      : 'text-slate-300 hover:bg-slate-800/70'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => void toggleTreeExpand('')}
                    aria-label={expandedDirs.has('') ? 'Collapse root' : 'Expand root'}
                    className="rounded p-0.5 text-slate-500 hover:text-slate-200"
                  >
                    {expandedDirs.has('') ? (
                      <ChevronDown className="h-3 w-3" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="h-3 w-3" aria-hidden="true" />
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => navigateTo('')}
                    className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
                  >
                    <FolderOpen className="h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden="true" />
                    <span className="truncate font-mono">/</span>
                  </button>
                </div>

                {expandedDirs.has('') && renderTreeBranch('', 1)}
              </div>
            </aside>
          )}

          {/* Center Pane: Sortable File List OR Search Results */}
          <div className="min-w-0 flex-1 overflow-x-auto bg-slate-950/20">
            {searchResults !== null ? (
              /* Search Results Panel */
              <div className="p-3" data-testid="search-results-panel">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3.5 py-2 text-xs">
                  <div className="flex items-center gap-2 text-sky-200">
                    <FileSearch className="h-4 w-4 text-sky-400" aria-hidden="true" />
                    <span>
                      Found <strong className="hp-num">{searchResults.length}</strong> match
                      {searchResults.length === 1 ? '' : 'es'} for{' '}
                      <code className="font-mono font-semibold">&quot;{activeSearchLabel}&quot;</code>{' '}
                      ({searchContentMode ? 'content grep' : 'filename'})
                      {searchTruncated ? ' (truncated)' : ''}
                    </span>
                  </div>
                  <Button variant="ghost" size="xs" onClick={clearSearch}>
                    Back to Directory
                  </Button>
                </div>

                {searchResults.length === 0 ? (
                  <EmptyState
                    icon={<Search className="h-5 w-5" aria-hidden="true" />}
                    title="No matching files found"
                    description={`No ${searchContentMode ? 'content' : 'filename'} matches for "${activeSearchLabel}" under /${currentPath || ''}.`}
                    action={
                      <Button variant="secondary" size="xs" onClick={clearSearch}>
                        Clear Search
                      </Button>
                    }
                  />
                ) : (
                  <div className="overflow-hidden rounded-xl border border-slate-800/90">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-800 bg-slate-900/80 text-[11px] uppercase tracking-wider text-slate-400">
                          <th className="px-3.5 py-2.5">Match</th>
                          <th className="px-3.5 py-2.5">Size</th>
                          <th className="px-3.5 py-2.5">Perms</th>
                          <th className="px-3.5 py-2.5 text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {searchResults.map((match, idx) => (
                          <tr
                            key={`${match.entry.rel_path}:${match.line_number ?? idx}`}
                            className="hover:bg-slate-800/35"
                          >
                            <td className="px-3.5 py-2.5">
                              <button
                                type="button"
                                onClick={() => handleOpenEntry(match.entry)}
                                className="flex items-center gap-2 text-left font-mono text-slate-100 hover:text-sky-300"
                              >
                                {getFileIcon(match.entry)}
                                <span>{match.entry.rel_path}</span>
                                {match.line_number ? (
                                  <span className="hp-num rounded bg-sky-500/15 px-1.5 py-0.5 text-[10px] text-sky-300">
                                    L{match.line_number}
                                  </span>
                                ) : null}
                              </button>
                              {match.line_snippet && (
                                <pre className="mt-1 truncate rounded bg-slate-950/80 px-2 py-1 font-mono text-[11px] text-slate-400">
                                  {match.line_snippet}
                                </pre>
                              )}
                            </td>
                            <td className="hp-num px-3.5 py-2.5 font-mono text-slate-400">
                              {match.entry.is_dir ? '—' : formatBytes(match.entry.size_bytes)}
                            </td>
                            <td className="hp-num px-3.5 py-2.5 font-mono text-slate-400">
                              {match.entry.mode_octal}
                            </td>
                            <td className="px-3.5 py-2.5 text-right">
                              <Button
                                variant="ghost"
                                size="xs"
                                onClick={() => handleOpenEntry(match.entry)}
                              >
                                {match.entry.is_dir ? 'Open' : 'Edit'}
                              </Button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            ) : loadingDir ? (
              <div className="p-4">
                <SkeletonTable rows={6} columns={5} />
              </div>
            ) : (
              /* Directory Listing Table */
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800/90 bg-slate-900/70 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="w-9 px-3 py-2.5">
                      <input
                        type="checkbox"
                        aria-label="Select all entries"
                        checked={
                          sortedEntries.length > 0 &&
                          selectedPaths.size === sortedEntries.length
                        }
                        onChange={toggleSelectAll}
                        className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 text-sky-500 focus:ring-2 focus:ring-sky-500/40"
                      />
                    </th>
                    <th className="px-3 py-2.5">
                      <button
                        type="button"
                        onClick={() => handleSort('name')}
                        className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-400 hover:text-slate-100"
                      >
                        Name {renderSortIcon('name')}
                      </button>
                    </th>
                    <th className="px-3 py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => handleSort('size')}
                        className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-400 hover:text-slate-100"
                      >
                        Size {renderSortIcon('size')}
                      </button>
                    </th>
                    <th className="px-3 py-2.5">Perms</th>
                    <th className="hidden px-3 py-2.5 md:table-cell">
                      <button
                        type="button"
                        onClick={() => handleSort('mod_time')}
                        className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-400 hover:text-slate-100"
                      >
                        Modified {renderSortIcon('mod_time')}
                      </button>
                    </th>
                    <th className="px-3 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/50">
                  {/* Up-level row */}
                  {currentPath !== '' && (
                    <tr className="hover:bg-slate-800/35">
                      <td className="px-3 py-2" />
                      <td colSpan={5} className="px-3 py-2">
                        <button
                          type="button"
                          onClick={() => navigateTo(parentRelPath(currentPath))}
                          className="inline-flex items-center gap-2 font-mono text-xs text-slate-300 hover:text-sky-300"
                        >
                          <CornerLeftUp className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                          <span>.. (Parent Directory)</span>
                        </button>
                      </td>
                    </tr>
                  )}

                  {sortedEntries.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="p-6">
                        <EmptyState
                          icon={<FolderOpen className="h-5 w-5" aria-hidden="true" />}
                          title="This directory is empty"
                          description={`No ${showHidden ? '' : 'visible '}files or folders inside /${currentPath || ''}.`}
                          action={
                            <div className="flex items-center gap-2">
                              <Button
                                variant="primary"
                                size="xs"
                                onClick={() => setCreateMode({ open: true, isDir: false })}
                                leftIcon={<FilePlus2 className="h-3.5 w-3.5" aria-hidden="true" />}
                              >
                                New File
                              </Button>
                              <Button
                                variant="secondary"
                                size="xs"
                                onClick={() => setUploadOpen(true)}
                                leftIcon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}
                              >
                                Upload
                              </Button>
                            </div>
                          }
                        />
                      </td>
                    </tr>
                  ) : (
                    sortedEntries.map((entry) => {
                      const isSelected = selectedPaths.has(entry.rel_path);
                      const isFocused = focusedEntry?.rel_path === entry.rel_path;
                      return (
                        <tr
                          key={entry.rel_path}
                          onClick={() => handleRowClick(entry)}
                          onDoubleClick={() => handleOpenEntry(entry)}
                          className={`cursor-pointer transition-colors ${
                            isSelected || isFocused
                              ? 'bg-sky-500/10'
                              : 'hover:bg-slate-800/40'
                          }`}
                        >
                          <td
                            className="px-3 py-2.5"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <input
                              type="checkbox"
                              aria-label={`Select ${entry.name}`}
                              checked={isSelected}
                              onChange={() => toggleSelectRow(entry)}
                              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 text-sky-500 focus:ring-2 focus:ring-sky-500/40"
                            />
                          </td>

                          <td className="px-3 py-2.5">
                            <div className="flex items-center gap-2">
                              {getFileIcon(entry)}
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleOpenEntry(entry);
                                }}
                                className="truncate text-left font-mono text-xs font-medium text-slate-100 hover:text-sky-300 hover:underline"
                              >
                                {entry.name}
                                {entry.is_dir ? '/' : ''}
                              </button>
                              {entry.is_symlink && (
                                <span
                                  title={
                                    entry.symlink_target
                                      ? `Symlink → ${entry.symlink_target}`
                                      : 'Symbolic link'
                                  }
                                  className="inline-flex items-center gap-1 rounded border border-indigo-500/35 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300"
                                >
                                  <Link2 className="h-2.5 w-2.5" aria-hidden="true" />
                                  {entry.symlink_target ? `→ ${entry.symlink_target}` : 'link'}
                                </span>
                              )}
                            </div>
                          </td>

                          <td className="hp-num px-3 py-2.5 text-right font-mono text-slate-400">
                            {entry.is_dir ? '—' : formatBytes(entry.size_bytes)}
                          </td>

                          <td
                            className="px-3 py-2.5"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <button
                              type="button"
                              onClick={() => setChmodTargets([entry])}
                              title={`Change permissions (${entry.mode_octal})`}
                              className="hp-num rounded-md border border-slate-700/80 bg-slate-950/90 px-1.5 py-0.5 font-mono text-[11px] text-slate-300 transition-colors hover:border-sky-500/50 hover:text-sky-300"
                            >
                              {entry.mode_octal || '----'}
                            </button>
                          </td>

                          <td className="hp-num hidden px-3 py-2.5 font-mono text-[11px] text-slate-400 md:table-cell">
                            {formatTimestamp(entry.mod_time)}
                          </td>

                          <td
                            className="px-3 py-2.5 text-right"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <div className="inline-flex items-center gap-1">
                              {!entry.is_dir && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setEditorTarget({ path: entry.rel_path, entry })
                                  }
                                  aria-label={`Edit ${entry.name}`}
                                  title="Edit file"
                                  className="rounded p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-sky-300"
                                >
                                  <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                              )}
                              {!entry.is_dir && (
                                <button
                                  type="button"
                                  onClick={() => void handleDownload(entry)}
                                  aria-label={`Download ${entry.name}`}
                                  title="Download"
                                  className="rounded p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100"
                                >
                                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => setRenameTarget(entry)}
                                aria-label={`Rename ${entry.name}`}
                                title="Rename"
                                className="rounded p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100"
                              >
                                <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                              </button>
                              <button
                                type="button"
                                onClick={() => setDeleteTargets([entry])}
                                aria-label={`Delete ${entry.name}`}
                                title="Delete"
                                className="rounded p-1 text-slate-400 transition-colors hover:bg-rose-500/15 hover:text-rose-300"
                              >
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            )}
          </div>

          {/* Right Pane: Properties Inspector */}
          {showInspector && (
            <aside
              aria-label="Properties inspector"
              data-testid="properties-inspector"
              className="w-full shrink-0 border-t border-slate-800/90 bg-slate-950/50 p-4 lg:w-72 lg:border-l lg:border-t-0"
            >
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <Info className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                  <span>Properties</span>
                </div>
                {loadingStat && (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-400" aria-hidden="true" />
                )}
              </div>

              {selectedEntries.length > 1 ? (
                <div className="space-y-3 text-xs">
                  <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-3">
                    <div className="font-semibold text-slate-100">
                      {selectedEntries.length} items selected
                    </div>
                    <p className="hp-num mt-1 font-mono text-[11px] text-slate-400">
                      Total size:{' '}
                      {formatBytes(
                        selectedEntries.reduce(
                          (sum, e) => sum + (e.is_dir ? 0 : e.size_bytes),
                          0,
                        ),
                      )}
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    <Button
                      variant="secondary"
                      size="xs"
                      onClick={() => setChmodTargets(selectedEntries)}
                    >
                      Chmod All
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      onClick={() => setCompressTargets(selectedEntries)}
                    >
                      Compress
                    </Button>
                    <Button
                      variant="danger"
                      size="xs"
                      onClick={() => setDeleteTargets(selectedEntries)}
                    >
                      Delete All
                    </Button>
                  </div>
                </div>
              ) : inspected ? (
                <div className="space-y-3.5 text-xs">
                  <div className="flex items-start gap-2.5">
                    <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-slate-800 bg-slate-900">
                      {getFileIcon(inspected)}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-mono text-sm font-semibold text-slate-100">
                        {inspected.name}
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400">
                        <span>{inspected.is_dir ? 'Directory' : 'File'}</span>
                        {inspected.is_symlink && <span>· Symlink</span>}
                        <span>·</span>
                        <span
                          className={
                            inspected.writable ? 'text-emerald-400' : 'text-amber-400'
                          }
                        >
                          {inspected.writable ? 'Writable' : 'Read-only'}
                        </span>
                      </div>
                    </div>
                  </div>

                  <CopyField value={`/${inspected.rel_path}`} label="Relative Path" />

                  <dl className="grid grid-cols-2 gap-2.5 rounded-xl border border-slate-800/90 bg-slate-900/60 p-3">
                    <div>
                      <dt className="text-[10px] uppercase tracking-wider text-slate-500">Size</dt>
                      <dd className="hp-num mt-0.5 font-mono text-slate-200">
                        {inspected.is_dir ? '—' : formatBytes(inspected.size_bytes)}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[10px] uppercase tracking-wider text-slate-500">
                        Owner UID:GID
                      </dt>
                      <dd className="hp-num mt-0.5 font-mono text-slate-200">
                        {inspected.uid}:{inspected.gid}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[10px] uppercase tracking-wider text-slate-500">
                        Permissions
                      </dt>
                      <dd className="hp-num mt-0.5 font-mono text-sky-300">
                        {inspected.mode_octal}{' '}
                        (
                        {modeToSymbolic(
                          inspected.mode ||
                            (inspected.mode_octal ? parseOctalMode(inspected.mode_octal).mode : 0),
                        )}
                        )
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[10px] uppercase tracking-wider text-slate-500">MIME</dt>
                      <dd
                        className="mt-0.5 truncate font-mono text-slate-200"
                        title={inspected.mime_type || 'unknown'}
                      >
                        {inspected.mime_type || (inspected.is_dir ? 'inode/directory' : '—')}
                      </dd>
                    </div>
                    <div className="col-span-2">
                      <dt className="text-[10px] uppercase tracking-wider text-slate-500">
                        Modified
                      </dt>
                      <dd className="hp-num mt-0.5 font-mono text-slate-300">
                        {formatTimestamp(inspected.mod_time)}
                      </dd>
                    </div>
                    {inspected.is_symlink && inspected.symlink_target && (
                      <div className="col-span-2">
                        <dt className="text-[10px] uppercase tracking-wider text-slate-500">
                          Symlink Target
                        </dt>
                        <dd className="mt-0.5 truncate font-mono text-indigo-300">
                          {inspected.symlink_target}
                        </dd>
                      </div>
                    )}
                  </dl>

                  {!inspected.is_dir &&
                    (loadingStat && !inspected.sha256 ? (
                      <Skeleton className="h-10 w-full" />
                    ) : inspected.sha256 ? (
                      <CopyField
                        value={inspected.sha256}
                        label="SHA-256"
                        copyLabel="SHA-256 copied"
                      />
                    ) : null)}

                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {!inspected.is_dir && (
                      <Button
                        variant="primary"
                        size="xs"
                        onClick={() =>
                          setEditorTarget({ path: inspected.rel_path, entry: inspected })
                        }
                        leftIcon={<FileCode2 className="h-3 w-3" aria-hidden="true" />}
                      >
                        Edit
                      </Button>
                    )}
                    <Button
                      variant="secondary"
                      size="xs"
                      onClick={() => setChmodTargets([inspected])}
                      leftIcon={<Shield className="h-3 w-3" aria-hidden="true" />}
                    >
                      Chmod
                    </Button>
                    {!inspected.is_dir && (
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={() => void handleDownload(inspected)}
                        leftIcon={<Download className="h-3 w-3" aria-hidden="true" />}
                      >
                        Download
                      </Button>
                    )}
                  </div>
                </div>
              ) : (
                <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-4 text-center text-xs text-slate-400">
                  Select a file or folder to inspect permissions, owner UID:GID, MIME type, and
                  SHA-256 digest.
                </div>
              )}
            </aside>
          )}
        </div>

        {/* Footer Status Strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 bg-slate-950/70 px-4 py-2 text-[11px] text-slate-400">
          <div className="hp-num flex items-center gap-3 font-mono">
            <span>
              {sortedEntries.length} item{sortedEntries.length === 1 ? '' : 's'}
            </span>
            {selectedPaths.size > 0 && (
              <span className="text-sky-300">{selectedPaths.size} selected</span>
            )}
          </div>
          <div className="font-mono text-slate-500">
            Jail scope: /{currentPath || ''} · strict no-store
          </div>
        </div>
      </div>

      {/* Lazy-Loaded CodeMirror 6 Code Editor Modal */}
      <CodeEditorModal
        open={Boolean(editorTarget)}
        appId={appId}
        filePath={editorTarget?.path ?? null}
        entry={editorTarget?.entry}
        onClose={() => setEditorTarget(null)}
        onSaved={refreshCurrentDirectory}
      />

      {/* Chmod Permissions Matrix Modal */}
      <ChmodModal
        open={Boolean(chmodTargets && chmodTargets.length > 0)}
        appId={appId}
        entries={chmodTargets ?? []}
        onClose={() => setChmodTargets(null)}
        onSuccess={refreshCurrentDirectory}
      />

      {/* Drag-and-Drop Multi-File Upload Drawer */}
      <UploadDropzone
        open={uploadOpen}
        appId={appId}
        currentPath={currentPath}
        onClose={() => setUploadOpen(false)}
        onUploaded={refreshCurrentDirectory}
      />

      {/* New File / New Folder Modal */}
      <CreateEntryModal
        open={createMode.open}
        appId={appId}
        currentPath={currentPath}
        isDir={createMode.isDir}
        onClose={() => setCreateMode((prev) => ({ ...prev, open: false }))}
        onCreated={() => {
          refreshCurrentDirectory();
        }}
      />

      {/* Rename Modal */}
      <RenameModal
        open={Boolean(renameTarget)}
        appId={appId}
        entry={renameTarget}
        onClose={() => setRenameTarget(null)}
        onRenamed={refreshCurrentDirectory}
      />

      {/* Copy / Move Modal */}
      <CopyMoveModal
        open={Boolean(copyMoveTarget)}
        mode={copyMoveTarget?.mode ?? 'copy'}
        appId={appId}
        entry={copyMoveTarget?.entry ?? null}
        onClose={() => setCopyMoveTarget(null)}
        onSuccess={refreshCurrentDirectory}
      />

      {/* Delete (Move to Trash / Permanent) Modal */}
      <DeleteConfirmModal
        open={Boolean(deleteTargets && deleteTargets.length > 0)}
        appId={appId}
        entries={deleteTargets ?? []}
        onClose={() => setDeleteTargets(null)}
        onDeleted={refreshCurrentDirectory}
      />

      {/* Compress Modal */}
      <CompressModal
        open={Boolean(compressTargets && compressTargets.length > 0)}
        appId={appId}
        currentPath={currentPath}
        entries={compressTargets ?? []}
        onClose={() => setCompressTargets(null)}
        onCompressed={refreshCurrentDirectory}
      />

      {/* Extract Modal */}
      <ExtractModal
        open={Boolean(extractTarget)}
        appId={appId}
        currentPath={currentPath}
        archiveEntry={extractTarget}
        onClose={() => setExtractTarget(null)}
        onExtracted={refreshCurrentDirectory}
      />
    </div>
  );
}
