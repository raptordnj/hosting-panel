import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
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
  MoreHorizontal,
  PanelLeftClose,
  PanelLeftOpen,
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
  Drawer,
  EmptyState,
  Skeleton,
  SkeletonTable,
  useToast,
} from '../../components/ui';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { formatRelativeDate } from '../../lib/formatters';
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
    return <Folder className="h-4 w-4 shrink-0 text-[var(--hp-accent)]" aria-hidden="true" />;
  }
  const lower = entry.name.toLowerCase();
  if (lower.startsWith('.env') || lower.endsWith('.pem') || lower.endsWith('.key')) {
    return <KeyRound className="h-4 w-4 shrink-0 text-amber-500" aria-hidden="true" />;
  }
  if (isArchiveFilename(lower)) {
    return <FileArchive className="h-4 w-4 shrink-0 text-violet-500" aria-hidden="true" />;
  }
  if (lower.endsWith('.json') || lower.endsWith('.jsonc')) {
    return <FileJson className="h-4 w-4 shrink-0 text-amber-500" aria-hidden="true" />;
  }
  if (/\.(png|jpe?g|gif|webp|svg|ico|avif)$/i.test(lower)) {
    return <ImageIcon className="h-4 w-4 shrink-0 text-emerald-500" aria-hidden="true" />;
  }
  if (/\.(ts|tsx|js|jsx|mjs|cjs|php|py|go|rs|sql|html|css|scss|sh|yml|yaml|toml|xml)$/i.test(lower)) {
    return <FileCode2 className="h-4 w-4 shrink-0 text-[var(--hp-accent-text)]" aria-hidden="true" />;
  }
  if (/\.(md|txt|log|conf|ini|htaccess)$/i.test(lower)) {
    return <FileText className="h-4 w-4 shrink-0 text-[var(--hp-text-secondary)]" aria-hidden="true" />;
  }
  return <File className="h-4 w-4 shrink-0 text-[var(--hp-text-muted)]" aria-hidden="true" />;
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

  // Selection & Details Inspector Drawer state (Inspector CLOSED by default -> clean 2-pane)
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(() => new Set());
  const [focusedEntry, setFocusedEntry] = useState<FileEntry | null>(null);
  const [statDetail, setStatDetail] = useState<FileEntry | null>(null);
  const [loadingStat, setLoadingStat] = useState(false);
  const [showTree, setShowTree] = useState(true);
  const [showInspector, setShowInspector] = useState(false);

  // Row "More" dropdown menu state
  const [openRowMenuPath, setOpenRowMenuPath] = useState<string | null>(null);
  const menuContainerRef = useRef<HTMLDivElement | null>(null);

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

  // Close row action menu on outside click or Escape
  useEffect(() => {
    if (!openRowMenuPath) return;
    const onPointerDown = (e: MouseEvent) => {
      if (menuContainerRef.current && !menuContainerRef.current.contains(e.target as Node)) {
        setOpenRowMenuPath(null);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpenRowMenuPath(null);
      }
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [openRowMenuPath]);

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
        setOpenRowMenuPath(null);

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
    setShowInspector(false);
    setOpenRowMenuPath(null);
  }, [appId]);

  // Fetch detailed stat (including SHA-256) when Details Inspector Drawer is open
  useEffect(() => {
    if (!showInspector || !focusedEntry) {
      if (!focusedEntry) setStatDetail(null);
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
  }, [appId, focusedEntry, showInspector]);

  const refreshCurrentDirectory = useCallback(() => {
    void fetchDirectory(currentPath, showHidden);
  }, [fetchDirectory, currentPath, showHidden]);

  const navigateTo = useCallback((nextPath: string) => {
    const clean = normalizeRelPath(nextPath);
    setCurrentPath(clean);
    setSearchResults(null);
    setJumpingPath(false);
    setOpenRowMenuPath(null);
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
    setOpenRowMenuPath(null);
  };

  const openDetailsFor = (entry: FileEntry) => {
    setFocusedEntry(entry);
    setShowInspector(true);
    setOpenRowMenuPath(null);
  };

  const handleOpenEntry = (entry: FileEntry) => {
    setOpenRowMenuPath(null);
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
      <ArrowUp className="h-3 w-3 text-[var(--hp-accent)]" aria-hidden="true" />
    ) : (
      <ArrowDown className="h-3 w-3 text-[var(--hp-accent)]" aria-hidden="true" />
    );
  };

  // Recursive Folder Tree renderer
  const renderTreeBranch = (dirPath: string, depth: number): ReactNode => {
    const node = treeNodes[dirPath];
    if (!node) return null;
    if (node.loading) {
      return (
        <div
          className="flex items-center gap-1.5 py-1 text-[11px] text-[var(--hp-text-muted)]"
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
                className={`group flex items-center gap-1 rounded-lg py-1.5 pr-2 text-xs transition-colors ${
                  isActive
                    ? 'bg-[var(--hp-accent-soft)] font-medium text-[var(--hp-accent-text)]'
                    : 'text-[var(--hp-text)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
                }`}
                style={{ paddingLeft: `${depth * 14 + 6}px` }}
              >
                <button
                  type="button"
                  onClick={() => void toggleTreeExpand(dir.rel_path)}
                  aria-label={`${isExpanded ? 'Collapse' : 'Expand'} ${dir.name}`}
                  className="rounded p-0.5 text-[var(--hp-text-muted)] hover:bg-[var(--hp-surface)] hover:text-[var(--hp-text-strong)]"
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
                    <FolderOpen
                      className="h-3.5 w-3.5 shrink-0 text-[var(--hp-accent)]"
                      aria-hidden="true"
                    />
                  ) : (
                    <Folder
                      className="h-3.5 w-3.5 shrink-0 text-[var(--hp-accent)]/80"
                      aria-hidden="true"
                    />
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

  const inspected = statDetail ?? focusedEntry ?? singleSelected;

  return (
    <div className="relative space-y-3" data-testid="file-manager-view">
      {/* Immutable Release Banner when browsing releases/* */}
      {inImmutableRelease && (
        <div
          role="status"
          data-testid="immutable-release-banner"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-[var(--hp-text-strong)]"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" aria-hidden="true" />
            <div>
              <span className="font-semibold">Immutable Release Snapshot:</span> Files inside{' '}
              <code className="font-mono font-medium">releases/*</code> belong to point-in-time
              deployments and will be replaced on the next release. Store persistent uploads,
              configs, and runtime assets in{' '}
              <code className="font-mono font-semibold">shared/</code>, which persists across
              deployments.
            </div>
          </div>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => navigateTo('shared')}
          >
            Jump to shared/
          </Button>
        </div>
      )}

      {/* Main Calm 2-Pane File Manager Frame */}
      <div className="overflow-hidden rounded-2xl border border-[var(--hp-border)] bg-[var(--hp-surface)] shadow-[var(--hp-shadow-card)]">
        {/* Top Bar: Breadcrumb + Direct Path Jump + Quiet Icon Toggles */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] px-4 py-2.5">
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <button
              type="button"
              onClick={() => setShowTree((v) => !v)}
              aria-label={showTree ? 'Collapse folder tree' : 'Expand folder tree'}
              title={showTree ? 'Hide folder tree' : 'Show folder tree'}
              className="rounded-lg border border-[var(--hp-border)] bg-[var(--hp-surface)] p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:border-[var(--hp-border-strong)] hover:text-[var(--hp-text-strong)]"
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
                <span className="font-mono text-xs text-[var(--hp-text-muted)]">/</span>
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
                  className="min-w-0 flex-1 rounded-lg border border-[var(--hp-accent)] bg-[var(--hp-surface)] px-2.5 py-1 font-mono text-xs text-[var(--hp-text-strong)] outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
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
                className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto rounded-lg border border-[var(--hp-border)] bg-[var(--hp-surface)] px-2.5 py-1.5"
              >
                <button
                  type="button"
                  onClick={() => navigateTo('')}
                  className={`inline-flex shrink-0 items-center gap-1.5 rounded px-1.5 py-0.5 font-mono text-xs transition-colors ${
                    currentPath === ''
                      ? 'bg-[var(--hp-accent-soft)] font-semibold text-[var(--hp-accent-text)]'
                      : 'text-[var(--hp-text)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
                  }`}
                >
                  <HardDrive className="h-3.5 w-3.5 text-[var(--hp-accent)]" aria-hidden="true" />
                  <span>{appName ? `${appName} (root)` : 'root'}</span>
                </button>

                {breadcrumbs.map((crumb, idx) => {
                  const isLast = idx === breadcrumbs.length - 1;
                  return (
                    <span key={crumb.path} className="inline-flex shrink-0 items-center gap-1">
                      <ChevronRight
                        className="h-3.5 w-3.5 text-[var(--hp-text-muted)]"
                        aria-hidden="true"
                      />
                      <button
                        type="button"
                        onClick={() => navigateTo(crumb.path)}
                        className={`rounded px-1.5 py-0.5 font-mono text-xs transition-colors ${
                          isLast
                            ? 'bg-[var(--hp-accent-soft)] font-semibold text-[var(--hp-accent-text)]'
                            : 'text-[var(--hp-text)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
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
                  className="ml-auto shrink-0 rounded px-1.5 py-0.5 text-[11px] text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
                >
                  Jump…
                </button>
              </nav>
            )}
          </div>

          {/* Quiet icon toggles: Hidden files, Refresh, Details */}
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setShowHidden((v) => !v)}
              aria-pressed={showHidden}
              aria-label="Toggle hidden files"
              title={showHidden ? 'Hide dotfiles' : 'Show hidden files'}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-1.5 text-xs font-medium transition-colors ${
                showHidden
                  ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                  : 'border-transparent text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
              }`}
            >
              {showHidden ? (
                <Eye className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span className="hidden sm:inline">Hidden</span>
            </button>

            <button
              type="button"
              onClick={refreshCurrentDirectory}
              disabled={loadingDir}
              aria-label="Refresh directory"
              title="Refresh directory"
              className="rounded-lg p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)] disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loadingDir ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
            </button>

            <button
              type="button"
              onClick={() => setShowInspector((v) => !v)}
              aria-label={showInspector ? 'Close details inspector' : 'Open details inspector'}
              aria-pressed={showInspector}
              title="File details"
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-1.5 text-xs font-medium transition-colors ${
                showInspector
                  ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                  : 'border-transparent text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
              }`}
            >
              <Info className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">Details</span>
            </button>
          </div>
        </div>

        {/* Calm 4-Button Primary Toolbar: Upload, + New File, + New Folder, Search */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--hp-border)] bg-[var(--hp-surface)] px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="primary"
              size="sm"
              onClick={() => setUploadOpen(true)}
              leftIcon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Upload
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setCreateMode({ open: true, isDir: false })}
              leftIcon={<FilePlus2 className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              New File
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setCreateMode({ open: true, isDir: true })}
              leftIcon={<FolderPlus className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              New Folder
            </Button>
          </div>

          {/* Search Form (4th Primary Control) */}
          <form
            onSubmit={(e) => void handleSearchSubmit(e)}
            className="flex flex-wrap items-center gap-1.5"
          >
            <div className="relative flex items-center">
              <Search
                className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[var(--hp-text-muted)]"
                aria-hidden="true"
              />
              <input
                type="search"
                aria-label="Search files"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={searchContentMode ? 'Search file contents…' : 'Search files…'}
                className="h-8 w-44 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-elevated)] pl-8 pr-7 text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] outline-none transition-colors focus:border-[var(--hp-accent)] focus:bg-[var(--hp-surface)] focus:ring-2 focus:ring-[var(--hp-ring)] sm:w-56"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={clearSearch}
                  aria-label="Clear search"
                  className="absolute right-1.5 rounded p-0.5 text-[var(--hp-text-muted)] hover:text-[var(--hp-text-strong)]"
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
              className={`inline-flex h-8 items-center gap-1 rounded-lg border px-2 text-[11px] font-medium transition-colors ${
                searchContentMode
                  ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                  : 'border-[var(--hp-border)] bg-[var(--hp-surface)] text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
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
              className={`h-8 rounded-lg border px-2 font-mono text-[11px] font-medium transition-colors ${
                searchCaseSensitive
                  ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                  : 'border-[var(--hp-border)] bg-[var(--hp-surface)] text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
              }`}
            >
              Aa
            </button>

            <Button variant="secondary" size="sm" type="submit" loading={searching}>
              Search
            </Button>
          </form>
        </div>

        {/* Error banner */}
        {dirError ? (
          <div className="border-b border-[var(--hp-border)] p-3">
            <ErrorBanner error={dirError} onDismiss={() => setDirError(null)} />
          </div>
        ) : null}

        {/* Focused 2-Pane Workspace: Collapsible Folder Tree + Spacious File Table */}
        <div className="flex min-h-[480px] flex-col lg:flex-row">
          {/* Left Pane: Collapsible Folder Tree */}
          {showTree && (
            <aside
              aria-label="Folder tree"
              className="w-full shrink-0 border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3 lg:w-60 lg:border-b-0 lg:border-r"
            >
              <div className="mb-2 flex items-center justify-between px-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
                <span>Folders</span>
                <span className="font-mono text-[10px] text-[var(--hp-text-muted)]">/</span>
              </div>

              <div className="max-h-[460px] overflow-y-auto pr-1">
                <div
                  className={`flex items-center gap-1 rounded-lg px-1.5 py-1.5 text-xs transition-colors ${
                    currentPath === ''
                      ? 'bg-[var(--hp-accent-soft)] font-medium text-[var(--hp-accent-text)]'
                      : 'text-[var(--hp-text)] hover:bg-[var(--hp-subtle)]'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => void toggleTreeExpand('')}
                    aria-label={expandedDirs.has('') ? 'Collapse root' : 'Expand root'}
                    className="rounded p-0.5 text-[var(--hp-text-muted)] hover:text-[var(--hp-text-strong)]"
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
                    <FolderOpen
                      className="h-3.5 w-3.5 shrink-0 text-[var(--hp-accent)]"
                      aria-hidden="true"
                    />
                    <span className="truncate font-mono">/</span>
                  </button>
                </div>

                {expandedDirs.has('') && renderTreeBranch('', 1)}
              </div>
            </aside>
          )}

          {/* Right Pane: Spacious File List OR Search Results */}
          <div className="min-w-0 flex-1 overflow-x-auto bg-[var(--hp-surface)]">
            {searchResults !== null ? (
              /* Search Results Panel */
              <div className="p-4" data-testid="search-results-panel">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] px-3.5 py-2.5 text-xs">
                  <div className="flex items-center gap-2 text-[var(--hp-accent-text)]">
                    <FileSearch className="h-4 w-4 shrink-0" aria-hidden="true" />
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
                  <div className="overflow-hidden rounded-xl border border-[var(--hp-border)]">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-[11px] font-medium uppercase tracking-wider text-[var(--hp-text-secondary)]">
                          <th className="px-4 py-2.5">Match</th>
                          <th className="px-4 py-2.5 text-right">Size</th>
                          <th className="px-4 py-2.5 text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--hp-border)]">
                        {searchResults.map((match, idx) => (
                          <tr
                            key={`${match.entry.rel_path}:${match.line_number ?? idx}`}
                            className="hover:bg-[var(--hp-elevated)]"
                          >
                            <td className="px-4 py-2.5">
                              <button
                                type="button"
                                onClick={() => handleOpenEntry(match.entry)}
                                className="flex items-center gap-2 text-left font-mono text-[var(--hp-text-strong)] hover:text-[var(--hp-accent-text)]"
                              >
                                {getFileIcon(match.entry)}
                                <span>{match.entry.rel_path}</span>
                                {match.line_number ? (
                                  <span className="hp-num rounded bg-[var(--hp-accent-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--hp-accent-text)]">
                                    L{match.line_number}
                                  </span>
                                ) : null}
                              </button>
                              {match.line_snippet && (
                                <pre className="mt-1 truncate rounded bg-[var(--hp-elevated)] px-2 py-1 font-mono text-[11px] text-[var(--hp-text-secondary)]">
                                  {match.line_snippet}
                                </pre>
                              )}
                            </td>
                            <td className="hp-num px-4 py-2.5 text-right font-mono text-[var(--hp-text-secondary)]">
                              {match.entry.is_dir ? '—' : formatBytes(match.entry.size_bytes)}
                            </td>
                            <td className="px-4 py-2.5 text-right">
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
                <SkeletonTable rows={6} columns={4} />
              </div>
            ) : (
              /* Clean Human-Readable Directory Table (Name, Size, Modified, Actions) */
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-[11px] font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
                    <th className="w-10 px-4 py-2.5">
                      <input
                        type="checkbox"
                        aria-label="Select all entries"
                        checked={
                          sortedEntries.length > 0 &&
                          selectedPaths.size === sortedEntries.length
                        }
                        onChange={toggleSelectAll}
                        className="h-3.5 w-3.5 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)] focus:ring-2 focus:ring-[var(--hp-ring)]"
                      />
                    </th>
                    <th className="px-4 py-2.5">
                      <button
                        type="button"
                        onClick={() => handleSort('name')}
                        className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]"
                      >
                        Name {renderSortIcon('name')}
                      </button>
                    </th>
                    <th className="px-4 py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => handleSort('size')}
                        className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]"
                      >
                        Size {renderSortIcon('size')}
                      </button>
                    </th>
                    <th className="hidden px-4 py-2.5 md:table-cell">
                      <button
                        type="button"
                        onClick={() => handleSort('mod_time')}
                        className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]"
                      >
                        Modified {renderSortIcon('mod_time')}
                      </button>
                    </th>
                    <th className="px-4 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--hp-border)]">
                  {/* Up-level row */}
                  {currentPath !== '' && (
                    <tr className="hover:bg-[var(--hp-elevated)]">
                      <td className="px-4 py-2.5" />
                      <td colSpan={4} className="px-4 py-2.5">
                        <button
                          type="button"
                          onClick={() => navigateTo(parentRelPath(currentPath))}
                          className="inline-flex items-center gap-2 font-mono text-xs text-[var(--hp-text-secondary)] hover:text-[var(--hp-accent-text)]"
                        >
                          <CornerLeftUp className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>.. (Parent Directory)</span>
                        </button>
                      </td>
                    </tr>
                  )}

                  {sortedEntries.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="p-8">
                        <EmptyState
                          icon={<FolderOpen className="h-5 w-5" aria-hidden="true" />}
                          title="This directory is empty"
                          description={`No ${showHidden ? '' : 'visible '}files or folders inside /${currentPath || ''}.`}
                          action={
                            <div className="flex items-center gap-2">
                              <Button
                                variant="primary"
                                size="xs"
                                onClick={() => setUploadOpen(true)}
                                leftIcon={<Upload className="h-3.5 w-3.5" aria-hidden="true" />}
                              >
                                Upload
                              </Button>
                              <Button
                                variant="secondary"
                                size="xs"
                                onClick={() => setCreateMode({ open: true, isDir: false })}
                                leftIcon={<FilePlus2 className="h-3.5 w-3.5" aria-hidden="true" />}
                              >
                                New File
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
                      const isMenuOpen = openRowMenuPath === entry.rel_path;
                      const isArchive = !entry.is_dir && isArchiveFilename(entry.name);

                      return (
                        <tr
                          key={entry.rel_path}
                          onClick={() => handleRowClick(entry)}
                          onDoubleClick={() => handleOpenEntry(entry)}
                          className={`group cursor-pointer transition-colors ${
                            isSelected
                              ? 'bg-[var(--hp-accent-soft)]'
                              : isFocused
                                ? 'bg-[var(--hp-elevated)]'
                                : 'hover:bg-[var(--hp-elevated)]'
                          }`}
                        >
                          <td
                            className="px-4 py-2.5"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <input
                              type="checkbox"
                              aria-label={`Select ${entry.name}`}
                              checked={isSelected}
                              onChange={() => toggleSelectRow(entry)}
                              className="h-3.5 w-3.5 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)] focus:ring-2 focus:ring-[var(--hp-ring)]"
                            />
                          </td>

                          <td className="px-4 py-2.5">
                            <div className="flex items-center gap-2.5">
                              {getFileIcon(entry)}
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleOpenEntry(entry);
                                }}
                                className="truncate text-left font-mono text-[13px] font-medium text-[var(--hp-text-strong)] hover:text-[var(--hp-accent-text)] hover:underline"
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
                                  className="inline-flex items-center gap-1 rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 font-mono text-[10px] text-[var(--hp-text-secondary)]"
                                >
                                  <Link2 className="h-2.5 w-2.5" aria-hidden="true" />
                                  {entry.symlink_target ? `→ ${entry.symlink_target}` : 'link'}
                                </span>
                              )}
                            </div>
                          </td>

                          <td className="hp-num px-4 py-2.5 text-right font-mono text-xs text-[var(--hp-text-secondary)]">
                            {entry.is_dir ? '—' : formatBytes(entry.size_bytes)}
                          </td>

                          <td
                            className="hp-num hidden px-4 py-2.5 text-xs text-[var(--hp-text-secondary)] md:table-cell"
                            title={formatTimestamp(entry.mod_time)}
                          >
                            {formatRelativeDate(entry.mod_time)}
                          </td>

                          <td
                            className="px-4 py-2.5 text-right"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <div className="relative inline-flex items-center justify-end gap-1 opacity-75 transition-opacity group-hover:opacity-100 focus-within:opacity-100">
                              {!entry.is_dir && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setEditorTarget({ path: entry.rel_path, entry })
                                  }
                                  aria-label={`Edit ${entry.name}`}
                                  title="Edit file"
                                  className="rounded-md p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-accent-text)]"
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
                                  className="rounded-md p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
                                >
                                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => openDetailsFor(entry)}
                                aria-label={`Details for ${entry.name}`}
                                title="Details"
                                className="rounded-md p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
                              >
                                <Info className="h-3.5 w-3.5" aria-hidden="true" />
                              </button>

                              {/* Row "More" overflow menu */}
                              <div
                                className="relative"
                                ref={isMenuOpen ? menuContainerRef : undefined}
                              >
                                <button
                                  type="button"
                                  onClick={() =>
                                    setOpenRowMenuPath((prev) =>
                                      prev === entry.rel_path ? null : entry.rel_path,
                                    )
                                  }
                                  aria-label={`More actions for ${entry.name}`}
                                  aria-haspopup="menu"
                                  aria-expanded={isMenuOpen}
                                  title="More actions"
                                  className="rounded-md p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
                                >
                                  <MoreHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>

                                {isMenuOpen && (
                                  <div
                                    role="menu"
                                    aria-label={`Actions for ${entry.name}`}
                                    className="hp-animate-slide-up absolute right-0 top-full z-30 mt-1 w-44 overflow-hidden rounded-xl border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] p-1 text-left text-xs shadow-[var(--hp-shadow-overlay)]"
                                  >
                                    <button
                                      type="button"
                                      role="menuitem"
                                      onClick={() => {
                                        setOpenRowMenuPath(null);
                                        setRenameTarget(entry);
                                      }}
                                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-[var(--hp-text)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
                                    >
                                      <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                                      <span>Rename</span>
                                    </button>
                                    <button
                                      type="button"
                                      role="menuitem"
                                      onClick={() => {
                                        setOpenRowMenuPath(null);
                                        setChmodTargets([entry]);
                                      }}
                                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-[var(--hp-text)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
                                    >
                                      <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                                      <span>Permissions</span>
                                    </button>
                                    <button
                                      type="button"
                                      role="menuitem"
                                      onClick={() => {
                                        setOpenRowMenuPath(null);
                                        setCopyMoveTarget({ mode: 'copy', entry });
                                      }}
                                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-[var(--hp-text)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
                                    >
                                      <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                                      <span>Copy</span>
                                    </button>
                                    <button
                                      type="button"
                                      role="menuitem"
                                      onClick={() => {
                                        setOpenRowMenuPath(null);
                                        setCopyMoveTarget({ mode: 'move', entry });
                                      }}
                                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-[var(--hp-text)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
                                    >
                                      <FolderInput className="h-3.5 w-3.5" aria-hidden="true" />
                                      <span>Move</span>
                                    </button>
                                    {isArchive && (
                                      <button
                                        type="button"
                                        role="menuitem"
                                        onClick={() => {
                                          setOpenRowMenuPath(null);
                                          setExtractTarget(entry);
                                        }}
                                        className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-emerald-500 transition-colors hover:bg-emerald-500/10"
                                      >
                                        <FolderOutput className="h-3.5 w-3.5" aria-hidden="true" />
                                        <span>Extract</span>
                                      </button>
                                    )}
                                    <div className="my-1 h-px bg-[var(--hp-border)]" role="separator" />
                                    <button
                                      type="button"
                                      role="menuitem"
                                      onClick={() => {
                                        setOpenRowMenuPath(null);
                                        setDeleteTargets([entry]);
                                      }}
                                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-rose-500 transition-colors hover:bg-rose-500/10"
                                    >
                                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                                      <span>Delete</span>
                                    </button>
                                  </div>
                                )}
                              </div>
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
        </div>

        {/* Footer Status Strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--hp-border)] bg-[var(--hp-elevated)] px-4 py-2 text-[11px] text-[var(--hp-text-secondary)]">
          <div className="hp-num flex items-center gap-3 font-mono">
            <span>
              {sortedEntries.length} item{sortedEntries.length === 1 ? '' : 's'}
            </span>
            {selectedPaths.size > 0 && (
              <span className="font-medium text-[var(--hp-accent-text)]">
                {selectedPaths.size} selected
              </span>
            )}
          </div>
          <div className="font-mono text-[var(--hp-text-muted)]">
            /{currentPath || ''}
          </div>
        </div>
      </div>

      {/* Contextual Floating Selection Bar (ONLY visible when 1+ items are checked) */}
      {selectedEntries.length > 0 && (
        <div
          role="region"
          aria-label="Selection actions"
          data-testid="floating-selection-bar"
          className="hp-animate-slide-up sticky bottom-4 z-20 mx-auto flex w-fit max-w-full flex-wrap items-center gap-1.5 rounded-2xl border border-[var(--hp-border-strong)] bg-[var(--hp-surface)]/95 px-3.5 py-2 shadow-[var(--hp-shadow-overlay)] backdrop-blur-md"
        >
          <span className="hp-num mr-1 inline-flex items-center rounded-full bg-[var(--hp-accent-soft)] px-2.5 py-0.5 text-xs font-semibold text-[var(--hp-accent-text)]">
            {selectedEntries.length} selected
          </span>

          {canDownload && singleSelected && (
            <Button
              variant="secondary"
              size="xs"
              disabled={Boolean(downloadingPath)}
              loading={Boolean(downloadingPath && singleSelected.rel_path === downloadingPath)}
              onClick={() => void handleDownload(singleSelected)}
              leftIcon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Download
            </Button>
          )}

          {singleSelected && (
            <Button
              variant="secondary"
              size="xs"
              onClick={() => setCopyMoveTarget({ mode: 'move', entry: singleSelected })}
              leftIcon={<FolderInput className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Move
            </Button>
          )}

          {singleSelected && (
            <Button
              variant="secondary"
              size="xs"
              onClick={() => setCopyMoveTarget({ mode: 'copy', entry: singleSelected })}
              leftIcon={<Copy className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Copy
            </Button>
          )}

          <Button
            variant="secondary"
            size="xs"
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
            variant="secondary"
            size="xs"
            onClick={() => setChmodTargets(selectedEntries)}
            leftIcon={<Shield className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Permissions
          </Button>

          <Button
            variant="danger"
            size="xs"
            onClick={() => setDeleteTargets(selectedEntries)}
            leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Delete{selectedEntries.length > 1 ? ` (${selectedEntries.length})` : ''}
          </Button>

          <button
            type="button"
            onClick={() => setSelectedPaths(new Set())}
            aria-label="Clear selection"
            title="Clear selection"
            className="ml-0.5 rounded-lg p-1 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Slide-Over Details Inspector Drawer (Closed by default; opens on Details click) */}
      <Drawer
        open={showInspector}
        onClose={() => setShowInspector(false)}
        title={inspected ? inspected.name : 'File Details'}
        description={
          inspected
            ? `${inspected.is_dir ? 'Directory' : 'File'}${inspected.is_symlink ? ' · Symlink' : ''}`
            : 'Inspect permissions, ownership, checksum, and quick actions'
        }
        widthClassName="max-w-md"
      >
        <div data-testid="properties-inspector" className="space-y-5 text-xs">
          {inspected ? (
            <>
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-center gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)]">
                    {getFileIcon(inspected)}
                  </div>
                  <div className="min-w-0">
                    <div className="truncate font-mono text-sm font-semibold text-[var(--hp-text-strong)]">
                      {inspected.name}
                    </div>
                    <div className="mt-1 flex items-center gap-2">
                      <StatusBadge
                        status={inspected.writable ? 'active' : 'warning'}
                        label={inspected.writable ? 'Writable' : 'Read-only'}
                      />
                      {loadingStat && (
                        <Loader2
                          className="h-3.5 w-3.5 animate-spin text-[var(--hp-accent)]"
                          aria-hidden="true"
                        />
                      )}
                    </div>
                  </div>
                </div>
              </div>

              <CopyField value={`/${inspected.rel_path}`} label="Relative Path" />

              <dl className="grid grid-cols-2 gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5">
                <div>
                  <dt className="text-[11px] font-medium text-[var(--hp-text-secondary)]">Size</dt>
                  <dd className="hp-num mt-0.5 font-mono text-[var(--hp-text-strong)]">
                    {inspected.is_dir ? '—' : formatBytes(inspected.size_bytes)}
                  </dd>
                </div>
                <div>
                  <dt className="text-[11px] font-medium text-[var(--hp-text-secondary)]">
                    Owner UID:GID
                  </dt>
                  <dd className="hp-num mt-0.5 font-mono text-[var(--hp-text-strong)]">
                    {inspected.uid}:{inspected.gid}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-[11px] font-medium text-[var(--hp-text-secondary)]">
                    Permissions
                  </dt>
                  <dd className="hp-num mt-0.5 font-mono text-[var(--hp-accent-text)]">
                    {inspected.mode_octal}{' '}
                    (
                    {modeToSymbolic(
                      inspected.mode ||
                        (inspected.mode_octal ? parseOctalMode(inspected.mode_octal).mode : 0),
                    )}
                    )
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-[11px] font-medium text-[var(--hp-text-secondary)]">
                    MIME Type
                  </dt>
                  <dd
                    className="mt-0.5 truncate font-mono text-[var(--hp-text-strong)]"
                    title={inspected.mime_type || 'unknown'}
                  >
                    {inspected.mime_type || (inspected.is_dir ? 'inode/directory' : '—')}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-[11px] font-medium text-[var(--hp-text-secondary)]">
                    Modified
                  </dt>
                  <dd className="hp-num mt-0.5 font-mono text-[var(--hp-text-strong)]">
                    {formatTimestamp(inspected.mod_time)}
                  </dd>
                </div>
                {inspected.is_symlink && inspected.symlink_target && (
                  <div className="col-span-2">
                    <dt className="text-[11px] font-medium text-[var(--hp-text-secondary)]">
                      Symlink Target
                    </dt>
                    <dd className="mt-0.5 truncate font-mono text-[var(--hp-accent-text)]">
                      {inspected.symlink_target}
                    </dd>
                  </div>
                )}
              </dl>

              {!inspected.is_dir &&
                (loadingStat && !inspected.sha256 ? (
                  <Skeleton className="h-12 w-full" />
                ) : inspected.sha256 ? (
                  <CopyField
                    value={inspected.sha256}
                    label="SHA-256 Checksum"
                    copyLabel="SHA-256 copied"
                  />
                ) : null)}

              <div className="space-y-2 border-t border-[var(--hp-border)] pt-4">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
                  Quick Actions
                </div>
                <div className="flex flex-wrap gap-2">
                  {!inspected.is_dir && (
                    <Button
                      variant="primary"
                      size="xs"
                      onClick={() => {
                        setShowInspector(false);
                        setEditorTarget({ path: inspected.rel_path, entry: inspected });
                      }}
                      leftIcon={<FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />}
                    >
                      Edit
                    </Button>
                  )}
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={() => setChmodTargets([inspected])}
                    leftIcon={<Shield className="h-3.5 w-3.5" aria-hidden="true" />}
                  >
                    Permissions
                  </Button>
                  {!inspected.is_dir && (
                    <Button
                      variant="secondary"
                      size="xs"
                      onClick={() => void handleDownload(inspected)}
                      leftIcon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}
                    >
                      Download
                    </Button>
                  )}
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={() => setRenameTarget(inspected)}
                    leftIcon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}
                  >
                    Rename
                  </Button>
                  <Button
                    variant="danger"
                    size="xs"
                    onClick={() => {
                      setShowInspector(false);
                      setDeleteTargets([inspected]);
                    }}
                    leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                  >
                    Delete
                  </Button>
                </div>
              </div>
            </>
          ) : (
            <div className="rounded-xl border border-dashed border-[var(--hp-border-strong)] bg-[var(--hp-elevated)] p-6 text-center text-xs text-[var(--hp-text-secondary)]">
              Click <strong>Details</strong> on any file or folder row to inspect permissions,
              owner UID:GID, MIME type, symlink target, and SHA-256 digest.
            </div>
          )}
        </div>
      </Drawer>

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
