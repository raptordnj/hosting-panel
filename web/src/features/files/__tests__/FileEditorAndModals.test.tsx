import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ThemeProvider } from '../../../lib/theme';
import { ToastProvider } from '../../../components/ui';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { CodeEditorModal } from '../CodeEditorModal';
import { ChmodModal } from '../ChmodModal';
import {
  CompressModal,
  CopyMoveModal,
  CreateEntryModal,
  DeleteConfirmModal,
  ExtractModal,
  RenameModal,
} from '../FileActionModals';
import { UploadDropzone } from '../UploadDropzone';
import {
  baseName,
  computeLineDiff,
  detectEditorLanguage,
  formatBytes,
  formatOctalMode,
  isArchiveFilename,
  isImmutableReleasePath,
  joinRelPath,
  matrixToMode,
  modeToMatrix,
  modeToSymbolic,
  normalizeRelPath,
  parentRelPath,
  parseOctalMode,
  splitBreadcrumbs,
  validateEntryName,
} from '../fileUtils';
import { MAX_UPLOAD_BYTES, type FileContentResponse, type FileEntry } from '../filesApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function renderWithProviders(ui: React.ReactElement, theme: 'light' | 'dark' = 'light') {
  return render(
    <ThemeProvider initialTheme={theme}>
      <ToastProvider>{ui}</ToastProvider>
    </ThemeProvider>,
  );
}

const sampleFileEntry: FileEntry = {
  name: 'app.ts',
  rel_path: 'src/app.ts',
  is_dir: false,
  is_symlink: false,
  size_bytes: 128,
  mode_octal: '0644',
  mode: 0o644,
  uid: 1001,
  gid: 1001,
  mod_time: '2026-12-30T08:00:00Z',
  mime_type: 'text/typescript',
  writable: true,
};

const sampleArchiveEntry: FileEntry = {
  name: 'release.tar.gz',
  rel_path: 'backups/release.tar.gz',
  is_dir: false,
  is_symlink: false,
  size_bytes: 4096,
  mode_octal: '0640',
  mode: 0o640,
  uid: 1001,
  gid: 1001,
  mod_time: '2026-12-30T08:00:00Z',
  mime_type: 'application/gzip',
  writable: true,
};

describe('fileUtils helpers', () => {
  it('formats byte sizes and normalizes POSIX jail-relative paths', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(-5)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.50 KB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5.00 MB');

    expect(normalizeRelPath('///shared\\uploads/../logs/./app.log')).toBe('shared/logs/app.log');
    expect(normalizeRelPath('../../etc/passwd')).toBe('etc/passwd');
    expect(joinRelPath('shared/', '/config.json')).toBe('shared/config.json');
    expect(joinRelPath('', 'index.php')).toBe('index.php');
    expect(parentRelPath('shared/logs/app.log')).toBe('shared/logs');
    expect(parentRelPath('index.php')).toBe('');
    expect(baseName('shared/logs/app.log')).toBe('app.log');
    expect(splitBreadcrumbs('releases/20261230/public')).toEqual([
      { label: 'releases', path: 'releases' },
      { label: '20261230', path: 'releases/20261230' },
      { label: 'public', path: 'releases/20261230/public' },
    ]);
  });

  it('detects immutable release paths, archives, editor languages, and validates filenames', () => {
    expect(isImmutableReleasePath('releases')).toBe(true);
    expect(isImmutableReleasePath('releases/20261230/app.js')).toBe(true);
    expect(isImmutableReleasePath('shared/releases')).toBe(false);

    expect(isArchiveFilename('backup.tar.gz')).toBe(true);
    expect(isArchiveFilename('bundle.ZIP')).toBe(true);
    expect(isArchiveFilename('server.ts')).toBe(false);

    expect(validateEntryName('')).toMatch(/required/i);
    expect(validateEntryName('..')).toMatch(/cannot be/i);
    expect(validateEntryName('foo/bar')).toMatch(/path separators/i);
    expect(validateEntryName('bad\x00name')).toMatch(/control characters/i);
    expect(validateEntryName('valid_file.ts')).toBeNull();

    expect(detectEditorLanguage('index.tsx')).toEqual({ id: 'tsx', label: 'TSX' });
    expect(detectEditorLanguage('views/home.blade.php')).toEqual({
      id: 'php',
      label: 'PHP / Blade',
    });
    expect(detectEditorLanguage('unknown', 'application/json')).toEqual({
      id: 'json',
      label: 'JSON',
    });
    expect(detectEditorLanguage('README')).toEqual({ id: 'text', label: 'Plain Text' });
  });

  it('parses octal modes, rejects setuid/setgid/sticky/zero modes, converts matrix/symbolic, and diffs lines', () => {
    expect(parseOctalMode('0644')).toEqual({ valid: true, mode: 0o644, octal: '0644' });
    expect(parseOctalMode('750')).toEqual({ valid: true, mode: 0o750, octal: '0750' });
    expect(parseOctalMode('4755').valid).toBe(false);
    expect(parseOctalMode('4755').error).toMatch(/setuid, setgid, sticky/i);
    expect(parseOctalMode('2755').valid).toBe(false);
    expect(parseOctalMode('1777').valid).toBe(false);
    expect(parseOctalMode('0000').valid).toBe(false);
    expect(parseOctalMode('0899').valid).toBe(false);

    const matrix = modeToMatrix(0o750);
    expect(matrix.owner).toEqual({ read: true, write: true, execute: true });
    expect(matrix.group).toEqual({ read: true, write: false, execute: true });
    expect(matrix.other).toEqual({ read: false, write: false, execute: false });
    expect(matrixToMode(matrix)).toBe(0o750);
    expect(formatOctalMode(0o640)).toBe('0640');
    expect(modeToSymbolic(0o750)).toBe('rwxr-x---');

    const diff = computeLineDiff('a\nb\nc', 'a\nb2\nc\nd');
    expect(diff.additions).toBe(2);
    expect(diff.deletions).toBe(1);
    expect(diff.lines.some((l) => l.type === 'removed' && l.text === 'b')).toBe(true);
    expect(diff.lines.some((l) => l.type === 'added' && l.text === 'b2')).toBe(true);
    expect(diff.lines.some((l) => l.type === 'added' && l.text === 'd')).toBe(true);
  });
});

describe('CodeEditorModal, ChmodModal, FileActionModals & UploadDropzone', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('csrf-files-token');
    vi.restoreAllMocks();
  });

  it('CodeEditorModal tracks dirty state, prompts on dirty close, saves with .bak backup toggle, and guards binary files', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onSaved = vi.fn();
    let savedBody: unknown = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');

      if (parsed.pathname === '/api/v1/apps/app-1/files/content' && init?.method === 'GET') {
        expect(init.cache).toBe('no-store');
        const path = parsed.searchParams.get('path');
        if (path === 'src/app.ts') {
          const res: FileContentResponse = {
            path: 'src/app.ts',
            content: 'export const env = "dev";',
            encoding: 'utf-8',
            total_size_bytes: 25,
            truncated: false,
            is_binary: false,
            mime_type: 'text/typescript',
            sha256: 'sha-orig-1',
            mod_time: '2026-12-30T08:00:00Z',
          };
          return jsonResponse(res);
        }
        if (path === 'bin/icon.png') {
          const res: FileContentResponse = {
            path: 'bin/icon.png',
            content: '',
            encoding: 'base64',
            total_size_bytes: 2048,
            truncated: false,
            is_binary: true,
            mime_type: 'image/png',
            sha256: 'sha-bin-99',
            mod_time: '2026-12-30T08:00:00Z',
          };
          return jsonResponse(res);
        }
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/content' && init?.method === 'PUT') {
        savedBody = JSON.parse(String(init.body));
        return jsonResponse({
          path: 'src/app.ts',
          size_bytes: 26,
          sha256: 'sha-next-2',
          backup_rel_path: 'src/app.ts.bak',
          mod_time: '2026-12-30T09:00:00Z',
        });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    const { rerender } = renderWithProviders(
      <CodeEditorModal
        open
        appId="app-1"
        filePath="src/app.ts"
        entry={sampleFileEntry}
        onClose={onClose}
        onSaved={onSaved}
      />,
    );

    const dialog = await screen.findByRole('dialog', { name: 'Code Editor: src/app.ts' });
    expect(within(dialog).getByTestId('editor-language-badge')).toHaveTextContent('TypeScript');
    expect(within(dialog).getByTestId('editor-perms-badge')).toHaveTextContent('0644');

    const saveBtn = await within(dialog).findByRole('button', { name: /save changes/i });
    expect(saveBtn).toBeDisabled();

    // Modify CodeMirror line to trigger dirty state
    const cmContent = await within(dialog).findByTestId('codemirror-content');
    const firstLine = cmContent.querySelector('.cm-line');
    expect(firstLine).not.toBeNull();
    firstLine!.textContent = 'export const env = "prod";';

    expect(await within(dialog).findByTestId('editor-dirty-indicator')).toBeInTheDocument();
    expect(saveBtn).toBeEnabled();

    // Requesting close while dirty shows discard confirmation bar instead of closing immediately
    await user.click(within(dialog).getByLabelText('Close editor'));
    expect(onClose).not.toHaveBeenCalled();
    expect(within(dialog).getByText(/you have unsaved changes/i)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /keep editing/i }));

    // Toggle .bak backup and save
    await user.click(within(dialog).getByLabelText(/create .*\.bak.* backup/i));
    await user.click(saveBtn);

    await waitFor(() => {
      expect(savedBody).toEqual({
        path: 'src/app.ts',
        content: 'export const env = "prod";',
        create_backup: true,
        expected_sha256: 'sha-orig-1',
      });
    });
    expect(onSaved).toHaveBeenCalledTimes(1);
    expect(within(dialog).queryByTestId('editor-dirty-indicator')).not.toBeInTheDocument();
    expect(within(dialog).getByText(/Backup: src\/app\.ts\.bak/)).toBeInTheDocument();

    // Rerender with a binary file -> refusal guard renders instead of editor
    rerender(
      <ThemeProvider initialTheme="dark">
        <ToastProvider>
          <CodeEditorModal
            open
            appId="app-1"
            filePath="bin/icon.png"
            entry={{ ...sampleFileEntry, name: 'icon.png', rel_path: 'bin/icon.png' }}
            onClose={onClose}
          />
        </ToastProvider>
      </ThemeProvider>,
    );

    const guard = await screen.findByTestId('binary-file-guard');
    expect(guard).toHaveTextContent(/Binary File Cannot Be Edited Inline/i);
    expect(guard).toHaveTextContent('sha-bin-99');
  });

  it('ChmodModal updates octal/symbolic preview live, rejects setuid 4755, and submits valid chmod', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onSuccess = vi.fn();
    let submitted: unknown = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps/app-1/files/chmod' && init?.method === 'POST') {
        submitted = JSON.parse(String(init.body));
        return jsonResponse({ updated_count: 1, mode_octal: '0640' });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderWithProviders(
      <ChmodModal
        open
        appId="app-1"
        entries={[sampleFileEntry]}
        onClose={onClose}
        onSuccess={onSuccess}
      />,
    );

    const dialog = screen.getByRole('dialog', { name: 'Change Permissions (chmod)' });
    const octalInput = within(dialog).getByLabelText('Numeric Octal Mode') as HTMLInputElement;
    expect(octalInput.value).toBe('0644');
    expect(within(dialog).getByTestId('chmod-symbolic')).toHaveTextContent('rw-r--r--');

    // Enter forbidden setuid mode 4755 -> error alert & disabled submit
    await user.clear(octalInput);
    await user.type(octalInput, '4755');
    expect(within(dialog).getByRole('alert')).toHaveTextContent(/setuid, setgid, sticky/i);
    expect(within(dialog).getByRole('button', { name: /apply/i })).toBeDisabled();

    // Select 0640 preset -> clears error and updates symbolic preview
    await user.click(within(dialog).getByRole('button', { name: '0640 Config / Secret' }));
    expect(octalInput.value).toBe('0640');
    expect(within(dialog).getByTestId('chmod-symbolic')).toHaveTextContent('rw-r-----');

    await user.click(within(dialog).getByRole('button', { name: /apply 0640/i }));

    await waitFor(() => {
      expect(submitted).toEqual({
        paths: ['src/app.ts'],
        mode: '0640',
        recursive: false,
      });
    });
    expect(onSuccess).toHaveBeenCalledTimes(1);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('FileActionModals handle create, rename, copy/move, compress, extract, and delete flows', async () => {
    const user = userEvent.setup();
    const calls: Array<{ path: string; body: unknown }> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ path: url, body });

      if (url === '/api/v1/apps/app-1/files/create') {
        return jsonResponse({ ...sampleFileEntry, name: 'new.env', rel_path: 'shared/new.env' }, 201);
      }
      if (url === '/api/v1/apps/app-1/files/move') {
        return jsonResponse({ ...sampleFileEntry, name: 'main.ts', rel_path: 'src/main.ts' });
      }
      if (url === '/api/v1/apps/app-1/files/copy') {
        return jsonResponse({ entry: sampleFileEntry, bytes_copied: 128, files_copied: 1 });
      }
      if (url === '/api/v1/apps/app-1/files/compress') {
        return jsonResponse({ archive_path: 'src/app.zip', size_bytes: 512, entry_count: 1 });
      }
      if (url === '/api/v1/apps/app-1/files/extract') {
        return jsonResponse({ destination: 'shared/out', extracted_count: 3, total_bytes: 1024 });
      }
      if (url === '/api/v1/apps/app-1/files/delete') {
        return jsonResponse({ deleted_count: 1, trashed_ids: [] });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    // 1. CreateEntryModal (rejects invalid path separator, then creates file)
    const onCreated = vi.fn();
    const createView = renderWithProviders(
      <CreateEntryModal
        open
        appId="app-1"
        currentPath="shared"
        isDir={false}
        onClose={vi.fn()}
        onCreated={onCreated}
      />,
    );
    const nameInput = screen.getByLabelText('File Name');
    await user.type(nameInput, '../bad');
    expect(screen.getByText(/must not contain path separators/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /create file/i })).toBeDisabled();

    await user.clear(nameInput);
    await user.type(nameInput, 'new.env');
    await user.click(screen.getByRole('button', { name: /create file/i }));
    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(1));
    createView.unmount();

    // 2. RenameModal
    const onRenamed = vi.fn();
    const renameView = renderWithProviders(
      <RenameModal
        open
        appId="app-1"
        entry={sampleFileEntry}
        onClose={vi.fn()}
        onRenamed={onRenamed}
      />,
    );
    const renameInput = screen.getByLabelText('New Name');
    await user.clear(renameInput);
    await user.type(renameInput, 'main.ts');
    await user.click(screen.getByRole('button', { name: /^rename$/i }));
    await waitFor(() => expect(onRenamed).toHaveBeenCalledTimes(1));
    renameView.unmount();

    // 3. CopyMoveModal (copy)
    const onCopied = vi.fn();
    const copyView = renderWithProviders(
      <CopyMoveModal
        open
        mode="copy"
        appId="app-1"
        entry={sampleFileEntry}
        onClose={vi.fn()}
        onSuccess={onCopied}
      />,
    );
    await user.click(screen.getByRole('button', { name: /^copy$/i }));
    await waitFor(() => expect(onCopied).toHaveBeenCalledTimes(1));
    copyView.unmount();

    // 4. CompressModal (.zip)
    const onCompressed = vi.fn();
    const compressView = renderWithProviders(
      <CompressModal
        open
        appId="app-1"
        currentPath="src"
        entries={[sampleFileEntry]}
        onClose={vi.fn()}
        onCompressed={onCompressed}
      />,
    );
    await user.click(screen.getByRole('button', { name: '.zip' }));
    expect((screen.getByLabelText('Archive Filename') as HTMLInputElement).value).toBe('app.zip');
    await user.click(screen.getByRole('button', { name: /create archive/i }));
    await waitFor(() => expect(onCompressed).toHaveBeenCalledTimes(1));
    compressView.unmount();

    // 5. ExtractModal
    const onExtracted = vi.fn();
    const extractView = renderWithProviders(
      <ExtractModal
        open
        appId="app-1"
        currentPath="shared/out"
        archiveEntry={sampleArchiveEntry}
        onClose={vi.fn()}
        onExtracted={onExtracted}
      />,
    );
    await user.click(screen.getByRole('button', { name: /extract here/i }));
    await waitFor(() => expect(onExtracted).toHaveBeenCalledTimes(1));
    extractView.unmount();

    // 6. DeleteConfirmModal (permanent delete)
    const onDeleted = vi.fn();
    renderWithProviders(
      <DeleteConfirmModal
        open
        appId="app-1"
        entries={[sampleFileEntry]}
        onClose={vi.fn()}
        onDeleted={onDeleted}
      />,
    );
    await user.click(screen.getByLabelText(/permanent delete/i));
    await user.click(screen.getByRole('button', { name: /delete permanently/i }));
    await waitFor(() => expect(onDeleted).toHaveBeenCalledTimes(1));

    expect(calls).toEqual([
      { path: '/api/v1/apps/app-1/files/create', body: { path: 'shared/new.env', is_dir: false, mode: '0644' } },
      { path: '/api/v1/apps/app-1/files/move', body: { src: 'src/app.ts', dst: 'src/main.ts', overwrite: false } },
      { path: '/api/v1/apps/app-1/files/copy', body: { src: 'src/app.ts', dst: 'src/app.ts.copy' } },
      { path: '/api/v1/apps/app-1/files/compress', body: { paths: ['src/app.ts'], destination: 'src/app.zip', format: 'zip' } },
      { path: '/api/v1/apps/app-1/files/extract', body: { archive_path: 'backups/release.tar.gz', destination: 'shared/out' } },
      { path: '/api/v1/apps/app-1/files/delete', body: { paths: ['src/app.ts'], permanent: true } },
    ]);
  });

  it('UploadDropzone rejects oversized files > 64 MiB, accepts drag-and-drop, and uploads valid files with mode + CSRF', async () => {
    const user = userEvent.setup();
    const onUploaded = vi.fn();
    const uploadedMeta: Array<{ name: string; path: string; mode: string | null }> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps/app-1/files/upload' && init?.method === 'POST') {
        expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('csrf-files-token');
        const fd = init.body as FormData;
        const file = fd.get('file') as File;
        uploadedMeta.push({
          name: file.name,
          path: String(fd.get('path') ?? ''),
          mode: fd.get('mode') ? String(fd.get('mode')) : null,
        });
        return jsonResponse({ path: `shared/${file.name}`, size_bytes: file.size, mod_time: '2026-12-30T09:00:00Z' }, 201);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderWithProviders(
      <UploadDropzone
        open
        appId="app-1"
        currentPath="shared"
        onClose={vi.fn()}
        onUploaded={onUploaded}
      />,
    );

    const drawer = screen.getByRole('dialog', { name: 'Upload Files' });
    await user.selectOptions(within(drawer).getByLabelText('Mode'), '0640');

    // Oversized file flagged immediately without upload
    const oversized = new File(['x'], 'huge.bin', { type: 'application/octet-stream' });
    Object.defineProperty(oversized, 'size', { value: MAX_UPLOAD_BYTES + 1 });

    const validFile = new File(['hello'], 'deploy.sh', { type: 'text/x-shellscript' });

    const dropzone = within(drawer).getByRole('region', { name: 'File upload dropzone' });
    fireEvent.drop(dropzone, {
      dataTransfer: { files: [oversized, validFile] },
    });

    expect(await within(drawer).findByText('huge.bin')).toBeInTheDocument();
    expect(within(drawer).getByText(/exceeds maximum 64 MiB upload limit/i)).toBeInTheDocument();
    expect(within(drawer).getByText('deploy.sh')).toBeInTheDocument();

    // Only the 1 valid file is counted in the Upload button
    await user.click(within(drawer).getByRole('button', { name: /upload \(1\)/i }));

    await waitFor(() => {
      expect(uploadedMeta).toEqual([{ name: 'deploy.sh', path: 'shared', mode: '0640' }]);
    });
    expect(onUploaded).toHaveBeenCalledTimes(1);
    expect(within(drawer).getByText('Uploaded')).toBeInTheDocument();

    // Clear Completed removes uploaded item while leaving failed oversized item until manually removed
    await user.click(within(drawer).getByRole('button', { name: /clear completed/i }));
    expect(within(drawer).queryByText('deploy.sh')).not.toBeInTheDocument();
    expect(within(drawer).getByText('huge.bin')).toBeInTheDocument();

    await user.click(within(drawer).getByRole('button', { name: 'Remove huge.bin' }));
    expect(within(drawer).queryByText('huge.bin')).not.toBeInTheDocument();
  });
});
