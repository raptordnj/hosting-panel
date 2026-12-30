import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ThemeProvider } from '../../../lib/theme';
import { ToastProvider } from '../../../components/ui';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { FileManagerView } from '../FileManagerView';
import type {
  FileContentResponse,
  FileEntry,
  ListDirectoryResponse,
  SearchFilesResponse,
} from '../filesApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const ROOT_ENTRIES: FileEntry[] = [
  {
    name: 'current',
    rel_path: 'current',
    is_dir: true,
    is_symlink: true,
    symlink_target: 'releases/20261230',
    size_bytes: 0,
    mode_octal: '0755',
    mode: 0o755,
    uid: 1001,
    gid: 1001,
    mod_time: '2026-12-30T08:00:00Z',
    writable: true,
  },
  {
    name: 'releases',
    rel_path: 'releases',
    is_dir: true,
    is_symlink: false,
    size_bytes: 0,
    mode_octal: '0755',
    mode: 0o755,
    uid: 1001,
    gid: 1001,
    mod_time: '2026-12-30T07:30:00Z',
    writable: true,
  },
  {
    name: 'shared',
    rel_path: 'shared',
    is_dir: true,
    is_symlink: false,
    size_bytes: 0,
    mode_octal: '0750',
    mode: 0o750,
    uid: 1001,
    gid: 1001,
    mod_time: '2026-12-30T07:45:00Z',
    writable: true,
  },
  {
    name: 'server.ts',
    rel_path: 'server.ts',
    is_dir: false,
    is_symlink: false,
    size_bytes: 2048,
    mode_octal: '0644',
    mode: 0o644,
    uid: 1001,
    gid: 1001,
    mod_time: '2026-12-30T08:15:00Z',
    mime_type: 'text/typescript',
    writable: true,
  },
  {
    name: 'backup.tar.gz',
    rel_path: 'backup.tar.gz',
    is_dir: false,
    is_symlink: false,
    size_bytes: 16384,
    mode_octal: '0640',
    mode: 0o640,
    uid: 1001,
    gid: 1001,
    mod_time: '2026-12-30T06:00:00Z',
    mime_type: 'application/gzip',
    writable: true,
  },
  {
    name: 'logo.png',
    rel_path: 'logo.png',
    is_dir: false,
    is_symlink: false,
    size_bytes: 4096,
    mode_octal: '0644',
    mode: 0o644,
    uid: 1001,
    gid: 1001,
    mod_time: '2026-12-30T05:00:00Z',
    mime_type: 'image/png',
    writable: true,
  },
];

const HIDDEN_ENV_ENTRY: FileEntry = {
  name: '.env',
  rel_path: '.env',
  is_dir: false,
  is_symlink: false,
  size_bytes: 128,
  mode_octal: '0640',
  mode: 0o640,
  uid: 0,
  gid: 1001,
  mod_time: '2026-12-30T08:20:00Z',
  mime_type: 'text/plain',
  writable: true,
};

const RELEASES_ENTRIES: FileEntry[] = [
  {
    name: '20261230',
    rel_path: 'releases/20261230',
    is_dir: true,
    is_symlink: false,
    size_bytes: 0,
    mode_octal: '0755',
    mode: 0o755,
    uid: 1001,
    gid: 1001,
    mod_time: '2026-12-30T08:00:00Z',
    writable: true,
  },
];

const SHARED_ENTRIES: FileEntry[] = [
  {
    name: 'uploads',
    rel_path: 'shared/uploads',
    is_dir: true,
    is_symlink: false,
    size_bytes: 0,
    mode_octal: '0750',
    mode: 0o750,
    uid: 1001,
    gid: 1001,
    mod_time: '2026-12-30T08:05:00Z',
    writable: true,
  },
];

function renderView() {
  return render(
    <ThemeProvider initialTheme="light">
      <ToastProvider>
        <FileManagerView appId="app-1" appName="acme-portal" />
      </ToastProvider>
    </ThemeProvider>,
  );
}

describe('FileManagerView — Calm 2-Pane Workspace', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('csrf-test-token');
    vi.restoreAllMocks();
  });

  it('opens in calm 2-pane mode (inspector closed, floating bar hidden), opens Details Drawer with stat SHA-256, and toggles hidden files', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');

      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        expect(init?.cache).toBe('no-store');
        expect(init?.credentials).toBe('include');
        const hidden = parsed.searchParams.get('hidden') === 'true';
        const res: ListDirectoryResponse = {
          path: '',
          entries: hidden ? [...ROOT_ENTRIES, HIDDEN_ENV_ENTRY] : ROOT_ENTRIES,
        };
        return jsonResponse(res);
      }

      if (parsed.pathname === '/api/v1/apps/app-1/files/stat') {
        const p = parsed.searchParams.get('path');
        if (p === 'server.ts') {
          return jsonResponse({
            ...ROOT_ENTRIES[3],
            sha256: 'deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567',
          });
        }
      }

      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();

    // Directory entries appear in clean 2-pane view
    expect(await screen.findByText('server.ts')).toBeInTheDocument();
    expect(screen.getByText('backup.tar.gz')).toBeInTheDocument();
    expect(screen.queryByText('.env')).not.toBeInTheDocument();

    // Calm 2-pane defaults: Details Drawer closed, Floating Selection Bar hidden, no raw octal column
    expect(screen.queryByTestId('properties-inspector')).not.toBeInTheDocument();
    expect(screen.queryByTestId('floating-selection-bar')).not.toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: /perms/i })).not.toBeInTheDocument();

    // Primary 4-button toolbar visible
    expect(screen.getByRole('button', { name: /^upload$/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /new file/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /new folder/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^search$/i })).toBeInTheDocument();

    // Clicking Details on server.ts opens slide-over Drawer and loads SHA-256 + UID:GID + permissions
    await user.click(screen.getByLabelText('Details for server.ts'));

    const drawer = await screen.findByRole('dialog', { name: 'server.ts' });
    const inspector = within(drawer).getByTestId('properties-inspector');
    expect(
      await within(inspector).findByText(
        'deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567',
      ),
    ).toBeInTheDocument();
    expect(within(inspector).getByText('1001:1001')).toBeInTheDocument();
    expect(within(inspector).getByText('text/typescript')).toBeInTheDocument();
    expect(within(inspector).getByText(/0644 \(rw-r--r--\)/)).toBeInTheDocument();

    // Close Drawer
    await user.click(within(drawer).getByLabelText('Close drawer'));
    expect(screen.queryByTestId('properties-inspector')).not.toBeInTheDocument();

    // Toggle hidden files on -> reloads with hidden=true
    await user.click(screen.getByLabelText('Toggle hidden files'));
    expect(await screen.findByText('.env')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/apps/app-1/files/list?hidden=true',
      expect.objectContaining({ cache: 'no-store', credentials: 'include' }),
    );
  });

  it('reveals contextual floating selection bar only when 1+ files are checked and clears cleanly', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');
      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        return jsonResponse({ path: '', entries: ROOT_ENTRIES });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();
    await screen.findByText('server.ts');

    expect(screen.queryByTestId('floating-selection-bar')).not.toBeInTheDocument();

    // Select 1 file -> floating bar appears with Download, Move, Copy, Compress, Permissions, Delete
    await user.click(screen.getByLabelText('Select server.ts'));
    const bar = await screen.findByTestId('floating-selection-bar');
    expect(bar).toHaveTextContent('1 selected');
    expect(within(bar).getByRole('button', { name: /^download$/i })).toBeInTheDocument();
    expect(within(bar).getByRole('button', { name: /^move$/i })).toBeInTheDocument();
    expect(within(bar).getByRole('button', { name: /^copy$/i })).toBeInTheDocument();
    expect(within(bar).getByRole('button', { name: /^compress$/i })).toBeInTheDocument();
    expect(within(bar).getByRole('button', { name: /^permissions$/i })).toBeInTheDocument();
    expect(within(bar).getByRole('button', { name: /^delete$/i })).toBeInTheDocument();

    // Select a second file -> count updates to 2 selected, multi-item Delete (2) shown
    await user.click(screen.getByLabelText('Select logo.png'));
    expect(bar).toHaveTextContent('2 selected');
    expect(within(bar).getByRole('button', { name: /delete \(2\)/i })).toBeInTheDocument();
    expect(within(bar).queryByRole('button', { name: /^move$/i })).not.toBeInTheDocument();

    // Clear selection hides floating bar
    await user.click(within(bar).getByLabelText('Clear selection'));
    expect(screen.queryByTestId('floating-selection-bar')).not.toBeInTheDocument();
  });

  it('navigates folders, shows Immutable Release Banner in releases/*, supports direct path jump and breadcrumbs', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');
      const path = parsed.searchParams.get('path') ?? '';

      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        if (path === 'releases') {
          return jsonResponse({ path: 'releases', entries: RELEASES_ENTRIES });
        }
        if (path === 'releases/20261230') {
          return jsonResponse({ path: 'releases/20261230', entries: [] });
        }
        if (path === 'shared') {
          return jsonResponse({ path: 'shared', entries: SHARED_ENTRIES });
        }
        return jsonResponse({ path: '', entries: ROOT_ENTRIES });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();

    // Click into releases/ folder in center table
    await screen.findByText('server.ts');
    expect(screen.queryByTestId('immutable-release-banner')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'releases/' }));

    // Immutable Release Banner appears
    const banner = await screen.findByTestId('immutable-release-banner');
    expect(banner).toHaveTextContent(/Immutable Release Snapshot/i);
    expect(banner).toHaveTextContent(/shared\//i);
    expect(await screen.findByText('20261230/')).toBeInTheDocument();

    // Quick-jump from banner into shared/
    await user.click(within(banner).getByRole('button', { name: /jump to shared\//i }));
    expect(await screen.findByText('uploads/')).toBeInTheDocument();
    expect(screen.queryByTestId('immutable-release-banner')).not.toBeInTheDocument();

    // Direct path jump into releases/20261230
    await user.click(screen.getByLabelText('Direct path jump'));
    const jumpInput = screen.getByLabelText('Jump to relative path');
    await user.clear(jumpInput);
    await user.type(jumpInput, 'releases/20261230{Enter}');

    expect(await screen.findByTestId('immutable-release-banner')).toBeInTheDocument();
    const breadcrumb = screen.getByRole('navigation', { name: 'Directory breadcrumb' });
    expect(within(breadcrumb).getByRole('button', { name: 'releases' })).toBeInTheDocument();
    expect(within(breadcrumb).getByRole('button', { name: '20261230' })).toBeInTheDocument();

    // Click parent directory row
    await user.click(screen.getByRole('button', { name: /\.\. \(Parent Directory\)/i }));
    expect(await screen.findByText('20261230/')).toBeInTheDocument();
  });

  it('supports filename search and content grep mode with line numbers and snippets', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');

      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        return jsonResponse({ path: '', entries: ROOT_ENTRIES });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/search') {
        const isContent = parsed.searchParams.get('content') === 'true';
        const res: SearchFilesResponse = isContent
          ? {
              truncated: false,
              matches: [
                {
                  entry: ROOT_ENTRIES[3],
                  line_number: 42,
                  line_snippet: 'const dbHost = process.env.DB_HOST;',
                },
              ],
            }
          : {
              truncated: false,
              matches: [{ entry: ROOT_ENTRIES[3] }],
            };
        return jsonResponse(res);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();
    await screen.findByText('server.ts');

    // Toggle Content Grep mode on
    const grepToggle = screen.getByRole('button', { name: /filename/i });
    await user.click(grepToggle);
    expect(screen.getByRole('button', { name: /content grep/i })).toHaveAttribute(
      'aria-pressed',
      'true',
    );

    const searchInput = screen.getByLabelText('Search files');
    await user.type(searchInput, 'DB_HOST{Enter}');

    const panel = await screen.findByTestId('search-results-panel');
    expect(within(panel).getByText('L42')).toBeInTheDocument();
    expect(within(panel).getByText(/const dbHost = process\.env\.DB_HOST;/)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/apps/app-1/files/search?q=DB_HOST&content=true',
      expect.objectContaining({ method: 'GET', cache: 'no-store' }),
    );

    // Clear search returns to directory table
    await user.click(within(panel).getByRole('button', { name: /back to directory/i }));
    expect(screen.queryByTestId('search-results-panel')).not.toBeInTheDocument();
    expect(screen.getByText('backup.tar.gz')).toBeInTheDocument();
  });

  it('creates new files and new folders with CSRF header and refreshes directory', async () => {
    const user = userEvent.setup();
    const entries = [...ROOT_ENTRIES];
    const createdPayloads: unknown[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');

      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        return jsonResponse({ path: '', entries: [...entries] });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/create' && init?.method === 'POST') {
        const headers = new Headers(init.headers);
        expect(headers.get('X-CSRF-Token')).toBe('csrf-test-token');
        const body = JSON.parse(String(init.body)) as {
          path: string;
          is_dir: boolean;
          mode?: string;
        };
        createdPayloads.push(body);
        const created: FileEntry = {
          name: body.path,
          rel_path: body.path,
          is_dir: body.is_dir,
          is_symlink: false,
          size_bytes: 0,
          mode_octal: body.mode || (body.is_dir ? '0755' : '0644'),
          mode: body.is_dir ? 0o755 : 0o644,
          uid: 1001,
          gid: 1001,
          mod_time: '2026-12-30T09:00:00Z',
          writable: true,
        };
        entries.push(created);
        return jsonResponse(created, 201);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();
    await screen.findByText('server.ts');

    // Create File
    await user.click(screen.getByRole('button', { name: /new file/i }));
    const fileDialog = await screen.findByRole('dialog', { name: 'New File' });
    await user.type(within(fileDialog).getByLabelText('File Name'), 'routes.php');
    await user.click(within(fileDialog).getByRole('button', { name: /create file/i }));

    expect(await screen.findByText('routes.php')).toBeInTheDocument();

    // Create Folder
    await user.click(screen.getByRole('button', { name: /new folder/i }));
    const folderDialog = await screen.findByRole('dialog', { name: 'New Folder' });
    await user.type(within(folderDialog).getByLabelText('Folder Name'), 'cache');
    await user.click(within(folderDialog).getByRole('button', { name: /create folder/i }));

    expect(await screen.findByText('cache/')).toBeInTheDocument();

    expect(createdPayloads).toEqual([
      { path: 'routes.php', is_dir: false, mode: '0644' },
      { path: 'cache', is_dir: true, mode: '0755' },
    ]);
  });

  it('opens ChmodModal from row More menu, computes 3x3 matrix math, blocks setuid/setgid/sticky bits, and submits recursive chmod', async () => {
    const user = userEvent.setup();
    let chmodBody: unknown = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');

      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        return jsonResponse({ path: '', entries: ROOT_ENTRIES });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/chmod' && init?.method === 'POST') {
        const headers = new Headers(init.headers);
        expect(headers.get('X-CSRF-Token')).toBe('csrf-test-token');
        chmodBody = JSON.parse(String(init.body));
        return jsonResponse({ updated_count: 1, mode_octal: '0750' });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();
    await screen.findByText('server.ts');

    // Open chmod modal via row More menu -> Permissions
    await user.click(screen.getByLabelText('More actions for server.ts'));
    const menu = await screen.findByRole('menu', { name: 'Actions for server.ts' });
    await user.click(within(menu).getByRole('menuitem', { name: /permissions/i }));

    const dialog = await screen.findByRole('dialog', { name: 'Change Permissions (chmod)' });
    const octalInput = within(dialog).getByLabelText('Numeric Octal Mode') as HTMLInputElement;
    expect(octalInput.value).toBe('0644');
    expect(within(dialog).getByTestId('chmod-symbolic')).toHaveTextContent('rw-r--r--');
    expect(dialog).toHaveTextContent(/setuid.*setgid.*sticky/i);

    // Uncheck Other read -> 0640 (rw-r-----)
    await user.click(within(dialog).getByLabelText('Other read'));
    expect(octalInput.value).toBe('0640');
    expect(within(dialog).getByTestId('chmod-symbolic')).toHaveTextContent('rw-r-----');

    // Check Owner execute + Group execute -> 0750 (rwxr-x---)
    await user.click(within(dialog).getByLabelText('Owner execute'));
    await user.click(within(dialog).getByLabelText('Group execute'));
    expect(octalInput.value).toBe('0750');
    expect(within(dialog).getByTestId('chmod-symbolic')).toHaveTextContent('rwxr-x---');

    // Test forbidden setuid bit (4755) is blocked
    await user.clear(octalInput);
    await user.type(octalInput, '4755');
    expect(within(dialog).getByRole('alert')).toHaveTextContent(
      /setuid, setgid, sticky.*blocked/i,
    );
    expect(within(dialog).getByRole('button', { name: /apply/i })).toBeDisabled();

    // Type valid 0750 directly and confirm checkboxes sync
    await user.clear(octalInput);
    await user.type(octalInput, '0750');
    expect(within(dialog).getByLabelText('Owner read')).toBeChecked();
    expect(within(dialog).getByLabelText('Owner write')).toBeChecked();
    expect(within(dialog).getByLabelText('Owner execute')).toBeChecked();
    expect(within(dialog).getByLabelText('Group read')).toBeChecked();
    expect(within(dialog).getByLabelText('Group write')).not.toBeChecked();
    expect(within(dialog).getByLabelText('Group execute')).toBeChecked();
    expect(within(dialog).getByLabelText('Other read')).not.toBeChecked();

    // Enable recursive and submit
    await user.click(within(dialog).getByLabelText(/apply recursively/i));
    await user.click(within(dialog).getByRole('button', { name: /apply 0750/i }));

    await waitFor(() => {
      expect(chmodBody).toEqual({
        paths: ['server.ts'],
        mode: '0750',
        recursive: true,
      });
    });
  });

  it('deletes entries via row More menu using Move to Trash (default) and Permanent Delete option', async () => {
    const user = userEvent.setup();
    const deletePayloads: unknown[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');

      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        return jsonResponse({ path: '', entries: ROOT_ENTRIES });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/delete' && init?.method === 'POST') {
        deletePayloads.push(JSON.parse(String(init.body)));
        return jsonResponse({ deleted_count: 1, trashed_ids: ['trash-1'] });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();
    await screen.findByText('server.ts');

    // 1. Default Move to Trash via More menu
    await user.click(screen.getByLabelText('More actions for server.ts'));
    await user.click(
      within(screen.getByRole('menu', { name: 'Actions for server.ts' })).getByRole('menuitem', {
        name: /delete/i,
      }),
    );
    const trashDialog = await screen.findByRole('dialog', { name: 'Move Items to Trash' });
    await user.click(within(trashDialog).getByRole('button', { name: /move to trash/i }));

    await waitFor(() => {
      expect(deletePayloads[0]).toEqual({ paths: ['server.ts'], permanent: false });
    });

    // 2. Permanent delete option via More menu
    await user.click(screen.getByLabelText('More actions for backup.tar.gz'));
    await user.click(
      within(screen.getByRole('menu', { name: 'Actions for backup.tar.gz' })).getByRole(
        'menuitem',
        { name: /delete/i },
      ),
    );
    const permDialog = await screen.findByRole('dialog', { name: 'Move Items to Trash' });
    await user.click(within(permDialog).getByLabelText(/permanent delete/i));
    await user.click(within(permDialog).getByRole('button', { name: /delete permanently/i }));

    await waitFor(() => {
      expect(deletePayloads[1]).toEqual({ paths: ['backup.tar.gz'], permanent: true });
    });
  });

  it('extracts selected archive and compresses entries into zip via floating selection bar', async () => {
    const user = userEvent.setup();
    let extractPayload: unknown = null;
    let compressPayload: unknown = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');

      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        return jsonResponse({ path: '', entries: ROOT_ENTRIES });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/extract' && init?.method === 'POST') {
        extractPayload = JSON.parse(String(init.body));
        return jsonResponse({ destination: 'shared', extracted_count: 5, total_bytes: 12000 });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/compress' && init?.method === 'POST') {
        compressPayload = JSON.parse(String(init.body));
        return jsonResponse({
          archive_path: 'server.zip',
          size_bytes: 1024,
          entry_count: 1,
        });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();
    await screen.findByText('backup.tar.gz');

    // Selecting archive reveals floating bar with Extract button
    await user.click(screen.getByLabelText('Select backup.tar.gz'));
    const bar = await screen.findByTestId('floating-selection-bar');
    await user.click(within(bar).getByRole('button', { name: /^extract$/i }));

    const extractDialog = await screen.findByRole('dialog', { name: 'Extract Archive' });
    const dstInput = within(extractDialog).getByLabelText(/destination directory/i);
    await user.type(dstInput, 'shared');
    await user.click(within(extractDialog).getByRole('button', { name: /extract here/i }));

    await waitFor(() => {
      expect(extractPayload).toEqual({
        archive_path: 'backup.tar.gz',
        destination: 'shared',
      });
    });

    // Compress server.ts as .zip via floating bar
    await user.click(screen.getByLabelText('Select server.ts'));
    const bar2 = await screen.findByTestId('floating-selection-bar');
    await user.click(within(bar2).getByRole('button', { name: /^compress$/i }));
    const compressDialog = await screen.findByRole('dialog', { name: 'Compress Items' });
    await user.click(within(compressDialog).getByRole('button', { name: '.zip' }));
    await user.click(within(compressDialog).getByRole('button', { name: /create archive/i }));

    await waitFor(() => {
      expect(compressPayload).toEqual({
        paths: ['server.ts'],
        destination: 'server.zip',
        format: 'zip',
      });
    });
  });

  it('uploads files via multipart FormData with CSRF token and refreshes directory', async () => {
    const user = userEvent.setup();
    let listCalls = 0;
    let uploadedFilename = '';
    let uploadedPath = '';

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');

      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        listCalls++;
        return jsonResponse({ path: '', entries: ROOT_ENTRIES });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/upload' && init?.method === 'POST') {
        const headers = new Headers(init.headers);
        expect(headers.get('X-CSRF-Token')).toBe('csrf-test-token');
        expect(init.credentials).toBe('include');
        expect(init.cache).toBe('no-store');
        const fd = init.body as FormData;
        const f = fd.get('file') as File;
        uploadedFilename = f.name;
        uploadedPath = String(fd.get('path') ?? '');
        return jsonResponse(
          {
            path: f.name,
            size_bytes: f.size,
            mod_time: '2026-12-30T09:10:00Z',
          },
          201,
        );
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();
    await screen.findByText('server.ts');
    const initialListCalls = listCalls;

    await user.click(screen.getByRole('button', { name: /^upload$/i }));
    const drawer = await screen.findByRole('dialog', { name: 'Upload Files' });
    const fileInput = within(drawer).getByLabelText('Select files to upload') as HTMLInputElement;

    const testFile = new File(['hello world'], 'hello.txt', { type: 'text/plain' });
    fireEvent.change(fileInput, { target: { files: [testFile] } });

    expect(await within(drawer).findByText('hello.txt')).toBeInTheDocument();
    await user.click(within(drawer).getByRole('button', { name: /upload \(1\)/i }));

    await waitFor(() => {
      expect(uploadedFilename).toBe('hello.txt');
      expect(uploadedPath).toBe('');
      expect(listCalls).toBeGreaterThan(initialListCalls);
    });
    expect(within(drawer).getByText('Uploaded')).toBeInTheDocument();
  });

  it('opens a file in lazy-loaded CodeMirror 6 editor, previews diff, toggles .bak backup, saves, and refuses binary files', async () => {
    const user = userEvent.setup();
    let savedPayload: unknown = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');

      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        return jsonResponse({ path: '', entries: ROOT_ENTRIES });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/content' && init?.method === 'GET') {
        const path = parsed.searchParams.get('path');
        if (path === 'server.ts') {
          const contentRes: FileContentResponse = {
            path: 'server.ts',
            content: 'const port = 3000;\nexport default port;',
            encoding: 'utf-8',
            total_size_bytes: 40,
            truncated: false,
            is_binary: false,
            mime_type: 'text/typescript',
            sha256: 'abc123sha',
            mod_time: '2026-12-30T08:15:00Z',
          };
          return jsonResponse(contentRes);
        }
        if (path === 'logo.png') {
          const binaryRes: FileContentResponse = {
            path: 'logo.png',
            content: '',
            content_base64: 'iVBORw0KGgo=',
            encoding: 'base64',
            total_size_bytes: 4096,
            truncated: false,
            is_binary: true,
            mime_type: 'image/png',
            sha256: 'bin999sha',
            mod_time: '2026-12-30T05:00:00Z',
          };
          return jsonResponse(binaryRes);
        }
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/content' && init?.method === 'PUT') {
        const headers = new Headers(init.headers);
        expect(headers.get('X-CSRF-Token')).toBe('csrf-test-token');
        savedPayload = JSON.parse(String(init.body));
        return jsonResponse({
          path: 'server.ts',
          size_bytes: 45,
          sha256: 'def456sha',
          backup_rel_path: 'server.ts.bak',
          mod_time: '2026-12-30T09:15:00Z',
        });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();
    await screen.findByText('server.ts');

    // 1. Open server.ts in CodeMirror 6 editor
    await user.click(screen.getByRole('button', { name: 'server.ts' }));

    const editorDialog = await screen.findByRole('dialog', { name: 'Code Editor: server.ts' });
    expect(within(editorDialog).getByTestId('editor-language-badge')).toHaveTextContent(
      'TypeScript',
    );
    expect(within(editorDialog).getByTestId('editor-perms-badge')).toHaveTextContent('0644');

    // Wait for lazy-loaded CodeMirror 6 surface to mount
    const cmContent = await within(editorDialog).findByTestId('codemirror-content');
    expect(cmContent).toHaveTextContent('const port = 3000;');

    // Edit content inside CodeMirror DOM
    const firstLine = cmContent.querySelector('.cm-line');
    expect(firstLine).not.toBeNull();
    firstLine!.textContent = 'const port = 8080;';

    // Wait for dirty indicator to appear
    expect(
      await within(editorDialog).findByTestId('editor-dirty-indicator'),
    ).toBeInTheDocument();

    // Switch to Diff Preview and verify line diff is computed
    await user.click(within(editorDialog).getByRole('tab', { name: /diff preview/i }));
    const diffPreview = await within(editorDialog).findByTestId('editor-diff-preview');
    expect(diffPreview).toHaveTextContent('const port = 3000;');
    expect(diffPreview).toHaveTextContent('const port = 8080;');

    // Toggle Side-by-Side diff layout
    await user.click(within(editorDialog).getByRole('button', { name: /side-by-side/i }));
    expect(within(diffPreview).getByText('Original')).toBeInTheDocument();
    expect(within(diffPreview).getByText('Edited')).toBeInTheDocument();

    // Enable Create .bak backup toggle and Save
    await user.click(within(editorDialog).getByLabelText(/create .*\.bak.* backup/i));
    await user.click(within(editorDialog).getByRole('button', { name: /save changes/i }));

    await waitFor(() => {
      expect(savedPayload).toEqual({
        path: 'server.ts',
        content: 'const port = 8080;\nexport default port;',
        create_backup: true,
        expected_sha256: 'abc123sha',
      });
    });

    // Dirty indicator clears & backup notice shown
    expect(within(editorDialog).queryByTestId('editor-dirty-indicator')).not.toBeInTheDocument();
    expect(within(editorDialog).getByText(/Backup: server\.ts\.bak/)).toBeInTheDocument();

    // Close editor
    await user.click(within(editorDialog).getByLabelText('Close editor'));

    // 2. Open binary file -> Binary File Refusal Guard appears instead of CodeMirror
    await user.click(screen.getByRole('button', { name: 'logo.png' }));
    const binaryDialog = await screen.findByRole('dialog', { name: 'Code Editor: logo.png' });
    const binaryGuard = await within(binaryDialog).findByTestId('binary-file-guard');
    expect(binaryGuard).toHaveTextContent(/Binary File Cannot Be Edited Inline/i);
    expect(within(binaryDialog).queryByTestId('codemirror-editor')).not.toBeInTheDocument();
  });

  it('supports rename via More menu, copy/move via floating selection bar, folder tree navigation, and Ctrl+S editor shortcut', async () => {
    const user = userEvent.setup();
    const movePayloads: unknown[] = [];
    let copyPayload: unknown = null;
    let putCount = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const parsed = new URL(url, 'http://localhost');
      const path = parsed.searchParams.get('path') ?? '';

      if (parsed.pathname === '/api/v1/apps/app-1/files/list') {
        if (path === 'shared') {
          return jsonResponse({ path: 'shared', entries: SHARED_ENTRIES });
        }
        return jsonResponse({ path: '', entries: ROOT_ENTRIES });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/move' && init?.method === 'POST') {
        movePayloads.push(JSON.parse(String(init.body)));
        return jsonResponse({ ...ROOT_ENTRIES[3], name: 'app.ts', rel_path: 'app.ts' });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/copy' && init?.method === 'POST') {
        copyPayload = JSON.parse(String(init.body));
        return jsonResponse({
          entry: { ...ROOT_ENTRIES[3], name: 'server.ts.copy', rel_path: 'server.ts.copy' },
          bytes_copied: 2048,
          files_copied: 1,
        });
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/content' && init?.method === 'GET') {
        return jsonResponse({
          path: 'server.ts',
          content: 'export const v = 1;',
          encoding: 'utf-8',
          total_size_bytes: 19,
          truncated: false,
          is_binary: false,
          mime_type: 'text/typescript',
          sha256: 'sha-v1',
          mod_time: '2026-12-30T08:15:00Z',
        } satisfies FileContentResponse);
      }
      if (parsed.pathname === '/api/v1/apps/app-1/files/content' && init?.method === 'PUT') {
        putCount++;
        return jsonResponse({
          path: 'server.ts',
          size_bytes: 19,
          sha256: 'sha-v2',
          mod_time: '2026-12-30T09:20:00Z',
        });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();
    await screen.findByText('server.ts');

    // Rename server.ts -> app.ts via row More menu
    await user.click(screen.getByLabelText('More actions for server.ts'));
    await user.click(
      within(screen.getByRole('menu', { name: 'Actions for server.ts' })).getByRole('menuitem', {
        name: /^rename$/i,
      }),
    );
    const renameDialog = await screen.findByRole('dialog', { name: 'Rename Item' });
    const renameInput = within(renameDialog).getByLabelText('New Name');
    await user.clear(renameInput);
    await user.type(renameInput, 'app.ts');
    await user.click(within(renameDialog).getByRole('button', { name: /^rename$/i }));

    await waitFor(() => {
      expect(movePayloads[0]).toEqual({ src: 'server.ts', dst: 'app.ts', overwrite: false });
    });

    // Copy server.ts via floating selection bar
    await user.click(screen.getByLabelText('Select server.ts'));
    const bar = await screen.findByTestId('floating-selection-bar');
    await user.click(within(bar).getByRole('button', { name: /^copy$/i }));
    const copyDialog = await screen.findByRole('dialog', { name: 'Copy Item' });
    await user.click(within(copyDialog).getByRole('button', { name: /^copy$/i }));

    await waitFor(() => {
      expect(copyPayload).toEqual({ src: 'server.ts', dst: 'server.ts.copy' });
    });

    // Move server.ts with overwrite checked via floating selection bar
    await user.click(screen.getByLabelText('Select server.ts'));
    const bar2 = await screen.findByTestId('floating-selection-bar');
    await user.click(within(bar2).getByRole('button', { name: /^move$/i }));
    const moveDialog = await screen.findByRole('dialog', { name: 'Move Item' });
    const dstInput = within(moveDialog).getByLabelText('Destination Relative Path');
    await user.clear(dstInput);
    await user.type(dstInput, 'shared/server.ts');
    await user.click(within(moveDialog).getByLabelText(/overwrite destination/i));
    await user.click(within(moveDialog).getByRole('button', { name: /^move$/i }));

    await waitFor(() => {
      expect(movePayloads[1]).toEqual({
        src: 'server.ts',
        dst: 'shared/server.ts',
        overwrite: true,
      });
    });

    // Navigate via Left Folder Tree to shared/
    const folderTree = screen.getByRole('complementary', { name: 'Folder tree' });
    await user.click(within(folderTree).getByRole('button', { name: 'shared' }));
    expect(await screen.findByText('uploads/')).toBeInTheDocument();

    // Navigate back to root and test Ctrl+S save shortcut in editor
    await user.click(within(folderTree).getByRole('button', { name: '/' }));
    await screen.findByText('server.ts');
    await user.click(screen.getByRole('button', { name: 'server.ts' }));
    const editorDialog = await screen.findByRole('dialog', { name: 'Code Editor: server.ts' });
    const cmContent = await within(editorDialog).findByTestId('codemirror-content');
    const firstLine = cmContent.querySelector('.cm-line');
    firstLine!.textContent = 'export const v = 2;';
    await within(editorDialog).findByTestId('editor-dirty-indicator');

    fireEvent.keyDown(window, { key: 's', ctrlKey: true });
    await waitFor(() => {
      expect(putCount).toBe(1);
    });
  });
});
