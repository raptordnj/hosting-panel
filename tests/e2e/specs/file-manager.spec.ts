import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import {
  LiveStack,
  attachZeroErrorGuards,
  type SeededApp,
  type SeededNode,
  type SeededZone,
} from '../helpers/live-stack';

test.describe('Isolated File Manager (Calm 2-Pane, CodeMirror 6, Drawer, Floating Bar & Global /files)', () => {
  let stack: LiveStack;
  let node: SeededNode;
  let zone: SeededZone;
  let appAlpha: SeededApp;
  let appBeta: SeededApp;
  let alphaRoot: string;
  let betaRoot: string;

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-files-e2e');
    zone = await stack.createZone({
      slug: 'files-e2e-zone',
      name: 'Files E2E Corp',
      allowed_domains: ['files.test', '*.files.test'],
    });
    appAlpha = await stack.createApp({
      name: 'Alpha Portal',
      slug: 'alpha-portal',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'static',
      port: stack.readinessPort,
      primary_domain: 'alpha.files.test',
    });
    appBeta = await stack.createApp({
      name: 'Beta Docs',
      slug: 'beta-docs',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'static',
      port: stack.readinessPort,
      primary_domain: 'beta.files.test',
    });

    // Materialize isolated app jail roots on disk for both apps.
    alphaRoot = path.join(stack.appsRoot, appAlpha.id);
    betaRoot = path.join(stack.appsRoot, appBeta.id);
    fs.mkdirSync(alphaRoot, { recursive: true, mode: 0o750 });
    fs.mkdirSync(betaRoot, { recursive: true, mode: 0o750 });
    fs.writeFileSync(
      path.join(betaRoot, 'beta-marker.txt'),
      'beta-workspace-marker-content\n',
      'utf8',
    );
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  test('verifies Calm 2-pane File Manager lifecycle, CodeMirror 6 editing, Details Drawer SHA-256, chmod, zip/extract, Trash restore, search, and /files switcher', async ({
    page,
  }) => {
    const errors = attachZeroErrorGuards(page);

    await stack.loginInBrowser(page);
    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(appAlpha.id)}?tab=files`, {
      waitUntil: 'domcontentloaded',
    });

    // --- 1. Calm 2-Pane Default State (Folder Tree open, Inspector Drawer closed, Selection Bar hidden) ---
    const fmView = page.getByTestId('file-manager-view');
    await expect(fmView).toBeVisible({ timeout: 20_000 });
    await expect(page.locator('aside[aria-label="Folder tree"]')).toBeVisible();
    await expect(page.getByTestId('properties-inspector')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Open details inspector' })).toHaveAttribute(
      'aria-pressed',
      'false',
    );
    await expect(page.getByTestId('floating-selection-bar')).toHaveCount(0);

    // --- 2. Create Folder & Navigate Into It ---
    await page.getByRole('button', { name: 'New Folder' }).click();
    const createFolderModal = page.getByRole('dialog', { name: 'New Folder' });
    await expect(createFolderModal).toBeVisible();
    await createFolderModal.locator('#create-entry-name').fill('e2e-folder');
    await createFolderModal.getByRole('button', { name: 'Create Folder' }).click();
    await expect(createFolderModal).toHaveCount(0);

    const folderBtn = fmView.locator('tbody').getByRole('button', {
      name: 'e2e-folder/',
      exact: true,
    });
    await expect(folderBtn).toBeVisible();
    expect(fs.existsSync(path.join(alphaRoot, 'e2e-folder'))).toBe(true);

    // Navigate into e2e-folder/
    await folderBtn.click();
    const breadcrumbNav = page.locator('nav[aria-label="Directory breadcrumb"]');
    await expect(breadcrumbNav).toContainText('e2e-folder');

    // --- 3. Create File Inside e2e-folder/ ---
    await fmView.getByRole('button', { name: 'New File' }).first().click();
    const createFileModal = page.getByRole('dialog', { name: 'New File' });
    await expect(createFileModal).toBeVisible();
    await createFileModal.locator('#create-entry-name').fill('notes.txt');
    await createFileModal.getByRole('button', { name: 'Create File' }).click();
    await expect(createFileModal).toHaveCount(0);

    const notesBtn = fmView.locator('tbody').getByRole('button', {
      name: 'notes.txt',
      exact: true,
    });
    await expect(notesBtn).toBeVisible();
    const notesDiskPath = path.join(alphaRoot, 'e2e-folder', 'notes.txt');
    expect(fs.existsSync(notesDiskPath)).toBe(true);

    // --- 4. Open Lazy-Loaded CodeMirror 6 Editor, Edit & Save v1 -> Edit & Save v2 with .bak Backup ---
    const v1Content = 'calm-file-manager-v1\ninitial-line\n';
    const v2Content = 'calm-file-manager-v2\nneedle=FILE_MGR_MARKER_2026\n';

    await page.getByRole('button', { name: 'Edit notes.txt', exact: true }).click();
    const editorDialog = page.getByRole('dialog', { name: 'Code Editor: e2e-folder/notes.txt' });
    await expect(editorDialog).toBeVisible();

    const cmContent = editorDialog.getByTestId('codemirror-content');
    await expect(cmContent).toBeVisible({ timeout: 20_000 });
    await cmContent.click();
    await page.keyboard.insertText(v1Content);

    await expect(editorDialog.getByTestId('editor-dirty-indicator')).toBeVisible();
    await editorDialog.getByRole('button', { name: /Save Changes/ }).click();
    await expect(editorDialog.getByTestId('editor-dirty-indicator')).toHaveCount(0);

    // Verify exact v1 bytes written on disk inside isolated app root
    expect(fs.readFileSync(notesDiskPath, 'utf8')).toBe(v1Content);

    // Edit to v2 with .bak backup enabled
    await cmContent.click();
    await page.keyboard.press('Control+a');
    await page.keyboard.press('Backspace');
    await page.keyboard.insertText(v2Content);
    await expect(editorDialog.getByTestId('editor-dirty-indicator')).toBeVisible();

    await editorDialog.locator('input[type="checkbox"]').check();
    await editorDialog.getByRole('button', { name: /Save Changes/ }).click();
    await expect(editorDialog.getByTestId('editor-dirty-indicator')).toHaveCount(0);
    await expect(editorDialog).toContainText(/Backup:/);

    await editorDialog.getByRole('button', { name: 'Close editor' }).click();
    await expect(editorDialog).toHaveCount(0);

    // Verify v2 bytes and .bak backup file on disk
    expect(fs.readFileSync(notesDiskPath, 'utf8')).toBe(v2Content);
    const folderFilesAfterBak = fs.readdirSync(path.join(alphaRoot, 'e2e-folder'));
    const backupName = folderFilesAfterBak.find(
      (name) => name.startsWith('notes.txt') && name.includes('.bak'),
    );
    expect(backupName, `Expected .bak file in ${JSON.stringify(folderFilesAfterBak)}`).toBeTruthy();
    expect(fs.readFileSync(path.join(alphaRoot, 'e2e-folder', backupName!), 'utf8')).toBe(
      v1Content,
    );

    // Reload page and confirm v2 content persisted cleanly
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(fmView).toBeVisible({ timeout: 20_000 });
    await fmView.locator('tbody').getByRole('button', { name: 'e2e-folder/', exact: true }).click();
    await expect(notesBtn).toBeVisible();
    await page.getByRole('button', { name: 'Edit notes.txt', exact: true }).click();
    await expect(editorDialog).toBeVisible();
    await expect(editorDialog.getByTestId('codemirror-content')).toContainText(
      'FILE_MGR_MARKER_2026',
    );
    await editorDialog.getByRole('button', { name: 'Close editor' }).click();
    await expect(editorDialog).toHaveCount(0);

    // --- 5. Open Details Slide-Over Drawer & Verify Real SHA-256 + Stat Details ---
    const expectedSha256 = crypto.createHash('sha256').update(v2Content, 'utf8').digest('hex');

    await page.getByRole('button', { name: 'Details for notes.txt', exact: true }).click();
    const detailsDrawer = page.getByRole('dialog', { name: 'notes.txt' });
    await expect(detailsDrawer).toBeVisible();
    const inspector = detailsDrawer.getByTestId('properties-inspector');
    await expect(inspector).toBeVisible();
    await expect(inspector).toContainText('/e2e-folder/notes.txt');
    await expect(inspector).toContainText('0640');
    await expect(inspector).toContainText('rw-r-----');
    await expect(inspector).toContainText(expectedSha256);

    await detailsDrawer.getByRole('button', { name: 'Close drawer' }).click();
    await expect(page.getByTestId('properties-inspector')).toHaveCount(0);

    // --- 6. Check Item -> Floating Selection Bar -> chmod Modal (4755 blocked, 0600 -> 0640 applied) ---
    await page.getByRole('checkbox', { name: 'Select notes.txt', exact: true }).check();
    const selectionBar = page.getByTestId('floating-selection-bar');
    await expect(selectionBar).toBeVisible();
    await expect(selectionBar).toContainText('1 selected');

    await selectionBar.getByRole('button', { name: 'Permissions' }).click();
    const chmodModal = page.getByRole('dialog', { name: 'Change Permissions (chmod)' });
    await expect(chmodModal).toBeVisible();

    // Special bit 4755 must be blocked with validation alert and disabled Apply button
    await chmodModal.locator('#chmod-octal-input').fill('4755');
    await expect(chmodModal.getByRole('alert')).toBeVisible();
    await expect(chmodModal.getByRole('button', { name: /^Apply/ })).toBeDisabled();

    // Apply 0600 first to prove real disk permission mutation, then apply 0640
    await chmodModal.locator('#chmod-octal-input').fill('0600');
    await expect(chmodModal.getByTestId('chmod-symbolic')).toHaveText('rw-------');
    await chmodModal.getByRole('button', { name: 'Apply 0600' }).click();
    await expect(chmodModal).toHaveCount(0);
    expect(fs.statSync(notesDiskPath).mode & 0o777).toBe(0o600);

    await page.getByRole('checkbox', { name: 'Select notes.txt', exact: true }).check();
    await selectionBar.getByRole('button', { name: 'Permissions' }).click();
    await expect(chmodModal).toBeVisible();
    await chmodModal.locator('#chmod-octal-input').fill('0640');
    await expect(chmodModal.getByTestId('chmod-symbolic')).toHaveText('rw-r-----');
    await chmodModal.getByRole('button', { name: 'Apply 0640' }).click();
    await expect(chmodModal).toHaveCount(0);

    expect(fs.statSync(notesDiskPath).mode & 0o777).toBe(0o640);

    // --- 7. Compress to .zip & Extract via Floating Selection Bar ---
    await page.getByRole('checkbox', { name: 'Select notes.txt', exact: true }).check();
    await expect(selectionBar).toBeVisible();
    await selectionBar.getByRole('button', { name: 'Compress' }).click();

    const compressModal = page.getByRole('dialog', { name: 'Compress Items' });
    await expect(compressModal).toBeVisible();
    await compressModal.getByRole('button', { name: '.zip', exact: true }).click();
    await expect(compressModal.locator('#compress-dst-input')).toHaveValue('notes.zip');
    await compressModal.getByRole('button', { name: 'Create Archive' }).click();
    await expect(compressModal).toHaveCount(0);

    const zipBtn = fmView.locator('tbody').getByRole('button', { name: 'notes.zip', exact: true });
    await expect(zipBtn).toBeVisible();
    expect(fs.existsSync(path.join(alphaRoot, 'e2e-folder', 'notes.zip'))).toBe(true);

    // Check notes.zip -> Extract button appears in contextual bar
    await page.getByRole('checkbox', { name: 'Select notes.zip', exact: true }).check();
    await expect(selectionBar.getByRole('button', { name: 'Extract' })).toBeVisible();
    await selectionBar.getByRole('button', { name: 'Extract' }).click();

    const extractModal = page.getByRole('dialog', { name: 'Extract Archive' });
    await expect(extractModal).toBeVisible();
    await extractModal.locator('#extract-destination-input').fill('e2e-folder/extracted');
    await extractModal.getByRole('button', { name: 'Extract Here' }).click();
    await expect(extractModal).toHaveCount(0);

    await expect(
      fmView.locator('tbody').getByRole('button', { name: 'extracted/', exact: true }),
    ).toBeVisible();
    const extractedFileDiskPath = path.join(
      alphaRoot,
      'e2e-folder',
      'extracted',
      'e2e-folder',
      'notes.txt',
    );
    expect(fs.existsSync(extractedFileDiskPath)).toBe(true);
    expect(fs.readFileSync(extractedFileDiskPath, 'utf8')).toBe(v2Content);

    // --- 8. Delete to Trash & Restore from Trash ---
    await page.getByRole('checkbox', { name: 'Select notes.txt', exact: true }).check();
    await selectionBar.getByRole('button', { name: 'Delete' }).click();

    const deleteModal = page.getByRole('dialog', { name: 'Move Items to Trash' });
    await expect(deleteModal).toBeVisible();
    await deleteModal.getByRole('button', { name: 'Move to Trash' }).click();
    await expect(deleteModal).toHaveCount(0);

    await expect(notesBtn).toHaveCount(0);
    expect(fs.existsSync(notesDiskPath)).toBe(false);

    // Navigate to root, enable hidden files, open .trash/, and restore trashed notes.txt via Move
    await breadcrumbNav.getByRole('button').first().click();
    const hiddenBtn = page.getByRole('button', { name: 'Toggle hidden files' });
    await hiddenBtn.click();
    await expect(hiddenBtn).toHaveAttribute('aria-pressed', 'true');

    const trashDirBtn = fmView.locator('tbody').getByRole('button', {
      name: '.trash/',
      exact: true,
    });
    await expect(trashDirBtn).toBeVisible();
    await trashDirBtn.click();
    await expect(breadcrumbNav).toContainText('.trash');

    // Select the trashed payload (<timestamp>_notes.txt, NOT .meta.json) and restore via Move
    const trashedCheckbox = fmView
      .locator('tbody input[type="checkbox"][aria-label$="_notes.txt"]')
      .first();
    await expect(trashedCheckbox).toBeVisible();
    await trashedCheckbox.check();
    await expect(selectionBar).toBeVisible();
    await selectionBar.getByRole('button', { name: 'Move' }).click();

    const moveModal = page.getByRole('dialog', { name: 'Move Item' });
    await expect(moveModal).toBeVisible();
    await moveModal.locator('#copy-move-dst').fill('e2e-folder/notes.txt');
    await moveModal.getByRole('button', { name: 'Move' }).click();
    await expect(moveModal).toHaveCount(0);

    // Confirm restored file is back in e2e-folder/ with original v2 bytes
    await breadcrumbNav.getByRole('button').first().click();
    await fmView.locator('tbody').getByRole('button', { name: 'e2e-folder/', exact: true }).click();
    await expect(notesBtn).toBeVisible();
    expect(fs.readFileSync(notesDiskPath, 'utf8')).toBe(v2Content);

    // --- 9. Filename Search & Content Grep ---
    await breadcrumbNav.getByRole('button').first().click();
    const searchInput = page.getByLabel('Search files');
    await searchInput.fill('notes.txt');
    await page.getByRole('button', { name: 'Search', exact: true }).click();

    const searchPanel = page.getByTestId('search-results-panel');
    await expect(searchPanel).toBeVisible();
    await expect(searchPanel).toContainText('e2e-folder/notes.txt');
    await searchPanel.getByRole('button', { name: 'Back to Directory' }).click();

    // Switch to Content Grep mode and search for unique marker inside notes.txt
    await page.getByRole('button', { name: 'Filename', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Content Grep', exact: true })).toBeVisible();
    await searchInput.fill('FILE_MGR_MARKER_2026');
    await page.getByRole('button', { name: 'Search', exact: true }).click();

    await expect(searchPanel).toBeVisible();
    await expect(searchPanel).toContainText('e2e-folder/notes.txt');
    await expect(searchPanel).toContainText('FILE_MGR_MARKER_2026');
    await searchPanel.getByRole('button', { name: 'Back to Directory' }).click();

    // --- 10. Global /files Workspace & Site Switching ---
    await page.goto(`${stack.baseUrl}/files`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'File Manager', level: 2 })).toBeVisible({
      timeout: 20_000,
    });

    const siteSelect = page.locator('#module-target-site');
    await expect(siteSelect).toBeVisible();

    await siteSelect.selectOption(appBeta.id);
    await expect(
      page.getByTestId('file-manager-view').locator('tbody').getByRole('button', {
        name: 'beta-marker.txt',
        exact: true,
      }),
    ).toBeVisible({ timeout: 15_000 });

    await siteSelect.selectOption(appAlpha.id);
    await expect(
      page.getByTestId('file-manager-view').locator('tbody').getByRole('button', {
        name: 'e2e-folder/',
        exact: true,
      }),
    ).toBeVisible({ timeout: 15_000 });

    errors.assertZeroErrors();
  });
});
