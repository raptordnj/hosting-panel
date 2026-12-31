import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import {
  LiveStack,
  attachZeroErrorGuards,
  ensureCompiledAddonBinaries,
  type SeededApp,
  type SeededNode,
  type SeededZone,
} from '../helpers/live-stack';

function signFlagshipBundle(opts: {
  panelAddonBin: string;
  addonsDir: string;
  addonId: string;
  sourceBinary: string;
  binaryFilename: string;
  privKeyPath: string;
  keyId: string;
}): void {
  const bundleDir = path.join(opts.addonsDir, opts.addonId);
  fs.mkdirSync(bundleDir, { recursive: true, mode: 0o755 });
  const dstBinary = path.join(bundleDir, opts.binaryFilename);
  fs.copyFileSync(opts.sourceBinary, dstBinary);
  fs.chmodSync(dstBinary, 0o755);

  execFileSync(
    opts.panelAddonBin,
    [
      'sign',
      '--dir',
      bundleDir,
      '--key',
      opts.privKeyPath,
      '--key-id',
      opts.keyId,
      '--binary',
      opts.binaryFilename,
    ],
    { stdio: 'pipe', timeout: 30_000 },
  );
}

test.describe('Enterprise Addon Platform — Signed Tier-2 Daemons, Dynamic UI Slots & Lifecycle', () => {
  let stack: LiveStack;
  let addonsTempRoot: string;
  let node: SeededNode;
  let zone: SeededZone;
  let app: SeededApp;

  test.beforeAll(async () => {
    const addonBins = await ensureCompiledAddonBinaries();
    addonsTempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-e2e-addons-'));
    const keysDir = path.join(addonsTempRoot, 'keys');
    const addonsDir = path.join(addonsTempRoot, 'bundles');
    fs.mkdirSync(keysDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(addonsDir, { recursive: true, mode: 0o755 });

    const keyId = 'e2e-key-1';
    const keygenOutput = execFileSync(
      addonBins.panelAddon,
      ['keygen', '--out-dir', keysDir, '--key-id', keyId],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 20_000 },
    ).trim();

    const trustedKeyLine = keygenOutput
      .split(/\r?\n/)
      .map((line) => line.trim().replace(/^PANEL_ADDON_TRUSTED_KEYS=/, ''))
      .find((line) => line.startsWith(`${keyId}:`));
    if (!trustedKeyLine) {
      throw new Error(`panel-addon keygen did not emit ${keyId}:<base64Pub>: ${keygenOutput}`);
    }

    const privKeyPath = path.join(keysDir, `${keyId}.key`);

    signFlagshipBundle({
      panelAddonBin: addonBins.panelAddon,
      addonsDir,
      addonId: 'docker-compose',
      sourceBinary: addonBins.addonDockerCompose,
      binaryFilename: 'addon-docker-compose',
      privKeyPath,
      keyId,
    });
    signFlagshipBundle({
      panelAddonBin: addonBins.panelAddon,
      addonsDir,
      addonId: 'app-toolkit',
      sourceBinary: addonBins.addonAppToolkit,
      binaryFilename: 'addon-app-toolkit',
      privKeyPath,
      keyId,
    });

    stack = await LiveStack.start({
      addonsDir,
      addonTrustedKeys: trustedKeyLine,
    });

    node = await stack.enrollOnlineNode('node-addons-e2e');
    zone = await stack.createZone({
      slug: 'addons-zone',
      name: 'Addons E2E Zone',
      allowed_domains: ['addons.test', '*.addons.test'],
    });
    app = await stack.createApp({
      name: 'Storefront Demo',
      slug: 'storefront-demo',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      port: stack.readinessPort,
      primary_domain: 'shop.addons.test',
    });

    const deployWf = await stack.submitDeploy(app.id, {
      idempotency_key: 'e2e-addons-initial-deploy',
      release_id: 'rel_addons_v1',
    });
    await stack.waitForWorkflowStatus(deployWf.id, 'SUCCEEDED');
    await stack.syncActiveRelease(app.id, 'rel_addons_v1');
  });

  test.afterAll(async () => {
    await stack?.stop();
    if (addonsTempRoot) {
      fs.rmSync(addonsTempRoot, { recursive: true, force: true });
    }
  });

  test('verifies built-in Tier-1 + live signed Tier-2 addons, capabilities drawer, dynamic Site Deck tabs & actions, Disable/Enable live manifest sync, and Light/Dark overflow', async ({
    page,
  }) => {
    const errors = attachZeroErrorGuards(page);

    await stack.loginInBrowser(page);
    await expect(page).toHaveURL(/\/dashboard$/);

    // --- 1. Dashboard widget injected by Tier-2 docker-compose addon ---
    const dcWidget = page.getByTestId('schema-addon-view-docker-compose-summary');
    await expect(dcWidget).toBeVisible({ timeout: 15_000 });
    await expect(dcWidget).toContainText('Container Stacks');
    await expect(dcWidget).toContainText('Tier-2 Isolated');

    // --- 2. Navigate via Server -> Addons and verify Tier-1 + external Tier-2 addons ---
    const primaryNav = page.getByRole('navigation', { name: 'Primary' });
    await primaryNav.getByRole('button', { name: 'Addons', exact: true }).click();
    await expect(page).toHaveURL(/\/addons$/);
    await expect(page.getByRole('heading', { name: 'Addons', exact: true })).toBeVisible();

    // Verify built-in Tier-1 addons render healthy
    const filesRow = page.getByTestId('addon-row-builtin-files');
    await expect(filesRow).toBeVisible({ timeout: 15_000 });
    await expect(filesRow).toContainText('Built-in');
    await expect(filesRow).toContainText('Healthy');

    const nodeRuntimeRow = page.getByTestId('addon-row-runtime-nodejs');
    await expect(nodeRuntimeRow).toBeVisible();
    await expect(nodeRuntimeRow).toContainText('Built-in');
    await expect(nodeRuntimeRow).toContainText('Healthy');

    // Verify external Tier-2 flagship addons render healthy with Out-of-process badge
    const dcRow = page.getByTestId('addon-row-docker-compose');
    await expect(dcRow).toBeVisible();
    await expect(dcRow).toContainText('Docker Compose');
    await expect(dcRow).toContainText('v1.0.0');
    await expect(dcRow).toContainText('Out-of-process');
    await expect(dcRow).toContainText('Healthy');

    const toolkitRow = page.getByTestId('addon-row-app-toolkit');
    await expect(toolkitRow).toBeVisible();
    await expect(toolkitRow).toContainText('App Toolkit');
    await expect(toolkitRow).toContainText('v1.0.0');
    await expect(toolkitRow).toContainText('Out-of-process');
    await expect(toolkitRow).toContainText('Healthy');

    // --- 3. Open Capabilities Slide-Over Drawer for App Toolkit ---
    await toolkitRow.getByRole('button', { name: 'Details for App Toolkit' }).click();
    const drawer = page.getByTestId('addon-capabilities-drawer');
    await expect(drawer).toBeVisible({ timeout: 10_000 });
    await expect(drawer).toContainText('Declared Capabilities');
    await expect(drawer).toContainText('site_deck.tabs');
    await expect(drawer).toContainText('command_palette.actions');
    await expect(drawer).toContainText('POST /cache/clear');
    await expect(drawer).toContainText('POST /maintenance/toggle');
    await page.getByRole('button', { name: 'Close', exact: true }).click();
    await expect(drawer).toHaveCount(0);

    // --- 4. Open Site Control Deck and interact with dynamic Tier-2 tabs ---
    await primaryNav.getByRole('button', { name: 'Sites', exact: true }).click();
    await expect(page).toHaveURL(/\/apps$/);
    await page.getByText(app.name, { exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`/apps/${app.id}`));

    const siteTabList = page.getByRole('tablist', { name: 'Site control deck tabs' });
    const containersTab = siteTabList.getByRole('tab', { name: 'Containers' });
    const toolkitTab = siteTabList.getByRole('tab', { name: 'App Toolkit' });
    await expect(containersTab).toBeVisible({ timeout: 15_000 });
    await expect(toolkitTab).toBeVisible({ timeout: 15_000 });

    // Click Containers tab and trigger Deploy Stack declarative action
    await containersTab.click();
    const dcView = page.getByTestId('schema-addon-view-docker-compose-containers');
    await expect(dcView).toBeVisible();
    await expect(dcView).toContainText('Rootless Container Stacks');
    await dcView.getByRole('button', { name: 'Deploy Stack' }).click();
    const dcFeedback = dcView.getByTestId('schema-addon-feedback');
    await expect(dcFeedback).toBeVisible({ timeout: 10_000 });
    await expect(dcFeedback).toContainText(/deployed/i);

    // Click App Toolkit tab and trigger Clear Cache + Toggle Maintenance live actions
    await toolkitTab.click();
    const toolkitView = page.getByTestId('schema-addon-view-app-toolkit-panel');
    await expect(toolkitView).toBeVisible();
    await expect(toolkitView).toContainText('WordPress, Laravel & FleetCart Toolkit');

    await toolkitView.getByRole('button', { name: 'Clear Cache' }).click();
    const toolkitFeedback = toolkitView.getByTestId('schema-addon-feedback');
    await expect(toolkitFeedback).toBeVisible({ timeout: 10_000 });
    await expect(toolkitFeedback).toContainText(/Cleared all cache/i);

    await toolkitView.getByRole('button', { name: 'Toggle Maintenance' }).click();
    await expect(toolkitFeedback).toContainText(/Maintenance mode enabled/i, { timeout: 10_000 });

    // --- 5. Command Palette displays Tier-2 command_palette.actions contribution ---
    await page.keyboard.press('Control+k');
    const palette = page.getByRole('dialog', { name: 'Command Palette' });
    await expect(palette).toBeVisible();
    await palette.getByLabel('Search apps, routes, and actions').fill('App Toolkit');
    await expect(
      palette.getByRole('option', { name: /Run App Toolkit Diagnostics/i }),
    ).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(palette).toHaveCount(0);

    // --- 6. Disable then re-Enable external addon in Server -> Addons and verify live manifest sync ---
    await primaryNav.getByRole('button', { name: 'Addons', exact: true }).click();
    await expect(page).toHaveURL(/\/addons$/);

    const disableManifestPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'GET' &&
        new URL(res.url()).pathname === '/api/v1/ui/manifest' &&
        res.status() === 200,
    );
    await page
      .getByTestId('addon-row-app-toolkit')
      .getByRole('button', { name: 'Disable App Toolkit' })
      .click();
    await expect(page.getByTestId('addon-row-app-toolkit')).toContainText('Disabled', {
      timeout: 15_000,
    });
    const afterDisableManifest = (await (await disableManifestPromise).json()) as {
      addons: Array<{ id: string }>;
      slots: Record<string, Array<{ addon_id?: string }>>;
    };
    expect(afterDisableManifest.addons.some((a) => a.id === 'app-toolkit')).toBe(false);
    expect(
      (afterDisableManifest.slots['site_deck.tabs'] ?? []).some(
        (s) => s.addon_id === 'app-toolkit',
      ),
    ).toBe(false);

    // Re-enable App Toolkit and confirm live UI manifest restores it
    const enableManifestPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'GET' &&
        new URL(res.url()).pathname === '/api/v1/ui/manifest' &&
        res.status() === 200,
    );
    await page
      .getByTestId('addon-row-app-toolkit')
      .getByRole('button', { name: 'Enable App Toolkit' })
      .click();
    await expect(page.getByTestId('addon-row-app-toolkit')).toContainText('Healthy', {
      timeout: 15_000,
    });
    const afterEnableManifest = (await (await enableManifestPromise).json()) as {
      addons: Array<{ id: string }>;
      slots: Record<string, Array<{ addon_id?: string }>>;
    };
    expect(afterEnableManifest.addons.some((a) => a.id === 'app-toolkit')).toBe(true);
    expect(
      (afterEnableManifest.slots['site_deck.tabs'] ?? []).some(
        (s) => s.addon_id === 'app-toolkit',
      ),
    ).toBe(true);

    // --- 7. Verify Light & Soft-Slate Dark themes render with zero horizontal layout overflow ---
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    const lightOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
    );
    expect(lightOverflow).toBe(false);

    await page.getByRole('button', { name: 'Switch to dark mode' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    const darkOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
    );
    expect(darkOverflow).toBe(false);

    // Restore Light mode cleanly
    await page.getByRole('button', { name: 'Switch to light mode' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');

    errors.assertZeroErrors();
  });
});
