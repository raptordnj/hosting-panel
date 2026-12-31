import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import {
  LiveStack,
  attachZeroErrorGuards,
  ensureCompiledAddonBinaries,
} from '../helpers/live-stack';

function signAddonBundle(opts: {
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

test.describe('Tier-2 Docker Apps Addon — Live ESM Micro-Frontend, Deploy Wizard, Detail Deck & Creation Wizard', () => {
  let stack: LiveStack;
  let addonsTempRoot: string;

  test.beforeAll(async () => {
    const addonBins = await ensureCompiledAddonBinaries();
    addonsTempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-e2e-docker-apps-'));
    const keysDir = path.join(addonsTempRoot, 'keys');
    const addonsDir = path.join(addonsTempRoot, 'bundles');
    fs.mkdirSync(keysDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(addonsDir, { recursive: true, mode: 0o755 });

    const keyId = 'e2e-docker-apps-1';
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

    signAddonBundle({
      panelAddonBin: addonBins.panelAddon,
      addonsDir,
      addonId: 'docker-apps',
      sourceBinary: addonBins.addonDockerApps,
      binaryFilename: 'addon-docker-apps',
      privKeyPath,
      keyId,
    });

    stack = await LiveStack.start({
      addonsDir,
      addonTrustedKeys: trustedKeyLine,
    });

    await stack.enrollOnlineNode('node-docker-apps-e2e');
  });

  test.afterAll(async () => {
    await stack?.stop();
    if (addonsTempRoot) {
      fs.rmSync(addonsTempRoot, { recursive: true, force: true });
    }
  });

  test('verifies Docker Apps sidebar, ESM workspace, 3-step Deploy Wizard + Compose linter, App Detail Deck tabs, New Site wizard slot, and Light/Dark overflow', async ({
    page,
  }) => {
    // Allow only the intentional HTTP 400 from validating unsafe privileged Compose YAML.
    const errors = attachZeroErrorGuards(page, {
      allowedConsoleErrorPatterns: [
        /status of 400 .*\/api\/v1\/addons\/docker-apps\/validate\/compose/,
      ],
    });

    await stack.loginInBrowser(page);
    await expect(page).toHaveURL(/\/dashboard$/);

    // --- 1. Verify Docker Apps appears in primary sidebar and loads live ESM micro-frontend ---
    const primaryNav = page.getByRole('navigation', { name: 'Primary' });
    const dockerAppsNavBtn = primaryNav.getByRole('button', {
      name: 'Docker Apps',
      exact: true,
    });
    await expect(dockerAppsNavBtn).toBeVisible({ timeout: 15_000 });
    await dockerAppsNavBtn.click();
    await expect(page).toHaveURL(/\/addons\/docker-apps\/apps$/);

    const workspace = page.getByTestId('docker-apps-workspace');
    await expect(workspace).toBeVisible({ timeout: 15_000 });

    const engineBadge = workspace.getByTestId('docker-engine-badge');
    await expect(engineBadge).toBeVisible();
    await expect(engineBadge).toContainText(/Docker Engine/i);

    const summaryStrip = workspace.getByRole('region', { name: 'Docker Apps Summary' });
    await expect(summaryStrip).toBeVisible();
    await expect(summaryStrip).toContainText('Total Apps');
    await expect(summaryStrip).toContainText('Running Containers');
    await expect(summaryStrip).toContainText('Container Runtime');
    await expect(summaryStrip).toContainText('Curated Templates');

    // --- 2. Open 3-step Deploy Wizard, test Compose YAML security linter, then deploy nginx:1.27-alpine ---
    await workspace.getByRole('button', { name: 'Deploy Docker App' }).first().click();
    const wizard = page.getByTestId('docker-deploy-wizard');
    await expect(wizard).toBeVisible();

    // Switch to Compose mode and test security linter rejecting privileged: true
    await wizard.getByRole('button', { name: /Compose\s+Multi-service/i }).click();
    await wizard
      .locator('#da-wiz-compose')
      .fill(
        'services:\n  unsafe:\n    image: alpine:3.20\n    privileged: true\n    network_mode: host\n',
      );
    await wizard.getByRole('button', { name: 'Validate YAML' }).click();

    const composeResult = wizard.getByTestId('compose-validation-result');
    await expect(composeResult).toBeVisible({ timeout: 10_000 });
    await expect(composeResult).toContainText('Compose Security Policy Violations');
    await expect(composeResult).toContainText(/privileged/i);

    // Switch to 1-Click Template (nginx:1.27-alpine) and complete Steps 1 -> 2 -> 3
    await wizard.getByRole('button', { name: /1-Click Template/i }).click();
    const nginxTemplate = wizard.getByTestId('template-card-nginx-demo');
    await expect(nginxTemplate).toBeVisible({ timeout: 10_000 });
    await expect(nginxTemplate).toContainText('nginx:1.27-alpine');
    await nginxTemplate.click();

    // Step 1 -> Step 2
    await wizard.getByRole('button', { name: 'Continue' }).click();
    await expect(wizard.locator('#da-wiz-name')).toBeVisible();
    await wizard.locator('#da-wiz-name').fill('Marketing Edge');
    await wizard.locator('#da-wiz-domain').fill('edge.docker-e2e.test');

    // Step 2 -> Step 3
    await wizard.getByRole('button', { name: 'Continue' }).click();
    const summaryCard = wizard.getByTestId('wizard-deploy-summary');
    await expect(summaryCard).toBeVisible();
    await expect(summaryCard).toContainText('nginx:1.27-alpine');
    await expect(summaryCard).toContainText('edge.docker-e2e.test');

    // Create & Deploy!
    await wizard.getByRole('button', { name: 'Create & Deploy' }).click();
    await expect(wizard).toHaveCount(0, { timeout: 20_000 });

    // --- 3. Inside App Detail Deck, verify all 5 tabs ---
    const detailDeck = page.getByTestId('docker-app-detail');
    await expect(detailDeck).toBeVisible({ timeout: 15_000 });
    await expect(detailDeck).toContainText('Marketing Edge');
    await expect(detailDeck).toContainText('Running');

    // Tab 1: Overview
    const overviewTabPanel = detailDeck.getByTestId('docker-tab-overview');
    await expect(overviewTabPanel).toBeVisible();
    await expect(overviewTabPanel).toContainText('Live Containers');
    await expect(overviewTabPanel).toContainText('Configuration Summary');
    await expect(overviewTabPanel).toContainText('nginx:1.27-alpine');

    const tabList = detailDeck.getByRole('tablist', { name: 'Docker App Sections' });

    // Tab 2: Logs
    await tabList.getByRole('tab', { name: 'Logs', exact: true }).click();
    const logsPanel = detailDeck.getByTestId('docker-tab-logs');
    await expect(logsPanel).toBeVisible();
    await expect(logsPanel.getByTestId('docker-logs-output')).toContainText('[dry-run]', {
      timeout: 10_000,
    });

    // Tab 3: Environment & Secrets — add a secret and confirm ******** masking
    await tabList.getByRole('tab', { name: 'Environment & Secrets', exact: true }).click();
    const envPanel = detailDeck.getByTestId('docker-tab-env');
    await expect(envPanel).toBeVisible();
    await envPanel.getByRole('button', { name: 'Add Variable' }).click();
    await envPanel.getByLabel('Variable key 1').fill('STRIPE_API_KEY');
    await envPanel.getByLabel('Variable value 1').fill('sk_live_e2e_secret_999');
    await envPanel.getByLabel('Secret').check();
    await envPanel.getByRole('button', { name: 'Save Environment' }).click();
    await expect(envPanel.getByRole('status')).toContainText(/saved securely/i, {
      timeout: 10_000,
    });
    await expect(envPanel.getByLabel('Variable value 1')).toHaveValue('********');
    await expect(envPanel).not.toContainText('sk_live_e2e_secret_999');

    // Tab 4: Deployments — verify release #1 row
    await tabList.getByRole('tab', { name: 'Deployments', exact: true }).click();
    const depsPanel = detailDeck.getByTestId('docker-tab-deployments');
    await expect(depsPanel).toBeVisible();
    await expect(depsPanel).toContainText('#1', { timeout: 10_000 });
    await expect(depsPanel).toContainText('nginx:1.27-alpine');
    await expect(depsPanel).toContainText('Active');

    // Tab 5: Exec Console — run bounded argv command
    await tabList.getByRole('tab', { name: 'Exec Console', exact: true }).click();
    const execPanel = detailDeck.getByTestId('docker-tab-exec');
    await expect(execPanel).toBeVisible();
    await execPanel.locator('#da-exec-cmd').fill('echo hello-e2e');
    await execPanel.getByRole('button', { name: 'Run Command' }).click();
    const execOut = execPanel.getByTestId('docker-exec-output');
    await expect(execOut).toBeVisible({ timeout: 10_000 });
    await expect(execOut).toContainText('Exit Code: 0');
    await expect(execOut).toContainText('[dry-run] exec echo ok');

    // --- 4. Visit Creation Wizard (New Site) and verify "Docker Container / Compose" card via wizard.app_types ---
    await primaryNav.getByRole('button', { name: 'New Site', exact: true }).click();
    await expect(page).toHaveURL(/\/wizard$/);
    const wizardCard = page.getByTestId('docker-apps-wizard-card');
    await expect(wizardCard).toBeVisible({ timeout: 15_000 });
    await expect(wizardCard).toContainText('Docker Container / Compose');

    // Return to Docker Apps workspace to verify Light and Soft-Slate Dark themes with zero horizontal overflow
    await dockerAppsNavBtn.click();
    await expect(page).toHaveURL(/\/addons\/docker-apps\/apps$/);
    await expect(page.getByTestId('docker-apps-workspace')).toBeVisible({ timeout: 15_000 });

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
