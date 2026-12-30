import { test, expect } from '@playwright/test';
import {
  LiveStack,
  attachZeroErrorGuards,
  type SeededNode,
  type SeededZone,
} from '../helpers/live-stack';

const STEP_SHORT_TITLES: Record<number, string> = {
  1: 'Type',
  2: 'Scope & Node',
  3: 'Runtime',
  4: 'Source',
  5: 'Build & Start',
  6: 'Env & Secrets',
  7: 'Resources',
  8: 'Database',
  9: 'SSL & Nginx',
  10: 'Review',
};

test.describe('10-Step Creation Wizard Matrix & Real Provisioning', () => {
  let stack: LiveStack;
  let zone: SeededZone;
  let node: SeededNode;

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-wizard-primary');
    await stack.seedInstalledRuntimes(node.id, [
      { providerId: 'nodejs', version: '22.14.0', binaryPath: '/opt/runtimes/nodejs/22.14.0/bin/node' },
      { providerId: 'php', version: '8.4', binaryPath: '/opt/runtimes/php/8.4/bin/php-fpm' },
      { providerId: 'go', version: '1.24.1', binaryPath: '/opt/runtimes/go/1.24.1/bin/go' },
    ]);
    zone = await stack.createZone({
      slug: 'wizard-zone',
      name: 'Wizard Corp',
      allowed_domains: ['wizard.test', '*.wizard.test'],
    });
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  test('defaults to Quick Create, toggles Full 10-Step Wizard, verifies runtime matrix, and provisions real apps', async ({
    page,
  }) => {
    // Static websites have zero background systemd units and freshly-provisioned apps mount Overview
    // while async Stage 6 deployment is still writing the unit file, so /process/status may return 404.
    const errors = attachZeroErrorGuards(page, {
      allowedConsoleErrorPatterns: [
        /status of 404 .*\/api\/v1\/apps\/[^/]+\/process\/status/,
      ],
    });
    await stack.loginInBrowser(page);

    const primaryNav = page.getByRole('navigation', { name: 'Primary' });

    // Navigate to New Site via 5-item sidebar and verify Quick Create 1-page default
    await primaryNav.getByRole('button', { name: 'New Site' }).click();
    await expect(page.getByTestId('quick-create-view')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Create New Site' })).toBeVisible();
    await expect(page.getByTestId('quick-smart-defaults')).toBeVisible();
    await expect(page.getByTestId('quick-customize-toggle')).toBeVisible();

    // Toggle to Full 10-Step Wizard mode
    await page.getByRole('tab', { name: 'Full 10-Step Wizard' }).click();
    await expect(page.getByTestId('full-wizard-view')).toBeVisible();
    await expect(page.getByRole('heading', { name: '10-Step Application Creation Wizard' })).toBeVisible();
    await expect(page.getByText('Live API Schema')).toBeVisible();

    const stepNav = page.getByRole('navigation', { name: 'Wizard Steps' });
    const goToStep = async (num: number) => {
      await stepNav
        .getByRole('button', { name: new RegExp(STEP_SHORT_TITLES[num]) })
        .click();
    };

    // --- 1. PHP dynamic visibility ---
    await page.getByTestId('provider-card-php').click();
    await expect(page.getByTestId('provider-card-php')).toHaveAttribute('aria-checked', 'true');

    await goToStep(3);
    await expect(page.locator('#wizard-runtime-version')).toBeVisible();
    await expect(page.getByText('Global Admin: One-Click Runtime Install')).toBeVisible();

    await goToStep(4);
    await expect(page.getByTestId('source-option-git')).toBeVisible();
    await expect(page.getByTestId('source-option-binary')).toHaveCount(0);

    await goToStep(5);
    await expect(page.getByTestId('php-fpm-info')).toBeVisible();
    await expect(page.locator('#wizard-migration-policy')).toHaveValue('MANUAL_ONLY');
    await expect(page.locator('#wizard-start-cmd')).toHaveCount(0);

    await goToStep(7);
    await expect(page.locator('#wizard-port')).toHaveCount(0);
    await expect(page.locator('#wizard-process-manager')).toHaveCount(0);

    await goToStep(9);
    await expect(page.getByTestId('static-media-paths')).toBeVisible();
    await expect(page.getByTestId('static-nginx-options')).toHaveCount(0);

    // --- 2. Node.js dynamic visibility ---
    await goToStep(1);
    await page.getByTestId('provider-card-nodejs').click();

    await goToStep(3);
    await expect(page.locator('#wizard-use-bun')).toBeVisible();

    await goToStep(5);
    await expect(page.getByTestId('php-fpm-info')).toHaveCount(0);
    await expect(page.locator('#wizard-start-cmd')).toBeVisible();
    await expect(page.locator('#wizard-package-manager')).toBeVisible();

    await goToStep(7);
    await expect(page.locator('#wizard-port')).toBeVisible();
    await expect(page.locator('#wizard-process-manager')).toBeVisible();
    await expect(page.locator('#wizard-process-manager option[value="pm2"]')).toHaveCount(1);

    await goToStep(9);
    await expect(page.locator('#wizard-enable-websockets')).toBeVisible();
    await expect(page.getByTestId('static-media-paths')).toHaveCount(0);

    // --- 3. Go dynamic visibility (Zero-Toolchain Binary Mode + gRPC) ---
    await goToStep(1);
    await page.getByTestId('provider-card-go').click();

    await goToStep(3);
    await expect(page.locator('#wizard-skip-runtime-check')).toBeVisible();

    await goToStep(4);
    await expect(page.getByTestId('source-option-binary')).toBeVisible();
    await page.getByTestId('source-option-binary').click();
    await expect(page.locator('#wizard-binary-name')).toBeVisible();
    await expect(page.locator('#wizard-binary-sha')).toBeVisible();

    await goToStep(7);
    await expect(page.locator('#wizard-port')).toBeVisible();
    await expect(page.locator('#wizard-process-manager')).toHaveCount(0);

    await goToStep(9);
    await expect(page.locator('#wizard-enable-grpc')).toBeVisible();

    // --- 4. Static Website dynamic visibility (Zero Background Footprint + SPA Fallback) ---
    await goToStep(1);
    await page.getByTestId('provider-card-static').click();

    await goToStep(3);
    await expect(page.getByText('Zero Production Runtime Required (Static Website)')).toBeVisible();
    await expect(page.locator('#wizard-runtime-version')).toHaveCount(0);

    await goToStep(5);
    await expect(page.locator('#wizard-start-cmd')).toHaveCount(0);
    await expect(page.locator('#wizard-migration-policy')).toHaveCount(0);

    await goToStep(7);
    await expect(page.getByTestId('zero-footprint-notice')).toBeVisible();
    await expect(page.locator('#wizard-port')).toHaveCount(0);
    await expect(page.locator('#wizard-static-disk')).toBeVisible();

    await goToStep(9);
    await expect(page.getByTestId('static-nginx-options')).toBeVisible();
    await expect(page.locator('#wizard-spa-fallback')).toBeVisible();
    await expect(page.locator('#wizard-enable-websockets')).toHaveCount(0);

    // --- 5. Full 10-step walkthrough provisioning a REAL Node.js app ---
    await goToStep(1);
    await page.getByTestId('provider-card-nodejs').click();
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 2: Scope, Name, Domain, Node
    await expect(page.getByText('Step 2 of 10', { exact: true })).toBeVisible();
    await page.locator('#wizard-app-name').fill('Storefront API');
    await expect(page.locator('#wizard-app-slug')).toHaveValue('storefront-api');
    await page.locator('#wizard-scope-select').selectOption(`zone:${zone.id}`);
    await page.locator('#wizard-primary-domain').fill('storefront.wizard.test');
    await page.locator('#wizard-target-node').selectOption(node.id);
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 3: Runtime Version (seeded 22.14.0 detected from real API)
    await expect(page.getByText('Step 3 of 10', { exact: true })).toBeVisible();
    await expect(page.getByText('1 installed')).toBeVisible();
    await page.locator('#wizard-runtime-version').fill('22.14.0');
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 4: Source (real local HTTP Git server with pinned commit SHA)
    await expect(page.getByText('Step 4 of 10', { exact: true })).toBeVisible();
    await page.getByTestId('source-option-git').click();
    await page.locator('#wizard-git-url').fill(stack.demoGitRepoUrl);
    await page.locator('#wizard-git-ref').fill('main');
    await page.locator('#wizard-git-sha').fill(stack.demoGitCommitSha);
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 5: Build & Start
    await expect(page.getByText('Step 5 of 10', { exact: true })).toBeVisible();
    await page.locator('#wizard-build-cmd').fill('');
    await page.locator('#wizard-start-cmd').fill('/usr/bin/env node server.js');
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 6: Env & Secrets (verify masked by default)
    await expect(page.getByText('Step 6 of 10', { exact: true })).toBeVisible();
    await page.locator('#wizard-env-key').fill('WIZARD_BOOT_TOKEN');
    await page.locator('#wizard-env-value').fill('wizard-secret-value-2026');
    await page.getByRole('button', { name: 'Add', exact: true }).click();
    await expect(page.getByTestId('env-masked-WIZARD_BOOT_TOKEN')).toHaveText('********');
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 7: Resources & Port (point to live local readiness server port)
    await expect(page.getByText('Step 7 of 10', { exact: true })).toBeVisible();
    await page.locator('#wizard-port').fill(String(stack.readinessPort));
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 8: Database (optional stateless skip)
    await expect(page.getByText('Step 8 of 10', { exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 9: SSL / TLS
    await expect(page.getByText('Step 9 of 10', { exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 10: Review, Dry-Run Preview, Live Preflight & Provision
    await expect(page.getByText('Step 10 of 10', { exact: true })).toBeVisible();
    await expect(page.getByTestId('dry-run-preview')).toContainText('storefront.wizard.test');
    await expect(page.getByText('All Checks Passed')).toBeVisible({ timeout: 20_000 });

    const deployPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        /\/api\/v1\/apps\/[^/]+\/deploy$/.test(new URL(res.url()).pathname),
    );
    await page.getByRole('button', { name: 'Provision Application' }).click();

    const deployRes = await deployPromise;
    expect(deployRes.status()).toBe(202);
    const deployWorkflow = (await deployRes.json()) as { id: string; app_id: string };

    // Confirm navigation to /apps/:id
    await expect(page).toHaveURL(new RegExp(`/apps/${deployWorkflow.app_id}$`), {
      timeout: 20_000,
    });
    await expect(page.getByRole('heading', { name: 'Storefront API' })).toBeVisible();
    await expect(page.getByText('storefront.wizard.test')).toBeVisible();

    // Wait for the real orchestrator + node-agent 9-stage deployment to reach SUCCEEDED
    await stack.waitForWorkflowStatus(deployWorkflow.id, 'SUCCEEDED', 25_000);

    // --- 6. Provision a second real app (Static Website) via the 10-step wizard ---
    await primaryNav.getByRole('button', { name: 'New Site' }).click();
    await expect(page.getByTestId('quick-create-view')).toBeVisible();
    await page.getByRole('tab', { name: 'Full 10-Step Wizard' }).click();
    await page.getByTestId('provider-card-static').click();
    await page.getByRole('button', { name: 'Next Step' }).click();

    await page.locator('#wizard-app-name').fill('Marketing Docs');
    await page.locator('#wizard-scope-select').selectOption(`zone:${zone.id}`);
    await page.locator('#wizard-primary-domain').fill('docs.wizard.test');
    await page.locator('#wizard-target-node').selectOption(node.id);

    // Walk remaining steps 3..10
    await page.getByRole('button', { name: 'Next Step' }).click(); // Step 3
    await page.getByRole('button', { name: 'Next Step' }).click(); // Step 4
    await page.locator('#wizard-git-url').fill(stack.demoGitRepoUrl);
    await page.locator('#wizard-git-sha').fill(stack.demoGitCommitSha);
    await page.getByRole('button', { name: 'Next Step' }).click(); // Step 5
    await page.locator('#wizard-framework-preset').selectOption('html');
    await page.getByRole('button', { name: 'Next Step' }).click(); // Step 6
    await page.getByRole('button', { name: 'Next Step' }).click(); // Step 7
    await expect(page.getByTestId('zero-footprint-notice')).toBeVisible();
    await page.getByRole('button', { name: 'Next Step' }).click(); // Step 8
    await page.getByRole('button', { name: 'Next Step' }).click(); // Step 9
    await page.getByRole('button', { name: 'Next Step' }).click(); // Step 10

    await expect(page.getByText('All Checks Passed')).toBeVisible({ timeout: 20_000 });
    await page.getByRole('button', { name: 'Provision Application' }).click();
    await expect(page).toHaveURL(/\/apps\/app_/, { timeout: 20_000 });
    await expect(page.getByRole('heading', { name: 'Marketing Docs' })).toBeVisible();

    // Confirm BOTH provisioned apps appear in /apps Sites inventory
    await primaryNav.getByRole('button', { name: 'Sites' }).click();
    await expect(page).toHaveURL(/\/apps$/);
    await expect(page.getByRole('button', { name: 'Storefront API', exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Marketing Docs', exact: true })).toBeVisible();
    await expect(page.getByText('2 sites', { exact: true })).toBeVisible();

    errors.assertZeroErrors();
  });
});
