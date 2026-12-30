import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { test, expect } from '@playwright/test';
import {
  LiveStack,
  attachZeroErrorGuards,
  type SeededApp,
  type SeededNode,
  type SeededSubzone,
  type SeededUser,
  type SeededZone,
} from '../helpers/live-stack';

async function startExtraReadinessServer(
  excludePorts: ReadonlySet<number>,
): Promise<{ server: http.Server; port: number }> {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const candidate = 20_000 + crypto.randomInt(0, 25_000);
    if (excludePorts.has(candidate)) continue;
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ready' }));
    });
    const bound = await new Promise<boolean>((resolve) => {
      server.once('error', () => resolve(false));
      server.listen(candidate, '127.0.0.1', () => resolve(true));
    });
    if (bound) {
      const addr = server.address() as net.AddressInfo;
      return { server, port: addr.port };
    }
    server.close();
  }
  throw new Error('Failed to bind extra readiness HTTP server in managed port range');
}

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

test.describe('Full 7-Runtime Matrix (Python, .NET 10, Proxy), Staging Clone/Promote, Runtimes RefCount Guard & Cross-Scope RBAC', () => {
  let stack: LiveStack;
  let node: SeededNode;
  let zoneA: SeededZone;
  let subA1: SeededSubzone;
  let subA2: SeededSubzone;
  let prodApp: SeededApp;
  let subA2App: SeededApp;
  let scopedUser: SeededUser;
  let dotnetReadinessServer: http.Server | null = null;
  let dotnetReadinessPort = 0;

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    const extra = await startExtraReadinessServer(
      new Set([stack.readinessPort, 16_110, 16_120]),
    );
    dotnetReadinessServer = extra.server;
    dotnetReadinessPort = extra.port;
    node = await stack.enrollOnlineNode('node-matrix-primary');
    await stack.seedInstalledRuntimes(node.id, [
      {
        providerId: 'nodejs',
        version: '22.14.0',
        binaryPath: '/opt/runtimes/nodejs/22.14.0/bin/node',
      },
      {
        providerId: 'python',
        version: '3.12.9',
        binaryPath: '/opt/runtimes/python/3.12.9/bin/python3',
      },
      {
        providerId: 'dotnet',
        version: '10.0.16',
        binaryPath: '/opt/runtimes/dotnet/10.0.16/dotnet',
      },
      {
        providerId: 'proxy',
        version: '1.26.3',
        binaryPath: '/usr/sbin/nginx',
      },
    ]);

    zoneA = await stack.createZone({
      slug: 'matrix-alpha',
      name: 'Matrix Alpha',
      allowed_domains: ['matrix-a.test', '*.matrix-a.test'],
      quota: { max_apps: 25, cpu_millicores: 32_000, memory_mb: 65_536, disk_gb: 500 },
    });
    subA1 = await stack.createSubzone(zoneA.id, {
      slug: 'sub-a1',
      name: 'Subzone A1',
      allowed_domains: ['*.a1.matrix-a.test'],
      quota: { max_apps: 10, cpu_millicores: 8000, memory_mb: 16_384, disk_gb: 100 },
    });
    subA2 = await stack.createSubzone(zoneA.id, {
      slug: 'sub-a2',
      name: 'Subzone A2',
      allowed_domains: ['*.a2.matrix-a.test'],
      quota: { max_apps: 10, cpu_millicores: 8000, memory_mb: 16_384, disk_gb: 100 },
    });

    prodApp = await stack.createApp({
      name: 'Alpha Prod API',
      slug: 'alpha-prod-api',
      zone_id: zoneA.id,
      subzone_id: subA1.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      port: 16_110,
      primary_domain: 'prod.a1.matrix-a.test',
    });

    // Execute a real deployment so prodApp has a verified active release & runtime reference count.
    const initDeploy = await stack.submitDeploy(prodApp.id, {
      idempotency_key: `init-prod-${Date.now()}`,
      skip_build: true,
    });
    await stack.waitForWorkflowStatus(initDeploy.id, 'SUCCEEDED', 25_000);

    // Seed a second app in Subzone A2 + a subzone_only user bound exclusively to Subzone A2.
    subA2App = await stack.createApp({
      name: 'SubA2 Isolated Site',
      slug: 'suba2-isolated',
      zone_id: zoneA.id,
      subzone_id: subA2.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      port: 16_120,
      primary_domain: 'app.a2.matrix-a.test',
    });

    scopedUser = stack.createUser(
      'suba2-owner@matrix-a.test',
      'SubA2OwnerPass!2026',
      'Subzone A2 Owner',
    );
    await stack.adminApi('POST', '/api/v1/role-bindings', {
      user_id: scopedUser.id,
      scope_type: 'subzone_only',
      zone_id: zoneA.id,
      subzone_id: subA2.id,
      role: 'owner',
    });
  });

  test.afterAll(async () => {
    if (dotnetReadinessServer) {
      await new Promise<void>((resolve) => dotnetReadinessServer!.close(() => resolve()));
    }
    await stack?.stop();
  });

  test('provisions Python, ASP.NET Core (.NET 10), and Reverse Proxy, runs Staging clone & promote, validates /runtimes 409 ErrRuntimeInUse + 15-Gate matrix, and proves cross-scope RBAC isolation on v0.3.0 modules & admin routes', async ({
    page,
    browser,
  }) => {
    // Allow ONLY expected 409 from the intentional ErrRuntimeInUse uninstall guard test
    // and 404 from newly-provisioned zero-process/cold-start process/status polls.
    const adminErrors = attachZeroErrorGuards(page, {
      allowedConsoleErrorPatterns: [
        /status of 409 .*\/api\/v1\/nodes\/[^/]+\/runtimes/,
        /status of 404 .*\/api\/v1\/apps\/[^/]+\/process\/status/,
      ],
    });

    await stack.loginInBrowser(page);
    const primaryNav = page.getByRole('navigation', { name: 'Primary' });

    const goToWizardStep = async (num: number) => {
      await page
        .getByRole('navigation', { name: 'Wizard Steps' })
        .getByRole('button', { name: new RegExp(STEP_SHORT_TITLES[num]) })
        .click();
    };

    // --- 1. Provision Python app via Full 10-Step Wizard ---
    await primaryNav.getByRole('button', { name: 'New Site' }).click();
    await expect(page.getByTestId('quick-create-view')).toBeVisible();
    await page.getByRole('tab', { name: 'Full 10-Step Wizard' }).click();
    await expect(page.getByTestId('full-wizard-view')).toBeVisible();

    await page.getByTestId('provider-card-python').click();
    await expect(page.getByTestId('provider-card-python')).toHaveAttribute('aria-checked', 'true');
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 2: Scope, Name, Domain, Node
    await page.locator('#wizard-app-name').fill('Python FastAPI Service');
    await page.locator('#wizard-scope-select').selectOption(`zone:${zoneA.id}`);
    await page.locator('#wizard-primary-domain').fill('py.matrix-a.test');
    await page.locator('#wizard-target-node').selectOption(node.id);
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 3: Python 3.12.9 seeded runtime
    await expect(page.getByText('1 installed')).toBeVisible();
    await page.locator('#wizard-runtime-version').fill('3.12.9');
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 4: Git Source
    await page.getByTestId('source-option-git').click();
    await page.locator('#wizard-git-url').fill(stack.demoGitRepoUrl);
    await page.locator('#wizard-git-ref').fill('main');
    await page.locator('#wizard-git-sha').fill(stack.demoGitCommitSha);
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 5: Python WSGI/ASGI server selector + commands
    await expect(page.locator('#wizard-python-server')).toBeVisible();
    await page.locator('#wizard-python-server').selectOption('uvicorn');
    await page.locator('#wizard-build-cmd').fill('');
    await page.locator('#wizard-start-cmd').fill('/usr/bin/env python3 -m http.server');
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 6: Env & Secrets
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 7: Resources & Port
    await page.locator('#wizard-port').fill(String(stack.readinessPort));
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 8: Database
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 9: SSL & Nginx (Python shows static-media-paths)
    await expect(page.getByTestId('static-media-paths')).toBeVisible();
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 10: Review & Provision
    await expect(page.getByTestId('dry-run-preview')).toContainText('py.matrix-a.test');
    await expect(page.getByText('All Checks Passed')).toBeVisible({ timeout: 20_000 });
    const pyDeployPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        /\/api\/v1\/apps\/[^/]+\/deploy$/.test(new URL(res.url()).pathname),
    );
    await page.getByRole('button', { name: 'Provision Application' }).click();
    const pyDeployRes = await pyDeployPromise;
    expect(pyDeployRes.status()).toBe(202);
    const pyWorkflow = (await pyDeployRes.json()) as { id: string; app_id: string };
    await expect(page).toHaveURL(new RegExp(`/apps/${pyWorkflow.app_id}$`), { timeout: 20_000 });
    await expect(page.getByRole('heading', { name: 'Python FastAPI Service' })).toBeVisible();
    await stack.waitForWorkflowStatus(pyWorkflow.id, 'SUCCEEDED', 25_000);

    // --- 2. Provision ASP.NET Core / .NET 10 app via Full 10-Step Wizard ---
    await primaryNav.getByRole('button', { name: 'New Site' }).click();
    await page.getByRole('tab', { name: 'Full 10-Step Wizard' }).click();

    await page.getByTestId('provider-card-dotnet').click();
    await expect(page.getByTestId('provider-card-dotnet')).toHaveAttribute('aria-checked', 'true');
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 2
    await page.locator('#wizard-app-name').fill('DotNet 10 API');
    await page.locator('#wizard-scope-select').selectOption(`zone:${zoneA.id}`);
    await page.locator('#wizard-primary-domain').fill('dotnet10.matrix-a.test');
    await page.locator('#wizard-target-node').selectOption(node.id);
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 3: .NET 10.0.16 installed + Self-Contained Deployment toggle visible
    await expect(page.locator('#wizard-skip-runtime-check')).toBeVisible();
    await expect(page.getByText('1 installed')).toBeVisible();
    await page.locator('#wizard-runtime-version').fill('10.0.16');
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 4: SCD binary option visible, deploy via Git
    await expect(page.getByTestId('source-option-binary')).toBeVisible();
    await page.getByTestId('source-option-git').click();
    await page.locator('#wizard-git-url').fill(stack.demoGitRepoUrl);
    await page.locator('#wizard-git-ref').fill('main');
    await page.locator('#wizard-git-sha').fill(stack.demoGitCommitSha);
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 5: .NET deployment model selector visible
    await expect(page.locator('#wizard-dotnet-mode')).toBeVisible();
    await page.locator('#wizard-build-cmd').fill('');
    await page.locator('#wizard-start-cmd').fill('/usr/bin/env dotnet App.dll');
    await page.getByRole('button', { name: 'Next Step' }).click();

    // Step 6..9
    await page.getByRole('button', { name: 'Next Step' }).click(); // 7
    await page.locator('#wizard-port').fill(String(dotnetReadinessPort));
    await page.getByRole('button', { name: 'Next Step' }).click(); // 8
    await page.getByRole('button', { name: 'Next Step' }).click(); // 9
    await page.getByRole('button', { name: 'Next Step' }).click(); // 10

    await expect(page.getByTestId('dry-run-preview')).toContainText('dotnet10.matrix-a.test');
    await expect(page.getByText('All Checks Passed')).toBeVisible({ timeout: 20_000 });
    const dotnetDeployPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        /\/api\/v1\/apps\/[^/]+\/deploy$/.test(new URL(res.url()).pathname),
    );
    await page.getByRole('button', { name: 'Provision Application' }).click();
    const dotnetDeployRes = await dotnetDeployPromise;
    expect(dotnetDeployRes.status()).toBe(202);
    const dotnetWorkflow = (await dotnetDeployRes.json()) as { id: string; app_id: string };
    await expect(page).toHaveURL(new RegExp(`/apps/${dotnetWorkflow.app_id}$`), {
      timeout: 20_000,
    });
    await expect(page.getByRole('heading', { name: 'DotNet 10 API' })).toBeVisible();
    await stack.waitForWorkflowStatus(dotnetWorkflow.id, 'SUCCEEDED', 25_000);

    // --- 3. Reverse Proxy dynamic visibility + Quick Create provisioning ---
    await primaryNav.getByRole('button', { name: 'New Site' }).click();
    await expect(page.getByTestId('quick-create-view')).toBeVisible();

    // Verify Reverse Proxy Step 9 upstream pool & rate limiting controls in Full Wizard first
    await page.getByRole('tab', { name: 'Full 10-Step Wizard' }).click();
    await page.getByTestId('provider-card-proxy').click();
    await goToWizardStep(3);
    await expect(page.getByText('Zero Language Runtime Required (Reverse Proxy)')).toBeVisible();
    await goToWizardStep(9);
    await expect(page.getByTestId('proxy-nginx-options')).toBeVisible();
    await expect(page.locator('#wizard-proxy-strategy')).toBeVisible();
    await expect(page.locator('#wizard-rate-limit-toggle')).toBeVisible();

    // Switch back to Quick Create (1-page default) and provision Reverse Proxy site
    await page.getByRole('tab', { name: 'Quick Create' }).click();
    await expect(page.getByTestId('quick-create-view')).toBeVisible();
    await expect(page.getByTestId('quick-smart-defaults')).toContainText(
      'Zero background processes',
    );
    await page.locator('#quick-site-name').fill('Edge Proxy Gateway');
    await page.locator('#quick-primary-domain').fill('proxy.matrix-a.test');
    await page.locator('#quick-proxy-upstream').fill(`127.0.0.1:${stack.readinessPort}`);

    const proxyDeployPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        /\/api\/v1\/apps\/[^/]+\/deploy$/.test(new URL(res.url()).pathname),
    );
    await page.getByRole('button', { name: 'Create Site' }).click();
    const proxyDeployRes = await proxyDeployPromise;
    expect(proxyDeployRes.status()).toBe(202);
    const proxyWorkflow = (await proxyDeployRes.json()) as { id: string; app_id: string };
    await expect(page).toHaveURL(new RegExp(`/apps/${proxyWorkflow.app_id}$`), {
      timeout: 20_000,
    });
    await expect(page.getByRole('heading', { name: 'Edge Proxy Gateway' })).toBeVisible();

    // Verify all 3 newly provisioned runtimes appear in /apps Sites list
    await primaryNav.getByRole('button', { name: 'Sites' }).click();
    await expect(page.getByRole('button', { name: 'Python FastAPI Service', exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'DotNet 10 API', exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Edge Proxy Gateway', exact: true })).toBeVisible();

    // --- 4. Staging Clone & Promotion (Deployments -> Staging segmented sub-tab) ---
    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(prodApp.id)}?tab=staging`, {
      waitUntil: 'domcontentloaded',
    });
    await expect(page.getByRole('heading', { name: prodApp.name })).toBeVisible({ timeout: 15_000 });
    await expect(page.locator('section[aria-label="Staging & Promotion"]')).toBeVisible();

    await expect(page.locator('#staging-domain')).toHaveValue('staging.prod.a1.matrix-a.test');

    const clonePromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        new URL(res.url()).pathname === `/api/v1/apps/${prodApp.id}/staging/clone`,
    );
    await page.getByRole('button', { name: 'Clone to Staging' }).click();
    const cloneRes = await clonePromise;
    expect(cloneRes.status()).toBe(201);
    const stagingApp = (await cloneRes.json()) as SeededApp;
    expect(stagingApp.id).toBeTruthy();

    // AppDetailPage navigates to the newly created staging clone
    await expect(page).toHaveURL(new RegExp(`/apps/${stagingApp.id}`), { timeout: 15_000 });
    await expect(page.getByText('Staging', { exact: true }).first()).toBeVisible();

    // Deploy a verified active release (with real Git commit_sha) onto stagingApp, then promote staging -> production via UI.
    // Staging clones created without an explicit port default to port=0 until deployed with a managed port.
    const stagingDeploy = await stack.adminApi<{ id: string }>(
      'POST',
      `/api/v1/apps/${encodeURIComponent(stagingApp.id)}/deploy`,
      {
        idempotency_key: `stage-rel-${Date.now()}`,
        git_url: stack.demoGitRepoUrl,
        git_ref: 'main',
        commit_sha: stack.demoGitCommitSha,
        skip_build: true,
        port: stack.readinessPort,
        exec_start: ['/usr/bin/env', 'node', 'server.js'],
        readiness_probe: {
          probe_type: 'http',
          host: '127.0.0.1',
          port: stack.readinessPort,
          path: '/healthz',
          expected_status_code: 200,
          timeout_ms: 2000,
        },
      },
    );
    await stack.waitForWorkflowStatus(stagingDeploy.id, 'SUCCEEDED', 25_000);

    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(stagingApp.id)}?tab=staging`, {
      waitUntil: 'domcontentloaded',
    });
    await expect(page.getByRole('button', { name: 'Promote Staging to Production' })).toBeVisible({
      timeout: 15_000,
    });

    const promotePromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        new URL(res.url()).pathname === `/api/v1/apps/${stagingApp.id}/staging/promote`,
    );
    await page.getByRole('button', { name: 'Promote Staging to Production' }).click();
    const promoteRes = await promotePromise;
    expect(promoteRes.status()).toBe(202);
    await expect(page.getByText(/Promotion workflow .* submitted/i)).toBeVisible({
      timeout: 15_000,
    });

    // --- 5. Admin Server -> Runtimes (/runtimes: Install Drawer, Installed List, 409 ErrRuntimeInUse Guard, 15-Gate Matrix) ---
    await primaryNav.getByRole('button', { name: 'Runtimes', exact: true }).click();
    await expect(page).toHaveURL(/\/runtimes$/);
    await expect(page.getByRole('heading', { name: 'Runtimes & Compatibility' })).toBeVisible();

    // Select our enrolled node (panel-server also auto-enrolls the local host node)
    await expect(
      page.locator(`#runtime-node-select option[value="${node.id}"]`),
    ).toHaveCount(1, { timeout: 15_000 });
    await page.locator('#runtime-node-select').selectOption(node.id);

    // Installed Versions table lists seeded runtimes
    const installedSection = page.locator('section[aria-label="Installed Runtimes"]');
    await expect(installedSection).toContainText('22.14.0');
    await expect(installedSection).toContainText('3.12.9');
    await expect(installedSection).toContainText('10.0.16');
    await expect(installedSection).toContainText('1.26.3');

    // Open Install Runtime Drawer and verify provider selector, .NET 10 quick-pick chips, SDK toggle, and Upgrade mode
    await page.getByRole('button', { name: 'Install Runtime' }).first().click();
    const installDrawer = page.getByRole('dialog', { name: 'Install or Upgrade Runtime' });
    await expect(installDrawer).toBeVisible();
    await installDrawer.locator('#runtime-provider').selectOption('dotnet');
    await expect(installDrawer.getByText('Include .NET SDK (required for building from source)')).toBeVisible();
    await installDrawer.getByRole('button', { name: /10\.0\.16/ }).click();
    await expect(installDrawer.locator('#runtime-version')).toHaveValue('10.0.16');
    await installDrawer.getByRole('tab', { name: 'Upgrade' }).click();
    await expect(installDrawer.locator('#runtime-from-version')).toBeVisible();
    await installDrawer.getByRole('button', { name: 'Cancel' }).click();
    await expect(installDrawer).toHaveCount(0);

    // Trigger reference-counted uninstall of in-use nodejs 22.14.0 -> 409 ErrRuntimeInUse banner
    const uninstallPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'DELETE' &&
        decodeURIComponent(new URL(res.url()).pathname) === `/api/v1/nodes/${node.id}/runtimes`,
    );
    await installedSection.getByRole('button', { name: 'Uninstall nodejs 22.14.0' }).click();
    const uninstallRes = await uninstallPromise;
    expect(uninstallRes.status()).toBe(409);

    const inUseBanner = page.getByTestId('runtime-in-use-banner');
    await expect(inUseBanner).toBeVisible({ timeout: 15_000 });
    await expect(inUseBanner).toContainText('Uninstall Blocked — ErrRuntimeInUse');
    await expect(inUseBanner).toContainText('HTTP 409 Conflict');
    await expect(inUseBanner).toContainText(prodApp.id);

    // Verify 15-Gate Distro Compatibility Matrix renders all 7 providers and 5 distros
    const matrixSection = page.locator('section[aria-label="15-Gate Distro Compatibility Matrix"]');
    for (const providerLabel of [
      'PHP (PHP-FPM)',
      'Node.js / Bun',
      'Python',
      'Go',
      'ASP.NET Core',
      'Static Websites',
      'Reverse Proxy',
    ]) {
      await expect(matrixSection).toContainText(providerLabel);
    }
    for (const distroLabel of [
      'Ubuntu 22.04 LTS',
      'Ubuntu 24.04 LTS',
      'Ubuntu 26.04 LTS',
      'Debian 12',
      'Rocky Linux 9',
    ]) {
      await expect(matrixSection).toContainText(distroLabel);
    }
    // All 7 providers x 5 Linux distros = 35 compatibility cells verified
    await expect(matrixSection.getByText('Verified', { exact: true })).toHaveCount(35);

    // --- 6. Cross-Scope RBAC Isolation on v0.3.0 Site Tabs & Admin Route Guards (/security, /services, /runtimes) ---
    const scopedContext = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const scopedPage = await scopedContext.newPage();
    const scopedErrors = attachZeroErrorGuards(scopedPage, {
      allowedConsoleErrorPatterns: [
        /status of 403 .*\/api\/v1\/(nodes|alerts|backup-targets)/,
        /status of 404 .*\/api\/v1\/apps\//,
      ],
    });

    try {
      await stack.loginInBrowser(scopedPage, scopedUser.email, scopedUser.password);

      // Admin navigation entries must be absent for subzone_only user
      const scopedNav = scopedPage.getByRole('navigation', { name: 'Primary' });
      await expect(scopedNav.getByRole('button', { name: 'Server' })).toHaveCount(0);
      await expect(scopedNav.getByRole('button', { name: 'Runtimes' })).toHaveCount(0);
      await expect(scopedNav.getByRole('button', { name: 'Services' })).toHaveCount(0);
      await expect(scopedNav.getByRole('button', { name: 'Security' })).toHaveCount(0);

      // Admin route guards on /runtimes and /services
      for (const adminRoute of ['/runtimes', '/services']) {
        await scopedPage.goto(`${stack.baseUrl}${adminRoute}`, { waitUntil: 'domcontentloaded' });
        const alert = scopedPage.getByRole('alert');
        await expect(alert).toContainText('Administrator Access Required');
        await expect(alert).toContainText('global_admin');
      }

      // /security shows personal 2FA + non-admin notice ONLY (no UFW/Fail2Ban admin controls, no out-of-scope site links)
      await scopedPage.goto(`${stack.baseUrl}/security`, { waitUntil: 'domcontentloaded' });
      await expect(
        scopedPage.getByRole('heading', { name: 'Security & Two-Factor Authentication' }),
      ).toBeVisible({ timeout: 15_000 });
      await expect(
        scopedPage.getByRole('heading', { name: 'UFW Firewall Rules', exact: true }),
      ).toHaveCount(0);
      await expect(scopedPage.getByRole('button', { name: 'Add Firewall Rule' })).toHaveCount(0);
      await expect(
        scopedPage.getByRole('heading', { name: 'Fail2Ban Jails (Live)', exact: true }),
      ).toHaveCount(0);
      await expect(scopedPage.getByText('global_admin')).toBeVisible();
      await expect(scopedPage.getByRole('button', { name: `${subA2App.name} Security` })).toBeVisible();
      await expect(scopedPage.getByRole('button', { name: `${prodApp.name} Security` })).toHaveCount(0);

      // Authorized v0.3.0 site tabs work cleanly on subA2App
      await scopedPage.goto(
        `${stack.baseUrl}/apps/${encodeURIComponent(subA2App.id)}?tab=domains`,
        { waitUntil: 'domcontentloaded' },
      );
      await expect(scopedPage.getByRole('heading', { name: subA2App.name })).toBeVisible({
        timeout: 15_000,
      });
      await expect(
        scopedPage.getByRole('heading', { name: 'SSL / TLS Certificates', exact: true }),
      ).toBeVisible();

      const scopedTabs = scopedPage.getByRole('tablist', { name: 'Site control deck tabs' });
      await scopedTabs.getByRole('tab', { name: 'Data & Automation' }).click();
      await expect(
        scopedPage.getByRole('heading', { name: 'Managed Databases', exact: true }),
      ).toBeVisible({ timeout: 15_000 });

      await scopedTabs.getByRole('tab', { name: 'Security & Logs' }).click();
      await scopedPage
        .getByRole('tablist', { name: 'Security and logs sections' })
        .getByRole('tab', { name: 'Site Security' })
        .click();
      await expect(
        scopedPage.getByRole('heading', { name: 'Site Access Security', exact: true }),
      ).toBeVisible({ timeout: 15_000 });

      // Direct navigation to out-of-scope prodApp fails closed (no prodApp details leaked)
      await scopedPage.goto(
        `${stack.baseUrl}/apps/${encodeURIComponent(prodApp.id)}?tab=domains`,
        { waitUntil: 'domcontentloaded' },
      );
      await expect(scopedPage.getByRole('heading', { name: prodApp.name })).toHaveCount(0);
      await expect(scopedPage.getByRole('alert')).toBeVisible({ timeout: 15_000 });

      // Direct API IDOR probes across EVERY v0.3.0 module on out-of-scope prodApp MUST return 404
      const idorPaths = [
        `/api/v1/apps/${encodeURIComponent(prodApp.id)}/files/list`,
        `/api/v1/apps/${encodeURIComponent(prodApp.id)}/access/accounts`,
        `/api/v1/apps/${encodeURIComponent(prodApp.id)}/certificates`,
        `/api/v1/apps/${encodeURIComponent(prodApp.id)}/redirects`,
        `/api/v1/apps/${encodeURIComponent(prodApp.id)}/nginx`,
        `/api/v1/apps/${encodeURIComponent(prodApp.id)}/cron`,
        `/api/v1/apps/${encodeURIComponent(prodApp.id)}/databases`,
        `/api/v1/apps/${encodeURIComponent(prodApp.id)}/backups`,
        `/api/v1/apps/${encodeURIComponent(prodApp.id)}/security/rules`,
      ];
      for (const apiPath of idorPaths) {
        const status = await scopedPage.evaluate(async (p: string) => {
          const res = await fetch(p, { credentials: 'include' });
          return res.status;
        }, apiPath);
        expect(status, `Expected fail-closed 404 IDOR for ${apiPath}`).toBe(404);
      }

      // Admin-only host endpoints MUST return 403 for subzone_only user
      for (const adminApiPath of [
        `/api/v1/nodes/${encodeURIComponent(node.id)}/services`,
        `/api/v1/nodes/${encodeURIComponent(node.id)}/firewall`,
        '/api/v1/backup-targets',
      ]) {
        const status = await scopedPage.evaluate(async (p: string) => {
          const res = await fetch(p, { credentials: 'include' });
          return res.status;
        }, adminApiPath);
        expect(status, `Expected 403 Forbidden for ${adminApiPath}`).toBe(403);
      }

      scopedErrors.assertZeroErrors();
    } finally {
      await scopedContext.close();
    }

    adminErrors.assertZeroErrors();
  });
});
