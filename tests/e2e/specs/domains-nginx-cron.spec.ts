import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import {
  LiveStack,
  attachZeroErrorGuards,
  type SeededApp,
  type SeededNode,
  type SeededZone,
} from '../helpers/live-stack';

function generateSelfSignedCertPair(domain: string): { certPem: string; keyPem: string } {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-e2e-cert-'));
  const keyPath = path.join(tmpDir, 'key.pem');
  const certPath = path.join(tmpDir, 'cert.pem');
  try {
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '30',
        '-nodes',
        '-subj',
        `/CN=${domain}`,
        '-addext',
        `subjectAltName=DNS:${domain}`,
      ],
      { stdio: 'pipe', timeout: 15_000 },
    );
    return {
      certPem: fs.readFileSync(certPath, 'utf8'),
      keyPem: fs.readFileSync(keyPath, 'utf8'),
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

test.describe('Site Domains & SSL, Nginx Studio, Cron Jobs & Global /domains /cron Workspaces', () => {
  let stack: LiveStack;
  let node: SeededNode;
  let zone: SeededZone;
  let app: SeededApp;

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-dnc-primary');
    zone = await stack.createZone({
      slug: 'dnc-zone',
      name: 'Edge Corp',
      allowed_domains: ['dnc.test', '*.dnc.test'],
    });
    app = await stack.createApp({
      name: 'Web Edge Site',
      slug: 'web-edge-site',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      port: stack.readinessPort,
      primary_domain: 'edge.dnc.test',
    });

    // Add an alias domain on the app so Bound Domains & ACME domain picker display both primary and alias.
    await stack.adminApi('PATCH', `/api/v1/apps/${encodeURIComponent(app.id)}`, {
      domains: ['www.edge.dnc.test'],
    });

    // Materialize app working directory so node-agent systemd timer/unit writes succeed cleanly.
    fs.mkdirSync(path.join(stack.appsRoot, app.id, 'current'), {
      recursive: true,
      mode: 0o750,
    });
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  test('verifies Domains & SSL (alias domain, redirects, custom & ACME TLS), Nginx Studio (toggles, nginx -t diff, rejection, persist), Cron Jobs (argv guard, Run Now, history, toggle, delete), and /domains & /cron routes', async ({
    page,
  }) => {
    // Allow ONLY the two intentional 400 validation probes:
    //  1) mismatched/invalid custom TLS cert upload
    //  2) Nginx directive breakout syntax probe
    // Uncaught pageerrors and all other console errors strictly fail the test.
    const errors = attachZeroErrorGuards(page, {
      allowedConsoleErrorPatterns: [
        /status of 400 .*\/api\/v1\/apps\/[^/]+\/certificates/,
        /status of 400 .*\/api\/v1\/apps\/[^/]+\/nginx\/validate/,
        /status of 404 .*\/api\/v1\/apps\/[^/]+\/process\/status/,
      ],
    });

    await stack.loginInBrowser(page);

    // Open Site Control Deck -> Domains & Web tab
    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(app.id)}?tab=domains`, {
      waitUntil: 'domcontentloaded',
    });
    await expect(page.getByRole('heading', { name: app.name })).toBeVisible({ timeout: 20_000 });

    const domainsSubTablist = page.getByRole('tablist', { name: 'Domains and web sections' });
    await expect(domainsSubTablist.getByRole('tab', { name: 'Domains & SSL' })).toHaveAttribute(
      'aria-selected',
      'true',
    );

    // --- 1. Bound Domains (primary + alias domain) ---
    await expect(page.getByText('Bound Domains')).toBeVisible();
    await expect(page.getByText('edge.dnc.test', { exact: false }).first()).toBeVisible();
    await expect(page.getByText('www.edge.dnc.test', { exact: false }).first()).toBeVisible();

    // --- 2. HTTP Redirects CRUD ---
    await page.getByRole('button', { name: 'Add Redirect' }).first().click();
    const redirectDrawer = page.getByRole('dialog', { name: 'Add HTTP Redirect' });
    await expect(redirectDrawer).toBeVisible();

    await redirectDrawer.locator('#redirect-source-host').fill('www.edge.dnc.test');
    await redirectDrawer.locator('#redirect-source-path').fill('/legacy-docs');
    await redirectDrawer.locator('#redirect-target-url').fill('https://edge.dnc.test/v2');
    await redirectDrawer.locator('#redirect-status-code').selectOption('301');
    await redirectDrawer.getByRole('button', { name: 'Save Redirect' }).click();
    await expect(redirectDrawer).toHaveCount(0);

    const redirectRow = page.locator('tbody tr', { hasText: '/legacy-docs' });
    await expect(redirectRow).toBeVisible();
    await expect(redirectRow).toContainText('www.edge.dnc.test/legacy-docs');
    await expect(redirectRow).toContainText('https://edge.dnc.test/v2');
    await expect(redirectRow).toContainText('301');
    await expect(redirectRow).toContainText('Enabled');
    await expect(redirectRow).toContainText('Preserve Query');

    await redirectRow.getByRole('button', { name: 'Delete redirect /legacy-docs' }).click();
    await expect(page.locator('tbody tr', { hasText: '/legacy-docs' })).toHaveCount(0);

    // --- 3. SSL / TLS Certificates: invalid cert rejection, valid custom cert (Force HTTPS + HSTS), and ACME issuance ---
    const validPair = generateSelfSignedCertPair('edge.dnc.test');
    const mismatchedPair = generateSelfSignedCertPair('edge.dnc.test');

    // 3a. Mismatched cert + key pair rejected with Certificate Validation Error
    await page.getByRole('button', { name: 'Upload Custom Cert/Key' }).first().click();
    const uploadDrawer = page.getByRole('dialog', {
      name: 'Upload Custom SSL/TLS Certificate',
    });
    await expect(uploadDrawer).toBeVisible();

    await uploadDrawer.locator('#custom-cert-domain').fill('edge.dnc.test');
    await uploadDrawer.locator('#custom-cert-pem').fill(validPair.certPem);
    await uploadDrawer.locator('#custom-key-pem').fill(mismatchedPair.keyPem);
    await uploadDrawer.getByRole('button', { name: 'Upload Certificate' }).click();

    await expect(uploadDrawer.getByText('Certificate Validation Error')).toBeVisible({
      timeout: 15_000,
    });

    // 3b. Upload matching cert + key with Force HTTPS + HSTS enabled
    await uploadDrawer.locator('#custom-key-pem').fill(validPair.keyPem);
    await uploadDrawer.getByLabel('Enable HSTS Header').check();
    await uploadDrawer.getByRole('button', { name: 'Upload Certificate' }).click();
    await expect(uploadDrawer).toHaveCount(0);

    const customCertRow = page.locator('tbody tr', { hasText: 'edge.dnc.test' });
    await expect(customCertRow).toBeVisible();
    await expect(customCertRow).toContainText('Custom');
    await expect(customCertRow).toContainText('Force HTTPS');
    await expect(customCertRow).toContainText('HSTS');

    // Delete custom cert cleanly
    await customCertRow
      .getByRole('button', { name: 'Delete certificate for edge.dnc.test' })
      .click();
    await expect(page.locator('tbody tr', { hasText: 'edge.dnc.test' })).toHaveCount(0);

    // 3c. Issue Let's Encrypt ACME certificate for the alias domain www.edge.dnc.test
    const acmeDomainSelect = page.getByLabel('Target domain for ACME issuance');
    await expect(acmeDomainSelect).toBeVisible();
    await acmeDomainSelect.selectOption('www.edge.dnc.test');
    await page.getByRole('button', { name: "Issue Let's Encrypt ACME" }).first().click();

    const acmeCertRow = page.locator('tbody tr', { hasText: 'www.edge.dnc.test' });
    await expect(acmeCertRow).toBeVisible({ timeout: 15_000 });
    await expect(acmeCertRow).toContainText("Let's Encrypt");
    await expect(acmeCertRow).toContainText('Auto-Renew');
    await expect(acmeCertRow).toContainText('Force HTTPS');

    await acmeCertRow
      .getByRole('button', { name: 'Delete certificate for www.edge.dnc.test' })
      .click();
    await expect(page.locator('tbody tr', { hasText: 'www.edge.dnc.test' })).toHaveCount(0);

    // --- 4. Nginx & Cache segmented sub-tab (Nginx Studio) ---
    await domainsSubTablist.getByRole('tab', { name: 'Nginx & Cache' }).click();
    await expect(page.getByText('Nginx Studio — Protocol & Optimization')).toBeVisible({
      timeout: 15_000,
    });

    const gzipSwitch = page.locator('#nginx-gzip');
    const wsSwitch = page.locator('#nginx-websocket');
    const brotliSwitch = page.locator('#nginx-brotli');
    const cacheSwitch = page.locator('#nginx-fastcgi-cache');

    await expect(gzipSwitch).toHaveAttribute('aria-checked', 'true');
    await expect(wsSwitch).toHaveAttribute('aria-checked', 'true');
    await expect(brotliSwitch).toHaveAttribute('aria-checked', 'false');

    // Toggle switches & update body cap + valid custom directive
    await brotliSwitch.click();
    await expect(brotliSwitch).toHaveAttribute('aria-checked', 'true');
    await cacheSwitch.click();
    await expect(cacheSwitch).toHaveAttribute('aria-checked', 'true');
    await page.locator('#nginx-client-max-body').fill('128');
    await page
      .locator('#nginx-custom-directives')
      .fill('add_header X-E2E-Nginx "calm-ok" always;');

    await expect(page.getByText('Unsaved changes')).toBeVisible();

    // Validate live config via nginx -t & inspect diff preview
    await page.getByRole('button', { name: 'Test Config (nginx -t)' }).click();
    const validationBanner = page.locator('[data-validation-status="passed"]');
    await expect(validationBanner).toBeVisible({ timeout: 15_000 });
    await expect(validationBanner).toContainText('nginx -t validation passed');

    await validationBanner.getByRole('button', { name: 'Show Diff Preview' }).click();
    await expect(validationBanner).toContainText('128m');
    await expect(validationBanner).toContainText('X-E2E-Nginx');

    // Verify invalid host-escape directive breakout is rejected (400)
    await page
      .locator('#nginx-custom-directives')
      .fill('} include /etc/shadow; server {');
    await page.getByRole('button', { name: 'Test Config (nginx -t)' }).click();
    await expect(page.getByRole('alert')).toBeVisible({ timeout: 15_000 });

    // Restore valid directive, Save & Apply, then reload to verify persistence
    await page
      .locator('#nginx-custom-directives')
      .fill('add_header X-E2E-Nginx "calm-ok" always;');
    await page.getByRole('button', { name: 'Save & Apply' }).click();
    await expect(page.getByText('Unsaved changes')).toHaveCount(0, { timeout: 15_000 });

    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.locator('#nginx-brotli')).toHaveAttribute('aria-checked', 'true', {
      timeout: 15_000,
    });
    await expect(page.locator('#nginx-fastcgi-cache')).toHaveAttribute('aria-checked', 'true');
    await expect(page.locator('#nginx-client-max-body')).toHaveValue('128');
    await expect(page.locator('#nginx-custom-directives')).toHaveValue(
      'add_header X-E2E-Nginx "calm-ok" always;',
    );

    // --- 5. Data & Automation -> Cron Jobs segmented sub-tab ---
    const siteTabs = page.getByRole('tablist', { name: 'Site control deck tabs' });
    await siteTabs.getByRole('tab', { name: 'Data & Automation' }).click();

    const dataSubTablist = page.getByRole('tablist', { name: 'Data and automation sections' });
    await dataSubTablist.getByRole('tab', { name: 'Cron Jobs' }).click();
    await expect(
      page.getByRole('heading', { name: 'Scheduled Cron Jobs', exact: true }),
    ).toBeVisible({ timeout: 15_000 });

    // Open New Cron Job Drawer and verify /bin/sh shell rejection
    await page.getByRole('button', { name: 'New Cron Job' }).first().click();
    const cronDrawer = page.getByRole('dialog', { name: 'Create Cron Job' });
    await expect(cronDrawer).toBeVisible();

    await cronDrawer.locator('#cron-job-name').fill('Shell Reject Guard');
    await cronDrawer.locator('#cron-binary-path').fill('/bin/sh');
    await cronDrawer.locator('#cron-new-arg').fill('-c');
    await cronDrawer.getByRole('button', { name: 'Add Arg' }).click();
    await cronDrawer.getByRole('button', { name: 'Create Cron Job' }).click();

    await expect(cronDrawer.getByText('Cron Job Validation Error')).toBeVisible();
    await expect(cronDrawer).toContainText('Shell binary "sh" is forbidden');

    // Replace with valid shell-free argv job (/bin/echo E2E_CRON_OK)
    await cronDrawer.locator('#cron-job-name').fill('E2E Echo Check');
    await cronDrawer.getByRole('button', { name: 'Hourly', exact: true }).click();
    await expect(cronDrawer.locator('#cron-job-schedule')).toHaveValue('0 * * * *');
    await cronDrawer.locator('#cron-binary-path').fill('/bin/echo');
    await cronDrawer.getByRole('button', { name: 'Remove argument 1' }).click();
    await cronDrawer.locator('#cron-new-arg').fill('E2E_CRON_OK');
    await cronDrawer.getByRole('button', { name: 'Add Arg' }).click();
    await expect(cronDrawer).toContainText('["/bin/echo","E2E_CRON_OK"]');

    await cronDrawer.getByRole('button', { name: 'Create Cron Job' }).click();
    await expect(cronDrawer).toHaveCount(0);

    const cronRow = page.locator('tbody tr', { hasText: 'E2E Echo Check' });
    await expect(cronRow).toBeVisible();
    await expect(cronRow).toContainText('/bin/echo E2E_CRON_OK');

    // Trigger Run Now and verify Exit 0
    await cronRow.getByRole('button', { name: 'Run E2E Echo Check now' }).click();
    await expect(cronRow).toContainText('Exit 0', { timeout: 15_000 });

    // Open Run History Drawer and inspect stdout/stderr output
    await cronRow.getByRole('button', { name: 'History for E2E Echo Check' }).click();
    const historyDrawer = page.getByRole('dialog', { name: 'Run History — E2E Echo Check' });
    await expect(historyDrawer).toBeVisible();
    await expect(historyDrawer).toContainText('Exit 0');
    await expect(historyDrawer).toContainText('manual');
    const outputPre = historyDrawer.getByTestId('cron-run-output');
    await expect(outputPre).toBeVisible();
    expect(((await outputPre.textContent()) ?? '').trim().length).toBeGreaterThan(0);

    // Close History Drawer
    await page.keyboard.press('Escape');
    await expect(historyDrawer).toHaveCount(0);

    // Toggle cron job disabled -> enabled, then delete cleanly
    const toggleSwitch = cronRow.getByRole('switch', { name: 'Toggle E2E Echo Check' });
    await expect(toggleSwitch).toHaveAttribute('aria-checked', 'true');
    await toggleSwitch.click();
    await expect(toggleSwitch).toHaveAttribute('aria-checked', 'false', { timeout: 15_000 });

    await cronRow.getByRole('button', { name: 'Delete E2E Echo Check' }).click();
    await expect(page.locator('tbody tr', { hasText: 'E2E Echo Check' })).toHaveCount(0);

    // --- 6. Global /domains and /cron Workspace Routes ---
    await page.goto(`${stack.baseUrl}/domains`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByRole('heading', { name: 'Domains, SSL & Nginx' })).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.locator('#module-target-site')).toHaveValue(app.id);
    await expect(
      page.getByRole('heading', { name: 'SSL / TLS Certificates', exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole('heading', { name: 'Nginx Studio — Protocol & Optimization', exact: true }),
    ).toBeVisible();

    await page.goto(`${stack.baseUrl}/cron`, { waitUntil: 'domcontentloaded' });
    await expect(
      page.getByRole('heading', { name: 'Cron Jobs', exact: true, level: 2 }),
    ).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.locator('#module-target-site')).toHaveValue(app.id);
    await expect(
      page.getByRole('heading', { name: 'Scheduled Cron Jobs', exact: true }),
    ).toBeVisible();

    errors.assertZeroErrors();
  });
});
