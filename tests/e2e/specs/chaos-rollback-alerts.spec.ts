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

test.describe('Deployments, UI Instant Rollback & Real HMAC-SHA256 Alert Delivery', () => {
  let stack: LiveStack;
  let zone: SeededZone;
  let node: SeededNode;
  let app: SeededApp;

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-chaos-primary');
    zone = await stack.createZone({
      slug: 'chaos-zone',
      name: 'Chaos Ops',
      allowed_domains: ['chaos.test', '*.chaos.test'],
    });
    app = await stack.createApp({
      name: 'Checkout Service',
      slug: 'checkout-service',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      port: stack.readinessPort,
      primary_domain: 'checkout.chaos.test',
    });
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  test('triggers deployments, rolls back via Deployment History UI, configures webhook alert rule via Drawer, and verifies real HMAC-SHA256 webhook delivery', async ({
    page,
  }) => {
    const errors = attachZeroErrorGuards(page);

    // 1. Deploy Release v1 via real orchestrator -> node-agent
    const wfV1 = await stack.submitDeploy(app.id, {
      idempotency_key: `chaos-${app.id}-v1`,
      release_id: 'rel-v1',
    });
    await stack.waitForWorkflowStatus(wfV1.id, 'SUCCEEDED', 25_000);
    const currentSymlink = path.join(stack.appsRoot, app.id, 'current');
    expect(fs.readlinkSync(currentSymlink)).toBe(
      path.join(stack.appsRoot, app.id, 'releases', 'rel-v1'),
    );

    // 2. Log in, open App Detail -> Deployments tab, and trigger a real deployment via DeploymentsPanel UI
    await stack.loginInBrowser(page);
    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(app.id)}`, {
      waitUntil: 'domcontentloaded',
    });
    await page
      .getByRole('tablist', { name: 'Site control deck tabs' })
      .getByRole('tab', { name: 'Deployments' })
      .click();
    await expect(page).toHaveURL(/\?tab=deployments$/);

    const deploysPanel = page.locator('section[aria-label="Deployments & Rollback"]');
    await expect(deploysPanel).toBeVisible();

    const uiDeployPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        new URL(res.url()).pathname ===
          `/api/v1/apps/${encodeURIComponent(app.id)}/deploy`,
    );
    await deploysPanel.locator('#deploy-git-ref').fill('main');
    await deploysPanel.getByRole('button', { name: 'Trigger Deploy' }).click();
    const uiDeployRes = await uiDeployPromise;
    expect(uiDeployRes.status()).toBe(202);
    const uiDeployWf = (await uiDeployRes.json()) as { id: string };
    await stack.waitForWorkflowStatus(uiDeployWf.id, 'SUCCEEDED', 25_000);

    // 3. Deploy Release v2 as the live release so rel-v1 is eligible for UI rollback
    const wfV2 = await stack.submitDeploy(app.id, {
      idempotency_key: `chaos-${app.id}-v2`,
      release_id: 'rel-v2',
    });
    await stack.waitForWorkflowStatus(wfV2.id, 'SUCCEEDED', 25_000);
    await stack.syncActiveRelease(app.id, 'rel-v2');
    expect(fs.readlinkSync(currentSymlink)).toBe(
      path.join(stack.appsRoot, app.id, 'releases', 'rel-v2'),
    );

    // Reload App Detail (?tab=deployments preserved) and roll back to rel-v1 via Deployment History UI button
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(deploysPanel.getByText('Active: rel-v2')).toBeVisible();
    const rollbackBtn = deploysPanel.getByRole('button', { name: 'Rollback to rel-v1' });
    await expect(rollbackBtn).toBeVisible();

    const rollbackResPromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' &&
        new URL(res.url()).pathname ===
          `/api/v1/apps/${encodeURIComponent(app.id)}/rollback`,
    );
    await rollbackBtn.click();
    const rollbackRes = await rollbackResPromise;
    expect(rollbackRes.status()).toBe(202);
    const rollbackWf = (await rollbackRes.json()) as { id: string; kind: string };
    expect(rollbackWf.kind).toBe('ROLLBACK_APP');

    // Wait for real orchestrator to complete the rollback workflow and restore disk symlink to rel-v1!
    await stack.waitForWorkflowStatus(rollbackWf.id, 'SUCCEEDED', 25_000);
    expect(fs.readlinkSync(currentSymlink)).toBe(
      path.join(stack.appsRoot, app.id, 'releases', 'rel-v1'),
    );

    // Seed cgroup v2 & log files for the active rolled-back release so /observability live metrics load cleanly (0 404s)
    await stack.seedLiveObservabilityFiles(app.id, node.id, `app-${app.id}-rel-v1.service`, [
      'INFO: checkout-service active on rel-v1',
    ]);

    // Reload and verify Rollback Succeeded appears in Deployment History UI
    await page.reload({ waitUntil: 'domcontentloaded' });
    const rollbackRow = deploysPanel.locator('tbody tr', { hasText: 'Rollback' }).first();
    await expect(rollbackRow).toBeVisible();
    await expect(rollbackRow).toContainText('Succeeded');

    // --- 4. Configure a webhook alert rule in /observability (Monitoring) via Drawer ---
    await page
      .getByRole('navigation', { name: 'Primary' })
      .getByRole('button', { name: 'Monitoring' })
      .click();
    await expect(
      page.getByRole('heading', { name: 'Monitoring & Logs' }),
    ).toBeVisible();

    const rulesSection = page.locator('section[aria-label="Alert Rules"]');
    await rulesSection.getByRole('button', { name: 'Create Alert Rule' }).first().click();

    const createRuleDrawer = page.getByRole('dialog', { name: 'Create Alert Rule' });
    await expect(createRuleDrawer).toBeVisible();
    await createRuleDrawer.locator('#alert-rule-name').fill('E2E Drift HMAC Webhook');
    await createRuleDrawer.locator('#alert-rule-type').selectOption('drift_detected');
    await createRuleDrawer.locator('#alert-rule-threshold').fill('1');
    await createRuleDrawer.locator('#alert-rule-channel').selectOption('webhook');
    await createRuleDrawer.locator('#alert-rule-target').fill(stack.webhookUrl);
    await createRuleDrawer.getByRole('button', { name: 'Create Alert Rule' }).click();
    await expect(createRuleDrawer).toHaveCount(0);

    const createdRuleRow = rulesSection.locator('tbody tr', {
      hasText: 'E2E Drift HMAC Webhook',
    });
    await expect(createdRuleRow).toBeVisible();
    await expect(createdRuleRow).toContainText('drift_detected');
    await expect(createdRuleRow).toContainText('webhook');

    // --- 5. Trigger a real drift/chaos alert condition & verify live HMAC-SHA256 webhook delivery ---
    const nginxConfigPath = path.join(stack.nginxManagedDir, `${app.id}.conf`);
    fs.writeFileSync(nginxConfigPath, '# tampered nginx site during chaos test\n', 'utf8');

    await stack.adminApi('POST', `/api/v1/nodes/${encodeURIComponent(node.id)}/drift`, {
      app_id: app.id,
      drifted: true,
      items: [
        {
          asset_type: 'nginx_site',
          path: nginxConfigPath,
          drift_kind: 'CHECKSUM_MISMATCH',
          expected_value: 'expected-sha',
          actual_value: 'tampered-sha',
          detail: 'Managed Nginx site modified outside control plane',
        },
      ],
    });

    const alertId = `alert-e2e-drift-${Date.now()}`;
    const dedupKey = `${app.id}:DRIFT_DETECTED`;
    const alertSummary = `Configuration drift detected on ${app.slug}`;

    await stack.enqueueAlertEvent({
      id: alertId,
      app_id: app.id,
      node_id: node.id,
      condition: 'DRIFT_DETECTED',
      severity: 'critical',
      deduplication_key: dedupKey,
      summary: alertSummary,
      detail: 'Managed Nginx configuration checksum mismatch detected',
      value: 1,
      threshold: 1,
    });

    // Wait for real telemetry-service to sign and deliver the webhook over HTTP to our local receiver
    const delivered = await stack.waitForWebhook((wh) => wh.eventId === alertId, 15_000);
    expect(delivered.method).toBe('POST');
    expect(delivered.signature.startsWith('sha256=')).toBe(true);
    expect(delivered.signatureValid).toBe(true);
    expect(stack.verifyHmacSignature(delivered.rawBody, delivered.signature)).toBe(true);
    expect(delivered.dedupKey).toBe(dedupKey);
    expect(delivered.parsedBody?.id).toBe(alertId);
    expect(delivered.parsedBody?.app_id).toBe(app.id);
    expect(delivered.parsedBody?.condition).toBe('DRIFT_DETECTED');

    // Confirm telemetry-service also persisted the alert in PostgreSQL and it renders live in Active Alerts Feed
    await page.reload({ waitUntil: 'domcontentloaded' });
    const activeAlertsSection = page.locator('section[aria-label="Active Alerts"]');
    await expect(activeAlertsSection).toContainText(alertSummary, { timeout: 15_000 });

    errors.assertZeroErrors();
  });
});
