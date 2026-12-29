import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import {
  LiveStack,
  type SeededApp,
  type SeededNode,
  type SeededZone,
} from '../helpers/live-stack';

test.describe('App Lifecycle, 0640 Disk Secrets, Process Controls, Live SSE Logs & Metrics', () => {
  let stack: LiveStack;
  let zone: SeededZone;
  let node: SeededNode;
  let app: SeededApp;
  const initialReleaseId = 'rel-init-v1';

  test.beforeAll(async () => {
    stack = await LiveStack.start();
    node = await stack.enrollOnlineNode('node-lifecycle-primary');
    zone = await stack.createZone({
      slug: 'lifecycle-zone',
      name: 'Lifecycle Corp',
      allowed_domains: ['lifecycle.test', '*.lifecycle.test'],
    });
    app = await stack.createApp({
      name: 'Payments Gateway',
      slug: 'payments-gateway',
      zone_id: zone.id,
      target_node_id: node.id,
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      port: stack.readinessPort,
      primary_domain: 'pay.lifecycle.test',
    });

    // Run an initial real deployment so the systemd unit exists on disk for process controls & telemetry.
    const initWf = await stack.submitDeploy(app.id, {
      idempotency_key: `init-${app.id}-${initialReleaseId}`,
      release_id: initialReleaseId,
    });
    await stack.waitForWorkflowStatus(initWf.id, 'SUCCEEDED', 25_000);
    await stack.syncActiveRelease(app.id, initialReleaseId);
  });

  test.afterAll(async () => {
    await stack?.stop();
  });

  test('saves encrypted secrets with masked UI & 0640 host file, controls systemd process, and streams live SSE logs + metrics', async ({
    page,
  }) => {
    const secretKey = 'STRIPE_LIVE_SECRET';
    const secretValue = 'sk_live_e2e_super_secret_0640_check';
    const unitName = `app-${app.id}-${initialReleaseId}.service`;

    await stack.seedLiveObservabilityFiles(app.id, node.id, unitName, [
      'BOOT: payments-gateway listening on localhost',
      'INFO: initial journald tail chunk ready',
    ]);

    await stack.loginInBrowser(page);
    await page.goto(`${stack.baseUrl}/apps/${encodeURIComponent(app.id)}`, {
      waitUntil: 'domcontentloaded',
    });
    await expect(page.getByRole('heading', { name: 'Payments Gateway' })).toBeVisible();

    // --- 1. Add encrypted secret via SecretsEditorCard & verify masked display ---
    const secretsCard = page.locator('section[aria-label="Encrypted Secrets"]');
    await secretsCard.getByLabel('Secret key 1').fill(secretKey);
    await secretsCard.getByLabel('Secret value 1').fill(secretValue);
    await secretsCard.getByRole('button', { name: 'Save Encrypted Secrets' }).click();

    await expect(secretsCard.getByText('Saved 1 encrypted secret(s).')).toBeVisible();
    const secretRow = secretsCard.locator('tbody tr', { hasText: secretKey });
    await expect(secretRow).toBeVisible();
    await expect(secretRow).toContainText('********');
    // Plaintext MUST NOT be leaked anywhere in the masked table before reveal!
    await expect(secretsCard.locator('tbody')).not.toContainText(secretValue);

    // Reveal decrypts via real AES-256-GCM no-store endpoint, Hide masks again
    await secretsCard.getByRole('button', { name: 'Reveal Secrets' }).click();
    await expect(secretRow).toContainText(secretValue);
    await secretsCard.getByRole('button', { name: 'Hide Secrets' }).click();
    await expect(secretRow).toContainText('********');
    await expect(secretsCard.locator('tbody')).not.toContainText(secretValue);

    // Trigger real deploy so orchestrator Stage 5 hydrates AES-256-GCM secrets and node-agent writes 0640 file on disk!
    const deployAfterSecret = await stack.submitDeploy(app.id, {
      idempotency_key: `secret-sync-${app.id}-rel-v2`,
      release_id: 'rel-v2',
    });
    await stack.waitForWorkflowStatus(deployAfterSecret.id, 'SUCCEEDED', 25_000);

    const secretsFilePath = path.join(stack.secretsDir, `${app.id}.env`);
    expect(fs.existsSync(secretsFilePath)).toBe(true);
    const secretStat = fs.statSync(secretsFilePath);
    expect(secretStat.mode & 0o777).toBe(0o640);
    const diskSecrets = fs.readFileSync(secretsFilePath, 'utf8');
    expect(diskSecrets).toContain(`${secretKey}=${secretValue}`);

    // --- 2. Exercise real Start / Stop / Restart process controls via UI ---
    const processCard = page.locator('section[aria-label="Process Supervision"]');
    await expect(processCard.getByText(unitName)).toBeVisible();

    const triggerActionAndVerify = async (
      buttonLabel: 'Start' | 'Stop' | 'Restart',
      actionPath: 'start' | 'stop' | 'restart',
      expectedStatus: 'ACTIVE' | 'INACTIVE',
    ) => {
      const responsePromise = page.waitForResponse(
        (res) =>
          res.request().method() === 'POST' &&
          new URL(res.url()).pathname ===
            `/api/v1/apps/${encodeURIComponent(app.id)}/process/${actionPath}`,
      );
      await processCard.getByRole('button', { name: buttonLabel, exact: true }).click();
      const res = await responsePromise;
      expect(res.status()).toBe(200);
      const body = (await res.json()) as { status: string; unit_name: string };
      expect(body.status).toBe(expectedStatus);
      expect(body.unit_name).toBe(unitName);
    };

    await triggerActionAndVerify('Start', 'start', 'ACTIVE');
    await triggerActionAndVerify('Stop', 'stop', 'INACTIVE');
    await triggerActionAndVerify('Restart', 'restart', 'ACTIVE');
    await expect(processCard.getByRole('alert')).toHaveCount(0);

    // --- 3. Open LiveLogViewer and verify real SSE streaming from node-agent ---
    await page.getByRole('button', { name: 'Stream Live Logs' }).click();
    const logViewer = page.locator('section[aria-label="Live Log Viewer"]');
    await expect(logViewer).toBeVisible();
    await expect(logViewer.getByText('Live SSE')).toBeVisible({ timeout: 15_000 });
    await expect(
      logViewer.getByRole('log'),
    ).toContainText('INFO: initial journald tail chunk ready');

    // Append a live line on disk and confirm it arrives in the browser over the open SSE connection!
    const liveMarker = `LIVE_SSE_EVENT_${Date.now()}`;
    stack.appendAppLogLine(app.id, unitName, liveMarker);
    await expect(logViewer.getByRole('log')).toContainText(liveMarker, { timeout: 15_000 });

    // --- 4. Open MetricsChartsCard and verify real cgroup v2 & HTTP latency telemetry render without error ---
    await page.getByRole('button', { name: 'Show Metrics' }).click();
    const metricsCard = page.locator('section[aria-label="Metrics & Telemetry"]');
    await expect(metricsCard).toBeVisible();
    await expect(metricsCard.getByText('Cgroup & HTTP Latency Metrics')).toBeVisible();
    await expect(metricsCard.getByText('128 MiB / 512 MiB')).toBeVisible({ timeout: 15_000 });
    await expect(metricsCard.getByText('7 PIDs')).toBeVisible();
    await expect(metricsCard.getByText('0 kills')).toBeVisible();
    await expect(metricsCard.getByRole('alert')).toHaveCount(0);
  });
});
