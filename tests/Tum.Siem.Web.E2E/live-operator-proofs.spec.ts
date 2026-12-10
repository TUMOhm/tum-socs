// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { expect, test } from '../../Tum.Siem.Web/node_modules/@playwright/test/index.mjs';
import { ADMIN_PASSWORD, signIn } from '../../Tum.Siem.Web/e2e/helpers';

const ANALYST_PASSWORD = process.env.E2E_ANALYST_PASSWORD || 'PlaywrightAnalyst!2026';

test.describe('Live Operator Proof E2E Suite (Real Server)', () => {
  test('Incident lifecycle renders in Web Console, persists status transitions, and enforces RBAC delete guard', async ({
    browser,
    baseURL,
  }) => {
    const adminCtx = await browser.newContext({ baseURL });
    const analystCtx = await browser.newContext({ baseURL });
    const adminPage = await adminCtx.newPage();
    const analystPage = await analystCtx.newPage();
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    adminPage.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
    adminPage.on('pageerror', (e) => pageErrors.push(e.message));

    let createdId: string | undefined;
    try {
      await signIn(adminPage, 'admin', ADMIN_PASSWORD);
      const adminToken = await adminPage.evaluate(() => localStorage.getItem('tum_siem_token'));
      expect(adminToken).toBeTruthy();

      const uniqueTitle = `E2E Live Proof Incident ${Date.now()}`;
      const createRes = await adminPage.request.post('/api/incidents', {
        headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
        data: {
          title: uniqueTitle,
          severity: 'High',
          description: 'Live Playwright E2E incident lifecycle verification',
          sourceIp: '198.51.100.77',
          mitreTechniques: ['T1190'],
        },
      });
      expect(createRes.status()).toBe(201);
      const created = (await createRes.json()) as { incidentId: string; status: string };
      createdId = created.incidentId;
      expect(created.status).toBe('open');

      await adminPage.goto('/incidents');
      await expect(adminPage.locator('main')).toContainText(uniqueTitle, { timeout: 15_000 });

      const patchRes = await adminPage.request.patch(`/api/incidents/${encodeURIComponent(createdId)}`, {
        headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
        data: { status: 'investigating', appendNote: 'Triaged during live E2E proof' },
      });
      expect(patchRes.ok()).toBeTruthy();
      const updated = (await patchRes.json()) as { status: string };
      expect(updated.status).toBe('investigating');

      // Analyst must be forbidden from deleting incidents (RBAC fail-closed)
      await signIn(analystPage, 'analyst', ANALYST_PASSWORD);
      const analystToken = await analystPage.evaluate(() => localStorage.getItem('tum_siem_token'));
      expect(analystToken).toBeTruthy();
      const forbiddenDel = await analystPage.request.delete(`/api/incidents/${encodeURIComponent(createdId)}`, {
        headers: { Authorization: `Bearer ${analystToken}` },
      });
      expect(forbiddenDel.status()).toBe(403);

      // Admin cleans up incident
      const delRes = await adminPage.request.delete(`/api/incidents/${encodeURIComponent(createdId)}`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      expect(delRes.ok()).toBeTruthy();
      createdId = undefined;

      expect(pageErrors).toEqual([]);
      expect(consoleErrors.filter((e) => !/status of 429 .*\/api\/status/.test(e))).toEqual([]);
    } finally {
      if (createdId) {
        const token = await adminPage.evaluate(() => localStorage.getItem('tum_siem_token')).catch(() => null);
        if (token) {
          await adminPage.request.delete(`/api/incidents/${encodeURIComponent(createdId)}`, {
            headers: { Authorization: `Bearer ${token}` },
          }).catch(() => {});
        }
      }
      await adminCtx.close();
      await analystCtx.close();
    }
  });

  test('WORM ledger status, signed checkpoint verification, and Audit view work live', async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));

    await signIn(page, 'admin', ADMIN_PASSWORD);
    const token = await page.evaluate(() => localStorage.getItem('tum_siem_token'));
    expect(token).toBeTruthy();

    const statusRes = await page.request.get('/api/status');
    expect(statusRes.ok()).toBeTruthy();
    const status = (await statusRes.json()) as { chainIntact: boolean; globalMerkleRoot: string };
    expect(status.chainIntact).toBe(true);
    expect(status.globalMerkleRoot.length).toBeGreaterThan(0);

    // Issue and verify signed ECDSA P-256 ledger checkpoint, then prove tampering fails closed
    const cpRes = await page.request.post('/api/audit/ledger-checkpoint', {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(cpRes.ok()).toBeTruthy();
    const checkpoint = (await cpRes.json()) as Record<string, unknown>;

    const verifyOk = await page.request.post('/api/audit/ledger-checkpoint/verify', {
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      data: checkpoint,
    });
    expect(verifyOk.ok()).toBeTruthy();
    expect(((await verifyOk.json()) as { valid: boolean }).valid).toBe(true);

    const tamperedRoot = checkpoint.latestMerkleRoot === '0'.repeat(64) ? 'f'.repeat(64) : '0'.repeat(64);
    const verifyTampered = await page.request.post('/api/audit/ledger-checkpoint/verify', {
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      data: { ...checkpoint, latestMerkleRoot: tamperedRoot },
    });
    expect(verifyTampered.ok()).toBeTruthy();
    expect(((await verifyTampered.json()) as { valid: boolean }).valid).toBe(false);

    await page.goto('/audit');
    await expect(page.locator('main')).toBeVisible();
    expect(pageErrors).toEqual([]);
  });

  test('Deployment Generator, OT Drift, and Autonomous Hunt views & APIs respond cleanly live', async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));

    await signIn(page, 'admin', ADMIN_PASSWORD);
    const token = await page.evaluate(() => localStorage.getItem('tum_siem_token'));
    expect(token).toBeTruthy();

    // 1. Deployment view + live bundle generation + negative injection guard
    await page.goto('/deployment');
    await expect(page.locator('main')).toBeVisible();
    const deployRes = await page.request.post('/api/deployment/generate', {
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      data: { tier: 1, domainName: 'siem-e2e.example.internal', httpPort: 5200, wormRetentionDays: 90 },
    });
    expect(deployRes.ok()).toBeTruthy();
    const bundle = (await deployRes.json()) as { files: Array<{ path: string; content: string }> };
    expect(bundle.files.some((f) => f.path === 'docker-compose.yml' && f.content.includes('clickhouse/clickhouse-server'))).toBe(true);

    const badDeploy = await page.request.post('/api/deployment/generate', {
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      data: { tier: 1, domainName: 'bad\nprivileged: true' },
    });
    expect(badDeploy.ok()).toBe(false);

    // 2. OT Hygiene & Drift view
    await page.goto('/ot');
    await expect(page.locator('main')).toBeVisible();

    // 3. Autonomous Hunt view + on-demand H1 execution + unknown template fail-closed (400)
    await page.goto('/hunting');
    await expect(page.locator('main')).toBeVisible();
    const huntRun = await page.request.post('/api/hunting/autonomous/h1-web-upload-rare-egress/run', {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(huntRun.ok()).toBeTruthy();
    const runBody = (await huntRun.json()) as { status: string; auditPersisted: boolean };
    expect(runBody.status).toBe('completed');
    expect(runBody.auditPersisted).toBe(true);

    const badHunt = await page.request.post('/api/hunting/autonomous/unknown-template-xyz/run', {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(badHunt.status()).toBe(400);

    expect(pageErrors).toEqual([]);
  });
});
