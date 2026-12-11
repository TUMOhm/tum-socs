// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test, expect, type Page } from '@playwright/test';

const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? '';
const ANALYST_PASSWORD = process.env.E2E_ANALYST_PASSWORD ?? '';

async function signIn(page: Page, username: string, password: string): Promise<void> {
  await page.goto('/');
  await expect(page.locator('#login-username')).toBeVisible();
  await page.locator('#login-username').fill(username);
  await page.locator('#login-password').fill(password);
  await page.locator('form button[type="submit"]').click();
  await expect(page.locator('nav[aria-label="Main navigation"]')).toBeVisible({ timeout: 20_000 });

  const closeTourBtn = page.locator(
    'button[aria-label="Close tour"], button[aria-label="ปิดทัวร์"]',
  );
  if (await closeTourBtn.isVisible({ timeout: 2_000 }).catch(() => false)) {
    await closeTourBtn.click();
  }
}

test.describe('TUM-OpenSIEM Web UI Smoke Suite', () => {
  test('logs in as admin, renders dashboard cleanly, executes Log Explorer query, and loads Sigma Rules', async ({
    page,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => {
      pageErrors.push(err.message);
    });

    // 1. Login flow & clean Dashboard load
    await signIn(page, 'admin', ADMIN_PASSWORD);
    const nav = page.locator('nav[aria-label="Main navigation"]');
    await expect(nav.locator('a[href="/explorer"]')).toBeVisible();
    await expect(nav.locator('a[href="/rules"]')).toBeVisible();

    // Seed one deterministic log entry via authenticated API so Log Explorer always renders a row
    const token = await page.evaluate(() => localStorage.getItem('tum_siem_token'));
    expect(token).toBeTruthy();

    const ingestRes = await page.request.post('/api/logs/ingest', {
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      data: {
        eventName: 'E2E.SMOKE.EVENT',
        category: 1,
        severity: 'Warning',
        clientIp: '198.51.100.77',
        requestPath: '/e2e-smoke-probe',
        httpMethod: 'GET',
        payloadSanitized: 'Playwright smoke verification payload',
      },
    });
    expect(ingestRes.ok()).toBeTruthy();

    // 2. Log Explorer query execution & rendering
    await nav.locator('a[href="/explorer"]').click();
    await expect(page).toHaveURL(/\/explorer$/);
    const searchInput = page.locator('form input[type="text"]').first();
    await expect(searchInput).toBeVisible();
    await searchInput.fill('E2E.SMOKE.EVENT');
    const queryResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes('/api/logs/query') &&
        res.url().includes('E2E.SMOKE.EVENT') &&
        res.request().method() === 'GET',
    );
    await page.locator('form button[type="submit"]').click();
    const queryResponse = await queryResponsePromise;
    expect(queryResponse.ok()).toBeTruthy();
    await expect(page.locator('table').getByText('E2E.SMOKE.EVENT').first()).toBeVisible();

    // 3. Sigma Rules view navigation & rule inventory rendering
    await nav.locator('a[href="/rules"]').click();
    await expect(page).toHaveURL(/\/rules$/);
    await expect(page.getByText(/Detection Rules|รายการกฎตรวจจับ/).first()).toBeVisible();
    await expect(page.getByText('Web SQL Injection UNION SELECT Technique').first()).toBeVisible();

    // 4. Incident case workflow smoke: seed via API, verify SLA badge + lifecycle controls, then clean up
    const incRes = await page.request.post('/api/incidents', {
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      data: {
        title: 'E2E Smoke Workflow Incident',
        severity: 'High',
        assignedTier: 'L1',
      },
    });
    expect(incRes.ok()).toBeTruthy();
    const createdInc = (await incRes.json()) as { incidentId: string };
    try {
      await nav.locator('a[href="/incidents"]').click();
      await expect(page).toHaveURL(/\/incidents$/);
      const incBtn = page.getByRole('button', { name: /E2E Smoke Workflow Incident/ });
      await expect(incBtn).toBeVisible();
      await incBtn.click();
      await expect(page.getByRole('button', { name: /Start Investigation|เริ่มสืบสวน/ })).toBeVisible();
    } finally {
      await page.request.delete(`/api/incidents/${encodeURIComponent(createdInc.incidentId)}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
    }

    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });

  test('enforces RBAC-gated route guard for non-admin operator', async ({ browser }) => {
    const context = await browser.newContext();
    const page = await context.newPage();

    try {
      await signIn(page, 'analyst', ANALYST_PASSWORD);
      await expect(page.locator('a[href="/settings"]')).toHaveCount(0);

      await page.goto('/settings');
      const alertBanner = page.locator('section[role="alert"]');
      await expect(alertBanner).toBeVisible();
      await expect(alertBanner).toContainText('HTTP 403 · RBAC GUARD');
    } finally {
      await context.close();
    }
  });
});
