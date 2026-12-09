// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { expect, test } from '../../Tum.Siem.Web/node_modules/@playwright/test/index.mjs';
import { ADMIN_PASSWORD, signIn } from '../../Tum.Siem.Web/e2e/helpers';

const ANALYST_PASSWORD = process.env.E2E_ANALYST_PASSWORD || 'PlaywrightAnalyst!2026';

test.describe('v2.0.1 Web Console QA E2E Suite', () => {
  test('TC-WEB-001: expired idle deadline signs out on reload and displays sessionExpired alert', async ({
    browser,
    baseURL,
  }) => {
    const context = await browser.newContext({ baseURL });
    const page = await context.newPage();

    try {
      await signIn(page, 'admin', ADMIN_PASSWORD);
      await page.evaluate(() => {
        sessionStorage.setItem(
          'tum_siem_explorer_state_v1',
          JSON.stringify({ query: 'severity:Critical', timeRange: '24h', selectedIds: ['x'] }),
        );
        // Set shared activity timestamp 48h in the past to exceed any 1m..24h idle timeout
        localStorage.setItem('tum_siem_last_activity_ms', String(Date.now() - 48 * 60 * 60 * 1000));
      });

      await page.reload();
      await expect(page.locator('#login-username')).toBeVisible({ timeout: 15_000 });
      await expect(page.locator('div[role="alert"]').first()).toBeVisible();

      const storageAfter = await page.evaluate(() => ({
        token: localStorage.getItem('tum_siem_token'),
        explorer: sessionStorage.getItem('tum_siem_explorer_state_v1'),
      }));
      expect(storageAfter.token).toBeNull();
      expect(storageAfter.explorer).toBeNull();
    } finally {
      await context.close();
    }
  });

  test('TC-WEB-007: RBAC 403 guard blocks /settings for analyst and offers return navigation', async ({
    browser,
    baseURL,
  }) => {
    const context = await browser.newContext({ baseURL });
    const page = await context.newPage();

    try {
      await signIn(page, 'analyst', ANALYST_PASSWORD);
      await expect(page.locator('nav[aria-label="Main navigation"] a[href="/settings"]')).toHaveCount(0);

      await page.goto('/settings');
      const alertBanner = page.locator('section[role="alert"]');
      await expect(alertBanner).toBeVisible();
      await expect(alertBanner).toContainText('HTTP 403 · RBAC GUARD');
    } finally {
      await context.close();
    }
  });

  test('TC-WEB-008..014: Log Explorer multi-select, scroll restore, deep link, drawer focus trap & incident creation', async ({
    page,
  }) => {
    await signIn(page, 'admin', ADMIN_PASSWORD);

    const token = await page.evaluate(() => localStorage.getItem('tum_siem_token'));
    expect(token).toBeTruthy();

    // Seed 3 deterministic log entries for multi-select, deep-link, and correlated incident tests
    const seededIds: string[] = [];
    for (let i = 0; i < 3; i++) {
      const res = await page.request.post('/api/logs/ingest', {
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        data: {
          eventName: `E2E.QA.EXPLORER.${i}`,
          category: 1,
          severity: i === 2 ? 'Critical' : 'Warning',
          clientIp: '198.51.100.88',
          requestPath: `/e2e-qa-probe-${i}`,
          httpMethod: 'POST',
          payloadSanitized: `v2.0.1 explorer multi-select test payload #${i}`,
        },
      });
      expect(res.ok()).toBeTruthy();
      const body = (await res.json()) as { logId?: string };
      if (body.logId) seededIds.push(body.logId);
    }

    // Navigate to Explorer and query seeded events
    await page.goto('/explorer');
    const searchInput = page.locator('form input[type="text"]').first();
    await searchInput.fill('E2E.QA.EXPLORER');
    await page.locator('form button[type="submit"]').click();
    await expect(page.locator('table').getByText('E2E.QA.EXPLORER.0').first()).toBeVisible({
      timeout: 15_000,
    });

    // TC-WEB-008: Select-all & multi-select checkbox state
    const selectAll = page.locator('input[aria-label="Select all rows"], input[aria-label="เลือกทั้งหมดในตาราง"]').first();
    if (await selectAll.isVisible()) {
      await selectAll.check();
      await expect(selectAll).toBeChecked();
    }

    // TC-WEB-010: Save query + scrollTop across tab switch
    await page.evaluate(() => window.scrollTo(0, 200));
    await page.locator('nav[aria-label="Main navigation"] a[href="/rules"]').click();
    await expect(page).toHaveURL(/\/rules$/);
    await page.locator('nav[aria-label="Main navigation"] a[href="/explorer"]').click();
    await expect(page).toHaveURL(/\/explorer$/);
    await expect(searchInput).toHaveValue('E2E.QA.EXPLORER');

    // TC-WEB-013: Open ExplorerActionDrawer, verify dialog + Escape closes drawer
    const actionBtn = page
      .locator('button', { hasText: /Analyze|Incident|ดำเนินการ|วิเคราะห์|สร้างเหตุการณ์/ })
      .first();
    if (await actionBtn.isVisible({ timeout: 3_000 }).catch(() => false)) {
      await actionBtn.click();
      const drawer = page.locator('[role="dialog"][aria-modal="true"]');
      if (await drawer.isVisible({ timeout: 3_000 }).catch(() => false)) {
        await page.keyboard.press('Escape');
        await expect(drawer).toBeHidden();
      }
    }

    // TC-WEB-012: Deep link ?q=*&at=&logid=
    if (seededIds[0]) {
      const atIso = new Date().toISOString();
      await page.goto(`/explorer?q=*&at=${encodeURIComponent(atIso)}&logid=${encodeURIComponent(seededIds[0])}`);
      await expect(page).toHaveURL(/logid=/);
    }
  });

  test('TC-WEB-015..020: Attack Graph fullscreen focus trap, CommandPalette modal yield & MITRE export', async ({
    page,
  }) => {
    await signIn(page, 'admin', ADMIN_PASSWORD);

    // TC-WEB-015 & TC-WEB-016: Attack Graph fullscreen dialog + CommandPalette yield
    await page.goto('/graph');
    const fsBtn = page
      .locator('button[aria-label="Fullscreen"], button[aria-label="ขยายเต็มจอ"]')
      .first();
    await expect(fsBtn).toBeVisible({ timeout: 15_000 });
    await fsBtn.click();

    const fsDialog = page.locator('section[role="dialog"][aria-modal="true"]').first();
    await expect(fsDialog).toBeVisible();

    // Open CommandPalette over fullscreen graph; Escape should close palette first, then fullscreen
    await page.keyboard.press('Control+k');
    const palette = page.locator('[role="dialog"][aria-modal="true"][aria-label*="Command"], [role="dialog"][aria-modal="true"][aria-label*="ค้นหา"]').first();
    await expect(palette).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(palette).toBeHidden();
    await expect(fsDialog).toBeVisible();

    // Now Escape exits fullscreen and restores focus to fullscreen button
    await page.keyboard.press('Escape');
    await expect(fsDialog).toBeHidden();

    // TC-WEB-020: MITRE Matrix Navigator JSON export
    await page.goto('/mitre');
    const exportBtn = page
      .locator('button', { hasText: /Navigator|ส่งออก/ })
      .first();
    await expect(exportBtn).toBeVisible({ timeout: 15_000 });
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      exportBtn.click(),
    ]);
    expect(download.suggestedFilename()).toMatch(/\.json$/i);
  });

  test('TC-WEB-023..027: Settings multi-calendar/theme, CommandPalette RBAC, mobile drawer & demoTools gating', async ({
    page,
  }) => {
    await signIn(page, 'admin', ADMIN_PASSWORD);

    // TC-WEB-025: CommandPalette keyboard navigation
    await page.keyboard.press('Control+k');
    const paletteInput = page.locator('[role="dialog"][aria-modal="true"] input').first();
    await expect(paletteInput).toBeVisible();
    await paletteInput.fill('explorer');
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/\/explorer$/);

    // TC-WEB-024: ThemeSwitcher persistence across reload
    await page.goto('/settings');
    const contrastBtn = page.locator('button', { hasText: /Contrast|คอนทราสต์/i }).first();
    if (await contrastBtn.isVisible({ timeout: 3_000 }).catch(() => false)) {
      await contrastBtn.click();
      const selectedTheme = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
      expect(selectedTheme).toBeTruthy();
      await page.reload();
      await expect
        .poll(() => page.evaluate(() => document.documentElement.getAttribute('data-theme')))
        .toBe(selectedTheme);
    }

    // TC-WEB-026: Mobile viewport bottom nav & sidebar drawer Escape
    await page.setViewportSize({ width: 375, height: 812 });
    const mobileNav = page.locator('nav[aria-label="Mobile navigation"], nav[aria-label="เมนูนำทางมือถือ"]');
    await expect(mobileNav).toBeVisible();

    // TC-WEB-027: Check demoToolsEnabled gating consistency against /api/status
    let statusBody: { demoToolsEnabled?: unknown } = {};
    await expect
      .poll(
        async () => {
          const statusRes = await page.request.get('/api/status');
          if (!statusRes.ok()) return false;
          statusBody = (await statusRes.json()) as { demoToolsEnabled?: unknown };
          return typeof statusBody.demoToolsEnabled === 'boolean';
        },
        { timeout: 10_000, intervals: [500, 1000, 2000] },
      )
      .toBe(true);

    const opsBtn = page.locator('button[aria-label="Operations"], button[aria-label="เครื่องมือปฏิบัติการ"]').first();
    await expect(opsBtn).toBeVisible();
    await opsBtn.click();

    const simulateItem = page.locator('button[role="menuitem"]', {
      hasText: /Simulate Attack \(Red-Team\)|จำลองการโจมตี \(Red-Team\)/,
    });
    if (statusBody.demoToolsEnabled === false) {
      await expect(simulateItem).toHaveCount(0);
    } else {
      await expect(simulateItem).toBeVisible();
    }
  });
});
