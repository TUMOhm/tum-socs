// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// UC-25: every console view renders in TH and EN with no console.error and no pageerror (run per browser project).
import { test, expect, type Page } from '@playwright/test';
import { ADMIN_PASSWORD, VIEWS, signIn } from './helpers';

for (const lang of ['th', 'en'] as const) {
  test.describe(`All views (${lang.toUpperCase()})`, () => {
    test.describe.configure({ mode: 'serial' });
    let page: Page;
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];

    test.beforeAll(async ({ browser }) => {
      page = await browser.newPage();
      page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(`${m.text()} @ ${m.location().url}`); });
      page.on('pageerror', (e) => pageErrors.push(e.message));
      await signIn(page, 'admin', ADMIN_PASSWORD);
      await page.getByRole('button', { name: lang.toUpperCase(), exact: true }).click();
      const radar = page.locator('nav[aria-label="Main navigation"] a[href="/radar"]');
      // TH labels are Thai script; EN labels are not.
      await expect(radar).toHaveText(lang === 'th' ? /[฀-๿]/ : /^[^฀-๿]+$/);
    });

    test.afterAll(async () => page?.close());

    for (const view of VIEWS) {
      test(`${view} renders cleanly`, async () => {
        consoleErrors.length = 0;
        pageErrors.length = 0;
        await page.goto(`/${view}`);   // deep link: the SPA must route a cold load of every path
        await expect(page).toHaveURL(new RegExp(`/${view}$`));
        await expect(page.locator('nav[aria-label="Main navigation"] a[href="/radar"]'))
          .toHaveText(lang === 'th' ? /[฀-๿]/ : /^[^฀-๿]+$/);   // language survives a reload
        const main = page.locator('main');
        await expect(main).toBeVisible();
        await expect(main).not.toBeEmpty();
        await expect(page.locator('section[role="alert"]', { hasText: 'RBAC' })).toHaveCount(0);
        await page.waitForTimeout(2_000);   // let the view's first polls settle
        expect(pageErrors, 'pageerror').toEqual([]);
        // /api/status is rate limited per IP (Status:RateLimitPerMinute, 60): 36 back-to-back cold reloads can trip it.
        // That is the limiter working, not a view defect; every other console error still fails the test.
        expect(consoleErrors.filter((e) => !/status of 429 .*\/api\/status/.test(e)), 'console.error').toEqual([]);
      });
    }
  });
}
