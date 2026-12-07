// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { expect, type Page } from '@playwright/test';

export const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD || 'PlaywrightAdmin!2026';

export const VIEWS = [
  'radar', 'hunting', 'explorer', 'graph', 'mitre', 'incidents', 'rules', 'decoders', 'posture',
  'agents', 'fim', 'ot', 'ai', 'compliance', 'audit', 'deployment', 'integrations', 'settings',
] as const;

export async function signIn(page: Page, username: string, password: string): Promise<void> {
  await page.goto('/');
  await page.locator('#login-username').fill(username);
  await page.locator('#login-password').fill(password);
  await page.locator('form button[type="submit"]').click();
  await expect(page.locator('nav[aria-label="Main navigation"]')).toBeVisible({ timeout: 20_000 });
  const closeTour = page.locator('button[aria-label="Close tour"], button[aria-label="ปิดทัวร์"]');
  if (await closeTour.isVisible({ timeout: 2_000 }).catch(() => false)) await closeTour.click();
}
