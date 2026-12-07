// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// UI-02: stored XSS vectors injected through the API must render as text, never execute.
import { test, expect, type APIRequestContext } from '@playwright/test';
import { ADMIN_PASSWORD, signIn } from './helpers';

const MARK = `xss${Date.now().toString(36)}`;
// Each vector bumps window.__xss when it runs; the alert() ones also raise a dialog.
const VECTORS = [
  `<script>window.__xss=(window.__xss||0)+1;alert(1)</script>${MARK}`,
  `<img src=x onerror="window.__xss=(window.__xss||0)+1;alert(1)">${MARK}`,
  `<svg onload="window.__xss=(window.__xss||0)+1">${MARK}`,
  `"><iframe srcdoc="<script>parent.__xss=(parent.__xss||0)+1</script>">${MARK}`,
];

async function token(request: APIRequestContext): Promise<string> {
  const r = await request.post('/api/auth/login', { data: { username: 'admin', password: ADMIN_PASSWORD } });
  expect(r.ok()).toBeTruthy();
  return (await r.json()).token;
}

test.describe('Stored XSS (UI-02)', () => {
  test.describe.configure({ mode: 'serial' });
  const injected: Record<string, boolean> = {};
  let usernameStatus = 0;

  test.beforeAll(async ({ request }) => {
    const headers = { Authorization: `Bearer ${await token(request)}` };
    const events = VECTORS.map((v) => ({
      eventName: `XSS.PROBE ${v}`, category: 2, severity: 'Critical', clientIp: '198.51.100.66',
      requestPath: `/probe?q=${v}`, httpMethod: 'POST', payloadSanitized: v, userId: v,
    }));
    injected.logPayload = (await request.post('/api/logs/ingest/batch', { headers, data: events })).ok();

    // Usernames are restricted to [a-zA-Z0-9._-]: markup must be refused, so the vectors ride in the profile fields instead.
    const badName = await request.post('/api/users', { headers, data: {
      username: VECTORS[0], password: `Xss!${MARK}Aa9`, fullName: 'XSS probe', role: 'SocAnalyst' } });
    usernameStatus = badName.status();
    const user = await request.post('/api/users', { headers, data: {
      username: `xss_${MARK}`.slice(0, 30), password: `Xss!${MARK}Aa9`, fullName: VECTORS[1], department: VECTORS[2], role: 'SocAnalyst' } });
    injected.userProfile = user.ok();

    // A fresh env has no incidents: create one whose title/description carry vectors, then append a vector note.
    const created = await request.post('/api/incidents', { headers, data: { title: `XSS.PROBE ${VECTORS[1]}`, severity: 'Low', description: VECTORS[2] } });
    const id = created.ok() ? ((await created.json()).incidentId as string) : undefined;
    injected.incidentNote = !!id && (await request.patch(`/api/incidents/${id}`, { headers, data: { appendNote: VECTORS[0] } })).ok();
    // The web audit log records request paths, not bodies: a request whose path carries a vector is logged
    // (target "connector:<path segment>") and shown in the audit view, where the view test below must find it.
    const probed = await request.get(`/api/integrations/connectors/${encodeURIComponent(VECTORS[1])}`, { headers });
    injected.auditPath = probed.status() < 500;
    console.log('injected:', JSON.stringify(injected));
  });

  for (const view of ['radar', 'explorer', 'hunting', 'incidents', 'audit', 'settings'] as const) {
    test(`${view}: vectors render as text`, async ({ page }) => {
      let dialogs = 0;
      page.on('dialog', async (d) => { dialogs++; await d.dismiss(); });
      await signIn(page, 'admin', ADMIN_PASSWORD);
      await page.goto(`/${view}`);
      if (view === 'explorer') {
        await page.locator('form input[type="text"]').first().fill('XSS.PROBE');
        await page.locator('form button[type="submit"]').click();
      }
      if (view === 'incidents') {
        // The detail view must open: a missing incident is a failure, not a silent pass.
        await page.locator('main').getByRole('button').filter({ hasText: /XSS\.PROBE/ }).first().click({ timeout: 10_000 });
      }
      // The vector must be on screen as text; an empty or unrelated page proves nothing.
      await expect(page.locator('body')).toContainText(MARK, { timeout: 15_000 });
      await page.waitForTimeout(1_000);   // give any onerror/onload handler a chance to fire
      const executed = await page.evaluate(() => (window as unknown as { __xss?: number }).__xss ?? 0);
      expect(executed, 'injected script executed').toBe(0);
      expect(dialogs, 'alert() dialog opened').toBe(0);
    });
  }

  test('every injection path was accepted', () => {
    // A rejected injection is not a pass: the vector never reached the UI.
    expect(injected).toEqual({ logPayload: true, userProfile: true, incidentNote: true, auditPath: true });
  });

  test('a username carrying markup is refused', () => {
    expect(usernameStatus).toBe(400);
  });
});
