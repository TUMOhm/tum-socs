// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Decoder Studio in a real browser: paste a sample, analyze, click-to-map, save, and the recovery-required error.
// The /api/decoders/studio endpoints are route-mocked so the spec exercises the view, not the backend (covered by xUnit).
import { test, expect, type Page, type Route } from '@playwright/test';
import { ADMIN_PASSWORD, signIn } from './helpers';

const SAMPLE = 'ACME action=allow src=10.0.0.5 dst=10.0.0.9 policy=Allow-Web';
const STUDIO_API = '**/api/decoders/studio/**';

const kvCandidate = {
  primitive: 'kv',
  label: 'key=value, whitespace separated',
  detected: true,
  parse: { primitive: 'kv', headers: [] },
  tokens: [
    { key: 'action', value: 'allow' },
    { key: 'src', value: '10.0.0.5' },
    { key: 'dst', value: '10.0.0.9' },
  ],
  note: null,
};

const inventory = { enabled: true, maxUserPacks: 200, userPackCount: 0, packs: [], errors: [] };

const preview = {
  valid: true,
  errors: [],
  result: {
    valid: true,
    sampleTested: true,
    sampleMatched: true,
    sampleDecoded: true,
    clientIp: '10.0.0.5',
    attributes: {},
    piiRedactedCount: 0,
  },
  logSource: { product: 'acme', service: 'fw' },
  missingFields: [],
  canonicalYaml: 'id: acme-fw\n',
  persisted: false,
};

interface StudioCalls {
  analyze: number;
  creates: Array<{ draft?: { id: string; mappings: { normalized: Record<string, string[]> } } }>;
}

/** Routes every Studio endpoint; `create` decides the answer to POST /packs. */
async function mockStudio(page: Page, create: (route: Route) => Promise<void>): Promise<StudioCalls> {
  const calls: StudioCalls = { analyze: 0, creates: [] };
  await page.route(STUDIO_API, async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname.replace(/\/$/, '');
    const json = (status: number, body: unknown) =>
      route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

    if (path.endsWith('/studio/analyze') && request.method() === 'POST') {
      calls.analyze += 1;
      return json(200, { recommendedPrimitive: 'kv', recommendedIndex: 0, candidates: [kvCandidate], maxSampleLength: 32768, persisted: false });
    }
    if (path.endsWith('/studio/preview') && request.method() === 'POST') return json(200, preview);
    if (path.endsWith('/studio/packs') && request.method() === 'GET') return json(200, inventory);
    if (path.endsWith('/studio/packs') && request.method() === 'POST') {
      calls.creates.push(request.postDataJSON());
      return create(route);
    }
    return json(404, { title: 'Unexpected Decoder Studio call', detail: `${request.method()} ${path}`, status: 404 });
  });
  return calls;
}

async function openStudio(page: Page): Promise<void> {
  await signIn(page, 'admin', ADMIN_PASSWORD);
  await page.getByRole('button', { name: 'EN', exact: true }).click();
  await page.goto('/decoder-studio');
  await expect(page).toHaveURL(/\/decoder-studio$/);
  await expect(page.getByRole('main').getByRole('heading', { name: /Decoder Studio/ })).toBeVisible();
  await page.getByRole('button', { name: 'Start a new draft' }).click();
}

async function analyzeAndMap(page: Page): Promise<void> {
  await page.locator('#decoder-studio-sample').fill(SAMPLE);
  await page.getByRole('button', { name: 'Analyze sample' }).click();

  await expect(page.getByRole('heading', { name: '2. Detected structure' })).toBeVisible();
  await expect(page.getByRole('button', { name: /key=value, whitespace separated/ })).toBeVisible();

  const tokens = page.getByRole('list', { name: '3. Map tokens' });
  await tokens.getByRole('button', { name: /^src = 10\.0\.0\.5/ }).click();
  await page.getByRole('button', { name: 'client_ip', exact: true }).click();
  await expect(tokens.getByRole('button', { name: /^src = 10\.0\.0\.5.*Feeds client_ip/ })).toBeVisible();
}

async function completePackDetails(page: Page): Promise<void> {
  await page.locator('#decoder-studio-id').fill('acme-fw');
  await page.locator('#decoder-studio-version').fill('1.0.0');
  await page.locator('#decoder-studio-vendor').fill('Acme');
  await page.locator('#decoder-studio-product').fill('acme');
  await page.locator('#decoder-studio-service').fill('fw');
}

test.describe('Decoder Studio', () => {
  test('opens, analyzes a pasted sample, maps a token by click and saves the pack', async ({ page }) => {
    const calls = await mockStudio(page, (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ succeeded: true, action: 'created', packId: 'acme-fw', auditSummary: 'created', errors: [] }),
      }),
    );
    await openStudio(page);
    await expect(page.getByRole('heading', { name: '1. Paste a sample' })).toBeVisible();

    await analyzeAndMap(page);
    expect(calls.analyze).toBe(1);

    await completePackDetails(page);
    const save = page.getByRole('button', { name: 'Save new pack' });
    await expect(save).toBeEnabled();
    await save.click();

    await expect(page.getByText('Saved pack acme-fw. It is active now.')).toBeVisible();
    expect(calls.creates).toHaveLength(1);
    expect(calls.creates[0].draft?.id).toBe('acme-fw');
    expect(calls.creates[0].draft?.mappings.normalized.client_ip).toEqual(['src']);
  });

  test('shows the recovery-required message when the server answers 503', async ({ page }) => {
    const detail = 'A decoder pack change could not be audited and its rollback failed. Studio changes are blocked until an operator restores the pack directory and restarts the service.';
    const calls = await mockStudio(page, (route) =>
      route.fulfill({
        status: 503,
        contentType: 'application/problem+json',
        body: JSON.stringify({ title: 'Recovery Required', detail, status: 503 }),
      }),
    );
    await openStudio(page);
    await analyzeAndMap(page);
    await completePackDetails(page);

    await page.getByRole('button', { name: 'Save new pack' }).click();

    await expect(page.getByRole('alert')).toContainText(detail);
    expect(calls.creates).toHaveLength(1);
    await expect(page.getByText(/Saved pack/)).toHaveCount(0);
  });

  test('keeps Save disabled until the pack details are complete', async ({ page }) => {
    await mockStudio(page, (route) => route.fulfill({ status: 500, body: '' }));
    await openStudio(page);
    await analyzeAndMap(page);

    await expect(page.getByRole('button', { name: 'Save new pack' })).toBeDisabled();
  });
});
