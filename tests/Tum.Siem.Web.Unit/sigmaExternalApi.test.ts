// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { siemApi } from '../../Tum.Siem.Web/src/api/siemApi.ts';
import { TOKEN_STORAGE_KEY } from '../../Tum.Siem.Web/src/api/oidcApi.ts';

function createMemoryStorage() {
  const store = new Map<string, string>();
  return {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => {
      store.set(key, value);
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
    clear: () => {
      store.clear();
    },
  };
}

function sampleReport(overrides: Record<string, unknown> = {}) {
  return {
    hasRun: true,
    trigger: 'reload',
    loadedAtUtc: '2026-12-10T00:00:00Z',
    externalDirectory: '/rules/external',
    totalEvaluated: 1,
    loadedCount: 1,
    loadedWithWarningsCount: 0,
    skippedCount: 0,
    activeRuleCount: 10,
    totalRuleCount: 10,
    bucketCounts: { global: 10 },
    knownLogsource: { products: ['windows'], services: ['sysmon'], categories: ['process_creation'] },
    rules: [],
    ...overrides,
  };
}

describe('siemApi external Sigma rule endpoints', () => {
  const originalFetch = globalThis.fetch;
  const originalLocalStorage = globalThis.localStorage;
  const originalWindow = globalThis.window;

  beforeEach(() => {
    const storage = createMemoryStorage();
    storage.setItem(TOKEN_STORAGE_KEY, 'admin-token');
    Object.defineProperty(globalThis, 'localStorage', { value: storage, configurable: true });
    Object.defineProperty(globalThis, 'window', {
      value: { dispatchEvent: () => true },
      configurable: true,
    });
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    Object.defineProperty(globalThis, 'localStorage', { value: originalLocalStorage, configurable: true });
    Object.defineProperty(globalThis, 'window', { value: originalWindow, configurable: true });
  });

  it('fetches external report via GET /api/sigma/external/report', async () => {
    let seenUrl = '';
    globalThis.fetch = (async (url) => {
      seenUrl = String(url);
      return new Response(JSON.stringify(sampleReport({ trigger: 'startup' })), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const report = await siemApi.getSigmaExternalReport();
    assert.equal(seenUrl, '/api/sigma/external/report');
    assert.equal(report.trigger, 'startup');
    assert.equal(report.loadedCount, 1);
  });

  it('reloads external rules via POST /api/sigma/external/reload', async () => {
    let seenMethod = '';
    globalThis.fetch = (async (_url, init) => {
      seenMethod = init?.method ?? '';
      return new Response(JSON.stringify(sampleReport({ trigger: 'reload' })), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const report = await siemApi.reloadSigmaExternalRules();
    assert.equal(seenMethod, 'POST');
    assert.equal(report.trigger, 'reload');
  });

  it('imports external rules via multipart FormData and handles 200 OK', async () => {
    let seenBody: BodyInit | null | undefined;
    globalThis.fetch = (async (_url, init) => {
      seenBody = init?.body;
      return new Response(JSON.stringify(sampleReport({ trigger: 'import', loadedCount: 2 })), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const file = new File(['title: Test'], 'rule.yml', { type: 'text/yaml' });
    const report = await siemApi.importSigmaExternalRules([file]);
    assert.ok(seenBody instanceof FormData);
    assert.equal(report.trigger, 'import');
    assert.equal(report.loadedCount, 2);
  });

  it('returns structured SigmaExternalLoadReport on 400 BadRequest', async () => {
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify(
          sampleReport({
            trigger: 'import',
            loadedCount: 0,
            skippedCount: 1,
            rules: [{ sourceFile: 'bad.zip', status: 'skipped', skipCode: 'PathTraversal', skipReason: 'blocked', warnings: [] }],
          })
        ),
        { status: 400, headers: { 'Content-Type': 'application/json' } }
      )) as typeof fetch;

    const file = new File(['zip'], 'bad.zip', { type: 'application/zip' });
    const report = await siemApi.importSigmaExternalRules([file]);
    assert.equal(report.loadedCount, 0);
    assert.equal(report.skippedCount, 1);
    assert.equal(report.rules[0].skipCode, 'PathTraversal');
  });

  it('falls back to handleResponse error when 400 body is not a structured report', async () => {
    globalThis.fetch = (async () =>
      new Response('not json', { status: 400, statusText: 'Bad Request' })) as typeof fetch;

    const file = new File(['x'], 'bad.yml', { type: 'text/yaml' });
    await assert.rejects(() => siemApi.importSigmaExternalRules([file]));
  });
});
