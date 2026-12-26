// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Run with: npm run test:unit (node --test, TypeScript types stripped).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { waveCApi } from './waveCApi.ts';

function withMockedGlobals(
  fetchImpl: typeof fetch,
  fn: () => Promise<void>
): Promise<void> {
  const prevFetch = globalThis.fetch;
  const prevStorage = globalThis.localStorage;
  const store = new Map<string, string>();
  globalThis.fetch = fetchImpl;
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    },
  });

  return fn().finally(() => {
    globalThis.fetch = prevFetch;
    if (prevStorage === undefined) {
      delete (globalThis as { localStorage?: Storage }).localStorage;
    } else {
      Object.defineProperty(globalThis, 'localStorage', {
        configurable: true,
        value: prevStorage,
      });
    }
  });
}

test('waveCApi.testConnector throws readable error on non-OK HTTP response', async () => {
  await withMockedGlobals(
    async () =>
      new Response(JSON.stringify({ detail: 'Connector endpoint unreachable' }), {
        status: 502,
        statusText: 'Bad Gateway',
        headers: { 'Content-Type': 'application/json' },
      }),
    async () => {
      await assert.rejects(
        () => waveCApi.testConnector('aws-cloudtrail'),
        /Connector endpoint unreachable/
      );
    }
  );
});

test('waveCApi.syncConnector throws HTTP status fallback when error body is not JSON', async () => {
  await withMockedGlobals(
    async () =>
      new Response('Internal Server Error', {
        status: 500,
        statusText: 'Internal Server Error',
      }),
    async () => {
      await assert.rejects(
        () => waveCApi.syncConnector('aws-cloudtrail'),
        /HTTP 500: Internal Server Error/
      );
    }
  );
});
