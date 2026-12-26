// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Run with: npm run test:unit (node --test, TypeScript types stripped).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { waveCApi } from './waveCApi.ts';
import { complianceApi } from './complianceApi.ts';
import { waveBApi } from './waveBApi.ts';
import { auditApi } from './auditApi.ts';

function withMockedFetch(
  handler: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>,
  fn: () => Promise<void>
): Promise<void> {
  const prevFetch = globalThis.fetch;
  const prevStorage = globalThis.localStorage;
  const store = new Map<string, string>([['tum_siem_token', 'test-jwt-token']]);
  globalThis.fetch = handler as typeof fetch;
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
  await withMockedFetch(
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
  await withMockedFetch(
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

test('waveCApi sends Authorization header and parses JSON for frameworks, connectors, test, and sync', async () => {
  const calls: { url: string; auth: string | null; method: string }[] = [];
  await withMockedFetch(
    async (input, init) => {
      const headers = new Headers(init?.headers);
      calls.push({
        url: String(input),
        auth: headers.get('Authorization'),
        method: init?.method ?? 'GET',
      });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
    async () => {
      await waveCApi.getComplianceFrameworks();
      await waveCApi.getConnectors();
      await waveCApi.updateConnector('docker', { enabled: true, endpointUrl: 'http://localhost:2375' });
      await waveCApi.testConnector('docker');
      await waveCApi.syncConnector('docker');
      assert.equal(calls.length, 5);
      assert.equal(calls.every((c) => c.auth === 'Bearer test-jwt-token'), true);
    }
  );
});

test('complianceApi, waveBApi, and auditApi attach Authorization header via authorizedFetch', async () => {
  const authHeaders: (string | null)[] = [];
  await withMockedFetch(
    async (_input, init) => {
      authHeaders.push(new Headers(init?.headers).get('Authorization'));
      return new Response(JSON.stringify({}), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
    async () => {
      await complianceApi.getPersonaReport(7);
      await complianceApi.getPolicy();
      await complianceApi.updatePolicy({ enableAutoPiiMasking: true, wormRetentionDays: 90, ntpServerHost: 'pool.ntp.org' });
      await complianceApi.testPdpa('1234567890123');
      await complianceApi.verifyWorm();
      await complianceApi.getRedactedEvents(10);

      await waveBApi.getMitreMatrix(24);
      await waveBApi.runHunt('H1', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z');

      await auditApi.queryWebAudit({ limit: 10 });

      assert.equal(authHeaders.length, 9);
      assert.equal(authHeaders.every((h) => h === 'Bearer test-jwt-token'), true);
    }
  );
});
