// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { reportsCenterApi } from '../../Tum.Siem.Web/src/api/reportsCenterApi.ts';

interface CapturedCall {
  url: string;
  method: string;
  body: unknown;
  auth: string | null;
}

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

describe('reportsCenterApi', () => {
  const originalFetch = globalThis.fetch;
  const originalLocalStorage = globalThis.localStorage;
  let calls: CapturedCall[] = [];

  beforeEach(() => {
    calls = [];
    const storage = createMemoryStorage();
    storage.setItem('tum_siem_token', 'jwt-reports-token');
    Object.defineProperty(globalThis, 'localStorage', { value: storage, configurable: true, writable: true });
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    Object.defineProperty(globalThis, 'localStorage', { value: originalLocalStorage, configurable: true, writable: true });
  });

  function mockFetch(status: number, body: unknown, statusText = 'OK') {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      calls.push({
        url: String(input),
        method: init?.method ?? 'GET',
        body: typeof init?.body === 'string' ? JSON.parse(init.body) : null,
        auth: headers.get('Authorization'),
      });
      return new Response(status === 204 ? null : JSON.stringify(body), {
        status,
        statusText,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;
  }

  it('calls overview, template CRUD, schedule CRUD, and runNow with Bearer auth', async () => {
    mockFetch(200, { templates: [], schedules: [], recentDeliveries: [], smtpConfigured: false, s3ArchiveConfigured: false });
    await reportsCenterApi.getOverview();
    assert.equal(calls[0].url, '/api/reports/center/overview');
    assert.equal(calls[0].auth, 'Bearer jwt-reports-token');

    const tplPayload = {
      name: 'Exec',
      description: 'Brief',
      audience: 'executive' as const,
      fontPreset: 'sarabun' as const,
      windowDays: 30,
      document: { type: 'doc' as const, content: [] },
    };
    mockFetch(201, { templateId: 'tpl-1', ...tplPayload });
    await reportsCenterApi.createTemplate(tplPayload);
    assert.equal(calls[1].method, 'POST');
    assert.equal(calls[1].url, '/api/reports/center/templates');

    mockFetch(200, { templateId: 'tpl-1', ...tplPayload });
    await reportsCenterApi.updateTemplate('tpl-1', tplPayload);
    assert.equal(calls[2].method, 'PUT');
    assert.equal(calls[2].url, '/api/reports/center/templates/tpl-1');

    mockFetch(204, null);
    await reportsCenterApi.deleteTemplate('tpl-1');
    assert.equal(calls[3].method, 'DELETE');

    const schPayload = {
      templateId: 'tpl-1',
      name: 'Weekly',
      frequency: 'weekly' as const,
      hourUtc: 8,
      minuteUtc: 0,
      enabled: true,
      deliveryChannel: 'email' as const,
      emailRecipients: ['ciso@example.co.th'],
    };
    mockFetch(200, { scheduleId: 'sch-1', ...schPayload });
    await reportsCenterApi.createSchedule(schPayload);
    assert.equal(calls[4].url, '/api/reports/center/schedules');

    mockFetch(200, { scheduleId: 'sch-1', ...schPayload });
    await reportsCenterApi.updateSchedule('sch-1', schPayload);
    assert.equal(calls[5].method, 'PUT');

    mockFetch(200, { runId: 'run-1', status: 'skipped' });
    await reportsCenterApi.runScheduleNow('sch-1');
    assert.equal(calls[6].url, '/api/reports/center/schedules/sch-1/run');

    mockFetch(204, null);
    await reportsCenterApi.deleteSchedule('sch-1');
    assert.equal(calls[7].method, 'DELETE');
  });

  it('surfaces ProblemDetails detail or fallback error message on non-2xx responses', async () => {
    mockFetch(400, { detail: 'Disallowed node type' }, 'Bad Request');
    await assert.rejects(() => reportsCenterApi.getOverview(), /Disallowed node type/);

    mockFetch(500, { title: 'Server failure' }, 'Internal Server Error');
    await assert.rejects(() => reportsCenterApi.getOverview(), /Server failure/);
  });
});
