// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { ApiError, operationsApi } from '../../Tum.Siem.Web/src/api/operationsApi.ts';

interface Captured {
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

const fullIncident = {
  incidentId: 'INC-1',
  title: 'Brute force',
  description: 'SSH brute force',
  severity: 'High',
  status: 'Investigating',
  assignedTo: 'analyst1',
  assignedTier: 'L2',
  sourceIp: '10.0.0.5',
  resolutionReasonCode: 'true_positive_remediated',
  acknowledgedAtUtc: '2026-01-01T00:05:00Z',
  resolvedAtUtc: '2026-01-01T01:00:00Z',
  resolvedBy: 'analyst1',
  allowedNextStatuses: ['Contained', 'Resolved', ''],
  sla: {
    status: 'AT_RISK',
    activePhase: 'Resolution',
    responseTargetMinutes: 30,
    resolutionTargetMinutes: 240,
    atRiskThresholdPercent: 75,
    responseDueUtc: '2026-01-01T00:30:00Z',
    resolutionDueUtc: '2026-01-01T04:00:00Z',
    responseMetAtUtc: '2026-01-01T00:05:00Z',
    resolutionMetAtUtc: '2026-01-01T01:00:00Z',
    responseStatus: 'MET',
    resolutionStatus: 'At_Risk',
    remainingSeconds: 1200,
    responseBreached: false,
    resolutionBreached: true,
    breachEscalated: true,
    breachEscalatedAtUtc: '2026-01-01T04:01:00Z',
  },
  mitreTechniques: ['T1110'],
  relatedLogIds: ['log-1'],
  notes: [{ noteId: 'n1', createdAtUtc: '2026-01-01T00:10:00Z', author: 'analyst1', content: 'triaged' }],
  assignmentHistory: [
    {
      auditId: 'a1',
      actor: 'admin',
      changedAtUtc: '2026-01-01T00:01:00Z',
      fromAssignee: null,
      toAssignee: 'analyst1',
      fromTier: 'L1',
      toTier: 'L2',
      reason: 'escalate',
    },
    null,
    'garbage',
  ],
  transitionHistory: [
    {
      transitionId: 't1',
      actor: 'analyst1',
      changedAtUtc: '2026-01-01T00:05:00Z',
      fromStatus: 'Open',
      toStatus: 'Investigating',
      resolutionReasonCode: null,
      note: 'ack',
    },
    {},
  ],
  createdAtUtc: '2026-01-01T00:00:00Z',
  updatedAtUtc: '2026-01-01T00:10:00Z',
};

describe('operationsApi incident case workflow client', () => {
  const originalFetch = globalThis.fetch;
  const originalLocalStorage = globalThis.localStorage;
  const originalWindow = globalThis.window;
  let calls: Captured[] = [];
  let respond: (c: Captured) => Response = () => new Response('{}', { status: 200 });

  beforeEach(() => {
    calls = [];
    Object.defineProperty(globalThis, 'localStorage', { value: createMemoryStorage(), configurable: true });
    Object.defineProperty(globalThis, 'window', {
      value: { dispatchEvent: () => true },
      configurable: true,
    });
    localStorage.setItem('tum_siem_token', 'tok-1');
    globalThis.fetch = (async (input, init) => {
      const captured: Captured = {
        url: String(input),
        method: init?.method ?? 'GET',
        body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
        auth: new Headers(init?.headers).get('Authorization'),
      };
      calls.push(captured);
      return respond(captured);
    }) as typeof fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    Object.defineProperty(globalThis, 'localStorage', { value: originalLocalStorage, configurable: true });
    Object.defineProperty(globalThis, 'window', { value: originalWindow, configurable: true });
  });

  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

  it('builds the incidents query from the legacy status string and omits "all"', async () => {
    respond = () => json([]);
    await operationsApi.getIncidents('open');
    await operationsApi.getIncidents('all');
    await operationsApi.getIncidents();
    assert.deepEqual(
      calls.map((c) => c.url),
      ['/api/incidents?status=open', '/api/incidents', '/api/incidents'],
    );
    assert.equal(calls[0].auth, 'Bearer tok-1');
  });

  it('builds the incidents query from structured filters and drops "all" values except as an assignee name', async () => {
    respond = () => json({ items: [] });
    await operationsApi.getIncidents({ status: 'investigating', assignee: 'analyst 1', tier: 'L2', sla: 'breached' });
    await operationsApi.getIncidents({ status: 'all', assignee: undefined, tier: 'all', sla: 'all' });
    await operationsApi.getIncidents({ status: 'all', assignee: 'all', tier: 'all', sla: 'all' });
    assert.equal(calls[0].url, '/api/incidents?status=investigating&assignee=analyst+1&tier=L2&sla=breached');
    assert.equal(calls[1].url, '/api/incidents');
    assert.equal(calls[2].url, '/api/incidents?assignee=all');
  });

  it('normalizes SLA, tier, audit trails and next statuses on listed incidents', async () => {
    respond = () => json({ items: [fullIncident], resolutionReasonCodes: ['duplicate', '', 7] });
    const result = await operationsApi.getIncidents();
    const inc = result.incidents[0];
    assert.equal(inc.status, 'investigating');
    assert.equal(inc.assignedTier, 'L2');
    assert.equal(inc.resolutionReasonCode, 'true_positive_remediated');
    assert.equal(inc.acknowledgedAtUtc, '2026-01-01T00:05:00Z');
    assert.equal(inc.resolvedBy, 'analyst1');
    assert.deepEqual(inc.allowedNextStatuses, ['contained', 'resolved']);
    assert.equal(inc.sla?.status, 'at_risk');
    assert.equal(inc.sla?.activePhase, 'resolution');
    assert.equal(inc.sla?.responseTargetMinutes, 30);
    assert.equal(inc.sla?.resolutionStatus, 'at_risk');
    assert.equal(inc.sla?.resolutionBreached, true);
    assert.equal(inc.sla?.breachEscalatedAtUtc, '2026-01-01T04:01:00Z');
    assert.equal(inc.assignmentHistory.length, 1);
    assert.deepEqual(inc.assignmentHistory[0], fullIncident.assignmentHistory[0]);
    assert.equal(inc.transitionHistory.length, 2);
    assert.equal(inc.transitionHistory[0].note, 'ack');
    assert.deepEqual(inc.transitionHistory[1], {
      transitionId: '',
      actor: 'system',
      changedAtUtc: '',
      fromStatus: '',
      toStatus: '',
      resolutionReasonCode: null,
      note: null,
    });
    assert.deepEqual(result.resolutionReasonCodes, ['duplicate', '7']);
    // Counts fall back to the listed incidents when the envelope omits them.
    assert.equal(result.slaAtRiskCount, 1);
    assert.equal(result.slaOkCount, 0);
    assert.equal(result.slaBreachedCount, 0);
  });

  it('applies safe defaults when SLA and audit fields are missing or malformed', async () => {
    respond = () =>
      json({
        incidents: [
          { incidentId: 'INC-2', sla: { remainingSeconds: 'x' }, assignedTier: '', assignmentHistory: 'nope' },
          { incidentId: 'INC-3', sla: 'bad' },
        ],
      });
    const result = await operationsApi.getIncidents();
    const [a, b] = result.incidents;
    assert.equal(a.assignedTier, null);
    assert.deepEqual(a.assignmentHistory, []);
    assert.deepEqual(a.transitionHistory, []);
    assert.deepEqual(a.allowedNextStatuses, []);
    assert.deepEqual(a.sla, {
      status: 'ok',
      activePhase: 'response',
      responseTargetMinutes: 60,
      resolutionTargetMinutes: 480,
      atRiskThresholdPercent: 80,
      responseDueUtc: '',
      resolutionDueUtc: '',
      responseMetAtUtc: null,
      resolutionMetAtUtc: null,
      responseStatus: 'ok',
      resolutionStatus: 'ok',
      remainingSeconds: 0,
      responseBreached: false,
      resolutionBreached: false,
      breachEscalated: false,
      breachEscalatedAtUtc: null,
    });
    assert.equal(b.sla, null);
    assert.equal(result.slaOkCount, 1);
    assert.deepEqual(result.resolutionReasonCodes, []);
  });

  it('prefers server-provided SLA counters over client-side counts', async () => {
    respond = () => json({ items: [fullIncident], slaOkCount: 4, slaAtRiskCount: 5, slaBreachedCount: 6 });
    const result = await operationsApi.getIncidents();
    assert.equal(result.slaOkCount, 4);
    assert.equal(result.slaAtRiskCount, 5);
    assert.equal(result.slaBreachedCount, 6);
  });

  it('sends tier and resolution fields on create and update', async () => {
    respond = () => json({ incident: fullIncident });
    await operationsApi.createIncident({ title: 't', description: 'd', severity: 'high', assignedTier: 'L1' });
    await operationsApi.updateIncident('INC-1', {
      assignedTier: 'L3',
      assignmentReason: 'escalate',
      resolutionReasonCode: 'duplicate',
    });
    assert.equal((calls[0].body as Record<string, unknown>).assignedTier, 'L1');
    assert.deepEqual(calls[1].body, { assignedTier: 'L3', assignmentReason: 'escalate', resolutionReasonCode: 'duplicate' });
    assert.equal(calls[1].method, 'PATCH');
  });

  it('posts assignment, transition and note requests to their encoded endpoints', async () => {
    respond = () => json(fullIncident);
    const assigned = await operationsApi.assignIncident('INC/1', { assignedTo: 'analyst2', assignedTier: 'L3', reason: 'r' });
    const moved = await operationsApi.transitionIncident('INC/1', {
      targetStatus: 'resolved',
      resolutionReasonCode: 'duplicate',
      note: 'done',
    });
    const noted = await operationsApi.addIncidentNote('INC/1', { content: 'hello' });
    assert.deepEqual(
      calls.map((c) => [c.method, c.url]),
      [
        ['POST', '/api/incidents/INC%2F1/assign'],
        ['POST', '/api/incidents/INC%2F1/transition'],
        ['POST', '/api/incidents/INC%2F1/notes'],
      ],
    );
    assert.deepEqual(calls[0].body, { assignedTo: 'analyst2', assignedTier: 'L3', reason: 'r' });
    assert.deepEqual(calls[1].body, { targetStatus: 'resolved', resolutionReasonCode: 'duplicate', note: 'done' });
    assert.deepEqual(calls[2].body, { content: 'hello' });
    for (const inc of [assigned, moved, noted]) assert.equal(inc.incidentId, 'INC-1');
  });

  it('reads and writes the SLA configuration', async () => {
    const config = {
      atRiskThresholdPercent: 70,
      targets: { L1: { responseMinutes: 15, resolutionMinutes: 120 } },
      resolutionReasonCodes: ['duplicate'],
    };
    respond = () => json(config);
    assert.deepEqual(await operationsApi.getIncidentSlaConfig(), config);
    assert.deepEqual(await operationsApi.updateIncidentSlaConfig(config), config);
    assert.deepEqual(
      calls.map((c) => [c.method, c.url]),
      [
        ['GET', '/api/incidents/sla-config'],
        ['PUT', '/api/incidents/sla-config'],
      ],
    );
    assert.deepEqual(calls[1].body, config);
  });

  it('surfaces server rejection details as ApiError on workflow endpoints', async () => {
    respond = () => json({ detail: 'Transition from resolved to open is not allowed.' }, 409);
    await assert.rejects(
      operationsApi.transitionIncident('INC-1', { targetStatus: 'open' }),
      (err: unknown) => err instanceof ApiError && err.status === 409 && /not allowed/.test(err.message),
    );
    respond = () => json({ title: 'Forbidden' }, 403);
    await assert.rejects(
      operationsApi.updateIncidentSlaConfig({ atRiskThresholdPercent: 101, targets: {} }),
      (err: unknown) => err instanceof ApiError && err.status === 403 && err.message === 'Forbidden',
    );
  });

  it('lists and toggles Sigma rule groups', async () => {
    const groups = [{ group: 'windows', totalRules: 10, enabledRules: 8 }];
    respond = (req) =>
      req.method === 'GET'
        ? json(groups)
        : json({ group: 'windows', enabled: false, updatedCount: 8, activeRuleCount: 20, totalRuleCount: 28 });

    assert.deepEqual(await operationsApi.getSigmaRuleGroups(), groups);
    const toggled = await operationsApi.toggleSigmaRuleGroup('windows/custom', false);
    assert.equal(toggled.updatedCount, 8);
    assert.deepEqual(
      calls.map((c) => [c.method, c.url]),
      [
        ['GET', '/api/sigma/groups'],
        ['PATCH', '/api/sigma/groups/windows%2Fcustom/toggle'],
      ],
    );
    assert.deepEqual(calls[1].body, { enabled: false });
  });
});
