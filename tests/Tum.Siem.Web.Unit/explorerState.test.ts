// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  areAllVisibleSelected,
  buildAnalyzeRequestFromEntries,
  buildIncidentDraftFromEntries,
  deriveHighestSeverity,
  retainValidSelection,
  toggleSelectAll,
  toggleSelection,
} from '../../Tum.Siem.Web/src/components/explorer/explorerState.ts';
import type { TumLogEntry } from '../../Tum.Siem.Web/src/types/siem.ts';

function makeEntry(overrides: Partial<TumLogEntry> = {}): TumLogEntry {
  return {
    logId: 'log-1',
    timestampUtc: '2026-12-06T03:35:39Z',
    eventName: 'WEB.AUDIT.AUTH_DENIED',
    category: 1,
    severity: 'Warning',
    applicationName: 'Tum.Siem.Server',
    environment: 'Production',
    clientIp: '172.18.0.1',
    requestPath: '/api/logs/live',
    httpMethod: 'GET',
    executionDurationMs: 12,
    payloadSanitized: 'actor=anonymous status=401',
    piiRedactedCount: 0,
    redactedDetails: [],
    securityThreats: [],
    tamperProofHash: 'abc123def456',
    ...overrides,
  };
}

describe('explorerState', () => {
  it('toggles single log selection idempotently', () => {
    assert.deepEqual(toggleSelection([], 'log-1'), ['log-1']);
    assert.deepEqual(toggleSelection(['log-1', 'log-2'], 'log-1'), ['log-2']);
  });

  it('toggles select-all on visible rows without dropping hidden selections', () => {
    const visible = ['log-1', 'log-2'];
    assert.equal(areAllVisibleSelected(['log-1'], visible), false);
    assert.deepEqual(toggleSelectAll(['log-0', 'log-1'], visible), ['log-0', 'log-1', 'log-2']);
    assert.equal(areAllVisibleSelected(['log-0', 'log-1', 'log-2'], visible), true);
    assert.deepEqual(toggleSelectAll(['log-0', 'log-1', 'log-2'], visible), ['log-0']);
  });

  it('retains only valid visible IDs after a new search', () => {
    assert.deepEqual(retainValidSelection(['log-1', 'log-stale'], ['log-1', 'log-2']), ['log-1']);
  });

  it('derives highest incident severity across selected logs', () => {
    assert.equal(deriveHighestSeverity([makeEntry({ severity: 'Warning' })]), 'medium');
    assert.equal(
      deriveHighestSeverity([
        makeEntry({ severity: 'Warning' }),
        makeEntry({ logId: 'log-2', severity: 'Critical' }),
      ]),
      'critical',
    );
    assert.equal(deriveHighestSeverity([makeEntry({ severity: 'Error' })]), 'high');
  });

  it('builds correlated incident draft from multiple selected entries', () => {
    const entries = [
      makeEntry({ logId: 'log-1', severity: 'Warning', clientIp: '172.18.0.1' }),
      makeEntry({
        logId: 'log-2',
        severity: 'Critical',
        clientIp: '198.51.100.13',
        eventName: 'PROCESS.ACCESS',
        payloadSanitized: 'mimikatz.exe',
      }),
    ];
    const draft = buildIncidentDraftFromEntries(entries);
    assert.equal(draft.severity, 'critical');
    assert.deepEqual(draft.relatedLogIds, ['log-1', 'log-2']);
    assert.ok(draft.description.includes('log-1'));
    assert.ok(draft.description.includes('mimikatz.exe'));
  });

  it('builds AI analysis request for single and multi-event selection', () => {
    const single = buildAnalyzeRequestFromEntries([makeEntry()], 'en');
    assert.equal(single.mode, 'event');
    assert.equal(single.logId, 'log-1');
    assert.equal(single.customQuestion, undefined);

    const multi = buildAnalyzeRequestFromEntries(
      [makeEntry({ logId: 'log-1' }), makeEntry({ logId: 'log-2', eventName: 'PROCESS.ACCESS' })],
      'th',
      'Check lateral movement',
    );
    assert.equal(multi.mode, 'event');
    assert.equal(multi.language, 'th');
    assert.ok(multi.customQuestion?.includes('Check lateral movement'));
    assert.ok(multi.customQuestion?.includes('2 correlated selected events'));
    assert.ok(multi.customQuestion?.includes('PROCESS.ACCESS'));
    assert.ok((multi.customQuestion?.length ?? 0) <= 500);
  });
});
