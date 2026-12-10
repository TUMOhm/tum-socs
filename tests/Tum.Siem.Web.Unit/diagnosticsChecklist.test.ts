// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveDay0Checklist } from '../../Tum.Siem.Web/src/components/settings/diagnosticsChecklist.ts';

test('all steps are not_yet when telemetry and endpoints are unknown or unavailable', () => {
  const steps = deriveDay0Checklist({});
  assert.equal(steps.length, 5);
  for (const step of steps) {
    assert.equal(step.state, 'not_yet', `expected ${step.id} to be not_yet`);
  }
});

test('all five Day-0 checklist steps become done only when real endpoint evidence is present', () => {
  const steps = deriveDay0Checklist({
    diagnostics: {
      overallStatus: 'pass',
      generatedAtUtc: '2026-12-10T00:00:00Z',
      totalDurationMs: 42.1,
      engine: 'TUM-OpenSIEM Sovereign Edition',
      version: '2.0.0',
      summary: { totalChecks: 6, passedCount: 5, warnCount: 0, failCount: 0, skippedCount: 1 },
      checks: [],
    },
    status: {
      engine: 'TUM-OpenSIEM Sovereign Edition',
      version: '2.0.0',
      status: 'Operational',
      chainIntact: true,
      controlPlaneHealthy: true,
      lastTamperProofHash: 'abcdef1234567890',
      globalMerkleRoot: '0123456789abcdef',
      activeSigmaRules: 38,
      ntpSynchronizedWith: 'pool.ntp.org',
      wormRetentionDays: 90,
      timestampUtc: '2026-12-10T00:00:00Z',
    },
    liveEventsCount: 1,
    agentsSummary: {
      totalCount: 2,
      activeCount: 1,
      disconnectedCount: 1,
      pendingCount: 0,
      agents: [],
    },
    dashboardSummary: {
      totalEventsIngested: 15,
      currentEventsPerSecond: 0.5,
      criticalAlertsCount: 0,
      highAlertsCount: 1,
      mediumAlertsCount: 0,
      lowAlertsCount: 0,
      activeSigmaRulesCount: 38,
      totalPiiRedacted: 0,
      chainIntegrityVerified: true,
      globalMerkleRoot: '0123456789abcdef',
      topAttackerIps: {},
      topAttackedEndpoints: {},
      mitreTechniquesSummary: { T1059: 1 },
      lastUpdatedUtc: '2026-12-10T00:00:00Z',
    },
  });

  assert.deepEqual(
    steps.map((s) => [s.id, s.state]),
    [
      ['stack_healthy', 'done'],
      ['first_log_received', 'done'],
      ['agent_enrolled', 'done'],
      ['sigma_detection_fired', 'done'],
      ['dashboard_shows_data', 'done'],
    ]
  );
});

test('failing diagnostics or genesis-only ledger keep stack_healthy and first_log_received as not_yet', () => {
  const steps = deriveDay0Checklist({
    diagnostics: {
      overallStatus: 'fail',
      generatedAtUtc: '2026-12-10T00:00:00Z',
      totalDurationMs: 10,
      engine: 'TUM-OpenSIEM Sovereign Edition',
      version: '2.0.0',
      summary: { totalChecks: 5, passedCount: 4, warnCount: 0, failCount: 1, skippedCount: 0 },
      checks: [],
    },
    status: {
      engine: 'TUM-OpenSIEM Sovereign Edition',
      version: '2.0.0',
      status: 'Operational',
      chainIntact: true,
      controlPlaneHealthy: true,
      lastTamperProofHash: 'GENESIS_LEGAL_SEAL',
      globalMerkleRoot: 'GENESIS_MERKLE_ROOT',
      activeSigmaRules: 38,
      ntpSynchronizedWith: '',
      wormRetentionDays: 90,
      timestampUtc: '2026-12-10T00:00:00Z',
    },
    liveEventsCount: 0,
    agentsSummary: { totalCount: 0, activeCount: 0, disconnectedCount: 0, pendingCount: 0, agents: [] },
    dashboardSummary: {
      totalEventsIngested: 0,
      currentEventsPerSecond: 0,
      criticalAlertsCount: 0,
      highAlertsCount: 0,
      mediumAlertsCount: 0,
      lowAlertsCount: 0,
      activeSigmaRulesCount: 38,
      totalPiiRedacted: 0,
      chainIntegrityVerified: true,
      globalMerkleRoot: 'GENESIS_MERKLE_ROOT',
      topAttackerIps: {},
      topAttackedEndpoints: {},
      mitreTechniquesSummary: {},
      lastUpdatedUtc: '2026-12-10T00:00:00Z',
    },
  });

  for (const step of steps) {
    assert.equal(step.state, 'not_yet', `expected ${step.id} to remain not_yet`);
  }
});
