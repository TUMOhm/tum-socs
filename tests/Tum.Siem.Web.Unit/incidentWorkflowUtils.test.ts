// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createLatestGuard,
  formatDurationCompact,
  formatLifecycleStatusLabel,
  formatReasonCodeLabel,
  formatSlaStatusLabel,
  formatSlaTimeLabel,
  getSlaStampClass,
  LIFECYCLE_FILTER_OPTIONS,
} from '../../Tum.Siem.Web/src/components/incidents/incidentWorkflowUtils.ts';
import type { IncidentSlaInfo } from '../../Tum.Siem.Web/src/api/operationsApi.ts';

function makeSla(overrides: Partial<IncidentSlaInfo>): IncidentSlaInfo {
  return {
    status: 'ok',
    activePhase: 'response',
    responseTargetMinutes: 15,
    resolutionTargetMinutes: 240,
    atRiskThresholdPercent: 80,
    responseDueUtc: '2026-12-10T10:15:00Z',
    resolutionDueUtc: '2026-12-10T14:00:00Z',
    responseStatus: 'ok',
    resolutionStatus: 'ok',
    remainingSeconds: 600,
    responseBreached: false,
    resolutionBreached: false,
    breachEscalated: false,
    ...overrides,
  };
}

describe('incidentWorkflowUtils', () => {
  it('formats compact durations across seconds, minutes, hours, and days', () => {
    assert.equal(formatDurationCompact(45), '45s');
    assert.equal(formatDurationCompact(600), '10m');
    assert.equal(formatDurationCompact(5400), '1h 30m');
    assert.equal(formatDurationCompact(90000), '1d 1h');
    assert.equal(formatDurationCompact(-125), '2m');
  });

  it('formats SLA remaining, due-now, overdue, and completed labels in EN and TH', () => {
    assert.equal(formatSlaTimeLabel(makeSla({ remainingSeconds: 600 }), 'en'), '10m left');
    assert.equal(formatSlaTimeLabel(makeSla({ remainingSeconds: 600 }), 'th'), 'เหลือ 10m');
    assert.equal(formatSlaTimeLabel(makeSla({ remainingSeconds: 0 }), 'en'), 'Due now');
    assert.equal(formatSlaTimeLabel(makeSla({ remainingSeconds: -180, status: 'breached' }), 'en'), '3m overdue');
    assert.equal(formatSlaTimeLabel(makeSla({ activePhase: 'completed', status: 'ok', remainingSeconds: 0 }), 'en'), 'SLA Met');
    assert.equal(formatSlaTimeLabel(makeSla({ activePhase: 'completed', status: 'breached', remainingSeconds: 0 }), 'en'), 'Breached');
  });

  it('maps SLA statuses to stamp classes and localized labels', () => {
    assert.equal(getSlaStampClass('ok'), 'stamp-verified');
    assert.equal(getSlaStampClass('at_risk'), 'stamp-warning');
    assert.equal(getSlaStampClass('breached'), 'stamp-critical');
    assert.equal(formatSlaStatusLabel('at_risk', 'en'), 'At Risk');
    assert.equal(formatSlaStatusLabel('breached', 'th'), 'เกินกำหนด SLA');
  });

  it('formats lifecycle states and built-in/custom resolution reason codes', () => {
    assert.equal(formatLifecycleStatusLabel('open', 'en'), 'New');
    assert.equal(formatLifecycleStatusLabel('open', 'th'), 'ใหม่ (New)');
    assert.equal(formatLifecycleStatusLabel('false_positive', 'en'), 'False Positive');
    assert.equal(formatReasonCodeLabel('remediated', 'en'), 'Remediated / Threat Contained');
    assert.equal(formatReasonCodeLabel('custom_org_reason', 'en'), 'custom_org_reason');
  });
});

it('only the newest list request may apply its response', () => {
  const guard = createLatestGuard();
  const slowL1 = guard.begin();
  const fastL2 = guard.begin();
  assert.equal(fastL2(), true);
  assert.equal(slowL1(), false);
  guard.invalidate();
  assert.equal(fastL2(), false);
});

it('a closed case with unknown completion times is not shown as met or ok', () => {
  assert.equal(formatSlaStatusLabel('unknown', 'en'), 'SLA Unknown');
  assert.equal(getSlaStampClass('unknown'), '');
});

describe('incident lifecycle filter', () => {
  it('keeps legacy contained cases findable', () => {
    assert.deepEqual([...LIFECYCLE_FILTER_OPTIONS], ['open', 'investigating', 'contained', 'resolved', 'false_positive']);
  });
});
