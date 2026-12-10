// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Run with: npm run test:unit (node --test, TypeScript types stripped).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isSelfMonitoringStale, isSharedSessionChange } from './selfMonitoringFreshness.ts';

const now = Date.parse('2026-12-10T12:00:00Z');
const at = (secondsAgo: number) => new Date(now - secondsAgo * 1000).toISOString();

test('a snapshot evaluated within two intervals plus grace is fresh', () => {
  const thresholds = { checkIntervalSeconds: 30 };
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: at(0), thresholds }, now), false);
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: at(120), thresholds }, now), false); // boundary: 2*30+60
});

test('a snapshot older than two intervals plus grace is stale', () => {
  const thresholds = { checkIntervalSeconds: 30 };
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: at(121), thresholds }, now), true);
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: at(3600), thresholds }, now), true);
});

test('a never-evaluated or unreadable snapshot is stale', () => {
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: null }, now), true);
  assert.equal(isSelfMonitoringStale({}, now), true);
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: 'not-a-date' }, now), true);
});

test('the server minimum interval of five seconds gives a 70-second limit', () => {
  const thresholds = { checkIntervalSeconds: 5 };
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: at(70), thresholds }, now), false); // boundary: 2*5+60
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: at(71), thresholds }, now), true);
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: at(71), thresholds: { checkIntervalSeconds: 1 } }, now), true);
});

test('a missing or invalid interval falls back to the minimum interval', () => {
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: at(70) }, now), false);
  assert.equal(isSelfMonitoringStale({ lastEvaluatedAtUtc: at(71), thresholds: { checkIntervalSeconds: 0 } }, now), true);
  assert.equal(
    isSelfMonitoringStale({ lastEvaluatedAtUtc: at(71), thresholds: { checkIntervalSeconds: Number.NaN } }, now),
    true
  );
});

test('only a change of the shared session token counts as a session change', () => {
  const key = 'tum_token';
  assert.equal(isSharedSessionChange(key, 'a', 'b', key), true);
  assert.equal(isSharedSessionChange(key, 'a', null, key), true);
  assert.equal(isSharedSessionChange(key, null, 'b', key), true);
  assert.equal(isSharedSessionChange(null, null, null, key), true);
  assert.equal(isSharedSessionChange(key, 'a', 'a', key), false);
  assert.equal(isSharedSessionChange('tum_siem_lang', 'en', 'th', key), false);
});
