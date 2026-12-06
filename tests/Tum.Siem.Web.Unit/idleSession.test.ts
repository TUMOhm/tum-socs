// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_IDLE_TIMEOUT_MS,
  isIdleExpired,
  resolveIdleTimeoutMs,
} from '../../Tum.Siem.Web/src/utils/idleSession.ts';

describe('idleSession utility', () => {
  it('resolves default and clamped idle timeout durations', () => {
    assert.equal(resolveIdleTimeoutMs(undefined), DEFAULT_IDLE_TIMEOUT_MS);
    assert.equal(resolveIdleTimeoutMs('invalid'), DEFAULT_IDLE_TIMEOUT_MS);
    assert.equal(resolveIdleTimeoutMs('0'), DEFAULT_IDLE_TIMEOUT_MS);
    assert.equal(resolveIdleTimeoutMs('15'), 15 * 60 * 1000);
    assert.equal(resolveIdleTimeoutMs('99999'), 24 * 60 * 60 * 1000);
  });

  it('expires only when elapsed time meets or exceeds timeoutMs', () => {
    const t0 = 1_700_000_000_000;
    const timeout = 30 * 60 * 1000;
    assert.equal(isIdleExpired(t0, t0 + timeout - 1, timeout), false);
    assert.equal(isIdleExpired(t0, t0 + timeout, timeout), true);
    assert.equal(isIdleExpired(t0, t0 + timeout + 5000, timeout), true);
  });
});
