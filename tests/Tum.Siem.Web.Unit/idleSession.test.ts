// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_IDLE_TIMEOUT_MS,
  SHARED_ACTIVITY_STORAGE_KEY,
  isIdleExpired,
  resolveIdleTimeoutMs,
  startIdleSessionMonitor,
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

  it('does not sign out a busy tab when another tab sits idle', () => {
    // Two "tabs": each has its own listeners and timer, both share one localStorage (as the auth tokens do).
    const shared = new Map<string, string>();
    const makeTab = () => {
      const listeners = new Map<string, () => void>();
      let tick: () => void = () => {};
      return {
        listeners,
        tick: () => tick(),
        window: {
          localStorage: { getItem: (k: string) => shared.get(k) ?? null, setItem: (k: string, v: string) => void shared.set(k, v) },
          addEventListener: (ev: string, fn: () => void) => void listeners.set(ev, fn),
          removeEventListener: () => {},
          setInterval: (fn: () => void) => ((tick = fn), 1),
          clearInterval: () => {},
        },
      };
    };
    const g = globalThis as Record<string, unknown>;
    const saved = { window: g.window, document: g.document };
    g.document = { visibilityState: 'visible', addEventListener: () => {}, removeEventListener: () => {} };

    let clock = 1_700_000_000_000;
    const timeoutMs = 30 * 60 * 1000;
    const idle = { a: 0, b: 0 };
    try {
      const a = makeTab();
      g.window = a.window;
      startIdleSessionMonitor({ timeoutMs, onIdle: () => idle.a++, now: () => clock });
      const b = makeTab();
      g.window = b.window;
      startIdleSessionMonitor({ timeoutMs, onIdle: () => idle.b++, now: () => clock });

      clock += timeoutMs - 60_000;
      b.listeners.get('keydown')!(); // the analyst keeps working in tab B
      clock += 120_000;
      a.tick(); // tab A has been untouched for longer than the timeout
      assert.equal(idle.a, 0);

      clock += timeoutMs;
      a.tick(); // now nobody has touched any tab for the timeout
      assert.equal(idle.a, 1);
    } finally {
      g.window = saved.window;
      g.document = saved.document;
    }
  });

  it('preserves inactivity deadline across console restarts and expires immediately if already past timeout', () => {
    const shared = new Map<string, string>();
    const g = globalThis as Record<string, unknown>;
    const saved = { window: g.window, document: g.document };
    g.document = { visibilityState: 'visible', addEventListener: () => {}, removeEventListener: () => {} };

    const timeoutMs = 15 * 60 * 1000;
    const base = 1_700_000_000_000;
    shared.set(SHARED_ACTIVITY_STORAGE_KEY, String(base));

    g.window = {
      localStorage: { getItem: (k: string) => shared.get(k) ?? null, setItem: (k: string, v: string) => void shared.set(k, v) },
      addEventListener: () => {},
      removeEventListener: () => {},
      setInterval: () => 1,
      clearInterval: () => {},
      setTimeout: () => 1,
      clearTimeout: () => {},
    };

    try {
      let expiredCount = 0;
      // Reopened after 10 minutes: must not overwrite shared timestamp with now()
      const stop1 = startIdleSessionMonitor({ timeoutMs, onIdle: () => expiredCount++, now: () => base + 10 * 60 * 1000 });
      assert.equal(expiredCount, 0);
      assert.equal(shared.get(SHARED_ACTIVITY_STORAGE_KEY), String(base));
      stop1();

      // Reopened after 20 minutes: must expire immediately
      startIdleSessionMonitor({ timeoutMs, onIdle: () => expiredCount++, now: () => base + 20 * 60 * 1000 });
      assert.equal(expiredCount, 1);
    } finally {
      g.window = saved.window;
      g.document = saved.document;
    }
  });

  it('does not overwrite a newer shared timestamp when flushing a trailing throttled write', () => {
    const shared = new Map<string, string>();
    const listeners = new Map<string, () => void>();
    let pendingTimeout: (() => void) | null = null;
    const g = globalThis as Record<string, unknown>;
    const saved = { window: g.window, document: g.document };
    g.document = { visibilityState: 'visible', addEventListener: () => {}, removeEventListener: () => {} };
    g.window = {
      localStorage: { getItem: (k: string) => shared.get(k) ?? null, setItem: (k: string, v: string) => void shared.set(k, v) },
      addEventListener: (ev: string, fn: () => void) => void listeners.set(ev, fn),
      removeEventListener: () => {},
      setInterval: () => 1,
      clearInterval: () => {},
      setTimeout: (fn: () => void) => ((pendingTimeout = fn), 1),
      clearTimeout: () => {},
    };

    let clock = 1_700_000_000_000;
    try {
      const stop = startIdleSessionMonitor({ timeoutMs: 60_000, onIdle: () => {}, now: () => clock });
      // Tab A records activity at +1s -> throttled, schedules trailing write for +5s
      clock += 1_000;
      listeners.get('keydown')!();
      assert.ok(pendingTimeout !== null);

      // Tab B writes a newer timestamp at +3s
      const newerFromB = clock + 2_000;
      shared.set(SHARED_ACTIVITY_STORAGE_KEY, String(newerFromB));

      // Tab A's trailing timer fires: must preserve Tab B's newer timestamp
      pendingTimeout!();
      assert.equal(shared.get(SHARED_ACTIVITY_STORAGE_KEY), String(newerFromB));
      stop();
    } finally {
      g.window = saved.window;
      g.document = saved.document;
    }
  });
});
