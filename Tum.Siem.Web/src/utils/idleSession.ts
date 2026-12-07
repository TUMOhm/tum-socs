// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

export const DEFAULT_IDLE_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes of user inactivity

export function resolveIdleTimeoutMs(rawMinutes?: string | null): number {
  if (!rawMinutes) return DEFAULT_IDLE_TIMEOUT_MS;
  const parsed = Number(rawMinutes);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_IDLE_TIMEOUT_MS;
  const clampedMinutes = Math.min(Math.max(parsed, 1), 24 * 60);
  return Math.round(clampedMinutes * 60 * 1000);
}

export function isIdleExpired(lastActivityMs: number, nowMs: number, timeoutMs: number): boolean {
  return timeoutMs > 0 && nowMs - lastActivityMs >= timeoutMs;
}

/** Last user activity across every tab: auth lives in localStorage, so one idle tab must not sign out a busy one. */
export const SHARED_ACTIVITY_STORAGE_KEY = 'tum_siem_last_activity_ms';
const SHARED_WRITE_INTERVAL_MS = 5_000;

export function latestActivityMs(localMs: number, sharedRaw: string | null): number {
  const shared = Number(sharedRaw);
  return Number.isFinite(shared) && shared > localMs ? shared : localMs;
}

export interface IdleMonitorOptions {
  timeoutMs: number;
  onIdle: () => void;
  checkIntervalMs?: number;
  now?: () => number;
}

/**
 * Tracks genuine user interactions (pointer, keyboard, scroll, touch, and tab visibility)
 * so background telemetry polling cannot keep an unattended SOC session alive indefinitely.
 */
export function startIdleSessionMonitor({
  timeoutMs,
  onIdle,
  checkIntervalMs = 15_000,
  now = () => Date.now(),
}: IdleMonitorOptions): () => void {
  if (typeof window === 'undefined' || typeof document === 'undefined' || timeoutMs <= 0) {
    return () => {};
  }

  const readShared = (): string | null => {
    try {
      return window.localStorage.getItem(SHARED_ACTIVITY_STORAGE_KEY);
    } catch {
      return null;
    }
  };
  const persistShared = (ms: number) => {
    try {
      const existing = readShared();
      const existingNum = existing === null ? Number.NaN : Number(existing);
      if (Number.isFinite(existingNum) && existingNum >= ms) {
        lastSharedWriteMs = existingNum;
        return;
      }
      lastSharedWriteMs = ms;
      window.localStorage.setItem(SHARED_ACTIVITY_STORAGE_KEY, String(ms));
    } catch {
      // storage unavailable: this tab falls back to its own activity
      lastSharedWriteMs = ms;
    }
  };

  const currentStart = now();
  const initialSharedRaw = readShared();
  const initialSharedNum = initialSharedRaw === null ? Number.NaN : Number(initialSharedRaw);
  const hasValidInitialShared = Number.isFinite(initialSharedNum) && initialSharedNum > 0;
  if (hasValidInitialShared && isIdleExpired(initialSharedNum, currentStart, timeoutMs)) {
    onIdle();
    return () => {};
  }

  let lastActivityMs = hasValidInitialShared ? Math.min(initialSharedNum, currentStart) : currentStart;
  let lastSharedWriteMs = hasValidInitialShared ? initialSharedNum : 0;
  let trailingWriteTimer: number | null = null;
  let pendingSharedMs: number | null = null;
  let triggered = false;
  const writeShared = (ms: number) => {
    const elapsed = ms - lastSharedWriteMs;
    if (elapsed >= SHARED_WRITE_INTERVAL_MS) {
      if (trailingWriteTimer !== null) {
        window.clearTimeout(trailingWriteTimer);
        trailingWriteTimer = null;
      }
      pendingSharedMs = null;
      persistShared(ms);
      return;
    }
    pendingSharedMs = ms;
    if (trailingWriteTimer === null) {
      trailingWriteTimer = window.setTimeout(() => {
        trailingWriteTimer = null;
        if (pendingSharedMs !== null && !triggered) {
          const toWrite = pendingSharedMs;
          pendingSharedMs = null;
          persistShared(toWrite);
        }
      }, SHARED_WRITE_INTERVAL_MS - elapsed);
    }
  };

  // True when no tab has seen activity for timeoutMs (preserves local lastActivityMs if storage later fails).
  const expiredEverywhere = (current: number): boolean => {
    const effectiveLastMs = latestActivityMs(lastActivityMs, readShared());
    return isIdleExpired(effectiveLastMs, current, timeoutMs);
  };

  const checkExpired = () => {
    if (triggered) return;
    if (expiredEverywhere(now())) {
      triggered = true;
      onIdle();
    }
  };

  const recordActivity = () => {
    if (triggered) return;
    const current = now();
    if (expiredEverywhere(current)) {
      triggered = true;
      onIdle();
      return;
    }
    lastActivityMs = current;
    writeShared(current);
  };

  if (!hasValidInitialShared) {
    writeShared(lastActivityMs);
  }

  const onVisibilityChange = () => {
    if (document.visibilityState === 'visible') {
      checkExpired();
    }
  };

  const events: Array<keyof WindowEventMap> = ['pointerdown', 'keydown', 'wheel', 'touchstart'];
  for (const ev of events) {
    window.addEventListener(ev, recordActivity, { passive: true });
  }
  document.addEventListener('visibilitychange', onVisibilityChange);
  const timer = window.setInterval(checkExpired, Math.min(checkIntervalMs, timeoutMs));

  return () => {
    for (const ev of events) {
      window.removeEventListener(ev, recordActivity);
    }
    document.removeEventListener('visibilitychange', onVisibilityChange);
    window.clearInterval(timer);
    if (trailingWriteTimer !== null) {
      window.clearTimeout(trailingWriteTimer);
      trailingWriteTimer = null;
    }
  };
}
