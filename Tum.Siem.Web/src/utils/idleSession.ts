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

  let lastActivityMs = now();
  let triggered = false;

  const checkExpired = () => {
    if (triggered) return;
    if (isIdleExpired(lastActivityMs, now(), timeoutMs)) {
      triggered = true;
      onIdle();
    }
  };

  const recordActivity = () => {
    if (triggered) return;
    const current = now();
    if (isIdleExpired(lastActivityMs, current, timeoutMs)) {
      triggered = true;
      onIdle();
      return;
    }
    lastActivityMs = current;
  };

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
  };
}
