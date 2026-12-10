// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

/** The fields of a self-monitoring snapshot that say when it was produced and how often it should be refreshed. */
export interface SelfMonitoringFreshnessInput {
  lastEvaluatedAtUtc?: string | null;
  thresholds?: { checkIntervalSeconds?: number } | null;
}

// Matches the server's smallest allowed check interval (SelfMonitoringOptions.MinCheckIntervalSeconds).
const MIN_INTERVAL_SECONDS = 5;
const GRACE_SECONDS = 60;

/**
 * True when the snapshot can no longer be trusted to describe the system: it was never evaluated, its timestamp is
 * unreadable, or no evaluation pass has completed within two check intervals (plus a minute of grace).
 */
export function isSelfMonitoringStale(snapshot: SelfMonitoringFreshnessInput, nowMs: number): boolean {
  if (!snapshot.lastEvaluatedAtUtc) {
    return true;
  }

  const evaluatedMs = Date.parse(snapshot.lastEvaluatedAtUtc);
  if (Number.isNaN(evaluatedMs)) {
    return true;
  }

  const rawInterval = snapshot.thresholds?.checkIntervalSeconds;
  const intervalSeconds =
    typeof rawInterval === 'number' && Number.isFinite(rawInterval)
      ? Math.max(rawInterval, MIN_INTERVAL_SECONDS)
      : MIN_INTERVAL_SECONDS;
  return nowMs - evaluatedMs > (2 * intervalSeconds + GRACE_SECONDS) * 1000;
}

/**
 * True when a cross-tab `storage` event changed the shared session token (sign-in as someone else, refresh, sign-out,
 * or a cleared store). Anything this tab fetched under the old token must then be discarded.
 */
export function isSharedSessionChange(
  key: string | null,
  oldValue: string | null,
  newValue: string | null,
  tokenStorageKey: string
): boolean {
  if (key === null) {
    return true; // localStorage.clear() in another tab
  }

  return key === tokenStorageKey && oldValue !== newValue;
}
