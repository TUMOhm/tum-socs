// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

export const OT_SIDEBAR_STORAGE_KEY = 'tum_siem_show_ot_nav';

type StorageReader = Pick<Storage, 'getItem'>;
type StorageWriter = Pick<Storage, 'setItem'>;

function resolveStorage(): Storage | null {
  if (typeof globalThis === 'undefined' || !('localStorage' in globalThis)) {
    return null;
  }
  try {
    return globalThis.localStorage;
  } catch {
    return null;
  }
}

/**
 * Returns whether the OT Hygiene & Drift sidebar item is opted in.
 * Defaults to false so IT-only/office SMEs do not see industrial OT navigation unless enabled.
 */
export function getShowOtSidebar(storage: StorageReader | null = resolveStorage()): boolean {
  if (!storage) return false;
  try {
    return storage.getItem(OT_SIDEBAR_STORAGE_KEY) === 'true';
  } catch {
    return false;
  }
}

export function setShowOtSidebarPreference(
  show: boolean,
  storage: StorageWriter | null = resolveStorage()
): void {
  if (!storage) return;
  try {
    storage.setItem(OT_SIDEBAR_STORAGE_KEY, show ? 'true' : 'false');
  } catch {
    // Ignore storage quota/privacy-mode errors in browser preferences.
  }
}

/**
 * Keeps the OT sidebar item visible when opted in or when the user is currently viewing /ot directly.
 */
export function isOtNavVisible(showOtSidebar: boolean, activeTab: string): boolean {
  return showOtSidebar || activeTab === 'ot';
}

export interface OtOnboardingState {
  hasLoaded: boolean;
  loading: boolean;
  error: string | null;
  alertCount: number;
  deviceCount: number;
}

/**
 * Shows the gateway-driven onboarding guide only after at least one successful load
 * with no active error and zero OT alerts or baseline devices.
 */
export function shouldShowOtOnboarding(state: OtOnboardingState): boolean {
  return (
    state.hasLoaded &&
    !state.loading &&
    !state.error &&
    state.alertCount === 0 &&
    state.deviceCount === 0
  );
}
