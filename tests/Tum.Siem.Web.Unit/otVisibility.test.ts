// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  getShowOtSidebar,
  isOtNavVisible,
  OT_SIDEBAR_STORAGE_KEY,
  setShowOtSidebarPreference,
  shouldShowOtOnboarding,
} from '../../Tum.Siem.Web/src/utils/otVisibility.ts';

function createMemoryStorage(initial: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initial));
  return {
    getItem(key: string): string | null {
      return store.get(key) ?? null;
    },
    setItem(key: string, value: string): void {
      store.set(key, value);
    },
  };
}

function withGlobalLocalStorage(descriptor: PropertyDescriptor | undefined, fn: () => void): void {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  try {
    if (descriptor) {
      Object.defineProperty(globalThis, 'localStorage', { configurable: true, ...descriptor });
    } else {
      Reflect.deleteProperty(globalThis, 'localStorage');
    }
    fn();
  } finally {
    if (original) {
      Object.defineProperty(globalThis, 'localStorage', original);
    } else {
      Reflect.deleteProperty(globalThis, 'localStorage');
    }
  }
}

describe('otVisibility', () => {
  test('defaults to hidden (false) when no preference or storage exists', () => {
    assert.equal(getShowOtSidebar(null), false);
    assert.equal(getShowOtSidebar(createMemoryStorage()), false);
  });

  test('returns true only when explicitly opted in', () => {
    assert.equal(getShowOtSidebar(createMemoryStorage({ [OT_SIDEBAR_STORAGE_KEY]: 'true' })), true);
    assert.equal(getShowOtSidebar(createMemoryStorage({ [OT_SIDEBAR_STORAGE_KEY]: 'false' })), false);
    assert.equal(getShowOtSidebar(createMemoryStorage({ [OT_SIDEBAR_STORAGE_KEY]: '1' })), false);
  });

  test('persists opt-in and opt-out preference cleanly', () => {
    const storage = createMemoryStorage();
    setShowOtSidebarPreference(true, storage);
    assert.equal(getShowOtSidebar(storage), true);

    setShowOtSidebarPreference(false, storage);
    assert.equal(getShowOtSidebar(storage), false);
  });

  test('no-ops safely when storage is null or throws on getItem/setItem', () => {
    assert.doesNotThrow(() => setShowOtSidebarPreference(true, null));

    const throwingStorage = {
      getItem(): string | null {
        throw new Error('storage read blocked');
      },
      setItem(): void {
        throw new Error('quota exceeded');
      },
    };

    assert.equal(getShowOtSidebar(throwingStorage), false);
    assert.doesNotThrow(() => setShowOtSidebarPreference(true, throwingStorage));
  });

  test('resolves globalThis.localStorage safely across present, absent, and throwing descriptors', () => {
    withGlobalLocalStorage(undefined, () => {
      assert.equal(getShowOtSidebar(), false);
      assert.doesNotThrow(() => setShowOtSidebarPreference(true));
    });

    const memory = createMemoryStorage();
    withGlobalLocalStorage({ value: memory, writable: true }, () => {
      setShowOtSidebarPreference(true);
      assert.equal(getShowOtSidebar(), true);
      setShowOtSidebarPreference(false);
      assert.equal(getShowOtSidebar(), false);
    });

    withGlobalLocalStorage(
      {
        get() {
          throw new Error('SecurityError');
        },
      },
      () => {
        assert.equal(getShowOtSidebar(), false);
        assert.doesNotThrow(() => setShowOtSidebarPreference(true));
      }
    );
  });

  test('keeps OT nav visible when opted in or when /ot tab is active directly', () => {
    assert.equal(isOtNavVisible(false, 'radar'), false);
    assert.equal(isOtNavVisible(false, 'ot'), true);
    assert.equal(isOtNavVisible(true, 'radar'), true);
    assert.equal(isOtNavVisible(true, 'ot'), true);
  });

  test('shows onboarding only after a successful load with no error and zero OT data', () => {
    assert.equal(
      shouldShowOtOnboarding({ hasLoaded: false, loading: false, error: null, alertCount: 0, deviceCount: 0 }),
      false
    );
    assert.equal(
      shouldShowOtOnboarding({ hasLoaded: true, loading: true, error: null, alertCount: 0, deviceCount: 0 }),
      false
    );
    assert.equal(
      shouldShowOtOnboarding({ hasLoaded: true, loading: false, error: 'HTTP 500', alertCount: 0, deviceCount: 0 }),
      false
    );
    assert.equal(
      shouldShowOtOnboarding({ hasLoaded: true, loading: false, error: null, alertCount: 1, deviceCount: 0 }),
      false
    );
    assert.equal(
      shouldShowOtOnboarding({ hasLoaded: true, loading: false, error: null, alertCount: 0, deviceCount: 1 }),
      false
    );
    assert.equal(
      shouldShowOtOnboarding({ hasLoaded: true, loading: false, error: null, alertCount: 0, deviceCount: 0 }),
      true
    );
  });
});
