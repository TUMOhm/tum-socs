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

  test('keeps OT nav visible when opted in or when /ot tab is active directly', () => {
    assert.equal(isOtNavVisible(false, 'radar'), false);
    assert.equal(isOtNavVisible(false, 'ot'), true);
    assert.equal(isOtNavVisible(true, 'radar'), true);
    assert.equal(isOtNavVisible(true, 'ot'), true);
  });
});
