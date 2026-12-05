// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createUiExtensionRegistry } from '../../Tum.Siem.Web/src/extensions/extensionRegistry.ts';

describe('UI extension registry', () => {
  it('filters registered modules by backend capabilities features', () => {
    const registry = createUiExtensionRegistry();
    registry.register({
      id: 'ext-always',
      navLabel: 'Base Slot',
      routePath: '/ext/base',
    });
    registry.register({
      id: 'ext-gated',
      requiredFeature: 'custom_reports',
      navLabel: 'Custom Reports',
      routePath: '/ext/reports',
    });

    const ossEnabled = registry.getEnabled({ edition: 'oss', features: [] });
    assert.deepEqual(ossEnabled.map((m) => m.id), ['ext-always']);

    const enabled = registry.getEnabled({ edition: 'pro', features: ['custom_reports'] });
    assert.deepEqual(enabled.map((m) => m.id), ['ext-always', 'ext-gated']);
  });
});
