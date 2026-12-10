// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createUiExtensionRegistry } from './extensionRegistry.ts';

describe('extensionRegistry', () => {
  it('filters modules by enabled capabilities', () => {
    const registry = createUiExtensionRegistry();
    registry.register({
      id: 'ext-core',
      navLabel: 'Core Ext',
      routePath: '/ext/core',
    });
    registry.register({
      id: 'ext-gated',
      requiredFeature: 'custom_feature',
      navLabel: 'Gated Ext',
      routePath: '/ext/gated',
    });

    const oss = registry.getEnabled({ edition: 'oss', features: [] });
    assert.deepEqual(
      oss.map((m) => m.id),
      ['ext-core'],
    );

    const enabled = registry.getEnabled({ edition: 'enterprise', features: ['custom_feature'] });
    assert.deepEqual(
      enabled.map((m) => m.id),
      ['ext-core', 'ext-gated'],
    );
  });
});
