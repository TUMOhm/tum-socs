// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  bootstrapUiExtensions,
  createUiExtensionRegistry,
  findEnabledUiExtensionByPath,
  formatEditionBadge,
  getEnabledUiExtensions,
  hasRegisteredUiExtensionPath,
  registerUiExtension,
  resolveActiveExtension,
  resolvePopStateTarget,
} from '../../Tum.Siem.Web/src/extensions/extensionRegistry.ts';
import { registerUiExtensions } from '../../Tum.Siem.Web/src/extensions/defaultExtensions.ts';

describe('extensionRegistry', () => {
  it('filters modules by enabled capabilities and deduplicates ids', () => {
    const registry = createUiExtensionRegistry();
    const mod = {
      id: 'ext-core',
      navLabel: 'Core Ext',
      routePath: '/ext/core',
    };
    registry.register(mod);
    registry.register(mod);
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
    assert.equal(registry.hasPath('/ext/gated/'), true);
    assert.equal(registry.hasPath('/unknown'), false);
  });

  it('registers into default registry and matches enabled extensions by normalized path', () => {
    registerUiExtensions();
    registerUiExtension({
      id: 'ext-default-gated',
      requiredFeature: 'tier_feature',
      navLabel: 'Default Gated',
      routePath: '/commercial/test-route',
    });

    assert.equal(hasRegisteredUiExtensionPath('/commercial/test-route'), true);
    assert.equal(getEnabledUiExtensions({ edition: 'oss', features: [] }).length, 0);
    assert.equal(
      findEnabledUiExtensionByPath({ edition: 'oss', features: [] }, '/commercial/test-route'),
      undefined,
    );

    const enabledCaps = { edition: 'pro', features: ['tier_feature'] };
    assert.equal(getEnabledUiExtensions(enabledCaps).length, 1);
    assert.equal(
      findEnabledUiExtensionByPath(enabledCaps, '/Commercial/Test-Route/')?.id,
      'ext-default-gated',
    );
    assert.equal(findEnabledUiExtensionByPath(enabledCaps, '/'), undefined);
    assert.equal(resolveActiveExtension(enabledCaps, 'ext-default-gated')?.id, 'ext-default-gated');
    assert.equal(resolveActiveExtension(enabledCaps, null), null);
    assert.equal(resolveActiveExtension({ edition: 'oss', features: [] }, 'ext-default-gated'), null);
    assert.equal(formatEditionBadge('oss'), null);
    assert.equal(formatEditionBadge(undefined), null);
    assert.equal(formatEditionBadge('enterprise'), 'ENTERPRISE');
    assert.deepEqual(resolvePopStateTarget(enabledCaps, '/commercial/test-route'), { extensionId: 'ext-default-gated' });
    assert.deepEqual(resolvePopStateTarget(enabledCaps, '/radar'), { extensionId: null });

    let captured: unknown = null;
    assert.equal(bootstrapUiExtensions(() => {}, (e) => { captured = e; }), true);
    assert.equal(captured, null);
    assert.equal(bootstrapUiExtensions(() => { throw new Error('boom'); }, (e) => { captured = e; }), false);
    assert.ok(captured instanceof Error);
  });
});
