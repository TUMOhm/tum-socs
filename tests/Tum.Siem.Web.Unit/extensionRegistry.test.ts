import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  getEnabledUiExtensions,
  registerUiExtension,
  resetUiExtensionsForTests,
} from '../../Tum.Siem.Web/src/extensions/extensionRegistry.ts';

describe('UI extension registry', () => {
  it('filters registered modules by backend capabilities features', () => {
    resetUiExtensionsForTests();
    registerUiExtension({
      id: 'ext-always',
      navLabel: 'Base Slot',
      routePath: '/ext/base',
    });
    registerUiExtension({
      id: 'ext-gated',
      requiredFeature: 'custom_reports',
      navLabel: 'Custom Reports',
      routePath: '/ext/reports',
    });

    const ossEnabled = getEnabledUiExtensions({ edition: 'oss', features: [] });
    assert.deepEqual(ossEnabled.map((m) => m.id), ['ext-always']);

    const enabled = getEnabledUiExtensions({ edition: 'pro', features: ['custom_reports'] });
    assert.deepEqual(enabled.map((m) => m.id), ['ext-always', 'ext-gated']);
    resetUiExtensionsForTests();
  });
});
