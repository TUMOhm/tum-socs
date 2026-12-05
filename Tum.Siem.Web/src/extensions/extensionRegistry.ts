// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { SystemCapabilities } from '../api/capabilitiesApi';

export interface UiExtensionModule {
  id: string;
  requiredFeature?: string;
  navLabel: string;
  routePath: string;
}

export interface UiExtensionRegistry {
  register(module: UiExtensionModule): void;
  getEnabled(capabilities: SystemCapabilities): UiExtensionModule[];
}

export function createUiExtensionRegistry(): UiExtensionRegistry {
  const modules: UiExtensionModule[] = [];
  return {
    register(module: UiExtensionModule): void {
      if (!modules.some((m) => m.id === module.id)) {
        modules.push(module);
      }
    },
    getEnabled(capabilities: SystemCapabilities): UiExtensionModule[] {
      const featureSet = new Set(capabilities.features);
      return modules.filter((m) => !m.requiredFeature || featureSet.has(m.requiredFeature));
    },
  };
}

const defaultRegistry = createUiExtensionRegistry();

export function registerUiExtension(module: UiExtensionModule): void {
  defaultRegistry.register(module);
}

export function getEnabledUiExtensions(capabilities: SystemCapabilities): UiExtensionModule[] {
  return defaultRegistry.getEnabled(capabilities);
}
