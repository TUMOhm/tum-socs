// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { ReactNode } from 'react';
import type { SystemCapabilities } from '../api/capabilitiesApi';
import type { Language } from '../i18n/translations';
import type { UserProfile } from '../types/auth';

export interface UiExtensionRenderProps {
  lang: Language;
  user: UserProfile;
}

export interface UiExtensionModule {
  id: string;
  requiredFeature?: string;
  navLabel: string;
  routePath: string;
  groupLabel?: string;
  render?: (props: UiExtensionRenderProps) => ReactNode;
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

export function findEnabledUiExtensionByPath(
  capabilities: SystemCapabilities,
  pathname: string,
): UiExtensionModule | undefined {
  const normalized = pathname.replace(/\/+$/, '').toLowerCase() || '/';
  return getEnabledUiExtensions(capabilities).find(
    (m) => m.routePath.replace(/\/+$/, '').toLowerCase() === normalized,
  );
}

export function resolveActiveExtension(
  capabilities: SystemCapabilities,
  activeExtensionId: string | null,
): UiExtensionModule | null {
  if (!activeExtensionId) return null;
  return getEnabledUiExtensions(capabilities).find((m) => m.id === activeExtensionId) ?? null;
}

export function formatEditionBadge(edition?: string | null): string | null {
  if (!edition || edition === 'oss') return null;
  return edition.toUpperCase();
}
