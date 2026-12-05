// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { authorizedFetch } from './oidcApi';

export interface SystemCapabilities {
  edition: string;
  features: string[];
  licensedOrganization?: string | null;
}

const OSS_FALLBACK: SystemCapabilities = {
  edition: 'oss',
  features: [],
  licensedOrganization: null,
};

export async function fetchSystemCapabilities(signal?: AbortSignal): Promise<SystemCapabilities> {
  try {
    const res = await authorizedFetch('/api/system/capabilities', { signal });
    if (!res.ok) {
      return OSS_FALLBACK;
    }
    const data = (await res.json()) as Partial<SystemCapabilities>;
    return {
      edition: typeof data.edition === 'string' && data.edition.length > 0 ? data.edition : 'oss',
      features: Array.isArray(data.features) ? data.features.filter((f): f is string => typeof f === 'string') : [],
      licensedOrganization: typeof data.licensedOrganization === 'string' ? data.licensedOrganization : null,
    };
  } catch {
    return OSS_FALLBACK;
  }
}
