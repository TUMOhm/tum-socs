// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

export interface FooterLicenseCapabilities {
  edition: string;
  licensedOrganization?: string | null;
}

export interface FooterLicenseDisplay {
  isCommercial: boolean;
  label: string;
  organization: string | null;
}

export function getFooterLicenseDisplay(capabilities?: FooterLicenseCapabilities | null): FooterLicenseDisplay {
  const edition = capabilities?.edition?.trim() ?? 'oss';
  if (!edition || edition.toLowerCase() === 'oss') {
    return { isCommercial: false, label: 'AGPL-3.0-or-later', organization: null };
  }
  const org = capabilities?.licensedOrganization?.trim() || null;
  return {
    isCommercial: true,
    label: `TUM-OpenSIEM ${edition.toUpperCase()}`,
    organization: org,
  };
}
