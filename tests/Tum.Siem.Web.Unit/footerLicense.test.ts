import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { getFooterLicenseDisplay } from '../../Tum.Siem.Web/src/utils/footerLicense.ts';

describe('getFooterLicenseDisplay', () => {
  it('returns OSS AGPL-3.0-or-later when capabilities are absent or edition is oss', () => {
    assert.deepEqual(getFooterLicenseDisplay(null), {
      isCommercial: false,
      label: 'AGPL-3.0-or-later',
      organization: null,
    });
    assert.deepEqual(
      getFooterLicenseDisplay({ edition: 'oss', features: [], licensedOrganization: 'Ignored' }),
      {
        isCommercial: false,
        label: 'AGPL-3.0-or-later',
        organization: null,
      },
    );
  });

  it('returns commercial branding and organization for Pro and Enterprise editions', () => {
    assert.deepEqual(
      getFooterLicenseDisplay({
        edition: 'pro',
        features: ['storage_tiering'],
        licensedOrganization: 'ACME Thailand',
      }),
      {
        isCommercial: true,
        label: 'TUM-OpenSIEM PRO',
        organization: 'ACME Thailand',
      },
    );
    assert.deepEqual(
      getFooterLicenseDisplay({
        edition: 'enterprise',
        features: ['legal_hold'],
        licensedOrganization: '  ',
      }),
      {
        isCommercial: true,
        label: 'TUM-OpenSIEM ENTERPRISE',
        organization: null,
      },
    );
  });
});
