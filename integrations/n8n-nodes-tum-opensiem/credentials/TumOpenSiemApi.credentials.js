// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

'use strict';

class TumOpenSiemApi {
  constructor() {
    this.name = 'tumOpenSiemApi';
    this.displayName = 'TUM-OpenSIEM SOAR';
    this.documentationUrl = 'https://github.com/TUMOhm/tum-socs/blob/develop/docs/features/INCIDENT_MANAGEMENT.md';
    this.properties = [
      {
        displayName: 'SIEM Base URL',
        name: 'baseUrl',
        type: 'string',
        default: '',
        placeholder: 'https://siem.example.internal',
        description: 'Where callbacks are sent (POST {baseUrl}/api/soar/runs/{id}/callback)',
        required: true,
      },
      {
        displayName: 'Webhook Signing Key',
        name: 'signingKey',
        type: 'string',
        typeOptions: { password: true },
        default: '',
        description: 'The same value as Siem:SoarWebhookSigningKey on the server (32+ characters)',
        required: true,
      },
    ];
  }
}

module.exports = { TumOpenSiemApi };
