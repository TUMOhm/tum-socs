// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

'use strict';

const { sign, callbackUrl } = require('../../lib/signature');

/** Reports a playbook step's outcome back to TUM-OpenSIEM with a signed callback. */
class TumOpenSiem {
  constructor() {
    this.description = {
      displayName: 'TUM-OpenSIEM',
      name: 'tumOpenSiem',
      group: ['output'],
      version: 1,
      subtitle: 'Report outcome',
      description: 'Reports the outcome of a SOAR action back to TUM-OpenSIEM',
      defaults: { name: 'Report Outcome' },
      inputs: ['main'],
      outputs: ['main'],
      credentials: [{ name: 'tumOpenSiemApi', required: true }],
      properties: [
        {
          displayName: 'Callback Path',
          name: 'callbackPath',
          type: 'string',
          default: '={{ $("TUM-OpenSIEM Trigger").item.json.callbackPath }}',
          description: 'From the webhook: /api/soar/runs/{runId}/callback',
          required: true,
        },
        {
          displayName: 'Delivery ID',
          name: 'deliveryId',
          type: 'string',
          default: '={{ $("TUM-OpenSIEM Trigger").item.json.deliveryId }}',
          required: true,
        },
        {
          displayName: 'Status',
          name: 'status',
          type: 'options',
          options: [
            { name: 'Succeeded', value: 'succeeded' },
            { name: 'Failed', value: 'failed' },
          ],
          default: 'succeeded',
        },
        {
          displayName: 'Detail',
          name: 'detail',
          type: 'string',
          default: '',
          description: 'Short note kept in the WORM audit entry, e.g. "blocked on edge firewall"',
        },
      ],
    };
  }

  async execute() {
    const items = this.getInputData();
    const { baseUrl, signingKey } = await this.getCredentials('tumOpenSiemApi');
    const out = [];
    for (let i = 0; i < items.length; i++) {
      try {
        const url = callbackUrl(baseUrl, this.getNodeParameter('callbackPath', i));
        const body = JSON.stringify({
          deliveryId: this.getNodeParameter('deliveryId', i),
          status: this.getNodeParameter('status', i),
          detail: this.getNodeParameter('detail', i, ''),
        });
        const timestamp = String(Math.floor(Date.now() / 1000));
        // body is sent as the exact string that was signed.
        const response = await this.helpers.httpRequest({
          method: 'POST',
          url,
          body,
          headers: { 'Content-Type': 'application/json', 'X-Tum-Timestamp': timestamp, 'X-Tum-Signature': sign(signingKey, timestamp, body) },
          returnFullResponse: true,
        });
        out.push({ json: { statusCode: response.statusCode, ...JSON.parse(body) }, pairedItem: { item: i } });
      } catch (error) {
        if (!this.continueOnFail()) throw error;
        out.push({ json: { error: error.message }, pairedItem: { item: i } });
      }
    }
    return [out];
  }
}

module.exports = { TumOpenSiem };
