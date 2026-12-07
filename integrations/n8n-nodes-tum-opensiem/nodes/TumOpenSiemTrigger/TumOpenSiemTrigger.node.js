// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

'use strict';

const { verify } = require('../../lib/signature');

/** Starts a workflow from a TUM-OpenSIEM SOAR webhook, only when its signature and timestamp check out. */
class TumOpenSiemTrigger {
  constructor() {
    this.description = {
      displayName: 'TUM-OpenSIEM Trigger',
      name: 'tumOpenSiemTrigger',
      group: ['trigger'],
      version: 1,
      description: 'Receives signed SOAR playbook webhooks from TUM-OpenSIEM',
      defaults: { name: 'TUM-OpenSIEM Trigger' },
      inputs: [],
      outputs: ['main'],
      credentials: [{ name: 'tumOpenSiemApi', required: true }],
      webhooks: [{ name: 'default', httpMethod: 'POST', responseMode: 'onReceived', path: 'soar' }],
      properties: [
        {
          displayName: 'Max Clock Skew (Seconds)',
          name: 'toleranceSeconds',
          type: 'number',
          default: 300,
          description: 'Reject webhooks whose X-Tum-Timestamp is further from now than this (the server uses 300 for callbacks)',
        },
      ],
    };
  }

  async webhook() {
    const req = this.getRequestObject();
    const { signingKey } = await this.getCredentials('tumOpenSiemApi');
    // The signature covers the exact bytes sent; n8n keeps them in rawBody.
    const body = req.rawBody !== undefined ? req.rawBody.toString('utf8') : JSON.stringify(req.body);
    const ok = verify({
      key: signingKey,
      timestamp: req.headers['x-tum-timestamp'],
      signature: req.headers['x-tum-signature'],
      body,
      toleranceSeconds: this.getNodeParameter('toleranceSeconds', 300),
    });
    if (!ok) {
      this.getResponseObject().status(401).json({ message: 'Invalid or stale TUM-OpenSIEM signature' });
      return { noWebhookResponse: true };
    }

    // deliveryId ({runId}.{stepIndex}) is the same on every retry of a step: dedupe on it downstream.
    return { workflowData: [this.helpers.returnJsonArray([JSON.parse(body)])] };
  }
}

module.exports = { TumOpenSiemTrigger };
