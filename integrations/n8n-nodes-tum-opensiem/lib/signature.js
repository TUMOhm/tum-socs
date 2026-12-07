// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

'use strict';

const crypto = require('crypto');

/** Same as SoarPlaybookService.Sign: "sha256=" + hex HMAC-SHA256 of "{timestamp}.{body}". */
function sign(key, timestamp, body) {
  return 'sha256=' + crypto.createHmac('sha256', key).update(`${timestamp}.${body}`).digest('hex');
}

/** True when the signature matches the exact body and the timestamp is within toleranceSeconds of now. */
function verify({ key, timestamp, signature, body, nowSeconds = Math.floor(Date.now() / 1000), toleranceSeconds = 300 }) {
  if (!key || !/^\d+$/.test(String(timestamp ?? '')) || typeof signature !== 'string') return false;
  if (Math.abs(nowSeconds - Number(timestamp)) > toleranceSeconds) return false;
  const expected = Buffer.from(sign(key, timestamp, body));
  const given = Buffer.from(signature);
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}

// The only path a callback may go to: the signed callback must never be sent to another host or route.
const CALLBACK_PATH = /^\/api\/soar\/runs\/[A-Za-z0-9_-][A-Za-z0-9._-]*\/callback$/;   // id never starts with "." (no "..")

/** The callback URL on the configured SIEM; throws for anything but /api/soar/runs/{id}/callback. */
function callbackUrl(baseUrl, callbackPath) {
  if (!CALLBACK_PATH.test(String(callbackPath ?? ''))) {
    throw new Error(`Not a TUM-OpenSIEM callback path: ${callbackPath}`);
  }
  let normalized = String(baseUrl);
  while (normalized.endsWith('/')) {
    normalized = normalized.slice(0, -1);
  }
  return normalized + callbackPath;   // keeps a reverse-proxy prefix in baseUrl
}

module.exports = { sign, verify, callbackUrl };
