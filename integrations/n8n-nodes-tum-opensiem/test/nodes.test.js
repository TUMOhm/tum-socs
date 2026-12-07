// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

'use strict';

// Run with: npm test (node --test). The n8n runtime is faked: each node only uses the context methods below.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const pkg = require('../package.json');
const { sign, verify, callbackUrl, TumOpenSiemTrigger, TumOpenSiem } = require('..');

const KEY = 'soar-webhook-signing-key-0123456789abcdef';
const now = () => String(Math.floor(Date.now() / 1000));
const creds = { baseUrl: 'https://siem.example.internal/', signingKey: KEY };

test('signature matches the server test vector (SoarPlaybookTests)', () => {
  assert.equal(sign(KEY, '1796220000', '{"deliveryId":"r1.0","status":"succeeded"}'),
    'sha256=87ec9fabc48ba6199a9dba81b4c29e0524825710ba232817eeab02cd5cbff85c');
});

test('verify rejects a changed body, wrong key, stale or missing timestamp', () => {
  const body = '{"deliveryId":"r1.0"}';
  const ts = now();
  const ok = { key: KEY, timestamp: ts, signature: sign(KEY, ts, body), body };
  assert.equal(verify(ok), true);
  assert.equal(verify({ ...ok, body: body + ' ' }), false);
  assert.equal(verify({ ...ok, key: KEY + 'x' }), false);
  assert.equal(verify({ ...ok, signature: undefined }), false);
  assert.equal(verify({ ...ok, timestamp: undefined }), false);
  const old = String(Number(ts) - 301);
  assert.equal(verify({ ...ok, timestamp: old, signature: sign(KEY, old, body) }), false);
});

test('callbacks only go to /api/soar/runs/{id}/callback on the configured SIEM', () => {
  assert.equal(callbackUrl('https://h/siem/', '/api/soar/runs/r1/callback'), 'https://h/siem/api/soar/runs/r1/callback');
  for (const bad of ['https://evil/api/soar/runs/r1/callback', '//evil/x', '/api/soar/runs/r1/approve', '/api/soar/runs/../x/callback', '/api/soar/runs/../callback', undefined]) {
    assert.throws(() => callbackUrl('https://h', bad), /callback path/);
  }
});

function triggerContext(body, headers) {
  const response = {};
  return {
    response,
    getRequestObject: () => ({ rawBody: Buffer.from(body), body: JSON.parse(body), headers }),
    getResponseObject: () => ({ status(code) { response.code = code; return { json(b) { response.body = b; } }; } }),
    getCredentials: async () => creds,
    getNodeParameter: (_name, fallback) => fallback,
    helpers: { returnJsonArray: (items) => items.map((json) => ({ json })) },
  };
}

test('trigger passes a signed webhook on and answers 401 to a forged one', async () => {
  const body = '{"deliveryId":"run9.0","callbackPath":"/api/soar/runs/run9/callback","action":"block-indicator"}';
  const ts = now();
  const trigger = new TumOpenSiemTrigger();

  const good = triggerContext(body, { 'x-tum-timestamp': ts, 'x-tum-signature': sign(KEY, ts, body) });
  const result = await trigger.webhook.call(good);
  assert.deepEqual(result.workflowData[0][0].json, JSON.parse(body));

  const forged = triggerContext(body, { 'x-tum-timestamp': ts, 'x-tum-signature': sign('other-key', ts, body) });
  assert.deepEqual(await trigger.webhook.call(forged), { noWebhookResponse: true });
  assert.equal(forged.response.code, 401);
});

test('report outcome sends the exact signed body to the callback path', async () => {
  const sent = [];
  const params = { callbackPath: '/api/soar/runs/run9/callback', deliveryId: 'run9.0', status: 'failed', detail: 'firewall unreachable' };
  const ctx = {
    getInputData: () => [{ json: {} }],
    getCredentials: async () => creds,
    getNodeParameter: (name) => params[name],
    continueOnFail: () => false,
    helpers: { httpRequest: async (options) => { sent.push(options); return { statusCode: 200 }; } },
  };
  const [[item]] = await new TumOpenSiem().execute.call(ctx);

  const [req] = sent;
  assert.equal(req.url, 'https://siem.example.internal/api/soar/runs/run9/callback');
  assert.deepEqual(JSON.parse(req.body), { deliveryId: 'run9.0', status: 'failed', detail: 'firewall unreachable' });
  assert.equal(verify({ key: KEY, timestamp: req.headers['X-Tum-Timestamp'], signature: req.headers['X-Tum-Signature'], body: req.body }), true);
  assert.equal(item.json.statusCode, 200);

  params.callbackPath = 'https://evil.example/api/soar/runs/run9/callback';
  await assert.rejects(new TumOpenSiem().execute.call(ctx), /callback path/);
  assert.equal(sent.length, 1);
});

test('package.json lists every node and credential file n8n should load', () => {
  for (const file of [...pkg.n8n.credentials, ...pkg.n8n.nodes]) {
    const exported = Object.values(require(`../${file}`))[0];
    const name = file.split('/').pop().split('.')[0];
    assert.equal(exported.name, name, `${file} must export class ${name}`);
  }
});
