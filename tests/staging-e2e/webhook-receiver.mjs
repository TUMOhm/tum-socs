// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Local zero-dependency webhook capture receiver for QA E2E alert & SOAR verification (UC-20).
// Stores up to 500 recent POST requests in memory and exposes /_captured for deterministic assertions.

import http from 'node:http';

const PORT = Number.parseInt(process.env.WEBHOOK_PORT || '8099', 10);
const MAX_CAPTURED = 500;
const MAX_BODY_BYTES = 1024 * 1024;
const captured = [];

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);

  if (req.method === 'GET' && url.pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', capturedCount: captured.length }));
    return;
  }

  if (req.method === 'GET' && url.pathname === '/_captured') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ count: captured.length, items: captured }));
    return;
  }

  if (req.method === 'DELETE' && url.pathname === '/_captured') {
    captured.length = 0;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ cleared: true }));
    return;
  }

  if (req.method === 'POST') {
    const chunks = [];
    let totalBytes = 0;
    let aborted = false;

    req.on('data', (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        aborted = true;
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Payload too large' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (aborted) return;
      const rawBody = Buffer.concat(chunks).toString('utf8');
      let parsedBody = null;
      try {
        parsedBody = rawBody ? JSON.parse(rawBody) : null;
      } catch {
        parsedBody = null;
      }

      const record = {
        receivedAtUtc: new Date().toISOString(),
        path: url.pathname,
        contentType: req.headers['content-type'] || '',
        rawBody,
        json: parsedBody,
      };

      captured.push(record);
      if (captured.length > MAX_CAPTURED) {
        captured.shift();
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ accepted: true, index: captured.length }));
    });
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not found' }));
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[qa-webhook-receiver] listening on 0.0.0.0:${PORT}`);
});
