// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const dashboardUrl = new URL('../../docs/integrations/grafana/tum-opensiem-telemetry.json', import.meta.url);
const controllerUrl = new URL('../../Tum.Siem.Server/Controllers/TelemetryQueryController.cs', import.meta.url);

describe('Grafana telemetry dashboard', () => {
  test('parses cleanly and references only existing TelemetryQueryController endpoints', () => {
    const raw = readFileSync(dashboardUrl, 'utf8');
    assert.ok(!raw.includes('tum_ro_'), 'Dashboard JSON must not embed a real or sample API key');

    const dashboard = JSON.parse(raw) as {
      title?: string;
      __inputs?: Array<{ pluginId?: string }>;
      panels?: Array<{ title?: string; type?: string; targets?: Array<{ url?: string; format?: string; datasource?: { type?: string } }> }>;
    };

    assert.ok(dashboard.title && dashboard.title.length > 0);
    assert.ok(
      dashboard.__inputs?.some((i) => i.pluginId === 'yesoreyeram-infinity-datasource'),
      'Dashboard must declare Infinity data source input',
    );
    assert.ok(Array.isArray(dashboard.panels) && dashboard.panels.length >= 2);

    for (const panel of dashboard.panels) {
      const targetsSummary = (panel.targets ?? []).some((t) => t.url?.startsWith('/api/telemetry/summary'));
      if (targetsSummary) {
        assert.notEqual(
          panel.type,
          'timeseries',
          `Panel "${panel.title ?? '(unnamed)'}" must not render single-snapshot /api/telemetry/summary as a timeseries`,
        );
      }
    }

    const controllerSrc = readFileSync(controllerUrl, 'utf8');
    const routeMatches = [...controllerSrc.matchAll(/\[HttpGet\("([^"]+)"\)\]/g)].map((m) => `/api/telemetry/${m[1]}`);
    const existingEndpoints = new Set(routeMatches);

    const referencedUrls = dashboard.panels.flatMap((p) => (p.targets ?? []).map((t) => t.url).filter((u): u is string => Boolean(u)));
    assert.ok(referencedUrls.length > 0, 'Dashboard must reference at least one telemetry URL');

    for (const url of referencedUrls) {
      const pathOnly = url.split('?')[0];
      assert.ok(existingEndpoints.has(pathOnly), `Unexpected endpoint referenced in dashboard: ${pathOnly}`);
    }

    assert.ok(referencedUrls.some((u) => u.startsWith('/api/telemetry/summary')));
    assert.ok(referencedUrls.some((u) => u.startsWith('/api/telemetry/query') && u.includes('fromUtc=') && u.includes('toUtc=')));
  });
});
