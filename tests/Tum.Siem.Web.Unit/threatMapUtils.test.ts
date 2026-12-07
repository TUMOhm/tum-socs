// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import test from 'node:test';
import assert from 'node:assert/strict';
import type { AttackGraphData } from '../../Tum.Siem.Web/src/types/siem.ts';
import {
  buildSphericalArcPath,
  buildThreatMapOrigins,
  classifyNodeAttackCategory,
  PROVINCE_ZOOM_THRESHOLD,
  shouldShowProvinceLayer,
} from '../../Tum.Siem.Web/src/components/dashboard/threatMapUtils.ts';

test('shouldShowProvinceLayer activates at semantic zoom threshold', () => {
  assert.equal(shouldShowProvinceLayer(1), false);
  assert.equal(shouldShowProvinceLayer(PROVINCE_ZOOM_THRESHOLD - 0.1), false);
  assert.equal(shouldShowProvinceLayer(PROVINCE_ZOOM_THRESHOLD), true);
  assert.equal(shouldShowProvinceLayer(6.5), true);
});

test('classifyNodeAttackCategory classifies MITRE and relation hints', () => {
  const data: AttackGraphData = {
    nodes: [
      { id: 'ip1', label: '1.1.1.1', type: 'AttackerIp', riskLevel: 'High', value: 10 },
      { id: 'ip2', label: '2.2.2.2', type: 'AttackerIp', riskLevel: 'Critical', value: 20 },
      { id: 't1', label: 'T1110 Brute Force', type: 'MitreTechnique', riskLevel: 'High', value: 10 },
      { id: 't2', label: 'T1021 Lateral Movement', type: 'MitreTechnique', riskLevel: 'Critical', value: 20 },
    ],
    edges: [
      { source: 'ip1', target: 't1', relation: 'Leverages', severity: 'High', count: 10 },
      { source: 'ip2', target: 't2', relation: 'Leverages', severity: 'Critical', count: 20 },
    ],
  };

  assert.equal(classifyNodeAttackCategory('ip1', data), 'bruteForce');
  assert.equal(classifyNodeAttackCategory('ip2', data), 'lateral');
});

test('buildThreatMapOrigins separates public geo, private IPs, and filters by category', () => {
  const data: AttackGraphData = {
    geoAvailable: true,
    nodes: [
      { id: '185.220.101.4', label: '185.220.101.4', type: 'AttackerIp', riskLevel: 'Critical', value: 42 },
      { id: '10.10.0.5', label: '10.10.0.5', type: 'AttackerIp', riskLevel: 'Medium', value: 5 },
      { id: '8.8.4.4', label: '8.8.4.4', type: 'AttackerIp', riskLevel: 'Low', value: 2 },
      { id: 'T1110', label: 'T1110 Password Spray', type: 'MitreTechnique', riskLevel: 'High', value: 42 },
    ],
    edges: [
      { source: '185.220.101.4', target: 'T1110', relation: 'Leverages', severity: 'Critical', count: 42 },
    ],
    nodeGeo: {
      '185.220.101.4': {
        countryIso: 'DE',
        countryName: 'Germany',
        province: 'Hesse',
        city: 'Frankfurt',
        latitude: 50.1109,
        longitude: 8.6821,
        asn: 'AS205100',
        isPrivateIp: false,
      },
      '10.10.0.5': { isPrivateIp: true },
    },
  };

  const all = buildThreatMapOrigins(data, 'all');
  assert.equal(all.located.length, 1);
  assert.equal(all.located[0].geo.countryIso, 'DE');
  assert.equal(all.privateIpCount, 1);
  assert.equal(all.unlocatedCount, 1);

  const brute = buildThreatMapOrigins(data, 'bruteForce');
  assert.equal(brute.located.length, 1);

  const c2 = buildThreatMapOrigins(data, 'c2');
  assert.equal(c2.located.length, 0);
});

test('buildSphericalArcPath generates valid SVG path from LineString', () => {
  const d = buildSphericalArcPath([8.68, 50.11], [100.5, 13.75], (line) =>
    `M${line.coordinates[0][0]},${line.coordinates[0][1]} L${line.coordinates[1][0]},${line.coordinates[1][1]}`,
  );
  assert.ok(d && d.startsWith('M') && d.includes(' L'));
  assert.equal(buildSphericalArcPath([8.68, 50.11], [100.5, 13.75], () => ''), null);
});
