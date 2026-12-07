// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Run with: npm run test:unit (node --test, TypeScript types stripped).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { MitreMatrixResponse } from '../../api/waveBApi';
import { COVERED_COLOR, toNavigatorLayer } from './mitreNavigator.ts';

const rule = (id: string, enabled = true) => ({ ruleId: id, title: `Rule ${id}`, level: 'high', enabled });
const matrix: MitreMatrixResponse = {
  windowHours: 24,
  entriesScanned: 120,
  totalRulesMapped: 3,
  distinctTechniquesCovered: 2,
  tacticsCovered: 2,
  totalObservedHits: 4,
  tactics: [
    {
      tacticId: 'TA0001', tacticKey: 'initial_access', tacticName: 'Initial Access', totalRules: 1, totalAlertHits: 0,
      techniques: [{ techniqueId: 'T1566.001', techniqueName: 'Phishing: Spearphishing Attachment', tacticId: 'TA0001', tacticName: 'Initial Access', ruleCount: 1, enabledRuleCount: 1, alertHitCount: 0, rules: [rule('r1')] }],
    },
    {
      tacticId: 'TA0011', tacticKey: 'command_and_control', tacticName: 'Command and Control', totalRules: 2, totalAlertHits: 4,
      techniques: [{ techniqueId: 'T1071.004', techniqueName: 'Application Layer Protocol: DNS', tacticId: 'TA0011', tacticName: 'Command and Control', ruleCount: 2, enabledRuleCount: 1, alertHitCount: 4, rules: [rule('r2'), rule('r3', false)] }],
    },
    { tacticId: 'TA0040', tacticKey: 'impact', tacticName: 'Impact', totalRules: 0, totalAlertHits: 0, techniques: [] },
  ],
};

test('one Navigator technique per covered cell, with Navigator tactic names', () => {
  const layer = toNavigatorLayer(matrix, new Date('2026-12-03T00:00:00Z'));
  assert.equal(layer.domain, 'enterprise-attack');
  assert.equal(layer.versions.layer, '4.5');
  assert.deepEqual(layer.techniques.map((t) => [t.techniqueID, t.tactic]), [['T1566.001', 'initial-access'], ['T1071.004', 'command-and-control']]);
});

test('hits are the score; covered-without-hits is green; rules travel in metadata', () => {
  const [phish, dns] = toNavigatorLayer(matrix).techniques;
  assert.equal(phish.score, 0);
  assert.equal(phish.color, COVERED_COLOR);
  assert.equal(dns.score, 4);
  assert.equal(dns.color, undefined);   // coloured by the gradient
  assert.equal(toNavigatorLayer(matrix).gradient.maxValue, 4);
  assert.deepEqual(dns.metadata.map((m) => m.name), ['rule', 'rule (disabled)']);
  assert.match(dns.comment, /2 rule\(s\), 1 enabled, 4 hit\(s\)/);
});

test('the layer is valid JSON and says which window the scores cover', () => {
  const json = JSON.parse(JSON.stringify(toNavigatorLayer(matrix)));
  assert.match(json.description, /last 24 h/);
});
