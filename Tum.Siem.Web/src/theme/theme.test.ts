// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Run with: npm run test:unit (node --test, TypeScript types stripped).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  ACCENT_PRESETS,
  contrastInkForHex,
  normalizeHexColor,
  parseStoredDensity,
  parseStoredPreference,
  resolveTheme,
} from './theme.ts';

const css = readFileSync(new URL('../index.css', import.meta.url), 'utf8');

/** The custom properties declared in the rule whose selector list contains `selector`. */
function tokens(selector: string): Record<string, string> {
  const start = css.indexOf(selector);
  assert.ok(start >= 0, `no rule for ${selector}`);
  const body = css.slice(css.indexOf('{', start) + 1, css.indexOf('}', start));
  return Object.fromEntries([...body.matchAll(/--([a-z-]+):\s*([^;]+);/g)].map((m) => [m[1], m[2].trim()]));
}

const luminance = (hex: string) => {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const ratio = (a: string, b: string) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

const SURFACES = ['bg-ground', 'bg-rail', 'bg-surface', 'bg-elevated', 'bg-well'];
const TEXT = ['ink-primary', 'ink-secondary', 'ink-muted', 'accent-dispatch', 'state-critical', 'state-warning', 'state-verified', 'state-info'];

const themes: [string, string, number][] = [
  ['dark', ":root[data-theme='dark']", 4.5],
  ['light', ":root[data-theme='light']", 4.5],
  ['contrast', ":root[data-theme='contrast']", 7],
];

for (const [name, selector, minimum] of themes) {
  test(`${name}: every text token reaches ${minimum}:1 on every surface`, () => {
    const t = tokens(selector);
    for (const text of TEXT) {
      for (const surface of SURFACES) {
        const r = ratio(t[text], t[surface]);
        assert.ok(r >= minimum, `${name}: --${text} ${t[text]} on --${surface} ${t[surface]} is ${r.toFixed(2)}:1`);
      }
    }
    const onAccent = ratio(t['accent-dispatch-ink'], t['accent-dispatch']);
    assert.ok(onAccent >= minimum, `${name}: text on the accent is ${onAccent.toFixed(2)}:1`);
  });

  // Status stamps draw --state-X text on --state-X-tint laid over a surface (axe found these below 4.5:1 in dark).
  test(`${name}: state text reaches ${minimum}:1 on its own tint over every surface`, () => {
    const t = tokens(selector);
    for (const state of ['critical', 'warning', 'verified', 'info']) {
      const [r, g, b, a] = t[`state-${state}-tint`].match(/[\d.]+/g)!.map(Number);
      for (const surface of SURFACES) {
        const base = [1, 3, 5].map((i) => parseInt(t[surface].slice(i, i + 2), 16));
        const bg = '#' + [r, g, b].map((c, i) => Math.round(a * c + (1 - a) * base[i]).toString(16).padStart(2, '0')).join('');
        const v = ratio(t[`state-${state}`], bg);
        assert.ok(v >= minimum, `${name}: --state-${state} on its tint over --${surface} is ${v.toFixed(2)}:1`);
      }
    }
  });
}

test('every theme defines the same tokens', () => {
  const keys = (sel: string) => Object.keys(tokens(sel)).filter((k) => !k.startsWith('font-')).sort();
  const dark = keys(":root[data-theme='dark']");
  assert.deepEqual(keys(":root[data-theme='light']"), dark);
  assert.deepEqual(keys(":root[data-theme='contrast']"), dark);
});

test('system follows the OS; unknown stored values fall back to dark', () => {
  assert.equal(resolveTheme('system', true), 'light');
  assert.equal(resolveTheme('system', false), 'dark');
  assert.equal(resolveTheme('contrast', true), 'contrast');
  assert.equal(parseStoredPreference('light'), 'light');
  assert.equal(parseStoredPreference('neon'), 'dark');
  assert.equal(parseStoredPreference(null), 'dark');
});

test('accent presets satisfy 4.5:1 ink contrast and density/hex helpers normalize cleanly', () => {
  for (const preset of ACCENT_PRESETS) {
    assert.ok(ratio(preset.darkHex, contrastInkForHex(preset.darkHex)) >= 4.5, `${preset.id} darkHex contrast`);
    assert.ok(ratio(preset.lightHex, contrastInkForHex(preset.lightHex)) >= 4.5, `${preset.id} lightHex contrast`);
  }
  assert.equal(normalizeHexColor(' #38BDF8 '), '#38bdf8');
  assert.equal(normalizeHexColor('not-a-hex'), null);
  assert.equal(parseStoredDensity('compact'), 'compact');
  assert.equal(parseStoredDensity('weird'), 'comfortable');
});
