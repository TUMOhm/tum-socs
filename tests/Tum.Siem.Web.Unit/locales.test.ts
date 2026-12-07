// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Run with: npm run test:unit (from Tum.Siem.Web). tsc already fails on a key missing from a locale; this also catches extra and empty keys.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fmt } from '../../Tum.Siem.Web/src/i18n/translations.ts';

const dir = new URL('../../Tum.Siem.Web/src/i18n/locales/', import.meta.url);
const load = (file: string): Record<string, unknown> => JSON.parse(readFileSync(new URL(file, dir), 'utf8'));
const reference = load('en.json');
const referenceKeys = Object.keys(reference).sort();
const locales = readdirSync(dir).filter((f) => f.endsWith('.json'));

test('every locale has exactly the keys of en.json', () => {
  assert.ok(locales.includes('th.json'));
  for (const file of locales) {
    assert.deepEqual(Object.keys(load(file)).sort(), referenceKeys, file);
  }
});

test('every locale value is a non-empty string', () => {
  for (const file of locales) {
    for (const [key, value] of Object.entries(load(file))) {
      assert.ok(typeof value === 'string' && value.trim() !== '', `${file}: ${key}`);
    }
  }
});

test('every {placeholder} in en.json is also used by each locale', () => {
  const names = (s: unknown) => new Set(String(s).match(/\{\w+\}/g) ?? []);
  for (const file of locales) {
    const values = load(file);
    for (const [key, value] of Object.entries(reference)) {
      for (const name of names(value)) {
        assert.ok(names(values[key]).has(name), `${file}: ${key} drops ${name}`);
      }
    }
  }
});

test('fmt fills known placeholders once and leaves unknown ones', () => {
  assert.equal(fmt('{a} of {b}, {c}', { a: 1, b: '{a}' }), '1 of {a}, {c}');
});
