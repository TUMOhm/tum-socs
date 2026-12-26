// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Run with: npm run test:unit (node --test, TypeScript types stripped).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  ALL_PERMISSION_CODES,
  PERMISSION_CATALOG_META,
  PERMISSION_MATRIX_ROWS,
  PERMISSIONS,
} from './permissions.ts';

test('PERMISSION_MATRIX_ROWS includes every permission in ALL_PERMISSION_CODES including PURPLE_OPERATE', () => {
  const matrixCodes = new Set<string>();
  for (const row of PERMISSION_MATRIX_ROWS) {
    if (row.read) matrixCodes.add(row.read);
    if (row.write) matrixCodes.add(row.write);
    if (row.del) matrixCodes.add(row.del);
    if (row.operate) matrixCodes.add(row.operate);
  }

  assert.equal(matrixCodes.has(PERMISSIONS.PURPLE_OPERATE), true);
  for (const code of ALL_PERMISSION_CODES) {
    assert.equal(matrixCodes.has(code), true, `Missing ${code} from PERMISSION_MATRIX_ROWS`);
  }
});

test('PERMISSION_CATALOG_META covers every permission in ALL_PERMISSION_CODES', () => {
  const catalogCodes = new Set(PERMISSION_CATALOG_META.map((item) => item.code));
  for (const code of ALL_PERMISSION_CODES) {
    assert.equal(catalogCodes.has(code), true, `Missing ${code} from PERMISSION_CATALOG_META`);
  }
});
