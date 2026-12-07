// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  formatTimeOnly,
  formatTimestamp,
  getDisplayDateSettings,
  isValidIanaTimeZone,
  normalizeDisplayCalendar,
  setDisplayDateSettings,
} from '../../Tum.Siem.Web/src/utils/dateFormat.ts';

describe('dateFormat utility', () => {
  afterEach(() => {
    setDisplayDateSettings({ displayCalendar: 'Gregorian', displayTimeZone: 'UTC' });
  });

  it('normalizes supported calendars and falls back to Gregorian', () => {
    assert.equal(normalizeDisplayCalendar('Buddhist'), 'Buddhist');
    assert.equal(normalizeDisplayCalendar('japanese'), 'Japanese');
    assert.equal(normalizeDisplayCalendar('ISLAMIC'), 'Islamic');
    assert.equal(normalizeDisplayCalendar('roc'), 'Roc');
    assert.equal(normalizeDisplayCalendar('unknown'), 'Gregorian');
  });

  it('validates IANA timezones cleanly', () => {
    assert.equal(isValidIanaTimeZone('UTC'), true);
    assert.equal(isValidIanaTimeZone('Asia/Bangkok'), true);
    assert.equal(isValidIanaTimeZone('Europe/Berlin'), true);
    assert.equal(isValidIanaTimeZone('Mars/Olympus'), false);
    assert.equal(isValidIanaTimeZone('Asia / Bangkok'), false);
  });

  it('formats timestamps with Buddhist (+543) and IANA timezone conversion', () => {
    const utcIso = '2026-12-05T18:30:00Z';

    const gregorianUtc = formatTimestamp(utcIso, { calendar: 'Gregorian', timeZone: 'UTC' });
    assert.ok(gregorianUtc.includes('2026'), `Expected 2026 in ${gregorianUtc}`);
    assert.ok(gregorianUtc.includes('18:30:00'), `Expected 18:30:00 in ${gregorianUtc}`);

    // 18:30 UTC on Dec 5 -> 01:30 Dec 6 in Asia/Bangkok (UTC+7), year 2026 + 543 = 2569
    const buddhistBkk = formatTimestamp(utcIso, { calendar: 'Buddhist', timeZone: 'Asia/Bangkok', locale: 'th' });
    assert.ok(buddhistBkk.includes('2569'), `Expected 2569 in ${buddhistBkk}`);
    assert.ok(buddhistBkk.includes('01:30:00'), `Expected 01:30:00 in ${buddhistBkk}`);

    const japaneseTokyo = formatTimestamp(utcIso, { calendar: 'Japanese', timeZone: 'Asia/Tokyo' });
    assert.ok(japaneseTokyo.includes('03:30:00'), `Expected 03:30:00 in ${japaneseTokyo}`);

    const islamicUtc = formatTimestamp(utcIso, { calendar: 'Islamic', timeZone: 'UTC' });
    assert.ok(islamicUtc.includes('18:30:00'), `Expected 18:30:00 in ${islamicUtc}`);

    const rocTaipei = formatTimestamp(utcIso, { calendar: 'Roc', timeZone: 'Asia/Taipei' });
    assert.ok(rocTaipei.includes('02:30:00'), `Expected 02:30:00 in ${rocTaipei}`);
  });

  it('updates global display settings and formats time-only values', () => {
    setDisplayDateSettings({ displayCalendar: 'Buddhist', displayTimeZone: 'Asia/Bangkok' });
    assert.deepEqual(getDisplayDateSettings(), {
      displayCalendar: 'Buddhist',
      displayTimeZone: 'Asia/Bangkok',
    });

    assert.ok(formatTimestamp('2026-12-05T18:30:00Z').includes('2569'));
    assert.equal(formatTimeOnly('2026-12-05T18:30:00Z'), '01:30:00');
    assert.equal(formatTimestamp(null), '—');
  });
});
