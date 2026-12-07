// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

export type DisplayCalendar =
  | 'Gregorian'
  | 'Buddhist'
  | 'Japanese'
  | 'Islamic'
  | 'Roc';

export interface DisplayDateSettings {
  displayCalendar: DisplayCalendar;
  displayTimeZone: string;
}

export interface CalendarOption {
  id: DisplayCalendar;
  labelEn: string;
  labelTh: string;
  caTag: string;
}

export const SUPPORTED_DISPLAY_CALENDARS: readonly CalendarOption[] = [
  { id: 'Gregorian', labelEn: 'Gregorian (CE / AD)', labelTh: 'สากล / คริสต์ศักราช (ค.ศ. / CE)', caTag: 'gregory' },
  { id: 'Buddhist', labelEn: 'Buddhist Era (BE / พ.ศ. +543)', labelTh: 'พุทธศักราช (พ.ศ. / BE)', caTag: 'buddhist' },
  { id: 'Japanese', labelEn: 'Japanese Era (和暦)', labelTh: 'ศักราชญี่ปุ่น (Japanese Era)', caTag: 'japanese' },
  { id: 'Islamic', labelEn: 'Islamic (Hijri Um al-Qura)', labelTh: 'ฮิจเราะห์ศักราช (Islamic Hijri)', caTag: 'islamic-umalqura' },
  { id: 'Roc', labelEn: 'ROC / Minguo (民國)', labelTh: 'สาธารณรัฐจีน (ROC / Minguo)', caTag: 'roc' },
] as const;

export const COMMON_IANA_TIMEZONES: readonly string[] = [
  'UTC',
  'Asia/Bangkok',
  'Asia/Tokyo',
  'Asia/Singapore',
  'Asia/Taipei',
  'Asia/Riyadh',
  'Europe/London',
  'Europe/Berlin',
  'America/New_York',
  'America/Los_Angeles',
  'Australia/Sydney',
] as const;

const CALENDAR_TO_CA_TAG: Record<DisplayCalendar, string> = {
  Gregorian: 'gregory',
  Buddhist: 'buddhist',
  Japanese: 'japanese',
  Islamic: 'islamic-umalqura',
  Roc: 'roc',
};

let currentSettings: DisplayDateSettings = {
  displayCalendar: 'Gregorian',
  displayTimeZone: 'UTC',
};

const listeners = new Set<() => void>();

export function normalizeDisplayCalendar(raw?: string | null): DisplayCalendar {
  if (!raw) return 'Gregorian';
  const trimmed = raw.trim().toLowerCase();
  const match = SUPPORTED_DISPLAY_CALENDARS.find((c) => c.id.toLowerCase() === trimmed);
  return match ? match.id : 'Gregorian';
}

export function isValidIanaTimeZone(tz?: string | null): boolean {
  if (!tz || !tz.trim() || /\s/.test(tz.trim())) return false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz.trim() });
    return true;
  } catch {
    return false;
  }
}

export function normalizeDisplayTimeZone(raw?: string | null): string {
  if (!raw) return 'UTC';
  const trimmed = raw.trim();
  if (trimmed.toUpperCase() === 'UTC' || trimmed.toLowerCase() === 'etc/utc') return 'UTC';
  return isValidIanaTimeZone(trimmed) ? trimmed : 'UTC';
}

export function getDisplayDateSettings(): DisplayDateSettings {
  return currentSettings;
}

export function setDisplayDateSettings(next: {
  displayCalendar?: string | null;
  displayTimeZone?: string | null;
}): void {
  const normalized: DisplayDateSettings = {
    displayCalendar: normalizeDisplayCalendar(next.displayCalendar),
    displayTimeZone: normalizeDisplayTimeZone(next.displayTimeZone),
  };
  if (
    normalized.displayCalendar === currentSettings.displayCalendar &&
    normalized.displayTimeZone === currentSettings.displayTimeZone
  ) {
    return;
  }
  currentSettings = normalized;
  listeners.forEach((cb) => cb());
}

export function subscribeDisplayDateSettings(cb: () => void): () => void {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

function toValidDate(value: string | number | Date | null | undefined): Date | null {
  if (value === null || value === undefined || value === '') return null;
  const d = value instanceof Date ? value : new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

function buildLocaleWithCalendar(locale: string, calendar: DisplayCalendar): string {
  const base = locale === 'th' ? 'th-TH' : locale === 'en' ? 'en-GB' : locale || 'en-GB';
  const caTag = CALENDAR_TO_CA_TAG[calendar] ?? 'gregory';
  // Use Latin digits for consistency in SOC telemetry tables while preserving the selected calendar era.
  return `${base}-u-ca-${caTag}-nu-latn`;
}

export interface FormatTimestampOptions {
  locale?: string;
  calendar?: string;
  timeZone?: string;
  includeSeconds?: boolean;
  includeTimeZoneName?: boolean;
}

/**
 * Formats a timestamp for UI display using the configured display calendar and IANA timezone.
 * Never used for WORM storage or API wire payloads (which remain strictly Gregorian UTC ISO-8601).
 */
export function formatTimestamp(
  value: string | number | Date | null | undefined,
  options?: FormatTimestampOptions,
): string {
  const date = toValidDate(value);
  if (!date) return typeof value === 'string' && value ? value : '—';

  const calendar = options?.calendar
    ? normalizeDisplayCalendar(options.calendar)
    : currentSettings.displayCalendar;
  const timeZone = options?.timeZone
    ? normalizeDisplayTimeZone(options.timeZone)
    : currentSettings.displayTimeZone;
  const locale = buildLocaleWithCalendar(options?.locale ?? 'en-GB', calendar);

  try {
    return new Intl.DateTimeFormat(locale, {
      timeZone,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: options?.includeSeconds === false ? undefined : '2-digit',
      hour12: false,
      timeZoneName: options?.includeTimeZoneName ? 'short' : undefined,
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

export function formatTimeOnly(
  value: string | number | Date | null | undefined,
  options?: Pick<FormatTimestampOptions, 'locale' | 'timeZone' | 'includeSeconds'>,
): string {
  const date = toValidDate(value);
  if (!date) return '—';

  const timeZone = options?.timeZone
    ? normalizeDisplayTimeZone(options.timeZone)
    : currentSettings.displayTimeZone;

  try {
    return new Intl.DateTimeFormat(options?.locale === 'th' ? 'th-TH-u-nu-latn' : 'en-GB', {
      timeZone,
      hour: '2-digit',
      minute: '2-digit',
      second: options?.includeSeconds === false ? undefined : '2-digit',
      hour12: false,
    }).format(date);
  } catch {
    return date.toISOString().slice(11, 19);
  }
}
