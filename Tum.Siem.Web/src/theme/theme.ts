// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

/** What the user picked. */
export type ThemePreference = 'dark' | 'light' | 'contrast' | 'system';
/** What is applied: the token set on <html data-theme>. */
export type AppliedTheme = 'dark' | 'light' | 'contrast';

export const THEME_PREFERENCES: readonly ThemePreference[] = ['dark', 'light', 'contrast', 'system'];
export const THEME_STORAGE_KEY = 'tum.theme';
export const THEME_CHANGED_EVENT = 'tum:themechange';

export const isThemePreference = (value: unknown): value is ThemePreference =>
  typeof value === 'string' && (THEME_PREFERENCES as readonly string[]).includes(value);

/** System follows the OS: light when it prefers light, otherwise the SOC default (dark). */
export const resolveTheme = (preference: ThemePreference, prefersLight: boolean): AppliedTheme =>
  preference === 'system' ? (prefersLight ? 'light' : 'dark') : preference;

/** A stored value, or dark (the SOC default) when there is none or it is not a known preference. */
export const parseStoredPreference = (stored: string | null | undefined): ThemePreference =>
  isThemePreference(stored) ? stored : 'dark';

export type UiDensity = 'comfortable' | 'compact';
export const DENSITY_STORAGE_KEY = 'tum.density';
export const parseStoredDensity = (stored: string | null | undefined): UiDensity =>
  stored === 'compact' ? 'compact' : 'comfortable';

export type AccentPresetId = 'amber' | 'cyan' | 'emerald' | 'cobalt' | 'crimson' | 'custom';
export const ACCENT_STORAGE_KEY = 'tum.accent';
export const CUSTOM_ACCENT_HEX_STORAGE_KEY = 'tum.accent.hex';

export interface AccentPreset {
  id: Exclude<AccentPresetId, 'custom'>;
  labelEn: string;
  labelTh: string;
  darkHex: string;
  lightHex: string;
}

export const ACCENT_PRESETS: readonly AccentPreset[] = [
  { id: 'amber', labelEn: 'Dispatch Amber (Default)', labelTh: 'อำพันมาตรฐาน (ค่าเริ่มต้น)', darkHex: '#d99b26', lightHex: '#8a5300' },
  { id: 'cyan', labelEn: 'Cyber Cyan', labelTh: 'ไซเบอร์ไซอัน', darkHex: '#38bdf8', lightHex: '#0369a1' },
  { id: 'emerald', labelEn: 'Emerald Ops', labelTh: 'มรกตปฏิบัติการ', darkHex: '#34d399', lightHex: '#047857' },
  { id: 'cobalt', labelEn: 'Cobalt Blue', labelTh: 'โคบอลต์บลู', darkHex: '#60a5fa', lightHex: '#1d4ed8' },
  { id: 'crimson', labelEn: 'Crimson Guard', labelTh: 'คริมสันการ์ด', darkHex: '#fb7185', lightHex: '#be123c' },
] as const;

export function normalizeHexColor(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().toLowerCase();
  return /^#[0-9a-f]{6}$/.test(trimmed) ? trimmed : null;
}

function hexLuminance(hex: string): number {
  const [r, g, b] = [1, 3, 5]
    .map((i) => Number.parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrastRatioHex(a: string, b: string): number {
  const [hi, lo] = [hexLuminance(a), hexLuminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

export function contrastInkForHex(hex: string): '#141619' | '#ffffff' {
  const norm = normalizeHexColor(hex);
  if (!norm) return '#141619';
  return contrastRatioHex(norm, '#141619') >= contrastRatioHex(norm, '#ffffff') ? '#141619' : '#ffffff';
}

export function adjustHexBrightness(hex: string, delta: number): string {
  const norm = normalizeHexColor(hex);
  if (!norm) return hex;
  const channels = [1, 3, 5].map((i) => {
    const val = Number.parseInt(norm.slice(i, i + 2), 16) + delta;
    return Math.max(0, Math.min(255, Math.round(val))).toString(16).padStart(2, '0');
  });
  return `#${channels.join('')}`;
}
