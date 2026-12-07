// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';
import { Contrast, Monitor, Moon, RotateCcw, Sun } from 'lucide-react';
import type { Language } from '../i18n/translations';
import {
  ACCENT_PRESETS,
  THEME_PREFERENCES,
  normalizeHexColor,
  type ThemePreference,
  type UiDensity,
} from './theme';
import { useAccentTheme, useThemePreference, useUiDensity } from './applyTheme';

const LABELS: Record<ThemePreference, { th: string; en: string; Icon: typeof Moon }> = {
  dark: { th: 'มืด', en: 'Dark', Icon: Moon },
  light: { th: 'สว่าง', en: 'Light', Icon: Sun },
  contrast: { th: 'คอนทราสต์สูง', en: 'High contrast', Icon: Contrast },
  system: { th: 'ตามระบบ', en: 'System', Icon: Monitor },
};

/** Four-way theme choice; `compact` shows icons only (header), otherwise includes accent & density controls (settings). */
export const ThemeSwitcher: React.FC<{ lang: Language; compact?: boolean }> = ({ lang, compact = false }) => {
  const [preference, setPreference] = useThemePreference();
  const [accent, setAccent] = useAccentTheme();
  const [density, setDensity] = useUiDensity();
  const isTh = lang === 'th';

  const modeSelector = (
    <div
      role="radiogroup"
      aria-label={isTh ? 'ธีมการแสดงผล' : 'Theme'}
      className="flex items-center bg-[var(--bg-well)] border border-[var(--border-hairline)] rounded-[3px] p-0.5 w-fit"
    >
      {THEME_PREFERENCES.map((p) => {
        const { Icon, th, en } = LABELS[p];
        const label = isTh ? th : en;
        const active = preference === p;
        return (
          <button
            key={p}
            type="button"
            role="radio"
            aria-checked={active}
            aria-label={label}
            title={label}
            onClick={() => setPreference(p)}
            className={`px-1.5 py-1 rounded-[2px] text-[11px] inline-flex items-center gap-1 transition-colors duration-150 cursor-pointer ${
              active ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]' : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Icon className="w-3.5 h-3.5" />
            {!compact && <span>{label}</span>}
          </button>
        );
      })}
    </div>
  );

  if (compact) return modeSelector;

  return (
    <div className="space-y-4">
      {modeSelector}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-[var(--border-hairline)]">
        {/* Accent Color Presets + Custom Hex */}
        <div>
          <div className="flex items-center justify-between mb-1.5">
            <span className="text-[11px] font-medium text-[var(--ink-secondary)]">
              {isTh ? 'สีเน้นหลักของคอนโซล (Accent Color)' : 'Console Accent Color'}
            </span>
            {accent.preset !== 'amber' && (
              <button
                type="button"
                onClick={() => setAccent('amber')}
                className="text-[11px] text-[var(--ink-muted)] hover:text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
                {isTh ? 'รีเซ็ต' : 'Reset'}
              </button>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {ACCENT_PRESETS.map((preset) => {
              const active = accent.preset === preset.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setAccent(preset.id)}
                  title={isTh ? preset.labelTh : preset.labelEn}
                  className={`px-2 py-1 rounded-[3px] border text-[11px] inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                    active
                      ? 'border-[var(--accent-dispatch)] bg-[var(--accent-dispatch-tint)] text-[var(--ink-primary)] font-medium'
                      : 'border-[var(--border-hairline)] bg-[var(--bg-well)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
                  }`}
                >
                  <span
                    className="w-2.5 h-2.5 rounded-full border border-black/20 shrink-0"
                    style={{ backgroundColor: preset.darkHex }}
                  />
                  <span>{isTh ? preset.labelTh : preset.labelEn}</span>
                </button>
              );
            })}
            <label className="px-2 py-1 rounded-[3px] border border-[var(--border-hairline)] bg-[var(--bg-well)] text-[11px] inline-flex items-center gap-1.5 cursor-pointer text-[var(--ink-secondary)]">
              <input
                type="color"
                aria-label={isTh ? 'เลือกสี Accent เอง' : 'Custom accent hex'}
                value={accent.customHex}
                onChange={(e) => {
                  const norm = normalizeHexColor(e.target.value);
                  if (norm) setAccent('custom', norm);
                }}
                className="w-4 h-4 p-0 border-0 bg-transparent cursor-pointer"
              />
              <span>{isTh ? 'กำหนดเอง' : 'Custom'}</span>
            </label>
          </div>
        </div>

        {/* UI Density */}
        <div>
          <span className="block text-[11px] font-medium text-[var(--ink-secondary)] mb-1.5">
            {isTh ? 'ความหนาแน่นของตารางและข้อมูล (UI Density)' : 'Interface Density'}
          </span>
          <div className="flex items-center bg-[var(--bg-well)] border border-[var(--border-hairline)] rounded-[3px] p-0.5 w-fit">
            {(['comfortable', 'compact'] as UiDensity[]).map((d) => {
              const active = density === d;
              const label =
                d === 'compact'
                  ? isTh
                    ? 'กะทัดรัด (SOC Triage)'
                    : 'Compact (SOC Triage)'
                  : isTh
                  ? 'ปกติ (Comfortable)'
                  : 'Comfortable';
              return (
                <button
                  key={d}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setDensity(d)}
                  className={`px-2.5 py-1 rounded-[2px] text-[11px] transition-colors cursor-pointer ${
                    active
                      ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-medium'
                      : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};
