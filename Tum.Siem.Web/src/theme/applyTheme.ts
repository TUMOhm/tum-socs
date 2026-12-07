// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { useEffect, useState } from 'react';
import {
  ACCENT_PRESETS,
  ACCENT_STORAGE_KEY,
  CUSTOM_ACCENT_HEX_STORAGE_KEY,
  DENSITY_STORAGE_KEY,
  THEME_CHANGED_EVENT,
  THEME_STORAGE_KEY,
  adjustHexBrightness,
  contrastInkForHex,
  normalizeHexColor,
  parseStoredDensity,
  parseStoredPreference,
  resolveTheme,
  type AccentPresetId,
  type ThemePreference,
  type UiDensity,
} from './theme';

// One long-lived MediaQueryList: a listener on an unreferenced list can be garbage-collected with it.
let lightQueryList: MediaQueryList | undefined;
const lightQuery = () => (lightQueryList ??= window.matchMedia?.('(prefers-color-scheme: light)'));

const readPreference = (): ThemePreference => {
  try {
    return parseStoredPreference(window.localStorage.getItem(THEME_STORAGE_KEY));
  } catch {
    return 'dark';   // storage disabled: keep the default
  }
};

let memoryDensity: UiDensity | null = null;
let memoryAccent: { preset: AccentPresetId; customHex: string } | null = null;

const readDensity = (): UiDensity => {
  try {
    const stored = window.localStorage.getItem(DENSITY_STORAGE_KEY);
    return stored ? parseStoredDensity(stored) : (memoryDensity ?? 'comfortable');
  } catch {
    return memoryDensity ?? 'comfortable';
  }
};

const readAccent = (): { preset: AccentPresetId; customHex: string } => {
  try {
    const rawPreset = window.localStorage.getItem(ACCENT_STORAGE_KEY);
    if (!rawPreset && memoryAccent) return memoryAccent;
    const rawHex = normalizeHexColor(window.localStorage.getItem(CUSTOM_ACCENT_HEX_STORAGE_KEY)) ?? memoryAccent?.customHex ?? '#38bdf8';
    if (rawPreset === 'custom') return { preset: 'custom', customHex: rawHex };
    const matched = ACCENT_PRESETS.find((p) => p.id === rawPreset);
    return { preset: matched ? matched.id : 'amber', customHex: rawHex };
  } catch {
    return memoryAccent ?? { preset: 'amber', customHex: '#38bdf8' };
  }
};

const applyAccentTokens = (appliedTheme: string, preset: AccentPresetId, customHex: string) => {
  const root = document.documentElement;
  if (preset === 'amber' || appliedTheme === 'contrast') {
    root.style.removeProperty('--accent-dispatch');
    root.style.removeProperty('--accent-dispatch-hover');
    root.style.removeProperty('--accent-dispatch-ink');
    root.style.removeProperty('--accent-dispatch-tint');
    root.style.removeProperty('--accent-dispatch-border');
    return;
  }

  let hex = customHex;
  if (preset !== 'custom') {
    const found = ACCENT_PRESETS.find((p) => p.id === preset);
    hex = found ? (appliedTheme === 'light' ? found.lightHex : found.darkHex) : '#d99b26';
  }

  const norm = normalizeHexColor(hex) ?? '#d99b26';
  const ink = contrastInkForHex(norm);
  // Shift hover toward higher contrast with the chosen ink
  const hoverHex = adjustHexBrightness(norm, ink === '#141619' ? 14 : -14);
  root.style.setProperty('--accent-dispatch', norm);
  root.style.setProperty('--accent-dispatch-hover', hoverHex);
  root.style.setProperty('--accent-dispatch-ink', ink);
  root.style.setProperty('--accent-dispatch-tint', withAlpha(norm, 0.14));
  root.style.setProperty('--accent-dispatch-border', withAlpha(norm, 0.36));
};

/** Sets <html data-theme>, data-theme-preference, data-density, and custom accent tokens. */
const apply = (preference: ThemePreference) => {
  const root = document.documentElement;
  const resolved = resolveTheme(preference, lightQuery()?.matches ?? false);
  root.dataset.theme = resolved;
  root.dataset.themePreference = preference;
  root.dataset.density = readDensity();
  const accent = readAccent();
  applyAccentTokens(resolved, accent.preset, accent.customHex);
};

/** Applies the stored theme before the first render and keeps "system" in step with the OS setting. */
export function initTheme(): void {
  apply(readPreference());
  lightQuery()?.addEventListener('change', () => {
    if (readPreference() === 'system') {
      apply('system');
      window.dispatchEvent(new Event(THEME_CHANGED_EVENT));
    }
  });
  // Another tab changed the preference.
  window.addEventListener('storage', (e) => {
    if (
      e.key === THEME_STORAGE_KEY ||
      e.key === DENSITY_STORAGE_KEY ||
      e.key === ACCENT_STORAGE_KEY ||
      e.key === CUSTOM_ACCENT_HEX_STORAGE_KEY
    ) {
      apply(readPreference());
      window.dispatchEvent(new Event(THEME_CHANGED_EVENT));
    }
  });
}

export function setThemePreference(preference: ThemePreference): void {
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, preference);
  } catch {
    // storage disabled: the choice lasts for this page only
  }

  apply(preference);
  window.dispatchEvent(new Event(THEME_CHANGED_EVENT));
}

export function setUiDensity(density: UiDensity): void {
  memoryDensity = density;
  try {
    window.localStorage.setItem(DENSITY_STORAGE_KEY, density);
  } catch {
    // ignore storage errors; in-memory preference still applies
  }
  apply(readPreference());
  window.dispatchEvent(new Event(THEME_CHANGED_EVENT));
}

export function useUiDensity(): [UiDensity, (density: UiDensity) => void] {
  const [density, setDensity] = useState<UiDensity>(readDensity);
  useEffect(() => {
    const sync = () => setDensity(readDensity());
    window.addEventListener(THEME_CHANGED_EVENT, sync);
    return () => window.removeEventListener(THEME_CHANGED_EVENT, sync);
  }, []);
  return [density, setUiDensity];
}

export function setAccentTheme(preset: AccentPresetId, customHex?: string): void {
  const norm = customHex ? normalizeHexColor(customHex) : null;
  memoryAccent = {
    preset,
    customHex: norm ?? memoryAccent?.customHex ?? '#38bdf8',
  };
  try {
    window.localStorage.setItem(ACCENT_STORAGE_KEY, preset);
    if (norm) {
      window.localStorage.setItem(CUSTOM_ACCENT_HEX_STORAGE_KEY, norm);
    }
  } catch {
    // ignore storage errors; in-memory preference still applies
  }
  apply(readPreference());
  window.dispatchEvent(new Event(THEME_CHANGED_EVENT));
}

export function useAccentTheme(): [{ preset: AccentPresetId; customHex: string }, (preset: AccentPresetId, customHex?: string) => void] {
  const [accent, setAccent] = useState(readAccent);
  useEffect(() => {
    const sync = () => setAccent(readAccent());
    window.addEventListener(THEME_CHANGED_EVENT, sync);
    return () => window.removeEventListener(THEME_CHANGED_EVENT, sync);
  }, []);
  return [accent, setAccentTheme];
}

/** The current preference, updated when it changes anywhere (switcher, other tab, OS for "system"). */
export function useThemePreference(): [ThemePreference, (preference: ThemePreference) => void] {
  const [preference, setPreference] = useState<ThemePreference>(readPreference);
  useEffect(() => {
    const sync = () => setPreference(readPreference());
    window.addEventListener(THEME_CHANGED_EVENT, sync);
    return () => window.removeEventListener(THEME_CHANGED_EVENT, sync);
  }, []);
  return [preference, setThemePreference];
}

/** The applied token set ("dark" | "light" | "contrast"); re-renders when it changes, e.g. to redraw a canvas. */
export function useAppliedTheme(): string {
  const read = () => document.documentElement.dataset.theme ?? 'dark';
  const [theme, setTheme] = useState(read);
  useEffect(() => {
    const sync = () => setTheme(read());
    window.addEventListener(THEME_CHANGED_EVENT, sync);
    return () => window.removeEventListener(THEME_CHANGED_EVENT, sync);
  }, []);
  return theme;
}

/** Reads a token's current value (for canvas drawing, which cannot use var()). */
export const cssVar = (name: string, fallback = ''): string =>
  getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;

/** "#rrggbb" + alpha as rgba(), for canvas fills derived from a token. */
export function withAlpha(color: string, alpha: number): string {
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(color.trim());
  return m ? `rgba(${Number.parseInt(m[1], 16)}, ${Number.parseInt(m[2], 16)}, ${Number.parseInt(m[3], 16)}, ${alpha})` : color;
}
