// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// UI copy lives in locales/<lang>.json. en.json is the key source of truth: every other locale is typed
// against it, so a key missing from th.json fails `tsc -b`, and tests/Tum.Siem.Web.Unit/locales.test.ts fails on extra or empty keys.
// To add a language: add locales/<lang>.json, then add it to Language and to `translations` below.
import en from './locales/en.json' with { type: 'json' };
import th from './locales/th.json' with { type: 'json' };

export type Language = 'th' | 'en';
export type TranslationKey = keyof typeof en;
export type Dictionary = Record<TranslationKey, string>;

export const translations: Record<Language, Dictionary> = { th, en };

/** The dictionary for a language, or for a component that only knows `isTh`. */
export const tr = (lang: Language | boolean): Dictionary => translations[lang === true || lang === 'th' ? 'th' : 'en'];

/** Fills `{name}` placeholders: fmt(tr(lang).fimEvents, { eventsCount: 3 }). Unknown names stay as written. */
export const fmt = (text: string, values: Record<string, unknown>): string =>
  text.replace(/\{(\w+)\}/g, (match, name: string) => (name in values ? String(values[name]) : match));
