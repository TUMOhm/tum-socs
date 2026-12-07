// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Pure navigation rules for the desktop shell (no Electron imports, so they can be unit-tested with `node --test`).
// The renderer shows attacker-influenced text (log payloads, rule YAML), so a renderer-side injection must not be able
// to navigate the privileged window to another origin or open arbitrary windows.

/** Origin of a URL, or null when it can't be parsed. `file:` URLs all map to the single origin "file://". */
function originOf(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'file:' ? 'file://' : parsed.origin;
  } catch {
    return null;
  }
}

/** The network origins the console itself is served from: the Vite dev server and the SIEM backend. */
function allowedOrigins(devUrl, backendUrl) {
  return new Set([originOf(devUrl), originOf(backendUrl)].filter(Boolean));
}

/**
 * In-window navigation is allowed only within the console's own network origins, or to the packaged console entry
 * file itself (any query/fragment). Every `file:` URL shares one origin, so file URLs are compared by path: another
 * local HTML file must never load with the preload bridge.
 */
function isNavigationAllowed(url, origins, packagedEntryUrl = null) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }

  if (parsed.protocol === 'file:') {
    if (!packagedEntryUrl) {
      return false;
    }
    const entry = new URL(packagedEntryUrl);
    return parsed.host === entry.host && parsed.pathname === entry.pathname;
  }

  return origins.has(parsed.origin);
}

/** window.open: never a new Electron window; only https links may be handed to the system browser. */
function windowOpenDecision(url) {
  try {
    return new URL(url).protocol === 'https:' ? 'external' : 'deny';
  } catch {
    return 'deny';
  }
}

/**
 * What the window loads, in order. The console's API calls are root-relative (`/api/...`), so they only reach the
 * server when the page itself comes from the server's origin: a packaged build loads the backend first and falls back
 * to the bundled file only when the server is unreachable (an offline shell whose API calls cannot succeed anyway).
 */
function loadOrder({ packagedEntryPath, devUrl, backendUrl }) {
  return packagedEntryPath
    ? [{ kind: 'url', target: backendUrl }, { kind: 'file', target: packagedEntryPath }]
    : [{ kind: 'url', target: devUrl }, { kind: 'url', target: backendUrl }];
}

module.exports = { originOf, allowedOrigins, isNavigationAllowed, windowOpenDecision, loadOrder };
