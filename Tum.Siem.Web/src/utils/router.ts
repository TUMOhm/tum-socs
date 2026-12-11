// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { ActiveTab } from '../components/layout/Sidebar';

export const TAB_ROUTES: Record<ActiveTab, string> = {
  radar: '/radar',
  hunting: '/hunting',
  explorer: '/explorer',
  graph: '/graph',
  mitre: '/mitre',
  incidents: '/incidents',
  rules: '/rules',
  decoders: '/decoders',
  decoderStudio: '/decoder-studio',
  posture: '/posture',
  agents: '/agents',
  fim: '/fim',
  ot: '/ot',
  ai: '/ai',
  compliance: '/compliance',
  audit: '/audit',
  deployment: '/deployment',
  integrations: '/integrations',
  settings: '/settings',
};

const ROUTE_TO_TAB: Record<string, ActiveTab> = {
  '/': 'radar',
  '/radar': 'radar',
  '/hunting': 'hunting',
  '/explorer': 'explorer',
  '/graph': 'graph',
  '/mitre': 'mitre',
  '/incidents': 'incidents',
  '/rules': 'rules',
  '/decoders': 'decoders',
  '/decoder-studio': 'decoderStudio',
  '/posture': 'posture',
  '/agents': 'agents',
  '/fim': 'fim',
  '/ot': 'ot',
  '/ai': 'ai',
  '/compliance': 'compliance',
  '/audit': 'audit',
  '/deployment': 'deployment',
  '/integrations': 'integrations',
  '/settings': 'settings',
};

function stripTrailingSlashes(path: string): string {
  let end = path.length;
  while (end > 0 && path[end - 1] === '/') {
    end -= 1;
  }
  return path.slice(0, end);
}

export function parseTabFromPath(pathname: string): ActiveTab {
  const normalized = stripTrailingSlashes(pathname).toLowerCase() || '/';
  return ROUTE_TO_TAB[normalized] ?? 'radar';
}

export function getInitialTab(): ActiveTab {
  if (typeof window === 'undefined') return 'radar';
  return parseTabFromPath(window.location.pathname);
}

export function navigateToTab(tab: ActiveTab, options?: { replace?: boolean }): void {
  if (typeof window === 'undefined') return;
  const targetPath = TAB_ROUTES[tab];
  const currentPath = stripTrailingSlashes(window.location.pathname) || '/';
  if (currentPath === targetPath) return;

  if (options?.replace) {
    window.history.replaceState({ tab }, '', targetPath);
  } else {
    window.history.pushState({ tab }, '', targetPath);
  }
}

export function getQueryParam(key: string): string | null {
  if (typeof window === 'undefined') return null;
  return new URLSearchParams(window.location.search).get(key);
}

export function setQueryParam(key: string, value: string | null): void {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  if (value === null || value === '') {
    url.searchParams.delete(key);
  } else {
    url.searchParams.set(key, value);
  }
  const nextUrl = `${url.pathname}${url.search}${url.hash}`;
  if (nextUrl !== `${window.location.pathname}${window.location.search}${window.location.hash}`) {
    window.history.replaceState(window.history.state, '', nextUrl);
  }
}
