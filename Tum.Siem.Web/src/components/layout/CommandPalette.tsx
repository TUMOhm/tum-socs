// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Command, RefreshCw, Search, ArrowRight, X } from 'lucide-react';
import type { ActiveTab } from './Sidebar';
import type { UserProfile } from '../../types/auth';
import { translations, type Language } from '../../i18n/translations';
import { canAccessTab } from '../../utils/permissions';

interface CommandItem {
  id: string;
  label: string;
  sublabel: string;
  keywords: string;
  shortcut?: string;
  action: () => void;
}

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  onSelectTab: (tab: ActiveTab) => void;
  onTriggerScan: () => void;
  user: UserProfile | null;
  lang: Language;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  isOpen,
  onClose,
  onSelectTab,
  onTriggerScan,
  user,
  lang,
}) => {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const t = translations[lang];
  const isTh = lang === 'th';

  useEffect(() => {
    if (!isOpen) return;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const timer = setTimeout(() => inputRef.current?.focus(), 10);
    return () => {
      clearTimeout(timer);
      previousFocus?.focus?.();
    };
  }, [isOpen]);

  const items = useMemo<CommandItem[]>(() => {
    const routes: { id: ActiveTab; label: string; keywords: string }[] = [
      { id: 'radar', label: t.navRadar, keywords: 'radar dashboard hud live threat' },
      { id: 'hunting', label: t.navHunting, keywords: 'hunt threat hunting autonomous' },
      { id: 'explorer', label: t.navExplorer, keywords: 'logs explorer search query worm' },
      { id: 'graph', label: t.navGraph, keywords: 'attack graph correlation nodes' },
      { id: 'mitre', label: t.navMitre, keywords: 'mitre att&ck matrix tactics' },
      { id: 'incidents', label: t.navIncidents, keywords: 'incidents cases triage' },
      { id: 'rules', label: t.navRules, keywords: 'sigma rules backtest detection' },
      { id: 'decoders', label: t.navDecoders, keywords: 'decoders parser log' },
      { id: 'posture', label: t.navPosture, keywords: 'cve kev sca posture vulnerability' },
      { id: 'agents', label: t.navAgents, keywords: 'agents endpoint enrollment' },
      { id: 'fim', label: t.navFim, keywords: 'fim file integrity sha256' },
      { id: 'ot', label: t.navOt, keywords: 'ot drift plc ics scada' },
      { id: 'ai', label: t.navAi, keywords: 'ai analyzer containment llm' },
      { id: 'compliance', label: t.navCompliance, keywords: 'compliance pdpa cca26 worm report' },
      { id: 'audit', label: t.navAudit, keywords: 'audit web trail' },
      { id: 'deployment', label: t.navDeployment, keywords: 'deployment scale governor nodes' },
      { id: 'integrations', label: t.navIntegrations, keywords: 'cloud docker integrations' },
      { id: 'settings', label: t.navSettings, keywords: 'settings theme calendar timezone oidc users' },
    ];

    const navCommands: CommandItem[] = routes
      .filter((r) => canAccessTab(user, r.id))
      .map((r) => ({
        id: `nav:${r.id}`,
        label: r.label,
        sublabel: isTh ? 'เปิดหน้า' : 'Navigate to view',
        keywords: `${r.label} ${r.keywords}`.toLowerCase(),
        action: () => {
          onSelectTab(r.id);
          onClose();
        },
      }));

    navCommands.push({
      id: 'action:scan',
      label: t.btnScan,
      sublabel: isTh ? 'คำสั่งปฏิบัติการ' : 'Quick action',
      keywords: 'scan verify worm integrity system',
      action: () => {
        onTriggerScan();
        onClose();
      },
    });

    return navCommands;
  }, [isTh, onClose, onSelectTab, onTriggerScan, t, user]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter((item) => item.keywords.includes(q) || item.label.toLowerCase().includes(q));
  }, [items, query]);

  const safeActiveIndex = filtered.length > 0 ? Math.min(activeIndex, filtered.length - 1) : 0;

  useEffect(() => {
    if (!isOpen) return;
    itemRefs.current[safeActiveIndex]?.scrollIntoView({ block: 'nearest' });
  }, [isOpen, safeActiveIndex]);

  if (!isOpen) return null;

  const handleClose = () => {
    setQuery('');
    setActiveIndex(0);
    onClose();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      handleClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((prev) => (filtered.length > 0 ? (prev + 1) % filtered.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((prev) => (filtered.length > 0 ? (prev - 1 + filtered.length) % filtered.length : 0));
    } else if (e.key === 'Enter' && e.target === inputRef.current && filtered[safeActiveIndex]) {
      e.preventDefault();
      filtered[safeActiveIndex].action();
      setQuery('');
      setActiveIndex(0);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={isTh ? 'ค้นหาคำสั่งและหน้าจอ (Ctrl+K)' : 'Command Palette'}
      className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-4 bg-[var(--overlay-scrim)]"
      onKeyDown={handleKeyDown}
    >
      <button
        type="button"
        aria-label={isTh ? 'ปิด' : 'Close'}
        tabIndex={-1}
        className="fixed inset-0 w-full h-full bg-transparent border-0 p-0 cursor-default"
        onClick={handleClose}
      />
      <div
        className="relative w-full max-w-lg bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[4px] shadow-2xl overflow-hidden"
      >
        <div className="flex items-center gap-2.5 px-3.5 py-2.5 border-b border-[var(--border-hairline)] bg-[var(--bg-well)]">
          <Search className="w-4 h-4 text-[var(--ink-muted)] shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder={isTh ? 'พิมพ์ชื่อหน้า, WORM, Sigma, OT, หรือคำสั่ง...' : 'Jump to view, WORM, Sigma, OT, or action...'}
            className="flex-1 bg-transparent text-xs text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)] focus:outline-none"
          />
          <button
            type="button"
            onClick={handleClose}
            aria-label="Close"
            className="p-1 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="max-h-72 overflow-y-auto divide-y divide-[var(--border-hairline)]">
          {filtered.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs text-[var(--ink-muted)]">
              {isTh ? 'ไม่พบหน้าที่ตรงกับคำค้นหา' : 'No matching views or commands'}
            </div>
          ) : (
            filtered.map((item, idx) => {
              const active = idx === safeActiveIndex;
              return (
                <button
                  ref={(el) => {
                    itemRefs.current[idx] = el;
                  }}
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={item.action}
                  className={`w-full px-3.5 py-2.5 text-left flex items-center justify-between gap-3 transition-colors cursor-pointer ${
                    active ? 'bg-[var(--bg-elevated)]' : 'hover:bg-[var(--bg-well)]'
                  }`}
                >
                  <div className="min-w-0 flex items-center gap-2.5">
                    {item.id.startsWith('action:') ? (
                      <RefreshCw className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
                    ) : (
                      <Command className="w-3.5 h-3.5 text-[var(--ink-muted)] shrink-0" />
                    )}
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-[var(--ink-primary)] truncate">{item.label}</div>
                      <div className="text-[10px] text-[var(--ink-muted)]">{item.sublabel}</div>
                    </div>
                  </div>
                  <ArrowRight className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-[var(--accent-dispatch)]' : 'text-[var(--ink-muted)]'}`} />
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
