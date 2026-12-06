// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useState, useCallback } from 'react';
import { ArrowLeft, ArrowRight, Compass, X, Check } from 'lucide-react';
import type { ActiveTab } from '../layout/Sidebar';
import type { UserProfile } from '../../types/auth';
import type { Language } from '../../i18n/translations';
import { canAccessTab } from '../../utils/permissions';

export const TOUR_STORAGE_KEY = 'tum_siem_tour_completed_v1';

interface TourStep {
  id: string;
  tab: ActiveTab;
  targetSelector: string;
  titleTh: string;
  titleEn: string;
  bodyTh: string;
  bodyEn: string;
  tipTh?: string;
  tipEn?: string;
}

const TOUR_STEPS: TourStep[] = [
  {
    id: 'metrics',
    tab: 'radar',
    targetSelector: '[data-tour="metric-strip"]',
    titleTh: 'แถบตัวชี้วัดหลักของระบบ (Telemetry Strip)',
    titleEn: 'Core Telemetry Strip',
    bodyTh:
      'แสดงภาพรวมการทำงานจริงแบบเรียลไทม์: ปริมาณ Log ที่นำเข้าและอัตรา EPS, จำนวนภัยคุกคามระดับ Critical/High, จำนวนกฎตรวจจับที่ทำงานอยู่ และจำนวนข้อมูลส่วนบุคคล (PII) ที่ถูกปิดบังตาม PDPA',
    bodyEn:
      'Displays live operational counters: total ingested events and EPS rate, critical/high threat alerts, active detection rules, and PII fields masked for PDPA compliance.',
  },
  {
    id: 'live-feed',
    tab: 'radar',
    targetSelector: '[data-tour="live-feed"]',
    titleTh: 'กระแสเหตุการณ์ความมั่นคงสด (Live Telemetry Feed)',
    titleEn: 'Live Security Telemetry Feed',
    bodyTh:
      'คลิกที่แถวเหตุการณ์ใดก็ได้เพื่อคลี่ดูรายละเอียดเชิงนิติวิทยาศาสตร์ (Forensic Drawer) รวมถึง Payload หลังตัดกำบัง PII และรหัสแฮช SHA-256 ในสายโซ่ WORM สามารถกรองดูเฉพาะภัยคุกคามหรือรายการที่มี PDPA ได้',
    bodyEn:
      'Click any row to expand inline forensic details including sanitized payload and SHA-256 WORM chain hash. Filter between all events, threats, or PDPA-masked records.',
  },
  {
    id: 'tools',
    tab: 'radar',
    targetSelector: '[data-tour="header-tools"]',
    titleTh: 'เครื่องมือปฏิบัติการ & สแกนระบบ',
    titleEn: 'Operator Tools & System Scan',
    bodyTh:
      'เปิดเมนูนี้เพื่อส่งออกรายงานพยานหลักฐานและเริ่มทัวร์แนะนำ บนเครื่องทดสอบที่เปิด Siem:EnableDemoTools จะมีเครื่องมือจำลองการโจมตี ชุดข้อมูลตัวอย่าง และ Cyber Range เพิ่มขึ้นมา',
    bodyEn:
      'Use this menu to export legal audit evidence and start this tour. Test nodes with Siem:EnableDemoTools also get the attack simulator, sample datasets and Cyber Range here.',
    tipTh: 'เคล็ดลับ: ลองกด "จำลองการโจมตี" แล้วสังเกตค่า Risk Score และกราฟที่อัปเดตทันที',
    tipEn: 'Tip: Trigger a test payload in the simulator to see the Risk Score and live feed update immediately.',
  },
  {
    id: 'explorer',
    tab: 'explorer',
    targetSelector: '[data-tour="log-search"]',
    titleTh: 'สืบค้น Log พยานหลักฐาน (Event Query Explorer)',
    titleEn: 'Forensic Event Query Explorer',
    bodyTh:
      'ค้นหาเหตุการณ์ย้อนหลังด้วยไวยากรณ์ query เช่น Severity=Critical, PayloadSanitized LIKE %UNION%, หรือ PiiRedactedCount > 0 พร้อมคลิกแถวเพื่อตรวจและคัดลอกค่า SHA-256 WORM Hash',
    bodyEn:
      'Query historical records using structured syntax such as Severity=Critical, PayloadSanitized LIKE %UNION%, or PiiRedactedCount > 0, and copy verified SHA-256 WORM hashes.',
  },
  {
    id: 'graph',
    tab: 'graph',
    targetSelector: '[data-tour="attack-graph"]',
    titleTh: 'กราฟวิเคราะห์ความสัมพันธ์การโจมตี (Attack Graph)',
    titleEn: 'Correlated Attack Graph',
    bodyTh:
      'แสดงความเชื่อมโยงระหว่าง IP ต้นทาง, เทคนิค MITRE ATT&CK และเป้าหมายที่ถูกโจมตี สามารถคลิกที่แต่ละ Node เพื่อตรวจสอบคะแนนความเสี่ยงและประเภททรัพยากรได้โดยตรง',
    bodyEn:
      'Visualizes relationships between source IPs, MITRE ATT&CK techniques, and target assets. Click any node to inspect its risk score and classification.',
  },
  {
    id: 'rules',
    tab: 'rules',
    targetSelector: '[data-tour="rules-workspace"]',
    titleTh: 'จัดการกฎตรวจจับภัยคุกคาม & อัปโหลดไฟล์กฎ',
    titleEn: 'Detection Rules & Multi-Format File Import',
    bodyTh:
      'ด้านซ้ายแสดงกฎทั้งหมดที่ทำงานอยู่จริง (ค้นหา กรอง คลี่ดู โหลดมาแก้ไข หรือลบได้ทันที) ด้านขวาสามารถเขียนแก้ใน YAML Editor หรือสลับไปแท็บ "อัปโหลดไฟล์กฎ" เพื่อนำเข้าไฟล์ .yml, .yaml, .json และ .zip แบบ Hot-Reload',
    bodyEn:
      'Browse, filter, inspect, edit, or delete active rules on the left. On the right, author rules in the YAML editor or switch to File Import to batch-upload .yml, .yaml, .json, or .zip packs.',
  },
  {
    id: 'compliance',
    tab: 'compliance',
    targetSelector: '[data-tour="compliance-summary"]',
    titleTh: 'พยานหลักฐานดิจิทัล ม.26 & PDPA',
    titleEn: 'Legal Custody & Compliance Audit',
    bodyTh:
      'ตรวจสอบสถานะความสมบูรณ์ของสายโซ่ Merkle Root, ระยะเวลาจัดเก็บ WORM 90 วันตาม พ.ร.บ.คอมพิวเตอร์ฯ ม.26, สถานะ NTP และกดปุ่ม "ส่งออกหลักฐาน (JSON)" เพื่อดาวน์โหลดรายงานตรวจสอบ',
    bodyEn:
      'Verify Merkle Root integrity, 90-day WORM retention under Thai CCA Sec. 26, NTP synchronization status, and export structured compliance evidence as JSON.',
  },
];

interface TargetRect {
  top: number;
  left: number;
  width: number;
  height: number;
}

interface GuidedTourProps {
  isOpen: boolean;
  onClose: () => void;
  activeTab: ActiveTab;
  onNavigateTab: (tab: ActiveTab) => void;
  user?: UserProfile | null;
  lang: Language;
}

export const GuidedTour: React.FC<GuidedTourProps> = ({
  isOpen,
  onClose,
  activeTab,
  onNavigateTab,
  user = null,
  lang,
}) => {
  const [stepIndex, setStepIndex] = useState<number>(0);
  const [targetRect, setTargetRect] = useState<TargetRect | null>(null);
  const [viewport, setViewport] = useState<{ w: number; h: number }>({
    w: typeof window !== 'undefined' ? window.innerWidth : 1280,
    h: typeof window !== 'undefined' ? window.innerHeight : 800,
  });

  const allowedSteps = TOUR_STEPS.filter((s) => canAccessTab(user, s.tab));
  const effectiveSteps = allowedSteps.length > 0 ? allowedSteps : TOUR_STEPS.slice(0, 1);
  const safeIndex = Math.min(stepIndex, effectiveSteps.length - 1);
  const step = effectiveSteps[safeIndex] ?? effectiveSteps[0];
  const isFirst = safeIndex === 0;
  const isLast = safeIndex === effectiveSteps.length - 1;

  const finishTour = useCallback(() => {
    localStorage.setItem(TOUR_STORAGE_KEY, '1');
    setStepIndex(0);
    onClose();
  }, [onClose]);

  // Navigate to the step's tab automatically
  useEffect(() => {
    if (!isOpen) return;
    if (activeTab !== step.tab) {
      onNavigateTab(step.tab);
    }
  }, [isOpen, step.tab, activeTab, onNavigateTab]);

  // Locate and measure the target element whenever step/tab/viewport changes
  useEffect(() => {
    if (!isOpen) return;

    let cancelled = false;
    let retryCount = 0;

    const measure = () => {
      if (cancelled) return;
      setViewport({ w: window.innerWidth, h: window.innerHeight });

      const el = document.querySelector(step.targetSelector);
      if (!el) {
        setTargetRect(null);
        if (retryCount < 10) {
          retryCount++;
          setTimeout(measure, 80);
        }
        return;
      }

      const rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) {
        setTargetRect(null);
        return;
      }

      setTargetRect({
        top: rect.top,
        left: rect.left,
        width: rect.width,
        height: rect.height,
      });
    };

    const scrollAndMeasure = () => {
      const el = document.querySelector(step.targetSelector);
      if (el) {
        el.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' });
      }
      setTimeout(measure, 140);
    };

    const initTimer = setTimeout(scrollAndMeasure, 90);
    window.addEventListener('resize', measure);
    window.addEventListener('scroll', measure, true);

    return () => {
      cancelled = true;
      clearTimeout(initTimer);
      window.removeEventListener('resize', measure);
      window.removeEventListener('scroll', measure, true);
    };
  }, [isOpen, stepIndex, step.targetSelector, activeTab]);

  // Keyboard navigation
  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        finishTour();
      } else if (e.key === 'ArrowRight') {
        if (isLast) finishTour();
        else setStepIndex((prev) => Math.min(effectiveSteps.length - 1, prev + 1));
      } else if (e.key === 'ArrowLeft') {
        setStepIndex((prev) => Math.max(0, prev - 1));
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, isLast, finishTour, effectiveSteps.length]);

  if (!isOpen) return null;

  const isMobile = viewport.w < 640;
  const pad = 6;
  const highlightStyle: React.CSSProperties | undefined = targetRect
    ? {
        top: Math.max(4, targetRect.top - pad),
        left: Math.max(4, targetRect.left - pad),
        width: Math.min(viewport.w - 8, targetRect.width + pad * 2),
        height: Math.min(viewport.h - 8, targetRect.height + pad * 2),
      }
    : undefined;

  // Compute desktop popover coordinates safely clamped inside viewport
  const cardWidth = Math.min(390, viewport.w - 24);
  const estimatedCardHeight = 250;
  let desktopCardStyle: React.CSSProperties = {
    top: Math.max(72, (viewport.h - estimatedCardHeight) / 2),
    left: Math.max(12, (viewport.w - cardWidth) / 2),
    width: cardWidth,
  };

  if (!isMobile && targetRect) {
    const spaceBelow = viewport.h - (targetRect.top + targetRect.height);
    const placeBelow = spaceBelow >= estimatedCardHeight + 24 || targetRect.top < estimatedCardHeight + 24;
    const rawTop = placeBelow
      ? targetRect.top + targetRect.height + 14
      : targetRect.top - estimatedCardHeight - 14;
    const clampedTop = Math.min(
      Math.max(16, rawTop),
      Math.max(16, viewport.h - estimatedCardHeight - 16)
    );
    const rawLeft = targetRect.left + targetRect.width / 2 - cardWidth / 2;
    const clampedLeft = Math.min(Math.max(16, rawLeft), viewport.w - cardWidth - 16);

    desktopCardStyle = {
      top: clampedTop,
      left: clampedLeft,
      width: cardWidth,
    };
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={lang === 'th' ? 'ทัวร์แนะนำการใช้งานระบบ' : 'Interactive guided tour'}
      className="fixed inset-0 z-[70]"
    >
      {/* Dim backdrop (when no spotlight box, solid scrim; when spotlight exists, huge box-shadow scrim cuts out target) */}
      {highlightStyle ? (
        <div
          className="fixed rounded-[4px] border-2 border-[var(--accent-dispatch)] pointer-events-none transition-all duration-200"
          style={{
            ...highlightStyle,
            boxShadow: '0 0 0 9999px var(--overlay-scrim)',
          }}
        />
      ) : (
        <div className="fixed inset-0 bg-black/75" />
      )}

      {/* Click-outside scrim layer to avoid accidental clicks on background */}
      <button
        type="button"
        aria-label="Close guided tour"
        tabIndex={-1}
        onClick={finishTour}
        className="fixed inset-0 cursor-default"
      />

      {/* Tour Card */}
      <div
        style={isMobile ? undefined : desktopCardStyle}
        className={
          isMobile
            ? 'fixed left-3 right-3 bottom-16 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[4px] shadow-2xl overflow-hidden z-[75]'
            : 'fixed bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[4px] shadow-2xl overflow-hidden z-[75] transition-all duration-200'
        }
      >
        {/* Header */}
        <div className="px-4 py-3 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <Compass className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <span className="font-tabular text-[11px] font-semibold text-[var(--accent-dispatch)] uppercase tracking-wider">
              {lang === 'th' ? 'พาทัวร์การใช้งาน' : 'Guided Tour'} · {safeIndex + 1}/{effectiveSteps.length}
            </span>
          </div>
          <button
            type="button"
            onClick={finishTour}
            aria-label={lang === 'th' ? 'ปิดทัวร์' : 'Close tour'}
            className="p-1 text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-4 space-y-2.5">
          <h3 className="text-sm font-semibold text-[var(--ink-primary)] leading-snug">
            {lang === 'th' ? step.titleTh : step.titleEn}
          </h3>
          <p className="text-xs text-[var(--ink-secondary)] leading-relaxed">
            {lang === 'th' ? step.bodyTh : step.bodyEn}
          </p>
          {(step.tipTh || step.tipEn) && (
            <div className="px-3 py-2 rounded-[3px] bg-[var(--accent-dispatch-tint)] border border-[var(--accent-dispatch-border)] text-[11px] text-[var(--ink-primary)] leading-relaxed">
              {lang === 'th' ? step.tipTh : step.tipEn}
            </div>
          )}

          {/* Progress Dots */}
          <div className="flex items-center gap-1.5 pt-1">
            {effectiveSteps.map((s, idx) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setStepIndex(idx)}
                aria-label={`Step ${idx + 1}`}
                className={`h-1.5 rounded-full transition-all cursor-pointer ${
                  idx === safeIndex
                    ? 'w-5 bg-[var(--accent-dispatch)]'
                    : idx < safeIndex
                    ? 'w-2 bg-[var(--ink-secondary)]'
                    : 'w-2 bg-[var(--border-strong)]'
                }`}
              />
            ))}
          </div>
        </div>

        {/* Footer Controls */}
        <div className="px-4 py-3 bg-[var(--bg-rail)] border-t border-[var(--border-hairline)] flex items-center justify-between gap-2">
          <button
            type="button"
            onClick={finishTour}
            className="text-xs text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
          >
            {lang === 'th' ? 'ข้ามทัวร์' : 'Skip'}
          </button>

          <div className="flex items-center gap-2">
            {!isFirst && (
              <button
                type="button"
                onClick={() => setStepIndex((prev) => Math.max(0, prev - 1))}
                className="px-3 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] text-xs font-medium inline-flex items-center gap-1 cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>{lang === 'th' ? 'ย้อนกลับ' : 'Back'}</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => {
                if (isLast) finishTour();
                else setStepIndex((prev) => Math.min(effectiveSteps.length - 1, prev + 1));
              }}
              className="px-3.5 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] text-xs font-semibold inline-flex items-center gap-1 cursor-pointer"
            >
              <span>
                {isLast
                  ? lang === 'th'
                    ? 'เริ่มใช้งาน'
                    : 'Finish'
                  : lang === 'th'
                  ? 'ถัดไป'
                  : 'Next'}
              </span>
              {isLast ? <Check className="w-3.5 h-3.5" /> : <ArrowRight className="w-3.5 h-3.5" />}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
