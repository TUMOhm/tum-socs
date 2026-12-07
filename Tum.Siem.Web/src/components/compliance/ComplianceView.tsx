// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback, useRef } from 'react';
import { formatTimeOnly, formatTimestamp } from '../../utils/dateFormat';
import {
  AlertTriangle,
  Download,
  ShieldCheck,
  Sliders,
  FlaskConical,
  RefreshCw,
  CheckCircle2,
  Lock,
  Layers,
  XCircle,
} from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import {
  complianceApi,
  type CompliancePolicyState,
  type PdpaTestResult,
  type WormVerifyResult,
  type RedactedEventSummary,
  type UpdateCompliancePolicyPayload,
} from '../../api/complianceApi';
import { PersonaReportPanel } from './PersonaReportPanel';
import {
  waveCApi,
  type MultiFrameworkComplianceResponse,
} from '../../api/waveCApi';
import type { ComplianceAuditSummary } from '../../types/siem';
import type { UserProfile } from '../../types/auth';
import type { Language } from '../../i18n/translations';
import { getQueryParam, setQueryParam } from '../../utils/router';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';

interface ComplianceViewProps {
  user?: UserProfile | null;
  lang?: Language;
}

type ComplianceTab = 'overview' | 'policy' | 'tester' | 'frameworks';

const SAMPLE_PDPA_TEXT =
  'POST /api/kyc/submit customer="Somchai" national_id=1100500123451 card=4532-0150-1234-5671 phone=081-234-5678 email=somchai.k@example.co.th {"password": "MySecretPassword99"}';

export const ComplianceView: React.FC<ComplianceViewProps> = ({ user = null, lang = 'th' }) => {
  const canWriteCompliance = hasPermission(user, PERMISSIONS.COMPLIANCE_WRITE);
  const isTh = lang === 'th';
  const [activeTab, setActiveTab] = useState<ComplianceTab>(() => {
    const q = getQueryParam('section');
    if (q === 'policy' || q === 'tester' || q === 'frameworks') return q;
    return 'overview';
  });

  const [report, setReport] = useState<ComplianceAuditSummary | null>(null);
  const [policy, setPolicy] = useState<CompliancePolicyState | null>(null);
  const [redactedEvents, setRedactedEvents] = useState<RedactedEventSummary[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Policy draft state
  const [draft, setDraft] = useState<UpdateCompliancePolicyPayload>({
    enableAutoPiiMasking: true,
    wormRetentionDays: 90,
    ntpServerHost: 'pool.ntp.org',
    maskThaiNationalId: true,
    maskCreditCard: true,
    maskPhoneNumber: true,
    maskEmailAddress: true,
    maskPassportNumber: true,
    maskBearerToken: true,
    maskSecretsAndPasswords: true,
  });
  const [savingPolicy, setSavingPolicy] = useState<boolean>(false);
  const [policyNotice, setPolicyNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // WORM Verify state
  const [verifyingWorm, setVerifyingWorm] = useState<boolean>(false);
  const [wormVerifyResult, setWormVerifyResult] = useState<WormVerifyResult | null>(null);

  // Live PDPA tester state
  const [testInput, setTestInput] = useState<string>(SAMPLE_PDPA_TEXT);
  const [testingPdpa, setTestingPdpa] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<PdpaTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  // Frameworks state (PCI DSS, GDPR, HIPAA, NIST SP 800-53, SOC 2 TSC)
  const [frameworksReport, setFrameworksReport] = useState<MultiFrameworkComplianceResponse | null>(null);
  const [frameworksLoading, setFrameworksLoading] = useState(false);
  const [frameworksError, setFrameworksError] = useState<string | null>(null);
  const [selectedFrameworkId, setSelectedFrameworkId] = useState<string | null>(null);
  const tabRefs = useRef<Partial<Record<ComplianceTab, HTMLButtonElement | null>>>({});
  const complianceTabs: readonly ComplianceTab[] = ['overview', 'policy', 'tester', 'frameworks'];

  const handleComplianceTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, current: ComplianceTab) => {
    const idx = complianceTabs.indexOf(current);
    if (idx < 0) return;
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % complianceTabs.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + complianceTabs.length) % complianceTabs.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = complianceTabs.length - 1;
    if (nextIdx === null) return;
    e.preventDefault();
    const nextTab = complianceTabs[nextIdx];
    handleTabChange(nextTab);
    tabRefs.current[nextTab]?.focus();
  };

  const loadFrameworks = useCallback(async () => {
    setFrameworksLoading(true);
    setFrameworksError(null);
    try {
      const data = await waveCApi.getComplianceFrameworks();
      setFrameworksReport(data);
      setSelectedFrameworkId((prev) =>
        prev && data.frameworks.some((f) => f.frameworkId === prev)
          ? prev
          : data.frameworks[0]?.frameworkId ?? null
      );
    } catch (err) {
      setFrameworksError(
        err instanceof Error
          ? err.message
          : isTh
          ? 'ไม่สามารถโหลดรายงานมาตรฐานสากลได้'
          : 'Unable to load multi-framework compliance report'
      );
    } finally {
      setFrameworksLoading(false);
    }
  }, [isTh]);

  useEffect(() => {
    if (activeTab !== 'frameworks') return;
    const timer = window.setTimeout(() => {
      void loadFrameworks();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [activeTab, loadFrameworks]);

  const handleTabChange = (tab: ComplianceTab) => {
    setActiveTab(tab);
    setQueryParam('section', tab === 'overview' ? null : tab);
  };

  const syncDraftFromPolicy = (p: CompliancePolicyState) => {
    const ruleMap = new Map(p.pdpaRules.map((r) => [r.key, r.enabled]));
    setDraft({
      enableAutoPiiMasking: p.enableAutoPiiMasking,
      wormRetentionDays: p.wormRetentionDays,
      ntpServerHost: p.ntpServerHost,
      maskThaiNationalId: ruleMap.get('maskThaiNationalId') ?? true,
      maskCreditCard: ruleMap.get('maskCreditCard') ?? true,
      maskPhoneNumber: ruleMap.get('maskPhoneNumber') ?? true,
      maskEmailAddress: ruleMap.get('maskEmailAddress') ?? true,
      maskPassportNumber: ruleMap.get('maskPassportNumber') ?? true,
      maskBearerToken: ruleMap.get('maskBearerToken') ?? true,
      maskSecretsAndPasswords: ruleMap.get('maskSecretsAndPasswords') ?? true,
    });
  };

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [repRes, polRes, evRes] = await Promise.allSettled([
        siemApi.getComplianceReport(),
        complianceApi.getPolicy(),
        complianceApi.getRedactedEvents(25),
      ]);

      const errs: string[] = [];
      if (repRes.status === 'fulfilled') setReport(repRes.value);
      else errs.push(repRes.reason instanceof Error ? repRes.reason.message : 'Compliance report unavailable');

      if (polRes.status === 'fulfilled') {
        setPolicy(polRes.value);
        syncDraftFromPolicy(polRes.value);
      } else {
        errs.push(polRes.reason instanceof Error ? polRes.reason.message : 'Compliance policy unavailable');
      }

      if (evRes.status === 'fulfilled') setRedactedEvents(evRes.value);

      setError(errs.length > 0 ? errs.join(' | ') : null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadAll();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadAll]);

  const downloadAuditCertificate = () => {
    if (!report) return;
    const bundle = {
      complianceReport: report,
      activePolicy: policy,
      exportedAtUtc: new Date().toISOString(),
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `TUM-LEGAL-COMPLIANCE-AUDIT-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleVerifyWorm = async () => {
    setVerifyingWorm(true);
    try {
      const res = await complianceApi.verifyWorm();
      setWormVerifyResult(res);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'WORM verification failed');
    } finally {
      setVerifyingWorm(false);
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingPolicy(true);
    setPolicyNotice(null);
    try {
      const updated = await complianceApi.updatePolicy(draft);
      setPolicy(updated);
      syncDraftFromPolicy(updated);
      setPolicyNotice({
        type: 'success',
        text: isTh
          ? 'บันทึกนโยบาย PDPA และ พ.ร.บ.คอมพิวเตอร์ฯ ม.26 เรียบร้อยแล้ว (มีผลทันทีกับ Log ใหม่ทั้งหมด)'
          : 'Saved PDPA and Thai CCA Sec 26 retention policy (takes effect immediately for new logs).',
      });
      await loadAll();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to save policy';
      setPolicyNotice({
        type: 'error',
        text: msg.includes('403')
          ? isTh
            ? 'ต้องใช้สิทธิ์ Administrator เพื่อแก้ไขนโยบาย PDPA / ม.26'
            : 'Administrator permission required to modify PDPA / Sec 26 policy.'
          : isTh
          ? `ไม่สามารถบันทึกนโยบายได้: ${msg}`
          : `Failed to save policy: ${msg}`,
      });
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleRunPdpaTest = async () => {
    if (!testInput.trim()) return;
    setTestingPdpa(true);
    setTestError(null);
    try {
      const res = await complianceApi.testPdpa(testInput);
      setTestResult(res);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'PDPA test failed');
    } finally {
      setTestingPdpa(false);
    }
  };

  const enabledPdpaCount = policy?.pdpaRules.filter((r) => r.enabled).length ?? 0;
  const totalPdpaCount = policy?.pdpaRules.length ?? 7;

  const statusStamp = (value: boolean | undefined, okText: string, failText: string) => {
    if (!report) return { label: 'UNAVAILABLE', cls: '' };
    return value
      ? { label: okText, cls: 'stamp-verified' }
      : { label: failText, cls: 'stamp-critical' };
  };

  const pdpaMaskingActive = policy ? policy.enableAutoPiiMasking && enabledPdpaCount > 0 : report?.thaiPdpaCompliant;

  const standards = [
    {
      name: isTh
        ? 'พ.ร.บ.ว่าด้วยการกระทำความผิดเกี่ยวกับคอมพิวเตอร์ พ.ศ. 2560 (มาตรา 26)'
        : 'Thai Computer Crime Act B.E. 2560 (Section 26)',
      detail: isTh
        ? 'จัดเก็บข้อมูลจราจรทางคอมพิวเตอร์ไม่น้อยกว่า 90 วัน ในรูปแบบ WORM พร้อมสายโซ่แฮช SHA-256 (กลไกควบคุมทางเทคนิค)'
        : '90-day append-only WORM ledger with SHA-256 Merkle chain verification (technical audit controls)',
      badge: statusStamp(report?.computerCrimeActSec26Compliant, 'VERIFIED', 'UNVERIFIED CHAIN'),
      evidence: policy
        ? `${policy.storedEventsSampled.toLocaleString()} stored events | Retention ${policy.wormRetentionDays} ${isTh ? 'วัน' : 'days'}`
        : report
        ? `${report.totalAuditedEvents.toLocaleString()} audited events`
        : 'Telemetry unavailable',
    },
    {
      name: isTh
        ? 'พ.ร.บ.คุ้มครองข้อมูลส่วนบุคคล พ.ศ. 2562 (PDPA B.E. 2562)'
        : 'Thailand Personal Data Protection Act (PDPA B.E. 2562)',
      detail: isTh
        ? 'ตัดกำบังข้อมูลส่วนบุคคลอัตโนมัติ (บัตรประชาชน Modulo-11, บัตรเครดิต Luhn, มือถือ, อีเมล, พาสปอร์ต, JWT/Secrets) ก่อนบันทึกลงดิสก์'
        : 'Automatic pre-storage PII redaction (Modulo-11 Thai National ID, Luhn PAN, phone, email, passport, JWT/secrets)',
      badge: policy
        ? pdpaMaskingActive
          ? { label: `ACTIVE (${enabledPdpaCount}/${totalPdpaCount})`, cls: 'stamp-verified' }
          : { label: 'MASKING DISABLED', cls: 'stamp-critical' }
        : statusStamp(report?.thaiPdpaCompliant, 'ACTIVE', 'NON-COMPLIANT'),
      evidence: policy
        ? isTh
          ? `ปิดบังแล้ว ${policy.redactedElementsTotal.toLocaleString()} รายการ ใน ${policy.redactedEventsCount.toLocaleString()} เหตุการณ์`
          : `${policy.redactedElementsTotal.toLocaleString()} elements redacted across ${policy.redactedEventsCount.toLocaleString()} events`
        : report
        ? `${report.totalPiiRedactedElements.toLocaleString()} PII elements redacted`
        : 'Telemetry unavailable',
    },
    {
      name: 'ISO/IEC 27001:2022 Control A.12.4 (Logging & Monitoring)',
      detail: isTh
        ? 'บันทึกเหตุการณ์แบบตรวจสอบการแก้ไขได้ พร้อมสถานะการเทียบเวลา NTP ตามจริง (ยังไม่ผ่านการรับรองจาก External Audit Lab)'
        : 'Tamper-evident event logging with configured NTP reference-host metadata (not externally certified by an accredited audit body)',
      badge: statusStamp(report?.iso27001Compliant, 'CERTIFIED', 'SELF-ASSESSED'),
      evidence: report
        ? `NTP Stratum-1: ${report.ntpStratum1Synchronized ? 'SYNCHRONIZED' : 'UNSYNCHRONIZED (Local UTC)'}`
        : 'Telemetry unavailable',
    },
  ];

  const toggleDraftKey = (key: string) => {
    setDraft((prev) => ({
      ...prev,
      [key]: !prev[key as keyof UpdateCompliancePolicyPayload],
    }));
  };

  return (
    <div className="space-y-5">
      {error && (
        <div role="alert" className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>DEGRADED: {error}</span>
        </div>
      )}

      <PersonaReportPanel isTh={isTh} />

      {/* Top Header + Sub-Tab Navigation */}
      <section
        data-tour="compliance-summary"
        aria-label={isTh ? 'ศูนย์จัดการพยานหลักฐานดิจิทัล ม.26 และ PDPA' : 'Digital Custody (CCA Sec 26) & PDPA Privacy Center'}
        className="dispatch-surface overflow-hidden"
      >
        <div className="px-4 sm:px-5 py-4 border-b border-[var(--border-hairline)] flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-[var(--ink-primary)]">
              {isTh
                ? 'ศูนย์จัดการพยานหลักฐานดิจิทัล ม.26 และคุ้มครองข้อมูลส่วนบุคคล (PDPA)'
                : 'Digital Custody (CCA Sec 26) & PDPA Privacy Center'}
            </h2>
            <p className="text-xs text-[var(--ink-secondary)] mt-0.5">
              {isTh
                ? 'ตรวจสอบสายโซ่ WORM SHA-256, ตั้งค่ากฎปิดบังข้อมูลส่วนบุคคล 7 ประเภท และทดสอบ PDPA Sanitizer แบบเรียลไทม์'
                : 'Verify the WORM SHA-256 chain, configure 7 PII masking rules, and test the live PDPA sanitizer'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleVerifyWorm}
              disabled={verifyingWorm}
              className="px-3 py-2 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] font-medium text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-[var(--accent-dispatch)] ${verifyingWorm ? 'animate-spin' : ''}`} />
              <span>
                {verifyingWorm
                  ? isTh
                    ? 'กำลังตรวจสอบ...'
                    : 'Verifying...'
                  : isTh
                  ? 'ตรวจสอบสายโซ่ WORM'
                  : 'Verify WORM Chain'}
              </span>
            </button>

            <button
              type="button"
              onClick={downloadAuditCertificate}
              disabled={!report || loading}
              className="px-3.5 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{isTh ? 'ส่งออกหลักฐาน (JSON)' : 'Export Evidence (JSON)'}</span>
            </button>
          </div>
        </div>

        {/* Sub-Tabs */}
        <div
          role="tablist"
          aria-label={isTh ? 'แท็บการปฏิบัติตามข้อกำหนด' : 'Compliance sections'}
          className="px-4 sm:px-5 py-2.5 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] flex flex-wrap items-center gap-1.5"
        >
          <button
            ref={(el) => { tabRefs.current.overview = el; }}
            id="compliance-tab-overview"
            type="button"
            role="tab"
            aria-selected={activeTab === 'overview'}
            aria-controls="compliance-panel-overview"
            tabIndex={activeTab === 'overview' ? 0 : -1}
            onClick={() => handleTabChange('overview')}
            onKeyDown={(e) => handleComplianceTabKeyDown(e, 'overview')}
            className={`px-3 py-1.5 rounded-[3px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
              activeTab === 'overview'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold border border-[var(--border-strong)]'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
            <span>{isTh ? 'ภาพรวม & พยานหลักฐาน ม.26' : 'Overview & Sec 26 Custody'}</span>
          </button>

          <button
            ref={(el) => { tabRefs.current.policy = el; }}
            id="compliance-tab-policy"
            type="button"
            role="tab"
            aria-selected={activeTab === 'policy'}
            aria-controls="compliance-panel-policy"
            tabIndex={activeTab === 'policy' ? 0 : -1}
            onClick={() => handleTabChange('policy')}
            onKeyDown={(e) => handleComplianceTabKeyDown(e, 'policy')}
            className={`px-3 py-1.5 rounded-[3px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
              activeTab === 'policy'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold border border-[var(--border-strong)]'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Sliders className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
            <span>
              {isTh
                ? `จัดการนโยบาย PDPA (${enabledPdpaCount}/${totalPdpaCount})`
                : `PDPA Policy (${enabledPdpaCount}/${totalPdpaCount})`}
            </span>
          </button>

          <button
            ref={(el) => { tabRefs.current.tester = el; }}
            id="compliance-tab-tester"
            type="button"
            role="tab"
            aria-selected={activeTab === 'tester'}
            aria-controls="compliance-panel-tester"
            tabIndex={activeTab === 'tester' ? 0 : -1}
            onClick={() => handleTabChange('tester')}
            onKeyDown={(e) => handleComplianceTabKeyDown(e, 'tester')}
            className={`px-3 py-1.5 rounded-[3px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
              activeTab === 'tester'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold border border-[var(--border-strong)]'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <FlaskConical className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
            <span>{isTh ? 'ทดสอบตัดกำบัง PDPA & ประวัติที่ปิดบัง' : 'PDPA Tester & Redacted History'}</span>
          </button>

          <button
            ref={(el) => { tabRefs.current.frameworks = el; }}
            id="compliance-tab-frameworks"
            type="button"
            role="tab"
            aria-selected={activeTab === 'frameworks'}
            aria-controls="compliance-panel-frameworks"
            tabIndex={activeTab === 'frameworks' ? 0 : -1}
            onClick={() => handleTabChange('frameworks')}
            onKeyDown={(e) => handleComplianceTabKeyDown(e, 'frameworks')}
            className={`px-3 py-1.5 rounded-[3px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
              activeTab === 'frameworks'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold border border-[var(--border-strong)]'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Layers className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
            <span>
              {isTh
                ? 'มาตรฐานสากล (PCI DSS · GDPR · HIPAA · NIST · TSC)'
                : 'Global Frameworks (PCI DSS · GDPR · HIPAA · NIST · TSC)'}
            </span>
          </button>
        </div>

        {/* Clear Diagnostic Banner (explains WHY something is UNVERIFIED/DISABLED instead of confusing red labels) */}
        {policy && (!policy.chainIntegrityVerified || !policy.enableAutoPiiMasking) && (
          <div role="status" className="px-4 sm:px-5 py-3 bg-[var(--state-warning-tint)] border-b border-[var(--state-warning-border)] text-xs text-[var(--ink-primary)] flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-[var(--state-warning)] shrink-0 mt-0.5" />
            <div className="leading-relaxed">
              <strong className="text-[var(--state-warning)]">
                {isTh ? 'คำอธิบายสถานะปัจจุบัน: ' : 'Diagnostic Notice: '}
              </strong>
              {policy.diagnosticReason}
            </div>
          </div>
        )}

        {wormVerifyResult && (
          <div
            role={wormVerifyResult.chainIntact ? 'status' : 'alert'}
            className={`px-4 sm:px-5 py-3 border-b text-xs flex items-start gap-2.5 ${
              wormVerifyResult.chainIntact
                ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
            }`}
          >
            {wormVerifyResult.chainIntact ? (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            ) : (
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            )}
            <div className="leading-relaxed">
              <div>{wormVerifyResult.diagnosticMessage}</div>
              <div className="font-tabular text-[11px] opacity-80 mt-0.5">
                Verified at {wormVerifyResult.verifiedAtUtc} · Checked {wormVerifyResult.checkedEntries} entries
              </div>
            </div>
          </div>
        )}

        {/* 4-Column Custody Summary Strip */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-px bg-[var(--border-hairline)]">
          <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
            <span className="text-xs text-[var(--ink-muted)] block mb-1">
              {isTh ? 'การตัดกำบังข้อมูล PDPA' : 'PDPA PII Masking'}
            </span>
            <div className="flex items-center gap-2 flex-wrap">
              <span className={`stamp ${pdpaMaskingActive ? 'stamp-verified' : 'stamp-critical'}`}>
                {pdpaMaskingActive ? `ACTIVE (${enabledPdpaCount}/${totalPdpaCount})` : 'DISABLED'}
              </span>
            </div>
            <span className="text-[11px] font-tabular text-[var(--ink-muted)] block mt-1">
              {isTh
                ? `ปิดบังแล้ว ${policy?.redactedElementsTotal ?? report?.totalPiiRedactedElements ?? 0} จุด`
                : `${policy?.redactedElementsTotal ?? report?.totalPiiRedactedElements ?? 0} elements redacted`}
            </span>
          </div>

          <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
            <span className="text-xs text-[var(--ink-muted)] block mb-1">
              {isTh ? 'สถานะสายโซ่ Merkle (ม.26)' : 'Merkle Chain (Sec 26)'}
            </span>
            <span
              className={`stamp ${
                !report
                  ? ''
                  : report.chainIntegrityCryptographicallyVerified
                  ? 'stamp-verified'
                  : 'stamp-critical'
              }`}
            >
              {!report
                ? 'UNAVAILABLE'
                : report.chainIntegrityCryptographicallyVerified
                ? 'VERIFIED INTACT'
                : 'UNVERIFIED'}
            </span>
            <span className="text-[11px] font-tabular text-[var(--ink-muted)] block mt-1">
              {policy
                ? isTh
                  ? `${policy.storedEventsSampled} เหตุการณ์ในคลัง`
                  : `${policy.storedEventsSampled} stored events`
                : '—'}
            </span>
          </div>

          <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
            <span className="text-xs text-[var(--ink-muted)] block mb-1">
              {isTh ? 'ระยะเวลาจัดเก็บ WORM' : 'WORM Retention Period'}
            </span>
            <span className="font-tabular text-sm font-semibold text-[var(--ink-primary)]">
              {policy
                ? `${policy.wormRetentionDays} ${isTh ? 'วัน' : 'days'}`
                : report
                ? `${report.wormRetentionDaysEnforced} ${isTh ? 'วัน' : 'days'}`
                : 'N/A'}
            </span>
            <span className="text-[11px] font-tabular text-[var(--ink-muted)] block mt-1">
              {isTh ? 'ขั้นต่ำกฎหมาย ม.26: 90 วัน' : 'Sec 26 statutory baseline: 90 days'}
            </span>
          </div>

          <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
            <span className="text-xs text-[var(--ink-muted)] block mb-1">NTP Time Source</span>
            <span
              className={`font-tabular text-sm font-semibold break-words ${
                report?.ntpStratum1Synchronized
                  ? 'text-[var(--state-verified)]'
                  : 'text-[var(--state-warning)]'
              }`}
            >
              {report
                ? `${report.ntpServerHost || 'Local UTC'} (${report.ntpStratum1Synchronized ? 'SYNCED' : 'LOCAL UTC'})`
                : 'UNAVAILABLE'}
            </span>
          </div>
        </div>
      </section>

      {/* ================================================================= */}
      {/* TAB 1: OVERVIEW & REGULATORY CHECKLIST                            */}
      {/* ================================================================= */}
      {activeTab === 'overview' && (
        <div id="compliance-panel-overview" role="tabpanel" aria-labelledby="compliance-tab-overview" className="space-y-5">
          <section className="dispatch-surface overflow-hidden">
            <div className="px-4 sm:px-5 py-3 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)]">
              <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                {isTh ? 'รายการตรวจสอบตามข้อกำหนดกฎหมายและมาตรฐาน' : 'Regulatory & Technical Control Checks'}
              </h3>
            </div>
            <div className="divide-y divide-[var(--border-hairline)]">
              {standards.map((std) => (
                <div
                  key={std.name}
                  className="px-4 sm:px-5 py-4 grid grid-cols-1 lg:grid-cols-12 gap-3 items-start"
                >
                  <div className="lg:col-span-6">
                    <div className="text-sm font-medium text-[var(--ink-primary)]">{std.name}</div>
                    <p className="text-xs text-[var(--ink-secondary)] mt-1 leading-relaxed">
                      {std.detail}
                    </p>
                  </div>
                  <div className="lg:col-span-4 font-tabular text-xs text-[var(--ink-secondary)] lg:pt-0.5">
                    {std.evidence}
                  </div>
                  <div className="lg:col-span-2 lg:text-right">
                    <span className={`stamp ${std.badge.cls}`}>{std.badge.label}</span>
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="dispatch-surface px-4 sm:px-5 py-4 bg-[var(--bg-well)] space-y-2 font-tabular text-xs">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
              <span className="text-[var(--ink-muted)]">Certification Reference</span>
              <span className="text-[var(--ink-primary)] break-all">{report?.certificationId || 'N/A'}</span>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
              <span className="text-[var(--ink-muted)]">Global Merkle Root</span>
              <span className="text-[var(--accent-dispatch)] break-all">
                {report?.globalMerkleRoot || 'UNAVAILABLE'}
              </span>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
              <span className="text-[var(--ink-muted)]">Immutable WORM Chain Head</span>
              <span className="text-[var(--ink-primary)] break-all">
                {report?.immutableWormChainHead || 'UNAVAILABLE'}
              </span>
            </div>
          </section>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB 2: PDPA & RETENTION POLICY MANAGER (ADMIN)                    */}
      {/* ================================================================= */}
      {activeTab === 'policy' && (
        <form id="compliance-panel-policy" role="tabpanel" aria-labelledby="compliance-tab-policy" onSubmit={handleSavePolicy} className="space-y-5">
          <section className="dispatch-surface overflow-hidden">
            <div className="px-4 sm:px-5 py-3.5 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)] flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {isTh
                    ? 'กำหนดประเภทข้อมูลส่วนบุคคล (PDPA) ที่บังคับตัดกำบังอัตโนมัติ'
                    : 'Configure Mandatory PDPA PII Redaction Categories'}
                </h3>
                <p className="text-xs text-[var(--ink-secondary)] mt-0.5">
                  {isTh
                    ? 'ข้อมูลที่เปิดใช้งานจะถูก Mask ก่อนบันทึกลงดิสก์ WORM และก่อนส่งเข้าโมเดล AI (ต้องใช้สิทธิ์ Admin เพื่อบันทึก)'
                    : 'Enabled PII patterns are masked before WORM disk persistence and prior to AI model submission (Admin role required to save).'}
                </p>
              </div>

              <label className="inline-flex items-center gap-2 text-xs font-medium text-[var(--ink-primary)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={draft.enableAutoPiiMasking}
                  disabled={!canWriteCompliance}
                  onChange={(e) => setDraft((p) => ({ ...p, enableAutoPiiMasking: e.target.checked }))}
                  className="accent-[var(--accent-dispatch)] w-4 h-4 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                />
                <span>{isTh ? 'เปิดระบบตัดกำบัง PII อัตโนมัติ (Master Switch)' : 'Enable Auto PII Masking (Master Switch)'}</span>
              </label>
            </div>

            {!canWriteCompliance && (
              <div className="px-4 sm:px-5 py-2.5 bg-[var(--state-warning-tint)] border-b border-[var(--state-warning-border)] text-[var(--state-warning)] text-xs font-tabular">
                {isTh
                  ? 'โหมดอ่านอย่างเดียว (compliance:read) — ต้องมีสิทธิ์ compliance:write เพื่อแก้ไขนโยบาย PDPA และ WORM Retention'
                  : 'Read-only mode (compliance:read) — compliance:write permission required to modify PDPA or retention policies.'}
              </div>
            )}

            <div className="divide-y divide-[var(--border-hairline)]">
              {(policy?.pdpaRules ?? []).map((rule) => {
                const isChecked = Boolean(draft[rule.key as keyof UpdateCompliancePolicyPayload]);
                const inputId = `pdpa-rule-${rule.key}`;
                return (
                  <div
                    key={rule.key}
                    className={`px-4 sm:px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 transition-colors ${
                      draft.enableAutoPiiMasking
                        ? 'hover:bg-[var(--bg-elevated)]/50'
                        : 'opacity-50'
                    }`}
                  >
                    <label htmlFor={inputId} className="flex items-start gap-3 min-w-0 cursor-pointer">
                      <input
                        id={inputId}
                        type="checkbox"
                        aria-label={`${rule.nameTh} (${rule.nameEn})`}
                        checked={isChecked}
                        disabled={!draft.enableAutoPiiMasking || !canWriteCompliance}
                        onChange={() => toggleDraftKey(rule.key)}
                        className="accent-[var(--accent-dispatch)] w-4 h-4 mt-0.5 shrink-0 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                      />
                      <span className="min-w-0 block">
                        <span className="block text-xs font-semibold text-[var(--ink-primary)]">
                          {rule.nameTh}{' '}
                          <span className="text-[var(--ink-muted)] font-normal">({rule.nameEn})</span>
                        </span>
                        <span className="block text-[11px] font-tabular text-[var(--ink-secondary)] mt-0.5">
                          {isTh ? 'อัลกอริทึม' : 'Algorithm'}: {rule.algorithm}
                        </span>
                      </span>
                    </label>

                    <div className="pl-7 sm:pl-0 flex items-center gap-2 shrink-0">
                      <code className="px-2 py-0.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--state-verified)]">
                        {rule.maskExample}
                      </code>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          <section className="dispatch-surface p-4 sm:p-5 space-y-4">
            <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
              {isTh
                ? 'นโยบายจัดเก็บหลักฐาน ม.26 และเวลาอ้างอิง (Retention & NTP)'
                : 'Sec 26 Retention & NTP Reference Policy'}
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="compliance-worm-retention" className="block text-xs text-[var(--ink-secondary)] mb-1.5">
                  {isTh
                    ? 'ระยะเวลาจัดเก็บ WORM (วัน — ขั้นต่ำตามกฎหมาย 90 วัน)'
                    : 'WORM Retention Period (days — statutory baseline: 90 days)'}
                </label>
                <input
                  id="compliance-worm-retention"
                  type="number"
                  min={90}
                  max={3650}
                  disabled={!canWriteCompliance}
                  value={draft.wormRetentionDays}
                  onChange={(e) =>
                    setDraft((p) => ({ ...p, wormRetentionDays: Math.max(90, Number.parseInt(e.target.value, 10) || 90) }))
                  }
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] font-tabular text-xs focus:outline-none disabled:opacity-60"
                />
              </div>

              <div>
                <label className="block text-xs text-[var(--ink-secondary)] mb-1.5">
                  {isTh ? 'เซิร์ฟเวอร์เทียบเวลา NTP (Reference Host)' : 'NTP Reference Server Host'}
                </label>
                <input
                  type="text"
                  disabled={!canWriteCompliance}
                  value={draft.ntpServerHost}
                  onChange={(e) => setDraft((p) => ({ ...p, ntpServerHost: e.target.value }))}
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] font-tabular text-xs focus:outline-none disabled:opacity-60"
                />
              </div>
            </div>

            {policyNotice && (
              <div
                role={policyNotice.type === 'success' ? 'status' : 'alert'}
                className={`p-3 rounded-[3px] border text-xs font-tabular flex items-start gap-2 ${
                  policyNotice.type === 'success'
                    ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                    : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
                }`}
              >
                {policyNotice.type === 'success' ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                )}
                <span>{policyNotice.text}</span>
              </div>
            )}

            {canWriteCompliance && (
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={savingPolicy}
                  className="w-full sm:w-auto px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
                >
                  {savingPolicy
                    ? isTh
                      ? 'กำลังบันทึก...'
                      : 'Saving...'
                    : isTh
                    ? 'บันทึกนโยบาย PDPA & ม.26'
                    : 'Save PDPA & Sec 26 Policy'}
                </button>
              </div>
            )}
          </section>
        </form>
      )}

      {/* ================================================================= */}
      {/* TAB 3: LIVE PDPA REDACTION TESTER & REDACTED EVENTS AUDIT         */}
      {/* ================================================================= */}
      {activeTab === 'tester' && (
        <div id="compliance-panel-tester" role="tabpanel" aria-labelledby="compliance-tab-tester" className="space-y-5">
          <section className="dispatch-surface overflow-hidden">
            <div className="px-4 sm:px-5 py-3.5 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)] flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {isTh
                    ? 'ทดสอบการตรวจจับและตัดกำบังข้อมูลส่วนบุคคล (Live PDPA Sandbox)'
                    : 'PII Detection & Masking Tester (Live PDPA Sandbox)'}
                </h3>
                <p className="text-xs text-[var(--ink-secondary)] mt-0.5">
                  {isTh
                    ? 'พิมพ์หรือวางข้อความตัวอย่างที่มีข้อมูลส่วนบุคคลเพื่อทดสอบตามนโยบายที่เปิดอยู่ (ข้อมูลทดสอบจะไม่ถูกบันทึกลงดิสก์)'
                    : 'Enter or paste sample text containing PII to test against active masking rules (test input is never persisted to disk).'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setTestInput(SAMPLE_PDPA_TEXT)}
                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] text-xs cursor-pointer"
              >
                {isTh ? 'ใส่ข้อความตัวอย่าง' : 'Load Sample'}
              </button>
            </div>

            <div className="p-4 sm:p-5 space-y-3">
              <textarea
                value={testInput}
                onChange={(e) => setTestInput(e.target.value)}
                rows={4}
                aria-label={isTh ? 'ข้อความตัวอย่างสำหรับทดสอบตัดกำบัง PII' : 'Sample log text for PII masking test'}
                placeholder={
                  isTh
                    ? 'วางข้อความ Log ตัวอย่าง เช่น เลขบัตรประชาชน 13 หลัก, บัตรเครดิต, เบอร์มือถือ, อีเมล...'
                    : 'Paste sample log text containing 13-digit Citizen ID, credit card, phone number, or email...'
                }
                className="w-full p-3 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] font-tabular text-xs focus:outline-none leading-relaxed"
              />

              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={handleRunPdpaTest}
                  disabled={testingPdpa || !testInput.trim()}
                  className="w-full sm:w-auto px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                >
                  <FlaskConical className="w-3.5 h-3.5" />
                  <span>
                    {testingPdpa
                      ? isTh
                        ? 'กำลังทดสอบ...'
                        : 'Testing...'
                      : isTh
                      ? 'ทดสอบตัดกำบัง PII'
                      : 'Test PII Masking'}
                  </span>
                </button>
              </div>

              {testError && (
                <div role="alert" className="p-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular">
                  {testError}
                </div>
              )}

              {testResult && (
                <div className="space-y-3 pt-2 border-t border-[var(--border-hairline)]">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-[var(--ink-primary)]">
                      {isTh
                        ? 'ผลลัพธ์หลังผ่านตัวกรอง PDPA (ที่จะถูกเก็บลง Log จริง):'
                        : 'Sanitized output after PDPA filter (as persisted to ledger):'}
                    </span>
                    <span className={`stamp ${testResult.redactedCount > 0 ? 'stamp-verified' : 'stamp-info'}`}>
                      {isTh ? `ปิดบังไป ${testResult.redactedCount} จุด` : `${testResult.redactedCount} redacted`}
                    </span>
                  </div>

                  <pre className="p-3 rounded-[3px] bg-[var(--bg-well)] border border-[var(--state-verified-border)] font-tabular text-xs text-[var(--state-verified)] whitespace-pre-wrap break-all">
                    {testResult.sanitizedText}
                  </pre>

                  {testResult.detections.length > 0 && (
                    <div className="flex flex-wrap gap-2">
                      {testResult.detections.map((d, idx) => (
                        <span
                          key={`${d.type}-${idx}`}
                          className="px-2.5 py-1 rounded-[2px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] font-tabular text-[11px] text-[var(--ink-primary)]"
                        >
                          <strong className="text-[var(--accent-dispatch)]">{d.type}</strong> → {d.maskedSnippet}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>

          {/* Actual Redacted Events Audit Log */}
          <section className="dispatch-surface overflow-hidden">
            <div className="px-4 sm:px-5 py-3 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)] flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-[var(--state-verified)]" />
                <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {isTh
                    ? `เหตุการณ์จริงล่าสุดที่มีการตัดกำบัง PII (${redactedEvents.length} รายการ)`
                    : `Recent Live PII-Redacted Events (${redactedEvents.length})`}
                </h3>
              </div>
            </div>

            {redactedEvents.length === 0 ? (
              <div className="py-10 px-4 text-center text-xs text-[var(--ink-muted)]">
                {isTh
                  ? 'ยังไม่พบเหตุการณ์ที่มีข้อมูลส่วนบุคคลถูกตัดกำบังในคลัง Log ปัจจุบัน (สามารถยิงทดสอบได้จาก เครื่องมือปฏิบัติการ → จำลองการโจมตี → Baseline Web Request)'
                  : 'No PII-redacted events recorded yet in the ledger (you can trigger a test via Operations Tools → Attack Simulator → Baseline Web Request).'}
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-hairline)]">
                {redactedEvents.map((ev) => (
                  <div key={ev.logId} className="px-4 sm:px-5 py-3 space-y-1.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2 font-tabular">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[var(--ink-secondary)]">
                          {new Date(ev.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)} UTC
                        </span>
                        <span className="text-[var(--ink-primary)] font-medium">{ev.clientIp || '—'}</span>
                        <span className="text-[var(--ink-muted)]">{ev.requestPath || ev.eventName}</span>
                      </div>
                      <span className="stamp stamp-verified">
                        <Lock className="w-2.5 h-2.5" />
                        {ev.piiRedactedCount} PII Masked
                      </span>
                    </div>
                    <div className="font-tabular text-[11px] text-[var(--ink-secondary)] bg-[var(--bg-well)] p-2 rounded-[2px] border border-[var(--border-hairline)] break-all">
                      {ev.payloadSanitized}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 4: MULTI-FRAMEWORK COMPLIANCE (PCI DSS v4.0, GDPR, HIPAA, NIST SP 800-53, SOC 2 TSC) */}
      {activeTab === 'frameworks' && (
        <div id="compliance-panel-frameworks" role="tabpanel" aria-labelledby="compliance-tab-frameworks" className="space-y-4">
          <section className="dispatch-surface p-4 sm:p-5">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
              <div>
                <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {isTh
                    ? 'การประเมินมาตรฐานสากลแบบเรียลไทม์ (WORM Telemetry & Control Evidence)'
                    : 'Live Multi-Framework Control Assessment (WORM Telemetry & Control Evidence)'}
                </h3>
                <p className="text-xs text-[var(--ink-secondary)] mt-0.5">
                  {isTh
                    ? 'คำนวณคะแนนจากสายโซ่ WORM SHA-256, กฎ PDPA Sanitizer, สถานะ Agent Baseline/FIM และ Audit Trail จริงในระบบ'
                    : 'Derived from WORM SHA-256 chain state, PDPA sanitizer rules, Agent Baseline/FIM telemetry, and immutable operator audit logs.'}
                </p>
              </div>
              <div className="flex items-center gap-3">
                {frameworksReport && (
                  <span className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-xs font-mono text-[var(--ink-primary)]">
                    Avg Score: {frameworksReport.averageScorePercent.toFixed(1)}%
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => void loadFrameworks()}
                  disabled={frameworksLoading}
                  className="px-3 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs font-medium text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 text-[var(--accent-dispatch)] ${frameworksLoading ? 'animate-spin' : ''}`} />
                  <span>
                    {frameworksLoading
                      ? isTh
                        ? 'กำลังประเมิน...'
                        : 'Assessing...'
                      : isTh
                      ? 'ประเมินใหม่'
                      : 'Reassess'}
                  </span>
                </button>
              </div>
            </div>

            {frameworksError && (
              <div role="alert" className="p-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-xs text-[var(--state-critical)] mb-4">
                {frameworksError}
              </div>
            )}

            {frameworksReport && (
              <>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 mb-5">
                  {frameworksReport.frameworks.map((fw) => {
                    const isSelected = (selectedFrameworkId ?? frameworksReport.frameworks[0]?.frameworkId) === fw.frameworkId;
                    return (
                      <button
                        key={fw.frameworkId}
                        type="button"
                        aria-pressed={isSelected}
                        onClick={() => setSelectedFrameworkId(fw.frameworkId)}
                        className={`text-left p-3.5 rounded-[3px] border transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-[var(--bg-elevated)] border-[var(--accent-dispatch)]'
                            : 'bg-[var(--bg-rail)] border-[var(--border-hairline)] hover:border-[var(--border-strong)]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-[var(--ink-primary)] truncate">
                            {fw.name}
                          </span>
                          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[var(--bg-canvas)] text-[var(--ink-secondary)]">
                            {fw.version}
                          </span>
                        </div>
                        <div className="mt-2 flex items-baseline justify-between">
                          <span className="text-xl font-bold font-mono text-[var(--ink-primary)]">
                            {fw.scorePercent}%
                          </span>
                          <span
                            className={`text-[10px] font-mono uppercase px-1.5 py-0.5 rounded ${
                              fw.overallStatus === 'Pass' || fw.overallStatus === 'Compliant'
                                ? 'bg-[var(--state-ok-tint)] text-[var(--state-ok)]'
                                : fw.overallStatus === 'Warning' || fw.overallStatus === 'Partial'
                                ? 'bg-[var(--state-warning-tint)] text-[var(--state-warning)]'
                                : 'bg-[var(--state-critical-tint)] text-[var(--state-critical)]'
                            }`}
                          >
                            {fw.overallStatus}
                          </span>
                        </div>
                        <div className="mt-2 flex items-center gap-2 text-[11px] font-mono text-[var(--ink-secondary)]">
                          <span className="text-[var(--state-ok)]">P:{fw.passedCount}</span>
                          <span className="text-[var(--state-warning)]">W:{fw.warningCount}</span>
                          <span className="text-[var(--state-critical)]">F:{fw.failedCount}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>

                {(() => {
                  const activeFw =
                    frameworksReport.frameworks.find((f) => f.frameworkId === selectedFrameworkId) ??
                    frameworksReport.frameworks[0];
                  if (!activeFw) return null;

                  return (
                    <div className="space-y-4">
                      <div className="p-3.5 rounded-[3px] bg-[var(--bg-rail)] border border-[var(--border-hairline)] flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div>
                          <div className="text-sm font-semibold text-[var(--ink-primary)]">
                            {activeFw.name} ({activeFw.version})
                          </div>
                          <div className="text-xs text-[var(--ink-secondary)] mt-0.5">
                            {activeFw.description}
                          </div>
                        </div>
                        <div className="text-[11px] font-mono text-[var(--ink-muted)]">
                          Evaluated: {formatTimestamp(activeFw.evaluatedAtUtc)}
                        </div>
                      </div>

                      <div className="overflow-x-auto border border-[var(--border-hairline)] rounded-[3px]">
                        <table aria-label={`${activeFw.name} controls`} className="w-full text-left border-collapse text-xs">
                          <thead>
                            <tr className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[var(--ink-secondary)] font-medium">
                              <th className="py-2 px-3">Requirement</th>
                              <th className="py-2 px-3">Control</th>
                              <th className="py-2 px-3">Status</th>
                              <th className="py-2 px-3">Live Telemetry Evidence</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--border-hairline)]">
                            {activeFw.controls.map((ctrl) => (
                              <tr key={ctrl.controlId} className="hover:bg-[var(--bg-rail)]">
                                <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--ink-primary)] whitespace-nowrap">
                                  {ctrl.requirement}
                                </td>
                                <td className="py-2.5 px-3 font-medium text-[var(--ink-primary)]">
                                  {ctrl.title}
                                </td>
                                <td className="py-2.5 px-3 whitespace-nowrap">
                                  {ctrl.status === 'Pass' ? (
                                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[var(--state-ok-tint)] text-[var(--state-ok)] font-mono text-[11px]">
                                      <CheckCircle2 className="w-3 h-3" />
                                      Pass
                                    </span>
                                  ) : ctrl.status === 'Warning' ? (
                                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[var(--state-warning-tint)] text-[var(--state-warning)] font-mono text-[11px]">
                                      <AlertTriangle className="w-3 h-3" />
                                      Warning
                                    </span>
                                  ) : (
                                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[var(--state-critical-tint)] text-[var(--state-critical)] font-mono text-[11px]">
                                      <XCircle className="w-3 h-3" />
                                      Fail
                                    </span>
                                  )}
                                </td>
                                <td className="py-2.5 px-3 text-[var(--ink-secondary)] leading-relaxed">
                                  {ctrl.evidence}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      <div>
                        <h4 className="text-xs font-semibold text-[var(--ink-primary)] mb-2">
                          {isTh
                            ? `เหตุการณ์ WORM ล่าสุดที่เกี่ยวข้องกับ ${activeFw.name} (${activeFw.recentEvents.length})`
                            : `Recent WORM Events Mapped to ${activeFw.name} (${activeFw.recentEvents.length})`}
                        </h4>
                        {activeFw.recentEvents.length === 0 ? (
                          <div className="p-3 rounded-[3px] bg-[var(--bg-rail)] border border-[var(--border-hairline)] text-xs text-[var(--ink-muted)]">
                            {isTh
                              ? 'ยังไม่มีเหตุการณ์ WORM ที่จับคู่กับมาตรฐานนี้ในช่วงล่าสุด'
                              : 'No recent WORM events mapped to this framework.'}
                          </div>
                        ) : (
                          <div className="space-y-1.5">
                            {activeFw.recentEvents.slice(0, 6).map((evt) => (
                              <div
                                key={evt.logId}
                                className="px-3 py-2 rounded-[3px] bg-[var(--bg-rail)] border border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2 text-xs"
                              >
                                <div className="flex items-center gap-2 min-w-0">
                                  <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--accent-dispatch)]">
                                    {evt.severity}
                                  </span>
                                  <span className="font-medium text-[var(--ink-primary)] truncate">
                                    {evt.eventName}
                                  </span>
                                  <span className="text-[var(--ink-secondary)] truncate">
                                    {evt.summary}
                                  </span>
                                </div>
                                <span className="font-mono text-[11px] text-[var(--ink-muted)] shrink-0">
                                  {evt.clientIp} · {formatTimeOnly(evt.timestampUtc)}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })()}
              </>
            )}
          </section>
        </div>
      )}
    </div>
  );
};
