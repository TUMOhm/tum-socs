// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect } from 'react';
import { Play, Square, Lock, Zap, X } from 'lucide-react';
import type { Language } from '../../i18n/translations';

interface CyberRangeModalProps {
  isOpen: boolean;
  onClose: () => void;
  lang: Language;
}

interface RangeStatus {
  orchestrator: string;
  active: boolean;
  layers: {
    gateway: { port: number; status: string; role: string };
    banking: { port: number; status: string; role: string };
    vault: { port: number; status: string; role: string };
    adversary: { active: boolean; role: string };
  };
  telemetryStats: {
    forwarded: number;
    threatsDetected: number;
    piiMasked: number;
    errors: number;
  };
  timestampUtc: string;
}

export const CyberRangeModal: React.FC<CyberRangeModalProps> = ({ isOpen, onClose, lang }) => {
  const [status, setStatus] = useState<RangeStatus | null>(null);
  const [rangeError, setRangeError] = useState<string | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [loadingAction, setLoadingAction] = useState<string | null>(null);

  const fetchStatus = async () => {
    try {
      const res = await fetch('http://localhost:5040/range/status');
      if (res.ok) {
        const data = await res.json();
        setStatus(data);
        setRangeError(null);
      } else {
        setStatus(null);
        setRangeError(`HTTP ${res.status}: ${res.statusText}`);
      }
    } catch (err: unknown) {
      setStatus(null);
      setRangeError(err instanceof Error ? err.message : 'Orchestrator unreachable on :5040');
    }
  };

  useEffect(() => {
    if (!isOpen) return;
    const initTimer = setTimeout(() => {
      void fetchStatus();
    }, 0);
    const interval = setInterval(() => {
      void fetchStatus();
    }, 2000);
    return () => {
      clearTimeout(initTimer);
      clearInterval(interval);
    };
  }, [isOpen]);

  if (!isOpen) return null;

  const handleTriggerAttack = async () => {
    setLoadingAction('attack');
    try {
      const res = await fetch('http://localhost:5040/range/attack', { method: 'POST' });
      const data = await res.json();
      setLogs((prev) => [
        `[${new Date().toLocaleTimeString()}] [ALERT] APT ATTACK WAVE INJECTED (5 STAGES):`,
        ...(data.details || []).map((d: string) => `  -> ${d}`),
        ...prev.slice(0, 15),
      ]);
      void fetchStatus();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Connection refused';
      setLogs((prev) => [
        `[${new Date().toLocaleTimeString()}] [ERROR] ATTACK EXECUTION FAILED: ${msg}`,
        ...prev.slice(0, 15),
      ]);
    } finally {
      setLoadingAction(null);
    }
  };

  const handleTriggerTraffic = async () => {
    setLoadingAction('traffic');
    try {
      const res = await fetch('http://localhost:5040/range/traffic', { method: 'POST' });
      await res.json();
      setLogs((prev) => [
        `[${new Date().toLocaleTimeString()}] [TRANSACTION] LEGITIMATE BUSINESS TRAFFIC:`,
        `  -> Injected 5 payment transactions with Thai Citizen IDs & Credit Cards`,
        ...prev.slice(0, 15),
      ]);
      void fetchStatus();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Connection refused';
      setLogs((prev) => [
        `[${new Date().toLocaleTimeString()}] [ERROR] TRAFFIC INJECTION FAILED: ${msg}`,
        ...prev.slice(0, 15),
      ]);
    } finally {
      setLoadingAction(null);
    }
  };

  const handleToggleContinuous = async () => {
    setLoadingAction('toggle');
    const isRunning = status?.layers.adversary.active ?? false;
    try {
      const endpoint = isRunning ? '/range/continuous/stop' : '/range/continuous/start';
      const res = await fetch(`http://localhost:5040${endpoint}`, { method: 'POST' });
      await res.json();
      setLogs((prev) => [
        `[${new Date().toLocaleTimeString()}] [SYSTEM] Continuous Range Loop ${isRunning ? 'STOPPED' : 'STARTED (Every 2.5s)'}`,
        ...prev.slice(0, 15),
      ]);
      void fetchStatus();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Connection refused';
      setLogs((prev) => [
        `[${new Date().toLocaleTimeString()}] [ERROR] LOOP TOGGLE FAILED: ${msg}`,
        ...prev.slice(0, 15),
      ]);
    } finally {
      setLoadingAction(null);
    }
  };

  const isContinuous = status?.layers.adversary.active ?? false;
  const isOnline = Boolean(status?.active);
  const gatewayStatus = status?.layers.gateway.status ?? 'OFFLINE';
  const bankingStatus = status?.layers.banking.status ?? 'OFFLINE';
  const vaultStatus = status?.layers.vault.status ?? 'OFFLINE';

  const layers = [
    {
      name: 'Edge Gateway',
      port: status?.layers.gateway.port ?? 5010,
      role: 'Reverse Proxy, W3C Access Logs',
      state: gatewayStatus,
      ok: gatewayStatus === 'ONLINE',
    },
    {
      name: 'Core Banking API',
      port: status?.layers.banking.port ?? 5020,
      role: 'REST APIs, Transfers, SQL Queries',
      state: bankingStatus,
      ok: bankingStatus === 'ONLINE',
    },
    {
      name: 'Customer DB Vault',
      port: status?.layers.vault.port ?? 5030,
      role: 'Thai Citizen ID & PAN Vault',
      state: vaultStatus,
      ok: vaultStatus === 'ONLINE',
    },
    {
      name: 'Adversary Botnet',
      port: 5040,
      role: 'SQLi, Prompt Injection, Recon Loop',
      state: isContinuous ? 'LOOPING' : 'IDLE',
      ok: isContinuous,
    },
  ];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-5 bg-black/75">
      <div className="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] w-full max-w-5xl max-h-[92vh] flex flex-col overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)] gap-3">
          <div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                {lang === 'th' ? 'สนามจำลองระบบไซเบอร์ (Cyber Range)' : 'Multi-Layer Cyber Range'}
              </h3>
              <span className={`stamp ${isOnline ? 'stamp-verified' : 'stamp-critical'}`}>
                {isOnline ? 'ORCHESTRATOR ONLINE' : 'DISCONNECTED (:5040)'}
              </span>
            </div>
            <p className="text-xs text-[var(--ink-secondary)] mt-0.5">
              Gateway (:5010) -&gt; Banking API (:5020) -&gt; DB Vault (:5030) -&gt; SIEM Core (:5200)
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Cyber Range"
            className="text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] p-1 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 overflow-y-auto space-y-5 flex-1 text-xs">
          {!isOnline && (
            <div className="p-3 rounded-[2px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] font-tabular">
              Cyber Range Orchestrator offline on http://localhost:5040 ({rangeError || 'Connection refused'}).
            </div>
          )}

          {/* 4-Layer Status Strip */}
          <div className="border border-[var(--border-hairline)] rounded-[3px] overflow-hidden grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-px bg-[var(--border-hairline)]">
            {layers.map((layer) => (
              <div key={layer.name} className="bg-[var(--bg-well)] p-3.5 space-y-1.5 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[var(--ink-primary)] truncate">{layer.name}</span>
                  <span className="font-tabular text-[11px] text-[var(--ink-muted)] shrink-0">
                    :{layer.port}
                  </span>
                </div>
                <p className="text-[11px] text-[var(--ink-secondary)]">{layer.role}</p>
                <div className="pt-1">
                  <span className={`stamp ${layer.ok ? 'stamp-verified' : 'stamp-critical'}`}>
                    {layer.state}
                  </span>
                </div>
              </div>
            ))}
          </div>

          {/* Forwarder Counters Strip */}
          <div className="border border-[var(--border-hairline)] rounded-[3px] overflow-hidden grid grid-cols-2 sm:grid-cols-4 gap-px bg-[var(--border-hairline)] font-tabular">
            <div className="bg-[var(--bg-rail)] p-3">
              <span className="text-[11px] text-[var(--ink-muted)] block">Logs Forwarded</span>
              <span className="text-lg font-semibold text-[var(--ink-primary)]">
                {status?.telemetryStats.forwarded ?? 0}
              </span>
            </div>
            <div className="bg-[var(--bg-rail)] p-3">
              <span className="text-[11px] text-[var(--ink-muted)] block">Threats Detected</span>
              <span className="text-lg font-semibold text-[var(--state-critical)]">
                {status?.telemetryStats.threatsDetected ?? 0}
              </span>
            </div>
            <div className="bg-[var(--bg-rail)] p-3">
              <span className="text-[11px] text-[var(--ink-muted)] block">PII Masked</span>
              <span className="text-lg font-semibold text-[var(--state-verified)]">
                {status?.telemetryStats.piiMasked ?? 0}
              </span>
            </div>
            <div className="bg-[var(--bg-rail)] p-3">
              <span className="text-[11px] text-[var(--ink-muted)] block">Forward Errors</span>
              <span className="text-lg font-semibold text-[var(--ink-secondary)]">
                {status?.telemetryStats.errors ?? 0}
              </span>
            </div>
          </div>

          {/* Action Controls */}
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleTriggerAttack}
              disabled={loadingAction === 'attack'}
              className="px-3.5 py-2 rounded-[3px] bg-[var(--state-critical-tint)] hover:bg-[var(--state-critical)] hover:text-white text-[var(--state-critical)] border border-[var(--state-critical-border)] font-semibold text-xs flex items-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50"
            >
              <Zap className="w-3.5 h-3.5" />
              <span>
                {loadingAction === 'attack'
                  ? lang === 'th' ? 'กำลังยิง...' : 'Firing...'
                  : lang === 'th' ? 'ยิงเวฟโจมตี (APT Wave)' : 'Trigger APT Wave'}
              </span>
            </button>

            <button
              type="button"
              onClick={handleTriggerTraffic}
              disabled={loadingAction === 'traffic'}
              className="px-3.5 py-2 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] text-[var(--ink-primary)] border border-[var(--border-strong)] font-medium text-xs flex items-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50"
            >
              <Lock className="w-3.5 h-3.5 text-[var(--state-verified)]" />
              <span>
                {loadingAction === 'traffic'
                  ? lang === 'th' ? 'กำลังส่ง...' : 'Sending...'
                  : lang === 'th' ? 'จำลองธุรกรรมปกติ (PDPA)' : 'Simulate Business Traffic'}
              </span>
            </button>

            <button
              type="button"
              onClick={handleToggleContinuous}
              disabled={loadingAction === 'toggle'}
              className={`px-3.5 py-2 rounded-[3px] font-semibold text-xs flex items-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50 ${
                isContinuous
                  ? 'bg-[var(--state-critical)] text-white'
                  : 'bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)]'
              }`}
            >
              {isContinuous ? <Square className="w-3.5 h-3.5 fill-current" /> : <Play className="w-3.5 h-3.5 fill-current" />}
              <span>
                {isContinuous
                  ? lang === 'th' ? 'หยุดสตรีมอัตโนมัติ' : 'Stop Continuous Loop'
                  : lang === 'th' ? 'เริ่มสตรีมอัตโนมัติ (2.5s)' : 'Start Continuous Loop (2.5s)'}
              </span>
            </button>
          </div>

          {/* Execution Log Well */}
          <div className="dispatch-well p-3.5 font-tabular text-[11px] space-y-1 max-h-44 overflow-y-auto">
            {logs.length === 0 ? (
              <p className="text-[var(--ink-muted)]">
                {lang === 'th'
                  ? 'ยังไม่มีการยิงคำสั่ง กดปุ่มด้านบนเพื่อเริ่มจำลองเหตุการณ์'
                  : 'No commands executed yet. Use the controls above to run a range scenario.'}
              </p>
            ) : (
              logs.map((log, idx) => (
                <div
                  key={idx}
                  className={
                    log.includes('[ALERT]')
                      ? 'text-[var(--state-critical)] font-semibold'
                      : log.includes('[TRANSACTION]')
                      ? 'text-[var(--state-info)]'
                      : log.includes('[ERROR]')
                      ? 'text-[var(--state-warning)]'
                      : 'text-[var(--state-verified)]'
                  }
                >
                  {log}
                </div>
              ))
            )}
          </div>
        </div>

        <div className="px-4 sm:px-5 py-3 bg-[var(--bg-rail)] border-t border-[var(--border-hairline)] flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs text-[var(--ink-secondary)]">
          <span className="font-tabular break-all">HTTP Forwarder -&gt; /api/logs/ingest (:5200)</span>
          <button
            type="button"
            onClick={onClose}
            className="w-full sm:w-auto px-3.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] text-[var(--ink-primary)] font-medium cursor-pointer border border-[var(--border-strong)]"
          >
            {lang === 'th' ? 'ปิดหน้าต่าง' : 'Close'}
          </button>
        </div>
      </div>
    </div>
  );
};
