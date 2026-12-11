// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import {
  Workflow,
  Play,
  UploadCloud,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  Layers,
  Terminal,
  Package,
} from 'lucide-react';
import {
  phase3Api,
  type DecoderInventoryResponse,
  type DecoderPackInventoryResponse,
  type ParseRawLogResponse,
  type IngestRawLogsResponse,
} from '../../api/phase3Api';
import type { UserProfile } from '../../types/auth';
import { fmt, tr, type Language } from '../../i18n/translations';
import { getQueryParam, setQueryParam } from '../../utils/router';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';

interface DecodersViewProps {
  lang: Language;
  user?: UserProfile | null;
  onIngested?: () => void;
}

type DecoderPanel = 'parse' | 'ingest' | 'catalog' | 'packs';

const SAMPLE_LOGS: { id: string; labelTh: string; labelEn: string; sourceHint: string; line: string }[] = [
  {
    id: 'nginx-sqli',
    labelTh: 'Nginx SQLi',
    labelEn: 'Nginx SQLi',
    sourceHint: 'nginx-edge',
    line: '203.0.113.77 - - [28/Nov/2026:07:45:00 +0700] "GET /api/users?id=1\' UNION SELECT * FROM users-- HTTP/1.1" 500 512 "-" "sqlmap/1.8"',
  },
  {
    id: 'syslog-ssh',
    labelTh: 'Syslog + OpenSSH',
    labelEn: 'Syslog + OpenSSH',
    sourceHint: 'linux-bastion',
    line: '<38>Nov 28 07:10:00 bastion-01 sshd[4821]: Failed password for invalid user admin from 198.51.100.42 port 54321 ssh2',
  },
  {
    id: 'win-xml',
    labelTh: 'Windows Event 4625',
    labelEn: 'Windows Event 4625',
    sourceHint: 'dc-01',
    line: '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID><Computer>DC-01.corp.local</Computer></System><EventData><Data Name="TargetUserName">svc_backup</Data><Data Name="IpAddress">192.0.2.88</Data><Data Name="LogonType">10</Data></EventData></Event>',
  },
  {
    id: 'ufw-block',
    labelTh: 'UFW / iptables Firewall',
    labelEn: 'UFW / iptables Firewall',
    sourceHint: 'fw-edge-01',
    line: 'Nov 28 07:15:11 fw-edge-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=185.220.101.5 DST=10.10.2.15 PROTO=TCP SPT=49812 DPT=22 WINDOW=65535 SYN',
  },
];

function getInitialPanel(): DecoderPanel {
  const param = getQueryParam('panel');
  if (param === 'ingest' || param === 'catalog' || param === 'packs') return param;
  return 'parse';
}

export const DecodersView: React.FC<DecodersViewProps> = ({ lang, user = null, onIngested }) => {
  const canIngestLogs = hasPermission(user, PERMISSIONS.LOGS_INGEST);
  const [panel, setPanel] = useState<DecoderPanel>(() => {
    const initial = getInitialPanel();
    return initial === 'ingest' && !canIngestLogs ? 'parse' : initial;
  });
  const effectivePanel: DecoderPanel = panel === 'ingest' && !canIngestLogs ? 'parse' : panel;
  const [inventory, setInventory] = useState<DecoderInventoryResponse | null>(null);
  const [packInventory, setPackInventory] = useState<DecoderPackInventoryResponse | null>(null);
  const [loadingInventory, setLoadingInventory] = useState<boolean>(true);
  const [inventoryError, setInventoryError] = useState<string | null>(null);

  // Dry-run parser state
  const [rawInput, setRawInput] = useState<string>(SAMPLE_LOGS[0].line);
  const [sourceHint, setSourceHint] = useState<string>(SAMPLE_LOGS[0].sourceHint);
  const [parsing, setParsing] = useState<boolean>(false);
  const [parseError, setParseError] = useState<string | null>(null);
  const [parseResult, setParseResult] = useState<ParseRawLogResponse | null>(null);

  // Batch ingest state
  const [batchInput, setBatchInput] = useState<string>(
    SAMPLE_LOGS.map((s) => s.line).join('\n'),
  );
  const [batchSourceHint, setBatchSourceHint] = useState<string>('multi-source-batch');
  const [ingesting, setIngesting] = useState<boolean>(false);
  const [ingestError, setIngestError] = useState<string | null>(null);
  const [ingestResult, setIngestResult] = useState<IngestRawLogsResponse | null>(null);

  const loadInventory = useCallback(async () => {
    setLoadingInventory(true);
    setInventoryError(null);
    try {
      const [data, packs] = await Promise.all([
        phase3Api.getDecoders(),
        phase3Api.getDecoderPacks().catch(() => null),
      ]);
      setInventory(data);
      setPackInventory(packs);
    } catch (err) {
      setInventoryError(err instanceof Error ? err.message : 'Failed to load decoders');
    } finally {
      setLoadingInventory(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadInventory();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadInventory]);

  const handlePanelChange = (next: DecoderPanel) => {
    setPanel(next);
    setQueryParam('panel', next);
  };

  const handleParse = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawInput.trim()) return;
    setParsing(true);
    setParseError(null);
    try {
      const res = await phase3Api.parseRawLog({
        rawLog: rawInput.trim(),
        sourceHint: sourceHint.trim() || undefined,
      });
      setParseResult(res);
    } catch (err) {
      setParseResult(null);
      setParseError(err instanceof Error ? err.message : 'Failed to decode raw log');
    } finally {
      setParsing(false);
    }
  };

  const handleBatchIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    const lines = batchInput
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) return;
    setIngesting(true);
    setIngestError(null);
    try {
      const res = await phase3Api.ingestRawLogs({
        rawLogs: lines,
        sourceHint: batchSourceHint.trim() || undefined,
      });
      setIngestResult(res);
      onIngested?.();
    } catch (err) {
      setIngestResult(null);
      setIngestError(err instanceof Error ? err.message : 'Failed to ingest raw logs');
    } finally {
      setIngesting(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Top KPI Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-px bg-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[3px] overflow-hidden">
        <div className="dispatch-surface p-4">
          <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {tr(lang).decodersRegisteredDecoders}
          </div>
          <div className="mt-1.5 text-2xl font-semibold font-tabular text-[var(--ink-primary)]">
            {inventory ? inventory.totalDecoders : loadingInventory ? '—' : 'N/A'}
          </div>
          <div className="mt-1 text-xs text-[var(--ink-secondary)]">
            {tr(lang).decodersCascadingNormalizationChain}
          </div>
        </div>

        <div className="dispatch-surface p-4">
          <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {tr(lang).decodersMaxLineBoundRedos}
          </div>
          <div className="mt-1.5 text-2xl font-semibold font-tabular text-[var(--ink-primary)]">
            {inventory ? `${Math.round(inventory.maxRawLogLength / 1024)} KB` : '—'}
          </div>
          <div className="mt-1 text-xs text-[var(--ink-secondary)]">
            {tr(lang).decoders100msRegexTimeoutXXEGuard}
          </div>
        </div>

        <div className="dispatch-surface p-4">
          <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {tr(lang).decodersMaxBatchSize}
          </div>
          <div className="mt-1.5 text-2xl font-semibold font-tabular text-[var(--ink-primary)]">
            {inventory ? `${inventory.maxBatchSize}` : '—'}
          </div>
          <div className="mt-1 text-xs text-[var(--ink-secondary)]">
            {tr(lang).decodersLinesPerIngestionRequest}
          </div>
        </div>

        <div className="dispatch-surface p-4">
          <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {tr(lang).decodersPIIBoundaryShield}
          </div>
          <div className="mt-1.5 flex items-center gap-2">
            <span className="stamp stamp-verified">ACTIVE</span>
          </div>
          <div className="mt-1.5 text-xs text-[var(--ink-secondary)]">
            {tr(lang).decodersSanitizedPriorToWORMPersist}
          </div>
        </div>
      </div>

      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] pb-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              {
                id: 'parse' as DecoderPanel,
                label: tr(lang).decodersDryRunParserSandbox,
                icon: Terminal,
                allowed: true,
              },
              {
                id: 'ingest' as DecoderPanel,
                label: tr(lang).decodersBatchRawIngest,
                icon: UploadCloud,
                allowed: canIngestLogs,
              },
              {
                id: 'catalog' as DecoderPanel,
                label: tr(lang).decodersDecoderCatalog,
                icon: Layers,
                allowed: true,
              },
              {
                id: 'packs' as DecoderPanel,
                label: `${tr(lang).decodersPacksTab}${packInventory ? ` (${packInventory.totalLoaded})` : ''}`,
                icon: Package,
                allowed: true,
              },
            ].filter((item) => item.allowed)
          ).map((item) => {
            const Icon = item.icon;
            const active = effectivePanel === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handlePanelChange(item.id)}
                className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-[3px] text-xs font-medium transition-colors duration-150 cursor-pointer border ${
                  active
                    ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] border-[var(--border-strong)]'
                    : 'bg-[var(--bg-surface)] text-[var(--ink-secondary)] border-[var(--border-hairline)] hover:text-[var(--ink-primary)]'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={() => void loadInventory()}
          disabled={loadingInventory}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[3px] text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loadingInventory ? 'animate-spin' : ''}`} />
          <span>{tr(lang).decodersRefresh}</span>
        </button>
      </div>

      {inventoryError && (
        <div className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs">
          {inventoryError}
        </div>
      )}

      {/* PANEL 1: Dry-Run Raw Log Parser */}
      {effectivePanel === 'parse' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
          <form
            onSubmit={handleParse}
            className="xl:col-span-5 dispatch-surface border border-[var(--border-hairline)] rounded-[3px] p-4 space-y-4"
          >
            <div>
              <h2 className="text-sm font-semibold text-[var(--ink-primary)] flex items-center gap-2">
                <Workflow className="w-4 h-4 text-[var(--accent-dispatch)]" />
                <span>{tr(lang).decodersLiveDryRunNormalization}</span>
              </h2>
              <p className="text-xs text-[var(--ink-secondary)] mt-1">
                {tr(lang).decodersPasteARawLogLineTo}
              </p>
            </div>

            <div>
              <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold mb-1.5">
                {tr(lang).decodersSampleTestInputs}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {SAMPLE_LOGS.map((sample) => (
                  <button
                    key={sample.id}
                    type="button"
                    onClick={() => {
                      setRawInput(sample.line);
                      setSourceHint(sample.sourceHint);
                    }}
                    className="px-2.5 py-1 rounded-[3px] text-[11px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
                  >
                    {lang === 'th' ? sample.labelTh : sample.labelEn}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label
                htmlFor="decoder-source-hint"
                className="block text-xs font-medium text-[var(--ink-secondary)] mb-1"
              >
                {tr(lang).decodersSourceHintOptional}
              </label>
              <input
                id="decoder-source-hint"
                type="text"
                value={sourceHint}
                onChange={(e) => setSourceHint(e.target.value)}
                placeholder="nginx-edge / dc-01 / linux-bastion"
                className="w-full px-3 py-2 rounded-[3px] text-xs font-tabular bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)] focus:outline-none focus:border-[var(--accent-dispatch)]"
              />
            </div>

            <div>
              <label
                htmlFor="decoder-raw-input"
                className="block text-xs font-medium text-[var(--ink-secondary)] mb-1"
              >
                {tr(lang).decodersRawLogLine}
              </label>
              <textarea
                id="decoder-raw-input"
                rows={6}
                value={rawInput}
                onChange={(e) => setRawInput(e.target.value)}
                className="w-full px-3 py-2 rounded-[3px] text-xs font-tabular bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)] focus:outline-none focus:border-[var(--accent-dispatch)]"
                placeholder="Paste Syslog, Nginx, OpenSSH, Windows Event XML, or UFW/iptables log..."
              />
            </div>

            <button
              type="submit"
              disabled={parsing || !rawInput.trim()}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded-[3px] text-xs font-semibold bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{parsing ? (tr(lang).decodersDecoding) : tr(lang).decodersDecodePreview}</span>
            </button>

            {parseError && (
              <div className="px-3 py-2 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs">
                {parseError}
              </div>
            )}
          </form>

          <div className="xl:col-span-7 dispatch-surface border border-[var(--border-hairline)] rounded-[3px] p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-3">
              <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                {tr(lang).decodersNormalizedTelemetryPreview}
              </h3>
              {parseResult && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className={`stamp ${parseResult.success ? 'stamp-verified' : 'stamp-warning'}`}>
                    {parseResult.success ? parseResult.decoderName : 'UNMATCHED'}
                  </span>
                  <span className="stamp stamp-info">{parseResult.format}</span>
                  {parseResult.piiRedactedCount > 0 && (
                    <span className="stamp stamp-warning">
                      PII MASKED: {parseResult.piiRedactedCount}
                    </span>
                  )}
                </div>
              )}
            </div>

            {!parseResult ? (
              <div className="py-12 text-center text-xs text-[var(--ink-muted)]">
                {tr(lang).decodersRunDecodePreviewToInspectReal}
              </div>
            ) : (
              <div className="space-y-4">
                {parseResult.appliedDecoders.length > 0 && (
                  <div className="text-xs text-[var(--ink-secondary)] flex flex-wrap items-center gap-1.5">
                    <span className="text-[var(--ink-muted)]">
                      {tr(lang).decodersPipelineChain}
                    </span>
                    {parseResult.appliedDecoders.map((dec) => (
                      <span key={dec} className="px-2 py-0.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-primary)]">
                        {dec}
                      </span>
                    ))}
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                  {[
                    { k: 'Event Name', v: parseResult.eventName },
                    { k: 'Severity', v: parseResult.severity },
                    { k: 'Category', v: parseResult.category },
                    { k: 'Client IP', v: parseResult.clientIp || '—' },
                    { k: 'Destination IP', v: parseResult.destinationIp || '—' },
                    { k: 'User ID', v: parseResult.userId || '—' },
                    { k: 'HTTP Method / Status', v: parseResult.httpMethod ? `${parseResult.httpMethod} (${parseResult.statusCode ?? '—'})` : '—' },
                    { k: 'Request Path', v: parseResult.requestPath || '—' },
                    { k: 'Action / Protocol', v: [parseResult.action, parseResult.protocol].filter(Boolean).join(' / ') || '—' },
                  ].map((field) => (
                    <div
                      key={field.k}
                      className="dispatch-well border border-[var(--border-hairline)] rounded-[3px] p-2.5"
                    >
                      <div className="text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                        {field.k}
                      </div>
                      <div className="mt-1 text-xs font-tabular text-[var(--ink-primary)] break-all">
                        {field.v}
                      </div>
                    </div>
                  ))}
                </div>

                <div>
                  <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold mb-1">
                    {tr(lang).decodersPIISanitizedPayload}
                  </div>
                  <pre className="p-3 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] text-xs font-tabular text-[var(--ink-primary)] whitespace-pre-wrap break-all overflow-x-auto">
                    {parseResult.sanitizedPayload}
                  </pre>
                </div>

                {Object.keys(parseResult.extractedFields).length > 0 && (
                  <div>
                    <div className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold mb-1.5">
                      {tr(lang).decodersExtractedStructuredFields}
                    </div>
                    <div className="overflow-x-auto border border-[var(--border-hairline)] rounded-[3px]">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="bg-[var(--bg-well)] border-b border-[var(--border-hairline)] text-[var(--ink-muted)]">
                            <th className="py-2 px-3 font-medium">Field</th>
                            <th className="py-2 px-3 font-medium">Value</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-hairline)]">
                          {Object.entries(parseResult.extractedFields).map(([k, v]) => (
                            <tr key={k}>
                              <td className="py-1.5 px-3 font-tabular text-[var(--ink-secondary)] whitespace-nowrap">{k}</td>
                              <td className="py-1.5 px-3 font-tabular text-[var(--ink-primary)] break-all">{v}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* PANEL 2: Batch Raw Ingestion (Requires logs:ingest) */}
      {effectivePanel === 'ingest' && canIngestLogs && (
        <div className="space-y-4">
          <form
            onSubmit={handleBatchIngest}
            className="dispatch-surface border border-[var(--border-hairline)] rounded-[3px] p-4 space-y-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {tr(lang).decodersBatchRawLogIngestionWORMRules}
                </h2>
                <p className="text-xs text-[var(--ink-secondary)] mt-0.5">
                  {tr(lang).decodersOneRawEventPerLineUp}
                </p>
              </div>
              <input
                type="text"
                value={batchSourceHint}
                onChange={(e) => setBatchSourceHint(e.target.value)}
                aria-label="Batch source hint"
                placeholder="source-hint"
                className="px-3 py-1.5 rounded-[3px] text-xs font-tabular bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)]"
              />
            </div>

            <textarea
              rows={7}
              value={batchInput}
              onChange={(e) => setBatchInput(e.target.value)}
              className="w-full px-3 py-2 rounded-[3px] text-xs font-tabular bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)] focus:outline-none focus:border-[var(--accent-dispatch)]"
            />

            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-tabular text-[var(--ink-muted)]">
                {batchInput.split(/\r?\n/).filter((l) => l.trim()).length} / {inventory?.maxBatchSize ?? 100}{' '}
                {tr(lang).decodersLines}
              </span>
              <button
                type="submit"
                disabled={ingesting}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-[3px] text-xs font-semibold bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] cursor-pointer disabled:opacity-50"
              >
                <UploadCloud className="w-3.5 h-3.5" />
                <span>{ingesting ? (tr(lang).decodersIngesting) : tr(lang).decodersDecodeIngestBatch}</span>
              </button>
            </div>

            {ingestError && (
              <div className="px-3 py-2 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs">
                {ingestError}
              </div>
            )}
          </form>

          {ingestResult && (
            <div className="dispatch-surface border border-[var(--border-hairline)] rounded-[3px] p-4 space-y-3">
              <div className="flex flex-wrap items-center gap-3 text-xs font-tabular">
                <span className="stamp stamp-verified">INGESTED: {ingestResult.ingestedCount}/{ingestResult.totalReceived}</span>
                <span className="stamp stamp-info">DECODED: {ingestResult.decodedCount}</span>
                <span className={`stamp ${ingestResult.totalSigmaMatches > 0 ? 'stamp-critical' : 'stamp-verified'}`}>
                  RULE MATCHES: {ingestResult.totalSigmaMatches}
                </span>
                <span className="stamp stamp-warning">PII MASKED: {ingestResult.totalPiiRedacted}</span>
              </div>

              <div className="overflow-x-auto border border-[var(--border-hairline)] rounded-[3px]">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-[var(--bg-well)] border-b border-[var(--border-hairline)] text-[var(--ink-muted)]">
                      <th className="py-2 px-3 font-medium">#</th>
                      <th className="py-2 px-3 font-medium">Decoder</th>
                      <th className="py-2 px-3 font-medium">Event</th>
                      <th className="py-2 px-3 font-medium">Client IP</th>
                      <th className="py-2 px-3 font-medium">Risk</th>
                      <th className="py-2 px-3 font-medium">Matches</th>
                      <th className="py-2 px-3 font-medium">WORM Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {ingestResult.results.map((item) => (
                      <tr key={item.index}>
                        <td className="py-2 px-3 font-tabular text-[var(--ink-muted)]">{item.index + 1}</td>
                        <td className="py-2 px-3 font-tabular text-[var(--ink-primary)] whitespace-nowrap">{item.decoderName}</td>
                        <td className="py-2 px-3 font-tabular text-[var(--ink-secondary)]">{item.eventName}</td>
                        <td className="py-2 px-3 font-tabular text-[var(--ink-primary)]">{item.clientIp ?? '—'}</td>
                        <td className="py-2 px-3 font-tabular">
                          {item.ingestion ? `${item.ingestion.riskScore.toFixed(1)} (${item.ingestion.severityBand})` : '—'}
                        </td>
                        <td className="py-2 px-3 font-tabular">
                          {item.ingestion?.sigmaMatchesCount ?? 0}
                        </td>
                        <td className="py-2 px-3 font-tabular text-[11px] text-[var(--ink-muted)]">
                          {item.ingestion?.tamperProofHash ? `${item.ingestion.tamperProofHash.slice(0, 16)}…` : item.error ?? '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* PANEL 3: Registered Decoder Catalog */}
      {effectivePanel === 'catalog' && (
        <div className="dispatch-surface border border-[var(--border-hairline)] rounded-[3px] overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {tr(lang).decodersActiveDecoderChainOrderedByPriority}
            </h2>
            <span className="text-xs font-tabular text-[var(--ink-muted)]">
              GET /api/decoders
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-[var(--bg-well)] border-b border-[var(--border-hairline)] text-[var(--ink-muted)]">
                  <th className="py-2.5 px-4 font-medium">Priority</th>
                  <th className="py-2.5 px-4 font-medium">Decoder</th>
                  <th className="py-2.5 px-4 font-medium">Format</th>
                  <th className="py-2.5 px-4 font-medium">Supported Inputs</th>
                  <th className="py-2.5 px-4 font-medium">Description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {(inventory?.decoders ?? []).map((d) => (
                  <tr key={d.name}>
                    <td className="py-2.5 px-4 font-tabular text-[var(--ink-muted)]">{d.priority}</td>
                    <td className="py-2.5 px-4 font-tabular font-semibold text-[var(--ink-primary)] whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5">
                        <CheckCircle2 className="w-3.5 h-3.5 text-[var(--state-verified)]" />
                        {d.name}
                      </span>
                    </td>
                    <td className="py-2.5 px-4">
                      <span className="stamp stamp-info">{d.format}</span>
                    </td>
                    <td className="py-2.5 px-4">
                      <div className="flex flex-wrap gap-1">
                        {d.supportedFormats.map((fmt) => (
                          <span
                            key={fmt}
                            className="px-1.5 py-0.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-secondary)]"
                          >
                            {fmt}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 text-[var(--ink-secondary)]">{d.description}</td>
                  </tr>
                ))}
                {!loadingInventory && (inventory?.decoders.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-[var(--ink-muted)]">
                      <span className="inline-flex items-center gap-1.5">
                        <AlertTriangle className="w-4 h-4" />
                        {tr(lang).decodersNoDecodersRegistered}
                      </span>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="px-4 py-2.5 border-t border-[var(--border-hairline)] bg-[var(--bg-well)] text-[11px] text-[var(--ink-muted)] flex items-center gap-2">
            <ShieldAlert className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
            <span>
              {tr(lang).decodersAllDecodersEnforce100msRegexTimeout}
            </span>
          </div>
        </div>
      )}

      {/* PANEL 4: Declarative Decoder Packs (Read-Only List & Validation Status) */}
      {effectivePanel === 'packs' && (
        <div className="space-y-4">
          <div className="dispatch-surface border border-[var(--border-hairline)] rounded-[3px] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {tr(lang).decodersPacksTitle}
                </h2>
                {packInventory && (
                  <span
                    className={`stamp ${
                      packInventory.directoryStatus === 'loaded'
                        ? 'stamp-verified'
                        : packInventory.directoryStatus === 'error'
                          ? 'stamp-critical'
                          : 'stamp-warning'
                    }`}
                  >
                    {packInventory.directoryStatus === 'loaded'
                      ? tr(lang).decodersPacksStatusLoaded
                      : packInventory.directoryStatus === 'missing'
                        ? tr(lang).decodersPacksStatusMissing
                        : packInventory.directoryStatus === 'error'
                          ? tr(lang).decodersPacksStatusError
                          : tr(lang).decodersPacksStatusDisabled}
                  </span>
                )}
              </div>
              <span className="text-xs font-tabular text-[var(--ink-muted)]">
                {packInventory
                  ? fmt(tr(lang).decodersPacksSnapshotMeta, {
                      generation: packInventory.generation,
                      loaded: packInventory.totalLoaded,
                      errors: packInventory.totalErrors,
                    })
                  : 'GET /api/decoders/packs'}
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-[var(--bg-well)] border-b border-[var(--border-hairline)] text-[var(--ink-muted)]">
                    <th className="py-2.5 px-4 font-medium">{tr(lang).decodersPacksColPriority}</th>
                    <th className="py-2.5 px-4 font-medium">{tr(lang).decodersPacksColId}</th>
                    <th className="py-2.5 px-4 font-medium">{tr(lang).decodersPacksColVersion}</th>
                    <th className="py-2.5 px-4 font-medium">{tr(lang).decodersPacksColVendor}</th>
                    <th className="py-2.5 px-4 font-medium">{tr(lang).decodersPacksColPrimitive}</th>
                    <th className="py-2.5 px-4 font-medium">{tr(lang).decodersPacksColLogSource}</th>
                    <th className="py-2.5 px-4 font-medium">{tr(lang).decodersPacksColSource}</th>
                    <th className="py-2.5 px-4 font-medium">{tr(lang).decodersPacksColStatus}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {(packInventory?.packs ?? []).map((pack) => (
                    <tr key={pack.id}>
                      <td className="py-2.5 px-4 font-tabular text-[var(--ink-muted)]">{pack.priority}</td>
                      <td className="py-2.5 px-4 font-tabular font-semibold text-[var(--ink-primary)] whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5">
                          <CheckCircle2 className="w-3.5 h-3.5 text-[var(--state-verified)]" />
                          {pack.id}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 font-tabular text-[var(--ink-secondary)]">{pack.version}</td>
                      <td className="py-2.5 px-4 text-[var(--ink-secondary)]">{pack.vendor}</td>
                      <td className="py-2.5 px-4">
                        <span className="stamp stamp-info">{pack.primitive}</span>
                      </td>
                      <td className="py-2.5 px-4 font-tabular text-[var(--ink-secondary)]">
                        {[pack.logSource.product, pack.logSource.service, pack.logSource.category]
                          .filter(Boolean)
                          .join(' / ')}
                      </td>
                      <td className="py-2.5 px-4 font-tabular text-[var(--ink-muted)]">{pack.source}</td>
                      <td className="py-2.5 px-4">
                        <span className="stamp stamp-verified">{tr(lang).decodersPacksStatusLoaded}</span>
                      </td>
                    </tr>
                  ))}
                  {!loadingInventory && (packInventory?.packs.length ?? 0) === 0 && (
                    <tr>
                      <td colSpan={8} className="py-8 text-center text-[var(--ink-muted)]">
                        {tr(lang).decodersPacksEmpty}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {packInventory && packInventory.errors.length > 0 && (
            <div className="dispatch-surface border border-[var(--state-critical-border)] rounded-[3px] overflow-hidden">
              <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-[var(--state-critical)]" />
                <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {tr(lang).decodersPacksValidationErrorsTitle} ({packInventory.errors.length})
                </h3>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-[var(--bg-well)] border-b border-[var(--border-hairline)] text-[var(--ink-muted)]">
                      <th className="py-2 px-4 font-medium">{tr(lang).decodersPacksColSource}</th>
                      <th className="py-2 px-4 font-medium">{tr(lang).decodersPacksColId}</th>
                      <th className="py-2 px-4 font-medium">{tr(lang).decodersPacksColErrorCode}</th>
                      <th className="py-2 px-4 font-medium">{tr(lang).decodersPacksColErrorMessage}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-hairline)]">
                    {packInventory.errors.map((err, idx) => (
                      <tr key={`${err.source}-${err.code}-${idx}`}>
                        <td className="py-2 px-4 font-tabular text-[var(--ink-secondary)] whitespace-nowrap">{err.source}</td>
                        <td className="py-2 px-4 font-tabular text-[var(--ink-muted)]">{err.packId ?? '—'}</td>
                        <td className="py-2 px-4">
                          <span className="stamp stamp-critical">{err.code}</span>
                        </td>
                        <td className="py-2 px-4 text-[var(--ink-primary)]">{err.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
