// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import { KeyRound, Plus, Trash2, Copy, Check } from 'lucide-react';
import { telemetryApi, type ReadOnlyApiKeyItem } from '../../api/telemetryApi';

const AVAILABLE_SCOPES = ['logs:read', 'radar:read', 'alerts:read', 'agents:read'] as const;

export const ReadOnlyApiKeysPanel: React.FC = () => {
  const [keys, setKeys] = useState<ReadOnlyApiKeyItem[]>([]);
  const [name, setName] = useState<string>('');
  const [scopes, setScopes] = useState<string[]>(['logs:read', 'radar:read']);
  const [expiresInDays, setExpiresInDays] = useState<number>(90);
  const [createdKey, setCreatedKey] = useState<string | null>(null);
  const [copied, setCopied] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadKeys = useCallback(async () => {
    try {
      const list = await telemetryApi.listKeys();
      setKeys(list);
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to load read-only API keys');
    }
  }, []);

  useEffect(() => {
    const t = setTimeout(() => void loadKeys(), 0);
    return () => clearTimeout(t);
  }, [loadKeys]);

  const toggleScope = (scope: string) => {
    setScopes((prev) =>
      prev.includes(scope) ? (prev.length > 1 ? prev.filter((s) => s !== scope) : prev) : [...prev, scope],
    );
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setError(null);
    try {
      const res = await telemetryApi.createKey(name.trim(), scopes, expiresInDays);
      setCreatedKey(res.plaintextKey);
      setName('');
      await loadKeys();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create read-only key');
    }
  };

  const handleRevoke = async (keyId: string) => {
    setError(null);
    try {
      await telemetryApi.revokeKey(keyId);
      await loadKeys();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to revoke key');
    }
  };

  return (
    <section className="dispatch-surface p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-[var(--accent-dispatch)]" />
          <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
            Read-Only Telemetry API Keys (Grafana / External Apps)
          </h3>
        </div>
        <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
          GET /api/telemetry/query · /api/telemetry/export · /api/telemetry/summary
        </span>
      </div>

      <form onSubmit={(e) => void handleCreate(e)} className="flex flex-wrap items-end gap-2 text-xs">
        <div>
          <label htmlFor="ro-key-name" className="block text-[11px] text-[var(--ink-muted)] mb-1">Key Name</label>
          <input
            id="ro-key-name"
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Grafana SOC Board"
            className="px-2.5 py-1.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-strong)] text-[var(--ink-primary)] font-tabular"
          />
        </div>
        <div>
          <label htmlFor="ro-key-expires" className="block text-[11px] text-[var(--ink-muted)] mb-1">Expires (Days)</label>
          <input
            id="ro-key-expires"
            type="number"
            min={1}
            max={3650}
            value={expiresInDays}
            onChange={(e) => setExpiresInDays(Number(e.target.value) || 90)}
            className="w-24 px-2.5 py-1.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-strong)] text-[var(--ink-primary)] font-tabular"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2 pb-1">
          {AVAILABLE_SCOPES.map((sc) => (
            <label key={sc} className="inline-flex items-center gap-1 font-tabular text-[11px] text-[var(--ink-secondary)] cursor-pointer">
              <input
                type="checkbox"
                checked={scopes.includes(sc)}
                onChange={() => toggleScope(sc)}
                className="accent-[var(--accent-dispatch)]"
              />
              <span>{sc}</span>
            </label>
          ))}
        </div>
        <button
          type="submit"
          className="px-3 py-1.5 rounded-[2px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] font-semibold inline-flex items-center gap-1 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>Create Key</span>
        </button>
      </form>

      {error && (
        <div className="text-xs font-tabular text-[var(--state-critical)]">{error}</div>
      )}

      {loadError && (
        <div className="flex items-center justify-between gap-2 text-xs font-tabular text-[var(--state-critical)]">
          <span>{loadError}</span>
          <button
            type="button"
            onClick={() => void loadKeys()}
            className="px-2 py-0.5 rounded-[2px] border border-[var(--border-strong)] bg-[var(--bg-elevated)] text-[var(--ink-primary)] cursor-pointer"
          >
            Retry
          </button>
        </div>
      )}

      {createdKey && (
        <div className="dispatch-well p-3 space-y-1.5">
          <div className="text-[11px] text-[var(--state-warning)]">
            Copy this read-only API key now (shown once). Pass via <code>X-Api-Key</code> or <code>Authorization: Bearer</code>.
          </div>
          <div className="flex items-center gap-2">
            <code className="flex-1 px-2.5 py-1.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-strong)] font-tabular text-xs text-[var(--accent-dispatch)] break-all">
              {createdKey}
            </code>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(createdKey);
                setCopied(true);
                setTimeout(() => setCopied(false), 1500);
              }}
              className="px-2.5 py-1.5 rounded-[2px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs inline-flex items-center gap-1 cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-[var(--state-verified)]" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        </div>
      )}

      {keys.length > 0 && (
        <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[2px]">
          {keys.map((k) => (
            <div key={k.keyId} className="px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs font-tabular">
              <div className="space-x-2">
                <span className="font-semibold text-[var(--ink-primary)]">{k.name}</span>
                <span className="text-[var(--ink-muted)]">{k.keyPrefix}</span>
                <span className="text-[11px] text-[var(--ink-secondary)]">[{k.scopes.join(', ')}]</span>
                {k.revoked && <span className="stamp stamp-critical">REVOKED</span>}
              </div>
              {!k.revoked && (
                <button
                  type="button"
                  onClick={() => void handleRevoke(k.keyId)}
                  className="text-[var(--ink-muted)] hover:text-[var(--state-critical)] inline-flex items-center gap-1 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Revoke</span>
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
};
