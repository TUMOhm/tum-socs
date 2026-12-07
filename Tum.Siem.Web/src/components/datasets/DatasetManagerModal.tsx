// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect } from 'react';
import { Database, CheckCircle2, AlertTriangle, Play, X } from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import type { DatasetCatalogResponse, DatasetOperationResult } from '../../types/auth';
import { translations, type Language } from '../../i18n/translations';

interface DatasetManagerModalProps {
  isOpen: boolean;
  onClose: () => void;
  onDatasetChanged: () => void;
  lang: Language;
}

export const DatasetManagerModal: React.FC<DatasetManagerModalProps> = ({
  isOpen,
  onClose,
  onDatasetChanged,
  lang,
}) => {
  const [catalog, setCatalog] = useState<DatasetCatalogResponse | null>(null);
  const [loadingId, setLoadingId] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<DatasetOperationResult | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);

  const t = translations[lang];
  const isTh = lang === 'th';

  useEffect(() => {
    if (!isOpen) return;
    let active = true;
    siemApi
      .getDatasetCatalog()
      .then((data) => {
        if (!active) return;
        setCatalog(data);
        setModalError(null);
      })
      .catch((err) => {
        if (!active) return;
        setModalError(err instanceof Error ? err.message : 'Unable to load dataset catalog');
      });
    return () => {
      active = false;
    };
  }, [isOpen]);

  if (!isOpen) return null;

  const handleLoad = async (datasetId: string) => {
    setLoadingId(datasetId);
    setLastResult(null);
    setModalError(null);
    try {
      const res = await siemApi.loadDataset(datasetId, 50);
      setLastResult(res);
      onDatasetChanged();
    } catch (err: unknown) {
      setModalError(err instanceof Error ? err.message : 'Error loading dataset');
    } finally {
      setLoadingId(null);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75">
      <div className="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] w-full max-w-3xl max-h-[90vh] flex flex-col overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)]">
          <div>
            <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
              {t.datasetModalTitle}
            </h3>
            <p className="text-xs text-[var(--ink-secondary)] mt-0.5">
              {t.datasetModalDesc}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dataset manager"
            className="text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] p-1 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="overflow-y-auto flex-1">
          {modalError && (
            <div className="mx-5 mt-4 p-3 rounded-[2px] border border-[var(--state-critical-border)] bg-[var(--state-critical-tint)] text-[var(--state-critical)] text-xs font-tabular flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{modalError}</span>
              </div>
              <button
                type="button"
                onClick={() => setModalError(null)}
                aria-label="Dismiss error"
                className="p-0.5 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          {lastResult && (
            <div
              className={`mx-5 mt-4 p-3 rounded-[2px] border text-xs font-tabular flex items-start gap-2 ${
                lastResult.success
                  ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                  : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
              }`}
            >
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold">{lastResult.message}</p>
                {lastResult.ingestedCount > 0 && (
                  <div className="mt-1 space-y-0.5 text-[11px] text-[var(--ink-secondary)]">
                    <div>Ingested: {lastResult.ingestedCount} | Threats: {lastResult.threatMatchesCount}</div>
                    <div className="break-all">Merkle Root: {lastResult.globalMerkleRoot}</div>
                  </div>
                )}
              </div>
            </div>
          )}

          <div className="divide-y divide-[var(--border-hairline)]">
            {catalog?.datasets.map((item) => {
              const isLoading = loadingId === item.id;
              return (
                <div
                  key={item.id}
                  className="px-5 py-3.5 flex flex-col md:flex-row md:items-center justify-between gap-3"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-[var(--ink-primary)] text-xs">{item.name}</span>
                      <span className="stamp stamp-info">{item.category}</span>
                      <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
                        {item.recordCount} {t.records}
                      </span>
                    </div>
                    <p className="text-xs text-[var(--ink-secondary)] leading-relaxed">
                      {item.description}
                    </p>
                    <div className="text-[11px] font-tabular text-[var(--ink-muted)]">
                      Source: {item.source} | MITRE: {item.mitreTechniques.join(', ')}
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => handleLoad(item.id)}
                    disabled={isLoading}
                    className="px-3.5 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs shrink-0 flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <Play className={`w-3 h-3 ${isLoading ? 'animate-spin' : 'fill-current'}`} />
                    <span>{isLoading ? t.btnLoadingDataset : t.btnLoadDataset}</span>
                  </button>
                </div>
              );
            })}
          </div>

          <div className="px-5 py-3 border-t border-[var(--border-hairline)] flex justify-end">
            <button
              type="button"
              onClick={() => handleLoad('all')}
              disabled={loadingId === 'all'}
              className="px-3.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[var(--ink-primary)] font-medium text-xs flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <Database className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
              <span>{loadingId === 'all' ? t.btnLoadingDataset : isTh ? 'โหลดชุดข้อมูลทั้งหมด' : 'Load All Datasets'}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
