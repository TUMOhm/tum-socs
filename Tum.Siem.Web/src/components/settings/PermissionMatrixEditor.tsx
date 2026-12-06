// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';
import { CheckSquare, Square, RotateCcw } from 'lucide-react';
import type { PermissionDefinition } from '../../types/auth';
import type { Language } from '../../i18n/translations';
import {
  ALL_PERMISSION_CODES,
  DEFAULT_ROLE_PRESETS,
  PERMISSION_MATRIX_ROWS,
  PERMISSION_META_MAP,
  type PermissionCode,
} from '../../utils/permissions';

interface PermissionMatrixEditorProps {
  lang: Language;
  selectedPermissions: string[];
  onChange: (nextPermissions: string[]) => void;
  role?: string;
  roleTemplates?: Record<string, string[]>;
  catalog?: PermissionDefinition[];
  disabled?: boolean;
  compact?: boolean;
  mode?: 'user' | 'group';
}

type MatrixColumnKey = 'read' | 'write' | 'del' | 'operate';

function areSetsEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const setA = new Set(a);
  return b.every((item) => setA.has(item));
}

export const PermissionMatrixEditor: React.FC<PermissionMatrixEditorProps> = ({
  lang,
  selectedPermissions,
  onChange,
  role = 'SOCAnalyst',
  roleTemplates = {},
  catalog,
  disabled = false,
  compact = false,
  mode = 'user',
}) => {
  const isTh = lang === 'th';
  const selectedSet = new Set(selectedPermissions);

  const allCodes = (catalog && catalog.length > 0 ? catalog.map((c) => c.code) : ALL_PERMISSION_CODES) as string[];
  const totalCount = allCodes.length;

  const presetPermissions: string[] =
    roleTemplates[role] ?? DEFAULT_ROLE_PRESETS[role] ?? [];
  const matchesPreset = mode === 'user' && areSetsEqual(selectedPermissions, presetPermissions);

  const toggleCodes = (codes: (string | undefined)[], forceOn?: boolean) => {
    if (disabled) return;
    const targets = codes.filter((c): c is string => Boolean(c));
    if (targets.length === 0) return;

    const allSelected = targets.every((c) => selectedSet.has(c));
    const shouldAdd = forceOn !== undefined ? forceOn : !allSelected;
    const next = new Set(selectedPermissions);
    for (const c of targets) {
      if (shouldAdd) next.add(c);
      else next.delete(c);
    }
    onChange(allCodes.filter((c) => next.has(c)));
  };

  const toggleColumn = (col: MatrixColumnKey) => {
    const colCodes = PERMISSION_MATRIX_ROWS.map((r) => r[col]);
    toggleCodes(colCodes);
  };

  const readAllCodes = PERMISSION_MATRIX_ROWS.map((r) => r.read).filter((c): c is PermissionCode => Boolean(c));

  const renderCell = (code?: PermissionCode) => {
    if (!code) {
      return (
        <td className="py-2 px-2.5 text-center text-[var(--ink-muted)]/40 select-none">—</td>
      );
    }

    const meta = PERMISSION_META_MAP[code];
    const checked = selectedSet.has(code);
    const shortLabel = isTh ? meta?.nameTh ?? code : meta?.nameEn ?? code;
    const tooltip = isTh
      ? `${meta?.nameTh ?? code} (${code}) — ${meta?.descriptionTh ?? ''}`
      : `${meta?.nameEn ?? code} (${code}) — ${meta?.descriptionEn ?? ''}`;

    return (
      <td className="py-2 px-2.5 align-top">
        <label
          title={tooltip}
          className={`flex items-start gap-2 rounded-[3px] px-2 py-1.5 border transition-colors ${
            checked
              ? 'bg-[var(--bg-elevated)] border-[var(--accent-dispatch)]/60 text-[var(--ink-primary)]'
              : 'bg-[var(--bg-well)] border-[var(--border-hairline)] text-[var(--ink-secondary)]'
          } ${disabled ? 'opacity-65 cursor-not-allowed' : 'cursor-pointer hover:border-[var(--border-strong)]'}`}
        >
          <input
            type="checkbox"
            checked={checked}
            disabled={disabled}
            aria-label={`${shortLabel} (${code})`}
            onChange={() => toggleCodes([code])}
            className="mt-0.5 w-3.5 h-3.5 accent-[var(--accent-dispatch)] shrink-0 cursor-pointer disabled:cursor-not-allowed"
          />
          <div className="min-w-0 leading-tight">
            <div className="text-[11px] font-medium truncate">{shortLabel}</div>
            {!compact && (
              <code className="text-[10px] font-tabular text-[var(--accent-dispatch)] block mt-0.5">
                {code}
              </code>
            )}
          </div>
        </label>
      </td>
    );
  };

  return (
    <div role="region" aria-label={isTh ? 'ตารางสิทธิ์แบบละเอียด' : 'Granular Permission Matrix'} className="space-y-3">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[var(--border-hairline)]">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-[var(--ink-primary)]">
            {isTh ? 'ตารางสิทธิ์แบบละเอียด (CRUD & Action Matrix)' : 'Granular CRUD & Action Permission Matrix'}
          </span>
          <span className="stamp stamp-info">
            {selectedPermissions.length} / {totalCount}
          </span>
          {mode === 'user' ? (
            <span className={`stamp ${matchesPreset ? 'stamp-verified' : 'stamp-warning'}`}>
              {matchesPreset
                ? `${role.toUpperCase()} PRESET`
                : isTh
                ? 'กำหนดเอง (CUSTOM)'
                : 'CUSTOM OVERRIDE'}
            </span>
          ) : (
            <span className="stamp stamp-info">
              {isTh ? 'นโยบายกลุ่ม (GROUP POLICY)' : 'GROUP POLICY'}
            </span>
          )}
        </div>

        {!disabled && (
          <div className="flex flex-wrap items-center gap-1.5">
            {mode === 'user' ? (
              <button
                type="button"
                onClick={() => onChange([...presetPermissions])}
                className="px-2 py-1 rounded-[2px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] font-tabular text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
              >
                <RotateCcw className="w-3 h-3 text-[var(--accent-dispatch)]" />
                <span>{isTh ? `ใช้ค่าเริ่มต้น ${role}` : `Reset to ${role}`}</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => onChange(allCodes.filter((c) => readAllCodes.includes(c as PermissionCode)))}
                className="px-2 py-1 rounded-[2px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] font-tabular text-[var(--ink-primary)] cursor-pointer"
              >
                {isTh ? 'สิทธิ์อ่านอย่างเดียว (Read-Only)' : 'Read-Only'}
              </button>
            )}
            <button
              type="button"
              onClick={() => onChange([...allCodes])}
              className="px-2 py-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
            >
              {isTh ? 'เลือกทั้งหมด' : 'All'}
            </button>
            <button
              type="button"
              onClick={() => onChange([])}
              className="px-2 py-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
            >
              {isTh ? 'ล้างทั้งหมด' : 'None'}
            </button>
          </div>
        )}
      </div>

      {/* Tabular CRUD + Action Permission Matrix */}
      <div
        className={`overflow-x-auto border border-[var(--border-hairline)] rounded-[3px] ${
          compact ? 'max-h-[380px] overflow-y-auto' : ''
        }`}
      >
        <table aria-label={isTh ? 'เมทริกซ์สิทธิ์' : 'Permission matrix'} className="w-full text-left border-collapse text-xs">
          <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-secondary)] sticky top-0 z-10">
            <tr>
              <th className="py-2.5 px-3 font-semibold">{isTh ? 'โมดูล / ทรัพยากร' : 'Resource / Module'}</th>
              {(
                [
                  { key: 'read', th: 'ดูข้อมูล (Read)', en: 'Read / View' },
                  { key: 'write', th: 'สร้าง / แก้ไข (Write)', en: 'Create & Edit' },
                  { key: 'del', th: 'ลบ / เพิกถอน (Delete)', en: 'Delete / Revoke' },
                  { key: 'operate', th: 'ปฏิบัติการ / ส่งออก (Operate)', en: 'Operate / Export' },
                ] as const
              ).map((col) => (
                <th key={col.key} className="py-2.5 px-2.5 font-semibold">
                  {disabled ? (
                    <span>{isTh ? col.th : col.en}</span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => toggleColumn(col.key)}
                      aria-label={isTh ? `สลับสิทธิ์ทั้งคอลัมน์ ${col.th}` : `Toggle entire ${col.en} column`}
                      title={isTh ? 'คลิกเพื่อเลือก/ยกเลิกทั้งคอลัมน์' : 'Click to toggle entire column'}
                      className="inline-flex items-center gap-1 hover:text-[var(--accent-dispatch)] cursor-pointer"
                    >
                      <span>{isTh ? col.th : col.en}</span>
                    </button>
                  )}
                </th>
              ))}
              <th className="py-2.5 px-2.5 text-center font-semibold">{isTh ? 'ทั้งแถว' : 'Row'}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-hairline)]">
            {PERMISSION_MATRIX_ROWS.map((row) => {
              const rowCodes = [row.read, row.write, row.del, row.operate].filter(
                (c): c is PermissionCode => Boolean(c)
              );
              const allRowSelected = rowCodes.length > 0 && rowCodes.every((c) => selectedSet.has(c));

              return (
                <tr key={row.resourceKey} className="hover:bg-[var(--bg-rail)]/60">
                  <td className="py-2 px-3 font-medium text-[var(--ink-primary)] align-top whitespace-nowrap">
                    <div>{isTh ? row.titleTh : row.titleEn}</div>
                    <div className="text-[10px] font-tabular text-[var(--ink-muted)] mt-0.5">
                      {rowCodes.filter((c) => selectedSet.has(c)).length}/{rowCodes.length} granted
                    </div>
                  </td>
                  {renderCell(row.read)}
                  {renderCell(row.write)}
                  {renderCell(row.del)}
                  {renderCell(row.operate)}
                  <td className="py-2 px-2.5 text-center align-middle">
                    {!disabled && rowCodes.length > 0 && (
                      <button
                        type="button"
                        onClick={() => toggleCodes(rowCodes)}
                        aria-label={
                          allRowSelected
                            ? isTh
                              ? `ล้างสิทธิ์แถว ${row.titleTh}`
                              : `Clear row ${row.titleEn}`
                            : isTh
                            ? `เลือกสิทธิ์ทั้งแถว ${row.titleTh}`
                            : `Select row ${row.titleEn}`
                        }
                        title={allRowSelected ? 'Clear row' : 'Select row'}
                        className="p-1 rounded-[2px] text-[var(--accent-dispatch)] hover:bg-[var(--bg-elevated)] cursor-pointer"
                      >
                        {allRowSelected ? <CheckSquare className="w-4 h-4" /> : <Square className="w-4 h-4" />}
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};
