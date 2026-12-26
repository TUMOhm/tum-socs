// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { TiptapDocumentAst } from '../components/compliance/tiptapAst';

export type ReportFontPreset = 'sarabun' | 'noto-sans-thai' | 'ibm-plex-sans-thai' | 'prompt' | 'system';
export type ReportAudience = 'executive' | 'itops' | 'technical' | 'custom';
export type ReportDeliveryChannel = 'email' | 's3';
export type ReportScheduleFrequency = 'daily' | 'weekly' | 'monthly';

export interface ReportTemplate {
  templateId: string;
  name: string;
  description: string;
  audience: ReportAudience;
  fontPreset: ReportFontPreset;
  windowDays: number;
  document: TiptapDocumentAst;
  isBuiltIn: boolean;
  createdBy: string;
  createdAtUtc: string;
  updatedAtUtc: string;
}

export interface SaveReportTemplatePayload {
  name: string;
  description: string;
  audience: ReportAudience;
  fontPreset: ReportFontPreset;
  windowDays: number;
  document: TiptapDocumentAst;
}

export interface ReportSchedule {
  scheduleId: string;
  templateId: string;
  name: string;
  frequency: ReportScheduleFrequency;
  dayOfWeek?: number | null;
  dayOfMonth?: number | null;
  hourUtc: number;
  minuteUtc: number;
  enabled: boolean;
  deliveryChannel: ReportDeliveryChannel;
  emailRecipients: string[];
  s3Prefix?: string | null;
  lastRunAtUtc?: string | null;
  nextRunAtUtc?: string | null;
  lastStatus?: string | null;
  createdBy: string;
  createdAtUtc: string;
  updatedAtUtc: string;
}

export interface SaveReportSchedulePayload {
  templateId: string;
  name: string;
  frequency: ReportScheduleFrequency;
  dayOfWeek?: number | null;
  dayOfMonth?: number | null;
  hourUtc: number;
  minuteUtc: number;
  enabled: boolean;
  deliveryChannel: ReportDeliveryChannel;
  emailRecipients: string[];
  s3Prefix?: string | null;
}

export interface ReportDeliveryRun {
  runId: string;
  scheduleId: string;
  templateId: string;
  deliveryChannel: ReportDeliveryChannel;
  status: string;
  summary: string;
  artifactLocation?: string | null;
  triggeredBy: string;
  executedAtUtc: string;
}

export interface ReportsCenterOverview {
  templates: ReportTemplate[];
  schedules: ReportSchedule[];
  recentDeliveries: ReportDeliveryRun[];
  smtpConfigured: boolean;
  s3ArchiveConfigured: boolean;
  availableFontPresets: ReportFontPreset[];
  availableKpiKeys: string[];
}

function getAuthHeader(): Record<string, string> {
  const token = localStorage.getItem('tum_siem_token');
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function handleJson<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let detail = `HTTP ${res.status}: ${res.statusText}`;
    try {
      const data = await res.json();
      if (data.detail) detail = data.detail;
      else if (data.title) detail = data.title;
      else if (data.message) detail = data.message;
    } catch {
      // ignore parse fallback
    }
    throw new Error(detail);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export const reportsCenterApi = {
  async getOverview(): Promise<ReportsCenterOverview> {
    const res = await fetch('/api/reports/center/overview', { headers: { ...getAuthHeader() } });
    return handleJson<ReportsCenterOverview>(res);
  },

  async createTemplate(payload: SaveReportTemplatePayload): Promise<ReportTemplate> {
    const res = await fetch('/api/reports/center/templates', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(payload),
    });
    return handleJson<ReportTemplate>(res);
  },

  async updateTemplate(templateId: string, payload: SaveReportTemplatePayload): Promise<ReportTemplate> {
    const res = await fetch(`/api/reports/center/templates/${encodeURIComponent(templateId)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(payload),
    });
    return handleJson<ReportTemplate>(res);
  },

  async deleteTemplate(templateId: string): Promise<void> {
    const res = await fetch(`/api/reports/center/templates/${encodeURIComponent(templateId)}`, {
      method: 'DELETE',
      headers: { ...getAuthHeader() },
    });
    return handleJson<void>(res);
  },

  async createSchedule(payload: SaveReportSchedulePayload): Promise<ReportSchedule> {
    const res = await fetch('/api/reports/center/schedules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(payload),
    });
    return handleJson<ReportSchedule>(res);
  },

  async updateSchedule(scheduleId: string, payload: SaveReportSchedulePayload): Promise<ReportSchedule> {
    const res = await fetch(`/api/reports/center/schedules/${encodeURIComponent(scheduleId)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', ...getAuthHeader() },
      body: JSON.stringify(payload),
    });
    return handleJson<ReportSchedule>(res);
  },

  async deleteSchedule(scheduleId: string): Promise<void> {
    const res = await fetch(`/api/reports/center/schedules/${encodeURIComponent(scheduleId)}`, {
      method: 'DELETE',
      headers: { ...getAuthHeader() },
    });
    return handleJson<void>(res);
  },

  async runScheduleNow(scheduleId: string): Promise<ReportDeliveryRun> {
    const res = await fetch(`/api/reports/center/schedules/${encodeURIComponent(scheduleId)}/run`, {
      method: 'POST',
      headers: { ...getAuthHeader() },
    });
    return handleJson<ReportDeliveryRun>(res);
  },
};
