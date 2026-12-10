// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { IncidentSlaInfo, IncidentStatus } from '../../api/operationsApi';
import { fmt, tr, type Language } from '../../i18n/translations.ts';

/**
 * Statuses the incident list can be filtered by. No transition leads into `contained` any more, but cases stored
 * with it still exist and must stay findable.
 */
export const LIFECYCLE_FILTER_OPTIONS: readonly IncidentStatus[] = [
  'open',
  'investigating',
  'contained',
  'resolved',
  'false_positive',
];

export function formatDurationCompact(totalSeconds: number): string {
  const abs = Math.abs(Math.trunc(totalSeconds));
  if (abs < 60) {
    return `${abs}s`;
  }
  const totalMinutes = Math.floor(abs / 60);
  if (totalMinutes < 60) {
    return `${totalMinutes}m`;
  }
  const hours = Math.floor(totalMinutes / 60);
  const mins = totalMinutes % 60;
  if (hours < 24) {
    return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
  }
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`;
}

export function formatSlaTimeLabel(sla: IncidentSlaInfo, lang: Language): string {
  const dict = tr(lang);
  if (sla.activePhase === 'completed') {
    if (sla.status === 'unknown') return dict.incidentsSlaUnknown;
    return sla.status === 'breached' ? dict.incidentsSlaBreached : dict.incidentsSlaMet;
  }
  if (sla.remainingSeconds < 0) {
    return fmt(dict.incidentsSlaOverdue, { time: formatDurationCompact(sla.remainingSeconds) });
  }
  if (sla.remainingSeconds === 0) {
    return dict.incidentsSlaDueNow;
  }
  return fmt(dict.incidentsSlaRemaining, { time: formatDurationCompact(sla.remainingSeconds) });
}

export function formatSlaStatusLabel(status: string, lang: Language): string {
  const dict = tr(lang);
  switch (status.toLowerCase()) {
    case 'breached':
      return dict.incidentsSlaBreached;
    case 'at_risk':
      return dict.incidentsSlaAtRisk;
    case 'met':
      return dict.incidentsSlaMet;
    case 'unknown':
      return dict.incidentsSlaUnknown;
    default:
      return dict.incidentsSlaOk;
  }
}

export function getSlaStampClass(status: string): string {
  switch (status.toLowerCase()) {
    case 'breached':
      return 'stamp-critical';
    case 'at_risk':
      return 'stamp-warning';
    case 'met':
    case 'ok':
      return 'stamp-verified';
    default:
      return '';
  }
}

export function formatLifecycleStatusLabel(status: string, lang: Language): string {
  const dict = tr(lang);
  switch (status.toLowerCase()) {
    case 'open':
    case 'new':
      return dict.incidentsStateNew;
    case 'investigating':
      return dict.incidentsInvestigating;
    case 'contained':
      return dict.incidentsContained;
    case 'resolved':
      return dict.incidentsResolved;
    case 'false_positive':
      return dict.incidentsFalsePositive;
    default:
      return status;
  }
}

export function formatReasonCodeLabel(code: string, lang: Language): string {
  const dict = tr(lang);
  switch (code.toLowerCase()) {
    case 'remediated':
      return dict.incidentsReasonRemediated;
    case 'mitigated':
      return dict.incidentsReasonMitigated;
    case 'benign_true_positive':
      return dict.incidentsReasonBenignTruePositive;
    case 'false_positive_rule':
      return dict.incidentsReasonFalsePositiveRule;
    case 'duplicate_case':
      return dict.incidentsReasonDuplicateCase;
    case 'unable_to_reproduce':
      return dict.incidentsReasonUnableToReproduce;
    default:
      return code;
  }
}

/** Tracks the newest request, so a slower, older response cannot overwrite what the current filters returned. */
export function createLatestGuard() {
  let current = 0;
  return {
    begin(): () => boolean {
      const id = ++current;
      return () => id === current;
    },
    invalidate(): void {
      current += 1;
    },
  };
}
