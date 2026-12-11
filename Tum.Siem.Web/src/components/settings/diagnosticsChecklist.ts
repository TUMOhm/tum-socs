// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { AgentsFleetSummary, DiagnosticsReport } from '../../api/operationsApi';
import type { SystemStatus, ThreatDashboardSummary } from '../../types/siem';

export type ChecklistStepState = 'done' | 'not_yet';

export type Day0StepId =
  | 'stack_healthy'
  | 'first_log_received'
  | 'agent_enrolled'
  | 'sigma_detection_fired'
  | 'dashboard_shows_data';

export interface Day0ChecklistInput {
  diagnostics?: DiagnosticsReport | null;
  status?: SystemStatus | null;
  liveEventsCount?: number | null;
  agentsSummary?: AgentsFleetSummary | null;
  dashboardSummary?: ThreatDashboardSummary | null;
}

export interface Day0ChecklistStep {
  id: Day0StepId;
  state: ChecklistStepState;
  observedCount?: number | null;
  secondaryCount?: number | null;
}

/**
 * Derives the 5 Day-0 quick-start checklist steps purely from live API responses.
 * Unknown, unavailable, or unauthorized inputs always evaluate to 'not_yet' (never fabricated).
 */
export function deriveDay0Checklist(input: Day0ChecklistInput): Day0ChecklistStep[] {
  const { diagnostics, status, liveEventsCount, agentsSummary, dashboardSummary } = input;

  // 1. Stack healthy: diagnostics loaded with 0 failed checks AND status reports intact chain & healthy control plane.
  const stackHealthy =
    diagnostics != null &&
    diagnostics.summary.failCount === 0 &&
    diagnostics.overallStatus !== 'fail' &&
    status != null &&
    status.chainIntact === true &&
    status.controlPlaneHealthy !== false;

  // 2. First test log received: at least one live ledger entry returned OR ledger hash moved past genesis.
  const hasNonGenesisHash =
    status != null &&
    typeof status.lastTamperProofHash === 'string' &&
    status.lastTamperProofHash.trim().length > 0 &&
    status.lastTamperProofHash !== 'GENESIS_LEGAL_SEAL';
  const hasLiveEvents = typeof liveEventsCount === 'number' && liveEventsCount > 0;
  const firstLogReceived = hasLiveEvents || hasNonGenesisHash;

  // 3. Agent enrolled: fleet endpoint reports >= 1 enrolled agent.
  const agentTotal = agentsSummary?.totalCount ?? null;
  const agentActive = agentsSummary?.activeCount ?? null;
  const agentEnrolled = typeof agentTotal === 'number' && agentTotal > 0;

  // 4. Sigma detection fired: dashboard summary reports >= 1 severity alert or MITRE technique hit.
  const alertTotal =
    dashboardSummary != null
      ? dashboardSummary.criticalAlertsCount +
        dashboardSummary.highAlertsCount +
        dashboardSummary.mediumAlertsCount +
        dashboardSummary.lowAlertsCount
      : null;
  const mitreHitCount =
    dashboardSummary?.mitreTechniquesSummary != null
      ? Object.values(dashboardSummary.mitreTechniquesSummary).reduce((acc, v) => acc + (typeof v === 'number' ? v : 0), 0)
      : 0;
  const sigmaDetectionFired =
    dashboardSummary != null && ((alertTotal ?? 0) > 0 || mitreHitCount > 0);

  // 5. Dashboard shows data: live analytics summary has ingested >= 1 event.
  const ingestedTotal = dashboardSummary?.totalEventsIngested ?? null;
  const dashboardShowsData = typeof ingestedTotal === 'number' && ingestedTotal > 0;

  return [
    {
      id: 'stack_healthy',
      state: stackHealthy ? 'done' : 'not_yet',
      observedCount: diagnostics?.summary.passedCount ?? null,
      secondaryCount: diagnostics?.summary.failCount ?? null,
    },
    {
      id: 'first_log_received',
      state: firstLogReceived ? 'done' : 'not_yet',
      observedCount: typeof liveEventsCount === 'number' ? liveEventsCount : null,
    },
    {
      id: 'agent_enrolled',
      state: agentEnrolled ? 'done' : 'not_yet',
      observedCount: agentTotal,
      secondaryCount: agentActive,
    },
    {
      id: 'sigma_detection_fired',
      state: sigmaDetectionFired ? 'done' : 'not_yet',
      observedCount: alertTotal != null ? Math.max(alertTotal, mitreHitCount) : null,
    },
    {
      id: 'dashboard_shows_data',
      state: dashboardShowsData ? 'done' : 'not_yet',
      observedCount: ingestedTotal,
    },
  ];
}
