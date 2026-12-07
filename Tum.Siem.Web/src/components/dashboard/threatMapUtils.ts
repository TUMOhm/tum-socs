// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { AttackGraphData, AttackGraphNode, AttackGraphNodeGeo } from '../../types/siem';

export type AttackCategory = 'all' | 'bruteForce' | 'exploit' | 'c2' | 'lateral';

export const PROVINCE_ZOOM_THRESHOLD = 3.2;

export function shouldShowProvinceLayer(scale: number): boolean {
  return scale >= PROVINCE_ZOOM_THRESHOLD;
}

export interface ThreatOriginPoint {
  node: AttackGraphNode;
  geo: AttackGraphNodeGeo;
  category: Exclude<AttackCategory, 'all'>;
  techniques: string[];
  targets: string[];
  eventCount: number;
}

export interface ThreatMapSummary {
  located: ThreatOriginPoint[];
  unlocatedCount: number;
  privateIpCount: number;
}

const BRUTE_HINTS = ['t1110', 'brute', 'spray', 'credential', 'password', 'login', 'auth'];
const LATERAL_HINTS = ['t1021', 'lateral', 'rdp', 'smb', 'winrm', 'ssh', 'pivot'];
const C2_HINTS = ['t1071', 't1078', 't1095', 'c2', 'beacon', 'exfil', 'command and control', 'token'];
const EXPLOIT_HINTS = ['t1190', 't1059', 'exploit', 'sqli', 'xss', 'rce', 'injection', 'execution'];

export function classifyNodeAttackCategory(
  nodeId: string,
  data: AttackGraphData,
): Exclude<AttackCategory, 'all'> {
  const nodeById = new Map(data.nodes.map((n) => [n.id, n]));
  const relatedText: string[] = [];

  for (const edge of data.edges) {
    if (edge.source !== nodeId && edge.target !== nodeId) continue;
    relatedText.push(edge.relation);
    const otherId = edge.source === nodeId ? edge.target : edge.source;
    const other = nodeById.get(otherId);
    if (other) {
      relatedText.push(other.id, other.label);
    }
  }

  const hay = relatedText.join(' ').toLowerCase();
  if (BRUTE_HINTS.some((h) => hay.includes(h))) return 'bruteForce';
  if (LATERAL_HINTS.some((h) => hay.includes(h))) return 'lateral';
  if (C2_HINTS.some((h) => hay.includes(h))) return 'c2';
  if (EXPLOIT_HINTS.some((h) => hay.includes(h))) return 'exploit';
  return 'exploit';
}

export function buildThreatMapOrigins(
  data: AttackGraphData | null,
  category: AttackCategory,
): ThreatMapSummary {
  if (!data) {
    return { located: [], unlocatedCount: 0, privateIpCount: 0 };
  }

  const nodeById = new Map(data.nodes.map((n) => [n.id, n]));
  const geoMap = data.nodeGeo ?? {};
  const located: ThreatOriginPoint[] = [];
  let unlocatedCount = 0;
  let privateIpCount = 0;

  for (const node of data.nodes) {
    if (node.type !== 'AttackerIp') continue;

    const nodeCategory = classifyNodeAttackCategory(node.id, data);
    if (category !== 'all' && nodeCategory !== category) continue;

    const geo = geoMap[node.id];
    if (!geo) {
      unlocatedCount += 1;
      continue;
    }
    if (geo.isPrivateIp) {
      privateIpCount += 1;
      continue;
    }
    if (typeof geo.latitude !== 'number' || typeof geo.longitude !== 'number') {
      unlocatedCount += 1;
      continue;
    }

    const techniques = new Set<string>();
    const targets = new Set<string>();
    let attacksEdgeCount = 0;
    let maxEdgeCount = 0;

    for (const edge of data.edges) {
      if (edge.source !== node.id && edge.target !== node.id) continue;
      if (edge.relation === 'Attacks') attacksEdgeCount += edge.count;
      maxEdgeCount = Math.max(maxEdgeCount, edge.count);
      const other = nodeById.get(edge.source === node.id ? edge.target : edge.source);
      if (!other) continue;
      if (other.type === 'MitreTechnique') techniques.add(other.label || other.id);
      else if (other.type === 'TargetAsset' || other.type === 'Application') targets.add(other.label || other.id);
    }

    located.push({
      node,
      geo,
      category: nodeCategory,
      techniques: Array.from(techniques),
      targets: Array.from(targets),
      eventCount: Math.max(node.value, attacksEdgeCount > 0 ? attacksEdgeCount : maxEdgeCount, 1),
    });
  }

  located.sort((a, b) => b.eventCount - a.eventCount);
  return { located, unlocatedCount, privateIpCount };
}

export function buildSphericalArcPath(
  fromLonLat: [number, number],
  toLonLat: [number, number],
  renderGeoLine: (line: { type: 'LineString'; coordinates: [[number, number], [number, number]] }) => string | null | undefined,
): string | null {
  const d = renderGeoLine({ type: 'LineString', coordinates: [fromLonLat, toLonLat] });
  return d && d.length > 0 ? d : null;
}
