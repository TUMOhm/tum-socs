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
    let edgeCount = 0;

    for (const edge of data.edges) {
      if (edge.source !== node.id && edge.target !== node.id) continue;
      edgeCount += edge.count;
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
      eventCount: Math.max(node.value, edgeCount, 1),
    });
  }

  located.sort((a, b) => b.eventCount - a.eventCount);
  return { located, unlocatedCount, privateIpCount };
}

export function buildArcSvgPath(
  fromLonLat: [number, number],
  toLonLat: [number, number],
  interpolate: (a: [number, number], b: [number, number]) => (t: number) => [number, number],
  project: (lonLat: [number, number]) => [number, number] | null,
  steps = 20,
): string | null {
  const interp = interpolate(fromLonLat, toLonLat);
  const pts: string[] = [];
  for (let i = 0; i <= steps; i++) {
    const p = project(interp(i / steps));
    if (!p || Number.isNaN(p[0]) || Number.isNaN(p[1])) return null;
    pts.push(`${i === 0 ? 'M' : 'L'}${p[0].toFixed(2)},${p[1].toFixed(2)}`);
  }
  return pts.join(' ');
}
