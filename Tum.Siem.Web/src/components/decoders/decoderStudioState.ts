// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Pure helpers for the Decoder Studio: click-to-map token assignment, mapping suggestions and light draft checks.
// The server stays the authority: every draft is re-validated by the same parser and limits as a pack file.
import type {
  DecoderStudioCandidate,
  DecoderStudioDraft,
  DecoderStudioFieldHint,
  DecoderStudioToken,
} from '../../api/decoderStudioApi';

/** The 12 core normalized targets a pack maps extracted keys onto. */
export const CORE_TARGETS = [
  'client_ip',
  'destination_ip',
  'source_port',
  'destination_port',
  'protocol',
  'user_id',
  'hostname',
  'application_name',
  'action',
  'severity',
  'timestamp',
  'message',
] as const;

/** Further normalized targets supported by the pack format. */
export const EXTENDED_TARGETS = ['http_method', 'request_path', 'status_code', 'event_name', 'category'] as const;

export const NORMALIZED_TARGETS = [...CORE_TARGETS, ...EXTENDED_TARGETS] as const;
export type NormalizedTarget = (typeof NORMALIZED_TARGETS)[number];

export const LOGSOURCE_FIELDS = ['product', 'service', 'category'] as const;
export type LogsourceField = (typeof LOGSOURCE_FIELDS)[number];

export const MAX_IDENTIFIER_LENGTH = 64;
export const MAX_LITERALS = 16;
export const MAX_LITERAL_LENGTH = 128;
export const MAX_MAPPED_FIELDS = 64;
export const MAX_VERSION_LENGTH = 32;
export const MAX_SAMPLE_LENGTH = 32768;

export type MappingTarget =
  | { kind: 'normalized'; key: NormalizedTarget }
  | { kind: 'attribute'; key: string }
  | { kind: 'logsource'; key: LogsourceField };

/** Serializes a target as a stable string id such as `normalized:client_ip`. */
export function targetId(target: MappingTarget): string {
  return `${target.kind}:${target.key}`;
}

export function parseTargetId(id: string): MappingTarget | null {
  const sep = id.indexOf(':');
  if (sep < 0) return null;
  const kind = id.slice(0, sep);
  const key = id.slice(sep + 1);
  if (kind === 'normalized' && (NORMALIZED_TARGETS as readonly string[]).includes(key)) {
    return { kind, key: key as NormalizedTarget };
  }
  if (kind === 'attribute' && isValidAttributeName(key)) return { kind, key };
  if (kind === 'logsource' && (LOGSOURCE_FIELDS as readonly string[]).includes(key)) {
    return { kind, key: key as LogsourceField };
  }
  return null;
}

/** Attribute names follow the TumLogAttributes key rules enforced server-side. */
export function isValidAttributeName(name: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name);
}

/** Turns an arbitrary token key into a valid attribute name (empty string when nothing usable remains). */
export function toAttributeName(key: string): string {
  const cleaned = key.replace(/[^A-Za-z0-9_.-]/g, '_').replace(/^[^A-Za-z0-9]+/, '');
  return cleaned.slice(0, MAX_IDENTIFIER_LENGTH);
}

/** Logsource tags are lowercase `[a-z0-9._/-]`; a token value is coerced to that shape. */
export function toLogsourceTag(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._/-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, MAX_IDENTIFIER_LENGTH);
}

export function isValidLogsourceTag(value: string): boolean {
  return /^[a-z0-9._/-]{1,64}$/.test(value);
}

export function isValidPackId(id: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id);
}

// ---------------------------------------------------------------------------
// Token -> target suggestions (common vendor key names)
// ---------------------------------------------------------------------------

const SUGGESTIONS: Record<NormalizedTarget, readonly string[]> = {
  client_ip: ['src', 'srcip', 'src_ip', 'sourceip', 'source_ip', 'sip', 'client', 'clientip', 'client_ip', 'remip', 'calleripaddress', 'ipaddress'],
  destination_ip: ['dst', 'dstip', 'dst_ip', 'destip', 'destinationip', 'destination_ip', 'dip', 'locip'],
  source_port: ['spt', 'srcport', 'src_port', 'sport', 'sourceport', 'source_port'],
  destination_port: ['dpt', 'dstport', 'dst_port', 'dport', 'destinationport', 'destination_port'],
  protocol: ['proto', 'protocol', 'ipprotocol'],
  user_id: ['user', 'username', 'user_id', 'userid', 'suser', 'usr', 'account', 'accountname', 'userprincipalname'],
  hostname: ['host', 'hostname', 'devname', 'dvchost', 'computer', 'computername', 'device', 'devicename'],
  application_name: ['app', 'appname', 'application', 'application_name', 'program', 'process'],
  action: ['act', 'action', 'outcome', 'result', 'disposition', 'verdict'],
  severity: ['sev', 'severity', 'level', 'priority', 'loglevel'],
  timestamp: ['ts', 'time', 'timestamp', 'eventtime', 'datetime', 'date', '@timestamp'],
  message: ['msg', 'message', 'description', 'desc', 'reason'],
  http_method: ['method', 'httpmethod', 'http_method', 'requestmethod'],
  request_path: ['url', 'uri', 'path', 'request', 'requesturl', 'request_path'],
  status_code: ['status', 'statuscode', 'status_code', 'httpstatus', 'responsecode'],
  event_name: ['event', 'eventname', 'event_name', 'signature', 'attack', 'alertname', 'operationname'],
  category: ['cat', 'category', 'eventcategory', 'type'],
};

const SUGGESTION_LOOKUP: ReadonlyMap<string, NormalizedTarget> = new Map(
  (Object.entries(SUGGESTIONS) as [NormalizedTarget, readonly string[]][]).flatMap(([target, keys]) =>
    keys.map((k) => [k, target] as const),
  ),
);

/** Suggests a normalized target for an extracted key, or null when the name is not a known vendor spelling. */
export function suggestTarget(tokenKey: string): NormalizedTarget | null {
  const last = tokenKey.split('.').pop() ?? tokenKey;
  const normalized = last.trim().toLowerCase();
  return SUGGESTION_LOOKUP.get(normalized) ?? SUGGESTION_LOOKUP.get(normalized.replace(/[-_\s]/g, '')) ?? null;
}

/** Finds the first token whose suggested target equals the given target (for "fix this hint" actions). */
export function findTokenForTarget(tokens: readonly DecoderStudioToken[], target: string): DecoderStudioToken | null {
  return tokens.find((t) => suggestTarget(t.key) === target) ?? null;
}

// ---------------------------------------------------------------------------
// Draft construction and mapping
// ---------------------------------------------------------------------------

export function emptyDraft(): DecoderStudioDraft {
  return {
    id: '',
    version: '1.0.0',
    vendor: '',
    name: '',
    description: '',
    priority: null,
    format: null,
    eventName: null,
    category: null,
    severity: null,
    logSource: { product: '', service: '', category: '' },
    match: { literals: [], condition: 'any', ignoreCase: false, excludeLiterals: [] },
    parse: { primitive: 'kv', headers: [] },
    mappings: { normalized: {}, attributes: {}, keepUnmapped: true },
  };
}

function cloneDraft(draft: DecoderStudioDraft): DecoderStudioDraft {
  return {
    ...draft,
    logSource: { ...draft.logSource },
    match: { ...draft.match, literals: [...draft.match.literals], excludeLiterals: [...draft.match.excludeLiterals] },
    parse: { ...draft.parse, headers: [...draft.parse.headers] },
    mappings: {
      keepUnmapped: draft.mappings.keepUnmapped,
      normalized: Object.fromEntries(Object.entries(draft.mappings.normalized).map(([k, v]) => [k, [...v]])),
      attributes: Object.fromEntries(Object.entries(draft.mappings.attributes).map(([k, v]) => [k, [...v]])),
    },
  };
}

/**
 * Suggests one literal the router can pre-match on. Only structural markers (format tags and key names) are ever
 * suggested: a raw sample value could be personal data and must never be pre-filled into a saved pack, so formats
 * without a known marker return an empty string and the administrator supplies a stable literal.
 */
export function suggestMatchLiteral(candidate: DecoderStudioCandidate, sample: string): string {
  const line = sample.trim();
  let literal = '';
  switch (candidate.primitive) {
    case 'cef_leef':
      literal = line.includes('LEEF:') ? 'LEEF:' : 'CEF:';
      break;
    case 'kv': {
      const firstKey = candidate.tokens[0]?.key;
      literal = firstKey && line.includes(`${firstKey}=`) ? `${firstKey}=` : '';
      break;
    }
    case 'json': {
      const firstKey = candidate.tokens[0]?.key?.split('.')[0];
      literal = firstKey ? `"${firstKey}"` : '{';
      break;
    }
    default:
      literal = '';
  }
  return literal.slice(0, MAX_LITERAL_LENGTH);
}

export interface BuildDraftOptions {
  /** Keep the draft's own parser (a loaded pack): analysis then only supplies tokens, never replaces the parse. */
  keepParser?: boolean;
}

/** Starts a draft from the chosen primitive candidate, keeping any metadata the user already typed. */
export function buildDraftFromCandidate(
  candidate: DecoderStudioCandidate,
  sample: string,
  existing?: DecoderStudioDraft | null,
  options: BuildDraftOptions = {},
): DecoderStudioDraft {
  const base = existing ? cloneDraft(existing) : emptyDraft();
  if (existing && options.keepParser) return base;
  base.parse = { ...candidate.parse, headers: [...candidate.parse.headers] };
  const literal = suggestMatchLiteral(candidate, sample);
  if (base.match.literals.length === 0 && literal) base.match.literals = [literal];
  if (existing) {
    if (existing.parse.primitive !== candidate.primitive) {
      // A different primitive names its keys differently, so earlier mappings no longer point at real tokens.
      base.mappings = { normalized: {}, attributes: {}, keepUnmapped: existing.mappings.keepUnmapped };
    } else if (base.parse.headers.length > 0) {
      // Same primitive with new column headers: drop mapping sources the new parser no longer produces.
      // The decoder resolves source keys case-insensitively, so compare the same way.
      const produced = new Set(base.parse.headers.map((h) => h.toLowerCase()));
      for (const table of [base.mappings.normalized, base.mappings.attributes]) {
        for (const [key, sources] of Object.entries(table)) {
          const remaining = sources.filter((src) => produced.has(src.toLowerCase()));
          if (remaining.length > 0) table[key] = remaining;
          else delete table[key];
        }
      }
    }
  }
  return base;
}

/**
 * Named capture groups of a .NET regex pattern, exposed as mappable tokens (no sample value is involved).
 * Escaped text, inline comments and character classes (including .NET class subtraction) are skipped, because a group-looking
 * sequence inside them is plain text to the engine and would produce a mapping that can never yield a value.
 * The server stays the authority and re-validates every saved pattern.
 */
export function regexCaptureTokens(pattern: string | null | undefined): DecoderStudioToken[] {
  if (!pattern) return [];
  const names = new Set<string>();
  const groupName = /\(\?(?:<([A-Za-z_][A-Za-z0-9_]*)>|'([A-Za-z_][A-Za-z0-9_]*)')/y;
  let classDepth = 0;
  let afterDash = false;
  for (let i = 0; i < pattern.length && names.size < MAX_MAPPED_FIELDS; i++) {
    const ch = pattern[i];
    if (ch === '\\') {
      i += 1;
      afterDash = false;
      continue;
    }
    if (classDepth > 0) {
      if (ch === '[' && afterDash) {
        // Only "-[" inside a class opens a nested class (subtraction); any other "[" is a literal member.
        classDepth += 1;
        if (pattern[i + 1] === '^') i += 1;
        if (pattern[i + 1] === ']') i += 1;
      } else if (ch === ']') {
        classDepth -= 1;
      }
      afterDash = ch === '-';
      continue;
    }
    if (ch === '(' && pattern.startsWith('(?#', i)) {
      // A .NET inline comment runs to the first ")" (no escapes or nesting), so its text is never pattern syntax.
      const close = pattern.indexOf(')', i + 3);
      if (close < 0) break;
      i = close;
      continue;
    }
    if (ch === '[') {
      classDepth = 1;
      afterDash = false;
      // A leading "]" (optionally after "^") is a literal member of the class.
      if (pattern[i + 1] === '^') i += 1;
      if (pattern[i + 1] === ']') i += 1;
      continue;
    }
    if (ch === '(' && pattern[i + 1] === '?') {
      groupName.lastIndex = i;
      const named = groupName.exec(pattern);
      const name = named?.[1] ?? named?.[2];
      if (name) names.add(name);
    }
  }
  return [...names].map((key) => ({ key, value: '' }));
}

/** Client-side regex candidate for switching to a regex parser when analysis returned none (for example a retained parser). */
export const REGEX_FALLBACK_CANDIDATE: DecoderStudioCandidate = {
  primitive: 'regex',
  label: 'regular expression',
  detected: false,
  parse: { primitive: 'regex', headers: [] },
  tokens: [],
  note: null,
};

/** A logsource tag is taken from the token's value, so a token without a usable value cannot feed one. */
export function canAssignToLogsource(token: DecoderStudioToken): boolean {
  return toLogsourceTag(token.value) !== '';
}

/** Remount key for the Studio view so another account never sees the previous account's sample, analysis or draft. */
export function decoderStudioViewKey(sessionEpoch: number, user: { username?: string | null } | null | undefined): string {
  return `${sessionEpoch}:${user?.username ?? ''}`;
}

/** Every target a token key currently feeds. */
export function mappingsForToken(draft: DecoderStudioDraft, tokenKey: string): MappingTarget[] {
  const found: MappingTarget[] = [];
  for (const [key, sources] of Object.entries(draft.mappings.normalized)) {
    if (sources.includes(tokenKey) && (NORMALIZED_TARGETS as readonly string[]).includes(key)) {
      found.push({ kind: 'normalized', key: key as NormalizedTarget });
    }
  }
  for (const [key, sources] of Object.entries(draft.mappings.attributes)) {
    if (sources.includes(tokenKey)) found.push({ kind: 'attribute', key });
  }
  return found;
}

export function isTokenMapped(draft: DecoderStudioDraft, tokenKey: string): boolean {
  return mappingsForToken(draft, tokenKey).length > 0;
}

/**
 * Assigns a token to a target; assigning the same pair again removes it (toggle).
 * A logsource target takes the token's current value (as a valid lowercase tag) instead of a mapping.
 */
export function assignToken(
  draft: DecoderStudioDraft,
  token: DecoderStudioToken,
  target: MappingTarget,
): DecoderStudioDraft {
  const next = cloneDraft(draft);

  if (target.kind === 'logsource') {
    // Never overwrite an existing tag with an empty one (regex capture tokens carry no sample value).
    if (!canAssignToLogsource(token)) return draft;
    next.logSource = { ...next.logSource, [target.key]: toLogsourceTag(token.value) };
    return next;
  }

  const table = target.kind === 'normalized' ? next.mappings.normalized : next.mappings.attributes;
  const sources = table[target.key] ?? [];
  if (sources.includes(token.key)) {
    const remaining = sources.filter((s) => s !== token.key);
    if (remaining.length > 0) table[target.key] = remaining;
    else delete table[target.key];
  } else {
    table[target.key] = [...sources, token.key];
  }
  return next;
}

/** Removes a token from every mapping. */
export function clearToken(draft: DecoderStudioDraft, tokenKey: string): DecoderStudioDraft {
  const next = cloneDraft(draft);
  for (const table of [next.mappings.normalized, next.mappings.attributes]) {
    for (const [key, sources] of Object.entries(table)) {
      const remaining = sources.filter((s) => s !== tokenKey);
      if (remaining.length > 0) table[key] = remaining;
      else delete table[key];
    }
  }
  return next;
}

/** Maps tokens whose names are known vendor spellings onto still-empty normalized targets. */
export function autoMapTokens(draft: DecoderStudioDraft, tokens: readonly DecoderStudioToken[]): DecoderStudioDraft {
  let next = cloneDraft(draft);
  for (const token of tokens) {
    if (isTokenMapped(next, token.key)) continue;
    const target = suggestTarget(token.key);
    if (target && !(next.mappings.normalized[target]?.length > 0)) {
      next = assignToken(next, token, { kind: 'normalized', key: target });
    }
  }
  return next;
}

/** Maps a token onto a hint's suggested target (`client_ip` or `attributes.Image`). */
export function applyHintToDraft(
  draft: DecoderStudioDraft,
  hint: DecoderStudioFieldHint,
  token: DecoderStudioToken,
): DecoderStudioDraft | null {
  const suggested = hint.suggestedTarget;
  if (!suggested) return null;
  if (suggested.startsWith('attributes.')) {
    const key = suggested.slice('attributes.'.length);
    return isValidAttributeName(key) ? assignToken(draft, token, { kind: 'attribute', key }) : null;
  }
  const parsed = parseTargetId(`normalized:${suggested}`);
  return parsed ? assignToken(draft, token, parsed) : null;
}

export function mappedTargetCount(draft: DecoderStudioDraft): number {
  return Object.keys(draft.mappings.normalized).length + Object.keys(draft.mappings.attributes).length;
}

export function totalMappedSources(draft: DecoderStudioDraft): number {
  let total = 0;
  for (const table of [draft.mappings.normalized, draft.mappings.attributes]) {
    for (const sources of Object.values(table)) total += sources.length;
  }
  return total;
}

// ---------------------------------------------------------------------------
// Light client-side checks (the server re-validates everything)
// ---------------------------------------------------------------------------

export type DraftIssueCode =
  | 'id'
  | 'version'
  | 'vendor'
  | 'literals'
  | 'literalLength'
  | 'logsource'
  | 'headers'
  | 'pattern'
  | 'mappings';

export interface DraftIssue {
  code: DraftIssueCode;
  field: string;
}

export function validateDraftLocally(draft: DecoderStudioDraft): DraftIssue[] {
  const issues: DraftIssue[] = [];
  if (!isValidPackId(draft.id.trim())) issues.push({ code: 'id', field: 'id' });
  const version = draft.version.trim();
  if (version.length === 0 || version.length > MAX_VERSION_LENGTH) issues.push({ code: 'version', field: 'version' });
  if (draft.vendor.trim().length === 0) issues.push({ code: 'vendor', field: 'vendor' });

  const literals = draft.match.literals.map((l) => l.trim()).filter((l) => l.length > 0);
  if (literals.length === 0 || literals.length > MAX_LITERALS) issues.push({ code: 'literals', field: 'match.literals' });
  if (literals.some((l) => l.length > MAX_LITERAL_LENGTH)) issues.push({ code: 'literalLength', field: 'match.literals' });

  if (!isValidLogsourceTag(draft.logSource.product?.trim() ?? '')) issues.push({ code: 'logsource', field: 'logsource.product' });
  if (!isValidLogsourceTag(draft.logSource.service?.trim() ?? '')) issues.push({ code: 'logsource', field: 'logsource.service' });
  const category = draft.logSource.category?.trim() ?? '';
  if (category.length > 0 && !isValidLogsourceTag(category)) issues.push({ code: 'logsource', field: 'logsource.category' });

  if (draft.parse.primitive === 'delimited' && draft.parse.headers.length === 0) issues.push({ code: 'headers', field: 'parse.headers' });
  if (draft.parse.primitive === 'regex' && !(draft.parse.pattern ?? '').trim()) issues.push({ code: 'pattern', field: 'parse.pattern' });
  if (totalMappedSources(draft) > MAX_MAPPED_FIELDS) issues.push({ code: 'mappings', field: 'mappings' });
  return issues;
}

/** Splits a multi-line literals field into trimmed non-empty entries. */
export function parseLiteralLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

/** A sample is one line: strips a trailing newline and rejects anything still multi-line. */
export function normalizeSample(raw: string): { sample: string; error: 'empty' | 'multiline' | 'tooLong' | null } {
  const sample = raw.replace(/[\r\n]+$/, '');
  if (sample.trim().length === 0) return { sample, error: 'empty' };
  if (/[\r\n]/.test(sample)) return { sample, error: 'multiline' };
  if (sample.length > MAX_SAMPLE_LENGTH) return { sample, error: 'tooLong' };
  return { sample, error: null };
}

/** Tokens not yet used by any mapping, in sample order. */
export function unmappedTokens(draft: DecoderStudioDraft, tokens: readonly DecoderStudioToken[]): DecoderStudioToken[] {
  return tokens.filter((t) => !isTokenMapped(draft, t.key));
}

/** A browser-safe file name for an exported pack. */
export function exportFileName(packId: string): string {
  const safe = packId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, MAX_IDENTIFIER_LENGTH) || 'decoder-pack';
  return `${safe}.yml`;
}
