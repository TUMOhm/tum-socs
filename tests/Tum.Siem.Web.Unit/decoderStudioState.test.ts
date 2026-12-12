// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  CORE_TARGETS,
  EXTENDED_TARGETS,
  REGEX_FALLBACK_CANDIDATE,
  NORMALIZED_TARGETS,
  applyHintToDraft,
  assignToken,
  autoMapTokens,
  buildDraftFromCandidate,
  canAssignToLogsource,
  clearToken,
  decoderStudioViewKey,
  emptyDraft,
  exportFileName,
  findTokenForTarget,
  isTokenMapped,
  mappingsForToken,
  normalizeSample,
  parseLiteralLines,
  parseTargetId,
  regexCaptureTokens,
  suggestMatchLiteral,
  suggestTarget,
  targetId,
  toAttributeName,
  toLogsourceTag,
  unmappedTokens,
  validateDraftLocally,
} from '../../Tum.Siem.Web/src/components/decoders/decoderStudioState.ts';
import type { DecoderStudioCandidate, DecoderStudioDraft } from '../../Tum.Siem.Web/src/api/decoderStudioApi.ts';

const kvCandidate: DecoderStudioCandidate = {
  primitive: 'kv',
  label: 'key=value',
  detected: true,
  parse: { primitive: 'kv', headers: [] },
  tokens: [
    { key: 'devname', value: 'FGT-01' },
    { key: 'srcip', value: '10.0.0.5' },
    { key: 'dstip', value: '10.0.0.9' },
    { key: 'policyname', value: 'Allow-Web' },
  ],
};

const SAMPLE = 'devname=FGT-01 srcip=10.0.0.5 dstip=10.0.0.9 policyname=Allow-Web';

function validDraft(): DecoderStudioDraft {
  const draft = buildDraftFromCandidate(kvCandidate, SAMPLE);
  draft.id = 'acme-fw';
  draft.vendor = 'Acme';
  draft.logSource = { product: 'acme', service: 'fw', category: 'firewall' };
  return draft;
}

test('there are 12 core targets plus 5 extended ones, all unique', () => {
  assert.equal(CORE_TARGETS.length, 12);
  assert.equal(EXTENDED_TARGETS.length, 5);
  assert.equal(new Set(NORMALIZED_TARGETS).size, 17);
});

test('suggestTarget knows common vendor spellings and ignores unknown names', () => {
  assert.equal(suggestTarget('srcip'), 'client_ip');
  assert.equal(suggestTarget('SRC'), 'client_ip');
  assert.equal(suggestTarget('network.source.ip'), null);
  assert.equal(suggestTarget('actor.user'), 'user_id');
  assert.equal(suggestTarget('dst_ip'), 'destination_ip');
  assert.equal(suggestTarget('dst-ip'), 'destination_ip');
  assert.equal(suggestTarget('policyname'), null);
  assert.equal(suggestTarget(''), null);
});

test('assignToken appends to a normalized target and toggles off on a repeat click', () => {
  const draft = emptyDraft();
  const once = assignToken(draft, { key: 'srcip', value: '10.0.0.5' }, { kind: 'normalized', key: 'client_ip' });
  assert.deepEqual(once.mappings.normalized, { client_ip: ['srcip'] });
  assert.deepEqual(draft.mappings.normalized, {}, 'input is never mutated');

  const fallback = assignToken(once, { key: 'remip', value: '1.1.1.1' }, { kind: 'normalized', key: 'client_ip' });
  assert.deepEqual(fallback.mappings.normalized.client_ip, ['srcip', 'remip']);

  const toggled = assignToken(fallback, { key: 'srcip', value: '' }, { kind: 'normalized', key: 'client_ip' });
  assert.deepEqual(toggled.mappings.normalized.client_ip, ['remip']);
  const emptied = assignToken(toggled, { key: 'remip', value: '' }, { kind: 'normalized', key: 'client_ip' });
  assert.deepEqual(emptied.mappings.normalized, {});
});

test('one token can feed a normalized target and an attribute', () => {
  let draft = assignToken(emptyDraft(), { key: 'srcip', value: '10.0.0.5' }, { kind: 'normalized', key: 'client_ip' });
  draft = assignToken(draft, { key: 'srcip', value: '10.0.0.5' }, { kind: 'attribute', key: 'source_address' });
  assert.deepEqual(
    mappingsForToken(draft, 'srcip').map(targetId),
    ['normalized:client_ip', 'attribute:source_address'],
  );
  assert.equal(isTokenMapped(draft, 'srcip'), true);
  assert.equal(isTokenMapped(draft, 'dstip'), false);
});

test('a logsource target takes the token value as a valid lowercase tag instead of a mapping', () => {
  const draft = assignToken(emptyDraft(), { key: 'vendor', value: ' FortiGate OS ' }, { kind: 'logsource', key: 'product' });
  assert.equal(draft.logSource.product, 'fortigate_os');
  assert.deepEqual(draft.mappings.normalized, {});
  assert.equal(toLogsourceTag('///'), '///'.replace(/^_+|_+$/g, ''));
  assert.equal(toLogsourceTag('A B'), 'a_b');
  assert.equal(toLogsourceTag('x'.repeat(100)).length, 64);
});

test('clearToken removes a token from every mapping and drops emptied targets', () => {
  let draft = assignToken(emptyDraft(), { key: 'srcip', value: '' }, { kind: 'normalized', key: 'client_ip' });
  draft = assignToken(draft, { key: 'srcip', value: '' }, { kind: 'attribute', key: 'src' });
  draft = assignToken(draft, { key: 'dstip', value: '' }, { kind: 'normalized', key: 'destination_ip' });
  const cleared = clearToken(draft, 'srcip');
  assert.deepEqual(cleared.mappings.normalized, { destination_ip: ['dstip'] });
  assert.deepEqual(cleared.mappings.attributes, {});
});

test('autoMapTokens fills only empty targets from known names and never overwrites a manual choice', () => {
  const manual = assignToken(emptyDraft(), { key: 'policyname', value: '' }, { kind: 'normalized', key: 'client_ip' });
  const mapped = autoMapTokens(manual, kvCandidate.tokens);
  assert.deepEqual(mapped.mappings.normalized.client_ip, ['policyname'], 'manual client_ip stays');
  assert.deepEqual(mapped.mappings.normalized.destination_ip, ['dstip']);
  assert.deepEqual(mapped.mappings.normalized.hostname, ['devname']);
  assert.equal(isTokenMapped(mapped, 'srcip'), false, 'srcip would only duplicate the filled client_ip target');
});

test('buildDraftFromCandidate seeds parse options and a match literal and keeps typed metadata', () => {
  const draft = buildDraftFromCandidate(kvCandidate, SAMPLE);
  assert.equal(draft.parse.primitive, 'kv');
  assert.deepEqual(draft.match.literals, ['devname=']);

  draft.vendor = 'Fortinet';
  draft.mappings.normalized.client_ip = ['srcip'];
  const sameKind = buildDraftFromCandidate(kvCandidate, SAMPLE, draft);
  assert.equal(sameKind.vendor, 'Fortinet');
  assert.deepEqual(sameKind.mappings.normalized.client_ip, ['srcip']);

  const csv: DecoderStudioCandidate = {
    primitive: 'delimited',
    label: 'csv',
    detected: true,
    parse: { primitive: 'delimited', delimiter: ',', headers: ['col_1', 'col_2'] },
    tokens: [{ key: 'col_1', value: 'a' }],
  };
  const switched = buildDraftFromCandidate(csv, 'a,b', draft);
  assert.deepEqual(switched.parse.headers, ['col_1', 'col_2']);
  assert.equal(switched.vendor, 'Fortinet');
  assert.deepEqual(switched.mappings.normalized, {}, 'mappings reset when the primitive changes');
});

test('suggestMatchLiteral follows the primitive and respects the 128 character cap', () => {
  assert.equal(suggestMatchLiteral({ ...kvCandidate, primitive: 'cef_leef', tokens: [] }, 'CEF:0|a|b'), 'CEF:');
  assert.equal(suggestMatchLiteral({ ...kvCandidate, primitive: 'cef_leef', tokens: [] }, 'x LEEF:2.0|a'), 'LEEF:');
  assert.equal(suggestMatchLiteral({ ...kvCandidate, primitive: 'json', tokens: [{ key: 'event.src', value: 'x' }] }, '{}'), '"event"');
  const longKey = 'k'.repeat(300);
  assert.equal(suggestMatchLiteral({ ...kvCandidate, tokens: [{ key: longKey, value: '1' }] }, `${longKey}=1`).length, 128);
});

test('suggestMatchLiteral never copies a raw sample value into the literal', () => {
  const delimited = { ...kvCandidate, primitive: 'delimited', tokens: [] };
  assert.equal(suggestMatchLiteral(delimited, 'jane.doe@example.com,10.0.0.1,x'), '');
  assert.equal(suggestMatchLiteral({ ...kvCandidate, primitive: 'regex', tokens: [] }, 'jane.doe logged in'), '');
  assert.equal(suggestMatchLiteral({ ...kvCandidate, tokens: [] }, 'jane.doe logged in'), '');
  const draft = buildDraftFromCandidate(delimited, 'jane.doe@example.com,10.0.0.1,x');
  assert.deepEqual(draft.match.literals, []);
});

test('buildDraftFromCandidate with keepParser preserves the loaded parser and its mappings', () => {
  const loaded = emptyDraft();
  loaded.id = 'paloalto-panos-system';
  loaded.parse = { primitive: 'delimited', delimiter: ',', headers: ['receive_time', 'src', 'dst'], expectColumn: 'type' };
  loaded.mappings.normalized.client_ip = ['src'];
  const csv: DecoderStudioCandidate = {
    primitive: 'delimited',
    label: 'csv',
    detected: true,
    parse: { primitive: 'delimited', delimiter: ',', headers: ['col_1', 'col_2', 'col_3'] },
    tokens: [{ key: 'col_1', value: 'a' }],
  };
  const kept = buildDraftFromCandidate(csv, 'a,b,c', loaded, { keepParser: true });
  assert.deepEqual(kept.parse, loaded.parse);
  assert.deepEqual(kept.mappings.normalized, { client_ip: ['src'] });

  const replaced = buildDraftFromCandidate(csv, 'a,b,c', loaded);
  assert.deepEqual(replaced.parse.headers, ['col_1', 'col_2', 'col_3']);
  assert.deepEqual(replaced.mappings.normalized, {}, 'mappings that the replacement parser cannot produce are dropped');
});

test('regexCaptureTokens exposes named groups as mappable tokens', () => {
  assert.deepEqual(regexCaptureTokens(String.raw`^(?<src>\S+) (?<user>\w+) (?<src>x) (\d+)`), [
    { key: 'src', value: '' },
    { key: 'user', value: '' },
  ]);
  assert.deepEqual(regexCaptureTokens(''), []);
  assert.deepEqual(regexCaptureTokens(undefined), []);
  assert.deepEqual(regexCaptureTokens('(?:no)(named)'), []);
  const draft = assignToken(emptyDraft(), regexCaptureTokens('(?<src>x)')[0], { kind: 'normalized', key: 'client_ip' });
  assert.deepEqual(draft.mappings.normalized.client_ip, ['src']);
});

test('decoderStudioViewKey changes when the session epoch or the signed-in account changes', () => {
  assert.equal(decoderStudioViewKey(1, { username: 'a' }), decoderStudioViewKey(1, { username: 'a' }));
  assert.notEqual(decoderStudioViewKey(1, { username: 'a' }), decoderStudioViewKey(2, { username: 'a' }));
  assert.notEqual(decoderStudioViewKey(1, { username: 'a' }), decoderStudioViewKey(1, { username: 'b' }));
  assert.equal(decoderStudioViewKey(0, null), '0:');
});

test('validateDraftLocally flags missing and malformed fields and accepts a complete draft', () => {
  assert.deepEqual(validateDraftLocally(validDraft()), []);

  const bad = validDraft();
  bad.id = '../evil';
  bad.vendor = ' ';
  bad.version = 'v'.repeat(33);
  bad.match.literals = [];
  bad.logSource = { product: 'Has Space', service: '', category: 'Bad Cat' };
  const fields = validateDraftLocally(bad).map((i) => i.field);
  assert.deepEqual(
    [...fields].sort(),
    ['id', 'logsource.category', 'logsource.product', 'logsource.service', 'match.literals', 'vendor', 'version'],
  );
});

test('validateDraftLocally enforces literal count and length boundaries', () => {
  const draft = validDraft();
  draft.match.literals = Array.from({ length: 16 }, (_, i) => `lit${i}`);
  assert.deepEqual(validateDraftLocally(draft), []);
  draft.match.literals.push('one-too-many');
  assert.deepEqual(validateDraftLocally(draft).map((i) => i.code), ['literals']);

  draft.match.literals = ['x'.repeat(128)];
  assert.deepEqual(validateDraftLocally(draft), []);
  draft.match.literals = ['x'.repeat(129)];
  assert.deepEqual(validateDraftLocally(draft).map((i) => i.code), ['literalLength']);

  const id64 = validDraft();
  id64.id = 'a'.repeat(64);
  assert.deepEqual(validateDraftLocally(id64), []);
  id64.id = 'a'.repeat(65);
  assert.deepEqual(validateDraftLocally(id64).map((i) => i.code), ['id']);
});

test('validateDraftLocally requires delimited headers and a regex pattern', () => {
  const delimited = validDraft();
  delimited.parse = { primitive: 'delimited', headers: [] };
  assert.deepEqual(validateDraftLocally(delimited).map((i) => i.code), ['headers']);

  const regex = validDraft();
  regex.parse = { primitive: 'regex', headers: [], pattern: '  ' };
  assert.deepEqual(validateDraftLocally(regex).map((i) => i.code), ['pattern']);
  regex.parse.pattern = '(?<ip>\\d+)';
  assert.deepEqual(validateDraftLocally(regex), []);
});

test('attribute names are coerced to the server key rules', () => {
  assert.equal(toAttributeName('rule name'), 'rule_name');
  assert.equal(toAttributeName('__x'), 'x');
  assert.equal(toAttributeName('a'.repeat(80)).length, 64);
  assert.equal(toAttributeName('***'), '___'.replace(/^[^A-Za-z0-9]+/, ''));
  assert.equal(parseTargetId('attribute:bad name'), null);
  assert.deepEqual(parseTargetId('attribute:rule_name'), { kind: 'attribute', key: 'rule_name' });
  assert.deepEqual(parseTargetId('normalized:client_ip'), { kind: 'normalized', key: 'client_ip' });
  assert.equal(parseTargetId('normalized:nope'), null);
  assert.equal(parseTargetId('logsource:product')?.kind, 'logsource');
  assert.equal(parseTargetId('garbage'), null);
});

test('missing-field hints map the matching token onto the suggested target', () => {
  const draft = validDraft();
  const userHint = { field: 'UserId', requiredByRuleCount: 3, missingForRuleCount: 3, suggestedTarget: 'user_id' };
  const token = { key: 'username', value: 'bob' };

  assert.equal(findTokenForTarget([{ key: 'srcip', value: '' }], 'user_id'), null);
  assert.deepEqual(findTokenForTarget([{ key: 'srcip', value: '' }, token], 'user_id'), token);

  const fixed = applyHintToDraft(draft, userHint, token);
  assert.deepEqual(fixed?.mappings.normalized.user_id, ['username']);

  const imageHint = { field: 'Image', requiredByRuleCount: 1, missingForRuleCount: 1, suggestedTarget: 'attributes.Image' };
  const image = applyHintToDraft(draft, imageHint, { key: 'exe', value: 'cmd.exe' });
  assert.deepEqual(image?.mappings.attributes.Image, ['exe']);

  assert.equal(applyHintToDraft(draft, { ...userHint, suggestedTarget: null }, token), null);
  assert.equal(applyHintToDraft(draft, { ...userHint, suggestedTarget: 'attributes.bad name' }, token), null);
});

test('unmappedTokens lists tokens no mapping uses, in order', () => {
  const draft = assignToken(emptyDraft(), kvCandidate.tokens[1], { kind: 'normalized', key: 'client_ip' });
  assert.deepEqual(unmappedTokens(draft, kvCandidate.tokens).map((t) => t.key), ['devname', 'dstip', 'policyname']);
});

test('normalizeSample trims one trailing newline, and rejects empty, multi-line and oversize input', () => {
  assert.deepEqual(normalizeSample('a=1\n'), { sample: 'a=1', error: null });
  assert.equal(normalizeSample('   ').error, 'empty');
  assert.equal(normalizeSample('a=1\nb=2').error, 'multiline');
  assert.equal(normalizeSample('x'.repeat(32768)).error, null);
  assert.equal(normalizeSample('x'.repeat(32769)).error, 'tooLong');
});

test('parseLiteralLines and exportFileName are safe', () => {
  assert.deepEqual(parseLiteralLines(' a \r\n\r\n b\n'), ['a', 'b']);
  assert.equal(exportFileName('acme-fw'), 'acme-fw.yml');
  assert.equal(exportFileName('../../etc/passwd'), '.._.._etc_passwd.yml');
  assert.equal(exportFileName(''), 'decoder-pack.yml');
});

test('switching to a delimited candidate keeps mappings whose source differs from the new header only by case', () => {
  const loaded = emptyDraft();
  loaded.parse = { primitive: 'delimited', delimiter: ',', headers: ['COL_1', 'COL_2'] };
  loaded.mappings.normalized.client_ip = ['COL_1'];
  loaded.mappings.normalized.hostname = ['gone'];
  const csv: DecoderStudioCandidate = {
    primitive: 'delimited',
    label: 'csv',
    detected: true,
    parse: { primitive: 'delimited', delimiter: ',', headers: ['col_1', 'col_2'] },
    tokens: [{ key: 'col_1', value: 'a' }],
  };
  const next = buildDraftFromCandidate(csv, 'a,b', loaded);
  assert.deepEqual(next.mappings.normalized.client_ip, ['COL_1'], 'case-only difference is kept');
  assert.equal(next.mappings.normalized.hostname, undefined, 'a source the new parser cannot produce is dropped');
});

test('regexCaptureTokens ignores group-like text inside character classes, escapes and lookbehinds', () => {
  assert.deepEqual(regexCaptureTokens('[(?<ghost>)](?<real>x)').map((t) => t.key), ['real']);
  assert.deepEqual(regexCaptureTokens(String.raw`\(?<escaped>x)(?<real>y)`).map((t) => t.key), ['real']);
  assert.deepEqual(regexCaptureTokens(String.raw`[^]](?<a>x)[a-z-[(?<b>)]](?<c>y)`).map((t) => t.key), ['a', 'c']);
  assert.deepEqual(regexCaptureTokens('(?<=x)(?<!y)(?<ok>z)').map((t) => t.key), ['ok']);
  assert.deepEqual(regexCaptureTokens("(?'quoted'x)").map((t) => t.key), ['quoted']);
  assert.deepEqual(regexCaptureTokens('[(?<unterminated>x'), []);
});

test('regexCaptureTokens treats a literal "[" inside a class as a member and keeps long capture names', () => {
  assert.deepEqual(regexCaptureTokens('^[[](?<src>.+)$').map((t) => t.key), ['src']);
  assert.deepEqual(regexCaptureTokens('[a[b](?<after>x)').map((t) => t.key), ['after']);
  assert.deepEqual(regexCaptureTokens(String.raw`[a\-[b](?<esc>x)`).map((t) => t.key), ['esc']);
  assert.deepEqual(regexCaptureTokens('[a-z-[[]](?<sub>x)').map((t) => t.key), ['sub']);
  const long77 = 'N'.repeat(77);
  const long200 = 'M'.repeat(200);
  assert.deepEqual(regexCaptureTokens(`(?<${long77}>x)`).map((t) => t.key), [long77]);
  assert.deepEqual(regexCaptureTokens(`(?'${long200}'x)`).map((t) => t.key), [long200]);
  assert.equal(regexCaptureTokens(Array.from({ length: 200 }, (_, n) => `(?<g${n}>x)`).join('')).length <= 64, true);
});

test('regexCaptureTokens skips inline comments so a bracket inside one cannot hide later groups', () => {
  assert.deepEqual(regexCaptureTokens('(?# [)(?<src>x)').map((t) => t.key), ['src']);
  assert.deepEqual(regexCaptureTokens('(?# (?<ghost>x) )(?<real>y)').map((t) => t.key), ['real']);
  assert.deepEqual(regexCaptureTokens('(?#)(?<a>x)').map((t) => t.key), ['a']);
  assert.deepEqual(regexCaptureTokens('(?# never closed (?<ghost>x)').map((t) => t.key), []);
  // Inside a class "(?#" is literal text, and an escaped paren does not start a comment.
  assert.deepEqual(regexCaptureTokens('[(?#](?<in>x)').map((t) => t.key), ['in']);
  assert.deepEqual(regexCaptureTokens(String.raw`\(?# [)(?<esc>x)`).map((t) => t.key), []);
});

test('a token without a usable value cannot feed a logsource tag and never clears an existing one', () => {
  const synthetic = { key: 'src', value: '' };
  assert.equal(canAssignToLogsource(synthetic), false);
  assert.equal(canAssignToLogsource({ key: 'k', value: '   ' }), false);
  assert.equal(canAssignToLogsource({ key: 'k', value: '!!!' }), false);
  assert.equal(canAssignToLogsource({ key: 'k', value: 'Acme FW' }), true);

  const draft = emptyDraft();
  draft.logSource = { product: 'acme', service: 'fw', category: '' };
  const after = assignToken(draft, synthetic, { kind: 'logsource', key: 'product' });
  assert.equal(after.logSource.product, 'acme');
  const mapped = assignToken(draft, synthetic, { kind: 'normalized', key: 'client_ip' });
  assert.deepEqual(mapped.mappings.normalized.client_ip, ['src'], 'normalized mapping stays available');
});

test('the regex fallback candidate switches a retained parser to regex and resets mappings', () => {
  const loaded = emptyDraft();
  loaded.parse = { primitive: 'delimited', delimiter: ',', headers: ['a', 'b'] };
  loaded.mappings.normalized.client_ip = ['a'];
  const next = buildDraftFromCandidate(REGEX_FALLBACK_CANDIDATE, 'unstructured message', loaded);
  assert.equal(next.parse.primitive, 'regex');
  assert.deepEqual(next.mappings.normalized, {});
  assert.deepEqual(next.match.literals, []);
});
