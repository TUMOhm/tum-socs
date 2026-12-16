// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { Node, mergeAttributes } from '@tiptap/core';

export interface TiptapMarkAttrs {
  href?: string | null;
  target?: string | null;
  rel?: string | null;
}

export interface TiptapMarkAst {
  type: string;
  attrs?: TiptapMarkAttrs | null;
}

export interface TiptapNodeAttrs {
  level?: number | null;
  colspan?: number | null;
  rowspan?: number | null;
  textAlign?: string | null;
  kpiKey?: string | null;
  windowDays?: number | null;
  fontPreset?: string | null;
}

export interface TiptapNodeAst {
  type: string;
  text?: string | null;
  attrs?: TiptapNodeAttrs | null;
  marks?: TiptapMarkAst[] | null;
  content?: TiptapNodeAst[] | null;
}

export interface TiptapDocumentAst {
  type: 'doc';
  content: TiptapNodeAst[];
}

export const KpiChipNode = Node.create({
  name: 'kpiChip',
  group: 'block',
  atom: true,
  selectable: true,
  draggable: true,

  addAttributes() {
    return {
      kpiKey: { default: 'serious-alerts' },
      windowDays: { default: 30 },
    };
  },

  parseHTML() {
    return [{ tag: 'div[data-kpi-chip]' }];
  },

  renderHTML({ HTMLAttributes }) {
    return ['div', mergeAttributes(HTMLAttributes, { 'data-kpi-chip': 'true' })];
  },
});

export const FontPresetNode = Node.create({
  name: 'fontPreset',
  group: 'block',
  atom: true,

  addAttributes() {
    return {
      fontPreset: { default: 'sarabun' },
    };
  },

  parseHTML() {
    return [{ tag: 'div[data-font-preset]' }];
  },

  renderHTML({ HTMLAttributes }) {
    return ['div', mergeAttributes(HTMLAttributes, { 'data-font-preset': 'true' })];
  },
});

const SAFE_URI_RE = /^(https?:\/\/|mailto:|\/(?!\/))/i;
const STRIPPED_CONTAINER_TAGS = new Set(['script', 'style', 'iframe', 'object', 'svg', 'noscript']);
const INLINE_MARK_TAGS = new Set(['strong', 'b', 'em', 'i', 'u', 's', 'del', 'code', 'a']);

export function sanitizeLinkHref(href: string | null | undefined): string | null {
  if (!href) return null;
  const trimmed = href.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  for (let i = 0; i < trimmed.length; i++) {
    if (trimmed.charCodeAt(i) < 32) return null;
  }
  return SAFE_URI_RE.test(trimmed) ? trimmed : null;
}

function decodeHtmlEntities(input: string): string {
  return input.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (full, entity: string) => {
    switch (entity.toLowerCase()) {
      case 'amp':
        return '&';
      case 'lt':
        return '<';
      case 'gt':
        return '>';
      case 'quot':
        return '"';
      case 'apos':
      case '#39':
        return "'";
      case 'nbsp':
        return ' ';
      default:
        if (entity.startsWith('#x') || entity.startsWith('#X')) {
          const code = Number.parseInt(entity.slice(2), 16);
          return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
        }
        if (entity.startsWith('#')) {
          const code = Number.parseInt(entity.slice(1), 10);
          return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
        }
        return full;
    }
  });
}

function extractHrefAttr(rawTagBody: string): string | null {
  const lower = rawTagBody.toLowerCase();
  const idx = lower.indexOf('href');
  if (idx < 0) return null;
  let pos = idx + 4;
  while (pos < rawTagBody.length && /\s/.test(rawTagBody[pos])) pos++;
  if (rawTagBody[pos] !== '=') return null;
  pos++;
  while (pos < rawTagBody.length && /\s/.test(rawTagBody[pos])) pos++;
  if (pos >= rawTagBody.length) return null;

  const quote = rawTagBody[pos];
  if (quote === '"' || quote === "'") {
    const end = rawTagBody.indexOf(quote, pos + 1);
    return end > pos ? decodeHtmlEntities(rawTagBody.slice(pos + 1, end)) : null;
  }
  let end = pos;
  while (end < rawTagBody.length && !/[\s>]/.test(rawTagBody[end])) end++;
  return decodeHtmlEntities(rawTagBody.slice(pos, end));
}

type HtmlToken =
  | { kind: 'text'; text: string }
  | { kind: 'open'; tag: string; href: string | null; selfClosing: boolean }
  | { kind: 'close'; tag: string };

function tokenizeHtml(rawHtml: string): HtmlToken[] {
  const tokens: HtmlToken[] = [];
  let i = 0;
  const len = rawHtml.length;

  while (i < len) {
    const lt = rawHtml.indexOf('<', i);
    if (lt < 0) {
      const tail = decodeHtmlEntities(rawHtml.slice(i));
      if (tail.length > 0) tokens.push({ kind: 'text', text: tail });
      break;
    }

    if (lt > i) {
      const text = decodeHtmlEntities(rawHtml.slice(i, lt));
      if (text.length > 0) tokens.push({ kind: 'text', text });
    }

    if (rawHtml.startsWith('<!--', lt)) {
      const commentEnd = rawHtml.indexOf('-->', lt + 4);
      i = commentEnd < 0 ? len : commentEnd + 3;
      continue;
    }

    const gt = rawHtml.indexOf('>', lt + 1);
    if (gt < 0) {
      const tail = decodeHtmlEntities(rawHtml.slice(lt));
      if (tail.length > 0) tokens.push({ kind: 'text', text: tail });
      break;
    }

    const rawBody = rawHtml.slice(lt + 1, gt).trim();
    i = gt + 1;
    if (!rawBody) continue;

    if (rawBody.startsWith('/')) {
      const tag = rawBody.slice(1).trim().split(/\s+/)[0].toLowerCase();
      if (tag) tokens.push({ kind: 'close', tag });
      continue;
    }

    const selfClosing = rawBody.endsWith('/');
    const cleanBody = selfClosing ? rawBody.slice(0, -1).trim() : rawBody;
    const spaceIdx = cleanBody.search(/\s/);
    const tag = (spaceIdx < 0 ? cleanBody : cleanBody.slice(0, spaceIdx)).toLowerCase();
    if (!tag) continue;

    if (STRIPPED_CONTAINER_TAGS.has(tag) && !selfClosing) {
      const closeMarker = `</${tag}`;
      let searchPos = i;
      let closed = false;
      while (searchPos < len) {
        const nextIdx = rawHtml.toLowerCase().indexOf(closeMarker, searchPos);
        if (nextIdx < 0) break;
        const closeGt = rawHtml.indexOf('>', nextIdx + closeMarker.length);
        if (closeGt >= 0) {
          i = closeGt + 1;
          closed = true;
          break;
        }
        searchPos = nextIdx + closeMarker.length;
      }
      if (!closed) i = len;
      continue;
    }

    const href = tag === 'a' ? extractHrefAttr(cleanBody) : null;
    tokens.push({ kind: 'open', tag, href, selfClosing });
  }

  return tokens;
}

function makeMarkForTag(tag: string, href: string | null): TiptapMarkAst | null {
  switch (tag) {
    case 'strong':
    case 'b':
      return { type: 'bold' };
    case 'em':
    case 'i':
      return { type: 'italic' };
    case 'u':
      return { type: 'underline' };
    case 's':
    case 'del':
      return { type: 'strike' };
    case 'code':
      return { type: 'code' };
    case 'a': {
      const safe = sanitizeLinkHref(href);
      return safe ? { type: 'link', attrs: { href: safe, rel: 'noopener noreferrer' } } : null;
    }
    default:
      return null;
  }
}

/**
 * Pure TypeScript allowlist HTML-to-Tiptap JSON AST parser.
 * Zero DOMParser, zero innerHTML, zero DOM sinks. Strips dangerous containers and unsafe URIs.
 */
export function importHtmlToTiptapAst(rawHtml: string): TiptapDocumentAst {
  const tokens = tokenizeHtml(rawHtml ?? '');
  const blocks: TiptapNodeAst[] = [];
  let idx = 0;

  const parseInlineUntil = (stopTags: Set<string>): TiptapNodeAst[] => {
    const inline: TiptapNodeAst[] = [];
    const markStack: { tag: string; mark: TiptapMarkAst | null }[] = [];

    const activeMarks = (): TiptapMarkAst[] =>
      markStack.map((m) => m.mark).filter((m): m is TiptapMarkAst => m !== null);

    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.kind === 'close') {
        if (stopTags.has(tok.tag)) {
          idx++;
          break;
        }
        if (INLINE_MARK_TAGS.has(tok.tag)) {
          for (let k = markStack.length - 1; k >= 0; k--) {
            if (markStack[k].tag === tok.tag) {
              markStack.splice(k, 1);
              break;
            }
          }
          idx++;
          continue;
        }
        break;
      }

      if (tok.kind === 'open') {
        if (tok.tag === 'br') {
          inline.push({ type: 'hardBreak' });
          idx++;
          continue;
        }
        if (INLINE_MARK_TAGS.has(tok.tag)) {
          if (!tok.selfClosing) {
            markStack.push({ tag: tok.tag, mark: makeMarkForTag(tok.tag, tok.href) });
          }
          idx++;
          continue;
        }
        if (tok.tag === 'span') {
          idx++;
          continue;
        }
        break;
      }

      const marks = activeMarks();
      inline.push(marks.length > 0 ? { type: 'text', text: tok.text, marks } : { type: 'text', text: tok.text });
      idx++;
    }
    return inline;
  };

  const parseList = (listTag: 'ul' | 'ol'): TiptapNodeAst => {
    const items: TiptapNodeAst[] = [];
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.kind === 'close' && tok.tag === listTag) {
        idx++;
        break;
      }
      if (tok.kind === 'open' && tok.tag === 'li') {
        idx++;
        const content = parseInlineUntil(new Set(['li', listTag]));
        items.push({ type: 'listItem', content: [{ type: 'paragraph', content }] });
        continue;
      }
      idx++;
    }
    return { type: listTag === 'ul' ? 'bulletList' : 'orderedList', content: items };
  };

  const parseTable = (): TiptapNodeAst => {
    const rows: TiptapNodeAst[] = [];
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.kind === 'close' && tok.tag === 'table') {
        idx++;
        break;
      }
      if (tok.kind === 'open' && tok.tag === 'tr') {
        idx++;
        const cells: TiptapNodeAst[] = [];
        while (idx < tokens.length) {
          const cellTok = tokens[idx];
          if (cellTok.kind === 'close' && (cellTok.tag === 'tr' || cellTok.tag === 'table')) {
            if (cellTok.tag === 'tr') idx++;
            break;
          }
          if (cellTok.kind === 'open' && (cellTok.tag === 'th' || cellTok.tag === 'td')) {
            const cellTag = cellTok.tag;
            idx++;
            const cellContent = parseInlineUntil(new Set([cellTag, 'tr', 'table']));
            cells.push({
              type: cellTag === 'th' ? 'tableHeader' : 'tableCell',
              content: [{ type: 'paragraph', content: cellContent }],
            });
            continue;
          }
          idx++;
        }
        if (cells.length > 0) rows.push({ type: 'tableRow', content: cells });
        continue;
      }
      idx++;
    }
    return { type: 'table', content: rows };
  };

  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (tok.kind === 'text') {
      const trimmed = tok.text.trim();
      if (trimmed.length > 0) {
        blocks.push({ type: 'paragraph', content: [{ type: 'text', text: trimmed }] });
      }
      idx++;
      continue;
    }

    if (tok.kind === 'close') {
      idx++;
      continue;
    }

    const tag = tok.tag;
    if (tag === 'h1' || tag === 'h2' || tag === 'h3' || tag === 'h4' || tag === 'h5' || tag === 'h6') {
      idx++;
      const content = parseInlineUntil(new Set([tag]));
      blocks.push({ type: 'heading', attrs: { level: Number(tag.slice(1)) }, content });
      continue;
    }

    if (tag === 'p') {
      idx++;
      const content = parseInlineUntil(new Set(['p']));
      blocks.push({ type: 'paragraph', content });
      continue;
    }

    if (tag === 'hr') {
      idx++;
      blocks.push({ type: 'horizontalRule' });
      continue;
    }

    if (tag === 'blockquote') {
      idx++;
      const content = parseInlineUntil(new Set(['blockquote']));
      blocks.push({ type: 'blockquote', content: [{ type: 'paragraph', content }] });
      continue;
    }

    if (tag === 'pre') {
      idx++;
      const parts: string[] = [];
      while (idx < tokens.length) {
        const inner = tokens[idx];
        if (inner.kind === 'close' && inner.tag === 'pre') {
          idx++;
          break;
        }
        if (inner.kind === 'text') parts.push(inner.text);
        idx++;
      }
      const text = parts.join('');
      blocks.push({ type: 'codeBlock', content: text ? [{ type: 'text', text }] : [] });
      continue;
    }

    if (tag === 'ul' || tag === 'ol') {
      idx++;
      const listNode = parseList(tag);
      if (listNode.content && listNode.content.length > 0) blocks.push(listNode);
      continue;
    }

    if (tag === 'table') {
      idx++;
      const tableNode = parseTable();
      if (tableNode.content && tableNode.content.length > 0) blocks.push(tableNode);
      continue;
    }

    if (INLINE_MARK_TAGS.has(tag) || tag === 'br' || tag === 'span') {
      const inline = parseInlineUntil(new Set(['p', 'div', 'section']));
      if (inline.length > 0) blocks.push({ type: 'paragraph', content: inline });
      continue;
    }

    idx++;
  }

  return {
    type: 'doc',
    content: blocks.length > 0 ? blocks : [{ type: 'paragraph', content: [] }],
  };
}

export function extractPlainText(doc: TiptapDocumentAst | null | undefined): string {
  if (!doc || !Array.isArray(doc.content)) return '';
  const walk = (nodes: TiptapNodeAst[]): string =>
    nodes
      .map((n) => {
        if (n.type === 'text') return n.text ?? '';
        if (n.type === 'hardBreak') return '\n';
        if (Array.isArray(n.content)) return walk(n.content);
        return '';
      })
      .join(nodes.some((n) => n.type === 'paragraph' || n.type === 'heading' || n.type === 'listItem') ? '\n' : '');
  return walk(doc.content).trim();
}
