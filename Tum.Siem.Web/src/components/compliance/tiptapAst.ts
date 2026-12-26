// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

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

const SAFE_URI_RE = /^(https?:\/\/|mailto:|\/(?!\/))/i;
const STRIPPED_CONTAINER_TAGS = new Set(['script', 'style', 'iframe', 'object', 'svg', 'noscript']);
const INLINE_MARK_TAGS = new Set(['strong', 'b', 'em', 'i', 'u', 's', 'del', 'code', 'a']);
/** Tags that end the current paragraph. Any other unknown tag is inline: it is dropped and its text stays in place. */
const BLOCK_TAGS = new Set([
  'p', 'div', 'section', 'article', 'header', 'footer', 'main', 'aside', 'nav', 'figure', 'figcaption', 'address', 'form',
  'fieldset', 'dl', 'dt', 'dd', 'details', 'summary', 'html', 'head', 'title', 'body', 'center', 'caption', 'li', 'thead',
  'tbody', 'tfoot', 'tr', 'td', 'th', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'blockquote', 'ul', 'ol', 'table',
]);
/** Maximum AST depth accepted by the server validator (doc children start at depth 1). */
const MAX_CONTAINER_DEPTH = 16;
export const MAX_HTML_INPUT_CHARS = 200_000;
export const MAX_AST_NODES = 2000;
const TAG_START_RE = /<(?:\/?[a-zA-Z]|[!?])/g;
const HREF_RE = /\shref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i;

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
  const match = HREF_RE.exec(rawTagBody);
  return match ? decodeHtmlEntities(match[1] ?? match[2] ?? match[3] ?? '') : null;
}

/** Index of the '>' that ends the tag opened at `lt`, ignoring any '>' inside a quoted attribute value; -1 if none. */
function findTagEnd(html: string, lt: number): number {
  let afterEquals = false;
  let i = lt + 1;
  while (i < html.length) {
    const c = html[i];
    if (c === '>') return i;
    if (afterEquals && (c === '"' || c === "'")) {
      const close = html.indexOf(c, i + 1);
      if (close > 0) {
        i = close + 1;
        afterEquals = false;
        continue;
      }
    }
    if (c === '=') afterEquals = true;
    else if (!/\s/.test(c)) afterEquals = false;
    i++;
  }
  return -1;
}

type HtmlToken =
  | { kind: 'text'; text: string }
  | { kind: 'open'; tag: string; href: string | null; selfClosing: boolean }
  | { kind: 'close'; tag: string };

function tokenizeHtml(rawHtml: string): HtmlToken[] {
  const tokens: HtmlToken[] = [];
  let i = 0;
  const len = rawHtml.length;
  let lowerHtml: string | null = null;

  while (i < len) {
    // A '<' that no tag name follows ("5 < 6") is text.
    TAG_START_RE.lastIndex = i;
    const lt = TAG_START_RE.exec(rawHtml)?.index ?? -1;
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

    const gt = findTagEnd(rawHtml, lt);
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
      lowerHtml ??= rawHtml.toLowerCase();
      const closeMarker = `</${tag}`;
      let searchPos = i;
      let closed = false;
      while (searchPos < len) {
        const nextIdx = lowerHtml.indexOf(closeMarker, searchPos);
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
  const input = rawHtml ?? '';
  if (input.length > MAX_HTML_INPUT_CHARS) {
    throw new Error(`HTML input exceeds maximum size of ${MAX_HTML_INPUT_CHARS} characters.`);
  }
  const tokens = tokenizeHtml(input);
  let nodeCount = 1; // root 'doc'
  const countNode = (n: TiptapNodeAst): TiptapNodeAst => {
    nodeCount++;
    if (nodeCount > MAX_AST_NODES) {
      throw new Error(`Imported HTML exceeds maximum document size of ${MAX_AST_NODES} nodes.`);
    }
    return n;
  };
  /** One entry per open container: true for a token that ends it. */
  const enclosing: ((tok: HtmlToken) => boolean)[] = [];
  const openMarks: { tag: string; mark: TiptapMarkAst | null }[] = [];
  let idx = 0;
  // Counts every emitted AST node depth from doc (0) so paragraph/text leaves never exceed MAX_CONTAINER_DEPTH (16).
  let astDepth = 0;

  const isOpen = (tok: HtmlToken | undefined, ...tags: string[]) => tok?.kind === 'open' && tags.includes(tok.tag);
  const isClose = (tok: HtmlToken | undefined, ...tags: string[]) => tok?.kind === 'close' && tags.includes(tok.tag);
  const isBlank = (tok: HtmlToken) => tok.kind === 'text' && tok.text.trim() === '';
  const endsEnclosing = (tok: HtmlToken) => enclosing.some((ends) => ends(tok));

  const activeMarks = (): TiptapMarkAst[] => {
    const byType = new Map<string, TiptapMarkAst>();
    for (const { mark } of openMarks) if (mark) byType.set(mark.type, mark);
    return [...byType.values()];
  };

  /** Parses the content of a container up to (not including) the token that ends it or one of its ancestors. */
  const parseContainer = (ends: (tok: HtmlToken) => boolean): TiptapNodeAst[] => {
    enclosing.push(ends);
    const marksBefore = openMarks.length;
    const blocks = parseBlocks();
    openMarks.length = Math.min(openMarks.length, marksBefore);
    enclosing.pop();
    return blocks;
  };

  const parseListItem = (): TiptapNodeAst => {
    astDepth++;
    const content = parseContainer((tok) => isOpen(tok, 'li') || isClose(tok, 'li', 'ul', 'ol'));
    astDepth--;
    // The editor's schema wants every list item to start with a paragraph.
    if (content[0]?.type !== 'paragraph') content.unshift(countNode({ type: 'paragraph', content: [] }));
    return countNode({ type: 'listItem', content });
  };

  const parseList = (listTag: string): TiptapNodeAst | null => {
    const items: TiptapNodeAst[] = [];
    astDepth++;
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (isClose(tok, listTag)) {
        idx++;
        break;
      }
      if (isOpen(tok, 'li')) {
        idx++;
        items.push(parseListItem());
      } else if (endsEnclosing(tok) && !isClose(tok, 'li')) {
        break;
      } else if (tok.kind === 'open' && (tok.tag === 'ul' || tok.tag === 'ol')) {
        // A list placed directly in a list (Google Docs, Word) belongs to the item before it.
        // Nest only when listItem + nested list + listItem + paragraph + text stays within MAX_CONTAINER_DEPTH.
        idx++;
        if (astDepth + 5 <= MAX_CONTAINER_DEPTH) {
          astDepth++;
          const nested = parseList(tok.tag);
          astDepth--;
          if (nested && items.length > 0) items[items.length - 1].content?.push(nested);
          else if (nested) items.push({ type: 'listItem', content: [{ type: 'paragraph', content: [] }, nested] });
        }
      } else if (tok.kind === 'close' || isBlank(tok) || BLOCK_TAGS.has(tok.kind === 'open' ? tok.tag : '')) {
        idx++;
      } else {
        items.push(parseListItem());
      }
    }
    astDepth--;
    return items.length > 0 ? countNode({ type: listTag === 'ul' ? 'bulletList' : 'orderedList', content: items }) : null;
  };

  /** Returns the table, preceded by any text that was in it but outside a cell (a caption). */
  const parseTable = (): TiptapNodeAst[] => {
    const outside: TiptapNodeAst[] = [];
    const rows: TiptapNodeAst[][] = [];
    astDepth += 2; // table + tableRow
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (isClose(tok, 'table')) {
        idx++;
        break;
      }
      if (isOpen(tok, 'tr')) {
        idx++;
        rows.push([]);
      } else if (tok.kind === 'open' && (tok.tag === 'td' || tok.tag === 'th')) {
        idx++;
        astDepth++; // tableCell / tableHeader
        const content = parseContainer((t) => isOpen(t, 'td', 'th', 'tr') || isClose(t, 'td', 'th', 'tr', 'table'));
        astDepth--;
        if (rows.length === 0) rows.push([]);
        rows[rows.length - 1].push(
          countNode({
            type: tok.tag === 'th' ? 'tableHeader' : 'tableCell',
            content: content.length > 0 ? content : [countNode({ type: 'paragraph', content: [] })],
          })
        );
      } else if (tok.kind === 'close' && ['td', 'th', 'tr', 'thead', 'tbody', 'tfoot', 'caption'].includes(tok.tag)) {
        idx++;
      } else if (endsEnclosing(tok)) {
        break;
      } else if (tok.kind === 'close' || isBlank(tok) || ['thead', 'tbody', 'tfoot', 'colgroup', 'col', 'caption'].includes(tok.kind === 'open' ? tok.tag : '')) {
        idx++;
      } else {
        outside.push(...parseContainer((t) => isOpen(t, 'td', 'th', 'tr', 'thead', 'tbody') || isClose(t, 'caption', 'table')));
      }
    }
    astDepth -= 2;
    const content = rows.filter((cells) => cells.length > 0).map((cells) => countNode({ type: 'tableRow', content: cells }));
    return content.length > 0 ? [...outside, countNode({ type: 'table', content })] : outside;
  };

  const parseCodeBlock = (): TiptapNodeAst => {
    let text = '';
    while (idx < tokens.length) {
      const tok = tokens[idx++];
      if (isClose(tok, 'pre')) break;
      if (tok.kind === 'text') text += tok.text;
      else if (isOpen(tok, 'br')) text += '\n';
    }
    return countNode({ type: 'codeBlock', content: text ? [countNode({ type: 'text', text })] : [] });
  };

  const parseBlocks = (): TiptapNodeAst[] => {
    const blocks: TiptapNodeAst[] = [];
    let inline: TiptapNodeAst[] = [];
    /** The <p> or heading being filled; null while loose text would start a paragraph of its own. */
    let current: TiptapNodeAst | null = null;

    const flush = () => {
      const first = inline[0];
      if (first?.type === 'text') first.text = first.text?.trimStart();
      const last = inline[inline.length - 1];
      if (last?.type === 'text') last.text = last.text?.trimEnd();
      const content = inline.filter((n) => n.type !== 'text' || n.text);
      if (current || content.length > 0) blocks.push(countNode({ ...(current ?? { type: 'paragraph' }), content }));
      inline = [];
      current = null;
    };

    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (endsEnclosing(tok)) break;
      idx++;

      if (tok.kind === 'text') {
        const text = tok.text.replace(/\s+/g, ' ');
        const marks = activeMarks();
        inline.push(countNode(marks.length > 0 ? { type: 'text', text, marks } : { type: 'text', text }));
      } else if (INLINE_MARK_TAGS.has(tok.tag)) {
        if (tok.kind === 'open') {
          if (!tok.selfClosing) openMarks.push({ tag: tok.tag, mark: makeMarkForTag(tok.tag, tok.href) });
        } else {
          const at = openMarks.map((m) => m.tag).lastIndexOf(tok.tag);
          if (at >= 0) openMarks.splice(at, 1);
        }
      } else if (tok.kind === 'close') {
        if (BLOCK_TAGS.has(tok.tag)) flush();
      } else if (tok.tag === 'br') {
        inline.push(countNode({ type: 'hardBreak' }));
      } else if (tok.tag === 'hr') {
        flush();
        blocks.push(countNode({ type: 'horizontalRule' }));
      } else if (tok.tag === 'pre') {
        flush();
        blocks.push(parseCodeBlock());
      } else if (BLOCK_TAGS.has(tok.tag)) {
        flush();
        if (/^h[1-6]$/.test(tok.tag)) {
          current = { type: 'heading', attrs: { level: Number(tok.tag.slice(1)) } };
        } else if (tok.tag === 'p') {
          current = { type: 'paragraph' };
        } else if (tok.tag === 'blockquote' && astDepth + 3 <= MAX_CONTAINER_DEPTH) {
          astDepth++;
          const content = parseContainer((t) => isClose(t, 'blockquote'));
          astDepth--;
          if (isClose(tokens[idx], 'blockquote')) idx++;
          if (content.length > 0) blocks.push(countNode({ type: 'blockquote', content }));
        } else if ((tok.tag === 'ul' || tok.tag === 'ol') && astDepth + 4 <= MAX_CONTAINER_DEPTH) {
          const list = parseList(tok.tag);
          if (list) blocks.push(list);
        } else if (tok.tag === 'table' && astDepth + 5 <= MAX_CONTAINER_DEPTH) {
          blocks.push(...parseTable());
        }
      }
    }
    flush();
    return blocks;
  };

  const blocks = parseBlocks();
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
