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

function isSafeHref(href: string | null): boolean {
  if (!href) return false;
  const trimmed = href.trim();
  if (!trimmed || trimmed.length > 2048) return false;
  return SAFE_URI_RE.test(trimmed);
}

function collectInlineNodes(el: globalThis.Node, activeMarks: TiptapMarkAst[] = []): TiptapNodeAst[] {
  const result: TiptapNodeAst[] = [];
  el.childNodes.forEach((child) => {
    if (child.nodeType === globalThis.Node.TEXT_NODE) {
      const text = child.textContent ?? '';
      if (text.length > 0) {
        result.push(
          activeMarks.length > 0
            ? { type: 'text', text, marks: activeMarks }
            : { type: 'text', text }
        );
      }
      return;
    }

    if (child.nodeType !== globalThis.Node.ELEMENT_NODE) return;
    const elem = child as Element;
    const tag = elem.tagName.toLowerCase();

    if (tag === 'br') {
      result.push({ type: 'hardBreak' });
      return;
    }

    if (tag === 'script' || tag === 'style' || tag === 'iframe' || tag === 'object' || tag === 'svg') {
      return;
    }

    let nextMarks = activeMarks;
    if (tag === 'strong' || tag === 'b') {
      nextMarks = [...activeMarks, { type: 'bold' }];
    } else if (tag === 'em' || tag === 'i') {
      nextMarks = [...activeMarks, { type: 'italic' }];
    } else if (tag === 'u') {
      nextMarks = [...activeMarks, { type: 'underline' }];
    } else if (tag === 's' || tag === 'del') {
      nextMarks = [...activeMarks, { type: 'strike' }];
    } else if (tag === 'code') {
      nextMarks = [...activeMarks, { type: 'code' }];
    } else if (tag === 'a') {
      const href = elem.getAttribute('href');
      if (isSafeHref(href)) {
        nextMarks = [...activeMarks, { type: 'link', attrs: { href: href!.trim(), rel: 'noopener noreferrer' } }];
      }
    }

    result.push(...collectInlineNodes(elem, nextMarks));
  });
  return result;
}

function convertBlockElement(elem: Element): TiptapNodeAst[] {
  const tag = elem.tagName.toLowerCase();

  if (tag === 'script' || tag === 'style' || tag === 'iframe' || tag === 'object' || tag === 'svg') {
    return [];
  }

  if (tag === 'h1' || tag === 'h2' || tag === 'h3' || tag === 'h4' || tag === 'h5' || tag === 'h6') {
    const level = Number(tag.slice(1));
    return [{ type: 'heading', attrs: { level }, content: collectInlineNodes(elem) }];
  }

  if (tag === 'p') {
    return [{ type: 'paragraph', content: collectInlineNodes(elem) }];
  }

  if (tag === 'hr') {
    return [{ type: 'horizontalRule' }];
  }

  if (tag === 'blockquote') {
    const inner = convertChildrenToBlocks(elem);
    return [{ type: 'blockquote', content: inner.length > 0 ? inner : [{ type: 'paragraph', content: collectInlineNodes(elem) }] }];
  }

  if (tag === 'pre') {
    const text = elem.textContent ?? '';
    return [{ type: 'codeBlock', content: text ? [{ type: 'text', text }] : [] }];
  }

  if (tag === 'ul' || tag === 'ol') {
    const items: TiptapNodeAst[] = [];
    elem.childNodes.forEach((child) => {
      if (child.nodeType === globalThis.Node.ELEMENT_NODE && child.nodeName.toLowerCase() === 'li') {
        const liElem = child as Element;
        const innerBlocks = convertChildrenToBlocks(liElem);
        items.push({
          type: 'listItem',
          content: innerBlocks.length > 0 ? innerBlocks : [{ type: 'paragraph', content: collectInlineNodes(liElem) }],
        });
      }
    });
    return items.length > 0 ? [{ type: tag === 'ul' ? 'bulletList' : 'orderedList', content: items }] : [];
  }

  if (tag === 'table') {
    const rows: TiptapNodeAst[] = [];
    elem.querySelectorAll('tr').forEach((trEl) => {
      const cells: TiptapNodeAst[] = [];
      trEl.childNodes.forEach((cellNode) => {
        if (cellNode.nodeType !== globalThis.Node.ELEMENT_NODE) return;
        const cellTag = cellNode.nodeName.toLowerCase();
        if (cellTag !== 'th' && cellTag !== 'td') return;
        const cellEl = cellNode as Element;
        cells.push({
          type: cellTag === 'th' ? 'tableHeader' : 'tableCell',
          content: [{ type: 'paragraph', content: collectInlineNodes(cellEl) }],
        });
      });
      if (cells.length > 0) {
        rows.push({ type: 'tableRow', content: cells });
      }
    });
    return rows.length > 0 ? [{ type: 'table', content: rows }] : [];
  }

  if (tag === 'div' || tag === 'section' || tag === 'article' || tag === 'main') {
    return convertChildrenToBlocks(elem);
  }

  const inline = collectInlineNodes(elem);
  return inline.length > 0 ? [{ type: 'paragraph', content: inline }] : [];
}

function convertChildrenToBlocks(container: Element): TiptapNodeAst[] {
  const blocks: TiptapNodeAst[] = [];
  let pendingInline: TiptapNodeAst[] = [];

  const flushInline = () => {
    if (pendingInline.length > 0) {
      blocks.push({ type: 'paragraph', content: pendingInline });
      pendingInline = [];
    }
  };

  container.childNodes.forEach((child) => {
    if (child.nodeType === globalThis.Node.TEXT_NODE) {
      const text = (child.textContent ?? '').trim();
      if (text.length > 0) {
        pendingInline.push({ type: 'text', text });
      }
      return;
    }

    if (child.nodeType !== globalThis.Node.ELEMENT_NODE) return;
    const elem = child as Element;
    const tag = elem.tagName.toLowerCase();
    if (['strong', 'b', 'em', 'i', 'u', 's', 'del', 'code', 'a', 'span', 'br'].includes(tag)) {
      pendingInline.push(...collectInlineNodes(elem));
      return;
    }

    flushInline();
    blocks.push(...convertBlockElement(elem));
  });

  flushInline();
  return blocks;
}

/**
 * Safely parses an HTML snippet client-side via DOMParser using a strict tag/attribute allowlist
 * and converts it into a Tiptap JSON AST. Never renders or stores raw HTML.
 */
export function importHtmlToTiptapAst(rawHtml: string): TiptapDocumentAst {
  const parser = new DOMParser();
  const parsed = parser.parseFromString(rawHtml, 'text/html');
  const content = convertChildrenToBlocks(parsed.body);
  return {
    type: 'doc',
    content: content.length > 0 ? content : [{ type: 'paragraph', content: [] }],
  };
}
