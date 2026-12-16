// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  extractPlainText,
  importHtmlToTiptapAst,
  sanitizeLinkHref,
} from '../../Tum.Siem.Web/src/components/compliance/tiptapAst.ts';

describe('tiptapAst pure HTML-to-AST parser & sanitizer', () => {
  it('validates safe link URIs and rejects javascript/data/control chars', () => {
    assert.equal(sanitizeLinkHref('https://siem.example.com/report'), 'https://siem.example.com/report');
    assert.equal(sanitizeLinkHref('http://localhost:8080'), 'http://localhost:8080');
    assert.equal(sanitizeLinkHref('mailto:soc@example.co.th'), 'mailto:soc@example.co.th');
    assert.equal(sanitizeLinkHref('/compliance'), '/compliance');

    assert.equal(sanitizeLinkHref('javascript:alert(1)'), null);
    assert.equal(sanitizeLinkHref('data:text/html,<script>alert(1)</script>'), null);
    assert.equal(sanitizeLinkHref('//evil.example.com'), null);
    assert.equal(sanitizeLinkHref('https://example.com/\nfoo'), null);
    assert.equal(sanitizeLinkHref(''), null);
    assert.equal(sanitizeLinkHref(null), null);
  });

  it('strips script, style, iframe, object, and svg containers completely', () => {
    const html = `
      <h1>Monthly Report</h1>
      <script>alert("xss")</script>
      <style>body{display:none}</style>
      <iframe src="https://evil.test"></iframe>
      <svg onload="alert(1)"><circle/></svg>
      <!-- hidden comment -->
      <p>Safe <strong>content</strong> &amp; &lt;tags&gt; &#x2713; &#39;ok&#39; &quot;q&quot; &nbsp;end.</p>
    `;
    const ast = importHtmlToTiptapAst(html);
    assert.equal(ast.type, 'doc');
    const text = extractPlainText(ast);
    assert.ok(text.includes('Monthly Report'));
    assert.ok(text.includes('Safe content & <tags>'));
    assert.ok(!text.includes('alert'));
    assert.ok(!text.includes('display:none'));
    assert.ok(!text.includes('hidden comment'));
  });

  it('parses headings, paragraphs, marks, safe/unsafe links, lists, blockquote, pre, hr, br, and tables', () => {
    const html = `
      <h2>Summary</h2>
      <p><b>Bold</b> <em>Italic</em> <u>Under</u> <del>Strike</del> <code>cmd</code><br/>
      <a href="https://example.com">Valid</a> <a href="javascript:alert(1)">Bad</a></p>
      <blockquote><p>Audit note</p></blockquote>
      <pre>sha256:abc123</pre>
      <hr/>
      <ul><li>Item A</li><li>Item B</li></ul>
      <ol><li>Step 1</li></ol>
      <table><tr><th>Host</th><th>Status</th></tr><tr><td>srv-01</td><td>OK</td></tr></table>
    `;
    const ast = importHtmlToTiptapAst(html);
    const types = ast.content.map((n) => n.type);
    assert.ok(types.includes('heading'));
    assert.ok(types.includes('paragraph'));
    assert.ok(types.includes('blockquote'));
    assert.ok(types.includes('codeBlock'));
    assert.ok(types.includes('horizontalRule'));
    assert.ok(types.includes('bulletList'));
    assert.ok(types.includes('orderedList'));
    assert.ok(types.includes('table'));

    const para = ast.content.find((n) => n.type === 'paragraph');
    assert.ok(para?.content?.some((c) => c.marks?.some((m) => m.type === 'link' && m.attrs?.href === 'https://example.com')));
    assert.ok(!para?.content?.some((c) => c.marks?.some((m) => m.attrs?.href?.includes('javascript:'))));
  });

  it('returns empty paragraph fallback for empty input', () => {
    const ast = importHtmlToTiptapAst('');
    assert.equal(ast.type, 'doc');
    assert.equal(ast.content.length, 1);
    assert.equal(ast.content[0].type, 'paragraph');
    assert.equal(extractPlainText(null), '');
  });

  it('handles single-quoted/unquoted href, numeric entities, spans, unclosed tags, and hardBreaks', () => {
    const html = [
      "<p><span>&#65; &#x99999999; &unknown;</span> <s>old</s>",
      "<a href='https://single.example.com'>S</a>",
      '<a href=https://unquoted.example.com>U</a>',
      '<strong><em>nested</em></strong><br>line2</p>',
      '<!-- unclosed comment',
    ].join('');
    const ast = importHtmlToTiptapAst(html);
    const plain = extractPlainText(ast);
    assert.ok(plain.includes('A'));
    assert.ok(plain.includes('nested\nline2'));

    const unclosedScript = importHtmlToTiptapAst('<p>ok</p><script>alert(1)');
    assert.equal(extractPlainText(unclosedScript), 'ok');

    const unclosedTag = importHtmlToTiptapAst('<p>tail<broken');
    assert.ok(extractPlainText(unclosedTag).includes('tail'));
  });
});
