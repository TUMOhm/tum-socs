// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Entities.Operations;

/// <summary>
/// Strict server-side allowlist validator for Tiptap ProseMirror JSON AST documents.
/// Rejects unknown nodes, unknown marks, excessive nesting/node counts, and unsafe link URIs.
/// </summary>
public static class TiptapAstValidator
{
    public const int MaxDepth = 16;
    public const int MaxNodes = 2000;
    public const int MaxTextLength = 32768;

    public static readonly IReadOnlySet<string> AllowedNodes = new HashSet<string>(StringComparer.Ordinal)
    {
        "doc",
        "heading",
        "paragraph",
        "bulletList",
        "orderedList",
        "listItem",
        "blockquote",
        "codeBlock",
        "horizontalRule",
        "hardBreak",
        "table",
        "tableRow",
        "tableHeader",
        "tableCell",
        "text",
        "kpiChip",
        "fontPreset"
    };

    public static readonly IReadOnlySet<string> AllowedMarks = new HashSet<string>(StringComparer.Ordinal)
    {
        "bold",
        "italic",
        "underline",
        "strike",
        "code",
        "link"
    };

    public static readonly IReadOnlySet<string> AllowedKpiKeys = new HashSet<string>(StringComparer.Ordinal)
    {
        "serious-alerts",
        "overdue-patches",
        "exposed-systems",
        "data-leaks-caught",
        "monitoring-coverage",
        "audit-trail",
        "detections-in-force"
    };

    private static readonly IReadOnlySet<string> AllowedTextAligns = new HashSet<string>(StringComparer.Ordinal)
    {
        "left",
        "center",
        "right"
    };

    public static void ValidateOrThrow(TiptapDocumentAst? document)
    {
        if (document is null)
        {
            throw new ArgumentException("Report document AST is required.", nameof(document));
        }

        if (!string.Equals(document.Type, "doc", StringComparison.Ordinal))
        {
            throw new ArgumentException($"Root document node must be 'doc', got '{document.Type}'.", nameof(document));
        }

        if (document.Content is null)
        {
            throw new ArgumentException("Root document content cannot be null.", nameof(document));
        }

        int nodeCount = 1;
        foreach (var child in document.Content)
        {
            ValidateNode(child, parentType: "doc", depth: 1, ref nodeCount);
        }
    }

    private static void ValidateNode(TiptapNodeAst? node, string parentType, int depth, ref int nodeCount)
    {
        if (node is null)
        {
            throw new ArgumentException("Document contains a null node.");
        }

        if (depth > MaxDepth)
        {
            throw new ArgumentException($"Document exceeds maximum nesting depth of {MaxDepth}.");
        }

        nodeCount++;
        if (nodeCount > MaxNodes)
        {
            throw new ArgumentException($"Document exceeds maximum node count of {MaxNodes}.");
        }

        if (string.IsNullOrWhiteSpace(node.Type) || !AllowedNodes.Contains(node.Type) || string.Equals(node.Type, "doc", StringComparison.Ordinal))
        {
            throw new ArgumentException($"Disallowed or unknown Tiptap node type '{node.Type}'.");
        }

        if (string.Equals(node.Type, "kpiChip", StringComparison.Ordinal)
            && (string.Equals(parentType, "paragraph", StringComparison.Ordinal)
                || string.Equals(parentType, "heading", StringComparison.Ordinal)))
        {
            throw new ArgumentException($"kpiChip node cannot be placed inside '{parentType}'.");
        }

        if (node.Text is { Length: > MaxTextLength })
        {
            throw new ArgumentException($"Text node exceeds maximum length of {MaxTextLength} characters.");
        }

        // The editor refuses a whole document over one empty text node and then shows a blank page.
        if (string.Equals(node.Type, "text", StringComparison.Ordinal) && string.IsNullOrEmpty(node.Text))
        {
            throw new ArgumentException("Text nodes must not be empty.");
        }

        ValidateAttrs(node);

        if (node.Marks is not null)
        {
            foreach (var mark in node.Marks)
            {
                ValidateMark(mark);
            }
        }

        if (node.Content is not null)
        {
            foreach (var child in node.Content)
            {
                ValidateNode(child, node.Type, depth + 1, ref nodeCount);
            }
        }
    }

    private static void ValidateAttrs(TiptapNodeAst node)
    {
        if (node.Attrs is null)
        {
            if (string.Equals(node.Type, "kpiChip", StringComparison.Ordinal))
            {
                throw new ArgumentException("kpiChip node requires attrs.kpiKey.");
            }
            return;
        }

        var attrs = node.Attrs;
        if (attrs.Level is { } level && (level < 1 || level > 6))
        {
            throw new ArgumentException($"Heading level must be between 1 and 6, got {level}.");
        }

        if (attrs.Colspan is { } cs && (cs < 1 || cs > 20))
        {
            throw new ArgumentException($"Table colspan must be between 1 and 20, got {cs}.");
        }

        if (attrs.Rowspan is { } rs && (rs < 1 || rs > 20))
        {
            throw new ArgumentException($"Table rowspan must be between 1 and 20, got {rs}.");
        }

        if (attrs.TextAlign is not null && !AllowedTextAligns.Contains(attrs.TextAlign))
        {
            throw new ArgumentException($"Disallowed textAlign '{attrs.TextAlign}'.");
        }

        if (string.Equals(node.Type, "kpiChip", StringComparison.Ordinal))
        {
            if (string.IsNullOrWhiteSpace(attrs.KpiKey) || !AllowedKpiKeys.Contains(attrs.KpiKey))
            {
                throw new ArgumentException($"Disallowed kpiChip key '{attrs.KpiKey}'.");
            }
            if (attrs.WindowDays is { } w && (w < 1 || w > 365))
            {
                throw new ArgumentException($"kpiChip windowDays must be between 1 and 365, got {w}.");
            }
        }

        if (string.Equals(node.Type, "fontPreset", StringComparison.Ordinal))
        {
            if (string.IsNullOrWhiteSpace(attrs.FontPreset) || !IsAllowedFontPreset(attrs.FontPreset))
            {
                throw new ArgumentException($"Disallowed fontPreset '{attrs.FontPreset}'.");
            }
        }
    }

    private static void ValidateMark(TiptapMarkAst? mark)
    {
        if (mark is null)
        {
            throw new ArgumentException("Document contains a null mark.");
        }

        if (string.IsNullOrWhiteSpace(mark.Type) || !AllowedMarks.Contains(mark.Type))
        {
            throw new ArgumentException($"Disallowed or unknown Tiptap mark type '{mark.Type}'.");
        }

        if (string.Equals(mark.Type, "link", StringComparison.Ordinal))
        {
            string? href = mark.Attrs?.Href;
            if (string.IsNullOrWhiteSpace(href) || !IsSafeLinkHref(href))
            {
                throw new ArgumentException($"Disallowed link href '{href}'. Only https://, http://, mailto:, or relative '/' paths are permitted.");
            }
        }
    }

    public static bool IsSafeLinkHref(string href)
    {
        string trimmed = href.Trim();
        if (trimmed.Length == 0 || trimmed.Length > 2048)
        {
            return false;
        }

        // Reject control characters and whitespace obfuscation before scheme checks.
        foreach (char c in trimmed)
        {
            if (char.IsControl(c))
            {
                return false;
            }
        }

        if (trimmed.StartsWith("/", StringComparison.Ordinal) && !trimmed.StartsWith("//", StringComparison.Ordinal))
        {
            return true;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return false;
        }

        return string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            || string.Equals(uri.Scheme, Uri.UriSchemeMailto, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsAllowedFontPreset(string? preset)
    {
        if (string.IsNullOrWhiteSpace(preset))
        {
            return false;
        }

        foreach (string allowed in ReportFontPresets.All)
        {
            if (string.Equals(allowed, preset, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
