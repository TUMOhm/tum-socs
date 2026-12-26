// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>Renders a report template as plain text, with each KPI chip replaced by its value from one telemetry snapshot.</summary>
internal static class ReportDocumentRenderer
{
    public static string RenderPlainText(ReportTemplateDto template, PersonaReportResponse telemetry)
    {
        var kpis = telemetry.Executive.Kpis.ToDictionary(k => k.Key, StringComparer.Ordinal);
        var sb = new StringBuilder();
        sb.Append(template.Name).Append('\n');
        sb.Append(CultureInfo.InvariantCulture, $"Generated {telemetry.GeneratedAtUtc.UtcDateTime:yyyy-MM-dd HH:mm} UTC | Period: last {telemetry.WindowDays} days\n\n");
        sb.AppendJoin("\n\n", Blocks(template.Document.Content, kpis));
        return sb.Append('\n').ToString();
    }

    private static IEnumerable<string> Blocks(IEnumerable<TiptapNodeAst>? nodes, IReadOnlyDictionary<string, ReportKpiDto> kpis)
    {
        foreach (var node in nodes ?? [])
        {
            switch (node.Type)
            {
                case "heading":
                    yield return $"{new string('#', node.Attrs?.Level ?? 1)} {Inline(node)}";
                    break;
                case "bulletList":
                case "orderedList":
                    yield return string.Join('\n', (node.Content ?? []).Select((item, i) =>
                    {
                        string marker = node.Type == "orderedList" ? $"{i + 1}. " : "- ";
                        return marker + Indent(string.Join('\n', Blocks(item.Content, kpis)), new string(' ', marker.Length));
                    }));
                    break;
                case "blockquote":
                    yield return "> " + Indent(string.Join('\n', Blocks(node.Content, kpis)), "> ");
                    break;
                case "table":
                    yield return string.Join('\n', (node.Content ?? []).Select(row =>
                        "| " + string.Join(" | ", (row.Content ?? []).Select(cell => string.Join(" / ", Blocks(cell.Content, kpis)).Replace('\n', ' '))) + " |"));
                    break;
                case "horizontalRule":
                    yield return "----------";
                    break;
                case "kpiChip":
                    string key = node.Attrs?.KpiKey ?? string.Empty;
                    yield return kpis.TryGetValue(key, out var kpi)
                        ? $"* {kpi.Label}: {kpi.Display} [{kpi.Status.ToUpperInvariant()}] - {kpi.Meaning}"
                        : $"* {key}: no data";
                    break;
                case "fontPreset":
                    break;
                default:
                    string text = Inline(node);
                    if (text.Length > 0) yield return text;
                    break;
            }
        }
    }

    private static string Indent(string text, string prefix) => text.Replace("\n", "\n" + prefix, StringComparison.Ordinal);

    private static string Inline(TiptapNodeAst node) => node.Type switch
    {
        "text" => WithLink(node),
        "hardBreak" => "\n",
        _ => string.Concat((node.Content ?? []).Select(Inline))
    };

    private static string WithLink(TiptapNodeAst node)
    {
        string text = node.Text ?? string.Empty;
        string? href = node.Marks?.FirstOrDefault(m => m.Type == "link")?.Attrs?.Href;
        return href is null || href == text ? text : $"{text} ({href})";
    }
}
