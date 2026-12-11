// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Lightweight, zero-dependency, Native AOT-compatible parser for open SigmaHQ YAML rule definitions.
    /// </summary>
    public static class SigmaRuleParser
    {
        private static readonly char[] ColonSeparator = [':'];
        /// <summary>
        /// Parses a Sigma rule from a YAML string.
        /// </summary>
        /// <param name="yaml">YAML formatted Sigma rule.</param>
        /// <returns>Populated <see cref="SigmaRule"/> instance.</returns>
        public static SigmaRule ParseYaml(string yaml)
        {
            if (string.IsNullOrWhiteSpace(yaml))
            {
                throw new ArgumentException("Sigma rule YAML cannot be empty", nameof(yaml));
            }

            yaml = yaml.TrimStart('\uFEFF');

            var rule = new SigmaRule();
            using var reader = new StringReader(yaml);
            string? line;
            string currentSection = string.Empty;
            string currentSelector = string.Empty;
            string currentField = string.Empty;
            int? detectionSelectorIndent = null;
            var correlationLines = new List<(int Indent, string Text)>();

            while ((line = reader.ReadLine()) != null)
            {
                line = StripInlineComment(line);
                string trimmed = line.Trim();
                if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
                {
                    continue;
                }

                int indent = line.Length - line.TrimStart().Length;

                // Root-level fields
                if (indent == 0)
                {
                    currentSection = string.Empty;
                    currentSelector = string.Empty;
                    currentField = string.Empty;
                    detectionSelectorIndent = null;

                    var colonIndex = line.IndexOf(':');
                    if (colonIndex > 0)
                    {
                        string key = line.Substring(0, colonIndex).Trim();
                        string val = line.Substring(colonIndex + 1).Trim().Trim('\'', '"');

                        switch (key.ToLowerInvariant())
                        {
                            case "title":
                                rule.Title = val;
                                break;
                            case "name":
                                rule.Name = val;
                                break;
                            case "correlation":
                                if (val.Length > 0)
                                {
                                    rule.Correlation = SigmaCorrelationParser.ParseYamlInline(val);
                                    currentSection = string.Empty;
                                }
                                else
                                {
                                    currentSection = "correlation";
                                }
                                break;
                            case "id":
                                rule.Id = val;
                                break;
                            case "description":
                                rule.Description = val;
                                break;
                            case "status":
                                rule.Status = val;
                                break;
                            case "level":
                                rule.Level = ParseLevel(val);
                                break;
                            case "tags":
                                currentSection = "tags";
                                break;
                            case "logsource":
                                currentSection = "logsource";
                                break;
                            case "detection":
                                currentSection = "detection";
                                break;
                            case "falsepositives":
                                currentSection = "falsepositives";
                                break;
                        }
                    }
                    continue;
                }

                // Sub-sections
                if (currentSection == "correlation")
                {
                    correlationLines.Add((indent, trimmed));
                }
                else if (currentSection == "tags" && trimmed.StartsWith('-'))
                {
                    rule.Tags.Add(trimmed.Substring(1).Trim().Trim('\'', '"'));
                }
                else if (currentSection == "falsepositives" && trimmed.StartsWith('-'))
                {
                    rule.FalsePositives.Add(trimmed.Substring(1).Trim().Trim('\'', '"'));
                }
                else if (currentSection == "logsource")
                {
                    var parts = trimmed.Split(ColonSeparator, 2);
                    if (parts.Length == 2)
                    {
                        string k = parts[0].Trim().ToLowerInvariant();
                        string v = parts[1].Trim().Trim('\'', '"');
                        if (k == "category") rule.LogSource.Category = v;
                        else if (k == "product") rule.LogSource.Product = v;
                        else if (k == "service") rule.LogSource.Service = v;
                    }
                }
                else if (currentSection == "detection")
                {
                    var colonIdx = trimmed.IndexOf(':');
                    if (colonIdx > 0 && !trimmed.StartsWith('-'))
                    {
                        detectionSelectorIndent ??= indent;
                    }

                    if (detectionSelectorIndent.HasValue && indent <= detectionSelectorIndent.Value && colonIdx > 0 && !trimmed.StartsWith('-'))
                    {
                        string key = trimmed.Substring(0, colonIdx).Trim();
                        string val = trimmed.Substring(colonIdx + 1).Trim().Trim('\'', '"');

                        if (key.Equals("condition", StringComparison.OrdinalIgnoreCase))
                        {
                            rule.Condition = val;
                            currentSelector = string.Empty;
                            currentField = string.Empty;
                        }
                        else
                        {
                            currentSelector = key;
                            currentField = string.Empty;
                            if (!rule.Selections.ContainsKey(currentSelector))
                            {
                                rule.Selections[currentSelector] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                            }
                        }
                    }
                    else if (!string.IsNullOrEmpty(currentSelector))
                    {
                        if (trimmed.StartsWith('-'))
                        {
                            // List item under currentField
                            string listItem = trimmed.Substring(1).Trim().Trim('\'', '"');
                            if (!string.IsNullOrEmpty(currentField) && rule.Selections[currentSelector].TryGetValue(currentField, out var list))
                            {
                                list.Add(listItem);
                            }
                        }
                        else if (colonIdx > 0)
                        {
                            string field = trimmed.Substring(0, colonIdx).Trim();
                            string val = trimmed.Substring(colonIdx + 1).Trim().Trim('\'', '"');

                            currentField = field;
                            if (!rule.Selections[currentSelector].TryGetValue(field, out var fieldValues))
                            {
                                fieldValues = new List<string>();
                                rule.Selections[currentSelector][field] = fieldValues;
                            }

                            if (!string.IsNullOrEmpty(val))
                            {
                                fieldValues.Add(val);
                            }
                        }
                    }
                }
            }

            if (correlationLines.Count > 0)
            {
                rule.Correlation = SigmaCorrelationParser.ParseYamlBlock(correlationLines);
            }

            return rule;
        }

        /// <summary>
        /// Splits a single or multi-document YAML string (separated by '---' or '...') into non-empty documents.
        /// </summary>
        public static IReadOnlyList<string> SplitYamlDocuments(string yaml)
        {
            if (string.IsNullOrWhiteSpace(yaml))
            {
                throw new ArgumentException("Sigma rule YAML cannot be empty", nameof(yaml));
            }

            var documents = new List<string>();
            var current = new StringBuilder();
            using var reader = new StringReader(yaml);
            string? line;

            while ((line = reader.ReadLine()) != null)
            {
                string trimmed = line.Trim();
                if (trimmed == "---" || trimmed == "...")
                {
                    if (current.Length > 0)
                    {
                        documents.Add(current.ToString());
                        current.Clear();
                    }
                    continue;
                }
                current.AppendLine(line);
            }

            if (current.Length > 0)
            {
                documents.Add(current.ToString());
            }

            return documents;
        }

        /// <summary>
        /// Parses one or more Sigma rules from a single or multi-document YAML string (separated by '---').
        /// </summary>
        public static IReadOnlyList<SigmaRule> ParseYamlDocuments(string yaml)
        {
            var documents = SplitYamlDocuments(yaml);
            var results = new List<SigmaRule>();
            foreach (var doc in documents)
            {
                if (string.IsNullOrWhiteSpace(doc)) continue;
                var rule = ParseYaml(doc);
                if (!string.IsNullOrWhiteSpace(rule.Title) || rule.Selections.Count > 0 || rule.Correlation != null)
                {
                    results.Add(rule);
                }
            }

            if (results.Count == 0)
            {
                throw new ArgumentException("No valid Sigma rule documents were found in YAML content.", nameof(yaml));
            }

            return results;
        }

        /// <summary>
        /// Parses one or more Sigma rules from JSON (single rule object, JSON array, or wrapper with 'rules' array).
        /// </summary>
        public static IReadOnlyList<SigmaRule> ParseJson(string json)
        {
            if (string.IsNullOrWhiteSpace(json))
            {
                throw new ArgumentException("Sigma rule JSON cannot be empty", nameof(json));
            }

            json = json.TrimStart('\uFEFF');

            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var rules = new List<SigmaRule>();

            if (root.ValueKind == JsonValueKind.Array)
            {
                foreach (var element in root.EnumerateArray())
                {
                    if (element.ValueKind == JsonValueKind.Object)
                    {
                        rules.Add(ParseJsonRuleObject(element));
                    }
                }
            }
            else if (root.ValueKind == JsonValueKind.Object)
            {
                if (TryGetPropertyIgnoreCase(root, "rules", out var rulesProp) && rulesProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var element in rulesProp.EnumerateArray())
                    {
                        if (element.ValueKind == JsonValueKind.Object)
                        {
                            rules.Add(ParseJsonRuleObject(element));
                        }
                    }
                }
                else
                {
                    rules.Add(ParseJsonRuleObject(root));
                }
            }
            else
            {
                throw new ArgumentException("JSON root must be a Sigma rule object or an array of rule objects.", nameof(json));
            }

            if (rules.Count == 0)
            {
                throw new ArgumentException("No Sigma rules found in JSON payload.", nameof(json));
            }

            return rules;
        }

        private static SigmaRule ParseJsonRuleObject(JsonElement obj)
        {
            var rule = new SigmaRule();

            if (TryGetStringIgnoreCase(obj, "id", out var id) && !string.IsNullOrWhiteSpace(id))
                rule.Id = id;
            if (TryGetStringIgnoreCase(obj, "title", out var title))
                rule.Title = title;
            if (TryGetStringIgnoreCase(obj, "name", out var name) && !string.IsNullOrWhiteSpace(name))
                rule.Name = name;
            if (TryGetPropertyIgnoreCase(obj, "correlation", out var correlationEl) && correlationEl.ValueKind == JsonValueKind.Object)
                rule.Correlation = SigmaCorrelationParser.ParseJson(correlationEl);
            if (TryGetStringIgnoreCase(obj, "description", out var desc))
                rule.Description = desc;
            if (TryGetStringIgnoreCase(obj, "status", out var status) && !string.IsNullOrWhiteSpace(status))
                rule.Status = status;
            if (TryGetStringIgnoreCase(obj, "level", out var level))
                rule.Level = ParseLevel(level);

            if (TryGetPropertyIgnoreCase(obj, "logsource", out var logSource) && logSource.ValueKind == JsonValueKind.Object)
            {
                if (TryGetStringIgnoreCase(logSource, "category", out var cat)) rule.LogSource.Category = cat;
                if (TryGetStringIgnoreCase(logSource, "product", out var prod)) rule.LogSource.Product = prod;
                if (TryGetStringIgnoreCase(logSource, "service", out var svc)) rule.LogSource.Service = svc;
            }
            else
            {
                if (TryGetStringIgnoreCase(obj, "logSourceCategory", out var cat)) rule.LogSource.Category = cat;
                if (TryGetStringIgnoreCase(obj, "logSourceProduct", out var prod)) rule.LogSource.Product = prod;
                if (TryGetStringIgnoreCase(obj, "logSourceService", out var svc)) rule.LogSource.Service = svc;
            }

            if (TryGetPropertyIgnoreCase(obj, "tags", out var tagsEl) && tagsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var t in tagsEl.EnumerateArray())
                {
                    if (t.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(t.GetString()))
                        rule.Tags.Add(t.GetString()!);
                }
            }

            if (TryGetPropertyIgnoreCase(obj, "falsepositives", out var fpEl) && fpEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var fp in fpEl.EnumerateArray())
                {
                    if (fp.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(fp.GetString()))
                        rule.FalsePositives.Add(fp.GetString()!);
                }
            }

            // Support standard Sigma JSON ("detection": { "selection": ..., "condition": ... })
            if (TryGetPropertyIgnoreCase(obj, "detection", out var detectionEl) && detectionEl.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in detectionEl.EnumerateObject())
                {
                    if (prop.Name.Equals("condition", StringComparison.OrdinalIgnoreCase))
                    {
                        if (prop.Value.ValueKind == JsonValueKind.String)
                            rule.Condition = prop.Value.GetString() ?? "selection";
                    }
                    else if (prop.Value.ValueKind == JsonValueKind.Object)
                    {
                        rule.Selections[prop.Name] = ParseSelectionFields(prop.Value);
                    }
                }
            }

            // Also support exported API DTO format ("selections": { ... }, "condition": "...")
            if (TryGetPropertyIgnoreCase(obj, "selections", out var selectionsEl) && selectionsEl.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in selectionsEl.EnumerateObject())
                {
                    if (prop.Value.ValueKind == JsonValueKind.Object)
                    {
                        rule.Selections[prop.Name] = ParseSelectionFields(prop.Value);
                    }
                }
            }

            if (TryGetStringIgnoreCase(obj, "condition", out var rootCondition) && !string.IsNullOrWhiteSpace(rootCondition))
            {
                rule.Condition = rootCondition;
            }

            return rule;
        }

        private static Dictionary<string, List<string>> ParseSelectionFields(JsonElement selectionObj)
        {
            var fields = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var fieldProp in selectionObj.EnumerateObject())
            {
                var values = new List<string>();
                if (fieldProp.Value.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in fieldProp.Value.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String)
                            values.Add(item.GetString() ?? string.Empty);
                        else if (item.ValueKind == JsonValueKind.Number || item.ValueKind == JsonValueKind.True || item.ValueKind == JsonValueKind.False)
                            values.Add(item.ToString());
                    }
                }
                else if (fieldProp.Value.ValueKind == JsonValueKind.String)
                {
                    values.Add(fieldProp.Value.GetString() ?? string.Empty);
                }
                else if (fieldProp.Value.ValueKind == JsonValueKind.Number || fieldProp.Value.ValueKind == JsonValueKind.True || fieldProp.Value.ValueKind == JsonValueKind.False)
                {
                    values.Add(fieldProp.Value.ToString());
                }

                fields[fieldProp.Name] = values;
            }
            return fields;
        }

        private static bool TryGetPropertyIgnoreCase(JsonElement obj, string name, out JsonElement value)
        {
            foreach (var prop in obj.EnumerateObject())
            {
                if (prop.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    value = prop.Value;
                    return true;
                }
            }
            value = default;
            return false;
        }

        private static bool TryGetStringIgnoreCase(JsonElement obj, string name, out string value)
        {
            if (TryGetPropertyIgnoreCase(obj, name, out var el) && el.ValueKind == JsonValueKind.String)
            {
                value = el.GetString() ?? string.Empty;
                return true;
            }
            value = string.Empty;
            return false;
        }

        /// <summary>
        /// Removes a YAML end-of-line comment: a '#' preceded by whitespace and outside single or double quotes
        /// (so <c>- f6a7... # rule name</c> yields the id, while <c>'a #b'</c> and <c>C#</c> are kept).
        /// </summary>
        internal static string StripInlineComment(string line)
        {
            char quote = '\0';
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (quote != '\0')
                {
                    if (quote == '"' && c == '\\' && i + 1 < line.Length)
                    {
                        i++;
                        continue;
                    }

                    if (quote == '\'' && c == '\'' && i + 1 < line.Length && line[i + 1] == '\'')
                    {
                        i++;
                        continue;
                    }

                    if (c == quote) quote = '\0';
                }
                else if ((c is '\'' or '"') && (i == 0 || IsQuoteOpeningBoundary(line[i - 1])))
                {
                    // A quote opens a quoted scalar only at the start of a token; the apostrophe in don't is data.
                    quote = c;
                }
                else if (c == '#' && i > 0 && char.IsWhiteSpace(line[i - 1]))
                {
                    return line.Substring(0, i).TrimEnd();
                }
            }

            return line;
        }

        private static bool IsQuoteOpeningBoundary(char previous) =>
            char.IsWhiteSpace(previous) || previous is '[' or '{' or ',' or ':' or '-';

        private static SigmaRuleLevel ParseLevel(string level)
        {
            return level.ToLowerInvariant() switch
            {
                "low" => SigmaRuleLevel.Low,
                "high" => SigmaRuleLevel.High,
                "critical" => SigmaRuleLevel.Critical,
                _ => SigmaRuleLevel.Medium
            };
        }
    }
}
