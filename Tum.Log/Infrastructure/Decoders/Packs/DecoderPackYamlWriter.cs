// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using Tum.Log.Core.Models.Decoders;

namespace Tum.Log.Infrastructure.Decoders.Packs
{
    /// <summary>
    /// Serializes a <see cref="DecoderPackDefinition"/> into canonical YAML that <see cref="DecoderPackParser"/> reads back
    /// to an equivalent definition. Every scalar is quoted, so operator-supplied text can never inject YAML structure.
    /// The output is only ever validated by feeding it through the same parser and limits as file-loaded packs.
    /// </summary>
    public static class DecoderPackYamlWriter
    {
        private const string LicenseHeaderNote = "# Decoder pack authored in the Decoder Studio.";

        /// <summary>
        /// Writes <paramref name="definition"/> as YAML. Throws <see cref="ArgumentException"/> when a value contains
        /// control characters that the pack YAML dialect cannot represent.
        /// </summary>
        public static string Write(DecoderPackDefinition definition)
        {
            ArgumentNullException.ThrowIfNull(definition);

            var sb = new StringBuilder(1024);
            sb.Append(LicenseHeaderNote).Append('\n');

            AppendScalar(sb, 0, "id", definition.Id);
            AppendScalar(sb, 0, "version", definition.Version);
            AppendScalar(sb, 0, "vendor", definition.Vendor);
            AppendOptionalScalar(sb, 0, "name", definition.Name);
            AppendOptionalScalar(sb, 0, "description", definition.Description);
            if (definition.Priority.HasValue)
            {
                sb.Append("priority: ").Append(definition.Priority.Value.ToString(CultureInfo.InvariantCulture)).Append('\n');
            }

            AppendOptionalScalar(sb, 0, "format", definition.Format);
            AppendOptionalScalar(sb, 0, "event_name", definition.EventName);
            AppendOptionalScalar(sb, 0, "category", definition.Category);
            AppendOptionalScalar(sb, 0, "severity", definition.Severity);
            AppendOptionalScalar(sb, 0, "timezone", definition.Timezone);

            sb.Append('\n').Append("logsource:\n");
            AppendOptionalScalar(sb, 2, "product", definition.LogSourceProduct);
            AppendOptionalScalar(sb, 2, "service", definition.LogSourceService);
            AppendOptionalScalar(sb, 2, "category", definition.LogSourceCategory);

            sb.Append('\n').Append("match:\n");
            AppendBlockList(sb, 2, "literals", definition.Match.Literals);
            if (!string.IsNullOrWhiteSpace(definition.Match.Condition) &&
                !definition.Match.Condition.Equals("any", StringComparison.OrdinalIgnoreCase))
            {
                AppendScalar(sb, 2, "condition", definition.Match.Condition);
            }

            if (definition.Match.IgnoreCase)
            {
                sb.Append("  ignore_case: true\n");
            }

            if (definition.Match.ExcludeLiterals.Count > 0)
            {
                AppendBlockList(sb, 2, "exclude_literals", definition.Match.ExcludeLiterals);
            }

            DecoderPackParseDefinition parse = definition.Parse;
            sb.Append('\n').Append("parse:\n");
            AppendScalar(sb, 2, "primitive", parse.Primitive);
            AppendOptionalScalar(sb, 2, "delimiter", parse.Delimiter);
            AppendOptionalScalar(sb, 2, "kv_separator", parse.KvSeparator);
            AppendOptionalScalar(sb, 2, "quote", parse.Quote);
            AppendOptionalScalar(sb, 2, "prefix", parse.Prefix);
            if (parse.Headers.Count > 0)
            {
                AppendBlockList(sb, 2, "headers", parse.Headers);
            }

            if (!parse.TrimFields)
            {
                sb.Append("  trim_fields: false\n");
            }

            if (parse.MinColumns.HasValue)
            {
                sb.Append("  min_columns: ").Append(parse.MinColumns.Value.ToString(CultureInfo.InvariantCulture)).Append('\n');
            }

            if (parse.StrictColumns)
            {
                sb.Append("  strict_columns: true\n");
            }

            AppendOptionalScalar(sb, 2, "expect_column", parse.ExpectColumn);
            AppendOptionalScalar(sb, 2, "expect_value", parse.ExpectValue);
            AppendOptionalScalar(sb, 2, "variant", parse.Variant);
            AppendOptionalScalar(sb, 2, "pattern", parse.Pattern);
            if (parse.IgnoreCase)
            {
                sb.Append("  ignore_case: true\n");
            }

            if (parse.TimeoutMs.HasValue)
            {
                sb.Append("  timeout_ms: ").Append(parse.TimeoutMs.Value.ToString(CultureInfo.InvariantCulture)).Append('\n');
            }

            DecoderPackMappingsDefinition mappings = definition.Mappings;
            bool hasNormalized = mappings.Normalized.Any(kv => kv.Value.Count > 0);
            bool hasAttributes = mappings.Attributes.Any(kv => kv.Value.Count > 0);
            if (hasNormalized || hasAttributes || !mappings.KeepUnmapped)
            {
                sb.Append('\n').Append("mappings:\n");
                if (!mappings.KeepUnmapped)
                {
                    sb.Append("  keep_unmapped: false\n");
                }

                foreach (var kv in mappings.Normalized.OrderBy(k => k.Key, StringComparer.Ordinal))
                {
                    AppendMapping(sb, 2, kv.Key, kv.Value);
                }

                if (hasAttributes)
                {
                    sb.Append("  attributes:\n");
                    foreach (var kv in mappings.Attributes.OrderBy(k => k.Key, StringComparer.Ordinal))
                    {
                        AppendMapping(sb, 4, kv.Key, kv.Value);
                    }
                }
            }

            return sb.ToString();
        }

        private static void AppendMapping(StringBuilder sb, int indent, string key, List<string> sources)
        {
            if (sources.Count == 0)
            {
                return;
            }

            sb.Append(' ', indent).Append(Quote(key, isKey: true)).Append(": ");
            if (sources.Count == 1)
            {
                sb.Append(Quote(sources[0])).Append('\n');
                return;
            }

            sb.Append('[').Append(string.Join(", ", sources.Select(s => Quote(s)))).Append("]\n");
        }

        private static void AppendBlockList(StringBuilder sb, int indent, string key, IEnumerable<string> items)
        {
            sb.Append(' ', indent).Append(key).Append(":\n");
            foreach (string item in items)
            {
                sb.Append(' ', indent + 2).Append("- ").Append(Quote(item)).Append('\n');
            }
        }

        private static void AppendScalar(StringBuilder sb, int indent, string key, string? value)
        {
            sb.Append(' ', indent).Append(key).Append(": ").Append(Quote(value ?? string.Empty)).Append('\n');
        }

        private static void AppendOptionalScalar(StringBuilder sb, int indent, string key, string? value)
        {
            if (value is null)
            {
                return;
            }

            AppendScalar(sb, indent, key, value);
        }

        private static string Quote(string value, bool isKey = false)
        {
            bool needsDouble = false;
            foreach (char c in value)
            {
                if (c is '\t' or '\r' or '\n')
                {
                    needsDouble = true;
                }
                else if (c < 0x20 || c == 0x7F)
                {
                    throw new ArgumentException("Pack values cannot contain control characters.");
                }
            }

            if (isKey && (value.Length == 0 || value.Contains(':') || value.Contains('#') || value.Contains('\'') || value.Contains('"') || needsDouble))
            {
                // Mapping destinations are validated elsewhere; a key that needs quoting is quoted like a value.
                return needsDouble ? DoubleQuote(value) : SingleQuote(value);
            }

            if (isKey)
            {
                return value;
            }

            return needsDouble ? DoubleQuote(value) : SingleQuote(value);
        }

        private static string SingleQuote(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";

        private static string DoubleQuote(string value)
        {
            var sb = new StringBuilder(value.Length + 2);
            sb.Append('"');
            foreach (char c in value)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\t': sb.Append("\\t"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    default: sb.Append(c); break;
                }
            }

            return sb.Append('"').ToString();
        }
    }
}
