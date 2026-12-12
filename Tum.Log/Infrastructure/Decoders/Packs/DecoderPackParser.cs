// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using Tum.Log.Core.Models.Decoders;
using Tum.Trust.Security.Infrastructure.Sigma;

namespace Tum.Log.Infrastructure.Decoders.Packs
{
    /// <summary>
    /// Strict, zero-dependency, Native-AOT-compatible YAML and JSON parser for declarative decoder packs.
    /// Rejects malformed syntax, duplicate mapping keys, unclosed quotes, and oversized definitions.
    /// </summary>
    public static class DecoderPackParser
    {
        private static readonly HashSet<string> KnownNormalizedFields = new(StringComparer.OrdinalIgnoreCase)
        {
            "client_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "protocol",
            "user_id",
            "hostname",
            "application_name",
            "action",
            "severity",
            "timestamp",
            "http_method",
            "request_path",
            "status_code",
            "event_name",
            "category",
            "message"
        };

        /// <summary>
        /// Parses a YAML or JSON decoder pack text into a <see cref="DecoderPackDefinition"/>.
        /// </summary>
        public static bool TryParse(
            string content,
            string source,
            out DecoderPackDefinition? definition,
            out List<DecoderPackValidationError> errors)
        {
            definition = null;
            errors = new List<DecoderPackValidationError>();

            if (string.IsNullOrWhiteSpace(content))
            {
                errors.Add(new DecoderPackValidationError(source, null, "EMPTY_PACK", "Decoder pack content cannot be empty."));
                return false;
            }

            int utf8Bytes = Encoding.UTF8.GetByteCount(content);
            if (utf8Bytes > DecoderPackLimits.MaxPackFileBytes)
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    null,
                    "FILE_TOO_LARGE",
                    $"Decoder pack size ({utf8Bytes} bytes) exceeds the maximum allowed {DecoderPackLimits.MaxPackFileBytes} bytes."));
                return false;
            }

            if (content.Contains('\0'))
            {
                errors.Add(new DecoderPackValidationError(source, null, "INVALID_ENCODING", "Decoder pack content contains NUL characters."));
                return false;
            }

            if (HasInvalidUtf16Surrogate(content.AsSpan()))
            {
                errors.Add(new DecoderPackValidationError(source, null, "INVALID_ENCODING", "Decoder pack content contains unpaired UTF-16 surrogate code units."));
                return false;
            }

            string normalized = content.TrimStart('\uFEFF');
            ReadOnlySpan<char> trimmedStart = normalized.AsSpan().TrimStart();
            if (trimmedStart.IsEmpty)
            {
                errors.Add(new DecoderPackValidationError(source, null, "EMPTY_PACK", "Decoder pack content cannot be empty."));
                return false;
            }

            if (ExceedsMaxLines(normalized.AsSpan(), DecoderPackLimits.MaxPackLines))
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    null,
                    "FILE_TOO_LARGE",
                    $"Decoder pack exceeds maximum allowed {DecoderPackLimits.MaxPackLines} lines."));
                return false;
            }

            if (trimmedStart[0] == '{')
            {
                return TryParseJson(normalized, source, out definition, errors);
            }

            return TryParseYaml(normalized, source, out definition, errors);
        }

        private static bool HasInvalidUtf16Surrogate(ReadOnlySpan<char> text)
        {
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (char.IsHighSurrogate(c))
                {
                    if (i + 1 >= text.Length || !char.IsLowSurrogate(text[i + 1]))
                    {
                        return true;
                    }
                    i++;
                }
                else if (char.IsLowSurrogate(c))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool ExceedsMaxLines(ReadOnlySpan<char> text, int maxLines)
        {
            int lines = 0;
            char previous = '\n';
            foreach (char c in text)
            {
                // A line starts after any break; the '\n' of a CRLF pair belongs to the break already seen.
                bool startsLine = previous == '\n' || (previous == '\r' && c != '\n');
                if (startsLine && ++lines > maxLines)
                {
                    return true;
                }

                previous = c;
            }

            return false;
        }

        private static bool TryParseJson(
            string json,
            string source,
            out DecoderPackDefinition? definition,
            List<DecoderPackValidationError> errors)
        {
            definition = null;
            try
            {
                using var doc = JsonDocument.Parse(json, new JsonDocumentOptions
                {
                    MaxDepth = 16,
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow
                });

                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    errors.Add(new DecoderPackValidationError(source, null, "INVALID_JSON", "JSON decoder pack root must be an object."));
                    return false;
                }

                var def = new DecoderPackDefinition();
                var seenRoot = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (JsonProperty prop in doc.RootElement.EnumerateObject())
                {
                    if (!seenRoot.Add(prop.Name))
                    {
                        errors.Add(new DecoderPackValidationError(source, def.Id, "DUPLICATE_KEY", $"Duplicate root key '{prop.Name}'."));
                        continue;
                    }

                    string key = prop.Name.ToLowerInvariant();
                    switch (key)
                    {
                        case "id":
                            def.Id = ReadJsonScalarString(prop, source, null, errors) ?? string.Empty;
                            break;
                        case "version":
                            def.Version = ReadJsonScalarString(prop, source, def.Id, errors) ?? string.Empty;
                            break;
                        case "vendor":
                            def.Vendor = ReadJsonScalarString(prop, source, def.Id, errors) ?? string.Empty;
                            break;
                        case "name":
                            def.Name = ReadJsonScalarString(prop, source, def.Id, errors);
                            break;
                        case "description":
                            def.Description = ReadJsonScalarString(prop, source, def.Id, errors);
                            break;
                        case "priority":
                            def.Priority = ReadJsonInt(prop, source, def.Id, errors);
                            break;
                        case "format":
                            def.Format = ReadJsonScalarString(prop, source, def.Id, errors);
                            break;
                        case "event_name":
                            def.EventName = ReadJsonScalarString(prop, source, def.Id, errors);
                            break;
                        case "category":
                            def.Category = ReadJsonScalarString(prop, source, def.Id, errors);
                            break;
                        case "severity":
                            def.Severity = ReadJsonScalarString(prop, source, def.Id, errors);
                            break;
                        case "timezone":
                            def.Timezone = ReadJsonScalarString(prop, source, def.Id, errors);
                            break;
                        case "logsource":
                            ParseJsonLogSource(prop.Value, def, source, errors);
                            break;
                        case "match":
                            ParseJsonMatch(prop.Value, def, source, errors);
                            break;
                        case "parse":
                            ParseJsonParse(prop.Value, def, source, errors);
                            break;
                        case "mappings":
                            ParseJsonMappings(prop.Value, def, source, errors);
                            break;
                        default:
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Unknown top-level field '{prop.Name}'."));
                            break;
                    }
                }

                if (errors.Count > 0)
                {
                    return false;
                }

                definition = def;
                return true;
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException)
            {
                errors.Add(new DecoderPackValidationError(source, null, "INVALID_JSON", $"Invalid JSON syntax: {ex.Message}"));
                return false;
            }
        }

        private static void ParseJsonLogSource(JsonElement element, DecoderPackDefinition def, string source, List<DecoderPackValidationError> errors)
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_LOGSOURCE", "'logsource' must be an object."));
                return;
            }

            def.HasLogSourceBlock = true;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (JsonProperty prop in element.EnumerateObject())
            {
                if (!seen.Add(prop.Name))
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Duplicate key 'logsource.{prop.Name}'."));
                    continue;
                }

                switch (prop.Name.ToLowerInvariant())
                {
                    case "product":
                        def.LogSourceProduct = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    case "service":
                        def.LogSourceService = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    case "category":
                        def.LogSourceCategory = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    default:
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Unknown field 'logsource.{prop.Name}'."));
                        break;
                }
            }
        }

        private static void ParseJsonMatch(JsonElement element, DecoderPackDefinition def, string source, List<DecoderPackValidationError> errors)
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_MATCH", "'match' must be an object."));
                return;
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (JsonProperty prop in element.EnumerateObject())
            {
                if (!seen.Add(prop.Name))
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Duplicate key 'match.{prop.Name}'."));
                    continue;
                }

                switch (prop.Name.ToLowerInvariant())
                {
                    case "literals":
                        ReadJsonStringList(prop, def.Match.Literals, source, def.Id, errors);
                        break;
                    case "exclude_literals":
                        ReadJsonStringList(prop, def.Match.ExcludeLiterals, source, def.Id, errors);
                        break;
                    case "condition":
                        def.Match.Condition = ReadJsonScalarString(prop, source, def.Id, errors) ?? string.Empty;
                        break;
                    case "ignore_case":
                        if (ReadJsonBool(prop, source, def.Id, errors) is { } b)
                        {
                            def.Match.IgnoreCase = b;
                        }
                        break;
                    default:
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Unknown field 'match.{prop.Name}'."));
                        break;
                }
            }
        }

        private static void ParseJsonParse(JsonElement element, DecoderPackDefinition def, string source, List<DecoderPackValidationError> errors)
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_PARSE", "'parse' must be an object."));
                return;
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (JsonProperty prop in element.EnumerateObject())
            {
                if (!seen.Add(prop.Name))
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Duplicate key 'parse.{prop.Name}'."));
                    continue;
                }

                switch (prop.Name.ToLowerInvariant())
                {
                    case "primitive":
                        def.Parse.Primitive = ReadJsonScalarString(prop, source, def.Id, errors) ?? string.Empty;
                        break;
                    case "delimiter":
                        def.Parse.Delimiter = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    case "kv_separator":
                        def.Parse.KvSeparator = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    case "quote":
                        def.Parse.Quote = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    case "prefix":
                        def.Parse.Prefix = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    case "headers":
                        ReadJsonStringList(prop, def.Parse.Headers, source, def.Id, errors);
                        break;
                    case "trim_fields":
                        if (ReadJsonBool(prop, source, def.Id, errors) is { } tf) def.Parse.TrimFields = tf;
                        break;
                    case "min_columns":
                        def.Parse.MinColumns = ReadJsonInt(prop, source, def.Id, errors);
                        break;
                    case "strict_columns":
                        if (ReadJsonBool(prop, source, def.Id, errors) is { } sc) def.Parse.StrictColumns = sc;
                        break;
                    case "expect_column":
                        def.Parse.ExpectColumn = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    case "expect_value":
                        def.Parse.ExpectValue = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    case "variant":
                        def.Parse.Variant = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    case "pattern":
                        def.Parse.Pattern = ReadJsonScalarString(prop, source, def.Id, errors);
                        break;
                    case "ignore_case":
                        if (ReadJsonBool(prop, source, def.Id, errors) is { } ic) def.Parse.IgnoreCase = ic;
                        break;
                    case "timeout_ms":
                        def.Parse.TimeoutMs = ReadJsonInt(prop, source, def.Id, errors);
                        break;
                    default:
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Unknown field 'parse.{prop.Name}'."));
                        break;
                }
            }
        }

        private static void ParseJsonMappings(JsonElement element, DecoderPackDefinition def, string source, List<DecoderPackValidationError> errors)
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_MAPPINGS", "'mappings' must be an object."));
                return;
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenNormalized = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (JsonProperty prop in element.EnumerateObject())
            {
                if (!seen.Add(prop.Name))
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Duplicate key 'mappings.{prop.Name}'."));
                    continue;
                }

                string key = prop.Name.ToLowerInvariant();
                if (key == "keep_unmapped")
                {
                    if (ReadJsonBool(prop, source, def.Id, errors) is { } ku) def.Mappings.KeepUnmapped = ku;
                }
                else if (key == "attributes")
                {
                    ParseJsonMappingTable(prop.Value, def.Mappings.Attributes, "mappings.attributes", source, def.Id, errors);
                }
                else if (key == "normalized")
                {
                    ParseJsonNormalizedTable(prop.Value, def.Mappings.Normalized, seenNormalized, source, def.Id, errors);
                }
                else if (KnownNormalizedFields.Contains(key))
                {
                    if (!seenNormalized.Add(key))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Duplicate normalized mapping destination '{prop.Name}'."));
                        continue;
                    }

                    var sources = new List<string>();
                    ReadJsonStringOrList(prop, sources, source, def.Id, errors);
                    if (sources.Count > 0)
                    {
                        def.Mappings.Normalized[key] = sources;
                    }
                }
                else
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Unknown normalized mapping field 'mappings.{prop.Name}'."));
                }
            }
        }

        private static void ParseJsonNormalizedTable(
            JsonElement element,
            Dictionary<string, List<string>> target,
            HashSet<string> seenNormalized,
            string source,
            string? packId,
            List<DecoderPackValidationError> errors)
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_MAPPINGS", "'mappings.normalized' must be an object."));
                return;
            }

            var seenLocal = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (JsonProperty prop in element.EnumerateObject())
            {
                if (!seenLocal.Add(prop.Name))
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "DUPLICATE_KEY", $"Duplicate key 'mappings.normalized.{prop.Name}'."));
                    continue;
                }

                if (!KnownNormalizedFields.Contains(prop.Name))
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "UNKNOWN_FIELD", $"Unknown normalized mapping field 'mappings.normalized.{prop.Name}'."));
                    continue;
                }

                string normalizedKey = prop.Name.ToLowerInvariant();
                if (!seenNormalized.Add(normalizedKey))
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "DUPLICATE_KEY", $"Duplicate normalized mapping destination '{prop.Name}'."));
                    continue;
                }

                var sources = new List<string>();
                ReadJsonStringOrList(prop, sources, source, packId, errors);
                if (sources.Count > 0)
                {
                    target[normalizedKey] = sources;
                }
            }
        }

        private static void ParseJsonMappingTable(
            JsonElement element,
            Dictionary<string, List<string>> target,
            string prefix,
            string source,
            string? packId,
            List<DecoderPackValidationError> errors)
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_MAPPINGS", $"'{prefix}' must be an object."));
                return;
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (JsonProperty prop in element.EnumerateObject())
            {
                if (!seen.Add(prop.Name))
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "DUPLICATE_KEY", $"Duplicate key '{prefix}.{prop.Name}'."));
                    continue;
                }

                var sources = new List<string>();
                ReadJsonStringOrList(prop, sources, source, packId, errors);
                if (sources.Count > 0)
                {
                    target[prop.Name] = sources;
                }
            }
        }

        private static string? ReadJsonScalarString(JsonProperty prop, string source, string? packId, List<DecoderPackValidationError> errors)
        {
            return prop.Value.ValueKind switch
            {
                JsonValueKind.String => prop.Value.GetString(),
                JsonValueKind.Number => prop.Value.ToString(),
                JsonValueKind.Null => null,
                _ => AddTypeError<string?>(source, packId, prop.Name, "string", errors)
            };
        }

        private static int? ReadJsonInt(JsonProperty prop, string source, string? packId, List<DecoderPackValidationError> errors)
        {
            if (prop.Value.ValueKind == JsonValueKind.Number && prop.Value.TryGetInt32(out int val))
            {
                return val;
            }

            if (prop.Value.ValueKind == JsonValueKind.String &&
                int.TryParse(prop.Value.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
            {
                return parsed;
            }

            if (prop.Value.ValueKind == JsonValueKind.Null)
            {
                return null;
            }

            return AddTypeError<int?>(source, packId, prop.Name, "integer", errors);
        }

        private static bool? ReadJsonBool(JsonProperty prop, string source, string? packId, List<DecoderPackValidationError> errors)
        {
            return prop.Value.ValueKind switch
            {
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Null => null,
                _ => AddTypeError<bool?>(source, packId, prop.Name, "boolean", errors)
            };
        }

        private static void ReadJsonStringList(JsonProperty prop, List<string> target, string source, string? packId, List<DecoderPackValidationError> errors)
        {
            if (prop.Value.ValueKind != JsonValueKind.Array)
            {
                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_TYPE", $"Field '{prop.Name}' must be an array of strings."));
                return;
            }

            foreach (JsonElement item in prop.Value.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    target.Add(item.GetString() ?? string.Empty);
                }
                else
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_TYPE", $"Elements of '{prop.Name}' must be strings."));
                }
            }
        }

        private static void ReadJsonStringOrList(JsonProperty prop, List<string> target, string source, string? packId, List<DecoderPackValidationError> errors)
        {
            if (prop.Value.ValueKind == JsonValueKind.String)
            {
                string? s = prop.Value.GetString();
                if (!string.IsNullOrWhiteSpace(s))
                {
                    target.Add(s);
                }
            }
            else if (prop.Value.ValueKind == JsonValueKind.Array)
            {
                ReadJsonStringList(prop, target, source, packId, errors);
            }
            else
            {
                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_TYPE", $"Field '{prop.Name}' must be a string or array of strings."));
            }
        }

        private static T? AddTypeError<T>(string source, string? packId, string field, string expected, List<DecoderPackValidationError> errors)
        {
            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_TYPE", $"Field '{field}' must be a {expected}."));
            return default;
        }

        // ====================================================================
        // Strict Zero-Dependency YAML Parser (AOT-Safe)
        // ====================================================================

        private static bool TryParseYaml(
            string yaml,
            string source,
            out DecoderPackDefinition? definition,
            List<DecoderPackValidationError> errors)
        {
            definition = null;
            var def = new DecoderPackDefinition();

            using var reader = new StringReader(yaml);
            string? rawLine;
            int lineNo = 0;

            string rootSection = string.Empty;
            string subSection = string.Empty;
            int? sectionIndent = null;
            int? subIndent = null;
            string? activeListField = null;
            int? activeListParentIndent = null;
            string? activeMappingKey = null;
            bool activeMappingInAttributes = false;
            int? activeListItemIndent = null;
            bool documentStarted = false;
            bool documentEnded = false;

            var seenRoot = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenLogSource = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenMatch = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenParse = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenMappings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenNormalized = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenAttributes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            while ((rawLine = reader.ReadLine()) != null)
            {
                lineNo++;

                // Reject tabs in leading indentation (YAML 1.2 forbids tab indentation).
                int leadingTabs = 0;
                while (leadingTabs < rawLine.Length && (rawLine[leadingTabs] == ' ' || rawLine[leadingTabs] == '\t'))
                {
                    if (rawLine[leadingTabs] == '\t')
                    {
                        errors.Add(new DecoderPackValidationError(
                            source,
                            NullIfEmpty(def.Id),
                            "INVALID_YAML",
                            $"Line {lineNo}: tab indentation is not allowed in YAML."));
                        return false;
                    }
                    leadingTabs++;
                }

                string cleaned = SigmaRuleParser.StripInlineComment(rawLine);
                string trimmed = cleaned.Trim();
                if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
                {
                    continue;
                }

                // One document only: an optional leading '---' and an optional closing '...'.
                string marker = cleaned.TrimEnd();
                if (documentEnded || (marker == "---" && documentStarted))
                {
                    errors.Add(new DecoderPackValidationError(
                        source,
                        NullIfEmpty(def.Id),
                        "INVALID_YAML",
                        $"Line {lineNo}: a decoder pack must contain a single YAML document."));
                    return false;
                }

                documentStarted = true;
                documentEnded = marker == "...";
                if (marker == "---" || documentEnded)
                {
                    continue;
                }

                int indent = cleaned.Length - cleaned.TrimStart().Length;

                // Root-level mapping entries (indent == 0)
                if (indent == 0)
                {
                    rootSection = string.Empty;
                    subSection = string.Empty;
                    sectionIndent = null;
                    subIndent = null;
                    activeListField = null;
                    activeListParentIndent = null;
                    activeMappingKey = null;
                    activeMappingInAttributes = false;
                    activeListItemIndent = null;

                    if (!TrySplitYamlKeyValue(trimmed, out string key, out string rawVal))
                    {
                        errors.Add(new DecoderPackValidationError(
                            source,
                            NullIfEmpty(def.Id),
                            "INVALID_YAML",
                            $"Line {lineNo}: expected 'key: value' mapping entry at root level."));
                        continue;
                    }

                    if (!seenRoot.Add(key))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Line {lineNo}: duplicate root key '{key}'."));
                        continue;
                    }

                    string lowerKey = key.ToLowerInvariant();
                    switch (lowerKey)
                    {
                        case "id":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string idVal)) def.Id = idVal;
                            break;
                        case "version":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string verVal)) def.Version = verVal;
                            break;
                        case "vendor":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string vendorVal)) def.Vendor = vendorVal;
                            break;
                        case "name":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string nameVal)) def.Name = nameVal;
                            break;
                        case "description":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string descVal)) def.Description = descVal;
                            break;
                        case "priority":
                            def.Priority = ParseYamlInt(rawVal, key, lineNo, source, def.Id, errors);
                            break;
                        case "format":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string fmtVal)) def.Format = fmtVal;
                            break;
                        case "event_name":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string evVal)) def.EventName = evVal;
                            break;
                        case "category":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string catVal)) def.Category = catVal;
                            break;
                        case "severity":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string sevVal)) def.Severity = sevVal;
                            break;
                        case "timezone":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string tzVal)) def.Timezone = tzVal;
                            break;
                        case "logsource":
                        case "match":
                        case "parse":
                        case "mappings":
                            if (!string.IsNullOrEmpty(rawVal))
                            {
                                errors.Add(new DecoderPackValidationError(
                                    source,
                                    NullIfEmpty(def.Id),
                                    "INVALID_YAML",
                                    $"Line {lineNo}: section '{key}' must be a nested YAML mapping block."));
                                continue;
                            }
                            rootSection = lowerKey;
                            if (lowerKey == "logsource")
                            {
                                def.HasLogSourceBlock = true;
                            }
                            break;
                        default:
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Line {lineNo}: unknown top-level field '{key}'."));
                            break;
                    }

                    continue;
                }

                if (string.IsNullOrEmpty(rootSection))
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_YAML", $"Line {lineNo}: unexpected indentation outside a section."));
                    continue;
                }

                sectionIndent ??= indent;

                // Handle active block sequence items ("- value") when indented >= parent key indent
                if (activeListField is not null && trimmed.StartsWith('-') && indent >= activeListParentIndent!.Value)
                {
                    if (trimmed.Length > 1 && !char.IsWhiteSpace(trimmed[1]))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_YAML", $"Line {lineNo}: expected whitespace after '-' in list item."));
                        continue;
                    }

                    string itemRaw = trimmed.Length > 1 ? trimmed.Substring(1).Trim() : string.Empty;
                    if (!TryParseYamlScalar(itemRaw, lineNo, source, def.Id, errors, out string itemVal))
                    {
                        continue;
                    }

                    activeListItemIndent ??= indent;
                    if (indent != activeListItemIndent.Value)
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_YAML", $"Line {lineNo}: inconsistent indentation in block list."));
                        continue;
                    }

                    AppendListItem(def, activeListField, activeMappingKey, activeMappingInAttributes, itemVal);
                    continue;
                }

                // Any other line ends the current run of items; the next list picks its own indentation.
                activeListItemIndent = null;

                // Clear active list if we dedented back or hit a mapping line
                if (activeListField is not null && indent <= activeListParentIndent!.Value)
                {
                    activeListField = null;
                    activeListParentIndent = null;
                    activeMappingKey = null;
                }

                // Clear nested subsection under mappings if we dedented back to sectionIndent
                if (!string.IsNullOrEmpty(subSection) && indent <= sectionIndent.Value)
                {
                    subSection = string.Empty;
                    subIndent = null;
                }

                if (rootSection == "logsource")
                {
                    if (indent != sectionIndent.Value || !TrySplitYamlKeyValue(trimmed, out string key, out string rawVal))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_YAML", $"Line {lineNo}: invalid entry inside 'logsource'."));
                        continue;
                    }

                    if (!seenLogSource.Add(key))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Line {lineNo}: duplicate key 'logsource.{key}'."));
                        continue;
                    }

                    if (!TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string val))
                    {
                        continue;
                    }

                    switch (key.ToLowerInvariant())
                    {
                        case "product": def.LogSourceProduct = val; break;
                        case "service": def.LogSourceService = val; break;
                        case "category": def.LogSourceCategory = val; break;
                        default:
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Line {lineNo}: unknown field 'logsource.{key}'."));
                            break;
                    }
                }
                else if (rootSection == "match")
                {
                    if (indent != sectionIndent.Value || !TrySplitYamlKeyValue(trimmed, out string key, out string rawVal))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_YAML", $"Line {lineNo}: invalid entry inside 'match'."));
                        continue;
                    }

                    if (!seenMatch.Add(key))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Line {lineNo}: duplicate key 'match.{key}'."));
                        continue;
                    }

                    string lk = key.ToLowerInvariant();
                    switch (lk)
                    {
                        case "literals":
                        case "exclude_literals":
                            var targetList = lk == "literals" ? def.Match.Literals : def.Match.ExcludeLiterals;
                            if (string.IsNullOrEmpty(rawVal))
                            {
                                activeListField = $"match.{lk}";
                                activeListParentIndent = indent;
                            }
                            else if (rawVal.StartsWith('['))
                            {
                                TryParseYamlFlowList(rawVal, targetList, lineNo, source, def.Id, errors);
                            }
                            else
                            {
                                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_TYPE", $"Line {lineNo}: 'match.{key}' must be a list of strings."));
                            }
                            break;
                        case "condition":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string condVal)) def.Match.Condition = condVal;
                            break;
                        case "ignore_case":
                            if (ParseYamlBool(rawVal, key, lineNo, source, def.Id, errors) is { } ic) def.Match.IgnoreCase = ic;
                            break;
                        default:
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Line {lineNo}: unknown field 'match.{key}'."));
                            break;
                    }
                }
                else if (rootSection == "parse")
                {
                    if (indent != sectionIndent.Value || !TrySplitYamlKeyValue(trimmed, out string key, out string rawVal))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_YAML", $"Line {lineNo}: invalid entry inside 'parse'."));
                        continue;
                    }

                    if (!seenParse.Add(key))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Line {lineNo}: duplicate key 'parse.{key}'."));
                        continue;
                    }

                    string lk = key.ToLowerInvariant();
                    switch (lk)
                    {
                        case "primitive":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string primVal)) def.Parse.Primitive = primVal;
                            break;
                        case "delimiter":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string delimVal)) def.Parse.Delimiter = delimVal;
                            break;
                        case "kv_separator":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string sepVal)) def.Parse.KvSeparator = sepVal;
                            break;
                        case "quote":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string quoteVal)) def.Parse.Quote = quoteVal;
                            break;
                        case "prefix":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string prefVal)) def.Parse.Prefix = prefVal;
                            break;
                        case "headers":
                            if (string.IsNullOrEmpty(rawVal))
                            {
                                activeListField = "parse.headers";
                                activeListParentIndent = indent;
                            }
                            else if (rawVal.StartsWith('['))
                            {
                                TryParseYamlFlowList(rawVal, def.Parse.Headers, lineNo, source, def.Id, errors);
                            }
                            else
                            {
                                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_TYPE", $"Line {lineNo}: 'parse.headers' must be a list of column names."));
                            }
                            break;
                        case "trim_fields":
                            if (ParseYamlBool(rawVal, key, lineNo, source, def.Id, errors) is { } tf) def.Parse.TrimFields = tf;
                            break;
                        case "min_columns":
                            def.Parse.MinColumns = ParseYamlInt(rawVal, key, lineNo, source, def.Id, errors);
                            break;
                        case "strict_columns":
                            if (ParseYamlBool(rawVal, key, lineNo, source, def.Id, errors) is { } sc) def.Parse.StrictColumns = sc;
                            break;
                        case "expect_column":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string expColVal)) def.Parse.ExpectColumn = expColVal;
                            break;
                        case "expect_value":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string expValVal)) def.Parse.ExpectValue = expValVal;
                            break;
                        case "variant":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string varVal)) def.Parse.Variant = varVal;
                            break;
                        case "pattern":
                            if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string patVal)) def.Parse.Pattern = patVal;
                            break;
                        case "ignore_case":
                            if (ParseYamlBool(rawVal, key, lineNo, source, def.Id, errors) is { } pic) def.Parse.IgnoreCase = pic;
                            break;
                        case "timeout_ms":
                            def.Parse.TimeoutMs = ParseYamlInt(rawVal, key, lineNo, source, def.Id, errors);
                            break;
                        default:
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Line {lineNo}: unknown field 'parse.{key}'."));
                            break;
                    }
                }
                else if (rootSection == "mappings")
                {
                    if (!string.IsNullOrEmpty(subSection))
                    {
                        subIndent ??= indent;
                        if (indent != subIndent.Value || !TrySplitYamlKeyValue(trimmed, out string key, out string rawVal))
                        {
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_YAML", $"Line {lineNo}: invalid entry inside 'mappings.{subSection}'."));
                            continue;
                        }

                        if (subSection == "attributes")
                        {
                            if (!seenAttributes.Add(key))
                            {
                                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Line {lineNo}: duplicate key 'mappings.attributes.{key}'."));
                                continue;
                            }

                            ParseYamlMappingValue(rawVal, key, isAttribute: true, indent, def, ref activeListField, ref activeListParentIndent, ref activeMappingKey, ref activeMappingInAttributes, lineNo, source, errors);
                        }
                        else if (subSection == "normalized")
                        {
                            if (!seenNormalized.Add(key))
                            {
                                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Line {lineNo}: duplicate key 'mappings.normalized.{key}'."));
                                continue;
                            }

                            if (!KnownNormalizedFields.Contains(key))
                            {
                                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Line {lineNo}: unknown normalized mapping field 'mappings.normalized.{key}'."));
                                continue;
                            }

                            ParseYamlMappingValue(rawVal, key.ToLowerInvariant(), isAttribute: false, indent, def, ref activeListField, ref activeListParentIndent, ref activeMappingKey, ref activeMappingInAttributes, lineNo, source, errors);
                        }
                        continue;
                    }

                    if (indent != sectionIndent.Value || !TrySplitYamlKeyValue(trimmed, out string mKey, out string mRawVal))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_YAML", $"Line {lineNo}: invalid entry inside 'mappings'."));
                        continue;
                    }

                    if (!seenMappings.Add(mKey))
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Line {lineNo}: duplicate key 'mappings.{mKey}'."));
                        continue;
                    }

                    string lmk = mKey.ToLowerInvariant();
                    if (lmk == "keep_unmapped")
                    {
                        if (ParseYamlBool(mRawVal, mKey, lineNo, source, def.Id, errors) is { } ku) def.Mappings.KeepUnmapped = ku;
                    }
                    else if (lmk is "attributes" or "normalized")
                    {
                        if (!string.IsNullOrEmpty(mRawVal))
                        {
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "INVALID_YAML", $"Line {lineNo}: 'mappings.{lmk}' must be a nested YAML mapping block."));
                            continue;
                        }
                        subSection = lmk;
                        subIndent = null;
                    }
                    else if (KnownNormalizedFields.Contains(lmk))
                    {
                        if (!seenNormalized.Add(lmk))
                        {
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "DUPLICATE_KEY", $"Line {lineNo}: duplicate normalized mapping destination '{mKey}'."));
                            continue;
                        }

                        ParseYamlMappingValue(mRawVal, lmk, isAttribute: false, indent, def, ref activeListField, ref activeListParentIndent, ref activeMappingKey, ref activeMappingInAttributes, lineNo, source, errors);
                    }
                    else
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(def.Id), "UNKNOWN_FIELD", $"Line {lineNo}: unknown normalized mapping field 'mappings.{mKey}'."));
                    }
                }
            }

            if (errors.Count > 0)
            {
                return false;
            }

            definition = def;
            return true;
        }

        private static void ParseYamlMappingValue(
            string rawVal,
            string targetKey,
            bool isAttribute,
            int indent,
            DecoderPackDefinition def,
            ref string? activeListField,
            ref int? activeListParentIndent,
            ref string? activeMappingKey,
            ref bool activeMappingInAttributes,
            int lineNo,
            string source,
            List<DecoderPackValidationError> errors)
        {
            var dict = isAttribute ? def.Mappings.Attributes : def.Mappings.Normalized;
            if (!dict.TryGetValue(targetKey, out var list))
            {
                list = new List<string>();
                dict[targetKey] = list;
            }

            if (string.IsNullOrEmpty(rawVal))
            {
                activeListField = "mapping";
                activeListParentIndent = indent;
                activeMappingKey = targetKey;
                activeMappingInAttributes = isAttribute;
            }
            else if (rawVal.StartsWith('['))
            {
                TryParseYamlFlowList(rawVal, list, lineNo, source, def.Id, errors);
            }
            else if (TryParseYamlScalar(rawVal, lineNo, source, def.Id, errors, out string val) && !string.IsNullOrWhiteSpace(val))
            {
                list.Add(val);
            }
        }

        private static void AppendListItem(
            DecoderPackDefinition def,
            string activeListField,
            string? activeMappingKey,
            bool activeMappingInAttributes,
            string itemVal)
        {
            switch (activeListField)
            {
                case "match.literals":
                    def.Match.Literals.Add(itemVal);
                    break;
                case "match.exclude_literals":
                    def.Match.ExcludeLiterals.Add(itemVal);
                    break;
                case "parse.headers":
                    def.Parse.Headers.Add(itemVal);
                    break;
                case "mapping" when activeMappingKey is not null:
                    var dict = activeMappingInAttributes ? def.Mappings.Attributes : def.Mappings.Normalized;
                    if (!dict.TryGetValue(activeMappingKey, out var list))
                    {
                        list = new List<string>();
                        dict[activeMappingKey] = list;
                    }
                    list.Add(itemVal);
                    break;
            }
        }

        private static bool TrySplitYamlKeyValue(string trimmedLine, out string key, out string rawValue)
        {
            key = string.Empty;
            rawValue = string.Empty;

            if (trimmedLine.StartsWith('-'))
            {
                return false;
            }

            // Find first ':' outside quotes
            char quote = '\0';
            int colonIdx = -1;
            for (int i = 0; i < trimmedLine.Length; i++)
            {
                char c = trimmedLine[i];
                if (quote != '\0')
                {
                    if (quote == '"' && c == '\\' && i + 1 < trimmedLine.Length)
                    {
                        i++;
                        continue;
                    }
                    if (c == quote)
                    {
                        quote = '\0';
                    }
                }
                else if (c is '\'' or '"')
                {
                    quote = c;
                }
                else if (c == ':' && (i + 1 == trimmedLine.Length || char.IsWhiteSpace(trimmedLine[i + 1])))
                {
                    colonIdx = i;
                    break;
                }
            }

            if (colonIdx <= 0)
            {
                return false;
            }

            key = trimmedLine.Substring(0, colonIdx).Trim().Trim('\'', '"');
            rawValue = trimmedLine.Substring(colonIdx + 1).Trim();
            return !string.IsNullOrEmpty(key);
        }

        private static bool TryParseYamlScalar(
            string raw,
            int lineNo,
            string source,
            string? packId,
            List<DecoderPackValidationError> errors,
            out string value)
        {
            value = string.Empty;
            if (string.IsNullOrEmpty(raw))
            {
                return true;
            }

            if (raw[0] == '\'')
            {
                if (raw.Length < 2 || raw[^1] != '\'')
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_YAML", $"Line {lineNo}: unclosed single-quoted string."));
                    return false;
                }

                // YAML single-quoted string: literal except '' -> '
                var sb = new StringBuilder(raw.Length - 2);
                for (int i = 1; i < raw.Length - 1; i++)
                {
                    if (raw[i] == '\'')
                    {
                        if (i + 1 < raw.Length - 1 && raw[i + 1] == '\'')
                        {
                            sb.Append('\'');
                            i++;
                        }
                        else
                        {
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_YAML", $"Line {lineNo}: unexpected single quote inside single-quoted string."));
                            return false;
                        }
                    }
                    else
                    {
                        sb.Append(raw[i]);
                    }
                }

                value = sb.ToString();
                return true;
            }

            if (raw[0] == '"')
            {
                if (raw.Length < 2 || raw[^1] != '"')
                {
                    errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_YAML", $"Line {lineNo}: unclosed double-quoted string."));
                    return false;
                }

                var sb = new StringBuilder(raw.Length - 2);
                for (int i = 1; i < raw.Length - 1; i++)
                {
                    char c = raw[i];
                    if (c == '\\')
                    {
                        if (i + 1 >= raw.Length - 1)
                        {
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_YAML", $"Line {lineNo}: trailing escape in double-quoted string."));
                            return false;
                        }

                        char next = raw[++i];
                        char? unescaped = next switch
                        {
                            '"' => '"',
                            '\\' => '\\',
                            '/' => '/',
                            't' => '\t',
                            'r' => '\r',
                            'n' => '\n',
                            _ => null
                        };
                        if (unescaped is null)
                        {
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_YAML", $"Line {lineNo}: unsupported escape '\\{next}' in double-quoted string; use single quotes for literal backslashes."));
                            return false;
                        }

                        sb.Append(unescaped.Value);
                    }
                    else if (c == '"')
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_YAML", $"Line {lineNo}: unexpected unescaped quote inside double-quoted string."));
                        return false;
                    }
                    else
                    {
                        sb.Append(c);
                    }
                }

                value = sb.ToString();
                return true;
            }

            value = raw;
            return true;
        }

        private static bool TryParseYamlFlowList(
            string raw,
            List<string> target,
            int lineNo,
            string source,
            string? packId,
            List<DecoderPackValidationError> errors)
        {
            if (raw.Length < 2 || raw[0] != '[' || raw[^1] != ']')
            {
                errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_YAML", $"Line {lineNo}: unclosed YAML flow list '['."));
                return false;
            }

            string inner = raw.Substring(1, raw.Length - 2).Trim();
            if (inner.Length == 0)
            {
                return true;
            }

            int start = 0;
            char quote = '\0';
            for (int i = 0; i <= inner.Length; i++)
            {
                bool atEnd = i == inner.Length;
                char c = atEnd ? ',' : inner[i];

                if (!atEnd && quote != '\0')
                {
                    if (quote == '"' && c == '\\' && i + 1 < inner.Length)
                    {
                        i++;
                        continue;
                    }
                    if (quote == '\'' && c == '\'' && i + 1 < inner.Length && inner[i + 1] == '\'')
                    {
                        i++;
                        continue;
                    }
                    if (c == quote)
                    {
                        quote = '\0';
                    }
                    continue;
                }

                // A quote opens a quoted item only as the item's first non-blank
                // character; an apostrophe inside a plain item (don't) is literal.
                if (!atEnd && (c is '\'' or '"') && inner.AsSpan(start, i - start).IsWhiteSpace())
                {
                    quote = c;
                    continue;
                }

                if (atEnd || c == ',')
                {
                    if (quote != '\0')
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_YAML", $"Line {lineNo}: unclosed quote inside flow list."));
                        return false;
                    }

                    string token = inner.Substring(start, i - start).Trim();
                    // Only the optional trailing comma may leave an empty entry.
                    if (token.Length == 0 && !atEnd)
                    {
                        errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_YAML", $"Line {lineNo}: empty entry in flow list."));
                        return false;
                    }

                    if (token.Length > 0)
                    {
                        // Flow indicators cannot appear in a plain item; a nested collection must not be split into scalars.
                        if (token[0] is not ('\'' or '"') && token.AsSpan().IndexOfAny("[]{}") >= 0)
                        {
                            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_YAML", $"Line {lineNo}: nested collections are not supported inside a flow list; quote the item."));
                            return false;
                        }

                        if (!TryParseYamlScalar(token, lineNo, source, packId, errors, out string item))
                        {
                            return false;
                        }
                        target.Add(item);
                    }
                    start = i + 1;
                }
            }

            return true;
        }

        private static int? ParseYamlInt(string raw, string field, int lineNo, string source, string? packId, List<DecoderPackValidationError> errors)
        {
            if (!TryParseYamlScalar(raw, lineNo, source, packId, errors, out string val))
            {
                return null;
            }

            if (int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int result))
            {
                return result;
            }

            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_TYPE", $"Line {lineNo}: field '{field}' must be an integer (got '{val}')."));
            return null;
        }

        private static bool? ParseYamlBool(string raw, string field, int lineNo, string source, string? packId, List<DecoderPackValidationError> errors)
        {
            if (!TryParseYamlScalar(raw, lineNo, source, packId, errors, out string val))
            {
                return null;
            }

            if (val.Equals("true", StringComparison.OrdinalIgnoreCase)) return true;
            if (val.Equals("false", StringComparison.OrdinalIgnoreCase)) return false;

            errors.Add(new DecoderPackValidationError(source, NullIfEmpty(packId), "INVALID_TYPE", $"Line {lineNo}: field '{field}' must be a boolean true/false (got '{val}')."));
            return null;
        }

        private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;
    }
}
