// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Native-AOT-compatible fallback decoder for generic structured JSON logs.
    /// Runs after specialized JSON decoders (<see cref="KubernetesAuditDecoder"/>, <see cref="OcsfAiTelemetryDecoder"/>)
    /// and safely flattens bounded attributes into <see cref="DecodedLogResult.ExtractedFields"/>.
    /// </summary>
    public sealed class GenericJsonDecoder : ILogDecoder
    {
        public const int MaxRawLogLength = 32 * 1024;
        private const int MaxExtractedKeys = 48;
        private const int MaxFlattenDepth = 3;
        private const int MaxArrayPathIndex = 64;
        private static readonly string[] Formats = ["JSON-Structured"];

        public string Name => nameof(GenericJsonDecoder);
        public int Priority => 85;
        public string Description => "Generic structured JSON log decoder with bounded attribute flattening.";
        public IReadOnlyList<string> SupportedFormats => Formats;

        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> span = rawLog.AsSpan().Trim();
            return span.Length >= 2 && span[0] == '{' && span[^1] == '}';
        }

        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (!CanDecode(rawLog))
            {
                return false;
            }

            string trimmed = rawLog.Trim();
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (!TryFlattenJsonObject(trimmed, fields, MaxExtractedKeys, MaxFlattenDepth))
            {
                return false;
            }

            string? message = DecoderFieldHelpers.GetFirst(fields, "message", "msg", "log", "summary");
            string? rawLevel = DecoderFieldHelpers.GetFirst(fields, "level", "severity", "log.level", "status");
            string? eventName = DecoderFieldHelpers.GetFirst(fields, "event", "event_name", "eventType", "action");
            string? host = DecoderFieldHelpers.GetFirst(fields, "host", "hostname", "host.name", "node");
            string? app = DecoderFieldHelpers.GetFirst(fields, "service", "app", "application", "logger", "program");
            string? srcIp = DecoderFieldHelpers.GetFirst(fields, "src_ip", "source_ip", "sourceIp", "client_ip", "clientIp", "remote_addr", "src");
            string? dstIp = DecoderFieldHelpers.GetFirst(fields, "dst_ip", "dest_ip", "destinationIp", "dst");
            string? user = DecoderFieldHelpers.GetFirst(fields, "user", "username", "user.name", "actor");
            string? tsRaw = DecoderFieldHelpers.GetFirst(fields, "timestamp", "@timestamp", "ts", "time", "created_at");
            string? action = DecoderFieldHelpers.GetFirst(fields, "action", "outcome", "verb");

            if (!string.IsNullOrEmpty(srcIp)) fields["src_ip"] = srcIp;
            if (!string.IsNullOrEmpty(dstIp)) fields["dst_ip"] = dstIp;

            string severity = DecoderFieldHelpers.MapNumericOrTextSeverity(rawLevel);
            string normalizedEvent = !string.IsNullOrWhiteSpace(eventName)
                ? eventName.Trim().ToUpperInvariant().Replace(' ', '_')
                : (severity is "Error" or "Critical" ? "JSON.ERROR" : "JSON.EVENT");

            LogCategory category = severity is "Critical" or "Error"
                ? LogCategory.SystemDiagnostic
                : LogCategory.AuditTrail;

            DateTimeOffset? timestampUtc = DateTimeOffset.TryParse(
                tsRaw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset dto)
                ? dto
                : null;

            result = new DecodedLogResult
            {
                Success = true,
                DecoderName = Name,
                Format = Formats[0],
                LogSourceProduct = "tumlog",
                LogSourceService = string.IsNullOrWhiteSpace(app) ? "json" : app,
                EventName = normalizedEvent,
                StandardAction = normalizedEvent,
                Category = category,
                Severity = severity,
                TimestampUtc = timestampUtc,
                Hostname = host,
                ApplicationName = app,
                ClientIp = srcIp,
                DestinationIp = dstIp,
                UserId = user,
                Action = action,
                Message = string.IsNullOrWhiteSpace(message) ? trimmed : message,
                RawLog = trimmed,
                ExtractedFields = fields,
                AppliedDecoders = [Name]
            };
            return true;
        }

        /// <summary>
        /// Parses a bounded JSON object string and flattens dotted scalar paths into <paramref name="target"/>.
        /// Reused by both <see cref="GenericJsonDecoder"/> and the declarative <c>json</c> pack primitive.
        /// </summary>
        internal static bool TryFlattenJsonObject(
            string trimmedJson,
            Dictionary<string, string> target,
            int maxKeys,
            int maxDepth,
            IReadOnlyList<string[]>? priorityPathGroups = null,
            int? maxValueLength = null,
            Dictionary<string, string>? resolvedSources = null)
        {
            if (string.IsNullOrEmpty(trimmedJson) || trimmedJson.Length < 2 || trimmedJson[0] != '{' || trimmedJson[^1] != '}')
            {
                return false;
            }

            try
            {
                using var doc = JsonDocument.Parse(trimmedJson, new JsonDocumentOptions { MaxDepth = 32 });
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                // Extract at most one usable source path per mapped destination so fallback aliases
                // cannot exhaust the field budget before other destinations or unmapped flattening.
                HashSet<string>? protectedKeys = null;
                if (priorityPathGroups is { Count: > 0 })
                {
                    protectedKeys = new HashSet<string>(target.Comparer);
                    // Requested source paths already resolved; a flattened key equal to a later path is not that path's value.
                    var resolvedPaths = new HashSet<string>(StringComparer.Ordinal);
                    var rootIndex = new JsonObjectIndex(doc.RootElement);
                    for (int g = 0; g < priorityPathGroups.Count && target.Count < maxKeys; g++)
                    {
                        string[] group = priorityPathGroups[g];
                        for (int i = 0; i < group.Length; i++)
                        {
                            string path = group[i];
                            if (resolvedPaths.Contains(path))
                            {
                                break;
                            }

                            if (TryResolveDottedPath(rootIndex, path, out string? resolvedKey, out string? resolved) &&
                                resolvedKey is not null &&
                                resolved is not null)
                            {
                                string capped = TruncateValue(resolved, maxValueLength);
                                if (!string.IsNullOrWhiteSpace(capped))
                                {
                                    target[resolvedKey] = capped;
                                    protectedKeys.Add(resolvedKey);
                                    resolvedPaths.Add(path);
                                    // Keyed by the requested source so another destination's entry cannot shadow it.
                                    if (resolvedSources is not null)
                                    {
                                        resolvedSources[path] = capped;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }

                FlattenObject(doc.RootElement, prefix: string.Empty, depth: 0, maxKeys, maxDepth, target, protectedKeys, maxValueLength);
                return target.Count > 0;
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException { InnerException: EncoderFallbackException })
            {
                target.Clear();
                return false;
            }
        }

        private static bool TryResolveDottedPath(JsonObjectIndex root, string dottedPath, out string? resolvedKey, out string? value)
        {
            resolvedKey = null;
            value = null;
            if (string.IsNullOrWhiteSpace(dottedPath))
            {
                return false;
            }

            // 1. Exact top-level property match (supports JSON keys containing literal dots, e.g. "logsource.product").
            if (root.TryGet(dottedPath, ignoreCase: false, out JsonMember? member) && TryExtractScalar(member.Value, out value))
            {
                resolvedKey = dottedPath;
                return true;
            }

            // 2. Exact nested dotted path traversal before falling back to case-insensitive matching.
            if (dottedPath.Contains('.') && TryResolveNestedPath(root, dottedPath, ignoreCase: false, out resolvedKey, out value))
            {
                return true;
            }

            // 3. Case-insensitive top-level property match.
            if (root.TryGet(dottedPath, ignoreCase: true, out member) && TryExtractScalar(member.Value, out value))
            {
                resolvedKey = member.Name;
                return true;
            }

            // 4. Case-insensitive nested dotted path traversal (preferring exact segment match at each hop).
            if (dottedPath.Contains('.') && TryResolveNestedPath(root, dottedPath, ignoreCase: true, out resolvedKey, out value))
            {
                return true;
            }

            resolvedKey = null;
            value = null;
            return false;
        }

        private static bool TryResolveNestedPath(
            JsonObjectIndex root,
            string dottedPath,
            bool ignoreCase,
            out string? resolvedKey,
            out string? value)
        {
            resolvedKey = null;
            value = null;
            string[] segments = dottedPath.Split('.');
            if (Array.IndexOf(segments, string.Empty) >= 0)
            {
                return false;
            }

            JsonMember? member = null;
            var matched = new string[segments.Length];
            for (int i = 0; i < segments.Length; i++)
            {
                if (member is not null && member.Value.ValueKind == JsonValueKind.Array)
                {
                    // A numeric segment addresses one array element (bounded to the first 64).
                    if (!int.TryParse(segments[i], NumberStyles.None, CultureInfo.InvariantCulture, out int index) ||
                        index >= MaxArrayPathIndex || index >= member.Value.GetArrayLength())
                    {
                        return false;
                    }

                    member = member.Element(index, segments[i]);
                }
                else
                {
                    if (member is not null && member.Value.ValueKind != JsonValueKind.Object)
                    {
                        return false;
                    }

                    JsonObjectIndex current = member is null ? root : member.Child;
                    if (!current.TryGet(segments[i], ignoreCase: false, out member) &&
                        !(ignoreCase && current.TryGet(segments[i], ignoreCase: true, out member)))
                    {
                        return false;
                    }
                }

                matched[i] = member.Name;
            }

            if (member is null || !TryExtractScalar(member.Value, out value))
            {
                return false;
            }

            resolvedKey = ignoreCase ? string.Join('.', matched) : dottedPath;
            return true;
        }

        /// <summary>
        /// One-pass name index over a JSON object, built at most once per decode so that missing aliases do not
        /// re-enumerate it. Duplicate names keep the last occurrence, as <c>JsonElement.TryGetProperty</c> does.
        /// </summary>
        private sealed class JsonObjectIndex
        {
            private readonly Dictionary<string, JsonMember> _exact = new(StringComparer.Ordinal);
            private readonly Dictionary<string, JsonMember> _ignoreCase = new(StringComparer.OrdinalIgnoreCase);

            public JsonObjectIndex(JsonElement obj)
            {
                foreach (JsonProperty prop in obj.EnumerateObject())
                {
                    var member = new JsonMember(prop.Name, prop.Value);
                    _exact[member.Name] = member;
                    _ignoreCase[member.Name] = member;
                }
            }

            public bool TryGet(string name, bool ignoreCase, [NotNullWhen(true)] out JsonMember? member) =>
                (ignoreCase ? _ignoreCase : _exact).TryGetValue(name, out member);
        }

        private sealed class JsonMember(string name, JsonElement value)
        {
            private JsonObjectIndex? _child;
            private Dictionary<int, JsonMember>? _elements;

            public string Name { get; } = name;
            public JsonElement Value { get; } = value;

            /// <summary>Index of this member's object value; only valid when <see cref="Value"/> is an object.</summary>
            public JsonMember Element(int index, string segment)
            {
                _elements ??= new Dictionary<int, JsonMember>();
                if (!_elements.TryGetValue(index, out JsonMember? element))
                {
                    element = new JsonMember(segment, Value[index]);
                    _elements[index] = element;
                }

                return element;
            }

            public JsonObjectIndex Child => _child ??= new JsonObjectIndex(Value);
        }

        private static bool TryExtractScalar(JsonElement element, out string? value)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.String:
                    value = element.GetString();
                    return !string.IsNullOrWhiteSpace(value);
                case JsonValueKind.Number:
                case JsonValueKind.True:
                case JsonValueKind.False:
                    value = element.ToString();
                    return true;
                default:
                    value = null;
                    return false;
            }
        }

        /// <summary>Caps a value without splitting a UTF-16 surrogate pair.</summary>
        internal static string TruncateValue(string value, int? maxValueLength)
        {
            if (!maxValueLength.HasValue || value.Length <= maxValueLength.Value)
            {
                return value;
            }

            int cut = maxValueLength.Value;
            if (cut > 0 && char.IsHighSurrogate(value[cut - 1]))
            {
                cut--;
            }

            return value.Substring(0, cut);
        }

        private static void FlattenObject(
            JsonElement obj,
            string prefix,
            int depth,
            int maxKeys,
            int maxDepth,
            Dictionary<string, string> target,
            HashSet<string>? protectedKeys,
            int? maxValueLength)
        {
            if (depth >= maxDepth || target.Count >= maxKeys)
            {
                return;
            }

            foreach (JsonProperty prop in obj.EnumerateObject())
            {
                if (target.Count >= maxKeys)
                {
                    break;
                }

                string key = string.IsNullOrEmpty(prefix) ? prop.Name : $"{prefix}.{prop.Name}";
                switch (prop.Value.ValueKind)
                {
                    case JsonValueKind.Object:
                        FlattenObject(prop.Value, key, depth + 1, maxKeys, maxDepth, target, protectedKeys, maxValueLength);
                        break;
                    case JsonValueKind.String:
                        string? str = prop.Value.GetString();
                        if (!string.IsNullOrWhiteSpace(str) && (protectedKeys is null || !protectedKeys.Contains(key)))
                        {
                            string capped = TruncateValue(str, maxValueLength);
                            if (!string.IsNullOrWhiteSpace(capped))
                            {
                                target[key] = capped;
                            }
                        }
                        break;
                    case JsonValueKind.Number:
                    case JsonValueKind.True:
                    case JsonValueKind.False:
                        if (protectedKeys is null || !protectedKeys.Contains(key))
                        {
                            target[key] = TruncateValue(prop.Value.ToString(), maxValueLength);
                        }
                        break;
                }
            }
        }
    }
}
