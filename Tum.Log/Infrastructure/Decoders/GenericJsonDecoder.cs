// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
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
            IReadOnlyList<string[]>? priorityPathGroups = null)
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
                if (priorityPathGroups is { Count: > 0 })
                {
                    for (int g = 0; g < priorityPathGroups.Count && target.Count < maxKeys; g++)
                    {
                        string[] group = priorityPathGroups[g];
                        for (int i = 0; i < group.Length; i++)
                        {
                            string path = group[i];
                            if (target.ContainsKey(path))
                            {
                                break;
                            }

                            if (TryResolveDottedPath(doc.RootElement, path, out string? resolved) && !string.IsNullOrWhiteSpace(resolved))
                            {
                                target[path] = resolved;
                                break;
                            }
                        }
                    }
                }

                FlattenObject(doc.RootElement, prefix: string.Empty, depth: 0, maxKeys, maxDepth, target);
                return target.Count > 0;
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException)
            {
                target.Clear();
                return false;
            }
        }

        internal static bool TryResolveDottedPath(JsonElement root, string dottedPath, out string? value)
        {
            value = null;
            if (string.IsNullOrWhiteSpace(dottedPath) || root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            // Fast exact top-level property match (supports JSON keys containing literal dots, e.g. "logsource.product").
            if (TryGetPropertyCaseInsensitive(root, dottedPath, out JsonElement direct))
            {
                return TryExtractScalar(direct, out value);
            }

            JsonElement current = root;
            int start = 0;
            while (start < dottedPath.Length)
            {
                if (current.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                int dot = dottedPath.IndexOf('.', start);
                string segment = dot < 0 ? dottedPath.Substring(start) : dottedPath.Substring(start, dot - start);
                if (segment.Length == 0 || !TryGetPropertyCaseInsensitive(current, segment, out JsonElement next))
                {
                    return false;
                }

                current = next;
                if (dot < 0)
                {
                    break;
                }

                start = dot + 1;
            }

            return TryExtractScalar(current, out value);
        }

        private static bool TryGetPropertyCaseInsensitive(JsonElement obj, string name, out JsonElement value)
        {
            if (obj.TryGetProperty(name, out value))
            {
                return true;
            }

            foreach (JsonProperty prop in obj.EnumerateObject())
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

        private static void FlattenObject(
            JsonElement obj,
            string prefix,
            int depth,
            int maxKeys,
            int maxDepth,
            Dictionary<string, string> target)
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
                        FlattenObject(prop.Value, key, depth + 1, maxKeys, maxDepth, target);
                        break;
                    case JsonValueKind.String:
                        string? str = prop.Value.GetString();
                        if (!string.IsNullOrWhiteSpace(str) && !target.ContainsKey(key))
                        {
                            target[key] = str;
                        }
                        break;
                    case JsonValueKind.Number:
                    case JsonValueKind.True:
                    case JsonValueKind.False:
                        if (!target.ContainsKey(key))
                        {
                            target[key] = prop.Value.ToString();
                        }
                        break;
                }
            }
        }
    }
}
