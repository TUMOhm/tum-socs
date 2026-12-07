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
            try
            {
                using var doc = JsonDocument.Parse(trimmed, new JsonDocumentOptions { MaxDepth = 32 });
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                FlattenObject(doc.RootElement, prefix: string.Empty, depth: 0, fields);

                if (fields.Count == 0)
                {
                    return false;
                }

                string? message = GetFirst(fields, "message", "msg", "log", "summary");
                string? rawLevel = GetFirst(fields, "level", "severity", "log.level", "status");
                string? eventName = GetFirst(fields, "event", "event_name", "eventType", "action");
                string? host = GetFirst(fields, "host", "hostname", "host.name", "node");
                string? app = GetFirst(fields, "service", "app", "application", "logger", "program");
                string? srcIp = GetFirst(fields, "src_ip", "source_ip", "sourceIp", "client_ip", "clientIp", "remote_addr", "src");
                string? dstIp = GetFirst(fields, "dst_ip", "dest_ip", "destinationIp", "dst");
                string? user = GetFirst(fields, "user", "username", "user.name", "actor");
                string? tsRaw = GetFirst(fields, "timestamp", "@timestamp", "ts", "time", "created_at");
                string? action = GetFirst(fields, "action", "outcome", "verb");

                if (!string.IsNullOrEmpty(srcIp)) fields["src_ip"] = srcIp;
                if (!string.IsNullOrEmpty(dstIp)) fields["dst_ip"] = dstIp;

                string severity = NormalizeSeverity(rawLevel);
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
            catch (JsonException)
            {
                return false;
            }
        }

        private static void FlattenObject(JsonElement obj, string prefix, int depth, Dictionary<string, string> target)
        {
            if (depth >= MaxFlattenDepth || target.Count >= MaxExtractedKeys)
            {
                return;
            }

            foreach (JsonProperty prop in obj.EnumerateObject())
            {
                if (target.Count >= MaxExtractedKeys)
                {
                    break;
                }

                string key = string.IsNullOrEmpty(prefix) ? prop.Name : $"{prefix}.{prop.Name}";
                switch (prop.Value.ValueKind)
                {
                    case JsonValueKind.Object:
                        FlattenObject(prop.Value, key, depth + 1, target);
                        break;
                    case JsonValueKind.String:
                        string? str = prop.Value.GetString();
                        if (!string.IsNullOrWhiteSpace(str))
                        {
                            target[key] = str;
                        }
                        break;
                    case JsonValueKind.Number:
                    case JsonValueKind.True:
                    case JsonValueKind.False:
                        target[key] = prop.Value.ToString();
                        break;
                }
            }
        }

        private static string NormalizeSeverity(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return "Information";
            }

            return raw.Trim().ToLowerInvariant() switch
            {
                "critical" or "fatal" or "emerg" or "alert" => "Critical",
                "error" or "err" or "high" => "Error",
                "warn" or "warning" or "medium" => "Warning",
                "debug" => "Debug",
                "trace" => "Trace",
                _ => "Information"
            };
        }

        private static string? GetFirst(Dictionary<string, string> fields, params string[] keys)
        {
            foreach (string key in keys)
            {
                if (fields.TryGetValue(key, out string? val) && !string.IsNullOrWhiteSpace(val))
                {
                    return val;
                }
            }
            return null;
        }
    }
}
