// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Decoder for OCSF-shaped JSON from LLM gateways and AI agent runtimes (direct or inside a syslog envelope).
    /// Normalizes to <c>AI.TOOL_CALL</c>, <c>AI.EGRESS</c>, <c>AI.PROMPT</c> or <c>AI.ACTIVITY</c> with a stable
    /// <c>key=value</c> message that the AI Sigma rules match on:
    /// <c>ai_event=tool_call product=.. model=.. tool=.. authorized=true|false|unknown dst=.. bytes_out=.. egress_volume=high|normal prompt: ..</c>.
    /// The prompt comes last and in full (rules such as prompt injection evaluate it), with any '=' shown as '\u2261' so
    /// prompt text can never forge one of the key=value fields above.
    /// Reads the common OCSF objects (<c>actor.user</c>, <c>src_endpoint</c>, <c>dst_endpoint</c>, <c>traffic</c>,
    /// <c>metadata.product</c>) plus AI fields under <c>ai.*</c> or at the top level (<c>model</c>, <c>tool</c>, <c>prompt</c>).
    /// </summary>
    public sealed class OcsfAiTelemetryDecoder : ILogDecoder
    {
        /// <summary>Maximum raw log character length permitted before failing closed.</summary>
        public const int MaxRawLogLength = 32 * 1024;

        /// <summary>Outbound bytes at or above which an AI egress is tagged <c>egress_volume=high</c> (10 MiB).</summary>
        public const long HighEgressBytes = 10L * 1024 * 1024;

        private static readonly string[] Formats = ["OCSF-AI-JSON"];
        private static readonly string[] AiMarkers = ["\"model\"", "\"tool\"", "\"prompt\"", "\"ai\""];

        /// <inheritdoc />
        public string Name => nameof(OcsfAiTelemetryDecoder);

        /// <inheritdoc />
        public int Priority => 15;

        /// <inheritdoc />
        public string Description => "OCSF JSON from LLM gateways and AI agents: tool calls, prompts and AI data egress.";

        /// <inheritdoc />
        public IReadOnlyList<string> SupportedFormats => Formats;

        /// <inheritdoc />
        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> span = rawLog.AsSpan().TrimStart();
            if (span.IsEmpty || span[0] != '{' ||
                (span.IndexOf("\"class_uid\"", StringComparison.Ordinal) < 0 && span.IndexOf("\"class_name\"", StringComparison.Ordinal) < 0))
            {
                return false;
            }

            foreach (string marker in AiMarkers)
            {
                if (span.IndexOf(marker, StringComparison.Ordinal) >= 0)
                {
                    return true;
                }
            }

            return false;
        }

        /// <inheritdoc />
        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (!CanDecode(rawLog))
            {
                return false;
            }

            string trimmed = rawLog.Trim();
            JsonDocument doc;
            string trailing;   // e.g. a correlation suffix after the JSON object (which may itself contain braces)
            try
            {
                // The first complete JSON value ends where the reader stops; everything after it is the suffix.
                byte[] bytes = Encoding.UTF8.GetBytes(trimmed);
                var reader = new Utf8JsonReader(bytes, new JsonReaderOptions { MaxDepth = 16 });
                doc = JsonDocument.ParseValue(ref reader);
                trailing = Encoding.UTF8.GetString(bytes, (int)reader.BytesConsumed, bytes.Length - (int)reader.BytesConsumed).Trim();
            }
            catch (JsonException)
            {
                return false;
            }

            using (doc)
            {
                JsonElement root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                string? tool = Str(root, "ai", "tool", "name") ?? Str(root, "tool", "name") ?? Str(root, "tool");
                string? model = Str(root, "ai", "model", "name") ?? Str(root, "model", "name") ?? Str(root, "model");
                string? prompt = Str(root, "ai", "prompt") ?? Str(root, "prompt");
                bool? authorized = Bool(root, "ai", "tool", "authorized") ?? Bool(root, "tool", "authorized");
                long? bytesOut = Long(root, "traffic", "bytes_out");
                string? dst = Str(root, "dst_endpoint", "hostname") ?? Str(root, "dst_endpoint", "ip");
                string product = Str(root, "metadata", "product", "name") ?? "unknown";

                if (tool == null && model == null && prompt == null)
                {
                    return false;   // an AI marker only in some nested key (e.g. device.model): not AI telemetry
                }

                string kind = tool != null ? "tool_call" : bytesOut != null ? "egress" : prompt != null ? "prompt" : "activity";
                bool highEgress = bytesOut >= HighEgressBytes;

                var message = new StringBuilder($"ai_event={kind} product={Token(product)}");
                Append(message, "model", model);
                Append(message, "tool", tool);
                if (tool != null)
                {
                    message.Append(" authorized=").Append(authorized switch { true => "true", false => "false", _ => "unknown" });
                }

                Append(message, "dst", dst);
                if (bytesOut != null)
                {
                    message.Append(" bytes_out=").Append(bytesOut.Value.ToString(CultureInfo.InvariantCulture))
                           .Append(" egress_volume=").Append(highEgress ? "high" : "normal");
                }

                if (prompt != null)
                {
                    message.Append(" prompt: ").Append(prompt.Replace('=', '\u2261'));
                }

                if (trailing.Length > 0)
                {
                    message.Append(' ').Append(trailing.Replace('=', '\u2261'));   // raw suffix: may not forge fields either
                }

                bool suspicious = authorized == false || highEgress;
                result = new DecodedLogResult
                {
                    Success = true,
                    DecoderName = Name,
                    Format = Formats[0],
                    LogSourceProduct = "tumlog",
                    LogSourceService = "ocsf-ai",
                    LogSourceCategory = "ai_workload",
                    EventName = "AI." + kind.ToUpperInvariant(),
                    StandardAction = "AI." + kind.ToUpperInvariant(),
                    Category = suspicious ? LogCategory.SecurityThreat : LogCategory.AuditTrail,
                    Severity = suspicious ? "Warning" : "Information",
                    TimestampUtc = Time(root),
                    ApplicationName = product == "unknown" ? null : product,
                    ClientIp = Str(root, "src_endpoint", "ip"),
                    DestinationIp = Str(root, "dst_endpoint", "ip"),
                    UserId = Str(root, "actor", "user", "name") ?? Str(root, "actor", "user", "uid"),
                    Action = Str(root, "activity_name"),
                    Message = message.ToString(),
                    RawLog = trimmed,
                    ExtractedFields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["ai_event"] = kind,
                        ["ai_model"] = model ?? string.Empty,
                        ["ai_tool"] = tool ?? string.Empty,
                        ["ai_tool_authorized"] = authorized?.ToString() ?? "unknown",
                        ["ai_bytes_out"] = bytesOut?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                    },
                    AppliedDecoders = [Name]
                };
                return true;
            }
        }

        private static void Append(StringBuilder sb, string key, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                sb.Append(' ').Append(key).Append('=').Append(Token(value));
            }
        }

        /// <summary>
        /// A value can't break or forge the key=value message: spaces become underscores and '=' becomes U+2261
        /// (a tool named "egress_volume=high" stays one inert token).
        /// </summary>
        private static string Token(string value) => value.Trim().Replace(' ', '_').Replace('=', '\u2261');

        private static JsonElement? Find(JsonElement root, string[] path)
        {
            JsonElement current = root;
            foreach (string segment in path)
            {
                if (current.ValueKind != JsonValueKind.Object || !current.TryGetProperty(segment, out current))
                {
                    return null;
                }
            }

            return current;
        }

        private static string? Str(JsonElement root, params string[] path)
            => Find(root, path) is { ValueKind: JsonValueKind.String } e && !string.IsNullOrWhiteSpace(e.GetString()) ? e.GetString() : null;

        private static bool? Bool(JsonElement root, params string[] path)
            => Find(root, path) switch
            {
                { ValueKind: JsonValueKind.True } => true,
                { ValueKind: JsonValueKind.False } => false,
                _ => null
            };

        private static long? Long(JsonElement root, params string[] path)
            => Find(root, path) is { ValueKind: JsonValueKind.Number } e && e.TryGetInt64(out long n) ? n : null;

        /// <summary>OCSF <c>time</c> is epoch milliseconds.</summary>
        private static DateTimeOffset? Time(JsonElement root)
            => Long(root, "time") is { } ms && ms > 0 && ms < 253402300799999 ? DateTimeOffset.FromUnixTimeMilliseconds(ms) : null;
    }
}
