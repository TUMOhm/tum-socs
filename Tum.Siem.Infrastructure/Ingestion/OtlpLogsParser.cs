// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Ingestion;

/// <summary>
/// Zero-dependency, Native-AOT-safe parser for OpenTelemetry OTLP/HTTP
/// <c>ExportLogsServiceRequest</c> payloads (<c>application/json</c> and <c>application/x-protobuf</c>).
/// </summary>
public static class OtlpLogsParser
{
    public const int MaxPayloadBytes = 8 * 1024 * 1024;
    public const int MaxRecordsPerRequest = 5_000;
    public const int MaxNestingDepth = 16;
    public const int MaxTotalExpandedAttributes = 50_000;

    public static IReadOnlyList<TumLogEntry> ParseJson(ReadOnlyMemory<byte> payload, string? clientIp, int maxRecords = MaxRecordsPerRequest)
    {
        if (payload.IsEmpty || payload.Length > MaxPayloadBytes)
        {
            throw new ArgumentException($"OTLP JSON payload must be between 1 and {MaxPayloadBytes} bytes.");
        }

        using JsonDocument doc = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 64 });
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new FormatException("OTLP JSON root must be an object.");
        }

        var entries = new List<TumLogEntry>();
        if (!TryGetPropertyIgnoreCase(doc.RootElement, "resourceLogs", out var resourceLogs))
        {
            return entries;
        }

        if (resourceLogs.ValueKind != JsonValueKind.Array)
        {
            throw new FormatException("OTLP 'resourceLogs' must be an array.");
        }

        int remainingAttrBudget = MaxTotalExpandedAttributes;
        string safeIp = string.IsNullOrWhiteSpace(clientIp) ? "127.0.0.1" : clientIp.Trim();
        foreach (var rl in resourceLogs.EnumerateArray())
        {
            if (rl.ValueKind != JsonValueKind.Object) continue;

            var resourceAttrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (TryGetPropertyIgnoreCase(rl, "resource", out var resEl) &&
                resEl.ValueKind == JsonValueKind.Object &&
                TryGetPropertyIgnoreCase(resEl, "attributes", out var resAttrsEl))
            {
                ReadJsonAttributes(resAttrsEl, resourceAttrs, 0);
            }

            if (!TryGetPropertyIgnoreCase(rl, "scopeLogs", out var scopeLogs))
            {
                continue;
            }
            if (scopeLogs.ValueKind != JsonValueKind.Array)
            {
                throw new FormatException("OTLP 'scopeLogs' must be an array.");
            }

            foreach (var sl in scopeLogs.EnumerateArray())
            {
                if (sl.ValueKind != JsonValueKind.Object) continue;

                string? scopeName = null;
                if (TryGetPropertyIgnoreCase(sl, "scope", out var scopeEl) &&
                    scopeEl.ValueKind == JsonValueKind.Object &&
                    TryGetPropertyIgnoreCase(scopeEl, "name", out var sn) &&
                    sn.ValueKind == JsonValueKind.String)
                {
                    scopeName = sn.GetString();
                }

                if (!TryGetPropertyIgnoreCase(sl, "logRecords", out var records))
                {
                    continue;
                }
                if (records.ValueKind != JsonValueKind.Array)
                {
                    throw new FormatException("OTLP 'logRecords' must be an array.");
                }

                foreach (var rec in records.EnumerateArray())
                {
                    if (rec.ValueKind != JsonValueKind.Object) continue;
                    if (entries.Count >= maxRecords)
                    {
                        throw new ArgumentException($"OTLP request exceeds max {maxRecords} log records.");
                    }

                    entries.Add(BuildEntryFromJson(rec, resourceAttrs, scopeName, safeIp, ref remainingAttrBudget));
                }
            }
        }

        return entries;
    }

    public static IReadOnlyList<TumLogEntry> ParseProtobuf(ReadOnlyMemory<byte> payload, string? clientIp, int maxRecords = MaxRecordsPerRequest)
    {
        if (payload.IsEmpty || payload.Length > MaxPayloadBytes)
        {
            throw new ArgumentException($"OTLP Protobuf payload must be between 1 and {MaxPayloadBytes} bytes.");
        }

        var entries = new List<TumLogEntry>();
        int remainingAttrBudget = MaxTotalExpandedAttributes;
        string safeIp = string.IsNullOrWhiteSpace(clientIp) ? "127.0.0.1" : clientIp.Trim();
        var span = payload.Span;
        int pos = 0;

        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            if (field == 1 && wireType == 2) // ExportLogsServiceRequest.resource_logs
            {
                var rlSlice = ReadLengthDelimited(span, ref pos);
                ParseProtoResourceLogs(rlSlice, safeIp, maxRecords, entries, ref remainingAttrBudget);
            }
            else
            {
                SkipField(span, ref pos, wireType, 0);
            }
        }

        return entries;
    }

    private static TumLogEntry BuildEntryFromJson(
        JsonElement rec,
        Dictionary<string, string> resourceAttrs,
        string? scopeName,
        string clientIp,
        ref int remainingAttrBudget)
    {
        var attrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        CopyResourceAttributesWithBudget(resourceAttrs, attrs, ref remainingAttrBudget);
        if (!string.IsNullOrWhiteSpace(scopeName))
        {
            attrs["otlp.scope.name"] = scopeName;
        }

        if (TryGetPropertyIgnoreCase(rec, "attributes", out var recAttrs))
        {
            ReadJsonAttributes(recAttrs, attrs, 0);
        }

        long nano = 0;
        if (TryGetPropertyIgnoreCase(rec, "timeUnixNano", out var tEl))
        {
            nano = ParseUnixNanoJson(tEl);
        }
        if (nano <= 0 && TryGetPropertyIgnoreCase(rec, "observedTimeUnixNano", out var oEl))
        {
            nano = ParseUnixNanoJson(oEl);
        }

        int sevNum = 0;
        if (TryGetPropertyIgnoreCase(rec, "severityNumber", out var snEl) && snEl.ValueKind == JsonValueKind.Number)
        {
            snEl.TryGetInt32(out sevNum);
        }
        string? sevText = TryGetPropertyIgnoreCase(rec, "severityText", out var stEl) && stEl.ValueKind == JsonValueKind.String
            ? stEl.GetString()
            : null;

        string bodyText = TryGetPropertyIgnoreCase(rec, "body", out var bodyEl)
            ? FormatJsonAnyValue(bodyEl, 0)
            : string.Empty;

        string? traceId = TryGetPropertyIgnoreCase(rec, "traceId", out var trEl) && trEl.ValueKind == JsonValueKind.String
            ? trEl.GetString()
            : null;
        string? spanId = TryGetPropertyIgnoreCase(rec, "spanId", out var spEl) && spEl.ValueKind == JsonValueKind.String
            ? spEl.GetString()
            : null;

        return CreateEntry(attrs, resourceAttrs, nano, sevNum, sevText, bodyText, traceId, spanId, clientIp);
    }

    private static void ParseProtoResourceLogs(
        ReadOnlySpan<byte> span,
        string clientIp,
        int maxRecords,
        List<TumLogEntry> entries,
        ref int remainingAttrBudget)
    {
        var resourceAttrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var scopeSlices = new List<(int Offset, int Length)>();

        // First pass: collect resource attributes (field 1) and remember scope_logs slices (field 2).
        int pos = 0;
        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            if (field == 1 && wireType == 2) // Resource
            {
                var resSlice = ReadLengthDelimited(span, ref pos);
                ParseProtoResource(resSlice, resourceAttrs);
            }
            else if (field == 2 && wireType == 2) // ScopeLogs
            {
                int len = ReadVarint32(span, ref pos);
                if (len < 0 || pos + len > span.Length) throw new FormatException("Truncated OTLP ScopeLogs.");
                scopeSlices.Add((pos, len));
                pos += len;
            }
            else
            {
                SkipField(span, ref pos, wireType, 0);
            }
        }

        foreach (var (offset, length) in scopeSlices)
        {
            ParseProtoScopeLogs(span.Slice(offset, length), resourceAttrs, clientIp, maxRecords, entries, ref remainingAttrBudget);
        }
    }

    private static void ParseProtoResource(ReadOnlySpan<byte> span, Dictionary<string, string> attrs)
    {
        int pos = 0;
        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            if (field == 1 && wireType == 2) // Resource.attributes (KeyValue)
            {
                var kvSlice = ReadLengthDelimited(span, ref pos);
                var (k, v) = ParseProtoKeyValue(kvSlice, 0);
                if (!string.IsNullOrEmpty(k)) attrs[k] = v;
            }
            else
            {
                SkipField(span, ref pos, wireType, 0);
            }
        }
    }

    private static void ParseProtoScopeLogs(
        ReadOnlySpan<byte> span,
        Dictionary<string, string> resourceAttrs,
        string clientIp,
        int maxRecords,
        List<TumLogEntry> entries,
        ref int remainingAttrBudget)
    {
        string? scopeName = null;
        var recordSlices = new List<(int Offset, int Length)>();

        int pos = 0;
        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            if (field == 1 && wireType == 2) // InstrumentationScope
            {
                var scopeSlice = ReadLengthDelimited(span, ref pos);
                scopeName = ParseProtoInstrumentationScopeName(scopeSlice);
            }
            else if (field == 2 && wireType == 2) // LogRecord
            {
                int len = ReadVarint32(span, ref pos);
                if (len < 0 || pos + len > span.Length) throw new FormatException("Truncated OTLP LogRecord.");
                recordSlices.Add((pos, len));
                pos += len;
            }
            else
            {
                SkipField(span, ref pos, wireType, 0);
            }
        }

        foreach (var (offset, length) in recordSlices)
        {
            if (entries.Count >= maxRecords)
            {
                throw new ArgumentException($"OTLP request exceeds max {maxRecords} log records.");
            }
            entries.Add(ParseProtoLogRecord(span.Slice(offset, length), resourceAttrs, scopeName, clientIp, ref remainingAttrBudget));
        }
    }

    private static string? ParseProtoInstrumentationScopeName(ReadOnlySpan<byte> span)
    {
        int pos = 0;
        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            if (field == 1 && wireType == 2)
            {
                return Encoding.UTF8.GetString(ReadLengthDelimited(span, ref pos));
            }
            SkipField(span, ref pos, wireType, 0);
        }
        return null;
    }

    private static TumLogEntry ParseProtoLogRecord(
        ReadOnlySpan<byte> span,
        Dictionary<string, string> resourceAttrs,
        string? scopeName,
        string clientIp,
        ref int remainingAttrBudget)
    {
        var attrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        CopyResourceAttributesWithBudget(resourceAttrs, attrs, ref remainingAttrBudget);
        if (!string.IsNullOrWhiteSpace(scopeName))
        {
            attrs["otlp.scope.name"] = scopeName;
        }

        long timeNano = 0;
        long observedNano = 0;
        int sevNum = 0;
        string? sevText = null;
        string bodyText = string.Empty;
        string? traceId = null;
        string? spanId = null;

        int pos = 0;
        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            switch (field)
            {
                case 1 when wireType == 1: // time_unix_nano (fixed64)
                    timeNano = (long)ReadFixed64(span, ref pos);
                    break;
                case 2 when wireType == 0: // severity_number (varint)
                    sevNum = ReadVarint32(span, ref pos);
                    break;
                case 3 when wireType == 2: // severity_text (string)
                    sevText = Encoding.UTF8.GetString(ReadLengthDelimited(span, ref pos));
                    break;
                case 5 when wireType == 2: // body (AnyValue)
                    bodyText = ParseProtoAnyValue(ReadLengthDelimited(span, ref pos), 0);
                    break;
                case 6 when wireType == 2: // attributes (KeyValue)
                    var (k, v) = ParseProtoKeyValue(ReadLengthDelimited(span, ref pos), 0);
                    if (!string.IsNullOrEmpty(k)) attrs[k] = v;
                    break;
                case 9 when wireType == 2: // trace_id (bytes)
                    traceId = Convert.ToHexString(ReadLengthDelimited(span, ref pos)).ToLowerInvariant();
                    break;
                case 10 when wireType == 2: // span_id (bytes)
                    spanId = Convert.ToHexString(ReadLengthDelimited(span, ref pos)).ToLowerInvariant();
                    break;
                case 11 when wireType == 1: // observed_time_unix_nano (fixed64)
                    observedNano = (long)ReadFixed64(span, ref pos);
                    break;
                default:
                    SkipField(span, ref pos, wireType, 0);
                    break;
            }
        }

        long effectiveNano = timeNano > 0 ? timeNano : observedNano;
        return CreateEntry(attrs, resourceAttrs, effectiveNano, sevNum, sevText, bodyText, traceId, spanId, clientIp);
    }

    private static TumLogEntry CreateEntry(
        Dictionary<string, string> attrs,
        Dictionary<string, string> resourceAttrs,
        long timeUnixNano,
        int sevNum,
        string? sevText,
        string bodyText,
        string? traceId,
        string? spanId,
        string clientIp)
    {
        if (!string.IsNullOrWhiteSpace(traceId)) attrs["otlp.trace_id"] = traceId;
        if (!string.IsNullOrWhiteSpace(spanId)) attrs["otlp.span_id"] = spanId;
        if (sevNum > 0) attrs["otlp.severity_number"] = sevNum.ToString(CultureInfo.InvariantCulture);

        string severity = MapSeverity(sevNum, sevText);
        string appName = resourceAttrs.TryGetValue("service.name", out var svc) && !string.IsNullOrWhiteSpace(svc)
            ? svc
            : "otlp-collector";
        string env = resourceAttrs.TryGetValue("deployment.environment", out var de) && !string.IsNullOrWhiteSpace(de)
            ? de
            : "Production";

        string eventName = attrs.TryGetValue("event.name", out var ev) && !string.IsNullOrWhiteSpace(ev)
            ? ev
            : "OTLP.LOG";

        DateTimeOffset timestampUtc = timeUnixNano > 0
            ? DateTimeOffset.FromUnixTimeMilliseconds(timeUnixNano / 1_000_000L)
            : DateTimeOffset.UtcNow;

        LogCategory category = severity is "Error" or "Critical"
            ? LogCategory.SecurityThreat
            : LogCategory.SystemDiagnostic;

        TumLogAttributes.SetLogSource(attrs, "tumlog", "otlp", "application");

        return new TumLogEntry
        {
            TimestampUtc = timestampUtc,
            EventName = eventName,
            Category = category,
            Severity = severity,
            ApplicationName = appName,
            Environment = env,
            ClientIp = clientIp,
            CorrelationId = !string.IsNullOrWhiteSpace(traceId) ? traceId : Guid.NewGuid().ToString("N"),
            PayloadSanitized = bodyText,
            Attributes = attrs
        };
    }

    private static string MapSeverity(int sevNum, string? sevText)
    {
        if (sevNum >= 21) return "Critical";
        if (sevNum >= 17) return "Error";
        if (sevNum >= 13) return "Warning";
        if (sevNum >= 9) return "Information";
        if (sevNum >= 5) return "Debug";
        if (sevNum >= 1) return "Trace";

        if (!string.IsNullOrWhiteSpace(sevText))
        {
            string upper = sevText.Trim().ToUpperInvariant();
            if (upper.Contains("FATAL", StringComparison.Ordinal) || upper.Contains("CRIT", StringComparison.Ordinal)) return "Critical";
            if (upper.Contains("ERR", StringComparison.Ordinal)) return "Error";
            if (upper.Contains("WARN", StringComparison.Ordinal)) return "Warning";
            if (upper.Contains("DEBUG", StringComparison.Ordinal)) return "Debug";
            if (upper.Contains("TRACE", StringComparison.Ordinal)) return "Trace";
        }
        return "Information";
    }

    private static void ReadJsonAttributes(JsonElement el, Dictionary<string, string> target, int depth)
    {
        if (depth >= MaxNestingDepth || el.ValueKind != JsonValueKind.Array) return;
        foreach (var item in el.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            if (TryGetPropertyIgnoreCase(item, "key", out var kEl) && kEl.ValueKind == JsonValueKind.String)
            {
                string? key = kEl.GetString();
                if (!string.IsNullOrWhiteSpace(key) && TryGetPropertyIgnoreCase(item, "value", out var vEl))
                {
                    target[key] = FormatJsonAnyValue(vEl, depth + 1);
                }
            }
        }
    }

    private static string FormatJsonAnyValue(JsonElement el, int depth)
    {
        if (depth >= MaxNestingDepth) return "[max-depth]";
        if (el.ValueKind == JsonValueKind.String) return el.GetString() ?? string.Empty;
        if (el.ValueKind != JsonValueKind.Object) return el.ToString();

        if (TryGetPropertyIgnoreCase(el, "stringValue", out var sv)) return sv.ValueKind == JsonValueKind.String ? (sv.GetString() ?? string.Empty) : sv.ToString();
        if (TryGetPropertyIgnoreCase(el, "intValue", out var iv)) return iv.ToString();
        if (TryGetPropertyIgnoreCase(el, "doubleValue", out var dv)) return dv.ToString();
        if (TryGetPropertyIgnoreCase(el, "boolValue", out var bv)) return bv.ToString();
        if (TryGetPropertyIgnoreCase(el, "bytesValue", out var byv)) return byv.ValueKind == JsonValueKind.String ? (byv.GetString() ?? string.Empty) : byv.ToString();
        if (TryGetPropertyIgnoreCase(el, "arrayValue", out var av) &&
            TryGetPropertyIgnoreCase(av, "values", out var vals) &&
            vals.ValueKind == JsonValueKind.Array)
        {
            var parts = new List<string>();
            foreach (var v in vals.EnumerateArray()) parts.Add(FormatJsonAnyValue(v, depth + 1));
            return "[" + string.Join(", ", parts) + "]";
        }
        if (TryGetPropertyIgnoreCase(el, "kvlistValue", out var kv) &&
            TryGetPropertyIgnoreCase(kv, "values", out var kvals) &&
            kvals.ValueKind == JsonValueKind.Array)
        {
            var dict = new Dictionary<string, string>();
            ReadJsonAttributes(kvals, dict, depth + 1);
            return WriteDictionaryJson(dict);
        }
        return el.GetRawText();
    }

    private static long ParseUnixNanoJson(JsonElement el)
    {
        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out long n)) return n;
        if (el.ValueKind == JsonValueKind.String && long.TryParse(el.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)) return parsed;
        return 0;
    }

    private static bool TryGetPropertyIgnoreCase(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.ValueKind != JsonValueKind.Object)
            throw new FormatException("OTLP JSON property lookup requires a JSON object.");
        if (obj.TryGetProperty(name, out value)) return true;
        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }
        value = default;
        return false;
    }

    private static (string Key, string Value) ParseProtoKeyValue(ReadOnlySpan<byte> span, int depth)
    {
        if (depth >= MaxNestingDepth) return (string.Empty, "[max-depth]");
        string key = string.Empty;
        string val = string.Empty;
        int pos = 0;
        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            if (field == 1 && wireType == 2) key = Encoding.UTF8.GetString(ReadLengthDelimited(span, ref pos));
            else if (field == 2 && wireType == 2) val = ParseProtoAnyValue(ReadLengthDelimited(span, ref pos), depth + 1);
            else SkipField(span, ref pos, wireType, depth + 1);
        }
        return (key, val);
    }

    private static string ParseProtoAnyValue(ReadOnlySpan<byte> span, int depth)
    {
        if (depth >= MaxNestingDepth) return "[max-depth]";
        int pos = 0;
        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            switch (field)
            {
                case 1 when wireType == 2: return Encoding.UTF8.GetString(ReadLengthDelimited(span, ref pos));
                case 2 when wireType == 0: return ReadVarint64(span, ref pos) != 0 ? "true" : "false";
                case 3 when wireType == 0: return unchecked((long)ReadVarint64(span, ref pos)).ToString(CultureInfo.InvariantCulture);
                case 4 when wireType == 1: return BitConverter.Int64BitsToDouble((long)ReadFixed64(span, ref pos)).ToString(CultureInfo.InvariantCulture);
                case 5 when wireType == 2: return ParseProtoArrayValue(ReadLengthDelimited(span, ref pos), depth + 1);
                case 6 when wireType == 2: return ParseProtoKvListValue(ReadLengthDelimited(span, ref pos), depth + 1);
                case 7 when wireType == 2: return Convert.ToBase64String(ReadLengthDelimited(span, ref pos));
                default: SkipField(span, ref pos, wireType, depth + 1); break;
            }
        }
        return string.Empty;
    }

    private static string ParseProtoArrayValue(ReadOnlySpan<byte> span, int depth)
    {
        if (depth >= MaxNestingDepth) return "[max-depth]";
        var parts = new List<string>();
        int pos = 0;
        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            if (field == 1 && wireType == 2)
                parts.Add(ParseProtoAnyValue(ReadLengthDelimited(span, ref pos), depth + 1));
            else
                SkipField(span, ref pos, wireType, depth + 1);
        }
        return "[" + string.Join(", ", parts) + "]";
    }

    private const int MaxSerializedValueBytes = 512 * 1024;

    private static string ParseProtoKvListValue(ReadOnlySpan<byte> span, int depth)
    {
        if (depth >= MaxNestingDepth) return "[max-depth]";
        using var ms = new System.IO.MemoryStream();
        using (var writer = new Utf8JsonWriter(ms))
        {
            WriteProtoKvListToJsonWriter(span, writer, depth, ms);
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteProtoKvListToJsonWriter(ReadOnlySpan<byte> span, Utf8JsonWriter writer, int depth, System.IO.MemoryStream ms)
    {
        if (depth >= MaxNestingDepth)
        {
            writer.WriteStringValue("[max-depth]");
            return;
        }

        var entries = new Dictionary<string, (int Offset, int Length)>(StringComparer.Ordinal);
        int pos = 0;
        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            if (field == 1 && wireType == 2)
            {
                var kvSlice = ReadLengthDelimited(span, ref pos);
                string key = string.Empty;
                int valOffset = -1;
                int valLen = 0;
                int kvPos = 0;
                while (kvPos < kvSlice.Length)
                {
                    var (f, wt) = ReadTag(kvSlice, ref kvPos);
                    if (f == 1 && wt == 2)
                    {
                        key = Encoding.UTF8.GetString(ReadLengthDelimited(kvSlice, ref kvPos));
                    }
                    else if (f == 2 && wt == 2)
                    {
                        int len = ReadVarint32(kvSlice, ref kvPos);
                        if (len < 0 || kvPos + len > kvSlice.Length) throw new FormatException("Truncated protobuf AnyValue.");
                        valOffset = (kvPos) + (int)System.Runtime.CompilerServices.Unsafe.ByteOffset(ref System.Runtime.InteropServices.MemoryMarshal.GetReference(span), ref System.Runtime.InteropServices.MemoryMarshal.GetReference(kvSlice));
                        valLen = len;
                        kvPos += len;
                    }
                    else
                    {
                        SkipField(kvSlice, ref kvPos, wt, depth + 1);
                    }
                }
                if (!string.IsNullOrEmpty(key) && valOffset >= 0)
                    entries[key] = (valOffset, valLen);
            }
            else
            {
                SkipField(span, ref pos, wireType, depth + 1);
            }
        }

        writer.WriteStartObject();
        foreach (var kv in entries)
        {
            writer.WritePropertyName(kv.Key);
            WriteProtoAnyValueToJsonWriter(span.Slice(kv.Value.Offset, kv.Value.Length), writer, depth + 1, ms);
            writer.Flush();
            if (ms.Length > MaxSerializedValueBytes)
            {
                throw new ArgumentException($"OTLP serialized kvlist exceeds max {MaxSerializedValueBytes} bytes.");
            }
        }
        writer.WriteEndObject();
    }

    private static void WriteProtoAnyValueToJsonWriter(ReadOnlySpan<byte> span, Utf8JsonWriter writer, int depth, System.IO.MemoryStream ms)
    {
        if (depth >= MaxNestingDepth)
        {
            writer.WriteStringValue("[max-depth]");
            return;
        }
        int pos = 0;
        while (pos < span.Length)
        {
            var (field, wireType) = ReadTag(span, ref pos);
            switch (field)
            {
                case 1 when wireType == 2:
                    writer.WriteStringValue(Encoding.UTF8.GetString(ReadLengthDelimited(span, ref pos)));
                    return;
                case 2 when wireType == 0:
                    writer.WriteBooleanValue(ReadVarint64(span, ref pos) != 0);
                    return;
                case 3 when wireType == 0:
                    writer.WriteNumberValue(unchecked((long)ReadVarint64(span, ref pos)));
                    return;
                case 4 when wireType == 1:
                    writer.WriteNumberValue(BitConverter.Int64BitsToDouble((long)ReadFixed64(span, ref pos)));
                    return;
                case 5 when wireType == 2:
                    var arrSpan = ReadLengthDelimited(span, ref pos);
                    writer.WriteStartArray();
                    int aPos = 0;
                    while (aPos < arrSpan.Length)
                    {
                        var (af, awt) = ReadTag(arrSpan, ref aPos);
                        if (af == 1 && awt == 2)
                            WriteProtoAnyValueToJsonWriter(ReadLengthDelimited(arrSpan, ref aPos), writer, depth + 1, ms);
                        else
                            SkipField(arrSpan, ref aPos, awt, depth + 1);
                    }
                    writer.WriteEndArray();
                    return;
                case 6 when wireType == 2:
                    WriteProtoKvListToJsonWriter(ReadLengthDelimited(span, ref pos), writer, depth + 1, ms);
                    return;
                case 7 when wireType == 2:
                    writer.WriteStringValue(Convert.ToBase64String(ReadLengthDelimited(span, ref pos)));
                    return;
                default:
                    SkipField(span, ref pos, wireType, depth + 1);
                    break;
            }
        }
        writer.WriteStringValue(string.Empty);
    }

    private static string WriteDictionaryJson(Dictionary<string, string> dict)
    {
        using var ms = new System.IO.MemoryStream();
        using (var writer = new Utf8JsonWriter(ms))
        {
            writer.WriteStartObject();
            foreach (var kv in dict)
            {
                writer.WriteString(kv.Key, kv.Value);
            }
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void CopyResourceAttributesWithBudget(
        Dictionary<string, string> resourceAttrs,
        Dictionary<string, string> targetAttrs,
        ref int remainingAttrBudget)
    {
        if (resourceAttrs.Count > remainingAttrBudget)
        {
            throw new ArgumentException($"OTLP request exceeds expanded metadata budget of {MaxTotalExpandedAttributes} attributes.");
        }

        remainingAttrBudget -= resourceAttrs.Count;
        foreach (var kv in resourceAttrs)
        {
            targetAttrs[$"otlp.resource.{kv.Key}"] = kv.Value;
        }
    }

    private static (int Field, int WireType) ReadTag(ReadOnlySpan<byte> span, ref int pos)
    {
        int tag = ReadVarint32(span, ref pos);
        return (tag >> 3, tag & 0x07);
    }

    private static int ReadVarint32(ReadOnlySpan<byte> span, ref int pos)
    {
        ulong val = ReadVarint64(span, ref pos);
        if (val > int.MaxValue) throw new FormatException("Protobuf varint exceeds Int32 range.");
        return (int)val;
    }

    private static ulong ReadVarint64(ReadOnlySpan<byte> span, ref int pos)
    {
        ulong result = 0;
        int shift = 0;
        while (pos < span.Length)
        {
            byte b = span[pos++];
            result |= (ulong)(b & 0x7F) << shift;
            if ((b & 0x80) == 0) return result;
            shift += 7;
            if (shift >= 64) throw new FormatException("Malformed protobuf varint.");
        }
        throw new FormatException("Truncated protobuf varint.");
    }

    private static ulong ReadFixed64(ReadOnlySpan<byte> span, ref int pos)
    {
        if (pos + 8 > span.Length) throw new FormatException("Truncated protobuf fixed64.");
        ulong val = BinaryPrimitives.ReadUInt64LittleEndian(span.Slice(pos, 8));
        pos += 8;
        return val;
    }

    private static ReadOnlySpan<byte> ReadLengthDelimited(ReadOnlySpan<byte> span, ref int pos)
    {
        int len = ReadVarint32(span, ref pos);
        if (len < 0 || pos + len > span.Length) throw new FormatException("Truncated protobuf length-delimited field.");
        var slice = span.Slice(pos, len);
        pos += len;
        return slice;
    }

    private static void SkipField(ReadOnlySpan<byte> span, ref int pos, int wireType, int depth)
    {
        if (depth >= MaxNestingDepth) throw new FormatException("Protobuf nesting exceeds maximum depth.");
        switch (wireType)
        {
            case 0: _ = ReadVarint64(span, ref pos); break;
            case 1:
                if (pos + 8 > span.Length) throw new FormatException("Truncated protobuf fixed64.");
                pos += 8;
                break;
            case 2: _ = ReadLengthDelimited(span, ref pos); break;
            case 5:
                if (pos + 4 > span.Length) throw new FormatException("Truncated protobuf fixed32.");
                pos += 4;
                break;
            default: throw new FormatException($"Unsupported protobuf wire type {wireType}.");
        }
    }
}
