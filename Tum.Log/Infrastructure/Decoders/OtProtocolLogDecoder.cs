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
    /// OT records from the passive collector, one JSON object per line, written from the Modbus/TCP, BACnet/IP and
    /// MQTT specifications (no third-party parser code):
    /// <c>{"ts":"2026-12-02T10:00:00.120Z","ot_protocol":"modbus","facility_zone":"cold-room-a","device_id":"plc-07",
    /// "src_ip":"10.20.0.5","dst_ip":"10.20.1.7","dst_port":502,"function_code":"3","register_or_topic":"40001",
    /// "metric_name":"temp_c","metric_value":4.2}</c>. An optional <c>"kind":"state"</c> marks a state-change report.
    /// <para>
    /// Reads and publishes become <see cref="OtEventNames.TelemetrySample"/>. Writes become
    /// <see cref="OtEventNames.CommandWrite"/> (or <see cref="OtEventNames.SetpointChange"/> for a setpoint), and a
    /// door state report becomes <see cref="OtEventNames.DoorState"/>. A function or service this decoder does not
    /// know counts as a write, so it is kept in the ledger and never sampled. A value that is missing, not a number,
    /// a boolean, or not finite is left out (<c>metric_quality=unreadable</c>), never replaced by 0 or interpolated.
    /// </para>
    /// </summary>
    public sealed class OtProtocolLogDecoder : ILogDecoder
    {
        /// <summary>Maximum raw log character length permitted before failing closed.</summary>
        public const int MaxRawLogLength = 8 * 1024;

        private static readonly string[] Formats = ["OT-Modbus", "OT-BACnet", "OT-MQTT"];

        private static readonly HashSet<int> ModbusReads = [1, 2, 3, 4];

        private static readonly HashSet<string> BacnetReads = new(StringComparer.OrdinalIgnoreCase)
        {
            "readProperty", "readPropertyMultiple", "readRange", "confirmedCOVNotification", "unconfirmedCOVNotification"
        };

        private static readonly HashSet<string> MqttCommandSegments = new(StringComparer.OrdinalIgnoreCase)
        {
            "set", "cmd", "command", "setpoint", "write"
        };

        /// <inheritdoc />
        public string Name => nameof(OtProtocolLogDecoder);

        /// <inheritdoc />
        public int Priority => 12;

        /// <inheritdoc />
        public string Description => "OT collector records (Modbus/TCP, BACnet/IP, MQTT): telemetry samples, writes, setpoints, door state.";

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
            return !span.IsEmpty && span[0] == '{' && span.IndexOf("\"ot_protocol\"", StringComparison.Ordinal) >= 0;
        }

        /// <inheritdoc />
        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (!CanDecode(rawLog))
            {
                return false;
            }

            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(rawLog, new JsonDocumentOptions { MaxDepth = 4 });
            }
            catch (JsonException)
            {
                return false;
            }

            using (doc)
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                string? protocol = Text(root, "ot_protocol")?.ToLowerInvariant();
                string? deviceId = Text(root, "device_id");
                if (protocol is not ("modbus" or "bacnet" or "mqtt") || string.IsNullOrWhiteSpace(deviceId))
                {
                    return false;
                }

                string function = Text(root, "function_code") ?? string.Empty;
                string target = Text(root, "register_or_topic") ?? string.Empty;
                string metric = Text(root, "metric_name") ?? string.Empty;
                bool isWrite = protocol switch
                {
                    "modbus" => !(int.TryParse(function, NumberStyles.None, CultureInfo.InvariantCulture, out int fc) && ModbusReads.Contains(fc)),
                    "bacnet" => !BacnetReads.Contains(function),
                    _ => !string.Equals(function, "PUBLISH", StringComparison.OrdinalIgnoreCase) || IsMqttCommandTopic(target)
                };
                bool isSetpoint = isWrite && (metric.Contains("setpoint", StringComparison.OrdinalIgnoreCase) ||
                                              (protocol == "mqtt" && IsMqttCommandTopic(target)));
                bool isDoorState = !isWrite && metric.Contains("door", StringComparison.OrdinalIgnoreCase) &&
                                   string.Equals(Text(root, "kind"), "state", StringComparison.OrdinalIgnoreCase);

                string eventName = isSetpoint ? OtEventNames.SetpointChange
                    : isWrite ? OtEventNames.CommandWrite
                    : isDoorState ? OtEventNames.DoorState
                    : OtEventNames.TelemetrySample;

                var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    [OtFields.Protocol] = protocol,
                    [OtFields.DeviceId] = deviceId,
                    [OtFields.FunctionCode] = function,
                    [OtFields.RegisterOrTopic] = target,
                    [OtFields.MetricName] = metric
                };
                if (Text(root, "facility_zone") is { } zone) fields[OtFields.FacilityZone] = zone;

                double? value = ReadValue(root);
                if (value is double v)
                {
                    fields[OtFields.MetricValue] = v.ToString("R", CultureInfo.InvariantCulture);
                }
                else
                {
                    fields[OtFields.MetricQuality] = "unreadable";   // missing, null, text, boolean or not finite
                }

                int? dstPort = root.TryGetProperty("dst_port", out var p) && p.ValueKind == JsonValueKind.Number && p.TryGetInt32(out int port) && port is > 0 and <= 65535
                    ? port
                    : null;

                result = new DecodedLogResult
                {
                    Success = true,
                    DecoderName = nameof(OtProtocolLogDecoder),
                    Format = protocol switch { "modbus" => "OT-Modbus", "bacnet" => "OT-BACnet", _ => "OT-MQTT" },
                    LogSourceProduct = "tumlog",
                    LogSourceService = $"ot-{protocol}",
                    LogSourceCategory = "ot",
                    EventName = eventName,
                    StandardAction = eventName,
                    // Writes and state reports are an audit trail (never sampled); samples are diagnostics.
                    Category = eventName == OtEventNames.TelemetrySample ? LogCategory.SystemDiagnostic : LogCategory.AuditTrail,
                    Severity = isWrite ? "Warning" : "Information",
                    TimestampUtc = ReadTimestamp(root),
                    ApplicationName = "ot-collector",
                    ClientIp = Text(root, "src_ip"),
                    DestinationIp = Text(root, "dst_ip"),
                    DestinationPort = dstPort,
                    Protocol = protocol,
                    Message = $"{protocol} {function} {deviceId} {target} {metric}={(value is double m ? m.ToString("R", CultureInfo.InvariantCulture) : "null")}",
                    RawLog = rawLog.Trim(),
                    ExtractedFields = fields,
                    AppliedDecoders = new List<string> { nameof(OtProtocolLogDecoder) }
                };
                return true;
            }
        }

        /// <summary>A topic whose last segment names a command (…/set, …/cmd, …/setpoint).</summary>
        private static bool IsMqttCommandTopic(string topic)
        {
            int slash = topic.LastIndexOf('/');
            return MqttCommandSegments.Contains(slash >= 0 ? topic[(slash + 1)..] : topic);
        }

        /// <summary>The value as a finite number (a JSON number or numeric string), else null. A boolean is not a reading.</summary>
        private static double? ReadValue(JsonElement root)
        {
            if (!root.TryGetProperty("metric_value", out var v))
            {
                return null;
            }

            // TryParse/TryGetDouble give 0 on failure: a failed read must stay null, never become 0.
            double parsed = v.ValueKind switch
            {
                JsonValueKind.Number when v.TryGetDouble(out double n) => n,
                JsonValueKind.String when double.TryParse(v.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out double s) => s,
                _ => double.NaN
            };
            return double.IsFinite(parsed) ? parsed : null;
        }

        /// <summary>The instant, only when it carries an offset (a bare local time would be guessed); else null.</summary>
        private static DateTimeOffset? ReadTimestamp(JsonElement root)
        {
            string? ts = Text(root, "ts");
            if (ts == null || !(ts.EndsWith('Z') || ts.LastIndexOfAny(['+', '-']) > 10))
            {
                return null;
            }

            return DateTimeOffset.TryParse(ts, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var parsed) ? parsed : null;
        }

        private static string? Text(JsonElement root, string name)
        {
            if (!root.TryGetProperty(name, out var v))
            {
                return null;
            }

            string? s = v.ValueKind switch
            {
                JsonValueKind.String => v.GetString(),
                JsonValueKind.Number => v.GetRawText(),
                _ => null
            };
            return string.IsNullOrWhiteSpace(s) ? null : s.Trim();
        }
    }

    /// <summary>Event names the OT decoder emits.</summary>
    public static class OtEventNames
    {
        /// <summary>A polled or published reading (1-10 Hz): columnar store, not the ledger, when one is configured.</summary>
        public const string TelemetrySample = "OT.TELEMETRY.SAMPLE";

        /// <summary>A write or an unknown function: always sealed in the ledger.</summary>
        public const string CommandWrite = "OT.COMMAND.WRITE";

        /// <summary>A write to a setpoint.</summary>
        public const string SetpointChange = "OT.SETPOINT.CHANGE";

        /// <summary>A door open/close transition reported by the collector.</summary>
        public const string DoorState = "OT.DOOR.STATE";
    }

    /// <summary>Attribute keys the OT decoder sets.</summary>
    public static class OtFields
    {
        /// <summary>modbus, bacnet or mqtt.</summary>
        public const string Protocol = "ot_protocol";

        /// <summary>Facility zone the device sits in.</summary>
        public const string FacilityZone = "facility_zone";

        /// <summary>Device identifier from the collector.</summary>
        public const string DeviceId = "device_id";

        /// <summary>Modbus function code, BACnet service, or MQTT packet type.</summary>
        public const string FunctionCode = "function_code";

        /// <summary>Modbus register, BACnet object/property, or MQTT topic.</summary>
        public const string RegisterOrTopic = "register_or_topic";

        /// <summary>Metric name.</summary>
        public const string MetricName = "metric_name";

        /// <summary>Finite numeric value (invariant culture); absent when unreadable.</summary>
        public const string MetricValue = "metric_value";

        /// <summary>"unreadable" whenever there is no finite numeric value (missing, null, text, boolean, NaN/Infinity).</summary>
        public const string MetricQuality = "metric_quality";
    }
}
