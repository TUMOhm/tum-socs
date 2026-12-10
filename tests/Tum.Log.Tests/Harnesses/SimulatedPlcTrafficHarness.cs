// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;

namespace Tum.Trust.Security.Tests.Harnesses;

/// <summary>
/// Test-only simulated PLC passive-collector traffic generator (Modbus/TCP, BACnet/IP, MQTT).
/// Emits JSON collector frames matching <see cref="Tum.Log.Infrastructure.Decoders.OtProtocolLogDecoder"/>
/// for reproducible integration testing against live ClickHouse and on-disk WORM storage.
/// </summary>
public static class SimulatedPlcTrafficHarness
{
    public static IReadOnlyList<string> GenerateMixedPlantTraffic(DateTimeOffset baseUtc, string devicePrefix = "plc")
    {
        return
        [
            // 1. Valid Modbus/TCP holding register telemetry samples (routed to ClickHouse ot_telemetry_metrics)
            Frame(baseUtc.AddSeconds(-30), "modbus", "cold-room-a", $"{devicePrefix}-01", "10.20.0.5", "10.20.1.10", 502, "3", "40001", "temp_c", -18.4),
            Frame(baseUtc.AddSeconds(-25), "modbus", "cold-room-a", $"{devicePrefix}-01", "10.20.0.5", "10.20.1.10", 502, "3", "40002", "rh_pct", 44.2),
            // 2. Real zero reading must remain numeric 0.0 (not NULL)
            Frame(baseUtc.AddSeconds(-20), "bacnet", "hvac-north", $"{devicePrefix}-02", "10.20.0.6", "10.20.1.11", 47808, "readProperty", "analog-input,1", "valve_pct", 0.0),
            // 3. Unreadable sensor values must be stored as SQL NULL (never 0)
            RawFrame(baseUtc.AddSeconds(-18), "modbus", "cold-room-a", $"{devicePrefix}-01", "10.20.0.5", "10.20.1.10", 502, "3", "40003", "sensor_fault", "\"ERR\""),
            RawFrame(baseUtc.AddSeconds(-16), "modbus", "cold-room-a", $"{devicePrefix}-01", "10.20.0.5", "10.20.1.10", 502, "3", "40004", "sensor_nan", "null"),
            // 4. MQTT telemetry with embedded email PII in topic (must be PII-redacted before ClickHouse insert)
            Frame(baseUtc.AddSeconds(-14), "mqtt", "zone-b", $"{devicePrefix}-03", "10.20.0.8", "10.20.1.12", 1883, "PUBLISH", "plant/ops/alice@example.org/temp", "temp_c", 22.5),
            // 5. Security-critical OT control events (MUST be sealed in WORM ledger, NEVER written to ot_telemetry_metrics)
            Frame(baseUtc.AddSeconds(-10), "modbus", "cold-room-a", $"{devicePrefix}-01", "10.20.0.99", "10.20.1.10", 502, "6", "40001", "compressor_cmd", 1.0),
            Frame(baseUtc.AddSeconds(-8), "modbus", "cold-room-a", $"{devicePrefix}-01", "10.20.0.99", "10.20.1.10", 502, "16", "40101", "temp_setpoint", -5.0),
            Frame(baseUtc.AddSeconds(-6), "modbus", "cold-room-a", $"{devicePrefix}-01", "10.20.0.5", "10.20.1.10", 502, "2", "10001", "door_open", 1.0, kind: "state"),
            Frame(baseUtc.AddSeconds(-4), "bacnet", "hvac-north", $"{devicePrefix}-02", "10.20.0.99", "10.20.1.11", 47808, "writeProperty", "analog-value,3", "fan_speed", 95.0)
        ];
    }

    public static string Frame(
        DateTimeOffset timestampUtc,
        string protocol,
        string zone,
        string deviceId,
        string srcIp,
        string dstIp,
        int dstPort,
        string functionCode,
        string registerOrTopic,
        string metricName,
        double metricValue,
        string? kind = null)
        => RawFrame(
            timestampUtc,
            protocol,
            zone,
            deviceId,
            srcIp,
            dstIp,
            dstPort,
            functionCode,
            registerOrTopic,
            metricName,
            metricValue.ToString("R", CultureInfo.InvariantCulture),
            kind);

    public static string RawFrame(
        DateTimeOffset timestampUtc,
        string protocol,
        string zone,
        string deviceId,
        string srcIp,
        string dstIp,
        int dstPort,
        string functionCode,
        string registerOrTopic,
        string metricName,
        string rawMetricValueJson,
        string? kind = null)
    {
        string kindPart = string.IsNullOrWhiteSpace(kind) ? string.Empty : $",\"kind\":{JsonSerializer.Serialize(kind)}";
        return $$"""{"ts":{{JsonSerializer.Serialize(timestampUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture))}},"ot_protocol":{{JsonSerializer.Serialize(protocol)}},"facility_zone":{{JsonSerializer.Serialize(zone)}},"device_id":{{JsonSerializer.Serialize(deviceId)}},"src_ip":{{JsonSerializer.Serialize(srcIp)}},"dst_ip":{{JsonSerializer.Serialize(dstIp)}},"dst_port":{{dstPort}},"function_code":{{JsonSerializer.Serialize(functionCode)}},"register_or_topic":{{JsonSerializer.Serialize(registerOrTopic)}},"metric_name":{{JsonSerializer.Serialize(metricName)}},"metric_value":{{rawMetricValueJson}}{{kindPart}}}""";
    }
}
