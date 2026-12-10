// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Tenancy;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Alerts;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;
using Tum.Trust.Security.Tests.Harnesses;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Live ClickHouse + WORM ledger proof for the OT collector ingestion &amp; telemetry-split pipeline using
/// simulated PLC traffic (Modbus/TCP, BACnet/IP, MQTT) from <see cref="SimulatedPlcTrafficHarness"/>.
/// Runs in CI job "ClickHouse Integration" when <c>TUM_TEST_CLICKHOUSE_ENDPOINT</c> is set; otherwise returns immediately.
/// Every run creates an isolated throwaway ClickHouse database and drops it in <see cref="DisposeAsync"/>.
/// </summary>
[Trait("Category", "ClickHouseIntegration")]
public sealed class OtCollectorClickHouseLiveTests : IAsyncLifetime
{
    private static readonly string? Endpoint = Environment.GetEnvironmentVariable("TUM_TEST_CLICKHOUSE_ENDPOINT");
    private readonly string _database = "tum_ot_it_" + Guid.NewGuid().ToString("N")[..10];
    private readonly string _ledgerDir = Path.Combine(Path.GetTempPath(), "ot_ch_it_" + Guid.NewGuid().ToString("N"));
    private ClickHouseSinkAdapter? _adapter;
    private static bool Enabled => !string.IsNullOrWhiteSpace(Endpoint);

    private sealed class ScopeTenantContext : ITenantContext
    {
        public string TenantId => TenantScope.Current ?? TenantIds.Default;
    }

    public async Task InitializeAsync()
    {
        if (!Enabled) return;
        Directory.CreateDirectory(_ledgerDir);
        _adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            EndpointUri = Endpoint!,
            Database = _database,
            TableName = "tum_events",
            AutoCreateSchema = true
        });
        await _adapter.InitializeAsync();
    }

    public async Task DisposeAsync()
    {
        if (!Enabled) return;
        using var http = new HttpClient();
        await http.PostAsync(Endpoint!.TrimEnd('/') + "/", new StringContent($"DROP DATABASE IF EXISTS {_database}", Encoding.UTF8, "text/plain"));
        _adapter?.Dispose();
        try { Directory.Delete(_ledgerDir, recursive: true); } catch { }
    }

    private static async Task<string> QueryClickHouseAsync(string sql)
    {
        using var http = new HttpClient();
        var resp = await http.PostAsync(Endpoint!.TrimEnd('/') + "/", new StringContent(sql, Encoding.UTF8, "text/plain"));
        string body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode, $"ClickHouse query failed ({resp.StatusCode}): {sql}\n{body}");
        return body;
    }

    private static string ReadAllLedgerText(string dir)
        => string.Concat(Directory.GetFiles(dir, "*.jsonl", SearchOption.AllDirectories).Select(f =>
        {
            using var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return new StreamReader(fs).ReadToEnd();
        }));

    [Fact]
    public async Task Simulated_Plc_Traffic_Splits_Samples_To_Live_ClickHouse_And_Seals_Control_Events_In_Worm_Ledger()
    {
        if (!Enabled) return;

        var tenantContext = new ScopeTenantContext();
        var otStore = new ClickHouseOtTelemetryStore(_adapter!, NullLogger<ClickHouseOtTelemetryStore>.Instance, tenantContext);
        await _adapter!.ExecuteAsync(ClickHouseOtTelemetryStore.SchemaSql(_database));

        var tumOptions = new TumLogOptions { StorageDirectory = _ledgerDir };
        var storage = new TamperProofLogChain(tumOptions);
        var pii = new TumPiiSanitizer(tumOptions);
        var engine = new TumLogEngine(pii, new TumThreatDetector(tumOptions), new OutboundLeakDetector(pii, tumOptions),
            storage, new LogSinkDispatcher(tumOptions, storage), new EndpointRegistry(), tumOptions);
        var sigma = new SigmaRuleEngine();
        var pipeline = new EventIngestionPipeline(engine, sigma, new DynamicRiskEngine(), new ThreatAnalyticsEngine(storage, sigma, null, tumOptions),
            new AlertDispatcher(Array.Empty<AlertChannelConfig>()), Options.Create(new SiemServerOptions { StorageDirectory = _ledgerDir }),
            NullLogger<EventIngestionPipeline>.Instance, otTelemetry: otStore, piiSanitizer: pii);

        var decoder = LogDecoderPipeline.CreateDefault();
        var frames = SimulatedPlcTrafficHarness.GenerateMixedPlantTraffic(DateTimeOffset.UtcNow, "plc");

        var sampleLogIds = new List<string>();
        var controlLogIds = new List<string>();

        foreach (string raw in frames)
        {
            var decoded = decoder.Decode(raw);
            Assert.Equal(nameof(OtProtocolLogDecoder), decoded.DecoderName);
            var entry = decoded.ToTumLogEntry();
            var res = await pipeline.IngestAsync(entry);
            if (entry.EventName == OtEventNames.TelemetrySample)
            {
                Assert.Equal("Telemetry", res.SeverityBand);
                Assert.Empty(res.TamperProofHash);
                sampleLogIds.Add(entry.LogId);
            }
            else
            {
                Assert.NotEmpty(res.TamperProofHash);
                controlLogIds.Add(entry.LogId);
            }
        }

        Assert.Equal(6, sampleLogIds.Count);
        Assert.Equal(4, controlLogIds.Count);

        // Flush OT telemetry batches to live ClickHouse
        var pending = new List<TumLogEntry>();
        await otStore.FlushOnceAsync(pending, CancellationToken.None);
        Assert.Empty(pending);

        // 1. Verify exact sample count & NULL handling on live ClickHouse (unreadable -> SQL NULL, real 0.0 -> numeric 0)
        string jsonRows = await QueryClickHouseAsync(
            $"SELECT device_id, protocol, metric_name, metric_value, isNull(metric_value) AS is_null, register_or_topic, log_id FROM {_database}.ot_telemetry_metrics ORDER BY device_id, metric_name FORMAT JSONEachRow");
        var rows = jsonRows
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => JsonDocument.Parse(line).RootElement.Clone())
            .ToList();

        Assert.Equal(6, rows.Count);
        Assert.Equal(2, rows.Count(r => r.GetProperty("is_null").GetInt32() == 1));
        var zeroRow = Assert.Single(rows, r => r.GetProperty("metric_name").GetString() == "valve_pct");
        Assert.Equal(0, zeroRow.GetProperty("is_null").GetInt32());
        Assert.Equal(0.0, zeroRow.GetProperty("metric_value").GetDouble(), 3);

        // 2. PII in MQTT topic was redacted before ClickHouse insert
        var mqttRow = Assert.Single(rows, r => r.GetProperty("protocol").GetString() == "mqtt");
        Assert.DoesNotContain("alice@example.org", mqttRow.GetProperty("register_or_topic").GetString()!, StringComparison.Ordinal);

        // 3. Control events (writes, setpoints, door states) are sealed in WORM ledger with intact Merkle chain and absent from ot_telemetry_metrics
        Assert.True(await storage.VerifyChainIntegrityAsync());
        string ledgerText = ReadAllLedgerText(_ledgerDir);
        foreach (string cid in controlLogIds)
        {
            Assert.Contains(cid, ledgerText, StringComparison.Ordinal);
            Assert.DoesNotContain(rows, r => r.GetProperty("log_id").GetString() == cid);
        }

        foreach (string sid in sampleLogIds)
        {
            Assert.DoesNotContain(sid, ledgerText, StringComparison.Ordinal);
        }

        // 4. Retry deduplication: re-inserting identical batch with same deduplication token does not double-count rows on live ClickHouse
        var retrySample = decoder.Decode(SimulatedPlcTrafficHarness.Frame(
            DateTimeOffset.UtcNow.AddSeconds(-2), "modbus", "cold-room-a", "plc-dedup", "10.20.0.5", "10.20.1.10", 502, "3", "40050", "pressure_bar", 3.14)).ToTumLogEntry();
        string formatted = ClickHouseOtTelemetryStore.FormatRows([retrySample]);
        string dedupToken = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(formatted)));
        await _adapter.InsertJsonEachRowAsync(ClickHouseOtTelemetryStore.TableName, formatted, deduplicationToken: dedupToken);
        await _adapter.InsertJsonEachRowAsync(ClickHouseOtTelemetryStore.TableName, formatted, deduplicationToken: dedupToken);

        string dedupCount = (await QueryClickHouseAsync($"SELECT count() FROM {_database}.ot_telemetry_metrics WHERE device_id = 'plc-dedup'")).Trim();
        Assert.Equal("1", dedupCount);

        // 5. Boundary: expired TTL (-200d) and future-skewed (+30d) samples are rejected before queuing
        Assert.False(otStore.TryAppend(new TumLogEntry { TimestampUtc = DateTimeOffset.UtcNow.AddDays(-200) }));
        Assert.False(otStore.TryAppend(new TumLogEntry { TimestampUtc = DateTimeOffset.UtcNow.AddDays(30) }));
        Assert.Equal(2, otStore.DroppedSamples);

        // 6. Multi-tenant isolation on live ClickHouse: tenant 'acme' writes to ot_telemetry_metrics_t_acme only
        using (TenantScope.Use("acme"))
        {
            var tenantSample = decoder.Decode(SimulatedPlcTrafficHarness.Frame(
                DateTimeOffset.UtcNow.AddSeconds(-1), "modbus", "acme-plant", "acme-plc-01", "10.30.0.5", "10.30.1.10", 502, "3", "40001", "temp_c", 77.5)).ToTumLogEntry();
            Assert.True(otStore.TryAppend(tenantSample));
        }

        await otStore.FlushOnceAsync(pending, CancellationToken.None);
        Assert.Empty(pending);

        string acmeCount = (await QueryClickHouseAsync($"SELECT count() FROM {_database}.ot_telemetry_metrics_t_acme WHERE device_id = 'acme-plc-01'")).Trim();
        string defaultLeak = (await QueryClickHouseAsync($"SELECT count() FROM {_database}.ot_telemetry_metrics WHERE device_id = 'acme-plc-01'")).Trim();
        Assert.Equal("1", acmeCount);
        Assert.Equal("0", defaultLeak);
    }
}
