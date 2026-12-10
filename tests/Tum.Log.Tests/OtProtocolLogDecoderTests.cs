// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Alerts;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>OT collector records: classification, honest nulls, and samples kept off the ledger.</summary>
public sealed class OtProtocolLogDecoderTests
{
    private static string Record(string protocol, string function, string target, string metric, string value, string extra = "")
        => $$"""{"ts":"2026-12-02T10:00:00.120Z","ot_protocol":"{{protocol}}","facility_zone":"cold-room-a","device_id":"plc-07","src_ip":"10.20.0.5","dst_ip":"10.20.1.7","dst_port":502,"function_code":"{{function}}","register_or_topic":"{{target}}","metric_name":"{{metric}}","metric_value":{{value}}{{extra}}}""";

    /// <summary>A decoded sample stamped now, for store tests (the store refuses samples older than its 90-day TTL).</summary>
    private static TumLogEntry Fresh(string raw)
    {
        var entry = Decode(raw);
        entry.TimestampUtc = DateTimeOffset.UtcNow;
        return entry;
    }

    private static TumLogEntry Decode(string raw)
    {
        Assert.True(new OtProtocolLogDecoder().TryDecode(raw, out var result));
        return result!.ToTumLogEntry();
    }

    [Theory]
    [InlineData("modbus", "3", "40001", "temp_c", OtEventNames.TelemetrySample)]
    [InlineData("modbus", "6", "40001", "temp_c", OtEventNames.CommandWrite)]
    [InlineData("modbus", "16", "40101", "temp_setpoint", OtEventNames.SetpointChange)]
    [InlineData("modbus", "90", "40001", "temp_c", OtEventNames.CommandWrite)]          // unknown function: treated as a write
    [InlineData("bacnet", "readProperty", "analog-input,1", "temp_c", OtEventNames.TelemetrySample)]
    [InlineData("bacnet", "writeProperty", "analog-value,3", "fan_speed", OtEventNames.CommandWrite)]
    [InlineData("mqtt", "PUBLISH", "site/a/ahu1/temp", "temp_c", OtEventNames.TelemetrySample)]
    [InlineData("mqtt", "PUBLISH", "site/a/ahu1/setpoint", "temp_c", OtEventNames.SetpointChange)]
    public void Functions_Map_To_Ot_Events(string protocol, string function, string target, string metric, string expected)
    {
        var entry = Decode(Record(protocol, function, target, metric, "4.2"));

        Assert.Equal(expected, entry.EventName);
        Assert.Equal("plc-07", entry.Attributes![OtFields.DeviceId]);
        Assert.Equal("cold-room-a", entry.Attributes[OtFields.FacilityZone]);
        Assert.Equal("502", entry.Attributes[TumLogAttributes.DestinationPort]);
        Assert.Equal("10.20.0.5", entry.ClientIp);
        Assert.Equal(new DateTimeOffset(2026, 12, 2, 10, 0, 0, 120, TimeSpan.Zero), entry.TimestampUtc);
        bool sample = expected == OtEventNames.TelemetrySample;
        Assert.Equal(sample ? LogCategory.SystemDiagnostic : LogCategory.AuditTrail, entry.Category);
    }

    [Theory]
    [InlineData("\"ERR\"")]
    [InlineData("\"NaN\"")]
    [InlineData("\"Infinity\"")]
    [InlineData("1e999")]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("false")]   // a boolean is not a reading: never 0
    [InlineData("true")]
    public void An_Unreadable_Value_Is_Left_Out_Never_Zero(string value)
    {
        var entry = Decode(Record("modbus", "3", "40001", "temp_c", value));

        Assert.False(entry.Attributes!.ContainsKey(OtFields.MetricValue));
        Assert.Equal("unreadable", entry.Attributes[OtFields.MetricQuality]);
        Assert.Contains("temp_c=null", entry.PayloadSanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void An_Absent_Value_Is_Unreadable_And_A_Real_Zero_Stays_Zero()
    {
        string absent = Record("modbus", "3", "40001", "temp_c", "1").Replace(",\"metric_value\":1", string.Empty, StringComparison.Ordinal);
        var missing = Decode(absent);
        Assert.False(missing.Attributes!.ContainsKey(OtFields.MetricValue));
        Assert.Equal("unreadable", missing.Attributes[OtFields.MetricQuality]);

        var zero = Decode(Record("modbus", "3", "40001", "temp_c", "0"));
        Assert.Equal("0", zero.Attributes![OtFields.MetricValue]);
        Assert.False(zero.Attributes.ContainsKey(OtFields.MetricQuality));
    }

    [Fact]
    public void A_Door_Becomes_A_State_Event_Only_When_The_Collector_Reports_A_Transition()
    {
        Assert.Equal(OtEventNames.DoorState, Decode(Record("modbus", "2", "10001", "door_open", "1", ",\"kind\":\"state\"")).EventName);
        Assert.Equal(OtEventNames.TelemetrySample, Decode(Record("modbus", "2", "10001", "door_open", "1")).EventName);   // a poll
    }

    [Theory]
    [InlineData("""{"ot_protocol":"profinet","device_id":"x"}""")]
    [InlineData("""{"ot_protocol":"modbus","function_code":"3"}""")]
    [InlineData("""{"ot_protocol":"modbus",""")]
    [InlineData("ot_protocol=modbus device_id=x")]
    public void Unknown_Or_Broken_Records_Are_Not_Decoded(string raw)
        => Assert.False(new OtProtocolLogDecoder().TryDecode(raw, out _));

    [Fact]
    public void A_Time_Without_An_Offset_Is_Not_Guessed()
    {
        string raw = Record("modbus", "3", "40001", "temp_c", "1").Replace("2026-12-02T10:00:00.120Z", "2026-12-02T10:00:00", StringComparison.Ordinal);
        Assert.True(new OtProtocolLogDecoder().TryDecode(raw, out var result));
        Assert.Null(result!.TimestampUtc);
    }

    [Fact]
    public void The_Default_Pipeline_Routes_Ot_Records_To_This_Decoder()
        => Assert.Equal(nameof(OtProtocolLogDecoder), LogDecoderPipeline.CreateDefault().Decode(Record("mqtt", "PUBLISH", "a/b", "rh", "40")).DecoderName);

    [Fact]
    public void Ot_Writes_Are_Never_Sampled_Even_At_Information_Severity()
    {
        var governor = new SmartSamplingGovernor();
        Assert.True(governor.Evaluate(new TumLogEntry { EventName = OtEventNames.CommandWrite, Severity = "Information", Category = LogCategory.SystemDiagnostic }).IsCriticalSecurity);
        Assert.False(governor.Evaluate(new TumLogEntry { EventName = OtEventNames.TelemetrySample, Severity = "Information", Category = LogCategory.SystemDiagnostic }).IsCriticalSecurity);
    }

    // ---- storage separation ----

    private sealed class FakeOtStore : IOtTelemetryStore
    {
        public bool IsEnabled { get; init; } = true;
        public bool Full { get; init; }
        public List<TumLogEntry> Samples { get; } = new();
        public long DroppedSamples { get; private set; }

        public bool TryAppend(TumLogEntry sample)
        {
            if (Full)
            {
                DroppedSamples++;
                return false;
            }

            Samples.Add(sample);
            return true;
        }
    }

    private static async Task WithPipeline(IOtTelemetryStore store, Func<EventIngestionPipeline, string, Task> body,
        Tum.Siem.Application.Ports.Operations.ILogSourceActivityTracker? sources = null)
    {
        string dir = Path.Combine(Path.GetTempPath(), "ot_split_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var tumOptions = new TumLogOptions { StorageDirectory = dir };
            var storage = new TamperProofLogChain(tumOptions);
            var pii = new TumPiiSanitizer(tumOptions);
            var engine = new TumLogEngine(pii, new TumThreatDetector(tumOptions), new OutboundLeakDetector(pii, tumOptions), storage,
                new LogSinkDispatcher(tumOptions, storage), new EndpointRegistry(), tumOptions);
            var sigma = new SigmaRuleEngine();
            var pipeline = new EventIngestionPipeline(engine, sigma, new DynamicRiskEngine(), new ThreatAnalyticsEngine(storage, sigma, null, tumOptions),
                new AlertDispatcher(Array.Empty<AlertChannelConfig>()), Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<EventIngestionPipeline>.Instance, otTelemetry: store, piiSanitizer: pii, sourceTracker: sources);
            await body(pipeline, dir);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch (IOException) { }
        }
    }

    private static string LedgerText(string dir)
        => string.Concat(Directory.GetFiles(dir, "*.jsonl", SearchOption.AllDirectories).Select(f =>
        {
            using var s = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return new StreamReader(s).ReadToEnd();
        }));

    [Fact]
    public async Task Samples_Go_To_The_Ot_Store_And_Writes_Are_Sealed_In_The_Ledger()
    {
        var store = new FakeOtStore();
        await WithPipeline(store, async (pipeline, dir) =>
        {
            var sample = Decode(Record("modbus", "3", "40001", "temp_c", "4.2"));
            var write = Decode(Record("modbus", "6", "40101", "temp_setpoint", "-18"));

            var sampled = await pipeline.IngestAsync(sample);
            var sealedWrite = await pipeline.IngestAsync(write);

            Assert.Equal("Telemetry", sampled.SeverityBand);
            Assert.Empty(sampled.TamperProofHash);
            Assert.Equal(sample.LogId, Assert.Single(store.Samples).LogId);
            Assert.NotEmpty(sealedWrite.TamperProofHash);

            string ledger = LedgerText(dir);
            Assert.Contains(write.LogId, ledger, StringComparison.Ordinal);
            Assert.DoesNotContain(sample.LogId, ledger, StringComparison.Ordinal);
        });
    }

    private static readonly string[] ExpectedTelemetryBands = ["Telemetry", "Telemetry"];

    [Fact]
    public async Task A_Batch_Keeps_Its_Order_With_Samples_Routed_Out()
    {
        var store = new FakeOtStore();
        await WithPipeline(store, async (pipeline, _) =>
        {
            var batch = new[]
            {
                Decode(Record("modbus", "3", "40001", "temp_c", "4.2")),
                Decode(Record("modbus", "6", "40101", "temp_setpoint", "-18")),
                Decode(Record("mqtt", "PUBLISH", "a/rh", "rh", "40"))
            };

            var results = await pipeline.IngestBatchAsync(batch);

            Assert.Equal(batch.Select(e => e.LogId), results.Select(r => r.Response!.LogId));
            Assert.Equal(ExpectedTelemetryBands, new[] { results[0].Response!.SeverityBand, results[2].Response!.SeverityBand });
            Assert.NotEmpty(results[1].Response!.TamperProofHash);
            Assert.Equal(2, store.Samples.Count);
        });
    }

    [Fact]
    public async Task Without_An_Ot_Store_Samples_Are_Sealed_And_A_Full_Store_Says_It_Dropped()
    {
        await WithPipeline(new FakeOtStore { IsEnabled = false }, async (pipeline, _) =>
            Assert.NotEmpty((await pipeline.IngestAsync(Decode(Record("modbus", "3", "40001", "temp_c", "4.2")))).TamperProofHash));

        // A caller-supplied sample name on structured ingest proves nothing: it is sealed like any event.
        var forged = new FakeOtStore();
        await WithPipeline(forged, async (pipeline, dir) =>
        {
            var entry = new TumLogEntry { EventName = OtEventNames.TelemetrySample, PayloadSanitized = "not from the collector" };
            Assert.NotEmpty((await pipeline.IngestAsync(entry)).TamperProofHash);
            Assert.Empty(forged.Samples);
            Assert.Contains(entry.LogId, LedgerText(dir), StringComparison.Ordinal);
        });

        var full = new FakeOtStore { Full = true };
        await WithPipeline(full, async (pipeline, _) =>
        {
            var response = await pipeline.IngestAsync(Decode(Record("modbus", "3", "40001", "temp_c", "4.2")));
            Assert.Equal("TelemetryDropped", response.SeverityBand);
            Assert.True(response.SampledOut);
            Assert.Equal(1, full.DroppedSamples);
        });
    }

    [Theory]
    [InlineData(false, 1)]
    [InlineData(true, 0)]
    public async Task A_Routed_Sample_Counts_As_Source_Activity_Only_When_Stored(bool full, int expectedSources)
    {
        var sources = new Tum.Siem.Infrastructure.Operations.LogSourceActivityTracker();
        await WithPipeline(new FakeOtStore { Full = full }, async (pipeline, _) =>
        {
            var sample = Decode(Record("modbus", "3", "40001", "temp_c", "4.2"));
            sample.ClientIp = "10.20.0.5";
            await pipeline.IngestAsync(sample);
        }, sources);

        Assert.Equal(expectedSources, sources.GetObservedSources().Count);
    }

    [Fact]
    public async Task Sample_Text_Is_Pii_Masked_Before_It_Is_Queued()
    {
        var store = new FakeOtStore();
        await WithPipeline(store, async (pipeline, _) =>
        {
            await pipeline.IngestAsync(Decode(Record("mqtt", "PUBLISH", "users/alice@example.com/temp", "temp_c", "21.5")));

            var queued = Assert.Single(store.Samples);
            Assert.DoesNotContain("alice@example.com", queued.Attributes![OtFields.RegisterOrTopic], StringComparison.Ordinal);
            Assert.Equal("21.5", queued.Attributes[OtFields.MetricValue]);
        });
    }

    [Fact]
    public void The_Ot_Table_Is_Partitioned_Daily_With_A_90_Day_Ttl_And_Compression_Codecs()
    {
        string sql = ClickHouseOtTelemetryStore.SchemaSql("tum_siem");
        foreach (string part in new[] { "tum_siem.ot_telemetry_metrics", "ENGINE = MergeTree", "PARTITION BY toDate(timestamp)", "INTERVAL 90 DAY", "CODEC(Delta, ZSTD)", "metric_value Nullable(Float64)", "non_replicated_deduplication_window" })
        {
            Assert.Contains(part, sql, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Flush_Writes_Json_Rows_With_Null_For_Unreadable_And_Keeps_Them_When_ClickHouse_Fails()
    {
        var posted = new List<(string Url, string Body)>();
        var status = HttpStatusCode.InternalServerError;
        var handler = new Handler(async req =>
        {
            posted.Add((req.RequestUri!.ToString(), await req.Content!.ReadAsStringAsync()));
            return new HttpResponseMessage(status);
        });
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { EndpointUri = "http://127.0.0.1:8123", Database = "tum_siem", IsEnabled = true, CustomHttpMessageHandler = handler });
        var store = new ClickHouseOtTelemetryStore(adapter, NullLogger<ClickHouseOtTelemetryStore>.Instance);
        Assert.True(store.TryAppend(Fresh(Record("modbus", "3", "40001", "temp_c", "4.2"))));
        Assert.True(store.TryAppend(Fresh(Record("modbus", "3", "40002", "rh", "\"ERR\""))));

        var pending = new List<TumLogEntry>();
        await store.FlushOnceAsync(pending, CancellationToken.None);
        Assert.Equal(2, pending.Count);   // kept for the retry
        Assert.True(store.TryAppend(Fresh(Record("modbus", "3", "40003", "late", "1"))));   // arrives between attempts

        status = HttpStatusCode.OK;
        await store.FlushOnceAsync(pending, CancellationToken.None);
        Assert.Empty(pending);

        // The retry is the failed batch, unchanged, with the same token; the late sample follows in its own batch.
        Assert.Equal(3, posted.Count);
        Assert.Equal(posted[0], posted[1]);
        Assert.Contains("insert_deduplication_token=", posted[1].Url, StringComparison.Ordinal);
        Assert.Contains("\"late\"", posted[2].Body, StringComparison.Ordinal);
        Assert.NotEqual(posted[1].Url, posted[2].Url);

        var (url, body) = posted[1];
        Assert.Contains("INSERT INTO tum_siem.ot_telemetry_metrics FORMAT JSONEachRow", Uri.UnescapeDataString(url), StringComparison.Ordinal);
        string[] rows = body.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, rows.Length);
        Assert.Contains("\"metric_value\":4.2", rows[0], StringComparison.Ordinal);
        Assert.Contains("\"metric_value\":null", rows[1], StringComparison.Ordinal);
        Assert.Contains("\"dst_port\":502", rows[0], StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Permanently_Rejected_Batch_Is_Dropped_And_Newer_Samples_Still_Flow()
    {
        var posted = new List<string>();
        bool reject = true;
        var handler = new Handler(async req =>
        {
            posted.Add(await req.Content!.ReadAsStringAsync());
            if (!reject)
            {
                return new HttpResponseMessage(HttpStatusCode.OK);
            }

            var response = new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = new StringContent("Code: 252. DB::Exception: Too many partitions for single INSERT block") };
            return response;
        });
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { EndpointUri = "http://127.0.0.1:8123", Database = "tum_siem", IsEnabled = true, CustomHttpMessageHandler = handler });
        var store = new ClickHouseOtTelemetryStore(adapter, NullLogger<ClickHouseOtTelemetryStore>.Instance);
        Assert.True(store.TryAppend(Fresh(Record("modbus", "3", "40001", "temp_c", "1"))));

        var pending = new List<TumLogEntry>();
        await store.FlushOnceAsync(pending, CancellationToken.None);
        Assert.Empty(pending);                     // not retried forever
        Assert.Equal(1, store.DroppedSamples);

        reject = false;
        Assert.True(store.TryAppend(Fresh(Record("modbus", "3", "40002", "rh", "2"))));
        await store.FlushOnceAsync(pending, CancellationToken.None);
        Assert.Contains("\"rh\"", posted[^1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Too_Many_Parts_Is_Transient_And_The_Batch_Is_Kept()
    {
        var handler = new Handler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError)
        {
            Content = new StringContent("Code: 252. DB::Exception: Too many parts (300 with average size of 1.00 MiB) in table. Merges are processing significantly slower than inserts")
        }));
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { EndpointUri = "http://127.0.0.1:8123", Database = "tum_siem", IsEnabled = true, CustomHttpMessageHandler = handler });
        var store = new ClickHouseOtTelemetryStore(adapter, NullLogger<ClickHouseOtTelemetryStore>.Instance);
        Assert.True(store.TryAppend(Fresh(Record("modbus", "3", "40001", "temp_c", "1"))));

        var pending = new List<TumLogEntry>();
        await store.FlushOnceAsync(pending, CancellationToken.None);

        Assert.Single(pending);                    // kept: ClickHouse recovers once merges catch up
        Assert.Equal(0, store.DroppedSamples);
    }

    [Fact]
    public void Samples_Outside_The_Table_Range_Are_Refused_At_The_Door()
    {
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { EndpointUri = "http://127.0.0.1:8123", Database = "tum_siem", IsEnabled = true });
        var store = new ClickHouseOtTelemetryStore(adapter, NullLogger<ClickHouseOtTelemetryStore>.Instance);

        Assert.False(store.TryAppend(new TumLogEntry { TimestampUtc = DateTimeOffset.UtcNow.AddDays(-200) }));
        Assert.False(store.TryAppend(new TumLogEntry { TimestampUtc = DateTimeOffset.UtcNow.AddDays(30) }));
        Assert.True(store.TryAppend(new TumLogEntry { TimestampUtc = DateTimeOffset.UtcNow }));
        Assert.Equal(2, store.DroppedSamples);
    }

    [Fact]
    public async Task Without_Auto_Create_The_Store_Runs_No_Ddl()
    {
        var posted = new List<string>();
        var handler = new Handler(async req =>
        {
            posted.Add(Uri.UnescapeDataString(req.RequestUri!.ToString()) + " " + await req.Content!.ReadAsStringAsync());
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { EndpointUri = "http://127.0.0.1:8123", Database = "tum_siem", IsEnabled = true, AutoCreateSchema = false, CustomHttpMessageHandler = handler });
        var store = new ClickHouseOtTelemetryStore(adapter, NullLogger<ClickHouseOtTelemetryStore>.Instance);
        Assert.True(store.TryAppend(Fresh(Record("modbus", "3", "40001", "temp_c", "1"))));

        using var cts = new CancellationTokenSource();
        await store.StartAsync(cts.Token);
        for (int i = 0; i < 50 && posted.Count == 0; i++)
        {
            await Task.Delay(20);
        }

        await store.StopAsync(CancellationToken.None);
        Assert.NotEmpty(posted);
        Assert.All(posted, p => Assert.DoesNotContain("CREATE TABLE", p, StringComparison.Ordinal));
        Assert.All(posted, p => Assert.DoesNotContain("ALTER TABLE", p, StringComparison.Ordinal));
        Assert.Contains(posted, p => p.Contains("INSERT INTO tum_siem.ot_telemetry_metrics", StringComparison.Ordinal));
    }

    private sealed class Handler(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request);
    }
}
