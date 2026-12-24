// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Text;
using Tum.Log.Core.Models;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Domain.Configuration;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// Suricata EVE JSON decoder packs. Every line in the fixture is synthesised (documentation addresses only), not
/// captured from a sensor.
/// </summary>
public sealed class SuricataEvePackTests
{
    private static readonly string[] PackIds =
    [
        "suricata-eve-alert-info-not-suspicious", "suricata-eve-alert-info-protocol-decode",
        "suricata-eve-alert-info-unknown", "suricata-eve-alert-info-misc", "suricata-eve-alert-high", "suricata-eve-alert-low",
        "suricata-eve-alert", "suricata-eve-dns", "suricata-eve-http", "suricata-eve-tls", "suricata-eve-flow",
    ];

    private static LogDecoderPipeline Pipeline()
    {
        var store = new DecoderPackStore(DecoderPacksOptions.DefaultDirectory, AppContext.BaseDirectory);
        store.Reload();
        return LogDecoderPipeline.CreateDefault(store);
    }

    private static string[] Lines()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "DecoderPacks", "suricata-eve-json.jsonl");
        string[] lines = File.ReadAllLines(path, Encoding.UTF8).Where(l => l.Length > 0).ToArray();
        Assert.Equal(11, lines.Length);
        return lines;
    }

    [Fact]
    public void AllEvePacksLoadCleanly()
    {
        var store = new DecoderPackStore(DecoderPacksOptions.DefaultDirectory, AppContext.BaseDirectory);
        store.Reload();

        Assert.Empty(store.CurrentSnapshot.Errors);
        foreach (string id in PackIds)
        {
            CompiledDecoderPack pack = store.CurrentSnapshot.Packs.Single(p => p.Id == id);
            Assert.Equal("suricata", pack.LogSource.Product);
            Assert.Equal("eve", pack.LogSource.Service);
        }
    }

    [Fact]
    public void HighSeverityAlert_MapsNetworkFieldsAndErrorLevel()
    {
        DecodedLogResult r = Pipeline().Decode(Lines()[0]);

        Assert.Equal("Pack:suricata-eve-alert-high", r.DecoderName);
        Assert.Equal("Error", r.Severity);
        Assert.Equal(LogCategory.SecurityThreat, r.Category);
        Assert.Equal("IDS.ALERT", r.EventName);
        Assert.Equal("203.0.113.77", r.ClientIp);
        Assert.Equal(44312, r.SourcePort);
        Assert.Equal("192.0.2.10", r.DestinationIp);
        Assert.Equal(8080, r.DestinationPort);
        Assert.Equal("TCP", r.Protocol);
        Assert.Equal("allowed", r.Action);
        Assert.Equal("ids", r.LogSourceCategory);
        Assert.Equal("sensor-bkk-01", r.Hostname);
        Assert.Equal("ET EXPLOIT Apache Log4j RCE Attempt", r.Message);
        Assert.Equal("ET EXPLOIT Apache Log4j RCE Attempt", r.ExtractedFields["rule_name"]);
        Assert.Equal("2024897", r.ExtractedFields["signature_id"]);
        Assert.Equal("Attempted Administrator Privilege Gain", r.ExtractedFields["alert_category"]);
        Assert.Equal("1", r.ExtractedFields["alert_severity"]);
        Assert.Equal("1:AAAAAAAAAAAAAAAAAAAAAAAAAAA=", r.ExtractedFields["community_id"]);
        Assert.Equal("app.example.test", r.ExtractedFields["http_host"]);
        Assert.Equal("GET", r.HttpMethod);
        Assert.Equal("/login", r.RequestPath);
        Assert.Equal(200, r.StatusCode);
        Assert.Equal(new DateTimeOffset(2026, 12, 1, 3, 15, 20, TimeSpan.Zero).AddTicks(1234560), r.TimestampUtc);
    }

    [Fact]
    public void MediumAndLowSeverityAlerts_MapToWarningAndInformation()
    {
        string[] lines = Lines();

        DecodedLogResult medium = Pipeline().Decode(lines[1]);
        Assert.Equal("Pack:suricata-eve-alert", medium.DecoderName);
        Assert.Equal("Warning", medium.Severity);
        Assert.Equal("blocked", medium.Action);
        Assert.Equal(22, medium.DestinationPort);

        DecodedLogResult low = Pipeline().Decode(lines[2]);
        Assert.Equal("Pack:suricata-eve-alert-low", low.DecoderName);
        Assert.Equal("Information", low.Severity);
        Assert.Equal(LogCategory.SecurityThreat, low.Category);
        Assert.Equal("files.example.test", low.ExtractedFields["tls_sni"]);
    }

    [Theory]
    [InlineData(3, "not-suspicious")]
    [InlineData(4, "protocol-decode")]
    [InlineData(5, "unknown")]
    public void InformationalCategories_StayInformationWhateverTheRuleSeverity(int lineIndex, string pack)
    {
        // Lines 3 (sev 3, Not Suspicious Traffic), 4 (sev 1, Generic Protocol Command Decode), 5 (sev 2, Unknown Traffic).
        DecodedLogResult r = Pipeline().Decode(Lines()[lineIndex]);

        Assert.Equal("Pack:suricata-eve-alert-info-" + pack, r.DecoderName);
        Assert.Equal("Information", r.Severity);
        Assert.Equal(LogCategory.AuditTrail, r.Category);
        Assert.True(r.ExtractedFields.ContainsKey("alert_severity"));
    }

    [Fact]
    public void DnsQueryAndAnswer_MapQueryName()
    {
        string[] lines = Lines();

        DecodedLogResult q = Pipeline().Decode(lines[6]);
        Assert.Equal("Pack:suricata-eve-dns", q.DecoderName);
        Assert.Equal("Information", q.Severity);
        Assert.Equal(LogCategory.AuditTrail, q.Category);
        Assert.Equal("IDS.DNS", q.EventName);
        Assert.Equal("dns", q.LogSourceCategory);
        Assert.Equal("www.example.test", q.ExtractedFields["dns_query"]);
        Assert.Equal("A", q.ExtractedFields["dns_type"]);
        Assert.Equal("query", q.ExtractedFields["dns_kind"]);
        Assert.Equal(53, q.DestinationPort);
        Assert.Equal("UDP", q.Protocol);
        Assert.Equal("1:BBBBBBBBBBBBBBBBBBBBBBBBBBB=", q.ExtractedFields["community_id"]);

        DecodedLogResult a = Pipeline().Decode(lines[7]);
        Assert.Equal("Pack:suricata-eve-dns", a.DecoderName);
        Assert.Equal("NOERROR", a.ExtractedFields["dns_rcode"]);
        Assert.Equal("203.0.113.80", a.ExtractedFields["dns_answer"]);
    }

    [Fact]
    public void Http_MapsHostUrlAndStatus()
    {
        DecodedLogResult r = Pipeline().Decode(Lines()[8]);

        Assert.Equal("Pack:suricata-eve-http", r.DecoderName);
        Assert.Equal("IDS.HTTP", r.EventName);
        Assert.Equal("GET", r.HttpMethod);
        Assert.Equal("/index.html?a=1", r.RequestPath);
        Assert.Equal(404, r.StatusCode);
        Assert.Equal("www.example.test", r.ExtractedFields["http_host"]);
        Assert.Equal("Mozilla/5.0", r.ExtractedFields["user_agent"]);
        Assert.Equal("80", r.DestinationPort.ToString());
    }

    [Fact]
    public void Tls_MapsSniVersionAndFingerprintsAsMetadata()
    {
        DecodedLogResult r = Pipeline().Decode(Lines()[9]);

        Assert.Equal("Pack:suricata-eve-tls", r.DecoderName);
        Assert.Equal("IDS.TLS", r.EventName);
        Assert.Equal("www.example.test", r.ExtractedFields["tls_sni"]);
        Assert.Equal("TLS 1.3", r.ExtractedFields["tls_version"]);
        Assert.Equal("CN=www.example.test", r.ExtractedFields["tls_subject"]);
        Assert.Equal("e7d705a3286e19ea42f587b344ee6865", r.ExtractedFields["ja3"]);
        Assert.Equal("eb1d94daa7e0344597e756a1fb6e7054", r.ExtractedFields["ja3s"]);
        Assert.Equal("t13d1516h2_8daaf6152771_b186095e22b6", r.ExtractedFields["ja4"]);
        Assert.Equal(443, r.DestinationPort);
    }

    [Fact]
    public void Flow_MapsBytesAndPackets()
    {
        DecodedLogResult r = Pipeline().Decode(Lines()[10]);

        Assert.Equal("Pack:suricata-eve-flow", r.DecoderName);
        Assert.Equal("IDS.FLOW", r.EventName);
        Assert.Equal("network_connection", r.LogSourceCategory);
        Assert.Equal("2048", r.ExtractedFields["bytes_sent"]);
        Assert.Equal("16384", r.ExtractedFields["BytesReceived"]);
        Assert.Equal("14", r.ExtractedFields["packets_sent"]);
        Assert.Equal("12", r.ExtractedFields["packets_received"]);
        Assert.Equal("closed", r.ExtractedFields["flow_state"]);
        Assert.Equal("1:DDDDDDDDDDDDDDDDDDDDDDDDDDD=", r.ExtractedFields["community_id"]);
    }

    [Fact]
    public void EveFixtureTimestamps_AreParsed()
    {
        foreach (string line in Lines())
        {
            DecodedLogResult r = Pipeline().Decode(line);
            Assert.StartsWith("Pack:suricata-eve-", r.DecoderName);
            Assert.NotNull(r.TimestampUtc);
            Assert.Equal(2026, r.TimestampUtc!.Value.Year);
        }
    }

    // ---- negative and boundary ----

    [Theory]
    [InlineData("{\"event_type\":\"login\",\"timestamp\":\"2026-12-01T10:00:00Z\",\"src_ip\":\"192.0.2.1\",\"user\":\"alice\"}")]
    [InlineData("{\"timestamp\":\"2026-12-01T10:00:00Z\",\"src_ip\":\"192.0.2.1\",\"dest_ip\":\"198.51.100.1\",\"message\":\"no event type\"}")]
    [InlineData("{\"event_type\":\"stats\",\"timestamp\":\"2026-12-01T10:00:00.000001+0700\",\"stats\":{\"uptime\":120}}")]
    [InlineData("{\"category\":\"Unknown Traffic\",\"severity\":1}")]
    [InlineData("{\"category\":\"Unknown Traffic\",\"kind\":\"asset\",\"severity\":1}")]
    [InlineData("{\"event_type\":\"alert\",\"timestamp\":\"2026-12-01T10:00:00.000001+0700\",\"src_ip\":\"192.0.2.1\"")]
    [InlineData("{\"event_type\":\"dns\",")]
    [InlineData("event_type alert flow dns http tls")]
    public void NonEveOrMalformedLines_AreNotDecodedByAnEvePack(string line)
    {
        DecodedLogResult r = Pipeline().Decode(line);

        Assert.DoesNotContain("suricata-eve", r.DecoderName ?? string.Empty, StringComparison.Ordinal);
    }

    [Fact]
    public void AlertWithoutSeverity_FallsBackToTheWarningPack()
    {
        DecodedLogResult r = Pipeline().Decode("{\"timestamp\":\"2026-12-01T10:00:00.000001+0700\",\"event_type\":\"alert\",\"src_ip\":\"192.0.2.1\",\"dest_ip\":\"198.51.100.1\",\"proto\":\"TCP\",\"alert\":{\"signature_id\":1,\"signature\":\"X\"}}");

        Assert.Equal("Pack:suricata-eve-alert", r.DecoderName);
        Assert.Equal("Warning", r.Severity);
        Assert.Equal("192.0.2.1", r.ClientIp);
    }

    [Fact]
    public void AlertSeverityFour_UsesTheWarningPackNotLow()
    {
        DecodedLogResult r = Pipeline().Decode("{\"timestamp\":\"2026-12-01T10:00:00.000001+0700\",\"event_type\":\"alert\",\"src_ip\":\"192.0.2.1\",\"alert\":{\"signature_id\":1,\"signature\":\"X\",\"category\":\"Misc Attack\",\"severity\":4}}");

        Assert.Equal("Pack:suricata-eve-alert", r.DecoderName);
        Assert.Equal("Warning", r.Severity);
    }

    [Fact]
    public void AlertWithoutAddressesOrTimestamp_StillDecodes()
    {
        DecodedLogResult r = Pipeline().Decode("{\"event_type\":\"alert\",\"alert\":{\"signature_id\":9,\"signature\":\"Y\",\"category\":\"Trojan\",\"severity\":1}}");

        Assert.Equal("Pack:suricata-eve-alert-high", r.DecoderName);
        Assert.Null(r.ClientIp);
        Assert.Null(r.DestinationIp);
        Assert.Equal("Error", r.Severity);
    }

    [Fact]
    public void TlsWithoutSni_DecodesWithoutSniAttribute()
    {
        // TLS 1.3 with Encrypted Client Hello: no readable SNI.
        DecodedLogResult r = Pipeline().Decode("{\"timestamp\":\"2026-12-01T10:00:00.000001+0700\",\"event_type\":\"tls\",\"src_ip\":\"192.0.2.1\",\"dest_ip\":\"198.51.100.1\",\"tls\":{\"version\":\"TLS 1.3\"}}");

        Assert.Equal("Pack:suricata-eve-tls", r.DecoderName);
        Assert.False(r.ExtractedFields.ContainsKey("tls_sni"));
        Assert.Equal("TLS 1.3", r.ExtractedFields["tls_version"]);
    }
}
