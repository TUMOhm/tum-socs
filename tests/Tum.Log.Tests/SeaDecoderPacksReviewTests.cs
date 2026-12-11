// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using Tum.Log.Core.Models;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Domain.Configuration;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>Regression samples for review findings on the built-in vendor packs (synthetic data only).</summary>
public sealed class SeaDecoderPacksReviewTests
{
    private static LogDecoderPipeline Pipeline()
    {
        var store = new DecoderPackStore(DecoderPacksOptions.DefaultDirectory, AppContext.BaseDirectory);
        store.Reload();
        return LogDecoderPipeline.CreateDefault(store);
    }

    [Fact]
    public void Defender_Microsoft365DefenderServiceSource_UsesDefenderPack()
    {
        const string alert = "{\"id\":\"da63848000000000002\",\"serviceSource\":\"microsoft365Defender\",\"detectionSource\":\"customDetection\",\"severity\":\"medium\",\"status\":\"new\",\"title\":\"Custom detection hit\",\"createdDateTime\":\"2026-04-15T10:21:00Z\",\"evidence\":[{\"deviceDnsName\":\"wkst-bkk-09.example.com\"}]}";

        DecodedLogResult res = Pipeline().Decode(alert);

        Assert.Equal("Pack:m365-defender-alerts", res.DecoderName);
        Assert.Equal("wkst-bkk-09.example.com", res.Hostname);
        Assert.Equal(2026, res.TimestampUtc!.Value.Year);
    }

    [Fact]
    public void EntraAudit_WithDefenderAppName_StaysOnAuditPack()
    {
        const string audit = "{\"time\":\"2026-04-15T10:19:00.0000000Z\",\"category\":\"AuditLogs\",\"operationName\":\"Update application\",\"properties\":{\"activityDisplayName\":\"Update application\",\"loggedByService\":\"Core Directory\",\"category\":\"ApplicationManagement\",\"result\":\"success\",\"initiatedBy\":{\"user\":{\"userPrincipalName\":\"soc.admin@example.com\",\"ipAddress\":\"192.0.2.10\"}},\"targetResources\":[{\"displayName\":\"MicrosoftDefenderATP\",\"type\":\"Application\"}]}}";

        DecodedLogResult res = Pipeline().Decode(audit);

        Assert.Equal("Pack:m365-entra-auditlogs", res.DecoderName);
        Assert.Equal("azure", res.LogSourceProduct);
        Assert.Equal("192.0.2.10", res.ClientIp);
        Assert.Equal("soc.admin@example.com", res.UserId);
    }

    [Fact]
    public void CheckPoint_NativeSyslogLayout_IsDecoded_AndGenericLayoutStillWorks()
    {
        const string native = "<134>1 2026-04-15T10:30:00Z cp-gw-bkk-01 CheckPoint 13115 - [action:\"Drop\"; ifname:\"eth0\"; loguid:\"{0x1,0x2}\"; origin:\"192.0.2.250\"; time:\"1776249000\"; dst:\"198.51.100.10\"; product:\"VPN-1 & FireWall-1\"; proto:\"6\"; s_port:\"55123\"; service:\"3389\"; src:\"203.0.113.88\"]";
        const string generic = "<134>Apr 15 10:24:30 cp-gw-bkk-01 CheckPoint: action=\"Drop\" src=203.0.113.88 dst=198.51.100.10 s_port=55123 service=3389 proto=TCP product=\"VPN-1 & FireWall-1\" time=1776248670";
        LogDecoderPipeline pipeline = Pipeline();

        DecodedLogResult n = pipeline.Decode(native);
        Assert.Equal("Pack:checkpoint-syslog-native", n.DecoderName);
        Assert.Equal("203.0.113.88", n.ClientIp);
        Assert.Equal("198.51.100.10", n.DestinationIp);
        Assert.Equal(55123, n.SourcePort);
        Assert.Equal(3389, n.DestinationPort);
        Assert.Equal("Drop", n.Action);
        Assert.Equal("checkpoint", n.LogSourceProduct);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1776249000), n.TimestampUtc);

        DecodedLogResult g = pipeline.Decode(generic);
        Assert.Equal("Pack:checkpoint-syslog-kv", g.DecoderName);
        Assert.Equal("203.0.113.88", g.ClientIp);
    }

    [Fact]
    public void MikroTikFirewall_KeepsSyslogHeaderTime()
    {
        const string line = "<134>Apr 15 10:15:20 mt-edge01 firewall,info DROP-WAN forward: in:ether1 out:bridge-lan, connection-state:new src-mac 00:00:5e:00:53:01, proto TCP (SYN), 203.0.113.99:54321->192.0.2.15:22, len 60";

        DecodedLogResult res = Pipeline().Decode(line);

        Assert.Equal("Pack:mikrotik-routeros-firewall", res.DecoderName);
        Assert.NotNull(res.TimestampUtc);
        DateTimeOffset ts = res.TimestampUtc!.Value;
        Assert.Equal((4, 15, 10, 15, 20), (ts.Month, ts.Day, ts.Hour, ts.Minute, ts.Second));
    }

    private const string ThreatWithSystemLiteral =
        "<14>Apr 15 10:02:00 pa-fw01 1,2026/04/15 10:02:00,001801000001,THREAT,vulnerability,2560,2026/04/15 10:02:00,203.0.113.77,198.51.100.30,203.0.113.77,198.51.100.30,DMZ-Web-IPS,external,,web-browsing,vsys1,untrust,dmz,ethernet1/2,ethernet1/3,LogToSIEM,2026/04/15 10:02:00,104900,1,43210,80,43210,80,0x400000,tcp,reset-both,\"/x,SYSTEM,y\",SQL Injection Attempt(40012),any,high,client-to-server,700010,0x0,US,TH,0,text/html,0,0,0,0,Mozilla/5.0,html,,,,,0,0,0,0,0,0,vsys1,pa-bkk-01";

    [Fact]
    public void PanOs_ThreatRecordQuotingSystemLiteral_IsNotTakenBySystemPack()
    {
        DecodedLogResult res = Pipeline().Decode(ThreatWithSystemLiteral);

        Assert.Equal("Pack:paloalto-panos-threat", res.DecoderName);
        Assert.Equal("threat", res.LogSourceService);
        Assert.Equal("203.0.113.77", res.ClientIp);
        Assert.Equal(80, res.DestinationPort);
    }

    [Fact]
    public void Delimited_ExpectColumn_RequiresMatchingValue_AndValidatesOptions()
    {
        const string yaml = """
            id: expect-pack
            version: "1.0.0"
            vendor: V
            priority: 30
            logsource:
              product: v
              service: s
            match:
              literals:
                - "REC"
            parse:
              primitive: delimited
              expect_column: kind
              expect_value: alpha
              headers:
                - kind
                - ip
            mappings:
              client_ip: ip
            """;

        Assert.True(CompiledDecoderPack.TryCompile(yaml, "expect.yml", out var pack, out var errors), string.Join("; ", errors));
        Assert.True(pack!.TryDecode("ALPHA,198.51.100.1,REC", out var ok));
        Assert.Equal("198.51.100.1", ok!.ClientIp);
        Assert.False(pack.TryDecode("beta,198.51.100.1,REC", out _));

        Assert.False(CompiledDecoderPack.TryCompile(yaml.Replace("expect_column: kind", "expect_column: nope"), "bad1.yml", out _, out var e1));
        Assert.Contains(e1, e => e.Code == "INVALID_PRIMITIVE_OPTION");
        Assert.False(CompiledDecoderPack.TryCompile(yaml.Replace("  expect_value: alpha\n", string.Empty).Replace("  expect_value: alpha\r\n", string.Empty), "bad2.yml", out _, out var e2));
        Assert.Contains(e2, e => e.Code == "INVALID_PRIMITIVE_OPTION");
    }

    [Theory]
    [InlineData("date=2026-04-15 time=10:04:00 timezone=\"+0700\"", 3)]
    [InlineData("date=2026-04-15 time=10:04:00 timezone=\"+07:00\"", 3)]
    [InlineData("date=2026-04-15 time=10:04:00 timezone=\"UTC\"", 10)]
    [InlineData("date=2026-04-15 time=10:04:00 timezone=\"-0530\"", 15)]
    public void Sophos_LegacyDateTimeTimezone_BuildsEventTime(string dateFields, int expectedUtcHour)
    {
        string line = "<30>device_name=\"SFW-BKK-01\" " + dateFields + " log_type=\"Firewall\" log_component=\"Firewall Rule\" log_subtype=\"Allowed\" src_ip=\"192.0.2.30\" dst_ip=\"198.51.100.40\" protocol=\"TCP\"";

        DecodedLogResult res = Pipeline().Decode(line);

        Assert.Equal("Pack:sophos-firewall-kv", res.DecoderName);
        Assert.NotNull(res.TimestampUtc);
        Assert.Equal(TimeSpan.Zero, res.TimestampUtc!.Value.Offset);
        Assert.Equal(expectedUtcHour, res.TimestampUtc.Value.Hour);
        Assert.Equal(15, res.TimestampUtc.Value.Day);
    }

    [Theory]
    [InlineData("date=2026-04-15 time=10:04:00 timezone=\"IST\"")]
    [InlineData("date=2026-04-15 time=10:04:00")]
    [InlineData("date=2026-04-15 time=10:04:00 timezone=\"+9999\"")]
    public void Sophos_LegacyTimestamp_WithUnknownZoneOrMissingZone_FailsClosed(string dateFields)
    {
        string line = "<30>device_name=\"SFW-BKK-01\" " + dateFields + " log_component=\"Firewall Rule\" src_ip=\"192.0.2.30\"";

        DecodedLogResult res = Pipeline().Decode(line);

        Assert.Equal("Pack:sophos-firewall-kv", res.DecoderName);
        Assert.Null(res.TimestampUtc);
    }

    [Fact]
    public void Sophos_IsoTimestamp_TakesPrecedenceOverLegacyFields()
    {
        const string line = "<30>device_name=\"SFW-BKK-01\" timestamp=\"2026-04-15T10:04:00+0700\" date=2020-01-01 time=00:00:00 timezone=\"UTC\" log_component=\"Firewall Rule\"";

        DecodedLogResult res = Pipeline().Decode(line);

        Assert.Equal(2026, res.TimestampUtc!.Value.Year);
        Assert.Equal(3, res.TimestampUtc.Value.Hour);
    }
}
