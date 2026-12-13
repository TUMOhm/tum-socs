// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Tum.Log.Core.Models;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Ingestion;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// Regression tests for the follow-ups to the built-in vendor decoder packs (synthetic data only; none of these lines
/// was captured from a vendor device).
/// </summary>
public sealed class DecoderPacksFollowUpTests
{
    private static LogDecoderPipeline Pipeline()
    {
        var store = new DecoderPackStore(DecoderPacksOptions.DefaultDirectory, AppContext.BaseDirectory);
        store.Reload();
        return LogDecoderPipeline.CreateDefault(store);
    }

    private static CompiledDecoderPack Compile(string yaml)
    {
        Assert.True(CompiledDecoderPack.TryCompile(yaml, "followup.yml", out var pack, out var errors), string.Join("; ", errors.Select(e => e.Message)));
        return pack!;
    }

    private const string HeaderPackBody = """
        id: header-tz
        version: "1.0.0"
        vendor: V
        priority: 30
        logsource:
          product: v
          service: s
        match:
          literals:
            - "hdr:"
        parse:
          primitive: regex
          pattern: '(?<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+hdr:\s+(?<ip>\S+)'
        mappings:
          timestamp: ts
          client_ip: ip
        """;

    // ---- 1. MikroTik DHCP and auth header time ----

    [Theory]
    [InlineData("<134>Apr 15 10:16:00 mt-edge01 dhcp,info dhcp-lan assigned 192.0.2.110 for 00:00:5E:00:53:10 laptop-bkk-01", "Pack:mikrotik-routeros-dhcp", 10, 16, 0)]
    [InlineData("<134>Apr 15 10:17:00 mt-edge01 system,info,account user netadmin logged in from 192.0.2.20 via winbox", "Pack:mikrotik-routeros-auth", 10, 17, 0)]
    [InlineData("<134>Apr 15 10:17:20 mt-edge01 l2tp,ppp,info somchai.k logged in, 192.0.2.200 from 203.0.113.44", "Pack:mikrotik-routeros-auth", 10, 17, 20)]
    public void MikroTikDhcpAndAuth_KeepSyslogHeaderTimeAndHost(string line, string pack, int hour, int minute, int second)
    {
        DecodedLogResult res = Pipeline().Decode(line);

        Assert.Equal(pack, res.DecoderName);
        Assert.Equal("mt-edge01", res.Hostname);
        Assert.NotNull(res.TimestampUtc);
        DateTimeOffset ts = res.TimestampUtc!.Value;
        Assert.Equal((4, 15, hour, minute, second), (ts.Month, ts.Day, ts.Hour, ts.Minute, ts.Second));
    }

    // ---- 2. Per-pack timezone for BSD header timestamps ----

    private static DateTimeOffset DecodeHeaderTime(string timezoneLine, string header)
    {
        CompiledDecoderPack pack = Compile(HeaderPackBody + timezoneLine);
        Assert.True(pack.TryDecode(header + " hdr: 192.0.2.1", out DecodedLogResult? res));
        Assert.NotNull(res!.TimestampUtc);
        Assert.Equal(TimeSpan.Zero, res.TimestampUtc!.Value.Offset);
        return res.TimestampUtc.Value;
    }

    [Fact]
    public void BsdHeaderTime_DefaultsToUtc_WhenNoTimezoneIsSet()
    {
        DateTimeOffset ts = DecodeHeaderTime(string.Empty, "Apr 15 10:15:20");

        Assert.Equal((4, 15, 10, 15, 20), (ts.Month, ts.Day, ts.Hour, ts.Minute, ts.Second));
    }

    [Theory]
    [InlineData("UTC")]
    [InlineData("Z")]
    [InlineData("+00:00")]
    public void BsdHeaderTime_ExplicitUtcMatchesTheDefault(string zone)
    {
        DateTimeOffset ts = DecodeHeaderTime("\ntimezone: \"" + zone + "\"\n", "Apr 15 10:15:20");

        Assert.Equal((10, 15, 20), (ts.Hour, ts.Minute, ts.Second));
    }

    [Fact]
    public void BsdHeaderTime_FixedBangkokOffset_ConvertsToUtc()
    {
        // Asia/Bangkok has no daylight saving, so a fixed +07:00 is exact all year.
        DateTimeOffset ts = DecodeHeaderTime("\ntimezone: \"+07:00\"\n", "Apr 15 10:15:20");

        Assert.Equal((4, 15, 3, 15, 20), (ts.Month, ts.Day, ts.Hour, ts.Minute, ts.Second));
    }

    [Fact]
    public void BsdHeaderTime_FixedOffsetCrossingMidnight_MovesToPreviousUtcDay()
    {
        DateTimeOffset ts = DecodeHeaderTime("\ntimezone: \"+07:00\"\n", "Apr 15 00:30:00");

        Assert.Equal((4, 14, 17, 30, 0), (ts.Month, ts.Day, ts.Hour, ts.Minute, ts.Second));
    }

    [Fact]
    public void BsdHeaderTime_NegativeAndHalfHourOffsets_AreApplied()
    {
        Assert.Equal(15, DecodeHeaderTime("\ntimezone: \"-05:00\"\n", "Apr 15 10:15:20").Hour);

        DateTimeOffset india = DecodeHeaderTime("\ntimezone: \"+0530\"\n", "Apr 15 10:15:20");
        Assert.Equal((4, 45, 20), (india.Hour, india.Minute, india.Second));
    }

    [Fact]
    public void BsdHeaderTime_PackTimezone_DoesNotChangeTimestampsThatCarryTheirOwnOffset()
    {
        const string yaml = """
            id: iso-tz
            version: "1.0.0"
            vendor: V
            priority: 30
            logsource:
              product: v
              service: s
            timezone: "+07:00"
            match:
              literals:
                - "ISO"
            parse:
              primitive: kv
            mappings:
              timestamp: ts
            """;
        CompiledDecoderPack pack = Compile(yaml);

        Assert.True(pack.TryDecode("ISO ts=2026-04-15T10:00:00Z", out DecodedLogResult? res));

        Assert.Equal(10, res!.TimestampUtc!.Value.Hour);
    }

    [Theory]
    [InlineData("Asia/Bangkok")]
    [InlineData("+15:00")]
    [InlineData("+14:01")]
    [InlineData("-14:30")]
    [InlineData("07:00")]
    [InlineData("+7")]
    [InlineData("+07:60")]
    [InlineData("local")]
    public void PackTimezone_IsValidatedAtLoadTime(string zone)
    {
        bool ok = CompiledDecoderPack.TryCompile(HeaderPackBody + "\ntimezone: \"" + zone + "\"\n", "tz.yml", out _, out var errors);

        Assert.False(ok);
        Assert.Contains(errors, e => e.Code == "INVALID_TIMEZONE");
    }

    [Theory]
    [InlineData("+14:00")]
    [InlineData("-14:00")]
    [InlineData("+0700")]
    [InlineData("+07")]
    public void PackTimezone_AcceptsTheSupportedOffsetForms(string zone)
    {
        Assert.True(CompiledDecoderPack.TryCompile(HeaderPackBody + "\ntimezone: \"" + zone + "\"\n", "tz.yml", out _, out var errors), string.Join("; ", errors.Select(e => e.Message)));
    }

    [Fact]
    public void PackTimezone_IsReadFromJsonPacks_AndRoundTripsThroughTheYamlWriter()
    {
        const string json = """
            {
              "id": "json-tz", "version": "1.0.0", "vendor": "V", "priority": 30,
              "timezone": "+07:00",
              "logsource": { "product": "v", "service": "s" },
              "match": { "literals": ["hdr:"] },
              "parse": { "primitive": "regex", "pattern": "(?<ts>[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})\\s+hdr:\\s+(?<ip>\\S+)" },
              "mappings": { "timestamp": "ts", "client_ip": "ip" }
            }
            """;
        Assert.True(DecoderPackParser.TryParse(json, "j.json", out DecoderPackDefinition? def, out var errors), string.Join("; ", errors.Select(e => e.Message)));

        string yaml = DecoderPackYamlWriter.Write(def!);

        Assert.Contains("timezone: ", yaml);
        CompiledDecoderPack pack = Compile(yaml);
        Assert.True(pack.TryDecode("Apr 15 10:15:20 hdr: 192.0.2.1", out DecodedLogResult? res));
        Assert.Equal(3, res!.TimestampUtc!.Value.Hour);
    }

    [Fact]
    public void PackTimezone_SurvivesTheDecoderStudioDraftRoundTrip()
    {
        Assert.True(DecoderPackParser.TryParse(HeaderPackBody + "\ntimezone: \"+07:00\"\n", "d.yml", out DecoderPackDefinition? def, out _));

        var draft = DecoderStudioService.ToDraft(def!);
        string yaml = DecoderPackYamlWriter.Write(DecoderStudioService.ToDefinition(draft));

        Assert.Equal("+07:00", draft.Timezone);
        Assert.Equal(3, DecodeHeaderTimeWith(yaml, "Apr 15 10:15:20").Hour);
    }

    private static DateTimeOffset DecodeHeaderTimeWith(string yaml, string header)
    {
        Assert.True(Compile(yaml).TryDecode(header + " hdr: 192.0.2.1", out DecodedLogResult? res));
        return res!.TimestampUtc!.Value;
    }

    [Fact]
    public void BuiltInPacks_StayOnUtc_BecauseNoneDeclaresATimezone()
    {
        DecodedLogResult res = Pipeline().Decode("<134>Apr 15 10:15:20 mt-edge01 firewall,info DROP-WAN forward: in:ether1 out:bridge-lan, connection-state:new src-mac 00:00:5e:00:53:01, proto TCP (SYN), 203.0.113.99:54321->192.0.2.15:22, len 60");

        Assert.Equal(10, res.TimestampUtc!.Value.Hour);
    }

    // ---- 3. Check Point Log Exporter: RFC 5424 escaping inside PARAM-VALUE ----

    private const string CpHead = "<134>1 2026-04-15T10:30:00Z cp-gw-bkk-01 CheckPoint 13115 - ";

    [Theory]
    [InlineData("a \\] b", "a ] b")]
    [InlineData("a ] b", "a ] b")]
    [InlineData("a \\\" b", "a \" b")]
    [InlineData("a \\\\ b", "a \\ b")]
    [InlineData("x; y:\\]; z", "x; y:]; z")]
    [InlineData("tail]", "tail]")]
    public void CheckPointNative_BracketAndEscapesInsideValue_KeepTheRestOfTheRecord(string wire, string expected)
    {
        string line = CpHead + "[action:\"Drop\"; msg:\"" + wire + "\"; loguid:\"{0x1,0x2}\"; product:\"VPN-1 & FireWall-1\"; proto:\"6\"; s_port:\"55123\"; service:\"3389\"; src:\"203.0.113.88\"; dst:\"198.51.100.10\"]";

        DecodedLogResult res = Pipeline().Decode(line);

        Assert.Equal("Pack:checkpoint-syslog-native", res.DecoderName);
        Assert.Equal("203.0.113.88", res.ClientIp);
        Assert.Equal("198.51.100.10", res.DestinationIp);
        Assert.Equal(3389, res.DestinationPort);
        Assert.Equal("Drop", res.Action);
        Assert.Equal(expected, res.ExtractedFields["msg"]);
    }

    [Fact]
    public void CheckPointNative_ValueContainingBracketBeforeLaterFields_DoesNotEndTheElementEarly()
    {
        string line = CpHead + "[action:\"Drop\"; originsicname:\"CN=gw]x,O=mgmt\"; loguid:\"{0x1}\"; src:\"203.0.113.88\"; dst:\"198.51.100.10\"][other@1 a=\"b\"]";

        DecodedLogResult res = Pipeline().Decode(line);

        Assert.Equal("Pack:checkpoint-syslog-native", res.DecoderName);
        Assert.Equal("203.0.113.88", res.ClientIp);
        Assert.Equal("198.51.100.10", res.DestinationIp);
    }

    [Theory]
    [InlineData("[ex@1 a=\"x\\]y\"] after", "[ex@1 a=\"x\\]y\"]", "after")]
    [InlineData("[ex@1 a=\"x]y\"] after", "[ex@1 a=\"x]y\"]", "after")]
    [InlineData("[ex@1 a=\"q\\\"]\"][ex@2 b=\"2\"] after", "[ex@1 a=\"q\\\"]\"][ex@2 b=\"2\"]", "after")]
    [InlineData("[ex@1 a=\"1\"] after", "[ex@1 a=\"1\"]", "after")]
    public void SyslogRfc5424_StructuredDataValueWithBracketOrEscapes_EndsAtTheRealClosingBracket(string tail, string expectedSd, string expectedMessage)
    {
        var decoder = new SyslogRfcDecoder();

        Assert.True(decoder.TryDecode("<134>1 2026-04-15T10:30:00Z host app 1 ID1 " + tail, out DecodedLogResult? res));

        Assert.Equal(expectedSd, res!.ExtractedFields["structured_data"]);
        Assert.Equal(expectedMessage, res.Message);
    }

    [Fact]
    public void SyslogRfc5424_UnterminatedQuoteInStructuredData_FailsFastWithoutThrowing()
    {
        var decoder = new SyslogRfcDecoder();
        string line = "<134>1 2026-04-15T10:30:00Z host app 1 ID1 [ex@1 a=\"" + new string('x', 20000) + " tail";

        var watch = System.Diagnostics.Stopwatch.StartNew();
        bool ok = decoder.TryDecode(line, out DecodedLogResult? res);
        watch.Stop();

        Assert.False(ok && res!.ExtractedFields.ContainsKey("structured_data"));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2), watch.Elapsed.ToString());
    }

    [Theory]
    [InlineData("[abc\\] message", "[abc\\]", "message")]
    [InlineData("[abc\\][d@1 k=\"v\"] message", "[abc\\][d@1 k=\"v\"]", "message")]
    [InlineData("[ex@1 a=\"x\\]y\\\\\"] message", "[ex@1 a=\"x\\]y\\\\\"]", "message")]
    public void SyslogRfc5424_BackslashOutsideQuotedValue_IsLiteral(string tail, string expectedSd, string expectedMessage)
    {
        var decoder = new SyslogRfcDecoder();

        Assert.True(decoder.TryDecode("<134>1 2026-04-15T10:30:00Z host app 1 ID1 " + tail, out DecodedLogResult? res));

        Assert.Equal(expectedSd, res!.ExtractedFields["structured_data"]);
        Assert.Equal(expectedMessage, res.Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SyslogRfc5424_ManyBackslashesAndQuotes_StaysLinear(bool terminated)
    {
        var decoder = new SyslogRfcDecoder();
        string value = string.Concat(Enumerable.Repeat("\\\"", 15000));
        string line = "<134>1 2026-04-15T10:30:00Z host app 1 ID1 [ex@1 a=\"" + value + (terminated ? "\"] tail" : " tail");

        // Stay below the decoder length limit so the regular expression is actually evaluated.
        Assert.True(line.Length < SyslogRfcDecoder.MaxRawLogLength, line.Length.ToString());
        Assert.True(decoder.CanDecode(line));

        var watch = System.Diagnostics.Stopwatch.StartNew();
        bool ok = decoder.TryDecode(line, out DecodedLogResult? res);
        watch.Stop();

        Assert.True(ok);
        Assert.Equal(terminated, res!.ExtractedFields.ContainsKey("structured_data"));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2), watch.Elapsed.ToString());
    }

    [Theory]
    [InlineData("\\\n")]
    [InlineData("\\x")]
    [InlineData("\\\r\n")]
    public void SyslogRfc5424_AnyEscapedCharacterInsideQuotes_KeepsTheStructuredDataVerbatim(string escape)
    {
        var decoder = new SyslogRfcDecoder();
        string sd = "[ex@1 a=\"p" + escape + "q\"]";

        Assert.True(decoder.TryDecode("<134>1 2026-04-15T10:30:00Z host app 1 ID1 " + sd + " after", out DecodedLogResult? res));

        Assert.Equal("Syslog-RFC5424", res!.Format);
        Assert.Equal(sd, res.ExtractedFields["structured_data"]);
        Assert.Equal("after", res.Message);
    }

    [Fact]
    public void SyslogRfc5424_UnbalancedQuoteInStructuredData_KeepsTheEnvelope()
    {
        var decoder = new SyslogRfcDecoder();

        Assert.True(decoder.TryDecode("<35>1 2026-04-15T10:30:00Z host1 sshd 42 ID7 [ex@1 a=\"broken] failed login", out DecodedLogResult? res));

        Assert.Equal("Syslog-RFC5424", res!.Format);
        Assert.Equal("host1", res.Hostname);
        Assert.Equal("sshd", res.ApplicationName);
        Assert.Equal(new DateTimeOffset(2026, 4, 15, 10, 30, 0, TimeSpan.Zero), res.TimestampUtc);
        Assert.Equal("4", res.ExtractedFields["syslog_facility"]);
        Assert.Equal("3", res.ExtractedFields["syslog_severity"]);
        Assert.Equal("42", res.ExtractedFields["proc_id"]);
        Assert.Equal("ID7", res.ExtractedFields["msg_id"]);
        Assert.False(res.ExtractedFields.ContainsKey("structured_data"));
        Assert.Equal("[ex@1 a=\"broken] failed login", res.Message);
    }

    [Fact]
    public void SyslogRfc5424_UnbalancedQuoteWithInternalLineFeed_KeepsTheEnvelope()
    {
        var decoder = new SyslogRfcDecoder();

        Assert.True(decoder.TryDecode("<35>1 2026-04-15T10:30:00Z host1 sshd 42 ID7 [ex@1 a=\"broken] failed\nsecond line", out DecodedLogResult? res));

        Assert.Equal("Syslog-RFC5424", res!.Format);
        Assert.Equal("host1", res.Hostname);
        Assert.Equal("sshd", res.ApplicationName);
        Assert.Equal(new DateTimeOffset(2026, 4, 15, 10, 30, 0, TimeSpan.Zero), res.TimestampUtc);
        Assert.Equal("4", res.ExtractedFields["syslog_facility"]);
        Assert.Equal("3", res.ExtractedFields["syslog_severity"]);
        Assert.Equal("42", res.ExtractedFields["proc_id"]);
        Assert.Equal("ID7", res.ExtractedFields["msg_id"]);
        Assert.False(res.ExtractedFields.ContainsKey("structured_data"));
        Assert.StartsWith("[", res.Message, StringComparison.Ordinal);
        Assert.Contains('\n', res.Message);
    }

    [Fact]
    public void SyslogRfc5424_BalancedStructuredDataWithMultilineMessage_KeepsTheStructuredData()
    {
        var decoder = new SyslogRfcDecoder();

        Assert.True(decoder.TryDecode("<134>1 2026-04-15T10:30:00Z host app 1 ID1 [ex@1 a=\"b\"] first\nsecond", out DecodedLogResult? res));

        Assert.Equal("[ex@1 a=\"b\"]", res!.ExtractedFields["structured_data"]);
        Assert.Contains('\n', res.Message);
        Assert.StartsWith("first", res.Message, StringComparison.Ordinal);
    }

    // ---- BSD header year inference in the sender's offset ----

    [Theory]
    // UTC is still 2026-12-31 20:00, a +07:00 sender is already at 2027-01-01 03:00.
    [InlineData("2026-12-31T20:00:00Z", "Jan", "1", "03:00:00", "+07:00", "2026-12-31T20:00:00Z")]
    // UTC already 2027-01-01 02:00, a -08:00 sender is still at 2026-12-31 18:00.
    [InlineData("2027-01-01T02:00:00Z", "Dec", "31", "18:00:00", "-08:00", "2027-01-01T02:00:00Z")]
    // Same-year, mid-year, and zero offset keep their previous behaviour.
    [InlineData("2026-06-15T12:00:00Z", "Jun", "15", "10:00:00", "+00:00", "2026-06-15T10:00:00Z")]
    [InlineData("2026-06-15T12:00:00Z", "Apr", "15", "10:15:20", "+07:00", "2026-04-15T03:15:20Z")]
    // A genuinely future header (more than a day ahead in the sender frame) rolls back a year.
    [InlineData("2026-06-15T12:00:00Z", "Dec", "1", "10:00:00", "+07:00", "2025-12-01T03:00:00Z")]
    // Dec 31 header read at UTC Jan 1 with zero offset rolls to the old year, as before.
    [InlineData("2027-01-01T01:00:00Z", "Dec", "31", "23:00:00", "+00:00", "2026-12-31T23:00:00Z")]
    public void ParseBsdTimestamp_InfersYearInTheSendersOffset(string nowUtc, string month, string day, string time, string offset, string expectedUtc)
    {
        DateTimeOffset now = DateTimeOffset.Parse(nowUtc, System.Globalization.CultureInfo.InvariantCulture);
        TimeSpan sourceOffset = TimeSpan.Parse(offset.TrimStart('+'), System.Globalization.CultureInfo.InvariantCulture);

        DateTimeOffset? parsed = OpenSshAuthLogDecoder.ParseBsdTimestamp(month, day, time, sourceOffset, now);

        Assert.Equal(DateTimeOffset.Parse(expectedUtc, System.Globalization.CultureInfo.InvariantCulture), parsed);
        Assert.Equal(TimeSpan.Zero, parsed!.Value.Offset);
    }

    // ---- 5. Review findings ----

    [Theory]
    [InlineData("{\"metadata\":{\"eventType\":\"EppDetectionSummaryEvent\",\"eventCreationTime\":1776249060000},\"event\":{\"Hostname\":\"SRV-BKK-12\",\"Name\":\"X\",\"Severity\":45}}")]
    [InlineData("{\"metadata\":{\"eventType\":\"EppDetectionSummaryEvent\",\"eventCreationTime\":1776249060000},\"event\":{\"Hostname\":\"SRV-BKK-12\",\"Name\":\"X\",\"Severity\":100}}")]
    [InlineData("{\"metadata\":{\"eventType\":\"EppDetectionSummaryEvent\",\"eventCreationTime\":1776249060000},\"event\":{\"Hostname\":\"SRV-BKK-12\",\"Name\":\"X\",\"Severity\":5}}")]
    public void CrowdStrike_NumericSeverityWithoutName_IsNotMisreadOnTheWrongScale(string line)
    {
        DecodedLogResult res = Pipeline().Decode(line);

        Assert.Equal("Pack:crowdstrike-falcon-json", res.DecoderName);
        Assert.Equal("Information", res.Severity);
        Assert.True(res.ExtractedFields.ContainsKey("severity_value"));
    }

    [Fact]
    public void CrowdStrike_SeverityName_StillDrivesSeverity()
    {
        DecodedLogResult res = Pipeline().Decode("{\"metadata\":{\"eventType\":\"EppDetectionSummaryEvent\"},\"event\":{\"Hostname\":\"H\",\"Name\":\"X\",\"Severity\":45,\"SeverityName\":\"High\"}}");

        Assert.Equal("Error", res.Severity);
    }

    [Theory]
    [InlineData("<166>Apr 15 10:24:00 asa-bkk-01 %ASA-6-605004: Login denied from serial to console for user \"admin\"", "denied", "admin")]
    [InlineData("<166>Apr 15 10:24:10 asa-bkk-01 %ASA-6-605005: Login permitted from serial to console for user \"netadmin\"", "permitted", "netadmin")]
    public void CiscoAsaAuth_SerialToConsoleLogin_IsDecodedWithoutNetworkFields(string line, string action, string user)
    {
        DecodedLogResult res = Pipeline().Decode(line);

        Assert.Equal("Pack:cisco-asa-auth", res.DecoderName);
        Assert.Equal("cisco", res.LogSourceProduct);
        Assert.Equal(action, res.Action);
        Assert.Equal(user, res.UserId);
        Assert.Null(res.ClientIp);
        Assert.Null(res.DestinationIp);
        Assert.Null(res.SourcePort);
        Assert.Null(res.Protocol);
    }

    [Fact]
    public void CiscoAsaAuth_NetworkLogin_StillDecoded()
    {
        DecodedLogResult res = Pipeline().Decode("<166>Apr 15 10:23:15 asa-bkk-01 %ASA-6-605004: Login denied from 203.0.113.88/52110 to management:192.0.2.1/ssh for user \"admin\"");

        Assert.Equal("203.0.113.88", res.ClientIp);
        Assert.Equal("192.0.2.1", res.DestinationIp);
        Assert.Equal(52110, res.SourcePort);
        Assert.Equal("ssh", res.Protocol);
    }

    [Theory]
    [InlineData("DNS Response")]
    [InlineData("DNS Query")]
    public void CiscoAsaDeny_Message106007DnsSuffix_IsDecoded(string suffix)
    {
        DecodedLogResult res = Pipeline().Decode("<164>Apr 15 10:25:00 asa-bkk-01 %ASA-2-106007: Deny inbound UDP from 203.0.113.60/53 to 192.0.2.53/40001 due to " + suffix);

        Assert.Equal("Pack:cisco-asa-deny", res.DecoderName);
        Assert.Equal("cisco", res.LogSourceProduct);
        Assert.Equal("203.0.113.60", res.ClientIp);
        Assert.Equal("192.0.2.53", res.DestinationIp);
        Assert.Equal(53, res.SourcePort);
        Assert.Equal(40001, res.DestinationPort);
        Assert.Equal("Deny", res.Action);
    }

    [Fact]
    public void CiscoAsaDeny_OnInterfaceForm_StillDecoded()
    {
        DecodedLogResult res = Pipeline().Decode("<162>Apr 15 10:22:20 asa-bkk-01 %ASA-2-106001: Inbound TCP connection denied from 203.0.113.99/51234 to 192.0.2.10/22 flags SYN on interface outside");

        Assert.Equal("outside", res.ExtractedFields["in_interface"]);
    }

    [Theory]
    [InlineData("<134>Apr 15 10:17:20 mt-edge01 l2tp,ppp,info somchai.k logged in, 192.0.2.200 from 203.0.113.44", "l2tp")]
    [InlineData("<131>Apr 15 10:17:30 mt-edge01 ovpn,ppp,error <203.0.113.77>: user badactor authentication failed", "ovpn")]
    [InlineData("<134>Apr 15 10:17:40 mt-edge01 sstp,ppp,info,account vpn1 logged out, 192.0.2.201 from 203.0.113.45", "sstp")]
    public void MikroTikAuth_VpnProtocol_IsCapturedWithoutTopicMetadata(string line, string protocol)
    {
        DecodedLogResult res = Pipeline().Decode(line);

        Assert.Equal("Pack:mikrotik-routeros-auth", res.DecoderName);
        Assert.Equal(protocol, res.Protocol);
        Assert.False(res.Protocol!.Contains(',', StringComparison.Ordinal), res.Protocol);
    }

    [Fact]
    public void MikroTikAuth_AdminLogin_KeepsTheLoginProtocol()
    {
        DecodedLogResult res = Pipeline().Decode("<134>Apr 15 10:17:00 mt-edge01 system,info,account user netadmin logged in from 192.0.2.20 via winbox");

        Assert.Equal("winbox", res.Protocol);
    }

    [Fact]
    public void MikroTikDhcp_DeassignedFromForm_IsDecoded()
    {
        DecodedLogResult res = Pipeline().Decode("<132>Apr 15 10:16:40 mt-edge01 dhcp,warning dhcp-lan deassigned 192.0.2.78 from 70:4F:57:6C:E8:E3");

        Assert.Equal("Pack:mikrotik-routeros-dhcp", res.DecoderName);
        Assert.Equal("deassigned", res.Action);
        Assert.Equal("192.0.2.78", res.ClientIp);
        Assert.Equal("70:4F:57:6C:E8:E3", res.ExtractedFields["client_mac"]);
    }

    [Fact]
    public void MikroTikDhcp_OfferWithoutSuccess_DoesNotTakeTheWordAsHostname()
    {
        DecodedLogResult res = Pipeline().Decode("<132>Apr 15 10:16:50 mt-edge01 dhcp,warning dhcp-lan offering lease 192.0.2.79 for 00:00:5E:00:53:11 without success");

        Assert.Equal("Pack:mikrotik-routeros-dhcp", res.DecoderName);
        Assert.Equal("offering lease", res.Action);
        Assert.Equal("192.0.2.79", res.ClientIp);
        Assert.False(res.ExtractedFields.TryGetValue("client_hostname", out string? host) && !string.IsNullOrEmpty(host), "client_hostname must stay unset");
    }

    [Fact]
    public void MikroTikDhcp_AssignmentWithHostname_StillCapturesHostname()
    {
        DecodedLogResult res = Pipeline().Decode("<134>Apr 15 10:16:00 mt-edge01 dhcp,info dhcp-lan assigned 192.0.2.110 for 00:00:5E:00:53:10 laptop-bkk-01");

        Assert.Equal("laptop-bkk-01", res.ExtractedFields["client_hostname"]);
    }

    private const string DefenderWithSignInText =
        "{\"id\":\"da63848000000000003\",\"serviceSource\":\"microsoftDefenderForEndpoint\",\"detectionSource\":\"microsoftDefenderForEndpoint\",\"category\":\"Execution\",\"severity\":\"high\",\"status\":\"new\",\"title\":\"SignInLogs\",\"description\":\"Review SignInLogs for this account\",\"createdDateTime\":\"2026-04-15T10:21:00Z\",\"evidence\":[{\"deviceDnsName\":\"wkst-bkk-09.example.com\"}]}";

    [Theory]
    [InlineData("SignInLogs")]
    [InlineData("NonInteractiveUserSignInLogs")]
    [InlineData("AuditLogs")]
    public void Defender_AlertMentioningEntraCategoryInText_StaysOnTheDefenderPack(string word)
    {
        string alert = DefenderWithSignInText.Replace("SignInLogs", word, StringComparison.Ordinal);

        DecodedLogResult res = Pipeline().Decode(alert);

        Assert.Equal("Pack:m365-defender-alerts", res.DecoderName);
        Assert.Equal("wkst-bkk-09.example.com", res.Hostname);
    }

    [Theory]
    [InlineData("{\"time\":\"2026-04-15T10:18:00.0000000Z\",\"category\":\"SignInLogs\",\"operationName\":\"Sign-in activity\",\"resultType\":\"0\",\"properties\":{\"userPrincipalName\":\"a@example.com\",\"appDisplayName\":\"MicrosoftDefenderATP\",\"ipAddress\":\"192.0.2.40\"}}")]
    [InlineData("{\n  \"time\": \"2026-04-15T10:18:00.0000000Z\",\n  \"category\": \"SignInLogs\",\n  \"operationName\": \"Sign-in activity\",\n  \"resultType\": \"0\",\n  \"properties\": { \"userPrincipalName\": \"a@example.com\", \"appDisplayName\": \"microsoft365Defender\", \"ipAddress\": \"192.0.2.40\" }\n}")]
    public void EntraSignIn_WithDefenderAppName_StillRoutesToTheSignInPack(string record)
    {
        DecodedLogResult res = Pipeline().Decode(record);

        Assert.Equal("Pack:m365-entra-signinlogs", res.DecoderName);
        Assert.Equal("192.0.2.40", res.ClientIp);
    }

    private const string CompositePack = """
        id: composite-ts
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
          primitive: json
        mappings:
          timestamp: [event+time, date+time+timezone]
          client_ip: ip
        """;

    [Fact]
    public void CompositeTimestamp_LiteralKeyContainingPlus_IsPreferredOverJoiningComponents()
    {
        CompiledDecoderPack pack = Compile(CompositePack);

        Assert.True(pack.TryDecode("{\"marker\":\"REC\",\"ip\":\"192.0.2.1\",\"event+time\":\"2026-04-15T10:00:00Z\",\"event\":\"2020-01-01\",\"time\":\"00:00:00\"}", out DecodedLogResult? res));

        Assert.Equal(new DateTimeOffset(2026, 4, 15, 10, 0, 0, TimeSpan.Zero), res!.TimestampUtc);
    }

    [Fact]
    public void CompositeTimestamp_WithoutLiteralKey_JoinsComponents()
    {
        CompiledDecoderPack pack = Compile(CompositePack);

        Assert.True(pack.TryDecode("{\"marker\":\"REC\",\"ip\":\"192.0.2.1\",\"date\":\"2026-04-15\",\"time\":\"10:00:00\",\"timezone\":\"+07:00\"}", out DecodedLogResult? res));

        Assert.Equal(new DateTimeOffset(2026, 4, 15, 3, 0, 0, TimeSpan.Zero), res!.TimestampUtc);
    }

    [Fact]
    public void CompositeTimestamp_ComponentsAfterManyProperties_AreNotLostToTheFieldBudget()
    {
        CompiledDecoderPack pack = Compile(CompositePack);
        var sb = new StringBuilder("{\"marker\":\"REC\",\"ip\":\"192.0.2.1\"");
        for (int i = 0; i < DecoderPackLimits.MaxExtractedFields + 10; i++)
        {
            sb.Append(",\"f").Append(i.ToString("D3", System.Globalization.CultureInfo.InvariantCulture)).Append("\":\"v\"");
        }

        sb.Append(",\"date\":\"2026-04-15\",\"time\":\"10:00:00\",\"timezone\":\"Z\"}");

        Assert.True(pack.TryDecode(sb.ToString(), out DecodedLogResult? res));

        Assert.Equal(new DateTimeOffset(2026, 4, 15, 10, 0, 0, TimeSpan.Zero), res!.TimestampUtc);
    }

    [Fact]
    public void CompositeTimestamp_UnusedFallback_DoesNotStarveRealMappings()
    {
        var yaml = new StringBuilder(CompositePack.Replace("          client_ip: ip\n", string.Empty, StringComparison.Ordinal).TrimEnd());
        yaml.Append("\n  attributes:\n");
        var json = new StringBuilder("{\"marker\":\"REC\",\"event+time\":\"2026-04-15T10:00:00Z\"");
        // The timestamp mapping counts as two mappings (two sources), so 62 attributes fill all 64 mapping slots.
        for (int i = 0; i < DecoderPackLimits.MaxMappedFields - 2; i++)
        {
            string key = "a" + i.ToString("D2", System.Globalization.CultureInfo.InvariantCulture);
            yaml.Append("    ").Append(key).Append(": ").Append(key).Append('\n');
            json.Append(",\"").Append(key).Append("\":\"v").Append(i.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append('"');
        }

        json.Append(",\"date\":\"2026-04-15\",\"time\":\"10:00:00\",\"timezone\":\"Z\"}");
        CompiledDecoderPack pack = Compile(yaml.ToString());

        Assert.True(pack.TryDecode(json.ToString(), out DecodedLogResult? res));

        Assert.Equal(new DateTimeOffset(2026, 4, 15, 10, 0, 0, TimeSpan.Zero), res!.TimestampUtc);
        for (int i = 0; i < DecoderPackLimits.MaxMappedFields - 2; i++)
        {
            string key = "a" + i.ToString("D2", System.Globalization.CultureInfo.InvariantCulture);
            Assert.True(res.ExtractedFields.ContainsKey(key), key);
        }
    }

    [Theory]
    [InlineData("+14:01")]
    [InlineData("+1430")]
    [InlineData("-14:30")]
    [InlineData("+99:00")]
    public void CompositeTimestamp_OffsetBeyondFourteenHours_IsRejectedWithoutThrowing(string zone)
    {
        CompiledDecoderPack pack = Compile(CompositePack);

        Assert.True(pack.TryDecode("{\"marker\":\"REC\",\"ip\":\"192.0.2.1\",\"date\":\"2026-04-15\",\"time\":\"10:00:00\",\"timezone\":\"" + zone + "\"}", out DecodedLogResult? res));

        Assert.Null(res!.TimestampUtc);
    }

    [Theory]
    [InlineData("0001-01-01", "00:00:00", "+05:00")]
    [InlineData("9999-12-31", "23:59:59", "-05:00")]
    public void CompositeTimestamp_UtcConversionOutsideTheSupportedRange_IsRejectedWithoutThrowing(string date, string time, string zone)
    {
        CompiledDecoderPack pack = Compile(CompositePack);

        Assert.True(pack.TryDecode("{\"marker\":\"REC\",\"ip\":\"192.0.2.1\",\"date\":\"" + date + "\",\"time\":\"" + time + "\",\"timezone\":\"" + zone + "\"}", out DecodedLogResult? res));

        Assert.Null(res!.TimestampUtc);
    }

    [Fact]
    public void CompositeTimestamp_OffsetAtTheFourteenHourLimit_IsAccepted()
    {
        CompiledDecoderPack pack = Compile(CompositePack);

        Assert.True(pack.TryDecode("{\"marker\":\"REC\",\"ip\":\"192.0.2.1\",\"date\":\"2026-04-15\",\"time\":\"10:00:00\",\"timezone\":\"+14:00\"}", out DecodedLogResult? res));

        Assert.Equal(new DateTimeOffset(2026, 4, 14, 20, 0, 0, TimeSpan.Zero), res!.TimestampUtc);
    }
}
