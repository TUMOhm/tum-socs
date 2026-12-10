// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers.Binary;
using System.Net;
using System.Text;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Operations.NetFlow;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests.Operations;

internal static class NetFlowTestPackets
{
    public static byte[] BuildV5Packet(uint unixSecs, params (string SrcIp, string DstIp, ushort SrcPort, ushort DstPort, byte Proto, byte TcpFlags, uint Packets, uint Bytes)[] records)
    {
        var buf = new byte[24 + (records.Length * 48)];
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, 2), 5);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(2, 2), (ushort)records.Length);
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(8, 4), unixSecs);

        for (int i = 0; i < records.Length; i++)
        {
            var r = records[i];
            var span = buf.AsSpan(24 + (i * 48), 48);
            IPAddress.Parse(r.SrcIp).GetAddressBytes().CopyTo(span[..4]);
            IPAddress.Parse(r.DstIp).GetAddressBytes().CopyTo(span.Slice(4, 4));
            BinaryPrimitives.WriteUInt32BigEndian(span.Slice(16, 4), r.Packets);
            BinaryPrimitives.WriteUInt32BigEndian(span.Slice(20, 4), r.Bytes);
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(32, 2), r.SrcPort);
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(34, 2), r.DstPort);
            span[37] = r.TcpFlags;
            span[38] = r.Proto;
        }

        return buf;
    }

    public static byte[] BuildV9Packet(uint exportSecs, uint sourceId, params byte[][] flowSets)
    {
        int totalLen = 20 + flowSets.Sum(s => s.Length);
        var buf = new byte[totalLen];
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, 2), 9);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(2, 2), (ushort)flowSets.Length);
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(8, 4), exportSecs);
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), sourceId);
        CopySets(buf, 20, flowSets);
        return buf;
    }

    public static byte[] BuildIpfixPacket(uint exportSecs, uint domainId, params byte[][] sets)
    {
        int totalLen = 16 + sets.Sum(s => s.Length);
        var buf = new byte[totalLen];
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, 2), 10);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(2, 2), (ushort)totalLen);
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(4, 4), exportSecs);
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(12, 4), domainId);
        CopySets(buf, 16, sets);
        return buf;
    }

    public static byte[] BuildSet(ushort setId, byte[] payload)
    {
        var set = new byte[4 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(set.AsSpan(0, 2), setId);
        BinaryPrimitives.WriteUInt16BigEndian(set.AsSpan(2, 2), (ushort)set.Length);
        payload.CopyTo(set.AsSpan(4));
        return set;
    }

    public static byte[] BuildTemplatePayload(ushort templateId, params (ushort FieldId, ushort Length, uint? Pen)[] fields)
    {
        int payloadLen = 4 + fields.Sum(f => f.Pen.HasValue ? 8 : 4);
        var buf = new byte[payloadLen];
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, 2), templateId);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(2, 2), (ushort)fields.Length);
        int pos = 4;
        foreach (var (fieldId, length, pen) in fields)
        {
            ushort rawId = pen.HasValue ? (ushort)(fieldId | 0x8000) : fieldId;
            BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), rawId);
            BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos + 2, 2), length);
            pos += 4;
            if (pen.HasValue)
            {
                BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(pos, 4), pen.Value);
                pos += 4;
            }
        }

        return buf;
    }

    public static byte[] BuildV9StandardFlowSet(ushort templateId = 256)
        => BuildSet(0, BuildTemplatePayload(templateId, (8, 4, null), (12, 4, null), (7, 2, null), (11, 2, null), (4, 1, null), (1, 4, null), (2, 4, null)));

    public static byte[] BuildStandardDataRecord(string srcIp, string dstIp, ushort srcPort, ushort dstPort, byte proto, uint bytes, uint packets)
    {
        var rec = new byte[21];
        IPAddress.Parse(srcIp).GetAddressBytes().CopyTo(rec.AsSpan(0, 4));
        IPAddress.Parse(dstIp).GetAddressBytes().CopyTo(rec.AsSpan(4, 4));
        BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(8, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(10, 2), dstPort);
        rec[12] = proto;
        BinaryPrimitives.WriteUInt32BigEndian(rec.AsSpan(13, 4), bytes);
        BinaryPrimitives.WriteUInt32BigEndian(rec.AsSpan(17, 4), packets);
        return rec;
    }

    private static void CopySets(byte[] dest, int offset, byte[][] sets)
    {
        foreach (var s in sets)
        {
            s.CopyTo(dest.AsSpan(offset));
            offset += s.Length;
        }
    }
}

public class NetFlowParserTests
{
    private static readonly IPAddress Exporter = IPAddress.Parse("10.0.0.1");

    [Fact]
    public void V5_Valid_MultiRecord_Packet_Parses_All_Flows()
    {
        var packet = NetFlowTestPackets.BuildV5Packet(
            1_700_000_000,
            ("192.168.1.10", "8.8.8.8", 51234, 443, 6, 0x12, 10, 1500),
            ("192.168.1.11", "1.1.1.1", 51235, 53, 17, 0x00, 2, 128));

        var result = NetFlowParser.Parse(packet, Exporter, new NetFlowTemplateCache());

        Assert.True(result.Success);
        Assert.Equal((ushort)5, result.Version);
        Assert.Equal(2, result.Entries.Count);

        var first = result.Entries[0];
        Assert.Equal("NETFLOW.V5.FLOW", first.EventName);
        Assert.Equal("NETFLOW.FLOW", first.StandardAction);
        Assert.Equal(LogCategory.AuditTrail, first.Category);
        Assert.Equal("192.168.1.10", first.ClientIp);
        Assert.Equal("8.8.8.8", first.Attributes![TumLogAttributes.DestinationIp]);
        Assert.Equal("TCP", first.Attributes[TumLogAttributes.Protocol]);
        Assert.Equal("1500", first.Attributes[TumLogAttributes.BytesReceived]);
        Assert.Equal("0x12", first.Attributes["TcpFlags"]);
        Assert.Equal("UDP", result.Entries[1].Attributes![TumLogAttributes.Protocol]);
    }

    [Theory]
    [InlineData("empty")]
    [InlineData("short_header")]
    [InlineData("zero_count")]
    [InlineData("truncated_record")]
    public void V5_Truncated_Or_Malformed_Packet_Returns_Failure(string kind)
    {
        byte[] packet = kind switch
        {
            "empty" => [],
            "short_header" => [0, 5, 0, 1],
            "zero_count" => NetFlowTestPackets.BuildV5Packet(1_700_000_000),
            _ => NetFlowTestPackets.BuildV5Packet(1_700_000_000, ("10.0.0.2", "10.0.0.3", 1, 2, 6, 0, 1, 64))[..^10]
        };

        var result = NetFlowParser.Parse(packet, Exporter, new NetFlowTemplateCache());

        Assert.False(result.Success);
        Assert.NotNull(result.ErrorCode);
    }

    [Fact]
    public void V5_MaxRecordsPerPacket_And_MaxDatagramBytes_Are_Enforced()
    {
        var packet = NetFlowTestPackets.BuildV5Packet(
            1_700_000_000,
            ("10.0.0.2", "10.0.0.3", 1000, 80, 6, 0x02, 1, 64),
            ("10.0.0.4", "10.0.0.5", 1001, 80, 6, 0x02, 1, 64));

        var tooMany = NetFlowParser.Parse(packet, Exporter, new NetFlowTemplateCache(), maxDatagramBytes: 8192, maxRecordsPerPacket: 1);
        Assert.False(tooMany.Success);
        Assert.Equal("NETFLOW_TOO_MANY_RECORDS", tooMany.ErrorCode);

        var oversized = NetFlowParser.Parse(packet, Exporter, new NetFlowTemplateCache(), maxDatagramBytes: 32, maxRecordsPerPacket: 512);
        Assert.False(oversized.Success);
        Assert.Equal("NETFLOW_OVERSIZED", oversized.ErrorCode);
    }

    [Fact]
    public void V9_Template_And_Data_FlowSet_Roundtrip_Succeeds()
    {
        var cache = new NetFlowTemplateCache();
        var templateSet = NetFlowTestPackets.BuildV9StandardFlowSet(256);
        var dataSet = NetFlowTestPackets.BuildSet(256, NetFlowTestPackets.BuildStandardDataRecord("10.1.1.1", "10.2.2.2", 12345, 8080, 6, 4096, 12));
        var packet = NetFlowTestPackets.BuildV9Packet(1_700_000_100, 7, templateSet, dataSet);

        var result = NetFlowParser.Parse(packet, Exporter, cache);

        Assert.True(result.Success);
        Assert.Equal((ushort)9, result.Version);
        Assert.Equal(1, cache.Count);
        var entry = Assert.Single(result.Entries);
        Assert.Equal("NETFLOW.V9.FLOW", entry.EventName);
        Assert.Equal("10.1.1.1", entry.ClientIp);
        Assert.Equal("10.2.2.2", entry.Attributes![TumLogAttributes.DestinationIp]);
        Assert.Equal("4096", entry.Attributes[TumLogAttributes.BytesReceived]);
        Assert.Equal("12", entry.Attributes["Packets"]);
    }

    [Fact]
    public void V9_Options_Template_FlowSet_Is_Cached_And_Applied()
    {
        var cache = new NetFlowTemplateCache();
        // Options template: templateId=260, scopeBytes=4 (1 scope field), optionBytes=4 (1 option field)
        var optPayload = new byte[14];
        BinaryPrimitives.WriteUInt16BigEndian(optPayload.AsSpan(0, 2), 260);
        BinaryPrimitives.WriteUInt16BigEndian(optPayload.AsSpan(2, 2), 4);
        BinaryPrimitives.WriteUInt16BigEndian(optPayload.AsSpan(4, 2), 4);
        BinaryPrimitives.WriteUInt16BigEndian(optPayload.AsSpan(6, 2), 2);   // scope: interface
        BinaryPrimitives.WriteUInt16BigEndian(optPayload.AsSpan(8, 2), 4);
        BinaryPrimitives.WriteUInt16BigEndian(optPayload.AsSpan(10, 2), 82); // option: interfaceName
        BinaryPrimitives.WriteUInt16BigEndian(optPayload.AsSpan(12, 2), 4);

        var dataPayload = new byte[8];
        BinaryPrimitives.WriteUInt32BigEndian(dataPayload, 17);
        Encoding.UTF8.GetBytes("eth0").CopyTo(dataPayload.AsSpan(4, 4));

        var packet = NetFlowTestPackets.BuildV9Packet(
            1_700_000_200,
            1,
            NetFlowTestPackets.BuildSet(1, optPayload),
            NetFlowTestPackets.BuildSet(260, dataPayload));

        var result = NetFlowParser.Parse(packet, Exporter, cache);

        Assert.True(result.Success);
        Assert.True(cache.TryGet(Exporter, 9, 1, 260, out var cached));
        Assert.True(cached!.IsOptionsTemplate);
        Assert.Equal((ushort)1, cached.ScopeFieldCount);
        var entry = Assert.Single(result.Entries);
        Assert.Equal("0", entry.Attributes!["Packets"]);
        Assert.Equal("eth0", entry.Attributes!["InterfaceName"]);
    }

    [Fact]
    public void V9_Unknown_Template_Skips_DataSet_Without_Failing_Packet()
    {
        var cache = new NetFlowTemplateCache();
        var dataSet = NetFlowTestPackets.BuildSet(300, NetFlowTestPackets.BuildStandardDataRecord("10.1.1.1", "10.2.2.2", 123, 456, 17, 100, 1));
        var packet = NetFlowTestPackets.BuildV9Packet(1_700_000_300, 1, dataSet);

        var result = NetFlowParser.Parse(packet, Exporter, cache);

        Assert.True(result.Success);
        Assert.Empty(result.Entries);
    }

    [Fact]
    public void V9_MaxTemplateFields_Exceeded_Returns_Failure()
    {
        var cache = new NetFlowTemplateCache(maxEntries: 10, maxFields: 2);
        var templateSet = NetFlowTestPackets.BuildSet(0, NetFlowTestPackets.BuildTemplatePayload(256, (8, 4, null), (12, 4, null), (7, 2, null)));
        var packet = NetFlowTestPackets.BuildV9Packet(1_700_000_300, 1, templateSet);

        var result = NetFlowParser.Parse(packet, Exporter, cache);

        Assert.False(result.Success);
        Assert.Equal("NETFLOW_TOO_MANY_FIELDS", result.ErrorCode);
    }

    [Fact]
    public void TemplateCache_Evicts_Lru_And_Expires_Ttl()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-01T00:00:00Z"));
        var cache = new NetFlowTemplateCache(maxEntries: 2, maxFields: 16, templateTimeoutSeconds: 30, timeProvider: clock);

        var t1 = new NetFlowTemplate(256, false, 0, [new NetFlowTemplateField(8, 4)]);
        var t2 = new NetFlowTemplate(257, false, 0, [new NetFlowTemplateField(12, 4)]);
        var t3 = new NetFlowTemplate(258, false, 0, [new NetFlowTemplateField(7, 2)]);

        cache.Set(Exporter, 9, 1, t1);
        cache.Set(Exporter, 9, 1, t2);
        Assert.True(cache.TryGet(Exporter, 9, 1, 256, out _)); // t1 is now MRU; t2 is LRU

        cache.Set(Exporter, 9, 1, t3); // evicts t2
        Assert.Equal(2, cache.Count);
        Assert.False(cache.TryGet(Exporter, 9, 1, 257, out _));
        Assert.True(cache.TryGet(Exporter, 9, 1, 256, out _));
        Assert.True(cache.TryGet(Exporter, 9, 1, 258, out _));

        clock.Advance(TimeSpan.FromSeconds(31));
        Assert.False(cache.TryGet(Exporter, 9, 1, 256, out _));
        Assert.False(cache.TryGet(Exporter, 9, 1, 258, out _));
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void Ipfix_Template_Enterprise_And_VariableLength_Data_Roundtrip_And_Withdraw()
    {
        var cache = new NetFlowTemplateCache();
        // Template 256: SrcIPv4 (8, len=4), AppName (96, len=65535 variable), Enterprise IE 42 PEN 9999 (len=2)
        var templateSet = NetFlowTestPackets.BuildSet(
            2,
            NetFlowTestPackets.BuildTemplatePayload(256, (8, 4, null), (96, 65535, null), (42, 2, 9999u)));

        var appBytes = Encoding.UTF8.GetBytes("curl");
        var dataPayload = new byte[4 + 1 + appBytes.Length + 2];
        IPAddress.Parse("10.5.5.5").GetAddressBytes().CopyTo(dataPayload.AsSpan(0, 4));
        dataPayload[4] = (byte)appBytes.Length;
        appBytes.CopyTo(dataPayload.AsSpan(5));
        BinaryPrimitives.WriteUInt16BigEndian(dataPayload.AsSpan(5 + appBytes.Length, 2), 777);

        var dataSet = NetFlowTestPackets.BuildSet(256, dataPayload);
        var packet = NetFlowTestPackets.BuildIpfixPacket(1_700_000_500, 42, templateSet, dataSet);

        var result = NetFlowParser.Parse(packet, Exporter, cache);

        Assert.True(result.Success);
        Assert.Equal((ushort)10, result.Version);
        var entry = Assert.Single(result.Entries);
        Assert.Equal("NETFLOW.V10.FLOW", entry.EventName);
        Assert.Equal("10.5.5.5", entry.ClientIp);
        Assert.Equal("curl", entry.Attributes!["ApplicationName"]);
        Assert.Equal("777", entry.Attributes["pen.9999.42"]);

        // Withdraw template 256 (fieldCount == 0)
        var withdrawSet = NetFlowTestPackets.BuildSet(2, NetFlowTestPackets.BuildTemplatePayload(256));
        var withdrawPacket = NetFlowTestPackets.BuildIpfixPacket(1_700_000_501, 42, withdrawSet);
        var withdrawResult = NetFlowParser.Parse(withdrawPacket, Exporter, cache);

        Assert.True(withdrawResult.Success);
        Assert.True(cache.TryGet(Exporter, 10, 42, 256, out _));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Ipfix_Directional_Counters_Are_Independent(bool reverse)
    {
        var template = NetFlowTestPackets.BuildTemplatePayload(256,
            ((ushort)(reverse ? 232 : 231), 1, null), ((ushort)(reverse ? 231 : 232), 1, null));
        var packet = NetFlowTestPackets.BuildIpfixPacket(1, 1, NetFlowTestPackets.BuildSet(2, template),
            NetFlowTestPackets.BuildSet(256, reverse ? [8, 3] : [3, 8]));
        var attributes = Assert.Single(NetFlowParser.Parse(packet, Exporter, new NetFlowTemplateCache()).Entries).Attributes!;
        Assert.Equal("3", attributes["InitiatorOctets"]);
        Assert.Equal("8", attributes["ResponderOctets"]);
    }

    [Fact]
    public void Ipfix_Template_Is_Session_Specific_And_Rejected_Redefinition_Is_Discarded()
    {
        var cache = new NetFlowTemplateCache();
        var original = NetFlowTestPackets.BuildSet(2, NetFlowTestPackets.BuildTemplatePayload(256, (2, 2, null)));
        var change = NetFlowTestPackets.BuildSet(2, NetFlowTestPackets.BuildTemplatePayload(256, (1, 2, null)));
        byte[] Packet(params byte[][] sets) => NetFlowTestPackets.BuildIpfixPacket(1, 1, sets);
        NetFlowParseResult Parse(int port, params byte[][] sets) =>
            NetFlowParser.Parse(Packet(sets), Exporter, cache, exporterPort: port);

        Assert.True(Parse(1001, original).Success);
        Assert.True(Parse(1002, change).Success);
        var rejected = Parse(1001, change, NetFlowTestPackets.BuildSet(256, [0, 7, 1]));
        Assert.Equal("NETFLOW_MALFORMED_PADDING", rejected.ErrorCode);
        var padded = NetFlowTestPackets.BuildSet(256, [0, 7, 0]);
        Assert.Equal("7", Assert.Single(Parse(1001, padded).Entries).Attributes!["Packets"]);
        Assert.Equal("7", Assert.Single(Parse(1002, padded).Entries).Attributes![TumLogAttributes.BytesReceived]);
    }

    [Fact]
    public void Unsupported_Version_Returns_Failure()
    {
        var packet = new byte[24];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(0, 2), 7);

        var result = NetFlowParser.Parse(packet, Exporter, new NetFlowTemplateCache());

        Assert.False(result.Success);
        Assert.Equal((ushort)7, result.Version);
        Assert.Equal("NETFLOW_UNSUPPORTED_VERSION", result.ErrorCode);
    }

    [Fact]
    public void Options_Validate_Accepts_Valid_Defaults_And_Configured_Port()
    {
        var defaults = new NetFlowListenerOptions();
        defaults.Validate();

        var configured = new NetFlowListenerOptions { UdpPort = 2055, BindAddress = "127.0.0.1" };
        configured.Validate();
    }

    public static TheoryData<string> InvalidOptionCases() => new()
    {
        "port_zero",
        "port_too_high",
        "bad_bind_address",
        "zero_queue_capacity",
        "zero_max_queue_bytes",
        "zero_max_datagram_bytes",
        "zero_max_records",
        "zero_cache_entries",
        "zero_template_fields",
        "zero_template_timeout"
    };

    [Theory]
    [MemberData(nameof(InvalidOptionCases))]
    public void Options_Validate_Rejects_Invalid_Configuration(string invalidCase)
    {
        var options = new NetFlowListenerOptions { UdpPort = 2055 };
        switch (invalidCase)
        {
            case "port_zero": options.UdpPort = 0; break;
            case "port_too_high": options.UdpPort = 70_000; break;
            case "bad_bind_address": options.BindAddress = "not-an-ip"; break;
            case "zero_queue_capacity": options.QueueCapacity = 0; break;
            case "zero_max_queue_bytes": options.MaxQueueBytes = 0; break;
            case "zero_max_datagram_bytes": options.MaxDatagramBytes = 0; break;
            case "zero_max_records": options.MaxRecordsPerPacket = 0; break;
            case "zero_cache_entries": options.MaxTemplateCacheEntries = 0; break;
            case "zero_template_fields": options.MaxTemplateFields = 0; break;
            case "zero_template_timeout": options.TemplateTimeoutSeconds = 0; break;
        }

        Assert.Throws<InvalidOperationException>(() => options.Validate());
    }

    [Fact]
    public void TemplateCache_UpdateRemove_And_ParserErrorPaths_WorkAsExpected()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero));
        var cache = new NetFlowTemplateCache(maxEntries: 8, templateTimeoutSeconds: 600, timeProvider: clock);
        var exporter = IPAddress.Parse("10.10.1.5");
        var t1 = new NetFlowTemplate(256, false, 0, new[] { new NetFlowTemplateField(8, 4) });
        var t2 = new NetFlowTemplate(256, false, 0, new[] { new NetFlowTemplateField(8, 4), new NetFlowTemplateField(12, 4) });

        cache.Set(exporter, version: 10, domainId: 1, t1, exporterPort: 5000);
        cache.Set(exporter, version: 10, domainId: 1, t2, exporterPort: 5000);
        Assert.True(cache.TryGet(exporter, 10, 1, 256, out var updated, exporterPort: 5000));
        Assert.Equal(2, updated!.Fields.Count);

        Assert.True(cache.Remove(exporter, 10, 1, 256, exporterPort: 5000));
        Assert.False(cache.Remove(exporter, 10, 1, 256, exporterPort: 5000));

        var t3 = new NetFlowTemplate(260, false, 0, new[] { new NetFlowTemplateField(8, 4) });
        cache.Set(exporter, version: 9, domainId: 2, t3);
        cache.RemoveDomain(exporter, version: 9, domainId: 2);
        Assert.False(cache.TryGet(exporter, 9, 2, 260, out _));

        var opts = new NetFlowListenerOptions();
        // Parse overload with options + invalid bounds
        var invalidBounds = NetFlowParser.Parse(new byte[] { 0x00, 0x05 }, exporter, cache, maxDatagramBytes: 0);
        Assert.False(invalidBounds.Success);
        Assert.Equal("NETFLOW_INVALID_BOUNDS", invalidBounds.ErrorCode);

        // Truncated v9 header (< 20 bytes)
        var truncV9 = NetFlowParser.Parse(new byte[] { 0x00, 0x09, 0x00, 0x01 }, exporter, cache, opts);
        Assert.False(truncV9.Success);
        Assert.Equal("NETFLOW_TRUNCATED", truncV9.ErrorCode);

        // IPFIX header (16 bytes) with declared length != datagram length
        var badIpfixLen = new byte[16];
        badIpfixLen[1] = 10;
        badIpfixLen[3] = 64;
        var ipfixLenErr = NetFlowParser.Parse(badIpfixLen, exporter, cache, opts);
        Assert.False(ipfixLenErr.Success);
        Assert.Equal("NETFLOW_MALFORMED_LENGTH", ipfixLenErr.ErrorCode);

        // v9 header (20 bytes) with 2-byte trailing truncated FlowSet header
        var truncFlowSet = new byte[22];
        truncFlowSet[1] = 9;
        truncFlowSet[3] = 1;
        var fsTruncErr = NetFlowParser.Parse(truncFlowSet, exporter, cache, opts);
        Assert.False(fsTruncErr.Success);
        Assert.Equal("NETFLOW_TRUNCATED", fsTruncErr.ErrorCode);

        // v9 header (20 bytes) + FlowSet length < 4
        var badFlowSet = new byte[24];
        badFlowSet[1] = 9;
        badFlowSet[3] = 1;
        badFlowSet[21] = 1;
        badFlowSet[23] = 2;
        var fsLenErr = NetFlowParser.Parse(badFlowSet, exporter, cache, opts);
        Assert.False(fsLenErr.Success);
        Assert.Equal("NETFLOW_MALFORMED_LENGTH", fsLenErr.ErrorCode);
    }

    private sealed class FakeTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _utcNow = initialUtc;
        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
        public override DateTimeOffset GetUtcNow() => _utcNow;
    }
}
