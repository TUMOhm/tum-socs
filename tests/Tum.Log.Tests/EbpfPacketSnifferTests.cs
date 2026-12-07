using System.Buffers.Binary;
using System.Text;
using Tum.Log.Core.Models.Ebpf;
using Tum.Log.Infrastructure.Ebpf;
using Tum.Trust.Security.Infrastructure.Ingestion;
using Xunit;

namespace Tum.Log.Tests;

public class EbpfPacketSnifferTests
{
    [Fact]
    public void IngestPacket_ValidTcpSynPacket_DetectsSynScanAndExtractsMetadata()
    {
        // Build mock Ethernet + IPv4 + TCP SYN packet
        var packet = CreateMockTcpPacket(
            srcIp: new byte[] { 192, 168, 1, 100 },
            dstIp: new byte[] { 10, 0, 0, 1 },
            srcPort: 54321,
            dstPort: 443,
            tcpFlags: 0x02 // SYN only
        );

        var sniffer = new EbpfPacketSniffer();
        var ev = sniffer.IngestPacket(packet, DateTime.UtcNow);

        Assert.NotNull(ev);
        Assert.Equal("TCP", ev!.Protocol);
        Assert.Equal("192.168.1.100", ev.SourceIp);
        Assert.Equal("10.0.0.1", ev.DestinationIp);
        Assert.Equal(54321, ev.SourcePort);
        Assert.Equal(443, ev.DestinationPort);
        Assert.False(ev.IsSynScan);
        Assert.Contains("SYN", ev.TcpFlags);

        var stats = sniffer.GetStatistics();
        Assert.Equal(1, stats.TotalPacketsCaptured);
        Assert.Equal(1, stats.TcpPackets);
        Assert.Equal(0, stats.SynScansDetected);
    }

    [Fact]
    public void IngestPacket_MultiPortTcpSynBurst_DetectsSynScanAboveThreshold()
    {
        var sniffer = new EbpfPacketSniffer();
        var baseTime = new DateTime(2026, 11, 27, 12, 0, 0, DateTimeKind.Utc);
        EbpfPacketEvent? lastEvent = null;

        for (ushort port = 20; port < 30; port++)
        {
            var packet = CreateMockTcpPacket(
                srcIp: new byte[] { 198, 51, 100, 77 },
                dstIp: new byte[] { 10, 0, 0, 1 },
                srcPort: (ushort)(40000 + port),
                dstPort: port,
                tcpFlags: 0x02 // SYN only
            );

            lastEvent = sniffer.IngestPacket(packet, baseTime.AddMilliseconds(port));
            if (port < 29)
            {
                Assert.False(lastEvent!.IsSynScan);
            }
        }

        Assert.NotNull(lastEvent);
        Assert.True(lastEvent!.IsSynScan);
        Assert.Equal(1, sniffer.GetStatistics().SynScansDetected);
    }

    [Fact]
    public void IngestPacket_ValidTlsClientHello_ExtractsRealSniExtension()
    {
        var sniffer = new EbpfPacketSniffer();
        var tlsPacket = CreateMockTlsClientHelloPacket(
            srcIp: new byte[] { 192, 168, 1, 20 },
            dstIp: new byte[] { 93, 184, 216, 34 },
            sniHost: "vault.tum.internal");

        var ev = sniffer.IngestPacket(tlsPacket, DateTime.UtcNow);

        Assert.NotNull(ev);
        Assert.Equal("vault.tum.internal", ev!.TlsSni);

        // Non-ClientHello payload containing ".com" text must NOT trigger fake SNI extraction
        var fakeTlsPacket = CreateMockTcpPacketWithPayload(
            srcIp: new byte[] { 192, 168, 1, 21 },
            dstIp: new byte[] { 93, 184, 216, 34 },
            srcPort: 50000,
            dstPort: 443,
            tcpFlags: 0x18,
            payload: Encoding.ASCII.GetBytes("\x16\x03\x03\x00\x20" + "random_data_evil.com_padding_bytes"));

        var fakeEv = sniffer.IngestPacket(fakeTlsPacket, DateTime.UtcNow);
        Assert.Null(fakeEv!.TlsSni);
    }

    [Fact]
    public void IngestPacket_ValidUdpDnsPacket_ExtractsDnsQuery()
    {
        // Build mock Ethernet + IPv4 + UDP DNS query packet for "api.tum.internal"
        var packet = CreateMockDnsPacket(
            srcIp: new byte[] { 192, 168, 1, 50 },
            dstIp: new byte[] { 8, 8, 8, 8 },
            domain: "api.tum.internal"
        );

        var sniffer = new EbpfPacketSniffer();
        var ev = sniffer.IngestPacket(packet, DateTime.UtcNow);

        Assert.NotNull(ev);
        Assert.Equal("UDP", ev!.Protocol);
        Assert.Equal("192.168.1.50", ev.SourceIp);
        Assert.Equal("8.8.8.8", ev.DestinationIp);
        Assert.Equal(53, ev.DestinationPort);
        Assert.Equal("api.tum.internal", ev.DnsQuery);

        var stats = sniffer.GetStatistics();
        Assert.Equal(1, stats.UdpPackets);
        Assert.Equal(1, stats.DnsQueriesExtracted);
    }

    [Fact]
    public async Task IngestPacket_WithRingBuffer_EnqueuesTelemetryLogEntry()
    {
        var received = new List<Tum.Trust.Security.Core.Models.Logging.TumLogEntry>();
        var tcs = new TaskCompletionSource<bool>();

        await using var ringBuffer = new TumRingBufferIngestor(
            new TumRingBufferOptions
            {
                Capacity = 100,
                BatchSize = 1,
                FlushIntervalMs = 10
            },
            (batch, ct) =>
            {
                lock (received)
                {
                    received.AddRange(batch);
                    tcs.TrySetResult(true);
                }
                return Task.CompletedTask;
            });

        var options = new EbpfSnifferOptions { AutoStreamToRingBuffer = true };
        var sniffer = new EbpfPacketSniffer(options, ringBuffer);

        var packet = CreateMockTcpPacket(
            srcIp: new byte[] { 10, 0, 0, 5 },
            dstIp: new byte[] { 10, 0, 0, 1 },
            srcPort: 12345,
            dstPort: 80,
            tcpFlags: 0x12 // SYN + ACK
        );

        var ev = sniffer.IngestPacket(packet, DateTime.UtcNow);

        Assert.NotNull(ev);
        Assert.False(ev!.IsSynScan);

        var completed = await Task.WhenAny(tcs.Task, Task.Delay(2000));
        Assert.Same(tcs.Task, completed);

        lock (received)
        {
            Assert.Single(received);
            Assert.Equal(Tum.Trust.Security.Core.Models.Logging.LogCategory.AuditTrail, received[0].Category);
            Assert.Contains("10.0.0.5", received[0].PayloadSanitized);
        }
    }

    private static byte[] Syn(int source, ushort dstPort = 80) => CreateMockTcpPacket(
        srcIp: new byte[] { 10, (byte)(source >> 16), (byte)(source >> 8), (byte)source },
        dstIp: new byte[] { 10, 0, 0, 1 }, srcPort: 40000, dstPort: dstPort, tcpFlags: 0x02);

    [Fact]
    public void Spoofed_Syn_Sources_Cannot_Grow_The_Tracker_Map_Past_Its_Cap()
    {
        var t0 = new DateTime(2026, 11, 27, 12, 0, 0, DateTimeKind.Utc);

        // All sources active: the new one past the cap goes untracked (and is counted).
        var full = new EbpfPacketSniffer();
        for (int i = 0; i <= BoundedTrackerMapCap; i++)
        {
            full.IngestPacket(Syn(i), t0);
        }

        Assert.Equal(1, full.GetStatistics().UntrackedSynSources);

        // Sources idle for longer than the scan window are swept, so a new source is tracked again.
        var idle = new EbpfPacketSniffer();
        for (int i = 0; i < BoundedTrackerMapCap; i++)
        {
            idle.IngestPacket(Syn(i), t0);
        }

        idle.IngestPacket(Syn(BoundedTrackerMapCap), t0.AddMinutes(2));
        Assert.Equal(0, idle.GetStatistics().UntrackedSynSources);
    }

    private const int BoundedTrackerMapCap = 10_000;

    /// <summary>Records enqueue calls synchronously, so streaming decisions are checked without a worker thread.</summary>
    private sealed class RecordingRingBuffer(bool accept = true) : Tum.Trust.Security.Core.Interfaces.Logging.ITumRingBufferIngestor
    {
        public List<Tum.Trust.Security.Core.Models.Logging.TumLogEntry> Enqueued { get; } = new();
        public bool TryEnqueue(Tum.Trust.Security.Core.Models.Logging.TumLogEntry entry) { Enqueued.Add(entry); return accept; }
        public ValueTask<bool> EnqueueAsync(Tum.Trust.Security.Core.Models.Logging.TumLogEntry entry, CancellationToken cancellationToken = default) => new(TryEnqueue(entry));
        public Task FlushAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Tum.Trust.Security.Core.Models.Logging.RingBufferIngestionStats GetStats() => new();
        public int CurrentQueueDepth => 0;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        public void Dispose() { }
    }

    [Fact]
    public void Kernel_Packets_Stream_Only_The_Scan_Alert_Once_Per_Source()
    {
        var ringBuffer = new RecordingRingBuffer();
        var sniffer = new EbpfPacketSniffer(new EbpfSnifferOptions { AutoStreamToRingBuffer = true }, ringBuffer);
        var t0 = new DateTime(2026, 11, 27, 12, 0, 0, DateTimeKind.Utc);

        sniffer.IngestPacket(CreateMockTcpPacket(new byte[] { 10, 0, 0, 9 }, new byte[] { 10, 0, 0, 1 }, 443, 50000, 0x10), t0, streamEveryPacket: false);
        for (ushort port = 1; port <= 30; port++)   // detected from the 10th port on
        {
            sniffer.IngestPacket(Syn(7, port), t0.AddMilliseconds(port), streamEveryPacket: false);
        }

        var only = Assert.Single(ringBuffer.Enqueued);
        Assert.Equal("Network.eBPF.SynScan", only.EventName);
        Assert.True(sniffer.GetStatistics().SynScansDetected >= 20);   // analysis still sees every packet
    }

    [Fact]
    public void Refused_RingBuffer_Entries_Are_Counted()
    {
        var sniffer = new EbpfPacketSniffer(new EbpfSnifferOptions { AutoStreamToRingBuffer = true }, new RecordingRingBuffer(accept: false));
        sniffer.IngestPacket(Syn(1), DateTime.UtcNow);
        sniffer.IngestPacket(Syn(2), DateTime.UtcNow);
        Assert.Equal(2, sniffer.GetStatistics().RingBufferRejected);
    }

    private static byte[] CreateMockTcpPacket(byte[] srcIp, byte[] dstIp, ushort srcPort, ushort dstPort, byte tcpFlags)
    {
        var list = new List<byte>();

        // Ethernet (14 bytes)
        list.AddRange(new byte[6]); // Dst MAC
        list.AddRange(new byte[6]); // Src MAC
        list.AddRange(new byte[] { 0x08, 0x00 }); // EtherType IPv4

        // IPv4 Header (20 bytes)
        list.Add(0x45); // Ver 4, IHL 5 (20 bytes)
        list.Add(0x00); // DSCP/ECN
        list.AddRange(new byte[] { 0x00, 40 }); // Total Length (20 IP + 20 TCP)
        list.AddRange(new byte[] { 0x12, 0x34 }); // Identification
        list.AddRange(new byte[] { 0x40, 0x00 }); // Flags / Frag
        list.Add(64); // TTL
        list.Add(6);  // Protocol TCP
        list.AddRange(new byte[] { 0x00, 0x00 }); // Checksum
        list.AddRange(srcIp);
        list.AddRange(dstIp);

        // TCP Header (20 bytes)
        byte[] spBytes = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(spBytes, srcPort);
        list.AddRange(spBytes);

        byte[] dpBytes = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(dpBytes, dstPort);
        list.AddRange(dpBytes);

        list.AddRange(new byte[] { 0x00, 0x00, 0x00, 0x01 }); // Seq
        list.AddRange(new byte[] { 0x00, 0x00, 0x00, 0x00 }); // Ack
        list.Add(0x50); // Data offset (5 * 4 = 20 bytes)
        list.Add(tcpFlags); // Flags
        list.AddRange(new byte[] { 0x72, 0x10 }); // Window
        list.AddRange(new byte[] { 0x00, 0x00 }); // Checksum
        list.AddRange(new byte[] { 0x00, 0x00 }); // Urgent

        return list.ToArray();
    }

    private static byte[] CreateMockDnsPacket(byte[] srcIp, byte[] dstIp, string domain)
    {
        var list = new List<byte>();

        // Ethernet (14 bytes)
        list.AddRange(new byte[12]);
        list.AddRange(new byte[] { 0x08, 0x00 });

        // IPv4 Header (20 bytes)
        list.Add(0x45);
        list.Add(0x00);
        list.AddRange(new byte[] { 0x00, 60 });
        list.AddRange(new byte[] { 0x00, 0x01 });
        list.AddRange(new byte[] { 0x00, 0x00 });
        list.Add(64);
        list.Add(17); // UDP
        list.AddRange(new byte[] { 0x00, 0x00 });
        list.AddRange(srcIp);
        list.AddRange(dstIp);

        // UDP Header (8 bytes)
        list.AddRange(new byte[] { 0xC0, 0x01 }); // Src port 49153
        list.AddRange(new byte[] { 0x00, 53 });     // Dst port 53 (DNS)
        list.AddRange(new byte[] { 0x00, 32 });     // Length
        list.AddRange(new byte[] { 0x00, 0x00 }); // Checksum

        // DNS Header (12 bytes)
        list.AddRange(new byte[] { 0x12, 0x34 }); // Tx ID
        list.AddRange(new byte[] { 0x01, 0x00 }); // Standard query
        list.AddRange(new byte[] { 0x00, 0x01 }); // QDCOUNT 1
        list.AddRange(new byte[] { 0x00, 0x00 }); // ANCOUNT 0
        list.AddRange(new byte[] { 0x00, 0x00 }); // NSCOUNT 0
        list.AddRange(new byte[] { 0x00, 0x00 }); // ARCOUNT 0

        // DNS Question QNAME (e.g., 3 a p i 3 t u m 8 i n t e r n a l 0)
        var parts = domain.Split('.');
        foreach (var part in parts)
        {
            list.Add((byte)part.Length);
            list.AddRange(Encoding.ASCII.GetBytes(part));
        }
        list.Add(0x00); // Terminating null

        list.AddRange(new byte[] { 0x00, 0x01 }); // QTYPE A
        list.AddRange(new byte[] { 0x00, 0x01 }); // QCLASS IN

        return list.ToArray();
    }

    private static byte[] CreateMockTcpPacketWithPayload(byte[] srcIp, byte[] dstIp, ushort srcPort, ushort dstPort, byte tcpFlags, byte[] payload)
    {
        var header = CreateMockTcpPacket(srcIp, dstIp, srcPort, dstPort, tcpFlags);
        var full = new byte[header.Length + payload.Length];
        Buffer.BlockCopy(header, 0, full, 0, header.Length);
        Buffer.BlockCopy(payload, 0, full, header.Length, payload.Length);
        BinaryPrimitives.WriteUInt16BigEndian(full.AsSpan(16, 2), (ushort)(20 + 20 + payload.Length));
        return full;
    }

    private static byte[] CreateMockTlsClientHelloPacket(byte[] srcIp, byte[] dstIp, string sniHost)
    {
        byte[] hostBytes = Encoding.ASCII.GetBytes(sniHost);

        // server_name extension payload: listLen(2) + type(1=0x00) + hostLen(2) + hostBytes
        var sniData = new List<byte>();
        ushort listLen = (ushort)(3 + hostBytes.Length);
        sniData.Add((byte)(listLen >> 8));
        sniData.Add((byte)(listLen & 0xFF));
        sniData.Add(0x00); // host_name
        sniData.Add((byte)(hostBytes.Length >> 8));
        sniData.Add((byte)(hostBytes.Length & 0xFF));
        sniData.AddRange(hostBytes);

        // Extensions block: extType(2=0x0000) + extLen(2) + sniData
        var extBlock = new List<byte>();
        extBlock.AddRange(new byte[] { 0x00, 0x00 });
        extBlock.Add((byte)(sniData.Count >> 8));
        extBlock.Add((byte)(sniData.Count & 0xFF));
        extBlock.AddRange(sniData);

        // ClientHello body
        var clientHello = new List<byte>();
        clientHello.AddRange(new byte[] { 0x03, 0x03 }); // TLS 1.2
        clientHello.AddRange(new byte[32]); // Random
        clientHello.Add(0x00); // SessionID len 0
        clientHello.AddRange(new byte[] { 0x00, 0x02, 0x13, 0x01 }); // CipherSuites len 2
        clientHello.AddRange(new byte[] { 0x01, 0x00 }); // CompressionMethods len 1 (null)
        clientHello.Add((byte)(extBlock.Count >> 8));
        clientHello.Add((byte)(extBlock.Count & 0xFF));
        clientHello.AddRange(extBlock);

        // Handshake header: 0x01 + 3-byte length
        var handshake = new List<byte>
        {
            0x01,
            (byte)((clientHello.Count >> 16) & 0xFF),
            (byte)((clientHello.Count >> 8) & 0xFF),
            (byte)(clientHello.Count & 0xFF)
        };
        handshake.AddRange(clientHello);

        // TLS record header: 0x16 0x03 0x01 + 2-byte length
        var tlsRecord = new List<byte>
        {
            0x16, 0x03, 0x01,
            (byte)(handshake.Count >> 8),
            (byte)(handshake.Count & 0xFF)
        };
        tlsRecord.AddRange(handshake);

        return CreateMockTcpPacketWithPayload(srcIp, dstIp, 54321, 443, 0x18, tlsRecord.ToArray());
    }
}
