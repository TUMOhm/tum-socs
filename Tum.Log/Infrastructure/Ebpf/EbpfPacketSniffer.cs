// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Log.Core.Models.Ebpf;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Ebpf;

/// <summary>
/// Network Packet &amp; Frame Telemetry Parser.
/// Parses raw link-layer Ethernet, IPv4, TCP, UDP, DNS, and TLS SNI frames (received via raw socket, AF_XDP, or pcap),
/// detecting port scans and streaming telemetry into the OpenSIEM RingBuffer.
/// </summary>
public class EbpfPacketSniffer : IEbpfPacketSniffer
{
    private sealed class SynSourceTracker
    {
        private readonly Queue<(DateTime Timestamp, int Port)> _synEvents = new();
        private readonly object _gate = new();
        private DateTime _newest;
        private DateTime _reported = DateTime.MinValue;

        public bool IdleBefore(DateTime cutoff)
        {
            lock (_gate)
            {
                return _newest < cutoff;
            }
        }

        /// <summary>True at most once per window for this source, so an ongoing scan streams one alert, not one per SYN.</summary>
        public bool TryMarkReported(DateTime timestamp, TimeSpan window)
        {
            lock (_gate)
            {
                if (_reported != DateTime.MinValue && timestamp - _reported < window)
                {
                    return false;
                }

                _reported = timestamp;
                return true;
            }
        }

        public bool RecordSynAndCheckScan(DateTime timestamp, int dstPort, TimeSpan window, int distinctPortThreshold, int totalSynThreshold)
        {
            DateTime effectiveTs = timestamp == default ? DateTime.UtcNow : timestamp;
            DateTime cutoff = effectiveTs - window;

            lock (_gate)
            {
                while (_synEvents.Count > 0 && _synEvents.Peek().Timestamp < cutoff)
                {
                    _synEvents.Dequeue();
                }

                _synEvents.Enqueue((effectiveTs, dstPort));
                if (effectiveTs > _newest)
                {
                    _newest = effectiveTs;
                }

                if (_synEvents.Count >= totalSynThreshold)
                {
                    return true;
                }

                var distinctPorts = new HashSet<int>();
                foreach (var ev in _synEvents)
                {
                    distinctPorts.Add(ev.Port);
                    if (distinctPorts.Count >= distinctPortThreshold)
                    {
                        return true;
                    }
                }

                return false;
            }
        }
    }

    private static readonly TimeSpan SynScanWindow = TimeSpan.FromSeconds(60);
    private const int SynScanDistinctPortThreshold = 10;
    private const int SynScanTotalSynThreshold = 20;

    private readonly EbpfSnifferOptions _options;
    private readonly ITumRingBufferIngestor? _ringBuffer;
    private readonly ConcurrentDictionary<string, SynSourceTracker> _synTrackers = new(StringComparer.Ordinal);

    private long _trackerSweepTicks;
    private long _untrackedSynSources;
    private long _ringBufferRejected;
    private long _totalPacketsCaptured;
    private long _totalBytesCaptured;
    private long _tcpPackets;
    private long _udpPackets;
    private long _icmpPackets;
    private long _synScansDetected;
    private long _dnsQueriesExtracted;
    private bool _isRunning;
    private KernelProbeHost? _kernel;

    public bool IsRunning => _isRunning;

    public EbpfPacketSniffer(EbpfSnifferOptions? options = null, ITumRingBufferIngestor? ringBuffer = null)
    {
        _options = options ?? new EbpfSnifferOptions();
        _ringBuffer = ringBuffer;
    }

    /// <inheritdoc />
    public async ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        _isRunning = true;
        if (_options.EnableKernelProbes && _kernel == null)
        {
            var kernel = new KernelProbeHost(KernelProbeScripts.PacketScript, line =>
            {
                // Every received packet is analysed, but only scan alerts are streamed: per-packet RingBuffer entries
                // would include the SIEM's own traffic (ledger write -> network reply -> ledger write).
                if (KernelProbeScripts.ParsePacketLine(line) is { } packet && IngestPacket(packet.Frame, DateTime.UtcNow, streamEveryPacket: false) is { } ev)
                {
                    ev.InterfaceName = packet.Interface;
                }
            }, _options.BpftracePath);
            _kernel = kernel;
            await kernel.StartAsync(TimeSpan.FromSeconds(15), cancellationToken).ConfigureAwait(false);   // false: Status says why; analysis still works
        }
    }

    /// <inheritdoc />
    public async ValueTask StopAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _kernel, null) is { } kernel)
        {
            await kernel.StopAsync().ConfigureAwait(false);
        }

        _isRunning = false;
    }

    /// <inheritdoc />
    public EbpfSnifferStats GetStatistics() => new()
    {
        TotalPacketsCaptured = Interlocked.Read(ref _totalPacketsCaptured),
        TotalBytesCaptured = Interlocked.Read(ref _totalBytesCaptured),
        TcpPackets = Interlocked.Read(ref _tcpPackets),
        UdpPackets = Interlocked.Read(ref _udpPackets),
        IcmpPackets = Interlocked.Read(ref _icmpPackets),
        SynScansDetected = Interlocked.Read(ref _synScansDetected),
        DnsQueriesExtracted = Interlocked.Read(ref _dnsQueriesExtracted),
        UntrackedSynSources = Interlocked.Read(ref _untrackedSynSources),
        RingBufferRejected = Interlocked.Read(ref _ringBufferRejected),
        KernelProbeStatus = _kernel?.Status ?? (_options.EnableKernelProbes ? "not started" : "disabled"),
        KernelEventsReceived = _kernel?.Received ?? 0,
        KernelEventsLost = _kernel?.Lost ?? 0,
        KernelEventsPerSecond = _kernel?.EventsPerSecond ?? 0
    };

    /// <inheritdoc />
    public EbpfPacketEvent? IngestPacket(byte[] rawPacketBytes, DateTime timestamp) => IngestPacket(rawPacketBytes, timestamp, streamEveryPacket: true);

    /// <summary>Analyses one frame; with <paramref name="streamEveryPacket"/> false (kernel probes) only scan alerts reach the RingBuffer, once per source per window.</summary>
    public EbpfPacketEvent? IngestPacket(byte[] rawPacketBytes, DateTime timestamp, bool streamEveryPacket)
    {
        bool streamScan = false;
        if (rawPacketBytes == null || rawPacketBytes.Length < 14) return null;

        Interlocked.Increment(ref _totalPacketsCaptured);
        Interlocked.Add(ref _totalBytesCaptured, rawPacketBytes.Length);

        // 1. Ethernet Header (14 bytes)
        ushort etherType = BinaryPrimitives.ReadUInt16BigEndian(rawPacketBytes.AsSpan(12, 2));
        if (etherType != 0x0800) // Focus on IPv4 (0x0800)
        {
            return null;
        }

        if (rawPacketBytes.Length < 34) return null; // Min IPv4 + Eth

        // 2. IPv4 Header
        int ipHeaderStart = 14;
        byte verIhl = rawPacketBytes[ipHeaderStart];
        int ihl = (verIhl & 0x0F) * 4;
        if (ihl < 20 || rawPacketBytes.Length < ipHeaderStart + ihl) return null;

        byte protocolNum = rawPacketBytes[ipHeaderStart + 9];
        string srcIp = $"{rawPacketBytes[ipHeaderStart + 12]}.{rawPacketBytes[ipHeaderStart + 13]}.{rawPacketBytes[ipHeaderStart + 14]}.{rawPacketBytes[ipHeaderStart + 15]}";
        string dstIp = $"{rawPacketBytes[ipHeaderStart + 16]}.{rawPacketBytes[ipHeaderStart + 17]}.{rawPacketBytes[ipHeaderStart + 18]}.{rawPacketBytes[ipHeaderStart + 19]}";

        var packetEvent = new EbpfPacketEvent
        {
            Timestamp = timestamp,
            InterfaceName = _options.InterfaceName,
            SourceIp = srcIp,
            DestinationIp = dstIp,
            PacketSizeBytes = rawPacketBytes.Length
        };

        int transportStart = ipHeaderStart + ihl;

        // 3. TCP Protocol (6)
        if (protocolNum == 6 && rawPacketBytes.Length >= transportStart + 20)
        {
            Interlocked.Increment(ref _tcpPackets);
            packetEvent.Protocol = "TCP";
            packetEvent.SourcePort = BinaryPrimitives.ReadUInt16BigEndian(rawPacketBytes.AsSpan(transportStart, 2));
            packetEvent.DestinationPort = BinaryPrimitives.ReadUInt16BigEndian(rawPacketBytes.AsSpan(transportStart + 2, 2));

            byte flagsByte = rawPacketBytes[transportStart + 13];
            var flagsBuilder = new StringBuilder();
            if ((flagsByte & 0x02) != 0) flagsBuilder.Append("SYN ");
            if ((flagsByte & 0x10) != 0) flagsBuilder.Append("ACK ");
            if ((flagsByte & 0x01) != 0) flagsBuilder.Append("FIN ");
            if ((flagsByte & 0x04) != 0) flagsBuilder.Append("RST ");
            if ((flagsByte & 0x08) != 0) flagsBuilder.Append("PSH ");

            packetEvent.TcpFlags = flagsBuilder.ToString().Trim();

            // Detect SYN Scan via sliding-window threshold (>= 10 distinct dst ports or >= 20 SYNs without ACK)
            if ((flagsByte & 0x02) != 0 && (flagsByte & 0x10) == 0)
            {
                DateTime effectiveTs = timestamp == default ? DateTime.UtcNow : timestamp;
                DateTime idleCutoff = effectiveTs - SynScanWindow;
                var tracker = BoundedTrackerMap.GetOrAdd(_synTrackers, srcIp, static () => new SynSourceTracker(),
                    t => t.IdleBefore(idleCutoff), ref _trackerSweepTicks);
                if (tracker == null)
                {
                    Interlocked.Increment(ref _untrackedSynSources);
                }
                else if (tracker.RecordSynAndCheckScan(timestamp, packetEvent.DestinationPort, SynScanWindow, SynScanDistinctPortThreshold, SynScanTotalSynThreshold))
                {
                    packetEvent.IsSynScan = true;
                    Interlocked.Increment(ref _synScansDetected);
                    streamScan = tracker.TryMarkReported(effectiveTs, SynScanWindow);
                }
            }

            int tcpDataOffset = ((rawPacketBytes[transportStart + 12] >> 4) & 0x0F) * 4;
            int payloadStart = transportStart + tcpDataOffset;

            // Extract TLS SNI on Port 443
            if (_options.EnableTlsSniExtraction && (packetEvent.DestinationPort == 443 || packetEvent.SourcePort == 443))
            {
                if (tcpDataOffset >= 20 && rawPacketBytes.Length > payloadStart + 5 && rawPacketBytes[payloadStart] == 0x16)
                {
                    packetEvent.TlsSni = ExtractTlsSni(rawPacketBytes, payloadStart);
                }
            }

            if (tcpDataOffset >= 20 && rawPacketBytes.Length > payloadStart)
            {
                int len = Math.Min(_options.MaxPayloadSnippetLength, rawPacketBytes.Length - payloadStart);
                packetEvent.PayloadSnippet = Encoding.ASCII.GetString(rawPacketBytes, payloadStart, len);
            }
        }
        // 4. UDP Protocol (17)
        else if (protocolNum == 17 && rawPacketBytes.Length >= transportStart + 8)
        {
            Interlocked.Increment(ref _udpPackets);
            packetEvent.Protocol = "UDP";
            packetEvent.SourcePort = BinaryPrimitives.ReadUInt16BigEndian(rawPacketBytes.AsSpan(transportStart, 2));
            packetEvent.DestinationPort = BinaryPrimitives.ReadUInt16BigEndian(rawPacketBytes.AsSpan(transportStart + 2, 2));

            int payloadStart = transportStart + 8;
            if (_options.EnableDnsExtraction && (packetEvent.DestinationPort == 53 || packetEvent.SourcePort == 53))
            {
                packetEvent.DnsQuery = ExtractDnsQuery(rawPacketBytes, payloadStart);
                if (packetEvent.DnsQuery != null)
                {
                    Interlocked.Increment(ref _dnsQueriesExtracted);
                }
            }

            if (rawPacketBytes.Length > payloadStart)
            {
                int len = Math.Min(_options.MaxPayloadSnippetLength, rawPacketBytes.Length - payloadStart);
                packetEvent.PayloadSnippet = Encoding.ASCII.GetString(rawPacketBytes, payloadStart, len);
            }
        }
        // 5. ICMP (1)
        else if (protocolNum == 1)
        {
            Interlocked.Increment(ref _icmpPackets);
            packetEvent.Protocol = "ICMP";
        }

        // 6. Auto-Stream to RingBuffer
        if (_options.AutoStreamToRingBuffer && _ringBuffer != null && (streamEveryPacket || streamScan))
        {
            var logEntry = new TumLogEntry
            {
                TimestampUtc = timestamp,
                EventName = packetEvent.IsSynScan ? "Network.eBPF.SynScan" : "Network.eBPF.Packet",
                Category = packetEvent.IsSynScan ? LogCategory.SecurityThreat : LogCategory.AuditTrail,
                Severity = packetEvent.IsSynScan ? "Warning" : "Information",
                ClientIp = packetEvent.SourceIp,
                RequestPath = $"{packetEvent.DestinationIp}:{packetEvent.DestinationPort}",
                PayloadSanitized = $"eBPF {packetEvent.Protocol} {packetEvent.SourceIp}:{packetEvent.SourcePort} -> {packetEvent.DestinationIp}:{packetEvent.DestinationPort} [{packetEvent.TcpFlags}] SNI:{packetEvent.TlsSni} DNS:{packetEvent.DnsQuery}",
                ApplicationName = "TUMSocs-eBPF"
            };

            if (!_ringBuffer.TryEnqueue(logEntry))
            {
                Interlocked.Increment(ref _ringBufferRejected);
            }
        }

        return packetEvent;
    }

    private static string? ExtractDnsQuery(byte[] packet, int payloadStart)
    {
        // DNS header is 12 bytes
        int qStart = payloadStart + 12;
        if (packet.Length <= qStart) return null;

        var qname = new StringBuilder();
        int idx = qStart;

        while (idx < packet.Length)
        {
            byte labelLen = packet[idx++];
            if (labelLen == 0 || idx + labelLen > packet.Length) break;

            if (qname.Length > 0) qname.Append('.');
            qname.Append(Encoding.ASCII.GetString(packet, idx, labelLen));
            idx += labelLen;
        }

        return qname.Length > 0 ? qname.ToString() : null;
    }

    private static string? ExtractTlsSni(byte[] packet, int payloadStart)
    {
        // TLS Record Header: ContentType(1)=0x16, Version(2), Length(2)
        if (payloadStart + 5 > packet.Length || packet[payloadStart] != 0x16)
        {
            return null;
        }

        ushort recordLength = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(payloadStart + 3, 2));
        int recordEnd = Math.Min(packet.Length, payloadStart + 5 + recordLength);
        int pos = payloadStart + 5;

        // Handshake Header: HandshakeType(1)=0x01 (ClientHello), Length(3)
        if (pos + 4 > recordEnd || packet[pos] != 0x01)
        {
            return null;
        }
        pos += 4;

        // ClientHello: ClientVersion(2) + Random(32)
        if (pos + 34 > recordEnd)
        {
            return null;
        }
        pos += 34;

        // SessionID: Length(1) + bytes
        if (pos + 1 > recordEnd)
        {
            return null;
        }
        int sessionIdLen = packet[pos++];
        if (pos + sessionIdLen > recordEnd)
        {
            return null;
        }
        pos += sessionIdLen;

        // CipherSuites: Length(2) + bytes
        if (pos + 2 > recordEnd)
        {
            return null;
        }
        ushort cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(pos, 2));
        pos += 2;
        if (pos + cipherSuitesLen > recordEnd)
        {
            return null;
        }
        pos += cipherSuitesLen;

        // CompressionMethods: Length(1) + bytes
        if (pos + 1 > recordEnd)
        {
            return null;
        }
        int compressionLen = packet[pos++];
        if (pos + compressionLen > recordEnd)
        {
            return null;
        }
        pos += compressionLen;

        // Extensions: Length(2)
        if (pos + 2 > recordEnd)
        {
            return null;
        }
        ushort extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(pos, 2));
        pos += 2;
        int extensionsEnd = Math.Min(recordEnd, pos + extensionsLen);

        while (pos + 4 <= extensionsEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(pos, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(pos + 2, 2));
            pos += 4;

            if (pos + extLen > extensionsEnd)
            {
                break;
            }

            if (extType == 0x0000 && extLen >= 5) // server_name extension
            {
                ushort serverNameListLen = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(pos, 2));
                int namePos = pos + 2;
                int nameListEnd = Math.Min(pos + extLen, namePos + serverNameListLen);

                while (namePos + 3 <= nameListEnd)
                {
                    byte nameType = packet[namePos];
                    ushort nameLen = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(namePos + 1, 2));
                    namePos += 3;

                    if (namePos + nameLen > nameListEnd)
                    {
                        break;
                    }

                    if (nameType == 0x00 && nameLen > 0) // host_name
                    {
                        return Encoding.ASCII.GetString(packet, namePos, nameLen);
                    }

                    namePos += nameLen;
                }
            }

            pos += extLen;
        }

        return null;
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref _kernel, null)?.StopAsync().GetAwaiter().GetResult();
        _isRunning = false;
        _synTrackers.Clear();
        GC.SuppressFinalize(this);
    }
}
