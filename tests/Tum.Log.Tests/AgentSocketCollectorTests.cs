// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Xunit;

namespace Tum.Log.Tests;

public sealed class AgentSocketCollectorTests
{
    [Fact]
    public void LinuxProcParser_Correlates_Tcp_Tcp6_Udp_Udp6_With_Pid_Comm_And_Cmdline()
    {
        string root = Path.Combine(Path.GetTempPath(), $"proc_sock_{Guid.NewGuid():N}");
        try
        {
            string netDir = Path.Combine(root, "net");
            Directory.CreateDirectory(netDir);

            // 0100007F:0035 = 127.0.0.1:53 (LISTEN, inode 1001)
            // 0A000001:9C40 = 1.0.0.10:40000 -> 08080808:01BB = 8.8.8.8:443 (ESTABLISHED, inode 1002)
            // 00000000:0050 -> 00000000:0000 (TIME_WAIT, inode 0 -> no owner)
            File.WriteAllText(Path.Combine(netDir, "tcp"), """
                  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
                   1: 0A000001:9C40 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1002 1 0000000000000000 20 4 30 10 -1
                   2: 00000000:0050 00000000:0000 06 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000 100 0 0 10 0
                """);

            // 00000000000000000000000001000000:01BB = [::1]:443 (LISTEN, inode 2001)
            File.WriteAllText(Path.Combine(netDir, "tcp6"), """
                  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 00000000000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0000000000000000 100 0 0 10 0
                """);

            // UDP bound on 0.0.0.0:5353 (st=07 -> BOUND, inode 3001)
            File.WriteAllText(Path.Combine(netDir, "udp"), """
                  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
                   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 3001 2 0000000000000000 0
                """);

            // UDP6 bound on [::]:546 (inode 4001 -> no matching fd -> null owner)
            File.WriteAllText(Path.Combine(netDir, "udp6"), """
                  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
                   0: 00000000000000000000000000000000:0222 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4001 2 0000000000000000 0
                """);

            // Create /proc/4242 (owns inodes 1001 and 2001) and /proc/5150 (owns inode 1002 and 3001)
            CreateProcPidFixture(root, 4242, "nginx\n", "/usr/sbin/nginx\0-g\0daemon off;\0", ["3", "4"]);
            CreateProcPidFixture(root, 5150, "curl\n", "/usr/bin/curl\0https://example.com\0", ["5", "6", "7"]);

            var fakeLinks = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [Path.Combine(root, "4242", "fd", "3")] = "socket:[1001]",
                [Path.Combine(root, "4242", "fd", "4")] = "socket:[2001]",
                [Path.Combine(root, "5150", "fd", "5")] = "pipe:[9999]",
                [Path.Combine(root, "5150", "fd", "6")] = "socket:[1002]",
                [Path.Combine(root, "5150", "fd", "7")] = "socket:[3001]",
            };

            SocketCorrelationSnapshot snapshot = SocketConnectionCollector.CollectLinuxSnapshot(
                root,
                maxConnections: 100,
                readLinkTarget: path => fakeLinks.TryGetValue(path, out string? target) ? target : null);

            Assert.True(snapshot.PlatformSupported);
            Assert.Equal(6, snapshot.Connections.Count);

            AgentSocketConnectionItem tcpListen = snapshot.Connections[0];
            Assert.Equal("TCP", tcpListen.Protocol);
            Assert.Equal("127.0.0.1", tcpListen.LocalAddress);
            Assert.Equal(53, tcpListen.LocalPort);
            Assert.Null(tcpListen.RemoteAddress);
            Assert.Null(tcpListen.RemotePort);
            Assert.Equal("LISTEN", tcpListen.State);
            Assert.Equal(4242, tcpListen.Pid);
            Assert.Equal("nginx", tcpListen.ProcessName);
            Assert.Equal("/usr/sbin/nginx -g daemon off;", tcpListen.CommandLine);
            Assert.Equal(1001UL, tcpListen.Inode);

            AgentSocketConnectionItem tcpEstab = snapshot.Connections[1];
            Assert.Equal("TCP", tcpEstab.Protocol);
            Assert.Equal("1.0.0.10", tcpEstab.LocalAddress);
            Assert.Equal(40000, tcpEstab.LocalPort);
            Assert.Equal("8.8.8.8", tcpEstab.RemoteAddress);
            Assert.Equal(443, tcpEstab.RemotePort);
            Assert.Equal("ESTABLISHED", tcpEstab.State);
            Assert.Equal(5150, tcpEstab.Pid);
            Assert.Equal("curl", tcpEstab.ProcessName);
            Assert.Equal("/usr/bin/curl https://example.com", tcpEstab.CommandLine);

            AgentSocketConnectionItem timeWait = snapshot.Connections[2];
            Assert.Equal("TIME_WAIT", timeWait.State);
            Assert.Null(timeWait.Pid);
            Assert.Null(timeWait.ProcessName);
            Assert.Null(timeWait.CommandLine);
            Assert.Null(timeWait.Inode);

            AgentSocketConnectionItem tcp6Listen = snapshot.Connections[3];
            Assert.Equal("TCP6", tcp6Listen.Protocol);
            Assert.Equal("::1", tcp6Listen.LocalAddress);
            Assert.Equal(443, tcp6Listen.LocalPort);
            Assert.Equal(4242, tcp6Listen.Pid);

            AgentSocketConnectionItem udpBound = snapshot.Connections[4];
            Assert.Equal("UDP", udpBound.Protocol);
            Assert.Equal(5353, udpBound.LocalPort);
            Assert.Equal("BOUND", udpBound.State);
            Assert.Equal(5150, udpBound.Pid);

            AgentSocketConnectionItem udp6Unowned = snapshot.Connections[5];
            Assert.Equal("UDP6", udp6Unowned.Protocol);
            Assert.Equal("::", udp6Unowned.LocalAddress);
            Assert.Equal(546, udp6Unowned.LocalPort);
            Assert.Null(udp6Unowned.Pid);
            Assert.Null(udp6Unowned.ProcessName);
            Assert.Equal(4001UL, udp6Unowned.Inode);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void LinuxProcParser_Respects_MaxConnections_Bound()
    {
        string root = Path.Combine(Path.GetTempPath(), $"proc_bound_{Guid.NewGuid():N}");
        try
        {
            string netDir = Path.Combine(root, "net");
            Directory.CreateDirectory(netDir);
            File.WriteAllText(Path.Combine(netDir, "tcp"), """
                  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0 0 0 0 0
                   1: 0100007F:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 101 1 0 0 0 0 0
                   2: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 102 1 0 0 0 0 0
                """);

            SocketCorrelationSnapshot snapshot = SocketConnectionCollector.CollectLinuxSnapshot(root, maxConnections: 2);
            Assert.Equal(2, snapshot.Connections.Count);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void CollectSnapshot_OnSupportedOs_Observes_Real_Listener_With_Owning_Pid()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            return;
        }

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        SocketCorrelationSnapshot snapshot = SocketConnectionCollector.CollectSnapshot(maxConnections: 2000);

        Assert.True(snapshot.PlatformSupported);
        Assert.NotEmpty(snapshot.Connections);

        AgentSocketConnectionItem? match = snapshot.Connections.FirstOrDefault(c =>
            c.Protocol == "TCP" &&
            c.LocalPort == port &&
            c.State == "LISTEN");

        Assert.NotNull(match);
        Assert.Equal("127.0.0.1", match!.LocalAddress);
        Assert.Equal(Environment.ProcessId, match.Pid);
        Assert.False(string.IsNullOrWhiteSpace(match.ProcessName));
    }

    [Fact]
    public void PollNewEvents_Respects_Interval_And_Emits_Only_Newly_Observed_Sockets()
    {
        DateTimeOffset now = new(2026, 12, 15, 10, 0, 0, TimeSpan.Zero);
        var currentSockets = new List<AgentSocketConnectionItem>
        {
            new() { Protocol = "TCP", LocalAddress = "127.0.0.1", LocalPort = 22, State = "LISTEN", Pid = 100, ProcessName = "sshd" }
        };

        var collector = new SocketConnectionCollector(
            TimeSpan.FromSeconds(30),
            maxConnections: 100,
            clock: () => now,
            collectFunc: _ => new SocketCorrelationSnapshot
            {
                CollectedAtUtc = now,
                PlatformSupported = true,
                Connections = currentSockets.ToList()
            });

        collector.SeedBaseline();

        // Before interval elapses: returns empty
        now = now.AddSeconds(10);
        Assert.Empty(collector.PollNewEvents(50));

        // After interval elapses with no new sockets: returns empty
        now = now.AddSeconds(25);
        Assert.Empty(collector.PollNewEvents(50));

        // New outbound socket appears at next interval
        currentSockets.Add(new AgentSocketConnectionItem
        {
            Protocol = "TCP",
            LocalAddress = "10.0.0.5",
            LocalPort = 51234,
            RemoteAddress = "93.184.216.34",
            RemotePort = 443,
            State = "ESTABLISHED",
            Pid = 200,
            ProcessName = "curl",
            CommandLine = "curl https://example.com"
        });

        now = now.AddSeconds(30);
        IReadOnlyList<AgentEventDto> events = collector.PollNewEvents(50);

        Assert.Single(events);
        Assert.Equal("AGENT.SOCKET_CONNECTION", events[0].EventName);
        Assert.Equal("AuditTrail", events[0].Category);
        Assert.Contains("93.184.216.34:443", events[0].Message);
        Assert.Contains("pid=200", events[0].Message);
        Assert.Contains("proc=curl", events[0].Message);
    }

    [Fact]
    public void AgentOptions_And_AotJsonContext_Support_SocketCollector_Settings_And_Models()
    {
        var opts = AgentOptions.DeserializeFromJson("""
            {
              "socketCollectorEnabled": true,
              "socketCollectorIntervalSeconds": 2,
              "socketCollectorMaxConnections": 99999
            }
            """);

        Assert.True(opts.SocketCollectorEnabled);
        Assert.Equal(AgentOptions.MinSocketCollectorIntervalSeconds, opts.SocketCollectorIntervalSeconds);
        Assert.Equal(AgentOptions.MaxAllowedSocketCollectorConnections, opts.SocketCollectorMaxConnections);
        Assert.NotNull(SocketConnectionCollector.TryCreate(opts));

        var disabled = new AgentOptions { SocketCollectorEnabled = false };
        Assert.Null(SocketConnectionCollector.TryCreate(disabled));

        var snapshot = new SocketCorrelationSnapshot
        {
            PlatformSupported = true,
            Connections =
            [
                new AgentSocketConnectionItem
                {
                    Protocol = "TCP",
                    LocalAddress = "127.0.0.1",
                    LocalPort = 8080,
                    State = "LISTEN",
                    Pid = null,
                    ProcessName = null,
                    CommandLine = null
                }
            ]
        };

        string json = JsonSerializer.Serialize(snapshot, AgentJsonContext.Default.SocketCorrelationSnapshot);
        SocketCorrelationSnapshot? roundTripped = JsonSerializer.Deserialize(json, AgentJsonContext.Default.SocketCorrelationSnapshot);

        Assert.NotNull(roundTripped);
        Assert.Single(roundTripped!.Connections);
        Assert.Null(roundTripped.Connections[0].Pid);
        Assert.Null(roundTripped.Connections[0].ProcessName);

        AgentEventDto unavailableEvent = roundTripped.Connections[0].ToAgentEvent();
        Assert.Contains("pid=unavailable", unavailableEvent.Message);
        Assert.Contains("proc=unavailable", unavailableEvent.Message);
        Assert.Contains("cmd=unavailable", unavailableEvent.Message);
        Assert.Null(unavailableEvent.SourcePath);
    }

    [Fact]
    public void AgentOptions_Reads_SocketCollector_Environment_Overrides()
    {
        string? origEnabled = Environment.GetEnvironmentVariable("TUM_SOCKET_COLLECTOR_ENABLED");
        string? origInterval = Environment.GetEnvironmentVariable("TUM_SOCKET_COLLECTOR_INTERVAL_SEC");
        string? origMax = Environment.GetEnvironmentVariable("TUM_SOCKET_COLLECTOR_MAX_CONNECTIONS");
        try
        {
            Environment.SetEnvironmentVariable("TUM_SOCKET_COLLECTOR_ENABLED", "true");
            Environment.SetEnvironmentVariable("TUM_SOCKET_COLLECTOR_INTERVAL_SEC", "45");
            Environment.SetEnvironmentVariable("TUM_SOCKET_COLLECTOR_MAX_CONNECTIONS", "750");

            AgentOptions opts = AgentOptions.Load(null);
            Assert.True(opts.SocketCollectorEnabled);
            Assert.Equal(45, opts.SocketCollectorIntervalSeconds);
            Assert.Equal(750, opts.SocketCollectorMaxConnections);
        }
        finally
        {
            Environment.SetEnvironmentVariable("TUM_SOCKET_COLLECTOR_ENABLED", origEnabled);
            Environment.SetEnvironmentVariable("TUM_SOCKET_COLLECTOR_INTERVAL_SEC", origInterval);
            Environment.SetEnvironmentVariable("TUM_SOCKET_COLLECTOR_MAX_CONNECTIONS", origMax);
        }
    }

    [Fact]
    public void LinuxProcParser_Handles_All_States_Malformed_Lines_And_Missing_Proc()
    {
        // Missing /proc root returns supported=true, empty connections, no fabrication
        string missingRoot = Path.Combine(Path.GetTempPath(), $"missing_proc_{Guid.NewGuid():N}");
        SocketCorrelationSnapshot missingSnap = SocketConnectionCollector.CollectLinuxSnapshot(missingRoot);
        Assert.True(missingSnap.PlatformSupported);
        Assert.Empty(missingSnap.Connections);

        // Endpoint & inode edge cases
        Assert.False(SocketConnectionCollector.TryParseProcEndpoint("nocolon", false, out _, out _));
        Assert.False(SocketConnectionCollector.TryParseProcEndpoint(":0050", false, out _, out _));
        Assert.False(SocketConnectionCollector.TryParseProcEndpoint("0100007F:", false, out _, out _));
        Assert.False(SocketConnectionCollector.TryParseProcEndpoint("0100007F:ZZZZ", false, out _, out _));
        Assert.False(SocketConnectionCollector.TryParseProcEndpoint("0100:0050", false, out _, out _));
        Assert.False(SocketConnectionCollector.TryParseProcEndpoint("0100007F:0050", true, out _, out _));
        Assert.False(SocketConnectionCollector.TryParseProcEndpoint("ZZZZ0000000000000000000000000000:0050", true, out _, out _));
        Assert.True(SocketConnectionCollector.TryParseProcEndpoint("0000000000000000FFFF00000100007F:01BB", true, out string mappedV6, out int mappedPort));
        Assert.Equal("::ffff:127.0.0.1", mappedV6);
        Assert.Equal(443, mappedPort);

        Assert.False(SocketConnectionCollector.TryParseSocketInode(null, out _));
        Assert.False(SocketConnectionCollector.TryParseSocketInode("pipe:[123]", out _));
        Assert.False(SocketConnectionCollector.TryParseSocketInode("socket:[0]", out _));
        Assert.False(SocketConnectionCollector.TryParseSocketInode("socket:[abc]", out _));
        Assert.True(SocketConnectionCollector.TryParseSocketInode("socket:[98765]", out ulong parsedInode));
        Assert.Equal(98765UL, parsedInode);

        string root = Path.Combine(Path.GetTempPath(), $"proc_states_{Guid.NewGuid():N}");
        try
        {
            string netDir = Path.Combine(root, "net");
            Directory.CreateDirectory(netDir);
            File.WriteAllText(Path.Combine(netDir, "tcp"), """
                  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                
                   short line
                   0: bad_addr 00000000:0000 01 0 0 0 0 0 100
                   1: 0100007F:0050 bad_rem 01 0 0 0 0 0 100
                   2: 0100007F:0050 00000000:0000 02 0 0 0 0 0 101
                   3: 0100007F:0051 00000000:0000 03 0 0 0 0 0 102
                   4: 0100007F:0052 00000000:0000 04 0 0 0 0 0 103
                   5: 0100007F:0053 00000000:0000 05 0 0 0 0 0 104
                   6: 0100007F:0054 00000000:0000 07 0 0 0 0 0 105
                   7: 0100007F:0055 00000000:0000 08 0 0 0 0 0 106
                   8: 0100007F:0056 00000000:0000 09 0 0 0 0 0 107
                   9: 0100007F:0057 00000000:0000 0B 0 0 0 0 0 108
                  10: 0100007F:0058 00000000:0000 0C 0 0 0 0 0 109
                  11: 0100007F:0059 00000000:0000 FF 0 0 0 0 0 110
                """);

            File.WriteAllText(Path.Combine(netDir, "udp"), """
                  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 0100007F:0035 08080808:0035 01 0 0 0 0 0 201
                   1: 0100007F:0036 00000000:0000 09 0 0 0 0 0 202
                """);

            // Pid directory with no fd subdir, and pid directory with empty comm/cmdline
            Directory.CreateDirectory(Path.Combine(root, "999"));
            string fdDir = Path.Combine(root, "888", "fd");
            Directory.CreateDirectory(fdDir);
            File.WriteAllText(Path.Combine(fdDir, "3"), string.Empty);

            SocketCorrelationSnapshot snap = SocketConnectionCollector.CollectLinuxSnapshot(
                root,
                maxConnections: 50,
                readLinkTarget: path => path.EndsWith('3') ? "socket:[101]" : null);

            Assert.Equal(12, snap.Connections.Count);
            Assert.Equal("SYN_SENT", snap.Connections[0].State);
            Assert.Equal(888, snap.Connections[0].Pid);
            Assert.Null(snap.Connections[0].ProcessName);
            Assert.Null(snap.Connections[0].CommandLine);
            Assert.Equal("SYN_RECV", snap.Connections[1].State);
            Assert.Equal("FIN_WAIT1", snap.Connections[2].State);
            Assert.Equal("FIN_WAIT2", snap.Connections[3].State);
            Assert.Equal("CLOSE", snap.Connections[4].State);
            Assert.Equal("CLOSE_WAIT", snap.Connections[5].State);
            Assert.Equal("LAST_ACK", snap.Connections[6].State);
            Assert.Equal("CLOSING", snap.Connections[7].State);
            Assert.Equal("NEW_SYN_RECV", snap.Connections[8].State);
            Assert.Equal("TCP_0xFF", snap.Connections[9].State);
            Assert.Equal("ESTABLISHED", snap.Connections[10].State);
            Assert.Equal("UDP_0x09", snap.Connections[11].State);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void WindowsBufferParsers_Decode_Tcp_Tcp6_Udp_Udp6_And_States()
    {
        static (string? Name, string? CommandLine) ResolveStub(int pid) =>
            pid == 1234 ? ("svchost", @"C:\Windows\System32\svchost.exe") : (null, null);

        // 1. TCP IPv4 buffer: 2 rows (4 + 2*24 = 52 bytes)
        byte[] tcp4 = new byte[4 + (2 * 24)];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(tcp4.AsSpan(0, 4), 2);
        // Row 0: LISTEN on 127.0.0.1:8080 (0x1F90 -> network bytes 0x1F, 0x90 -> LE uint 0x901F), pid=1234
        WriteTcp4Row(tcp4.AsSpan(4, 24), state: 2, localIp: new byte[] { 127, 0, 0, 1 }, localPort: 8080, remoteIp: new byte[] { 0, 0, 0, 0 }, remotePort: 0, pid: 1234);
        // Row 1: ESTABLISHED 10.0.0.2:50000 -> 1.1.1.1:443, pid=0 (idle/system -> null)
        WriteTcp4Row(tcp4.AsSpan(28, 24), state: 5, localIp: new byte[] { 10, 0, 0, 2 }, localPort: 50000, remoteIp: new byte[] { 1, 1, 1, 1 }, remotePort: 443, pid: 0);

        var items = new List<AgentSocketConnectionItem>();
        SocketConnectionCollector.ParseWindowsTcpTableBuffer(tcp4, isIpv6: false, maxConnections: 10, ResolveStub, items);
        Assert.Equal(2, items.Count);
        Assert.Equal("TCP", items[0].Protocol);
        Assert.Equal("127.0.0.1", items[0].LocalAddress);
        Assert.Equal(8080, items[0].LocalPort);
        Assert.Null(items[0].RemoteAddress);
        Assert.Equal("LISTEN", items[0].State);
        Assert.Equal(1234, items[0].Pid);
        Assert.Equal("svchost", items[0].ProcessName);

        Assert.Equal("1.1.1.1", items[1].RemoteAddress);
        Assert.Equal(443, items[1].RemotePort);
        Assert.Equal("ESTABLISHED", items[1].State);
        Assert.Null(items[1].Pid);
        Assert.Null(items[1].ProcessName);

        // 2. TCP IPv6 buffer: 1 row (4 + 56 = 60 bytes) with ScopeId=5 on local and ScopeId=0 on remote
        byte[] tcp6 = new byte[4 + 56];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(tcp6.AsSpan(0, 4), 1);
        Span<byte> row6 = tcp6.AsSpan(4, 56);
        IPAddress.Parse("fe80::1").TryWriteBytes(row6[..16], out _);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(row6.Slice(16, 4), 5); // dwLocalScopeId
        WriteNetworkPort(row6.Slice(20, 4), 443);
        IPAddress.Parse("2001:db8::1").TryWriteBytes(row6.Slice(24, 16), out _);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(row6.Slice(40, 4), 0); // dwRemoteScopeId
        WriteNetworkPort(row6.Slice(44, 4), 54321);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(row6.Slice(48, 4), 8); // CLOSE_WAIT
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(row6.Slice(52, 4), 1234);

        items.Clear();
        SocketConnectionCollector.ParseWindowsTcpTableBuffer(tcp6, isIpv6: true, maxConnections: 10, ResolveStub, items);
        Assert.Single(items);
        Assert.Equal("TCP6", items[0].Protocol);
        Assert.Equal("fe80::1%5", items[0].LocalAddress);
        Assert.Equal(443, items[0].LocalPort);
        Assert.Equal("2001:db8::1", items[0].RemoteAddress);
        Assert.Equal(54321, items[0].RemotePort);
        Assert.Equal("CLOSE_WAIT", items[0].State);

        // 3. UDP IPv4 & IPv6 buffers (UDP6 with ScopeId=3)
        byte[] udp4 = new byte[4 + 12];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(udp4.AsSpan(0, 4), 1);
        new byte[] { 0, 0, 0, 0 }.CopyTo(udp4.AsSpan(4, 4));
        WriteNetworkPort(udp4.AsSpan(8, 4), 5353);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(udp4.AsSpan(12, 4), 1234);

        byte[] udp6 = new byte[4 + 28];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(udp6.AsSpan(0, 4), 1);
        IPAddress.Parse("fe80::2").TryWriteBytes(udp6.AsSpan(4, 16), out _);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(udp6.AsSpan(20, 4), 3); // dwLocalScopeId
        WriteNetworkPort(udp6.AsSpan(24, 4), 546);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(udp6.AsSpan(28, 4), 1234);

        items.Clear();
        SocketConnectionCollector.ParseWindowsUdpTableBuffer(udp4, isIpv6: false, maxConnections: 10, ResolveStub, items);
        SocketConnectionCollector.ParseWindowsUdpTableBuffer(udp6, isIpv6: true, maxConnections: 10, ResolveStub, items);
        Assert.Equal(2, items.Count);
        Assert.Equal("UDP", items[0].Protocol);
        Assert.Equal(5353, items[0].LocalPort);
        Assert.Equal("BOUND", items[0].State);
        Assert.Equal("UDP6", items[1].Protocol);
        Assert.Equal("fe80::2%3", items[1].LocalAddress);
        Assert.Equal(546, items[1].LocalPort);

        // 4. Truncated/empty buffer safety & all TCP state mappings
        SocketConnectionCollector.ParseWindowsTcpTableBuffer(ReadOnlySpan<byte>.Empty, false, 10, ResolveStub, items);
        SocketConnectionCollector.ParseWindowsUdpTableBuffer(new byte[] { 1, 0, 0, 0 }, false, 10, ResolveStub, items);
        Assert.Equal(2, items.Count);

        Assert.Equal("CLOSED", SocketConnectionCollector.MapWindowsTcpState(1));
        Assert.Equal("SYN_SENT", SocketConnectionCollector.MapWindowsTcpState(3));
        Assert.Equal("SYN_RCVD", SocketConnectionCollector.MapWindowsTcpState(4));
        Assert.Equal("FIN_WAIT1", SocketConnectionCollector.MapWindowsTcpState(6));
        Assert.Equal("FIN_WAIT2", SocketConnectionCollector.MapWindowsTcpState(7));
        Assert.Equal("CLOSING", SocketConnectionCollector.MapWindowsTcpState(9));
        Assert.Equal("LAST_ACK", SocketConnectionCollector.MapWindowsTcpState(10));
        Assert.Equal("TIME_WAIT", SocketConnectionCollector.MapWindowsTcpState(11));
        Assert.Equal("DELETE_TCB", SocketConnectionCollector.MapWindowsTcpState(12));
        Assert.Equal("TCP_99", SocketConnectionCollector.MapWindowsTcpState(99));
    }

    [Fact]
    public void PollNewEvents_Reconciles_Disappeared_Sockets_Retains_Live_On_Cap_And_Retries_Undelivered()
    {
        DateTimeOffset now = new(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);
        var sockets = new List<AgentSocketConnectionItem>();
        bool supported = true;
        var warnings = new List<string>();

        var collector = new SocketConnectionCollector(
            TimeSpan.FromSeconds(5),
            maxConnections: 10,
            clock: () => now,
            collectFunc: _ => new SocketCorrelationSnapshot
            {
                CollectedAtUtc = now,
                PlatformSupported = supported,
                Connections = sockets.ToList(),
                Warnings = warnings.ToList()
            },
            maxSeenKeys: 2);

        // Empty successful snapshot returns empty
        Assert.Empty(collector.PollNewEvents(10));

        // Add 3 sockets, request maxEvents=2: only 2 emitted AND only those 2 marked seen (overflow not dropped)
        var s1 = new AgentSocketConnectionItem { Protocol = "TCP", LocalAddress = "127.0.0.1", LocalPort = 1, State = "LISTEN" };
        var s2 = new AgentSocketConnectionItem { Protocol = "TCP", LocalAddress = "127.0.0.1", LocalPort = 2, State = "LISTEN" };
        var s3 = new AgentSocketConnectionItem { Protocol = "TCP", LocalAddress = "127.0.0.1", LocalPort = 3, State = "LISTEN" };
        sockets.AddRange([s1, s2, s3]);

        now = now.AddSeconds(10);
        IReadOnlyList<AgentEventDto> batch1 = collector.PollNewEvents(2);
        Assert.Equal(2, batch1.Count);
        Assert.Contains("127.0.0.1:1", batch1[0].Message);
        Assert.Contains("127.0.0.1:2", batch1[1].Message);

        // Next poll: maxSeenKeys=2 is reached with both s1 and s2 still live, so live keys are retained (not cleared)
        now = now.AddSeconds(10);
        Assert.Empty(collector.PollNewEvents(10));

        // Failed/warning snapshot must NOT expire s1/s2 and records a bounded warning report
        warnings.Add("simulated read error");
        now = now.AddSeconds(10);
        Assert.Empty(collector.PollNewEvents(10));
        Assert.Contains("simulated read error", collector.TakeWarningReport());
        Assert.Null(collector.TakeWarningReport());
        warnings.Clear();

        // Unsupported snapshot must NOT expire s1/s2
        supported = false;
        now = now.AddSeconds(10);
        Assert.Empty(collector.PollNewEvents(10));
        supported = true;

        // s1 and s2 are still live, so they were NOT expired during the failed/unsupported polls
        now = now.AddSeconds(10);
        Assert.Empty(collector.PollNewEvents(10));

        // Successful empty snapshot expires s1 and s2, so replacement s1 with same tuple is detected!
        sockets.Clear();
        now = now.AddSeconds(10);
        Assert.Empty(collector.PollNewEvents(10));

        sockets.Add(s1);
        now = now.AddSeconds(10);
        IReadOnlyList<AgentEventDto> replacement = collector.PollNewEvents(10);
        Assert.Single(replacement);

        // RestoreEvents preserves original EventId across failed HTTP delivery
        string originalId = replacement[0].EventId;
        collector.RestoreEvents(replacement);
        IReadOnlyList<AgentEventDto> retried = collector.PollNewEvents(10);
        Assert.Single(retried);
        Assert.Equal(originalId, retried[0].EventId);
    }

    [Fact]
    public void ResolveWindowsProcess_And_BufferCaps_And_ProcTruncation_Work_Safely()
    {
        var cache = new Dictionary<int, (string? Name, string? CommandLine)>();

        // pid <= 0 returns (null, null)
        Assert.Equal((null, null), SocketConnectionCollector.ResolveWindowsProcess(0, cache));

        // Current process resolves name and leaves CommandLine null on Windows (never fabricates from MainModule.FileName)
        (string? name1, string? cmd1) = SocketConnectionCollector.ResolveWindowsProcess(Environment.ProcessId, cache);
        (string? name2, string? cmd2) = SocketConnectionCollector.ResolveWindowsProcess(Environment.ProcessId, cache);
        Assert.False(string.IsNullOrWhiteSpace(name1));
        Assert.Equal(name1, name2);
        Assert.Null(cmd1);
        Assert.Null(cmd2);

        // Non-existent pid returns (null, null) without throwing
        Assert.Equal((null, null), SocketConnectionCollector.ResolveWindowsProcess(int.MaxValue, cache));

        // Zero-row Windows buffers & maxConnections cap
        byte[] zeroRows = new byte[] { 0, 0, 0, 0 };
        var items = new List<AgentSocketConnectionItem>();
        SocketConnectionCollector.ParseWindowsTcpTableBuffer(zeroRows, false, 10, _ => (null, null), items);
        SocketConnectionCollector.ParseWindowsUdpTableBuffer(zeroRows, false, 10, _ => (null, null), items);
        Assert.Empty(items);

        // Linux /proc truncation (> 10,000 lines), unknown state "ZZ", whitespace comm, >512-char cmdline
        string root = Path.Combine(Path.GetTempPath(), $"proc_trunc_{Guid.NewGuid():N}");
        try
        {
            string netDir = Path.Combine(root, "net");
            Directory.CreateDirectory(netDir);
            var sb = new StringBuilder();
            sb.AppendLine("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode");
            sb.AppendLine("   0: 0100007F:0050 00000000:0000 ZZ 0 0 0 0 0 555");
            for (int i = 1; i <= 10_005; i++)
            {
                sb.AppendLine($"   {i}: 0100007F:0051 00000000:0000 0A 0 0 0 0 0 0");
            }
            File.WriteAllText(Path.Combine(netDir, "tcp"), sb.ToString());

            string longCmd = new('a', 1500);
            CreateProcPidFixture(root, 777, "   \n", longCmd, ["3"]);

            SocketCorrelationSnapshot snap = SocketConnectionCollector.CollectLinuxSnapshot(
                root,
                maxConnections: 5,
                readLinkTarget: path => path.EndsWith('3') ? "socket:[555]" : null);

            Assert.Equal(5, snap.Connections.Count);
            Assert.Equal("UNKNOWN", snap.Connections[0].State);
            Assert.Equal(777, snap.Connections[0].Pid);
            Assert.Null(snap.Connections[0].ProcessName);
            Assert.NotNull(snap.Connections[0].CommandLine);
            Assert.Equal(512, snap.Connections[0].CommandLine!.Length);
            Assert.Contains(snap.Warnings, w => w.Contains("truncated after 10000 lines"));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    private static void WriteTcp4Row(
        Span<byte> row,
        uint state,
        byte[] localIp,
        int localPort,
        byte[] remoteIp,
        int remotePort,
        int pid)
    {
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(row[..4], state);
        localIp.CopyTo(row.Slice(4, 4));
        WriteNetworkPort(row.Slice(8, 4), localPort);
        remoteIp.CopyTo(row.Slice(12, 4));
        WriteNetworkPort(row.Slice(16, 4), remotePort);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(row.Slice(20, 4), pid);
    }

    private static void WriteNetworkPort(Span<byte> dest, int port)
    {
        dest[0] = (byte)((port >> 8) & 0xFF);
        dest[1] = (byte)(port & 0xFF);
        dest[2] = 0;
        dest[3] = 0;
    }

    private static void CreateProcPidFixture(string procRoot, int pid, string comm, string cmdline, string[] fdNames)
    {
        string pidDir = Path.Combine(procRoot, pid.ToString());
        string fdDir = Path.Combine(pidDir, "fd");
        Directory.CreateDirectory(fdDir);
        File.WriteAllText(Path.Combine(pidDir, "comm"), comm);
        File.WriteAllBytes(Path.Combine(pidDir, "cmdline"), Encoding.UTF8.GetBytes(cmdline));
        foreach (string fd in fdNames)
        {
            File.WriteAllText(Path.Combine(fdDir, fd), string.Empty);
        }
    }
}
