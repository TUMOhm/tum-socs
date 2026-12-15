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
