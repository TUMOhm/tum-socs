// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Process lineage links service -> LotL tool -> credential read -> outbound connection, whatever tools are used.</summary>
public sealed class ProcessLineageTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 3, 0, 0, TimeSpan.Zero);

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static TumLogEntry E(string name, string payload, int second, string host = "agent:web-01")
        => new() { EventName = name, ApplicationName = host, PayloadSanitized = payload, TimestampUtc = T0.AddSeconds(second) };

    private static List<BehavioralFinding> Run(IEnumerable<TumLogEntry> events)
    {
        var tracker = new ProcessLineageTracker(new FixedClock(T0.AddHours(1)));
        return events.Select(tracker.Observe).Where(f => f != null).Select(f => f!).ToList();
    }

    /// <summary>Same intent, different tools and argument styles: each variant must produce exactly one chain.</summary>
    public static TheoryData<string, string, string, string, string, string> PolymorphicChains() => new()
    {
        // service, shell/interpreter, credential access (as file event or on the command line), exfil tool, destination
        { "nginx", "/bin/bash", "FILE.READ", "path=/root/.aws/credentials", "curl", "dst=203.0.113.50:443" },
        { "node", "/usr/bin/python3", "FILE.OPEN", "path=/home/app/.kube/config", "python3", "dst=198.51.100.7:8080" },
        { "php-fpm", "/bin/sh", "PROCESS.START", "exe=/usr/bin/head cmd=\"head -c 400 /etc/shadow\"", "wget", "dest_ip=203.0.113.99" },
        { "gunicorn", "/bin/dash", "PROCESS.START", "exe=/usr/bin/base64 cmd=\"base64 -w0 /proc/1/environ\"", "nc", "remote_ip=192.0.2.200" },
        { "langflow", "/usr/bin/env", "FILE.ACCESS", "path=/srv/app/.env", "openssl", "dst=exfil.example.net:443 dst_ip=203.0.113.77" },
        { "w3wp.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "FILE.READ", "path=C:\\Windows\\NTDS\\ntds.dit", "certutil.exe", "dst=203.0.113.8" }
    };

    [Theory]
    [MemberData(nameof(PolymorphicChains))]
    public void Polymorphic_Lotl_Variants_Trigger_One_Deterministic_Chain(string service, string shell, string credEvent, string credPayload, string exfil, string dst)
    {
        var events = new List<TumLogEntry>
        {
            E("PROCESS.START", $"pid=100 ppid=1 exe={service}", 0),
            E("PROCESS.START", $"pid=200 ppid=100 exe=\"{shell}\" cmd=\"-c something\"", 10),
            E(credEvent, credEvent.StartsWith("PROCESS", StringComparison.Ordinal) ? $"pid=300 ppid=200 {credPayload}" : $"pid=200 {credPayload}", 20),
            E("PROCESS.START", $"pid=400 ppid=200 exe={exfil}", 30),
            E("NET.CONNECT", $"pid=400 {dst}", 40),
            E("NET.CONNECT", $"pid=400 {dst}", 50),                                  // same episode: no second finding
        };

        var finding = Assert.Single(Run(events));
        Assert.Equal(BehavioralFindingKinds.LotlIntentChain, finding.Kind);
        Assert.Equal("agent:web-01", finding.Source);
        Assert.StartsWith(service.Replace(".exe", string.Empty, StringComparison.Ordinal) + "(100)", finding.Features["lineage"], StringComparison.Ordinal);
        Assert.EndsWith("(400)", finding.Features["lineage"], StringComparison.Ordinal);
    }

    [Fact]
    public void An_Admin_Shell_Doing_The_Same_Steps_Is_Not_A_Service_Chain()
    {
        var events = new[]
        {
            E("PROCESS.START", "pid=10 ppid=1 exe=/usr/sbin/sshd", 0),
            E("PROCESS.START", "pid=20 ppid=10 exe=/bin/bash", 1),
            E("FILE.READ", "pid=20 path=/root/.aws/credentials", 2),
            E("PROCESS.START", "pid=30 ppid=20 exe=/usr/bin/curl", 3),
            E("NET.CONNECT", "pid=30 dst=203.0.113.50:443", 4),
        };

        Assert.Empty(Run(events));
    }

    [Fact]
    public void A_Service_Shell_Without_A_Credential_Read_Or_Talking_Only_Internally_Is_Not_Reported()
    {
        var noCredential = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1),
            E("PROCESS.START", "pid=300 ppid=200 exe=/usr/bin/curl", 2),
            E("NET.CONNECT", "pid=300 dst=203.0.113.50:443", 3),
        };
        var internalOnly = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1),
            E("FILE.READ", "pid=200 path=/root/.aws/credentials", 2),
            E("NET.CONNECT", "pid=200 dst=10.0.0.5:5432", 3),
        };

        Assert.Empty(Run(noCredential));
        Assert.Empty(Run(internalOnly));
    }

    [Fact]
    public void Hosts_Are_Separate_Trees_And_Stale_Links_Do_Not_Chain()
    {
        var crossHost = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0, "agent:a"),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1, "agent:b"),      // same pids, other host
            E("FILE.READ", "pid=200 path=/etc/shadow", 2, "agent:b"),
            E("NET.CONNECT", "pid=200 dst=203.0.113.1", 3, "agent:b"),
        };
        var stale = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1),
            E("FILE.READ", "pid=200 path=/etc/shadow", 2),
            E("NET.CONNECT", "pid=200 dst=203.0.113.1", 2 + 3600),               // an hour later: outside the window
        };

        Assert.Empty(Run(crossHost));
        Assert.Empty(Run(stale));
    }

    [Fact]
    public void The_Behavioral_Analyzer_Surfaces_The_Chain_So_The_Pipeline_Alerts_On_It()
    {
        var clock = new FixedClock(T0.AddHours(1));
        var analyzer = new BehavioralAnalyzer(clock, new ProcessLineageTracker(clock));
        var findings = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1),
            E("FILE.READ", "pid=200 path=/etc/shadow", 2),
            E("NET.CONNECT", "pid=200 dst=203.0.113.1", 3),
        }.SelectMany(analyzer.Observe).ToList();

        Assert.Contains(findings, f => f.Kind == BehavioralFindingKinds.LotlIntentChain && f.Score >= 70);   // >= 70: High alert
    }

    private static IEnumerable<TumLogEntry> Base(int credSecond = 2, string credEvent = "FILE.READ", string credPath = "/etc/shadow")
    {
        yield return E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0);
        yield return E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1);
        yield return E(credEvent, $"pid=200 path={credPath}", credSecond);
    }

    [Fact]
    public void Endpoints_With_The_Same_Hostname_Are_Kept_Apart_By_Agent_Id()
    {
        var events = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx | agentId=agt-1", 0, "agent:web"),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh | agentId=agt-2", 1, "agent:web"),
            E("FILE.READ", "pid=200 path=/etc/shadow | agentId=agt-2", 2, "agent:web"),
            E("NET.CONNECT", "pid=200 dst=203.0.113.1 | agentId=agt-2", 3, "agent:web"),
        };
        Assert.Empty(Run(events));
    }

    [Fact]
    public void A_Message_Cannot_Spoof_The_Appended_Agent_Id()
    {
        var events = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx | agentId=agt-1", 0),
            E("PROCESS.START", "agentId=agt-1 pid=200 ppid=100 exe=/bin/sh | agentId=agt-2", 1),   // client text first, server metadata last
            E("FILE.READ", "pid=200 path=/etc/shadow | agentId=agt-2", 2),
            E("NET.CONNECT", "pid=200 dst=203.0.113.1 | agentId=agt-2", 3),
        };
        Assert.Empty(Run(events));
    }

    [Fact]
    public void Credential_Evidence_Does_Not_Survive_Pid_Reuse()
    {
        var events = Base().Concat(new[]
        {
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 5),               // a new process instance with the same pid
            E("NET.CONNECT", "pid=200 dst=203.0.113.1", 6),
        });
        Assert.Empty(Run(events));
    }

    [Fact]
    public void A_File_Write_Is_Not_A_Credential_Read_But_A_Read_Mode_Open_Is()
    {
        Assert.Empty(Run(Base(credEvent: "FILE.WRITE", credPath: "/srv/app/.env").Append(E("NET.CONNECT", "pid=200 dst=203.0.113.1", 3))));
        Assert.Single(Run(Base(credEvent: "FILE.EVENT", credPath: "/srv/app/.env access=read").Append(E("NET.CONNECT", "pid=200 dst=203.0.113.1", 3))));
    }

    [Theory]
    [InlineData("NET.CONNECT_FAILED", "pid=200 dst=203.0.113.1")]
    [InlineData("NET.CONNECT", "pid=200 dst=203.0.113.1 result=refused")]
    [InlineData("NET.CONNECT", "pid=200 dst=203.0.113.1 direction=inbound")]
    public void Failed_Or_Inbound_Connections_Do_Not_Complete_A_Chain(string name, string payload)
        => Assert.Empty(Run(Base().Append(E(name, payload, 3))));

    [Fact]
    public void A_Shell_Started_Outside_The_Window_Does_Not_Chain_Even_With_Recent_Activity()
    {
        var events = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 0),
            E("FILE.READ", "pid=200 path=/etc/shadow", 3600),                    // minute 60
            E("NET.CONNECT", "pid=200 dst=203.0.113.1", 3660),                   // minute 61
        };
        Assert.Empty(Run(events));
    }

    [Fact]
    public void A_New_Episode_Of_The_Same_Service_Instance_Reports_Again()
    {
        var events = Base().Append(E("NET.CONNECT", "pid=200 dst=203.0.113.1", 3))
            .Concat(new[]
            {
                E("PROCESS.START", "pid=300 ppid=100 exe=/bin/bash", 3600),
                E("FILE.READ", "pid=300 path=/root/.aws/credentials", 3601),
                E("NET.CONNECT", "pid=300 dst=198.51.100.9", 3602),
                E("NET.CONNECT", "pid=300 dst=198.51.100.9", 3603),               // same episode: once
            });
        Assert.Equal(2, Run(events).Count);
    }

    [Fact]
    public void The_Lotl_Step_May_Be_A_Sibling_Of_The_Connector()
    {
        var events = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/bash", 1),
            E("FILE.READ", "pid=200 path=/etc/shadow", 2),
            E("PROCESS.START", "pid=300 ppid=100 exe=/opt/app/uploader", 3),     // not a LotL binary
            E("NET.CONNECT", "pid=300 dst=203.0.113.1", 4),
        };
        var finding = Assert.Single(Run(events));
        Assert.Equal("bash(200)", finding.Features["lotlBinary"]);
    }

    [Fact]
    public void A_Credential_Read_Stamped_After_The_Connection_Does_Not_Count()
        => Assert.Empty(Run(Base(credSecond: 100).Append(E("NET.CONNECT", "pid=200 dst=203.0.113.1", 40))));

    [Fact]
    public void A_Relative_Dotfile_Path_Is_A_Credential()
        => Assert.Single(Run(Base(credPath: ".env").Append(E("NET.CONNECT", "pid=200 dst=203.0.113.1", 3))));

    [Theory]
    [InlineData("dst=[2606:4700:4700::1111]:443", true)]
    [InlineData("dst=2606:4700:4700::1111", true)]
    [InlineData("dst=[::ffff:10.0.0.5]:443", false)]
    [InlineData("dst=db.corp.example:5432", false)]                              // a name alone: scope unknown, not public
    [InlineData("dst=db.corp.example:5432 dst_ip=10.1.2.3", false)]
    [InlineData("dst=files.example.net:443 dst_ip=203.0.113.4", true)]
    public void Destinations_Are_Classified_By_Peer_Ip(string destination, bool chains)
        => Assert.Equal(chains ? 1 : 0, Run(Base().Append(E("NET.CONNECT", $"pid=200 {destination}", 3))).Count);

    [Fact]
    public void A_Child_Does_Not_Attach_To_A_New_Service_Reusing_Its_Parents_Pid()
    {
        var events = Base().Concat(new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 5),                  // a new nginx instance reuses pid 100
            E("NET.CONNECT", "pid=200 dst=203.0.113.1", 6),                     // the old shell's link points at the old instance
        });
        Assert.Empty(Run(events));
    }

    [Fact]
    public void The_Lotl_Step_Must_Start_Before_The_Credential_Read()
    {
        var events = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/opt/app/worker", 1),      // not LotL
            E("FILE.READ", "pid=200 path=/etc/shadow", 2),
            E("PROCESS.START", "pid=300 ppid=100 exe=/usr/bin/curl", 3),        // LotL, but after the read
            E("NET.CONNECT", "pid=300 dst=203.0.113.1", 4),
        };
        Assert.Empty(Run(events));
    }

    [Fact]
    public void A_Non_Start_Event_Does_Not_Rebind_A_Child_To_A_New_Parent_Instance()
    {
        var events = Base().Concat(new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 5),                  // new nginx reuses pid 100
            E("PROCESS.UPDATE", "pid=200 ppid=100 exe=/bin/sh", 6),             // a non-start event naming ppid=100
            E("NET.CONNECT", "pid=200 dst=203.0.113.1", 7),
        });
        Assert.Empty(Run(events));
    }
}
