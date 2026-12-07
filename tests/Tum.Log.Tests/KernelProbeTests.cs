// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Tum.Log.Core.Models.Ebpf;
using Tum.Log.Infrastructure.Ebpf;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>A live kernel test: reported as skipped (not passed) unless TUM_TEST_EBPF=1.</summary>
public sealed class LiveEbpfFactAttribute : FactAttribute
{
    public LiveEbpfFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("TUM_TEST_EBPF") != "1")
        {
            Skip = "Live kernel probes: set TUM_TEST_EBPF=1 in a privileged Linux container (tests/ebpf/run-live.sh).";
        }
    }
}

/// <summary>
/// Kernel eBPF probes. Parser and fallback tests run everywhere. The live tests attach real probes and need Linux,
/// bpftrace >= 0.17 and root/CAP_BPF: set TUM_TEST_EBPF=1 (e.g. in a privileged container, see docs/development/TESTING.md).
/// </summary>
[Trait("Category", "KernelEbpf")]
public sealed partial class KernelProbeTests(Xunit.Abstractions.ITestOutputHelper output)
{
    [GeneratedRegex(@"\bargs\.")]
    private static partial Regex ArgsDotRegex();

    [Fact]
    public void Probe_Scripts_Use_Arrow_Syntax_For_Tracepoint_Args_And_Define_All_File_Tracepoints()
    {
        // bpftrace 0.17 (Debian 12 Bookworm) types tracepoint `args` as a pointer (`struct _tracepoint_* *`),
        // rejecting dot access (`args.field`). Arrow syntax (`args->field`) compiles on both 0.17 and >= 0.20.
        Assert.DoesNotMatch(ArgsDotRegex(), KernelProbeScripts.FileScript);
        Assert.DoesNotMatch(ArgsDotRegex(), KernelProbeScripts.PacketScript);

        Assert.Contains("BEGIN { printf(\"ready\\n\"); }", KernelProbeScripts.FileScript, StringComparison.Ordinal);
        Assert.Contains("BEGIN { printf(\"ready\\n\"); }", KernelProbeScripts.PacketScript, StringComparison.Ordinal);

        foreach (string required in new[]
        {
            "tracepoint:syscalls:sys_enter_openat",
            "args->flags",
            "args->filename",
            "tracepoint:syscalls:sys_enter_truncate",
            "args->path",
            "tracepoint:syscalls:sys_enter_unlinkat",
            "args->pathname",
            "tracepoint:syscalls:sys_enter_renameat2",
            "args->oldname",
            "args->newname",
            "tracepoint:syscalls:sys_enter_fchmodat",
            "args->mode",
            "tracepoint:syscalls:sys_enter_fchownat",
            "args->user"
        })
        {
            Assert.Contains(required, KernelProbeScripts.FileScript, StringComparison.Ordinal);
        }

        Assert.Contains("args->skbaddr", KernelProbeScripts.PacketScript, StringComparison.Ordinal);
        Assert.Contains("args->name", KernelProbeScripts.PacketScript, StringComparison.Ordinal);
    }

    [Fact]
    public void File_Lines_Map_To_Syscalls_And_A_Crafted_Process_Name_Cannot_Move_The_Path()
    {
        var open = KernelProbeScripts.ParseFileLine("O\t42\t1000\t577\tvim\\x00\\x00\t/etc/shadow")!;
        Assert.Equal((42, 1000, "vim", "/etc/shadow", EbpfFileSyscall.Truncate), (open.Pid, open.Uid, open.ProcessName, open.FilePath, open.Syscall));

        Assert.Equal(EbpfFileSyscall.Write, KernelProbeScripts.ParseFileLine("O\t1\t0\t65\tsh\t/tmp/a")!.Syscall);
        var trunc = KernelProbeScripts.ParseFileLine("T\t12\t0\t0\tperl\\x00\t/tmp/trunc.dat")!;
        Assert.Equal((12, 0, "perl", "/tmp/trunc.dat", EbpfFileSyscall.Truncate), (trunc.Pid, trunc.Uid, trunc.ProcessName, trunc.FilePath, trunc.Syscall));
        Assert.Equal(EbpfFileSyscall.UnlinkAt, KernelProbeScripts.ParseFileLine("U\t1\t0\t0\trm\t/var/log/tum-siem/x.jsonl")!.Syscall);

        var chmod = KernelProbeScripts.ParseFileLine("C\t1\t0\t4755\tchmod\t/tmp/x")!;
        Assert.Equal((EbpfFileSyscall.Chmod, "4755"), (chmod.Syscall, chmod.ModeOrPermissions));

        var chown = KernelProbeScripts.ParseFileLine("W\t15\t0\t0\tchown\\x00\t/tmp/x")!;
        Assert.Equal((EbpfFileSyscall.Chown, "owner:0", "chown", "/tmp/x"), (chown.Syscall, chown.ModeOrPermissions, chown.ProcessName, chown.FilePath));
        var chownUnchanged = KernelProbeScripts.ParseFileLine("W\t15\t0\t-1\tchown\\x00\t/tmp/x")!;
        Assert.Equal((EbpfFileSyscall.Chown, "owner:-1"), (chownUnchanged.Syscall, chownUnchanged.ModeOrPermissions));

        // A rename is two lines joined by thread id; another thread's lines in between do not mix them up.
        var parser = new KernelProbeScripts.FileLineParser();
        Assert.Null(parser.Parse("R\t7\t0\t71\tmv\\x00\t/home/a/doc\ttab.txt"));
        Assert.Null(parser.Parse("R\t8\t0\t81\tmv\\x00\t/other"));
        var rename = parser.Parse("N\t7\t0\t71\tmv\\x00\t/home/a/doc.txt.locked")!;
        Assert.False(rename.PathTruncated);
        Assert.True(KernelProbeScripts.ParseFileLine("O\t1\t0\t65\tsh\t/" + new string('x', KernelProbeScripts.MaxStrLen - 2))!.PathTruncated);
        Assert.Equal((EbpfFileSyscall.RenameAt, "/home/a/doc\ttab.txt", "/home/a/doc.txt.locked"), (rename.Syscall, rename.FilePath, rename.NewFilePath));
        Assert.Null(parser.Parse("N\t9\t0\t99\tmv\t/no-first-half"));

        // Truncation on the source half (R) propagates to the joined rename event even when the destination (N) is short.
        Assert.Null(parser.Parse("R\t10\t0\t101\tmv\\x00\t/" + new string('a', KernelProbeScripts.MaxStrLen - 2)));
        var truncatedFromRename = parser.Parse("N\t10\t0\t101\tmv\\x00\t/tmp/short")!;
        Assert.True(truncatedFromRename.PathTruncated);
        Assert.Equal("/tmp/short", truncatedFromRename.NewFilePath);

        // bpftrace escapes a tab in comm as \x09, so it stays inside the process name.
        var crafted = KernelProbeScripts.ParseFileLine("O\t9\t0\t1\tx\\x09/usr/bin/ls\\x00\t/etc/passwd")!;
        Assert.Equal(("x\t/usr/bin/ls", "/etc/passwd"), (crafted.ProcessName, crafted.FilePath));

        // A path is the last field, so a tab inside it stays in the path.
        Assert.Equal("/tmp/a\tb", KernelProbeScripts.ParseFileLine("U\t1\t0\t0\trm\t/tmp/a\tb")!.FilePath);
    }

    [Theory]
    [InlineData("")]
    [InlineData("O\tx\t0\t1\tsh\t/a")]
    [InlineData("Z\t1\t0\t0\tsh\t/a")]
    [InlineData("O\t1\t0\t1\tsh")]
    [InlineData("O\t1\t0\tx\tsh\t/a")]
    public void Malformed_File_Lines_Are_Ignored(string line) => Assert.Null(KernelProbeScripts.ParseFileLine(line));

    [Fact]
    public void A_Packet_Line_Becomes_A_Frame_The_Existing_Analyzer_Parses()
    {
        // lo, UDP 127.0.0.1:45286 -> 127.0.0.11:53, DNS question for "redis" (captured from the kernel probe).
        const string line = "P\tlo\t51\tE\\x00\\x003;w@\\x00@\\x11\\x017\\x7f\\x00\\x00\\x01\\x7f\\x00\\x00\\x0b\\xb0\\xe6\\x005\\x00\\x1f\\xfe<\\x90\\xbb\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x05redis\\x00\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00";
        var (iface, frame) = KernelProbeScripts.ParsePacketLine(line)!.Value;
        Assert.Equal("lo", iface);
        Assert.Equal(14 + 51, frame.Length);                       // cut to the packet's real length

        var ev = new EbpfPacketSniffer().IngestPacket(frame, DateTime.UtcNow)!;
        Assert.Equal(("UDP", "127.0.0.1", "127.0.0.11", 53), (ev.Protocol, ev.SourceIp, ev.DestinationIp, ev.DestinationPort));
        Assert.Equal("redis", ev.DnsQuery);
    }

    [Fact]
    public void Probe_Output_Counts_Events_And_Kernel_Drops_And_Ignores_Noise()
    {
        var seen = new List<string>();
        var host = new KernelProbeHost("x", seen.Add);
        host.HandleLine("{\"type\": \"printf\", \"data\": \"U\\t1\\t0\\t0\\trm\\t/a\\nO\\tforged\\n\"}");
        host.HandleLine("{\"type\": \"lost_events\", \"data\": {\"events\": 17}}");
        host.HandleLine("WARNING: something");
        host.HandleLine("{not json");
        host.HandleLine("{\"type\": \"printf\", \"data\": \"ready\\n\"}");            // the attach signal, not an event

        Assert.Equal(["U\t1\t0\t0\trm\t/a\nO\tforged"], seen);     // one JSON line = one event, embedded newline and all
        Assert.Equal((1, 17), (host.Received, host.Lost));
    }

    [Fact]
    public async Task Without_A_Usable_Kernel_Path_The_Monitors_Keep_Working_And_Say_Why()
    {
        var monitor = new EbpfFileHookMonitor(new EbpfFileHookOptions { EnableKernelProbes = true, BpftracePath = "/nonexistent/bpftrace" });
        await monitor.StartAsync();
        try
        {
            string status = monitor.GetStatistics().KernelProbeStatus;
            Assert.StartsWith("unavailable:", status, StringComparison.Ordinal);
            Assert.True(monitor.IsRunning);
            Assert.NotNull(monitor.IngestFileSyscall(new EbpfFileTraceRaw { FilePath = "/tmp/x", Syscall = EbpfFileSyscall.Write }));
        }
        finally
        {
            await monitor.StopAsync();
        }

        Assert.Equal("disabled", new EbpfPacketSniffer().GetStatistics().KernelProbeStatus);
    }

    [LiveEbpfFact]
    public async Task Live_File_Probes_Catch_Ransomware_Renames_And_SetUid_From_Another_Process()
    {
        var monitor = new EbpfFileHookMonitor(new EbpfFileHookOptions { EnableKernelProbes = true });
        await monitor.StartAsync();
        try
        {
            Assert.Equal("attached", monitor.GetStatistics().KernelProbeStatus);
            string dir = Directory.CreateTempSubdirectory("ebpf_").FullName;
            // Another process: the probes skip the SIEM's own pid on purpose. The paths are longer than bpftrace's
            // default 64-byte strings, so the .locked extension is only seen with the raised limit.
            string deep = $"{dir}/{new string('q', 100)}";
            string beyond = $"{deep}/{new string('z', 100)}";   // > 199 bytes: reported as truncated
            await Sh($"mkdir {deep} && echo data > {deep}/report.docx && mv {deep}/report.docx {deep}/report.docx.locked && chmod 4755 {deep}/report.docx.locked && rm {deep}/report.docx.locked && touch {beyond}");

            var alerts = await WaitFor(() => monitor.GetRecentTamperingAlerts(50), a => a.Any(e => e.MitreTechniqueId == "T1486") && a.Any(e => e.MitreTechniqueId == "T1548.001"), assert: false);
            var st = monitor.GetStatistics();
            output.WriteLine($"kernel probe status={st.KernelProbeStatus} received={st.KernelEventsReceived} lost={st.KernelEventsLost} total={st.TotalFileEventsCaptured} alerts={string.Join(" | ", alerts.Select(e => $"{e.MitreTechniqueId} {e.ProcessName} {e.FilePath} -> {e.DestinationPath}"))}");
            Assert.Contains(alerts, e => e.MitreTechniqueId == "T1486" && e.DestinationPath == $"{deep}/report.docx.locked" && e.ProcessName == "mv");
            Assert.True((await WaitFor(monitor.GetStatistics, s => s.TruncatedPathEvents >= 1, assert: false)).TruncatedPathEvents >= 1);
            Assert.Contains(alerts, e => e.MitreTechniqueId == "T1548.001" && e.ProcessName == "chmod");
            Assert.True(monitor.GetStatistics().KernelEventsReceived >= 4);
        }
        finally
        {
            await monitor.StopAsync();
        }
    }

    [LiveEbpfFact]
    public async Task Live_File_Probes_Capture_All_Six_File_Syscalls_Through_FileLineParser()
    {
        var parser = new KernelProbeScripts.FileLineParser();
        var captured = new ConcurrentQueue<EbpfFileTraceRaw>();
        var rawLines = new ConcurrentQueue<string>();

        await using var host = new KernelProbeHost(KernelProbeScripts.FileScript, line =>
        {
            rawLines.Enqueue(line);
            if (parser.Parse(line) is { } raw)
            {
                captured.Enqueue(raw);
            }
        });

        Assert.True(await host.StartAsync(TimeSpan.FromSeconds(15)), $"Failed to attach FileScript: {host.Status}");
        Assert.Equal("attached", host.Status);

        string dir = Directory.CreateTempSubdirectory("ebpf_all6_").FullName;
        string target = $"{dir}/probe.dat";
        string renamed = $"{dir}/probe.dat.renamed";
        try
        {
            await Sh(
                $"echo payload > {target} && " +
                $"perl -e 'truncate(\"{target}\", 3) or die $!' && " +
                $"chmod 4755 {target} && " +
                $"chown 0 {target} && " +
                $"mv {target} {renamed} && " +
                $"rm {renamed}");

            var matching = await WaitFor(
                () => captured.Where(e => e.FilePath.StartsWith(dir, StringComparison.Ordinal)).ToArray(),
                evs =>
                    evs.Any(e => e.FilePath == target && e.ProcessName == "sh") &&
                    evs.Any(e => e.Syscall == EbpfFileSyscall.Truncate && e.FilePath == target && e.ProcessName == "perl") &&
                    evs.Any(e => e.Syscall == EbpfFileSyscall.Chmod && e.FilePath == target && e.ModeOrPermissions == "4755") &&
                    evs.Any(e => e.Syscall == EbpfFileSyscall.Chown && e.FilePath == target && e.ModeOrPermissions == "owner:0") &&
                    evs.Any(e => e.Syscall == EbpfFileSyscall.RenameAt && e.FilePath == target && e.NewFilePath == renamed) &&
                    evs.Any(e => e.Syscall == EbpfFileSyscall.UnlinkAt && e.FilePath == renamed),
                assert: false);

            var matchingRaw = rawLines.Where(l => l.Contains(dir, StringComparison.Ordinal)).ToArray();
            output.WriteLine($"Captured {matching.Length} parsed events ({matchingRaw.Length} raw lines): {string.Join(" | ", matchingRaw)}");

            Assert.Contains(matchingRaw, l => l.StartsWith("O\t", StringComparison.Ordinal) && l.Contains(target, StringComparison.Ordinal));
            Assert.Contains(matchingRaw, l => l.StartsWith("T\t", StringComparison.Ordinal) && l.Contains(target, StringComparison.Ordinal));
            Assert.Contains(matchingRaw, l => l.StartsWith("C\t", StringComparison.Ordinal) && l.Contains(target, StringComparison.Ordinal));
            Assert.Contains(matchingRaw, l => l.StartsWith("W\t", StringComparison.Ordinal) && l.Contains(target, StringComparison.Ordinal));
            Assert.Contains(matchingRaw, l => l.StartsWith("R\t", StringComparison.Ordinal) && l.Contains(target, StringComparison.Ordinal));
            Assert.Contains(matchingRaw, l => l.StartsWith("N\t", StringComparison.Ordinal) && l.Contains(renamed, StringComparison.Ordinal));
            Assert.Contains(matchingRaw, l => l.StartsWith("U\t", StringComparison.Ordinal) && l.Contains(renamed, StringComparison.Ordinal));

            Assert.Contains(matching, e => e.Syscall == EbpfFileSyscall.Truncate && e.FilePath == target && e.ProcessName == "perl");
            Assert.Contains(matching, e => e.Syscall == EbpfFileSyscall.Chmod && e.FilePath == target && e.ModeOrPermissions == "4755");
            Assert.Contains(matching, e => e.Syscall == EbpfFileSyscall.Chown && e.FilePath == target && e.ModeOrPermissions == "owner:0");
            Assert.Contains(matching, e => e.Syscall == EbpfFileSyscall.RenameAt && e.FilePath == target && e.NewFilePath == renamed);
            Assert.Contains(matching, e => e.Syscall == EbpfFileSyscall.UnlinkAt && e.FilePath == renamed);
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    [LiveEbpfFact]
    public async Task Live_Packet_Probe_Sees_Udp_And_Dns_On_Loopback()
    {
        var sniffer = new EbpfPacketSniffer(new EbpfSnifferOptions { EnableKernelProbes = true });
        await sniffer.StartAsync();
        try
        {
            Assert.Equal("attached", sniffer.GetStatistics().KernelProbeStatus);
            using var udp = new UdpClient();
            byte[] dnsQuery = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0, 0, 1, 0, 1];
            var stats = await WaitFor(() =>
            {
                udp.Send(dnsQuery, dnsQuery.Length, new IPEndPoint(IPAddress.Loopback, 53));
                return sniffer.GetStatistics();
            }, s => s.DnsQueriesExtracted > 0);

            Assert.True(stats.UdpPackets > 0);
            Assert.True(stats.KernelEventsReceived > 0);
        }
        finally
        {
            await sniffer.StopAsync();
        }
    }

    [LiveEbpfFact]
    public async Task Live_Benchmark_Reports_Throughput_And_Kernel_Drops()
    {
        var monitor = new EbpfFileHookMonitor(new EbpfFileHookOptions { EnableKernelProbes = true, DetectRansomwarePatterns = false });
        await monitor.StartAsync();
        try
        {
            string dir = Directory.CreateTempSubdirectory("ebpf_bench_").FullName;
            const int files = 20_000;
            var sw = Stopwatch.StartNew();
            await Sh($"cd {dir} && i=0; while [ $i -lt {files} ]; do : > f$i; i=$((i+1)); done");
            var stats = await WaitFor(monitor.GetStatistics, s => s.KernelEventsReceived + s.KernelEventsLost >= files, assert: false);
            sw.Stop();

            output.WriteLine($"{files} file creations in {sw.Elapsed.TotalSeconds:F1} s: received {stats.KernelEventsReceived}, lost {stats.KernelEventsLost}, {stats.KernelEventsPerSecond:F0} events/s since attach");
            Assert.True(stats.KernelEventsReceived >= files * 9 / 10, $"received {stats.KernelEventsReceived} of {files}, lost {stats.KernelEventsLost}");
        }
        finally
        {
            await monitor.StopAsync();
        }
    }

    private static async Task Sh(string command)
    {
        using var p = Process.Start(new ProcessStartInfo("/bin/sh") { ArgumentList = { "-c", command } })!;
        await p.WaitForExitAsync();
        Assert.Equal(0, p.ExitCode);
    }

    private static async Task<T> WaitFor<T>(Func<T> read, Func<T, bool> done, bool assert = true)
    {
        var until = DateTime.UtcNow.AddSeconds(10);
        T value = read();
        while (!done(value) && DateTime.UtcNow < until)
        {
            await Task.Delay(100);
            value = read();
        }

        Assert.True(!assert || done(value), "kernel events did not arrive in 10 s");
        return value;
    }
}
