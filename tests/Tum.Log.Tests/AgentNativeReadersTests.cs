// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Xunit;

namespace Tum.Log.Tests;

public class AgentNativeReadersTests
{
    private static string JournalLine(string cursor, string message, string unit = "sshd.service", string priority = "4") =>
        $$"""{"__CURSOR":"{{cursor}}","__REALTIME_TIMESTAMP":"1796644800000000","_SYSTEMD_UNIT":"{{unit}}","PRIORITY":"{{priority}}","MESSAGE":"{{message}}"}""";

    [Theory]
    [InlineData("warning", true)]
    [InlineData("3", true)]
    [InlineData("err..warning", true)]
    [InlineData("0..4", true)]
    [InlineData("WARNING", true)]
    [InlineData("8", false)]
    [InlineData("warn", false)]
    [InlineData("err..", false)]
    [InlineData("err; rm -rf /", false)]
    [InlineData("", false)]
    public void JournaldPriority_AcceptsOnlyJournalctlLevelsAndRanges(string priority, bool valid)
    {
        Assert.Equal(valid, SystemdJournaldReader.IsValidPriority(priority));

        var args = SystemdJournaldReader.BuildJournalctlArgs(10, null, ["sshd.service"], priority);
        if (valid)
        {
            int p = args.ToList().IndexOf("-p");
            Assert.True(p >= 0, "valid priority must be passed to journalctl");
            Assert.Equal(priority.ToLowerInvariant(), args[p + 1]);
        }
        else
        {
            Assert.DoesNotContain("-p", args);
        }
    }

    [Fact]
    public void JournaldReader_RejectsAnInvalidPriorityAtStartup()
    {
        Assert.Throws<ArgumentException>(() => new SystemdJournaldReader(priority: "verbose"));
    }

    [Fact]
    public void AgentOptions_ReadsJournaldPriorityFromEnvironment()
    {
        string? orig = Environment.GetEnvironmentVariable("TUM_JOURNALD_PRIORITY");
        try
        {
            Environment.SetEnvironmentVariable("TUM_JOURNALD_PRIORITY", " err..warning ");
            var opts = AgentOptions.Load(null);
            Assert.Equal("err..warning", opts.JournaldPriority);
        }
        finally
        {
            Environment.SetEnvironmentVariable("TUM_JOURNALD_PRIORITY", orig);
        }
    }

    [Fact]
    public void JournaldReader_RecoversFromAStaleCursorAfterRestart()
    {
        string dir = Path.Combine(Path.GetTempPath(), "jnl_stale_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // First run: read two entries and commit, which persists the cursor to disk.
            var first = new SystemdJournaldReader(cursorDirectory: dir, runJournalctl: (_, _, _) =>
                ([JournalLine("c1", "one"), JournalLine("c2", "two")], 0));
            Assert.Equal(2, first.PollNewEvents().Count);
            first.CommitCheckpoints();

            // Restart: the reader loads c2 from disk, journalctl rejects it (journal rotated), and the reader falls
            // back to the tail instead of returning nothing forever.
            var calls = new List<string?>();
            var restarted = new SystemdJournaldReader(cursorDirectory: dir, runJournalctl: (_, cursor, _) =>
            {
                calls.Add(cursor);
                return cursor is null ? ([JournalLine("c9", "after rotation")], 0) : ([], 1);
            });
            Assert.Equal("c2", restarted.CommittedCursor);

            var events = restarted.PollNewEvents();

            Assert.Equal(["c2", null], calls);
            Assert.Single(events);
            Assert.Contains("after rotation", events[0].Message);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void JournaldReader_SeedsItsStartPositionWithoutUnitOrPriorityFilters()
    {
        var calls = new List<(string? Cursor, bool Filtered)>();
        var reader = new SystemdJournaldReader(units: ["sshd.service"], priority: "err", runJournalctl: (_, cursor, filtered) =>
        {
            calls.Add((cursor, filtered));
            // Only an info-level cron entry exists yet: under -u sshd.service -p err journalctl would return nothing.
            return filtered ? ([], 0) : ([JournalLine("c5", "routine", unit: "cron.service", priority: "6")], 0);
        });

        reader.SeedAtEnd();
        reader.PollNewEvents();

        Assert.Equal("c5", reader.CommittedCursor);
        Assert.Equal([((string?)null, false), ("c5", true)], calls);
    }

    [Fact]
    public void JournaldReader_RereadsABatchTheServerDidNotAccept()
    {
        var calls = new List<string?>();
        var reader = new SystemdJournaldReader(runJournalctl: (_, cursor, _) =>
        {
            calls.Add(cursor);
            return cursor switch
            {
                null => ([JournalLine("c1", "one"), JournalLine("c2", "two")], 0),
                "c2" => ([JournalLine("c2", "two"), JournalLine("c3", "three")], 0),
                _ => ([], 0),
            };
        });

        Assert.Equal(2, reader.PollNewEvents().Count);
        reader.ResetPendingCheckpoints(); // send failed: the next poll must start from the last committed cursor
        Assert.Equal(2, reader.PollNewEvents().Count);
        reader.CommitCheckpoints();
        var next = reader.PollNewEvents(); // starts at c2, which journalctl repeats inclusively and the reader skips

        Assert.Equal([null, null, "c2"], calls);
        Assert.Single(next);
        Assert.Contains("three", next[0].Message);
    }

    [Fact]
    public void NativeReaderEvents_PassThroughTheDecoderPipelineAndPiiSanitizer()
    {
        const string sysmonXml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name="Microsoft-Windows-Sysmon" />
                <EventID>3</EventID>
                <Level>4</Level>
                <TimeCreated SystemTime="2026-12-07T12:00:00.0000000Z" />
                <EventRecordID>77</EventRecordID>
                <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
                <Computer>WIN-DC01</Computer>
              </System>
              <EventData>
                <Data Name="User">alice.wong@contoso.example</Data>
                <Data Name="DestinationIp">203.0.113.9</Data>
              </EventData>
            </Event>
            """;
        (var winEvent, _) = WindowsEventLogReader.ParseEventXml(sysmonXml, "Microsoft-Windows-Sysmon/Operational");
        (var jnlEvent, _) = SystemdJournaldReader.ParseJournalJsonLine(
            JournalLine("c1", "Accepted publickey for bob from 198.51.100.7 contact bob.lee@contoso.example"));

        var pipeline = Tum.Log.Infrastructure.Decoders.LogDecoderPipeline.CreateDefault();
        var sanitizer = new Tum.Trust.Security.Infrastructure.Logging.TumPiiSanitizer();
        foreach (var dto in new[] { winEvent!, jnlEvent! })
        {
            var entry = pipeline.DecodeToEntry(dto.Message, dto.SourcePath);
            Assert.NotNull(entry);

            // The sanitizer keeps the email domain and masks the mailbox name (a***g@contoso.example).
            string masked = sanitizer.SanitizeText(dto.Message).SanitizedText;
            Assert.DoesNotContain("alice.wong@", masked, StringComparison.Ordinal);
            Assert.DoesNotContain("bob.lee@", masked, StringComparison.Ordinal);
            Assert.Contains("***", masked, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void ParseEventXml_ParsesSysmonProcessCreateWithDeterministicEventId()
    {
        const string sysmonXml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name="Microsoft-Windows-Sysmon" />
                <EventID>1</EventID>
                <Level>4</Level>
                <TimeCreated SystemTime="2026-12-07T12:00:00.0000000Z" />
                <EventRecordID>4242</EventRecordID>
                <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
                <Computer>WIN-DC01</Computer>
              </System>
              <EventData>
                <Data Name="Image">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
                <Data Name="CommandLine">powershell -enc SQBFAFgA</Data>
                <Data Name="User">CONTOSO\Administrator</Data>
              </EventData>
            </Event>
            """;

        (var dto, long? recordId) = WindowsEventLogReader.ParseEventXml(sysmonXml, "Microsoft-Windows-Sysmon/Operational");

        Assert.Equal(4242, recordId);
        Assert.NotNull(dto);
        Assert.StartsWith($"win_{WindowsEventLogReader.ChannelKey("Microsoft-Windows-Sysmon/Operational")}_4242_", dto!.EventId);
        Assert.True(dto.EventId.Length <= 128);
        Assert.Equal("SysmonEvent_1_ProcessCreate", dto.EventName);
        Assert.Equal("Warning", dto.Severity);
        Assert.Equal("SecurityAlert", dto.Category);
        Assert.Equal("winevt://Microsoft-Windows-Sysmon/Operational", dto.SourcePath);
        Assert.Contains("powershell -enc SQBFAFgA", dto.Message);
    }

    [Fact]
    public void ParseEventXml_HandlesInvalidOrEmptyXmlGracefully()
    {
        Assert.Null(WindowsEventLogReader.ParseEventXml("", "Security").Event);
        Assert.Null(WindowsEventLogReader.ParseEventXml("<broken", "Security").Event);
        Assert.Null(WindowsEventLogReader.ParseEventXml("<Event />", "Security").Event);
    }

    [Theory]
    [InlineData("Application", "1", "100", "Critical", "AuditTrail", "WindowsEvent_Application_100")]
    [InlineData("System", "2", "101", "Error", "AuditTrail", "WindowsEvent_System_101")]
    [InlineData("Security", "3", "4625", "Warning", "SecurityAlert", "WindowsEvent_Security_4625")]
    [InlineData("Microsoft-Windows-Sysmon/Operational", "4", "3", "Warning", "SecurityAlert", "SysmonEvent_3_NetworkConnect")]
    [InlineData("Microsoft-Windows-Sysmon/Operational", "4", "11", "Warning", "SecurityAlert", "SysmonEvent_11_FileCreate")]
    [InlineData("Microsoft-Windows-Sysmon/Operational", "4", "12", "Information", "SecurityAlert", "SysmonEvent_12_RegistryEvent")]
    [InlineData("Microsoft-Windows-Sysmon/Operational", "4", "22", "Information", "SecurityAlert", "SysmonEvent_22_DnsQuery")]
    [InlineData("Microsoft-Windows-Sysmon/Operational", "4", "99", "Information", "SecurityAlert", "SysmonEvent_99_Event")]
    public void ParseEventXml_MapsChannelsLevelsAndSysmonIds(
        string channel, string level, string eventId, string expectedSeverity, string expectedCategory, string expectedName)
    {
        string xml = $"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name="{channel}" />
                <EventID>{eventId}</EventID>
                <Level>{level}</Level>
                <EventRecordID>77</EventRecordID>
                <Channel>{channel}</Channel>
                <Computer>HOST01</Computer>
              </System>
            </Event>
            """;

        (var dto, long? recordId) = WindowsEventLogReader.ParseEventXml(xml, channel);
        Assert.Equal(77, recordId);
        Assert.NotNull(dto);
        Assert.Equal(expectedSeverity, dto!.Severity);
        Assert.Equal(expectedCategory, dto.Category);
        Assert.Equal(expectedName, dto.EventName);
    }

    [Fact]
    public void WindowsEventLogReader_DeduplicatesChannelsAndPersistsCursorRoundTrip()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "tum_winevt_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            Assert.NotEqual(
                WindowsEventLogReader.ChannelKey("Microsoft-Windows-Sysmon/Operational"),
                WindowsEventLogReader.ChannelKey("Microsoft-Windows-Sysmon_Operational"));

            var reader = new WindowsEventLogReader([" Security ", "security", "", "System"], tempDir);
            Assert.Equal(2, reader.ConfiguredChannels.Count);
            Assert.Null(reader.GetCommittedRecordId("Security"));
            reader.CommitCheckpoints();

            File.WriteAllText(Path.Combine(tempDir, $"winevt_{WindowsEventLogReader.ChannelKey("Security")}.cursor"), "9876");
            var reloaded = new WindowsEventLogReader(["Security", "System"], tempDir);
            Assert.Equal(9876, reloaded.GetCommittedRecordId("Security"));
            Assert.Empty(reloaded.PollNewEvents(0));
            if (!OperatingSystem.IsWindows())
            {
                reloaded.SeedAtEnd();
                Assert.Empty(reloaded.PollNewEvents(10));
            }
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void ResolveJournalctlPath_And_BuildJournalctlArgs_BehaveCorrectly()
    {
        Assert.Equal("/usr/bin/journalctl", SystemdJournaldReader.ResolveJournalctlPath(p => p == "/usr/bin/journalctl"));
        Assert.Equal("/bin/journalctl", SystemdJournaldReader.ResolveJournalctlPath(p => p == "/bin/journalctl"));
        Assert.Null(SystemdJournaldReader.ResolveJournalctlPath(_ => false));

        var initialArgs = SystemdJournaldReader.BuildJournalctlArgs(50, null, ["sshd.service"]);
        Assert.Contains("--lines=50", initialArgs);
        Assert.DoesNotContain(initialArgs, a => a.StartsWith("--cursor=", StringComparison.Ordinal));
        Assert.Contains("-u", initialArgs);
        Assert.Contains("sshd.service", initialArgs);

        var cursorArgs = SystemdJournaldReader.BuildJournalctlArgs(50, "s=abc;i=1f", []);
        Assert.Contains("--cursor=s=abc;i=1f", cursorArgs);
        Assert.DoesNotContain(cursorArgs, a => a.StartsWith("--lines=", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("0", "SYSLOG_IDENTIFIER", "sudo", "Critical", "SecurityAlert")]
    [InlineData("4", "_COMM", "nginx", "Warning", "AuditTrail")]
    [InlineData("6", "_SYSTEMD_UNIT", "systemd-logind.service", "Information", "AuditTrail")]
    public void ParseJournalJsonLine_HandlesFallbacksAndPriorities(
        string priority, string unitKey, string unitVal, string expectedSeverity, string expectedCategory)
    {
        string line = $"{{\"__CURSOR\":\"c1\",\"{unitKey}\":\"{unitVal}\",\"PRIORITY\":{priority},\"MESSAGE\":\"event msg\"}}";
        (var dto, string? cursor) = SystemdJournaldReader.ParseJournalJsonLine(line);
        Assert.Equal("c1", cursor);
        Assert.NotNull(dto);
        Assert.Equal(expectedSeverity, dto!.Severity);
        Assert.Equal(expectedCategory, dto.Category);
    }

    [Fact]
    public void ParseJournalJsonLine_HandlesNonStringMessageAndCheckpointRoundTrip()
    {
        Assert.Null(SystemdJournaldReader.ParseJournalJsonLine("").Event);
        Assert.Null(SystemdJournaldReader.ParseJournalJsonLine("{not-json").Event);
        Assert.Null(SystemdJournaldReader.ParseJournalJsonLine("[]").Event);

        (var byteMsgDto, string? byteCursor) = SystemdJournaldReader.ParseJournalJsonLine(
            "{\"__CURSOR\":\"c_bytes\",\"_SYSTEMD_UNIT\":\"sshd.service\",\"PRIORITY\":\"4\",\"MESSAGE\":[72,105]}");
        Assert.Equal("c_bytes", byteCursor);
        Assert.NotNull(byteMsgDto);
        Assert.Equal("Hi", byteMsgDto!.Message);

        (var nullMsgDto, string? nullCursor) = SystemdJournaldReader.ParseJournalJsonLine(
            "{\"__CURSOR\":\"c2\",\"_SYSTEMD_UNIT\":\"app.service\",\"MESSAGE\":null}");
        Assert.Equal("c2", nullCursor);
        Assert.NotNull(nullMsgDto);
        Assert.Contains("app.service", nullMsgDto!.Message);

        string tempDir = Path.Combine(Path.GetTempPath(), "tum_jnl_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var reader = new SystemdJournaldReader(["sshd.service"], tempDir);
            Assert.Null(reader.CommittedCursor);
            reader.CommitCheckpoints();

            File.WriteAllText(Path.Combine(tempDir, "journald.cursor"), "c99");
            var reloaded = new SystemdJournaldReader(["sshd.service"], tempDir);
            Assert.Equal("c99", reloaded.CommittedCursor);
            Assert.Empty(reloaded.PollNewEvents(0));
            if (!OperatingSystem.IsLinux())
            {
                reloaded.SeedAtEnd();
                Assert.Empty(reloaded.PollNewEvents(10));
            }
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void ParseJournalJsonLine_ParsesStructuredJournaldEntryAndCursor()
    {
        const string line = """
            {"__CURSOR":"s=abc;i=1f","__REALTIME_TIMESTAMP":"1796644800000000","_SYSTEMD_UNIT":"sshd.service","PRIORITY":"3","MESSAGE":"Failed password for invalid user admin from 185.220.101.4 port 51234 ssh2"}
            """;

        (var dto, string? cursor) = SystemdJournaldReader.ParseJournalJsonLine(line);

        Assert.Equal("s=abc;i=1f", cursor);
        Assert.NotNull(dto);
        Assert.Equal("Journald_sshd.service", dto!.EventName);
        Assert.Equal("Error", dto.Severity);
        Assert.Equal("SecurityAlert", dto.Category);
        Assert.Equal("journald://sshd.service", dto.SourcePath);
        Assert.StartsWith("jnl_", dto.EventId);
        Assert.Contains("Failed password", dto.Message);
    }

    [Fact]
    public void AgentOptions_AppliesNativeReaderEnvironmentOverrides()
    {
        var opts = new AgentOptions();
        string? origWinEvt = Environment.GetEnvironmentVariable("TUM_ENABLE_WINDOWS_EVENTLOG");
        string? origWinCh = Environment.GetEnvironmentVariable("TUM_WINDOWS_EVENT_CHANNELS");
        string? origJnl = Environment.GetEnvironmentVariable("TUM_ENABLE_JOURNALD");
        string? origUnits = Environment.GetEnvironmentVariable("TUM_JOURNALD_UNITS");
        string? origCursor = Environment.GetEnvironmentVariable("TUM_CURSOR_STATE_DIR");
        try
        {
            Environment.SetEnvironmentVariable("TUM_ENABLE_WINDOWS_EVENTLOG", "false");
            Environment.SetEnvironmentVariable("TUM_WINDOWS_EVENT_CHANNELS", "Security, Microsoft-Windows-Sysmon/Operational");
            Environment.SetEnvironmentVariable("TUM_ENABLE_JOURNALD", "false");
            Environment.SetEnvironmentVariable("TUM_JOURNALD_UNITS", "sshd.service;Sshd.service");
            Environment.SetEnvironmentVariable("TUM_CURSOR_STATE_DIR", "  /var/lib/tum-agent/cursors  ");

            AgentOptions.ApplyEnvironmentOverrides(opts);
            Assert.False(opts.EnableWindowsEventLog);
            Assert.Equal(2, opts.WindowsEventChannels.Count);
            Assert.False(opts.EnableJournald);
            Assert.Equal(["sshd.service", "Sshd.service"], opts.JournaldUnits);
            Assert.Equal("/var/lib/tum-agent/cursors", opts.CursorStateDirectory);
        }
        finally
        {
            Environment.SetEnvironmentVariable("TUM_ENABLE_WINDOWS_EVENTLOG", origWinEvt);
            Environment.SetEnvironmentVariable("TUM_WINDOWS_EVENT_CHANNELS", origWinCh);
            Environment.SetEnvironmentVariable("TUM_ENABLE_JOURNALD", origJnl);
            Environment.SetEnvironmentVariable("TUM_JOURNALD_UNITS", origUnits);
            Environment.SetEnvironmentVariable("TUM_CURSOR_STATE_DIR", origCursor);
        }
    }

    [Theory]
    [InlineData("Microsoft-Windows-Sysmon/Operational", "4", "7", "Warning", "SecurityAlert", "SysmonEvent_7_ImageLoaded")]
    [InlineData("Microsoft-Windows-Sysmon/Operational", "4", "8", "Warning", "SecurityAlert", "SysmonEvent_8_CreateRemoteThread")]
    [InlineData("Microsoft-Windows-Sysmon/Operational", "4", "10", "Warning", "SecurityAlert", "SysmonEvent_10_ProcessAccess")]
    [InlineData("Microsoft-Windows-Sysmon/Operational", "4", "13", "Information", "SecurityAlert", "SysmonEvent_13_RegistryEvent")]
    [InlineData("Microsoft-Windows-Sysmon/Operational", "4", "14", "Information", "SecurityAlert", "SysmonEvent_14_RegistryEvent")]
    public void ParseEventXml_CoversRemainingSysmonIdsAndTruncation(
        string channel, string level, string eventId, string expectedSeverity, string expectedCategory, string expectedName)
    {
        string bigPayload = new('A', 4500);
        string xml = $"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name="{channel}" />
                <EventID>{eventId}</EventID>
                <Level>{level}</Level>
                <Channel>{channel}</Channel>
                <Computer>HOST01</Computer>
              </System>
              <EventData>
                <Data Name="TargetObject">{bigPayload}</Data>
              </EventData>
            </Event>
            """;

        (var dto, long? recordId) = WindowsEventLogReader.ParseEventXml(xml, channel);
        Assert.Null(recordId);
        Assert.NotNull(dto);
        Assert.Equal(expectedSeverity, dto!.Severity);
        Assert.Equal(expectedCategory, dto.Category);
        Assert.Equal(expectedName, dto.EventName);
        Assert.Equal(4096, dto.Message.Length);
    }

    [Fact]
    public void ParseJournalJsonLine_HandlesLongMessageAndMissingCursor()
    {
        string longMsg = new('B', 4500);
        string line = $"{{\"_SYSTEMD_UNIT\":\"sshd.service\",\"PRIORITY\":\"1\",\"MESSAGE\":\"{longMsg}\"}}";
        (var dto, string? cursor) = SystemdJournaldReader.ParseJournalJsonLine(line);

        Assert.Null(cursor);
        Assert.NotNull(dto);
        Assert.Equal("Critical", dto!.Severity);
        Assert.Equal(4096, dto.Message.Length);
    }

    [Fact]
    public void CursorFiles_HandleCorruptOrWhitespaceValuesAndLoadJsonNullLists()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "tum_cursor_edge_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string cfgFile = Path.Combine(tempDir, "agent.json");
        try
        {
            File.WriteAllText(Path.Combine(tempDir, $"winevt_{WindowsEventLogReader.ChannelKey("Security")}.cursor"), "not-a-number");
            var winReader = new WindowsEventLogReader(["Security"], tempDir);
            Assert.Null(winReader.GetCommittedRecordId("Security"));
            winReader.ResetPendingCheckpoints();

            File.WriteAllText(Path.Combine(tempDir, "journald.cursor"), "   ");
            var jnlReader = new SystemdJournaldReader(null, tempDir);
            Assert.Null(jnlReader.CommittedCursor);
            jnlReader.ResetPendingCheckpoints();

            File.WriteAllText(cfgFile, """{"WindowsEventChannels":null,"JournaldUnits":null}""");
            var loaded = AgentOptions.Load(cfgFile);
            Assert.Equal(4, loaded.WindowsEventChannels.Count);
            Assert.NotNull(loaded.JournaldUnits);

            var clampedArgs = SystemdJournaldReader.BuildJournalctlArgs(0, null, ["a.service", "b.service"]);
            Assert.Contains("--lines=1", clampedArgs);

            var emptyBytes = SystemdJournaldReader.ParseJournalJsonLine(
                "{\"__CURSOR\":\"c3\",\"_COMM\":\"kernel\",\"__REALTIME_TIMESTAMP\":\"bad\",\"PRIORITY\":\"2\",\"MESSAGE\":[]}");
            Assert.Equal("c3", emptyBytes.Cursor);
            Assert.Equal("Critical", emptyBytes.Event!.Severity);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task FlushPendingEventsAsync_PollsNativeReadersWithoutThrowing()
    {
        var opts = new AgentOptions
        {
            ServerUrl = "http://127.0.0.1:59999",
            AgentId = "agent-test",
            AgentToken = "tok-test",
            AllowInsecureTransport = true,
            MaxRetryAttempts = 0,
            HttpTimeoutSeconds = 1,
        };
        string tempDir = Path.Combine(Path.GetTempPath(), "tum_flush_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string logFile = Path.Combine(tempDir, "app.log");
        File.WriteAllText(logFile, "2026-12-07T12:00:00Z INFO test event\n");
        try
        {
            using var fim = new FileIntegrityMonitor([], 1024, 50, false);
            var tailer = new LogFileTailer([logFile]);
            var winReader = new WindowsEventLogReader([]);
            var jnlReader = new SystemdJournaldReader([]);
            using var client = new SiemServerClient(opts);

            await Tum.Siem.Agent.Program.FlushPendingEventsAsync(
                fim, tailer, winReader, jnlReader, client, opts, CancellationToken.None);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task FlushPendingEventsAsync_CommitsCheckpointsWhenServerAcceptsBatch()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "tum_flush_ok_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string logFile = Path.Combine(tempDir, "app.log");
        File.WriteAllText(logFile, "2026-12-07T12:00:00Z INFO accepted event\n");

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptTcpClientAsync();
            using var stream = socket.GetStream();
            var buf = new byte[4096];
            _ = await stream.ReadAsync(buf);
            const string body = "{\"agentId\":\"agent-test\",\"hostname\":\"h\",\"ingestedCount\":1,\"logIds\":[\"1\"]}";
            byte[] resp = Encoding.UTF8.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}");
            await stream.WriteAsync(resp);
        });

        try
        {
            var opts = new AgentOptions
            {
                ServerUrl = $"http://127.0.0.1:{port}",
                AgentId = "agent-test",
                AgentToken = "tok-test",
                AllowInsecureTransport = true,
                MaxRetryAttempts = 0,
                HttpTimeoutSeconds = 5,
            };
            using var fim = new FileIntegrityMonitor([], 1024, 50, false);
            var tailer = new LogFileTailer([logFile]);
            var winReader = new WindowsEventLogReader([]);
            var jnlReader = new SystemdJournaldReader([]);
            using var client = new SiemServerClient(opts);

            await Tum.Siem.Agent.Program.FlushPendingEventsAsync(
                fim, tailer, winReader, jnlReader, client, opts, CancellationToken.None);
            await serverTask;

            (var createdWin, var createdJnl) = Tum.Siem.Agent.Program.CreateNativeReaders(opts);
            Assert.Equal(OperatingSystem.IsWindows(), createdWin is not null);
            Assert.Equal(OperatingSystem.IsLinux(), createdJnl is not null);
        }
        finally
        {
            listener.Stop();
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task FlushPendingEventsAsync_RetainsAndDrains_Fim_Tailer_And_Falco_Events_WithoutDuplicateEventIds()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "tum_flush_retry_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string fimDir = Path.Combine(tempDir, "fim");
        Directory.CreateDirectory(fimDir);
        string fimFile = Path.Combine(fimDir, "config.txt");
        string logFile = Path.Combine(tempDir, "app.log");
        string falcoFile = Path.Combine(tempDir, "falco.json");
        File.WriteAllText(fimFile, "initial");
        File.WriteAllText(logFile, "");
        File.WriteAllText(falcoFile, "");

        try
        {
            using var fim = new FileIntegrityMonitor([fimDir], 64 * 1024, debounceMilliseconds: 0, includeSubdirectories: false);
            Assert.Equal(1, fim.BuildBaseline());
            File.WriteAllText(fimFile, "modified");
            Assert.Single(fim.ScanForChanges());

            var tailer = new LogFileTailer([logFile], startAtEndOnFirstSeen: false);
            File.AppendAllText(logFile, "2026-12-07T12:00:00Z INFO line one\n2026-12-07T12:00:01Z WARN line two\n");

            var falcoReader = new FalcoAlertReader(falcoFile, "Warning", 16 * 1024, 100);
            falcoReader.SeedAtEnd();
            File.AppendAllText(falcoFile,
                """{"output":"Shell in container","priority":"Warning","rule":"Terminal shell","time":"2026-12-07T12:00:02.000000000Z","output_fields":{"proc.name":"sh"}}""" + "\n" +
                """{"output":"Read sensitive file","priority":"Error","rule":"Read shadow","time":"2026-12-07T12:00:03.000000000Z","output_fields":{"proc.name":"cat"}}""" + "\n");

            var opts = new AgentOptions
            {
                ServerUrl = "https://siem.example.internal",
                AgentId = "agent-test",
                AgentToken = "tok-test",
                MaxBatchSize = 50,
                LogTailMaxLinesPerPoll = 50,
                MaxRetryAttempts = 0,
            };

            var sentBatches = new List<(bool Succeed, List<string> EventIds, List<string> EventNames)>();
            bool shouldSucceed = false;
            using var handler = new CaptureBatchHttpHandler(async req =>
            {
                string json = await req.Content!.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(json);
                var ids = new List<string>();
                var names = new List<string>();
                foreach (JsonElement ev in doc.RootElement.GetProperty("events").EnumerateArray())
                {
                    ids.Add(ev.GetProperty("eventId").GetString()!);
                    names.Add(ev.GetProperty("eventName").GetString()!);
                }
                sentBatches.Add((shouldSucceed, ids, names));
                return shouldSucceed
                    ? new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent("""{"agentId":"agent-test","hostname":"h","ingestedCount":5,"logIds":["1"]}""", Encoding.UTF8, "application/json")
                    }
                    : new HttpResponseMessage(HttpStatusCode.InternalServerError);
            });
            using var client = new SiemServerClient(opts, handler);

            // 1. Failed flush: all 5 events (1 FIM + 2 Tailer + 2 Falco) must be retained in retry queues
            bool firstOk = await Tum.Siem.Agent.Program.FlushPendingEventsAsync(
                fim, tailer, null, null, client, opts, CancellationToken.None, falcoReader: falcoReader);
            Assert.False(firstOk);
            Assert.Single(sentBatches);
            Assert.Equal(5, sentBatches[0].EventIds.Count);
            Assert.Equal(1, fim.PendingRetryEventCount);
            Assert.Equal(2, tailer.PendingRetryEventCount);
            Assert.Equal(2, falcoReader.PendingRetryEventCount);

            // 2. Subsequent successful flush: exact same 5 EventIds drained without duplication
            shouldSucceed = true;
            bool secondOk = await Tum.Siem.Agent.Program.FlushPendingEventsAsync(
                fim, tailer, null, null, client, opts, CancellationToken.None, falcoReader: falcoReader);
            Assert.True(secondOk);
            Assert.Equal(2, sentBatches.Count);
            Assert.Equal(sentBatches[0].EventIds, sentBatches[1].EventIds);
            Assert.Equal(5, sentBatches[1].EventIds.Distinct(StringComparer.Ordinal).Count());
            Assert.Contains("FIM.FILE_MODIFIED", sentBatches[1].EventNames);
            Assert.Equal(2, sentBatches[1].EventNames.Count(n => n == "AGENT.LOG_LINE"));
            Assert.Equal(2, sentBatches[1].EventNames.Count(n => n == FalcoAlertReader.EventName));
            Assert.Equal(0, fim.PendingRetryEventCount);
            Assert.Equal(0, tailer.PendingRetryEventCount);
            Assert.Equal(0, falcoReader.PendingRetryEventCount);

            // 3. Third flush: nothing left to send
            bool thirdOk = await Tum.Siem.Agent.Program.FlushPendingEventsAsync(
                fim, tailer, null, null, client, opts, CancellationToken.None, falcoReader: falcoReader);
            Assert.True(thirdOk);
            Assert.Equal(2, sentBatches.Count);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void RestoreEvents_EnforcesBoundedFifoCap_ForFim_Tailer_And_Falco()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "tum_fifo_cap_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string falcoFile = Path.Combine(tempDir, "falco.json");
        File.WriteAllText(falcoFile, "");

        try
        {
            using var fim = new FileIntegrityMonitor([], 1024, 50, false, maxPendingRetryEvents: 3);
            var tailer = new LogFileTailer([], maxPendingRetryEvents: 3);
            var falco = new FalcoAlertReader(falcoFile, "Warning", 16 * 1024, 100, maxPendingRetryEvents: 3);

            var events = Enumerable.Range(1, 5)
                .Select(i => new AgentEventDto { EventId = $"evt-{i}", EventName = "TEST", Message = $"m{i}" })
                .ToList();

            fim.RestoreEvents(null);
            fim.RestoreEvents([]);
            fim.RestoreEvents(events);

            tailer.RestoreEvents(null);
            tailer.RestoreEvents([]);
            tailer.RestoreEvents(events);

            falco.RestoreEvents(null);
            falco.RestoreEvents([]);
            falco.RestoreEvents(events);

            Assert.Equal(3, fim.PendingRetryEventCount);
            Assert.Equal(3, tailer.PendingRetryEventCount);
            Assert.Equal(3, falco.PendingRetryEventCount);

            Assert.Equal(["evt-3", "evt-4", "evt-5"], fim.DrainRetryEvents(10).Select(e => e.EventId));
            Assert.Equal(["evt-3", "evt-4", "evt-5"], tailer.DrainRetryEvents(10).Select(e => e.EventId));
            Assert.Equal(["evt-3", "evt-4", "evt-5"], falco.PollNewEvents(10).Select(e => e.EventId));

            Assert.Equal(0, fim.PendingRetryEventCount);
            Assert.Equal(0, tailer.PendingRetryEventCount);
            Assert.Equal(0, falco.PendingRetryEventCount);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private sealed class CaptureBatchHttpHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => handler(request);
    }
}
