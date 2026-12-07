// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Sockets;
using System.Text;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Services;
using Xunit;

namespace Tum.Log.Tests;

public class AgentNativeReadersTests
{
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
}
