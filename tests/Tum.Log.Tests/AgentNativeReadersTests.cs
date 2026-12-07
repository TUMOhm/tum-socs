// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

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
        Assert.Equal("win_Microsoft_Windows_Sysmon_Operational_4242", dto!.EventId);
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
    public void WindowsEventLogReader_DeduplicatesChannelsAndPersistsCursor()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "tum_winevt_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            File.WriteAllText(Path.Combine(tempDir, "winevt_Security.cursor"), "123");
            var reader = new WindowsEventLogReader([" Security ", "security", "", "System"], tempDir);
            Assert.Equal(2, reader.ConfiguredChannels.Count);
            Assert.Empty(reader.PollNewEvents(0));
            if (!OperatingSystem.IsWindows())
            {
                reader.SeedAtEnd();
                Assert.Empty(reader.PollNewEvents(10));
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
        Assert.DoesNotContain(initialArgs, a => a.StartsWith("--after-cursor=", StringComparison.Ordinal));
        Assert.Contains("-u", initialArgs);
        Assert.Contains("sshd.service", initialArgs);

        var cursorArgs = SystemdJournaldReader.BuildJournalctlArgs(50, "s=abc;i=1f", []);
        Assert.Contains("--after-cursor=s=abc;i=1f", cursorArgs);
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
    public void ParseJournalJsonLine_HandlesInvalidOrEmptyInputGracefully()
    {
        Assert.Null(SystemdJournaldReader.ParseJournalJsonLine("").Event);
        Assert.Null(SystemdJournaldReader.ParseJournalJsonLine("{not-json").Event);
        Assert.Null(SystemdJournaldReader.ParseJournalJsonLine("[]").Event);
        Assert.Null(SystemdJournaldReader.ParseJournalJsonLine("{\"__CURSOR\":\"c2\"}").Event);

        string tempDir = Path.Combine(Path.GetTempPath(), "tum_jnl_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            File.WriteAllText(Path.Combine(tempDir, "journald.cursor"), "c99");
            var reader = new SystemdJournaldReader(["sshd.service"], tempDir);
            Assert.Empty(reader.PollNewEvents(0));
            if (!OperatingSystem.IsLinux())
            {
                reader.SeedAtEnd();
                Assert.Empty(reader.PollNewEvents(10));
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
        Environment.SetEnvironmentVariable("TUM_ENABLE_WINDOWS_EVENTLOG", "false");
        Environment.SetEnvironmentVariable("TUM_WINDOWS_EVENT_CHANNELS", "Security, Microsoft-Windows-Sysmon/Operational");
        Environment.SetEnvironmentVariable("TUM_ENABLE_JOURNALD", "true");
        Environment.SetEnvironmentVariable("TUM_JOURNALD_UNITS", "sshd.service;sudo.service");

        try
        {
            AgentOptions.ApplyEnvironmentOverrides(opts);
            Assert.False(opts.EnableWindowsEventLog);
            Assert.Equal(2, opts.WindowsEventChannels.Count);
            Assert.True(opts.EnableJournald);
            Assert.Equal(["sshd.service", "sudo.service"], opts.JournaldUnits);
        }
        finally
        {
            Environment.SetEnvironmentVariable("TUM_ENABLE_WINDOWS_EVENTLOG", null);
            Environment.SetEnvironmentVariable("TUM_WINDOWS_EVENT_CHANNELS", null);
            Environment.SetEnvironmentVariable("TUM_ENABLE_JOURNALD", null);
            Environment.SetEnvironmentVariable("TUM_JOURNALD_UNITS", null);
        }
    }
}
