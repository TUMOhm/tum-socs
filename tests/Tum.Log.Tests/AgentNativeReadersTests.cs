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
        (var dto, long? recId) = WindowsEventLogReader.ParseEventXml("<broken", "Security");
        Assert.Null(dto);
        Assert.Null(recId);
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
