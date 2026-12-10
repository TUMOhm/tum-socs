// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Text;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class DecoderLogSourceContractTests
{
    public static TheoryData<string, string, string, string?> DecoderSamples() => new()
    {
        {
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID><TimeCreated SystemTime='2026-12-10T01:00:00Z'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>win-01</Computer></System><EventData><Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data></EventData></Event>",
            "windows", "sysmon", "process_creation"
        },
        {
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID><TimeCreated SystemTime='2026-12-10T01:00:00Z'/><Channel>Security</Channel><Computer>win-01</Computer></System><EventData><Data Name='NewProcessName'>C:\\Windows\\System32\\whoami.exe</Data></EventData></Event>",
            "windows", "security", "process_creation"
        },
        {
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-General'/><EventID>1</EventID><TimeCreated SystemTime='2026-12-10T01:00:00Z'/><Channel>System</Channel><Computer>win-01</Computer></System><EventData><Data Name='NewTime'>2026-12-10</Data></EventData></Event>",
            "windows", "system", null
        },
        {
            "{\"ot_protocol\":\"modbus\",\"function\":\"write_single_coil\",\"device_id\":\"plc-01\",\"target\":\"coil_1\",\"metric\":\"state\",\"value\":1}",
            "tumlog", "ot-modbus", "ot"
        },
        {
            "{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"verb\":\"create\",\"objectRef\":{\"resource\":\"pods\",\"namespace\":\"default\",\"name\":\"p1\"},\"user\":{\"username\":\"admin\"},\"responseStatus\":{\"code\":201}}",
            "kubernetes", "audit", "kubernetes_audit"
        },
        {
            "{\"class_uid\":2004,\"activity_name\":\"prompt_injection\",\"model\":\"gpt-4o\",\"metadata\":{\"product\":{\"name\":\"tum-ai\"}},\"src_endpoint\":{\"ip\":\"10.0.0.5\"}}",
            "tumlog", "ocsf-ai", "ai_workload"
        },
        {
            "10.0.0.5 - admin [10/Dec/2026:10:00:00 +0000] \"GET /api/v1/users HTTP/1.1\" 200 512 \"-\" \"curl/8.0\"",
            "tumlog", "webserver", "webserver"
        },
        {
            "2026-12-10 10:00:00.123 ERROR 1234 --- [order-svc] [main] c.e.OrderController : java.lang.NullPointerException",
            "java", "spring-boot", "application"
        },
        {
            "[10-Dec-2026 10:00:00 UTC] PHP Warning:  Undefined variable $x in /var/www/html/index.php on line 12",
            "php", "php", "application"
        },
        {
            "type=SYSCALL msg=audit(1700000000.123:456): arch=c000003e syscall=59 success=yes exit=0 comm=\"bash\" exe=\"/usr/bin/bash\"",
            "linux", "auditd", "process_creation"
        },
        {
            "<34>1 2026-12-10T10:00:00Z srv-01 sshd 1234 - - Failed password for invalid user admin from 203.0.113.5 port 55122 ssh2",
            "linux", "sshd", "authentication"
        },
        {
            "Dec 10 10:00:00 srv-01 sudo[99]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/cat /etc/shadow",
            "linux", "sudo", "authentication"
        },
        {
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>3</EventID><TimeCreated SystemTime='2026-12-10T01:00:00Z'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>win-01</Computer></System><EventData><Data Name='DestinationIp'>10.0.0.2</Data></EventData></Event>",
            "windows", "sysmon", "network_connection"
        },
        {
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>10</EventID><TimeCreated SystemTime='2026-12-10T01:00:00Z'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>win-01</Computer></System><EventData><Data Name='TargetImage'>C:\\Windows\\System32\\lsass.exe</Data></EventData></Event>",
            "windows", "sysmon", "process_access"
        },
        {
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>11</EventID><TimeCreated SystemTime='2026-12-10T01:00:00Z'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>win-01</Computer></System><EventData><Data Name='TargetFilename'>C:\\temp\\a.exe</Data></EventData></Event>",
            "windows", "sysmon", "file_event"
        },
        {
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>12</EventID><TimeCreated SystemTime='2026-12-10T01:00:00Z'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>win-01</Computer></System><EventData><Data Name='TargetObject'>HKLM\\Software\\Run</Data></EventData></Event>",
            "windows", "sysmon", "registry_event"
        },
        {
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-12-10T01:00:00Z'/><Channel>Security</Channel><Computer>win-01</Computer></System><EventData><Data Name='TargetUserName'>admin</Data></EventData></Event>",
            "windows", "security", "authentication"
        },
        {
            "CEF:0|PaloAlto|PAN-OS|11.0|THREAT|TRAFFIC|8|src=10.0.0.1 dst=10.0.0.2 spt=1234 dpt=443 act=drop",
            "tumlog", "pan-os", "firewall"
        },
        {
            "LEEF:2.0|IBM|QRadar|7.5|443|src=10.0.0.1\tdst=10.0.0.2\taction=block",
            "tumlog", "qradar", "firewall"
        },
        {
            "Dec 10 10:00:00 fw-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.10 DST=10.0.0.1 PROTO=TCP SPT=5555 DPT=22",
            "tumlog", "ufw", "firewall"
        },
        {
            "<14>1 2026-12-10T10:00:00Z app-01 worker 42 - - Worker heartbeat ok",
            "tumlog", "syslog", null
        },
        {
            "{\"timestamp\":\"2026-12-10T10:00:00Z\",\"level\":\"info\",\"app\":\"BillingApi\",\"message\":\"Invoice settled\"}",
            "tumlog", "billingapi", null
        },
        {
            "{\"timestamp\":\"2026-12-10T10:00:00Z\",\"level\":\"info\",\"app\":\"BillingApi\",\"logsource.product\":\"CustomOrg\",\"logsource.service\":\"Payments\",\"logsource.category\":\"Billing\",\"message\":\"Invoice settled\"}",
            "customorg", "payments", "billing"
        }
    };

    [Theory]
    [MemberData(nameof(DecoderSamples))]
    public void AllDecoders_EmitCanonicalLowercaseLogSourceTags(
        string rawLog,
        string expectedProduct,
        string expectedService,
        string? expectedCategory)
    {
        var pipeline = LogDecoderPipeline.CreateDefault();
        var decoded = pipeline.Decode(rawLog);
        Assert.True(decoded.Success, $"Expected decode success for: {rawLog}");

        var entry = decoded.ToTumLogEntry();
        Assert.NotNull(entry.Attributes);

        Assert.Equal(expectedProduct, TumLogAttributes.Get(entry, TumLogAttributes.LogSourceProduct));
        Assert.Equal(expectedService, TumLogAttributes.Get(entry, TumLogAttributes.LogSourceService));
        Assert.Equal(expectedCategory, TumLogAttributes.Get(entry, TumLogAttributes.LogSourceCategory));
    }

    [Fact]
    public void OtlpAndNativeAgentMappings_EmitCanonicalLogSourceTags()
    {
        string otlpJson = "{\"resourceLogs\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"checkout\"}}]},\"scopeLogs\":[{\"logRecords\":[{\"timeUnixNano\":\"1700000000000000000\",\"severityNumber\":9,\"body\":{\"stringValue\":\"Order created\"}}]}]}]}";
        var otlpEntries = OtlpLogsParser.ParseJson(Encoding.UTF8.GetBytes(otlpJson), "10.0.0.1");
        Assert.Single(otlpEntries);
        Assert.Equal("tumlog", TumLogAttributes.Get(otlpEntries[0], TumLogAttributes.LogSourceProduct));
        Assert.Equal("otlp", TumLogAttributes.Get(otlpEntries[0], TumLogAttributes.LogSourceService));
        Assert.Equal("application", TumLogAttributes.Get(otlpEntries[0], TumLogAttributes.LogSourceCategory));

        var fim = AgentIngestController.BuildNativeLogSourceAttributes("FIM.FILE_MODIFIED", "/etc/passwd", isFimEvent: true)!;
        Assert.Equal("tumlog", fim[TumLogAttributes.LogSourceProduct]);
        Assert.Equal("fim", fim[TumLogAttributes.LogSourceService]);
        Assert.Equal("file_modification", fim[TumLogAttributes.LogSourceCategory]);

        var sysmon = AgentIngestController.BuildNativeLogSourceAttributes("SysmonEvent_1_ProcessCreate", "winevt://Microsoft-Windows-Sysmon/Operational", isFimEvent: false)!;
        Assert.Equal("windows", sysmon[TumLogAttributes.LogSourceProduct]);
        Assert.Equal("sysmon", sysmon[TumLogAttributes.LogSourceService]);
        Assert.Equal("process_creation", sysmon[TumLogAttributes.LogSourceCategory]);
        Assert.Equal("network_connection", AgentIngestController.BuildNativeLogSourceAttributes("SysmonEvent_3_Net", "winevt://Microsoft-Windows-Sysmon/Operational", false)![TumLogAttributes.LogSourceCategory]);
        Assert.Equal("process_access", AgentIngestController.BuildNativeLogSourceAttributes("SysmonEvent_10_ProcAccess", "winevt://Microsoft-Windows-Sysmon/Operational", false)![TumLogAttributes.LogSourceCategory]);
        Assert.Equal("file_event", AgentIngestController.BuildNativeLogSourceAttributes("SysmonEvent_11_FileCreate", "winevt://Microsoft-Windows-Sysmon/Operational", false)![TumLogAttributes.LogSourceCategory]);
        Assert.Equal("registry_event", AgentIngestController.BuildNativeLogSourceAttributes("SysmonEvent_12_Reg", "winevt://Microsoft-Windows-Sysmon/Operational", false)![TumLogAttributes.LogSourceCategory]);

        var winevt = AgentIngestController.BuildNativeLogSourceAttributes("WindowsEvent_Security_4688", "winevt://Security", isFimEvent: false)!;
        Assert.Equal("windows", winevt[TumLogAttributes.LogSourceProduct]);
        Assert.Equal("security", winevt[TumLogAttributes.LogSourceService]);
        Assert.Equal("process_creation", winevt[TumLogAttributes.LogSourceCategory]);

        var journald = AgentIngestController.BuildNativeLogSourceAttributes("Journald_sshd", "journald://sshd", isFimEvent: false)!;
        Assert.Equal("linux", journald[TumLogAttributes.LogSourceProduct]);
        Assert.Equal("systemd-journald", journald[TumLogAttributes.LogSourceService]);
        Assert.Equal("authentication", journald[TumLogAttributes.LogSourceCategory]);

        var winevtFallback = AgentIngestController.BuildNativeLogSourceAttributes("AGENT.CUSTOM", "winevt://Microsoft-Windows-PowerShell/Operational", isFimEvent: false)!;
        Assert.Equal("windows", winevtFallback[TumLogAttributes.LogSourceProduct]);
        Assert.Equal("microsoft-windows-powershell/operational", winevtFallback[TumLogAttributes.LogSourceService]);

        var journaldFallback = AgentIngestController.BuildNativeLogSourceAttributes("AGENT.CUSTOM", "journald://docker", isFimEvent: false)!;
        Assert.Equal("linux", journaldFallback[TumLogAttributes.LogSourceProduct]);
        Assert.Equal("systemd-journald", journaldFallback[TumLogAttributes.LogSourceService]);
    }
}
