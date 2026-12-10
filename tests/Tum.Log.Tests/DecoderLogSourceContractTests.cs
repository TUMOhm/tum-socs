// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Operations.Snmp;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Log.Infrastructure.Decoders;
using Xunit;

namespace Tum.Log.Tests;

public sealed class DecoderLogSourceContractTests
{
    public static IEnumerable<object[]> DecoderSamples()
    {
        yield return new object[]
        {
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID><TimeCreated SystemTime='2026-12-10T01:00:00Z'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>win-01</Computer></System><EventData><Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data></EventData></Event>",
            "windows", "microsoft-windows-sysmon/operational", "process_creation"
        };
        yield return new object[]
        {
            "{\"ot_protocol\":\"modbus\",\"function\":\"write_single_coil\",\"device_id\":\"plc-01\",\"target\":\"coil_1\",\"metric\":\"state\",\"value\":1}",
            "tumlog", "ot-modbus", "ot"
        };
        yield return new object[]
        {
            "{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"verb\":\"create\",\"objectRef\":{\"resource\":\"pods\",\"namespace\":\"default\",\"name\":\"p1\"},\"user\":{\"username\":\"admin\"},\"responseStatus\":{\"code\":201}}",
            "kubernetes", "audit", "kubernetes_audit"
        };
        yield return new object[]
        {
            "{\"class_uid\":2004,\"activity_name\":\"prompt_injection\",\"model\":\"gpt-4o\",\"metadata\":{\"product\":{\"name\":\"tum-ai\"}},\"src_endpoint\":{\"ip\":\"10.0.0.5\"}}",
            "tumlog", "ocsf-ai", "ai_workload"
        };
        yield return new object[]
        {
            "10.0.0.5 - admin [10/Dec/2026:10:00:00 +0000] \"GET /api/v1/users HTTP/1.1\" 200 512 \"-\" \"curl/8.0\"",
            "tumlog", "nginx", "webserver"
        };
        yield return new object[]
        {
            "2026-12-10 10:00:00.123 ERROR 1234 --- [order-svc] [main] c.e.OrderController : java.lang.NullPointerException",
            "java", "spring-boot", "application"
        };
        yield return new object[]
        {
            "[10-Dec-2026 10:00:00 UTC] PHP Warning:  Undefined variable $x in /var/www/html/index.php on line 12",
            "php", "php-fpm", "application"
        };
        yield return new object[]
        {
            "type=SYSCALL msg=audit(1700000000.123:456): arch=c000003e syscall=59 success=yes exit=0 comm=\"bash\" exe=\"/usr/bin/bash\"",
            "linux", "auditd", "process_creation"
        };
        yield return new object[]
        {
            "<34>1 2026-12-10T10:00:00Z srv-01 sshd 1234 - - Failed password for invalid user admin from 203.0.113.5 port 55122 ssh2",
            "linux", "sshd", "authentication"
        };
        yield return new object[]
        {
            "CEF:0|PaloAlto|PAN-OS|11.0|THREAT|TRAFFIC|8|src=10.0.0.1 dst=10.0.0.2 spt=1234 dpt=443 act=drop",
            "tumlog", "pan-os", "firewall"
        };
        yield return new object[]
        {
            "LEEF:2.0|IBM|QRadar|7.5|443|src=10.0.0.1\tdst=10.0.0.2\taction=block",
            "tumlog", "qradar", "firewall"
        };
        yield return new object[]
        {
            "Dec 10 10:00:00 fw-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.10 DST=10.0.0.1 PROTO=TCP SPT=5555 DPT=22",
            "tumlog", "ufw", "firewall"
        };
        yield return new object[]
        {
            "<14>1 2026-12-10T10:00:00Z app-01 worker 42 - - Worker heartbeat ok",
            "tumlog", "syslog", null
        };
        yield return new object[]
        {
            "{\"timestamp\":\"2026-12-10T10:00:00Z\",\"level\":\"info\",\"app\":\"BillingApi\",\"message\":\"Invoice settled\"}",
            "tumlog", "billingapi", null
        };
    }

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

        string? actualCategory = TumLogAttributes.Get(entry, TumLogAttributes.LogSourceCategory);
        Assert.Equal(expectedCategory, actualCategory);

        // Enforce lowercase invariant
        Assert.Equal(expectedProduct.ToLowerInvariant(), TumLogAttributes.Get(entry, TumLogAttributes.LogSourceProduct));
        Assert.Equal(expectedService.ToLowerInvariant(), TumLogAttributes.Get(entry, TumLogAttributes.LogSourceService));
    }

    [Fact]
    public void OtlpAndSnmpParsers_EmitCanonicalLogSourceTags()
    {
        string otlpJson = "{\"resourceLogs\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"checkout\"}}]},\"scopeLogs\":[{\"logRecords\":[{\"timeUnixNano\":\"1700000000000000000\",\"severityNumber\":9,\"body\":{\"stringValue\":\"Order created\"}}]}]}]}";
        var otlpEntries = OtlpLogsParser.ParseJson(Encoding.UTF8.GetBytes(otlpJson), "10.0.0.1");
        Assert.Single(otlpEntries);
        Assert.Equal("tumlog", TumLogAttributes.Get(otlpEntries[0], TumLogAttributes.LogSourceProduct));
        Assert.Equal("otlp", TumLogAttributes.Get(otlpEntries[0], TumLogAttributes.LogSourceService));
        Assert.Equal("application", TumLogAttributes.Get(otlpEntries[0], TumLogAttributes.LogSourceCategory));

        var attrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        TumLogAttributes.SetLogSource(attrs, "  Windows ", " Sysmon ", " Process_Creation ");
        Assert.Equal("windows", attrs[TumLogAttributes.LogSourceProduct]);
        Assert.Equal("sysmon", attrs[TumLogAttributes.LogSourceService]);
        Assert.Equal("process_creation", attrs[TumLogAttributes.LogSourceCategory]);

        // Wildcard "*" is ignored
        var wildcardAttrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        TumLogAttributes.SetLogSource(wildcardAttrs, "*", "  ", "webserver");
        Assert.False(wildcardAttrs.ContainsKey(TumLogAttributes.LogSourceProduct));
        Assert.False(wildcardAttrs.ContainsKey(TumLogAttributes.LogSourceService));
        Assert.Equal("webserver", wildcardAttrs[TumLogAttributes.LogSourceCategory]);
    }
}
