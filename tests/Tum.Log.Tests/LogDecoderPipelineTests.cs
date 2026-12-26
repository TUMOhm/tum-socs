// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Interfaces;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Alerts;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Ingestion;

namespace Tum.Trust.Security.Tests
{
    public sealed class LogDecoderPipelineTests
    {
        private readonly LogDecoderPipeline _pipeline = LogDecoderPipeline.CreateDefault();

        [Fact]
        public void CreateDefault_Should_Register_All_Ten_Decoders_In_Priority_Order()
        {
            var decoders = _pipeline.RegisteredDecoders;
            Assert.Equal(14, decoders.Count);
            Assert.Equal(nameof(WindowsEventXmlDecoder), decoders[0].Name);
            Assert.Equal(nameof(OtProtocolLogDecoder), decoders[1].Name);
            Assert.Equal(nameof(KubernetesAuditDecoder), decoders[2].Name);
            Assert.Equal(nameof(OcsfAiTelemetryDecoder), decoders[3].Name);
            Assert.Equal(nameof(NginxAccessLogDecoder), decoders[4].Name);
            Assert.Equal(nameof(JavaSpringLogDecoder), decoders[5].Name);
            Assert.Equal(nameof(PhpFpmErrorLogDecoder), decoders[6].Name);
            Assert.Equal(nameof(AuditdExecDecoder), decoders[7].Name);
            Assert.Equal(nameof(OpenSshAuthLogDecoder), decoders[8].Name);
            Assert.Equal(nameof(CefLogDecoder), decoders[9].Name);
            Assert.Equal(nameof(LeefLogDecoder), decoders[10].Name);
            Assert.Equal(nameof(FirewallLogDecoder), decoders[11].Name);
            Assert.Equal(nameof(SyslogRfcDecoder), decoders[12].Name);
            Assert.Equal(nameof(GenericJsonDecoder), decoders[13].Name);

            for (int i = 1; i < decoders.Count; i++)
            {
                Assert.True(decoders[i - 1].Priority <= decoders[i].Priority);
            }
        }

        [Fact]
        public void SyslogRfcDecoder_Should_Parse_Rfc5424_Message()
        {
            const string raw = "<165>1 2026-11-28T07:15:00.123Z edge-gw-01 customapp 4321 ID47 [meta sequenceId=\"1\"] Configuration reload completed";

            var result = _pipeline.Decode(raw);

            Assert.True(result.Success);
            Assert.Equal(nameof(SyslogRfcDecoder), result.DecoderName);
            Assert.Equal("Syslog-RFC5424", result.Format);
            Assert.Equal("edge-gw-01", result.Hostname);
            Assert.Equal("customapp", result.ApplicationName);
            Assert.Equal("Information", result.Severity);
            Assert.Equal("20", result.ExtractedFields["syslog_facility"]);
            Assert.Equal("5", result.ExtractedFields["syslog_severity"]);
            Assert.Equal("4321", result.ExtractedFields["proc_id"]);
            Assert.Equal("ID47", result.ExtractedFields["msg_id"]);
            Assert.Equal("[meta sequenceId=\"1\"]", result.ExtractedFields["structured_data"]);
            Assert.Equal("Configuration reload completed", result.Message);
            Assert.NotNull(result.TimestampUtc);
            Assert.Equal(2026, result.TimestampUtc!.Value.Year);
            Assert.Equal(11, result.TimestampUtc.Value.Month);
            Assert.Equal(28, result.TimestampUtc.Value.Day);
        }

        [Fact]
        public void SyslogRfcDecoder_Should_Parse_Rfc3164_Message()
        {
            const string raw = "<13>Nov  8 07:10:00 app-node-02 cron[991]: (root) CMD (/usr/local/bin/backup.sh)";

            var result = _pipeline.Decode(raw);

            Assert.True(result.Success);
            Assert.Equal(nameof(SyslogRfcDecoder), result.DecoderName);
            Assert.Equal("Syslog-RFC3164", result.Format);
            Assert.Equal("app-node-02", result.Hostname);
            Assert.Equal("cron", result.ApplicationName);
            Assert.Equal("991", result.ExtractedFields["proc_id"]);
            Assert.Equal("(root) CMD (/usr/local/bin/backup.sh)", result.Message);
            Assert.NotNull(result.TimestampUtc);
            Assert.Equal(11, result.TimestampUtc!.Value.Month);
            Assert.Equal(8, result.TimestampUtc.Value.Day);
        }

        [Fact]
        public void Pipeline_Should_Cascade_Syslog_Wrapped_OpenSsh_And_Preserve_Envelope_Metadata()
        {
            const string raw = "<38>Nov 28 07:10:00 web-01 sshd[1234]: Failed password for invalid user admin from 203.0.113.45 port 54321 ssh2";

            var result = _pipeline.Decode(raw);

            Assert.True(result.Success);
            Assert.Equal(nameof(OpenSshAuthLogDecoder), result.DecoderName);
            Assert.Equal(["SyslogRfcDecoder", "OpenSshAuthLogDecoder"], result.AppliedDecoders);
            Assert.Equal("web-01", result.Hostname);
            Assert.NotNull(result.TimestampUtc);
            Assert.Equal("AUTH.FAILED", result.EventName);
            Assert.Equal(LogCategory.SecurityThreat, result.Category);
            Assert.Equal("Warning", result.Severity);
            Assert.Equal("203.0.113.45", result.ClientIp);
            Assert.Equal("admin", result.UserId);
            Assert.Equal(54321, result.SourcePort);
            Assert.Equal("SSH_FAILED_INVALID_USER", result.Action);
            Assert.Equal("true", result.ExtractedFields["invalid_user"]);
            Assert.Equal("Syslog-RFC3164", result.ExtractedFields["envelope_format"]);
            Assert.Equal("38", result.ExtractedFields["syslog_pri"]);

            var entry = result.ToTumLogEntry();
            Assert.Equal("AUTH.FAILED", entry.EventName);
            Assert.Equal("203.0.113.45", entry.ClientIp);
            Assert.Equal("admin", entry.UserId);
            Assert.Equal(LogCategory.SecurityThreat, entry.Category);
        }

        [Fact]
        public void Pipeline_Should_Cascade_Syslog_Wrapped_Ufw_Firewall_Log()
        {
            const string raw = "<4>Nov 28 07:12:00 gw-01 kernel: [12345.678] [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22 SRC=198.51.100.77 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=54321 DPT=22 SYN";

            var result = _pipeline.Decode(raw);

            Assert.True(result.Success);
            Assert.Equal(nameof(FirewallLogDecoder), result.DecoderName);
            Assert.Equal(["SyslogRfcDecoder", "FirewallLogDecoder"], result.AppliedDecoders);
            Assert.Equal("gw-01", result.Hostname);
            Assert.NotNull(result.TimestampUtc);
            Assert.Equal("FIREWALL.BLOCK", result.EventName);
            Assert.Equal(LogCategory.SecurityThreat, result.Category);
            Assert.Equal("BLOCK", result.Action);
            Assert.Equal("198.51.100.77", result.ClientIp);
            Assert.Equal("10.0.0.5", result.DestinationIp);
            Assert.Equal("TCP", result.Protocol);
            Assert.Equal(54321, result.SourcePort);
            Assert.Equal(22, result.DestinationPort);
        }

        [Fact]
        public void NginxAccessLogDecoder_Should_Parse_Combined_And_Common_Formats()
        {
            const string combined = "203.0.113.10 - alice [28/Nov/2026:07:15:00 +0000] \"POST /api/v1/orders HTTP/1.1\" 201 4096 \"https://portal.example.com/checkout\" \"Mozilla/5.0\"";
            var r1 = _pipeline.Decode(combined);

            Assert.True(r1.Success);
            Assert.Equal(nameof(NginxAccessLogDecoder), r1.DecoderName);
            Assert.Equal("Nginx-Combined", r1.Format);
            Assert.Equal("203.0.113.10", r1.ClientIp);
            Assert.Equal("alice", r1.UserId);
            Assert.Equal("POST", r1.HttpMethod);
            Assert.Equal("/api/v1/orders", r1.RequestPath);
            Assert.Equal(201, r1.StatusCode);
            Assert.Equal("DATA.CREATE", r1.StandardAction);
            Assert.Equal("Information", r1.Severity);
            Assert.Equal("Mozilla/5.0", r1.ExtractedFields["user_agent"]);
            Assert.Equal("https://portal.example.com/checkout", r1.ExtractedFields["referer"]);
            Assert.Equal(new DateTimeOffset(2026, 11, 28, 7, 15, 0, TimeSpan.Zero), r1.TimestampUtc);

            const string common = "2001:db8::42 - - [28/Nov/2026:07:16:00 +0700] \"GET /admin/secret HTTP/2.0\" 403 -";
            var r2 = _pipeline.Decode(common);

            Assert.True(r2.Success);
            Assert.Equal("Apache-Common", r2.Format);
            Assert.Equal("2001:db8::42", r2.ClientIp);
            Assert.Null(r2.UserId);
            Assert.Equal("GET", r2.HttpMethod);
            Assert.Equal("/admin/secret", r2.RequestPath);
            Assert.Equal(403, r2.StatusCode);
            Assert.Equal(LogCategory.SecurityThreat, r2.Category);
            Assert.Equal("Warning", r2.Severity);
            Assert.Equal(new DateTimeOffset(2026, 11, 28, 0, 16, 0, TimeSpan.Zero), r2.TimestampUtc);
        }

        [Fact]
        public void OpenSshAuthLogDecoder_Should_Parse_Failed_Accepted_InvalidUser_And_Sudo()
        {
            const string accepted = "Nov 28 07:20:00 bastion-01 sshd[8821]: Accepted publickey for deploy from 198.51.100.12 port 51234 ssh2: ED25519 SHA256:abcdef123456";
            var rAcc = _pipeline.Decode(accepted);

            Assert.True(rAcc.Success);
            Assert.Equal(nameof(OpenSshAuthLogDecoder), rAcc.DecoderName);
            Assert.Equal("AUTH.LOGIN", rAcc.EventName);
            Assert.Equal("deploy", rAcc.UserId);
            Assert.Equal("198.51.100.12", rAcc.ClientIp);
            Assert.Equal(51234, rAcc.SourcePort);
            Assert.Equal("publickey", rAcc.ExtractedFields["auth_method"]);
            Assert.Equal("bastion-01", rAcc.Hostname);

            const string invalidUser = "Nov 28 07:20:05 bastion-01 sshd[8822]: Invalid user oracle from 203.0.113.88 port 60001";
            var rInv = _pipeline.Decode(invalidUser);
            Assert.True(rInv.Success);
            Assert.Equal("AUTH.FAILED", rInv.EventName);
            Assert.Equal("oracle", rInv.UserId);
            Assert.Equal("203.0.113.88", rInv.ClientIp);
            Assert.Equal(60001, rInv.SourcePort);

            const string sudoOk = "Nov 28 07:21:00 prod-db-01 sudo[4401]: opsuser : TTY=pts/0 ; PWD=/home/opsuser ; USER=root ; COMMAND=/usr/bin/systemctl restart postgresql";
            var rSudo = _pipeline.Decode(sudoOk);
            Assert.True(rSudo.Success);
            Assert.Equal("Linux-Sudo", rSudo.Format);
            Assert.Equal("SEC.PRIVILEGE_CHANGE", rSudo.EventName);
            Assert.Equal("opsuser", rSudo.UserId);
            Assert.Equal("root", rSudo.ExtractedFields["target_user"]);
            Assert.Equal("/usr/bin/systemctl restart postgresql", rSudo.ExtractedFields["command"]);
            Assert.Equal("SUDO_EXEC", rSudo.Action);

            const string sudoDenied = "<85>1 2026-11-28T07:22:00Z prod-db-01 sudo 4402 - - intruder : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow";
            var rDenied = _pipeline.Decode(sudoDenied);
            Assert.True(rDenied.Success);
            Assert.Equal(nameof(OpenSshAuthLogDecoder), rDenied.DecoderName);
            Assert.Equal("Critical", rDenied.Severity);
            Assert.Equal("SUDO_DENIED", rDenied.Action);
            Assert.Equal("intruder", rDenied.UserId);
            Assert.Equal("prod-db-01", rDenied.Hostname);
        }

        [Fact]
        public void WindowsEventXmlDecoder_Should_Parse_Security_EventIds_4624_4625_4672_4688_4720_1102()
        {
            const string xml4625 = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <Provider Name="Microsoft-Windows-Security-Auditing" />
                    <EventID>4625</EventID>
                    <Level>0</Level>
                    <TimeCreated SystemTime="2026-11-28T07:05:00.0000000Z" />
                    <EventRecordID>9001</EventRecordID>
                    <Channel>Security</Channel>
                    <Computer>DC01.corp.local</Computer>
                  </System>
                  <EventData>
                    <Data Name="TargetUserName">administrator</Data>
                    <Data Name="LogonType">10</Data>
                    <Data Name="IpAddress">198.51.100.99</Data>
                    <Data Name="IpPort">49876</Data>
                    <Data Name="Status">0xc000006d</Data>
                  </EventData>
                </Event>
                """;

            var r4625 = _pipeline.Decode(xml4625);
            Assert.True(r4625.Success);
            Assert.Equal(nameof(WindowsEventXmlDecoder), r4625.DecoderName);
            Assert.Equal("AUTH.FAILED", r4625.EventName);
            Assert.Equal(LogCategory.SecurityThreat, r4625.Category);
            Assert.Equal("Warning", r4625.Severity);
            Assert.Equal("administrator", r4625.UserId);
            Assert.Equal("198.51.100.99", r4625.ClientIp);
            Assert.Equal(49876, r4625.SourcePort);
            Assert.Equal("DC01.corp.local", r4625.Hostname);

            const string xml4688 = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <Provider Name="Microsoft-Windows-Security-Auditing" />
                    <EventID>4688</EventID>
                    <TimeCreated SystemTime="2026-11-28T07:06:00Z" />
                    <Channel>Security</Channel>
                    <Computer>WS-FIN-04</Computer>
                  </System>
                  <EventData>
                    <Data Name="SubjectUserName">svc_backup</Data>
                    <Data Name="NewProcessName">C:\Windows\System32\wevtutil.exe</Data>
                    <Data Name="CommandLine">wevtutil cl Security</Data>
                  </EventData>
                </Event>
                """;

            var r4688 = _pipeline.Decode(xml4688);
            Assert.True(r4688.Success);
            Assert.Equal("PROCESS.CREATE", r4688.EventName);
            Assert.Equal("svc_backup", r4688.UserId);
            Assert.Equal("wevtutil cl Security", r4688.ExtractedFields["CommandLine"]);
            Assert.Contains("wevtutil cl Security", r4688.Message, StringComparison.Ordinal);

            const string xml1102 = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <Provider Name="Microsoft-Windows-Eventlog" />
                    <EventID>1102</EventID>
                    <TimeCreated SystemTime="2026-11-28T07:07:00Z" />
                    <Channel>Security</Channel>
                    <Computer>DC01.corp.local</Computer>
                  </System>
                  <UserData>
                    <LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
                      <SubjectUserName>rogue_admin</SubjectUserName>
                      <SubjectDomainName>CORP</SubjectDomainName>
                    </LogFileCleared>
                  </UserData>
                </Event>
                """;

            var r1102 = _pipeline.Decode(xml1102);
            Assert.True(r1102.Success);
            Assert.Equal("SEC.AUDIT_LOG_CLEARED", r1102.EventName);
            Assert.Equal("Critical", r1102.Severity);
            Assert.Equal(LogCategory.SecurityThreat, r1102.Category);
            Assert.Equal("rogue_admin", r1102.UserId);

            // Also verify 4624, 4672, 4720
            const string xml4624 = "<Event><System><EventID>4624</EventID><Computer>SRV1</Computer></System><EventData><Data Name=\"TargetUserName\">bob</Data><Data Name=\"IpAddress\">10.1.2.3</Data></EventData></Event>";
            var r4624 = _pipeline.Decode(xml4624);
            Assert.True(r4624.Success);
            Assert.Equal("AUTH.LOGIN", r4624.EventName);
            Assert.Equal("bob", r4624.UserId);
            Assert.Equal("10.1.2.3", r4624.ClientIp);

            const string xml4672 = "<Event><System><EventID>4672</EventID><Computer>SRV1</Computer></System><EventData><Data Name=\"SubjectUserName\">secadmin</Data><Data Name=\"PrivilegeList\">SeDebugPrivilege</Data></EventData></Event>";
            var r4672 = _pipeline.Decode(xml4672);
            Assert.True(r4672.Success);
            Assert.Equal("SEC.PRIVILEGE_CHANGE", r4672.EventName);
            Assert.Equal("secadmin", r4672.UserId);

            const string xml4720 = "<Event><System><EventID>4720</EventID><Computer>DC01</Computer></System><EventData><Data Name=\"TargetUserName\">backdoor_user</Data><Data Name=\"SubjectUserName\">admin</Data></EventData></Event>";
            var r4720 = _pipeline.Decode(xml4720);
            Assert.True(r4720.Success);
            Assert.Equal("IDENTITY.USER_CREATED", r4720.EventName);
            Assert.Equal("backdoor_user", r4720.UserId);
        }

        [Fact]
        public void FirewallLogDecoder_Should_Parse_Ufw_Iptables_And_Pf_Logs()
        {
            const string ufwAllow = "[UFW ALLOW] IN=eth0 OUT= SRC=10.20.0.15 DST=10.20.0.1 PROTO=TCP SPT=51000 DPT=443";
            var rAllow = _pipeline.Decode(ufwAllow);
            Assert.True(rAllow.Success);
            Assert.Equal("Firewall-Ufw", rAllow.Format);
            Assert.Equal("ALLOW", rAllow.Action);
            Assert.Equal("FIREWALL.ALLOW", rAllow.EventName);
            Assert.Equal("10.20.0.15", rAllow.ClientIp);
            Assert.Equal("10.20.0.1", rAllow.DestinationIp);
            Assert.Equal(51000, rAllow.SourcePort);
            Assert.Equal(443, rAllow.DestinationPort);
            Assert.Equal("TCP", rAllow.Protocol);

            const string iptables = "IN=eth1 OUT=eth0 SRC=203.0.113.55 DST=192.168.10.20 PROTO=UDP SPT=5353 DPT=53 ACTION=DROP";
            var rIpt = _pipeline.Decode(iptables);
            Assert.True(rIpt.Success);
            Assert.Equal("Firewall-Iptables", rIpt.Format);
            Assert.Equal("BLOCK", rIpt.Action);
            Assert.Equal("FIREWALL.BLOCK", rIpt.EventName);
            Assert.Equal(LogCategory.SecurityThreat, rIpt.Category);
            Assert.Equal("203.0.113.55", rIpt.ClientIp);
            Assert.Equal("192.168.10.20", rIpt.DestinationIp);
            Assert.Equal("UDP", rIpt.Protocol);

            const string pfLog = "rule 42/0(match): block in on em0: 198.51.100.50.54321 > 10.0.0.1.22: Flags [S], seq 12345";
            var rPf = _pipeline.Decode(pfLog);
            Assert.True(rPf.Success);
            Assert.Equal("Firewall-Pf", rPf.Format);
            Assert.Equal("BLOCK", rPf.Action);
            Assert.Equal("198.51.100.50", rPf.ClientIp);
            Assert.Equal("10.0.0.1", rPf.DestinationIp);
            Assert.Equal(54321, rPf.SourcePort);
            Assert.Equal(22, rPf.DestinationPort);
        }

        [Fact]
        public void WindowsEventXmlDecoder_Should_Fail_Closed_On_Xxe_And_Billion_Laughs_Payloads()
        {
            const string xxePayload = """
                <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <EventID>4625</EventID>
                    <Computer>VICTIM</Computer>
                  </System>
                  <EventData>
                    <Data Name="TargetUserName">&xxe;</Data>
                  </EventData>
                </Event>
                """;

            var xmlDecoder = new WindowsEventXmlDecoder();
            bool directOk = xmlDecoder.TryDecode(xxePayload, out var directResult);
            Assert.False(directOk);
            Assert.Null(directResult);

            var pipelineResult = _pipeline.Decode(xxePayload);
            Assert.False(pipelineResult.Success);
            Assert.Equal("RawFallback", pipelineResult.DecoderName);
            Assert.DoesNotContain("root:x:0:0", pipelineResult.Message, StringComparison.Ordinal);

            const string billionLaughs = """
                <!DOCTYPE lolz [
                  <!ENTITY lol "lol">
                  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
                  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
                ]>
                <Event><System><EventID>4624</EventID></System><EventData><Data Name="TargetUserName">&lol3;</Data></EventData></Event>
                """;

            Assert.False(xmlDecoder.TryDecode(billionLaughs, out var blResult));
            Assert.Null(blResult);

            // Deeply nested XML beyond MaxXmlNestingDepth must fail closed
            var deepOpen = new System.Text.StringBuilder("<Event><System><EventID>4624</EventID></System><EventData>");
            var deepClose = new System.Text.StringBuilder("</EventData></Event>");
            for (int i = 0; i < 20; i++)
            {
                deepOpen.Append("<N>");
                deepClose.Insert(0, "</N>");
            }
            Assert.False(xmlDecoder.TryDecode(deepOpen.ToString() + deepClose.ToString(), out var deepResult));
            Assert.Null(deepResult);
        }

        [Fact]
        public void OidcFederation_ComputeOpaqueIdentifier_DoesNotExposeRawUsername()
        {
            string id1 = Tum.Siem.Infrastructure.Identity.OidcFederationService.ComputeOpaqueIdentifier("alice.smith@corp.example");
            string id2 = Tum.Siem.Infrastructure.Identity.OidcFederationService.ComputeOpaqueIdentifier("alice.smith@corp.example");
            Assert.Equal(id1, id2);
            Assert.StartsWith("sha256:", id1, StringComparison.Ordinal);
            Assert.DoesNotContain("alice", id1, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("none", Tum.Siem.Infrastructure.Identity.OidcFederationService.ComputeOpaqueIdentifier("   "));
        }

        [Fact]
        public void Pipeline_Should_Reject_Oversized_Input_And_Resist_ReDoS_Within_Strict_Latency_Bound()
        {
            // 1. Oversized input (> 32KB) must short-circuit immediately
            string oversized = "203.0.113.10 - - [28/Nov/2026:07:15:00 +0000] \"GET /" + new string('A', 40_000) + " HTTP/1.1\" 200 1024";

            var swOversized = Stopwatch.StartNew();
            var oversizedResult = _pipeline.Decode(oversized);
            swOversized.Stop();

            Assert.False(oversizedResult.Success);
            Assert.Equal("Oversized", oversizedResult.Format);
            Assert.Equal("RawFallback", oversizedResult.DecoderName);
            Assert.True(swOversized.ElapsedMilliseconds < 100, $"Oversized rejection took {swOversized.ElapsedMilliseconds}ms");

            // 2. Adversarial backtracking-prone inputs just under 32KB must finish fast
            string[] adversarialPayloads =
            [
                "<38>1 " + new string('[', 15_000) + new string('a', 15_000),
                "203.0.113.1 - - [28/Nov/2026:07:15:00 +0000] \"" + new string(' ', 15_000) + "GET /test HTTP/1.1\" 200 0",
                "Nov 28 07:10:00 host sshd[1]: " + new string('a', 30_000) + " : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=",
                "SRC=1.2.3.4 DST=5.6.7.8 " + string.Concat(Enumerable.Repeat("K=V ", 6_000))
            ];

            var swAdversarial = Stopwatch.StartNew();
            foreach (string payload in adversarialPayloads)
            {
                _ = _pipeline.Decode(payload);
            }
            swAdversarial.Stop();

            Assert.True(swAdversarial.ElapsedMilliseconds < 500, $"Adversarial inputs took {swAdversarial.ElapsedMilliseconds}ms");
        }

        [Fact]
        public async Task DecodersController_EndToEnd_Should_Decode_Ingest_Nginx_Sqli_Into_Worm_And_Trigger_Sigma()
        {
            string testDir = Path.Combine(Path.GetTempPath(), "decoders_e2e_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);

            try
            {
                // Verify [Authorize] enforcement
                Assert.NotNull(typeof(DecodersController).GetCustomAttribute<AuthorizeAttribute>());

                var tumOptions = new TumLogOptions { StorageDirectory = testDir };
                var storage = new TamperProofLogChain(tumOptions);
                var piiSanitizer = new TumPiiSanitizer(tumOptions);
                var threatDetector = new TumThreatDetector(tumOptions);
                var leakDetector = new OutboundLeakDetector(piiSanitizer, tumOptions);
                var endpointRegistry = new EndpointRegistry();
                var dispatcher = new LogSinkDispatcher(tumOptions, storage);
                var engine = new TumLogEngine(piiSanitizer, threatDetector, leakDetector, storage, dispatcher, endpointRegistry, tumOptions);

                var sigmaEngine = new SigmaRuleEngine();
                var siemOptions = Options.Create(new SiemServerOptions
                {
                    StorageDirectory = testDir,
                    RulesDirectory = "rules"
                });
                var ruleLoader = new SigmaRuleLoaderService(sigmaEngine, siemOptions, NullLogger<SigmaRuleLoaderService>.Instance);
                int loadedRules = ruleLoader.LoadAllRules();
                Assert.True(loadedRules > 0, "Expected built-in Sigma rules (including web_sqli_union_detection.yml) to load.");

                var riskEngine = new DynamicRiskEngine();
                var analytics = new ThreatAnalyticsEngine(storage, sigmaEngine, null, tumOptions);
                var alertDispatcher = new AlertDispatcher(Array.Empty<AlertChannelConfig>());
                var ingestionPipeline = new EventIngestionPipeline(
                    engine,
                    sigmaEngine,
                    riskEngine,
                    analytics,
                    alertDispatcher,
                    siemOptions,
                    NullLogger<EventIngestionPipeline>.Instance);

                var controller = new DecodersController(ingestionPipeline, piiSanitizer, _pipeline);

                // 1. GET /api/decoders
                var invResult = Assert.IsType<OkObjectResult>(controller.GetDecoders());
                var inv = Assert.IsType<DecoderInventoryResponse>(invResult.Value);
                Assert.Equal(14, inv.TotalDecoders);
                Assert.Equal(DecodersController.MaxBatchSize, inv.MaxBatchSize);

                // 2. POST /api/decoders/parse (dry-run PII-sanitized preview; must NOT write to WORM)
                const string piiRawLog = "198.51.100.20 - - [28/Nov/2026:07:14:00 +0000] \"GET /profile?email=alice@example.com HTTP/1.1\" 200 512 \"-\" \"curl/8.0\"";
                var parseOk = Assert.IsType<OkObjectResult>(controller.Parse(new ParseRawLogRequest { RawLog = piiRawLog }));
                var preview = Assert.IsType<ParseRawLogResponse>(parseOk.Value);
                Assert.True(preview.Success);
                Assert.Equal(nameof(NginxAccessLogDecoder), preview.DecoderName);
                Assert.True(preview.PiiRedactedCount > 0);
                Assert.DoesNotContain("alice@example.com", preview.SanitizedPayload, StringComparison.Ordinal);
                Assert.Empty(await storage.GetRecentEntriesAsync(10));

                // 3. POST /api/decoders/ingest with Nginx SQLi log
                const string sqliNginxLog = "203.0.113.10 - - [28/Nov/2026:07:15:00 +0000] \"GET /api/users?id=1' UNION SELECT * FROM users-- HTTP/1.1\" 200 1024 \"-\" \"sqlmap/1.8\"";
                var ingestOk = Assert.IsType<OkObjectResult>(await controller.Ingest(
                    new IngestRawLogsRequest { RawLog = sqliNginxLog },
                    CancellationToken.None));
                var ingestResp = Assert.IsType<IngestRawLogsResponse>(ingestOk.Value);

                Assert.Equal(1, ingestResp.TotalReceived);
                Assert.Equal(1, ingestResp.IngestedCount);
                Assert.Equal(1, ingestResp.DecodedCount);
                Assert.Equal(0, ingestResp.FailedCount);
                Assert.True(ingestResp.TotalSigmaMatches >= 1, "Expected Nginx SQLi log to match built-in Sigma UNION SELECT rule.");

                var item = Assert.Single(ingestResp.Results);
                Assert.True(item.Ingested);
                Assert.True(item.Decoded);
                Assert.Equal(nameof(NginxAccessLogDecoder), item.DecoderName);
                Assert.Equal("203.0.113.10", item.ClientIp);
                Assert.Equal("GET", item.HttpMethod);
                Assert.Equal("/api/users?id=1' UNION SELECT * FROM users--", item.RequestPath);
                Assert.Equal(200, item.StatusCode);
                Assert.NotNull(item.Ingestion);
                Assert.False(string.IsNullOrEmpty(item.Ingestion!.TamperProofHash));
                Assert.False(string.IsNullOrEmpty(item.Ingestion.MerkleRoot));
                Assert.True(item.Ingestion.SigmaMatchesCount >= 1);
                Assert.True(item.Ingestion.RiskScore > 0);

                // Verify WORM persistence and cryptographic chain integrity
                var persisted = await storage.GetRecentEntriesAsync(10);
                Assert.Single(persisted);
                Assert.Equal("203.0.113.10", persisted[0].ClientIp);
                Assert.Equal("GET", persisted[0].HttpMethod);
                Assert.Equal("/api/users?id=1' UNION SELECT * FROM users--", persisted[0].RequestPath);
                Assert.Equal(200, persisted[0].StatusCode);
                Assert.NotEmpty(persisted[0].SecurityThreats);
                Assert.True(await storage.VerifyChainIntegrityAsync());

                // 4. Verify batch limit (> 100 rejected with 400)
                var tooMany = Enumerable.Repeat(piiRawLog, DecodersController.MaxBatchSize + 1).ToList();
                var batchLimitResult = await controller.Ingest(
                    new IngestRawLogsRequest { RawLogs = tooMany },
                    CancellationToken.None);
                Assert.IsType<BadRequestObjectResult>(batchLimitResult);
            }
            finally
            {
                if (Directory.Exists(testDir))
                {
                    try { Directory.Delete(testDir, true); } catch { }
                }
            }
        }

        [Fact]
        public async Task DecodersController_HttpPipeline_Should_Activate_Without_Custom_Di_And_Enforce_Auth()
        {
            string testDir = Path.Combine(Path.GetTempPath(), "decoders_http_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);

            WebApplication? app = null;
            try
            {
                var builder = WebApplication.CreateBuilder();
                builder.WebHost.UseUrls("http://127.0.0.1:0");
                builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = testDir,
                    ["Siem:RulesDirectory"] = "rules",
                    ["Auth:SigningKey"] = "decoders-http-test-signing-key-32-bytes-minimum",
                    ["Auth:AnalystPassword"] = "DecoderAnalyst!2026"
                });

                builder.Services.AddSiemInfrastructure(builder.Configuration);
                builder.Services.AddMvcCore().AddApplicationPart(typeof(DecodersController).Assembly);

                app = builder.Build();
                app.UseSiemPipeline();
                await app.StartAsync();

                using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

                // Unauthenticated -> 401
                var unauthResp = await client.GetAsync("/api/decoders");
                Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);

                // Authenticate as analyst
                var loginResp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
                {
                    Username = "analyst",
                    Password = "DecoderAnalyst!2026"
                });
                Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
                var login = await loginResp.Content.ReadFromJsonAsync<LoginResponse>();
                Assert.NotNull(login);

                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

                // GET /api/decoders
                var listResp = await client.GetAsync("/api/decoders");
                Assert.Equal(HttpStatusCode.OK, listResp.StatusCode);
                var inv = await listResp.Content.ReadFromJsonAsync<DecoderInventoryResponse>();
                Assert.NotNull(inv);
                Assert.Equal(14, inv!.TotalDecoders);

                // POST /api/decoders/ingest with Nginx SQLi log
                var ingestHttpResp = await client.PostAsJsonAsync("/api/decoders/ingest", new IngestRawLogsRequest
                {
                    RawLog = "203.0.113.10 - - [28/Nov/2026:07:15:00 +0000] \"GET /api/users?id=1' UNION SELECT * FROM users-- HTTP/1.1\" 200 1024 \"-\" \"curl/8.0\""
                });
                Assert.Equal(HttpStatusCode.OK, ingestHttpResp.StatusCode);
                var ingested = await ingestHttpResp.Content.ReadFromJsonAsync<IngestRawLogsResponse>();
                Assert.NotNull(ingested);
                Assert.Equal(1, ingested!.IngestedCount);
                Assert.Equal(1, ingested.DecodedCount);
                Assert.True(ingested.TotalSigmaMatches >= 1);
            }
            finally
            {
                if (app != null)
                {
                    await app.StopAsync();
                    await app.DisposeAsync();
                }

                if (Directory.Exists(testDir))
                {
                    try { Directory.Delete(testDir, true); } catch { }
                }
            }
        }
    }
}
