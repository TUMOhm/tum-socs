// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Trust.Security.Tests;

public sealed class WaveBThreatHuntingMitreTests
{
    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        if (Directory.Exists(dir))
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task WaveB_Endpoints_Should_Serve_ThreatHunting_Mitre14TacticMatrix_And_MalwareAnomalies()
    {
        string dir = CreateTempDir("wave_b_http");
        WebApplication? app = null;
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_wave_b",
                ["Auth:SigningKey"] = "wave-b-integration-test-key-32-bytes-minimum!!",
                ["Auth:AdminPassword"] = "WaveBAdmin!2026",
                ["Auth:AuditorPassword"] = "WaveBAuditor!2026"
            });

            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(ThreatHuntingController).Assembly);

            app = builder.Build();
            app.UseSiemPipeline();

            // Register a real Sigma rule with MITRE tactic & technique tags and ingest a matching WORM threat
            var sigmaEngine = app.Services.GetRequiredService<ISigmaRuleEngine>();
            sigmaEngine.RegisterRule(new SigmaRule
            {
                Id = "test-mimikatz-01",
                Title = "Mimikatz Credential Dumping Activity",
                Level = SigmaRuleLevel.Critical,
                Tags = ["attack.credential_access", "attack.t1003.001"],
                Selections = new Dictionary<string, Dictionary<string, List<string>>>
                {
                    ["selection"] = new()
                    {
                        ["PayloadSanitized|contains"] = ["sekurlsa::logonpasswords"]
                    }
                },
                Condition = "selection"
            });

            // An ATT&CK v20 AI technique: the matrix must name it from the catalog, not just echo the id.
            sigmaEngine.RegisterRule(new SigmaRule
            {
                Id = "test-ai-egress-01",
                Title = "AI Egress",
                Level = SigmaRuleLevel.High,
                Tags = ["attack.initial_access", "attack.exfiltration", "attack.t1700", "attack.t1190"],
                Selections = new Dictionary<string, Dictionary<string, List<string>>>
                {
                    ["selection"] = new() { ["PayloadSanitized|contains"] = ["egress_volume=high"] }
                },
                Condition = "selection"
            });

            var storage = app.Services.GetRequiredService<ITamperProofLogStorage>();
            await storage.AppendEntryAsync(new TumLogEntry
            {
                EventName = "PROCESS.CREATE",
                ApplicationName = "agent:workstation-9",
                ClientIp = "10.10.1.50",
                Category = LogCategory.SecurityThreat,
                Severity = "Critical",
                PayloadSanitized = "cmd.exe running mimikatz sekurlsa::logonpasswords"
            });

            await app.StartAsync();

            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            var loginResp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Username = "admin",
                Password = "WaveBAdmin!2026"
            });
            var login = await loginResp.Content.ReadFromJsonAsync<LoginResponse>();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

            // Enroll agent & submit inventory with authentic suspicious process + C2 port
            var enrollResp = await client.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest { Hostname = "workstation-9" });
            var enrolled = await enrollResp.Content.ReadFromJsonAsync<EnrollAgentResponse>();
            using (var agentClient = new HttpClient { BaseAddress = new Uri(app.Urls.First()) })
            {
                agentClient.DefaultRequestHeaders.Add("X-Agent-Token", enrolled!.EnrollmentToken);
                var invResp = await agentClient.PostAsJsonAsync($"/api/agents/{enrolled.Agent.AgentId}/inventory", new AgentInventoryReportRequest
                {
                    Hostname = "workstation-9",
                    Processes = [new InventoryProcessDto { Pid = 9991, Name = "xmrig", WorkingSetMb = 256.0 }],
                    ListeningPorts = [new InventoryPortDto { Protocol = "TCP", LocalAddress = "0.0.0.0", LocalPort = 4444 }]
                });
                Assert.Equal(HttpStatusCode.OK, invResp.StatusCode);
            }

            // 1. Threat Hunting Summary
            var huntingResp = await client.GetAsync("/api/threat-hunting/summary?technique=T1003");
            Assert.Equal(HttpStatusCode.OK, huntingResp.StatusCode);
            var hunting = await huntingResp.Content.ReadFromJsonAsync<ThreatHuntingSummaryResponse>();
            Assert.NotNull(hunting);
            Assert.Equal(12, hunting!.Timeline.Count);
            Assert.True(hunting.CriticalCount >= 1);
            Assert.Contains(hunting.Alerts, a => a.MatchedRuleIds.Contains("test-mimikatz-01"));

            // 2. MITRE ATT&CK 15-Tactic Matrix
            var mitreResp = await client.GetAsync("/api/mitre/matrix");
            Assert.Equal(HttpStatusCode.OK, mitreResp.StatusCode);
            var mitre = await mitreResp.Content.ReadFromJsonAsync<MitreMatrixResponse>();
            Assert.NotNull(mitre);
            Assert.Equal(15, mitre!.Tactics.Count);   // the 14 classic tactics + v20 Defense Impairment (TA0112)
            var credCol = mitre.Tactics.Single(t => t.TacticKey == "credential_access");
            var cell = Assert.Single(credCol.Techniques, c => c.TechniqueId == "T1003.001");
            Assert.True(cell.AlertHitCount >= 1);
            Assert.Contains(cell.Rules, r => r.RuleId == "test-mimikatz-01");
            var aiCell = Assert.Single(mitre.Tactics.Single(t => t.TacticKey == "exfiltration").Techniques, c => c.TechniqueId == "T1700");
            Assert.Equal("AI-Enabled Exfiltration", aiCell.TechniqueName);
            // Each technique under its own tactic, not the rule's first tactic tag.
            Assert.Contains(mitre.Tactics.Single(t => t.TacticKey == "initial_access").Techniques, c => c.TechniqueId == "T1190");
            Assert.DoesNotContain(mitre.Tactics.Single(t => t.TacticKey == "initial_access").Techniques, c => c.TechniqueId == "T1700");

            // 3. Malware & Process Anomaly Summary
            var malwareResp = await client.GetAsync("/api/malware/summary");
            Assert.Equal(HttpStatusCode.OK, malwareResp.StatusCode);
            var malware = await malwareResp.Content.ReadFromJsonAsync<MalwareDetectionSummaryResponse>();
            Assert.NotNull(malware);
            Assert.True(malware!.SigmaMalwareHits >= 1);
            Assert.Equal(2, malware.ProcessAnomalyHits); // xmrig + port 4444
            Assert.Contains(malware.Findings, f => f.Indicator.Contains("xmrig"));
            Assert.Contains(malware.Findings, f => f.Indicator.Contains("4444"));

            // 4. ComplianceAuditor RBAC: allowed /mitre/matrix & /threat-hunting/summary, denied /malware/summary (agents:read)
            client.DefaultRequestHeaders.Authorization = null;
            var audLoginResp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Username = "auditor",
                Password = "WaveBAuditor!2026"
            });
            var audLogin = await audLoginResp.Content.ReadFromJsonAsync<LoginResponse>();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", audLogin!.Token);

            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/threat-hunting/summary")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/mitre/matrix")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/malware/summary")).StatusCode);
        }
        finally
        {
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }

            CleanupDir(dir);
        }
    }
}
