// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.DTOs.Responses;

namespace Tum.Trust.Security.Tests
{
    public class SiemOperationsTests
    {
        private static readonly string[] ExpectedIncidentLogIds = ["log-1001", "log-1002"];
        private static readonly string[] ExpectedIncidentMitreTechniques = ["T1190"];
        private sealed class FakeTimeProvider : TimeProvider
        {
            private DateTimeOffset _utcNow;

            public FakeTimeProvider(DateTimeOffset initialUtc)
            {
                _utcNow = initialUtc;
            }

            public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);

            public override DateTimeOffset GetUtcNow() => _utcNow;
        }

        private static string CreateTempDirectory(string prefix)
        {
            string path = Path.Combine(Path.GetTempPath(), $"{prefix}_{Guid.NewGuid():N}");
            Directory.CreateDirectory(path);
            return path;
        }

        private static void CleanupDirectory(string path)
        {
            if (Directory.Exists(path))
            {
                try { Directory.Delete(path, recursive: true); } catch { }
            }
        }

        // =========================================================================
        // 1. Sigma Rules Lifecycle, Persistence & Live Log Sandbox Tests
        // =========================================================================

        [Fact]
        public void SigmaRuleEngine_ToggleEnabled_ExcludesDisabledRulesInBothSmallAndIndexedModes()
        {
            var engine = new SigmaRuleEngine();

            // Register 27 rules (> 25 triggers inverted-index mode)
            for (int i = 1; i <= 26; i++)
            {
                engine.RegisterRule(new SigmaRule
                {
                    Id = $"idx-rule-{i:D2}",
                    Title = $"Indexed Rule {i}",
                    Level = SigmaRuleLevel.Medium,
                    LogSource = new SigmaLogSource { Category = "process_creation" },
                    Selections = new Dictionary<string, Dictionary<string, List<string>>>
                    {
                        ["selection"] = new Dictionary<string, List<string>>
                        {
                            ["PayloadSanitized|contains"] = new List<string> { $"PROC_TOKEN_{i:D2}" }
                        }
                    },
                    Condition = "selection"
                });
            }

            var targetRule = new SigmaRule
            {
                Id = "toggle-target-rule",
                Title = "Toggle Target Detection",
                Level = SigmaRuleLevel.Critical,
                LogSource = new SigmaLogSource { Category = "webserver" },
                Selections = new Dictionary<string, Dictionary<string, List<string>>>
                {
                    ["selection"] = new Dictionary<string, List<string>>
                    {
                        ["PayloadSanitized|contains"] = new List<string> { "TOGGLE_MARKER_XYZ" }
                    }
                },
                Condition = "selection"
            };
            engine.RegisterRule(targetRule);

            var triggerEntry = new TumLogEntry
            {
                HttpMethod = "GET",
                RequestPath = "/api/test",
                PayloadSanitized = "probe TOGGLE_MARKER_XYZ"
            };

            Assert.Equal(27, engine.ActiveRuleCount);
            Assert.Equal(27, engine.GetRules().Count);
            Assert.Single(engine.Evaluate(triggerEntry));

            // Disable target rule in indexed mode (>25 active)
            Assert.True(engine.SetRuleEnabled("toggle-target-rule", false));
            Assert.Equal(26, engine.ActiveRuleCount);
            Assert.Equal(27, engine.GetRules().Count); // Still returned in GetRules() for UI re-enable
            Assert.False(engine.GetRules().Single(r => r.Id == "toggle-target-rule").Enabled);
            Assert.Empty(engine.Evaluate(triggerEntry));

            // Disable 5 more rules so active count drops <= 25 (direct scan mode) -> target still must NOT match
            for (int i = 1; i <= 5; i++)
            {
                Assert.True(engine.SetRuleEnabled($"idx-rule-{i:D2}", false));
            }
            Assert.Equal(21, engine.ActiveRuleCount);
            Assert.Empty(engine.Evaluate(triggerEntry));

            // Re-enable target rule -> matches again
            Assert.True(engine.SetRuleEnabled("toggle-target-rule", true));
            Assert.Equal(22, engine.ActiveRuleCount);
            Assert.Single(engine.Evaluate(triggerEntry));

            // Unknown rule ID returns false
            Assert.False(engine.SetRuleEnabled("non-existent-rule", false));
        }

        [Fact]
        public void SigmaRuleLoaderService_PersistsCustomRulesAndToggleStatesAcrossReload_AndDeletesCleanly()
        {
            string storageDir = CreateTempDirectory("sigma_ops_storage");
            string builtInDir = CreateTempDirectory("sigma_ops_builtin");

            try
            {
                string builtInYaml = @"
title: Standard Builtin Detection
id: std-builtin-001
status: stable
level: medium
detection:
  selection:
    PayloadSanitized|contains: 'BUILTIN_MATCH_KEY'
  condition: selection
";
                File.WriteAllText(Path.Combine(builtInDir, "builtin.yml"), builtInYaml);

                var options = Options.Create(new SiemServerOptions
                {
                    StorageDirectory = storageDir,
                    RulesDirectory = builtInDir
                });

                var engine1 = new SigmaRuleEngine();
                var loader1 = new SigmaRuleLoaderService(engine1, options, NullLogger<SigmaRuleLoaderService>.Instance);
                int initialLoaded = loader1.LoadAllRules();
                Assert.Equal(1, initialLoaded);

                var builtInRule = engine1.GetRules().Single(r => r.Id == "std-builtin-001");
                Assert.Equal("standard", builtInRule.Source);
                Assert.True(builtInRule.Enabled);

                // Register custom rule via YAML -> must persist to {storageDir}/custom_rules/custom-persist-001.yml
                string customYaml = @"
title: Custom Persisted Detection
id: custom-persist-001
status: stable
description: Persisted custom rule test
level: critical
tags:
  - attack.execution
  - attack.t1059
logsource:
  category: webserver
  product: tumlog
detection:
  selection:
    PayloadSanitized|contains: 'CUSTOM_PERSIST_TOKEN'
  condition: selection
";
                var createdRule = loader1.RegisterFromYaml(customYaml);
                Assert.Equal("custom", createdRule.Source);
                string customRuleFile = Path.Combine(storageDir, "custom_rules", "custom-persist-001.yml");
                Assert.True(File.Exists(customRuleFile));

                // Disable standard built-in rule -> persists to {storageDir}/rule_states.json
                Assert.True(loader1.SetRuleEnabled("std-builtin-001", false));
                Assert.True(File.Exists(Path.Combine(storageDir, "rule_states.json")));
                Assert.Equal(1, engine1.ActiveRuleCount);
                Assert.Equal(2, engine1.GetRules().Count);

                // Simulate server restart with fresh engine and loader
                var engine2 = new SigmaRuleEngine();
                var loader2 = new SigmaRuleLoaderService(engine2, options, NullLogger<SigmaRuleLoaderService>.Instance);
                int reloaded = loader2.LoadAllRules();
                Assert.Equal(2, reloaded);
                Assert.Equal(1, engine2.ActiveRuleCount);
                Assert.Equal(2, engine2.GetRules().Count);

                var reloadedStd = engine2.GetRules().Single(r => r.Id == "std-builtin-001");
                Assert.Equal("standard", reloadedStd.Source);
                Assert.False(reloadedStd.Enabled);

                var reloadedCustom = engine2.GetRules().Single(r => r.Id == "custom-persist-001");
                Assert.Equal("custom", reloadedCustom.Source);
                Assert.True(reloadedCustom.Enabled);
                Assert.Contains("T1059", reloadedCustom.GetMitreTechniques());

                // Verify evaluation honors persisted state
                Assert.Empty(engine2.Evaluate(new TumLogEntry { PayloadSanitized = "BUILTIN_MATCH_KEY" }));
                Assert.Single(engine2.Evaluate(new TumLogEntry { PayloadSanitized = "CUSTOM_PERSIST_TOKEN" }));

                // Delete custom rule -> removed from engine AND custom .yml file deleted from disk
                Assert.True(loader2.DeleteRule("custom-persist-001"));
                Assert.False(File.Exists(customRuleFile));
                Assert.Single(engine2.GetRules());
            }
            finally
            {
                CleanupDirectory(storageDir);
                CleanupDirectory(builtInDir);
            }
        }

        [Fact]
        public void SigmaController_ToggleRuleGroup_EnforcesPurpleOperateDoaGate()
        {
            string storageDir = CreateTempDirectory("sigma_group_doa");

            try
            {
                var sigmaEngine = new SigmaRuleEngine();
                var options = Options.Create(new SiemServerOptions
                {
                    StorageDirectory = storageDir,
                    RulesDirectory = "nonexistent_dir_for_group_doa_test"
                });
                var loader = new SigmaRuleLoaderService(sigmaEngine, options, NullLogger<SigmaRuleLoaderService>.Instance);

                string customRulesDir = Path.Combine(storageDir, "custom_rules");
                Directory.CreateDirectory(customRulesDir);

                File.WriteAllText(Path.Combine(customRulesDir, "group-doa-std-001.yml"), @"
title: Standard Windows Rule
id: group-doa-std-001
level: medium
logsource:
  product: windows
detection:
  selection:
    EventName: 'PROCESS.CREATE'
  condition: selection
");
                File.WriteAllText(Path.Combine(customRulesDir, "group-doa-ai-001.yml"), $@"
title: AI Suggested Windows Rule
id: group-doa-ai-001
level: medium
tags:
  - {SigmaRuleLoaderService.AiSuggestedTag}
logsource:
  product: windows
detection:
  selection:
    EventName: 'PROCESS.CREATE'
  condition: selection
");
                File.WriteAllText(Path.Combine(customRulesDir, "group-doa-purple-001.yml"), $@"
title: Purple Synthesized Windows Rule
id: group-doa-purple-001
level: high
tags:
  - {PurpleRuleSynthesisService.SynthesizedTag}
logsource:
  product: windows
detection:
  selection:
    EventName: 'PROCESS.CREATE'
  condition: selection
");

                loader.LoadAllRules();

                // Disable all three first so we can verify group enable behavior
                Assert.True(loader.SetRuleEnabled("group-doa-std-001", false));
                Assert.True(loader.SetRuleEnabled("group-doa-ai-001", false));
                Assert.True(loader.SetRuleEnabled("group-doa-purple-001", false));

                var controller = new SigmaController(sigmaEngine, loader, new TumPiiSanitizer(), new DynamicRiskEngine());

                // 1. Caller with only rules:write (using canonical SiemPermissions.ClaimType) enables only standard rule
                controller.ControllerContext = new ControllerContext
                {
                    HttpContext = new DefaultHttpContext
                    {
                        User = new ClaimsPrincipal(new ClaimsIdentity(
                        [
                            new Claim(SiemPermissions.ClaimType, SiemPermissions.RulesWrite)
                        ], "TestAuth"))
                    }
                };

                var writerResult = Assert.IsType<OkObjectResult>(
                    controller.ToggleRuleGroup("windows", new ToggleSigmaRuleRequest { Enabled = true }));
                var writerResp = Assert.IsType<ToggleSigmaRuleGroupResponse>(writerResult.Value);
                Assert.Equal(1, writerResp.UpdatedCount);
                Assert.True(sigmaEngine.GetRules().Single(r => r.Id == "group-doa-std-001").Enabled);
                Assert.False(sigmaEngine.GetRules().Single(r => r.Id == "group-doa-ai-001").Enabled);
                Assert.False(sigmaEngine.GetRules().Single(r => r.Id == "group-doa-purple-001").Enabled);

                // 2. Caller with rules:write + purple:operate enables AI-suggested & purple-synthesized rules too
                controller.ControllerContext = new ControllerContext
                {
                    HttpContext = new DefaultHttpContext
                    {
                        User = new ClaimsPrincipal(new ClaimsIdentity(
                        [
                            new Claim(SiemPermissions.ClaimType, SiemPermissions.RulesWrite),
                            new Claim(SiemPermissions.ClaimType, SiemPermissions.PurpleOperate)
                        ], "TestAuth"))
                    }
                };

                var purpleResult = Assert.IsType<OkObjectResult>(
                    controller.ToggleRuleGroup("windows", new ToggleSigmaRuleRequest { Enabled = true }));
                var purpleResp = Assert.IsType<ToggleSigmaRuleGroupResponse>(purpleResult.Value);
                Assert.Equal(3, purpleResp.UpdatedCount);
                Assert.True(sigmaEngine.GetRules().Single(r => r.Id == "group-doa-ai-001").Enabled);
                Assert.True(sigmaEngine.GetRules().Single(r => r.Id == "group-doa-purple-001").Enabled);
            }
            finally
            {
                if (Directory.Exists(storageDir))
                {
                    Directory.Delete(storageDir, recursive: true);
                }
            }
        }

        [Fact]
        public void SigmaController_ToggleAndLogSandboxTest_MatchesActiveRulesRedactsPiiAndNeverWritesWorm()
        {
            string storageDir = CreateTempDirectory("sigma_sandbox_storage");

            try
            {
                var sigmaEngine = new SigmaRuleEngine();
                var options = Options.Create(new SiemServerOptions
                {
                    StorageDirectory = storageDir,
                    RulesDirectory = "nonexistent_dir_for_sandbox_test"
                });
                var loader = new SigmaRuleLoaderService(sigmaEngine, options, NullLogger<SigmaRuleLoaderService>.Instance);

                loader.RegisterFromYaml(@"
title: Sandbox SQLi Detection
id: sandbox-sqli-001
level: critical
tags:
  - attack.t1190
detection:
  selection:
    EventName: 'HTTP.REQUEST'
    PayloadSanitized|contains: 'UNION SELECT'
  condition: selection
");

                var controller = new SigmaController(sigmaEngine, loader, new TumPiiSanitizer(), new DynamicRiskEngine());

                // 1. Verify GET /api/sigma/rules includes Enabled, Source, ActiveRuleCount, TotalRuleCount
                var listOk = Assert.IsType<OkObjectResult>(controller.GetRulesSummary());
                var summary = Assert.IsType<SigmaRulesCountResponse>(listOk.Value);
                Assert.Equal(1, summary.ActiveRuleCount);
                Assert.Equal(1, summary.TotalRuleCount);
                Assert.True(summary.Rules[0].Enabled);
                Assert.Equal("custom", summary.Rules[0].Source);

                // 2. Sandbox test with Thai National ID (1101700203451 is a valid Mod-11 Thai ID) + SQLi payload
                var sandboxReq = new TestSigmaRulesRequest
                {
                    EventName = "HTTP.REQUEST",
                    ClientIp = "198.51.100.42",
                    HttpMethod = "POST",
                    RequestPath = "/api/v1/login",
                    Severity = "Critical",
                    RawLog = "email=attacker@example.com query=' UNION SELECT password FROM users--"
                };

                var testOk = Assert.IsType<OkObjectResult>(controller.TestRules(sandboxReq));
                var testResp = Assert.IsType<TestSigmaRulesResponse>(testOk.Value);

                Assert.Equal(1, testResp.MatchedCount);
                Assert.Single(testResp.Matches);
                Assert.Equal("sandbox-sqli-001", testResp.Matches[0].RuleId);
                Assert.Equal("Sandbox SQLi Detection", testResp.Matches[0].Title);
                Assert.Equal("critical", testResp.Matches[0].Level);
                Assert.Contains("T1190", testResp.Matches[0].MitreTechniques);
                Assert.Equal("selection", testResp.Matches[0].Condition);
                Assert.True(testResp.PiiRedactedCount >= 1);
                Assert.DoesNotContain("attacker@example.com", testResp.SanitizedPayload, StringComparison.OrdinalIgnoreCase);
                Assert.True(testResp.RiskScore > 0);
                Assert.NotEqual("Informational", testResp.SeverityBand);

                // Verify ZERO WORM log files were created in storage directory
                var wormFiles = Directory.GetFiles(storageDir, "*.tumlog*", SearchOption.AllDirectories);
                Assert.Empty(wormFiles);

                // 3. Toggle rule OFF via PATCH -> sandbox test should now match 0 rules
                var toggleOffOk = Assert.IsType<OkObjectResult>(controller.ToggleRule("sandbox-sqli-001", new ToggleSigmaRuleRequest { Enabled = false }));
                var toggleOffResp = Assert.IsType<ToggleSigmaRuleResponse>(toggleOffOk.Value);
                Assert.False(toggleOffResp.Enabled);
                Assert.Equal(0, toggleOffResp.ActiveRuleCount);
                Assert.Equal(1, toggleOffResp.TotalRuleCount);

                var testAfterDisableOk = Assert.IsType<OkObjectResult>(controller.TestRules(sandboxReq));
                var testAfterDisable = Assert.IsType<TestSigmaRulesResponse>(testAfterDisableOk.Value);
                Assert.Equal(0, testAfterDisable.MatchedCount);
                Assert.Empty(testAfterDisable.Matches);

                // Toggle nonexistent rule -> 404
                Assert.IsType<NotFoundObjectResult>(controller.ToggleRule("missing-rule-id", new ToggleSigmaRuleRequest { Enabled = true }));
            }
            finally
            {
                CleanupDirectory(storageDir);
            }
        }

        // =========================================================================
        // 2. Endpoint Agent Fleet Tests
        // =========================================================================

        [Fact]
        public void AgentFleet_EnrollHeartbeatAuthPersistenceAndRevocation_WorkEndToEnd()
        {
            string storageDir = CreateTempDirectory("agent_fleet_test");

            try
            {
                var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
                var options = Options.Create(new SiemServerOptions { StorageDirectory = storageDir });
                var service = new AgentFleetService(options, NullLogger<AgentFleetService>.Instance, clock);
                var controller = new AgentsController(service)
                {
                    ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
                };

                // 1. Enroll agent -> 201 Created with one-time plaintext token
                var enrollCreated = Assert.IsType<CreatedResult>(controller.EnrollAgent(new EnrollAgentRequest
                {
                    Hostname = "prod-web-01.tum.internal",
                    AgentGroup = "web-tier",
                    OsPlatform = "linux"
                }));
                var enrollResp = Assert.IsType<EnrollAgentResponse>(enrollCreated.Value);
                Assert.Equal("prod-web-01.tum.internal", enrollResp.Agent.Hostname);
                Assert.Equal("pending", enrollResp.Agent.Status);
                Assert.False(string.IsNullOrWhiteSpace(enrollResp.EnrollmentToken));
                Assert.Equal(64, enrollResp.EnrollmentToken.Length);
                Assert.Contains(enrollResp.Agent.AgentId, enrollResp.HeartbeatEndpoint);
                Assert.Contains(enrollResp.EnrollmentToken, enrollResp.CurlCommand);
                Assert.Contains(enrollResp.EnrollmentToken, enrollResp.PowerShellCommand);

                // Verify agents_registry.json stores ONLY SHA-256 hash and NEVER the plaintext token
                string registryPath = Path.Combine(storageDir, "agents_registry.json");
                Assert.True(File.Exists(registryPath));
                string persistedJson = File.ReadAllText(registryPath);
                Assert.DoesNotContain(enrollResp.EnrollmentToken, persistedJson, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("tokenHashHex", persistedJson, StringComparison.OrdinalIgnoreCase);

                // 2. Heartbeat without X-Agent-Token -> 401 Unauthorized (fail-closed)
                controller.HttpContext.Request.Headers.Remove(AgentsController.AgentTokenHeaderName);
                Assert.IsType<UnauthorizedObjectResult>(controller.Heartbeat(enrollResp.Agent.AgentId, new AgentHeartbeatRequest()));

                // 3. Heartbeat with invalid X-Agent-Token -> 401 Unauthorized (fail-closed)
                controller.HttpContext.Request.Headers[AgentsController.AgentTokenHeaderName] = "deadbeef-wrong-token";
                Assert.IsType<UnauthorizedObjectResult>(controller.Heartbeat(enrollResp.Agent.AgentId, new AgentHeartbeatRequest(), "deadbeef-wrong-token"));

                // 4. Heartbeat with valid X-Agent-Token -> 200 OK & status transitions pending -> active
                controller.HttpContext.Request.Headers[AgentsController.AgentTokenHeaderName] = enrollResp.EnrollmentToken;
                var hbOk = Assert.IsType<OkObjectResult>(controller.Heartbeat(enrollResp.Agent.AgentId, new AgentHeartbeatRequest
                {
                    IpAddress = "10.20.30.40",
                    OsVersion = "Ubuntu 24.04.1 LTS",
                    CpuUsagePercent = 23.4,
                    MemoryUsagePercent = 58.1,
                    DiskUsagePercent = 41.0,
                    InstalledPackagesCount = 512
                }, enrollResp.EnrollmentToken));
                var updatedAgent = Assert.IsType<AgentSummaryDto>(hbOk.Value);
                Assert.Equal("active", updatedAgent.Status);
                Assert.Equal("10.20.30.40", updatedAgent.IpAddress);
                Assert.Equal("Ubuntu 24.04.1 LTS", updatedAgent.OsVersion);
                Assert.Equal(23.4, updatedAgent.CpuUsagePercent);
                Assert.Equal(512, updatedAgent.InstalledPackagesCount);

                // 5. Persistence across service reload & 5-minute active/disconnected window
                var reloadedService = new AgentFleetService(options, NullLogger<AgentFleetService>.Instance, clock);
                var fleetActive = reloadedService.GetFleetSummary();
                Assert.Equal(1, fleetActive.TotalAgents);
                Assert.Equal(1, fleetActive.ActiveAgents);
                Assert.Equal(0, fleetActive.DisconnectedAgents);
                Assert.Equal(0, fleetActive.PendingAgents);

                // Advance clock by 6 minutes (> 5 minutes window) -> disconnected
                clock.Advance(TimeSpan.FromMinutes(6));
                var fleetDisconnected = reloadedService.GetFleetSummary();
                Assert.Equal(1, fleetDisconnected.TotalAgents);
                Assert.Equal(0, fleetDisconnected.ActiveAgents);
                Assert.Equal(1, fleetDisconnected.DisconnectedAgents);
                Assert.Equal("disconnected", fleetDisconnected.Agents[0].Status);

                // 6. Delete / revoke agent -> 200 OK, subsequent delete -> 404, subsequent heartbeat -> 401
                var reloadedController = new AgentsController(reloadedService)
                {
                    ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
                };
                var deleteOk = Assert.IsType<OkObjectResult>(reloadedController.DeleteAgent(enrollResp.Agent.AgentId));
                var deleteResp = Assert.IsType<DeleteAgentResponse>(deleteOk.Value);
                Assert.True(deleteResp.Deleted);
                Assert.Equal(enrollResp.Agent.AgentId, deleteResp.AgentId);

                Assert.IsType<NotFoundObjectResult>(reloadedController.DeleteAgent(enrollResp.Agent.AgentId));

                reloadedController.HttpContext.Request.Headers[AgentsController.AgentTokenHeaderName] = enrollResp.EnrollmentToken;
                Assert.IsType<UnauthorizedObjectResult>(reloadedController.Heartbeat(enrollResp.Agent.AgentId, new AgentHeartbeatRequest(), enrollResp.EnrollmentToken));
            }
            finally
            {
                CleanupDirectory(storageDir);
            }
        }

        // =========================================================================
        // 3. Security Incidents / Findings Triage Tests
        // =========================================================================

        [Fact]
        public void IncidentsController_CrudStatusTransitionsNotesAndPersistence_WorkEndToEnd()
        {
            string storageDir = CreateTempDirectory("incidents_test");

            try
            {
                var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero));
                var options = Options.Create(new SiemServerOptions { StorageDirectory = storageDir });
                var service = new IncidentManagementService(options, NullLogger<IncidentManagementService>.Instance, clock);

                // Direct controller invocation bypasses ASP.NET Core [Authorize] attributes,
                // so include the explicit permission claim required for reassigning cases to another analyst.
                var principal = new ClaimsPrincipal(new ClaimsIdentity(new[]
                {
                    new Claim(ClaimTypes.Name, "soc.analyst1"),
                    new Claim(ClaimTypes.Role, "SOCAnalyst"),
                    new Claim(SiemPermissions.ClaimType, SiemPermissions.IncidentsWrite),
                    new Claim(SiemPermissions.ClaimType, SiemPermissions.SettingsManage)
                }, "TestAuth"));

                var controller = new IncidentsController(service)
                {
                    ControllerContext = new ControllerContext
                    {
                        HttpContext = new DefaultHttpContext { User = principal }
                    }
                };

                // 1. Create incident -> 201 Created
                var createResult = Assert.IsType<CreatedResult>(controller.CreateIncident(new CreateIncidentRequest
                {
                    Title = "Suspected SQLi Exfiltration from Edge Gateway",
                    Severity = "Critical",
                    Description = "Multiple UNION SELECT attempts detected on /api/v1/login",
                    AssignedTo = "soc.analyst1",
                    SourceIp = "185.220.101.5",
                    RelatedLogIds = ExpectedIncidentLogIds,
                    MitreTechniques = ExpectedIncidentMitreTechniques
                }));
                var created = Assert.IsType<SecurityIncidentDto>(createResult.Value);
                Assert.StartsWith("INC-", created.IncidentId);
                Assert.Equal("open", created.Status);
                Assert.Equal("Critical", created.Severity);
                Assert.Equal("soc.analyst1", created.CreatedBy);
                Assert.Equal(2, created.RelatedLogIds.Count);

                // Create second incident for filtering
                clock.Advance(TimeSpan.FromMinutes(1));
                var secondCreated = Assert.IsType<CreatedResult>(controller.CreateIncident(new CreateIncidentRequest
                {
                    Title = "Brute Force SSH Probe",
                    Severity = "High"
                }));
                var second = Assert.IsType<SecurityIncidentDto>(secondCreated.Value);

                // 2. Patch first incident -> transition to investigating & append triage note
                clock.Advance(TimeSpan.FromMinutes(2));
                var patchOk = Assert.IsType<OkObjectResult>(controller.UpdateIncident(created.IncidentId, new UpdateIncidentRequest
                {
                    Status = "investigating",
                    AssignedTo = "ir.lead",
                    AppendNote = "Blocked source IP at perimeter firewall and captured PCAP."
                }));
                var updated = Assert.IsType<SecurityIncidentDto>(patchOk.Value);
                Assert.Equal("investigating", updated.Status);
                Assert.Equal("ir.lead", updated.AssignedTo);
                Assert.Single(updated.Notes);
                Assert.Equal("soc.analyst1", updated.Notes[0].Author);
                Assert.Contains("perimeter firewall", updated.Notes[0].Content);

                // Invalid status or severity -> 400 BadRequest
                Assert.IsType<BadRequestObjectResult>(controller.UpdateIncident(created.IncidentId, new UpdateIncidentRequest { Status = "invalid_state" }));
                Assert.IsType<BadRequestObjectResult>(controller.UpdateIncident(created.IncidentId, new UpdateIncidentRequest { Severity = "SuperUltra" }));
                Assert.IsType<NotFoundObjectResult>(controller.UpdateIncident("INC-NONEXISTENT", new UpdateIncidentRequest { Status = "resolved" }));

                // 3. List with status filter and counts
                var filteredOk = Assert.IsType<OkObjectResult>(controller.ListIncidents(status: "investigating"));
                var filteredList = Assert.IsType<IncidentListResponse>(filteredOk.Value);
                Assert.Equal(2, filteredList.TotalCount);
                Assert.Equal(1, filteredList.OpenCount);
                Assert.Equal(1, filteredList.InvestigatingCount);
                Assert.Single(filteredList.Items);
                Assert.Equal(created.IncidentId, filteredList.Items[0].IncidentId);

                Assert.IsType<BadRequestObjectResult>(controller.ListIncidents(status: "bogus"));

                // 4. Reload from incidents.json -> state and timeline notes survive restart
                Assert.True(File.Exists(Path.Combine(storageDir, "incidents.json")));
                var reloadedService = new IncidentManagementService(options, NullLogger<IncidentManagementService>.Instance, clock);
                var reloadedList = reloadedService.ListIncidents();
                Assert.Equal(2, reloadedList.TotalCount);
                var reloadedInc = reloadedList.Items.Single(i => i.IncidentId == created.IncidentId);
                Assert.Equal("investigating", reloadedInc.Status);
                Assert.Equal("ir.lead", reloadedInc.AssignedTo);
                Assert.Single(reloadedInc.Notes);

                // 5. Delete incident -> 200 OK, then 404 NotFound
                var deleteOk = Assert.IsType<OkObjectResult>(controller.DeleteIncident(second.IncidentId));
                var deleteResp = Assert.IsType<DeleteIncidentResponse>(deleteOk.Value);
                Assert.True(deleteResp.Deleted);
                Assert.Equal(second.IncidentId, deleteResp.IncidentId);
                Assert.IsType<NotFoundObjectResult>(controller.DeleteIncident(second.IncidentId));
            }
            finally
            {
                CleanupDirectory(storageDir);
            }
        }

        // =========================================================================
        // 4. RBAC Attribute Enforcement Verification
        // =========================================================================

        [Fact]
        public void SiemOperationsControllers_EnforceExpectedAuthorizeAndRbacAttributes()
        {
            // SigmaController new actions
            Assert.NotNull(typeof(SigmaController).GetCustomAttribute<AuthorizeAttribute>());
            Assert.Contains(
                typeof(SigmaController).GetMethod(nameof(SigmaController.ToggleRule))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.RulesWrite);
            Assert.Contains(
                typeof(SigmaController).GetMethod(nameof(SigmaController.TestRules))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.RulesRead);

            // AgentsController RBAC & Heartbeat AllowAnonymous
            Assert.NotNull(typeof(AgentsController).GetCustomAttribute<AuthorizeAttribute>());
            Assert.Contains(
                typeof(AgentsController).GetMethod(nameof(AgentsController.EnrollAgent))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.AgentsManage);
            Assert.Contains(
                typeof(AgentsController).GetMethod(nameof(AgentsController.DeleteAgent))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.AgentsDelete);
            Assert.NotNull(
                typeof(AgentsController).GetMethod(nameof(AgentsController.Heartbeat))!
                    .GetCustomAttribute<AllowAnonymousAttribute>());

            // IncidentsController RBAC
            Assert.NotNull(typeof(IncidentsController).GetCustomAttribute<AuthorizeAttribute>());
            Assert.Contains(
                typeof(IncidentsController).GetMethod(nameof(IncidentsController.DeleteIncident))!
                    .GetCustomAttributes<AuthorizeAttribute>(),
                a => a.Policy == SiemPermissions.IncidentsDelete);
        }
    }
}
