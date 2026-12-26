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
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;

namespace Tum.Trust.Security.Tests;

public sealed class WaveCComplianceAndConnectorsTests
{
    private static readonly string[] ExpectedIsoControlIds = ["A.5.15", "A.5.33", "A.8.12", "A.8.15", "A.8.16", "A.8.17", "A.8.24", "A.8.8"];
    private sealed class StubConnectorHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public StubConnectorHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(_responder(request));
    }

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
    public async Task CloudConnectors_Should_Block_SsrfMetadata_MaskToken_And_SyncDockerAndGitHubAuditIntoWorm()
    {
        string dir = CreateTempDir("wave_c_connectors");
        try
        {
            var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir });
            using var handler = new StubConnectorHandler(req =>
            {
                if (req.RequestUri!.AbsoluteUri == "http://localhost:2375/containers/json?all=true")
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(JsonSerializer.Serialize(new[]
                        {
                            new { Id = "abcdef1234567890", Image = "nginx:1.27-alpine", State = "running" }
                        }), Encoding.UTF8, "application/json")
                    };
                }

                if (req.RequestUri.AbsoluteUri == "https://api.github.com/orgs/tum-sec/audit-log?per_page=25")
                {
                    Assert.Equal("ghp_real_secret_token_12345", req.Headers.Authorization?.Parameter);
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(JsonSerializer.Serialize(new[]
                        {
                            new { action = "org.enable_two_factor_requirement", actor = "sec-admin" }
                        }), Encoding.UTF8, "application/json")
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            });

            using var client = new HttpClient(handler);
            var svc = new CloudConnectorsService(
                client,
                worm,
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<CloudConnectorsService>.Instance);

            // 1. SSRF cloud metadata blocked
            Assert.Throws<OidcFederationValidationException>(() => svc.UpdateConnector("aws-cloudtrail", new UpdateCloudConnectorRequest
            {
                Enabled = true,
                EndpointUrl = "http://169.254.169.254/latest/meta-data"
            }));

            // 2. GitHub PAT saved masked
            var updatedGh = svc.UpdateConnector("github-audit", new UpdateCloudConnectorRequest
            {
                Enabled = true,
                EndpointUrl = "https://api.github.com",
                TargetScope = "tum-sec",
                AccessToken = "ghp_real_secret_token_12345"
            });
            Assert.True(updatedGh.HasAccessToken);
            Assert.DoesNotContain("real_secret", updatedGh.AccessTokenMasked ?? string.Empty, StringComparison.Ordinal);

            // 3. Docker & GitHub sync ingest into WORM ledger
            var dockerSync = await svc.SyncConnectorAsync("docker");
            Assert.True(dockerSync.Success);
            Assert.Equal(1, dockerSync.EventsIngested);

            var ghSync = await svc.SyncConnectorAsync("github-audit");
            Assert.True(ghSync.Success);
            Assert.Equal(1, ghSync.EventsIngested);

            var entries = await worm.GetRecentEntriesAsync(20);
            Assert.Contains(entries, e => e.ApplicationName == "connector:docker" && e.PayloadSanitized.Contains("nginx:1.27-alpine"));
            Assert.Contains(entries, e => e.ApplicationName == "connector:github-audit");
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task WaveC_HttpEndpoints_Should_Evaluate_5_ComplianceFrameworks_And_Enforce_Rbac()
    {
        string dir = CreateTempDir("wave_c_http");
        WebApplication? app = null;
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_wave_c",
                ["Auth:SigningKey"] = "wave-c-integration-test-key-32-bytes-minimum!!",
                ["Auth:AdminPassword"] = "WaveCAdmin!2026",
                ["Auth:AuditorPassword"] = "WaveCAuditor!2026",
                ["Siem:NtpCheckEnabled"] = "false"
            });

            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(ComplianceFrameworksController).Assembly);

            app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

            // 1. ComplianceAuditor can read multi-framework compliance evaluation, forbidden on connectors
            var audLogin = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Username = "auditor",
                Password = "WaveCAuditor!2026"
            })).Content.ReadFromJsonAsync<LoginResponse>();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", audLogin!.Token);

            var fwResp = await client.GetAsync("/api/compliance/frameworks");
            Assert.Equal(HttpStatusCode.OK, fwResp.StatusCode);
            var frameworks = await fwResp.Content.ReadFromJsonAsync<MultiFrameworkComplianceResponse>();
            Assert.NotNull(frameworks);
            Assert.Equal(15, frameworks!.Frameworks.Count);   // 6 security (incl. ISO 27001), 5 AI readiness, NIST CSF, 3 Thai statutory

            // NIST CSF: honest on a fresh install with no rules, no agents and NTP checking off.
            var iso = frameworks.Frameworks.Single(f => f.FrameworkId == "iso-27001");
            var csf = frameworks.Frameworks.Single(f => f.FrameworkId == "nist-csf");
            foreach (var std in new[] { csf })
            {
                Assert.Contains("not an ISMS audit, certification or legal assessment", std.Description, StringComparison.Ordinal);
                Assert.Equal(std.Controls.Count, std.PassedCount + std.WarningCount + std.FailedCount);
                Assert.Equal(Math.Round((std.PassedCount + std.WarningCount * 0.5) / std.Controls.Count * 100.0, 1), std.ScorePercent);
                Assert.Equal("Fail", std.OverallStatus);
            }
            Assert.Equal(8, csf.Controls.Count);
            Assert.Equal("Fail", iso.Controls.Single(c => c.ControlId == "A.8.16").Status);    // zero detection rules
            Assert.Equal("Fail", csf.Controls.Single(c => c.ControlId == "DE.CM-09").Status);
            Assert.Equal("Warning", csf.Controls.Single(c => c.ControlId == "ID.RA-01").Status); // no agent scanned yet
            // Thai pack: default 90-day retention passes; unverified clock and unprovable immutability never do.
            var cca = frameworks.Frameworks.Single(f => f.FrameworkId == "th-cca-26");
            Assert.Equal("Pass", cca.Controls.Single(c => c.ControlId == "CCA26-RET").Status);
            Assert.Equal("Fail", cca.Controls.Single(c => c.ControlId == "CCA26-NTP").Status);
            Assert.Equal("Warning", cca.Controls.Single(c => c.ControlId == "CCA26-IMM").Status);
            foreach (string id in new[] { "th-cca-26", "th-pdpa-breach", "th-csa-cii" })
            {
                Assert.Contains("not a legal opinion or regulator approval", frameworks.Frameworks.Single(f => f.FrameworkId == id).Description, StringComparison.Ordinal);
            }
            Assert.Equal("Pass", frameworks.Frameworks.Single(f => f.FrameworkId == "th-pdpa-breach").Controls.Single(c => c.ControlId == "PDPA-37(4)-72H").Status);
            // ISO 27001 (develop's Annex A readiness checks).
            Assert.Contains("not a certification", iso.Description, StringComparison.Ordinal);
            Assert.Equal(ExpectedIsoControlIds, iso.Controls.Select(c => c.ControlId));
            var clockControl = iso.Controls.Single(c => c.ControlId == "A.8.17");
            // Network-independent: unsynchronized or unconfigured time is never reported as a Pass.
            Assert.Contains("NTP", clockControl.Evidence, StringComparison.Ordinal);
            Assert.True(clockControl.Status != "Pass" || clockControl.Evidence.Contains("synchronized=True", StringComparison.Ordinal));
            Assert.Contains("HSM key custody: not integrated", iso.Controls.Single(c => c.ControlId == "A.8.24").Evidence, StringComparison.Ordinal);
            foreach (string id in new[] { "th-pdpc-ai", "eu-ai-act", "iso-42001", "nist-ai-600-1", "owasp-llm-top10" })
            {
                var ai = frameworks.Frameworks.Single(f => f.FrameworkId == id);
                Assert.Contains("not a legal assessment or certification", ai.Description, StringComparison.Ordinal);
                Assert.NotEmpty(ai.Controls);
            }
            Assert.Contains(frameworks.Frameworks, f => f.FrameworkId == "pci-dss");
            Assert.Contains(frameworks.Frameworks, f => f.FrameworkId == "gdpr");
            Assert.Contains(frameworks.Frameworks, f => f.FrameworkId == "hipaa");
            Assert.Contains(frameworks.Frameworks, f => f.FrameworkId == "nist-800-53");
            Assert.Contains(frameworks.Frameworks, f => f.FrameworkId == "tsc");

            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/integrations/connectors")).StatusCode);

            // 2. Admin can inspect connectors and SSRF put is rejected with 400
            client.DefaultRequestHeaders.Authorization = null;
            var adminLogin = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Username = "admin",
                Password = "WaveCAdmin!2026"
            })).Content.ReadFromJsonAsync<LoginResponse>();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminLogin!.Token);

            var connResp = await client.GetAsync("/api/integrations/connectors");
            Assert.Equal(HttpStatusCode.OK, connResp.StatusCode);
            var list = await connResp.Content.ReadFromJsonAsync<List<CloudConnectorDto>>();
            Assert.NotNull(list);
            Assert.Equal(5, list!.Count);

            var ssrfResp = await client.PutAsJsonAsync("/api/integrations/connectors/aws-cloudtrail", new UpdateCloudConnectorRequest
            {
                Enabled = true,
                EndpointUrl = "http://169.254.169.254/latest/meta-data"
            });
            Assert.Equal(HttpStatusCode.BadRequest, ssrfResp.StatusCode);

            // 3. Thai notification drafts: a fresh Critical case is proposed 'critical' for CSA and flagged on the CII check.
            var created = await (await client.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest
            {
                Title = "Customer DB exfiltration",
                Severity = "Critical"
            })).Content.ReadFromJsonAsync<SecurityIncidentDto>();
            var pdpaDraft = await client.GetFromJsonAsync<ThaiBreachNotificationDraft>($"/api/incidents/{created!.IncidentId}/notification-draft?form=pdpa");
            Assert.Equal(created.CreatedAtUtc.AddHours(72), pdpaDraft!.NotifyByUtc);
            Assert.NotEmpty(pdpaDraft.FieldsToComplete);
            var csaDraft = await client.GetFromJsonAsync<ThaiBreachNotificationDraft>($"/api/incidents/{created.IncidentId}/notification-draft?form=csa");
            Assert.Null(csaDraft!.NotifyByUtc);
            Assert.StartsWith("critical", csaDraft.ProposedCsaLevel, StringComparison.Ordinal);
            Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync($"/api/incidents/{created.IncidentId}/notification-draft?form=gdpr")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/incidents/nope/notification-draft?form=pdpa")).StatusCode);

            var afterCase = await client.GetFromJsonAsync<MultiFrameworkComplianceResponse>("/api/compliance/frameworks");
            var level = afterCase!.Frameworks.Single(f => f.FrameworkId == "th-csa-cii").Controls.Single(c => c.ControlId == "CSA-60-LVL");
            Assert.Equal("Warning", level.Status);
            Assert.Contains(created.IncidentId, level.Evidence, StringComparison.Ordinal);
            // Opened just now: not yet past the PDPA 72-hour mark.
            Assert.Equal("Pass", afterCase.Frameworks.Single(f => f.FrameworkId == "th-pdpa-breach").Controls.Single(c => c.ControlId == "PDPA-37(4)-72H").Status);

            client.DefaultRequestHeaders.Authorization = null;
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync($"/api/incidents/{created.IncidentId}/notification-draft?form=pdpa")).StatusCode);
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

    [Theory]
    [InlineData("Critical", "open", 72, true)]
    [InlineData("high", "investigating", 100, true)]
    [InlineData("Critical", "open", 71, false)]      // not yet 72 h
    [InlineData("Medium", "open", 200, false)]       // below High
    [InlineData("Critical", "resolved", 200, false)] // closed
    [InlineData("Critical", "false_positive", 200, false)]
    public void Pdpa_72_Hour_Flag_Covers_Unresolved_High_Or_Critical_Cases_Only(string severity, string status, int ageHours, bool expected)
    {
        var now = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        var incident = new SecurityIncidentDto { Severity = severity, Status = status, CreatedAtUtc = now.AddHours(-ageHours) };
        Assert.Equal(expected, ThaiBreachNotification.IsPastPdpaDeadline(incident, now));
    }

    [Theory]
    [InlineData("Critical", "critical")]
    [InlineData("High", "serious")]
    [InlineData("Medium", "non-serious")]
    [InlineData("Low", "non-serious")]
    public void Csa_Level_Is_Proposed_From_Severity(string severity, string expectedPrefix)
        => Assert.StartsWith(expectedPrefix + " (", ThaiBreachNotification.ProposedCsaLevel(severity), StringComparison.Ordinal);

    [Fact]
    public void The_Draft_Timeline_Does_Not_Present_The_Current_Severity_As_The_Opening_One()
    {
        // Opened Critical, later downgraded: only the current value is known, so the opening entry names none.
        var incident = new SecurityIncidentDto { Title = "Exfil", Severity = "Low", Status = "open", CreatedBy = "analyst", CreatedAtUtc = DateTimeOffset.UtcNow };
        var draft = ThaiBreachNotification.Build(incident, ThaiBreachNotification.PdpaForm)!;
        Assert.DoesNotContain("Low", draft.Timeline[0], StringComparison.Ordinal);
        Assert.Equal("Low", draft.Severity);
    }

    [Theory]
    [InlineData("AI Agent Tool Abuse", true)]
    [InlineData("LLM Prompt Injection", true)]
    [InlineData("LLM01 jailbreak attempt", true)]
    [InlineData("Shadow AI/ML endpoint", true)]
    [InlineData("Suspicious AI", true)]
    [InlineData("DUBAI network scan", false)]
    [InlineData("Mail relay abuse", false)]
    [InlineData("AIRFLOW DAG tampering", false)]
    [InlineData("Brute force", false)]
    public void Ai_Coverage_Counts_Only_Whole_AI_Or_LLM_Title_Tokens(string title, bool expected)
        => Assert.Equal(expected, Tum.Siem.Infrastructure.Operations.ComplianceFrameworksService.IsAiTitle(title));

    [Theory]
    [InlineData("atlas.ai.prompt_injection", true)]
    [InlineData("ai_security", true)]
    [InlineData("owasp.llm-top10", true)]
    [InlineData("tum.provenance.ai-suggested", false)]   // who wrote the rule, not AI attack coverage
    [InlineData("attack.reconnaissance", false)]
    public void Ai_Coverage_Tags_Exclude_Provenance(string tag, bool expected)
        => Assert.Equal(expected, Tum.Siem.Infrastructure.Operations.ComplianceFrameworksService.IsAiTag(tag));

    [Theory]
    [InlineData("1\n", true)]
    [InlineData("0\n", false)]
    [InlineData(null, null)]
    public void Linux_Fips_Mode_Is_Read_From_The_Kernel_Flag(string? flag, bool? expected)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;   // the kernel flag only exists on Linux; Windows reads the registry policy
        }

        Assert.Equal(expected, Tum.Siem.Infrastructure.Operations.CryptoPosture.OsFipsModeEnabled(_ => flag));
    }

    [Fact]
    public async Task CloudConnectors_Should_EncryptAccessTokenAtRest_And_MigrateLegacyPlaintext()
    {
        string dir = CreateTempDir("wave_c_connectors_crypto");
        try
        {
            var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir });
            const string secretToken = "ghp_super_secret_token_987654";

            using var handler = new StubConnectorHandler(req =>
            {
                Assert.Equal(secretToken, req.Headers.Authorization?.Parameter);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("[]", Encoding.UTF8, "application/json")
                };
            });
            using var client = new HttpClient(handler);

            var svc = new CloudConnectorsService(
                client,
                worm,
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<CloudConnectorsService>.Instance);

            svc.UpdateConnector("github-audit", new UpdateCloudConnectorRequest
            {
                Enabled = true,
                EndpointUrl = "https://api.github.com",
                TargetScope = "tum-sec",
                AccessToken = secretToken
            });

            string configPath = Path.Combine(dir, "cloud_connectors_config.json");
            string rawJson = File.ReadAllText(configPath, Encoding.UTF8);
            Assert.DoesNotContain(secretToken, rawJson, StringComparison.Ordinal);
            Assert.Contains("v1:", rawJson, StringComparison.Ordinal);

            // Reload from disk with a fresh service instance: token decrypts transparently
            var reloaded = new CloudConnectorsService(
                client,
                worm,
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<CloudConnectorsService>.Instance);
            var sync = await reloaded.SyncConnectorAsync("github-audit");
            Assert.True(sync.Success);

            // Legacy plaintext file is accepted on load and immediately re-encrypted on disk
            string legacyJson = """
                {
                  "github-audit": {
                    "connectorId": "github-audit",
                    "displayName": "GitHub Enterprise / Org Audit Log",
                    "category": "DevSecOps",
                    "description": "Legacy",
                    "enabled": true,
                    "endpointUrl": "https://api.github.com",
                    "targetScope": "tum-sec",
                    "accessToken": "ghp_super_secret_token_987654",
                    "status": "Configured"
                  }
                }
                """;
            File.WriteAllText(configPath, legacyJson, Encoding.UTF8);
            var migrated = new CloudConnectorsService(
                client,
                worm,
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<CloudConnectorsService>.Instance);
            var migratedSync = await migrated.SyncConnectorAsync("github-audit");
            Assert.True(migratedSync.Success);
            string upgradedJson = File.ReadAllText(configPath, Encoding.UTF8);
            Assert.DoesNotContain(secretToken, upgradedJson, StringComparison.Ordinal);
            Assert.Contains("v1:", upgradedJson, StringComparison.Ordinal);

            // Corrupted/tampered v1: ciphertext fails closed
            string tamperedJson = upgradedJson.Replace("\"v1:", "\"v1:AAAA", StringComparison.Ordinal);
            File.WriteAllText(configPath, tamperedJson, Encoding.UTF8);
            var tampered = new CloudConnectorsService(
                client,
                worm,
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<CloudConnectorsService>.Instance);
            var gh = tampered.GetConnectors().Single(c => c.ConnectorId == "github-audit");
            Assert.False(gh.HasAccessToken);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task CloudConnectors_NamedHttpClient_BlocksSsrfMetadataAndRedirects()
    {
        string dir = CreateTempDir("wave_c_connectors_ssrf");
        try
        {
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir
            }).Build();
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<IConfiguration>(configuration);
            services.AddSiemInfrastructure(configuration);
            await using var provider = services.BuildServiceProvider();

            var factory = provider.GetRequiredService<IHttpClientFactory>();
            using var client = factory.CreateClient(CloudConnectorsService.HttpClientName);

            // 1. Metadata IP blocked at connect time
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.GetAsync("http://169.254.169.254/latest/meta-data/"));

            // 2. HTTP redirects are NOT followed (AllowAutoRedirect = false)
            using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var acceptTask = Task.Run(async () =>
            {
                using var sock = await listener.AcceptTcpClientAsync();
                using var stream = sock.GetStream();
                byte[] buf = new byte[1024];
                _ = await stream.ReadAsync(buf);
                byte[] resp = Encoding.ASCII.GetBytes(
                    "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(resp);
            });

            var response = await client.GetAsync($"http://127.0.0.1:{port}/redirect");
            Assert.Equal(HttpStatusCode.Found, response.StatusCode);
            await acceptTask;
        }
        finally
        {
            CleanupDir(dir);
        }
    }
}
