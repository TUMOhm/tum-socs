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
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.DTOs.Responses;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Reproducible in-process live HTTP + loopback UDP socket proofs for operator-critical SIEM capabilities:
/// Endpoint Agent lifecycle, Log Decoder Pipeline, PII Redaction, Sigma &amp; Dynamic Risk Scoring,
/// Incident Case Management, OT Actuation Lock, Cross-Border Residency Guard, OAuth 2.0 PKCE / RS256 OIDC,
/// and Live NTP Time Sync. Every test exercises real Kestrel HTTP routing, JWT/RBAC middleware, and on-disk WORM storage.
/// </summary>
public sealed class LiveApiOperatorProofTests : IAsyncLifetime
{
    private readonly string _storageDir = Path.Combine(Path.GetTempPath(), "live_api_proofs_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient _adminClient = null!;
    private HttpClient _analystClient = null!;
    private HttpClient _anonClient = null!;
    private const string AdminPass = "LiveProofAdmin!2026";
    private const string AnalystPass = "LiveProofAnalyst!2026";

    private static string RepoPath(string relative)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string candidate = Path.Combine(dir.FullName, relative);
            if (Directory.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new DirectoryNotFoundException(relative);
    }

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_storageDir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:AppDatabase"] = "",
            ["Siem:Storage:ClickHouse:Endpoint"] = "",
            ["Siem:StorageDirectory"] = _storageDir,
            ["Siem:RulesDirectory"] = RepoPath("rules"),
            ["Auth:SigningKey"] = "live-api-proof-signing-key-32-bytes-minimum!!!!!",
            ["Auth:AdminPassword"] = AdminPass,
            ["Auth:AnalystPassword"] = AnalystPass,
            ["Siem:Ot:ProtectedCidrs:0"] = "10.50.0.0/16",
            ["Siem:Residency:HomeRegion"] = "TH",
            ["Siem:Residency:RollupSalt"] = "th-live-proof-salt-0123456789abcdef",
            ["Siem:Residency:DestinationRegions:api.openai.com"] = "US",
            ["Siem:CorsOrigins:0"] = "http://localhost:5173"
        });

        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(LogsController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        var baseUri = new Uri(_app.Urls.First());
        _anonClient = new HttpClient { BaseAddress = baseUri };
        _adminClient = await CreateAuthenticatedClientAsync(baseUri, "admin", AdminPass);
        _analystClient = await CreateAuthenticatedClientAsync(baseUri, "analyst", AnalystPass);
    }

    public async Task DisposeAsync()
    {
        _adminClient?.Dispose();
        _analystClient?.Dispose();
        _anonClient?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_storageDir, recursive: true); } catch { }
    }

    private static async Task<HttpClient> CreateAuthenticatedClientAsync(Uri baseUri, string username, string password)
    {
        var client = new HttpClient { BaseAddress = baseUri };
        var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
        resp.EnsureSuccessStatusCode();
        var login = await resp.Content.ReadFromJsonAsync<LoginResponse>();
        Assert.NotNull(login);
        Assert.False(string.IsNullOrWhiteSpace(login!.Token));
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.Token);
        return client;
    }

    [Fact]
    public async Task Endpoint_Agent_Enroll_Heartbeat_Fim_Ingest_And_Auth_FailClosed_Over_Live_Http()
    {
        // 1. Admin enrolls endpoint agent
        var enrollResp = await _adminClient!.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest
        {
            Hostname = "live-agent-host-01",
            OsPlatform = "Linux",
            AgentGroup = "production"
        });
        Assert.Equal(HttpStatusCode.Created, enrollResp.StatusCode);
        var enrolled = await enrollResp.Content.ReadFromJsonAsync<EnrollAgentResponse>();
        Assert.NotNull(enrolled);
        string agentId = enrolled!.Agent.AgentId;
        string token = enrolled.EnrollmentToken;
        Assert.False(string.IsNullOrWhiteSpace(token));

        // 2. Negative: missing or invalid X-Agent-Token fails closed with 401
        var noTokenHb = await _anonClient!.PostAsJsonAsync($"/api/agents/{agentId}/heartbeat", new AgentHeartbeatRequest { IpAddress = "10.0.0.10" });
        Assert.Equal(HttpStatusCode.Unauthorized, noTokenHb.StatusCode);

        using var badReq = new HttpRequestMessage(HttpMethod.Post, $"/api/agents/{agentId}/events")
        {
            Content = JsonContent.Create(new AgentEventBatchRequest { Events = [new AgentSubmittedEventDto { EventName = "FIM.MODIFIED", Message = "tamper" }] })
        };
        badReq.Headers.Add(AgentsController.AgentTokenHeaderName, "wrong-agent-token");
        var badEventsResp = await _anonClient.SendAsync(badReq);
        Assert.Equal(HttpStatusCode.Unauthorized, badEventsResp.StatusCode);

        // 3. Positive: authenticated heartbeat updates fleet status
        using var hbReq = new HttpRequestMessage(HttpMethod.Post, $"/api/agents/{agentId}/heartbeat")
        {
            Content = JsonContent.Create(new AgentHeartbeatRequest { IpAddress = "10.0.0.10", OsVersion = "Ubuntu 24.04", CpuUsagePercent = 12.5, MemoryUsagePercent = 41.0 })
        };
        hbReq.Headers.Add(AgentsController.AgentTokenHeaderName, token);
        var hbResp = await _anonClient.SendAsync(hbReq);
        Assert.Equal(HttpStatusCode.OK, hbResp.StatusCode);

        // 4. Positive: authenticated FIM event batch is sealed into the WORM ledger
        string marker = "fim-live-" + Guid.NewGuid().ToString("N")[..8];
        using var evtReq = new HttpRequestMessage(HttpMethod.Post, $"/api/agents/{agentId}/events")
        {
            Content = JsonContent.Create(new AgentEventBatchRequest
            {
                Events =
                [
                    new AgentSubmittedEventDto
                    {
                        EventId = marker,
                        EventName = "FIM.FILE.MODIFIED",
                        Severity = "High",
                        SourcePath = "/var/www/html/uploads/shell.php",
                        FileHashBefore = "aaaa",
                        FileHashAfter = "bbbb",
                        Message = $"FIM change detected {marker}"
                    }
                ]
            })
        };
        evtReq.Headers.Add(AgentsController.AgentTokenHeaderName, token);
        var evtResp = await _anonClient.SendAsync(evtReq);
        Assert.Equal(HttpStatusCode.OK, evtResp.StatusCode);
        var batch = await evtResp.Content.ReadFromJsonAsync<AgentEventBatchResponse>();
        Assert.NotNull(batch);
        Assert.Equal(1, batch!.IngestedCount);
        Assert.False(string.IsNullOrWhiteSpace(batch.Results[0].TamperProofHash));

        // 5. Fleet listing reflects the enrolled agent and cleanup succeeds
        var fleet = await _adminClient.GetFromJsonAsync<AgentFleetSummaryResponse>("/api/agents");
        Assert.Contains(fleet!.Agents, a => a.AgentId == agentId && a.Hostname == "live-agent-host-01");
        var delResp = await _adminClient.DeleteAsync($"/api/agents/{agentId}");
        Assert.Equal(HttpStatusCode.OK, delResp.StatusCode);
    }

    [Fact]
    public async Task Log_Decoder_Pipeline_Parses_Formats_And_Enforces_ReDoS_Length_Cap_Over_Live_Http()
    {
        var inventory = await _adminClient!.GetFromJsonAsync<DecoderInventoryResponse>("/api/decoders");
        Assert.NotNull(inventory);
        Assert.True(inventory!.TotalDecoders >= 5);

        // Nginx access log parsing
        var nginxResp = await _adminClient.PostAsJsonAsync("/api/decoders/parse", new ParseRawLogRequest
        {
            RawLog = "203.0.113.45 - - [10/Dec/2026:12:00:00 +0000] \"POST /api/login HTTP/1.1\" 401 128 \"-\" \"curl/8.5\""
        });
        Assert.Equal(HttpStatusCode.OK, nginxResp.StatusCode);
        var nginxParsed = await nginxResp.Content.ReadFromJsonAsync<ParseRawLogResponse>();
        Assert.Equal("203.0.113.45", nginxParsed!.ClientIp);
        Assert.Equal(401, nginxParsed.StatusCode);

        // Negative: empty payload rejected (400)
        var emptyResp = await _adminClient.PostAsJsonAsync("/api/decoders/parse", new ParseRawLogRequest { RawLog = "   " });
        Assert.Equal(HttpStatusCode.BadRequest, emptyResp.StatusCode);

        // Boundary: > 32 KB ReDoS cap rejected (400)
        var oversizedResp = await _adminClient.PostAsJsonAsync("/api/decoders/parse", new ParseRawLogRequest
        {
            RawLog = new string('A', inventory.MaxRawLogLength + 1)
        });
        Assert.Equal(HttpStatusCode.BadRequest, oversizedResp.StatusCode);
    }

    [Fact]
    public async Task Pii_Redaction_Masks_Secrets_Before_Disk_Worm_Write_And_Query_Output()
    {
        const string validThaiId = "1100500123451";      // passes Thai Modulo-11 checksum
        const string invalidThaiId = "1100500123459";    // fails checksum: should not be falsely redacted as Thai ID
        const string email = "officer.somchai@example.org";
        string marker = "pii-live-" + Guid.NewGuid().ToString("N")[..8];

        var ingestResp = await _adminClient!.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry
        {
            EventName = "AUDIT.PII.CHECK",
            Category = LogCategory.AuditTrail,
            ClientIp = "198.51.100.21",
            PayloadSanitized = $"marker={marker} citizen={validThaiId} email={email} ref={invalidThaiId}"
        });
        Assert.Equal(HttpStatusCode.OK, ingestResp.StatusCode);
        var result = await ingestResp.Content.ReadFromJsonAsync<IngestLogResponse>();
        Assert.NotNull(result);
        Assert.True(result!.PiiRedacted >= 2, $"Expected >= 2 PII redactions, got {result.PiiRedacted}");

        // Verify physical on-disk WORM JSONL files contain marker, NOT raw Thai ID or email
        string ledgerText = string.Concat(Directory.GetFiles(_storageDir, "*.jsonl", SearchOption.AllDirectories).Select(f =>
        {
            using var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return new StreamReader(fs).ReadToEnd();
        }));
        Assert.Contains(marker, ledgerText, StringComparison.Ordinal);
        Assert.DoesNotContain(validThaiId, ledgerText, StringComparison.Ordinal);
        Assert.DoesNotContain(email, ledgerText, StringComparison.Ordinal);

        // Verify /api/logs/query never returns raw PII
        var query = await _adminClient.GetFromJsonAsync<EventQueryResult>($"/api/logs/query?query={Uri.EscapeDataString("\"" + marker + "\"")}");
        Assert.NotNull(query);
        var matched = Assert.Single(query!.Items, i => i.LogId == result.LogId);
        Assert.DoesNotContain(validThaiId, matched.PayloadSanitized, StringComparison.Ordinal);
        Assert.DoesNotContain(email, matched.PayloadSanitized, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sigma_Rule_Engine_And_Dynamic_Risk_Scoring_Evaluate_Live_Ingest_And_Sandbox()
    {
        var rulesSummary = await _adminClient!.GetFromJsonAsync<SigmaRulesCountResponse>("/api/sigma/rules");
        Assert.NotNull(rulesSummary);
        Assert.True(rulesSummary!.ActiveRuleCount >= 35, $"Expected built-in Sigma rules loaded, got {rulesSummary.ActiveRuleCount}");

        // Attack payload triggers built-in Sigma rule and elevated risk score
        var attackResp = await _adminClient.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry
        {
            EventName = "HTTP.EXPLOIT.SQLI",
            Category = LogCategory.SecurityThreat,
            ClientIp = "185.220.101.7",
            HttpMethod = "POST",
            RequestPath = "/api/v1/login",
            PayloadSanitized = "user=admin UNION SELECT username,password FROM users--"
        });
        Assert.Equal(HttpStatusCode.OK, attackResp.StatusCode);
        var attack = await attackResp.Content.ReadFromJsonAsync<IngestLogResponse>();
        Assert.True(attack!.SigmaMatchesCount >= 1);
        Assert.True(attack.RiskScore >= 50.0, $"Expected elevated risk score, got {attack.RiskScore}");

        // Benign payload produces 0 Sigma matches and low risk score
        var benignResp = await _adminClient.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry
        {
            EventName = "HTTP.HEALTH",
            Category = LogCategory.AuditTrail,
            ClientIp = "10.0.0.5",
            HttpMethod = "GET",
            RequestPath = "/health",
            PayloadSanitized = "routine health probe ok"
        });
        Assert.Equal(HttpStatusCode.OK, benignResp.StatusCode);
        var benign = await benignResp.Content.ReadFromJsonAsync<IngestLogResponse>();
        Assert.Equal(0, benign!.SigmaMatchesCount);
        Assert.True(benign.RiskScore < attack.RiskScore);

        // Sandbox test evaluates without persisting to WORM ledger
        var sandboxResp = await _adminClient!.PostAsJsonAsync("/api/sigma/rules/test", new TestSigmaRulesRequest
        {
            EventName = "HTTP.SANDBOX",
            ClientIp = "198.51.100.99",
            RawLog = "SELECT * FROM accounts UNION SELECT null,version()--"
        });
        Assert.Equal(HttpStatusCode.OK, sandboxResp.StatusCode);
        var sandbox = await sandboxResp.Content.ReadFromJsonAsync<TestSigmaRulesResponse>();
        Assert.True(sandbox!.Matches.Count >= 1);
    }

    [Fact]
    public async Task Incident_Case_Management_Full_Lifecycle_And_Rbac_Boundaries_Over_Live_Http()
    {
        // Create
        var createResp = await _adminClient!.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest
        {
            Title = "Live API Proof Incident",
            Severity = "High",
            Description = "Suspicious credential access observed",
            SourceIp = "198.51.100.77",
            MitreTechniques = ["T1003.001"]
        });
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
        var created = await createResp.Content.ReadFromJsonAsync<SecurityIncidentDto>();
        Assert.Equal("open", created!.Status);

        // Transition open -> investigating -> resolved (with reason code) -> investigating (reopen) -> false_positive (with reason code)
        var transitions = new (string Status, string? ReasonCode)[]
        {
            ("investigating", null),
            ("resolved", "remediated"),
            ("investigating", null),
            ("false_positive", "false_positive_rule")
        };
        foreach (var (nextStatus, reasonCode) in transitions)
        {
            var patchResp = await _adminClient!.PatchAsJsonAsync($"/api/incidents/{created.IncidentId}", new UpdateIncidentRequest
            {
                Status = nextStatus,
                AssignedTo = "soc-lead",
                ResolutionReasonCode = reasonCode,
                AppendNote = $"Transitioned to {nextStatus}"
            });
            Assert.Equal(HttpStatusCode.OK, patchResp.StatusCode);
            var updated = await patchResp.Content.ReadFromJsonAsync<SecurityIncidentDto>();
            Assert.Equal(nextStatus, updated!.Status);
        }

        // Negative: invalid status filter rejected with 400
        var badFilter = await _adminClient.GetAsync("/api/incidents?status=nonexistent_state");
        Assert.Equal(HttpStatusCode.BadRequest, badFilter.StatusCode);

        // Negative: analyst cannot delete incident (403 fail closed)
        var forbiddenDelete = await _analystClient!.DeleteAsync($"/api/incidents/{created.IncidentId}");
        Assert.Equal(HttpStatusCode.Forbidden, forbiddenDelete.StatusCode);

        // Admin deletes incident
        var okDelete = await _adminClient.DeleteAsync($"/api/incidents/{created.IncidentId}");
        Assert.Equal(HttpStatusCode.OK, okDelete.StatusCode);
    }

    [Fact]
    public async Task Ot_Actuation_Lock_Blocks_Approval_Of_Ot_Targets_Over_Live_Http()
    {
        var containment = _app!.Services.GetRequiredService<IContainmentApprovalService>();
        var analysis = await containment.RegisterAsync(new AiThreatAnalysisResponse
        {
            PromptSha256 = "live-ot-lock-hash",
            ContainmentProposals =
            [
                new ContainmentProposalDto { Action = ContainmentActionKinds.IsolateHost, Target = "10.50.3.7", Reason = "OT PLC in protected CIDR" },
                new ContainmentProposalDto { Action = ContainmentActionKinds.BlockIndicator, Target = "198.51.100.44", Reason = "External IT scanner" }
            ]
        }, "analyst");

        var otProposal = Assert.Single(analysis.ContainmentProposals, p => p.Target == "10.50.3.7");
        var itProposal = Assert.Single(analysis.ContainmentProposals, p => p.Target == "198.51.100.44");
        Assert.Equal(ContainmentStatuses.OtSafetyLocked, otProposal.Status);
        Assert.Equal(ContainmentStatuses.Pending, itProposal.Status);

        // Over real HTTP: listing shows OT safety lock, approving OT target fails closed (409 Conflict)
        var listed = await _adminClient!.GetFromJsonAsync<List<ContainmentProposalDto>>("/api/containment/proposals");
        Assert.Contains(listed!, p => p.Id == otProposal.Id && p.Status == ContainmentStatuses.OtSafetyLocked);

        var otApprove = await _adminClient!.PostAsJsonAsync(
            $"/api/containment/proposals/{otProposal.Id}/approve",
            new ContainmentDecisionRequest { Justification = "Attempting to override OT lock should fail closed" });
        Assert.Equal(HttpStatusCode.Conflict, otApprove.StatusCode);

        // Boundary: empty justification on IT target fails closed (400 Bad Request)
        var noReason = await _adminClient!.PostAsJsonAsync(
            $"/api/containment/proposals/{itProposal.Id}/reject",
            new ContainmentDecisionRequest { Justification = "" });
        Assert.Equal(HttpStatusCode.BadRequest, noReason.StatusCode);

        // Valid rejection of IT target succeeds (200 OK)
        var itReject = await _adminClient!.PostAsJsonAsync(
            $"/api/containment/proposals/{itProposal.Id}/reject",
            new ContainmentDecisionRequest { Justification = "False positive scanner verified by SOC lead" });
        Assert.Equal(HttpStatusCode.OK, itReject.StatusCode);
    }

    [Fact]
    public async Task Cross_Border_Residency_Check_Rollup_Pushdown_And_BreakGlass_Over_Live_Http()
    {
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var now = DateTimeOffset.UtcNow;
        for (int i = 0; i < 6; i++)
        {
            await storage.AppendEntryAsync(new TumLogEntry
            {
                EventName = "AUTH.RESIDENCY.TEST",
                Severity = "High",
                Category = LogCategory.SecurityThreat,
                UserId = "residency-alice",
                ClientIp = "203.0.113.55",
                PayloadSanitized = "residency test auth event",
                TimestampUtc = now.AddMinutes(-10 + i)
            });
        }

        await storage.AppendEntryAsync(new TumLogEntry
        {
            EventName = "AUTH.RESIDENCY.TEST",
            Severity = "Critical",
            Category = LogCategory.SecurityThreat,
            UserId = "residency-rare",
            ClientIp = "198.51.100.66",
            PayloadSanitized = "single rare critical event",
            TimestampUtc = now.AddMinutes(-1)
        });

        // 1. Pre-flight destination check
        var check = await _adminClient!.GetFromJsonAsync<ResidencyCheckResponse>("/api/residency/check");
        Assert.Equal("TH", check!.HomeRegion);

        // 2. Anonymized rollup contains no raw identities
        var rollupResp = await _adminClient!.GetAsync("/api/residency/rollup?days=7");
        Assert.Equal(HttpStatusCode.OK, rollupResp.StatusCode);
        string rollupJson = await rollupResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("residency-alice", rollupJson, StringComparison.Ordinal);
        Assert.DoesNotContain("203.0.113.55", rollupJson, StringComparison.Ordinal);

        // 3. Pushdown withholds small bucket (< 5 events)
        var pushdown = await _adminClient!.GetFromJsonAsync<ResidencyPushdownResponse>("/api/residency/pushdown?query=event:AUTH.RESIDENCY.TEST&days=1");
        Assert.NotNull(pushdown);
        Assert.Equal(7, pushdown!.Total);
        Assert.Equal(6, pushdown.BySeverity["High"]);
        Assert.False(pushdown.BySeverity.ContainsKey("Critical"));
        Assert.Contains("severity:Critical", pushdown.Suppressed);

        // 4. Break-glass rejects short justification (< 20 chars) with 400
        var shortBg = await _adminClient!.PostAsJsonAsync("/api/residency/break-glass", new ResidencyBreakGlassRequest
        {
            Query = "user:residency-rare",
            Justification = "too short"
        });
        Assert.Equal(HttpStatusCode.BadRequest, shortBg.StatusCode);

        // 5. Valid break-glass returns raw event and writes WORM audit record
        var validBg = await _adminClient!.PostAsJsonAsync("/api/residency/break-glass", new ResidencyBreakGlassRequest
        {
            Query = "user:residency-rare",
            Justification = "Regulator forensic inspection ticket approved by compliance lead"
        });
        Assert.Equal(HttpStatusCode.OK, validBg.StatusCode);
        var bgResult = await validBg.Content.ReadFromJsonAsync<ResidencyBreakGlassResponse>();
        Assert.Equal(1, bgResult!.Returned);
        Assert.False(string.IsNullOrWhiteSpace(bgResult.AuditLogId));
        Assert.Contains(storage.ReadSealedEntries(), e => e.LogId == bgResult.AuditLogId);
    }

    [Fact]
    public async Task OAuth2_Pkce_S256_Rs256_Jwks_And_UserInfo_Over_Live_Http()
    {
        // 1. OIDC Discovery + RS256 JWKS
        var discovery = await _anonClient!.GetFromJsonAsync<OidcDiscoveryDocument>("/.well-known/openid-configuration");
        Assert.NotNull(discovery);
        Assert.Contains("S256", discovery!.CodeChallengeMethodsSupported);

        var jwks = await _anonClient!.GetFromJsonAsync<JsonWebKeySetDocument>("/.well-known/jwks.json");
        Assert.NotNull(jwks);
        var rsaKey = Assert.Single(jwks!.Keys);
        Assert.Equal("RS256", rsaKey.Alg);

        // 2. PKCE S256 Authorization Code flow
        string verifier = "live-pkce-verifier-with-sufficient-entropy-0123456789abcdef";
        string challenge = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

        var authResp = await _anonClient!.PostAsJsonAsync("/oauth2/authorize", new OAuth2AuthorizeRequest
        {
            ClientId = Tum.Siem.Infrastructure.Identity.OidcProviderService.DefaultClientId,
            RedirectUri = "http://localhost:5173/auth/callback",
            ResponseType = "code",
            Scope = "openid profile roles",
            CodeChallenge = challenge,
            CodeChallengeMethod = "S256",
            State = "state-live-1",
            Username = "admin",
            Password = AdminPass
        });
        Assert.Equal(HttpStatusCode.OK, authResp.StatusCode);
        var authorized = await authResp.Content.ReadFromJsonAsync<OAuth2AuthorizeResponse>();
        Assert.False(string.IsNullOrWhiteSpace(authorized!.Code));

        // 3. Negative: wrong code_verifier fails closed with 400
        var badTokenResp = await _anonClient.PostAsJsonAsync("/oauth2/token", new OAuth2TokenRequest
        {
            GrantType = "authorization_code",
            ClientId = Tum.Siem.Infrastructure.Identity.OidcProviderService.DefaultClientId,
            RedirectUri = "http://localhost:5173/auth/callback",
            Code = authorized.Code,
            CodeVerifier = "wrong-verifier-0123456789abcdef0123456789abcdef"
        });
        Assert.Equal(HttpStatusCode.BadRequest, badTokenResp.StatusCode);

        // 4. Positive: issue fresh code, exchange with matching verifier, call /oauth2/userinfo
        var authResp2 = await _anonClient.PostAsJsonAsync("/oauth2/authorize", new OAuth2AuthorizeRequest
        {
            ClientId = Tum.Siem.Infrastructure.Identity.OidcProviderService.DefaultClientId,
            RedirectUri = "http://localhost:5173/auth/callback",
            ResponseType = "code",
            Scope = "openid profile roles",
            CodeChallenge = challenge,
            CodeChallengeMethod = "S256",
            State = "state-live-2",
            Username = "admin",
            Password = AdminPass
        });
        var authorized2 = await authResp2.Content.ReadFromJsonAsync<OAuth2AuthorizeResponse>();

        var tokenResp = await _anonClient.PostAsJsonAsync("/oauth2/token", new OAuth2TokenRequest
        {
            GrantType = "authorization_code",
            ClientId = Tum.Siem.Infrastructure.Identity.OidcProviderService.DefaultClientId,
            RedirectUri = "http://localhost:5173/auth/callback",
            Code = authorized2!.Code,
            CodeVerifier = verifier
        });
        Assert.Equal(HttpStatusCode.OK, tokenResp.StatusCode);
        var tokens = await tokenResp.Content.ReadFromJsonAsync<OAuth2TokenResponse>();
        Assert.False(string.IsNullOrWhiteSpace(tokens!.AccessToken));
        Assert.False(string.IsNullOrWhiteSpace(tokens.IdToken));

        using var userInfoReq = new HttpRequestMessage(HttpMethod.Get, "/oauth2/userinfo");
        userInfoReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.AccessToken);
        var userInfoResp = await _anonClient.SendAsync(userInfoReq);
        Assert.Equal(HttpStatusCode.OK, userInfoResp.StatusCode);
        var userInfo = await userInfoResp.Content.ReadFromJsonAsync<OidcUserInfoResponse>();
        Assert.Equal("admin", userInfo!.PreferredUsername);
    }

    [Fact]
    public async Task Live_Udp_Sntp_Server_Feeds_Api_Status_Synchronized_And_Drift_States()
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        var ntp = new NtpTimeSyncService("127.0.0.1", port, maxDrift: TimeSpan.FromSeconds(1), timeout: TimeSpan.FromSeconds(3));

        string dir = Path.Combine(Path.GetTempPath(), "ntp_status_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        WebApplication? ntpApp = null;
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:AppDatabase"] = "",
                ["Siem:Storage:ClickHouse:Endpoint"] = "",
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_ntp",
                ["Auth:SigningKey"] = "ntp-live-proof-signing-key-32-bytes-minimum!!!!!",
                ["Auth:AdminPassword"] = AdminPass
            });
            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.RemoveAll<ITimeSyncStatus>();
            builder.Services.AddSingleton<ITimeSyncStatus>(ntp);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(StatusController).Assembly);
            ntpApp = builder.Build();
            ntpApp.UseSiemPipeline();
            await ntpApp.StartAsync();

            using var client = new HttpClient { BaseAddress = new Uri(ntpApp.Urls.First()) };

            // 1. In-tolerance stratum-1 UDP reply -> /api/status reports synchronized
            var serveOk = ServeOneSntpReplyAsync(udp, TimeSpan.Zero, stratum: 1);
            var okSnap = await ntp.CheckOnceAsync();
            await serveOk;
            Assert.True(okSnap.Synchronized, okSnap.Error);

            var statusOk = await client.GetFromJsonAsync<SystemStatusResponse>("/api/status");
            Assert.Equal("127.0.0.1", statusOk!.NtpSynchronizedWith);
            Assert.Equal(1, statusOk.NtpStratum);
            Assert.True(statusOk.ChainIntact);

            // 2. Excess drift (+5s) -> /api/status clears NtpSynchronizedWith and reports error
            var serveDrift = ServeOneSntpReplyAsync(udp, TimeSpan.FromSeconds(5), stratum: 1);
            var driftSnap = await ntp.CheckOnceAsync();
            await serveDrift;
            Assert.False(driftSnap.Synchronized);

            var statusDrift = await client.GetFromJsonAsync<SystemStatusResponse>("/api/status");
            Assert.Null(statusDrift!.NtpSynchronizedWith);
            Assert.False(string.IsNullOrWhiteSpace(statusDrift.NtpError));
        }
        finally
        {
            if (ntpApp != null)
            {
                await ntpApp.StopAsync();
                await ntpApp.DisposeAsync();
            }

            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    private static Task ServeOneSntpReplyAsync(UdpClient server, TimeSpan offset, byte stratum) => Task.Run(async () =>
    {
        var req = await server.ReceiveAsync();
        var reply = new byte[48];
        reply[0] = (byte)(0x20 | 4); // VN=4, Mode=4 (Server)
        reply[1] = stratum;
        Array.Copy(req.Buffer, 40, reply, 24, 8);
        var serverNow = DateTimeOffset.UtcNow + offset;
        NtpTimeSyncService.WriteTimestamp(reply.AsSpan(32), serverNow);
        NtpTimeSyncService.WriteTimestamp(reply.AsSpan(40), serverNow);
        await server.SendAsync(reply, reply.Length, req.RemoteEndPoint);
    });
}
