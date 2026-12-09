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
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Store per tenant: each tenant's WORM ledger is its own chain, and tenant admins stay in their tenant.</summary>
public sealed class TenantIsolationTests : IAsyncLifetime
{
    private static readonly string[] LogsReadPermission = ["logs:read"];
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "tenancy_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private readonly List<HttpClient> _clients = new();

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

    private async Task<HttpClient> StartAsync(bool tenancyEnabled, string? rulesDirectory = null, string? clickHouseEndpoint = null, string? postgres = null)
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = rulesDirectory ?? "nonexistent_rules_tenancy",
            ["Siem:Tenancy:Enabled"] = tenancyEnabled ? "true" : "false",
            ["Auth:SigningKey"] = "tenancy-test-signing-key-32-bytes-minimum!!!!!!",
            ["Auth:AdminPassword"] = "TenancyAdmin!2026",
            ["Siem:Storage:ClickHouse:Endpoint"] = clickHouseEndpoint,
            ["ConnectionStrings:AppDatabase"] = postgres
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(UsersController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();
        return await LoginAsync("admin", "TenancyAdmin!2026");
    }

    private async Task<HttpClient> LoginAsync(string username, string password)
    {
        var client = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
        _clients.Add(client);
        var response = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
        response.EnsureSuccessStatusCode();
        var login = (await response.Content.ReadFromJsonAsync<LoginResponse>())!;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.Token);
        return client;
    }

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        _clients.ForEach(c => c.Dispose());
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    private static Task<HttpResponseMessage> CreateUser(HttpClient client, string username, string? tenantId, string role = AdminUserRoles.Administrator)
        => client.PostAsJsonAsync("/api/users", new CreateUserRequest { Username = username, Password = "TenantUser!2026", Role = role, TenantId = tenantId });

    private static async Task<List<TumLogEntry>> Live(HttpClient client)
        => (await client.GetFromJsonAsync<List<TumLogEntry>>("/api/logs/live?limit=200"))!;

    [Fact]
    public async Task Each_Tenant_Reads_And_Writes_Only_Its_Own_Ledger()
    {
        var platform = await StartAsync(tenancyEnabled: true);
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, "acme.admin", "acme")).StatusCode);
        var acme = await LoginAsync("acme.admin", "TenantUser!2026");

        (await acme.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry { EventName = "ACME.ONLY", PayloadSanitized = "acme secret" })).EnsureSuccessStatusCode();
        (await platform.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry { EventName = "PLATFORM.ONLY", PayloadSanitized = "platform" })).EnsureSuccessStatusCode();

        var acmeView = await Live(acme);
        var platformView = await Live(platform);
        Assert.Contains(acmeView, e => e.EventName == "ACME.ONLY");
        Assert.DoesNotContain(acmeView, e => e.EventName == "PLATFORM.ONLY");
        Assert.Contains(platformView, e => e.EventName == "PLATFORM.ONLY");
        Assert.DoesNotContain(platformView, e => e.EventName == "ACME.ONLY");

        // Separate stores on disk: the tenant's chain lives under tenants/acme/, never in the default ledger files.
        string acmeDir = Path.Combine(_dir, "tenants", "acme");
        Assert.Contains(Directory.GetFiles(acmeDir, "tumlog_*.jsonl"), f => File.ReadAllText(f).Contains("ACME.ONLY", StringComparison.Ordinal));
        Assert.DoesNotContain(Directory.GetFiles(_dir, "tumlog_*.jsonl"), f => File.ReadAllText(f).Contains("ACME.ONLY", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_Tenant_Admin_Stays_Inside_Its_Tenant()
    {
        var platform = await StartAsync(tenancyEnabled: true);
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, "acme.admin", "acme")).StatusCode);
        var acme = await LoginAsync("acme.admin", "TenantUser!2026");

        var created = await CreateUser(acme, "acme.analyst", tenantId: null, AdminUserRoles.SocAnalyst);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Equal("acme", (await created.Content.ReadFromJsonAsync<ManagedUserDto>())!.TenantId);   // defaults to the actor's tenant

        Assert.Equal(HttpStatusCode.BadRequest, (await CreateUser(acme, "sneaky.admin", TenantIds.Default)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await acme.PutAsJsonAsync("/api/users/admin", new UpdateUserRequest { FullName = "pwned" })).StatusCode);

        var visible = (await acme.GetFromJsonAsync<List<ManagedUserDto>>("/api/users"))!;
        Assert.All(visible, u => Assert.Equal("acme", u.TenantId));
        Assert.Equal(HttpStatusCode.Forbidden,
            (await acme.PostAsJsonAsync("/api/users/groups", new { groupId = "acme-group", name = "x", permissions = LogsReadPermission })).StatusCode);
    }

    [Theory]
    [InlineData("../escape")]
    [InlineData("UPPER_case")]
    public async Task Invalid_Tenant_Ids_Are_Rejected(string tenantId)
    {
        var platform = await StartAsync(tenancyEnabled: true);
        Assert.Equal(HttpStatusCode.BadRequest, (await CreateUser(platform, "bad.tenant", tenantId)).StatusCode);
    }

    [Fact]
    public async Task With_Tenancy_Off_Only_The_Default_Tenant_Exists()
    {
        var platform = await StartAsync(tenancyEnabled: false);
        var response = await CreateUser(platform, "acme.admin", "acme");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("Siem:Tenancy:Enabled", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, "plain.user", tenantId: null, AdminUserRoles.SocAnalyst)).StatusCode);
    }

    [Fact]
    public async Task Dashboard_Summary_And_Attack_Graph_Never_Show_Another_Tenants_Threats()
    {
        await StartAsync(tenancyEnabled: true);
        var analytics = _app!.Services.GetRequiredService<IThreatAnalyticsEngine>();
        var acmeThreat = new TumLogEntry
        {
            EventName = "ACME.ATTACK",
            Category = LogCategory.SecurityThreat,
            ClientIp = "198.51.100.77",
            RequestPath = "/acme/secret-admin",
            PayloadSanitized = "x"
        };
        using (Tum.Siem.Domain.Entities.Identity.TenantScope.Use("acme"))
        {
            analytics.RecordEvent(acmeThreat);
            Assert.True(analytics.GetDashboardSummary().TopAttackerIps.ContainsKey("198.51.100.77")); // acme sees its own
        }

        using (Tum.Siem.Domain.Entities.Identity.TenantScope.Use("globex"))
        {
            var summary = analytics.GetDashboardSummary();
            Assert.Equal(0, summary.TotalEventsIngested);
            Assert.DoesNotContain("198.51.100.77", summary.TopAttackerIps.Keys);
            Assert.DoesNotContain("/acme/secret-admin", summary.TopAttackedEndpoints.Keys);
            Assert.DoesNotContain(analytics.GetAttackGraph().Nodes, n => n.Label.Contains("198.51.100.77", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task With_Tenancy_Off_A_Tenant_Scope_Still_Writes_To_The_Default_Ledger()
    {
        await StartAsync(tenancyEnabled: false);
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        using (Tum.Siem.Domain.Entities.Identity.TenantScope.Use("acme"))   // e.g. a syslog sender in a TenantSources range
        {
            await storage.AppendEntryAsync(new TumLogEntry { EventName = "MAPPED.SENDER", PayloadSanitized = "x" });
        }

        Assert.False(Directory.Exists(Path.Combine(_dir, "tenants", "acme")));
        Assert.Contains(await storage.GetRecentEntriesAsync(50), e => e.EventName == "MAPPED.SENDER");
    }

    [Fact]
    public async Task Tenant_Accounts_Cannot_Sign_In_Or_Use_Old_Tokens_Once_Tenancy_Is_Off()
    {
        var platform = await StartAsync(tenancyEnabled: true);
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, "acme.admin", "acme")).StatusCode);
        var acme = await LoginAsync("acme.admin", "TenantUser!2026");
        var oldToken = acme.DefaultRequestHeaders.Authorization;
        string rs256 = LocalRs256AccessToken("acme.admin", "TenantUser!2026");
        await _app!.StopAsync();
        await _app.DisposeAsync();

        await StartAsync(tenancyEnabled: false);   // same storage directory and signing key
        using var anonymous = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var login = await anonymous.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "acme.admin", Password = "TenantUser!2026" });
        Assert.False(login.IsSuccessStatusCode);

        anonymous.DefaultRequestHeaders.Authorization = oldToken;
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/logs/live?limit=5")).StatusCode);

        // The RS256 access token is still validly signed after the restart; the account's tenant is what rejects it.
        Assert.NotNull(_app.Services.GetRequiredService<IOidcProviderService>().ValidateAccessToken(rs256));
        anonymous.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", rs256);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/logs/live?limit=5")).StatusCode);
    }

    private string LocalRs256AccessToken(string username, string password)
    {
        const string issuer = "http://siem.tum.local", redirect = "http://localhost:5173/auth/callback";
        var oidc = _app!.Services.GetRequiredService<IOidcProviderService>();
        string verifier = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        string challenge = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(verifier)));
        var auth = oidc.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
        {
            ClientId = "tum-siem-web", RedirectUri = redirect, ResponseType = "code",
            CodeChallenge = challenge, CodeChallengeMethod = "S256", Username = username, Password = password
        }, issuer);
        Assert.True(auth.Succeeded);
        var tokens = oidc.ExchangeToken(new OAuth2TokenRequest
        {
            GrantType = "authorization_code", Code = auth.Value!.Code, ClientId = "tum-siem-web", RedirectUri = redirect, CodeVerifier = verifier
        }, issuer);
        Assert.True(tokens.Succeeded);
        return tokens.Value!.AccessToken;
    }

    [Fact]
    public async Task The_Routed_Ledger_Streams_The_Whole_Tenant_Chain_And_Retries_A_Failed_Open()
    {
        Directory.CreateDirectory(_dir);
        var options = new TumLogOptions { StorageDirectory = _dir, RecentEntryCacheSize = 2 };
        var tenant = new FixedTenant("acme");
        var ledger = new Tum.Siem.Infrastructure.Tenancy.TenantRoutedLedger(new TamperProofLogChain(options), options, tenant);

        // A file where the tenant directory should be: opening the chain fails...
        Directory.CreateDirectory(Path.Combine(_dir, "tenants"));
        string blocker = Path.Combine(_dir, "tenants", "acme");
        File.WriteAllText(blocker, "not a directory");
        Assert.ThrowsAny<Exception>(() => ledger.Current);

        // ...and works once storage is fixed, without a restart.
        File.Delete(blocker);
        for (int i = 0; i < 5; i++)
        {
            await ledger.AppendEntryAsync(new TumLogEntry { EventName = $"E{i}", PayloadSanitized = "x" });
        }

        Assert.Equal(5, ledger.ReadSealedEntries().Count());   // more than RecentEntryCacheSize: the full chain
    }

    private sealed class FixedTenant(string id) : Tum.Siem.Application.Ports.Identity.ITenantContext
    {
        public string TenantId => id;
    }

    [Fact]
    public async Task An_Agent_Writes_To_The_Tenant_That_Enrolled_It_And_Fleets_Are_Scoped()
    {
        var platform = await StartAsync(tenancyEnabled: true);
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, "acme.admin", "acme")).StatusCode);
        var acme = await LoginAsync("acme.admin", "TenantUser!2026");

        var acmeAgent = (await (await acme.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest { Hostname = "acme-web-01" })).Content.ReadFromJsonAsync<EnrollAgentResponse>())!;
        var platformAgent = (await (await platform.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest { Hostname = "core-01" })).Content.ReadFromJsonAsync<EnrollAgentResponse>())!;
        Assert.Equal("acme", acmeAgent.Agent.TenantId);

        // The agent's request is anonymous (X-Agent-Token only), yet its events land in acme's ledger.
        using var agentClient = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
        using var request = new HttpRequestMessage(HttpMethod.Post, $"/api/agents/{acmeAgent.Agent.AgentId}/events")
        {
            Content = JsonContent.Create(new AgentEventBatchRequest { Events = [new AgentSubmittedEventDto { EventName = "FIM.ACME", Message = "changed" }] })
        };
        request.Headers.Add(AgentsController.AgentTokenHeaderName, acmeAgent.EnrollmentToken);
        (await agentClient.SendAsync(request)).EnsureSuccessStatusCode();

        Assert.Contains(await Live(acme), e => e.EventName == "FIM.ACME");
        Assert.DoesNotContain(await Live(platform), e => e.EventName == "FIM.ACME");

        var acmeFleet = (await acme.GetFromJsonAsync<AgentFleetSummaryResponse>("/api/agents"))!;
        Assert.Equal([acmeAgent.Agent.AgentId], acmeFleet.Agents.Select(a => a.AgentId).ToArray());
        Assert.Equal(2, (await platform.GetFromJsonAsync<AgentFleetSummaryResponse>("/api/agents"))!.TotalAgents);
        Assert.Equal(HttpStatusCode.NotFound, (await acme.DeleteAsync($"/api/agents/{platformAgent.Agent.AgentId}")).StatusCode);
    }

    [Fact]
    public async Task Agent_Inventory_And_Fim_Uploads_Stay_In_The_Agents_Tenant()
    {
        var platform = await StartAsync(tenancyEnabled: true);
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, "acme.admin", "acme")).StatusCode);
        var acme = await LoginAsync("acme.admin", "TenantUser!2026");
        var acmeAgent = (await (await acme.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest { Hostname = "acme-gpu-01" })).Content.ReadFromJsonAsync<EnrollAgentResponse>())!;
        var platformAgent = (await (await platform.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest { Hostname = "core-02" })).Content.ReadFromJsonAsync<EnrollAgentResponse>())!;

        async Task Upload(EnrollAgentResponse agent, string path, object body)
        {
            using var client = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
            using var request = new HttpRequestMessage(HttpMethod.Post, $"/api/agents/{agent.Agent.AgentId}/{path}") { Content = JsonContent.Create(body) };
            request.Headers.Add(AgentsController.AgentTokenHeaderName, agent.EnrollmentToken);
            (await client.SendAsync(request)).EnsureSuccessStatusCode();
        }

        // An Ollama bound to every interface: an exposed AI runtime finding, sealed as telemetry and alerted.
        await Upload(acmeAgent, "inventory", new AgentInventoryReportRequest
        {
            Hostname = "acme-gpu-01",
            ListeningPorts = [new InventoryPortDto { Protocol = "TCP", LocalAddress = "0.0.0.0", LocalPort = 11434 }]
        });
        await Upload(acmeAgent, "fim-snapshot", new AgentFimSnapshotRequest { MonitoredPaths = ["/etc/acme"], TotalIndexedFiles = 0, Files = [] });
        await Upload(platformAgent, "inventory", new AgentInventoryReportRequest { Hostname = "core-02" });

        // The finding's event lands in acme's ledger, not the platform's.
        Assert.Contains(await Live(acme), e => e.EventName == "AI.SHADOW_IT.EXPOSED");
        Assert.DoesNotContain(await Live(platform), e => e.EventName == "AI.SHADOW_IT.EXPOSED");

        // Each tenant reads only its own agents' inventory, FIM snapshot and AI-runtime findings.
        Assert.Equal(HttpStatusCode.OK, (await acme.GetAsync($"/api/agents/{acmeAgent.Agent.AgentId}/inventory")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await acme.GetAsync($"/api/agents/{acmeAgent.Agent.AgentId}/fim-inventory")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await platform.GetAsync($"/api/agents/{acmeAgent.Agent.AgentId}/inventory")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await platform.GetAsync($"/api/agents/{acmeAgent.Agent.AgentId}/fim-inventory")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await acme.GetAsync($"/api/agents/{platformAgent.Agent.AgentId}/inventory")).StatusCode);
        Assert.Contains("acme-gpu-01", await acme.GetStringAsync("/api/agents/ai-runtimes"), StringComparison.Ordinal);
        Assert.DoesNotContain("acme-gpu-01", await platform.GetStringAsync("/api/agents/ai-runtimes"), StringComparison.Ordinal);

        // On disk the acme data sits in its own tenant directory.
        Assert.Contains(Directory.GetFiles(Path.Combine(_dir, "tenants", "acme")), f => File.ReadAllText(f).Contains("acme-gpu-01", StringComparison.Ordinal));
        foreach (string store in new[] { "endpoint_inventory_store.json", "agent_fim_snapshots.json" })   // the agent registry itself is shared by design
        {
            string platformStore = Path.Combine(_dir, store);
            Assert.False(File.Exists(platformStore) && File.ReadAllText(platformStore).Contains(acmeAgent.Agent.AgentId, StringComparison.Ordinal), store);
            Assert.Contains(acmeAgent.Agent.AgentId, File.ReadAllText(Path.Combine(_dir, "tenants", "acme", store)), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Ot_Drift_Baselines_Through_The_Api_Stay_In_The_Ingesting_Tenant()
    {
        var platform = await StartAsync(tenancyEnabled: true);
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, "acme.admin", "acme")).StatusCode);
        var acme = await LoginAsync("acme.admin", "TenantUser!2026");

        static string Record(string device) => $$"""{"ts":"{{DateTimeOffset.UtcNow:O}}","ot_protocol":"modbus","facility_zone":"cold-room-a","device_id":"{{device}}","src_ip":"10.20.0.5","dst_ip":"10.20.1.7","dst_port":502,"function_code":"3","register_or_topic":"40001","metric_name":"temp_c","metric_value":4.1}""";
        Assert.Equal(HttpStatusCode.OK, (await acme.PostAsJsonAsync("/api/decoders/ingest", new IngestRawLogsRequest { RawLog = Record("acme-plc-01") })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await platform.PostAsJsonAsync("/api/decoders/ingest", new IngestRawLogsRequest { RawLog = Record("core-plc-01") })).StatusCode);

        string acmeBaselines = await acme.GetStringAsync("/api/ot/drift/baselines");
        string platformBaselines = await platform.GetStringAsync("/api/ot/drift/baselines");
        Assert.Contains("acme-plc-01", acmeBaselines, StringComparison.Ordinal);
        Assert.DoesNotContain("core-plc-01", acmeBaselines, StringComparison.Ordinal);
        Assert.Contains("core-plc-01", platformBaselines, StringComparison.Ordinal);
        Assert.DoesNotContain("acme-plc-01", platformBaselines, StringComparison.Ordinal);

        // A tenant's reset never touches another tenant's device of the same name.
        Assert.Contains("\"removed\":0", await (await acme.PostAsync("/api/ot/drift/baselines/core-plc-01/reset", null)).Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Contains("core-plc-01", await platform.GetStringAsync("/api/ot/drift/baselines"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Incidents_And_Alert_Channels_Are_Kept_Per_Tenant_In_Postgres_Schemas()
    {
        // Runs in CI's PostgreSQL job (TUM_TEST_POSTGRES_CONN); each tenant's rows live in its own tenant_{id} schema.
        string? connection = Environment.GetEnvironmentVariable("TUM_TEST_POSTGRES_CONN");
        if (string.IsNullOrWhiteSpace(connection)) return;

        string tenant = "pg" + Guid.NewGuid().ToString("N")[..8];
        var platform = await StartAsync(tenancyEnabled: true, postgres: connection);
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, tenant + ".admin", tenant)).StatusCode);
        var tenantClient = await LoginAsync(tenant + ".admin", "TenantUser!2026");

        string title = "PG-INCIDENT-" + tenant;
        Assert.True((await tenantClient.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest { Title = title, Severity = "High" })).IsSuccessStatusCode);
        Assert.Contains(title, await tenantClient.GetStringAsync("/api/incidents"), StringComparison.Ordinal);
        Assert.DoesNotContain(title, await platform.GetStringAsync("/api/incidents"), StringComparison.Ordinal);

        await using var tenantStore = new Tum.Siem.Infrastructure.Persistence.PostgresControlPlaneStore(connection, schema: Tum.Siem.Infrastructure.Tenancy.TenantStores.SchemaName(tenant));
        Assert.Contains(tenantStore.LoadIncidents(), i => i.Title == title);
    }

    [Fact]
    public async Task Incidents_And_Alert_Channels_Are_Kept_Per_Tenant()
    {
        var platform = await StartAsync(tenancyEnabled: true);
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, "acme.admin", "acme")).StatusCode);
        var acme = await LoginAsync("acme.admin", "TenantUser!2026");

        Assert.True((await acme.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest { Title = "ACME-INCIDENT", Severity = "High" })).IsSuccessStatusCode);
        Assert.True((await platform.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest { Title = "PLATFORM-INCIDENT", Severity = "High" })).IsSuccessStatusCode);
        Assert.True((await acme.PostAsJsonAsync("/api/alerts/channels", new CreateAlertChannelRequest { Name = "acme-hook", EndpointUrl = "https://hooks.example.com/acme" })).IsSuccessStatusCode);

        string acmeIncidents = await acme.GetStringAsync("/api/incidents");
        string platformIncidents = await platform.GetStringAsync("/api/incidents");
        Assert.Contains("ACME-INCIDENT", acmeIncidents, StringComparison.Ordinal);
        Assert.DoesNotContain("PLATFORM-INCIDENT", acmeIncidents, StringComparison.Ordinal);
        Assert.Contains("PLATFORM-INCIDENT", platformIncidents, StringComparison.Ordinal);
        Assert.DoesNotContain("ACME-INCIDENT", platformIncidents, StringComparison.Ordinal);

        Assert.Contains("acme-hook", await acme.GetStringAsync("/api/alerts/channels"), StringComparison.Ordinal);
        Assert.DoesNotContain("acme-hook", await platform.GetStringAsync("/api/alerts/channels"), StringComparison.Ordinal);

        // The tenant's records are files in its own directory, not the platform's.
        string acmeDir = Path.Combine(_dir, "tenants", "acme");
        Assert.Contains(Directory.GetFiles(acmeDir), f => !f.EndsWith(".jsonl", StringComparison.Ordinal) && File.ReadAllText(f).Contains("ACME-INCIDENT", StringComparison.Ordinal));
        Assert.DoesNotContain(Directory.GetFiles(_dir), f => File.ReadAllText(f).Contains("ACME-INCIDENT", StringComparison.Ordinal));
    }

    [Fact]
    public async Task One_Tenants_Events_Never_Complete_Another_Tenants_Correlation()
    {
        var platform = await StartAsync(tenancyEnabled: true, RepoPath("rules"));
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, "acme.admin", "acme")).StatusCode);
        var acme = await LoginAsync("acme.admin", "TenantUser!2026");

        async Task<int> Fail(HttpClient client)
        {
            var response = await client.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry
            {
                EventName = "AUTH.FAILED", ClientIp = "198.51.100.23", PayloadSanitized = "login invalid_credentials", Severity = "Warning"
            });
            response.EnsureSuccessStatusCode();
            return (await response.Content.ReadFromJsonAsync<IngestLogResponse>())!.SigmaMatchesCount;
        }

        // Five failures per tenant from one IP: ten in total, but the 10-in-5-minutes burst rule is per tenant.
        int baseline = await Fail(acme);
        for (int i = 0; i < 4; i++) Assert.Equal(baseline, await Fail(acme));
        for (int i = 0; i < 5; i++) Assert.Equal(baseline, await Fail(platform));

        for (int i = 0; i < 4; i++) Assert.Equal(baseline, await Fail(acme));
        Assert.True(await Fail(acme) > baseline);   // acme's own tenth failure completes acme's correlation
    }

    [Fact]
    public async Task Each_Tenant_Has_Its_Own_Ai_Provider_Configuration()
    {
        var platform = await StartAsync(tenancyEnabled: true);
        Assert.Equal(HttpStatusCode.Created, (await CreateUser(platform, "acme.admin", "acme")).StatusCode);
        var acme = await LoginAsync("acme.admin", "TenantUser!2026");

        var update = await acme.PutAsJsonAsync("/api/ai/config", new Tum.Siem.Domain.Entities.Detection.UpdateAiProviderConfigRequest
        {
            Enabled = true, Provider = "Ollama", BaseUrl = "http://localhost:11434", Model = "acme-private-model"
        });
        Assert.True(update.IsSuccessStatusCode, await update.Content.ReadAsStringAsync());

        Assert.Contains("acme-private-model", await acme.GetStringAsync("/api/ai/config"), StringComparison.Ordinal);
        Assert.DoesNotContain("acme-private-model", await platform.GetStringAsync("/api/ai/config"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Each_Tenant_Ledger_Replicates_Into_Its_Own_ClickHouse_Table()
    {
        var handler = new RecordingClickHouse();
        var tables = new Tum.Siem.Infrastructure.Tenancy.TenantClickHouse(
            new Tum.Trust.Security.Infrastructure.Adapters.ClickHouse.ClickHouseSinkOptions
            {
                EndpointUri = "http://clickhouse.test:8123", AllowInsecureTransport = true, CustomHttpMessageHandler = handler
            },
            Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance);
        Assert.Equal("tum_security_logs_t_acme_eu", Tum.Siem.Infrastructure.Tenancy.TenantClickHouse.TableName("tum_security_logs", "acme-eu"));
        Assert.Same(tables.For("acme"), tables.For("acme"));

        string acmeDir = Tum.Siem.Infrastructure.Tenancy.TenantRoutedLedger.TenantDirectory(_dir, "acme");
        await new Tum.Trust.Security.Infrastructure.Logging.TamperProofLogChain(new TumLogOptions { StorageDirectory = acmeDir })
            .AppendEntryAsync(new TumLogEntry { EventName = "ACME.COLUMNAR", PayloadSanitized = "x" });

        var replication = new Tum.Siem.Infrastructure.Tenancy.TenantColumnarReplicationService(
            _dir, "clickhouse.checkpoint.json", 100, tables, Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance);
        await replication.StartNewTenantsAsync(default);
        try
        {
            Assert.Equal(["acme"], replication.Tenants.ToArray());
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (!handler.Sent.Any(r => r.Contains("tum_security_logs_t_acme", StringComparison.Ordinal) && r.Contains("ACME.COLUMNAR", StringComparison.Ordinal)))
            {
                Assert.True(DateTime.UtcNow < deadline, "the tenant ledger was not replicated into its own table: " + string.Join(" | ", handler.Sent));
                await Task.Delay(100);
            }

            Assert.DoesNotContain(handler.Sent, r => r.Contains("INSERT INTO tum_siem.tum_security_logs ", StringComparison.Ordinal));
        }
        finally
        {
            await replication.StopAsync(default);
        }
    }

    /// <summary>Accepts every ClickHouse call and records its URL and body.</summary>
    private sealed class RecordingClickHouse : HttpMessageHandler
    {
        public System.Collections.Concurrent.ConcurrentQueue<string> Sent { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, System.Threading.CancellationToken cancellationToken)
        {
            string body = request.Content == null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
            Sent.Enqueue(Uri.UnescapeDataString(request.RequestUri!.Query) + " " + body);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(string.Empty) };
        }
    }
}
