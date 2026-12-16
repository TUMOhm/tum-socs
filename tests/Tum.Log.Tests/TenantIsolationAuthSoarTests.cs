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
using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class TenantIsolationAuthSoarTests : IAsyncLifetime
{
    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ts276_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private readonly List<HttpClient> _clients = new();

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        foreach (var c in _clients)
        {
            c.Dispose();
        }

        if (_app != null)
        {
            await _app.DisposeAsync();
        }

        if (Directory.Exists(_dir))
        {
            try { Directory.Delete(_dir, recursive: true); } catch { /* best-effort cleanup */ }
        }
    }

    private async Task<HttpClient> StartServerAsync(bool tenancyEnabled = true)
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_ts276",
            ["Siem:Tenancy:Enabled"] = tenancyEnabled ? "true" : "false",
            ["Auth:SigningKey"] = "ts276-test-signing-key-32-bytes-minimum!!!!!!!",
            ["Auth:AdminPassword"] = "Ts276Admin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(UsersController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();
        return await LoginAsync("admin", "Ts276Admin!2026");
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

    private static async Task CreateTenantUserAsync(
        HttpClient platformAdmin,
        string username,
        string password,
        string role,
        string tenantId,
        IReadOnlyList<string>? permissions = null)
    {
        var resp = await platformAdmin.PostAsJsonAsync("/api/users", new CreateUserRequest
        {
            Username = username,
            Password = password,
            Role = role,
            TenantId = tenantId,
            IsActive = true,
            Permissions = permissions
        });
        resp.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task Finding1_TenantAdmin_Cannot_Disable_Global_Pii_Masking()
    {
        var platformAdmin = await StartServerAsync();
        await CreateTenantUserAsync(platformAdmin, "tenant_a_admin", "TenantA!2026", AdminUserRoles.Administrator, "tenant-a");
        var tenantAAdmin = await LoginAsync("tenant_a_admin", "TenantA!2026");

        var forbidden = await tenantAAdmin.PutAsJsonAsync("/api/compliance/policy", new UpdateCompliancePolicyRequest
        {
            EnableAutoPiiMasking = false,
            WormRetentionDays = 90
        });
        Assert.Equal(HttpStatusCode.Forbidden, forbidden.StatusCode);

        var options = _app!.Services.GetRequiredService<TumLogOptions>();
        Assert.True(options.EnableAutoPiiMasking);

        var allowed = await platformAdmin.PutAsJsonAsync("/api/compliance/policy", new UpdateCompliancePolicyRequest
        {
            EnableAutoPiiMasking = true,
            WormRetentionDays = 90
        });
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
    }

    [Fact]
    public async Task Finding2_Soar_Approve_And_Reject_Enforce_Tenant_Ownership()
    {
        var platformAdmin = await StartServerAsync();
        await CreateTenantUserAsync(platformAdmin, "soc_a", "SocA!2026!", AdminUserRoles.SocAnalyst, "tenant-a", [SiemPermissions.AlertsRead, SiemPermissions.IncidentsWrite]);
        await CreateTenantUserAsync(platformAdmin, "soc_b", "SocB!2026!", AdminUserRoles.SocAnalyst, "tenant-b", [SiemPermissions.AlertsRead, SiemPermissions.IncidentsWrite]);
        var socA = await LoginAsync("soc_a", "SocA!2026!");
        var socB = await LoginAsync("soc_b", "SocB!2026!");

        var soar = _app!.Services.GetRequiredService<SoarPlaybookService>();
        soar.UpsertPlaybook(new SoarPlaybookDto
        {
            Id = "pb-tenant-test",
            Name = "Tenant Test",
            Enabled = true,
            RequiresApproval = true,
            SlaMinutes = 15,
            WebhookUrl = "https://127.0.0.1/hook",
            Trigger = new SoarTriggerDto { MinSeverity = "High" },
            Steps = [new SoarStepDto { Action = SoarActionKinds.Notify, Target = SoarTargets.ClientIp }]
        }, "admin");

        using (TenantScope.Use("tenant-a"))
        {
            await soar.OnAlertAsync(new AlertNotification
            {
                AlertId = "alert-a-1",
                Title = "Tenant A Alert",
                SeverityBand = RiskSeverityBand.High,
                ClientIp = "10.1.1.5",
                StandardAction = "TEST.ALERT"
            });
        }

        var runsA = await socA.GetFromJsonAsync<List<SoarRunDto>>("/api/soar/runs");
        Assert.NotNull(runsA);
        var run = Assert.Single(runsA!);
        Assert.Equal("tenant-a", soar.GetRuns().Single(r => r.Id == run.Id).TenantId);

        var runsB = await socB.GetFromJsonAsync<List<SoarRunDto>>("/api/soar/runs");
        Assert.Empty(runsB!);

        var crossApprove = await socB.PostAsJsonAsync($"/api/soar/runs/{run.Id}/approve", new { justification = "Cross-tenant approval attempt" });
        Assert.Equal(HttpStatusCode.Forbidden, crossApprove.StatusCode);

        var crossReject = await socB.PostAsJsonAsync($"/api/soar/runs/{run.Id}/reject", new { justification = "Cross-tenant rejection attempt" });
        Assert.Equal(HttpStatusCode.Forbidden, crossReject.StatusCode);

        var stillWaiting = (await socA.GetFromJsonAsync<List<SoarRunDto>>("/api/soar/runs"))!.Single();
        Assert.Equal(SoarRunStatuses.AwaitingApproval, stillWaiting.Status);
    }

    [Fact]
    public async Task Finding3_Forged_ApplicationName_Does_Not_Select_Isolation_Target_But_Authenticated_Agent_Does()
    {
        var platformAdmin = await StartServerAsync();
        var ingestClient = await LoginAsync("admin", "Ts276Admin!2026");

        var soar = _app!.Services.GetRequiredService<SoarPlaybookService>();
        soar.UpsertPlaybook(new SoarPlaybookDto
        {
            Id = "pb-isolate",
            Name = "Isolate Host",
            Enabled = true,
            RequiresApproval = true,
            SlaMinutes = 15,
            WebhookUrl = "https://127.0.0.1/isolate",
            Trigger = new SoarTriggerDto { MinSeverity = "High" },
            Steps = [new SoarStepDto { Action = SoarActionKinds.IsolateHost, Target = SoarTargets.Host }]
        }, "admin");

        // 1. Forged ApplicationName via JSON ingestion (/api/logs/ingest)
        var forgedEntry = new TumLogEntry
        {
            EventName = "FORGED.AGENT.ALERT",
            ApplicationName = "agent:victim-host",
            Severity = "Critical",
            ClientIp = "198.51.100.10",
            PayloadSanitized = "forged alert",
            Attributes = new Dictionary<string, string> { ["agent_id"] = "fake-agent-id" }
        };

        // Ensure JSON round-trip cannot populate AuthenticatedAgentId
        string jsonWithForgedProp = "{\"eventName\":\"TEST\",\"applicationName\":\"agent:victim-host\",\"authenticatedAgentId\":\"forged-id\"}";
        var deserialized = JsonSerializer.Deserialize<TumLogEntry>(jsonWithForgedProp, WebJsonOptions);
        Assert.Null(deserialized!.AuthenticatedAgentId);

        await soar.OnAlertAsync(new AlertNotification
        {
            AlertId = "forged-1",
            Title = "Forged Isolation",
            SeverityBand = RiskSeverityBand.Critical,
            ClientIp = "198.51.100.10",
            StandardAction = "TEST.FORGED",
            LogEntry = forgedEntry
        });

        var forgedRun = soar.GetRuns().First(r => r.AlertTitle == "Forged Isolation");
        Assert.Null(forgedRun.Host);
        var failedIsolation = await soar.ApproveAsync(forgedRun.Id, "admin", "Testing forged isolation rejection");
        Assert.Equal(SoarRunStatuses.Failed, failedIsolation.Status);

        // 2. Enrolled agent with authenticated provenance resolves its enrolled hostname
        var fleet = _app.Services.GetRequiredService<IAgentFleetService>();
        var enrolled = fleet.EnrollAgent(new EnrollAgentRequest { Hostname = "real-endpoint-01", OsPlatform = "linux" });
        var authenticEntry = new TumLogEntry
        {
            EventName = "AUTH.AGENT.ALERT",
            ApplicationName = "agent:real-endpoint-01",
            AuthenticatedAgentId = enrolled.Agent.AgentId,
            Severity = "Critical",
            ClientIp = "10.0.0.55"
        };

        await soar.OnAlertAsync(new AlertNotification
        {
            AlertId = "auth-1",
            Title = "Authentic Agent Isolation",
            SeverityBand = RiskSeverityBand.Critical,
            ClientIp = "10.0.0.55",
            StandardAction = "TEST.AUTHENTIC",
            LogEntry = authenticEntry
        });

        var authRun = soar.GetRuns().First(r => r.AlertTitle == "Authentic Agent Isolation");
        Assert.Equal("real-endpoint-01", authRun.Host);
        _ = ingestClient;
    }

    [Fact]
    public async Task Finding4_CloudConnectors_Are_Tenant_Scoped_And_Require_Token_Replacement_On_Url_Change()
    {
        var platformAdmin = await StartServerAsync();
        await CreateTenantUserAsync(platformAdmin, "ops_a", "OpsA!2026!", AdminUserRoles.Administrator, "tenant-a");
        await CreateTenantUserAsync(platformAdmin, "ops_b", "OpsB!2026!", AdminUserRoles.Administrator, "tenant-b");
        var opsA = await LoginAsync("ops_a", "OpsA!2026!");
        var opsB = await LoginAsync("ops_b", "OpsB!2026!");

        var updateA = await opsA.PutAsJsonAsync("/api/integrations/connectors/github-audit", new UpdateCloudConnectorRequest
        {
            Enabled = true,
            EndpointUrl = "https://api.github.com/orgs/tenant-a/audit-log",
            AccessToken = "tenant-a-secret-token"
        });
        Assert.Equal(HttpStatusCode.OK, updateA.StatusCode);

        var listB = await opsB.GetFromJsonAsync<List<CloudConnectorDto>>("/api/integrations/connectors");
        var ghB = listB!.Single(c => c.ConnectorId == "github-audit");
        Assert.False(ghB.HasAccessToken);
        Assert.NotEqual("https://api.github.com/orgs/tenant-a/audit-log", ghB.EndpointUrl);

        // Changing EndpointUrl without replacing or explicitly clearing AccessToken must be rejected
        var redirectTokenAttempt = await opsA.PutAsJsonAsync("/api/integrations/connectors/github-audit", new UpdateCloudConnectorRequest
        {
            Enabled = true,
            EndpointUrl = "https://attacker.example/steal"
        });
        Assert.Equal(HttpStatusCode.BadRequest, redirectTokenAttempt.StatusCode);
    }

    [Fact]
    public async Task Finding5_TenantAdmin_Cannot_Read_Update_Or_Test_Global_Oidc_Config()
    {
        var platformAdmin = await StartServerAsync();
        await CreateTenantUserAsync(platformAdmin, "tenant_a_admin", "TenantA!2026", AdminUserRoles.Administrator, "tenant-a");
        var tenantAAdmin = await LoginAsync("tenant_a_admin", "TenantA!2026");

        Assert.Equal(HttpStatusCode.Forbidden, (await tenantAAdmin.GetAsync("/api/auth/oidc/config")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await tenantAAdmin.PutAsJsonAsync("/api/auth/oidc/config", new UpdateExternalOidcConfigRequest
        {
            Enabled = true,
            ProviderType = "OIDC",
            Authority = "https://evil-idp.example",
            ClientId = "evil-client"
        })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await tenantAAdmin.PostAsync("/api/auth/oidc/test", null)).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await platformAdmin.GetAsync("/api/auth/oidc/config")).StatusCode);
    }

    [Fact]
    public async Task Finding6_Federated_User_With_Same_Username_Does_Not_Access_Local_User_Presets()
    {
        var platformAdmin = await StartServerAsync();
        await CreateTenantUserAsync(platformAdmin, "alice", "Alice!2026!", AdminUserRoles.SocAnalyst, TenantIds.Default);
        var localAlice = await LoginAsync("alice", "Alice!2026!");

        var saved = await localAlice.PostAsJsonAsync("/api/dashboard/presets", new SavePersonalViewPresetRequest
        {
            Name = "Alice Local Preset",
            Query = "severity:Critical"
        });
        saved.EnsureSuccessStatusCode();
        var presetDto = (await saved.Content.ReadFromJsonAsync<PersonalViewPresetDto>())!;

        // Mint a federated OIDC access token with the same username "alice"
        var oidcProvider = _app!.Services.GetRequiredService<IOidcProviderService>();
        var fedTokens = oidcProvider.IssueTokensForFederatedUser(new OidcUserIdentity
        {
            Username = "alice",
            FullName = "Federated Alice",
            Role = AdminUserRoles.SocAnalyst,
            ExternalProvider = "Okta",
            ExternalSubject = "okta-sub-999",
            IsLocalAccount = false
        }, "https://localhost");

        var fedAlice = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        _clients.Add(fedAlice);
        fedAlice.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", fedTokens.AccessToken);

        var fedList = await fedAlice.GetFromJsonAsync<List<PersonalViewPresetDto>>("/api/dashboard/presets");
        Assert.Empty(fedList!);

        var fedDelete = await fedAlice.DeleteAsync($"/api/dashboard/presets/{presetDto.PresetId}");
        Assert.Equal(HttpStatusCode.NotFound, fedDelete.StatusCode);

        var localList = await localAlice.GetFromJsonAsync<List<PersonalViewPresetDto>>("/api/dashboard/presets");
        Assert.Single(localList!);
    }

    [Fact]
    public void Finding7_Oidc_Role_Mapping_Ignores_Unselected_Claims()
    {
        var extractMethod = typeof(OidcFederationService).GetMethod(
            "ExtractExternalRoleValues",
            BindingFlags.NonPublic | BindingFlags.Static)!;

        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim("custom_role", "soc-analyst"),
            new Claim("groups", "siem-admin"),
            new Claim("roles", "siem-admin"),
            new Claim("role", "siem-admin"),
            new Claim("realm_access", "{\"roles\":[\"siem-admin\"]}")
        }));

        var extracted = (HashSet<string>)extractMethod.Invoke(null, [principal, "custom_role"])!;
        Assert.Contains("soc-analyst", extracted);
        Assert.DoesNotContain("siem-admin", extracted);

        // Explicit nested claim path works when configured
        var nested = (HashSet<string>)extractMethod.Invoke(null, [principal, "realm_access.roles"])!;
        Assert.Contains("siem-admin", nested);
    }

    [Fact]
    public void Finding8_Oidc_ReturnUrl_Rejects_Tab_And_Control_Characters()
    {
        var sanitizeMethod = typeof(OidcFederationService).GetMethod(
            "SanitizeRelativeReturnUrl",
            BindingFlags.NonPublic | BindingFlags.Static)!;

        Assert.Null(sanitizeMethod.Invoke(null, ["/\t/evil.com"]));
        Assert.Null(sanitizeMethod.Invoke(null, ["/\r\n/evil.com"]));
        Assert.Null(sanitizeMethod.Invoke(null, ["//evil.com"]));
        Assert.Equal("/dashboard", sanitizeMethod.Invoke(null, ["/dashboard"]));

        var normalizeMethod = typeof(OidcFederationController).GetMethod(
            "NormalizeSafeLocalPath",
            BindingFlags.NonPublic | BindingFlags.Static)!;

        Assert.Equal("/", normalizeMethod.Invoke(null, ["/\t/evil.com"]));
        Assert.Equal("/", normalizeMethod.Invoke(null, ["/\n/evil.com"]));
        Assert.Equal("/alerts", normalizeMethod.Invoke(null, ["/alerts"]));
    }

    [Fact]
    public async Task Finding9_Local_Oidc_Access_Token_Immediately_Loses_Permissions_When_Group_Deleted()
    {
        var platformAdmin = await StartServerAsync();
        await CreateTenantUserAsync(platformAdmin, "bob", "Bob!2026!", AdminUserRoles.SocAnalyst, TenantIds.Default, [SiemPermissions.LogsRead]);

        var createGroupResp = await platformAdmin.PostAsJsonAsync("/api/users/groups", new UpsertPermissionGroupRequest
        {
            GroupId = "settings-editors",
            Name = "Settings Editors",
            Permissions = [SiemPermissions.SettingsRead, SiemPermissions.SettingsManage],
            MemberUsernames = ["bob"]
        });
        createGroupResp.EnsureSuccessStatusCode();

        // Issue a local OIDC access token via IOidcProviderService (OAuth2 code exchange)
        var oidcProvider = _app!.Services.GetRequiredService<IOidcProviderService>();
        var codeResult = oidcProvider.AuthorizeWithCredentials(
            new OAuth2AuthorizeRequest
            {
                ResponseType = "code",
                ClientId = "tum-siem-web",
                RedirectUri = "https://localhost/callback",
                CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                CodeChallengeMethod = "S256",
                Username = "bob",
                Password = "Bob!2026!"
            },
            "https://localhost");
        Assert.True(codeResult.Succeeded);

        var tokenResult = oidcProvider.ExchangeToken(new OAuth2TokenRequest
        {
            GrantType = "authorization_code",
            Code = codeResult.Value!.Code,
            ClientId = "tum-siem-web",
            RedirectUri = "https://localhost/callback",
            CodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        }, "https://localhost");
        Assert.True(tokenResult.Succeeded);

        var bobClient = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        _clients.Add(bobClient);
        bobClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokenResult.Value!.AccessToken);

        // Before group deletion: bob has settings:read
        Assert.Equal(HttpStatusCode.OK, (await bobClient.GetAsync("/api/settings/system")).StatusCode);

        // Delete the group
        var deleteGroup = await platformAdmin.DeleteAsync("/api/users/groups/settings-editors");
        Assert.Equal(HttpStatusCode.OK, deleteGroup.StatusCode);

        // Immediately after group deletion: same unexpired OIDC access token is denied
        Assert.Equal(HttpStatusCode.Forbidden, (await bobClient.GetAsync("/api/settings/system")).StatusCode);
    }

    [Fact]
    public void Finding10_Revoked_Local_Bearer_Token_Remains_Revoked_After_Restart()
    {
        string dir = Path.Combine(_dir, "restart_revocation");
        Directory.CreateDirectory(dir);
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Auth:SigningKey"] = "ts276-restart-signing-key-32-bytes-minimum!!!!",
                ["Auth:AdminPassword"] = "RestartAdmin!2026"
            })
            .Build();

        string token;
        using (var firstInstance = new AuthService(NullLogger<AuthService>.Instance, config))
        {
            var login = firstInstance.Authenticate(new LoginRequest { Username = "admin", Password = "RestartAdmin!2026" });
            Assert.NotNull(login);
            token = login!.Token;
            Assert.NotNull(firstInstance.ValidateToken(token));
            Assert.True(firstInstance.RevokeToken(token));
            Assert.Null(firstInstance.ValidateToken(token));
        }

        // Simulate restart with a brand-new AuthService instance against the same storage directory
        using var restartedInstance = new AuthService(NullLogger<AuthService>.Instance, config);
        Assert.Null(restartedInstance.ValidateToken(token));
    }

    [Fact]
    public void Finding11_CreateUser_Uses_Atomic_Insert_And_Refuses_Uncached_Conflict()
    {
        var store = new ConflictSimulatingControlPlaneStore();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:Tenancy:Enabled"] = "true",
                ["Auth:SigningKey"] = "ts276-insert-signing-key-32-bytes-minimum!!!!!",
                ["Auth:AdminPassword"] = "InsertAdmin!2026"
            })
            .Build();

        using var auth = new AuthService(NullLogger<AuthService>.Instance, config, store);
        var admin = auth.GetUsers().Single(u => u.Username == "admin");

        // Simulate another instance having already created "existing-in-db" in Postgres
        store.SeedUncachedUsername("existing-in-db");

        var (created, error) = auth.CreateUser(new CreateUserRequest
        {
            Username = "existing-in-db",
            Password = "NewPassword!2026",
            Role = AdminUserRoles.Administrator,
            TenantId = "tenant-b"
        }, admin.Username, admin.AccountId);

        Assert.Null(created);
        Assert.Contains("already exists", error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, store.UpsertCallsFor("existing-in-db"));
    }

    [Fact]
    public void Coverage_OidcFederationService_RoleExtraction_And_ReturnUrl_Branches()
    {
        var extractMethod = typeof(OidcFederationService).GetMethod(
            "ExtractExternalRoleValues",
            BindingFlags.NonPublic | BindingFlags.Static)!;

        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim("realm_access", "{\"roles\":[\"kc-admin\"]}"),
            new Claim("nested_str", "{\"Org\":{\"Role\":\"single-role\"}}"),
            new Claim("nested_arr", "{\"Org\":{\"Roles\":[\"arr-role\"]}}"),
            new Claim("nested_bad", "not-json"),
            new Claim("nested_scalar", "\"just-a-string\"")
        }));

        // Empty/whitespace claim name returns empty set
        var empty = (HashSet<string>)extractMethod.Invoke(null, [principal, "   "])!;
        Assert.Empty(empty);

        // Direct "realm_access" claim name extracts roles
        var directRealm = (HashSet<string>)extractMethod.Invoke(null, [principal, "realm_access"])!;
        Assert.Contains("kc-admin", directRealm);

        // Case-insensitive nested path with string leaf & array leaf
        var nestedStr = (HashSet<string>)extractMethod.Invoke(null, [principal, "nested_str.org.role"])!;
        Assert.Contains("single-role", nestedStr);
        var nestedArr = (HashSet<string>)extractMethod.Invoke(null, [principal, "nested_arr.org.roles"])!;
        Assert.Contains("arr-role", nestedArr);

        // Missing property, non-object root, malformed JSON safely yield empty
        Assert.Empty((HashSet<string>)extractMethod.Invoke(null, [principal, "nested_arr.org.missing"])!);
        Assert.Empty((HashSet<string>)extractMethod.Invoke(null, [principal, "nested_scalar.sub"])!);
        Assert.Empty((HashSet<string>)extractMethod.Invoke(null, [principal, "nested_bad.roles"])!);

        var sanitizeMethod = typeof(OidcFederationService).GetMethod(
            "SanitizeRelativeReturnUrl",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.Null(sanitizeMethod.Invoke(null, [null]));
        Assert.Null(sanitizeMethod.Invoke(null, ["   "]));
        Assert.Null(sanitizeMethod.Invoke(null, ["https://evil.com"]));
        Assert.Null(sanitizeMethod.Invoke(null, ["/\\evil.com"]));
    }

    [Fact]
    public void Coverage_PersonalViewPresetService_Legacy_And_OwnerKey_Branches()
    {
        string dir = Path.Combine(_dir, "presets_cov");
        Directory.CreateDirectory(dir);
        var svc = new PersonalViewPresetService(Options.Create(new SiemServerOptions { StorageDirectory = dir }));

        // Legacy call without ownerKey
        var legacy = svc.SavePreset("legacy_user", TenantIds.Default, new SavePersonalViewPresetRequest { Name = "Legacy" });
        Assert.Single(svc.ListPresets("legacy_user", TenantIds.Default));

        // Federated caller with same username must NOT see legacy preset
        Assert.Empty(svc.ListPresets("legacy_user", TenantIds.Default, "federated:Okta:sub1"));

        // Local caller with ownerKey sees and migrates legacy preset on update
        var localList = svc.ListPresets("legacy_user", TenantIds.Default, "local:acct-1");
        Assert.Single(localList);
        var updated = svc.SavePreset("legacy_user", TenantIds.Default, new SavePersonalViewPresetRequest
        {
            PresetId = legacy.PresetId,
            Name = "Migrated Local"
        }, "local:acct-1");
        Assert.Equal("Migrated Local", updated.Name);

        // Cross-tenant and blank presetId delete return false
        Assert.False(svc.DeletePreset("legacy_user", "other-tenant", legacy.PresetId, "local:acct-1"));
        Assert.False(svc.DeletePreset("legacy_user", TenantIds.Default, "  ", "local:acct-1"));
        Assert.True(svc.DeletePreset("legacy_user", TenantIds.Default, legacy.PresetId, "local:acct-1"));
    }

    [Fact]
    public void Coverage_AgentFleetService_GetEnrolledAgent_Branches()
    {
        string dir = Path.Combine(_dir, "fleet_cov");
        Directory.CreateDirectory(dir);
        var fleet = new Tum.Siem.Infrastructure.Endpoint.AgentFleetService(
            Options.Create(new SiemServerOptions { StorageDirectory = dir }),
            NullLogger<Tum.Siem.Infrastructure.Endpoint.AgentFleetService>.Instance);

        Assert.Null(fleet.GetEnrolledAgent(""));
        Assert.Null(fleet.GetEnrolledAgent("   "));
        Assert.Null(fleet.GetEnrolledAgent("non-existent"));

        var enrolled = fleet.EnrollAgent(new EnrollAgentRequest { Hostname = "cov-host-01", OsPlatform = "linux" });
        Assert.Null(fleet.GetEnrolledAgent(enrolled.Agent.AgentId, "tenant-b"));

        var match = fleet.GetEnrolledAgent(enrolled.Agent.AgentId, TenantIds.Default);
        Assert.NotNull(match);
        Assert.Equal("cov-host-01", match!.Hostname);
    }

    private sealed class ConflictSimulatingControlPlaneStore : IControlPlaneStore
    {
        private readonly HashSet<string> _existingUsernames = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, int> _upsertCounts = new(StringComparer.OrdinalIgnoreCase);

        public string BackendName => "TestStub";
        public void SeedUncachedUsername(string username) => _existingUsernames.Add(username);
        public int UpsertCallsFor(string username) => _upsertCounts.GetValueOrDefault(username);

        public Task EnsureSchemaAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);
        public IReadOnlyList<ControlPlaneUserRecord> LoadUsers() => Array.Empty<ControlPlaneUserRecord>();

        public void UpsertUser(ControlPlaneUserRecord user)
        {
            _upsertCounts[user.Username] = _upsertCounts.GetValueOrDefault(user.Username) + 1;
            _existingUsernames.Add(user.Username);
        }

        public bool TryInsertUser(ControlPlaneUserRecord user)
        {
            if (!_existingUsernames.Add(user.Username))
            {
                return false;
            }
            return true;
        }

        public bool DeleteUser(string username) => _existingUsernames.Remove(username);
        public IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc) => Array.Empty<ControlPlaneRevokedTokenRecord>();
        public void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token) { }
        public int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc) => 0;
        public ControlPlaneSettingRecord? LoadSettingJson(string settingKey) => null;
        public void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc) { }
        public ControlPlaneAiConfigRecord? LoadAiConfig(string configId = "default") => null;
        public void UpsertAiConfig(ControlPlaneAiConfigRecord config) { }
        public void AppendAiHistory(ControlPlaneAiHistoryRecord entry) { }
        public IReadOnlyList<ControlPlaneAiHistoryRecord> LoadRecentAiHistory(int limit = 50) => Array.Empty<ControlPlaneAiHistoryRecord>();
        public IReadOnlyList<ControlPlaneAlertChannelRecord> LoadAlertChannels() => Array.Empty<ControlPlaneAlertChannelRecord>();
        public void UpsertAlertChannel(ControlPlaneAlertChannelRecord channel) { }
        public bool DeleteAlertChannel(string channelId) => false;
        public IReadOnlyList<ControlPlaneAgentRecord> LoadAgents() => Array.Empty<ControlPlaneAgentRecord>();
        public void UpsertAgent(ControlPlaneAgentRecord agent) { }
        public bool DeleteAgent(string agentId) => false;
        public IReadOnlyList<ControlPlaneIncidentRecord> LoadIncidents() => Array.Empty<ControlPlaneIncidentRecord>();
        public void UpsertIncident(ControlPlaneIncidentRecord incident) { }
        public bool DeleteIncident(string incidentId) => false;
    }
}
