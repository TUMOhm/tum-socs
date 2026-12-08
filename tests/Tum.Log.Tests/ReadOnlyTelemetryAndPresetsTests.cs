// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Authentication;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Dashboard;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Core.Models.Sigma;
using Xunit;

namespace Tum.Log.Tests;

public sealed class ReadOnlyTelemetryAndPresetsTests : IDisposable
{
    private readonly string _tempDir;

    public ReadOnlyTelemetryAndPresetsTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"tum-telemetry-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore cleanup race
        }
    }

    [Fact]
    public void ReadOnlyApiKeyService_EnforcesReadOnlyScopes_Expiry_AndRevocation()
    {
        var clock = new MutableClock(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
        var svc = new ReadOnlyApiKeyService(Options.Create(new SiemServerOptions { StorageDirectory = _tempDir }), null, clock);

        // Rejects write/admin scopes
        Assert.Throws<ArgumentException>(() => svc.CreateKey(
            new CreateReadOnlyApiKeyRequest { Name = "BadKey", Scopes = [SiemPermissions.SettingsManage] },
            "admin",
            TenantIds.Default));

        CreateReadOnlyApiKeyResponse created = svc.CreateKey(
            new CreateReadOnlyApiKeyRequest { Name = "Grafana", Scopes = [SiemPermissions.LogsRead, SiemPermissions.RadarRead], ExpiresInDays = 7 },
            "admin",
            TenantIds.Default);

        Assert.StartsWith("tum_ro_", created.PlaintextKey);
        ReadOnlyApiKeyPrincipal? principal = svc.ValidateKey(created.PlaintextKey);
        Assert.NotNull(principal);
        Assert.Equal("Grafana", principal!.Name);
        Assert.Contains(SiemPermissions.LogsRead, principal.Scopes);

        // Expired key fails closed
        clock.Advance(TimeSpan.FromDays(8));
        Assert.Null(svc.ValidateKey(created.PlaintextKey));

        // Revoked key fails closed
        clock.Advance(TimeSpan.FromDays(-7));
        Assert.True(svc.RevokeKey(created.Key.KeyId, TenantIds.Default));
        Assert.Null(svc.ValidateKey(created.PlaintextKey));
    }

    [Fact]
    public void PersonalViewPresetService_IsolatesUsersAndPersistsFiltersColumnsAndGraphMode()
    {
        var opts = Options.Create(new SiemServerOptions { StorageDirectory = _tempDir });
        var svc = new PersonalViewPresetService(opts);

        PersonalViewPresetDto saved = svc.SavePreset("alice", TenantIds.Default, new SavePersonalViewPresetRequest
        {
            Name = "Auth Failures",
            ViewType = "explorer",
            Query = "Severity=Critical",
            TimeRange = "7d",
            Columns = ["timestamp", "severity", "sourceIp"],
            GraphMode = "radial"
        });

        Assert.Single(svc.ListPresets("alice", TenantIds.Default));
        Assert.Empty(svc.ListPresets("bob", TenantIds.Default));

        // Reload from disk to verify persistence
        var reloaded = new PersonalViewPresetService(opts);
        var loaded = Assert.Single(reloaded.ListPresets("alice", TenantIds.Default));
        Assert.Equal("Auth Failures", loaded.Name);
        Assert.Equal("Severity=Critical", loaded.Query);
        Assert.Equal(["timestamp", "severity", "sourceIp"], loaded.Columns);

        Assert.True(reloaded.DeletePreset("alice", TenantIds.Default, saved.PresetId));
        Assert.Empty(reloaded.ListPresets("alice", TenantIds.Default));
    }

    [Fact]
    public void PersonalViewPresetService_FailedSave_LeavesNoUncommittedPresetInMemory()
    {
        var opts = Options.Create(new SiemServerOptions { StorageDirectory = _tempDir });
        var svc = new PersonalViewPresetService(opts);
        PersonalViewPresetDto saved = svc.SavePreset("alice", TenantIds.Default, new SavePersonalViewPresetRequest { Name = "Original", Query = "a" });

        // Turn the store file into a directory so the atomic rename fails on every OS.
        string storePath = Path.Combine(_tempDir, "personal_view_presets.json");
        File.Delete(storePath);
        Directory.CreateDirectory(storePath);

        Assert.ThrowsAny<Exception>(() => svc.SavePreset("alice", TenantIds.Default, new SavePersonalViewPresetRequest { Name = "New", Query = "b" }));
        Assert.ThrowsAny<Exception>(() => svc.SavePreset("alice", TenantIds.Default, new SavePersonalViewPresetRequest { PresetId = saved.PresetId, Name = "Edited", Query = "c" }));

        var only = Assert.Single(svc.ListPresets("alice", TenantIds.Default));
        Assert.Equal("Original", only.Name);
        Assert.Equal("a", only.Query);
    }

    [Fact]
    public async Task TelemetryQueryController_QueryAndExportJson_ReturnExpectedPayloads()
    {
        var apiKeys = new ReadOnlyApiKeyService(Options.Create(new SiemServerOptions { StorageDirectory = _tempDir }));
        var controller = new TelemetryQueryController(new StubQueryStore(), new StubAnalytics(), apiKeys)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };

        var queryRes = Assert.IsType<OkObjectResult>(await controller.QueryTelemetry("Severity=Critical", null, null, 50, 0, CancellationToken.None));
        var queryPayload = Assert.IsType<EventQueryResult>(queryRes.Value);
        Assert.Single(queryPayload.Items);

        var exportRes = Assert.IsType<FileContentResult>(await controller.ExportTelemetryJson("*", null, null, 50, CancellationToken.None));
        Assert.Equal("application/json; charset=utf-8", exportRes.ContentType);
        string json = Encoding.UTF8.GetString(exportRes.FileContents);
        Assert.Contains("\"exportedAtUtc\"", json);
        Assert.Contains("\"items\"", json);
        Assert.Equal("nosniff", controller.Response.Headers.XContentTypeOptions.ToString());
    }

    private sealed class MutableClock(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private sealed class StubQueryStore : ILogQueryStore
    {
        public Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            return Task.FromResult(new EventQueryResult
            {
                TotalMatched = 1,
                TotalScanned = 1,
                Items =
                [
                    new TumLogEntry
                    {
                        LogId = "log-1",
                        EventName = "AUTH.FAILED",
                        Severity = "Critical",
                        PayloadSanitized = "Failed SSH login",
                        TimestampUtc = DateTimeOffset.UtcNow
                    }
                ]
            });
        }
    }

    private sealed class StubAnalytics : IThreatAnalyticsEngine
    {
        public void RecordEvent(TumLogEntry entry, IReadOnlyList<SigmaMatchResult>? sigmaMatches = null) { }
        public ThreatDashboardSummary GetDashboardSummary() => new();
        public AttackGraphData GetAttackGraph(int limit = 50) => new();
        public Task<ComplianceAuditSummary> GenerateComplianceAuditAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ComplianceAuditSummary());
    }

    private static readonly string[] MixedCaseReadScopes = ["LOGS:READ", "Radar:Read"];
    private static readonly string[] CanonicalReadScopes = ["logs:read", "radar:read"];
    private static readonly string[] InvalidWriteScope = ["admin:write"];
    private static readonly string[] LogsReadScope = ["logs:read"];

    [Fact]
    public async Task TelemetryQueryController_KeyCrud_AndSummary_AndCanonicalScopes_Work()
    {
        var apiKeys = new ReadOnlyApiKeyService(Options.Create(new SiemServerOptions { StorageDirectory = _tempDir }));
        var controller = new TelemetryQueryController(new StubQueryStore(), new StubAnalytics(), apiKeys)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        controller.HttpContext.User = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.Name, "soc-admin"),
            new Claim(BearerAuthenticationDefaults.TenantClaimType, TenantIds.Default)
        }, "Bearer"));

        // Case-insensitive scope matching stores canonical casing
        var created = Assert.IsType<CreatedResult>(controller.CreateReadOnlyKey(new CreateReadOnlyApiKeyRequest
        {
            Name = "External BI",
            Scopes = MixedCaseReadScopes,
            ExpiresInDays = 30
        }));
        var keyResult = Assert.IsType<CreateReadOnlyApiKeyResponse>(created.Value);
        Assert.Equal(CanonicalReadScopes, keyResult.Key.Scopes);

        var listResult = Assert.IsType<OkObjectResult>(controller.ListReadOnlyKeys());
        var keys = Assert.IsAssignableFrom<IReadOnlyList<ReadOnlyApiKeyDto>>(listResult.Value);
        Assert.Single(keys);

        var summaryResult = Assert.IsType<OkObjectResult>(controller.GetTelemetrySummary());
        Assert.IsType<ThreatDashboardSummary>(summaryResult.Value);

        var queryResult = await controller.QueryTelemetry("*", null, null, 25, 0, CancellationToken.None);
        Assert.IsType<OkObjectResult>(queryResult);

        // Invalid key creation returns 400 BadRequest, and bounded export works
        Assert.IsType<BadRequestObjectResult>(controller.CreateReadOnlyKey(null));
        Assert.IsType<BadRequestObjectResult>(controller.CreateReadOnlyKey(new CreateReadOnlyApiKeyRequest
        {
            Name = "BadScope",
            Scopes = InvalidWriteScope
        }));

        var exportBounded = Assert.IsType<FileContentResult>(await controller.ExportTelemetryJson(
            "*", DateTimeOffset.UtcNow.AddDays(-7), DateTimeOffset.UtcNow, 10, CancellationToken.None));
        Assert.Equal("application/json; charset=utf-8", exportBounded.ContentType);

        Assert.IsType<NoContentResult>(controller.RevokeReadOnlyKey(keyResult.Key.KeyId));
        Assert.IsType<NoContentResult>(controller.RevokeReadOnlyKey(keyResult.Key.KeyId)); // retry after a lost response
        Assert.IsType<NotFoundResult>(controller.RevokeReadOnlyKey("missing-key"));
    }

    [Fact]
    public void DashboardController_PersonalPresets_RejectsReadOnlyApiKeys_AndHandlesLoadFailure()
    {
        var presets = new PersonalViewPresetService(Options.Create(new SiemServerOptions { StorageDirectory = _tempDir }));
        var controller = new DashboardController(new StubAnalytics(), viewPresets: presets)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };

        // Read-only API key caller must be rejected with ForbidResult
        controller.HttpContext.User = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.Name, "grafana-ro"),
            new Claim(ClaimTypes.Role, "ReadOnlyApiKey"),
            new Claim(BearerAuthenticationDefaults.AuthSourceClaimType, "api_key"),
            new Claim(SiemPermissions.ClaimType, SiemPermissions.RadarRead)
        }, "Bearer"));

        Assert.IsType<ForbidResult>(controller.ListPersonalPresets());
        Assert.IsType<ForbidResult>(controller.SavePersonalPreset(new SavePersonalViewPresetRequest { Name = "x", ViewType = "explorer" }));
        Assert.IsType<ForbidResult>(controller.DeletePersonalPreset("id-1"));

        // Normal user can CRUD presets
        controller.HttpContext.User = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.Name, "alice"),
            new Claim(BearerAuthenticationDefaults.TenantClaimType, TenantIds.Default)
        }, "Bearer"));

        var saved = Assert.IsType<OkObjectResult>(controller.SavePersonalPreset(new SavePersonalViewPresetRequest
        {
            Name = "Auth Errors",
            ViewType = "explorer",
            Query = "severity:Error",
            TimeRange = "24h"
        }));
        var dto = Assert.IsType<PersonalViewPresetDto>(saved.Value);
        Assert.IsType<OkObjectResult>(controller.ListPersonalPresets());
        Assert.IsType<BadRequestObjectResult>(controller.SavePersonalPreset(null));
        Assert.IsType<BadRequestObjectResult>(controller.SavePersonalPreset(new SavePersonalViewPresetRequest { Name = "", ViewType = "invalid" }));
        Assert.IsType<NoContentResult>(controller.DeletePersonalPreset(dto.PresetId));
        Assert.IsType<NotFoundResult>(controller.DeletePersonalPreset("nonexistent"));

        // Null preset service fallback branches
        var noPresetsController = new DashboardController(new StubAnalytics(), viewPresets: null)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        noPresetsController.HttpContext.User = controller.HttpContext.User;
        var emptyList = Assert.IsType<OkObjectResult>(noPresetsController.ListPersonalPresets());
        Assert.Empty(Assert.IsAssignableFrom<IReadOnlyList<PersonalViewPresetDto>>(emptyList.Value));
        Assert.IsType<BadRequestObjectResult>(noPresetsController.SavePersonalPreset(new SavePersonalViewPresetRequest { Name = "x", ViewType = "explorer" }));
        Assert.IsType<NotFoundResult>(noPresetsController.DeletePersonalPreset("id-1"));

        // Corrupted store file prevents overwrite until recovered
        string corruptDir = Path.Combine(_tempDir, "corrupt-presets");
        Directory.CreateDirectory(corruptDir);
        File.WriteAllText(Path.Combine(corruptDir, "personal_view_presets.json"), "{corrupt-json");
        var corruptSvc = new PersonalViewPresetService(Options.Create(new SiemServerOptions { StorageDirectory = corruptDir }));
        Assert.Throws<InvalidOperationException>(() => corruptSvc.SavePreset("alice", TenantIds.Default, new SavePersonalViewPresetRequest
        {
            Name = "Overwrite Attempt",
            ViewType = "explorer"
        }));
    }

    [Fact]
    public async Task BearerTokenAuthenticationHandler_ValidatesApiKeys_AndEnforcesSingleTenant()
    {
        var apiKeys = new ReadOnlyApiKeyService(Options.Create(new SiemServerOptions { StorageDirectory = _tempDir }));
        var defaultKey = apiKeys.CreateKey(new CreateReadOnlyApiKeyRequest { Name = "Grafana", Scopes = LogsReadScope, ExpiresInDays = 30 }, "admin", TenantIds.Default);
        var tenantKey = apiKeys.CreateKey(new CreateReadOnlyApiKeyRequest { Name = "TenantB", Scopes = LogsReadScope, ExpiresInDays = 30 }, "admin", "tenant-b");

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Siem:Tenancy:Enabled"] = "false" })
            .Build();

        BearerTokenAuthenticationHandler CreateHandler() => new(
            new StaticOptionsMonitor<AuthenticationSchemeOptions>(new AuthenticationSchemeOptions()),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            new StubAuthService(),
            configuration: config,
            readOnlyApiKeys: apiKeys);

        // X-Api-Key with default tenant succeeds
        var ctx1 = new DefaultHttpContext();
        ctx1.Request.Headers["X-Api-Key"] = defaultKey.PlaintextKey;
        var h1 = CreateHandler();
        await h1.InitializeAsync(new AuthenticationScheme("Bearer", null, typeof(BearerTokenAuthenticationHandler)), ctx1);
        var res1 = await h1.AuthenticateAsync();
        Assert.True(res1.Succeeded);
        Assert.Equal("api_key", res1.Principal!.FindFirst(BearerAuthenticationDefaults.AuthSourceClaimType)?.Value);
        // Audit records the identity name, so it must identify the exact key, not just its (non-unique) name.
        Assert.Equal($"Grafana [apikey:{defaultKey.Key.KeyId} tenant:{TenantIds.Default}]", res1.Principal.Identity!.Name);

        // Authorization: Bearer tum_ro_* with non-default tenant fails when tenancy is disabled
        var ctx2 = new DefaultHttpContext();
        ctx2.Request.Headers.Authorization = $"Bearer {tenantKey.PlaintextKey}";
        var h2 = CreateHandler();
        await h2.InitializeAsync(new AuthenticationScheme("Bearer", null, typeof(BearerTokenAuthenticationHandler)), ctx2);
        var res2 = await h2.AuthenticateAsync();
        Assert.False(res2.Succeeded);

        // Invalid key fails
        var ctx3 = new DefaultHttpContext();
        ctx3.Request.Headers["X-Api-Key"] = "tum_ro_invalid";
        var h3 = CreateHandler();
        await h3.InitializeAsync(new AuthenticationScheme("Bearer", null, typeof(BearerTokenAuthenticationHandler)), ctx3);
        var res3 = await h3.AuthenticateAsync();
        Assert.False(res3.Succeeded);
    }

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private sealed class StubAuthService : IAuthService
    {
        public LoginResponse? Authenticate(LoginRequest request) => null;
        public UserProfileDto? ValidateToken(string? token) => null;
        public bool RevokeToken(string? token) => false;
        public IReadOnlyList<ManagedUserDto> GetUsers() => Array.Empty<ManagedUserDto>();
        public (ManagedUserDto? User, string? Error) CreateUser(CreateUserRequest request, string? actorUsername = null, string? actorAccountId = null) => (null, null);
        public (ManagedUserDto? User, string? Error) UpdateUser(string username, UpdateUserRequest request, string? actorUsername, string? actorAccountId = null) => (null, null);
        public (bool Deleted, string? Error) DeleteUser(string username, string? actorUsername, string? actorAccountId = null) => (false, null);
        public IReadOnlyList<PermissionGroupDto> GetPermissionGroups() => Array.Empty<PermissionGroupDto>();
        public (PermissionGroupDto? Group, string? Error) CreatePermissionGroup(UpsertPermissionGroupRequest request, string? actorUsername, string? actorAccountId = null) => (null, null);
        public (PermissionGroupDto? Group, string? Error) UpdatePermissionGroup(string groupId, UpsertPermissionGroupRequest request, string? actorUsername, string? actorAccountId = null) => (null, null);
        public (PermissionGroupDto? Group, string? Error) AddUserToGroup(string groupId, string username, string? actorUsername, string? actorAccountId = null) => (null, null);
        public (PermissionGroupDto? Group, string? Error) RemoveUserFromGroup(string groupId, string username, string? actorUsername, string? actorAccountId = null) => (null, null);
        public (bool Deleted, string? Error) DeletePermissionGroup(string groupId, string? actorUsername, string? actorAccountId = null) => (false, null);
    }
}
