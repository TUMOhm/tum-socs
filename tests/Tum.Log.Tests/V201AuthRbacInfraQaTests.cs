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
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Contracts.System;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Application.Ports.System;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Audit;
using Tum.Siem.Infrastructure.Extensibility;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.DTOs.Requests;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Server.Middleware;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// v2.0.1 Epic 3 QA Suite: Auth, OIDC, 39-Permission RBAC, Compliance, Residency, Open-Core &amp; Infra.
/// </summary>
public sealed class V201AuthRbacInfraQaTests
{
    private const string TestIssuer = "https://siem.tum.local";
    private const string AdminPassword = "QaEpic3Admin!2026";
    private const string AnalystPassword = "QaEpic3Analyst!2026";
    private const string AuditorPassword = "QaEpic3Auditor!2026";

    private sealed class MutableTimeProvider(DateTimeOffset startUtc) : TimeProvider
    {
        public DateTimeOffset CurrentUtc { get; set; } = startUtc;
        public override DateTimeOffset GetUtcNow() => CurrentUtc;
    }

    private sealed class RecordingHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(responder(request));
        }
    }

    private sealed class SlowOrTamperedStorage(TimeSpan verifyDelay, bool verifyResult) : ITamperProofLogStorage
    {
        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => Task.FromResult(new TamperProofReceipt());
        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());
        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
            => verifyDelay > TimeSpan.Zero ? WaitAndReturnAsync(cancellationToken) : Task.FromResult(verifyResult);
        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult("[]");

        private async Task<bool> WaitAndReturnAsync(CancellationToken ct)
        {
            await Task.Delay(verifyDelay, ct);
            return verifyResult;
        }
    }

    private sealed class StubTimeSyncStatus(TimeSyncSnapshot snapshot) : ITimeSyncStatus
    {
        public TimeSyncSnapshot? Current => snapshot;
    }

    private sealed class StubCapabilitiesProvider(SystemCapabilitiesResult result) : ISystemCapabilitiesProvider
    {
        public SystemCapabilitiesResult GetCapabilities() => result;
    }

    private sealed class StubCanaryTokenService : ICanaryTokenService
    {
        private readonly CanaryTokenDto _decoy = new()
        {
            Id = "canary-decoy-1",
            Label = "fake-admin-panel",
            Kind = CanaryTokenKinds.DecoyRoute,
            Value = "/api/internal/secret-backup",
            CreatedAtUtc = DateTimeOffset.UtcNow
        };

        private readonly CanaryTokenDto _cred = new()
        {
            Id = "canary-cred-1",
            Label = "honeytoken-bearer",
            Kind = CanaryTokenKinds.ApiKey,
            Value = "tum_canary_deadbeef1234",
            CreatedAtUtc = DateTimeOffset.UtcNow
        };

        public List<(string TokenId, string Channel)> Triggers { get; } = new();

        public CanaryTokenDto Mint(MintCanaryTokenRequest request, string? actor) => _decoy;
        public IReadOnlyList<CanaryTokenDto> List() => new[] { _decoy, _cred };
        public bool Revoke(string id) => true;
        public CanaryTokenDto? FindIn(string? text) => text != null && text.Contains(_cred.Value, StringComparison.Ordinal) ? _cred : null;
        public CanaryTokenDto? FindDecoyRoute(string? path) => string.Equals(path, _decoy.Value, StringComparison.OrdinalIgnoreCase) ? _decoy : null;

        public Task ReportTriggerAsync(CanaryTokenDto token, string channel, string sourceIp, string context, CancellationToken cancellationToken = default)
        {
            Triggers.Add((token.Id, channel));
            return Task.CompletedTask;
        }
    }

    private sealed class ThrowingControlPlaneStore : IControlPlaneStore
    {
        private readonly ControlPlanePersistenceException _ex = new("Connection to tcp://db-secret-host:5432/siem refused (password=supersecret)");
        public string BackendName => "PostgreSQL";
        public Task EnsureSchemaAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default) => Task.FromResult(false);
        public IReadOnlyList<ControlPlaneUserRecord> LoadUsers() => throw _ex;
        public void UpsertUser(ControlPlaneUserRecord user) => throw _ex;
        public bool DeleteUser(string username) => throw _ex;
        public bool TryUpdatePermissions(string username, IReadOnlyList<string> expected, IReadOnlyList<string> updated, DateTimeOffset updatedAtUtc) => throw _ex;
        public IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc) => throw _ex;
        public void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token) => throw _ex;
        public int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc) => throw _ex;
        public ControlPlaneSettingRecord? LoadSettingJson(string settingKey) => throw _ex;
        public void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc) => throw _ex;
        public ControlPlaneAiConfigRecord? LoadAiConfig(string configId = "default") => throw _ex;
        public void UpsertAiConfig(ControlPlaneAiConfigRecord config) => throw _ex;
        public void AppendAiHistory(ControlPlaneAiHistoryRecord entry) => throw _ex;
        public IReadOnlyList<ControlPlaneAiHistoryRecord> LoadRecentAiHistory(int limit = 50) => throw _ex;
        public IReadOnlyList<ControlPlaneAlertChannelRecord> LoadAlertChannels() => throw _ex;
        public void UpsertAlertChannel(ControlPlaneAlertChannelRecord channel) => throw _ex;
        public bool DeleteAlertChannel(string channelId) => throw _ex;
        public IReadOnlyList<ControlPlaneAgentRecord> LoadAgents() => throw _ex;
        public void UpsertAgent(ControlPlaneAgentRecord agent) => throw _ex;
        public bool DeleteAgent(string agentId) => throw _ex;
        public IReadOnlyList<ControlPlaneIncidentRecord> LoadIncidents() => throw _ex;
        public void UpsertIncident(ControlPlaneIncidentRecord incident) => throw _ex;
        public bool DeleteIncident(string incidentId) => throw _ex;
    }

    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); } catch { }
    }

    private static string ComputePkceChallenge(string verifier)
    {
        byte[] hash = SHA256.HashData(Encoding.ASCII.GetBytes(verifier));
        return Base64UrlEncoder.Encode(hash);
    }

    private static async Task<(WebApplication App, HttpClient Client, string Dir)> StartTestServerAsync(
        string environment = "Production",
        Dictionary<string, string?>? extraConfig = null,
        Action<IServiceCollection>? configureServices = null)
    {
        string dir = CreateTempDir("tum-qa-epic3");
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = environment });
        builder.WebHost.UseUrls("http://127.0.0.1:0");

        var settings = new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = dir,
            ["Siem:RulesDirectory"] = Path.Combine(dir, "rules"),
            ["Auth:SigningKey"] = "qa-epic3-test-signing-key-at-least-32-bytes-long!!",
            ["Auth:AdminPassword"] = AdminPassword,
            ["Auth:AnalystPassword"] = AnalystPassword,
            ["Auth:AuditorPassword"] = AuditorPassword,
            [WebApplicationExtensions.SwaggerOptInKey] = "false"
        };
        if (extraConfig != null)
        {
            foreach (var kv in extraConfig)
                settings[kv.Key] = kv.Value;
        }

        builder.Configuration.AddInMemoryCollection(settings);
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(AuthController).Assembly);
        configureServices?.Invoke(builder.Services);

        var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();
        return (app, new HttpClient { BaseAddress = new Uri(app.Urls.First()) }, dir);
    }

    private static async Task StopTestServerAsync(WebApplication app, HttpClient client, string dir)
    {
        client.Dispose();
        await app.StopAsync();
        await app.DisposeAsync();
        CleanupDir(dir);
    }

    private static async Task<string> LoginBearerAsync(HttpClient client, string username, string password)
    {
        var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var body = await resp.Content.ReadFromJsonAsync<LoginResponse>();
        Assert.NotNull(body);
        return body!.Token;
    }

    // =========================================================================
    // BUCKET A: Auth, OIDC PKCE, Federation & 12h Absolute Session Cap
    // =========================================================================

    [Fact]
    public void TC_AUTH_001_Default_12h_Absolute_Session_Cap_Boundary()
    {
        string dir = CreateTempDir("qa-auth-001");
        try
        {
            var time = new MutableTimeProvider(new DateTimeOffset(2026, 12, 6, 0, 0, 0, TimeSpan.Zero));
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = dir
                })
                .Build();

            var auth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                [new AuthBootstrapUser { Username = "admin", Password = AdminPassword, Role = AdminUserRoles.Administrator }],
                timeProvider: time);

            using var oidc = new OidcProviderService(auth, config, Options.Create(new SiemServerOptions { StorageDirectory = dir }), NullLogger<OidcProviderService>.Instance, time);

            string verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            var authResult = oidc.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
            {
                ResponseType = "code",
                ClientId = OidcProviderService.DefaultClientId,
                RedirectUri = "http://localhost:5173/auth/callback",
                Scope = "openid profile offline_access",
                CodeChallenge = ComputePkceChallenge(verifier),
                CodeChallengeMethod = "S256",
                Username = "admin",
                Password = AdminPassword
            }, TestIssuer);
            Assert.True(authResult.Succeeded);

            var tokenResult = oidc.ExchangeToken(new OAuth2TokenRequest
            {
                GrantType = "authorization_code",
                ClientId = OidcProviderService.DefaultClientId,
                RedirectUri = "http://localhost:5173/auth/callback",
                Code = authResult.Value!.Code,
                CodeVerifier = verifier
            }, TestIssuer);
            Assert.True(tokenResult.Succeeded);
            Assert.NotNull(tokenResult.Value?.RefreshToken);

            // At t = 43,199s (1s before 12h cap) -> refresh MUST succeed
            time.CurrentUtc = time.CurrentUtc.AddSeconds(43_199);
            var okRefresh = oidc.ExchangeToken(new OAuth2TokenRequest
            {
                GrantType = "refresh_token",
                ClientId = OidcProviderService.DefaultClientId,
                RefreshToken = tokenResult.Value!.RefreshToken
            }, TestIssuer);
            Assert.True(okRefresh.Succeeded);

            // At t = 43,200s (exact 12h cap) -> refresh MUST fail closed with invalid_grant
            time.CurrentUtc = time.CurrentUtc.AddSeconds(1);
            var expiredRefresh = oidc.ExchangeToken(new OAuth2TokenRequest
            {
                GrantType = "refresh_token",
                ClientId = OidcProviderService.DefaultClientId,
                RefreshToken = okRefresh.Value!.RefreshToken
            }, TestIssuer);
            Assert.False(expiredRefresh.Succeeded);
            Assert.Equal("invalid_grant", expiredRefresh.Error);
        }
        finally { CleanupDir(dir); }
    }

    [Theory]
    [InlineData("60", 900)]
    [InlineData("99999999", 2_592_000)]
    public void TC_AUTH_002_Absolute_Session_Cap_Clamping_900s_To_30d(string configuredSeconds, int expectedCapSeconds)
    {
        string dir = CreateTempDir("qa-auth-002");
        try
        {
            var time = new MutableTimeProvider(new DateTimeOffset(2026, 12, 6, 0, 0, 0, TimeSpan.Zero));
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = dir,
                    ["Oidc:RefreshTokenLifetimeSeconds"] = "99999999",
                    ["Oidc:AbsoluteSessionLifetimeSeconds"] = configuredSeconds
                })
                .Build();

            var auth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                [new AuthBootstrapUser { Username = "admin", Password = AdminPassword, Role = AdminUserRoles.Administrator }],
                timeProvider: time);

            using var oidc = new OidcProviderService(auth, config, Options.Create(new SiemServerOptions { StorageDirectory = dir }), NullLogger<OidcProviderService>.Instance, time);
            var issued = oidc.IssueTokensForFederatedUser(new OidcUserIdentity
            {
                Username = "admin",
                Role = AdminUserRoles.Administrator,
                ExternalProvider = "Keycloak",
                ExternalSubject = "sub-clamp"
            }, TestIssuer);

            // 1 second before clamped cap -> succeeds
            time.CurrentUtc = time.CurrentUtc.AddSeconds(expectedCapSeconds - 1);
            var before = oidc.ExchangeToken(new OAuth2TokenRequest
            {
                GrantType = "refresh_token",
                ClientId = OidcProviderService.DefaultClientId,
                RefreshToken = issued.RefreshToken
            }, TestIssuer);
            Assert.True(before.Succeeded);

            // At exact clamped cap -> fails closed
            time.CurrentUtc = time.CurrentUtc.AddSeconds(1);
            var atCap = oidc.ExchangeToken(new OAuth2TokenRequest
            {
                GrantType = "refresh_token",
                ClientId = OidcProviderService.DefaultClientId,
                RefreshToken = before.Value!.RefreshToken
            }, TestIssuer);
            Assert.False(atCap.Succeeded);
            Assert.Equal("invalid_grant", atCap.Error);
        }
        finally { CleanupDir(dir); }
    }

    [Fact]
    public void TC_AUTH_003_Refresh_Expiry_Bounded_By_Min_Sliding_And_Absolute()
    {
        string dir = CreateTempDir("qa-auth-003");
        try
        {
            var time = new MutableTimeProvider(new DateTimeOffset(2026, 12, 6, 0, 0, 0, TimeSpan.Zero));
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = dir,
                    ["Oidc:AbsoluteSessionLifetimeSeconds"] = "3600",
                    ["Oidc:RefreshTokenLifetimeSeconds"] = "43200"
                })
                .Build();

            var auth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                [new AuthBootstrapUser { Username = "admin", Password = AdminPassword, Role = AdminUserRoles.Administrator }],
                timeProvider: time);

            using var oidc = new OidcProviderService(auth, config, Options.Create(new SiemServerOptions { StorageDirectory = dir }), NullLogger<OidcProviderService>.Instance, time);
            var issued = oidc.IssueTokensForFederatedUser(new OidcUserIdentity
            {
                Username = "admin",
                Role = AdminUserRoles.Administrator,
                ExternalProvider = "Keycloak",
                ExternalSubject = "sub-min"
            }, TestIssuer);

            time.CurrentUtc = time.CurrentUtc.AddSeconds(3500);
            var rotated = oidc.ExchangeToken(new OAuth2TokenRequest
            {
                GrantType = "refresh_token",
                ClientId = OidcProviderService.DefaultClientId,
                RefreshToken = issued.RefreshToken
            }, TestIssuer);
            Assert.True(rotated.Succeeded);

            time.CurrentUtc = time.CurrentUtc.AddSeconds(101);
            var rejected = oidc.ExchangeToken(new OAuth2TokenRequest
            {
                GrantType = "refresh_token",
                ClientId = OidcProviderService.DefaultClientId,
                RefreshToken = rotated.Value!.RefreshToken
            }, TestIssuer);
            Assert.False(rejected.Succeeded);
            Assert.Equal("invalid_grant", rejected.Error);
        }
        finally { CleanupDir(dir); }
    }

    [Fact]
    public async Task TC_AUTH_004_Pkce_S256_Mandatory_And_Plain_Rejected_Over_Http()
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            var plainResp = await client.PostAsJsonAsync("/oauth2/authorize", new OAuth2AuthorizeRequest
            {
                ResponseType = "code",
                ClientId = OidcProviderService.DefaultClientId,
                RedirectUri = "http://localhost:5173/auth/callback",
                Scope = "openid",
                CodeChallenge = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                CodeChallengeMethod = "plain",
                Username = "admin",
                Password = AdminPassword
            });
            Assert.Equal(HttpStatusCode.BadRequest, plainResp.StatusCode);
            var plainErr = await plainResp.Content.ReadFromJsonAsync<OAuth2ErrorResponse>();
            Assert.Equal("invalid_request", plainErr?.Error);

            var missingResp = await client.PostAsJsonAsync("/oauth2/authorize", new OAuth2AuthorizeRequest
            {
                ResponseType = "code",
                ClientId = OidcProviderService.DefaultClientId,
                RedirectUri = "http://localhost:5173/auth/callback",
                Scope = "openid",
                CodeChallenge = "",
                CodeChallengeMethod = "S256",
                Username = "admin",
                Password = AdminPassword
            });
            Assert.Equal(HttpStatusCode.BadRequest, missingResp.StatusCode);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public void TC_AUTH_005_Refresh_Token_Replay_Revokes_Entire_Token_Family()
    {
        string dir = CreateTempDir("qa-auth-005");
        try
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Siem:StorageDirectory"] = dir }).Build();
            var auth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                [new AuthBootstrapUser { Username = "admin", Password = AdminPassword, Role = AdminUserRoles.Administrator }]);
            using var oidc = new OidcProviderService(auth, config, Options.Create(new SiemServerOptions { StorageDirectory = dir }), NullLogger<OidcProviderService>.Instance);

            var initial = oidc.IssueTokensForFederatedUser(new OidcUserIdentity
            {
                Username = "admin",
                Role = AdminUserRoles.Administrator,
                ExternalProvider = "Keycloak",
                ExternalSubject = "sub-replay"
            }, TestIssuer);

            string rt1 = initial.RefreshToken!;
            var rot = oidc.ExchangeToken(new OAuth2TokenRequest { GrantType = "refresh_token", ClientId = OidcProviderService.DefaultClientId, RefreshToken = rt1 }, TestIssuer);
            Assert.True(rot.Succeeded);
            string rt2 = rot.Value!.RefreshToken!;

            // Replay RT1 -> fails & revokes family
            var replay = oidc.ExchangeToken(new OAuth2TokenRequest { GrantType = "refresh_token", ClientId = OidcProviderService.DefaultClientId, RefreshToken = rt1 }, TestIssuer);
            Assert.False(replay.Succeeded);
            Assert.Equal("invalid_grant", replay.Error);

            // RT2 is now also revoked
            var rt2Attempt = oidc.ExchangeToken(new OAuth2TokenRequest { GrantType = "refresh_token", ClientId = OidcProviderService.DefaultClientId, RefreshToken = rt2 }, TestIssuer);
            Assert.False(rt2Attempt.Succeeded);
            Assert.Equal("invalid_grant", rt2Attempt.Error);
        }
        finally { CleanupDir(dir); }
    }

    [Fact]
    public async Task TC_AUTH_006_AccountId_Incarnation_Binding_Across_Delete_Recreate()
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

            var createResp = await client.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "alice",
                Password = "AlicePassword!2026",
                FullName = "Alice One",
                Role = AdminUserRoles.SocAnalyst,
                Department = "SOC"
            });
            Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);

            // Issue OIDC PKCE tokens for alice (incarnation A1)
            string verifier = "alice-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
            var authzResp = await client.PostAsJsonAsync("/oauth2/authorize", new OAuth2AuthorizeRequest
            {
                ResponseType = "code",
                ClientId = OidcProviderService.DefaultClientId,
                RedirectUri = "http://localhost:5173/auth/callback",
                Scope = "openid profile offline_access",
                CodeChallenge = ComputePkceChallenge(verifier),
                CodeChallengeMethod = "S256",
                Username = "alice",
                Password = "AlicePassword!2026"
            });
            Assert.Equal(HttpStatusCode.OK, authzResp.StatusCode);
            var authzBody = await authzResp.Content.ReadFromJsonAsync<OAuth2AuthorizeResponse>();

            var tokResp = await client.PostAsJsonAsync("/oauth2/token", new OAuth2TokenRequest
            {
                GrantType = "authorization_code",
                ClientId = OidcProviderService.DefaultClientId,
                RedirectUri = "http://localhost:5173/auth/callback",
                Code = authzBody!.Code,
                CodeVerifier = verifier
            });
            Assert.Equal(HttpStatusCode.OK, tokResp.StatusCode);
            var tokBody = await tokResp.Content.ReadFromJsonAsync<OAuth2TokenResponse>();

            // Delete and recreate alice (incarnation A2)
            Assert.True((await client.DeleteAsync("/api/users/alice")).IsSuccessStatusCode);
            var recreateResp = await client.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "alice",
                Password = "AlicePassword!2026",
                FullName = "Alice Two",
                Role = AdminUserRoles.SocAnalyst,
                Department = "SOC"
            });
            Assert.Equal(HttpStatusCode.Created, recreateResp.StatusCode);

            // Old access token MUST be rejected with 401
            using var aliceClient = new HttpClient { BaseAddress = client.BaseAddress };
            aliceClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokBody!.AccessToken);
            var meResp = await aliceClient.GetAsync("/api/auth/me");
            Assert.Equal(HttpStatusCode.Unauthorized, meResp.StatusCode);

            // Old refresh token MUST be rejected
            var refreshResp = await aliceClient.PostAsJsonAsync("/oauth2/token", new OAuth2TokenRequest
            {
                GrantType = "refresh_token",
                ClientId = OidcProviderService.DefaultClientId,
                RefreshToken = tokBody.RefreshToken
            });
            Assert.Equal(HttpStatusCode.BadRequest, refreshResp.StatusCode);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://example.com/realms/master")]
    public async Task TC_AUTH_007_Oidc_Federation_Ssrf_Guard_Blocks_Metadata_And_Plain_Http(string blockedAuthority)
    {
        string dir = CreateTempDir("qa-auth-007");
        try
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Siem:StorageDirectory"] = dir }).Build();
            var opts = Options.Create(new SiemServerOptions { StorageDirectory = dir });
            var auth = AuthService.CreateWithUsers(NullLogger<AuthService>.Instance, [new AuthBootstrapUser { Username = "admin", Password = AdminPassword, Role = AdminUserRoles.Administrator }]);
            using var oidc = new OidcProviderService(auth, config, opts, NullLogger<OidcProviderService>.Instance);

            var handler = new RecordingHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
            using var httpClient = new HttpClient(handler);
            var federation = new OidcFederationService(httpClient, oidc, opts, config, NullLogger<OidcFederationService>.Instance);

            await Assert.ThrowsAsync<OidcFederationValidationException>(() => federation.UpdateConfigAsync(new UpdateExternalOidcConfigRequest
            {
                Enabled = true,
                Authority = blockedAuthority,
                ClientId = "siem-client"
            }));

            await Assert.ThrowsAsync<OidcFederationValidationException>(() => federation.TestDiscoveryAsync(new UpdateExternalOidcConfigRequest
            {
                Enabled = true,
                Authority = blockedAuthority,
                ClientId = "siem-client"
            }));
            Assert.Equal(0, handler.CallCount);
        }
        finally { CleanupDir(dir); }
    }

    [Fact]
    public async Task TC_AUTH_008_Oidc_Federation_Callback_Rejects_Tampered_State()
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            var resp = await client.GetAsync("/api/auth/oidc/callback?code=valid-code&state=tampered-state-value");
            Assert.True(resp.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_AUTH_009_Oidc_Federation_ClearClientSecret_Atomic_Update()
    {
        string dir = CreateTempDir("qa-auth-009");
        try
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Siem:StorageDirectory"] = dir }).Build();
            var opts = Options.Create(new SiemServerOptions { StorageDirectory = dir });
            var auth = AuthService.CreateWithUsers(NullLogger<AuthService>.Instance, [new AuthBootstrapUser { Username = "admin", Password = AdminPassword, Role = AdminUserRoles.Administrator }]);
            using var oidc = new OidcProviderService(auth, config, opts, NullLogger<OidcProviderService>.Instance);

            var handler = new RecordingHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
            using var httpClient = new HttpClient(handler);
            var federation = new OidcFederationService(httpClient, oidc, opts, config, NullLogger<OidcFederationService>.Instance);

            var withSecret = await federation.UpdateConfigAsync(new UpdateExternalOidcConfigRequest
            {
                Enabled = false,
                Authority = "https://idp.example.com/realms/soc",
                ClientId = "siem-client",
                ClientSecret = "super-secret-value"
            });
            Assert.True(withSecret.HasClientSecret);
            Assert.NotNull(withSecret.ClientSecretMasked);

            var cleared = await federation.UpdateConfigAsync(new UpdateExternalOidcConfigRequest
            {
                Enabled = false,
                Authority = "https://idp.example.com/realms/soc",
                ClientId = "siem-client",
                ClientSecret = null,
                ClearClientSecret = true
            });
            Assert.False(cleared.HasClientSecret);
            Assert.Null(cleared.ClientSecretMasked);
        }
        finally { CleanupDir(dir); }
    }

    [Theory]
    [InlineData("Bearer ")]
    [InlineData("Basic dXNlcjpwYXNz")]
    public async Task TC_AUTH_010_Bearer_Handler_Rejects_Malformed_Or_NonBearer_Headers(string authHeader)
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "/api/auth/me");
            req.Headers.TryAddWithoutValidation("Authorization", authHeader);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    // =========================================================================
    // BUCKET B: RBAC (39 Permissions, Groups, AccountId) & Tenant Isolation
    // =========================================================================

    [Fact]
    public void TC_RBAC_001_Canonical_39_Permissions_And_TemplateVersion_4()
    {
        Assert.Equal(4, SiemPermissions.TemplateVersion);
        Assert.Equal(39, SiemPermissions.AllCodes.Count);
        Assert.Equal(39, SiemPermissions.AllCodes.Distinct(StringComparer.Ordinal).Count());

        var adminPerms = SiemPermissions.GetDefaultPermissionsForRole(AdminUserRoles.Administrator);
        var analystPerms = SiemPermissions.GetDefaultPermissionsForRole(AdminUserRoles.SocAnalyst);
        var auditorPerms = SiemPermissions.GetDefaultPermissionsForRole(AdminUserRoles.ComplianceAuditor);

        Assert.Equal(39, adminPerms.Count);
        Assert.DoesNotContain(SiemPermissions.PurpleOperate, analystPerms);
        Assert.DoesNotContain(SiemPermissions.UsersManage, analystPerms);
        Assert.DoesNotContain(SiemPermissions.PurpleOperate, auditorPerms);
        Assert.DoesNotContain(SiemPermissions.UsersManage, auditorPerms);
    }

    [Fact]
    public void TC_RBAC_002_TryNormalizePermissions_Fails_Closed_On_Unknown_Code()
    {
        bool ok = SiemPermissions.TryNormalizePermissions(
            new[] { SiemPermissions.LogsRead, "invalid:perm" },
            out var normalized,
            out var invalidCodes);

        Assert.False(ok);
        Assert.Empty(normalized);
        Assert.Contains("invalid:perm", invalidCodes);
    }

    [Fact]
    public async Task TC_RBAC_003_PurpleOperate_403_Gate_For_Ai_Synthesized_Sigma_Rule()
    {
        string rulesDir = CreateTempDir("qa-rbac-003-rules");
        Directory.CreateDirectory(Path.Combine(rulesDir, "baseline"));
        var benign = Enumerable.Range(0, 200).Select(i => new { EventName = "SYSTEM.HEARTBEAT", PayloadSanitized = $"ok-{i}" });
        File.WriteAllText(Path.Combine(rulesDir, "baseline", "benign_events.json"), JsonSerializer.Serialize(benign));

        var (app, client, dir) = await StartTestServerAsync(extraConfig: new Dictionary<string, string?>
        {
            ["Siem:RulesDirectory"] = rulesDir
        });
        try
        {
            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

            // Create a secondary admin user WITHOUT purple:operate
            var nonPurplePerms = SiemPermissions.AllCodes.Where(c => c != SiemPermissions.PurpleOperate).ToArray();
            var createResp = await client.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "admin_nopurple",
                Password = "NoPurplePassword!2026",
                FullName = "Admin Without Purple",
                Role = AdminUserRoles.Administrator,
                Department = "SecOps",
                Permissions = nonPurplePerms
            });
            Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);

            // Stage an AI-suggested rule via origin=ai-suggested (staged disabled with tum.provenance.ai-suggested tag)
            string aiRuleYaml = """
                title: QA AI Staged Rule
                id: qa-ai-staged-rule-001
                status: experimental
                logsource:
                  category: process_creation
                detection:
                  selection:
                    EventName: PROCESS.CREATE
                  condition: selection
                level: medium
                """;
            var createRuleResp = await client.PostAsJsonAsync("/api/sigma/rules?origin=ai-suggested", new
            {
                yaml = aiRuleYaml,
                positiveSamples = new[] { new TumLogEntry { EventName = "PROCESS.CREATE", Severity = "Information" } }
            });
            Assert.True(createRuleResp.IsSuccessStatusCode);

            // Attempt to enable with admin_nopurple -> MUST return 403 Forbidden
            string noPurpleToken = await LoginBearerAsync(client, "admin_nopurple", "NoPurplePassword!2026");
            using var noPurpleClient = new HttpClient { BaseAddress = client.BaseAddress };
            noPurpleClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", noPurpleToken);

            var toggleResp = await noPurpleClient.PatchAsJsonAsync("/api/sigma/rules/qa-ai-staged-rule-001/toggle", new ToggleSigmaRuleRequest { Enabled = true });
            Assert.Equal(HttpStatusCode.Forbidden, toggleResp.StatusCode);

            // Admin WITH purple:operate -> MUST succeed (200 OK)
            var adminToggleResp = await client.PatchAsJsonAsync("/api/sigma/rules/qa-ai-staged-rule-001/toggle", new ToggleSigmaRuleRequest { Enabled = true });
            Assert.Equal(HttpStatusCode.OK, adminToggleResp.StatusCode);
        }
        finally
        {
            await StopTestServerAsync(app, client, dir);
            CleanupDir(rulesDir);
        }
    }

    [Fact]
    public async Task TC_RBAC_004_Last_Administrator_Protection_On_Delete_And_Downgrade()
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

            var delResp = await client.DeleteAsync("/api/users/admin");
            Assert.True(delResp.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Conflict);

            var downgradeResp = await client.PutAsJsonAsync("/api/users/admin", new UpdateUserRequest
            {
                Role = AdminUserRoles.SocAnalyst,
                IsActive = false
            });
            Assert.True(downgradeResp.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Conflict);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_RBAC_005_Cross_Tenant_Admin_Cannot_Provision_User_In_Other_Tenant()
    {
        var (app, client, dir) = await StartTestServerAsync(extraConfig: new Dictionary<string, string?>
        {
            ["Siem:Tenancy:Enabled"] = "true"
        });
        try
        {
            // Platform admin creates tenant-a admin
            string rootToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", rootToken);

            var createTenantAdmin = await client.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "admin_ta",
                Password = "TenantAAdmin!2026",
                FullName = "Tenant A Admin",
                Role = AdminUserRoles.Administrator,
                Department = "TenantA",
                TenantId = "tenant-a"
            });
            Assert.Equal(HttpStatusCode.Created, createTenantAdmin.StatusCode);

            // tenant-a admin attempts to create user in tenant-b
            string taToken = await LoginBearerAsync(client, "admin_ta", "TenantAAdmin!2026");
            using var taClient = new HttpClient { BaseAddress = client.BaseAddress };
            taClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", taToken);

            var crossResp = await taClient.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "cross_user",
                Password = "CrossUser!2026",
                FullName = "Cross User",
                Role = AdminUserRoles.SocAnalyst,
                Department = "TenantB",
                TenantId = "tenant-b"
            });

            if (crossResp.IsSuccessStatusCode)
            {
                var created = await crossResp.Content.ReadFromJsonAsync<ManagedUserDto>();
                Assert.Equal("tenant-a", created!.TenantId);
            }
            else
            {
                Assert.True(crossResp.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Forbidden);
            }
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_RBAC_006_Tenant_Isolation_Across_Worm_Ledger()
    {
        var (app, client, dir) = await StartTestServerAsync(extraConfig: new Dictionary<string, string?>
        {
            ["Siem:Tenancy:Enabled"] = "true"
        });
        try
        {
            string rootToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", rootToken);

            await client.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "user_ta",
                Password = "TenantAUser!2026",
                FullName = "Tenant A",
                Role = AdminUserRoles.Administrator,
                TenantId = "tenant-a"
            });
            await client.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "user_tb",
                Password = "TenantBUser!2026",
                FullName = "Tenant B",
                Role = AdminUserRoles.Administrator,
                TenantId = "tenant-b"
            });

            string taToken = await LoginBearerAsync(client, "user_ta", "TenantAUser!2026");
            string tbToken = await LoginBearerAsync(client, "user_tb", "TenantBUser!2026");

            using var taClient = new HttpClient { BaseAddress = client.BaseAddress };
            taClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", taToken);

            string marker = $"TENANT_A_SECRET_{Guid.NewGuid():N}";
            var ingestResp = await taClient.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry
            {
                EventName = "AUTH.LOGIN",
                ClientIp = "10.10.10.1",
                TimestampUtc = DateTimeOffset.UtcNow,
                PayloadSanitized = marker
            });
            Assert.Equal(HttpStatusCode.OK, ingestResp.StatusCode);

            using var tbClient = new HttpClient { BaseAddress = client.BaseAddress };
            tbClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tbToken);
            var queryResp = await tbClient.GetAsync($"/api/logs/query?search={marker}");
            Assert.Equal(HttpStatusCode.OK, queryResp.StatusCode);
            string body = await queryResp.Content.ReadAsStringAsync();
            Assert.DoesNotContain(marker, body, StringComparison.Ordinal);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_RBAC_007_Disabled_Tenancy_Rejects_NonDefault_Tenant_Accounts()
    {
        string sharedDir = CreateTempDir("qa-rbac-007");
        try
        {
            // Phase 1: Tenancy enabled -> create tenant-x user
            var (app1, client1, _) = await StartTestServerAsync(extraConfig: new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = sharedDir,
                ["Siem:Tenancy:Enabled"] = "true"
            });
            try
            {
                string rootToken = await LoginBearerAsync(client1, "admin", AdminPassword);
                client1.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", rootToken);
                var createResp = await client1.PostAsJsonAsync("/api/users", new CreateUserRequest
                {
                    Username = "legacy_tenant_user",
                    Password = "LegacyTenant!2026",
                    FullName = "Legacy Tenant",
                    Role = AdminUserRoles.SocAnalyst,
                    TenantId = "tenant-x"
                });
                Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
            }
            finally
            {
                client1.Dispose();
                await app1.StopAsync();
                await app1.DisposeAsync();
            }

            // Phase 2: Tenancy disabled on same storage -> tenant-x user MUST be rejected (401)
            var (app2, client2, _) = await StartTestServerAsync(extraConfig: new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = sharedDir,
                ["Siem:Tenancy:Enabled"] = "false"
            });
            try
            {
                var loginResp = await client2.PostAsJsonAsync("/api/auth/login", new LoginRequest
                {
                    Username = "legacy_tenant_user",
                    Password = "LegacyTenant!2026"
                });
                Assert.Equal(HttpStatusCode.Unauthorized, loginResp.StatusCode);
            }
            finally
            {
                client2.Dispose();
                await app2.StopAsync();
                await app2.DisposeAsync();
            }
        }
        finally { CleanupDir(sharedDir); }
    }

    [Fact]
    public async Task TC_RBAC_008_Group_Deletion_Immediately_Revokes_Inherited_Permissions()
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

            // Create group granting incidents:delete
            var groupResp = await client.PostAsJsonAsync("/api/users/groups", new UpsertPermissionGroupRequest
            {
                Name = "Tier2",
                Description = "Incident Deleters",
                Permissions = new[] { SiemPermissions.IncidentsDelete }
            });
            Assert.Equal(HttpStatusCode.Created, groupResp.StatusCode);
            var group = await groupResp.Content.ReadFromJsonAsync<PermissionGroupDto>();

            // Add analyst to Tier2
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsync($"/api/users/groups/{group!.GroupId}/members/analyst", null)).StatusCode);

            // Delete group Tier2
            Assert.True((await client.DeleteAsync($"/api/users/groups/{group.GroupId}")).IsSuccessStatusCode);

            // Analyst attempts DELETE /api/incidents/nonexistent -> MUST fail with 403 Forbidden (not 404)
            string analystToken = await LoginBearerAsync(client, "analyst", AnalystPassword);
            using var analystClient = new HttpClient { BaseAddress = client.BaseAddress };
            analystClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", analystToken);
            var delIncident = await analystClient.DeleteAsync("/api/incidents/inc-123");
            Assert.Equal(HttpStatusCode.Forbidden, delIncident.StatusCode);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Theory]
    [InlineData("../etc")]
    [InlineData("UPPER")]
    [InlineData("a_b")]
    [InlineData("")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")] // 33 chars
    public void TC_RBAC_009_TenantIds_IsValid_Rejects_Invalid_Ids(string invalidTenantId)
    {
        Assert.False(TenantIds.IsValid(invalidTenantId));
    }

    // =========================================================================
    // BUCKET C: Compliance, Web Audit, Residency Break-Glass, NTP & Control Plane
    // =========================================================================

    [Theory]
    [InlineData(89)]
    [InlineData(3651)]
    public async Task TC_COMP_001_Worm_Retention_Policy_Bounds_90_To_3650(int invalidDays)
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

            var resp = await client.PutAsJsonAsync("/api/compliance/policy", new UpdateCompliancePolicyRequest
            {
                EnableAutoPiiMasking = true,
                WormRetentionDays = invalidDays
            });
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_COMP_002_Residency_BreakGlass_Rbac_20Char_And_Worm_Order()
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            // 1. SOCAnalyst -> 403 Forbidden
            string analystToken = await LoginBearerAsync(client, "analyst", AnalystPassword);
            using var analystClient = new HttpClient { BaseAddress = client.BaseAddress };
            analystClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", analystToken);
            var analystResp = await analystClient.PostAsJsonAsync("/api/residency/break-glass", new ResidencyBreakGlassRequest
            {
                Justification = "Emergency forensic investigation ticket #12345"
            });
            Assert.Equal(HttpStatusCode.Forbidden, analystResp.StatusCode);

            // 2. Administrator with 19-char justification -> 400 Bad Request
            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            var shortResp = await client.PostAsJsonAsync("/api/residency/break-glass", new ResidencyBreakGlassRequest
            {
                Justification = "1234567890123456789" // 19 chars
            });
            Assert.Equal(HttpStatusCode.BadRequest, shortResp.StatusCode);

            // 3. Administrator with 20+ char justification -> 200 OK & WORM audit entry written
            var okResp = await client.PostAsJsonAsync("/api/residency/break-glass", new ResidencyBreakGlassRequest
            {
                Justification = "Incident IR-2026-001 raw log inspection"
            });
            Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);

            var storage = app.Services.GetRequiredService<ITamperProofLogStorage>();
            var recent = await storage.GetRecentEntriesAsync(20);
            Assert.Contains(recent, e => string.Equals(e.EventName, "RESIDENCY.BREAK_GLASS", StringComparison.Ordinal));
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_COMP_003_Residency_Rollup_Fails_Closed_When_Salt_Missing()
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

            var resp = await client.GetAsync("/api/residency/rollup?days=7");
            Assert.Equal(HttpStatusCode.Conflict, resp.StatusCode);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_COMP_004_Residency_Pushdown_Withholds_Buckets_Under_MinBucket_5()
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            var storage = app.Services.GetRequiredService<ITamperProofLogStorage>();
            for (int i = 0; i < 3; i++)
            {
                await storage.AppendEntryAsync(new TumLogEntry
                {
                    EventName = "RARE.EVENT",
                    Severity = "Critical",
                    TimestampUtc = DateTimeOffset.UtcNow
                });
            }

            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

            var resp = await client.GetAsync("/api/residency/pushdown?query=*&days=7");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var body = await resp.Content.ReadFromJsonAsync<ResidencyPushdownResponse>();
            Assert.NotNull(body);
            Assert.Null(body!.Total);
            Assert.DoesNotContain(body.BySeverity.Values, c => c < ResidencyPushdownResponse.MinBucket);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_COMP_005_WebAuditMiddleware_Redacts_Sensitive_Query_Keys_And_Skips_Health()
    {
        var (app, client, dir) = await StartTestServerAsync();
        try
        {
            await client.GetAsync("/api/auth/oidc/callback?code=secret123&token=abc&state=xyz");
            await client.GetAsync("/health");

            var audit = app.Services.GetRequiredService<IWebAuditService>();
            var records = audit.Query(new WebAuditQueryFilter { Limit = 50 });

            var callbackRec = records.Events.FirstOrDefault(r => r.RequestPath.Contains("/api/auth/oidc/callback", StringComparison.Ordinal));
            Assert.NotNull(callbackRec);
            Assert.DoesNotContain("secret123", callbackRec!.QueryStringMasked ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("abc", callbackRec.QueryStringMasked ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain(records.Events, r => string.Equals(r.RequestPath, "/health", StringComparison.OrdinalIgnoreCase));
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_COMP_006_ComplianceFrameworks_Reflects_Tampered_Worm_Ledger()
    {
        var (app, client, dir) = await StartTestServerAsync(
            configureServices: services => services.Replace(ServiceDescriptor.Singleton<ITamperProofLogStorage>(new SlowOrTamperedStorage(TimeSpan.Zero, verifyResult: false))));
        try
        {
            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

            var resp = await client.GetAsync("/api/compliance/frameworks");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var body = await resp.Content.ReadFromJsonAsync<MultiFrameworkComplianceResponse>();
            Assert.NotNull(body);
            var controlA533 = Assert.Single(body!.Frameworks.SelectMany(f => f.Controls), c => c.ControlId == "A.5.33");
            Assert.Equal("Fail", controlA533.Status);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_COMP_007_StatusController_Reports_Null_NtpSynchronizedWith_When_Stale_Or_Drifted()
    {
        var staleSnapshot = new TimeSyncSnapshot(
            Server: "pool.ntp.org",
            CheckedAtUtc: DateTimeOffset.UtcNow.AddMinutes(-20),
            Offset: TimeSpan.FromSeconds(5),
            Stratum: 2,
            Synchronized: false,
            Error: "Clock drift exceeds tolerance (5000ms)");

        var (app, client, dir) = await StartTestServerAsync(
            configureServices: services => services.Replace(ServiceDescriptor.Singleton<ITimeSyncStatus>(new StubTimeSyncStatus(staleSnapshot))));
        try
        {
            var resp = await client.GetAsync("/api/status");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(JsonValueKind.Null, json.GetProperty("ntpSynchronizedWith").ValueKind);
            Assert.Contains("drift", json.GetProperty("ntpError").GetString() ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_COMP_009_GlobalExceptionMiddleware_Returns_503_Without_Leaking_ConnectionString()
    {
        var (app, client, dir) = await StartTestServerAsync(
            environment: "Production",
            configureServices: services => services.Replace(ServiceDescriptor.Singleton<IControlPlaneStore>(new ThrowingControlPlaneStore())));
        try
        {
            var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = AdminPassword });
            Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
            Assert.Equal("application/problem+json", resp.Content.Headers.ContentType?.MediaType);
            string body = await resp.Content.ReadAsStringAsync();
            Assert.DoesNotContain("supersecret", body, StringComparison.Ordinal);
            Assert.DoesNotContain("db-secret-host", body, StringComparison.Ordinal);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    // =========================================================================
    // BUCKET D: Infra, Deployment, CloudConnectors, Governor, Open-Core & Options
    // =========================================================================

    [Fact]
    public async Task TC_INFRA_002_And_003_Status_ColdStart_FailClosed_And_MaxIngestBatchSize_Honored()
    {
        var (app, client, dir) = await StartTestServerAsync(
            extraConfig: new Dictionary<string, string?>
            {
                ["Siem:StatusColdStartVerifyWaitSeconds"] = "1",
                ["Siem:MaxIngestBatchSize"] = "10"
            },
            configureServices: services => services.Replace(ServiceDescriptor.Singleton<ITamperProofLogStorage>(new SlowOrTamperedStorage(TimeSpan.FromSeconds(5), verifyResult: true))));
        try
        {
            // Cold-start status times out in ~1s and fails closed to Degraded / ChainIntact=false
            var statusResp = await client.GetAsync("/api/status");
            Assert.Equal(HttpStatusCode.OK, statusResp.StatusCode);
            var statusJson = await statusResp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("Degraded", statusJson.GetProperty("status").GetString());
            Assert.False(statusJson.GetProperty("chainIntact").GetBoolean());

            // MaxIngestBatchSize = 10 rejects 11 entries
            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            var batch = Enumerable.Range(0, 11).Select(i => new TumLogEntry { EventName = "TEST.EVENT", Severity = "Information" }).ToList();
            var ingestResp = await client.PostAsJsonAsync("/api/logs/ingest/batch", batch);
            Assert.Equal(HttpStatusCode.BadRequest, ingestResp.StatusCode);
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task TC_INFRA_004_OpenCore_SystemCapabilities_Redaction_And_RetentionFreezePolicy()
    {
        var (app, client, dir) = await StartTestServerAsync(
            configureServices: services => services.Replace(ServiceDescriptor.Singleton<ISystemCapabilitiesProvider>(
                new StubCapabilitiesProvider(new SystemCapabilitiesResult("oss", Array.Empty<string>(), "Licensed Org Secret")))));
        try
        {
            // Unauthenticated -> LicensedOrganization MUST be null
            var anonResp = await client.GetFromJsonAsync<SystemCapabilitiesResult>("/api/system/capabilities");
            Assert.NotNull(anonResp);
            Assert.Equal("oss", anonResp!.Edition);
            Assert.Empty(anonResp.Features);
            Assert.Null(anonResp.LicensedOrganization);

            // Authenticated -> LicensedOrganization visible
            string adminToken = await LoginBearerAsync(client, "admin", AdminPassword);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            var authResp = await client.GetFromJsonAsync<SystemCapabilitiesResult>("/api/system/capabilities");
            Assert.Equal("Licensed Org Secret", authResp!.LicensedOrganization);

            // Default DI IRetentionFreezePolicy is AllowAllRetentionFreezePolicy
            var freeze = app.Services.GetRequiredService<IRetentionFreezePolicy>();
            Assert.IsType<AllowAllRetentionFreezePolicy>(freeze);
            Assert.False(await freeze.IsSegmentFrozenAsync(new DateOnly(2026, 12, 6), TenantIds.Default));
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public void TC_INFRA_005_DeploymentGenerator_Rejects_Yaml_And_Shell_Injection()
    {
        var generator = new DeploymentGeneratorService();
        Assert.Throws<ArgumentException>(() => generator.GenerateBundle(new DeploymentConfigDto
        {
            DomainName = "siem.local\nmalicious: true"
        }));
        Assert.Throws<ArgumentException>(() => generator.GenerateBundle(new DeploymentConfigDto
        {
            NtpServerHost = "pool.ntp.org; rm -rf /"
        }));
    }

    [Fact]
    public async Task TC_INFRA_006_And_007_InfraOrchestrator_Allowlist_And_Unconfigured_FailClosed()
    {
        var orchestrator = new InfraOrchestratorService();

        var badCmd = await orchestrator.ExecuteHostCommandAsync(new HostCommandRequest { NodeId = "node-1", Command = "bash -c id" });
        Assert.False(badCmd.Success);

        var scaleK8s = await orchestrator.ScaleAsync(new CloudScaleRequest { Provider = CloudProviderType.Kubernetes, DesiredReplicas = 2 });
        Assert.False(scaleK8s.Success);
        Assert.True(
            scaleK8s.ProviderAttribution.Contains("OFFLINE_UNCONFIGURED", StringComparison.OrdinalIgnoreCase) ||
            scaleK8s.ProviderAttribution.Contains("UNIMPLEMENTED_KUBERNETES_CLIENT", StringComparison.OrdinalIgnoreCase),
            $"Unexpected Kubernetes ProviderAttribution: '{scaleK8s.ProviderAttribution}'");

        var scaleAws = await orchestrator.ScaleAsync(new CloudScaleRequest { Provider = CloudProviderType.AwsEc2, DesiredReplicas = 2 });
        Assert.False(scaleAws.Success);
        Assert.Contains("OFFLINE_UNCONFIGURED", scaleAws.ProviderAttribution, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TC_INFRA_008_CloudConnectors_Ssrf_Protection_And_Token_Masking()
    {
        string dir = CreateTempDir("qa-infra-008");
        try
        {
            var opts = Options.Create(new SiemServerOptions { StorageDirectory = dir });
            var storage = new SlowOrTamperedStorage(TimeSpan.Zero, true);
            using var httpClient = new HttpClient(new RecordingHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)));
            var service = new CloudConnectorsService(httpClient, storage, opts, NullLogger<CloudConnectorsService>.Instance);

            Assert.Throws<OidcFederationValidationException>(() => service.UpdateConnector("github-audit", new UpdateCloudConnectorRequest
            {
                Enabled = true,
                EndpointUrl = "http://169.254.169.254/latest/meta-data/",
                AccessToken = "ghp_supersecrettoken12345"
            }));

            var updated = service.UpdateConnector("github-audit", new UpdateCloudConnectorRequest
            {
                Enabled = false,
                EndpointUrl = "https://api.github.com",
                TargetScope = "TUMOhm",
                AccessToken = "ghp_supersecrettoken12345"
            });
            Assert.DoesNotContain("ghp_supersecrettoken12345", updated.AccessTokenMasked ?? string.Empty, StringComparison.Ordinal);
        }
        finally { CleanupDir(dir); }
    }

    [Fact]
    public void TC_INFRA_009_SmartSamplingGovernor_Retains_100Percent_Auth_Events_In_Surge()
    {
        var gov = new SmartSamplingGovernor();
        gov.Configure(forceSurge: true, surgeThresholdEps: null, benignSampleRate: 10);

        var authDecision = gov.Evaluate(new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", Severity = "Warning" });
        Assert.False(authDecision.ShouldSampleOut);
        Assert.Equal(1, authDecision.SampleWeight);

        var healthDecisions = Enumerable.Range(0, 20)
            .Select(_ => gov.Evaluate(new TumLogEntry { EventName = "HTTP.REQUEST", Category = LogCategory.SystemDiagnostic, Severity = "Information", RequestPath = "/health" }))
            .ToList();
        Assert.Contains(healthDecisions, d => d.ShouldSampleOut);
    }

    [Fact]
    public async Task TC_INFRA_010_Production_SecurityHeaders_And_Swagger_Disabled()
    {
        var (app, client, dir) = await StartTestServerAsync(environment: "Production");
        try
        {
            var swaggerResp = await client.GetAsync("/swagger/v1/swagger.json");
            Assert.Equal(HttpStatusCode.NotFound, swaggerResp.StatusCode);

            var statusResp = await client.GetAsync("/api/status");
            Assert.Equal(HttpStatusCode.OK, statusResp.StatusCode);
            Assert.Equal("DENY", statusResp.Headers.GetValues("X-Frame-Options").Single());
            Assert.Equal("nosniff", statusResp.Headers.GetValues("X-Content-Type-Options").Single());
            Assert.True(statusResp.Headers.Contains("Content-Security-Policy"));
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }

    [Fact]
    public async Task DecoyRouteMiddleware_Returns_404_On_Decoy_And_Reports_Canary_Auth_Header()
    {
        var stubCanaries = new StubCanaryTokenService();
        var (app, client, dir) = await StartTestServerAsync(
            configureServices: services => services.Replace(ServiceDescriptor.Singleton<ICanaryTokenService>(stubCanaries)));
        try
        {
            var decoyResp = await client.GetAsync("/api/internal/secret-backup");
            Assert.Equal(HttpStatusCode.NotFound, decoyResp.StatusCode);
            Assert.Contains(stubCanaries.Triggers, t => t.Channel == "decoy-route");

            using var req = new HttpRequestMessage(HttpMethod.Get, "/api/auth/me");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "tum_canary_deadbeef1234");
            var credResp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, credResp.StatusCode);
            Assert.Contains(stubCanaries.Triggers, t => t.Channel == "authorization-header");
        }
        finally { await StopTestServerAsync(app, client, dir); }
    }
}
