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
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Log.Core.Models.Ebpf;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Siem.Application.Contracts.Persistence;

namespace Tum.Trust.Security.Tests;

public sealed class RbacPermissionsTests
{
    private static readonly string[] NormalizeInputPermissions = ["SETTINGS:MANAGE", "radar:read", "radar:read"];
    private static readonly string[] UnknownActionPermissions = ["unknown:action"];
    private static readonly string[] AnalystMember = ["analyst"];
    private static readonly string[] AdminMember = ["admin"];
    private sealed class InMemoryUsersControlPlaneHarness : IControlPlaneStore
    {
        private readonly Dictionary<string, ControlPlaneUserRecord> _users = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ControlPlaneRevokedTokenRecord> _revoked = new(StringComparer.Ordinal);
        private readonly Dictionary<string, ControlPlaneSettingRecord> _settings = new(StringComparer.Ordinal);

        public bool FailSettingWrite { get; set; }

        public string BackendName => ControlPlanePersistenceOptions.PostgresBackendName;
        public Task EnsureSchemaAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);

        public IReadOnlyList<ControlPlaneUserRecord> LoadUsers() => _users.Values.ToList();
        public void UpsertUser(ControlPlaneUserRecord user) => _users[user.Username] = user;

        /// <summary>Runs just before a conditional permissions update, to simulate another instance's write.</summary>
        public Action<string>? BeforeConditionalUpdate { get; set; }

        public bool TryUpdatePermissions(string username, IReadOnlyList<string> expected, IReadOnlyList<string> updated, DateTimeOffset updatedAtUtc)
        {
            BeforeConditionalUpdate?.Invoke(username);
            if (!_users.TryGetValue(username, out var row) || !row.Permissions.SequenceEqual(expected))
            {
                return false;
            }

            _users[username] = row with { Permissions = updated.ToArray(), UpdatedAtUtc = updatedAtUtc };
            return true;
        }
        public bool DeleteUser(string username) => _users.Remove(username);

        public IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc)
            => _revoked.Values.Where(r => r.ExpiresAtUtc > nowUtc).ToList();
        public void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token) => _revoked[token.Jti] = token;
        public int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc) => 0;

        public ControlPlaneSettingRecord? LoadSettingJson(string settingKey)
            => _settings.TryGetValue(settingKey, out var value) ? value : null;
        public void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc)
        {
            if (FailSettingWrite)
            {
                throw new InvalidOperationException("Simulated group persistence failure.");
            }
            _settings[settingKey] = new ControlPlaneSettingRecord
            {
                SettingKey = settingKey,
                SettingValueJson = jsonValue,
                UpdatedBy = updatedBy,
                UpdatedAtUtc = updatedAtUtc
            };
        }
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

    private static async Task<(WebApplication App, HttpClient Client)> StartTestServerAsync(string storageDir)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = storageDir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_fast_rbac_test",
            ["Auth:SigningKey"] = "rbac-integration-test-signing-key-32-bytes-minimum!!",
            ["Auth:AdminPassword"] = "RbacAdmin!2026",
            ["Auth:AnalystPassword"] = "RbacAnalyst!2026",
            ["Auth:AuditorPassword"] = "RbacAuditor!2026"
        });

        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(AuthController).Assembly);

        var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();

        var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        return (app, client);
    }

    private static async Task<LoginResponse> LoginAsAsync(HttpClient client, string username, string password)
    {
        client.DefaultRequestHeaders.Authorization = null;
        var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Username = username,
            Password = password
        });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var payload = await resp.Content.ReadFromJsonAsync<LoginResponse>();
        Assert.NotNull(payload);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", payload!.Token);
        return payload;
    }

    [Fact]
    public void A_Name_Recreated_During_The_Upgrade_Gets_A_New_Identity_And_Old_Tokens_Stop_Validating()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var before = SiemPermissions.RoleTemplates[AdminUserRoles.SocAnalyst].Where(c => c != SiemPermissions.HuntingRun && c != SiemPermissions.OtRead).ToArray();
        ControlPlaneUserRecord Row(DateTimeOffset created, string[] permissions)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            return new ControlPlaneUserRecord
            {
                Username = "reused.name", Salt = salt, PasswordHash = Rfc2898DeriveBytes.Pbkdf2("ReusePass!2026", salt, 120_000, HashAlgorithmName.SHA256, 32),
                FullName = "Reused", Role = AdminUserRoles.SocAnalyst, IsActive = true, Permissions = permissions,
                CreatedAtUtc = created, UpdatedAtUtc = created
            };
        }

        var harness = new InMemoryUsersControlPlaneHarness();
        harness.UpsertUser(Row(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), before));
        var replicaB = AuthService.CreateWithUsers(NullLogger<AuthService>.Instance, Array.Empty<AuthBootstrapUser>(), signingKey: key, controlPlaneStore: harness);
        string oldToken = replicaB.Authenticate(new LoginRequest { Username = "reused.name", Password = "ReusePass!2026" })!.Token;

        // Replica A starts its upgrade from the old row; meanwhile the name is deleted and recreated as a new account.
        harness.UpsertUser(Row(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), before));
        harness.UpsertSettingJson("rbac.templates.version", "2", "test", DateTimeOffset.UtcNow);
        var recreated = Row(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero), before.Where(c => c != SiemPermissions.AgentsRead).ToArray());
        harness.BeforeConditionalUpdate = name => harness.UpsertUser(recreated);
        var replicaA = AuthService.CreateWithUsers(NullLogger<AuthService>.Instance, Array.Empty<AuthBootstrapUser>(), signingKey: key, controlPlaneStore: harness);

        Assert.Null(replicaA.ValidateToken(oldToken));   // the deleted account's token does not carry over to the new one
        var fresh = replicaA.Authenticate(new LoginRequest { Username = "reused.name", Password = "ReusePass!2026" });
        Assert.NotNull(replicaA.ValidateToken(fresh!.Token));
        Assert.DoesNotContain(SiemPermissions.AgentsRead, fresh.User.Permissions);
    }

    [Fact]
    public void The_Postgres_Template_Upgrade_Runs_Once_And_Never_Overwrites_A_Concurrent_Change()
    {
        var analystBefore = SiemPermissions.RoleTemplates[AdminUserRoles.SocAnalyst].Where(c => c != SiemPermissions.HuntingRun && c != SiemPermissions.OtRead).ToArray();
        ControlPlaneUserRecord Row(string name, string[] permissions)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            return new ControlPlaneUserRecord
            {
                Username = name, Salt = salt, PasswordHash = Rfc2898DeriveBytes.Pbkdf2("UpgradePass!2026", salt, 120_000, HashAlgorithmName.SHA256, 32),
                FullName = name, Role = AdminUserRoles.SocAnalyst, IsActive = true, Permissions = permissions,
                CreatedAtUtc = DateTimeOffset.UtcNow, UpdatedAtUtc = DateTimeOffset.UtcNow
            };
        }

        var harness = new InMemoryUsersControlPlaneHarness();
        harness.UpsertUser(Row("old.analyst", analystBefore));
        harness.UpsertUser(Row("raced.analyst", analystBefore));
        harness.UpsertUser(Row("raced.second", analystBefore));
        var revokedByOtherReplica = analystBefore.Where(c => c != SiemPermissions.AgentsRead).ToArray();
        harness.BeforeConditionalUpdate = name =>
        {
            if (name is "raced.analyst" or "raced.second")
            {
                harness.UpsertUser(Row(name, revokedByOtherReplica));   // another instance saved a change meanwhile
            }
        };

        var first = AuthService.CreateWithUsers(NullLogger<AuthService>.Instance, Array.Empty<AuthBootstrapUser>(), controlPlaneStore: harness);
        var upgraded = first.Authenticate(new LoginRequest { Username = "old.analyst", Password = "UpgradePass!2026" });
        Assert.Contains(SiemPermissions.HuntingRun, upgraded!.User.Permissions);
        Assert.Contains(SiemPermissions.HuntingRun, harness.LoadUsers().Single(u => u.Username == "old.analyst").Permissions);
        Assert.Contains(SiemPermissions.OtRead, upgraded!.User.Permissions);
        Assert.Contains(SiemPermissions.OtRead, harness.LoadUsers().Single(u => u.Username == "old.analyst").Permissions);
        Assert.Equal(revokedByOtherReplica, harness.LoadUsers().Single(u => u.Username == "raced.analyst").Permissions);   // not overwritten
        // ...and this process authorizes from the row as it is now, so the other replica's revocation applies here too.
        var raced = first.Authenticate(new LoginRequest { Username = "raced.analyst", Password = "UpgradePass!2026" });
        Assert.DoesNotContain(SiemPermissions.AgentsRead, raced!.User.Permissions);
        // A second conflict, changed only after the first was reconciled, is read afresh too.
        var racedSecond = first.Authenticate(new LoginRequest { Username = "raced.second", Password = "UpgradePass!2026" });
        Assert.DoesNotContain(SiemPermissions.AgentsRead, racedSecond!.User.Permissions);
        Assert.Equal("4", harness.LoadSettingJson("rbac.templates.version")!.SettingValueJson);

        // After the marker, an administrator's revocation of the new code is never undone by a reload.
        harness.BeforeConditionalUpdate = null;
        harness.UpsertUser(Row("old.analyst", analystBefore));
        var second = AuthService.CreateWithUsers(NullLogger<AuthService>.Instance, Array.Empty<AuthBootstrapUser>(), controlPlaneStore: harness);
        Assert.DoesNotContain(SiemPermissions.HuntingRun, second.Authenticate(new LoginRequest { Username = "old.analyst", Password = "UpgradePass!2026" })!.User.Permissions);
        Assert.DoesNotContain(SiemPermissions.OtRead, second.Authenticate(new LoginRequest { Username = "old.analyst", Password = "UpgradePass!2026" })!.User.Permissions);
    }

    [Fact]
    public void Accounts_Saved_With_The_Previous_Role_Template_Gain_Permissions_Added_Since_But_Custom_Lists_Do_Not()
    {
        var analystBefore = SiemPermissions.RoleTemplates[AdminUserRoles.SocAnalyst].Where(c => c != SiemPermissions.HuntingRun && c != SiemPermissions.OtRead).ToList();
        var promoted = SiemPermissions.ResolveEffectivePermissions(AdminUserRoles.SocAnalyst, analystBefore, promotePreviousTemplate: true);
        Assert.Contains(SiemPermissions.HuntingRun, promoted);
        Assert.Contains(SiemPermissions.OtRead, promoted);

        var adminBefore = SiemPermissions.RoleTemplates[AdminUserRoles.Administrator]
            .Where(c => c != SiemPermissions.HuntingRun && c != SiemPermissions.OtRead && c != SiemPermissions.OtManage && c != SiemPermissions.PurpleOperate).ToList();
        Assert.Equal(39, SiemPermissions.ResolveEffectivePermissions(AdminUserRoles.Administrator, adminBefore, promotePreviousTemplate: true).Count);

        // Saved at template version 3: only purple:operate (version 4) is added, and a v3 list missing an older code is custom.
        var adminAtV3 = SiemPermissions.RoleTemplates[AdminUserRoles.Administrator].Where(c => c != SiemPermissions.PurpleOperate).ToList();
        Assert.Contains(SiemPermissions.PurpleOperate, SiemPermissions.ResolveEffectivePermissions(AdminUserRoles.Administrator, adminAtV3, promotePreviousTemplate: true, savedTemplateVersion: 3));
        Assert.DoesNotContain(SiemPermissions.PurpleOperate, SiemPermissions.ResolveEffectivePermissions(AdminUserRoles.Administrator, adminBefore, promotePreviousTemplate: true, savedTemplateVersion: 3));
        Assert.DoesNotContain(SiemPermissions.PurpleOperate, SiemPermissions.RoleTemplates[AdminUserRoles.SocAnalyst]);   // Administrator template only

        var custom = analystBefore.Skip(1).ToList();   // an administrator trimmed this analyst's grants
        Assert.Equal(custom.OrderBy(c => c), SiemPermissions.ResolveEffectivePermissions(AdminUserRoles.SocAnalyst, custom, promotePreviousTemplate: true).OrderBy(c => c));

        // Saved by this release (no promotion): an administrator's revocation of hunting:run or ot:read survives every reload.
        Assert.DoesNotContain(SiemPermissions.HuntingRun, SiemPermissions.ResolveEffectivePermissions(AdminUserRoles.SocAnalyst, analystBefore));
        Assert.DoesNotContain(SiemPermissions.OtRead, SiemPermissions.ResolveEffectivePermissions(AdminUserRoles.SocAnalyst, analystBefore));
    }

    [Fact]
    public void SiemPermissions_Catalog_And_RoleTemplates_Should_Match_39_Canonical_Permissions()
    {
        Assert.Equal(39, SiemPermissions.AllCodes.Count);
        Assert.Equal(39, SiemPermissions.Catalog.Count);
        Assert.Equal(39, SiemPermissions.AllCodes.Distinct(StringComparer.Ordinal).Count());

        Assert.Equal(39, SiemPermissions.RoleTemplates[AdminUserRoles.Administrator].Count);
        Assert.Equal(14, SiemPermissions.RoleTemplates[AdminUserRoles.SocAnalyst].Count);
        Assert.Equal(8, SiemPermissions.RoleTemplates[AdminUserRoles.ComplianceAuditor].Count);

        string[] expectedAuditor =
        [
            SiemPermissions.RadarRead,
            SiemPermissions.LogsRead,
            SiemPermissions.IncidentsRead,
            SiemPermissions.RulesRead,
            SiemPermissions.PostureRead,
            SiemPermissions.ComplianceRead,
            SiemPermissions.AuditRead,
            SiemPermissions.AuditExport
        ];
        Assert.Equal(expectedAuditor, SiemPermissions.RoleTemplates[AdminUserRoles.ComplianceAuditor]);

        Assert.True(SiemPermissions.TryNormalizePermissions(
            NormalizeInputPermissions,
            out var normalized,
            out var invalid));
        Assert.Empty(invalid);
        Assert.Equal(new[] { SiemPermissions.RadarRead, SiemPermissions.SettingsManage }, normalized);

        Assert.False(SiemPermissions.TryNormalizePermissions(
            new[] { SiemPermissions.RadarRead, "bogus:permission" },
            out _,
            out var invalidCodes));
        Assert.Contains("bogus:permission", invalidCodes);
    }

    [Fact]
    public void AuthService_Should_Inherit_RoleDefaults_From_LegacyJson_And_EmptyPostgresRow_And_Persist_CustomPermissions()
    {
        string dir = CreateTempDir("rbac_legacy_compat");
        try
        {
            // 1. Legacy users_registry.json without permissions field
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] hash = Rfc2898DeriveBytes.Pbkdf2("LegacyPass!2026", salt, 120_000, HashAlgorithmName.SHA256, 32);

            string legacyJson = JsonSerializer.Serialize(new[]
            {
                new
                {
                    username = "legacy.auditor",
                    saltBase64 = Convert.ToBase64String(salt),
                    passwordHashBase64 = Convert.ToBase64String(hash),
                    fullName = "Legacy Auditor",
                    role = "ComplianceAuditor",
                    department = "Legal",
                    isActive = true,
                    createdAtUtc = DateTimeOffset.UtcNow,
                    updatedAtUtc = DateTimeOffset.UtcNow
                }
            });
            File.WriteAllText(Path.Combine(dir, "users_registry.json"), legacyJson, Encoding.UTF8);

            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = dir,
                    ["Auth:SigningKey"] = "legacy-compat-signing-key-32-bytes-minimum!!!!",
                    ["Auth:AdminPassword"] = "AdminPass!2026"
                })
                .Build();

            var auth1 = new AuthService(NullLogger<AuthService>.Instance, config);
            var legacyLogin = auth1.Authenticate(new LoginRequest { Username = "legacy.auditor", Password = "LegacyPass!2026" });
            Assert.NotNull(legacyLogin);
            Assert.Equal(SiemPermissions.RoleTemplates[AdminUserRoles.ComplianceAuditor], legacyLogin!.User.Permissions);

            // 2. Create user with custom permissions -> persisted in users_registry.json across restart
            var customPerms = new[] { SiemPermissions.RadarRead, SiemPermissions.DeploymentRead };
            var (created, createErr) = auth1.CreateUser(new CreateUserRequest
            {
                Username = "infra.viewer",
                Password = "ViewerPass!2026",
                FullName = "Infra Viewer",
                Role = AdminUserRoles.ComplianceAuditor,
                Permissions = customPerms
            });
            Assert.Null(createErr);
            Assert.NotNull(created);
            Assert.Equal(customPerms, created!.Permissions);

            var auth2 = new AuthService(NullLogger<AuthService>.Instance, config);
            var viewerLogin = auth2.Authenticate(new LoginRequest { Username = "infra.viewer", Password = "ViewerPass!2026" });
            Assert.NotNull(viewerLogin);
            Assert.Equal(customPerms, viewerLogin!.User.Permissions);

            // 3. Control-plane store row with empty Permissions inherits role defaults; custom permissions persist
            var harness = new InMemoryUsersControlPlaneHarness();
            harness.UpsertUser(new ControlPlaneUserRecord
            {
                Username = "pg.legacy.admin",
                Salt = salt,
                PasswordHash = hash,
                FullName = "PG Legacy Admin",
                Role = AdminUserRoles.Administrator,
                IsActive = true,
                Permissions = Array.Empty<string>(),
                CreatedAtUtc = DateTimeOffset.UtcNow,
                UpdatedAtUtc = DateTimeOffset.UtcNow
            });

            var pgAuth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                Array.Empty<AuthBootstrapUser>(),
                controlPlaneStore: harness);

            var pgLegacyLogin = pgAuth.Authenticate(new LoginRequest { Username = "pg.legacy.admin", Password = "LegacyPass!2026" });
            Assert.NotNull(pgLegacyLogin);
            Assert.Equal(39, pgLegacyLogin!.User.Permissions.Count);

            var (_, pgCreateErr) = pgAuth.CreateUser(new CreateUserRequest
            {
                Username = "pg.custom",
                Password = "CustomPass!2026",
                Role = AdminUserRoles.SocAnalyst,
                Permissions = new[] { SiemPermissions.LogsRead, SiemPermissions.AlertsManage }
            });
            Assert.Null(pgCreateErr);

            var pgAuthReloaded = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                Array.Empty<AuthBootstrapUser>(),
                controlPlaneStore: harness);
            var reloadedCustom = pgAuthReloaded.GetUsers().Single(u => u.Username == "pg.custom");
            Assert.Equal(new[] { SiemPermissions.LogsRead, SiemPermissions.AlertsManage }, reloadedCustom.Permissions);

            // 4. Verify PostgresControlPlaneStore schema & SQL include permissions_json
            var schemaField = typeof(PostgresControlPlaneStore).GetField("SchemaStatements", BindingFlags.NonPublic | BindingFlags.Static)!;
            string combinedSchema = string.Join("\n", (string[])schemaField.GetValue(null)!);
            Assert.Contains("ADD COLUMN IF NOT EXISTS permissions_json JSONB NOT NULL DEFAULT '[]'::jsonb", combinedSchema, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task HttpPipeline_Should_Enforce_ComplianceAuditor_And_SocAnalyst_Boundaries()
    {
        string dir = CreateTempDir("rbac_http_boundaries");
        WebApplication? app = null;
        try
        {
            var (startedApp, client) = await StartTestServerAsync(dir);
            app = startedApp;
            using (client)
            {
                // Unauthenticated request to permission catalog -> 401
                Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/users/permissions")).StatusCode);

                // =============================================================
                // 1. ComplianceAuditor: read-only audit scope; 403 on write/ingest/agents/ai/deployment/settings
                // =============================================================
                var auditorLogin = await LoginAsAsync(client, "auditor", "RbacAuditor!2026");
                Assert.Equal(8, auditorLogin.User.Permissions.Count);

                // Allowed (200 OK)
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/dashboard/summary")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/audit/web")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/dashboard/attack-graph")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/dashboard/compliance")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/logs/live")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/logs/query")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/receipts/root")).StatusCode);
                Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/dataset/catalog")).StatusCode);   // demo tools off by default
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/incidents")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/sigma/rules")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/posture/sca")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/compliance/policy")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/compliance/pdpa/events")).StatusCode);

                // Forbidden (403)
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry { EventName = "TEST" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/v1/receipts/record", new ReceiptSubmissionRequest
                {
                    ReceiptId = "r1",
                    TransactionRef = "tx-1",
                    IssuerDid = "did:tum:test",
                    PayloadHash = "0000",
                    SignatureHex = "0000"
                })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/dataset/load", new LoadDatasetRequest())).StatusCode);
                Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsync("/api/dataset/purge", null)).StatusCode);   // no purge endpoint
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest { Title = "T", Severity = "High" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PatchAsJsonAsync("/api/incidents/INC-1", new UpdateIncidentRequest { Status = "investigating" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.DeleteAsync("/api/incidents/INC-1")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/decoders")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/decoders/parse", new ParseRawLogRequest { RawLog = "test" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/decoders/ingest", new IngestRawLogsRequest { RawLog = "test" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/posture/cve/scan", new CveScanRequest())).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/agents")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest { Hostname = "h1" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/ebpf/files/status")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/ebpf/files/tampering-alerts")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/ebpf/files/event", new EbpfFileTraceRaw { FilePath = "/etc/passwd" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/ebpf/files/baseline", new RegisterBaselineRequest { FilePath = "/bin/ls", ExpectedSha256 = "abc" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/ai/config")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/ai/analyze", new AnalyzeAttackRequest())).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync("/api/ai/config", new UpdateAiProviderConfigRequest())).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync("/api/compliance/policy", new UpdateCompliancePolicyRequest())).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/deployment/presets")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/deployment/generate", new DeploymentConfigDto())).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/infra/nodes")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/infra/orchestrate/command", new HostCommandRequest { Command = "uptime" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/governor/status")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/governor/configure", new ConfigureGovernorRequest())).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/users")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/users/permissions")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/alerts/channels")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/settings/system")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync("/api/settings/system", new UpdateSystemSettingsRequest())).StatusCode);

                // =============================================================
                // 2. SOCAnalyst: operational read/triage; 403 on users/settings/alerts/rules:write/agents:manage/deployment/infra
                // =============================================================
                var analystLogin = await LoginAsAsync(client, "analyst", "RbacAnalyst!2026");
                Assert.Equal(14, analystLogin.User.Permissions.Count);

                // Allowed
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/dashboard/summary")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/logs/live")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry { EventName = "SOC.EVENT", PayloadSanitized = "ok" })).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/decoders")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/agents")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/ebpf/files/status")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/ai/config")).StatusCode);
                Assert.Equal(HttpStatusCode.Created, (await client.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest { Title = "Analyst Finding", Severity = "High" })).StatusCode);

                // Forbidden (403)
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/users")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/audit/web")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/users/permissions")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/settings/system")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync("/api/settings/system", new UpdateSystemSettingsRequest { WormRetentionDays = 180 })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/alerts/channels")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.DeleteAsync("/api/incidents/INC-NONEXISTENT")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PatchAsJsonAsync("/api/sigma/rules/rule-1/toggle", new ToggleSigmaRuleRequest { Enabled = false })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.DeleteAsync("/api/sigma/rules/rule-1")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest { Hostname = "node-1" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.DeleteAsync("/api/agents/agt-1")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/ebpf/files/event", new EbpfFileTraceRaw { FilePath = "/etc/shadow" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/ebpf/files/baseline", new RegisterBaselineRequest { FilePath = "/bin/sh", ExpectedSha256 = "abc" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync("/api/ai/config", new UpdateAiProviderConfigRequest())).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync("/api/ai/test", null)).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync("/api/compliance/policy", new UpdateCompliancePolicyRequest())).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/deployment/presets")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/infra/nodes")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/infra/nodes/register", new HostNodeMetrics { NodeId = "n1" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/governor/status")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/governor/configure", new ConfigureGovernorRequest())).StatusCode);
                Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsync("/api/dataset/purge", null)).StatusCode);   // no purge endpoint
            }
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

    [Fact]
    public async Task HttpPipeline_Should_Support_CustomPermissionGrants_RejectInvalidCodes_And_ProtectLastAdmin()
    {
        string dir = CreateTempDir("rbac_http_overrides");
        WebApplication? app = null;
        try
        {
            var (startedApp, client) = await StartTestServerAsync(dir);
            app = startedApp;
            using (client)
            {
                var adminLogin = await LoginAsAsync(client, "admin", "RbacAdmin!2026");
                Assert.Equal(39, adminLogin.User.Permissions.Count);

                // 1. GET /api/users/permissions returns catalog + role templates
                var catalogResp = await client.GetAsync("/api/users/permissions");
                Assert.Equal(HttpStatusCode.OK, catalogResp.StatusCode);
                var catalog = await catalogResp.Content.ReadFromJsonAsync<PermissionCatalogResponse>();
                Assert.NotNull(catalog);
                Assert.Equal(39, catalog!.Permissions.Count);
                Assert.Equal(3, catalog.RoleTemplates.Count);

                // 2. Creating a user with an invalid permission code fails closed with 400 Bad Request
                var invalidCreateResp = await client.PostAsJsonAsync("/api/users", new CreateUserRequest
                {
                    Username = "bad.perm.user",
                    Password = "ValidPassword!2026",
                    FullName = "Invalid Perm User",
                    Role = AdminUserRoles.SocAnalyst,
                    Permissions = new[] { SiemPermissions.RadarRead, "super:root" }
                });
                Assert.Equal(HttpStatusCode.BadRequest, invalidCreateResp.StatusCode);

                // 3. Updating a user with an invalid permission code fails closed with 400 Bad Request
                var invalidUpdateResp = await client.PutAsJsonAsync("/api/users/auditor", new UpdateUserRequest
                {
                    Permissions = UnknownActionPermissions
                });
                Assert.Equal(HttpStatusCode.BadRequest, invalidUpdateResp.StatusCode);

                // 4. Last active Administrator cannot remove users:manage from themselves -> 400 Bad Request
                var selfStripResp = await client.PutAsJsonAsync("/api/users/admin", new UpdateUserRequest
                {
                    Permissions = new[] { SiemPermissions.RadarRead, SiemPermissions.LogsRead }
                });
                Assert.Equal(HttpStatusCode.BadRequest, selfStripResp.StatusCode);
                string selfStripBody = await selfStripResp.Content.ReadAsStringAsync();
                Assert.Contains("users:manage", selfStripBody, StringComparison.OrdinalIgnoreCase);

                // Admin still retains users:manage
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/users")).StatusCode);

                // 5. Grant custom permission override: give ComplianceAuditor 'deployment:read' + 'settings:read'
                var createCustomResp = await client.PostAsJsonAsync("/api/users", new CreateUserRequest
                {
                    Username = "custom.ops",
                    Password = "CustomOps!2026",
                    FullName = "Custom Ops Auditor",
                    Role = AdminUserRoles.ComplianceAuditor,
                    Permissions = new[]
                    {
                        SiemPermissions.RadarRead,
                        SiemPermissions.DeploymentRead,
                        SiemPermissions.SettingsRead
                    }
                });
                Assert.Equal(HttpStatusCode.Created, createCustomResp.StatusCode);
                var createdUser = await createCustomResp.Content.ReadFromJsonAsync<ManagedUserDto>();
                Assert.NotNull(createdUser);
                Assert.Equal(3, createdUser!.Permissions.Count);

                // Login as custom.ops -> immediate enforcement of granted & denied permissions
                var customLogin = await LoginAsAsync(client, "custom.ops", "CustomOps!2026");
                Assert.Equal(
                    new[] { SiemPermissions.RadarRead, SiemPermissions.DeploymentRead, SiemPermissions.SettingsRead },
                    customLogin.User.Permissions);

                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/dashboard/summary")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/deployment/presets")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/infra/nodes")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/settings/system")).StatusCode);
                // Denied: has settings:read (not settings:manage), so PUT fails 403
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync("/api/settings/system", new UpdateSystemSettingsRequest { WormRetentionDays = 180 })).StatusCode);
                // Denied because not in custom permissions (even though standard ComplianceAuditor has logs:read!)
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/logs/live")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/infra/orchestrate/command", new HostCommandRequest { Command = "uptime" })).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/users")).StatusCode);

                // 6. Admin updates custom.ops permissions dynamically -> takes effect immediately on re-login
                await LoginAsAsync(client, "admin", "RbacAdmin!2026");
                var updateCustomResp = await client.PutAsJsonAsync("/api/users/custom.ops", new UpdateUserRequest
                {
                    Permissions = new[] { SiemPermissions.LogsRead }
                });
                Assert.Equal(HttpStatusCode.OK, updateCustomResp.StatusCode);

                var customRelogin = await LoginAsAsync(client, "custom.ops", "CustomOps!2026");
                Assert.Equal(new[] { SiemPermissions.LogsRead }, customRelogin.User.Permissions);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/logs/live")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/deployment/presets")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/settings/system")).StatusCode);
            }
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

    [Fact]
    public async Task HttpPipeline_Should_Create_UpdatePermissions_ManageMembers_And_Delete_RbacPermissionGroups()
    {
        string dir = CreateTempDir("rbac_groups_http");
        WebApplication? app = null;
        try
        {
            var (startedApp, client) = await StartTestServerAsync(dir);
            app = startedApp;
            using (client)
            {
                await LoginAsAsync(client, "admin", "RbacAdmin!2026");

                // 1. Create permission group assigning audit:read + deployment:read to analyst
                var createResp = await client.PostAsJsonAsync("/api/users/groups", new UpsertPermissionGroupRequest
                {
                    Name = "SOC Tier-2 Audit",
                    Description = "Extended audit and deployment view for tier-2 responders",
                    Permissions = new[] { SiemPermissions.AuditRead, SiemPermissions.DeploymentRead },
                    MemberUsernames = AnalystMember
                });
                Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
                var created = await createResp.Content.ReadFromJsonAsync<PermissionGroupDto>();
                Assert.NotNull(created);
                Assert.Equal("soc-tier-2-audit", created!.GroupId);
                Assert.Single(created.MemberUsernames, "analyst");

                // Verify analyst immediately inherits group permissions on login & requests
                await LoginAsAsync(client, "analyst", "RbacAnalyst!2026");
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/audit/web")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/deployment/presets")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/settings/system")).StatusCode);

                // 2. Admin edits group: remove deployment:read, add settings:read
                await LoginAsAsync(client, "admin", "RbacAdmin!2026");
                var updateResp = await client.PutAsJsonAsync($"/api/users/groups/{created.GroupId}", new UpsertPermissionGroupRequest
                {
                    Name = "SOC Tier-2 Audit Updated",
                    Description = "Auditing + System read-only view",
                    Permissions = new[] { SiemPermissions.AuditRead, SiemPermissions.SettingsRead },
                    MemberUsernames = AnalystMember
                });
                Assert.Equal(HttpStatusCode.OK, updateResp.StatusCode);

                await LoginAsAsync(client, "analyst", "RbacAnalyst!2026");
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/audit/web")).StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/settings/system")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/deployment/presets")).StatusCode);

                // 3. Admin removes analyst from group -> group-granted permissions revoked immediately
                await LoginAsAsync(client, "admin", "RbacAdmin!2026");
                var removeMemberResp = await client.DeleteAsync($"/api/users/groups/{created.GroupId}/members/analyst");
                Assert.Equal(HttpStatusCode.OK, removeMemberResp.StatusCode);

                await LoginAsAsync(client, "analyst", "RbacAnalyst!2026");
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/audit/web")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/settings/system")).StatusCode);

                // 4. Re-add analyst, verify restoration, then delete the entire group -> permissions revoked
                await LoginAsAsync(client, "admin", "RbacAdmin!2026");
                Assert.Equal(HttpStatusCode.OK, (await client.PostAsync($"/api/users/groups/{created.GroupId}/members/analyst", null)).StatusCode);

                await LoginAsAsync(client, "analyst", "RbacAnalyst!2026");
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/audit/web")).StatusCode);

                await LoginAsAsync(client, "admin", "RbacAdmin!2026");
                Assert.Equal(HttpStatusCode.OK, (await client.DeleteAsync($"/api/users/groups/{created.GroupId}")).StatusCode);

                // Verify custom.ops cannot delete user when lacking users:delete even if granted users:read
                await LoginAsAsync(client, "admin", "RbacAdmin!2026");
                var userReadGroup = await client.PostAsJsonAsync("/api/users/groups", new UpsertPermissionGroupRequest
                {
                    Name = "User Directory ReadOnly",
                    Permissions = new[] { SiemPermissions.UsersRead },
                    MemberUsernames = AnalystMember
                });
                Assert.Equal(HttpStatusCode.Created, userReadGroup.StatusCode);
                var readGrpDto = await userReadGroup.Content.ReadFromJsonAsync<PermissionGroupDto>();

                await LoginAsAsync(client, "analyst", "RbacAnalyst!2026");
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/users")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.DeleteAsync("/api/users/auditor")).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/users/groups", new UpsertPermissionGroupRequest { Name = "Unauthorized Group" })).StatusCode);

                await LoginAsAsync(client, "admin", "RbacAdmin!2026");
                Assert.Equal(HttpStatusCode.OK, (await client.DeleteAsync($"/api/users/groups/{readGrpDto!.GroupId}")).StatusCode);

                var groupsAfter = await client.GetFromJsonAsync<List<PermissionGroupDto>>("/api/users/groups");
                Assert.NotNull(groupsAfter);
                Assert.Empty(groupsAfter!);

                await LoginAsAsync(client, "analyst", "RbacAnalyst!2026");
                Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/audit/web")).StatusCode);
            }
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

    [Fact]
    public async Task AuthService_And_UsersController_Should_Enforce_Explicit22Perms_GroupEscalation_LastManager_And_409Conflict()
    {
        string dir = CreateTempDir("rbac_cr39_fixes");
        WebApplication? app = null;
        try
        {
            var (startedApp, client) = await StartTestServerAsync(dir);
            app = startedApp;
            var auth = app.Services.GetRequiredService<IAuthService>();

            // 1. Explicit 22-code Admin created via CreateUser must NOT be promoted to 35 permissions
            var legacy22 = new[]
            {
                SiemPermissions.RadarRead, SiemPermissions.LogsRead, SiemPermissions.LogsIngest,
                SiemPermissions.IncidentsRead, SiemPermissions.IncidentsWrite, SiemPermissions.RulesRead,
                SiemPermissions.RulesWrite, SiemPermissions.DecodersRead, SiemPermissions.PostureRead,
                SiemPermissions.PostureScan, SiemPermissions.AgentsRead, SiemPermissions.AgentsManage,
                SiemPermissions.AiAnalyze, SiemPermissions.AiConfigure, SiemPermissions.ComplianceRead,
                SiemPermissions.ComplianceWrite, SiemPermissions.AuditRead, SiemPermissions.AuditExport,
                SiemPermissions.IntegrationsRead, SiemPermissions.IntegrationsOperate,
                SiemPermissions.DeploymentRead, SiemPermissions.UsersManage
            };
            var (restrictedAdmin, createErr) = auth.CreateUser(new CreateUserRequest
            {
                Username = "restricted.admin",
                Password = "RestrictedAdmin!2026",
                Role = AdminUserRoles.Administrator,
                Permissions = legacy22
            }, "admin");
            Assert.Null(createErr);
            Assert.NotNull(restrictedAdmin);
            Assert.Equal(22, restrictedAdmin!.Permissions.Count);
            Assert.DoesNotContain(SiemPermissions.GroupsManage, restrictedAdmin.Permissions);

            // 2. Non-admin with users:manage + groups:manage cannot grant unheld permissions via role change or group membership
            var (subManager, subErr) = auth.CreateUser(new CreateUserRequest
            {
                Username = "sub.mgr",
                Password = "SubManager!2026",
                Role = AdminUserRoles.SocAnalyst,
                Permissions = new[] { SiemPermissions.UsersRead, SiemPermissions.UsersManage, SiemPermissions.GroupsManage, SiemPermissions.LogsRead }
            }, "admin");
            Assert.Null(subErr);
            Assert.NotNull(subManager);

            var (_, privErr) = auth.CreatePermissionGroup(new UpsertPermissionGroupRequest
            {
                GroupId = "high-priv",
                Name = "High Priv",
                Permissions = new[] { SiemPermissions.SettingsManage }
            }, "admin");
            Assert.Null(privErr);

            var (_, roleEscErr) = auth.UpdateUser("auditor", new UpdateUserRequest { Role = AdminUserRoles.SocAnalyst }, "sub.mgr");
            Assert.NotNull(roleEscErr);
            Assert.Contains("Privilege escalation blocked", roleEscErr, StringComparison.OrdinalIgnoreCase);

            var (_, grpEscErr) = auth.AddUserToGroup("high-priv", "auditor", "sub.mgr");
            Assert.NotNull(grpEscErr);
            Assert.Contains("Privilege escalation blocked", grpEscErr, StringComparison.OrdinalIgnoreCase);

            // 3. Last-manager guard: create mgr-group first, then strip direct users:manage so mgr-group is the sole source
            var (_, mgrGrpErr) = auth.CreatePermissionGroup(new UpsertPermissionGroupRequest
            {
                GroupId = "mgr-group",
                Name = "Managers Group",
                Permissions = new[] { SiemPermissions.UsersManage, SiemPermissions.GroupsManage, SiemPermissions.UsersRead },
                MemberUsernames = AdminMember
            }, "admin");
            Assert.Null(mgrGrpErr);

            Assert.Null(auth.UpdateUser("admin", new UpdateUserRequest { Permissions = new[] { SiemPermissions.LogsRead } }, "admin").Error);
            Assert.Null(auth.UpdateUser("restricted.admin", new UpdateUserRequest { Permissions = new[] { SiemPermissions.LogsRead } }, "admin").Error);
            Assert.Null(auth.UpdateUser("sub.mgr", new UpdateUserRequest { Permissions = new[] { SiemPermissions.LogsRead } }, "admin").Error);

            // Retaining users:manage while clearing MemberUsernames must be rejected
            var (_, retainedErr) = auth.UpdatePermissionGroup("mgr-group", new UpsertPermissionGroupRequest
            {
                Name = "Managers Group",
                Permissions = new[] { SiemPermissions.UsersManage, SiemPermissions.GroupsManage, SiemPermissions.UsersRead },
                MemberUsernames = Array.Empty<string>()
            }, "admin");
            Assert.NotNull(retainedErr);
            Assert.Contains("users:manage", retainedErr, StringComparison.OrdinalIgnoreCase);

            await LoginAsAsync(client, "admin", "RbacAdmin!2026");
            var removeResp = await client.DeleteAsync("/api/users/groups/mgr-group/members/admin");
            Assert.Equal(HttpStatusCode.Conflict, removeResp.StatusCode);

            var deleteGrpResp = await client.DeleteAsync("/api/users/groups/mgr-group");
            Assert.Equal(HttpStatusCode.Conflict, deleteGrpResp.StatusCode);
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

    [Fact]
    public void AuthService_Should_Load_BomPrefixed_GroupsJson_And_Keep_DeleteUser_Retryable_On_GroupFailure()
    {
        string dir = CreateTempDir("rbac_bom_and_rollback");
        try
        {
            // 1. UTF-8 BOM-prefixed permission_groups.json must deserialize cleanly without dropping group grants
            var bootstrap = new[]
            {
                new AuthBootstrapUser { Username = "admin", Password = "AdminPassword#2026", Role = AdminUserRoles.Administrator },
                new AuthBootstrapUser { Username = "analyst", Password = "AnalystPassword#2026", Role = AdminUserRoles.SocAnalyst }
            };

            string groupsJson = JsonSerializer.Serialize(new[]
            {
                new
                {
                    groupId = "bom-audit",
                    name = "BOM Audit",
                    description = "Loaded from UTF-8 BOM JSON",
                    permissions = new[] { SiemPermissions.AuditRead },
                    memberUsernames = AnalystMember,
                    createdAtUtc = DateTimeOffset.UtcNow,
                    updatedAtUtc = DateTimeOffset.UtcNow
                }
            });
            byte[] utf8WithBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true).GetPreamble()
                .Concat(Encoding.UTF8.GetBytes(groupsJson))
                .ToArray();
            File.WriteAllBytes(Path.Combine(dir, "permission_groups.json"), utf8WithBom);

            using var localAuth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                bootstrap,
                storageDirectory: dir);

            var login = localAuth.Authenticate(new LoginRequest { Username = "analyst", Password = "AnalystPassword#2026" });
            Assert.NotNull(login);
            Assert.Contains(SiemPermissions.AuditRead, login!.User.Permissions);
            Assert.NotNull(localAuth.ValidateToken(login.Token));

            // 2. When group persistence fails on DeleteUser, account remains present and DeleteUser stays retryable
            var harness = new InMemoryUsersControlPlaneHarness();
            using var storeAuth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                bootstrap,
                controlPlaneStore: harness);

            var (_, grpErr) = storeAuth.CreatePermissionGroup(new UpsertPermissionGroupRequest
            {
                GroupId = "ops-group",
                Name = "Ops Group",
                Permissions = new[] { SiemPermissions.AlertsRead },
                MemberUsernames = AnalystMember
            }, "admin");
            Assert.Null(grpErr);

            harness.FailSettingWrite = true;
            Assert.Throws<InvalidOperationException>(() => storeAuth.DeleteUser("analyst", "admin"));
            Assert.Contains(storeAuth.GetUsers(), u => u.Username == "analyst");
            Assert.Contains("analyst", storeAuth.GetPermissionGroups().Single(g => g.GroupId == "ops-group").MemberUsernames);

            harness.FailSettingWrite = false;
            var (deleted, delErr) = storeAuth.DeleteUser("analyst", "admin");
            Assert.True(deleted);
            Assert.Null(delErr);
            Assert.Empty(storeAuth.GetPermissionGroups().Single(g => g.GroupId == "ops-group").MemberUsernames);
            var persistedGroupsJson = harness.LoadSettingJson("rbac_permission_groups")?.SettingValueJson;
            Assert.NotNull(persistedGroupsJson);
            Assert.DoesNotContain("analyst", persistedGroupsJson!, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void NonAdmin_And_Unknown_Actor_Should_Be_Blocked_From_Admin_Modifications()
    {
        var bootstrap = new[]
        {
            new AuthBootstrapUser { Username = "admin", Password = "AdminPassword!2026", Role = AdminUserRoles.Administrator },
            new AuthBootstrapUser { Username = "delegated", Password = "DelegatedPassword!2026", Role = AdminUserRoles.SocAnalyst, Permissions = new[] { SiemPermissions.UsersRead, SiemPermissions.UsersManage, SiemPermissions.GroupsManage, SiemPermissions.LogsRead } }
        };
        using var auth = AuthService.CreateWithUsers(NullLogger<AuthService>.Instance, bootstrap);

        var (_, adminGrpErr) = auth.CreatePermissionGroup(new UpsertPermissionGroupRequest
        {
            GroupId = "super-group",
            Name = "Super Group",
            Permissions = new[] { SiemPermissions.SettingsManage },
            MemberUsernames = AdminMember
        }, "admin");
        Assert.Null(adminGrpErr);

        // Non-admin with users:manage must NOT reset Admin password or modify Admin accounts
        var (pwRes, pwErr) = auth.UpdateUser("admin", new UpdateUserRequest { NewPassword = "HijackedPassword!2026" }, "delegated");
        Assert.Null(pwRes);
        Assert.Contains("Privilege escalation blocked", pwErr!, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(auth.Authenticate(new LoginRequest { Username = "admin", Password = "AdminPassword!2026" }));
        Assert.Null(auth.Authenticate(new LoginRequest { Username = "admin", Password = "HijackedPassword!2026" }));

        // Non-admin must NOT modify or delete high-privilege groups or strip ordinary users from high-priv groups
        var (_, delGrpErr) = auth.DeletePermissionGroup("super-group", "delegated");
        Assert.Contains("Privilege escalation blocked", delGrpErr!, StringComparison.OrdinalIgnoreCase);

        Assert.Null(auth.CreateUser(new CreateUserRequest { Username = "ordinary", Password = "OrdinaryPassword!2026", Role = AdminUserRoles.ComplianceAuditor }, "admin").Error);
        Assert.Null(auth.AddUserToGroup("super-group", "ordinary", "admin").Error);
        var (_, stripGrpErr) = auth.UpdateUser("ordinary", new UpdateUserRequest { GroupIds = Array.Empty<string>() }, "delegated");
        Assert.Contains("Privilege escalation blocked", stripGrpErr!, StringComparison.OrdinalIgnoreCase);

        var (_, adminMemberGrpErr) = auth.CreatePermissionGroup(new UpsertPermissionGroupRequest
        {
            GroupId = "non-admin-grp-with-admin",
            Name = "Non Admin Grp With Admin",
            Permissions = new[] { SiemPermissions.LogsRead },
            MemberUsernames = AdminMember
        }, "delegated");
        Assert.Contains("Privilege escalation blocked", adminMemberGrpErr!, StringComparison.OrdinalIgnoreCase);

        // Unknown / unregistered actor must fail closed on mutations
        var (_, unkCreateErr) = auth.CreateUser(new CreateUserRequest { Username = "newuser", Password = "NewPassword!2026", Role = AdminUserRoles.SocAnalyst }, "ghost.actor");
        Assert.Contains("Privilege escalation blocked", unkCreateErr!, StringComparison.OrdinalIgnoreCase);

        var (_, unkUpdateErr) = auth.UpdateUser("delegated", new UpdateUserRequest { FullName = "Spoofed" }, "ghost.actor");
        Assert.Contains("Privilege escalation blocked", unkUpdateErr!, StringComparison.OrdinalIgnoreCase);

        // UsersController.AddUserToGroup returns 403 Forbidden (never 404) on privilege escalation
        var controller = new Tum.Siem.Server.Controllers.UsersController(auth)
        {
            ControllerContext = new Microsoft.AspNetCore.Mvc.ControllerContext
            {
                HttpContext = new Microsoft.AspNetCore.Http.DefaultHttpContext
                {
                    User = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(new[] { new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Name, "delegated") }, "Bearer"))
                }
            }
        };
        var forbidResult = Assert.IsType<Microsoft.AspNetCore.Mvc.ObjectResult>(controller.AddUserToGroup("super-group", "delegated"));
        Assert.Equal(Microsoft.AspNetCore.Http.StatusCodes.Status403Forbidden, forbidResult.StatusCode);
    }

    [Fact]
    public void Delegate_Who_Lost_GroupsManage_Cannot_Change_Groups_Even_While_Holding_The_Groups_Permissions()
    {
        var bootstrap = new[]
        {
            new AuthBootstrapUser { Username = "admin", Password = "AdminPassword!2026", Role = AdminUserRoles.Administrator },
            new AuthBootstrapUser { Username = "delegated", Password = "DelegatedPassword!2026", Role = AdminUserRoles.SocAnalyst, Permissions = new[] { SiemPermissions.UsersRead, SiemPermissions.GroupsManage, SiemPermissions.LogsRead } },
            new AuthBootstrapUser { Username = "ordinary", Password = "OrdinaryPassword!2026", Role = AdminUserRoles.ComplianceAuditor }
        };
        using var auth = AuthService.CreateWithUsers(NullLogger<AuthService>.Instance, bootstrap);

        Assert.Null(auth.CreatePermissionGroup(new UpsertPermissionGroupRequest
        {
            GroupId = "readers",
            Name = "Readers",
            Permissions = new[] { SiemPermissions.LogsRead }
        }, "delegated").Error);

        // groups:manage revoked; the delegate's old token may still carry it, so the service must re-check.
        Assert.Null(auth.UpdateUser("delegated", new UpdateUserRequest { Permissions = new[] { SiemPermissions.UsersRead, SiemPermissions.LogsRead } }, "admin").Error);

        var (_, addErr) = auth.AddUserToGroup("readers", "ordinary", "delegated");
        Assert.Contains("no longer holds", addErr!, StringComparison.Ordinal);
        var (_, createErr) = auth.CreatePermissionGroup(new UpsertPermissionGroupRequest
        {
            GroupId = "readers-2",
            Name = "Readers 2",
            Permissions = new[] { SiemPermissions.LogsRead }
        }, "delegated");
        Assert.Contains("no longer holds", createErr!, StringComparison.Ordinal);
        Assert.Contains("no longer holds", auth.DeletePermissionGroup("readers", "delegated").Error!, StringComparison.Ordinal);
    }

    [Fact]
    public void Replicas_Sharing_A_Registry_Keep_Each_Others_Users_And_Deletions()
    {
        string dir = Path.Combine(Path.GetTempPath(), "registry_replicas_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = dir,
                    ["Auth:SigningKey"] = "replica-merge-signing-key-32-bytes-minimum!!!!",
                    ["Auth:AdminPassword"] = "AdminPass!2026"
                })
                .Build();

            // Both replicas are running, each with the registry as it was when it started.
            var replicaA = new AuthService(NullLogger<AuthService>.Instance, config);
            var replicaB = new AuthService(NullLogger<AuthService>.Instance, config);

            CreateUserRequest User(string name) => new()
            {
                Username = name, Password = "ReplicaPass!2026", FullName = name, Role = AdminUserRoles.SocAnalyst
            };

            Assert.Null(replicaA.CreateUser(User("made.on.a")).Error);
            Assert.Null(replicaB.CreateUser(User("made.on.b")).Error);       // B never loaded made.on.a
            Assert.Null(replicaA.CreateUser(User("doomed")).Error);
            Assert.Null(replicaA.CreateUser(User("third")).Error);            // B still has an older snapshot
            Assert.True(replicaA.DeleteUser("doomed", "admin").Deleted);
            Assert.Null(replicaB.CreateUser(User("made.on.b.later")).Error);  // must not resurrect "doomed"

            var restarted = new AuthService(NullLogger<AuthService>.Instance, config);
            foreach (var name in new[] { "made.on.a", "made.on.b", "third", "made.on.b.later" })
            {
                Assert.NotNull(restarted.Authenticate(new LoginRequest { Username = name, Password = "ReplicaPass!2026" }));
            }

            Assert.Null(restarted.Authenticate(new LoginRequest { Username = "doomed", Password = "ReplicaPass!2026" }));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void A_Write_Is_Refused_When_The_Actor_Account_Was_Replaced_After_The_Request_Authenticated()
    {
        string dir = Path.Combine(Path.GetTempPath(), "actor_account_binding_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = dir,
                    ["Auth:SigningKey"] = "actor-binding-signing-key-32-bytes-minimum!!!!",
                    ["Auth:AdminPassword"] = "AdminPass!2026"
                })
                .Build();
            var auth = new AuthService(NullLogger<AuthService>.Instance, config);
            CreateUserRequest User(string name, string role) => new()
            {
                Username = name, Password = "BindingPass!2026", FullName = name, Role = role
            };

            Assert.Null(auth.CreateUser(User("ops.lead", AdminUserRoles.Administrator), "admin").Error);
            string authenticatedAid = auth.Authenticate(new LoginRequest { Username = "ops.lead", Password = "BindingPass!2026" })!.User.AccountId;
            Assert.False(string.IsNullOrEmpty(authenticatedAid));

            // While that request is in flight, the account is deleted and recreated under the same name.
            Assert.True(auth.DeleteUser("ops.lead", "admin").Deleted);
            Assert.Null(auth.CreateUser(User("ops.lead", AdminUserRoles.Administrator), "admin").Error);

            var (stale, error) = auth.CreateUser(User("via.stale.request", AdminUserRoles.SocAnalyst), "ops.lead", authenticatedAid);
            Assert.Null(stale);
            Assert.Contains("replaced", error, StringComparison.Ordinal);

            string currentAid = auth.Authenticate(new LoginRequest { Username = "ops.lead", Password = "BindingPass!2026" })!.User.AccountId;
            Assert.NotEqual(authenticatedAid, currentAid);
            Assert.Null(auth.CreateUser(User("via.current.request", AdminUserRoles.SocAnalyst), "ops.lead", currentAid).Error);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void A_Stale_Replica_Refuses_A_Request_From_An_Account_Replaced_On_Another_Replica()
    {
        string dir = Path.Combine(Path.GetTempPath(), "replica_actor_binding_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = dir,
                    ["Auth:SigningKey"] = "replica-actor-signing-key-32-bytes-minimum!!!!",
                    ["Auth:AdminPassword"] = "AdminPass!2026"
                })
                .Build();
            CreateUserRequest User(string name, string role) => new()
            {
                Username = name, Password = "ReplicaPass!2026", FullName = name, Role = role
            };

            var replicaA = new AuthService(NullLogger<AuthService>.Instance, config);
            Assert.Null(replicaA.CreateUser(User("ops.lead", AdminUserRoles.Administrator), "admin").Error);
            string oldAid = replicaA.Authenticate(new LoginRequest { Username = "ops.lead", Password = "ReplicaPass!2026" })!.User.AccountId;

            // Replica B replaces the account; replica A still holds the old record in memory.
            var replicaB = new AuthService(NullLogger<AuthService>.Instance, config);
            Assert.True(replicaB.DeleteUser("ops.lead", "admin").Deleted);
            Assert.Null(replicaB.CreateUser(User("ops.lead", AdminUserRoles.Administrator), "admin").Error);

            var (created, error) = replicaA.CreateUser(User("via.stale.replica", AdminUserRoles.SocAnalyst), "ops.lead", oldAid);
            Assert.Null(created);
            Assert.Contains("replaced", error, StringComparison.Ordinal);
            Assert.Null(new AuthService(NullLogger<AuthService>.Instance, config)
                .Authenticate(new LoginRequest { Username = "via.stale.replica", Password = "ReplicaPass!2026" }));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
