// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Server.DTOs.Responses;

namespace Tum.Trust.Security.Tests;

public sealed partial class PostgresControlPlaneTests
{
    private static readonly string[] TestIncidentLogIds = ["log-1", "log-2"];
    private static readonly string[] TestIncidentMitreTechniques = ["T1110.004"];

    [GeneratedRegex(@"\$""\s*(SELECT|INSERT|UPDATE|DELETE)\b", RegexOptions.IgnoreCase)]
    private static partial Regex InterpolatedSqlPattern();
    /// <summary>
    /// Test-only in-memory harness strictly segregated inside <c>tests/Tum.Log.Tests/</c>.
    /// Used to verify dual-mode service persistence and fail-closed error propagation
    /// without violating EI-VS zero-mock production folder rules.
    /// </summary>
    private sealed class InMemoryControlPlaneStoreHarness : IControlPlaneStore
    {
        private readonly object _gate = new();
        private readonly Dictionary<string, ControlPlaneUserRecord> _users = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ControlPlaneRevokedTokenRecord> _revokedTokens = new(StringComparer.Ordinal);
        private readonly Dictionary<string, ControlPlaneSettingRecord> _settings = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ControlPlaneAiConfigRecord> _aiConfigs = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<ControlPlaneAiHistoryRecord> _aiHistory = new();
        private readonly Dictionary<string, ControlPlaneAlertChannelRecord> _alertChannels = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ControlPlaneAgentRecord> _agents = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ControlPlaneIncidentRecord> _incidents = new(StringComparer.OrdinalIgnoreCase);

        public string BackendName => ControlPlanePersistenceOptions.PostgresBackendName;
        public bool SimulateFailure { get; set; }

        private void ThrowIfFailing(string op)
        {
            if (SimulateFailure)
            {
                throw new ControlPlanePersistenceException($"Simulated control-plane store failure during {op}.");
            }
        }

        public Task EnsureSchemaAsync(CancellationToken cancellationToken = default)
        {
            ThrowIfFailing(nameof(EnsureSchemaAsync));
            return Task.CompletedTask;
        }

        public Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(!SimulateFailure);

        public IReadOnlyList<ControlPlaneUserRecord> LoadUsers()
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(LoadUsers));
                return _users.Values.ToList();
            }
        }

        public void UpsertUser(ControlPlaneUserRecord user)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(UpsertUser));
                _users[user.Username] = user;
            }
        }

        public bool DeleteUser(string username)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(DeleteUser));
                return _users.Remove(username);
            }
        }

        public IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(LoadRevokedTokens));
                return _revokedTokens.Values.Where(t => t.ExpiresAtUtc > nowUtc).ToList();
            }
        }

        public void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(UpsertRevokedToken));
                _revokedTokens[token.Jti] = token;
            }
        }

        public int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(PurgeExpiredRevokedTokens));
                var expired = _revokedTokens.Where(kv => kv.Value.ExpiresAtUtc <= nowUtc).Select(kv => kv.Key).ToList();
                foreach (var key in expired)
                {
                    _revokedTokens.Remove(key);
                }

                return expired.Count;
            }
        }

        public ControlPlaneSettingRecord? LoadSettingJson(string settingKey)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(LoadSettingJson));
                return _settings.TryGetValue(settingKey, out var record) ? record : null;
            }
        }

        public void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(UpsertSettingJson));
                _settings[settingKey] = new ControlPlaneSettingRecord
                {
                    SettingKey = settingKey,
                    SettingValueJson = jsonValue,
                    UpdatedBy = updatedBy,
                    UpdatedAtUtc = updatedAtUtc
                };
            }
        }

        public ControlPlaneAiConfigRecord? LoadAiConfig(string configId = "default")
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(LoadAiConfig));
                return _aiConfigs.TryGetValue(configId, out var cfg) ? cfg : null;
            }
        }

        public void UpsertAiConfig(ControlPlaneAiConfigRecord config)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(UpsertAiConfig));
                _aiConfigs[config.ConfigId] = config;
            }
        }

        public void AppendAiHistory(ControlPlaneAiHistoryRecord entry)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(AppendAiHistory));
                _aiHistory.Add(entry);
            }
        }

        public IReadOnlyList<ControlPlaneAiHistoryRecord> LoadRecentAiHistory(int limit = 50)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(LoadRecentAiHistory));
                return _aiHistory
                    .OrderByDescending(h => h.AnalyzedAtUtc)
                    .Take(Math.Clamp(limit, 1, 500))
                    .ToList();
            }
        }

        public IReadOnlyList<ControlPlaneAlertChannelRecord> LoadAlertChannels()
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(LoadAlertChannels));
                return _alertChannels.Values.OrderBy(c => c.CreatedAtUtc).ToList();
            }
        }

        public void UpsertAlertChannel(ControlPlaneAlertChannelRecord channel)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(UpsertAlertChannel));
                _alertChannels[channel.ChannelId] = channel;
            }
        }

        public bool DeleteAlertChannel(string channelId)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(DeleteAlertChannel));
                return _alertChannels.Remove(channelId);
            }
        }

        public IReadOnlyList<ControlPlaneAgentRecord> LoadAgents()
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(LoadAgents));
                return _agents.Values.OrderByDescending(a => a.EnrolledAtUtc).ToList();
            }
        }

        public void UpsertAgent(ControlPlaneAgentRecord agent)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(UpsertAgent));
                _agents[agent.AgentId] = agent;
            }
        }

        public bool DeleteAgent(string agentId)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(DeleteAgent));
                return _agents.Remove(agentId);
            }
        }

        public IReadOnlyList<ControlPlaneIncidentRecord> LoadIncidents()
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(LoadIncidents));
                return _incidents.Values.OrderByDescending(i => i.UpdatedAtUtc).ToList();
            }
        }

        public void UpsertIncident(ControlPlaneIncidentRecord incident)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(UpsertIncident));
                _incidents[incident.IncidentId] = incident;
            }
        }

        public bool DeleteIncident(string incidentId)
        {
            lock (_gate)
            {
                ThrowIfFailing(nameof(DeleteIncident));
                return _incidents.Remove(incidentId);
            }
        }
    }

    private sealed class FixedTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;
        public FixedTimeProvider(DateTimeOffset initial) => _utcNow = initial;
        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
        public override DateTimeOffset GetUtcNow() => _utcNow;
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _responder;
        public StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> responder)
            => _responder = responder;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => _responder(request, cancellationToken);
    }

    private sealed class StubHttpClientFactory : IHttpClientFactory
    {
        private readonly HttpMessageHandler _handler;
        public StubHttpClientFactory(HttpMessageHandler handler) => _handler = handler;
        public HttpClient CreateClient(string name) => new(_handler, disposeHandler: false);
    }

    private sealed class InMemoryLogStorageStub : ITamperProofLogStorage
    {
        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotImplementedException();
        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(true);
        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());
        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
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
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    // =========================================================================
    // 1. Schema Alignment & Parameterized SQL Safety Checks
    // =========================================================================

    [Fact]
    public void InitSchemaScript_ProvidesEveryIncidentColumnTheStoreReads()
    {
        // A database set up from the checked-in script with AutoEnsureSchema=false must hold every column the
        // incident select reads; the script is idempotent, so re-running it also upgrades an existing database.
        string select = (string)typeof(PostgresControlPlaneStore)
            .GetField("SqlSelectIncidents", BindingFlags.NonPublic | BindingFlags.Static)!
            .GetRawConstantValue()!;
        string selectList = select[select.IndexOf("SELECT", StringComparison.Ordinal)..select.IndexOf("FROM", StringComparison.Ordinal)];
        var ignored = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "select", "coalesce", "as", "text", "resolved_id" };
        var columns = Regex.Matches(selectList, "[a-z_][a-z0-9_]*", RegexOptions.IgnoreCase)
            .Select(m => m.Value)
            .Where(c => !ignored.Contains(c))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        Assert.Contains("assigned_tier", columns);

        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string script = File.ReadAllText(Path.Combine(repoRoot, "deploy", "docker-sandbox", "single-node", "config", "postgres", "01-init-app-schema.sql"));
        int start = script.IndexOf("CREATE TABLE IF NOT EXISTS security_incidents", StringComparison.Ordinal);
        Assert.True(start >= 0);
        string incidentSchema = script[start..script.IndexOf(");", start, StringComparison.Ordinal)] + "\n" + string.Join("\n",
            script.Split('\n').Where(l => l.TrimStart().StartsWith("ALTER TABLE security_incidents", StringComparison.OrdinalIgnoreCase)));

        foreach (string column in columns)
        {
            Assert.Matches(new Regex($@"(?m)^\s*(ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS\s+)?{column}\s"), incidentSchema);
        }
    }

    [Fact]
    public void PostgresControlPlaneStore_SqlStatements_Should_Be_Parameterized_And_SchemaAligned()
    {
        var storeType = typeof(PostgresControlPlaneStore);
        var sqlConstants = storeType
            .GetFields(BindingFlags.NonPublic | BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string) && f.Name.StartsWith("Sql", StringComparison.Ordinal))
            .ToList();

        Assert.True(sqlConstants.Count >= 15, "Expected all control-plane SQL queries to be defined as static constants.");

        foreach (var field in sqlConstants)
        {
            string sql = (string)field.GetRawConstantValue()!;
            Assert.False(string.IsNullOrWhiteSpace(sql), $"SQL constant {field.Name} must not be empty.");
            Assert.DoesNotContain("{", sql, StringComparison.Ordinal);
            Assert.DoesNotContain("}", sql, StringComparison.Ordinal);

            if (sql.Contains("VALUES", StringComparison.OrdinalIgnoreCase) ||
                sql.Contains("WHERE", StringComparison.OrdinalIgnoreCase))
            {
                Assert.Contains("@", sql, StringComparison.Ordinal);
            }
        }

        // Verify schema statements align with all 8 control-plane tables in 01-init-app-schema.sql
        var schemaField = storeType.GetField("SchemaStatements", BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(schemaField);
        var schemaStatements = Assert.IsType<string[]>(schemaField!.GetValue(null));
        string combinedSchema = string.Join("\n", schemaStatements);

        string[] expectedTables =
        {
            "app_users",
            "auth_revoked_tokens",
            "system_settings",
            "ai_provider_configs",
            "ai_analysis_history",
            "alert_channels",
            "endpoint_agents",
            "security_incidents"
        };

        foreach (string table in expectedTables)
        {
            Assert.Contains($"CREATE TABLE IF NOT EXISTS {table}", combinedSchema, StringComparison.OrdinalIgnoreCase);
        }

        // Verify role normalization always produces values matching 01-init-app-schema.sql CHECK constraint
        string[] allowedDbRoles = { "Administrator", "SOCAnalyst", "ComplianceAuditor" };
        foreach (string rawRole in new[] { "Administrator", "Admin", "admin", "SOCAnalyst", "Analyst", "ComplianceAuditor", "Auditor", "unknown" })
        {
            string normalized = PostgresControlPlaneStore.NormalizeDbRole(rawRole);
            Assert.Contains(normalized, allowedDbRoles);
        }

        // Verify deterministic UUID mapping for string IDs and passthrough for native UUIDs
        Guid nativeUuid = Guid.NewGuid();
        Assert.Equal(nativeUuid, PostgresControlPlaneStore.ToDeterministicUuid(nativeUuid.ToString()));

        Guid id1 = PostgresControlPlaneStore.ToDeterministicUuid("chn_abc123456789");
        Guid id2 = PostgresControlPlaneStore.ToDeterministicUuid("CHN_ABC123456789");
        Guid id3 = PostgresControlPlaneStore.ToDeterministicUuid("agt-001122334455");
        Assert.Equal(id1, id2);
        Assert.NotEqual(id1, id3);

        // Verify source file contains zero interpolated SQL strings ($"SELECT / $"INSERT / $"UPDATE / $"DELETE)
        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string storeSourcePath = Path.Combine(repoRoot, "Tum.Siem.Server", "Persistence", "PostgresControlPlaneStore.cs");
        if (File.Exists(storeSourcePath))
        {
            string source = File.ReadAllText(storeSourcePath, Encoding.UTF8);
            Assert.DoesNotMatch(InterpolatedSqlPattern(), source);
        }
    }

    // =========================================================================
    // 2. Fail-Closed Tests against Unreachable PostgreSQL Endpoint
    // =========================================================================

    [Fact]
    public async Task PostgresControlPlaneStore_UnreachablePort_Should_FailClosed_WithoutFabricatingData()
    {
        const string unreachableConn = "Host=127.0.0.1;Port=1;Database=tum_siem;Username=tum;Password=invalid;Timeout=1;Command Timeout=1";
        using var pgStore = new PostgresControlPlaneStore(unreachableConn, NullLogger<PostgresControlPlaneStore>.Instance, commandTimeoutSeconds: 1);

        Assert.Equal("PostgreSQL", pgStore.BackendName);
        Assert.False(await pgStore.CheckHealthAsync());

        await Assert.ThrowsAsync<ControlPlanePersistenceException>(() => pgStore.EnsureSchemaAsync());
        var loadUsersEx = Assert.Throws<ControlPlanePersistenceException>(() => pgStore.LoadUsers());
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, loadUsersEx.StatusCode);

        Assert.Throws<ControlPlanePersistenceException>(() => pgStore.LoadAlertChannels());
        Assert.Throws<ControlPlanePersistenceException>(() => pgStore.LoadAgents());
        Assert.Throws<ControlPlanePersistenceException>(() => pgStore.LoadIncidents());
        Assert.Throws<ControlPlanePersistenceException>(() => pgStore.LoadAiConfig());
        Assert.Throws<ControlPlanePersistenceException>(() => pgStore.LoadSettingJson("system"));

        // StatusController must honestly report PostgreSQL unhealthy & Degraded status
        var statusController = new StatusController(
            new InMemoryLogStorageStub(),
            new SigmaRuleEngine(),
            new TumLogOptions(),
            Options.Create(new SiemServerOptions()),
            pgStore);

        var statusResult = Assert.IsType<OkObjectResult>(await statusController.GetStatus(CancellationToken.None));
        var status = Assert.IsType<SystemStatusResponse>(statusResult.Value);
        Assert.Equal("PostgreSQL", status.ControlPlaneBackend);
        Assert.False(status.ControlPlaneHealthy);
        Assert.Equal("Degraded", status.Status);

        // SettingsController must fail closed with HTTP 503 and NOT fall back to local JSON or mutate live options
        string tempDir = CreateTempDir("pg_failclosed_settings");
        try
        {
            var tumOpts = new TumLogOptions { StorageDirectory = tempDir, WormRetentionDays = 90 };
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir, WormRetentionDays = 90 });
            var settingsController = new SettingsController(tumOpts, siemOpts, NullLogger<SettingsController>.Instance, pgStore);

            var getRes = Assert.IsType<ObjectResult>(settingsController.GetSystemSettings());
            Assert.Equal(StatusCodes.Status503ServiceUnavailable, getRes.StatusCode);

            var putRes = Assert.IsType<ObjectResult>(settingsController.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 365
            }));
            Assert.Equal(StatusCodes.Status503ServiceUnavailable, putRes.StatusCode);
            Assert.Equal(90, tumOpts.WormRetentionDays);
            Assert.False(File.Exists(Path.Combine(tempDir, "system_settings.json")));
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    // =========================================================================
    // 3. Dual-Mode Tests: Users & Durable Token Revocation
    // =========================================================================

    [Fact]
    public void AuthService_DualMode_Should_PersistUsersAndRevocationsViaStore_And_SupportLocalJsonFallback()
    {
        string tempDir = CreateTempDir("dualmode_auth");
        try
        {
            var harness = new InMemoryControlPlaneStoreHarness();
            var clock = new FixedTimeProvider(new DateTimeOffset(2026, 11, 28, 8, 0, 0, TimeSpan.Zero));
            byte[] signingKey = Encoding.UTF8.GetBytes("dual-mode-auth-signing-key-32-bytes-minimum!!");

            var bootstrap = new[]
            {
                new AuthBootstrapUser
                {
                    Username = "admin",
                    Password = "BootstrapAdmin#2026",
                    FullName = "Admin User",
                    Role = AdminUserRoles.Administrator,
                    Department = "SecOps"
                }
            };

            var auth1 = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                bootstrap,
                signingKey: signingKey,
                timeProvider: clock,
                tokenLifetimeSeconds: 600,
                storageDirectory: tempDir,
                controlPlaneStore: harness);

            var (created, createErr) = auth1.CreateUser(new CreateUserRequest
            {
                Username = "pg.analyst",
                Password = "InitialPassword#2026",
                FullName = "PG Analyst",
                Role = AdminUserRoles.SocAnalyst,
                Department = "SOC",
                IsActive = true
            });

            Assert.Null(createErr);
            Assert.NotNull(created);
            Assert.False(File.Exists(Path.Combine(tempDir, "users_registry.json")));

            var login = auth1.Authenticate(new LoginRequest { Username = "pg.analyst", Password = "InitialPassword#2026" });
            Assert.NotNull(login);
            Assert.NotNull(auth1.ValidateToken(login.Token));

            // Revoke token and verify revocation persists across service restart
            Assert.True(auth1.RevokeToken(login.Token));
            Assert.Null(auth1.ValidateToken(login.Token));

            // Update user role & password
            var (updated, updateErr) = auth1.UpdateUser("pg.analyst", new UpdateUserRequest
            {
                Role = AdminUserRoles.ComplianceAuditor,
                NewPassword = "RotatedPassword#2026"
            }, actorUsername: "admin");
            Assert.Null(updateErr);
            Assert.Equal(AdminUserRoles.ComplianceAuditor, updated!.Role);

            // Restart service against same store harness
            var auth2 = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                bootstrap,
                signingKey: signingKey,
                timeProvider: clock,
                tokenLifetimeSeconds: 600,
                storageDirectory: tempDir,
                controlPlaneStore: harness);

            Assert.Null(auth2.ValidateToken(login.Token)); // Durable revocation enforced after restart
            Assert.Null(auth2.Authenticate(new LoginRequest { Username = "pg.analyst", Password = "InitialPassword#2026" }));
            var loginAfterRestart = auth2.Authenticate(new LoginRequest { Username = "pg.analyst", Password = "RotatedPassword#2026" });
            Assert.NotNull(loginAfterRestart);
            Assert.Equal(AdminUserRoles.ComplianceAuditor, loginAfterRestart.User.Role);

            // Fail-closed when store fails during write
            harness.SimulateFailure = true;
            Assert.Throws<ControlPlanePersistenceException>(() => auth2.DeleteUser("pg.analyst", "admin"));
            harness.SimulateFailure = false;
            Assert.Contains(auth2.GetUsers(), u => u.Username == "pg.analyst");

            var (deleted, delErr) = auth2.DeleteUser("pg.analyst", "admin");
            Assert.True(deleted);
            Assert.Null(delErr);

            // Default LocalJsonStorage mode (controlPlaneStore == null) writes users_registry.json
            var localAuth = AuthService.CreateWithUsers(
                NullLogger<AuthService>.Instance,
                bootstrap,
                signingKey: signingKey,
                timeProvider: clock,
                storageDirectory: tempDir,
                controlPlaneStore: null);

            var (localCreated, localErr) = localAuth.CreateUser(new CreateUserRequest
            {
                Username = "local.user",
                Password = "LocalPassword#2026",
                FullName = "Local User",
                Role = AdminUserRoles.SocAnalyst
            });
            Assert.Null(localErr);
            Assert.NotNull(localCreated);
            Assert.True(File.Exists(Path.Combine(tempDir, "users_registry.json")));
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    // =========================================================================
    // 4. Dual-Mode Tests: Alerts, Agents, Incidents
    // =========================================================================

    [Fact]
    public void OperationalServices_DualMode_Should_PersistViaStore_And_FallbackToLocalJsonWhenNull()
    {
        string tempDir = CreateTempDir("dualmode_ops");
        try
        {
            var harness = new InMemoryControlPlaneStoreHarness();
            var clock = new FixedTimeProvider(new DateTimeOffset(2026, 11, 28, 9, 0, 0, TimeSpan.Zero));
            var tumOpts = new TumLogOptions { StorageDirectory = tempDir };
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });
            var httpFactory = new StubHttpClientFactory(new StubHttpMessageHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))));

            // --- Alert Channels (Store Mode) ---
            var alerts1 = new AlertChannelManagerService(tumOpts, httpFactory, NullLogger<AlertChannelManagerService>.Instance, harness);
            var (ch, chErr) = alerts1.CreateChannel(new CreateAlertChannelRequest
            {
                Name = "SOC Discord",
                Type = "discord",
                EndpointUrl = "https://discord.com/api/webhooks/123456/abcdef",
                Enabled = true,
                MinRiskScore = 80
            });
            Assert.Null(chErr);
            Assert.NotNull(ch);
            Assert.False(File.Exists(Path.Combine(tempDir, "alert_channels.json")));

            var alerts2 = new AlertChannelManagerService(tumOpts, httpFactory, NullLogger<AlertChannelManagerService>.Instance, harness);
            Assert.Single(alerts2.GetChannels());
            Assert.Equal("SOC Discord", alerts2.GetChannels()[0].Name);

            var (chDeleted, _) = alerts2.DeleteChannel(ch.Id);
            Assert.True(chDeleted);
            Assert.Empty(alerts2.GetChannels());

            // --- Alert Channels (LocalJson Mode) ---
            var localAlerts = new AlertChannelManagerService(tumOpts, httpFactory, NullLogger<AlertChannelManagerService>.Instance, controlPlaneStore: null);
            var (localCh, _) = localAlerts.CreateChannel(new CreateAlertChannelRequest
            {
                Name = "Local Webhook",
                Type = "webhook",
                EndpointUrl = "https://hooks.example.org/siem",
                Enabled = true,
                MinRiskScore = 70
            });
            Assert.NotNull(localCh);
            Assert.True(File.Exists(Path.Combine(tempDir, "alert_channels.json")));

            // --- Endpoint Agents (Store Mode) ---
            var fleet1 = new AgentFleetService(siemOpts, NullLogger<AgentFleetService>.Instance, clock, harness);
            var enrolled = fleet1.EnrollAgent(new EnrollAgentRequest
            {
                Hostname = "web-prod-01",
                AgentGroup = "dmz",
                OsPlatform = "linux"
            });
            Assert.False(File.Exists(Path.Combine(tempDir, "agents_registry.json")));

            var hb = fleet1.RecordHeartbeat(enrolled.Agent.AgentId, enrolled.EnrollmentToken, new AgentHeartbeatRequest
            {
                IpAddress = "10.10.0.15",
                OsVersion = "Ubuntu 24.04",
                CpuUsagePercent = 24.5,
                MemoryUsagePercent = 51.2,
                DiskUsagePercent = 40.0,
                InstalledPackagesCount = 310
            });
            Assert.NotNull(hb);
            Assert.Equal(AgentStatusValues.Active, hb.Status);

            var fleet2 = new AgentFleetService(siemOpts, NullLogger<AgentFleetService>.Instance, clock, harness);
            var summary = fleet2.GetFleetSummary();
            Assert.Equal(1, summary.TotalAgents);
            Assert.Equal(1, summary.ActiveAgents);
            Assert.Equal(24.5, summary.Agents[0].CpuUsagePercent);
            Assert.True(fleet2.DeleteAgent(enrolled.Agent.AgentId));

            // --- Endpoint Agents (LocalJson Mode) ---
            var localFleet = new AgentFleetService(siemOpts, NullLogger<AgentFleetService>.Instance, clock, controlPlaneStore: null);
            _ = localFleet.EnrollAgent(new EnrollAgentRequest { Hostname = "local-host-01" });
            Assert.True(File.Exists(Path.Combine(tempDir, "agents_registry.json")));

            // --- Security Incidents (Store Mode) ---
            var inc1 = new IncidentManagementService(siemOpts, NullLogger<IncidentManagementService>.Instance, clock, harness);
            var createdInc = inc1.CreateIncident(new CreateIncidentRequest
            {
                Title = "Credential Stuffing Wave",
                Severity = "High",
                Description = "Burst of failed logins from TOR exit node",
                SourceIp = "185.220.101.5",
                RelatedLogIds = TestIncidentLogIds,
                MitreTechniques = TestIncidentMitreTechniques
            }, createdBy: "analyst");
            Assert.False(File.Exists(Path.Combine(tempDir, "incidents.json")));

            var updatedInc = inc1.UpdateIncident(createdInc.IncidentId, new UpdateIncidentRequest
            {
                Status = "investigating",
                AssignedTo = "lead.soc",
                AppendNote = "Blocked source CIDR on WAF"
            }, actor: "lead.soc");
            Assert.NotNull(updatedInc);
            Assert.Single(updatedInc.Notes);

            var inc2 = new IncidentManagementService(siemOpts, NullLogger<IncidentManagementService>.Instance, clock, harness);
            var listed = inc2.ListIncidents();
            Assert.Equal(1, listed.TotalCount);
            Assert.Equal(1, listed.InvestigatingCount);
            Assert.Equal("Blocked source CIDR on WAF", listed.Items[0].Notes[0].Content);
            Assert.True(inc2.DeleteIncident(createdInc.IncidentId));

            // --- Security Incidents (LocalJson Mode) ---
            var localInc = new IncidentManagementService(siemOpts, NullLogger<IncidentManagementService>.Instance, clock, controlPlaneStore: null);
            _ = localInc.CreateIncident(new CreateIncidentRequest { Title = "Local Incident", Severity = "Medium" }, "admin");
            Assert.True(File.Exists(Path.Combine(tempDir, "incidents.json")));
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    // =========================================================================
    // 5. Dual-Mode Tests: AI Provider Config, AI History & System Settings
    // =========================================================================

    [Fact]
    public async Task AiAnalyzer_And_SettingsController_DualMode_Should_PersistViaStore_And_FallbackToLocalJson()
    {
        string tempDir = CreateTempDir("dualmode_ai_settings");
        try
        {
            var harness = new InMemoryControlPlaneStoreHarness();
            var aiResponseJson = """
            {
              "message": {
                "content": "{\"summary\":\"Detected SQLi probe\",\"attackClassification\":\"SQL Injection\",\"severityAssessment\":\"High\",\"confidence\":\"High\",\"mitreTechniques\":[\"T1190\"],\"indicatorsOfCompromise\":[\"185.220.101.5\"],\"recommendedActions\":[\"Block IP\"]}"
              }
            }
            """;

            var httpFactory = new StubHttpClientFactory(new StubHttpMessageHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(aiResponseJson, Encoding.UTF8, "application/json")
                })));

            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });
            var config = new ConfigurationBuilder().Build();
            var storage = new InMemoryLogStorageStub();
            var sanitizer = new TumPiiSanitizer();

            // --- AI Config & History (Store Mode) ---
            var ai1 = new AiThreatAnalyzerService(
                httpFactory, storage, sanitizer, siemOpts, config,
                NullLogger<AiThreatAnalyzerService>.Instance, harness);

            var updatedCfg = await ai1.UpdateConfigAsync(new UpdateAiProviderConfigRequest
            {
                Enabled = true,
                Provider = AiProviders.Ollama,
                BaseUrl = "http://localhost:11434",
                Model = "qwen2.5:14b",
                TimeoutSeconds = 45,
                Temperature = 0.1,
                MaxTokens = 1024
            });
            Assert.True(updatedCfg.Enabled);
            Assert.True(updatedCfg.IsConfigured);
            Assert.False(File.Exists(Path.Combine(tempDir, "ai_provider_config.json")));

            // Restart AI service against same store harness -> config survives
            var ai2 = new AiThreatAnalyzerService(
                httpFactory, storage, sanitizer, siemOpts, config,
                NullLogger<AiThreatAnalyzerService>.Instance, harness);
            var reloadedCfg = ai2.GetConfig();
            Assert.True(reloadedCfg.Enabled);
            Assert.Equal("qwen2.5:14b", reloadedCfg.Model);

            // Analyze event -> history appended to IControlPlaneStore
            var analysis = await ai2.AnalyzeAsync(new AnalyzeAttackRequest
            {
                Mode = "event",
                Language = "en",
                Event = new AnalyzeInlineEventDto
                {
                    EventName = "HTTP.SQLI",
                    Severity = "High",
                    ClientIp = "185.220.101.5",
                    PayloadSanitized = "' OR 1=1--"
                }
            });
            Assert.Equal("SQL Injection", analysis.AttackClassification);

            var history = harness.LoadRecentAiHistory(10);
            Assert.Single(history);
            Assert.Equal("SQL Injection", history[0].AttackClassification);
            Assert.Equal("qwen2.5:14b", history[0].ModelName);

            // --- System Settings (Store Mode) ---
            var tumOpts1 = new TumLogOptions { StorageDirectory = tempDir, WormRetentionDays = 90 };
            var siemOpts1 = Options.Create(new SiemServerOptions { StorageDirectory = tempDir, WormRetentionDays = 90 });
            var settings1 = new SettingsController(tumOpts1, siemOpts1, NullLogger<SettingsController>.Instance, harness);

            var putOk = Assert.IsType<OkObjectResult>(settings1.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                WormRetentionDays = 180,
                AlertRiskThreshold = 82.5,
                DefenseMode = "ActiveBlock"
            }));
            var dto1 = Assert.IsType<SystemSettingsDto>(putOk.Value);
            Assert.Equal(180, dto1.WormRetentionDays);
            Assert.Equal(82.5, dto1.AlertRiskThreshold);
            Assert.False(File.Exists(Path.Combine(tempDir, "system_settings.json")));

            // Fresh controller instance loads persisted settings from store
            var tumOpts2 = new TumLogOptions { StorageDirectory = tempDir, WormRetentionDays = 90 };
            var siemOpts2 = Options.Create(new SiemServerOptions { StorageDirectory = tempDir, WormRetentionDays = 90 });
            var settings2 = new SettingsController(tumOpts2, siemOpts2, NullLogger<SettingsController>.Instance, harness);
            var getOk = Assert.IsType<OkObjectResult>(settings2.GetSystemSettings());
            var dto2 = Assert.IsType<SystemSettingsDto>(getOk.Value);
            Assert.Equal(180, dto2.WormRetentionDays);
            Assert.Equal(82.5, dto2.AlertRiskThreshold);
            Assert.Equal("ActiveBlock", dto2.DefenseMode);

            // Default LocalJsonStorage mode writes system_settings.json
            var localSettings = new SettingsController(tumOpts2, siemOpts2, NullLogger<SettingsController>.Instance, controlPlaneStore: null);
            Assert.IsType<OkObjectResult>(localSettings.UpdateSystemSettings(new UpdateSystemSettingsRequest { WormRetentionDays = 120, ConfirmRetentionShortening = true }));
            Assert.True(File.Exists(Path.Combine(tempDir, "system_settings.json")));
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    // =========================================================================
    // 6. DI Container Validation (Empty vs Populated ConnectionStrings:AppDatabase)
    // =========================================================================

    [Fact]
    public async Task AddSiemInfrastructure_Should_BuildAndValidateDI_InBothLocalAndPostgresModes()
    {
        string tempDir = CreateTempDir("di_controlplane_modes");
        try
        {
            // Mode A: Empty ConnectionStrings:AppDatabase -> LocalJsonStorage
            var localBuilder = WebApplication.CreateBuilder();
            localBuilder.Host.UseDefaultServiceProvider(o =>
            {
                o.ValidateOnBuild = true;
                o.ValidateScopes = true;
            });
            localBuilder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = tempDir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir"
            });
            localBuilder.Services.AddSiemInfrastructure(localBuilder.Configuration);

            await using (var localApp = localBuilder.Build())
            {
                var localProvider = localApp.Services;
                Assert.Null(localProvider.GetService<IControlPlaneStore>());
                Assert.NotNull(localProvider.GetRequiredService<IAuthService>());
                Assert.NotNull(localProvider.GetRequiredService<IAlertChannelManagerService>());
                Assert.NotNull(localProvider.GetRequiredService<IAgentFleetService>());
                Assert.NotNull(localProvider.GetRequiredService<IIncidentManagementService>());
                Assert.NotNull(localProvider.GetRequiredService<IAiThreatAnalyzerService>());

                var localStatus = new StatusController(
                    localProvider.GetRequiredService<ITamperProofLogStorage>(),
                    localProvider.GetRequiredService<ISigmaRuleEngine>(),
                    localProvider.GetRequiredService<TumLogOptions>(),
                    localProvider.GetRequiredService<IOptions<SiemServerOptions>>(),
                    localProvider.GetService<IControlPlaneStore>());

                var res = Assert.IsType<OkObjectResult>(await localStatus.GetStatus(CancellationToken.None));
                var body = Assert.IsType<SystemStatusResponse>(res.Value);
                Assert.Equal("LocalJsonStorage", body.ControlPlaneBackend);
                Assert.True(body.ControlPlaneHealthy);
            }

            // Mode B: Populated ConnectionStrings:AppDatabase -> PostgreSQL
            var pgBuilder = WebApplication.CreateBuilder();
            pgBuilder.Host.UseDefaultServiceProvider(o =>
            {
                o.ValidateOnBuild = true;
                o.ValidateScopes = true;
            });
            pgBuilder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = tempDir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir",
                ["ConnectionStrings:AppDatabase"] = "Host=127.0.0.1;Port=1;Database=tum_siem;Username=tum;Password=test;Timeout=1;Command Timeout=1"
            });
            pgBuilder.Services.AddSiemInfrastructure(pgBuilder.Configuration);

            await using (var pgApp = pgBuilder.Build())
            {
                var pgProvider = pgApp.Services;
                var store = pgProvider.GetService<IControlPlaneStore>();
                Assert.NotNull(store);
                Assert.IsType<PostgresControlPlaneStore>(store);
                Assert.Equal("PostgreSQL", store.BackendName);

                Assert.NotNull(pgProvider.GetRequiredService<IAuthService>());
                Assert.NotNull(pgProvider.GetRequiredService<IAlertChannelManagerService>());
                Assert.NotNull(pgProvider.GetRequiredService<IAgentFleetService>());
                Assert.NotNull(pgProvider.GetRequiredService<IIncidentManagementService>());
                Assert.NotNull(pgProvider.GetRequiredService<IAiThreatAnalyzerService>());

                var pgStatus = new StatusController(
                    pgProvider.GetRequiredService<ITamperProofLogStorage>(),
                    pgProvider.GetRequiredService<ISigmaRuleEngine>(),
                    pgProvider.GetRequiredService<TumLogOptions>(),
                    pgProvider.GetRequiredService<IOptions<SiemServerOptions>>(),
                    pgProvider.GetService<IControlPlaneStore>());

                var res = Assert.IsType<OkObjectResult>(await pgStatus.GetStatus(CancellationToken.None));
                var body = Assert.IsType<SystemStatusResponse>(res.Value);
                Assert.Equal("PostgreSQL", body.ControlPlaneBackend);
                Assert.False(body.ControlPlaneHealthy);
                Assert.Equal("Degraded", body.Status);
            }
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }
}
