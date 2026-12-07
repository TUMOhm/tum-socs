// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Linq;
using System.Threading.Tasks;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Persistence;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// The PostgreSQL control-plane store against a real server (CI job "PostgreSQL Integration").
/// Set TUM_TEST_POSTGRES_CONN (e.g. Host=localhost;Port=5432;Username=tum;Password=...;Database=tum_it) to run;
/// without it each test returns immediately so the regular suite stays self-contained. Every test uses unique keys.
/// </summary>
[Trait("Category", "PostgresIntegration")]
public sealed class PostgresLiveIntegrationTests : IAsyncLifetime
{
    private static readonly string? Connection = Environment.GetEnvironmentVariable("TUM_TEST_POSTGRES_CONN");
    private static readonly string[] ExpectedSortedPermissions = ["incidents:read", "logs:read"];
    private static readonly string[] TestRelatedLogIds = ["log-1", "log-2"];
    private static readonly string[] TestMitreTechniques = ["T1190"];
    private readonly string _suffix = Guid.NewGuid().ToString("N")[..10];
    private PostgresControlPlaneStore? _store;

    private static bool Enabled => !string.IsNullOrWhiteSpace(Connection);

    public async Task InitializeAsync()
    {
        if (!Enabled) return;
        _store = new PostgresControlPlaneStore(Connection!);
        await _store.EnsureSchemaAsync();
        await _store.EnsureSchemaAsync();   // idempotent
    }

    public async Task DisposeAsync()
    {
        if (_store != null)
        {
            await _store.DisposeAsync();
        }
    }

    private static DateTimeOffset Now => new(DateTimeOffset.UtcNow.UtcTicks / 10 * 10, TimeSpan.Zero);   // microseconds, as timestamptz stores

    [Fact]
    public async Task Health_Check_Reports_The_Live_Server()
    {
        if (!Enabled) return;
        Assert.True(await _store!.CheckHealthAsync());
    }

    [Fact]
    public void Users_Round_Trip_Update_And_Delete()
    {
        if (!Enabled) return;
        string name = "it_user_" + _suffix;
        var created = Now;
        var user = new ControlPlaneUserRecord
        {
            Username = name,
            Salt = new byte[] { 1, 2, 3 },
            PasswordHash = new byte[] { 4, 5, 6 },
            FullName = "Integration User",
            Role = AdminUserRoles.SocAnalyst,
            Department = "QA",
            IsActive = true,
            Permissions = new[] { "logs:read", "incidents:read" },
            CreatedAtUtc = created,
            UpdatedAtUtc = created
        };

        _store!.UpsertUser(user);
        var loaded = _store.LoadUsers().Single(u => u.Username == name);
        Assert.Equal(user.Salt, loaded.Salt);
        Assert.Equal(user.PasswordHash, loaded.PasswordHash);
        Assert.Equal(ExpectedSortedPermissions, loaded.Permissions.OrderBy(p => p));
        Assert.Equal(created, loaded.CreatedAtUtc);

        _store.UpsertUser(user with { FullName = "Renamed", IsActive = false, UpdatedAtUtc = created.AddMinutes(1) });
        loaded = _store.LoadUsers().Single(u => u.Username == name);
        Assert.Equal("Renamed", loaded.FullName);
        Assert.False(loaded.IsActive);

        Assert.True(_store.DeleteUser(name));
        Assert.DoesNotContain(_store.LoadUsers(), u => u.Username == name);
        Assert.False(_store.DeleteUser(name));
    }

    [Fact]
    public void Revoked_Tokens_Are_Returned_Until_Expiry_And_Then_Purged()
    {
        if (!Enabled) return;
        var now = Now;
        string live = "jti_live_" + _suffix, expired = "jti_old_" + _suffix;
        _store!.UpsertRevokedToken(new ControlPlaneRevokedTokenRecord { Jti = live, Username = "u", RevokedAtUtc = now, ExpiresAtUtc = now.AddHours(1) });
        _store.UpsertRevokedToken(new ControlPlaneRevokedTokenRecord { Jti = expired, Username = "u", RevokedAtUtc = now.AddHours(-2), ExpiresAtUtc = now.AddHours(-1) });

        var active = _store.LoadRevokedTokens(now).Select(t => t.Jti).ToList();
        Assert.Contains(live, active);
        Assert.DoesNotContain(expired, active);

        Assert.True(_store.PurgeExpiredRevokedTokens(now) >= 1);
        Assert.Contains(live, _store.LoadRevokedTokens(now).Select(t => t.Jti));
    }

    [Fact]
    public void Settings_Store_And_Replace_Json_Documents()
    {
        if (!Enabled) return;
        string key = "it_setting_" + _suffix;
        var at = Now;
        _store!.UpsertSettingJson(key, "{\"groups\":[\"a\"]}", "alice", at);
        _store.UpsertSettingJson(key, "{\"groups\":[\"a\",\"b\"]}", "bob", at.AddSeconds(1));

        var setting = _store.LoadSettingJson(key);
        Assert.NotNull(setting);
        Assert.Contains("\"b\"", setting!.SettingValueJson, StringComparison.Ordinal);
        Assert.Equal("bob", setting.UpdatedBy);
        Assert.Null(_store.LoadSettingJson("it_missing_" + _suffix));
    }

    [Fact]
    public void Incidents_Round_Trip_And_Delete()
    {
        if (!Enabled) return;
        string id = "it-inc-" + _suffix;
        var at = Now;
        _store!.UpsertIncident(new ControlPlaneIncidentRecord
        {
            IncidentId = id,
            Title = "Integration incident",
            Severity = "High",
            Status = "open",
            Description = "created by the live integration test",
            CreatedBy = "it",
            SourceIp = "203.0.113.9",
            RelatedLogIds = TestRelatedLogIds,
            MitreTechniques = TestMitreTechniques,
            CreatedAtUtc = at,
            UpdatedAtUtc = at
        });

        var loaded = _store.LoadIncidents().Single(i => i.IncidentId == id);
        Assert.Equal("High", loaded.Severity);
        Assert.Equal(TestRelatedLogIds, loaded.RelatedLogIds);
        Assert.Equal(TestMitreTechniques, loaded.MitreTechniques);

        _store.UpsertIncident(loaded with { Status = "resolved", UpdatedAtUtc = at.AddMinutes(5) });
        Assert.Equal("resolved", _store.LoadIncidents().Single(i => i.IncidentId == id).Status);

        Assert.True(_store.DeleteIncident(id));
        Assert.DoesNotContain(_store.LoadIncidents(), i => i.IncidentId == id);
    }

    [Fact]
    public async Task A_Tenant_Schema_Holds_Its_Own_Rows_And_Tenant_Ids_Round_Trip()
    {
        if (!Enabled) return;
        string tenant = "it" + _suffix;
        await using var tenantStore = new PostgresControlPlaneStore(Connection!, schema: Tum.Siem.Infrastructure.Tenancy.TenantStores.SchemaName(tenant));
        await tenantStore.EnsureSchemaAsync();

        string id = "inc-" + _suffix;
        tenantStore.UpsertIncident(new ControlPlaneIncidentRecord { IncidentId = id, Title = "tenant incident", Severity = "High", Status = "open", CreatedAtUtc = Now, UpdatedAtUtc = Now });
        Assert.Contains(tenantStore.LoadIncidents(), i => i.IncidentId == id);
        Assert.DoesNotContain(_store!.LoadIncidents(), i => i.IncidentId == id);      // the default schema never sees it

        string agentId = "agt-" + _suffix;
        _store.UpsertAgent(new ControlPlaneAgentRecord { AgentId = agentId, Hostname = "h", TokenHash = new byte[32], EnrolledAtUtc = Now, TenantId = tenant });
        Assert.Equal(tenant, _store.LoadAgents().Single(a => a.AgentId == agentId).TenantId);
        _store.DeleteAgent(agentId);

        string user = "it_tenant_" + _suffix;
        _store.UpsertUser(new ControlPlaneUserRecord { Username = user, Salt = new byte[] { 1 }, PasswordHash = new byte[] { 2 }, Role = AdminUserRoles.SocAnalyst, TenantId = tenant, CreatedAtUtc = Now, UpdatedAtUtc = Now });
        Assert.Equal(tenant, _store.LoadUsers().Single(u => u.Username == user).TenantId);
        _store.DeleteUser(user);
    }
}
