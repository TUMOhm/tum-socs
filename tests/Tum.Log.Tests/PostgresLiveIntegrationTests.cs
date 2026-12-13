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
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.DTOs.Responses;
using Tum.Siem.Server.Extensions;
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
    public void Incident_Sla_Breach_Claim_Is_Exclusive_And_Flags_Never_Regress()
    {
        if (!Enabled) return;
        string id = "it-sla-" + _suffix;
        var at = Now;
        var incident = new ControlPlaneIncidentRecord { IncidentId = id, Title = "SLA claim", Severity = "High", Status = "open", CreatedAtUtc = at, UpdatedAtUtc = at };
        _store!.UpsertIncident(incident);
        var lease = TimeSpan.FromMinutes(5);

        var first = _store.ClaimIncidentSlaBreach(id, at, lease);
        Assert.NotNull(first);
        Assert.False(first.Escalated);
        Assert.False(first.Notified);
        Assert.NotNull(first.ClaimedAtUtc);
        Assert.Null(_store.ClaimIncidentSlaBreach(id, at.AddMinutes(1), lease));            // held
        var second = _store.ClaimIncidentSlaBreach(id, at.AddMinutes(6), lease);            // expired
        Assert.NotNull(second);

        // The first holder's late release must not clear the newer claim.
        _store.ReleaseIncidentSlaBreachClaim(id, first.ClaimedAtUtc);
        Assert.Null(_store.ClaimIncidentSlaBreach(id, at.AddMinutes(7), lease));
        _store.ReleaseIncidentSlaBreachClaim(id, second.ClaimedAtUtc);

        _store.UpsertIncident(incident with { SlaBreachEscalated = true, SlaBreachEscalatedAtUtc = at });
        _store.UpsertIncident(incident);   // a replica with a stale copy
        Assert.True(_store.LoadIncidents().Single(i => i.IncidentId == id).SlaBreachEscalated);
        var third = _store.ClaimIncidentSlaBreach(id, at, lease);
        Assert.NotNull(third);
        Assert.True(third.Escalated);
        Assert.False(third.Notified);
        _store.ReleaseIncidentSlaBreachClaim(id, third.ClaimedAtUtc);

        _store.UpsertIncident(incident with { SlaBreachNotifiedAtUtc = at });
        Assert.Equal(at, _store.LoadIncidents().Single(i => i.IncidentId == id).SlaBreachNotifiedAtUtc);
        Assert.Null(_store.ClaimIncidentSlaBreach(id, at, lease));                          // nothing pending
        Assert.True(_store.DeleteIncident(id));
    }

    [Fact]
    public void Incident_Conditional_Upsert_Commits_Only_Over_The_Expected_Status_And_Owner()
    {
        if (!Enabled) return;
        string id = "it-cas-" + _suffix;
        var at = Now;
        var incident = new ControlPlaneIncidentRecord { IncidentId = id, Title = "CAS", Severity = "High", Status = "open", CreatedAtUtc = at, UpdatedAtUtc = at };
        _store!.UpsertIncident(incident with { AssignedTo = "analyst1" });   // another replica took the case

        Assert.False(_store.UpsertIncidentIfUnchanged(incident with { AssignedTo = "analyst2" }, "open", null));
        Assert.Equal("analyst1", _store.LoadIncidents().Single(i => i.IncidentId == id).AssignedTo);
        Assert.False(_store.UpsertIncidentIfUnchanged(incident with { Status = "investigating" }, "investigating", "analyst1"));

        Assert.True(_store.UpsertIncidentIfUnchanged(incident with { AssignedTo = "analyst1", Status = "investigating" }, "open", "analyst1"));
        Assert.Equal("investigating", _store.LoadIncidents().Single(i => i.IncidentId == id).Status);
        Assert.True(_store.DeleteIncident(id));
    }

    [Fact]
    public void Incident_Sla_Progress_Write_Touches_Only_Sla_Columns_And_Never_Recreates_A_Row()
    {
        if (!Enabled) return;
        string id = "it-sla-mark-" + _suffix;
        var at = Now;
        var note = new IncidentNoteDto { NoteId = "n1", Author = "analyst", Content = "kept", CreatedAtUtc = at };
        _store!.UpsertIncident(new ControlPlaneIncidentRecord
        {
            IncidentId = id, Title = "SLA mark", Severity = "Critical", Status = "open", CreatedAtUtc = at, UpdatedAtUtc = at, Notes = [note]
        });

        Assert.True(_store.MarkIncidentSlaBreachProgress(id, at, null, at.AddMinutes(1)));
        var row = _store.LoadIncidents().Single(i => i.IncidentId == id);
        Assert.True(row.SlaBreachEscalated);
        Assert.Null(row.SlaBreachNotifiedAtUtc);
        Assert.Single(row.Notes);

        Assert.True(_store.MarkIncidentSlaBreachProgress(id, null, at.AddMinutes(2), at.AddMinutes(2)));
        row = _store.LoadIncidents().Single(i => i.IncidentId == id);
        Assert.True(row.SlaBreachEscalated);
        Assert.Equal(at.AddMinutes(2), row.SlaBreachNotifiedAtUtc);

        Assert.True(_store.DeleteIncident(id));
        Assert.False(_store.MarkIncidentSlaBreachProgress(id, at, at, at));
        Assert.DoesNotContain(_store.LoadIncidents(), i => i.IncidentId == id);
    }

    [Fact]
    public void Incident_Sla_Breach_Progress_Read_Round_Trips_Each_Step_And_Reports_A_Missing_Case()
    {
        if (!Enabled) return;
        string id = "it-sla-read-" + _suffix;
        var at = Now;
        Assert.Null(_store!.ReadIncidentSlaBreachProgress(id));   // no such case

        _store.UpsertIncident(new ControlPlaneIncidentRecord { IncidentId = id, Title = "SLA read", Severity = "High", Status = "open", CreatedAtUtc = at, UpdatedAtUtc = at });
        var fresh = _store.ReadIncidentSlaBreachProgress(id);
        Assert.NotNull(fresh);
        Assert.Null(fresh.EscalatedAtUtc);
        Assert.Null(fresh.NotifiedAtUtc);

        Assert.True(_store.MarkIncidentSlaBreachProgress(id, at.AddMinutes(1), null, at.AddMinutes(1)));
        var escalated = _store.ReadIncidentSlaBreachProgress(id);
        Assert.Equal(at.AddMinutes(1), escalated!.EscalatedAtUtc);
        Assert.Null(escalated.NotifiedAtUtc);

        Assert.True(_store.MarkIncidentSlaBreachProgress(id, null, at.AddMinutes(2), at.AddMinutes(2)));
        var done = _store.ReadIncidentSlaBreachProgress(id);
        Assert.Equal(at.AddMinutes(1), done!.EscalatedAtUtc);   // an earlier step is never rewritten
        Assert.Equal(at.AddMinutes(2), done.NotifiedAtUtc);

        // An escalation flag without a stored time still reads as escalated.
        string flagOnly = "it-sla-flag-" + _suffix;
        _store.UpsertIncident(new ControlPlaneIncidentRecord { IncidentId = flagOnly, Title = "Flag only", Severity = "High", Status = "open", CreatedAtUtc = at, UpdatedAtUtc = at, SlaBreachEscalated = true });
        Assert.NotNull(_store.ReadIncidentSlaBreachProgress(flagOnly)!.EscalatedAtUtc);

        Assert.True(_store.DeleteIncident(id));
        Assert.True(_store.DeleteIncident(flagOnly));
        Assert.Null(_store.ReadIncidentSlaBreachProgress(id));
    }

    [Fact]
    public async Task Resolved_By_Column_Is_Widened_From_Varchar_To_Text_Without_Losing_Data_And_Is_Idempotent()
    {
        if (!Enabled) return;
        string tenant = "it" + _suffix + "w";
        string schema = Tum.Siem.Infrastructure.Tenancy.TenantStores.SchemaName(tenant);
        await using (var first = new PostgresControlPlaneStore(Connection!, schema: schema))
        {
            await first.EnsureSchemaAsync();
        }

        async Task<string> ResolvedByTypeAsync()
        {
            await using var conn = new NpgsqlConnection(Connection!);
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand(
                "SELECT data_type FROM information_schema.columns WHERE table_schema = @s AND table_name = 'security_incidents' AND column_name = 'resolved_by';", conn);
            cmd.Parameters.AddWithValue("s", schema);
            return (string)(await cmd.ExecuteScalarAsync())!;
        }

        Assert.Equal("text", await ResolvedByTypeAsync());

        // An installation created before the widening: the column is VARCHAR(64) and already holds a resolver.
        string id = "it-widen-" + _suffix;
        var at = Now;
        await using (var seed = new PostgresControlPlaneStore(Connection!, schema: schema))
        {
            await seed.EnsureSchemaAsync();
            seed.UpsertIncident(new ControlPlaneIncidentRecord
            {
                IncidentId = id, Title = "Widen", Severity = "High", Status = "resolved", CreatedAtUtc = at, UpdatedAtUtc = at,
                ResolvedAtUtc = at, ResolvedBy = "analyst1"
            });
        }

        await using (var conn = new NpgsqlConnection(Connection!))
        {
            await conn.OpenAsync();
            await using var narrow = new NpgsqlCommand($"ALTER TABLE \"{schema}\".security_incidents ALTER COLUMN resolved_by TYPE VARCHAR(64);", conn);
            await narrow.ExecuteNonQueryAsync();
        }

        Assert.Equal("character varying", await ResolvedByTypeAsync());

        // Start-up runs the migration; a second start-up changes nothing.
        for (int run = 0; run < 2; run++)
        {
            await using var upgraded = new PostgresControlPlaneStore(Connection!, schema: schema);
            await upgraded.EnsureSchemaAsync();
            Assert.Equal("text", await ResolvedByTypeAsync());
            Assert.Equal("analyst1", upgraded.LoadIncidents().Single(i => i.IncidentId == id).ResolvedBy);
        }

        // The widened column now takes an identity longer than the old limit.
        string longResolver = new('r', 200);
        await using var writer = new PostgresControlPlaneStore(Connection!, schema: schema);
        writer.UpsertIncident(new ControlPlaneIncidentRecord
        {
            IncidentId = id, Title = "Widen", Severity = "High", Status = "resolved", CreatedAtUtc = at, UpdatedAtUtc = at,
            ResolvedAtUtc = at, ResolvedBy = longResolver
        });
        Assert.Equal(longResolver, writer.LoadIncidents().Single(i => i.IncidentId == id).ResolvedBy);
        Assert.True(writer.DeleteIncident(id));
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

    [Fact]
    public async Task Live_Server_Http_Api_Persists_Incidents_And_Reports_Healthy_Postgres_Across_Restart()
    {
        if (!Enabled) return;

        string dir1 = Path.Combine(Path.GetTempPath(), "pg_srv_1_" + _suffix);
        string dir2 = Path.Combine(Path.GetTempPath(), "pg_srv_2_" + _suffix);
        Directory.CreateDirectory(dir1);
        Directory.CreateDirectory(dir2);
        string uniqueAdminUser = "pg_it_admin_" + _suffix;
        const string uniqueAdminPass = "PgLiveAdmin!2026";
        string? createdIncidentId = null;

        async Task<WebApplication> StartServerAsync(string storageDir)
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = storageDir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_pg_it",
                ["ConnectionStrings:AppDatabase"] = Connection!,
                ["Auth:SigningKey"] = "pg-live-server-signing-key-32-bytes-minimum!!!!!",
                ["Auth:Users:0:Username"] = uniqueAdminUser,
                ["Auth:Users:0:Password"] = uniqueAdminPass,
                ["Auth:Users:0:FullName"] = "PostgreSQL Integration Admin",
                ["Auth:Users:0:Role"] = AdminUserRoles.Administrator,
                ["Auth:Users:0:Department"] = "QA"
            });
            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(IncidentsController).Assembly);
            var app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();
            return app;
        }

        try
        {
            // Boot #1: verify /api/status reports PostgreSQL healthy and create + update an incident over HTTP
            var app1 = await StartServerAsync(dir1);
            try
            {
                using var http1 = new HttpClient { BaseAddress = new Uri(app1.Urls.First()) };
                var status = await http1.GetFromJsonAsync<SystemStatusResponse>("/api/status");
                Assert.NotNull(status);
                Assert.True(status!.ControlPlaneHealthy);
                Assert.Contains("PostgreSQL", status.ControlPlaneBackend, StringComparison.OrdinalIgnoreCase);

                var loginResp1 = await http1.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = uniqueAdminUser, Password = uniqueAdminPass });
                loginResp1.EnsureSuccessStatusCode();
                var login1 = await loginResp1.Content.ReadFromJsonAsync<LoginResponse>();
                http1.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login1!.Token);

                var createResp = await http1.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest
                {
                    Title = "PG Restart Persistence " + _suffix,
                    Severity = "High",
                    Description = "Created in server instance #1, must survive restart into instance #2"
                });
                Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
                var created = await createResp.Content.ReadFromJsonAsync<SecurityIncidentDto>();
                createdIncidentId = created!.IncidentId;

                var patchResp = await http1.PatchAsJsonAsync($"/api/incidents/{createdIncidentId}", new UpdateIncidentRequest
                {
                    Status = "investigating",
                    AppendNote = "Verified persistence before restart"
                });
                Assert.Equal(HttpStatusCode.OK, patchResp.StatusCode);
            }
            finally
            {
                await app1.StopAsync();
                await app1.DisposeAsync();
            }

            // Boot #2 with a completely fresh empty storage directory (proving state comes from live PostgreSQL, not local JSON)
            var app2 = await StartServerAsync(dir2);
            try
            {
                using var http2 = new HttpClient { BaseAddress = new Uri(app2.Urls.First()) };
                var loginResp2 = await http2.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = uniqueAdminUser, Password = uniqueAdminPass });
                loginResp2.EnsureSuccessStatusCode();
                var login2 = await loginResp2.Content.ReadFromJsonAsync<LoginResponse>();
                http2.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login2!.Token);

                var list = await http2.GetFromJsonAsync<IncidentListResponse>("/api/incidents");
                var persisted = Assert.Single(list!.Items, i => i.IncidentId == createdIncidentId);
                Assert.Equal("investigating", persisted.Status);
                Assert.Equal("PG Restart Persistence " + _suffix, persisted.Title);

                // Clean up test row
                var delResp = await http2.DeleteAsync($"/api/incidents/{createdIncidentId}");
                Assert.Equal(HttpStatusCode.OK, delResp.StatusCode);
            }
            finally
            {
                await app2.StopAsync();
                await app2.DisposeAsync();
            }
        }
        finally
        {
            if (createdIncidentId != null)
            {
                try { _store?.DeleteIncident(createdIncidentId); } catch { }
            }

            try { _store?.DeleteUser(uniqueAdminUser); } catch { }
            try { Directory.Delete(dir1, recursive: true); } catch { }
            try { Directory.Delete(dir2, recursive: true); } catch { }
        }
    }
}
