// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Operations;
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
}
