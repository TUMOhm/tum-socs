// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Log.Tests.Detection;

public sealed class AlertDeduplicationServiceTests : IDisposable
{
    private readonly string _tempDir;

    public AlertDeduplicationServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"tum-dedup-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private sealed class FakeTimeProvider : TimeProvider
    {
        private DateTimeOffset _now;
        public FakeTimeProvider(DateTimeOffset initial) => _now = initial;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private sealed class FakeTenantContext : ITenantContext
    {
        public string TenantId { get; set; } = "default";
    }

    private sealed class RecordingDispatcher : IAlertDispatcher
    {
        public List<AlertNotification> Dispatched { get; } = new();
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Dispatched.Add(alert);
            return Task.FromResult(1);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private AlertDeduplicationService CreateService(
        TimeProvider? time = null,
        ITamperProofLogStorage? worm = null)
    {
        return new AlertDeduplicationService(
            Options.Create(new SiemServerOptions { StorageDirectory = _tempDir }),
            controlPlaneStore: null,
            wormStorage: worm,
            logger: null,
            timeProvider: time);
    }

    private static AlertNotification CreateAlert(
        string title = "SQL Injection Attempt",
        string ruleId = "sigma-sqli-001",
        string clientIp = "203.0.113.10",
        string host = "web-prod-01",
        double riskScore = 85.0)
    {
        return new AlertNotification
        {
            Title = title,
            ClientIp = clientIp,
            ApplicationName = host,
            RiskScore = riskScore,
            SeverityBand = RiskSeverityBand.High,
            MatchedRules = new List<SigmaMatchResult>
            {
                new() { RuleId = ruleId, RuleTitle = title, Level = SigmaRuleLevel.High }
            },
            LogEntry = new TumLogEntry
            {
                ApplicationName = host,
                ClientIp = clientIp,
                PayloadSanitized = title
            }
        };
    }

    [Fact]
    public void Evaluate_CollapsesRepeatedAlertsWithinWindow_AndResetsAfterExpiry()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero));
        var svc = CreateService(clock);

        var first = svc.Evaluate("default", CreateAlert(riskScore: 80));
        Assert.True(first.ShouldDispatch);
        Assert.False(first.IsDuplicate);
        Assert.Equal(1, first.Group!.OccurrenceCount);
        DateTimeOffset firstSeen = first.Group.FirstSeenUtc;

        clock.Advance(TimeSpan.FromSeconds(15));
        for (int i = 0; i < 25; i++)
        {
            var dup = svc.Evaluate("default", CreateAlert(riskScore: i == 10 ? 95 : 80));
            Assert.False(dup.ShouldDispatch);
            Assert.True(dup.IsDuplicate);
            Assert.Equal(i + 2, dup.Group!.OccurrenceCount);
            Assert.Equal(firstSeen, dup.Group.FirstSeenUtc);
        }

        var groups = svc.GetActiveGroups("default");
        Assert.Single(groups);
        Assert.Equal(26, groups[0].OccurrenceCount);
        Assert.Equal(95, groups[0].RiskScore);

        // Advance past default 300s window
        clock.Advance(TimeSpan.FromSeconds(301));
        var afterExpiry = svc.Evaluate("default", CreateAlert(riskScore: 82));
        Assert.True(afterExpiry.ShouldDispatch);
        Assert.False(afterExpiry.IsDuplicate);
        Assert.Equal(1, afterExpiry.Group!.OccurrenceCount);
    }

    [Fact]
    public async Task ScopedSuppression_MatchesCidrAndRule_AndRespectsExpiration()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero));
        var svc = CreateService(clock);

        var (rule, err) = await svc.CreateSuppressionRuleAsync(
            "default",
            new CreateAlertSuppressionRuleRequest
            {
                Name = "Authorized Vulnerability Scanner",
                Reason = "Weekly Nessus scan window (CHG-402)",
                SourceIpCidr = "10.20.30.0/24",
                RuleId = "sigma-sqli-001",
                ExpiresAtUtc = clock.GetUtcNow().AddHours(2)
            },
            "secops-admin");

        Assert.Null(err);
        Assert.NotNull(rule);

        // Inside CIDR + matching rule => suppressed
        var suppressed = svc.Evaluate("default", CreateAlert(clientIp: "10.20.30.55", ruleId: "sigma-sqli-001"));
        Assert.False(suppressed.ShouldDispatch);
        Assert.True(suppressed.IsSuppressed);
        Assert.Equal(rule!.Id, suppressed.SuppressionRuleId);

        // Outside CIDR => not suppressed
        var outsideCidr = svc.Evaluate("default", CreateAlert(clientIp: "10.20.31.55", ruleId: "sigma-sqli-001"));
        Assert.True(outsideCidr.ShouldDispatch);
        Assert.False(outsideCidr.IsSuppressed);

        // Different tenant => not suppressed
        var otherTenant = svc.Evaluate("tenant-b", CreateAlert(clientIp: "10.20.30.55", ruleId: "sigma-sqli-001"));
        Assert.True(otherTenant.ShouldDispatch);
        Assert.False(otherTenant.IsSuppressed);

        // Advance past expiration => no longer suppressed
        clock.Advance(TimeSpan.FromHours(3));
        var expiredEval = svc.Evaluate("default", CreateAlert(clientIp: "10.20.30.55", ruleId: "sigma-sqli-001"));
        Assert.True(expiredEval.ShouldDispatch);
        Assert.False(expiredEval.IsSuppressed);
    }

    [Fact]
    public async Task CreateSuppressionRule_RejectsWildcardOrInvalidInputs()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero));
        var svc = CreateService(clock);

        // No scope selector (wildcard suppress-all)
        var (r1, e1) = await svc.CreateSuppressionRuleAsync("default", new CreateAlertSuppressionRuleRequest
        {
            Name = "Wildcard",
            Reason = "Testing",
            ExpiresAtUtc = clock.GetUtcNow().AddDays(1)
        }, "admin");
        Assert.Null(r1);
        Assert.NotNull(e1);

        // Invalid CIDR
        var (r2, e2) = await svc.CreateSuppressionRuleAsync("default", new CreateAlertSuppressionRuleRequest
        {
            Name = "Bad CIDR",
            Reason = "Testing",
            SourceIpCidr = "999.999.1.1/99",
            ExpiresAtUtc = clock.GetUtcNow().AddDays(1)
        }, "admin");
        Assert.Null(r2);
        Assert.NotNull(e2);

        // Past expiration
        var (r3, e3) = await svc.CreateSuppressionRuleAsync("default", new CreateAlertSuppressionRuleRequest
        {
            Name = "Expired",
            Reason = "Testing",
            RuleId = "sigma-1",
            ExpiresAtUtc = clock.GetUtcNow().AddMinutes(-5)
        }, "admin");
        Assert.Null(r3);
        Assert.NotNull(e3);

        // > 365 days expiration
        var (r4, e4) = await svc.CreateSuppressionRuleAsync("default", new CreateAlertSuppressionRuleRequest
        {
            Name = "Too Long",
            Reason = "Testing",
            RuleId = "sigma-1",
            ExpiresAtUtc = clock.GetUtcNow().AddDays(400)
        }, "admin");
        Assert.Null(r4);
        Assert.NotNull(e4);
    }

    [Fact]
    public async Task Mutations_PersistAcrossReload_AndWriteWormAuditEntries()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero));
        string wormPath = Path.Combine(_tempDir, "worm-audit");
        var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = wormPath });

        var svc1 = CreateService(clock, worm);
        var (policy, pErr) = await svc1.UpdatePolicyAsync("default", new UpdateAlertDeduplicationPolicyRequest
        {
            Enabled = true,
            WindowSeconds = 120,
            MaxOccurrencesPerGroup = 500,
            MaxActiveGroups = 1000,
            GroupByRule = true,
            GroupBySourceIp = true,
            GroupByTargetHost = false
        }, "sec-lead");
        Assert.Null(pErr);
        Assert.Equal(120, policy!.WindowSeconds);

        var (rule, rErr) = await svc1.CreateSuppressionRuleAsync("default", new CreateAlertSuppressionRuleRequest
        {
            Name = "Maint Window",
            Reason = "Patch Tuesday",
            TargetHost = "db-staging-01",
            ExpiresAtUtc = clock.GetUtcNow().AddHours(4)
        }, "sec-lead");
        Assert.Null(rErr);

        var (deleted, dErr) = await svc1.DeleteSuppressionRuleAsync("default", rule!.Id, "sec-lead");
        Assert.True(deleted);
        Assert.Null(dErr);

        // Reload from disk in a fresh service instance
        var svc2 = CreateService(clock, worm);
        Assert.Equal(120, svc2.GetPolicy("default").WindowSeconds);
        Assert.Empty(svc2.GetSuppressionRules("default", includeExpired: true));

        // Verify WORM audit entries exist
        var auditLogs = await worm.GetRecentEntriesAsync(count: 10);
        Assert.Equal(3, auditLogs.Count);
        Assert.All(auditLogs, e => Assert.Equal(LogCategory.AuditTrail, e.Category));
    }

    [Fact]
    public async Task AlertDeduplicatingDispatcher_FiltersDuplicatesAndSuppressions()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero));
        var svc = CreateService(clock);
        var inner = new RecordingDispatcher();
        var tenants = new FakeTenantContext { TenantId = "tenant-alpha" };
        var dispatcher = new AlertDeduplicatingDispatcher(inner, svc, tenants);

        await svc.CreateSuppressionRuleAsync("tenant-alpha", new CreateAlertSuppressionRuleRequest
        {
            Name = "Ignore Scanner",
            Reason = "Authorized scanner",
            SourceIpCidr = "198.51.100.7",
            ExpiresAtUtc = clock.GetUtcNow().AddHours(1)
        }, "admin");

        // Suppressed
        Assert.Equal(0, await dispatcher.DispatchAlertAsync(CreateAlert(clientIp: "198.51.100.7")));
        // First non-suppressed dispatches
        Assert.Equal(1, await dispatcher.DispatchAlertAsync(CreateAlert(clientIp: "203.0.113.99")));
        // Duplicate collapsed
        Assert.Equal(0, await dispatcher.DispatchAlertAsync(CreateAlert(clientIp: "203.0.113.99")));

        Assert.Single(inner.Dispatched);
    }

    private sealed class StubChannelManager : IAlertChannelManagerService
    {
        public IReadOnlyList<AlertChannelDto> GetChannels() => Array.Empty<AlertChannelDto>();
        public (AlertChannelDto? Channel, string? Error) CreateChannel(CreateAlertChannelRequest request) => (null, null);
        public (AlertChannelDto? Channel, string? Error) UpdateChannel(string id, UpdateAlertChannelRequest request) => (null, null);
        public (bool Deleted, string? Error) DeleteChannel(string id) => (false, null);
        public Task<(AlertChannelTestResponse? Result, string? Error)> TestChannelAsync(string id, CancellationToken cancellationToken = default)
            => Task.FromResult<(AlertChannelTestResponse?, string?)>((null, null));
    }

    [Fact]
    public async Task AlertsController_DeduplicationAndSuppressionEndpoints_CoverCrudAndErrors()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero));
        var svc = CreateService(clock);
        var tenants = new FakeTenantContext { TenantId = "tenant-ctrl" };
        var channels = new StubChannelManager();

        // 503 when deduplication service is not configured
        var unconfigured = new AlertsController(channels);
        Assert.Equal(503, Assert.IsType<ObjectResult>(unconfigured.GetActiveGroups()).StatusCode);
        Assert.Equal(503, Assert.IsType<ObjectResult>(unconfigured.GetDeduplicationPolicy()).StatusCode);
        Assert.Equal(503, Assert.IsType<ObjectResult>(await unconfigured.UpdateDeduplicationPolicy(null, CancellationToken.None)).StatusCode);
        Assert.Equal(503, Assert.IsType<ObjectResult>(unconfigured.GetSuppressionRules()).StatusCode);
        Assert.Equal(503, Assert.IsType<ObjectResult>(await unconfigured.CreateSuppressionRule(null, CancellationToken.None)).StatusCode);
        Assert.Equal(503, Assert.IsType<ObjectResult>(await unconfigured.UpdateSuppressionRule("id", null, CancellationToken.None)).StatusCode);
        Assert.Equal(503, Assert.IsType<ObjectResult>(await unconfigured.DeleteSuppressionRule("id", CancellationToken.None)).StatusCode);

        var controller = new AlertsController(channels, svc, tenants)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext
                {
                    User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, "soc-lead") }, "test"))
                }
            }
        };

        // Policy get + null/invalid/valid update
        Assert.IsType<OkObjectResult>(controller.GetDeduplicationPolicy());
        Assert.IsType<BadRequestObjectResult>(await controller.UpdateDeduplicationPolicy(null, CancellationToken.None));
        Assert.IsType<BadRequestObjectResult>(await controller.UpdateDeduplicationPolicy(
            new UpdateAlertDeduplicationPolicyRequest { WindowSeconds = 1 }, CancellationToken.None));
        var okPolicy = Assert.IsType<OkObjectResult>(await controller.UpdateDeduplicationPolicy(
            new UpdateAlertDeduplicationPolicyRequest { WindowSeconds = 60, Enabled = true }, CancellationToken.None));
        Assert.Equal(60, Assert.IsType<AlertDeduplicationPolicyDto>(okPolicy.Value).WindowSeconds);

        // Groups
        svc.Evaluate("tenant-ctrl", CreateAlert());
        var groupsRes = Assert.IsType<OkObjectResult>(controller.GetActiveGroups());
        Assert.Equal(1, Assert.IsType<AlertGroupListResponse>(groupsRes.Value).TotalCount);

        // Suppression CRUD + 400/404
        Assert.IsType<BadRequestObjectResult>(await controller.CreateSuppressionRule(null, CancellationToken.None));
        Assert.IsType<BadRequestObjectResult>(await controller.CreateSuppressionRule(
            new CreateAlertSuppressionRuleRequest { Name = "", Reason = "x", ExpiresAtUtc = clock.GetUtcNow().AddHours(1) }, CancellationToken.None));

        var createdRes = Assert.IsType<CreatedResult>(await controller.CreateSuppressionRule(
            new CreateAlertSuppressionRuleRequest
            {
                Name = "Mute Title & Service",
                Reason = "Known noise",
                TitlePattern = "HealthCheck",
                ServiceName = "api-gw",
                ExpiresAtUtc = clock.GetUtcNow().AddHours(2)
            }, CancellationToken.None));
        var createdRule = Assert.IsType<AlertSuppressionRuleDto>(createdRes.Value);

        // Verify TitlePattern + ServiceName evaluation
        Assert.True(svc.Evaluate("tenant-ctrl", CreateAlert(title: "HealthCheck Ping", host: "api-gw")).IsSuppressed);
        Assert.False(svc.Evaluate("tenant-ctrl", CreateAlert(title: "Other", host: "api-gw")).IsSuppressed);

        Assert.IsType<OkObjectResult>(controller.GetSuppressionRules());
        Assert.IsType<BadRequestObjectResult>(await controller.UpdateSuppressionRule(createdRule.Id, null, CancellationToken.None));
        Assert.IsType<NotFoundObjectResult>(await controller.UpdateSuppressionRule("missing", new UpdateAlertSuppressionRuleRequest { Name = "x" }, CancellationToken.None));
        Assert.IsType<BadRequestObjectResult>(await controller.UpdateSuppressionRule(createdRule.Id, new UpdateAlertSuppressionRuleRequest { Name = "" }, CancellationToken.None));
        Assert.IsType<OkObjectResult>(await controller.UpdateSuppressionRule(createdRule.Id, new UpdateAlertSuppressionRuleRequest { Enabled = false }, CancellationToken.None));

        Assert.IsType<NotFoundObjectResult>(await controller.DeleteSuppressionRule("missing", CancellationToken.None));
        Assert.IsType<BadRequestObjectResult>(await controller.DeleteSuppressionRule("", CancellationToken.None));
        Assert.IsType<OkObjectResult>(await controller.DeleteSuppressionRule(createdRule.Id, CancellationToken.None));
    }
}
