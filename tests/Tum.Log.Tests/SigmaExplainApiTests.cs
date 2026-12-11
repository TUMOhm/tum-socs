// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>HTTP coverage for the sandbox trace, dry-run, and 1-click alias fix (reuses the routing test host).</summary>
public sealed partial class SigmaLogsourceRoutingTests
{
    private static readonly string[] DelegatedRulePermissions = [SiemPermissions.RulesRead, SiemPermissions.RulesWrite];

    [Fact]
    public async Task Api_ExplainDryRunAndAliasFix_EnforceRbacCapsAuditAndModePersistence()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_explain_api_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryControlPlaneStoreStub();
            using var host = await TestHost.StartAsync(tempDir, store, tenancyEnabled: false);
            host.Services.GetRequiredService<ISigmaRuleEngine>().RegisterRule(MakeRule("k8s-rule", product: "kubernetes"));

            await host.CreateUserAsync("soc.analyst", AdminUserRoles.SocAnalyst, tenantId: null);
            await host.CreateUserAsync("rule.engineer", AdminUserRoles.SocAnalyst, tenantId: null, permissions: DelegatedRulePermissions);
            using var analyst = await host.LoginAsync("soc.analyst", "TestPass!2026");
            using var engineer = await host.LoginAsync("rule.engineer", "TestPass!2026");

            var explain = new SigmaExplainRequest { RawLog = "alert-payload" };
            var dryRun = new SigmaEngineDryRunRequest { AddAlias = new SigmaAliasPatchDto { From = "k8s", To = "kubernetes" } };

            Assert.Equal(HttpStatusCode.Unauthorized, (await host.Anonymous.PostAsJsonAsync("/api/sigma/explain", explain)).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.Anonymous.PostAsJsonAsync("/api/sigma/engine/config/dry-run", dryRun)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PostAsJsonAsync("/api/sigma/explain", explain)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PostAsJsonAsync("/api/sigma/engine/config/dry-run", dryRun)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await engineer.PostAsJsonAsync("/api/sigma/engine/config/dry-run", dryRun)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await engineer.PostAsJsonAsync("/api/sigma/explain", explain)).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await engineer.PostAsJsonAsync("/api/sigma/explain", new SigmaExplainRequest())).StatusCode);
            Assert.False((await host.Admin.PostAsJsonAsync("/api/sigma/explain",
                new SigmaExplainRequest { RawLog = new string('a', 70 * 1024) })).IsSuccessStatusCode);

            var previewResponse = await host.Admin.PostAsJsonAsync("/api/sigma/engine/config/dry-run", dryRun);
            var preview = await previewResponse.Content.ReadFromJsonAsync<SigmaEngineDryRunResponse>();
            Assert.False(preview!.Persisted);
            Assert.Null(store.LoadSettingJson(SigmaEngineConfigService.SettingKey));

            // The fix goes through the existing PUT: validation rejects a bad map, a good one is audited.
            Assert.Equal(HttpStatusCode.BadRequest, (await host.Admin.PutAsJsonAsync("/api/sigma/engine/config",
                new UpdateSigmaEngineConfigRequest { LogsourceAliases = new() { ["a"] = "b", ["b"] = "a" } })).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await host.Admin.PutAsJsonAsync("/api/sigma/engine/config",
                new UpdateSigmaEngineConfigRequest { LogsourceAliases = new() { ["k8s"] = "kubernetes" } })).StatusCode);
            var ledger = host.Services.GetRequiredService<ITamperProofLogStorage>();
            Assert.Single(ledger.ReadSealedEntries(), e => e.EventName == SigmaEngineConfigService.AuditEventUpdated);
            Assert.DoesNotContain(ledger.ReadSealedEntries(), e => e.PayloadSanitized?.Contains("alert-payload", StringComparison.Ordinal) == true);

            // Preset selection persists through the same audited path; invalid values change nothing.
            Assert.Equal(HttpStatusCode.BadRequest, (await host.Admin.PutAsJsonAsync("/api/sigma/engine/config",
                new UpdateSigmaEngineConfigRequest { Mode = "turbo" })).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await host.Admin.PutAsJsonAsync("/api/sigma/engine/config",
                new UpdateSigmaEngineConfigRequest { Mode = "ForceAuditLinear", ForceAuditLinear = true })).StatusCode);
            var audit = await host.Admin.GetFromJsonAsync<SigmaEngineConfigResponse>("/api/sigma/engine/config");
            Assert.Equal("ForceAuditLinear", audit!.EffectiveMode);
            Assert.Equal("kubernetes", audit.LogsourceAliases["k8s"]);

            using var restarted = await TestHost.StartAsync(tempDir, store, tenancyEnabled: false);
            var restored = await restarted.Admin.GetFromJsonAsync<SigmaEngineConfigResponse>("/api/sigma/engine/config");
            Assert.Equal("ForceAuditLinear", restored!.EffectiveMode);

            // Leaving the audit preset really leaves forced-linear mode.
            Assert.Equal(HttpStatusCode.OK, (await restarted.Admin.PutAsJsonAsync("/api/sigma/engine/config",
                new UpdateSigmaEngineConfigRequest { Mode = "Hybrid", ForceAuditLinear = false })).StatusCode);
            Assert.Equal(SigmaEvaluationMode.Hybrid,
                restarted.Services.GetRequiredService<ISigmaRuleEngine>().GetEvaluationSettings().EffectiveMode);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }
}
