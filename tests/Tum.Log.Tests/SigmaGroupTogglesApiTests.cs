// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>HTTP coverage for Sigma rule ecosystem/platform group summaries and bulk toggle endpoints.</summary>
public sealed partial class SigmaLogsourceRoutingTests
{
    [Fact]
    public async Task Api_SigmaRuleGroups_GetAndToggle_RespectsPermissionsAndGroups()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_groups_api_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryControlPlaneStoreStub();
            using var host = await TestHost.StartAsync(tempDir, store, tenancyEnabled: false);
            var engine = host.Services.GetRequiredService<ISigmaRuleEngine>();

            engine.RegisterRule(MakeRule("win-1", product: "windows"));
            engine.RegisterRule(MakeRule("lin-1", product: "linux"));
            engine.RegisterRule(MakeRule("cld-1", product: "aws"));
            engine.RegisterRule(MakeRule("web-1", product: "nginx"));
            engine.RegisterRule(MakeRule("net-1", product: "suricata"));
            engine.RegisterRule(MakeRule("oth-1", product: "custom-app"));

            var aiWinRule = MakeRule("win-ai", product: "windows");
            aiWinRule.Tags.Add("ai-suggested");
            engine.RegisterRule(aiWinRule);

            await host.CreateUserAsync("soc.analyst", AdminUserRoles.SocAnalyst, tenantId: null);
            await host.CreateUserAsync("rule.engineer", AdminUserRoles.SocAnalyst, tenantId: null, permissions: DelegatedRulePermissions);
            using var analyst = await host.LoginAsync("soc.analyst", "TestPass!2026");
            using var engineer = await host.LoginAsync("rule.engineer", "TestPass!2026");

            Assert.Equal(HttpStatusCode.Unauthorized, (await host.Anonymous.GetAsync("/api/sigma/groups")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PatchAsJsonAsync("/api/sigma/groups/windows/toggle", new { enabled = false })).StatusCode);

            var groups = await engineer.GetFromJsonAsync<List<SigmaRuleGroupSummary>>("/api/sigma/groups");
            Assert.NotNull(groups);
            Assert.Equal(6, groups!.Count);
            Assert.Contains(groups, g => g.Group == "windows" && g.TotalRules >= 2);
            Assert.Contains(groups, g => g.Group == "linux" && g.TotalRules >= 1);
            Assert.Contains(groups, g => g.Group == "cloud" && g.TotalRules >= 1);
            Assert.Contains(groups, g => g.Group == "web" && g.TotalRules >= 1);
            Assert.Contains(groups, g => g.Group == "network" && g.TotalRules >= 1);
            Assert.Contains(groups, g => g.Group == "other" && g.TotalRules >= 1);

            Assert.Equal(HttpStatusCode.BadRequest, (await host.Admin.PatchAsJsonAsync("/api/sigma/groups/%20/toggle", new { enabled = false })).StatusCode);
            using var nullBody = new StringContent("null", Encoding.UTF8, "application/json");
            Assert.Equal(HttpStatusCode.BadRequest, (await host.Admin.PatchAsync("/api/sigma/groups/windows/toggle", nullBody)).StatusCode);

            var disableRes = await engineer.PatchAsJsonAsync("/api/sigma/groups/windows/toggle", new { enabled = false });
            Assert.Equal(HttpStatusCode.OK, disableRes.StatusCode);

            // Re-enable without PurpleOperate -> ai-suggested stays skipped while normal windows rule re-enables
            var enableNoPurple = await engineer.PatchAsJsonAsync("/api/sigma/groups/windows/toggle", new { enabled = true });
            Assert.Equal(HttpStatusCode.OK, enableNoPurple.StatusCode);
            var noPurpleBody = await enableNoPurple.Content.ReadFromJsonAsync<ToggleSigmaRuleGroupResponse>();
            Assert.NotNull(noPurpleBody);
            Assert.Equal("windows", noPurpleBody!.Group);
            Assert.True(noPurpleBody.Enabled);

            // Admin with PurpleOperate can re-enable ai-suggested rule too
            var enableAdmin = await host.Admin.PatchAsJsonAsync("/api/sigma/groups/windows/toggle", new { enabled = true });
            Assert.Equal(HttpStatusCode.OK, enableAdmin.StatusCode);
            var adminBody = await enableAdmin.Content.ReadFromJsonAsync<ToggleSigmaRuleGroupResponse>();
            Assert.NotNull(adminBody);
            Assert.True(adminBody!.UpdatedCount >= 1);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
