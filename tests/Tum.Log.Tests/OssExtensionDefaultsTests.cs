// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Security.Claims;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.System;
using Tum.Siem.Application.Ports.System;
using Tum.Siem.Infrastructure.Extensibility;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class OssExtensionDefaultsTests
{
    private sealed class StubCapabilitiesProvider(SystemCapabilitiesResult result) : ISystemCapabilitiesProvider
    {
        public SystemCapabilitiesResult GetCapabilities() => result;
    }

    [Fact]
    public async Task Oss_Defaults_Report_Oss_Edition_And_Reflect_Dynamic_Retention_Updates()
    {
        var capsProvider = new OssSystemCapabilitiesProvider();
        var caps = capsProvider.GetCapabilities();
        Assert.Equal("oss", caps.Edition);
        Assert.Empty(caps.Features);
        Assert.Null(caps.LicensedOrganization);

        var controller = new SystemCapabilitiesController(capsProvider);
        var ok = Assert.IsType<OkObjectResult>(controller.Get().Result);
        Assert.Equal(caps, ok.Value);

        var freezePolicy = new AllowAllRetentionFreezePolicy();
        Assert.False(await freezePolicy.IsSegmentFrozenAsync(new DateOnly(2026, 12, 1), "default"));

        var logOptions = new TumLogOptions { WormRetentionDays = 90 };
        var storagePolicy = new OssStoragePolicyProvider(logOptions);
        Assert.Equal(90, storagePolicy.GetProfile("default").RetentionDays);

        logOptions.WormRetentionDays = 180;
        var updatedProfile = storagePolicy.GetProfile("default");
        Assert.Equal("daily", updatedProfile.PartitionGranularity);
        Assert.Equal(180, updatedProfile.RetentionDays);
        Assert.Equal("jsonl.zst", updatedProfile.ColdFormat);

        Assert.Empty(new EmptyCompliancePackProvider().GetAdditionalPacks());
        Assert.Empty(await new EmptyCustomReportProvider().ListReportsAsync("default"));
    }

    [Fact]
    public void Capabilities_Controller_Hides_LicensedOrganization_When_Unauthenticated()
    {
        var provider = new StubCapabilitiesProvider(new SystemCapabilitiesResult("pro", ["custom_reports"], "Acme Corp"));
        var controller = new SystemCapabilitiesController(provider)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };

        var anonOk = Assert.IsType<OkObjectResult>(controller.Get().Result);
        var anonBody = Assert.IsType<SystemCapabilitiesResult>(anonOk.Value);
        Assert.Null(anonBody.LicensedOrganization);

        controller.ControllerContext.HttpContext.User = new ClaimsPrincipal(
            new ClaimsIdentity([new Claim(ClaimTypes.Name, "analyst")], "Bearer"));
        var authOk = Assert.IsType<OkObjectResult>(controller.Get().Result);
        var authBody = Assert.IsType<SystemCapabilitiesResult>(authOk.Value);
        Assert.Equal("Acme Corp", authBody.LicensedOrganization);
    }
}
