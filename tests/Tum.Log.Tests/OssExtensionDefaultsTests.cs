// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading.Tasks;
using Tum.Siem.Infrastructure.Extensibility;
using Tum.Siem.Server.Controllers;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class OssExtensionDefaultsTests
{
    [Fact]
    public async Task Oss_Defaults_Report_Oss_Edition_And_Fail_Open_On_Freeze_Hook()
    {
        var capsProvider = new OssSystemCapabilitiesProvider();
        var caps = capsProvider.GetCapabilities();
        Assert.Equal("oss", caps.Edition);
        Assert.Empty(caps.Features);
        Assert.Null(caps.LicensedOrganization);

        var controller = new SystemCapabilitiesController(capsProvider);
        var ok = Assert.IsType<Microsoft.AspNetCore.Mvc.OkObjectResult>(controller.Get().Result);
        Assert.Equal(caps, ok.Value);

        var freezePolicy = new AllowAllRetentionFreezePolicy();
        Assert.False(await freezePolicy.IsSegmentFrozenAsync(new DateOnly(2026, 12, 1), "default"));

        var storagePolicy = new OssStoragePolicyProvider();
        var profile = storagePolicy.GetProfile("default");
        Assert.Equal("daily", profile.PartitionGranularity);
        Assert.True(profile.RetentionDays >= 90);
        Assert.Equal("jsonl.zst", profile.ColdFormat);

        Assert.Empty(new EmptyCompliancePackProvider().GetAdditionalPacks());
        Assert.Empty(await new EmptyCustomReportProvider().ListReportsAsync("default"));
    }
}
