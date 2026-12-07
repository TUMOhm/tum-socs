// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using Microsoft.Extensions.Configuration;
using Tum.Siem.Domain.Configuration;
using Xunit;

namespace Tum.Trust.Security.Tests;

public class SiemServerOptionsTests
{
    [Fact]
    public void Defaults_Match_Production_Baselines()
    {
        var opts = new SiemServerOptions();
        Assert.Equal(300, opts.StatusIntegrityCacheTtlSeconds);
        Assert.Equal(600, opts.StatusMaxStaleIntegrityAgeSeconds);
        Assert.Equal(3, opts.StatusColdStartVerifyWaitSeconds);
        Assert.Equal(120, opts.StatusBackgroundVerifyTimeoutSeconds);
        Assert.Equal(24, opts.DefaultLogQueryWindowHours);
        Assert.Equal(500, opts.MaxIngestBatchSize);
    }

    [Fact]
    public void IConfiguration_Binds_Externalized_Server_Tunables()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StatusIntegrityCacheTtlSeconds"] = "180",
                ["Siem:StatusMaxStaleIntegrityAgeSeconds"] = "420",
                ["Siem:StatusColdStartVerifyWaitSeconds"] = "5",
                ["Siem:StatusBackgroundVerifyTimeoutSeconds"] = "90",
                ["Siem:DefaultLogQueryWindowHours"] = "48",
                ["Siem:MaxIngestBatchSize"] = "1000",
            })
            .Build();

        var opts = config.GetSection(SiemServerOptions.SectionName).Get<SiemServerOptions>();
        Assert.NotNull(opts);
        Assert.Equal(180, opts!.StatusIntegrityCacheTtlSeconds);
        Assert.Equal(420, opts.StatusMaxStaleIntegrityAgeSeconds);
        Assert.Equal(5, opts.StatusColdStartVerifyWaitSeconds);
        Assert.Equal(90, opts.StatusBackgroundVerifyTimeoutSeconds);
        Assert.Equal(48, opts.DefaultLogQueryWindowHours);
        Assert.Equal(1000, opts.MaxIngestBatchSize);
    }
}
