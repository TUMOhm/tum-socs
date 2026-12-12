// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Linq;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Operations;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class LogSourceActivityTrackerTests
{
    private static LogSourceActivityTracker Tracker(params string[] expectedSources)
        => new(Options.Create(new SelfMonitoringOptions
        {
            ExpectedLogSources = expectedSources.Select(s => new ExpectedLogSourceOption { SourceId = s }).ToList()
        }));

    [Fact]
    public void ALoopbackPlaceholderSenderAddressDoesNotKeepAConfiguredLoopbackSourceAlive_WhenTheEventNamesAnotherSource()
    {
        var tracker = Tracker("127.0.0.1");

        // The model default sender address on an event from some other application.
        tracker.RecordEntry("default", new TumLogEntry { ApplicationName = "billing-api", ClientIp = "127.0.0.1" });
        Assert.DoesNotContain(tracker.GetObservedSources(), s => s.SourceId == "127.0.0.1");

        // An event that identifies nothing else is a loopback sender.
        tracker.RecordEntry("default", new TumLogEntry { ApplicationName = "TUM-Application", ClientIp = "127.0.0.1" });
        Assert.Contains(tracker.GetObservedSources(), s => s.SourceId == "127.0.0.1");
    }

    [Fact]
    public void ARealSenderAddressStillMatchesAConfiguredSourceAlongsideAnApplicationName()
    {
        var tracker = Tracker("10.1.2.3");

        tracker.RecordEntry("default", new TumLogEntry { ApplicationName = "billing-api", ClientIp = "10.1.2.3" });

        Assert.Contains(tracker.GetObservedSources(), s => s.SourceId == "10.1.2.3");
    }

    [Fact]
    public void ConfiguredSourcesThatShareTheirFirst255CharactersStayDistinct()
    {
        string prefix = new('a', 255);
        string first = prefix + "-one";
        string second = prefix + "-two";
        var tracker = Tracker(first, second);

        tracker.RecordActivity("default", second, DateTimeOffset.UtcNow);

        var observed = Assert.Single(tracker.GetObservedSources());
        Assert.Equal(second, observed.SourceId);
    }

    [Fact]
    public void ADiscoveredSourceIdentifierIsStillCappedAt255Characters()
    {
        var tracker = Tracker();

        tracker.RecordActivity("default", new string('b', 300), DateTimeOffset.UtcNow);

        Assert.Equal(255, Assert.Single(tracker.GetObservedSources()).SourceId.Length);
    }
}
