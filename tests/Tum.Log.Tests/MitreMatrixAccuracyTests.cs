// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>The ATT&amp;CK matrix built from the bundled rules: official names, the right tactic, a time window, drill-down.</summary>
public sealed class MitreMatrixAccuracyTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 3, 9, 0, 0, TimeSpan.Zero);

    /// <summary>Answers GetRecentEntriesAsync from a fixed list; everything else is unused by the matrix.</summary>
    public class Proxy : DispatchProxy
    {
        public IReadOnlyList<TumLogEntry> Entries { get; set; } = [];

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name == nameof(ITamperProofLogStorage.GetRecentEntriesAsync)
                ? Task.FromResult(Entries.Take((int)args![0]!).ToList() as IReadOnlyList<TumLogEntry>)
                : throw new NotSupportedException(targetMethod.Name);
    }

    private static T Stub<T>(IReadOnlyList<TumLogEntry>? entries = null) where T : class
    {
        var proxy = DispatchProxy.Create<T, Proxy>();
        ((Proxy)(object)proxy).Entries = entries ?? [];
        return proxy;
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static ThreatHuntingService Service(params TumLogEntry[] newestFirst)
    {
        var engine = new SigmaRuleEngine();
        new SigmaRuleLoaderService(engine, Options.Create(new SiemServerOptions { RulesDirectory = FindRepoPath("rules"), StorageDirectory = Path.GetTempPath() }),
            NullLogger<SigmaRuleLoaderService>.Instance).LoadAllRules();
        return new ThreatHuntingService(Stub<ITamperProofLogStorage>(newestFirst), engine, Stub<IAgentFleetService>(), Stub<IEndpointDepthService>(), timeProvider: new FixedClock());
    }

    private static readonly string[] ExpectedT1550Tactics = ["defense_evasion", "lateral_movement"];

    [Fact]
    public async Task Every_Bundled_Technique_Has_Its_Official_Name_And_Sits_Under_One_Of_Its_Tactics()
    {
        var matrix = await Service().GetMitreMatrixAsync();
        var cells = matrix.Tactics.SelectMany(t => t.Techniques.Select(c => (Tactic: t.TacticKey, Cell: c))).ToList();
        Assert.NotEmpty(cells);

        // No "T1203 / T1203": every technique a bundled rule uses has a real name.
        Assert.All(cells, c => Assert.NotEqual(c.Cell.TechniqueId, c.Cell.TechniqueName));

        // Phishing: Spearphishing Attachment is Initial Access, although its rule also tags execution.
        var phishing = Assert.Single(cells, c => c.Cell.TechniqueId == "T1566.001");
        Assert.Equal("initial_access", phishing.Tactic);
        Assert.Equal("Phishing: Spearphishing Attachment", phishing.Cell.TechniqueName);

        // A rule tag naming a tactic the technique does not belong to never moves it.
        Assert.Equal("credential_access", Assert.Single(cells, c => c.Cell.TechniqueId == "T1528").Tactic);
        Assert.Equal("execution", Assert.Single(cells, c => c.Cell.TechniqueId == "T1569.002").Tactic);
        Assert.Contains(Assert.Single(cells, c => c.Cell.TechniqueId == "T1550.001").Tactic, ExpectedT1550Tactics);
    }

    private static TumLogEntry Brute(string id, int hoursAgo) => new()
    {
        LogId = id,
        EventName = "AUTH.FAILED",
        Category = LogCategory.SecurityThreat,
        ClientIp = "203.0.113.9",
        UserId = "root",
        PayloadSanitized = "login rejected: invalid_credentials for root",
        ApplicationName = "sshd",
        Severity = "High",
        TimestampUtc = Now.AddHours(-hoursAgo)
    };

    [Fact]
    public async Task Hits_Follow_The_Time_Window_And_Drill_Down_To_The_Events()
    {
        var service = Service(Brute("recent", 1), Brute("old", 72));
        var all = await service.GetMitreMatrixAsync();
        var hitTechnique = all.Tactics.SelectMany(t => t.Techniques).FirstOrDefault(c => c.AlertHitCount > 0);
        Assert.NotNull(hitTechnique);   // the bundled SSH brute-force rule matches these events

        var lastDay = await service.GetMitreMatrixAsync(hours: 24);
        Assert.Equal(24, lastDay.WindowHours);
        Assert.Equal(1, lastDay.EntriesScanned);
        Assert.True(lastDay.TotalObservedHits < all.TotalObservedHits);

        var hits = await service.GetMitreTechniqueHitsAsync(hitTechnique!.TechniqueId);
        Assert.Equal(["recent", "old"], hits.Select(h => h.LogId).ToArray());   // newest first
        Assert.All(hits, h => Assert.False(string.IsNullOrEmpty(h.RuleTitle)));
        Assert.Equal(["recent"], (await service.GetMitreTechniqueHitsAsync(hitTechnique.TechniqueId, hours: 24)).Select(h => h.LogId).ToArray());
    }

    private static string FindRepoPath(string relative)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string candidate = Path.Combine(dir.FullName, relative);
            if (Directory.Exists(candidate) && File.Exists(Path.Combine(dir.FullName, "Tum.Socs.sln")))
            {
                return candidate;
            }
        }

        throw new DirectoryNotFoundException(relative);
    }
}
