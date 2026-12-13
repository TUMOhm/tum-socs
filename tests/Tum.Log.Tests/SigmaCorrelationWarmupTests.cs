// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Correlation windows survive a restart: the engine replays the sealed ledger tail on start-up.</summary>
public sealed class SigmaCorrelationWarmupTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "corr_warmup_" + Guid.NewGuid().ToString("N"));

    public SigmaCorrelationWarmupTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private static SigmaRuleEngine NewEngine()
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(new SigmaRule
        {
            Id = "auth-fail",
            Title = "Auth failure",
            Selections = { ["selection"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { ["EventName"] = new() { "AUTH.FAILED" } } },
            Condition = "selection"
        });
        engine.RegisterRule(new SigmaRule
        {
            Id = "burst",
            Title = "Burst",
            Correlation = new SigmaCorrelation
            {
                Type = SigmaCorrelationType.EventCount,
                Rules = { "auth-fail" },
                GroupBy = { "ClientIp" },
                Timespan = TimeSpan.FromMinutes(5),
                Condition = new SigmaCorrelationCondition { Gte = 3 },
                Generate = true
            }
        });
        return engine;
    }

    private static TumLogEntry Fail(DateTimeOffset at) => new()
    {
        LogId = Guid.NewGuid().ToString("N"), EventName = "AUTH.FAILED", ClientIp = "198.51.100.7", TimestampUtc = at
    };

    private static bool Fires(SigmaRuleEngine engine, TumLogEntry entry) => engine.Evaluate(entry).Any(m => m.IsCorrelation);

    /// <summary>Two failures are sealed, then the server restarts; the third failure must still complete the burst.</summary>
    private async Task<DateTimeOffset> SealTwoFailuresBeforeRestart(DateTimeOffset now)
    {
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
        var engine = NewEngine();
        foreach (var at in new[] { now.AddMinutes(-2), now.AddMinutes(-1) })
        {
            var entry = Fail(at);
            Assert.False(Fires(engine, entry));
            await chain.AppendEntryAsync(entry);
        }

        return now;
    }

    [Fact]
    public async Task Restart_In_The_Middle_Of_A_Burst_Still_Fires_On_The_Expected_Event()
    {
        var now = await SealTwoFailuresBeforeRestart(DateTimeOffset.UtcNow);

        var restartedChain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
        var restartedEngine = NewEngine();
        int replayed = restartedEngine.WarmUpCorrelations((await restartedChain.GetRecentEntriesAsync(int.MaxValue)).Reverse(), now);

        Assert.Equal(2, replayed);
        Assert.True(Fires(restartedEngine, Fail(now)));
    }

    [Fact]
    public async Task Warmup_From_The_Ledger_Files_Is_Not_Limited_By_The_Recent_Entry_Cache()
    {
        var now = await SealTwoFailuresBeforeRestart(DateTimeOffset.UtcNow);

        var restartedChain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir, RecentEntryCacheSize = 1 });
        Assert.Single(await restartedChain.GetRecentEntriesAsync(int.MaxValue));
        var restartedEngine = NewEngine();
        int replayed = restartedEngine.WarmUpCorrelations(restartedChain.ReadSealedEntries(), now);

        Assert.Equal(2, replayed);
        Assert.True(Fires(restartedEngine, Fail(now)));
    }

    [Fact]
    public async Task Without_Warmup_The_Restart_Would_Lose_The_Burst()
    {
        var now = await SealTwoFailuresBeforeRestart(DateTimeOffset.UtcNow);

        Assert.False(Fires(NewEngine(), Fail(now)));
    }

    [Fact]
    public void Old_Entries_Expire_Out_Of_The_Window_And_Future_Entries_Are_Skipped()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = NewEngine();

        int replayed = engine.WarmUpCorrelations(
            new[] { Fail(now.AddMinutes(-30)), Fail(now.AddMinutes(-20)), Fail(now.AddMinutes(-1)), Fail(now.AddMinutes(1)) }, now);

        Assert.Equal(3, replayed);
        Assert.False(Fires(engine, Fail(now)));   // only one in-window failure survives, plus this one
    }

    [Fact]
    public void Replay_Reproduces_A_Threshold_Reset_That_Happened_Before_The_Last_Timespan()
    {
        // Live: -6, -4, -3 reach the threshold at -3 and reset the group. A restart must not leave -4 and -3 pending.
        var now = DateTimeOffset.UtcNow;
        var engine = NewEngine();
        engine.WarmUpCorrelations(new[] { Fail(now.AddMinutes(-6)), Fail(now.AddMinutes(-4)), Fail(now.AddMinutes(-3)) }, now);

        Assert.False(Fires(engine, Fail(now)));
    }

    [Fact]
    public void Replay_Of_A_Continuous_Burst_Keeps_The_Live_Reset_Phase()
    {
        // Live: failures every minute from -11 fire at -9, -6, -3, leaving -2 and -1 pending, so 0 fires. A replay cut
        // to a horizon would start later, shift the phase (-8, -5, -2), and miss the alert at 0.
        var now = DateTimeOffset.UtcNow;
        var engine = NewEngine();
        engine.WarmUpCorrelations(Enumerable.Range(1, 11).Reverse().Select(m => Fail(now.AddMinutes(-m))), now);

        Assert.True(Fires(engine, Fail(now)));
    }

    [Fact]
    public void Replay_Uses_Append_Order_Not_Timestamp_Order()
    {
        // Arrival -1, -3, -2, -4: live, -2 completes the burst and resets; only -4 stays pending.
        var now = DateTimeOffset.UtcNow;
        var engine = NewEngine();
        engine.WarmUpCorrelations(new[] { Fail(now.AddMinutes(-1)), Fail(now.AddMinutes(-3)), Fail(now.AddMinutes(-2)), Fail(now.AddMinutes(-4)) }, now);

        // A timestamp-sorted replay would leave -1 pending, and -1, +1.5, +1.6 would raise an alert live never raised.
        Assert.False(Fires(engine, Fail(now.AddSeconds(90))));
        Assert.False(Fires(engine, Fail(now.AddSeconds(96))));
    }

    [Fact]
    public void Engine_Without_Correlations_Replays_Nothing()
    {
        var engine = new SigmaRuleEngine();
        Assert.Equal(0, engine.WarmUpCorrelations(new[] { Fail(DateTimeOffset.UtcNow) }, DateTimeOffset.UtcNow));
    }

    [Fact]
    public async Task Edited_Ledger_Records_Are_Not_Replayed_Into_Correlation_Windows()
    {
        // Three benign records are sealed; an attacker rewrites the first two into failed logins, keeping their stored
        // hashes and the tail untouched. Replay must stop at the first record that no longer verifies.
        var now = DateTimeOffset.UtcNow;
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
        foreach (var at in new[] { now.AddMinutes(-3), now.AddMinutes(-2), now.AddMinutes(-1) })
        {
            await chain.AppendEntryAsync(new TumLogEntry { LogId = Guid.NewGuid().ToString("N"), EventName = "HTTP.REQUEST", ClientIp = "198.51.100.7", TimestampUtc = at });
        }

        string file = Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();
        var lines = File.ReadAllLines(file);
        for (int i = 0; i < 2; i++)
        {
            lines[i] = lines[i].Replace("HTTP.REQUEST", "AUTH.FAILED", StringComparison.Ordinal);
        }

        File.WriteAllLines(file, lines);

        var restartedChain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
        var engine = NewEngine();
        Assert.Equal(0, engine.WarmUpCorrelations(restartedChain.ReadSealedEntries(), now));
        Assert.False(Fires(engine, Fail(now)));   // the two forged failures did not count
    }

    [Fact]
    public void Replayed_Event_That_Completes_A_Correlation_Delivers_It_Once_On_Its_Live_Evaluation()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = NewEngine();
        var e1 = Fail(now.AddSeconds(-3));
        var e2 = Fail(now.AddSeconds(-2));
        var e3 = Fail(now.AddSeconds(-1));   // completes gte 3 during the replay

        Assert.Equal(3, engine.WarmUpCorrelations(new[] { e1, e2, e3 }, now));

        // The three events were sealed before they were evaluated: their live passes follow the replay.
        Assert.False(Fires(engine, e1));
        Assert.False(Fires(engine, e2));
        var live = engine.Evaluate(e3);
        Assert.Single(live, m => m.IsCorrelation);
        Assert.Contains(live, m => m.RuleId == "auth-fail");   // its detection is still reported

        // Delivered once only, and the event was not counted a second time: one new failure is not a burst.
        Assert.DoesNotContain(engine.Evaluate(e3), m => m.IsCorrelation);
        Assert.False(Fires(engine, Fail(now)));
    }

    [Fact]
    public void Replayed_Event_Counts_Once_Toward_A_Correlation_After_The_Handover()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = NewEngine();
        var e1 = Fail(now.AddSeconds(-2));
        var e2 = Fail(now.AddSeconds(-1));
        engine.WarmUpCorrelations(new[] { e1, e2 }, now);

        Assert.False(Fires(engine, e1));
        Assert.False(Fires(engine, e2));
        Assert.True(Fires(engine, Fail(now)));   // 2 replayed + 1 live, not 4
    }

    private static SigmaRule BurstRule(int gte) => new()
    {
        Id = "burst",
        Title = "Burst",
        Correlation = new SigmaCorrelation
        {
            Type = SigmaCorrelationType.EventCount,
            Rules = { "auth-fail" },
            GroupBy = { "ClientIp" },
            Timespan = TimeSpan.FromMinutes(5),
            Condition = new SigmaCorrelationCondition { Gte = gte },
            Generate = true
        }
    };

    private static SigmaRule AuthFailRule() => new()
    {
        Id = "auth-fail",
        Title = "Auth failure",
        Selections = { ["selection"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { ["EventName"] = new() { "AUTH.FAILED" } } },
        Condition = "selection"
    };

    [Fact]
    public void Replay_Handover_Is_Dropped_When_The_Correlation_Set_Is_Replaced()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { AuthFailRule(), BurstRule(1) });
        var e = Fail(now.AddSeconds(-1));
        Assert.Equal(1, engine.WarmUpCorrelations(new[] { e }, now));   // completes gte 1 during the replay

        engine.ReplaceRules(new[] { AuthFailRule(), BurstRule(2) });   // fresh windows

        var live = engine.Evaluate(e);
        Assert.DoesNotContain(live, m => m.IsCorrelation);   // the retired completion is not returned
        Assert.Contains(live, m => m.RuleId == "auth-fail");
        Assert.True(Fires(engine, Fail(now)));               // e counted in the new window: 2 events complete it
    }

    [Fact]
    public void Replay_Handover_Skips_A_Correlation_Disabled_In_Place_Before_The_Live_Evaluation()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { AuthFailRule(), BurstRule(1) });
        var e = Fail(now.AddSeconds(-1));
        Assert.Equal(1, engine.WarmUpCorrelations(new[] { e }, now));   // completes gte 1 during the replay

        Assert.True(engine.SetRuleEnabled("burst", false));

        var live = engine.Evaluate(e);
        Assert.DoesNotContain(live, m => m.IsCorrelation);   // disabled before its live pass: not returned
        Assert.Contains(live, m => m.RuleId == "auth-fail");
    }

    [Fact]
    public void Replay_Handover_Still_Delivers_A_Correlation_That_Stays_Enabled()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { AuthFailRule(), BurstRule(1) });
        var e = Fail(now.AddSeconds(-1));
        engine.WarmUpCorrelations(new[] { e }, now);

        Assert.True(engine.SetRuleEnabled("auth-fail", true));   // unrelated toggle keeps the correlation active
        Assert.Single(engine.Evaluate(e), m => m.IsCorrelation);
    }

    [Fact]
    public void Replay_Handover_Stores_At_Most_The_Match_Budget()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { AuthFailRule(), BurstRule(1) });
        const int budget = 10_000;
        var events = Enumerable.Range(0, budget + 1).Select(i => Fail(now.AddSeconds(-1))).ToArray();
        Assert.Equal(budget + 1, engine.WarmUpCorrelations(events, now));

        Assert.Single(engine.Evaluate(events[0]), m => m.IsCorrelation);          // within the budget: handed over
        Assert.Single(engine.Evaluate(events[budget - 1]), m => m.IsCorrelation);  // last stored one
        var dropped = engine.Evaluate(events[budget]);                             // over budget: dropped, still not re-observed
        Assert.DoesNotContain(dropped, m => m.IsCorrelation);
        Assert.Contains(dropped, m => m.RuleId == "auth-fail");
    }

    [Fact]
    public async Task Capture_Takes_Every_Correlation_At_The_Same_Event_Prefix_Under_Live_Evaluation()
    {
        const int threshold = 400;
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(new SigmaRule
        {
            Id = "auth-fail",
            Title = "Auth failure",
            Selections = { ["selection"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { ["EventName"] = new() { "AUTH.FAILED" } } },
            Condition = "selection"
        });
        foreach (var id in new[] { "burst-a", "burst-b" })
        {
            engine.RegisterRule(new SigmaRule
            {
                Id = id,
                Title = id,
                Correlation = new SigmaCorrelation
                {
                    Type = SigmaCorrelationType.EventCount,
                    Rules = { "auth-fail" },
                    GroupBy = { "ClientIp" },
                    Timespan = TimeSpan.FromMinutes(5),
                    Condition = new SigmaCorrelationCondition { Gte = threshold },
                    Generate = true
                }
            });
        }

        var captures = new List<object>();
        var writer = Task.Run(() =>
        {
            for (int i = 0; i < threshold - 1; i++)
            {
                engine.Evaluate(Fail(DateTimeOffset.UtcNow));
            }
        });
        while (!writer.IsCompleted)
        {
            captures.Add(engine.CaptureCatalogState()!);
        }

        await writer;
        captures.Add(engine.CaptureCatalogState()!);

        foreach (var captured in captures)
        {
            engine.RestoreCatalogState(captured);
            for (int i = 0; i < threshold; i++)
            {
                var fired = engine.Evaluate(Fail(DateTimeOffset.UtcNow)).Where(m => m.IsCorrelation).Select(m => m.RuleId).ToList();
                if (fired.Count > 0)
                {
                    Assert.Equal(new[] { "burst-a", "burst-b" }, fired.OrderBy(x => x, StringComparer.Ordinal));
                    break;
                }
            }
        }
    }
}
