// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

public class IdentityRiskTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 8, 0, 0, TimeSpan.Zero);

    private sealed class Clock(DateTimeOffset start) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = start;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static readonly SigmaMatchResult[] High = [new SigmaMatchResult { RuleTitle = "OAuth consent", Level = SigmaRuleLevel.High }];
    private static readonly string[] ExpectedTopIdentities = ["alice", "bob"];

    private static SigmaRuleEngine IdentityEngine()
    {
        string dir = Directory.GetCurrentDirectory();
        while (!Directory.Exists(Path.Combine(dir, "rules", "identity")))
        {
            dir = Directory.GetParent(dir)?.FullName ?? throw new DirectoryNotFoundException("rules/identity");
        }

        var engine = new SigmaRuleEngine();
        foreach (var file in Directory.GetFiles(Path.Combine(dir, "rules", "identity"), "*.yml"))
        {
            engine.RegisterRule(SigmaRuleParser.ParseYaml(File.ReadAllText(file)));
        }

        return engine;
    }

    [Fact]
    public void Starter_Pack_Detects_Consent_And_AiTM_But_Not_Benign_Signin()
    {
        var engine = IdentityEngine();

        var consent = engine.Evaluate(new TumLogEntry { EventName = "OAUTH.CONSENT_GRANTED", UserId = "bob", PayloadSanitized = "scopes=openid Mail.ReadWrite", TimestampUtc = T0 });
        var aitm = engine.Evaluate(new TumLogEntry { EventName = "AUTH.SUCCESS", UserId = "bob", PayloadSanitized = "hdr X-Evilginx: 1", TimestampUtc = T0 });
        var benign = engine.Evaluate(new TumLogEntry { EventName = "AUTH.SUCCESS", UserId = "bob", PayloadSanitized = "ok", TimestampUtc = T0 });
        var lowScope = engine.Evaluate(new TumLogEntry { EventName = "OAUTH.CONSENT_GRANTED", UserId = "bob", PayloadSanitized = "scopes=openid profile", TimestampUtc = T0 });

        Assert.Contains(consent, m => m.RuleId == "5c1d7e2a-9b44-4f0e-8d6a-1f3e2b7c9a01");
        Assert.Contains(aitm, m => m.RuleId == "8e2f4a6b-1c3d-4e5f-9a7b-2d4c6e8f0a12" && m.Level == SigmaRuleLevel.Critical);
        Assert.Empty(benign);
        Assert.Empty(lowScope);
    }

    [Fact]
    public void Token_Replay_Fires_On_Third_Distinct_Address_For_One_User()
    {
        var engine = IdentityEngine();
        TumLogEntry Use(string ip, int s, string user = "alice") =>
            new() { EventName = "AUTH.TOKEN_USED", UserId = user, ClientIp = ip, TimestampUtc = T0.AddSeconds(s) };

        Assert.DoesNotContain(engine.Evaluate(Use("198.51.100.1", 0)), m => m.IsCorrelation);
        Assert.DoesNotContain(engine.Evaluate(Use("198.51.100.1", 5)), m => m.IsCorrelation);   // same IP again
        Assert.DoesNotContain(engine.Evaluate(Use("203.0.113.9", 10, "carol")), m => m.IsCorrelation); // other user
        Assert.DoesNotContain(engine.Evaluate(Use("198.51.100.2", 20)), m => m.IsCorrelation);
        Assert.Contains(engine.Evaluate(Use("192.0.2.7", 30)), m => m.IsCorrelation && m.RuleId == "6d0e2f4a-8b1c-4d3e-a5f7-6b8d0f2a4c56");
    }

    [Fact]
    public void Scorer_Accumulates_Per_Identity_And_Alerts_Once_Per_Window()
    {
        var clock = new Clock(T0);
        var scorer = new IdentityRiskScorer(clock);
        var high = new[] { new SigmaMatchResult { RuleTitle = "OAuth consent", Level = SigmaRuleLevel.High } };
        var info = new[] { new SigmaMatchResult { RuleTitle = "Token used", Level = SigmaRuleLevel.Low } };
        TumLogEntry E(int min, string user = "alice") => new() { UserId = user, TimestampUtc = T0.AddMinutes(min) };

        // Informational base-rule hits with low event risk add nothing.
        for (int i = 0; i < 20; i++)
        {
            Assert.Null(scorer.Observe(E(i), info, 5));
        }

        clock.Now = T0.AddMinutes(20);
        Assert.Empty(scorer.Top());
        Assert.Null(scorer.Observe(E(30), high, 60));
        Assert.Null(scorer.Observe(E(31), Array.Empty<SigmaMatchResult>(), 50));
        var alert = scorer.Observe(E(32), high, 60);   // 60 + 50 + 60 = 170 >= 150
        Assert.NotNull(alert);
        Assert.Equal("alice", alert!.Identity);
        Assert.Equal(170, alert.RiskScore);
        Assert.Equal("OAuth consent", alert.TopRules[0]);

        Assert.Null(scorer.Observe(E(33), high, 60));  // already alerted this window
        Assert.Null(scorer.Observe(E(34, "bob"), high, 60));
        clock.Now = T0.AddMinutes(34);
        Assert.Equal(ExpectedTopIdentities, scorer.Top().Select(t => t.Identity));

        // Old contributions roll out of the 24h window; a fresh crossing alerts again.
        clock.Now = T0.AddDays(2);
        Assert.Null(scorer.Observe(E(60 * 25), high, 60));
        Assert.Null(scorer.Observe(E(60 * 25 + 1), high, 60));
        Assert.NotNull(scorer.Observe(E(60 * 25 + 2), high, 60));
    }

    [Fact]
    public void Identities_Are_Case_Sensitive_Like_Correlation_Group_Keys()
    {
        var scorer = new IdentityRiskScorer(new Clock(T0));
        Assert.Null(scorer.Observe(new TumLogEntry { UserId = "Alice", TimestampUtc = T0 }, High, 100));
        Assert.Null(scorer.Observe(new TumLogEntry { UserId = "alice", TimestampUtc = T0 }, High, 60));   // not merged into 160
    }

    [Fact]
    public void A_Late_Contribution_Outside_The_Window_Does_Not_Count()
    {
        var clock = new Clock(T0.AddHours(26));
        var scorer = new IdentityRiskScorer(clock);
        Assert.Null(scorer.Observe(new TumLogEntry { UserId = "carol", TimestampUtc = T0.AddHours(26) }, High, 100));
        Assert.Null(scorer.Observe(new TumLogEntry { UserId = "carol", TimestampUtc = T0 }, High, 100));   // 26 h older: expired on arrival

        var carol = Assert.Single(scorer.Top());
        Assert.Equal(100, carol.RiskScore);
        Assert.Equal(1, carol.Contributions);
    }

    [Fact]
    public void Releasing_An_Undelivered_Alert_Lets_The_Next_Risky_Event_Alert_Again()
    {
        var scorer = new IdentityRiskScorer(new Clock(T0));
        var first = scorer.Observe(new TumLogEntry { UserId = "dave", TimestampUtc = T0 }, High, 160);
        Assert.NotNull(first);
        Assert.Null(scorer.Observe(new TumLogEntry { UserId = "dave", TimestampUtc = T0.AddMinutes(1) }, High, 60));   // suppressed

        scorer.ReleaseAlert(first!);                                                                                  // no channel accepted it
        Assert.NotNull(scorer.Observe(new TumLogEntry { UserId = "dave", TimestampUtc = T0.AddMinutes(2) }, High, 60));
    }

    [Fact]
    public void A_Late_Release_Does_Not_Clear_A_Newer_Alerts_Suppression()
    {
        var scorer = new IdentityRiskScorer(new Clock(T0.AddDays(2)));
        var alertA = scorer.Observe(new TumLogEntry { UserId = "erin", TimestampUtc = T0 }, High, 160)!;
        var alertB = scorer.Observe(new TumLogEntry { UserId = "erin", TimestampUtc = T0.AddHours(25) }, High, 160);   // A's window passed
        Assert.NotNull(alertB);

        scorer.ReleaseAlert(alertA);                                                                                  // A's dispatch fails late
        Assert.Null(scorer.Observe(new TumLogEntry { UserId = "erin", TimestampUtc = T0.AddHours(25).AddMinutes(1) }, High, 60));   // B still suppresses
    }

    [Fact]
    public void Reading_Top_Does_Not_Change_What_A_Late_Event_Counts()
    {
        var clock = new Clock(T0);
        var scorer = new IdentityRiskScorer(clock);
        Assert.Null(scorer.Observe(new TumLogEntry { UserId = "frank", TimestampUtc = T0 }, High, 100));

        clock.Now = T0.AddHours(26);
        Assert.Empty(scorer.Top());                                                                                   // idle past the window: not listed

        Assert.NotNull(scorer.Observe(new TumLogEntry { UserId = "frank", TimestampUtc = T0.AddMinutes(1) }, High, 60));   // 100 + 60, as without the read
    }

    [Fact]
    public void A_Far_Future_Timestamp_Cannot_Expire_An_Identitys_History()
    {
        var scorer = new IdentityRiskScorer(new Clock(T0));
        Assert.Null(scorer.Observe(new TumLogEntry { UserId = "gina", TimestampUtc = T0 }, High, 100));
        Assert.Null(scorer.Observe(new TumLogEntry { UserId = "gina", TimestampUtc = T0.AddDays(30) }, High, 40));   // clamped to now + 5 min
        Assert.NotNull(scorer.Observe(new TumLogEntry { UserId = "gina", TimestampUtc = T0.AddMinutes(1) }, High, 40));   // 100 + 40 + 40
    }

    [Theory]
    [InlineData("svc-backup", "non-human")]
    [InlineData("app:payroll-sync", "non-human")]
    [InlineData("WEB01$", "non-human")]
    [InlineData("system:serviceaccount:prod:runner", "non-human")]
    [InlineData("ci@proj.iam.gserviceaccount.com", "non-human")]
    [InlineData("alice", "human")]
    [InlineData("samantha", "human")]
    public void Kind_Separates_Workload_Identities_From_People(string identity, string kind)
        => Assert.Equal(kind, IdentityRiskScorer.KindOf(identity));
}
