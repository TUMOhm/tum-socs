// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class SigmaCorrelationParserTests
    {
        private static readonly string[] ExpectedFullRules = ["base-auth-fail", "auth_fail_named"];
        private static readonly string[] ExpectedClientIpGroupBy = ["ClientIp"];
        private static readonly string[] ExpectedFlowRules = ["a", "b"];
        private static readonly string[] ExpectedJsonRules = ["x"];
        private static readonly string[] ExpectedUserIdGroupBy = ["UserId"];
        private static readonly string[] ExpectedQuotedHashValues = ["issue #42", "C#compiler", "plain"];
        private const string FullYaml = @"
title: Spraying
id: corr-001
name: spraying_by_ip
level: high
tags:
    - attack.t1110.003
correlation:
    type: value_count
    rules:
        - base-auth-fail   # referenced by id
        - auth_fail_named
    group-by:
        - ClientIp
    field: UserId
    timespan: 10m
    condition:
        gte: 5
        lt: 1000
    generate: true
";

        [Fact]
        public void Yaml_Block_Parses_Every_Field_And_Strips_Inline_Comments()
        {
            var rule = SigmaRuleParser.ParseYaml(FullYaml);

            Assert.Equal("spraying_by_ip", rule.Name);
            var c = Assert.IsType<SigmaCorrelation>(rule.Correlation);
            Assert.Equal(SigmaCorrelationType.ValueCount, c.Type);
            Assert.Equal(ExpectedFullRules, c.Rules);
            Assert.Equal(ExpectedClientIpGroupBy, c.GroupBy);
            Assert.Equal("UserId", c.Field);
            Assert.Equal(TimeSpan.FromMinutes(10), c.Timespan);
            Assert.Equal(5, c.Condition.Gte);
            Assert.Equal(1000, c.Condition.Lt);
            Assert.True(c.Generate);
            Assert.Null(SigmaCorrelationParser.Validate(c));
            Assert.Empty(rule.Selections);
        }

        [Fact]
        public void Inline_Flow_Forms_And_Defaults_Are_Supported()
        {
            var rule = SigmaRuleParser.ParseYaml(@"
title: Burst
id: corr-002
correlation:
    type: event_count
    rules: [a, 'b']
    group-by: ClientIp
    timespan: 30s
    condition: { gte: 3 }
");
            var c = rule.Correlation!;
            Assert.Equal(ExpectedFlowRules, c.Rules);
            Assert.Equal(ExpectedClientIpGroupBy, c.GroupBy);
            Assert.Equal(TimeSpan.FromSeconds(30), c.Timespan);
            Assert.Equal(3, c.Condition.Gte);
            Assert.False(c.Generate); // Sigma default
        }

        [Fact]
        public void Json_Correlation_Parses()
        {
            var rule = SigmaRuleParser.ParseJson(@"{
              ""title"": ""Burst"", ""id"": ""corr-json"",
              ""correlation"": { ""type"": ""event_count"", ""rules"": [""x""], ""group-by"": [""UserId""],
                                ""timespan"": ""1h"", ""condition"": { ""gt"": 9 }, ""generate"": true } }").Single();

            var c = rule.Correlation!;
            Assert.Equal(ExpectedJsonRules, c.Rules);
            Assert.Equal(ExpectedUserIdGroupBy, c.GroupBy);
            Assert.Equal(TimeSpan.FromHours(1), c.Timespan);
            Assert.Equal(9, c.Condition.Gt);
            Assert.True(c.Generate);
        }

        [Theory]
        [InlineData("bogus")]
        [InlineData("temporal_proximity")]
        public void Unsupported_Types_Are_Rejected_Explicitly(string type)
            => Assert.Throws<ArgumentException>(() => SigmaRuleParser.ParseYaml($"title: t\ncorrelation:\n  type: {type}\n"));

        [Theory]
        [InlineData("5")]
        [InlineData("5x")]
        [InlineData("0m")]
        [InlineData("-1h")]
        public void Invalid_Timespans_Are_Rejected(string value)
            => Assert.Throws<ArgumentException>(() => SigmaCorrelationParser.ParseTimespan(value));

        [Fact]
        public void Validation_Explains_Unusable_Correlations()
        {
            static string? Problem(Action<SigmaCorrelation> edit)
            {
                var c = new SigmaCorrelation
                {
                    Rules = { "r" },
                    Timespan = TimeSpan.FromMinutes(5),
                    Condition = new SigmaCorrelationCondition { Gte = 3 }
                };
                edit(c);
                return SigmaCorrelationParser.Validate(c);
            }

            Assert.Null(Problem(_ => { }));
            Assert.Contains("rules", Problem(c => c.Rules.Clear()));
            Assert.Contains("timespan", Problem(c => c.Timespan = TimeSpan.Zero));
            Assert.Contains("absence", Problem(c => c.Condition = new SigmaCorrelationCondition { Lt = 3 }));
            Assert.Contains("group-by", Problem(c => c.GroupBy.Add("NoSuchField")));
            Assert.Contains("field", Problem(c => c.Type = SigmaCorrelationType.ValueCount));
            Assert.Contains("NoSuchField", Problem(c => { c.Type = SigmaCorrelationType.ValueCount; c.Field = "NoSuchField"; }));
        }

        [Fact]
        public void Hash_Inside_Quotes_Or_Words_Is_Not_A_Comment()
        {
            var rule = SigmaRuleParser.ParseYaml(@"
title: Quoted hash
id: q-001
detection:
    selection:
        PayloadSanitized|contains:
            - 'issue #42'
            - C#compiler
            - plain # trailing comment
    condition: selection
");
            Assert.Equal(ExpectedQuotedHashValues, rule.Selections["selection"]["PayloadSanitized|contains"]);
        }
    }

    public class SigmaCorrelationEngineTests
    {
        private static readonly DateTimeOffset T0 = new(2026, 11, 29, 8, 0, 0, TimeSpan.Zero);
        private static readonly string[] ExpectedCorrelationMitreTechniques = ["T1110.001"];
        private static readonly int[] ExpectedBurstFiringPattern = [0, 0, 1, 0, 0, 1, 0];

        private static SigmaRule BaseRule(string id = "base-auth-fail", string? name = null) => new()
        {
            Id = id,
            Name = name,
            Title = "Auth failure",
            Selections =
            {
                ["selection"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["EventName"] = new() { "AUTH.FAILED" }
                }
            },
            Condition = "selection"
        };

        private static SigmaRule Correlation(
            string reference = "base-auth-fail",
            SigmaCorrelationType type = SigmaCorrelationType.EventCount,
            long gte = 3,
            bool generate = true,
            string? field = null,
            TimeSpan? timespan = null) => new()
        {
            Id = "corr",
            Title = "Burst",
            Level = SigmaRuleLevel.High,
            Tags = { "attack.t1110.001" },
            Correlation = new SigmaCorrelation
            {
                Type = type,
                Rules = { reference },
                GroupBy = { "ClientIp" },
                Field = field,
                Timespan = timespan ?? TimeSpan.FromMinutes(5),
                Condition = new SigmaCorrelationCondition { Gte = gte },
                Generate = generate
            }
        };

        private static TumLogEntry Fail(string ip, int secondsAfterStart, string user = "alice") => new()
        {
            LogId = Guid.NewGuid().ToString("N"),
            EventName = "AUTH.FAILED",
            ClientIp = ip,
            UserId = user,
            TimestampUtc = T0.AddSeconds(secondsAfterStart)
        };

        private static SigmaRuleEngine Engine(params SigmaRule[] rules)
        {
            var engine = new SigmaRuleEngine();
            engine.RegisterRules(rules);
            return engine;
        }

        private static List<SigmaMatchResult> Correlations(IReadOnlyList<SigmaMatchResult> matches)
            => matches.Where(m => m.IsCorrelation).ToList();

        [Fact]
        public void Event_Count_Fires_On_The_Threshold_Event_Per_Group_And_Comes_First()
        {
            var engine = Engine(BaseRule(), Correlation());

            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 0))));
            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.2", 1))));   // other group
            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 2))));

            var third = Fail("10.0.0.1", 3);
            var matches = engine.Evaluate(third);

            var correlation = matches[0];
            Assert.True(correlation.IsCorrelation);
            Assert.Equal("corr", correlation.RuleId);
            Assert.Equal("ClientIp=10.0.0.1", correlation.GroupKey);
            Assert.Equal(3, correlation.CorrelatedValue);
            Assert.Equal(third.LogId, correlation.LogId);
            Assert.Equal(ExpectedCorrelationMitreTechniques, correlation.MitreTechniques);
            Assert.Contains(matches, m => m.RuleId == "base-auth-fail"); // generate: true keeps the base match
        }

        [Fact]
        public void Events_Outside_The_Timespan_Do_Not_Count()
        {
            var engine = Engine(BaseRule(), Correlation(timespan: TimeSpan.FromMinutes(1)));

            engine.Evaluate(Fail("10.0.0.1", 0));
            engine.Evaluate(Fail("10.0.0.1", 30));
            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 120)))); // first two expired

            engine.Evaluate(Fail("10.0.0.1", 150));
            Assert.Single(Correlations(engine.Evaluate(Fail("10.0.0.1", 170))));
        }

        [Fact]
        public void Window_Restarts_After_Firing_So_A_Burst_Alerts_Once_Per_Threshold()
        {
            var engine = Engine(BaseRule(), Correlation());

            var fired = Enumerable.Range(0, 7)
                .Select(i => Correlations(engine.Evaluate(Fail("10.0.0.1", i))).Count)
                .ToList();

            Assert.Equal(ExpectedBurstFiringPattern, fired);
        }

        [Fact]
        public void Value_Count_Counts_Distinct_Values_Not_Events()
        {
            var engine = Engine(BaseRule(), Correlation(type: SigmaCorrelationType.ValueCount, field: "UserId"));

            for (int i = 0; i < 5; i++)
            {
                Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", i, user: "alice"))));
            }

            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 6, user: "bob"))));
            var spray = Correlations(engine.Evaluate(Fail("10.0.0.1", 7, user: "carol")));
            Assert.Equal(3, Assert.Single(spray).CorrelatedValue);
        }

        [Fact]
        public void Generate_False_Hides_Base_Matches_But_Still_Correlates()
        {
            var engine = Engine(BaseRule(), Correlation(generate: false));

            Assert.Empty(engine.Evaluate(Fail("10.0.0.1", 0)));
            Assert.Empty(engine.Evaluate(Fail("10.0.0.1", 1)));
            var third = engine.Evaluate(Fail("10.0.0.1", 2));

            var only = Assert.Single(third);
            Assert.True(only.IsCorrelation);
        }

        [Fact]
        public void Rules_Can_Be_Referenced_By_Name()
        {
            var engine = Engine(BaseRule(id: "uuid-123", name: "auth_fail"), Correlation(reference: "auth_fail", gte: 2));

            engine.Evaluate(Fail("10.0.0.1", 0));
            Assert.Single(Correlations(engine.Evaluate(Fail("10.0.0.1", 1))));
        }

        [Fact]
        public void Correlation_Rules_Are_Listed_Toggled_And_Removed_Like_Other_Rules()
        {
            var engine = Engine(BaseRule(), Correlation(gte: 1));

            Assert.Equal(2, engine.ActiveRuleCount);
            Assert.Contains(engine.GetRules(), r => r.Id == "corr" && r.Correlation != null);

            Assert.True(engine.SetRuleEnabled("corr", false));
            Assert.Equal(1, engine.ActiveRuleCount);
            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 0))));

            Assert.True(engine.SetRuleEnabled("corr", true));
            Assert.Single(Correlations(engine.Evaluate(Fail("10.0.0.1", 1))));

            Assert.True(engine.RemoveRule("corr"));
            Assert.DoesNotContain(engine.GetRules(), r => r.Id == "corr");
            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 2))));
        }

        [Fact]
        public void Invalid_Correlation_Is_Not_Registered()
        {
            var bad = Correlation();
            bad.Correlation!.Condition = new SigmaCorrelationCondition { Lte = 3 }; // no lower bound

            var engine = Engine(BaseRule(), bad);

            Assert.DoesNotContain(engine.GetRules(), r => r.Id == "corr");
            Assert.Equal(1, engine.ActiveRuleCount);
        }

        [Fact]
        public void Events_That_Match_No_Referenced_Rule_Are_Ignored()
        {
            var engine = Engine(BaseRule(), Correlation(gte: 1));
            var unrelated = new TumLogEntry { EventName = "AUTH.LOGIN", ClientIp = "10.0.0.1", TimestampUtc = T0 };

            Assert.Empty(engine.Evaluate(unrelated));
        }

        [Theory]
        [InlineData("yaml_block")]
        [InlineData("yaml_inline")]
        [InlineData("json")]
        public void ValueCount_Accepts_SigmaV2_Condition_Field_Syntaxes(string format)
        {
            string corrDoc = format switch
            {
                "yaml_block" => """
                    title: Spray via condition block
                    id: corr-vc-block
                    correlation:
                        type: value_count
                        rules:
                            - base-rule
                        group-by:
                            - ClientIp
                        timespan: 5m
                        condition:
                            field: UserId
                            gte: 3
                    """,
                "yaml_inline" => """
                    title: Spray via inline condition
                    id: corr-vc-inline
                    correlation:
                        type: value_count
                        rules:
                            - base-rule
                        group-by:
                            - ClientIp
                        timespan: 5m
                        condition: { field: UserId, gte: 3 }
                    """,
                _ => """
                    {
                      "title": "Spray via JSON condition",
                      "id": "corr-vc-json",
                      "correlation": {
                        "type": "value_count",
                        "rules": ["base-rule"],
                        "group-by": ["ClientIp"],
                        "timespan": "5m",
                        "condition": { "field": "UserId", "gte": 3 }
                      }
                    }
                    """
            };

            string baseYaml = """
                title: Base Auth Failure
                id: 11111111-1111-1111-1111-111111111111
                name: base-rule
                detection:
                    selection:
                        EventName: AUTH.LOGIN_FAILED
                    condition: selection
                """;

            var engine = new SigmaRuleEngine();
            engine.RegisterRule(SigmaRuleParser.ParseYaml(baseYaml));
            SigmaRule corrRule = format == "json"
                ? SigmaRuleParser.ParseJson(corrDoc).Single()
                : SigmaRuleParser.ParseYaml(corrDoc);
            engine.RegisterRule(corrRule);

            Assert.Empty(engine.Evaluate(new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.0.0.5", UserId = "alice", TimestampUtc = T0 }));
            Assert.Empty(engine.Evaluate(new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.0.0.5", UserId = "bob", TimestampUtc = T0.AddSeconds(10) }));
            var hits = engine.Evaluate(new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.0.0.5", UserId = "carol", TimestampUtc = T0.AddSeconds(20) });

            Assert.Contains(hits, h => h.RuleId.StartsWith("corr-vc-", StringComparison.Ordinal));
        }

        [Fact]
        public void Canonical_Suppression_Suppresses_Referenced_Rule_Using_Alias_Or_Id()
        {
            string baseYaml = """
                title: Aliased Auth Rule
                id: uuid-123
                name: auth_fail
                detection:
                    selection:
                        EventName: AUTH.LOGIN_FAILED
                    condition: selection
                """;
            string corr1 = """
                title: Suppressing Correlation
                id: corr-suppress
                correlation:
                    type: event_count
                    rules:
                        - auth_fail
                    group-by:
                        - ClientIp
                    timespan: 5m
                    condition:
                        gte: 2
                    generate: false
                """;
            string corr2 = """
                title: Generating Id Correlation
                id: corr-keep
                correlation:
                    type: event_count
                    rules:
                        - uuid-123
                    group-by:
                        - ClientIp
                    timespan: 5m
                    condition:
                        gte: 2
                    generate: true
                """;

            var engine = new SigmaRuleEngine();
            engine.RegisterRule(SigmaRuleParser.ParseYaml(baseYaml));
            engine.RegisterRule(SigmaRuleParser.ParseYaml(corr1));

            var e1 = new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.1.1.1", TimestampUtc = T0 };
            var e2 = new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.1.1.1", TimestampUtc = T0.AddSeconds(5) };

            // Suppressed by alias even though base match emits Id "uuid-123".
            Assert.Empty(engine.Evaluate(e1));
            var hits = engine.Evaluate(e2);
            var hit = Assert.Single(hits);
            Assert.Equal("corr-suppress", hit.RuleId);

            // Adding a generate:true rule via canonical Id un-suppresses the alias consistently.
            engine.RegisterRule(SigmaRuleParser.ParseYaml(corr2));
            var e3 = new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.1.1.1", TimestampUtc = T0.AddSeconds(10) };
            var afterUnsuppress = engine.Evaluate(e3);
            Assert.Contains(afterUnsuppress, h => h.RuleId == "uuid-123");
        }

        [Fact]
        public void Extreme_Timespan_In_Parser_Throws_ArgumentException_Instead_Of_Overflow()
        {
            string yaml = """
                title: Overflow Timespan
                id: corr-overflow
                correlation:
                    type: event_count
                    rules:
                        - base
                    timespan: 100000000d
                    condition:
                        gte: 1
                """;

            Assert.Throws<ArgumentException>(() => SigmaRuleParser.ParseYaml(yaml));
        }

        [Fact]
        public void MinValue_Timestamps_And_GroupKey_Delimiters_Do_Not_Overflow_Or_Collide()
        {
            string baseYaml = """
                title: Base MinValue Rule
                id: base-min
                detection:
                    selection:
                        EventName: AUTH.LOGIN_FAILED
                    condition: selection
                """;
            string corrYaml = """
                title: GroupKey Isolation Correlation
                id: corr-groupkey
                correlation:
                    type: event_count
                    rules:
                        - base-min
                    group-by:
                        - ClientIp
                        - UserId
                    timespan: 5m
                    condition:
                        gte: 2
                    generate: false
                """;

            var engine = new SigmaRuleEngine();
            engine.RegisterRule(SigmaRuleParser.ParseYaml(baseYaml));
            engine.RegisterRule(SigmaRuleParser.ParseYaml(corrYaml));

            // Boundary DateTimeOffset.MinValue must not throw ArgumentOutOfRangeException when subtracting window.
            var minHits = engine.Evaluate(new TumLogEntry
            {
                EventName = "AUTH.LOGIN_FAILED",
                ClientIp = "a\u001fb",
                UserId = "c",
                TimestampUtc = DateTimeOffset.MinValue
            });
            Assert.Empty(minHits);

            // Different tuple split around ASCII US / pipe must remain isolated.
            var secondBucketHits = engine.Evaluate(new TumLogEntry
            {
                EventName = "AUTH.LOGIN_FAILED",
                ClientIp = "a",
                UserId = "b\u001fc",
                TimestampUtc = DateTimeOffset.MinValue.AddSeconds(1)
            });
            Assert.Empty(secondBucketHits);
        }

        [Fact]
        public void OutOfOrder_Within_Window_Counts_While_Stale_Late_Events_Are_Dropped()
        {
            var engine = Engine(BaseRule(), Correlation(gte: 3, generate: false, timespan: TimeSpan.FromMinutes(1)));

            Assert.Empty(engine.Evaluate(Fail("10.0.0.9", 120)));
            // Stale out-of-order event strictly before [T0+60s, T0+120s] must be dropped.
            Assert.Empty(engine.Evaluate(Fail("10.0.0.9", 10)));
            Assert.Empty(engine.Evaluate(Fail("10.0.0.9", 100)));
            // Still only 2 in-window events so far -> adding a third fires!
            var hits = engine.Evaluate(Fail("10.0.0.9", 110));
            Assert.Single(hits);
        }

        [Fact]
        public void Repeated_Single_Value_Flood_Does_Not_Trigger_ValueCount_And_Handles_Eviction()
        {
            string baseYaml = """
                title: Base Spray Rule
                id: base-spray
                detection:
                    selection:
                        EventName: AUTH.LOGIN_FAILED
                    condition: selection
                """;
            string corrYaml = """
                title: Distinct User Spray
                id: corr-spray
                correlation:
                    type: value_count
                    rules:
                        - base-spray
                    group-by:
                        - ClientIp
                    timespan: 1m
                    condition:
                        field: UserId
                        gte: 3
                    generate: false
                """;

            var engine = new SigmaRuleEngine();
            engine.RegisterRule(SigmaRuleParser.ParseYaml(baseYaml));
            engine.RegisterRule(SigmaRuleParser.ParseYaml(corrYaml));

            for (int i = 0; i < 10; i++)
            {
                Assert.Empty(engine.Evaluate(new TumLogEntry
                {
                    EventName = "AUTH.LOGIN_FAILED",
                    ClientIp = "10.2.2.2",
                    UserId = "same-user",
                    TimestampUtc = T0.AddSeconds(i)
                }));
            }

            Assert.Empty(engine.Evaluate(new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.2.2.2", UserId = "user-2", TimestampUtc = T0.AddSeconds(20) }));
            var hits = engine.Evaluate(new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.2.2.2", UserId = "user-3", TimestampUtc = T0.AddSeconds(25) });
            Assert.Single(hits);

            // Use a fresh group to test distinct-value expiry before a threshold match resets state.
            Assert.Empty(engine.Evaluate(new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.3.3.3", UserId = "user-1", TimestampUtc = T0.AddSeconds(9) }));
            Assert.Empty(engine.Evaluate(new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.3.3.3", UserId = "user-2", TimestampUtc = T0.AddSeconds(20) }));
            // At 72s, user-1 (9s) expired (< 12s), leaving user-2 + user-3 (count = 2 < 3).
            Assert.Empty(engine.Evaluate(new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.3.3.3", UserId = "user-3", TimestampUtc = T0.AddSeconds(72) }));
            // At 73s, user-2 (20s >= 13s), user-3 (72s), and user-4 (73s) are all live (count = 3 -> fires).
            var expiryHits = engine.Evaluate(new TumLogEntry { EventName = "AUTH.LOGIN_FAILED", ClientIp = "10.3.3.3", UserId = "user-4", TimestampUtc = T0.AddSeconds(73) });
            Assert.Single(expiryHits);
        }

        [Fact]
        public void Parser_And_Validation_Enforce_Type_Nested_Keys_Bounds_Flow_And_Escapes()
        {
            // Missing type in YAML and JSON must fail explicitly.
            Assert.Throws<ArgumentException>(() => SigmaRuleParser.ParseYaml("""
                title: Missing Type
                id: missing-type
                correlation:
                    rules: [a]
                    timespan: 1m
                    condition: { gte: 2 }
                """));
            Assert.Throws<ArgumentException>(() => SigmaRuleParser.ParseJson("""
                { "title": "Missing Type", "correlation": { "rules": ["a"], "timespan": "1m", "condition": { "gte": 2 } } }
                """));

            // Nested unknown mapping (x-metadata.generate: true) must NOT overwrite top-level correlation.generate.
            var nested = SigmaRuleParser.ParseYaml("""
                title: Nested Meta Ignored
                id: nested-meta
                correlation:
                    type: event_count
                    rules: [a]
                    x-metadata:
                        generate: true
                    timespan: 1m
                    condition: { gte: 2 }
                """);
            Assert.False(nested.Correlation!.Generate);

            // Inline correlation flow mapping on 'correlation:' line parses completely.
            var inline = SigmaRuleParser.ParseYaml("""
                title: Flow Correlation
                id: flow-corr
                correlation: { type: event_count, rules: [a], group-by: [ClientIp], timespan: 5m, condition: { gte: 3 } }
                """);
            Assert.NotNull(inline.Correlation);
            Assert.Equal(3, inline.Correlation!.Condition.Gte);

            // Escaped quote inside double-quoted scalar keeps '#' content.
            var escaped = SigmaRuleParser.ParseYaml("""
                title: Escaped Quote
                id: esc-quote
                detection:
                    selection:
                        PayloadSanitized|contains:
                            - "say \" #42"
                    condition: selection
                """);
            Assert.Contains("say \\\" #42", escaped.Selections["selection"]["PayloadSanitized|contains"]);

            // Unsatisfiable range & exceeding MaxRetainedEventsPerGroup rejected cleanly.
            var emptyRange = new SigmaCorrelation
            {
                Rules = { "r" },
                Timespan = TimeSpan.FromMinutes(1),
                Condition = new SigmaCorrelationCondition { Gte = 5, Lt = 5 }
            };
            Assert.NotNull(SigmaCorrelationParser.Validate(emptyRange));

            var aboveCap = new SigmaCorrelation
            {
                Rules = { "r" },
                Timespan = TimeSpan.FromMinutes(1),
                Condition = new SigmaCorrelationCondition { Gte = 100_001 }
            };
            Assert.NotNull(SigmaCorrelationParser.Validate(aboveCap));
        }

        [Fact]
        public void NegativeOffset_MinDate_And_DuplicateNameCollision_Work_Safely()
        {
            string ruleA = """
                title: Rule A
                id: rule-a
                name: auth-a
                detection:
                    selection:
                        EventName: AUTH.A
                    condition: selection
                """;
            string ruleB = """
                title: Rule B Collision
                id: rule-b
                name: rule-a
                detection:
                    selection:
                        EventName: AUTH.B
                    condition: selection
                """;
            string corrA = """
                title: Suppress Rule A Only
                id: corr-only-a
                correlation:
                    type: event_count
                    rules:
                        - auth-a
                    timespan: 5m
                    condition:
                        gte: 2
                    generate: false
                """;

            var engine = new SigmaRuleEngine();
            engine.RegisterRule(SigmaRuleParser.ParseYaml(ruleA));
            engine.RegisterRule(SigmaRuleParser.ParseYaml(ruleB));
            engine.RegisterRule(SigmaRuleParser.ParseYaml(corrA));

            // Negative-offset 0001-01-01T00:00:00-01:00 converts safely to UTC without ArgumentOutOfRangeException.
            var earlyHits = engine.Evaluate(new TumLogEntry
            {
                EventName = "AUTH.B",
                TimestampUtc = new DateTimeOffset(1, 1, 1, 0, 0, 0, TimeSpan.FromHours(-1))
            });
            // Rule B has Name="rule-a" == Rule A's Id, but suppressing Rule A must NOT suppress Rule B!
            Assert.Single(earlyHits, h => h.RuleId == "rule-b");
        }

        private static SigmaRule Detection(string id, string? name, string eventName) => new()
        {
            Id = id,
            Name = name,
            Title = id,
            Selections =
            {
                ["selection"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["EventName"] = new() { eventName }
                }
            },
            Condition = "selection"
        };

        private static TumLogEntry Event(string eventName, int secondsAfterStart) => new()
        {
            LogId = Guid.NewGuid().ToString("N"),
            EventName = eventName,
            ClientIp = "10.0.0.9",
            TimestampUtc = T0.AddSeconds(secondsAfterStart)
        };

        [Fact]
        public void A_Name_Equal_To_Another_Rules_Id_Never_Resolves_To_The_Wrong_Rule()
        {
            // rule-b registers after rule-a with name "rule-a": the id must still win, in both directions.
            var engine = Engine(
                Detection("rule-a", "auth-a", "AUTH.A"),
                Detection("rule-b", "rule-a", "AUTH.B"),
                Correlation(reference: "rule-a", gte: 2, generate: false));

            // rule-b events must not feed a correlation that references rule-a by id...
            Assert.Empty(Correlations(engine.Evaluate(Event("AUTH.B", 0))));
            var second = engine.Evaluate(Event("AUTH.B", 1));
            Assert.Empty(Correlations(second));
            // ...and rule-b is not suppressed by it.
            Assert.Contains(second, m => m.RuleId == "rule-b");

            // rule-a is the one referenced: suppressed, and its events correlate.
            Assert.DoesNotContain(engine.Evaluate(Event("AUTH.A", 2)), m => m.RuleId == "rule-a");
            Assert.Single(Correlations(engine.Evaluate(Event("AUTH.A", 3))));
        }

        [Fact]
        public void A_Name_Shared_By_Two_Rules_Is_Ambiguous_And_Resolves_To_Neither()
        {
            var engine = Engine(
                Detection("rule-x", "dup", "AUTH.X"),
                Detection("rule-y", "dup", "AUTH.Y"),
                Correlation(reference: "dup", gte: 1, generate: false));

            var x = engine.Evaluate(Event("AUTH.X", 0));
            var y = engine.Evaluate(Event("AUTH.Y", 1));

            Assert.Empty(Correlations(x));
            Assert.Empty(Correlations(y));
            Assert.Contains(x, m => m.RuleId == "rule-x"); // neither is suppressed
            Assert.Contains(y, m => m.RuleId == "rule-y");
        }

        [Fact]
        public void Log_Text_Sanitizer_Removes_Line_Breaks_And_Control_Characters()
        {
            Assert.Equal("ab cd", SigmaLogText.Sanitize("a\r\nb\u0000 c\td"));
            Assert.Equal(string.Empty, SigmaLogText.Sanitize(null));
        }
    }

    public class SigmaCorrelationLoaderTests : IDisposable
    {
        private static readonly string[] ExpectedCustomRules = ["some-base-rule"];
        private static readonly string[] ExpectedCustomGroupBy = ["ClientIp", "Environment"];
        private readonly string _root = Path.Combine(Path.GetTempPath(), "sigma_corr_" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            if (Directory.Exists(_root))
            {
                try { Directory.Delete(_root, true); } catch { }
            }
            GC.SuppressFinalize(this);
        }

        private (SigmaRuleEngine Engine, SigmaRuleLoaderService Loader) Create()
        {
            string rules = Path.Combine(_root, "rules");
            Directory.CreateDirectory(rules);
            var options = Options.Create(new SiemServerOptions { StorageDirectory = Path.Combine(_root, "storage"), RulesDirectory = rules });
            var engine = new SigmaRuleEngine();
            return (engine, new SigmaRuleLoaderService(engine, options, NullLogger<SigmaRuleLoaderService>.Instance));
        }

        private const string CustomCorrelation = @"
title: Custom Burst
id: custom-corr-001
name: custom_burst
level: high
correlation:
    type: value_count
    rules:
        - some-base-rule
    group-by:
        - ClientIp
        - Environment
    field: UserId
    timespan: 90m
    condition:
        gte: 4
        lte: 50
    generate: true
";

        [Fact]
        public void Custom_Correlation_Rule_Is_Accepted_Persisted_And_Survives_Restart()
        {
            var (engine, loader) = Create();
            var created = loader.RegisterFromYaml(CustomCorrelation);
            Assert.NotNull(created.Correlation);
            Assert.Contains(engine.GetRules(), r => r.Id == "custom-corr-001");

            // Fresh engine + loader reads the persisted custom rule back.
            var (engine2, loader2) = Create();
            loader2.LoadAllRules();
            var reloaded = engine2.GetRules().Single(r => r.Id == "custom-corr-001");

            Assert.Equal("custom_burst", reloaded.Name);
            var c = reloaded.Correlation!;
            Assert.Equal(SigmaCorrelationType.ValueCount, c.Type);
            Assert.Equal(ExpectedCustomRules, c.Rules);
            Assert.Equal(ExpectedCustomGroupBy, c.GroupBy);
            Assert.Equal("UserId", c.Field);
            Assert.Equal(TimeSpan.FromMinutes(90), c.Timespan);
            Assert.Equal(4, c.Condition.Gte);
            Assert.Equal(50, c.Condition.Lte);
            Assert.True(c.Generate);
        }

        [Fact]
        public void Invalid_Custom_Correlation_Is_Rejected_With_The_Reason()
        {
            var (_, loader) = Create();
            string invalid = CustomCorrelation.Replace("        gte: 4\n", string.Empty).Replace("        gte: 4\r\n", string.Empty);

            var ex = Assert.Throws<InvalidOperationException>(() => loader.RegisterFromYaml(invalid));
            Assert.Contains("absence", ex.Message);
        }

        [Fact]
        public void Custom_ValueCount_Correlation_Persists_And_Reloads_Condition_Field()
        {
            var (_, loader) = Create();
            string customYaml = """
                title: Custom ValueCount Rule
                id: custom-vc-roundtrip
                correlation:
                    type: value_count
                    rules:
                        - f6a7b8c9-d0e1-2345-fabc-456789012345
                    group-by:
                        - ClientIp
                    timespan: 5m
                    condition:
                        field: UserId
                        gte: 3
                """;

            loader.RegisterFromYaml(customYaml);

            var (engine2, loader2) = Create();
            loader2.LoadAllRules();

            var reloaded = Assert.Single(engine2.GetRules(), r => r.Id == "custom-vc-roundtrip");
            Assert.NotNull(reloaded.Correlation);
            Assert.Equal("UserId", reloaded.Correlation!.Field);
            Assert.Equal(3, reloaded.Correlation.Condition.Gte);
        }
    }
}
