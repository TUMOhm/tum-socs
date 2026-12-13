// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Linq.Expressions;
using System.Reflection;
using System.Threading;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Native Sigma Rule Engine compiling open SigmaHQ rules into in-memory Expression Trees.
    /// Evaluates incoming log streams with zero reflection during runtime for ultra-low latency.
    /// </summary>
    public class SigmaRuleEngine : ISigmaRuleEngine
    {
        private class CompiledSigmaRule
        {
            public SigmaRule Rule { get; set; } = null!;
            public Func<TumLogEntry, bool> Evaluator { get; set; } = null!;
            public ulong RequiredFieldsMask { get; set; }
            public int EstimatedCost { get; set; }
            public SigmaPreFilterFormula PrefilterFormula { get; set; }
            public bool Enabled { get; set; } = true;
        }

        private readonly record struct CompiledExprNode(
            Expression Expr,
            int Cost,
            ulong RequiredMask,
            SigmaPreFilterFormula PrefilterFormula);

        private sealed class EngineSnapshot
        {
            private static readonly Lazy<SigmaKeywordPrefilter> EmptyPrefilter = new(() => SigmaKeywordPrefilter.Empty);

            // Built on first use from this snapshot's own rules array, so it can never describe a different catalog than
            // the one it is published with. Reused when a republish leaves the compiled rules unchanged.
            private readonly Lazy<SigmaKeywordPrefilter> _prefilter;

            public static readonly EngineSnapshot Empty = new(
                Array.Empty<CompiledSigmaRule>(),
                SigmaLogsourceIndex<CompiledSigmaRule>.Empty,
                SigmaLogsourceRoutingConfig.Empty,
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
                SigmaCorrelationEngine.CorrelationSnapshot.Empty,
                SigmaEngineRuntimeMode.Default,
                prefilterEnabled: true,
                previous: null);

            public EngineSnapshot(
                CompiledSigmaRule[] rules,
                SigmaLogsourceIndex<CompiledSigmaRule> logsourceIndex,
                SigmaLogsourceRoutingConfig routing,
                Dictionary<string, string> aliasMap,
                SigmaCorrelationEngine.CorrelationSnapshot correlations,
                SigmaEngineRuntimeMode runtimeMode,
                bool prefilterEnabled,
                EngineSnapshot? previous)
            {
                Rules = rules;
                LogsourceIndex = logsourceIndex;
                Routing = routing;
                AliasMap = aliasMap;
                Correlations = correlations;
                RuntimeMode = runtimeMode;
                PrefilterEnabled = prefilterEnabled;
                if (!prefilterEnabled || rules.Length == 0)
                {
                    _prefilter = EmptyPrefilter;
                }
                else if (previous is { PrefilterEnabled: true } && SameCompiledRules(previous.Rules, rules))
                {
                    _prefilter = previous._prefilter;
                }
                else
                {
                    _prefilter = new Lazy<SigmaKeywordPrefilter>(
                        () => SigmaKeywordPrefilter.Build(rules, static r => r.PrefilterFormula),
                        LazyThreadSafetyMode.ExecutionAndPublication);
                }
            }

            public CompiledSigmaRule[] Rules { get; }
            public SigmaLogsourceIndex<CompiledSigmaRule> LogsourceIndex { get; }
            public SigmaLogsourceRoutingConfig Routing { get; }
            public Dictionary<string, string> AliasMap { get; }
            public SigmaCorrelationEngine.CorrelationSnapshot Correlations { get; }
            public SigmaEngineRuntimeMode RuntimeMode { get; }
            public bool PrefilterEnabled { get; }
            public SigmaKeywordPrefilter Prefilter => _prefilter.Value;

            // Publishing copies the compiled-rule wrappers, so identity is the compiled evaluator (one per compile).
            private static bool SameCompiledRules(CompiledSigmaRule[] a, CompiledSigmaRule[] b)
            {
                if (ReferenceEquals(a, b))
                {
                    return true;
                }

                if (a.Length != b.Length)
                {
                    return false;
                }

                for (int i = 0; i < a.Length; i++)
                {
                    if (!ReferenceEquals(a[i].Evaluator, b[i].Evaluator) || !ReferenceEquals(a[i].Rule, b[i].Rule))
                    {
                        return false;
                    }
                }

                return true;
            }
        }

        private readonly List<CompiledSigmaRule> _rules = new();
        private volatile EngineSnapshot _snapshot = EngineSnapshot.Empty;
        private readonly object _lock = new();

        // Ids a registered correlation took over from a detection of the same id. A detection named like one of these
        // must not take over references to it. A correlation that displaced nothing reserves nothing.
        private HashSet<string> _displacedIds = new(StringComparer.OrdinalIgnoreCase);

        // Live evaluations hold the read side; a correlation replay holds the write side, so no live event can land
        // in the windows half-way through a replay (its match would be lost or the replay would swallow it).
        private readonly ReaderWriterLockSlim _replayGate = new(LockRecursionPolicy.SupportsRecursion);
        // Ids the last correlation replay fed into the windows, kept briefly. Ingestion seals an event before it evaluates
        // it, so the replay can read an event that is still on its way to a live Evaluate: counting it there too would
        // put one event in a window twice. Replaced (or dropped) by every replay; set before the replay gate is released.
        // Correlation matches the replay produced for those ids are kept with them, so the live Evaluate that follows
        // can hand them to its caller once (instead of the event being observed a second time to get them).
        private sealed record ReplayHandover(
            HashSet<string> LogIds,
            System.Collections.Concurrent.ConcurrentDictionary<string, List<SigmaMatchResult>> Matches,
            long ExpiresAtTimestamp);
        // Correlation matches the event just evaluated by a replay produced; only touched while the replay holds the gate.
        private List<SigmaMatchResult>? _replayLastCorrelated;
        private bool _replayCapturing;
        private volatile ReplayHandover? _replayHandover;
        private static readonly TimeSpan ReplayHandoverWindow = TimeSpan.FromSeconds(30);
        private const int MaxReplayHandoverIds = 250_000;
        // Total correlation matches kept for the hand-over (the id cap alone does not bound them: one event can complete
        // several correlations). Matches beyond it are dropped; their ids still count as replayed.
        private const int MaxReplayHandoverMatches = 10_000;

        private readonly ILogger<SigmaRuleEngine> _logger;
        private readonly SigmaEngineOptions _options;
        private readonly SigmaLogsourceRoutingLimits _routingLimits;
        private readonly SigmaCorrelationEngine _correlations = new();

        private static readonly MethodInfo AttributeGetMethod = typeof(TumLogAttributes).GetMethod(nameof(TumLogAttributes.Get))!;

        private static readonly MethodInfo StringContainsMethod = typeof(string).GetMethod(
            nameof(string.Contains),
            new[] { typeof(string), typeof(StringComparison) })!;

        private static readonly MethodInfo StringStartsWithMethod = typeof(string).GetMethod(
            nameof(string.StartsWith),
            new[] { typeof(string), typeof(StringComparison) })!;

        private static readonly MethodInfo StringEndsWithMethod = typeof(string).GetMethod(
            nameof(string.EndsWith),
            new[] { typeof(string), typeof(StringComparison) })!;

        private static readonly MethodInfo StringEqualsMethod = typeof(string).GetMethod(
            nameof(string.Equals),
            new[] { typeof(string), typeof(StringComparison) })!;

        /// <inheritdoc />
        public int ActiveRuleCount
        {
            get
            {
                lock (_lock)
                {
                    return _rules.Count(r => r.Rule.Enabled) + _correlations.Rules.Count(r => r.Enabled);
                }
            }
        }

        /// <inheritdoc />
        public IReadOnlyList<SigmaRule> GetRules()
        {
            lock (_lock)
            {
                return _rules.Select(r => r.Rule).Concat(_correlations.Rules).ToList().AsReadOnly();
            }
        }

        /// <inheritdoc />
        public bool RemoveRule(string ruleId)
        {
            if (string.IsNullOrWhiteSpace(ruleId))
            {
                return false;
            }

            string trimmedId = ruleId.Trim();
            lock (_lock)
            {
                int removed = _rules.RemoveAll(r =>
                    string.Equals(r.Rule.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
                var aliasMap = BuildAliasMapUnderLock(excludeCorrelationId: trimmedId);
                if (_correlations.Remove(trimmedId, aliasMap, out var corrSnapshot))
                {
                    removed++;
                    _displacedIds.Remove(trimmedId);
                }

                if (removed > 0)
                {
                    PublishSnapshotUnderLock(aliasMap, corrSnapshot);
                    _logger.LogInformation("Removed Sigma rule '{RuleId}' (remaining active: {Count})", SanitizeForLog(trimmedId), _rules.Count(r => r.Rule.Enabled));
                    return true;
                }

                return false;
            }
        }

        /// <inheritdoc />
        public bool SetRuleEnabled(string ruleId, bool enabled)
        {
            if (string.IsNullOrWhiteSpace(ruleId))
            {
                return false;
            }

            string trimmedId = ruleId.Trim();
            lock (_lock)
            {
                var aliasMap = _snapshot.AliasMap;
                var correlation = _correlations.Rules.FirstOrDefault(r =>
                    string.Equals(r.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
                if (correlation != null)
                {
                    correlation.Enabled = enabled;
                    var corrSnapshot = _correlations.RefreshSuppression(aliasMap);
                    _snapshot = NewSnapshot(_snapshot.Rules, _snapshot.LogsourceIndex, _snapshot.Routing, aliasMap, corrSnapshot, _snapshot.RuntimeMode);
                    _logger.LogInformation("Set Sigma correlation rule '{RuleId}' enabled={Enabled}", SanitizeForLog(trimmedId), enabled);
                    return true;
                }

                var target = _rules.FirstOrDefault(r =>
                    string.Equals(r.Rule.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
                if (target == null)
                {
                    return false;
                }

                target.Rule.Enabled = enabled;
                target.Enabled = enabled;
                // Temporal suppression depends on every input being enabled, so refresh it with the toggle.
                PublishSnapshotUnderLock(aliasMap, _correlations.RefreshSuppression(aliasMap));
                _logger.LogInformation(
                    "Set Sigma rule '{RuleId}' enabled={Enabled} (active: {ActiveCount}/{TotalCount})",
                    SanitizeForLog(trimmedId),
                    enabled,
                    _rules.Count(r => r.Rule.Enabled),
                    _rules.Count);
                return true;
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SigmaRuleEngine"/> class with default Hybrid options.
        /// </summary>
        /// <param name="logger">Optional logger instance.</param>
        public SigmaRuleEngine(ILogger<SigmaRuleEngine>? logger = null)
            : this(new SigmaEngineOptions(), logger)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SigmaRuleEngine"/> class with explicit engine options.
        /// Validates boot-time hard caps and initial logsource routing defaults fail-closed.
        /// </summary>
        public SigmaRuleEngine(SigmaEngineOptions options, ILogger<SigmaRuleEngine>? logger = null)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
            _logger = logger ?? NullLogger<SigmaRuleEngine>.Instance;
            _routingLimits = SigmaLogsourceRoutingLimits.FromOptions(_options);
            _correlations.EnabledBaseRuleLookupFactory = BuildEnabledBaseRuleLookupUnderLock;
            var initialRuntimeMode = SigmaEngineRuntimeMode.FromOptions(_options);
            var initialRouting = SigmaLogsourceRoutingConfig.Create(
                _options.LogsourceAliases,
                _options.GlobalBucketProducts,
                _routingLimits);
            var initialIndex = SigmaLogsourceIndex<CompiledSigmaRule>.Build(
                Array.Empty<CompiledSigmaRule>(),
                r => r.Rule.LogSource,
                initialRouting);
            _snapshot = NewSnapshot(
                Array.Empty<CompiledSigmaRule>(),
                initialIndex,
                initialRouting,
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
                SigmaCorrelationEngine.CorrelationSnapshot.Empty,
                initialRuntimeMode);
        }

        // Every published snapshot goes through here so the keyword pre-filter is derived from the very rules array it
        // is published with (ReplaceRules, incremental register/remove/enable, RestoreCatalogState, routing and mode updates).
        private EngineSnapshot NewSnapshot(
            CompiledSigmaRule[] rules,
            SigmaLogsourceIndex<CompiledSigmaRule> logsourceIndex,
            SigmaLogsourceRoutingConfig routing,
            Dictionary<string, string> aliasMap,
            SigmaCorrelationEngine.CorrelationSnapshot correlations,
            SigmaEngineRuntimeMode runtimeMode,
            EngineSnapshot? previous = null)
            => new(rules, logsourceIndex, routing, aliasMap, correlations, runtimeMode, _options.EnableKeywordPrefilter, previous ?? _snapshot);

        /// <summary>Active engine options.</summary>
        public SigmaEngineOptions Options => _options;

        /// <summary>Returns immutable diagnostics for the active snapshot's Aho-Corasick keyword pre-filter.</summary>
        public SigmaKeywordPrefilterStats GetKeywordPrefilterStats() => _snapshot.Prefilter.Stats;

        /// <summary>
        /// Enables or disables the Aho-Corasick keyword pre-filter and publishes an atomically rebuilt snapshot.
        /// </summary>
        public void SetKeywordPrefilterEnabled(bool enabled)
        {
            lock (_lock)
            {
                _options.EnableKeywordPrefilter = enabled;
                var current = _snapshot;
                _snapshot = NewSnapshot(current.Rules, current.LogsourceIndex, current.Routing, current.AliasMap, current.Correlations, current.RuntimeMode);
            }
        }

        /// <inheritdoc />
        public bool SupportsLogsourceRoutingUpdates => true;

        /// <inheritdoc />
        public SigmaLogsourceRoutingConfig GetLogsourceRouting() => _snapshot.Routing;

        /// <inheritdoc />
        public SigmaLogsourceRoutingLimits GetLogsourceRoutingLimits() => _routingLimits;

        /// <inheritdoc />
        public SigmaEngineRuntimeMode GetEvaluationSettings() => _snapshot.RuntimeMode;

        /// <inheritdoc />
        public void UpdateEvaluationSettings(SigmaEngineRuntimeMode settings)
        {
            ArgumentNullException.ThrowIfNull(settings);
            var validated = SigmaEngineRuntimeMode.Create(
                settings.Mode,
                settings.ForceAuditLinear,
                settings.HybridLinearThreshold,
                settings.GlobalBucketWarningThreshold);

            lock (_lock)
            {
                _options.Mode = validated.Mode;
                _options.ForceAuditLinear = validated.ForceAuditLinear;
                _options.HybridLinearThreshold = validated.HybridLinearThreshold;
                _options.GlobalBucketWarningThreshold = validated.GlobalBucketWarningThreshold;
                var current = _snapshot;
                _snapshot = NewSnapshot(current.Rules, current.LogsourceIndex, current.Routing, current.AliasMap, current.Correlations, validated);
            }
        }

        /// <inheritdoc />
        public void UpdateEngineConfiguration(SigmaLogsourceRoutingConfig routing, SigmaEngineRuntimeMode settings)
        {
            ArgumentNullException.ThrowIfNull(routing);
            ArgumentNullException.ThrowIfNull(settings);
            var validatedRouting = SigmaLogsourceRoutingConfig.Create(
                routing.Aliases,
                routing.GlobalBucketProducts,
                _routingLimits);
            var validatedMode = SigmaEngineRuntimeMode.Create(
                settings.Mode,
                settings.ForceAuditLinear,
                settings.HybridLinearThreshold,
                settings.GlobalBucketWarningThreshold);

            lock (_lock)
            {
                _options.Mode = validatedMode.Mode;
                _options.ForceAuditLinear = validatedMode.ForceAuditLinear;
                _options.HybridLinearThreshold = validatedMode.HybridLinearThreshold;
                _options.GlobalBucketWarningThreshold = validatedMode.GlobalBucketWarningThreshold;
                var rulesArray = _rules.ToArray();
                var rebuiltIndex = SigmaLogsourceIndex<CompiledSigmaRule>.Build(rulesArray, r => r.Rule.LogSource, validatedRouting);
                _snapshot = NewSnapshot(rulesArray, rebuiltIndex, validatedRouting, _snapshot.AliasMap, _snapshot.Correlations, validatedMode);
            }
        }

        /// <inheritdoc />
        public SigmaEngineDiagnosticSnapshot GetDiagnosticSnapshot()
        {
            lock (_lock)
            {
                var snapshot = _snapshot;
                var rules = _rules.Select(r => r.Rule.ShallowCopy())
                    .Concat(_correlations.Rules.Select(r => r.ShallowCopy()))
                    .ToList();
                return new SigmaEngineDiagnosticSnapshot(rules.AsReadOnly(), snapshot.Routing, snapshot.RuntimeMode);
            }
        }

        /// <inheritdoc />
        public SigmaBucketStats GetBucketStats()
        {
            var snapshot = _snapshot;
            int enabledCount = 0;
            for (int i = 0; i < snapshot.Rules.Length; i++)
            {
                if (snapshot.Rules[i].Rule.Enabled)
                {
                    enabledCount++;
                }
            }

            return snapshot.LogsourceIndex.GetBucketStats(enabledCount, snapshot.RuntimeMode.GlobalBucketWarningThreshold);
        }

        /// <inheritdoc />
        public void UpdateLogsourceRouting(SigmaLogsourceRoutingConfig config)
        {
            ArgumentNullException.ThrowIfNull(config);
            var validated = SigmaLogsourceRoutingConfig.Create(
                config.Aliases,
                config.GlobalBucketProducts,
                _routingLimits);

            lock (_lock)
            {
                var rulesArray = _snapshot.Rules;
                var rebuiltIndex = SigmaLogsourceIndex<CompiledSigmaRule>.Build(rulesArray, r => r.Rule.LogSource, validated);
                _snapshot = NewSnapshot(rulesArray, rebuiltIndex, validated, _snapshot.AliasMap, _snapshot.Correlations, _snapshot.RuntimeMode);
            }
        }

        /// <inheritdoc />
        public void RegisterRule(SigmaRule rule)
        {
            ArgumentNullException.ThrowIfNull(rule);

            if (rule.Correlation != null)
            {
                RegisterCorrelationRule(rule);
                return;
            }

            try
            {
                var compiled = CompileEvasionResistant(rule);
                if (compiled.Evaluator == null)
                {
                    lock (_lock)
                    {
                        _rules.RemoveAll(r => string.Equals(r.Rule.Id, rule.Id, StringComparison.OrdinalIgnoreCase));
                        var aliasMap = BuildAliasMapUnderLock();
                        var corrSnapshot = _correlations.RefreshSuppression(aliasMap);
                        PublishSnapshotUnderLock(aliasMap, corrSnapshot);
                    }
                    _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}) because it contains unmapped fields or invalid condition.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id));
                    return;
                }

                string? collidesWith;
                lock (_lock)
                {
                    collidesWith = FindIdentifierCollisionUnderLock(rule);
                    _rules.RemoveAll(r => string.Equals(r.Rule.Id, rule.Id, StringComparison.OrdinalIgnoreCase));
                    _rules.Add(new CompiledSigmaRule
                    {
                        Rule = rule,
                        Evaluator = compiled.Evaluator,
                        RequiredFieldsMask = compiled.RequiredFieldsMask,
                        EstimatedCost = compiled.EstimatedCost,
                        Enabled = rule.Enabled,
                        PrefilterFormula = compiled.PrefilterFormula
                    });
                    var aliasMap = BuildAliasMapUnderLock(excludeCorrelationId: rule.Id);
                    _correlations.Remove(rule.Id, aliasMap, out var corrSnapshot);
                    _displacedIds.Remove(rule.Id);
                    PublishSnapshotUnderLock(aliasMap, corrSnapshot);
                }

                if (collidesWith != null)
                {
                    _logger.LogWarning(
                        "Sigma rule '{Title}' ({Id}) has an id or name that collides with rule {OtherId}; the colliding name is not usable as a correlation reference (ids take precedence).",
                        SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(collidesWith));
                }

                _logger.LogInformation("Compiled and registered Sigma rule '{Title}' ({Id})", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to compile Sigma rule '{Title}' ({Id}): {Message}", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(ex.Message));
                throw;
            }
        }

        private void RegisterCorrelationRule(SigmaRule rule)
        {
            string? problem = SigmaCorrelationParser.Validate(rule.Correlation!);
            lock (_lock)
            {
                bool displaces = _rules.RemoveAll(r => string.Equals(r.Rule.Id, rule.Id, StringComparison.OrdinalIgnoreCase)) > 0
                    || _displacedIds.Contains(rule.Id);
                // An id the correlation took over from a detection stays reserved: a detection named like it must not feed it.
                var aliasMap = BuildAliasMapUnderLock(excludeCorrelationId: rule.Id, reserveId: displaces ? rule.Id : null);
                var correlation = rule.Correlation!;
                // A reference may be a rule ID or a name: two spellings of one detection would let a single event (or
                // two events of one detection) satisfy a temporal correlation. Compare what they resolve to.
                if (problem == null && SigmaCorrelationEngine.HasDuplicateResolvedReferences(correlation, aliasMap))
                {
                    problem = "temporal correlations must not reference the same rule twice";
                }

                SigmaCorrelationEngine.CorrelationSnapshot corrSnapshot;
                if (problem != null)
                {
                    _displacedIds.Remove(rule.Id);
                    aliasMap = BuildAliasMapUnderLock(excludeCorrelationId: rule.Id);
                    _correlations.Remove(rule.Id, aliasMap, out corrSnapshot);
                }
                else
                {
                    if (displaces)
                    {
                        _displacedIds.Add(rule.Id);
                    }

                    corrSnapshot = _correlations.Register(rule, aliasMap);
                }

                PublishSnapshotUnderLock(aliasMap, corrSnapshot);
            }

            if (problem != null)
            {
                _logger.LogWarning("Rejected Sigma correlation rule '{Title}' ({Id}): {Problem}.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(problem));
                return;
            }

            var c = rule.Correlation!;
            _logger.LogInformation(
                "Registered Sigma correlation rule '{Title}' ({Id}): {Type} over {Timespan} by [{GroupBy}] when {Condition}",
                SanitizeForLog(rule.Title),
                SanitizeForLog(rule.Id),
                c.Type,
                c.Timespan,
                SanitizeForLog(string.Join(", ", c.GroupBy)),
                SanitizeForLog(c.Condition.ToString()));
        }

        /// <inheritdoc />
        public void RegisterRules(IEnumerable<SigmaRule> rules)
        {
            ArgumentNullException.ThrowIfNull(rules);
            foreach (var rule in rules)
            {
                RegisterRule(rule);
            }
        }

        /// <inheritdoc />
        public void ReplaceRules(IEnumerable<SigmaRule> rules)
        {
            ArgumentNullException.ThrowIfNull(rules);

            // Compile all detection rules outside the lock so concurrent Evaluate() callers never block or observe partial state.
            var compiledById = new Dictionary<string, CompiledSigmaRule>(StringComparer.OrdinalIgnoreCase);
            var compiledOrder = new List<string>();
            var pendingCorrelations = new List<SigmaRule>();

            foreach (var rule in rules)
            {
                if (rule == null) continue;

                if (rule.Correlation != null)
                {
                    pendingCorrelations.Add(rule);
                    continue;
                }

                try
                {
                    var compiled = CompileEvasionResistant(rule);
                    if (compiled.Evaluator == null)
                    {
                        _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}) during atomic rebuild because it contains unmapped fields or invalid condition.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id));
                        continue;
                    }

                    if (!compiledById.ContainsKey(rule.Id))
                    {
                        compiledOrder.Add(rule.Id);
                    }

                    compiledById[rule.Id] = new CompiledSigmaRule
                    {
                        Rule = rule,
                        Evaluator = compiled.Evaluator,
                        RequiredFieldsMask = compiled.RequiredFieldsMask,
                        EstimatedCost = compiled.EstimatedCost,
                        Enabled = rule.Enabled,
                        PrefilterFormula = compiled.PrefilterFormula
                    };
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to compile Sigma rule '{Title}' ({Id}) during atomic rebuild: {Message}", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(ex.Message));
                }
            }

            var newCompiledList = new List<CompiledSigmaRule>(compiledOrder.Count);
            foreach (string id in compiledOrder)
            {
                newCompiledList.Add(compiledById[id]);
            }

            var capturedRouting = _snapshot.Routing;
            var snapshotArray = newCompiledList.ToArray();
            var newIndex = SigmaLogsourceIndex<CompiledSigmaRule>.Build(snapshotArray, r => r.Rule.LogSource, capturedRouting);
            var newAliasMap = BuildAliasMap(newCompiledList);

            // INVARIANT (correlation precedence): the outcome depends only on the submitted set, never on its order.
            //  1. A correlation that would displace a same-id detection must first be usable on its own, i.e. valid
            //     against the FULL detection catalog (nothing hidden). Unusable overrides are dropped first, so a rejected
            //     override can never hide a detection or cause its dependents to be dropped. Correlations that displace
            //     nothing are not judged against the full catalog (a name made ambiguous only by a displaced detection
            //     must not reject them); they are judged only against the surviving catalog in step 2.
            //  2. Every remaining candidate is validated against the SURVIVING catalog (detections minus the ids the
            //     candidates displace); a displacing count correlation must additionally keep at least one surviving
            //     input. Candidates failing this are dropped, all in the same round (fail closed, no order
            //     dependence); repeat until stable. A dropped winner hands its id back to the detection but dropped
            //     correlations are not re-admitted (simple, conservative).
            var validCorrelations = new List<SigmaRule>();
            var candidates = new List<SigmaRule>();
            var fullAliasMap = BuildAliasMap(newCompiledList);
            foreach (var corrRule in pendingCorrelations)
            {
                bool displaces = compiledById.ContainsKey(corrRule.Id);
                string? problem = SigmaCorrelationParser.Validate(corrRule.Correlation!);
                if (problem == null && displaces)
                {
                    problem = ValidateCorrelationAgainstAliasMap(corrRule.Correlation!, fullAliasMap);
                }

                if (problem == null &&
                    displaces &&
                    SigmaCorrelationEngine.HasNoResolvableCountInputs(corrRule.Correlation!, fullAliasMap))
                {
                    // A count correlation that can never receive a match must not replace a working detection.
                    problem = "correlation references no detection rule that is in the catalog, so it cannot replace the detection with its id";
                }

                if (problem != null)
                {
                    _logger.LogWarning("Rejected Sigma correlation rule '{Title}' ({Id}) during atomic rebuild: {Problem}.", SanitizeForLog(corrRule.Title), SanitizeForLog(corrRule.Id), SanitizeForLog(problem));
                    continue;
                }

                candidates.Add(corrRule);
            }

            Dictionary<string, string> survivingAliasMap;
            while (true)
            {
                var displacedIds = new HashSet<string>(
                    candidates.Where(c => compiledById.ContainsKey(c.Id)).Select(c => c.Id),
                    StringComparer.OrdinalIgnoreCase);
                // Displaced ids stay reserved: a surviving detection's name must not take over a reference to a removed id.
                survivingAliasMap = BuildAliasMapFromRules(
                    newCompiledList.Where(r => !displacedIds.Contains(r.Rule.Id)).Select(r => r.Rule),
                    displacedIds);
                var rejectedNow = new List<SigmaRule>();
                foreach (var candidate in candidates)
                {
                    string? problem = ValidateCorrelationAgainstAliasMap(candidate.Correlation!, survivingAliasMap);
                    if (problem == null &&
                        SigmaCorrelationEngine.HasNoResolvableCountInputs(candidate.Correlation!, survivingAliasMap) &&
                        (compiledById.ContainsKey(candidate.Id) ||
                         !SigmaCorrelationEngine.HasNoResolvableCountInputs(candidate.Correlation!, fullAliasMap)))
                    {
                        // A displacing count correlation needs a surviving input; any other count correlation must not
                        // be left without one by the displacement (one with no inputs at all stays pending for later ones).
                        problem = "correlation has no surviving detection input once the detection it references is replaced";
                    }

                    if (problem != null)
                    {
                        _logger.LogWarning("Rejected Sigma correlation rule '{Title}' ({Id}) during atomic rebuild: {Problem}.", SanitizeForLog(candidate.Title), SanitizeForLog(candidate.Id), SanitizeForLog(problem));
                        rejectedNow.Add(candidate);
                    }
                }

                if (rejectedNow.Count == 0)
                {
                    break;
                }

                candidates.RemoveAll(rejectedNow.Contains);
            }

            validCorrelations.AddRange(candidates);
            var newDisplacedIds = new HashSet<string>(
                validCorrelations.Where(c => compiledById.ContainsKey(c.Id)).Select(c => c.Id),
                StringComparer.OrdinalIgnoreCase);
            if (validCorrelations.Count > 0)
            {
                var displaced = new HashSet<string>(validCorrelations.Select(c => c.Id), StringComparer.OrdinalIgnoreCase);
                if (newCompiledList.RemoveAll(r => displaced.Contains(r.Rule.Id)) > 0)
                {
                    foreach (string id in displaced)
                    {
                        compiledById.Remove(id);
                    }

                    snapshotArray = newCompiledList.ToArray();
                    newIndex = SigmaLogsourceIndex<CompiledSigmaRule>.Build(snapshotArray, r => r.Rule.LogSource, capturedRouting);
                }
            }

            newAliasMap = survivingAliasMap;

            var newBaseRules = new Dictionary<string, SigmaRule>(newCompiledList.Count, StringComparer.OrdinalIgnoreCase);
            foreach (var compiledRule in newCompiledList)
            {
                newBaseRules[compiledRule.Rule.Id] = compiledRule.Rule;
            }

            // A correlation replay holds the gate for its whole run: publishing a new catalog mid-replay would let the
            // remaining history be matched by predicates the already-replayed part never saw, splitting its windows.
            _replayGate.EnterWriteLock();
            try
            {
                lock (_lock)
                {
                    var previousBaseRules = new Dictionary<string, SigmaRule>(_rules.Count, StringComparer.OrdinalIgnoreCase);
                    foreach (var oldCompiled in _rules)
                    {
                        previousBaseRules[oldCompiled.Rule.Id] = oldCompiled.Rule;
                    }

                    var currentRouting = _snapshot.Routing;
                    if (!ReferenceEquals(currentRouting, capturedRouting))
                    {
                        newIndex = SigmaLogsourceIndex<CompiledSigmaRule>.Build(snapshotArray, r => r.Rule.LogSource, currentRouting);
                    }

                    var previousAliasMap = _snapshot.AliasMap;
                    _rules.Clear();
                    _rules.AddRange(newCompiledList);
                    _displacedIds = newDisplacedIds;
                    // The hand-over describes the windows the replay filled; a new correlation set starts fresh ones.
                    _replayHandover = null;
                    var corrSnapshot = _correlations.ReplaceAll(
                        validCorrelations,
                        previousBaseRules,
                        previousAliasMap,
                        newBaseRules,
                        newAliasMap);
                    _snapshot = NewSnapshot(snapshotArray, newIndex, currentRouting, newAliasMap, corrSnapshot, _snapshot.RuntimeMode);
                }
            }
            finally
            {
                _replayGate.ExitWriteLock();
            }
        }

        // Enablement lives on rule objects that stay mutable after a capture (SetRuleEnabled), so the captured values are
        // kept beside the references and written back on restore: inventory and evaluation then agree again.
        private sealed record CatalogState(
            CompiledSigmaRule[] Rules,
            EngineSnapshot Snapshot,
            Dictionary<string, SigmaCorrelationEngine.CorrelationState> States,
            HashSet<string> DisplacedIds,
            bool[] CompiledEnabled,
            bool[] RuleEnabled,
            (SigmaRule Rule, bool Enabled)[] CorrelationEnabled);

        /// <inheritdoc />
        public object? CaptureCatalogState()
        {
            // Live evaluation holds the read side of the gate without the engine lock, so the capture takes the write
            // side first (same order as every other writer) and every correlation window is copied at one event prefix.
            _replayGate.EnterWriteLock();
            try
            {
                lock (_lock)
                {
                    return new CatalogState(
                        _rules.ToArray(),
                        _snapshot,
                        _correlations.CaptureStates(),
                        new HashSet<string>(_displacedIds, StringComparer.OrdinalIgnoreCase),
                        _rules.Select(r => r.Enabled).ToArray(),
                        _rules.Select(r => r.Rule.Enabled).ToArray(),
                        _correlations.Rules.Select(r => (r, r.Enabled)).ToArray());
                }
            }
            finally
            {
                _replayGate.ExitWriteLock();
            }
        }

        /// <inheritdoc />
        public void RestoreCatalogState(object state)
        {
            if (state is not CatalogState captured)
            {
                throw new ArgumentException("State was not captured by this engine.", nameof(state));
            }

            _replayGate.EnterWriteLock();
            try
            {
                lock (_lock)
                {
                    // Routing and runtime settings are edited independently of the catalog; keep their current values.
                    var current = _snapshot;
                    var index = ReferenceEquals(current.Routing, captured.Snapshot.Routing)
                        ? captured.Snapshot.LogsourceIndex
                        : SigmaLogsourceIndex<CompiledSigmaRule>.Build(captured.Snapshot.Rules, r => r.Rule.LogSource, current.Routing);
                    _rules.Clear();
                    _rules.AddRange(captured.Rules);
                    for (int i = 0; i < captured.Rules.Length; i++)
                    {
                        captured.Rules[i].Enabled = captured.CompiledEnabled[i];
                        captured.Rules[i].Rule.Enabled = captured.RuleEnabled[i];
                    }

                    foreach (var (rule, enabled) in captured.CorrelationEnabled)
                    {
                        rule.Enabled = enabled;
                    }

                    // The restored windows are copies, so the snapshot must be rebuilt over them: the captured one still
                    // points at the windows that were live at capture time.
                    _replayHandover = null;
                    var restoredCorrelations = _correlations.RestoreStates(captured.States, captured.Snapshot.AliasMap);
                    _displacedIds = new HashSet<string>(captured.DisplacedIds, StringComparer.OrdinalIgnoreCase);
                    _snapshot = NewSnapshot(
                        captured.Snapshot.Rules,
                        index,
                        current.Routing,
                        captured.Snapshot.AliasMap,
                        restoredCorrelations,
                        current.RuntimeMode,
                        captured.Snapshot);
                }
            }
            finally
            {
                _replayGate.ExitWriteLock();
            }
        }

        /// <summary>
        /// Validates a correlation rule against a catalog of detection rules (resolving id/name aliases to detect
        /// temporal duplicate references). Returns null when valid, or the rejection reason.
        /// </summary>
        public static string? ValidateCorrelationForCatalog(SigmaCorrelation correlation, IEnumerable<SigmaRule> detectionRules)
        {
            ArgumentNullException.ThrowIfNull(correlation);
            ArgumentNullException.ThrowIfNull(detectionRules);
            var aliasMap = BuildAliasMapFromRules(detectionRules);
            return ValidateCorrelationAgainstAliasMap(correlation, aliasMap);
        }

        private static string? ValidateCorrelationAgainstAliasMap(SigmaCorrelation correlation, Dictionary<string, string> aliasMap)
        {
            string? problem = SigmaCorrelationParser.Validate(correlation);
            if (problem == null && SigmaCorrelationEngine.HasDuplicateResolvedReferences(correlation, aliasMap))
            {
                return "temporal correlations must not reference the same rule twice";
            }

            if (problem == null && SigmaCorrelationEngine.HasUnresolvedTemporalReferences(correlation, aliasMap))
            {
                return "temporal correlation references a detection rule that is not in the catalog: "
                    + string.Join(", ", correlation.Rules.Where(r => !aliasMap.ContainsKey(r)));
            }

            return problem;
        }

        /// <summary>
        /// Returns the current logsource bucket distribution (<c>global</c> plus scoped <c>product|service|category</c> buckets).
        /// </summary>
        public IReadOnlyDictionary<string, int> GetLogsourceBucketCounts()
            => _snapshot.LogsourceIndex.GetBucketCounts();

        /// <inheritdoc />
        public int WarmUpCorrelations(IEnumerable<TumLogEntry> history, DateTimeOffset nowUtc)
        {
            ArgumentNullException.ThrowIfNull(history);
            var timespans = _correlations.Rules.Where(r => r.Enabled && r.Correlation != null).Select(r => r.Correlation!.Timespan).ToList();
            if (timespans.Count == 0)
            {
                return 0;
            }

            // Replay the whole retained history in append order (the order live processing saw), not sorted by time
            // and not cut to a horizon: a threshold group's reset phase depends on every earlier match, so any shorter
            // replay can leave a different pending state than live processing did (a continuous burst shows it).
            // Reset windows first so a deferred re-warmup (e.g. after startup config restore) never double-counts.
            // ponytail: O(ledger) evaluation at start-up; persist correlation state instead if that gets too slow.
            // Live events wait at the gate until the replay finishes, then see the restored windows.
            int replayed = 0;
            var replayedIds = new HashSet<string>(StringComparer.Ordinal);
            var replayedMatches = new System.Collections.Concurrent.ConcurrentDictionary<string, List<SigmaMatchResult>>(StringComparer.Ordinal);
            var idHorizon = SigmaCorrelationEngine.SafeSubtractWindow(nowUtc, timespans.Max());
            int storedMatches = 0;
            bool matchesDropped = false;
            _replayGate.EnterWriteLock();
            try
            {
                _replayHandover = null;
                _replayCapturing = true;
                lock (_lock)
                {
                    // Evaluate() reads the published snapshot, so the fresh windows must be published before replaying.
                    var current = _snapshot;
                    _snapshot = NewSnapshot(
                        current.Rules,
                        current.LogsourceIndex,
                        current.Routing,
                        current.AliasMap,
                        _correlations.ResetWindows(current.AliasMap),
                        current.RuntimeMode);
                }

                foreach (var entry in history.Where(e => e.TimestampUtc <= nowUtc))
                {
                    _replayLastCorrelated = null;
                    _ = Evaluate(entry);
                    replayed++;
                    if (!string.IsNullOrEmpty(entry.LogId) && entry.TimestampUtc >= idHorizon && replayedIds.Count < MaxReplayHandoverIds)
                    {
                        replayedIds.Add(entry.LogId);
                        if (_replayLastCorrelated is { Count: > 0 } produced)
                        {
                            if (storedMatches + produced.Count <= MaxReplayHandoverMatches)
                            {
                                replayedMatches[entry.LogId] = produced;
                                storedMatches += produced.Count;
                            }
                            else
                            {
                                matchesDropped = true;
                            }
                        }
                    }
                }

                _replayLastCorrelated = null;
                _replayHandover = new ReplayHandover(
                    replayedIds,
                    replayedMatches,
                    Stopwatch.GetTimestamp() + (long)(ReplayHandoverWindow.TotalSeconds * Stopwatch.Frequency));
            }
            finally
            {
                _replayCapturing = false;
                _replayLastCorrelated = null;
                _replayGate.ExitWriteLock();
            }

            if (matchesDropped)
            {
                _logger.LogWarning("Correlation replay hand-over kept {Max} matches; further matches of replayed events were dropped.", MaxReplayHandoverMatches);
            }

            _logger.LogInformation("Replayed {Count} ledger entries to restore Sigma correlation windows.", replayed);
            return replayed;
        }

        /// <inheritdoc />
        public IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry)
        {
            return EvaluateWithMode(entry, null);
        }

        /// <summary>
        /// Evaluates all enabled rules linearly (used by ForceAuditLinear and A/B equivalence verification).
        /// </summary>
        public IReadOnlyList<SigmaMatchResult> EvaluateLinear(TumLogEntry entry)
            => EvaluateWithMode(entry, SigmaEvaluationMode.Linear);

        /// <summary>
        /// Evaluates using LogsourceIndex (+ Global/tumlog bucket) for tagged entries, or linear fallback for untagged entries.
        /// </summary>
        public IReadOnlyList<SigmaMatchResult> EvaluateIndexed(TumLogEntry entry)
            => EvaluateWithMode(entry, SigmaEvaluationMode.Indexed);

        private IReadOnlyList<SigmaMatchResult> EvaluateWithMode(TumLogEntry entry, SigmaEvaluationMode? mode)
        {
            if (entry == null) return Array.Empty<SigmaMatchResult>();

            _replayGate.EnterReadLock();
            try
            {
                return EvaluateUnderGate(entry, mode);
            }
            finally
            {
                _replayGate.ExitReadLock();
            }
        }

        private IReadOnlyList<SigmaMatchResult> EvaluateUnderGate(TumLogEntry entry, SigmaEvaluationMode? mode)
        {
            // The snapshot is read under the gate so a correlation replay's freshly published windows are what we see.
            var snapshot = _snapshot;
            mode ??= snapshot.RuntimeMode.EffectiveMode;
            var allRules = snapshot.Rules;
            if (allRules.Length == 0)
            {
                return Array.Empty<SigmaMatchResult>();
            }

            bool isLinearMode =
                mode is SigmaEvaluationMode.Linear or SigmaEvaluationMode.ForceAuditLinear ||
                (mode == SigmaEvaluationMode.Hybrid && allRules.Length <= snapshot.RuntimeMode.HybridLinearThreshold);

            // The pre-filter lives in the snapshot, so it always describes exactly the rules evaluated below.
            bool usePrefilter =
                !isLinearMode &&
                _options.EnableKeywordPrefilter &&
                snapshot.PrefilterEnabled &&
                !snapshot.Prefilter.IsEmpty;

            var fields = SigmaEntryFieldSnapshot.Capture(entry);
            ulong presentMask = fields.PresentMask;
            List<(SigmaRule Rule, SigmaMatchResult Match)>? matchedEntries = null;
            HashSet<string>? matchedIdentifiers = null;
            var aliasMap = snapshot.AliasMap;

            if (usePrefilter)
            {
                bool hasLogSource = SigmaLogsourceIndex<CompiledSigmaRule>.TryGetEntryLogSource(
                    entry, out var prod, out var svc, out var cat);
                string? resolvedProd = null;
                string? resolvedSvc = null;
                string? resolvedCat = null;
                if (hasLogSource)
                {
                    snapshot.LogsourceIndex.ResolveNormalizedEntryTags(
                        prod, svc, cat, out resolvedProd, out resolvedSvc, out resolvedCat);
                }

                int candidateCount = snapshot.Prefilter.FindCandidates(in fields, out int[] candidateBuffer);
                int[] keywordless = snapshot.Prefilter.KeywordlessRuleIndices;

                // Two-pointer sorted merge over disjoint ascending rule-index arrays preserves exact
                // registration order (0..N-1) with zero per-evaluation heap allocations.
                int ci = 0;
                int ki = 0;
                while (ci < candidateCount || ki < keywordless.Length)
                {
                    int ruleIdx;
                    if (ci < candidateCount && (ki >= keywordless.Length || candidateBuffer[ci] < keywordless[ki]))
                    {
                        ruleIdx = candidateBuffer[ci++];
                    }
                    else
                    {
                        ruleIdx = keywordless[ki++];
                    }

                    if (hasLogSource && !snapshot.LogsourceIndex.IsRuleCompatible(ruleIdx, resolvedProd, resolvedSvc, resolvedCat))
                    {
                        continue;
                    }

                    EvaluateCandidateRule(
                        allRules[ruleIdx],
                        entry,
                        presentMask,
                        aliasMap,
                        ref matchedEntries,
                        ref matchedIdentifiers);
                }
            }
            else
            {
                IReadOnlyList<CompiledSigmaRule> candidates;
                if (isLinearMode)
                {
                    candidates = allRules;
                }
                else if (SigmaLogsourceIndex<CompiledSigmaRule>.TryGetEntryLogSource(entry, out var prod, out var svc, out var cat))
                {
                    candidates = snapshot.LogsourceIndex.GetCandidates(prod, svc, cat);
                }
                else
                {
                    // Untagged raw logs automatically fall back to Linear so 0 detections are missed.
                    candidates = allRules;
                }

                for (int i = 0; i < candidates.Count; i++)
                {
                    EvaluateCandidateRule(
                        candidates[i],
                        entry,
                        presentMask,
                        aliasMap,
                        ref matchedEntries,
                        ref matchedIdentifiers);
                }
            }

            // No base rule matched: correlation rules only observe events matching a referenced base rule.
            if (matchedEntries == null)
            {
                return Array.Empty<SigmaMatchResult>();
            }

            // Evaluate correlations and suppression from the same EngineSnapshot generation captured above,
            // so concurrent ReplaceRules/RegisterRule/RemoveRule cannot mix old detections with new correlations.
            var handover = _replayHandover;
            bool alreadyReplayed = false;
            if (handover != null)
            {
                if (Stopwatch.GetTimestamp() >= handover.ExpiresAtTimestamp)
                {
                    _replayHandover = null;
                }
                else
                {
                    alreadyReplayed = !string.IsNullOrEmpty(entry.LogId) && handover.LogIds.Contains(entry.LogId);
                }
            }

            // An event the replay already put into the windows still gets its detections, but must not be observed again.
            var correlated = snapshot.Correlations.Process(
                entry,
                alreadyReplayed ? Array.Empty<string>() : (ICollection<string>)matchedIdentifiers!,
                out var suppressedSnapshot);
            if (_replayCapturing && correlated.Count > 0)
            {
                _replayLastCorrelated = new List<SigmaMatchResult>(correlated);
            }

            // The replay already observed this event: hand over what it completed, once, without observing it again.
            if (alreadyReplayed && handover!.Matches.TryRemove(entry.LogId, out var storedMatches))
            {
                // A correlation disabled in place (same id, no catalog replacement) since the replay must not report it.
                correlated.AddRange(storedMatches.Where(m => snapshot.Correlations.IsActive(m.RuleId)));
            }

            if (correlated.Count == 0 && suppressedSnapshot.Ids.Count == 0 && suppressedSnapshot.Aliases.Count == 0)
            {
                return matchedEntries.Select(x => x.Match).ToList();
            }

            // Correlation matches first: they are the higher-signal finding (alert titles use the first match).
            correlated.AddRange(matchedEntries
                .Where(x => !SigmaCorrelationEngine.IsRuleSuppressed(x.Rule, suppressedSnapshot))
                .Select(x => x.Match));
            return correlated;
        }

        private void EvaluateCandidateRule(
            CompiledSigmaRule item,
            TumLogEntry entry,
            ulong presentMask,
            Dictionary<string, string> aliasMap,
            ref List<(SigmaRule Rule, SigmaMatchResult Match)>? matchedEntries,
            ref HashSet<string>? matchedIdentifiers)
        {
            if (!item.Enabled)
            {
                return;
            }

            if ((presentMask & item.RequiredFieldsMask) != item.RequiredFieldsMask)
            {
                return;
            }

            try
            {
                if (item.Evaluator(entry))
                {
                    matchedEntries ??= new List<(SigmaRule Rule, SigmaMatchResult Match)>();
                    matchedIdentifiers ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    matchedIdentifiers.Add(item.Rule.Id);
                    // Only a name that resolves to this rule counts; a shadowed or ambiguous name must not feed another rule's correlation.
                    if (!string.IsNullOrWhiteSpace(item.Rule.Name) &&
                        aliasMap.TryGetValue(item.Rule.Name!, out string? owner) &&
                        string.Equals(owner, item.Rule.Id, StringComparison.OrdinalIgnoreCase))
                    {
                        matchedIdentifiers.Add(item.Rule.Name!);
                    }

                    var matchResult = new SigmaMatchResult
                    {
                        RuleId = item.Rule.Id,
                        RuleTitle = item.Rule.Title,
                        Level = item.Rule.Level,
                        MitreTechniques = item.Rule.GetMitreTechniques(),
                        LogId = entry.LogId,
                        MatchedAtUtc = DateTimeOffset.UtcNow
                    };
                    matchedEntries.Add((item.Rule, matchResult));
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error evaluating Sigma rule '{Title}': {Message}", SanitizeForLog(item.Rule.Title), SanitizeForLog(ex.Message));
            }
        }

        /// <inheritdoc />
        public void ClearRules()
        {
            lock (_lock)
            {
                _rules.Clear();
                _displacedIds.Clear();
                var corrSnapshot = _correlations.Clear();
                var routing = _snapshot.Routing;
                var emptyIndex = SigmaLogsourceIndex<CompiledSigmaRule>.Build(
                    Array.Empty<CompiledSigmaRule>(),
                    r => r.Rule.LogSource,
                    routing);
                _snapshot = NewSnapshot(
                    Array.Empty<CompiledSigmaRule>(),
                    emptyIndex,
                    routing,
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
                    corrSnapshot,
                    _snapshot.RuntimeMode);
            }
        }

        private void PublishSnapshotUnderLock(
            Dictionary<string, string> aliasMap,
            SigmaCorrelationEngine.CorrelationSnapshot corrSnapshot)
        {
            var snapshot = new CompiledSigmaRule[_rules.Count];
            for (int i = 0; i < _rules.Count; i++)
            {
                var src = _rules[i];
                snapshot[i] = new CompiledSigmaRule
                {
                    Rule = src.Rule,
                    Evaluator = src.Evaluator,
                    RequiredFieldsMask = src.RequiredFieldsMask,
                    EstimatedCost = src.EstimatedCost,
                    Enabled = src.Rule.Enabled,
                    PrefilterFormula = src.PrefilterFormula
                };
            }

            var routing = _snapshot.Routing;
            var index = SigmaLogsourceIndex<CompiledSigmaRule>.Build(snapshot, r => r.Rule.LogSource, routing);
            _snapshot = NewSnapshot(snapshot, index, routing, aliasMap, corrSnapshot, _snapshot.RuntimeMode);
        }

        /// <summary>
        /// Maps every correlation reference (rule id or name) to the detection rule id it resolves to.
        /// Ids always win; a name that equals some rule's id, or that several rules share, is left out
        /// so it can never resolve to (or feed, or suppress) the wrong rule.
        /// </summary>
        private static Dictionary<string, string> BuildAliasMap(IReadOnlyList<CompiledSigmaRule> rules)
            => BuildAliasMapFromRules(rules.Select(r => r.Rule));

        /// <summary>
        /// Alias map for the current detections where every id a correlation displaced stays reserved, as in the bulk
        /// rebuild: a detection named like a displaced id must not take over references to it. Correlations that
        /// displaced no detection reserve nothing.
        /// </summary>
        private Dictionary<string, string> BuildAliasMapUnderLock(string? excludeCorrelationId = null, string? reserveId = null)
        {
            var reserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string id in _displacedIds)
            {
                if (!string.Equals(id, excludeCorrelationId, StringComparison.OrdinalIgnoreCase))
                {
                    reserved.Add(id);
                }
            }

            if (reserveId != null)
            {
                reserved.Add(reserveId);
            }

            return BuildAliasMapFromRules(_rules.Select(r => r.Rule), reserved);
        }

        private static Dictionary<string, string> BuildAliasMapFromRules(IEnumerable<SigmaRule> rules, ISet<string>? reservedIds = null)
        {
            var ruleList = rules as IReadOnlyList<SigmaRule> ?? rules.ToList();
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rule in ruleList)
            {
                map[rule.Id] = rule.Id;
            }

            var ids = new HashSet<string>(map.Keys, StringComparer.OrdinalIgnoreCase);
            var ambiguousNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rule in ruleList)
            {
                string? name = rule.Name;
                if (string.IsNullOrWhiteSpace(name) || ids.Contains(name) || ambiguousNames.Contains(name) ||
                    (reservedIds != null && reservedIds.Contains(name)))
                {
                    continue; // empty, shadowed by an id, or already known to be ambiguous
                }

                if (!map.TryAdd(name, rule.Id))
                {
                    map.Remove(name); // a second rule uses this name: neither keeps it
                    ambiguousNames.Add(name);
                }
            }

            return map;
        }

        private static string SanitizeForLog(string? input) => SigmaLogText.Sanitize(input);

        // Called by the correlation engine, once per refresh, while this engine holds _lock.
        private Func<string, bool> BuildEnabledBaseRuleLookupUnderLock()
        {
            var enabled = new HashSet<string>(_rules.Count, StringComparer.OrdinalIgnoreCase);
            foreach (var compiled in _rules)
            {
                if (compiled.Rule.Enabled)
                {
                    enabled.Add(compiled.Rule.Id);
                }
            }

            return enabled.Contains;
        }

        /// <summary>
        /// A detection rule's <c>name</c> is a second identifier that correlations can reference, so it must not
        /// shadow another rule's id or name. Returns the conflicting rule's id, or null when there is no conflict.
        /// </summary>
        private string? FindIdentifierCollisionUnderLock(SigmaRule rule)
        {
            // ponytail: only detection rules are checked; correlations can't reference correlations yet.
            foreach (var other in _rules.Select(r => r.Rule))
            {
                if (string.Equals(other.Id, rule.Id, StringComparison.OrdinalIgnoreCase))
                {
                    continue; // same rule being replaced
                }

                bool nameHitsOther = !string.IsNullOrWhiteSpace(rule.Name) &&
                    (string.Equals(rule.Name, other.Id, StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(rule.Name, other.Name, StringComparison.OrdinalIgnoreCase));
                bool idHitsOtherName = !string.IsNullOrWhiteSpace(other.Name) &&
                    string.Equals(rule.Id, other.Name, StringComparison.OrdinalIgnoreCase);
                if (nameHitsOther || idHitsOtherName)
                {
                    return other.Id;
                }
            }

            return null;
        }

        /// <summary>
        /// The rule as written OR the rule evaluated on evasion-normalized text (<see cref="SigmaEvasionNormalizer"/>),
        /// decided per whole rule: the normalized form can add matches but never suppress one (a normalized `not`
        /// filter can't hide an event the raw rule matches).
        /// </summary>
        private (Func<TumLogEntry, bool>? Evaluator, ulong RequiredFieldsMask, int EstimatedCost, SigmaPreFilterFormula PrefilterFormula) CompileEvasionResistant(SigmaRule rule)
        {
            bool hasContains = rule.Selections?.Values.Any(f => f != null && f.Keys.Any(k => k.Split('|').Skip(1)
                .Any(m => m.Trim().Equals("contains", StringComparison.OrdinalIgnoreCase)))) == true;

            var raw = CompileRuleExpression(rule, normalized: false, extractPrefilter: true, evasionAware: hasContains);
            if (raw.Evaluator == null)
            {
                return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
            }

            var normalizedForm = hasContains
                ? CompileRuleExpression(rule, normalized: true, extractPrefilter: false, evasionAware: false)
                : (Evaluator: (Func<TumLogEntry, bool>?)null, RequiredFieldsMask: raw.RequiredFieldsMask, EstimatedCost: raw.EstimatedCost, PrefilterFormula: SigmaPreFilterFormula.Unconstrained);
            if (normalizedForm.Evaluator == null)
            {
                return raw;
            }

            ulong combinedMask = raw.RequiredFieldsMask & normalizedForm.RequiredFieldsMask;
            return (entry => raw.Evaluator!(entry) || normalizedForm.Evaluator(entry), combinedMask, raw.EstimatedCost, raw.PrefilterFormula);
        }

        private (Func<TumLogEntry, bool>? Evaluator, ulong RequiredFieldsMask, int EstimatedCost, SigmaPreFilterFormula PrefilterFormula) CompileRuleExpression(
            SigmaRule rule,
            bool normalized,
            bool extractPrefilter,
            bool evasionAware)
        {
            if (rule.Selections == null || rule.Selections.Count == 0)
            {
                return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
            }

            var entryParam = Expression.Parameter(typeof(TumLogEntry), "entry");
            var selectorExpressions = new Dictionary<string, CompiledExprNode>(StringComparer.OrdinalIgnoreCase);

            foreach (var kvp in rule.Selections)
            {
                string selectorName = kvp.Key;
                var fieldDict = kvp.Value;
                if (fieldDict == null || fieldDict.Count == 0)
                {
                    return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                }

                var fieldExpressions = new List<CompiledExprNode>();

                foreach (var fieldKvp in fieldDict)
                {
                    string fieldWithModifier = fieldKvp.Key;
                    var values = fieldKvp.Value;
                    if (values == null || values.Count == 0)
                    {
                        return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                    }

                    string[] parts = fieldWithModifier.Split('|');
                    string fieldName = parts[0].Trim();

                    var propExpr = ResolvePropertyExpression(entryParam, fieldName);
                    if (propExpr == null)
                    {
                        _logger.LogWarning("Unmapped Sigma field '{FieldName}' in rule '{Title}' ({Id}); failing closed.", SanitizeForLog(fieldName), SanitizeForLog(rule.Title), SanitizeForLog(rule.Id));
                        return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                    }

                    IEnumerable<string> modTokens = string.IsNullOrEmpty(fieldName)
                        && !parts.Skip(1).Any(m => m.Trim().ToLowerInvariant() is "contains" or "startswith" or "endswith" or "re" or "cidr")
                        ? parts.Skip(1).Prepend("contains")
                        : parts.Skip(1);
                    if (!SigmaModifiers.TryParse(modTokens, out var modifiers, out string? modifierError))
                    {
                        _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}): {Problem}.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(modifierError));
                        return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                    }

                    // Each value expands to its variants (windash / base64 forms): any variant matches the value.
                    // Values combine with OR, or with AND under the `all` modifier.
                    var valueExpressions = new List<Expression>();
                    foreach (var val in values)
                    {
                        var variantExpressions = new List<Expression>();
                        foreach (string variant in modifiers.ExpandValue(val))
                        {
                            var variantExpr = BuildFieldComparison(propExpr, variant, modifiers, normalized, out string? valueError);
                            if (variantExpr == null)
                            {
                                _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}): {Problem}.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id),
                                    SanitizeForLog(valueError ?? $"value '{val}' cannot be compared with field '{fieldName}' using '{fieldWithModifier}'"));
                                return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                            }

                            variantExpressions.Add(variantExpr);
                        }

                        if (variantExpressions.Count == 0)
                        {
                            _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}): value '{Value}' of '{Field}' expands to no comparable form (empty base64offset value, or too many windash positions).",
                                SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(val), SanitizeForLog(fieldWithModifier));
                            return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                        }

                        valueExpressions.Add(variantExpressions.Aggregate(Expression.OrElse));
                    }

                    var combinedValues = modifiers.All
                        ? valueExpressions.Aggregate(Expression.AndAlso)
                        : valueExpressions.Aggregate(Expression.OrElse);

                    int predicateCost = GetPredicateCost(modifiers.Match, normalized) * Math.Max(1, valueExpressions.Count);
                    ulong fieldMask = GetFieldBitMask(fieldName);
                    var fieldFormula = extractPrefilter
                        ? SigmaPreFilterFormula.FromFieldPredicate(fieldName, propExpr.Type, values, modifiers, evasionAware)
                        : SigmaPreFilterFormula.Unconstrained;
                    fieldExpressions.Add(new CompiledExprNode(combinedValues, predicateCost, fieldMask, fieldFormula));
                }

                if (fieldExpressions.Count == 0)
                {
                    return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                }

                // Condition Cost Ordering: evaluate cheap predicates first (== -> StartsWith/EndsWith -> Cidr -> Contains -> Regex).
                fieldExpressions.Sort((a, b) => a.Cost.CompareTo(b.Cost));

                Expression combinedFields = fieldExpressions[0].Expr;
                int totalCost = fieldExpressions[0].Cost;
                ulong combinedMask = fieldExpressions[0].RequiredMask;
                SigmaPreFilterFormula combinedFormula = fieldExpressions[0].PrefilterFormula;
                for (int f = 1; f < fieldExpressions.Count; f++)
                {
                    combinedFields = Expression.AndAlso(combinedFields, fieldExpressions[f].Expr);
                    totalCost += fieldExpressions[f].Cost;
                    combinedMask |= fieldExpressions[f].RequiredMask;
                    combinedFormula = SigmaPreFilterFormula.And(combinedFormula, fieldExpressions[f].PrefilterFormula);
                }
                selectorExpressions[selectorName] = new CompiledExprNode(combinedFields, totalCost, combinedMask, combinedFormula);
            }

            // Restore default 'selection' condition when blank before expanding quantifiers.
            string effectiveCondition = string.IsNullOrWhiteSpace(rule.Condition) && selectorExpressions.ContainsKey("selection")
                ? "selection"
                : rule.Condition;

            // Expand '1 of ...' / 'all of ...' / 'N of ...' quantifiers before building the expression tree
            if (!SigmaConditionQuantifierExpander.TryExpand(effectiveCondition, selectorExpressions.Keys, out string expandedCondition))
            {
                return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
            }

            // Build condition expression tree with parentheses, NOT, AND, OR precedence + cost ordering
            if (!TryBuildConditionExpression(expandedCondition, selectorExpressions, out var conditionNode))
            {
                return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
            }

            var lambda = Expression.Lambda<Func<TumLogEntry, bool>>(conditionNode.Expr, entryParam);
            return (lambda.Compile(), conditionNode.RequiredMask, conditionNode.Cost, conditionNode.PrefilterFormula);
        }

        private static bool TryBuildConditionExpression(
            string condition,
            Dictionary<string, CompiledExprNode> selectors,
            out CompiledExprNode result)
        {
            string normalized = string.IsNullOrWhiteSpace(condition) ? "selection" : condition.Trim();
            var tokens = TokenizeCondition(normalized);
            if (tokens.Count == 0)
            {
                result = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                return false;
            }

            int index = 0;
            bool ok = TryParseOr(tokens, ref index, selectors, out result);
            if (!ok || index != tokens.Count)
            {
                result = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                return false;
            }

            return true;
        }

        private static List<string> TokenizeCondition(string condition)
        {
            var tokens = new List<string>();
            int i = 0;
            while (i < condition.Length)
            {
                char c = condition[i];
                if (char.IsWhiteSpace(c))
                {
                    i++;
                    continue;
                }

                if (c == '(' || c == ')')
                {
                    tokens.Add(c.ToString());
                    i++;
                    continue;
                }

                int start = i;
                while (i < condition.Length && !char.IsWhiteSpace(condition[i]) && condition[i] != '(' && condition[i] != ')')
                {
                    i++;
                }
                tokens.Add(condition.Substring(start, i - start));
            }
            return tokens;
        }

        private static bool TryParseOr(List<string> tokens, ref int index, Dictionary<string, CompiledExprNode> selectors, out CompiledExprNode node)
        {
            if (!TryParseAnd(tokens, ref index, selectors, out node))
            {
                return false;
            }

            while (index < tokens.Count && tokens[index].Equals("or", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseAnd(tokens, ref index, selectors, out var right))
                {
                    return false;
                }
                node = new CompiledExprNode(
                    Expression.OrElse(node.Expr, right.Expr),
                    node.Cost + right.Cost,
                    node.RequiredMask & right.RequiredMask,
                    SigmaPreFilterFormula.Or(node.PrefilterFormula, right.PrefilterFormula));
            }

            return true;
        }

        private static bool TryParseAnd(List<string> tokens, ref int index, Dictionary<string, CompiledExprNode> selectors, out CompiledExprNode node)
        {
            if (!TryParseNot(tokens, ref index, selectors, out var first))
            {
                node = first;
                return false;
            }

            if (index >= tokens.Count || !tokens[index].Equals("and", StringComparison.OrdinalIgnoreCase))
            {
                node = first;
                return true;
            }

            var factors = new List<CompiledExprNode> { first };
            while (index < tokens.Count && tokens[index].Equals("and", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseNot(tokens, ref index, selectors, out var right))
                {
                    node = right;
                    return false;
                }
                factors.Add(right);
            }

            factors.Sort((a, b) => a.Cost.CompareTo(b.Cost));
            Expression combined = factors[0].Expr;
            int cost = factors[0].Cost;
            ulong mask = factors[0].RequiredMask;
            SigmaPreFilterFormula formula = factors[0].PrefilterFormula;
            for (int i = 1; i < factors.Count; i++)
            {
                combined = Expression.AndAlso(combined, factors[i].Expr);
                cost += factors[i].Cost;
                mask |= factors[i].RequiredMask;
                formula = SigmaPreFilterFormula.And(formula, factors[i].PrefilterFormula);
            }

            node = new CompiledExprNode(combined, cost, mask, formula);
            return true;
        }

        private static bool TryParseNot(List<string> tokens, ref int index, Dictionary<string, CompiledExprNode> selectors, out CompiledExprNode node)
        {
            if (index < tokens.Count && tokens[index].Equals("not", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseNot(tokens, ref index, selectors, out var inner))
                {
                    node = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                    return false;
                }
                node = new CompiledExprNode(
                    Expression.Not(inner.Expr),
                    inner.Cost,
                    0UL,
                    SigmaPreFilterFormula.Not(inner.PrefilterFormula));
                return true;
            }

            return TryParsePrimary(tokens, ref index, selectors, out node);
        }

        private static bool TryParsePrimary(List<string> tokens, ref int index, Dictionary<string, CompiledExprNode> selectors, out CompiledExprNode node)
        {
            if (index >= tokens.Count)
            {
                node = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                return false;
            }

            string token = tokens[index];
            if (token == "(")
            {
                index++;
                if (!TryParseOr(tokens, ref index, selectors, out node))
                {
                    return false;
                }

                if (index >= tokens.Count || tokens[index] != ")")
                {
                    node = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                    return false;
                }

                index++;
                return true;
            }

            if (token == ")" ||
                token.Equals("and", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("or", StringComparison.OrdinalIgnoreCase))
            {
                node = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                return false;
            }

            index++;
            if (selectors.TryGetValue(token, out var selNode))
            {
                node = selNode;
                return true;
            }

            node = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
            return false;
        }

        private static int GetPredicateCost(SigmaMatch matchKind, bool normalized) => matchKind switch
        {
            SigmaMatch.Exact => 1,
            SigmaMatch.StartsWith or SigmaMatch.EndsWith => 2,
            SigmaMatch.Cidr => 3,
            SigmaMatch.Contains => normalized ? 5 : 4,
            SigmaMatch.Regex => 5,
            _ => 4
        };

        private static ulong GetFieldBitMask(string fieldName)
            => SigmaFieldBitmask.GetFieldBitMask(fieldName);

        private static ulong ComputePresentFieldsMask(TumLogEntry entry)
            => SigmaFieldBitmask.ComputePresentFieldsMask(entry);

        private static Expression? ResolvePropertyExpression(ParameterExpression entryParam, string fieldName)
        {
            if (!SigmaFieldMap.TryResolve(fieldName, out string mappedName)) return null;

            if (mappedName.StartsWith(SigmaFieldMap.AttributePrefix, StringComparison.Ordinal))
            {
                // A structured attribute: compared as text, like any other string field (null when absent).
                return Expression.Call(AttributeGetMethod, entryParam, Expression.Constant(mappedName[SigmaFieldMap.AttributePrefix.Length..]));
            }

            var prop = typeof(TumLogEntry).GetProperty(mappedName);
            if (prop == null) return null;

            return Expression.Property(entryParam, prop);
        }

        private static BinaryExpression? BuildFieldComparison(Expression propExpr, string value, SigmaModifiers modifiers, bool normalized, out string? error)
        {
            error = null;
            var comparisonConst = Expression.Constant(StringComparison.OrdinalIgnoreCase);

            // Handle string properties
            if (propExpr.Type == typeof(string))
            {
                var valConst = Expression.Constant(value, typeof(string));
                var notNullCheck = Expression.NotEqual(propExpr, Expression.Constant(null, typeof(string)));

                Expression matchExpr;
                switch (modifiers.Match)
                {
                    case SigmaMatch.Contains:
                        // The normalized rule form compares canonical text with the canonical value. A value that
                        // normalizes to nothing (e.g. only zero-width characters) keeps its raw comparison, so it
                        // can't turn into "matches everything".
                        string canonicalValue = SigmaEvasionNormalizer.Normalize(value);
                        matchExpr = normalized && (canonicalValue.Length > 0 || value.Length == 0)
                            ? Expression.Call(
                                Expression.Call(SigmaEvasionNormalizer.NormalizeMethod, propExpr),
                                StringContainsMethod,
                                Expression.Constant(canonicalValue, typeof(string)),
                                comparisonConst)
                            : Expression.Call(propExpr, StringContainsMethod, valConst, comparisonConst);
                        break;
                    case SigmaMatch.StartsWith:
                        matchExpr = Expression.Call(propExpr, StringStartsWithMethod, valConst, comparisonConst);
                        break;
                    case SigmaMatch.EndsWith:
                        matchExpr = Expression.Call(propExpr, StringEndsWithMethod, valConst, comparisonConst);
                        break;
                    case SigmaMatch.Regex:
                        if (!SigmaModifiers.TryCreateRegex(value, out var regex, out error))
                        {
                            return null;
                        }

                        matchExpr = Expression.Call(SigmaModifiers.RegexIsMatchMethod, Expression.Constant(regex), propExpr);
                        break;
                    case SigmaMatch.Cidr:
                        if (!System.Net.IPNetwork.TryParse(value.Trim(), out var network))
                        {
                            error = $"'{value}' is not a valid CIDR network";
                            return null;
                        }

                        matchExpr = Expression.Call(SigmaModifiers.CidrContainsMethod, Expression.Constant(network), propExpr);
                        break;
                    default:
                        matchExpr = Expression.Call(propExpr, StringEqualsMethod, valConst, comparisonConst);
                        break;
                }

                return Expression.AndAlso(notNullCheck, matchExpr);
            }

            // Handle nullable int properties (e.g. StatusCode): exact match only.
            if (propExpr.Type == typeof(int?))
            {
                if (modifiers.Match != SigmaMatch.Exact)
                {
                    error = $"modifier '{modifiers.Match}' is not supported on numeric fields";
                    return null;
                }

                if (int.TryParse(value, out int intVal))
                {
                    var valConst = Expression.Constant((int?)intVal, typeof(int?));
                    return Expression.Equal(propExpr, valConst);
                }
            }

            return null;
        }
    }
}
