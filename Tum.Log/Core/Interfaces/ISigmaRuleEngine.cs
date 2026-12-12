// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Core.Interfaces.Logging
{
    /// <summary>
    /// Contract for the Native Sigma Rule Engine compiling open Sigma rules into in-memory Expression Trees.
    /// </summary>
    public interface ISigmaRuleEngine
    {
        /// <summary>
        /// Gets the total number of compiled rules currently active in memory.
        /// </summary>
        int ActiveRuleCount { get; }

        /// <summary>
        /// Returns a snapshot of all compiled Sigma rules currently active in memory.
        /// </summary>
        IReadOnlyList<SigmaRule> GetRules();

        /// <summary>
        /// Removes an active Sigma rule by its unique identifier and rebuilds internal indices.
        /// </summary>
        /// <param name="ruleId">The rule identifier to remove.</param>
        /// <returns><c>true</c> if a matching rule was removed; otherwise <c>false</c>.</returns>
        bool RemoveRule(string ruleId);

        /// <summary>
        /// Enables or disables an existing Sigma rule by its unique identifier and rebuilds internal indices.
        /// </summary>
        /// <param name="ruleId">The rule identifier to toggle.</param>
        /// <param name="enabled"><c>true</c> to enable evaluation; <c>false</c> to exclude from evaluation.</param>
        /// <returns><c>true</c> if a matching rule was found and updated; otherwise <c>false</c>.</returns>
        bool SetRuleEnabled(string ruleId, bool enabled);

        /// <summary>
        /// Registers and compiles a Sigma rule into high-performance in-memory delegates.
        /// </summary>
        /// <param name="rule">The Sigma rule.</param>
        void RegisterRule(SigmaRule rule);

        /// <summary>
        /// Registers a collection of Sigma rules.
        /// </summary>
        /// <param name="rules">Rules to register.</param>
        void RegisterRules(IEnumerable<SigmaRule> rules);

        /// <summary>
        /// Atomically replaces the active rule set and rebuilds internal snapshots and logsource indices in a single swap,
        /// so concurrent <see cref="Evaluate"/> callers observe either the previous complete snapshot or the new complete
        /// snapshot, never an empty or partially populated rule set.
        /// </summary>
        /// <param name="rules">The complete replacement rule collection.</param>
        void ReplaceRules(IEnumerable<SigmaRule> rules)
        {
            ClearRules();
            RegisterRules(rules);
        }

        /// <summary>
        /// Captures the complete catalog state, including in-progress correlation windows, for
        /// <see cref="RestoreCatalogState"/>. Returns <c>null</c> when the engine cannot restore its state exactly.
        /// </summary>
        object? CaptureCatalogState() => null;

        /// <summary>
        /// Puts back a state returned by <see cref="CaptureCatalogState"/>, so a failed multi-step update leaves no
        /// trace (rules, correlation windows) of the attempt.
        /// </summary>
        void RestoreCatalogState(object state)
            => throw new NotSupportedException("This ISigmaRuleEngine implementation cannot restore a captured catalog state.");

        /// <summary>
        /// Tells the engine that a state returned by <see cref="CaptureCatalogState"/> will not be restored any more
        /// (the update finished or was rolled back), so it can drop whatever it keeps to support that restore.
        /// </summary>
        void ReleaseCatalogState(object state)
        {
        }

        /// <summary>
        /// Evaluates a log entry against all compiled Sigma rules in memory.
        /// </summary>
        /// <param name="entry">The log entry to evaluate.</param>
        /// <returns>List of matching rule results.</returns>
        IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry);

        /// <summary>
        /// Rebuilds in-memory correlation windows after a restart by replaying already-sealed history, which must be in
        /// append order (oldest first), skipping entries stamped after <paramref name="nowUtc"/>.
        /// Matches produced during the replay are discarded: those events were alerted on before the restart.
        /// </summary>
        /// <returns>Number of entries replayed.</returns>
        int WarmUpCorrelations(IEnumerable<TumLogEntry> history, DateTimeOffset nowUtc) => 0;

        /// <summary>
        /// Clears all currently registered rules.
        /// </summary>
        void ClearRules();

        /// <summary>
        /// Indicates whether this engine implementation applies runtime logsource routing updates via
        /// <see cref="UpdateLogsourceRouting"/>.
        /// </summary>
        bool SupportsLogsourceRoutingUpdates => false;

        /// <summary>
        /// Gets the active 1-hop logsource alias map and extra global-bucket product configuration.
        /// </summary>
        SigmaLogsourceRoutingConfig GetLogsourceRouting() => SigmaLogsourceRoutingConfig.Empty;

        /// <summary>
        /// Gets the immutable boot-time hard caps enforced on runtime logsource routing edits.
        /// </summary>
        SigmaLogsourceRoutingLimits GetLogsourceRoutingLimits() => SigmaLogsourceRoutingLimits.Default;

        /// <summary>
        /// Atomically replaces the active 1-hop logsource alias map and extra global-bucket products,
        /// rebuilding the logsource index snapshot so concurrent evaluations never observe a partial state.
        /// </summary>
        void UpdateLogsourceRouting(SigmaLogsourceRoutingConfig config)
            => throw new NotSupportedException("This ISigmaRuleEngine implementation does not support runtime logsource routing updates.");

        /// <summary>
        /// Gets the active runtime evaluation mode and threshold settings.
        /// </summary>
        SigmaEngineRuntimeMode GetEvaluationSettings() => SigmaEngineRuntimeMode.Default;

        /// <summary>
        /// Atomically replaces the active runtime evaluation mode and threshold settings.
        /// </summary>
        void UpdateEvaluationSettings(SigmaEngineRuntimeMode settings)
            => throw new NotSupportedException("This ISigmaRuleEngine implementation does not support runtime evaluation mode updates.");

        /// <summary>
        /// Replaces the logsource routing and the runtime evaluation settings together. Engines with a single
        /// published snapshot apply both in one step, so concurrent evaluations see either the previous pair or
        /// the new pair, never a mix. The default applies the two updates one after the other.
        /// </summary>
        void UpdateEngineConfiguration(SigmaLogsourceRoutingConfig routing, SigmaEngineRuntimeMode settings)
        {
            UpdateLogsourceRouting(routing);
            UpdateEvaluationSettings(settings);
        }

        /// <summary>
        /// Rules, routing and runtime settings read from one consistent engine state for off-path diagnostics.
        /// The rules are copies, so later enable/disable changes do not alter the snapshot.
        /// </summary>
        SigmaEngineDiagnosticSnapshot GetDiagnosticSnapshot()
            => new(GetRules().Select(r => r.ShallowCopy()).ToList(), GetLogsourceRouting(), GetEvaluationSettings());

        /// <summary>
        /// Computes live rule distribution statistics across the Global Bucket and scoped logsource buckets.
        /// </summary>
        SigmaBucketStats GetBucketStats() => new();
    }
}
