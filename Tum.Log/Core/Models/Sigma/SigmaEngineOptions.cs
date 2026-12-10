// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

namespace Tum.Trust.Security.Core.Models.Sigma
{
    /// <summary>
    /// Evaluation strategy for <see cref="Tum.Trust.Security.Infrastructure.Sigma.SigmaRuleEngine"/>.
    /// </summary>
    public enum SigmaEvaluationMode
    {
        /// <summary>
        /// OSS default: evaluates linearly below <see cref="SigmaEngineOptions.HybridLinearThreshold"/>,
        /// uses LogsourceIndex (+ Global/tumlog bucket) for tagged entries above threshold,
        /// and automatically falls back to linear for untagged entries.
        /// </summary>
        Hybrid = 0,

        /// <summary>
        /// Uses LogsourceIndex (+ Global/tumlog bucket) for tagged entries and linear fallback for untagged entries.
        /// </summary>
        Indexed = 1,

        /// <summary>
        /// Always evaluates all enabled rules linearly.
        /// </summary>
        Linear = 2,

        /// <summary>
        /// Safety kill-switch: forces full linear evaluation regardless of rule count or logsource tags.
        /// </summary>
        ForceAuditLinear = 3
    }

    /// <summary>
    /// Configuration options for adaptive Sigma rule evaluation.
    /// </summary>
    public sealed class SigmaEngineOptions
    {
        public const string SectionName = "Sigma:Engine";

        public SigmaEvaluationMode Mode { get; set; } = SigmaEvaluationMode.Hybrid;

        /// <summary>
        /// Safety kill-switch that forces full linear evaluation across all rules.
        /// </summary>
        public bool ForceAuditLinear { get; set; }

        /// <summary>
        /// Rule count at or below which <see cref="SigmaEvaluationMode.Hybrid"/> evaluates linearly.
        /// </summary>
        public int HybridLinearThreshold { get; set; } = 32;
    }
}
