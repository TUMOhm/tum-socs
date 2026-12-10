// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;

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
    /// Configuration options for adaptive Sigma rule evaluation, boot-time logsource routing defaults,
    /// and immutable hard caps enforced on runtime configuration edits.
    /// </summary>
    public sealed class SigmaEngineOptions
    {
        public const string SectionName = "Sigma:Engine";

        public const int DefaultMaxLogsourceAliases = 256;
        public const int AbsoluteMaxLogsourceAliases = 4096;
        public const int DefaultMaxGlobalBucketProducts = 64;
        public const int AbsoluteMaxGlobalBucketProducts = 512;
        public const int DefaultMaxLogsourceValueLength = 64;
        public const int AbsoluteMaxLogsourceValueLength = 256;

        public SigmaEvaluationMode Mode { get; set; } = SigmaEvaluationMode.Hybrid;

        /// <summary>
        /// Safety kill-switch that forces full linear evaluation across all rules.
        /// </summary>
        public bool ForceAuditLinear { get; set; }

        /// <summary>
        /// Rule count at or below which <see cref="SigmaEvaluationMode.Hybrid"/> evaluates linearly.
        /// </summary>
        public int HybridLinearThreshold { get; set; } = 32;

        /// <summary>
        /// Enables the single-pass Aho-Corasick multi-keyword pre-filter when evaluating in
        /// <see cref="SigmaEvaluationMode.Hybrid"/> (above <see cref="HybridLinearThreshold"/>) or
        /// <see cref="SigmaEvaluationMode.Indexed"/> mode. Rules without provably necessary literals
        /// are always evaluated as candidates so zero detections are missed. Default is <c>true</c>.
        /// </summary>
        public bool EnableKeywordPrefilter { get; set; } = true;

        /// <summary>
        /// Hard cap on the number of 1-hop logsource alias entries (cannot be exceeded by runtime edits).
        /// </summary>
        public int MaxLogsourceAliases { get; set; } = DefaultMaxLogsourceAliases;

        /// <summary>
        /// Hard cap on the number of extra global-bucket products (cannot be exceeded by runtime edits).
        /// </summary>
        public int MaxGlobalBucketProducts { get; set; } = DefaultMaxGlobalBucketProducts;

        /// <summary>
        /// Hard cap on the character length of any logsource alias key, target, or global-bucket product.
        /// </summary>
        public int MaxLogsourceValueLength { get; set; } = DefaultMaxLogsourceValueLength;

        /// <summary>
        /// Boot-time default 1-hop logsource alias mappings (alias -&gt; canonical lowercase value).
        /// </summary>
        public Dictionary<string, string> LogsourceAliases { get; set; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Boot-time default extra global-bucket products evaluated globally alongside <c>tumlog</c> and untyped rules.
        /// </summary>
        public List<string> GlobalBucketProducts { get; set; } = new();
    }
}
