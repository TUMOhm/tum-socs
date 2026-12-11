// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;

namespace Tum.Trust.Security.Core.Models.Sigma
{
    /// <summary>
    /// One logsource value used by loaded rules that no built-in decoder emits and no alias resolves.
    /// </summary>
    public sealed class SigmaUnmappedLogsourceValue
    {
        /// <summary><c>product</c>, <c>service</c> or <c>category</c>.</summary>
        public string Dimension { get; set; } = string.Empty;

        /// <summary>Canonical lowercase value as written in the rules.</summary>
        public string Value { get; set; } = string.Empty;

        /// <summary>Number of loaded detection rules that use the value.</summary>
        public int RuleCount { get; set; }
    }

    /// <summary>
    /// Alias proposal taken from the strict built-in synonym allowlist. Informational only: nothing is applied
    /// until an administrator saves it through the engine configuration API.
    /// </summary>
    public sealed class SigmaUnmappedLogsourceSuggestion
    {
        public string Dimension { get; set; } = string.Empty;
        public string From { get; set; } = string.Empty;
        public string To { get; set; } = string.Empty;

        /// <summary>Number of loaded rules that use <see cref="From"/>.</summary>
        public int RuleCount { get; set; }
    }

    /// <summary>
    /// Unmapped logsource values across the loaded rules, with capped lists.
    /// </summary>
    public sealed class SigmaUnmappedLogsourceReport
    {
        /// <summary>Distinct unmapped (dimension, value) pairs, before the list cap.</summary>
        public int TotalValues { get; set; }

        /// <summary>Loaded detection rules using at least one unmapped value.</summary>
        public int TotalRules { get; set; }

        /// <summary>True when <see cref="Items"/> or <see cref="Suggestions"/> was cut at <see cref="MaxItems"/>.</summary>
        public bool Truncated { get; set; }

        public int MaxItems { get; set; }
        public List<SigmaUnmappedLogsourceValue> Items { get; set; } = new();
        public List<SigmaUnmappedLogsourceSuggestion> Suggestions { get; set; } = new();
    }
}
